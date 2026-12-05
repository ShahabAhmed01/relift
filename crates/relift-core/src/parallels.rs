//! Parallels HDD/HDS container reader.
//!
//! Relift supports reading Parallels Desktop virtual disk images (.hdd, .hds).
//! These are block-based container formats with a header, a Block Allocation
//! Table (BAT), and data blocks. Read-only.
//!
//! Format reference (publicly documented):
//!   <https://wiki.parallels.com/display/PH12/Parallels+Desktop+Virtual+Disk+Image+Format>

use std::path::Path;

use crate::error::{Error, Result};
use crate::source::{derive_virtual_fingerprint, FileSource, ReadOnlySource, SourceIdentity};
use crate::virtual_disk::{VirtualDiskFormat, VirtualDiskInfo, VirtualDiskReader};

/// Parallels HDD signature: "PARALLELS" at offset 0.
const PARALLELS_MAGIC: &[u8; 9] = b"PARALLELS";

/// Parallels HDD header (first 512 bytes).
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct ParallelsHeader {
    magic: [u8; 9],
    version: u32,
    header_size: u32,
    block_size: u64,
    block_count: u64,
    bat_offset: u64,
    bat_entries: u64,
}

/// One Block Allocation Table entry.
/// Each entry is 8 bytes: flags (4 bytes) + block offset (4 bytes).
/// Bit 31 of flags indicates the block is allocated.
#[derive(Debug, Clone)]
struct BatEntry {
    flags: u32,
    block_offset: u64,
}

/// A parsed Parallels HDD container.
#[derive(Debug)]
struct ParallelsContainer {
    file: FileSource,
    header: ParallelsHeader,
    bat: Vec<BatEntry>,
}

impl ParallelsContainer {
    /// Open a Parallels HDD file and parse its header and BAT.
    fn open(path: &Path) -> Result<Self> {
        let file = FileSource::open(path)?;
        let len = file.len();

        if len < 512 {
            return Err(Error::Corrupt(
                "Parallels HDD file too small for header".into(),
            ));
        }

        let header_data = file.read_vec(0, 512)?;

        // Validate magic signature.
        if &header_data[0..9] != PARALLELS_MAGIC {
            return Err(Error::Corrupt(
                "not a Parallels HDD image: bad magic signature".into(),
            ));
        }

        let header = ParallelsHeader {
            magic: *PARALLELS_MAGIC,
            version: u32_le(&header_data, 12),
            header_size: u32_le(&header_data, 16),
            block_size: u32_le(&header_data, 20) as u64,
            block_count: u32_le(&header_data, 24) as u64,
            bat_offset: u32_le(&header_data, 28) as u64,
            bat_entries: u32_le(&header_data, 32) as u64,
        };

        if header.block_size == 0 || header.block_count == 0 {
            return Err(Error::Corrupt(
                "Parallels HDD header reports zero block size or count".into(),
            ));
        }

        // Read the Block Allocation Table.
        let mut bat = Vec::new();
        let bat_size = header.bat_entries as usize * 8;
        let bat_data = file.read_vec(header.bat_offset, bat_size as u64)?;

        for i in 0..header.bat_entries as usize {
            let off = i * 8;
            if off + 8 > bat_data.len() {
                break;
            }
            let flags = u32_le(&bat_data, off);
            let block_offset = u32_le(&bat_data, off + 4) as u64;
            bat.push(BatEntry {
                flags,
                block_offset,
            });
        }

        Ok(Self { file, header, bat })
    }

    /// Read a single block's data. Returns zeros for unallocated blocks.
    fn read_block(&self, block_index: u64) -> Result<Vec<u8>> {
        if block_index >= self.header.block_count {
            return Err(Error::Corrupt(format!(
                "block index {block_index} exceeds block count {}",
                self.header.block_count
            )));
        }

        let entry = &self.bat[block_index as usize];

        // Unallocated block (flags bit 31 not set): return zeros.
        if entry.flags & 0x8000_0000 == 0 {
            return Ok(vec![0u8; self.header.block_size as usize]);
        }

        let offset = entry.block_offset;
        let size = self.header.block_size as usize;
        let mut buf = vec![0u8; size];
        self.file.read_exact_at(offset, &mut buf)?;
        Ok(buf)
    }
}

/// Read-only virtual disk reader for Parallels HDD/HDS containers.
#[derive(Debug)]
pub struct ParallelsReader {
    container: ParallelsContainer,
    info: VirtualDiskInfo,
    fingerprint: String,
}

impl ParallelsReader {
    /// Open a Parallels HDD container at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        let container = ParallelsContainer::open(path)?;

        let virtual_size = container.header.block_size * container.header.block_count;

        let info = VirtualDiskInfo {
            format: VirtualDiskFormat::Parallels,
            virtual_size,
            physical_size: container.file.len(),
            block_size: container.header.block_size,
            sector_size: 512,
            parent: None,
            children: Vec::new(),
            description: format!(
                "Parallels HDD ({} blocks of {} bytes, {} bytes virtual)",
                container.header.block_count, container.header.block_size, virtual_size
            ),
            uuid: None,
            is_sparse: true,
            is_compressed: false,
            is_encrypted: false,
        };

        let mut reader = Self {
            container,
            info,
            fingerprint: String::new(),
        };
        reader.fingerprint = derive_virtual_fingerprint(&reader, "parallels")?;
        Ok(reader)
    }
}

impl ReadOnlySource for ParallelsReader {
    fn len(&self) -> u64 {
        self.container.header.block_size * self.container.header.block_count
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len() {
            return Ok(0);
        }

        let block_size = self.container.header.block_size;
        let mut done = 0usize;

        while done < buf.len() {
            let abs = offset
                .checked_add(done as u64)
                .ok_or_else(|| Error::Corrupt("Parallels read offset overflow".into()))?;
            if abs >= self.len() {
                break;
            }

            let block_index = (abs / block_size) as u64;
            let block_rel = (abs % block_size) as usize;

            let block_data = self.container.read_block(block_index)?;
            let available = block_size as usize - block_rel;
            let to_read = available.min(buf.len() - done);
            buf[done..done + to_read].copy_from_slice(&block_data[block_rel..block_rel + to_read]);
            done += to_read;
        }

        Ok(done)
    }

    fn identity(&self) -> SourceIdentity {
        let mut identity = self.container.file.identity();
        identity.size = self.len();
        identity.fingerprint = self.fingerprint.clone();
        identity
    }
}

impl VirtualDiskReader for ParallelsReader {
    fn info(&self) -> &VirtualDiskInfo {
        &self.info
    }

    fn format(&self) -> VirtualDiskFormat {
        VirtualDiskFormat::Parallels
    }
}

fn u32_le(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    /// Build a minimal valid Parallels HDD header.
    fn parallels_header(
        block_size: u64,
        block_count: u64,
        bat_offset: u64,
        bat_entries: u64,
    ) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[0..9].copy_from_slice(PARALLELS_MAGIC);
        h[12..16].copy_from_slice(&1u32.to_le_bytes()); // version
        h[16..20].copy_from_slice(&512u32.to_le_bytes()); // header size
        h[20..24].copy_from_slice(&(block_size as u32).to_le_bytes()); // block size
        h[24..28].copy_from_slice(&(block_count as u32).to_le_bytes()); // block count
        h[28..32].copy_from_slice(&(bat_offset as u32).to_le_bytes()); // BAT offset
        h[32..36].copy_from_slice(&(bat_entries as u32).to_le_bytes()); // BAT entries
        h
    }

    /// Build BAT entries: allocated flag + block offset.
    fn bat_entry(allocated: bool, offset: u64) -> Vec<u8> {
        let mut e = vec![0u8; 8];
        let flags = if allocated { 0x8000_0000u32 } else { 0u32 };
        e[0..4].copy_from_slice(&flags.to_le_bytes());
        e[4..8].copy_from_slice(&(offset as u32).to_le_bytes());
        e
    }

    #[test]
    fn parallels_reader_opens_and_reads() {
        let block_size = 1024u64;
        let block_count = 4u64;
        let bat_offset = 512u64;
        let bat_entries = block_count;

        // Block data: each block filled with its index byte.
        let block_data: Vec<Vec<u8>> = (0..block_count)
            .map(|i| vec![i as u8; block_size as usize])
            .collect();

        // Build BAT: all blocks allocated.
        let mut bat_bytes = Vec::new();
        let mut file_offset = bat_offset + bat_entries * 8;
        for _i in 0..block_count {
            bat_bytes.extend_from_slice(&bat_entry(true, file_offset));
            file_offset += block_size;
        }

        let mut file_bytes = Vec::new();
        file_bytes.extend_from_slice(&parallels_header(
            block_size,
            block_count,
            bat_offset,
            bat_entries,
        ));
        file_bytes.extend_from_slice(&bat_bytes);
        for block in &block_data {
            file_bytes.extend_from_slice(block);
        }

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&file_bytes).unwrap();
        file.flush().unwrap();

        let reader = ParallelsReader::open(file.path()).unwrap();
        assert_eq!(reader.len(), block_size * block_count);
        assert_eq!(reader.format(), VirtualDiskFormat::Parallels);

        // Read block 0.
        let mut buf = [0u8; 16];
        reader.read_at(0, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), &[0u8; 16]);

        // Read block 1.
        reader.read_at(block_size, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), &[1u8; 16]);

        // Read block 3 (last).
        reader.read_at(block_size * 3, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), &[3u8; 16]);

        // Read across block boundary.
        let mut buf = [0u8; 32];
        reader.read_at(block_size - 8, &mut buf).unwrap();
        assert_eq!(&buf[0..8], &[0u8; 8]);
        assert_eq!(&buf[8..16], &[1u8; 8]);

        // Read past end returns 0.
        let mut buf = [0u8; 16];
        let n = reader
            .read_at(block_size * block_count + 10, &mut buf)
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn parallels_reader_unallocated_blocks_are_zero() {
        let block_size = 512u64;
        let block_count = 2u64;
        let bat_offset = 512u64;
        let bat_entries = block_count;

        // Block 0 allocated, block 1 unallocated.
        let mut bat_bytes = Vec::new();
        bat_bytes.extend_from_slice(&bat_entry(true, bat_offset + bat_entries * 8));
        bat_bytes.extend_from_slice(&bat_entry(false, 0));

        let block0_data = vec![0xAAu8; block_size as usize];

        let mut file_bytes = Vec::new();
        file_bytes.extend_from_slice(&parallels_header(
            block_size,
            block_count,
            bat_offset,
            bat_entries,
        ));
        file_bytes.extend_from_slice(&bat_bytes);
        file_bytes.extend_from_slice(&block0_data);

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&file_bytes).unwrap();
        file.flush().unwrap();

        let reader = ParallelsReader::open(file.path()).unwrap();

        // Block 0 has data.
        let mut buf = [0u8; 8];
        reader.read_at(0, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), &[0xAAu8; 8]);

        // Block 1 is unallocated -> zeros.
        reader.read_at(block_size, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), &[0u8; 8]);
    }

    #[test]
    fn parallels_reader_rejects_bad_magic() {
        let buf = vec![0x41u8; 512];
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&buf).unwrap();
        file.flush().unwrap();

        let err = ParallelsReader::open(file.path()).unwrap_err();
        assert!(err.to_string().contains("bad magic"));
    }

    #[test]
    fn parallels_reader_rejects_zero_blocks() {
        let header = parallels_header(1024, 0, 512, 0);
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&header).unwrap();
        file.flush().unwrap();

        let err = ParallelsReader::open(file.path()).unwrap_err();
        assert!(err.to_string().contains("zero block size or count"));
    }
}
