//! DMG/UDIF (Apple Disk Image) container reader.
//!
//! Relift supports reading UDIF (Universal Disk Image Format) v1 images with
//! the following formats:
//!   - UDRO (read-only, uncompressed) — direct read from the data fork
//!   - UDZO (read-only, zlib-compressed) — block-wise decompression
//!
//! Encrypted (UDKC/UDKO) and read-write (RW) images are rejected with an
//! actionable message. Read-only.
//!
//! Format reference:
//!   <https://github.com/libyal/libvmdk/documentation/Universal%20Disk%20Image%20Format%20(UDIF).asciidoc>

use std::io::Read;
use std::path::Path;

use crate::error::{Error, Result};
use crate::source::{derive_virtual_fingerprint, FileSource, ReadOnlySource, SourceIdentity};
use crate::virtual_disk::{VirtualDiskFormat, VirtualDiskInfo, VirtualDiskReader};

/// UDIF magic: `koly` (0x6b6f6c79).
const UDIF_MAGIC: u32 = 0x6b6f_6c79;

/// UDIF image format types.
const UDIF_FORMAT_RO: u32 = 0x0000_0000; // Read-only (raw)
const UDIF_FORMAT_RW: u32 = 0x0000_0001; // Read-write
const UDIF_FORMAT_CO: u32 = 0x0000_0002; // ADC-compressed
const UDIF_FORMAT_ZO: u32 = 0x0000_0003; // zlib-compressed
const UDIF_FORMAT_UCO: u32 = 0x0000_0004; // ADC-compressed (alternate)
const UDIF_FORMAT_UFO: u32 = 0x0000_0005; // bzip2-compressed

/// UDIF data fork entry types.
const UDIF_ENTRY_CRP: u32 = 0x4352_5000; // "CRP\0" — properties

/// Block descriptor entry type (used in UDZO block map).
const UDIF_ENTRY_CDB: u32 = 0x4344_4200; // "CDB\0"

/// UDIF header (first 512 bytes).
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct UdifHeader {
    magic: u32,
    version: u16,
    header_size: u32,
    flags: u32,
    data_fork_offset: u64,
    data_fork_length: u64,
    rsrc_fork_offset: u64,
    rsrc_fork_length: u64,
    segment_count: u32,
    segment_size: u32,
    /// Image format (UDRO, UDZO, etc.).
    format: u32,
    /// Sector size (512, 1024, 2048, 4096).
    sector_size: u32,
}

/// One entry in the UDIF entry table.
#[derive(Debug, Clone)]
struct UdifEntry {
    entry_type: u32,
    offset: u64,
    length: u64,
}

/// A parsed UDIF container.
#[derive(Debug)]
#[allow(dead_code)]
struct UdifContainer {
    file: FileSource,
    header: UdifHeader,
    entries: Vec<UdifEntry>,
    /// For UDZO: block map (offset within data fork -> compressed data).
    block_map: Vec<(u64, u64)>, // (offset in image, offset in data fork)
    block_size: u32,
}

impl UdifContainer {
    /// Open a DMG/UDIF file and parse its header and entry table.
    fn open(path: &Path) -> Result<Self> {
        let file = FileSource::open(path)?;
        let len = file.len();

        if len < 512 {
            return Err(Error::Corrupt("DMG file too small for header".into()));
        }

        let header_data = file.read_vec(0, 512)?;
        let magic = u32_be(&header_data, 0);
        if magic != UDIF_MAGIC {
            return Err(Error::Corrupt(format!(
                "not a UDIF/DMG image: bad magic {magic:08x}"
            )));
        }

        let header = UdifHeader {
            magic,
            version: u16_be(&header_data, 4),
            header_size: u32_be(&header_data, 8) as u32,
            flags: u32_be(&header_data, 12),
            data_fork_offset: u64_be(&header_data, 32),
            data_fork_length: u64_be(&header_data, 40),
            rsrc_fork_offset: u64_be(&header_data, 48),
            rsrc_fork_length: u64_be(&header_data, 56),
            segment_count: u32_be(&header_data, 64),
            segment_size: u32_be(&header_data, 68),
            format: u32_be(&header_data, 136),
            sector_size: u32_be(&header_data, 144),
        };

        if header.version != 1 {
            return Err(Error::Unsupported(format!(
                "unsupported UDIF version {}",
                header.version
            )));
        }

        if header.format == UDIF_FORMAT_RW {
            return Err(Error::Unsupported(
                "read-write (RW) DMG images are not supported; use a read-only image".into(),
            ));
        }

        // Parse the entry table from the resource fork.
        let mut entries = Vec::new();
        let entry_count = u32_be(&header_data, 72) as usize;
        let entry_offset = header.header_size as u64;

        if entry_count > 0 && entry_offset as u64 + entry_count as u64 * 32 <= len as u64 {
            let entry_data = file.read_vec(entry_offset, entry_count as u64 * 32)?;
            for i in 0..entry_count {
                let off = i * 32;
                if off + 32 > entry_data.len() {
                    break;
                }
                let entry_type = u32_be(&entry_data, off);
                let offset = u64_be(&entry_data, off + 8);
                let length = u64_be(&entry_data, off + 16);
                entries.push(UdifEntry {
                    entry_type,
                    offset,
                    length,
                });
            }
        }

        // Build block map for UDZO images.
        let mut block_map = Vec::new();
        let mut block_size = 0u32;

        // Find the block descriptor entry.
        if let Some(cdb_entry) = entries.iter().find(|e| e.entry_type == UDIF_ENTRY_CDB) {
            let cdb_data = file.read_vec(cdb_entry.offset, cdb_entry.length)?;
            // CDB entries: each is 16 bytes (block offset in image, offset in data fork)
            let num_blocks = cdb_data.len() / 16;
            for i in 0..num_blocks {
                let boff = i * 16;
                if boff + 16 > cdb_data.len() {
                    break;
                }
                let _image_offset = u64_be(&cdb_data, boff);
                let data_offset = u64_be(&cdb_data, boff + 8);
                block_map.push((_image_offset, data_offset));
            }
        }

        // Determine block size from properties entry if present.
        if let Some(prop_entry) = entries.iter().find(|e| e.entry_type == UDIF_ENTRY_CRP) {
            let prop_data = file.read_vec(prop_entry.offset, prop_entry.length)?;
            // Parse minimal XML for block size
            if let Some(bs) = parse_block_size_from_plist(&prop_data) {
                block_size = bs;
            }
        }

        Ok(Self {
            file,
            header,
            entries,
            block_map,
            block_size,
        })
    }

    /// Read raw bytes from the data fork at `offset` within the data fork.
    fn read_data_fork(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        let abs = self.header.data_fork_offset + offset;
        let mut buf = vec![0u8; len as usize];
        self.file.read_exact_at(abs, &mut buf)?;
        Ok(buf)
    }

    /// Read a UDZO block: decompress zlib data from the data fork.
    fn read_udzo_block(&self, block_index: usize) -> Result<Vec<u8>> {
        if block_index >= self.block_map.len() {
            return Err(Error::Corrupt(format!(
                "UDZO block index {block_index} out of range"
            )));
        }

        let (_, data_offset) = self.block_map[block_index];
        // Read up to block_size bytes of compressed data; zlib will stop at
        // the end of the compressed stream.
        let max_len = self.block_size as u64;
        let comp_data = self.read_data_fork(data_offset, max_len)?;
        let mut decoder = flate2::read::ZlibDecoder::new(&comp_data[..]);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out)?;
        Ok(out)
    }
}

/// Read-only virtual disk reader for DMG/UDIF containers.
#[derive(Debug)]
pub struct DmgReader {
    container: UdifContainer,
    info: VirtualDiskInfo,
    fingerprint: String,
}

impl DmgReader {
    /// Open a DMG/UDIF container at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        let container = UdifContainer::open(path)?;

        let (format_name, block_size) = match container.header.format {
            UDIF_FORMAT_RO => ("UDRO (uncompressed)", container.header.sector_size),
            UDIF_FORMAT_ZO => {
                let bs = if container.block_size > 0 {
                    container.block_size
                } else {
                    65536 // Common default DMG block size
                };
                ("UDZO (zlib-compressed)", bs)
            }
            UDIF_FORMAT_CO | UDIF_FORMAT_UCO => {
                return Err(Error::Unsupported(
                    "ADC-compressed (UDCO/UCO) DMG images are not supported".into(),
                ));
            }
            UDIF_FORMAT_UFO => {
                return Err(Error::Unsupported(
                    "bzip2-compressed (UDF) DMG images are not supported".into(),
                ));
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "unsupported DMG format {other}"
                )));
            }
        };

        let info = VirtualDiskInfo {
            format: VirtualDiskFormat::Dmg,
            virtual_size: container.header.data_fork_length,
            physical_size: container.file.len(),
            block_size: block_size as u64,
            sector_size: container.header.sector_size,
            parent: None,
            children: Vec::new(),
            description: format!(
                "DMG/UDIF image ({format_name}, {} bytes)",
                container.header.data_fork_length
            ),
            uuid: None,
            is_sparse: false,
            is_compressed: container.header.format != UDIF_FORMAT_RO,
            is_encrypted: false,
        };

        let mut reader = Self {
            container,
            info,
            fingerprint: String::new(),
        };
        reader.fingerprint = derive_virtual_fingerprint(&reader, "dmg")?;
        Ok(reader)
    }

    fn read_udro(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.container.header.data_fork_length {
            return Ok(0);
        }
        let to_read = buf
            .len()
            .min((self.container.header.data_fork_length - offset) as usize);
        let data = self.container.read_data_fork(offset, to_read as u64)?;
        buf[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }

    fn read_udzo(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let block_size = self.container.block_size as u64;
        if block_size == 0 {
            return Ok(0);
        }

        let mut done = 0usize;
        while done < buf.len() {
            let abs = offset
                .checked_add(done as u64)
                .ok_or_else(|| Error::Corrupt("DMG read offset overflow".into()))?;
            if abs >= self.container.header.data_fork_length {
                break;
            }

            let block_index = (abs / block_size) as usize;
            let block_rel = (abs % block_size) as usize;

            let data = self.container.read_udzo_block(block_index)?;
            let available = data.len().saturating_sub(block_rel);
            let to_read = available.min(buf.len() - done);
            buf[done..done + to_read].copy_from_slice(&data[block_rel..block_rel + to_read]);
            done += to_read;
        }

        Ok(done)
    }
}

impl ReadOnlySource for DmgReader {
    fn len(&self) -> u64 {
        self.container.header.data_fork_length
    }

    fn sector_size(&self) -> u32 {
        self.container.header.sector_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        match self.container.header.format {
            UDIF_FORMAT_RO => self.read_udro(offset, buf),
            UDIF_FORMAT_ZO => self.read_udzo(offset, buf),
            _ => Ok(0), // Unsupported formats are rejected at open time
        }
    }

    fn identity(&self) -> SourceIdentity {
        let mut identity = self.container.file.identity();
        identity.size = self.len();
        identity.fingerprint = self.fingerprint.clone();
        identity
    }
}

impl VirtualDiskReader for DmgReader {
    fn info(&self) -> &VirtualDiskInfo {
        &self.info
    }

    fn format(&self) -> VirtualDiskFormat {
        VirtualDiskFormat::Dmg
    }
}

/// Parse block size from a minimal XML plist.
#[allow(dead_code)]
fn parse_block_size_from_plist(_data: &[u8]) -> Option<u32> {
    // Minimal plist parsing: look for <key>BlockSize</key><integer>N</integer>
    let text = String::from_utf8_lossy(_data);
    let key_pos = text.find("<key>BlockSize</key>")?;
    let int_start = text[key_pos..].find("<integer>")? + key_pos + "<integer>".len();
    let int_end = text[int_start..].find("</integer>")? + int_start;
    let bs_str = &text[int_start..int_end];
    bs_str.trim().parse::<u32>().ok()
}

fn u32_be(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

fn u16_be(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}

fn u64_be(data: &[u8], at: usize) -> u64 {
    u64::from_be_bytes([
        data[at],
        data[at + 1],
        data[at + 2],
        data[at + 3],
        data[at + 4],
        data[at + 5],
        data[at + 6],
        data[at + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    /// Build a minimal valid UDIF UDRO header.
    fn udro_header(data_len: u64, sector_size: u32) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[0..4].copy_from_slice(&UDIF_MAGIC.to_be_bytes()); // magic
        h[4..6].copy_from_slice(&1u16.to_be_bytes()); // version
        h[8..12].copy_from_slice(&512u32.to_be_bytes()); // header size
        h[12..16].copy_from_slice(&0u32.to_be_bytes()); // flags
        h[32..40].copy_from_slice(&512u64.to_be_bytes()); // data fork offset
        h[40..48].copy_from_slice(&data_len.to_be_bytes()); // data fork length
        h[48..56].copy_from_slice(&0u64.to_be_bytes()); // rsrc fork offset
        h[56..64].copy_from_slice(&0u64.to_be_bytes()); // rsrc fork length
        h[64..68].copy_from_slice(&0u32.to_be_bytes()); // segment count
        h[68..72].copy_from_slice(&0u32.to_be_bytes()); // segment size
        h[72..76].copy_from_slice(&0u32.to_be_bytes()); // entry count
        h[136..140].copy_from_slice(&UDIF_FORMAT_RO.to_be_bytes()); // format UDRO
        h[144..148].copy_from_slice(&sector_size.to_be_bytes()); // sector size
        h
    }

    #[test]
    fn dmg_reader_opens_and_reads_udro() {
        let data = b"DMG-UNCOMPRESSED-IMAGE-DATA-FOR-TESTING-READ-ONLY-ACCESS";
        let header = udro_header(data.len() as u64, 512);

        let mut file_bytes = Vec::new();
        file_bytes.extend_from_slice(&header);
        // Pad header to 512 bytes (already 512 from udro_header)
        file_bytes.extend_from_slice(data);

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&file_bytes).unwrap();
        file.flush().unwrap();

        let reader = DmgReader::open(file.path()).unwrap();
        assert_eq!(reader.len(), data.len() as u64);
        assert_eq!(reader.format(), VirtualDiskFormat::Dmg);

        let mut buf = [0u8; 16];
        reader.read_at(0, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), &data[0..16]);

        reader.read_at(data.len() as u64 - 16, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), &data[data.len() - 16..]);

        // Read past end returns 0.
        let mut buf = [0u8; 16];
        let n = reader.read_at(data.len() as u64 + 10, &mut buf).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn dmg_reader_rejects_bad_magic() {
        let buf = vec![0x41u8; 512]; // 512 bytes of 'A', not UDIF magic
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&buf).unwrap();
        file.flush().unwrap();

        let err = DmgReader::open(file.path()).unwrap_err();
        assert!(err.to_string().contains("bad magic"));
    }

    #[test]
    fn dmg_reader_rejects_rw_format() {
        let mut header = udro_header(1024, 512);
        header[136..140].copy_from_slice(&UDIF_FORMAT_RW.to_be_bytes());

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&header).unwrap();
        file.flush().unwrap();

        let err = DmgReader::open(file.path()).unwrap_err();
        assert!(err.to_string().contains("read-write"));
    }

    #[test]
    fn dmg_reader_single_block_read() {
        let data = b"0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        let header = udro_header(data.len() as u64, 512);

        let mut file_bytes = Vec::new();
        file_bytes.extend_from_slice(&header);
        file_bytes.extend_from_slice(data);

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&file_bytes).unwrap();
        file.flush().unwrap();

        let reader = DmgReader::open(file.path()).unwrap();
        assert_eq!(reader.len(), data.len() as u64);

        // Read in the middle
        let mut buf = [0u8; 8];
        reader.read_at(20, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), &data[20..28]);
    }
}
