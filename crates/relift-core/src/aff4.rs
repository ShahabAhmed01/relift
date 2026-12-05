//! AFF4 (Advanced Forensic Format 4) container reader.
//!
//! AFF4 images are ZIP containers with JSON-LD metadata describing one or more
//! image streams. Relift supports reading AFF4 v1/v2 containers with stored
//! (uncompressed) and deflate-compressed data segments. Read-only.
//!
//! Format reference:
//!   <https://github.com/joemetcalf/aff4/wiki/AFF4v2>
//!   <https://github.com/joemetcalf/aff4/wiki/AFF4v1-Specification>

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use crate::error::{Error, Result};
use crate::source::{derive_virtual_fingerprint, FileSource, ReadOnlySource, SourceIdentity};
use crate::virtual_disk::{VirtualDiskFormat, VirtualDiskInfo, VirtualDiskReader};

/// ZIP local file header signature: `PK\x03\x04`.
const ZIP_LOCAL_SIG: u32 = 0x0403_4b50;
/// ZIP central directory file header signature: `PK\x01\x02`.
const ZIP_CENTRAL_SIG: u32 = 0x0201_4b50;
/// ZIP end of central directory record signature: `PK\x05\x06`.
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
/// ZIP data descriptor signature: `PK\x07\x08` (unused but documented for completeness).
#[allow(dead_code)]
const ZIP_DATA_DESC_SIG: u32 = 0x0807_4b50;

/// Compression method: stored (no compression).
const ZIP_METHOD_STORED: u16 = 0;
/// Compression method: deflate.
const ZIP_METHOD_DEFLATE: u16 = 8;

/// One parsed ZIP local file entry.
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct ZipEntry {
    /// Name of the entry within the ZIP.
    name: String,
    /// Compression method used.
    method: u16,
    /// Uncompressed size of the entry data.
    uncompressed_size: u64,
    /// Compressed size of the entry data.
    compressed_size: u64,
    /// Offset of the file data within the ZIP container.
    data_offset: u64,
}

/// A parsed ZIP container: entry name -> metadata.
#[derive(Debug)]
struct ZipContainer {
    entries: BTreeMap<String, ZipEntry>,
    file: FileSource,
}

impl ZipContainer {
    /// Open a ZIP file and parse its central directory to index all entries.
    fn open(path: &Path) -> Result<Self> {
        let file = FileSource::open(path)?;
        let len = file.len();

        // Read the end of central directory record (EOCD) from the end of the
        // file. The EOCD is at most 65,535 + 22 bytes from the end.
        let search_start = len.saturating_sub(65_557);
        let tail = file.read_vec(search_start, len - search_start)?;
        let eocd_offset = find_eocd(&tail)?;

        let eocd_abs = search_start + eocd_offset as u64;
        if eocd_abs + 22 > len {
            return Err(Error::Corrupt("ZIP EOCD extends beyond file".into()));
        }

        let eocd = file.read_vec(eocd_abs, 22)?;
        let cd_offset = u32_le(&eocd, 16) as u64;
        let cd_size = u32_le(&eocd, 12) as u64;
        let cd_entries = u16_le(&eocd, 10) as usize;

        let cd_data = file.read_vec(cd_offset, cd_size)?;
        let mut entries = BTreeMap::new();
        let mut pos = 0usize;
        for _ in 0..cd_entries {
            if pos + 46 > cd_data.len() {
                break;
            }
            let sig = u32_le(&cd_data, pos);
            if sig != ZIP_CENTRAL_SIG {
                break;
            }
            let method = u16_le(&cd_data, pos + 10);
            let compressed_size = u32_le(&cd_data, pos + 20) as u64;
            let uncompressed_size = u32_le(&cd_data, pos + 24) as u64;
            let fname_len = u16_le(&cd_data, pos + 28) as usize;
            let extra_len = u16_le(&cd_data, pos + 30) as usize;
            let comment_len = u16_le(&cd_data, pos + 32) as usize;
            let local_header_offset = u32_le(&cd_data, pos + 42) as u64;
            pos += 46 + fname_len + extra_len + comment_len;

            // Read the local file header to get the data offset and method.
            if local_header_offset + 30 > len as u64 {
                continue;
            }
            let lfh = file.read_vec(local_header_offset, 30)?;
            let lfh_sig = u32_le(&lfh, 0);
            if lfh_sig != ZIP_LOCAL_SIG {
                continue;
            }
            let lfname_len = u16_le(&lfh, 26) as usize;
            let lextra_len = u16_le(&lfh, 28) as usize;
            let data_offset = local_header_offset + 30 + lfname_len as u64 + lextra_len as u64;

            let name = String::from_utf8_lossy(
                &cd_data[pos - fname_len - extra_len - comment_len..pos - extra_len - comment_len],
            )
            .to_string();

            entries.insert(
                name.clone(),
                ZipEntry {
                    name,
                    method,
                    uncompressed_size,
                    compressed_size,
                    data_offset,
                },
            );
        }

        Ok(Self { entries, file })
    }

    /// Read an entry's data, decompressing if necessary.
    fn read_entry(&self, name: &str) -> Result<Vec<u8>> {
        let entry = self
            .entries
            .get(name)
            .ok_or_else(|| Error::Corrupt(format!("ZIP entry not found: {name}")))?;

        let mut compressed = vec![0u8; entry.compressed_size as usize];
        self.file
            .read_exact_at(entry.data_offset, &mut compressed)?;

        match entry.method {
            ZIP_METHOD_STORED => Ok(compressed),
            ZIP_METHOD_DEFLATE => {
                let mut decompressor = flate2::read::ZlibDecoder::new(&compressed[..]);
                let mut out = Vec::new();
                decompressor.read_to_end(&mut out)?;
                Ok(out)
            }
            other => Err(Error::Unsupported(format!(
                "unsupported ZIP compression method {other}"
            ))),
        }
    }

    /// List all entry names.
    fn names(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }
}

/// Find the EOCD record signature within a buffer searched from the end.
fn find_eocd(buf: &[u8]) -> Result<usize> {
    // Search backwards for PK\x05\x06.
    let mut found = None;
    for i in (0..buf.len().saturating_sub(4)).rev() {
        if u32_le(buf, i) == ZIP_EOCD_SIG {
            found = Some(i);
            break;
        }
    }
    let offset =
        found.ok_or_else(|| Error::Corrupt("ZIP end-of-central-directory not found".into()))?;
    // EOCD is 22 bytes fixed; ensure it fits.
    if offset + 22 > buf.len() {
        return Err(Error::Corrupt("ZIP EOCD is truncated".into()));
    }
    Ok(offset)
}

fn u32_le(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

fn u16_le(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([data[at], data[at + 1]])
}

/// AFF4 metadata properties we care about.
mod aff4_prop {
    pub const TYPE: &str = "@type";
    pub const IMAGE: &str = "aff4:image";
    pub const STREAM_SIZE: &str = "aff4:stream_size";
    pub const SEGMENT_SIZE: &str = "aff4:segment_size";
    pub const STORED: &str = "aff4:stored";
    pub const COMPRESSION: &str = "aff4:compression";
    pub const SEGMENTS: &str = "aff4:segments";
    #[allow(dead_code)]
    pub const SEGMENT: &str = "aff4:segment";
    pub const DATA_SIZE: &str = "aff4:data_size";
}

/// One AFF4 segment: its ordinal, image offset, and size.
#[derive(Debug, Clone)]
struct Aff4Segment {
    /// Segment ordinal.
    index: u64,
    /// Byte offset within the virtual image.
    offset: u64,
    /// Byte length of the segment.
    size: u64,
}

/// AFF4 image metadata parsed from JSON-LD.
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct Aff4Metadata {
    /// Total image size in bytes.
    stream_size: u64,
    /// Segment size in bytes (may be 0 for single-segment images).
    segment_size: u64,
    /// Whether segment data is stored directly in ZIP entries.
    stored: bool,
    /// Compression method name (e.g. "deflate").
    compression: Option<String>,
    /// Segments in ordinal order.
    segments: Vec<Aff4Segment>,
}

/// An AFF4 container: ZIP archive plus parsed metadata.
#[derive(Debug)]
struct Aff4Container {
    zip: ZipContainer,
    metadata: Aff4Metadata,
    /// ZIP entry name holding segment N's data, if segments are named predictably.
    segment_entry_names: Vec<Option<String>>,
}

impl Aff4Container {
    /// Open an AFF4 container and parse its metadata.
    fn open(path: &Path) -> Result<Self> {
        let zip = ZipContainer::open(path)?;

        // Find the AFF4 metadata file. Common names:
        //   aff4-metadata.xml / .json, image.json, metadata.json, or any
        //   .json/.xml file containing aff4:image.
        let metadata_name = find_metadata_file(&zip)?;
        let metadata_bytes = zip.read_entry(&metadata_name)?;
        let metadata_text = String::from_utf8_lossy(&metadata_bytes);
        let metadata = parse_aff4_metadata(&metadata_text)?;

        // Resolve segment entry names.
        let segment_entry_names = resolve_segment_entries(&zip, &metadata)?;

        Ok(Self {
            zip,
            metadata,
            segment_entry_names,
        })
    }
}

/// Find the AFF4 metadata file within the ZIP container.
fn find_metadata_file(zip: &ZipContainer) -> Result<String> {
    // Try common metadata file names first.
    for name in [
        "image.json",
        "metadata.json",
        "aff4-metadata.json",
        "aff4-metadata.xml",
        "image.xml",
    ] {
        if zip.entries.contains_key(name) {
            return Ok(name.to_string());
        }
    }

    // Otherwise scan all entries for one containing aff4:image.
    for name in zip.names() {
        if name.ends_with(".json") || name.ends_with(".xml") {
            let data = match zip.read_entry(&name) {
                Ok(d) => d,
                Err(_) => continue,
            };
            let text = String::from_utf8_lossy(&data);
            if text.contains("aff4:image") || text.contains("aff4:stream_size") {
                return Ok(name);
            }
        }
    }

    Err(Error::Corrupt(
        "no AFF4 metadata file found in container".into(),
    ))
}

/// Parse AFF4 JSON-LD metadata.
fn parse_aff4_metadata(text: &str) -> Result<Aff4Metadata> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| Error::Corrupt(format!("invalid AFF4 metadata JSON: {e}")))?;

    // Verify it's an aff4:image object.
    let types = value
        .get(aff4_prop::TYPE)
        .and_then(|t| t.as_str())
        .unwrap_or("");
    if !types.contains(aff4_prop::IMAGE) {
        return Err(Error::Corrupt(
            "AFF4 metadata is not an aff4:image object".into(),
        ));
    }

    let stream_size = value
        .get(aff4_prop::STREAM_SIZE)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| Error::Corrupt("missing aff4:stream_size".into()))?;

    let segment_size = value
        .get(aff4_prop::SEGMENT_SIZE)
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let stored = value
        .get(aff4_prop::STORED)
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let compression = value
        .get(aff4_prop::COMPRESSION)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    // Parse segments. They may be an array of objects or an array of strings.
    let mut segments = Vec::new();
    let segs = value
        .get(aff4_prop::SEGMENTS)
        .and_then(|v| v.as_array())
        .ok_or_else(|| Error::Corrupt("missing aff4:segments".into()))?;

    for (idx, seg) in segs.iter().enumerate() {
        let size = seg
            .get(aff4_prop::DATA_SIZE)
            .and_then(|v| v.as_u64())
            .unwrap_or(segment_size);
        // Last segment may be shorter than segment_size.
        let actual_size = if idx == segs.len() - 1 && stream_size > idx as u64 * segment_size {
            stream_size
                .saturating_sub(idx as u64 * segment_size)
                .min(size)
        } else {
            size.min(segment_size)
        };
        segments.push(Aff4Segment {
            index: idx as u64,
            offset: idx as u64 * segment_size,
            size: actual_size,
        });
    }

    if segments.is_empty() {
        // Single-segment image.
        segments.push(Aff4Segment {
            index: 0,
            offset: 0,
            size: stream_size,
        });
    }

    Ok(Aff4Metadata {
        stream_size,
        segment_size,
        stored,
        compression,
        segments,
    })
}

/// Resolve which ZIP entry holds each segment's data.
fn resolve_segment_entries(
    zip: &ZipContainer,
    metadata: &Aff4Metadata,
) -> Result<Vec<Option<String>>> {
    let mut names = Vec::new();

    for seg in &metadata.segments {
        // Try common segment naming patterns.
        let candidates = [
            format!("segment_{}.bin", seg.index),
            format!("segment-{}.bin", seg.index),
            format!("seg_{}.bin", seg.index),
            format!("seg-{}.bin", seg.index),
            format!("{}.bin", seg.index),
            format!("{}.aff4seg", seg.index),
            format!("segments/{}.bin", seg.index),
            format!("segment/{}.bin", seg.index),
        ];

        let found = candidates
            .iter()
            .find(|c| zip.entries.contains_key(c.as_str()));
        names.push(found.cloned());
    }

    Ok(names)
}

/// Read-only virtual disk reader for AFF4 containers.
#[derive(Debug)]
pub struct Aff4Reader {
    container: Aff4Container,
    info: VirtualDiskInfo,
    fingerprint: String,
}

impl Aff4Reader {
    /// Open an AFF4 container at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        let container = Aff4Container::open(path)?;

        let info = VirtualDiskInfo {
            format: VirtualDiskFormat::Aff4,
            virtual_size: container.metadata.stream_size,
            physical_size: container.zip.file.len(),
            block_size: if container.metadata.segment_size > 0 {
                container.metadata.segment_size
            } else {
                container.metadata.stream_size
            },
            sector_size: 512,
            parent: None,
            children: Vec::new(),
            description: format!(
                "AFF4 container ({} segments, {} bytes)",
                container.metadata.segments.len(),
                container.metadata.stream_size
            ),
            uuid: None,
            is_sparse: false,
            is_compressed: container.metadata.compression.is_some(),
            is_encrypted: false,
        };

        let mut reader = Self {
            container,
            info,
            fingerprint: String::new(),
        };
        reader.fingerprint = derive_virtual_fingerprint(&reader, "aff4")?;
        Ok(reader)
    }

    /// Read raw bytes from segment entry `entry_name`, returning at most `len`
    /// bytes starting at `entry_offset` within the entry.
    fn read_segment_data(
        &self,
        entry_name: &str,
        entry_offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        // Read the full entry data. For small segments this is fine; for large
        // segments we could seek, but ZIP local headers don't easily support
        // seeking into compressed data without decompressing from the start.
        let data = self.container.zip.read_entry(entry_name)?;

        if entry_offset as usize >= data.len() {
            return Ok(vec![0u8; len]);
        }
        let available = data.len() - entry_offset as usize;
        let take = available.min(len);
        let mut out = vec![0u8; len];
        out[..take].copy_from_slice(&data[entry_offset as usize..entry_offset as usize + take]);
        Ok(out)
    }
}

impl ReadOnlySource for Aff4Reader {
    fn len(&self) -> u64 {
        self.container.metadata.stream_size
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len() {
            return Ok(0);
        }

        let total = buf.len();
        let mut done = 0usize;

        while done < total {
            let abs = offset
                .checked_add(done as u64)
                .ok_or_else(|| Error::Corrupt("AFF4 read offset overflow".into()))?;

            // Find which segment contains this offset.
            let seg_idx = self
                .container
                .metadata
                .segments
                .iter()
                .position(|s| abs >= s.offset && abs < s.offset + s.size);

            let Some(seg_idx) = seg_idx else {
                // Gap between segments: zero-fill.
                let zero_len = (total - done).min(4096);
                buf[done..done + zero_len].fill(0);
                done += zero_len;
                continue;
            };

            let seg = &self.container.metadata.segments[seg_idx];
            let seg_rel = abs - seg.offset;
            let seg_remaining = seg.size.saturating_sub(seg_rel);

            // Determine how much we can read from this segment.
            let to_read = (total - done).min(seg_remaining as usize);

            // Read the segment data.
            if let Some(entry_name) = &self.container.segment_entry_names[seg_idx] {
                let data = self.read_segment_data(entry_name, seg_rel, to_read)?;
                buf[done..done + data.len()].copy_from_slice(&data);
                done += data.len();
            } else {
                // No entry name resolved: zero-fill.
                buf[done..done + to_read].fill(0);
                done += to_read;
            }
        }

        Ok(done)
    }

    fn identity(&self) -> SourceIdentity {
        let mut identity = self.container.zip.file.identity();
        identity.size = self.len();
        identity.fingerprint = self.fingerprint.clone();
        identity
    }
}

impl VirtualDiskReader for Aff4Reader {
    fn info(&self) -> &VirtualDiskInfo {
        &self.info
    }

    fn format(&self) -> VirtualDiskFormat {
        VirtualDiskFormat::Aff4
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    /// Build a minimal valid ZIP local file header + data for a stored entry.
    fn zip_local_entry(name: &str, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&ZIP_LOCAL_SIG.to_le_bytes()); // signature
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // general purpose flag
        out.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes()); // compression method
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc-32
        out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // compressed size
        out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // uncompressed size
        out.extend_from_slice(&(name.len() as u16).to_le_bytes()); // filename length
        out.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        out
    }

    /// Build a minimal central directory entry + EOCD.
    fn zip_central_and_eocd(
        entries: &[(&str, u64, u64, u16)], // (name, local_offset, compressed_size, uncompressed_size)
        total_size: u64,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, local_offset, comp_size, uncomp_size) in entries {
            out.extend_from_slice(&ZIP_CENTRAL_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version made by
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flag
            out.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes()); // method
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc
            out.extend_from_slice(&((*comp_size) as u32).to_le_bytes());
            out.extend_from_slice(&((*uncomp_size) as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes()); // fname len
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(&0u16.to_le_bytes()); // comment len
            out.extend_from_slice(&0u16.to_le_bytes()); // disk start
            out.extend_from_slice(&0u16.to_le_bytes()); // internal attr
            out.extend_from_slice(&0u32.to_le_bytes()); // external attr
            out.extend_from_slice(&((*local_offset) as u32).to_le_bytes()); // local header offset
            out.extend_from_slice(name.as_bytes());
        }
        // EOCD
        out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes()); // entries on this disk
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes()); // total entries
        out.extend_from_slice(&(out.len() as u32).to_le_bytes()); // cd size
        out.extend_from_slice(&(total_size as u32).to_le_bytes()); // cd offset
        out.extend_from_slice(&0u16.to_le_bytes()); // comment length
        out
    }

    #[test]
    fn aff4_reader_opens_and_reads_stored_segments() {
        // Build a ZIP with two stored segment entries and an image.json metadata.
        let seg0_data = b"012345678901234567890123456789012345678901234567";
        let seg1_data = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv";

        let metadata = r#"{
            "@type": "aff4:image",
            "aff4:stream_size": 96,
            "aff4:segment_size": 48,
            "aff4:stored": true,
            "aff4:segments": [
                {"aff4:segment": 0, "aff4:data_size": 48},
                {"aff4:segment": 1, "aff4:data_size": 48}
            ]
        }"#;

        let mut zip_bytes = Vec::new();
        let mut entries: Vec<(&str, u64, u64, u16)> = Vec::new();

        // Helper: append a local header + data, tracking the local header offset.
        let mut add_entry = |name: &str, data: &[u8]| -> u64 {
            let lh_offset = zip_bytes.len() as u64;
            zip_bytes.extend_from_slice(&zip_local_entry(name, data));
            zip_bytes.extend_from_slice(data);
            lh_offset
        };

        // image.json
        let meta_bytes = metadata.as_bytes();
        let meta_lh = add_entry("image.json", meta_bytes);
        entries.push((
            "image.json",
            meta_lh,
            meta_bytes.len() as u64,
            meta_bytes.len() as u16,
        ));

        // segment_0.bin
        let seg0_lh = add_entry("segment_0.bin", seg0_data);
        entries.push((
            "segment_0.bin",
            seg0_lh,
            seg0_data.len() as u64,
            seg0_data.len() as u16,
        ));

        // segment_1.bin
        let seg1_lh = add_entry("segment_1.bin", seg1_data);
        entries.push((
            "segment_1.bin",
            seg1_lh,
            seg1_data.len() as u64,
            seg1_data.len() as u16,
        ));

        // central directory + EOCD
        let cd_offset = zip_bytes.len() as u64;
        zip_bytes.extend_from_slice(&zip_central_and_eocd(&entries, cd_offset));

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&zip_bytes).unwrap();
        file.flush().unwrap();

        let reader = Aff4Reader::open(file.path()).unwrap();
        assert_eq!(reader.len(), 96);
        assert_eq!(reader.format(), VirtualDiskFormat::Aff4);

        // Read segment 0.
        let mut buf = [0u8; 48];
        reader.read_at(0, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), seg0_data);

        // Read segment 1.
        let mut buf = [0u8; 48];
        reader.read_at(48, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), seg1_data);

        // Read across segment boundary.
        let mut buf = [0u8; 16];
        reader.read_at(40, &mut buf).unwrap();
        assert_eq!(&buf[0..8], &seg0_data[40..48]);
        assert_eq!(&buf[8..16], &seg1_data[0..8]);

        // Read past end returns 0.
        let mut buf = [0u8; 16];
        let n = reader.read_at(100, &mut buf).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn aff4_reader_rejects_non_aff4_zip() {
        let mut zip_bytes = Vec::new();
        zip_bytes.extend_from_slice(&zip_local_entry("readme.txt", b"hello"));
        let entries = vec![("readme.txt", 0, 5, 5)];
        zip_bytes.extend_from_slice(&zip_central_and_eocd(&entries, 0));

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&zip_bytes).unwrap();
        file.flush().unwrap();

        let err = Aff4Reader::open(file.path()).unwrap_err();
        assert!(err.to_string().contains("no AFF4 metadata file found"));
    }

    #[test]
    fn aff4_reader_single_segment() {
        let data = b"01234567890123456789012345678901234567890123456789012345";
        let metadata = r#"{
            "@type": "aff4:image",
            "aff4:stream_size": 56,
            "aff4:segment_size": 0,
            "aff4:stored": true,
            "aff4:segments": []
        }"#;

        let mut zip_bytes = Vec::new();
        let mut entries: Vec<(&str, u64, u64, u16)> = Vec::new();

        let mut add_entry = |name: &str, data: &[u8]| -> u64 {
            let lh_offset = zip_bytes.len() as u64;
            zip_bytes.extend_from_slice(&zip_local_entry(name, data));
            zip_bytes.extend_from_slice(data);
            lh_offset
        };

        let meta_lh = add_entry("image.json", metadata.as_bytes());
        entries.push((
            "image.json",
            meta_lh,
            metadata.len() as u64,
            metadata.len() as u16,
        ));

        let data_lh = add_entry("0.bin", data);
        entries.push(("0.bin", data_lh, data.len() as u64, data.len() as u16));

        let cd_offset = zip_bytes.len() as u64;
        zip_bytes.extend_from_slice(&zip_central_and_eocd(&entries, cd_offset));

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&zip_bytes).unwrap();
        file.flush().unwrap();

        let reader = Aff4Reader::open(file.path()).unwrap();
        assert_eq!(reader.len(), 56);

        let mut buf = [0u8; 56];
        reader.read_at(0, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), data);
    }
}
