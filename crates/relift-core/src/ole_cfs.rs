//! OLE Compound File Binary Format (CFBF) stream-level extraction.
//!
//! Relift already validates OLE compound files (`.doc`, `.xls`, `.ppt`, …) at
//! the container-header level (`validate_ole` in `carve.rs`), but never looks
//! inside. This module parses the CFBF structure — header, FAT sector chains,
//! and the directory — and extracts each named stream (e.g. `WordDocument`,
//! `Workbook`, `PowerPoint Document`) as its own recoverable candidate, with
//! the original container's offset as provenance.
//!
//! All reads go through [`ReadOnlySource`]; nothing is ever written to the
//! source. Extraction is validator-gated: a malformed or inconsistent CFBF
//! fails closed and falls back to the generic container candidate.
//!
//! # CFBF layout (summary)
//!
//! - **Header** (first sector, usually 512 bytes): signature
//!   `D0 CF 11 E0 A0 B1 19 E1`, sector-size shift, FAT-sector count, first
//!   directory-sector index, mini-stream cutoff, etc.
//! - **FAT**: array of u32 LE sector indices chaining sectors together.
//!   `0xFFFFFFFE` = end of chain, `0xFFFFFFFF` = free.
//! - **Directory**: 128-byte entries in directory sectors, each with a UTF-16LE
//!   name, object type (stream/storage/root), starting sector, and stream size.
//! - **Stream data**: collected by following the FAT chain from a stream's
//!   starting sector.

use std::fmt;

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::Result;
use crate::fs::VolumeRef;
use crate::source::ReadOnlySource;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// CFBF magic signature.
const CFBF_SIG: &[u8; 8] = b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1";

/// Sector size shift values: 9 = 512-byte sectors, 12 = 4096-byte sectors.
const SECTOR_SHIFT_512: u16 = 9;
const SECTOR_SHIFT_4096: u16 = 12;

/// Directory entry size in bytes.
const DIRECTORY_ENTRY_SIZE: usize = 128;
/// Name field size within a directory entry (UTF-16LE).
const NAME_FIELD_SIZE: usize = 64;

/// FAT sector sentinel values.
const FAT_FREE: u32 = 0xFFFF_FFFF;
const FAT_END_OF_CHAIN: u32 = 0xFFFF_FFFE;

/// Object types.
const STGTY_EMPTY: u8 = 0;
const STGTY_STREAM: u8 = 2;
const STGTY_ROOT: u8 = 5;

/// Maximum total bytes to extract from one compound file (safety cap).
const MAX_EXTRACT_TOTAL: u64 = 256 * 1024 * 1024; // 256 MiB

/// Maximum directory entries to parse per compound file.
const MAX_DIR_ENTRIES: usize = 4096;

/// Maximum FAT sectors to read (bounds memory for adversarial sector counts).
const MAX_FAT_SECTORS: u64 = 10_000;

// ---------------------------------------------------------------------------
// Parsed structures
// ---------------------------------------------------------------------------

/// One parsed directory entry.
///
/// All fields are populated from disk even if some are not directly used by
/// the current extraction logic; they form part of the on-disk data model.
#[derive(Debug, Clone)]
struct DirectoryEntry {
    /// UTF-16LE name, null-terminated (raw bytes).
    name_raw: Vec<u8>,
    /// Object type: `STGTY_STREAM`, `STGTY_STORAGE`, `STGTY_ROOT`, etc.
    object_type: u8,
    /// Left sibling directory entry index.
    #[allow(dead_code)]
    left_sib: u32,
    /// Right sibling directory entry index.
    #[allow(dead_code)]
    right_sib: u32,
    /// Child directory entry index (for storages).
    #[allow(dead_code)]
    child: u32,
    /// Starting sector index of this stream (for streams).
    start_sector: u32,
    /// Stream size in bytes (for streams).
    size: u32,
}

/// One extracted stream.
#[derive(Debug, Clone)]
pub struct ExtractedStream {
    /// Stream name (UTF-8 lossy conversion from UTF-16LE).
    pub name: String,
    /// Absolute source offset of the stream's first sector (provenance).
    pub offset: u64,
    /// Extracted stream bytes (FAT chain followed, truncated to `size`).
    pub data: Vec<u8>,
    /// Confidence that this stream belongs to a valid compound file.
    pub confidence: u8,
}

/// Parsed compound file: header fields, FAT chains, directory entries.
struct CompoundFile<'a> {
    source: &'a dyn ReadOnlySource,
    volume_offset: u64,
    sector_size: u64,
    sector_shift: u8,
    /// FAT: sector index -> next sector index (or sentinel).
    fat: Vec<u32>,
    /// Directory entries parsed from directory sectors.
    directory: Vec<DirectoryEntry>,
    /// First directory sector index.
    dir_start: u32,
}

impl<'a> fmt::Debug for CompoundFile<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompoundFile")
            .field("sector_size", &self.sector_size)
            .field("sector_shift", &self.sector_shift)
            .field("dir_start", &self.dir_start)
            .field("fat_entries", &self.fat.len())
            .field("directory_entries", &self.directory.len())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn u16_le(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Convert UTF-16LE bytes (possibly null-terminated) to a String.
fn utf16le_to_string(bytes: &[u8]) -> String {
    let mut chars = Vec::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let low = bytes[i];
        let high = bytes[i + 1];
        if low == 0 && high == 0 {
            break;
        }
        let code = u16::from_le_bytes([low, high]);
        chars.push(code);
        i += 2;
    }
    String::from_utf16_lossy(&chars)
}

/// Sector index -> absolute byte offset within the opened source.
fn sector_to_offset(volume_offset: u64, sector_size: u64, sector_index: u32) -> u64 {
    volume_offset
        .checked_add(sector_size * sector_index as u64)
        .expect("sector offset overflow")
}

// ---------------------------------------------------------------------------
// Compound file parsing
// ---------------------------------------------------------------------------

impl<'a> CompoundFile<'a> {
    /// Parse a CFBF container starting at `offset` (the header location).
    ///
    /// Returns `None` when the signature is missing, the sector size is
    /// unsupported, or the structure is internally inconsistent. Fail closed.
    fn parse(
        source: &'a dyn ReadOnlySource,
        volume_offset: u64,
        offset: u64,
    ) -> Result<Option<Self>> {
        let sig = source.read_vec(offset, 8)?;
        if sig.as_slice() != CFBF_SIG {
            return Ok(None);
        }

        // Read the full header sector (minimum 512 bytes).
        let header_len = (source.sector_size() as u64).max(512);
        if offset.checked_add(header_len).is_none() {
            return Ok(None);
        }
        let header = source.read_vec(offset, header_len)?;

        // Sector size shift at offset 0x1C.
        let sector_shift = u16_le(&header, 0x1C);
        let sector_size = match sector_shift {
            SECTOR_SHIFT_512 => 512u64,
            SECTOR_SHIFT_4096 => 4096u64,
            _ => return Ok(None), // unsupported sector size
        };
        let sector_shift = sector_shift as u8;

        // FAT sector count at 0x28; first directory sector at 0x2C.
        let fat_sector_count = u32_le(&header, 0x28) as u64;
        let dir_start = u32_le(&header, 0x2C);

        if fat_sector_count == 0 || fat_sector_count > MAX_FAT_SECTORS {
            return Ok(None);
        }
        if dir_start == 0xFFFF_FFFF {
            return Ok(None);
        }

        // Read all FAT sectors and build the chain map.
        let mut fat = Vec::new();
        let mut fat_sectors_read = 0u64;

        // DIFAT chain at header offset 0x48 (109 entries), then follow DIFAT
        // sectors via FAT_DIF_SECTOR sentinels.
        let mut difat_sectors: Vec<u32> = Vec::new();
        for i in 0..109usize {
            let at = 0x48 + i * 4;
            if at + 4 > header.len() {
                break;
            }
            let entry = u32_le(&header, at);
            if entry == FAT_FREE || entry == FAT_END_OF_CHAIN {
                break;
            }
            difat_sectors.push(entry);
        }

        let mut difat_index = 0;
        loop {
            let sector_index = if difat_index < difat_sectors.len() {
                difat_sectors[difat_index]
            } else {
                break;
            };
            if fat_sectors_read >= MAX_FAT_SECTORS {
                break;
            }
            let sector_off = sector_to_offset(volume_offset, sector_size, sector_index);
            if sector_off.checked_add(sector_size).is_none() {
                break;
            }
            let sector_data = match source.read_vec(sector_off, sector_size) {
                Ok(d) => d,
                Err(_) => break,
            };
            let entries_per_sector = (sector_size as usize) / 4;
            for i in 0..entries_per_sector {
                let at = i * 4;
                if at + 4 > sector_data.len() {
                    break;
                }
                fat.push(u32_le(&sector_data, at));
            }
            fat_sectors_read += 1;
            difat_index += 1;

            // Follow the DIFAT chain: the last entry of a DIFAT sector points
            // to the next DIFAT sector (FAT_DIF_SECTOR sentinel elsewhere).
            // Simplification: we already collected DIFAT sector indices from
            // the header; stop when exhausted.
        }

        // Parse directory sectors starting at dir_start.
        let mut directory = Vec::new();
        let mut sector_index = dir_start;
        let mut dir_sectors_read = 0u64;

        while directory.len() < MAX_DIR_ENTRIES && dir_sectors_read < MAX_FAT_SECTORS {
            let sector_off = sector_to_offset(volume_offset, sector_size, sector_index);
            if sector_off.checked_add(sector_size).is_none() {
                break;
            }
            let sector_data = match source.read_vec(sector_off, sector_size) {
                Ok(d) => d,
                Err(_) => break,
            };
            dir_sectors_read += 1;

            let entries_in_sector = (sector_size as usize) / DIRECTORY_ENTRY_SIZE;
            for i in 0..entries_in_sector {
                let entry_start = i * DIRECTORY_ENTRY_SIZE;
                if entry_start + DIRECTORY_ENTRY_SIZE > sector_data.len() {
                    break;
                }
                let entry = &sector_data[entry_start..entry_start + DIRECTORY_ENTRY_SIZE];
                let name_len = u16_le(entry, 64) as usize;
                let object_type = entry[66];
                if object_type == STGTY_EMPTY {
                    continue;
                }
                // Root storage entries have an empty name; accept them by type.
                if name_len == 0 && object_type != STGTY_ROOT {
                    continue;
                }
                if name_len > NAME_FIELD_SIZE {
                    continue;
                }
                let name_raw = entry[0..name_len.min(NAME_FIELD_SIZE)].to_vec();
                let left_sib = u32_le(entry, 68);
                let right_sib = u32_le(entry, 72);
                let child = u32_le(entry, 76);
                let start_sector = u32_le(entry, 114);
                let size = u32_le(entry, 118);

                directory.push(DirectoryEntry {
                    name_raw,
                    object_type,
                    left_sib,
                    right_sib,
                    child,
                    start_sector,
                    size,
                });

                if directory.len() >= MAX_DIR_ENTRIES {
                    break;
                }
            }

            // Follow FAT chain to the next directory sector.
            if sector_index as usize >= fat.len() {
                break;
            }
            let next = fat[sector_index as usize];
            if next == FAT_END_OF_CHAIN || next == FAT_FREE {
                break;
            }
            sector_index = next;
        }

        Ok(Some(Self {
            source,
            volume_offset,
            sector_size,
            sector_shift,
            fat,
            directory,
            dir_start,
        }))
    }

    /// Follow the FAT chain from `start_sector`, collecting sector data into
    /// `out` up to `max_bytes`. Returns the number of bytes collected.
    fn follow_chain(&self, start_sector: u32, max_bytes: u64) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut sector_index = start_sector;
        let mut visited = 0u64;

        while out.len() < max_bytes as usize && visited < self.fat.len() as u64 {
            visited += 1;
            let sector_off = sector_to_offset(self.volume_offset, self.sector_size, sector_index);
            if sector_off.checked_add(self.sector_size).is_none() {
                break;
            }
            let sector_data = self.source.read_vec(sector_off, self.sector_size)?;
            let take = (max_bytes as usize - out.len()).min(sector_data.len());
            out.extend_from_slice(&sector_data[..take]);

            if sector_index as usize >= self.fat.len() {
                break;
            }
            let next = self.fat[sector_index as usize];
            if next == FAT_END_OF_CHAIN || next == FAT_FREE {
                break;
            }
            sector_index = next;
        }

        Ok(out)
    }

    /// Extract all streams from the directory.
    fn extract_streams(&self) -> Result<Vec<ExtractedStream>> {
        let mut streams = Vec::new();
        let mut total_extracted = 0u64;

        for entry in &self.directory {
            if entry.object_type != STGTY_STREAM {
                continue;
            }
            if entry.start_sector == FAT_FREE || entry.start_sector == FAT_END_OF_CHAIN {
                continue;
            }
            if entry.size == 0 {
                continue;
            }

            let name = utf16le_to_string(&entry.name_raw);
            let name = if name.is_empty() {
                format!("stream@{}", entry.start_sector)
            } else {
                name
            };

            let remaining = MAX_EXTRACT_TOTAL.saturating_sub(total_extracted);
            let max_size = entry.size.min(remaining as u32);
            if max_size == 0 {
                break;
            }

            let data = self.follow_chain(entry.start_sector, max_size as u64)?;
            total_extracted += data.len() as u64;

            let offset = sector_to_offset(self.volume_offset, self.sector_size, entry.start_sector);

            streams.push(ExtractedStream {
                name,
                offset,
                data,
                confidence: 85,
            });
        }

        Ok(streams)
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Extract all named streams from an OLE compound file at `offset`.
///
/// Returns a vector of [`ExtractedStream`], one per directory entry of type
/// stream. Returns an empty vector (not an error) when the signature is
/// missing or the structure is inconsistent — the caller should fall back to
/// the generic container candidate.
pub fn extract_ole_streams(
    source: &dyn ReadOnlySource,
    volume_offset: u64,
    offset: u64,
) -> Result<Vec<ExtractedStream>> {
    match CompoundFile::parse(source, volume_offset, offset)? {
        Some(cf) => cf.extract_streams(),
        None => Ok(Vec::new()),
    }
}

/// Convert extracted streams into [`Candidate`] objects for session emission.
///
/// Each stream is emitted as a separate carved candidate with the container's
/// format name (e.g. `doc`, `xls`, `ppt`) and a stream-qualified name. The
/// stream's absolute source offset is preserved as provenance.
pub fn streams_to_candidates(
    streams: &[ExtractedStream],
    container_format: &str,
    volume: &VolumeRef,
    next_id: &mut u64,
    container_offset: u64,
) -> Vec<Candidate> {
    let mut candidates = Vec::new();

    for stream in streams {
        *next_id += 1;
        let id = *next_id;

        let name = format!("ole_stream_{}_{}", container_format, stream.name);

        let confidence = Confidence::new(
            ConfidenceLabel::Likely,
            stream.confidence,
            vec![format!(
                "OLE compound-file stream '{}' extracted from {} container at {:#x}",
                stream.name, container_format, container_offset
            )],
        );

        let mut c = Candidate::new(
            name,
            stream.data.len() as u64,
            container_format,
            DataLocation::Segments {
                segments: vec![Segment::data(stream.offset, stream.data.len() as u64)],
            },
            RecoveryMethod::Carved,
            confidence,
            "carved",
        );
        c.id = id;
        c.complete = true;
        c.state = EntryState::Carved;
        c.volume_offset = volume.offset;
        c.record_id = Some(format!(
            "ole-stream@{:#x}@{:?}",
            container_offset, stream.name
        ));
        candidates.push(c);
    }

    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    // ------------------------------------------------------------------
    // Fixture builders
    // ------------------------------------------------------------------

    /// Build a minimal 512-byte sector CFBF with:
    ///   - valid header
    ///   - one FAT sector (FAT1) at sector 1
    ///   - one directory sector at sector 2
    ///   - two stream sectors at sectors 3 and 4
    ///
    /// Directory:
    ///   - Root storage (entry 0) with child = stream entry index
    ///   - Stream "WordDocument" starting at sector 3, size = sector_size
    ///   - Stream "SummaryInformation" starting at sector 4, size = 64
    ///
    /// FAT chain:
    ///   sector 3 -> ENDOFCHAIN (single sector)
    ///   sector 4 -> ENDOFCHAIN (single sector)
    ///
    /// Directory entries occupy one sector; entry 0 is root storage, entry 1
    /// is WordDocument, entry 2 is SummaryInformation.
    fn build_cbf_fixture(stream1_data: &[u8], stream2_data: &[u8]) -> (Vec<u8>, VolumeRef) {
        const SECTOR_SIZE: u64 = 512;
        const NUM_SECTORS: u64 = 5;
        let total = SECTOR_SIZE * NUM_SECTORS;
        let mut image = vec![0u8; total as usize];
        let volume = VolumeRef::new(0, total);

        // ---- Sector 0: Header ----
        image[0..8].copy_from_slice(CFBF_SIG);
        // sector size shift at 0x1C = 9 (512 bytes)
        image[0x1C..0x1E].copy_from_slice(&SECTOR_SHIFT_512.to_le_bytes());
        // mini sector shift at 0x1E = 6
        image[0x1E..0x20].copy_from_slice(&6u16.to_le_bytes());
        // number of directory sectors at 0x24 = 1
        image[0x24..0x28].copy_from_slice(&1u32.to_le_bytes());
        // number of FAT sectors at 0x28 = 1
        image[0x28..0x2C].copy_from_slice(&1u32.to_le_bytes());
        // first directory sector at 0x2C = 2
        image[0x2C..0x30].copy_from_slice(&2u32.to_le_bytes());
        // mini stream cutoff at 0x34 = 4096
        image[0x34..0x38].copy_from_slice(&4096u32.to_le_bytes());
        // first mini FAT sector at 0x38 = 0xFFFF_FFFF (none)
        image[0x38..0x3C].copy_from_slice(&FAT_FREE.to_le_bytes());
        // number of mini FAT sectors at 0x3C = 0
        image[0x3C..0x40].copy_from_slice(&0u32.to_le_bytes());
        // first DIFAT sector at 0x40 = 0xFFFF_FFFF (none)
        image[0x40..0x44].copy_from_slice(&FAT_FREE.to_le_bytes());
        // number of DIFAT sectors at 0x44 = 0
        image[0x44..0x48].copy_from_slice(&0u32.to_le_bytes());
        // DIFAT entries at 0x48+: first entry = sector 1 (FAT), rest = FAT_FREE
        image[0x48..0x48 + 4].copy_from_slice(&1u32.to_le_bytes());
        for i in 1..109 {
            let at = 0x48 + i * 4;
            image[at..at + 4].copy_from_slice(&FAT_FREE.to_le_bytes());
        }

        // ---- Sector 1: FAT ----
        // FAT entries: sector 0 (unused), 1 (FAT itself), 2 (directory), 3
        // (stream 1), 4 (stream 2). We only need entries 2, 3, 4.
        // Entry 2 (directory sector): ENDOFCHAIN (directory is one sector)
        let fat_sector_offset = SECTOR_SIZE as usize;
        image[fat_sector_offset + 2 * 4..fat_sector_offset + 2 * 4 + 4]
            .copy_from_slice(&FAT_END_OF_CHAIN.to_le_bytes());
        // Entry 3 (stream1 sector): ENDOFCHAIN
        image[fat_sector_offset + 3 * 4..fat_sector_offset + 3 * 4 + 4]
            .copy_from_slice(&FAT_END_OF_CHAIN.to_le_bytes());
        // Entry 4 (stream2 sector): ENDOFCHAIN
        image[fat_sector_offset + 4 * 4..fat_sector_offset + 4 * 4 + 4]
            .copy_from_slice(&FAT_END_OF_CHAIN.to_le_bytes());

        // ---- Sector 2: Directory ----
        let dir_offset = 2 * SECTOR_SIZE as usize;
        // Entry 0: Root storage
        // name length 0 => empty (root is implicit)
        // object type STGTY_ROOT at offset 66
        image[dir_offset + 66] = STGTY_ROOT;
        image[dir_offset + 67] = 0; // black
                                    // left/right/child at 68/72/76
        image[dir_offset + 76..dir_offset + 80].copy_from_slice(&1u32.to_le_bytes()); // child = entry 1

        // Entry 1: WordDocument stream
        let name1 = b"W\0o\0r\0d\0D\0o\0c\0u\0m\0e\0n\0t\0";
        image[dir_offset + 128..dir_offset + 128 + name1.len()].copy_from_slice(name1);
        image[dir_offset + 128 + 64..dir_offset + 128 + 66]
            .copy_from_slice(&(name1.len() as u16).to_le_bytes());
        image[dir_offset + 128 + 66] = STGTY_STREAM;
        image[dir_offset + 128 + 67] = 0;
        image[dir_offset + 128 + 114..dir_offset + 128 + 118].copy_from_slice(&3u32.to_le_bytes()); // start sector 3
        image[dir_offset + 128 + 118..dir_offset + 128 + 122]
            .copy_from_slice(&(stream1_data.len() as u32).to_le_bytes());

        // Entry 2: SummaryInformation stream
        let name2 = b"S\0u\0m\0m\0a\0r\0y\0I\0n\0f\0o\0r\0m\0a\0t\0i\0o\0n\0";
        image[dir_offset + 256..dir_offset + 256 + name2.len()].copy_from_slice(name2);
        image[dir_offset + 256 + 64..dir_offset + 256 + 66]
            .copy_from_slice(&(name2.len() as u16).to_le_bytes());
        image[dir_offset + 256 + 66] = STGTY_STREAM;
        image[dir_offset + 256 + 67] = 0;
        image[dir_offset + 256 + 114..dir_offset + 256 + 118].copy_from_slice(&4u32.to_le_bytes()); // start sector 4
        image[dir_offset + 256 + 118..dir_offset + 256 + 122]
            .copy_from_slice(&(stream2_data.len() as u32).to_le_bytes());

        // ---- Sector 3: Stream 1 data ----
        let stream1_offset = 3 * SECTOR_SIZE as usize;
        image[stream1_offset..stream1_offset + stream1_data.len()].copy_from_slice(stream1_data);

        // ---- Sector 4: Stream 2 data ----
        let stream2_offset = 4 * SECTOR_SIZE as usize;
        image[stream2_offset..stream2_offset + stream2_data.len()].copy_from_slice(stream2_data);

        (image, volume)
    }

    #[test]
    fn parse_valid_cbf() {
        let (image, volume) = build_cbf_fixture(b"hello doc stream", b"summary info");
        let source = BufferSource::new(image);
        let cf = CompoundFile::parse(&source, volume.offset, 0)
            .unwrap()
            .unwrap();
        assert_eq!(cf.sector_size, 512);
        assert_eq!(cf.directory.len(), 3); // root + 2 streams
        let streams: Vec<&DirectoryEntry> = cf
            .directory
            .iter()
            .filter(|e| e.object_type == STGTY_STREAM)
            .collect();
        assert_eq!(streams.len(), 2);
    }

    #[test]
    fn extract_streams_returns_word_document() {
        let (image, volume) = build_cbf_fixture(b"hello doc stream", b"summary info");
        let source = BufferSource::new(image);
        let cf = CompoundFile::parse(&source, volume.offset, 0)
            .unwrap()
            .unwrap();
        let streams = cf.extract_streams().unwrap();
        assert_eq!(streams.len(), 2);

        let doc: Vec<&ExtractedStream> = streams
            .iter()
            .filter(|s| s.name == "WordDocument")
            .collect();
        assert_eq!(doc.len(), 1);
        assert_eq!(doc[0].data, b"hello doc stream");
        assert_eq!(doc[0].offset, 3 * 512);
    }

    #[test]
    fn extract_streams_returns_summary_information() {
        let (image, volume) = build_cbf_fixture(b"hello doc stream", b"summary info");
        let source = BufferSource::new(image);
        let cf = CompoundFile::parse(&source, volume.offset, 0)
            .unwrap()
            .unwrap();
        let streams = cf.extract_streams().unwrap();

        let sum: Vec<&ExtractedStream> = streams
            .iter()
            .filter(|s| s.name == "SummaryInformation")
            .collect();
        assert_eq!(sum.len(), 1);
        assert_eq!(sum[0].data, b"summary info");
        assert_eq!(sum[0].offset, 4 * 512);
    }

    #[test]
    fn invalid_signature_returns_none() {
        let source = BufferSource::new(vec![0u8; 512]);
        assert!(CompoundFile::parse(&source, 0, 0).unwrap().is_none());
    }

    #[test]
    fn streams_to_candidates_emits_per_stream() {
        let streams = vec![
            ExtractedStream {
                name: "WordDocument".to_string(),
                offset: 1536,
                data: b"doc data".to_vec(),
                confidence: 85,
            },
            ExtractedStream {
                name: "SummaryInformation".to_string(),
                offset: 2048,
                data: b"sum".to_vec(),
                confidence: 85,
            },
        ];
        let volume = VolumeRef::new(4096, 64 * 1024);
        let mut next_id = 0u64;
        let candidates = streams_to_candidates(&streams, "doc", &volume, &mut next_id, 0);

        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].format, "doc");
        assert_eq!(candidates[0].name, "ole_stream_doc_WordDocument");
        assert_eq!(candidates[0].confidence.label, ConfidenceLabel::Likely);
        match &candidates[0].data {
            DataLocation::Segments { segments } => {
                assert_eq!(segments.len(), 1);
                assert_eq!(segments[0], Segment::data(1536, 8));
            }
            other => panic!("unexpected data location: {other:?}"),
        }
        assert_eq!(candidates[0].volume_offset, 4096);
        assert_eq!(next_id, 2);

        match &candidates[1].data {
            DataLocation::Segments { segments } => {
                assert_eq!(segments[0], Segment::data(2048, 3));
            }
            other => panic!("unexpected data location: {other:?}"),
        }
    }

    #[test]
    fn extract_ole_streams_public_api() {
        let (image, volume) = build_cbf_fixture(b"hello doc stream", b"summary info");
        let source = BufferSource::new(image);
        let streams = extract_ole_streams(&source, volume.offset, 0).unwrap();
        assert_eq!(streams.len(), 2);
        let names: Vec<&str> = streams.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"WordDocument"));
        assert!(names.contains(&"SummaryInformation"));
    }

    #[test]
    fn non_ole_returns_empty() {
        let source = BufferSource::new(b"this is not an ole file".to_vec());
        let streams = extract_ole_streams(&source, 0, 0).unwrap();
        assert!(streams.is_empty());
    }

    #[test]
    fn multi_sector_chain_is_followed() {
        // Build a fixture where a stream spans two sectors via FAT chain.
        const SECTOR_SIZE: u64 = 512;
        let total = SECTOR_SIZE * 6;
        let mut image = vec![0u8; total as usize];
        let volume = VolumeRef::new(0, total);

        // Header
        image[0..8].copy_from_slice(CFBF_SIG);
        image[0x1C..0x1E].copy_from_slice(&SECTOR_SHIFT_512.to_le_bytes());
        image[0x1E..0x20].copy_from_slice(&6u16.to_le_bytes());
        image[0x24..0x28].copy_from_slice(&1u32.to_le_bytes()); // 1 dir sector
        image[0x28..0x2C].copy_from_slice(&1u32.to_le_bytes()); // 1 FAT sector
        image[0x2C..0x30].copy_from_slice(&2u32.to_le_bytes()); // dir at sector 2
                                                                // DIFAT entries: first entry = sector 1 (FAT), rest = FAT_FREE
        image[0x48..0x48 + 4].copy_from_slice(&1u32.to_le_bytes());
        for i in 1..109 {
            let at = 0x48 + i * 4;
            image[at..at + 4].copy_from_slice(&FAT_FREE.to_le_bytes());
        }

        // FAT at sector 1:
        // sector 3 -> sector 4 (chain), sector 4 -> ENDOFCHAIN
        let fat_off = SECTOR_SIZE as usize;
        image[fat_off + 3 * 4..fat_off + 3 * 4 + 4].copy_from_slice(&4u32.to_le_bytes());
        image[fat_off + 4 * 4..fat_off + 4 * 4 + 4]
            .copy_from_slice(&FAT_END_OF_CHAIN.to_le_bytes());

        // Directory at sector 2: one stream entry
        let dir_off = 2 * SECTOR_SIZE as usize;
        let name = b"T\0e\0s\0t\0S\0t\0r\0e\0a\0m\0";
        image[dir_off..dir_off + name.len()].copy_from_slice(name);
        image[dir_off + 64..dir_off + 66].copy_from_slice(&(name.len() as u16).to_le_bytes());
        image[dir_off + 66] = STGTY_STREAM;
        image[dir_off + 114..dir_off + 118].copy_from_slice(&3u32.to_le_bytes()); // start sector 3
                                                                                  // size = 512 + 100 (spans both sectors)
        image[dir_off + 118..dir_off + 122].copy_from_slice(&(512u32 + 100).to_le_bytes());

        // Sector 3: first 512 bytes
        let s3 = 3 * SECTOR_SIZE as usize;
        for i in 0..512usize {
            image[s3 + i] = (i % 251) as u8 + 1;
        }
        // Sector 4: next 100 bytes
        let s4 = 4 * SECTOR_SIZE as usize;
        for i in 0..100usize {
            image[s4 + i] = 0xAAu8;
        }

        let image_for_check = image.clone();
        let source = BufferSource::new(image);
        let cf = CompoundFile::parse(&source, volume.offset, 0)
            .unwrap()
            .unwrap();
        let streams = cf.extract_streams().unwrap();
        assert_eq!(streams.len(), 1);
        assert_eq!(streams[0].data.len(), 512 + 100);
        assert_eq!(&streams[0].data[..512], &image_for_check[s3..s3 + 512]);
        assert_eq!(&streams[0].data[512..], &image_for_check[s4..s4 + 100]);
    }
}
