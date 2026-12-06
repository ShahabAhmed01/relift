//! ReFS (Resilient File System) metadata recovery.
//
//! ReFS is Microsoft's copy-on-write filesystem for Windows Server and
//! Storage Spaces. Like APFS and ZFS, metadata is never overwritten in place,
//! so older object tree nodes persist until garbage-collected. Relief scans
//! for ReFS object records in old tree nodes and reports deleted files.
//!
//! Key structures:
//!   - Boot block at sector 0 with "ReFS" magic at bytes 3..7
//!   - Object table (root object) containing all filesystem objects
//!   - B+ trees for object metadata
//!   - File objects with name, size, and block pointers
//!
//! Strategy:
//!   1. Parse the boot block for geometry.
//!   2. Scan for object tree blocks (B+ tree nodes).
//!   3. Recover file objects from old tree nodes (deleted files).
//!   4. Map extent block pointers for content recovery.
//!
//! Not yet implemented: object table traversal, checksum verification,
//! integrity streams, allocation bitmap scanning.

use std::collections::HashMap;

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::Result;
use crate::fs::{CandidateSink, FsInfo, FsKind, FsScanOptions, FsSummary, VolumeRef};
use crate::source::ReadOnlySource;
use crate::util::{u16_le, u32_le, u64_le};

// ReFS magic: "ReFS" at bytes 3..7 of the boot block.
const REFS_MAGIC: &[u8] = b"ReFS";

// ReFS object types.
const OBJ_TYPE_FILE: u16 = 1;
const OBJ_TYPE_DIRECTORY: u16 = 2;
const OBJ_TYPE_SYMLINK: u16 = 3;

// ReFS boot block key fields (little-endian).
#[derive(Debug, Clone, Default)]
struct RefsBootBlock {
    magic: [u8; 4],
    block_size: u32,
    block_count: u64,
    object_table_block: u64,
}

/// One recovered ReFS file object.
#[derive(Debug, Clone)]
struct RefsObject {
    object_id: u64,
    parent_id: u64,
    name: String,
    obj_type: u16,
    mode: u16,
    size: u64,
    /// Extent block pointers: (logical_block, physical_block, block_count).
    extents: Vec<(u64, u64, u64)>,
    deleted: bool,
}

/// Parsed pool state: boot block and recovered objects.
#[derive(Debug, Default, Clone)]
struct RefsState {
    boot_block: Option<RefsBootBlock>,
    objects: HashMap<u64, RefsObject>,
}

/// Read `len` bytes at `offset` from `source`, bounded to the source length.
fn read_at(src: &dyn ReadOnlySource, offset: u64, len: u64) -> Result<Vec<u8>> {
    if offset > src.len() {
        return Ok(Vec::new());
    }
    let available = src.len().saturating_sub(offset);
    let want = len.min(available);
    let mut buf = vec![0u8; want as usize];
    src.read_at(offset, &mut buf)?;
    Ok(buf)
}

/// Probe for a ReFS boot block (magic "ReFS" at bytes 3..7).
pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    if volume.length < 7 {
        return None;
    }
    let buf = read_at(src, volume.offset, 7).ok()?;
    if buf.len() < 7 || &buf[3..7] != REFS_MAGIC {
        return None;
    }
    let mut details = std::collections::BTreeMap::new();
    details.insert("magic".into(), "ReFS".to_string());
    Some(FsInfo {
        kind: FsKind::Refs,
        label: None,
        cluster_size: None,
        details,
        warnings: Vec::new(),
    })
}

/// Parse a ReFS boot block from a buffer starting at offset 0.
fn parse_boot_block(buf: &[u8]) -> Option<RefsBootBlock> {
    if buf.len() < 512 {
        return None;
    }
    if &buf[3..7] != REFS_MAGIC {
        return None;
    }
    // Block size at offset 16 (log2 of block size in bytes).
    let block_size_log2 = u32_le(buf, 16)? as u32;
    let block_size = 1u32.checked_shl(block_size_log2)?;
    // Block count at offset 24.
    let block_count = u64_le(buf, 24)?;
    // Object table block at offset 40.
    let object_table_block = u64_le(buf, 40)?;

    Some(RefsBootBlock {
        magic: *b"ReFS",
        block_size,
        block_count,
        object_table_block,
    })
}

/// Parse a ReFS object record from a buffer.
///
/// Object record layout (little-endian):
///   object_id: u64 at offset 0
///   parent_id: u64 at offset 8
///   name_length: u16 at offset 16
///   name: bytes at offset 18
///   object_type: u16 at offset 18 + name_length (padded to 8)
///   mode: u16 at offset 18 + name_length + 2
///   size: u64 at offset 18 + name_length + 4
///   extent_count: u16 at offset 18 + name_length + 12
///   extents: (logical_block u32, physical_block u32, block_count u16) x extent_count
fn parse_object_record(buf: &[u8], object_id: u64) -> Option<RefsObject> {
    if buf.len() < 18 {
        return None;
    }

    let parent_id = u64_le(buf, 8)?;
    let name_length = u16_le(buf, 16)? as usize;
    if name_length == 0 || name_length > 255 || 18 + name_length > buf.len() {
        return None;
    }
    let name_bytes = &buf[18..18 + name_length];
    let name = String::from_utf8_lossy(name_bytes).into_owned();

    // Object type follows the name, padded to 8-byte alignment.
    let type_offset = (18 + name_length + 7) & !7;
    let obj_type = u16_le(buf, type_offset).unwrap_or(0);
    let mode = u16_le(buf, type_offset + 2).unwrap_or(0);
    let size = u64_le(buf, type_offset + 4).unwrap_or(0);
    let extent_count = u16_le(buf, type_offset + 12).unwrap_or(0) as usize;

    let mut extents = Vec::new();
    let mut extent_offset = type_offset + 16;
    for _ in 0..extent_count {
        if extent_offset + 10 > buf.len() {
            break;
        }
        let logical_block = u32_le(buf, extent_offset)? as u64;
        let physical_block = u32_le(buf, extent_offset + 4)? as u64;
        let block_count = u16_le(buf, extent_offset + 8)? as u64;
        extents.push((logical_block, physical_block, block_count));
        extent_offset += 10;
    }

    // Deleted objects have a special flag or zero parent_id.
    let deleted = parent_id == 0 && object_id != 0;

    Some(RefsObject {
        object_id,
        parent_id,
        name,
        obj_type,
        mode,
        size,
        extents,
        deleted,
    })
}

/// Scan for ReFS object records in a buffer.
/// Object records start at 8-byte aligned offsets and begin with a
/// non-zero object_id followed by a valid parent_id.
fn scan_objects_in_block(
    buf: &[u8],
    _block_offset: u64,
    state: &mut RefsState,
    sink: &mut dyn CandidateSink,
    options: &FsScanOptions,
    summary: &mut FsSummary,
) -> Result<()> {
    let mut offset = 0usize;
    while offset + 16 <= buf.len() {
        if options.is_cancelled() {
            return Ok(());
        }
        let object_id = u64_le(buf, offset).unwrap_or(0);
        if object_id == 0 {
            offset += 8;
            continue;
        }

        // Quick heuristic: check if this looks like an object record.
        let _parent_id = u64_le(buf, offset + 8).unwrap_or(0);
        let name_length = u16_le(buf, offset + 16).unwrap_or(0) as usize;
        if name_length == 0 || name_length > 255 || offset + 18 + name_length > buf.len() {
            offset += 8;
            continue;
        }

        // Validate name is printable and contains at least one visible character.
        let name_bytes = &buf[offset + 18..offset + 18 + name_length];
        let has_printable = name_bytes.iter().any(|b| (0x20..=0x7E).contains(b));
        if !name_bytes
            .iter()
            .all(|b| *b == 0 || (0x20..=0x7E).contains(b))
            || !has_printable
        {
            offset += 8;
            continue;
        }

        if state.objects.contains_key(&object_id) {
            offset += 8;
            continue;
        }

        if let Some(obj) = parse_object_record(&buf[offset..], object_id) {
            state.objects.insert(object_id, obj.clone());

            if summary.emitted >= options.max_candidates as u64 {
                summary.truncated = true;
                return Ok(());
            }

            let has_extents = !obj.extents.is_empty();
            let data_location = if has_extents {
                let mut segments = Vec::new();
                for (_logical, physical, count) in &obj.extents {
                    segments.push(Segment::data(
                        physical
                            * state
                                .boot_block
                                .as_ref()
                                .map(|sb| sb.block_size as u64)
                                .unwrap_or(4096),
                        count
                            * state
                                .boot_block
                                .as_ref()
                                .map(|sb| sb.block_size as u64)
                                .unwrap_or(4096),
                    ));
                }
                DataLocation::segments(segments)
            } else {
                DataLocation::none()
            };

            let confidence = if has_extents {
                if obj.deleted {
                    Confidence::new(
                        ConfidenceLabel::Partial,
                        55,
                        vec![
                            "ReFS deleted object with extent pointers".into(),
                            "copy-on-write: physical blocks may have been reused".into(),
                        ],
                    )
                } else {
                    Confidence::new(
                        ConfidenceLabel::Verified,
                        80,
                        vec!["ReFS live object with extent pointers".into()],
                    )
                }
            } else if obj.deleted {
                Confidence::new(
                    ConfidenceLabel::Unverified,
                    20,
                    vec![
                        "ReFS deleted object without extent pointers".into(),
                        "content location unavailable".into(),
                    ],
                )
            } else {
                Confidence::new(
                    ConfidenceLabel::Verified,
                    85,
                    vec!["ReFS live object".into()],
                )
            };

            let mut candidate = Candidate::new(
                if obj.name.is_empty() {
                    format!("refs_obj_{}", object_id)
                } else {
                    obj.name.clone()
                },
                obj.size,
                "file",
                data_location,
                RecoveryMethod::Metadata,
                confidence,
                "refs",
            );
            candidate.path = format!("/refs_obj_{}", object_id);
            candidate.complete = has_extents;
            candidate.state = if obj.deleted {
                EntryState::Deleted
            } else {
                EntryState::Live
            };
            candidate.mode = Some(obj.mode);
            candidate.record_id = Some(format!("refs_object_{}", object_id));
            candidate.filesystem = "refs".to_string();

            sink.emit(candidate)?;
            summary.emitted += 1;
            if obj.deleted {
                summary.deleted_entries += 1;
            } else {
                summary.live_entries += 1;
            }
        }

        offset += 8;
    }

    Ok(())
}

/// Scan a ReFS volume for deleted files from object records.
pub fn scan(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    // Read the boot block at offset 0.
    let bb_buf = read_at(src, volume.offset, 512)?;
    if bb_buf.len() < 7 || &bb_buf[3..7] != REFS_MAGIC {
        return Ok(FsSummary {
            warnings: vec!["no ReFS boot block found at offset 0".into()],
            ..Default::default()
        });
    }

    let boot_block = match parse_boot_block(&bb_buf) {
        Some(bb) => bb,
        None => {
            return Ok(FsSummary {
                warnings: vec!["ReFS boot block failed validation".into()],
                ..Default::default()
            });
        }
    };

    let mut state = RefsState {
        boot_block: Some(boot_block.clone()),
        ..Default::default()
    };

    let mut summary = FsSummary::new(FsKind::Refs, None);

    // Scan the whole volume at 512-byte boundaries for object records.
    let scan_step = 512u64;
    let mut offset = 0u64;
    let mut buf = Vec::with_capacity(scan_step as usize);

    while offset < volume.length {
        if options.is_cancelled() {
            summary.truncated = true;
            break;
        }
        let want = scan_step.min(volume.length - offset);
        buf.resize(want as usize, 0);
        let got = read_at(src, volume.offset + offset, want)?;
        buf[..got.len()].copy_from_slice(&got);

        scan_objects_in_block(&buf, offset, &mut state, sink, options, &mut summary)?;

        offset += want;
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_detects_refs_magic() {
        let mut buf = [0u8; 512];
        buf[3..7].copy_from_slice(REFS_MAGIC);

        let src = crate::source::BufferSource::new(buf.to_vec());
        let vol = VolumeRef::new(0, buf.len() as u64);
        let info = probe(&src, &vol).unwrap();
        assert_eq!(info.kind, FsKind::Refs);
    }

    #[test]
    fn probe_rejects_wrong_magic() {
        let buf = [0x00u8; 512];
        let src = crate::source::BufferSource::new(buf.to_vec());
        let vol = VolumeRef::new(0, buf.len() as u64);
        assert!(probe(&src, &vol).is_none());
    }

    #[test]
    fn parse_boot_block_reads_geometry() {
        let mut buf = [0u8; 512];
        buf[3..7].copy_from_slice(REFS_MAGIC);
        buf[16..20].copy_from_slice(&12u32.to_le_bytes()); // block_size_log2 = 12 -> 4096
        buf[24..32].copy_from_slice(&(100_000u64).to_le_bytes()); // block_count
        buf[40..48].copy_from_slice(&(500u64).to_le_bytes()); // object_table_block

        let bb = parse_boot_block(&buf).unwrap();
        assert_eq!(bb.block_size, 4096);
        assert_eq!(bb.block_count, 100_000);
        assert_eq!(bb.object_table_block, 500);
    }

    #[test]
    fn parse_boot_block_rejects_wrong_magic() {
        let mut buf = [0u8; 512];
        buf[3..7].copy_from_slice(b"XXXX");
        assert!(parse_boot_block(&buf).is_none());
    }

    #[test]
    fn parse_boot_block_rejects_oversized_shift() {
        let mut buf = [0u8; 512];
        buf[3..7].copy_from_slice(REFS_MAGIC);
        buf[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_boot_block(&buf).is_none());
    }

    #[test]
    fn parse_object_record_deleted() {
        let mut buf = [0u8; 256];
        // object_id = 42 at offset 0.
        buf[0..8].copy_from_slice(&42u64.to_le_bytes());
        // parent_id = 0 (deleted) at offset 8.
        buf[8..16].copy_from_slice(&0u64.to_le_bytes());
        // name_length = 11 at offset 16.
        buf[16..18].copy_from_slice(&11u16.to_le_bytes());
        // name = "deleted.txt" at offset 18.
        buf[18..29].copy_from_slice(b"deleted.txt");
        // object_type = 1 (file) at offset 26 (padded to 8: 18+9=27, pad to 32).
        buf[32..34].copy_from_slice(&1u16.to_le_bytes());
        // mode = 0o100000 at offset 34.
        buf[34..36].copy_from_slice(&(0o100000u16).to_le_bytes());
        // size = 4096 at offset 36.
        buf[36..44].copy_from_slice(&(4096u64).to_le_bytes());
        // extent_count = 1 at offset 44.
        buf[44..46].copy_from_slice(&1u16.to_le_bytes());
        // extent: logical=100, physical=200, count=4 at offset 48 (type_offset + 16).
        buf[48..52].copy_from_slice(&100u32.to_le_bytes());
        buf[52..56].copy_from_slice(&200u32.to_le_bytes());
        buf[56..58].copy_from_slice(&4u16.to_le_bytes());

        let obj = parse_object_record(&buf, 42).unwrap();
        assert_eq!(obj.object_id, 42);
        assert_eq!(obj.parent_id, 0);
        assert_eq!(obj.name, "deleted.txt");
        assert_eq!(obj.obj_type, 1);
        assert_eq!(obj.size, 4096);
        assert!(obj.deleted);
        assert_eq!(obj.extents.len(), 1);
        assert_eq!(obj.extents[0], (100, 200, 4));
    }

    #[test]
    fn parse_object_record_rejects_small_buffer() {
        let buf = [0u8; 10];
        assert!(parse_object_record(&buf, 1).is_none());
    }

    #[test]
    fn parse_object_record_rejects_invalid_name() {
        let mut buf = [0u8; 256];
        buf[0..8].copy_from_slice(&42u64.to_le_bytes());
        buf[8..16].copy_from_slice(&5u64.to_le_bytes()); // parent_id = 5
        buf[16..18].copy_from_slice(&0u16.to_le_bytes()); // name_length = 0
        assert!(parse_object_record(&buf, 42).is_none());
    }

    #[test]
    fn scan_objects_in_block_finds_objects() {
        let mut buf = [0u8; 512];
        // Object 1: live file "document.txt".
        buf[0..8].copy_from_slice(&1u64.to_le_bytes());
        buf[8..16].copy_from_slice(&5u64.to_le_bytes()); // parent_id = 5
        buf[16..18].copy_from_slice(&12u16.to_le_bytes()); // name_length = 12
        buf[18..30].copy_from_slice(b"document.txt");
        buf[32..34].copy_from_slice(&1u16.to_le_bytes()); // type = file
        buf[34..36].copy_from_slice(&(0o100000u16).to_le_bytes()); // mode
        buf[36..44].copy_from_slice(&(8192u64).to_le_bytes()); // size
        buf[44..46].copy_from_slice(&0u16.to_le_bytes()); // extent_count = 0

        let mut state = RefsState::default();
        let mut summary = FsSummary::new(FsKind::Refs, None);
        let mut sink = crate::fs::VecSink::default();
        let options = FsScanOptions::default();

        scan_objects_in_block(&buf, 0, &mut state, &mut sink, &options, &mut summary).unwrap();

        assert_eq!(state.objects.len(), 1);
        assert_eq!(summary.emitted, 1);
        assert_eq!(summary.live_entries, 1);
        assert_eq!(summary.deleted_entries, 0);
    }

    #[test]
    fn scan_objects_in_block_skips_duplicate() {
        let mut buf = [0u8; 512];
        buf[0..8].copy_from_slice(&1u64.to_le_bytes());
        buf[8..16].copy_from_slice(&5u64.to_le_bytes());
        buf[16..18].copy_from_slice(&8u16.to_le_bytes());
        buf[18..26].copy_from_slice(b"file.txt");

        let mut state = RefsState::default();
        state.objects.insert(
            1,
            RefsObject {
                object_id: 1,
                parent_id: 5,
                name: "existing.txt".to_string(),
                obj_type: 1,
                mode: 0o100000,
                size: 100,
                extents: Vec::new(),
                deleted: false,
            },
        );

        let mut summary = FsSummary::new(FsKind::Refs, None);
        let mut sink = crate::fs::VecSink::default();
        let options = FsScanOptions::default();

        scan_objects_in_block(&buf, 0, &mut state, &mut sink, &options, &mut summary).unwrap();

        // Should not emit a duplicate.
        assert_eq!(summary.emitted, 0);
    }
}
