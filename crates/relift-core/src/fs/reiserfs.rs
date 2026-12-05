//! ReiserFS (Reiser3/Reiser4) metadata recovery.
//
//! ReiserFS is a B+ tree based filesystem where all metadata (inodes,
//! directories, small file contents) is stored as "items" in a single
//! B+ tree. Items are never overwritten in place, so deleted items
//! persist as "dead" items until the space is reused.
//!
//! Key structures:
//!   - Superblock at 64 KiB (or 8 KiB) with "ReIsErFs"/"ReIsEr2Fs"/"ReIsEr3Fs" magic
//!   - B+ tree nodes containing items
//!   - stat_data items: file metadata (mode, size, link count, block pointers)
//!   - direct items: directory entries (name -> objectid)
//!   - direct-items: small file data stored inline
//!
//! Strategy:
//!   1. Parse the superblock for geometry (block size, block count).
//!   2. Scan B+ tree node blocks for item headers.
//!   3. Parse stat_data items for deleted inodes (link count == 0).
//!   4. Map block pointers for content recovery.
//!
//! Not yet implemented: directory entry parsing (names), tail packing
//! for small file contents, bitmap scanning for dead blocks.

use std::collections::HashMap;

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::{Error, Result};
use crate::fs::{
    read_at_volume, CandidateSink, FsInfo, FsKind, FsScanOptions, FsSummary, VolumeRef,
};
use crate::source::ReadOnlySource;
use crate::util::{u16_le, u32_le, u64_le};

// ReiserFS superblock magic values.
const REISERFS_MAGIC_V1: &[u8] = b"ReIsErFs"; // ReiserFS v1/v2
const REISERFS_MAGIC_V3: &[u8] = b"ReIsEr2Fs"; // ReiserFS v3
const REISERFS_MAGIC_V4: &[u8] = b"ReIsEr3Fs"; // ReiserFS v4

// Item key types (big-endian).
const TYPE_STAT_DATA: u16 = 1;
const TYPE_DIRECT: u16 = 2;
const TYPE_DIRECTITEM: u16 = 3;
const TYPE_INDIRECTITEM: u16 = 4;

// ReiserFS superblock key fields (little-endian).
#[derive(Debug, Clone, Default)]
struct ReiserfsSuperblock {
    magic: [u8; 8],
    block_size: u32,
    block_count: u64,
    free_blocks: u64,
    root_key: u64,
}

/// One recovered ReiserFS stat_data item (inode equivalent).
#[derive(Debug, Clone)]
struct ReiserfsStatData {
    object_id: u64,
    mode: u16,
    link_count: u32,
    size: u64,
    blocks: u64,
    /// Block pointers: (block_number, block_count).
    block_pointers: Vec<(u64, u64)>,
    deleted: bool,
}

/// Parsed pool state: superblock and recovered stat data.
#[derive(Debug, Default, Clone)]
struct ReiserfsState {
    superblock: Option<ReiserfsSuperblock>,
    stat_data: HashMap<u64, ReiserfsStatData>,
}

/// Read `len` bytes at `offset` from `source`, bounded to the source length.
fn read_at(src: &dyn ReadOnlySource, volume: &VolumeRef, offset: u64, len: u64) -> Result<Vec<u8>> {
    read_at_volume(src, volume, offset, len)
}

/// Probe for a ReiserFS superblock (magic at offset 0 of block).
pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    for off in [8 * 1024u64, 64 * 1024u64] {
        if off + 8 > volume.length {
            continue;
        }
        let buf = read_at(src, volume, volume.offset + off, 9).ok()?;
        if buf.len() < 8 {
            continue;
        }
        let magic = &buf[0..8];
        if magic == REISERFS_MAGIC_V1
            || magic == &REISERFS_MAGIC_V3[..8]
            || magic == &REISERFS_MAGIC_V4[..8]
        {
            let mut details = std::collections::BTreeMap::new();
            details.insert("magic".into(), String::from_utf8_lossy(&buf).into_owned());
            return Some(FsInfo {
                kind: FsKind::ReiserFs,
                label: None,
                cluster_size: None,
                details,
                warnings: Vec::new(),
            });
        }
    }
    None
}

/// Parse a ReiserFS superblock from a buffer starting at the magic.
fn parse_superblock(buf: &[u8]) -> Option<ReiserfsSuperblock> {
    if buf.len() < 64 {
        return None;
    }
    let magic = &buf[0..8];
    if magic != REISERFS_MAGIC_V1
        && magic != &REISERFS_MAGIC_V3[..8]
        && magic != &REISERFS_MAGIC_V4[..8]
    {
        return None;
    }
    // Block size at offset 16 (log2 of block size in bytes).
    let block_size_log2 = u32_le(buf, 16)? as u32;
    let block_size = 1u32 << block_size_log2;
    // Block count at offset 24.
    let block_count = u64_le(buf, 24)?;
    // Free blocks at offset 32.
    let free_blocks = u64_le(buf, 32)?;
    // Root key at offset 40.
    let root_key = u64_le(buf, 40)?;

    Some(ReiserfsSuperblock {
        magic: buf[0..8].try_into().unwrap(),
        block_size,
        block_count,
        free_blocks,
        root_key,
    })
}

/// Parse a ReiserFS stat_data item from a buffer.
///
/// stat_data layout (little-endian):
///   sd_mode: u16 at offset 0
///   sd_links: u32 at offset 2
///   sd_size: u64 at offset 6
///   sd_blocks: u64 at offset 14
///   block pointers start at offset 22 (each: block u32, count u32)
fn parse_stat_data(buf: &[u8], object_id: u64) -> Option<ReiserfsStatData> {
    if buf.len() < 22 {
        return None;
    }

    let mode = u16_le(buf, 0)?;
    let links = u32_le(buf, 2)?;
    let size = u64_le(buf, 6)?;
    let blocks = u64_le(buf, 14)?;

    // Parse block pointers: pairs of (block u32, count u32) starting at offset 22.
    let mut block_pointers = Vec::new();
    let mut offset = 22;
    while offset + 8 <= buf.len() {
        let block = u32_le(buf, offset)? as u64;
        let count = u32_le(buf, offset + 4)? as u64;
        if block == 0 && count == 0 {
            break;
        }
        block_pointers.push((block, count));
        offset += 8;
    }

    let deleted = links == 0;

    Some(ReiserfsStatData {
        object_id,
        mode,
        link_count: links,
        size,
        blocks,
        block_pointers,
        deleted,
    })
}

/// Scan for stat_data items in a B+ tree node block.
///
/// ReiserFS item header (big-endian):
///   ih_key: 8 bytes (object_id u32, key_type u16, etc.)
///   ih_item_location: u16 (offset of item body from end of block)
///   ih_item_length: u16
fn scan_stat_data_in_block(
    buf: &[u8],
    _block_offset: u64,
    state: &mut ReiserfsState,
    sink: &mut dyn CandidateSink,
    options: &FsScanOptions,
    summary: &mut FsSummary,
    block_size: u32,
) -> Result<()> {
    // ReiserFS B+ tree node header is at the end of the block.
    // Items grow downward from the top of the block.
    // We scan for item headers by looking for stat_data key type.
    if buf.len() < 64 {
        return Ok(());
    }

    // Item headers are stored at the end of the block, growing downward.
    // Each header is 16 bytes: key (8) + location (2) + length (2) + version (2) + ...
    // We scan at 8-byte aligned offsets from the end of the block.
    let mut offset = buf.len().saturating_sub(16);
    while offset >= 8 {
        if options.is_cancelled() {
            return Ok(());
        }
        // Read potential item header.
        let key_type = u16_le(buf, offset + 4).ok_or_else(|| {
            Error::corrupt(format!("reiserfs item header out of bounds at {offset}"))
        })?;
        if key_type != TYPE_STAT_DATA {
            offset = offset.saturating_sub(8);
            continue;
        }

        let object_id = u32_le(buf, offset).ok_or_else(|| {
            Error::corrupt(format!("reiserfs object id out of bounds at {offset}"))
        })? as u64;
        let item_location = u16_le(buf, offset + 4).ok_or_else(|| {
            Error::corrupt(format!("reiserfs item location out of bounds at {offset}"))
        })? as usize;
        let item_length = u16_le(buf, offset + 6).ok_or_else(|| {
            Error::corrupt(format!("reiserfs item length out of bounds at {offset}"))
        })? as usize;

        if item_location == 0 || item_location + item_length > buf.len() {
            offset = offset.saturating_sub(8);
            continue;
        }

        let item_buf = &buf[item_location..item_location + item_length];
        if item_buf.len() < 22 {
            offset = offset.saturating_sub(8);
            continue;
        }

        if state.stat_data.contains_key(&object_id) {
            offset = offset.saturating_sub(8);
            continue;
        }

        if let Some(stat) = parse_stat_data(item_buf, object_id) {
            state.stat_data.insert(object_id, stat.clone());

            if summary.emitted >= options.max_candidates as u64 {
                summary.truncated = true;
                return Ok(());
            }

            let has_extents = !stat.block_pointers.is_empty();
            let data_location = if has_extents {
                let mut segments = Vec::new();
                for (block, count) in &stat.block_pointers {
                    segments.push(Segment::data(
                        block * block_size as u64,
                        count * block_size as u64,
                    ));
                }
                DataLocation::segments(segments)
            } else {
                DataLocation::none()
            };

            let confidence = if has_extents {
                if stat.deleted {
                    Confidence::new(
                        ConfidenceLabel::Partial,
                        55,
                        vec![
                            "ReiserFS deleted stat_data (link count == 0)".into(),
                            "block pointers preserved in old tree node".into(),
                            "copy-on-write: physical blocks may have been reused".into(),
                        ],
                    )
                } else {
                    Confidence::new(
                        ConfidenceLabel::Verified,
                        80,
                        vec!["ReiserFS live stat_data".into()],
                    )
                }
            } else if stat.deleted {
                Confidence::new(
                    ConfidenceLabel::Unverified,
                    20,
                    vec![
                        "ReiserFS deleted stat_data without block pointers".into(),
                        "content location unavailable".into(),
                    ],
                )
            } else {
                Confidence::new(
                    ConfidenceLabel::Verified,
                    85,
                    vec!["ReiserFS live stat_data".into()],
                )
            };

            let mut candidate = Candidate::new(
                format!("reiserfs_inode_{}", object_id),
                stat.size,
                "file",
                data_location,
                RecoveryMethod::Metadata,
                confidence,
                "reiserfs",
            );
            candidate.path = format!("/reiserfs_inode_{}", object_id);
            candidate.complete = has_extents;
            candidate.state = if stat.deleted {
                EntryState::Deleted
            } else {
                EntryState::Live
            };
            candidate.mode = Some(stat.mode);
            candidate.record_id = Some(format!("reiserfs_stat_{}", object_id));
            candidate.filesystem = "reiserfs".to_string();

            sink.emit(candidate)?;
            summary.emitted += 1;
            if stat.deleted {
                summary.deleted_entries += 1;
            } else {
                summary.live_entries += 1;
            }
        }

        offset = offset.saturating_sub(8);
    }

    Ok(())
}

/// Scan a ReiserFS volume for deleted files from stat_data items.
pub fn scan(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    // Scan for superblock at 64 KiB (and 8 KiB).
    let mut superblock = None;
    for off in [8 * 1024u64, 64 * 1024u64] {
        if off + 64 > volume.length {
            continue;
        }
        let buf = read_at(src, volume, volume.offset + off, 64)?;
        if buf.len() < 8 {
            continue;
        }
        if buf.starts_with(REISERFS_MAGIC_V1)
            || buf.starts_with(REISERFS_MAGIC_V3)
            || buf.starts_with(REISERFS_MAGIC_V4)
        {
            if let Some(sb) = parse_superblock(&buf) {
                superblock = Some(sb);
                break;
            }
        }
    }

    let superblock = match superblock {
        Some(sb) => sb,
        None => {
            return Ok(FsSummary {
                warnings: vec!["no ReiserFS superblock found".into()],
                ..Default::default()
            });
        }
    };

    let mut state = ReiserfsState {
        superblock: Some(superblock.clone()),
        ..Default::default()
    };

    let mut summary = FsSummary::new(FsKind::ReiserFs, None);
    let block_size = superblock.block_size;

    // Scan the whole volume at block boundaries for B+ tree nodes
    // containing stat_data items.
    let scan_step = block_size as u64;
    let mut offset = 0u64;
    let mut buf = Vec::with_capacity(scan_step as usize);

    while offset < volume.length {
        if options.is_cancelled() {
            summary.truncated = true;
            break;
        }
        let want = scan_step.min(volume.length - offset);
        buf.resize(want as usize, 0);
        let got = read_at(src, volume, volume.offset + offset, want)?;
        buf[..got.len()].copy_from_slice(&got);

        scan_stat_data_in_block(
            &buf,
            offset,
            &mut state,
            sink,
            options,
            &mut summary,
            block_size,
        )?;

        offset += want;
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_detects_reiserfs_v1() {
        let mut buf = [0u8; 65536 + 64 * 1024];
        buf[64 * 1024..64 * 1024 + 8].copy_from_slice(&REISERFS_MAGIC_V1[..8]);

        let src = crate::source::BufferSource::new(buf.to_vec());
        let vol = VolumeRef::new(0, buf.len() as u64);
        let info = probe(&src, &vol).unwrap();
        assert_eq!(info.kind, FsKind::ReiserFs);
    }

    #[test]
    fn probe_detects_reiserfs_v3() {
        let mut buf = [0u8; 65536 + 64 * 1024];
        buf[64 * 1024..64 * 1024 + 9].copy_from_slice(REISERFS_MAGIC_V3);

        let src = crate::source::BufferSource::new(buf.to_vec());
        let vol = VolumeRef::new(0, buf.len() as u64);
        let info = probe(&src, &vol).unwrap();
        assert_eq!(info.kind, FsKind::ReiserFs);
    }

    #[test]
    fn probe_rejects_wrong_magic() {
        let buf = [0x00u8; 65536];
        let src = crate::source::BufferSource::new(buf.to_vec());
        let vol = VolumeRef::new(0, buf.len() as u64);
        assert!(probe(&src, &vol).is_none());
    }

    #[test]
    fn parse_superblock_reads_geometry() {
        let mut buf = [0u8; 64];
        buf[0..8].copy_from_slice(&REISERFS_MAGIC_V3[..8]);
        buf[16..20].copy_from_slice(&12u32.to_le_bytes()); // block_size_log2 = 12 -> 4096
        buf[24..32].copy_from_slice(&(100_000u64).to_le_bytes()); // block_count
        buf[32..40].copy_from_slice(&(50_000u64).to_le_bytes()); // free_blocks
        buf[40..48].copy_from_slice(&(1u64).to_le_bytes()); // root_key

        let sb = parse_superblock(&buf).unwrap();
        assert_eq!(sb.block_size, 4096);
        assert_eq!(sb.block_count, 100_000);
        assert_eq!(sb.free_blocks, 50_000);
        assert_eq!(sb.root_key, 1);
    }

    #[test]
    fn parse_superblock_rejects_wrong_magic() {
        let mut buf = [0u8; 64];
        buf[0..8].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0]);
        assert!(parse_superblock(&buf).is_none());
    }

    #[test]
    fn parse_stat_data_deleted() {
        let mut buf = [0u8; 256];
        // mode = regular file at offset 0.
        buf[0..2].copy_from_slice(&(0o100000u16).to_le_bytes());
        // links = 0 (deleted) at offset 2.
        buf[2..6].copy_from_slice(&0u32.to_le_bytes());
        // size = 4096 at offset 6.
        buf[6..14].copy_from_slice(&(4096u64).to_le_bytes());
        // blocks = 8 at offset 14.
        buf[14..22].copy_from_slice(&(8u64).to_le_bytes());
        // block pointer at offset 22: block=200, count=4.
        buf[22..26].copy_from_slice(&(200u32).to_le_bytes());
        buf[26..30].copy_from_slice(&(4u32).to_le_bytes());

        let stat = parse_stat_data(&buf, 42).unwrap();
        assert_eq!(stat.object_id, 42);
        assert_eq!(stat.mode, 0o100000);
        assert_eq!(stat.link_count, 0);
        assert_eq!(stat.size, 4096);
        assert_eq!(stat.blocks, 8);
        assert!(stat.deleted);
        assert_eq!(stat.block_pointers.len(), 1);
        assert_eq!(stat.block_pointers[0], (200, 4));
    }

    #[test]
    fn parse_stat_data_rejects_small_buffer() {
        let buf = [0u8; 10];
        assert!(parse_stat_data(&buf, 1).is_none());
    }

    #[test]
    fn scan_stat_data_in_block_finds_stat_data() {
        // Build a B+ tree node block with a stat_data item header at the end.
        let mut buf = [0u8; 4096];
        // Item header at offset 4080: object_id=7 (4 bytes), key_type=stat_data (2 bytes at offset 4),
        // item_location = 100 (2 bytes at offset 6), item_length = 22 (2 bytes at offset 8).
        buf[4080..4084].copy_from_slice(&7u32.to_le_bytes());
        buf[4084..4086].copy_from_slice(&TYPE_STAT_DATA.to_le_bytes());
        // item_location = 100, item_length = 22.
        buf[4086..4088].copy_from_slice(&(100u16).to_le_bytes());
        buf[4088..4090].copy_from_slice(&(22u16).to_le_bytes());

        // stat_data at offset 100.
        buf[100..102].copy_from_slice(&(0o100000u16).to_le_bytes()); // mode
        buf[102..106].copy_from_slice(&0u32.to_le_bytes()); // links = 0 (deleted)
        buf[106..114].copy_from_slice(&(2048u64).to_le_bytes()); // size
        buf[114..122].copy_from_slice(&(4u64).to_le_bytes()); // blocks

        let mut state = ReiserfsState::default();
        let mut summary = FsSummary::new(FsKind::ReiserFs, None);
        let mut sink = crate::fs::VecSink::default();
        let options = FsScanOptions::default();

        scan_stat_data_in_block(&buf, 0, &mut state, &mut sink, &options, &mut summary, 4096)
            .unwrap();

        assert_eq!(state.stat_data.len(), 1);
        assert_eq!(summary.emitted, 1);
        assert_eq!(summary.deleted_entries, 1);
    }
}
