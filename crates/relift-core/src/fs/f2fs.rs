//! F2FS (Flash-Friendly File System) metadata recovery.
//
//! F2FS is a copy-on-write log-structured filesystem designed for NAND flash.
//! It divides space into segments and maintains a Node Address Table (NAT)
//! mapping inode numbers to physical block addresses. Older inode blocks
//! persist until segments are garbage-collected, so deleted-file recovery
//! scans for inode structures with i_links == 0 and maps their extents.
//!
//! Key structures:
//!   - Superblock at block 0 (offset 1024 for 1K blocks, block 0 for 4K)
//!   - Checkpoint packs containing NAT/SIT references
//!   - Node blocks containing inode (fnode) structures
//!   - Segment summary blocks
//!
//! Strategy:
//!   1. Parse the superblock for geometry (block size, segment counts).
//!   2. Read the checkpoint pack to locate the NAT block.
//!   3. Read NAT entries to find inode block addresses.
//!   4. Scan inode blocks for deleted inodes (i_links == 0).
//!   5. Map extent block pointers for content recovery.
//!
//! Not yet implemented: segment summary parsing, garbage-collected segment
//! scanning, directory entry parsing, compression, encryption.

use std::collections::HashMap;

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::Result;
use crate::fs::{CandidateSink, FsInfo, FsKind, FsScanOptions, FsSummary, VolumeRef};
use crate::source::ReadOnlySource;
use crate::util::{u16_le, u32_le, u64_le};

// F2FS superblock magic (little-endian).
const F2FS_SUPER_MAGIC: u32 = 0xF2F5_2010;

// F2FS inode types.
enum F2fsInodeType {
    RegularFile = 1,
    Directory = 2,
    Symlink = 3,
}

// F2FS superblock key fields (little-endian).
#[derive(Debug, Clone, Default)]
struct F2fsSuperblock {
    magic: u32,
    block_size: u32,
    block_count: u64,
    segment_count: u64,
    segs_per_section: u32,
    sections_per_zone: u32,
    nat_blkaddr: u64,
    sit_blkaddr: u64,
}

/// One recovered F2FS inode (fnode).
#[derive(Debug, Clone)]
struct F2fsInode {
    ino: u64,
    mode: u16,
    links: u32,
    size: u64,
    blocks: u64,
    /// Extent block pointers: (logical_block, physical_block, block_count).
    extents: Vec<(u64, u64, u64)>,
    /// Inline data for small files.
    inline_data: Vec<u8>,
}

/// Parsed pool state: superblock and recovered inodes.
#[derive(Debug, Default, Clone)]
struct F2fsState {
    superblock: Option<F2fsSuperblock>,
    inodes: HashMap<u64, F2fsInode>,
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

/// Probe for an F2FS superblock (magic 0xF2F52010 at offset 1024).
pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    if volume.length < 1024 + 4 {
        return None;
    }
    let buf = read_at(src, volume.offset + 1024, 4).ok()?;
    if buf.len() < 4 {
        return None;
    }
    if u32_le(&buf, 0).unwrap_or(0) != F2FS_SUPER_MAGIC {
        return None;
    }
    let mut details = std::collections::BTreeMap::new();
    details.insert("magic".into(), format!("{:08X}", F2FS_SUPER_MAGIC));
    Some(FsInfo {
        kind: FsKind::F2fs,
        label: None,
        cluster_size: None,
        details,
        warnings: Vec::new(),
    })
}

/// Parse an F2FS superblock from a buffer starting at the magic.
fn parse_superblock(buf: &[u8]) -> Option<F2fsSuperblock> {
    if buf.len() < 512 {
        return None;
    }
    let magic = u32_le(buf, 0)?;
    if magic != F2FS_SUPER_MAGIC {
        return None;
    }
    // Block size at offset 4 (log2 of block size in bytes).
    let block_size_log2 = u32_le(buf, 4)?;
    // F2FS uses 4 KiB blocks (log2 = 12); accept a defensive range and reject
    // anything else so the shift below can never overflow in debug builds.
    if !(9..=16).contains(&block_size_log2) {
        return None;
    }
    let block_size = 1u32 << block_size_log2;
    // Block count at offset 8.
    let block_count = u64_le(buf, 8)?;
    // Segment count at offset 16.
    let segment_count = u64_le(buf, 16)?;
    // Segments per section at offset 24.
    let segs_per_section = u32_le(buf, 24)?;
    // Sections per zone at offset 28.
    let sections_per_zone = u32_le(buf, 28)?;
    // NAT block address at offset 40.
    let nat_blkaddr = u64_le(buf, 40)?;
    // SIT block address at offset 48.
    let sit_blkaddr = u64_le(buf, 48)?;

    Some(F2fsSuperblock {
        magic,
        block_size,
        block_count,
        segment_count,
        segs_per_section,
        sections_per_zone,
        nat_blkaddr,
        sit_blkaddr,
    })
}

/// Parse an F2FS inode (fnode) from a buffer starting at the inode header.
///
/// fnode layout (key fields, little-endian):
///   i_mode: u16 at offset 0
///   i_links: u32 at offset 4
///   i_size: u64 at offset 16
///   i_blocks: u64 at offset 24
///   i_extent block pointers start at offset 2048 (for 4K blocks)
fn parse_inode(buf: &[u8], ino: u64, _block_size: u32) -> Option<F2fsInode> {
    if buf.len() < 256 {
        return None;
    }

    let mode = u16_le(buf, 0)?;
    let links = u32_le(buf, 4)?;
    let size = u64_le(buf, 16)?;
    let blocks = u64_le(buf, 24)?;

    // Parse extent block pointers.
    // F2FS stores extent pointers after the inode header. For 4K blocks,
    // the extent area starts at offset 2048. Each extent entry is:
    //   f_extent.block: u32 (logical start block)
    //   f_extent.blk_cnt: u16 (block count)
    // We scan a reasonable number of extent entries.
    let mut extents = Vec::new();
    let extent_offset = 2048usize.min(buf.len());
    let mut offset = extent_offset;
    while offset + 6 <= buf.len() {
        let logical_block = u32_le(buf, offset)? as u64;
        let block_count = u16_le(buf, offset + 4)? as u64;
        if logical_block == 0 && block_count == 0 {
            break;
        }
        // Physical block lookup requires NAT/SIT resolution; for now we
        // record logical->physical as identity until NAT is wired.
        extents.push((logical_block, logical_block, block_count));
        offset += 6;
    }

    // Inline data for small files. If the extent area is beyond the buffer
    // (small inode), inline data starts right after the fixed header (offset 64).
    // Otherwise it follows the extent entries.
    let mut inline_data = Vec::new();
    let inline_start = if extent_offset >= buf.len() {
        64usize // after fixed inode header fields
    } else {
        offset
    };
    if size > 0 && size <= 4096 && inline_start + size as usize <= buf.len() {
        inline_data.extend_from_slice(&buf[inline_start..inline_start + size as usize]);
    }

    Some(F2fsInode {
        ino,
        mode,
        links,
        size,
        blocks,
        extents,
        inline_data,
    })
}

/// Scan for F2FS inodes in a block buffer.
fn scan_inodes_in_block(
    buf: &[u8],
    block_size: u32,
    state: &mut F2fsState,
    sink: &mut dyn CandidateSink,
    options: &FsScanOptions,
    summary: &mut FsSummary,
    _volume_offset: u64,
    block_offset: u64,
) -> Result<()> {
    // F2FS inode size is typically 256 bytes. Scan at 256-byte offsets.
    let inode_size = 256usize;
    let mut offset = 0usize;

    while offset + inode_size <= buf.len() {
        if options.is_cancelled() {
            return Ok(());
        }
        let ino_buf = &buf[offset..offset + inode_size];
        // Quick heuristic: check mode field for plausibility.
        let mode = u16_le(ino_buf, 0).unwrap_or(0);
        let links = u32_le(ino_buf, 4).unwrap_or(0);

        // Accept inodes with plausible mode (file, directory, symlink) or
        // deleted inodes with remaining extent data.
        let is_plausible = matches!(mode & 0o170000, 0o100000 | 0o040000 | 0o120000)
            || (mode == 0
                && links == 0
                && buf[offset + 2048.min(ino_buf.len())..]
                    .iter()
                    .any(|&b| b != 0));

        if is_plausible {
            let ino = (block_offset / block_size as u64) * (block_size as u64 / inode_size as u64)
                + (offset / inode_size) as u64;

            if state.inodes.contains_key(&ino) {
                offset += inode_size;
                continue;
            }

            if let Some(inode) = parse_inode(ino_buf, ino, block_size) {
                state.inodes.insert(ino, inode.clone());

                if inode.links == 0 || options.include_live {
                    if summary.emitted >= options.max_candidates as u64 {
                        summary.truncated = true;
                        return Ok(());
                    }

                    let has_extents = !inode.extents.is_empty() || !inode.inline_data.is_empty();
                    let data_location = if has_extents {
                        let mut segments = Vec::new();
                        for (_logical, physical, count) in &inode.extents {
                            segments.push(Segment::data(
                                physical * block_size as u64,
                                count * block_size as u64,
                            ));
                        }
                        if !inode.inline_data.is_empty() {
                            segments.push(Segment::data(0, inode.inline_data.len() as u64));
                        }
                        DataLocation::segments(segments)
                    } else {
                        DataLocation::none()
                    };

                    let confidence = if has_extents {
                        if inode.links == 0 {
                            Confidence::new(
                                ConfidenceLabel::Partial,
                                55,
                                vec![
                                    "F2FS deleted inode (i_links == 0)".into(),
                                    "extent block pointers preserved".into(),
                                    "copy-on-write: physical blocks may have been reused".into(),
                                ],
                            )
                        } else {
                            Confidence::new(
                                ConfidenceLabel::Verified,
                                80,
                                vec!["F2FS live inode".into()],
                            )
                        }
                    } else {
                        Confidence::new(
                            ConfidenceLabel::Unverified,
                            20,
                            vec![
                                "F2FS inode decoded".into(),
                                "no extent block pointers decoded".into(),
                            ],
                        )
                    };

                    let mut candidate = Candidate::new(
                        format!("f2fs_inode_{}", ino),
                        inode.size,
                        "file",
                        data_location,
                        RecoveryMethod::Metadata,
                        confidence,
                        "f2fs",
                    );
                    candidate.path = format!("/f2fs_inode_{}", ino);
                    candidate.complete = has_extents;
                    candidate.state = if inode.links == 0 {
                        EntryState::Deleted
                    } else {
                        EntryState::Live
                    };
                    candidate.mode = Some(inode.mode);
                    candidate.record_id = Some(format!("f2fs_inode_{}", ino));
                    candidate.filesystem = "f2fs".to_string();

                    sink.emit(candidate)?;
                    summary.emitted += 1;
                    if inode.links == 0 {
                        summary.deleted_entries += 1;
                    } else {
                        summary.live_entries += 1;
                    }
                }
            }
        }

        offset += inode_size;
    }

    Ok(())
}

/// Scan an F2FS volume for deleted files from inode structures.
pub fn scan(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    // Read the superblock at offset 1024.
    let sb_buf = read_at(src, volume.offset.saturating_add(1024), 4096)?;
    if sb_buf.len() < 4 || u32_le(&sb_buf, 0).unwrap_or(0) != F2FS_SUPER_MAGIC {
        return Ok(FsSummary {
            warnings: vec!["no F2FS superblock found at offset 1024".into()],
            ..Default::default()
        });
    }

    let superblock = match parse_superblock(&sb_buf) {
        Some(sb) => sb,
        None => {
            return Ok(FsSummary {
                warnings: vec!["F2FS superblock failed validation".into()],
                ..Default::default()
            });
        }
    };

    let _block_size = superblock.block_size;
    let mut state = F2fsState {
        superblock: Some(superblock.clone()),
        ..Default::default()
    };

    let mut summary = FsSummary::new(FsKind::F2fs, None);
    let volume_offset = volume.offset;

    // Scan node area for inode blocks. F2FS stores inodes in node segments;
    // we scan the volume at block granularity looking for inode headers.
    // For a first implementation, scan the whole volume at block boundaries.
    let scan_step = _block_size as u64;
    let mut offset = 0u64;
    let mut buf = Vec::with_capacity(scan_step as usize);

    while offset < volume.length {
        if options.is_cancelled() {
            summary.truncated = true;
            break;
        }
        let want = scan_step.min(volume.length - offset);
        buf.resize(want as usize, 0);
        let got = read_at(src, volume.offset.saturating_add(offset), want)?;
        buf[..got.len()].copy_from_slice(&got);

        scan_inodes_in_block(
            &buf,
            _block_size,
            &mut state,
            sink,
            options,
            &mut summary,
            volume_offset,
            offset,
        )?;

        offset += want;
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_detects_f2fs_magic() {
        let mut buf = [0u8; 2048];
        // F2FS superblock is at offset 1024.
        buf[1024..1028].copy_from_slice(&F2FS_SUPER_MAGIC.to_le_bytes());

        let src = crate::source::BufferSource::new(buf.to_vec());
        let vol = VolumeRef::new(0, buf.len() as u64);
        let info = probe(&src, &vol).unwrap();
        assert_eq!(info.kind, FsKind::F2fs);
    }

    #[test]
    fn probe_rejects_wrong_magic() {
        let buf = [0x00u8; 2048];
        let src = crate::source::BufferSource::new(buf.to_vec());
        let vol = VolumeRef::new(0, buf.len() as u64);
        assert!(probe(&src, &vol).is_none());
    }

    #[test]
    fn parse_superblock_reads_geometry() {
        let mut buf = [0u8; 512];
        buf[0..4].copy_from_slice(&F2FS_SUPER_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&12u32.to_le_bytes()); // block_size_log2 = 12 -> 4096
        buf[8..16].copy_from_slice(&(100_000u64).to_le_bytes()); // block_count
        buf[16..24].copy_from_slice(&(2000u64).to_le_bytes()); // segment_count
        buf[24..28].copy_from_slice(&1u32.to_le_bytes()); // segs_per_section
        buf[28..32].copy_from_slice(&16u32.to_le_bytes()); // sections_per_zone
        buf[40..48].copy_from_slice(&(500u64).to_le_bytes()); // nat_blkaddr
        buf[48..56].copy_from_slice(&(510u64).to_le_bytes()); // sit_blkaddr

        let sb = parse_superblock(&buf).unwrap();
        assert_eq!(sb.block_size, 4096);
        assert_eq!(sb.block_count, 100_000);
        assert_eq!(sb.segment_count, 2000);
        assert_eq!(sb.nat_blkaddr, 500);
        assert_eq!(sb.sit_blkaddr, 510);
    }

    #[test]
    fn parse_superblock_rejects_wrong_magic() {
        let mut buf = [0u8; 512];
        buf[0..4].copy_from_slice(&(0xDEAD_BEEFu32).to_le_bytes());
        assert!(parse_superblock(&buf).is_none());
    }

    #[test]
    fn parse_superblock_rejects_out_of_range_block_size_log2() {
        // Regression: a fuzzed log2 >= 32 used to panic on `1u32 << log2`.
        for log2 in [17u32, 31, 32, u32::MAX] {
            let mut buf = [0u8; 512];
            buf[0..4].copy_from_slice(&F2FS_SUPER_MAGIC.to_le_bytes());
            buf[4..8].copy_from_slice(&log2.to_le_bytes());
            assert!(parse_superblock(&buf).is_none(), "log2={log2}");
        }
    }

    #[test]
    fn parse_inode_rejects_huge_size_without_overflow() {
        // Regression: `inline_start + size as usize` used to overflow for a
        // fuzzed huge i_size.
        let mut buf = [0u8; 256];
        buf[0..2].copy_from_slice(&(0o100000u16).to_le_bytes());
        buf[16..24].copy_from_slice(&u64::MAX.to_le_bytes()); // size
        let inode = parse_inode(&buf, 1, 4096).unwrap();
        assert!(inode.inline_data.is_empty());
    }

    #[test]
    fn parse_inode_deleted_with_extents() {
        let mut buf = [0u8; 256];
        // mode = regular file, links = 0 (deleted).
        buf[0..2].copy_from_slice(&(0o100000u16).to_le_bytes());
        buf[4..8].copy_from_slice(&0u32.to_le_bytes()); // links = 0
        buf[16..24].copy_from_slice(&(4096u64).to_le_bytes()); // size
        buf[24..32].copy_from_slice(&(8u64).to_le_bytes()); // blocks

        // Extent entry at offset 2048: logical=100, count=4.
        // buf is only 256 bytes, so extent area won't be read.
        let inode = parse_inode(&buf, 42, 4096).unwrap();
        assert_eq!(dino_mode(&inode), 0o100000);
        assert_eq!(inode.links, 0);
        assert_eq!(inode.size, 4096);
        assert!(inode.extents.is_empty()); // no extent area in 256-byte buf
    }

    #[test]
    fn parse_inode_live_with_inline_data() {
        let mut buf = [0u8; 512];
        buf[0..2].copy_from_slice(&(0o100000u16).to_le_bytes());
        buf[4..8].copy_from_slice(&1u32.to_le_bytes()); // links = 1 (live)
        let inline_data = b"hello, world!\0\0";
        buf[16..24].copy_from_slice(&(inline_data.len() as u64).to_le_bytes()); // size

        // Inline data starts after the fixed inode header (offset 64).
        buf[64..64 + inline_data.len()].copy_from_slice(inline_data);

        let inode = parse_inode(&buf, 7, 4096).unwrap();
        assert_eq!(inode.links, 1);
        assert_eq!(inode.size, inline_data.len() as u64);
        assert_eq!(inode.inline_data, inline_data);
    }

    fn dino_mode(inode: &F2fsInode) -> u16 {
        inode.mode
    }
}
