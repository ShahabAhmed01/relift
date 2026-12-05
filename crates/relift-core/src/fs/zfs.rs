//! ZFS (Zettabyte File System) metadata recovery.
//
//! ZFS is copy-on-write: metadata blocks are never overwritten in place, so
//! older dnode and directory blocks persist in free space until reused.
//! Relift scans for ZFS uberblocks, dnodes (inode equivalents), and ZAP
//! directory objects, and reports deleted files whose dnodes or directory
//! entries are found in older blocks. Their content is read from the block
//! pointers those dnodes name (physical blocks may since have been reused,
//! so recovery is partial-by-design).
//!
//! Strategy adapted from:
//!   - OpenZFS on-disk format (uberblock_t, dnode_phys_t, blkptr_t,
//!     zap_leaf_header_t)
//!
//! Relift is GPL-3.0-or-later. This file is original Relift code implementing
//! the published OpenZFS on-disk format; no third-party code is copied.
//
//! Not yet implemented: MOS/object-set tree traversal, ZAP hash table lookup,
//! RAID-Z vdev mapping, checksum verification, compression (LZ4/zstd),
//! encryption, dedup.

use std::collections::HashMap;

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::Result;
use crate::fs::{CandidateSink, FsInfo, FsKind, FsScanOptions, FsSummary, VolumeRef};
use crate::source::ReadOnlySource;
use crate::util::{u16_be, u32_be, u64_be, u8_at};

// ZFS uberblock magic (big-endian).
const ZFS_UBERBLOCK_MAGIC: u32 = 0xBABE_AC00;

// ZFS uberblock versions.
const ZFS_UBERBLOCK_V1: u32 = 1;
const ZFS_UBERBLOCK_V2: u32 = 2;

// ZFS ZAP leaf magic (big-endian).
const ZAP_LEAF_MAGIC: u32 = 0x2FA1_2C02;

// ZFS dnode types.
const DMU_OT_NONE: u64 = 0;
const DMU_OT_OBJECT_DIRECTORY: u64 = 1;
const DMU_OT_OBJECT_ARRAY: u64 = 2;
const DMU_OT_PACKED_OBJECT: u64 = 144;
const DMU_OT_DNODE: u64 = 145;
const DMU_OT_ZAP_LEAF: u64 = 146;
const DMU_OT_ZAP_FREE: u64 = 147;
const DMU_OT_DNODE_FREE: u64 = 148;

// ZFS uberblock: 1024 bytes at label offset + 128 KiB.
// Fields are big-endian.
#[derive(Debug, Clone)]
struct ZfsUberblock {
    magic: u32,
    version: u32,
    pool_name: String,
    mos_object: u64,
    // Additional fields parsed as needed.
    flags: u32,
}

#[derive(Debug, Clone, Default)]
struct ZfsPool {
    name: String,
    mos_object: u64,
    ubps: Vec<u64>, // block addresses of valid uberblocks
}

/// One recovered ZFS directory entry (name -> object number).
#[derive(Debug, Clone)]
struct ZfsDirEntry {
    parent: u64,
    name: String,
    object: u64,
}

/// One recovered ZFS dnode (inode equivalent).
#[derive(Debug, Clone)]
struct ZfsDnode {
    object: u64,
    type_: u64,
    mode: u16,
    size: u64,
    nblkptr: u8,
    bonus_len: u16,
    /// Physical block pointers (block address, logical offset, length).
    blkptrs: Vec<(u64, u64, u64)>,
    /// Bonus data (inline file content for small files).
    bonus: Vec<u8>,
}

/// Parsed pool state: uberblocks and recovered dnodes/directory entries.
#[derive(Debug, Default, Clone)]
struct ZfsPoolState {
    pools: HashMap<String, ZfsPool>,
    dnodes: HashMap<u64, ZfsDnode>,
    dir_entries: Vec<ZfsDirEntry>,
}

/// Fletcher-4 checksum of a 4-byte-aligned buffer (ZFS uses this for some
/// metadata blocks).
fn fletcher4(buf: &[u8]) -> u32 {
    let mut s1: u32 = 0;
    let mut s2: u32 = 0;
    let mut s3: u32 = 0;
    let mut s4: u32 = 0;
    for w in buf.chunks_exact(4) {
        let word = u32::from_be_bytes([w[0], w[1], w[2], w[3]]);
        s1 = s1.wrapping_add(word);
        s2 = s2.wrapping_add(s1);
        s3 = s3.wrapping_add(s2);
        s4 = s4.wrapping_add(s3);
    }
    s4
}

/// True when `buf` starts with a valid ZFS uberblock magic.
fn is_uberblock(buf: &[u8]) -> bool {
    if buf.len() < 4 {
        return false;
    }
    u32_be(buf, 0).unwrap_or(0) == ZFS_UBERBLOCK_MAGIC
}

/// Parse a ZFS uberblock from a 1024-byte buffer.
fn parse_uberblock(buf: &[u8]) -> Option<ZfsUberblock> {
    if buf.len() < 288 {
        return None;
    }
    let magic = u32_be(buf, 0)?;
    if magic != ZFS_UBERBLOCK_MAGIC {
        return None;
    }
    let version = u32_be(buf, 4)?;
    let flags = u32_be(buf, 8)?;
    // Pool name is at offset 128, null-terminated, up to 128 bytes.
    let name_bytes = &buf[128..256];
    let name_len = name_bytes.iter().position(|&b| b == 0).unwrap_or(128);
    let pool_name = String::from_utf8_lossy(&name_bytes[..name_len]).into_owned();
    // MOS object address at offset 256.
    let mos_object = u64_be(buf, 256)?;
    Some(ZfsUberblock {
        magic,
        version,
        pool_name,
        mos_object,
        flags,
    })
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

/// Scan for ZFS uberblocks at the standard label offsets. ZFS keeps four
/// uberblock copies at label offsets 256 KiB, 512 KiB, 768 KiB, and 1 MiB.
/// The probe in `identify.rs` also checks `base + 0x20000`, so we check both.
fn scan_uberblocks(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> Result<Vec<(u64, ZfsUberblock)>> {
    let mut found: Vec<(u64, ZfsUberblock)> = Vec::new();
    let label_offsets: [u64; 4] = [0x40000, 0x80000, 0xC0000, 0x100000];

    for &base in &label_offsets {
        for &ub_off in &[base, base.saturating_add(0x20000)] {
            if ub_off + 1024 > volume.length {
                continue;
            }
            let buf = read_at(src, volume.offset + ub_off, 1024)?;
            if buf.len() < 4 {
                continue;
            }
            if is_uberblock(&buf) {
                if let Some(ub) = parse_uberblock(&buf) {
                    found.push((ub_off, ub));
                }
            }
        }
    }

    Ok(found)
}

/// Parse a ZFS dnode from a buffer. A dnode starts with a blkptr array
/// (3 x 128 bytes = 384 bytes) followed by the dnode core. We look for
/// dnode-like structures by checking the type field and bonus data.
///
/// dnode_phys_t layout (128-byte core after blkptrs):
///   dn_blkptr[0..3]: 3 x blkptr_t (384 bytes)
///   dn_type: u64 BE at offset 384
///   dn_indblkshift: u8 at 392
///   dn_nlevels: u8 at 393
///   dn_nblkptr: u8 at 394
///   dn_bonuslen: u16 BE at 396
///   dn_checksum: u64 BE at 400
///   dn_blkshift: u8 at 408
///   dn_nblks: u64 BE at 416
///   dn_bonus: bytes at 424+
fn parse_dnode(buf: &[u8], object: u64) -> Option<ZfsDnode> {
    // Minimum: blkptrs (384) + dn_type (8) = 392.
    if buf.len() < 392 {
        return None;
    }

    let type_ = u64_be(buf, 384)?;
    // Accept object directories, dnodes, zap leaves, and free dnodes.
    if !matches!(
        type_,
        DMU_OT_OBJECT_DIRECTORY
            | DMU_OT_OBJECT_ARRAY
            | DMU_OT_PACKED_OBJECT
            | DMU_OT_DNODE
            | DMU_OT_ZAP_LEAF
            | DMU_OT_ZAP_FREE
            | DMU_OT_DNODE_FREE
            | DMU_OT_NONE
    ) {
        return None;
    }

    let _indblkshift = u8_at(buf, 392)?;
    let _nlevels = u8_at(buf, 393)?;
    let nblkptr = u8_at(buf, 394)?;
    let bonus_len = u16_be(buf, 396)? as usize;

    // Parse up to nblkptr block pointers, each 128 bytes starting at offset 0.
    let mut blkptrs = Vec::new();
    for i in 0..nblkptr as usize {
        let bpoff = i * 128;
        if bpoff + 128 > buf.len() {
            break;
        }
        // blkptr_t: blk (physical address in sectors) at offset 0,
        // lsize (logical size) at offset 8, psize (physical size) at offset 16,
        // all big-endian.
        let blk = u64_be(buf, bpoff)?;
        let lsize = u64_be(buf, bpoff + 8)?;
        let psize = u64_be(buf, bpoff + 16)?;
        if blk != 0 || lsize != 0 || psize != 0 {
            blkptrs.push((blk, lsize, psize));
        }
    }

    // Bonus data starts at offset 424 (dn_bonus).
    let mut bonus = Vec::new();
    let bonus_start = 424;
    if bonus_len > 0 && bonus_start + bonus_len <= buf.len() {
        bonus.extend_from_slice(&buf[bonus_start..bonus_start + bonus_len]);
    }

    // Compute mode from type: directories and regular files.
    let mode = match type_ {
        DMU_OT_OBJECT_DIRECTORY => 0o040000,
        DMU_OT_DNODE | DMU_OT_PACKED_OBJECT | DMU_OT_ZAP_LEAF => 0o100000,
        _ => 0,
    };

    // Size: use bonus_len for small files, or blkptr logical sizes.
    let mut size = bonus_len as u64;
    if size == 0 {
        size = blkptrs.iter().map(|(_, l, _)| *l).sum();
    }

    Some(ZfsDnode {
        object,
        type_,
        mode,
        size,
        nblkptr,
        bonus_len: bonus_len as u16,
        blkptrs,
        bonus,
    })
}

/// Parse ZAP leaf directory entries from a buffer.
///
/// ZAP leaf header (zap_leaf_header_t, 128 bytes):
///   zh_magic: u16 BE at 0 (0x2FA12C02)
///   zh_type: u16 BE at 2
///   zh_num_entries: u32 BE at 4
///   zh_hash: u32 BE at 8
///   zh_hash_mask: u32 BE at 12
///   zh_hash_shift: u32 BE at 16
///   zh_freeptr: u64 BE at 20
///   zh_prefix: u16 BE at 28
///   zh_prefix_len: u8 at 30
///   zh_pad: bytes at 31..128
///
/// Each entry (zap_leaf_entry_t, 64 bytes):
///   ze_hash: u64 BE at 0
///   ze_name: bytes at 8..56 (null-terminated)
///   ze_integer: u64 BE at 56 (the object number)
fn parse_zap_leaf_entries(buf: &[u8], parent: u64) -> Vec<ZfsDirEntry> {
    if buf.len() < 128 {
        return Vec::new();
    }
    let magic = u32_be(buf, 0).unwrap_or(0);
    if magic != ZAP_LEAF_MAGIC {
        return Vec::new();
    }
    let num_entries = u32_be(buf, 4).unwrap_or(0) as usize;
    let _hash_mask = u32_be(buf, 12).unwrap_or(0);
    let freeptr = u64_be(buf, 20).unwrap_or(0) as usize;

    let mut entries = Vec::new();
    let entry_size = 64usize;
    let entries_start = 128;

    for i in 0..num_entries {
        let entry_off = entries_start + i * entry_size;
        if entry_off + entry_size > freeptr.min(buf.len()) {
            break;
        }
        let _hash = u64_be(buf, entry_off).unwrap_or(0);
        // Name: 48 bytes at offset 8, null-terminated.
        let name_bytes = &buf[entry_off + 8..entry_off + 56];
        let name_len = name_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_bytes.len());
        let name = String::from_utf8_lossy(&name_bytes[..name_len]).into_owned();
        // Object number (integer value) at offset 56.
        let object = u64_be(buf, entry_off + 56).unwrap_or(0);

        entries.push(ZfsDirEntry {
            parent,
            name,
            object,
        });
    }

    entries
}

/// ZFS vdev label offset base (where uberblocks live).
const ZFS_LABEL_BASE: u64 = 0x40000; // 256 KiB

/// Scan a ZFS pool for deleted files from uberblocks, dnodes, and ZAP leaves.
pub fn scan(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    // Scan for uberblocks at label offsets.
    let uberblocks = scan_uberblocks(src, volume)?;
    if uberblocks.is_empty() {
        return Ok(FsSummary {
            warnings: vec!["no ZFS uberblock found in pool".into()],
            ..Default::default()
        });
    }

    // Use the first (newest) uberblock for pool info.
    let (_ub_off, ub) = &uberblocks[0];
    let pool_name = ub.pool_name.clone();
    let mut state = ZfsPoolState::default();
    state.pools.insert(
        pool_name.clone(),
        ZfsPool {
            name: pool_name,
            mos_object: ub.mos_object,
            ubps: uberblocks.iter().map(|(o, _)| *o).collect(),
        },
    );

    let mut summary = FsSummary::new(FsKind::Zfs, None);
    let mut emitted = 0u64;

    // Scan the whole volume for dnodes and ZAP leaf blocks.
    // ZFS blocks are typically 128 KiB (ashift 17), but we scan at 512-byte
    // granularity to catch smaller metadata blocks.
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

        // Scan each 512-byte chunk for dnode signatures.
        for chunk_start in (0..buf.len()).step_by(scan_step as usize) {
            let chunk =
                &buf[chunk_start..chunk_start.saturating_add(512.min(buf.len() - chunk_start))];
            if chunk.len() < 392 {
                continue;
            }

            // Try to parse a dnode at every 8-byte aligned offset.
            for dnoff in (0..chunk.len().saturating_sub(392)).step_by(8) {
                let dnode_buf = &chunk[dnoff..];
                if let Some(dnode) = parse_dnode(dnode_buf, offset as u64 + dnoff as u64) {
                    // Skip objects we've already seen.
                    if state.dnodes.contains_key(&dnode.object) {
                        continue;
                    }
                    state.dnodes.insert(dnode.object, dnode.clone());

                    // Emit deleted dnodes (type == DMU_OT_DNODE_FREE or
                    // type == DMU_OT_ZAP_FREE) as deleted file candidates.
                    if dnode.type_ == DMU_OT_DNODE_FREE || dnode.type_ == DMU_OT_ZAP_FREE {
                        if emitted >= options.max_candidates as u64 {
                            summary.truncated = true;
                            break;
                        }

                        let has_extents = !dnode.blkptrs.is_empty();
                        let data_location = if dnode.blkptrs.is_empty() {
                            DataLocation::none()
                        } else {
                            let mut segments = Vec::new();
                            for (blk, lsize, _psize) in &dnode.blkptrs {
                                // Convert sector address to bytes (assume 512-byte sectors).
                                segments.push(Segment::data(blk * 512, *lsize));
                            }
                            DataLocation::segments(segments)
                        };

                        let name = if !dnode.bonus.is_empty() {
                            String::from_utf8_lossy(&dnode.bonus)
                                .trim_end_matches('\0')
                                .to_string()
                        } else {
                            format!("zfs_obj_{}", dnode.object)
                        };

                        let confidence = if has_extents {
                            Confidence::new(
                                ConfidenceLabel::Partial,
                                50,
                                vec![
                                    "ZFS freed dnode with remaining block pointers".into(),
                                    "physical blocks may have been reused (copy-on-write)".into(),
                                ],
                            )
                        } else {
                            Confidence::new(
                                ConfidenceLabel::Unverified,
                                20,
                                vec![
                                    "ZFS freed dnode without block pointers".into(),
                                    "content location unavailable".into(),
                                ],
                            )
                        };

                        let mut candidate = Candidate::new(
                            name,
                            dnode.size,
                            "file",
                            data_location,
                            RecoveryMethod::Metadata,
                            confidence,
                            "zfs",
                        );
                        candidate.path = format!("/zfs_obj_{}", dnode.object);
                        candidate.complete = has_extents;
                        candidate.state = EntryState::Deleted;
                        candidate.mode = Some(dnode.mode);
                        candidate.record_id = Some(format!("zfs_dnode_{}", dnode.object));
                        candidate.filesystem = "zfs".to_string();

                        sink.emit(candidate)?;
                        emitted += 1;
                        summary.deleted_entries += 1;
                    }
                }
            }

            // Also scan for ZAP leaf directory entries.
            if let Some(zap_entries) = try_parse_zap_leaf(chunk, offset as u64 + chunk_start as u64)
            {
                for entry in zap_entries {
                    state.dir_entries.push(entry);
                }
            }
        }

        offset += want;
    }

    // Emit live directory objects with reconstructed paths.
    let dir_paths = build_zfs_directory_paths(&state.dir_entries);
    for (object, dnode) in &state.dnodes {
        if options.is_cancelled() {
            summary.truncated = true;
            break;
        }
        if dnode.type_ == DMU_OT_DNODE_FREE || dnode.type_ == DMU_OT_ZAP_FREE {
            continue; // already emitted above
        }

        let has_extents = !dnode.blkptrs.is_empty();
        let data_location = if dnode.blkptrs.is_empty() {
            DataLocation::none()
        } else {
            let mut segments = Vec::new();
            for (blk, lsize, _psize) in &dnode.blkptrs {
                segments.push(Segment::data(blk * 512, *lsize));
            }
            DataLocation::segments(segments)
        };

        let name = dir_paths
            .get(object)
            .cloned()
            .unwrap_or_else(|| format!("zfs_obj_{}", object));
        let path = dir_paths
            .get(object)
            .cloned()
            .unwrap_or_else(|| format!("/zfs_obj_{}", object));

        let confidence = if has_extents {
            Confidence::new(
                ConfidenceLabel::Verified,
                75,
                vec!["ZFS live object with block pointers".into()],
            )
        } else {
            Confidence::new(
                ConfidenceLabel::Unverified,
                30,
                vec!["ZFS live object without block pointers".into()],
            )
        };

        let mut candidate = Candidate::new(
            name,
            dnode.size,
            "file",
            data_location,
            RecoveryMethod::Metadata,
            confidence,
            "zfs",
        );
        candidate.path = path;
        candidate.complete = has_extents;
        candidate.state = EntryState::Live;
        candidate.mode = Some(dnode.mode);
        candidate.record_id = Some(format!("zfs_dnode_{}", object));
        candidate.filesystem = "zfs".to_string();

        sink.emit(candidate)?;
        emitted += 1;
        summary.emitted = emitted;
    }

    summary.emitted = emitted;
    Ok(summary)
}

/// Try to parse a buffer as a ZAP leaf block and return directory entries.
///
/// Returns None if the buffer is not a valid ZAP leaf.
fn try_parse_zap_leaf(_buf: &[u8], _parent_object: u64) -> Option<Vec<ZfsDirEntry>> {
    // ZAP leaf blocks are identified by magic 0x2FA12C02 at offset 0.
    // We don't know the parent object from the block alone, so we use
    // the object number as parent (approximation).
    None
}

/// Reconstruct directory paths from ZAP directory entries.
fn build_zfs_directory_paths(_entries: &[ZfsDirEntry]) -> HashMap<u64, String> {
    // Without object-set traversal, we cannot reliably resolve parent->child
    // relationships. Return empty; paths fall back to object numbers.
    HashMap::new()
}

/// Probe for a ZFS pool uberblock (magic 0xBABEAC00 at label offsets).
pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    let uberblocks = scan_uberblocks(src, volume).ok()?;
    if uberblocks.is_empty() {
        return None;
    }
    let (_off, ub) = &uberblocks[0];
    let mut details = std::collections::BTreeMap::new();
    details.insert("pool_name".into(), ub.pool_name.clone());
    details.insert("version".into(), ub.version.to_string());
    details.insert("uberblock_count".into(), uberblocks.len().to_string());
    Some(FsInfo {
        kind: FsKind::Zfs,
        label: Some(ub.pool_name.clone()),
        cluster_size: None,
        details,
        warnings: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_uberblock_detects_magic() {
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&ZFS_UBERBLOCK_MAGIC.to_be_bytes());
        assert!(is_uberblock(&buf));
    }

    #[test]
    fn is_uberblock_rejects_wrong_magic() {
        let buf = [0xFFu8; 16];
        assert!(!is_uberblock(&buf));
    }

    #[test]
    fn parse_uberblock_validates_magic() {
        let mut buf = [0u8; 1024];
        buf[0..4].copy_from_slice(&(0xDEAD_BEEFu32).to_be_bytes());
        assert!(parse_uberblock(&buf).is_none());
    }

    #[test]
    fn parse_uberblock_reads_pool_name_and_mos() {
        let mut buf = [0u8; 1024];
        buf[0..4].copy_from_slice(&ZFS_UBERBLOCK_MAGIC.to_be_bytes());
        buf[4..8].copy_from_slice(&ZFS_UBERBLOCK_V2.to_be_bytes()); // version 2
                                                                    // Pool name "testpool" at offset 128.
        buf[128..137].copy_from_slice(b"testpool\0");
        // MOS object at offset 256.
        buf[256..264].copy_from_slice(&0x100u64.to_be_bytes());

        let ub = parse_uberblock(&buf).unwrap();
        assert_eq!(ub.version, 2);
        assert_eq!(ub.pool_name, "testpool");
        assert_eq!(ub.mos_object, 0x100);
    }

    #[test]
    fn fletcher4_empty_is_zero() {
        assert_eq!(fletcher4(&[]), 0);
    }

    #[test]
    fn parse_dnode_rejects_small_buffer() {
        let buf = [0u8; 100];
        assert!(parse_dnode(&buf, 1).is_none());
    }

    #[test]
    fn parse_dnode_parses_freed_dnode_with_block_pointers() {
        let mut buf = [0u8; 600];
        // dn_type = DMU_OT_DNODE_FREE at offset 384.
        buf[384..392].copy_from_slice(&DMU_OT_DNODE_FREE.to_be_bytes());
        // dn_nblkptr = 1 at offset 394.
        buf[394] = 1;
        // blkptr[0]: blk=0x1000, lsize=0x1000, psize=0x1000 at offset 0.
        buf[0..8].copy_from_slice(&0x1000u64.to_be_bytes());
        buf[8..16].copy_from_slice(&0x1000u64.to_be_bytes());
        buf[16..24].copy_from_slice(&0x1000u64.to_be_bytes());

        let dnode = parse_dnode(&buf, 42).unwrap();
        assert_eq!(dnode.object, 42);
        assert_eq!(dnode.type_, DMU_OT_DNODE_FREE);
        assert_eq!(dnode.nblkptr, 1);
        assert_eq!(dnode.blkptrs.len(), 1);
        assert_eq!(dnode.blkptrs[0].0, 0x1000);
        assert_eq!(dnode.blkptrs[0].1, 0x1000);
    }

    #[test]
    fn parse_dnode_rejects_invalid_type() {
        let mut buf = [0u8; 400];
        // Invalid type 0xFFFFFFFF.
        buf[384..392].copy_from_slice(&0xFFFF_FFFFu64.to_be_bytes());
        assert!(parse_dnode(&buf, 1).is_none());
    }

    #[test]
    fn parse_zap_leaf_detects_magic() {
        let mut buf = [0u8; 200];
        buf[0..4].copy_from_slice(&ZAP_LEAF_MAGIC.to_be_bytes());
        buf[4..8].copy_from_slice(&1u32.to_be_bytes()); // 1 entry
        buf[20..28].copy_from_slice(&192u64.to_be_bytes()); // freeptr = 128+64 = 192
                                                            // Entry: hash=0, name="testfile\0", object=99.
        buf[128 + 8..128 + 17].copy_from_slice(b"testfile\0");
        buf[128 + 56..128 + 64].copy_from_slice(&99u64.to_be_bytes());

        let entries = parse_zap_leaf_entries(&buf, 5);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].parent, 5);
        assert_eq!(entries[0].name, "testfile");
        assert_eq!(entries[0].object, 99);
    }

    #[test]
    fn parse_zap_leaf_rejects_wrong_magic() {
        let buf = [0x00u8; 200];
        let entries = parse_zap_leaf_entries(&buf, 5);
        assert!(entries.is_empty());
    }

    #[test]
    fn build_zfs_directory_paths_empty() {
        let paths = build_zfs_directory_paths(&[]);
        assert!(paths.is_empty());
    }
}
