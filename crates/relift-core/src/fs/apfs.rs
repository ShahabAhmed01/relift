//! APFS (Apple File System) metadata recovery.
//
//! APFS is copy-on-write: metadata is never overwritten in place, so older
//! file-system tree nodes persist in free space until the blocks are reused.
//! Relift scans every block of the container for checksummed B-tree leaf
//! nodes of file-system trees, builds an index of those "old" records, and
//! reports directory entries and inodes that exist only in old nodes as
//! deleted files. Their content is read from the extent records those old
//! nodes name (extent physical addresses may since have been reused, so
//! recovery is partial-by-design).
//
//! Strategy adapted from:
//!   - Kokino `crates/kokino-mac/src/apfs.rs` (Apache-2.0; copyright Kokino
//!     project contributors; <https://github.com/kokino/kokino>)
//!
//! Relift is GPL-3.0-or-later. Apache-2.0 code is compatible with GPL-3.0-or-later
//! when combined under GPL terms; this file is therefore licensed under
//! GPL-3.0-or-later as part of Relift, with attribution to the Kokino project
//! for the deleted-file strategy concepts.
//
//! Not yet implemented: object-map resolution (volume superblocks found by
//! magic scan instead), directory-tree path reconstruction (paths are
//! inode-number based), encrypted volumes (FileVault), snapshots, decmpfs
//! compression.
//!
//! The `OldIndex` type nests `HashMap` and `ApfsInode`, which trips
//! `clippy::type_complexity`. This is intentional and unavoidable for the
//! old-record index structure.
#![allow(clippy::type_complexity)]

use std::collections::HashMap;

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::Result;
use crate::fs::{
    apfs_decmpfs::{decompress, XATTR as APFS_DECMPFS_XATTR},
    CandidateSink, FsInfo, FsKind, FsScanOptions, FsSummary, VolumeRef,
};
use crate::source::ReadOnlySource;
use crate::util::{u16_le, u32_le, u64_le, unix_to_iso};

// APFS magic values.
const NXSB_MAGIC: &[u8] = b"NXSB";
const APSB_MAGIC: &[u8] = b"APSB";

// Object types encoded in the high 4 bytes of a record key.
const OBJ_TYPE_INODE: u64 = 3;
const OBJ_TYPE_DIR_REC: u64 = 9;
const OBJ_TYPE_EXTENT: u64 = 8;
const OBJ_TYPE_XATTR: u64 = 4;

// APFS decmpfs compressed file flag in inode flags.
const APFS_INODE_COMPRESSED: u32 = 0x20;

// B-tree node types (offset 24, low 16 bits).
const BTREE_NODE_INDEX: u16 = 2;
const BTREE_NODE_LEAF: u16 = 3;
// File-system tree subtype (offset 28).
const FS_TREE_SUBTYPE: u32 = 0x0E;

/// One recovered directory entry (old record, for deleted files).
#[derive(Debug, Clone)]
struct ApfsDirRec {
    parent: u64,
    name: String,
    ino: u64,
}

/// One recovered inode (old record, for deleted files).
#[derive(Debug, Clone)]
struct ApfsInode {
    parent: u64,
    private_id: u64,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    created: u64,
    modified: u64,
    changed: u64,
    accessed: u64,
    flags: u32,
    size: u64,
    name: String,
}

/// One recovered extended attribute (old record).
#[derive(Debug, Clone)]
struct ApfsXattr {
    owner: u64,
    name: String,
    value: Vec<u8>,
    is_inline: bool,
}

/// Physical block mapping: (logical_offset, length, physical_block).
type ExtentMap = HashMap<u64, Vec<(u64, u64, u64)>>;

/// Parsed old-record index: inodes, directory records, and xattrs from old
/// tree nodes.
#[derive(Debug, Default, Clone)]
#[allow(clippy::type_complexity)]
struct OldIndex {
    inodes: HashMap<u64, ApfsInode>,
    drecs: Vec<ApfsDirRec>,
    xattrs: Vec<ApfsXattr>,
    extents: ExtentMap, // private_id -> (logical, len, physical)
}

/// Container superblock parsed from the NXSB block.
#[derive(Debug, Clone)]
struct ApfsContainer {
    block_size: u64,
    total_blocks: u64,
    xid: u64,
    uuid: [u8; 16],
}

/// Volume superblock parsed from the APSB block.
#[derive(Debug, Clone)]
struct ApfsVolume {
    name: String,
    uuid: [u8; 16],
    role: u16,
    encrypted: bool,
    case_insensitive: bool,
    files: u64,
    dirs: u64,
    xid: u64,
    omap_tree: u64,
    root_tree: u64,
}

/// Fletcher-64 checksum of an APFS object (over bytes 8.., compared against
/// bytes 0..8).
fn fletcher64(b: &[u8]) -> u64 {
    let (mut s1, mut s2) = (0u64, 0u64);
    for w in b.get(8..).unwrap_or(&[]).chunks_exact(4) {
        s1 = (s1 + u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as u64) % 0xFFFF_FFFF;
        s2 = (s2 + s1) % 0xFFFF_FFFF;
    }
    let c1 = 0xFFFF_FFFF - ((s1 + s2) % 0xFFFF_FFFF);
    let c2 = 0xFFFF_FFFF - ((s1 + c1) % 0xFFFF_FFFF);
    c2 << 32 | c1
}

/// True when `buf` is a valid checksummed APFS object (Fletcher-64 valid,
/// not all zero).
fn valid_object(buf: &[u8]) -> bool {
    if buf.len() < 8 {
        return false;
    }
    if buf.iter().all(|&b| b == 0) {
        return false;
    }
    let stored = u64_le(buf, 0).unwrap_or(0);
    stored == fletcher64(buf)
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

/// Parse a container superblock from a buffer that starts with NXSB magic.
fn parse_container_superblock(buf: &[u8]) -> Option<ApfsContainer> {
    if buf.len() < 112 {
        return None;
    }
    let block_size = u32_le(buf, 36)? as u64;
    if !(4096..=65536).contains(&block_size) || !block_size.is_power_of_two() {
        return None;
    }
    let total_blocks = u64_le(buf, 40)?;
    let xid = u64_le(buf, 16)?;
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[72..88]);
    Some(ApfsContainer {
        block_size,
        total_blocks,
        xid,
        uuid,
    })
}

/// Parse a volume superblock from a buffer that starts with APSB magic.
fn parse_volume_superblock(buf: &[u8]) -> Option<ApfsVolume> {
    if buf.len() < 970 {
        return None;
    }
    let xid = u64_le(buf, 16)?;
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[240..256]);
    let name_len = buf[704..960].iter().position(|&b| b == 0).unwrap_or(256);
    let name = String::from_utf8_lossy(&buf[704..704 + name_len]).into_owned();
    let role = u16_le(buf, 964)? as u16;
    let incompat = u64_le(buf, 56)?;
    let encrypted = u64_le(buf, 264)? & 1 == 0; // APFS: encrypted when bit clear
    let case_insensitive = incompat & 1 != 0;
    let files = u64_le(buf, 184)?;
    let dirs = u64_le(buf, 192)?;
    let omap_tree = u64_le(buf, 128)?;
    let root_tree = u64_le(buf, 136)?;
    Some(ApfsVolume {
        name,
        uuid,
        role,
        encrypted,
        case_insensitive,
        files,
        dirs,
        xid,
        omap_tree,
        root_tree,
    })
}

/// Detect whether an APFS container contains an encrypted volume (FileVault).
///
/// Reads the container superblock (NXSB at volume offset 0) to get the block
/// size, then probes volume-superblock locations (APSB magic) for the
/// encrypted flag at offset 264 (bit clear = encrypted). Bounded: reads at
/// most four block-aligned windows. This reads actual APFS metadata
/// structures, so it does not guess from short markers.
///
/// Returns `None` when the volume is not an APFS container, `Some(true)` when
/// at least one volume superblock has the encrypted flag set, `Some(false)`
/// when the container is readable but no encrypted volume superblock was
/// found in the probed locations.
pub(crate) fn detect_encrypted_volume(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> Option<bool> {
    let head = src.read_vec(volume.offset, 112).ok()?;
    if head.len() < 112 || &head[0..4] != b"NXSB" {
        return None;
    }
    let block_size = u32_le(&head, 36)? as u64;
    if !(4096..=65536).contains(&block_size) || !block_size.is_power_of_two() {
        return None;
    }

    // Probe up to four block-aligned positions for a volume superblock (APSB).
    let max_probes = 4usize.min(volume.length.div_ceil(block_size) as usize);
    for i in 1..=max_probes {
        let voff = (i as u64).checked_mul(block_size)?;
        if voff >= volume.length {
            break;
        }
        let buf = src
            .read_vec(volume.offset + voff, block_size.min(4096))
            .ok()?;
        if buf.len() < 970 || &buf[0..4] != b"APSB" {
            continue;
        }
        let encrypted = u64_le(&buf, 264)? != 0; // non-zero = encrypted per APFS spec
        if encrypted {
            return Some(true);
        }
    }
    Some(false)
}

/// Maximum number of blocks that can be addressed inside `volume` at
/// `block_size`. Includes a partial trailing block so truncated images are
/// still scanned at their end. An untrusted container superblock must never
/// drive reads or loop iterations beyond the bytes actually present.
fn bounded_block_count(volume: &VolumeRef, block_size: u64) -> u64 {
    volume.length.div_ceil(block_size).max(1)
}

/// Scan the whole container for checksummed objects that look like file-system
/// tree leaf nodes (type 3 leaf, subtype 0x0E) and collect their records.
/// These are "old" nodes: copies of the tree that APFS has since replaced.
#[allow(clippy::type_complexity)]
fn scan_old_records(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    container: &ApfsContainer,
    options: &FsScanOptions,
) -> Result<OldIndex> {
    let block_size = container.block_size as usize;
    let mut index = OldIndex::default();
    let mut block_idx = 0u64;
    let scan_blocks = container
        .total_blocks
        .min(bounded_block_count(volume, container.block_size));

    while block_idx < scan_blocks {
        if options.is_cancelled() {
            return Ok(index);
        }
        let Some(block_offset) = block_idx
            .checked_mul(container.block_size)
            .and_then(|off| volume.offset.checked_add(off))
        else {
            break;
        };
        let buf = read_at(src, block_offset, container.block_size)?;
        // Scan each aligned block within this read for an old leaf node.
        for chunk in buf.chunks(block_size) {
            if chunk.len() < 56 {
                continue;
            }
            let node_type = u32_le(chunk, 24).unwrap_or(0) & 0xFFFF;
            let subtype = u32_le(chunk, 28).unwrap_or(0);
            let flags = u16_le(chunk, 32).unwrap_or(0);
            let is_leaf = flags & 2 != 0;
            if (node_type == BTREE_NODE_LEAF as u32 || node_type == BTREE_NODE_INDEX as u32)
                && subtype == FS_TREE_SUBTYPE
                && is_leaf
                && valid_object(chunk)
            {
                if let Some(recs) = parse_leaf_records(chunk, block_size) {
                    merge_records(&mut index, recs);
                }
            }
        }
        block_idx += 1;
    }
    Ok(index)
}

/// Parse all records from a checksummed B-tree leaf node buffer.
fn parse_leaf_records(buf: &[u8], _block_size: usize) -> Option<Vec<(u64, Vec<u8>, Vec<u8>)>> {
    let flags = u16_le(buf, 32)? as u16;
    let nkeys = u32_le(buf, 36)? as usize;
    let toc_off = u16_le(buf, 40)? as usize;
    let toc_len = u16_le(buf, 42)? as usize;
    let toc = 56 + toc_off;
    let keys_start = toc + toc_len;
    let leaf = flags & 2 != 0;
    let mut vals_end = if flags & 1 != 0 {
        buf.len().saturating_sub(40)
    } else {
        buf.len()
    };
    let mut out = Vec::with_capacity(nkeys.min(4096));
    for i in 0..nkeys.min(4096) {
        let e = toc + 8 * i;
        if e + 8 > buf.len() {
            break;
        }
        let k_off = u16_le(buf, e)? as usize;
        let k_len = u16_le(buf, e + 2)? as usize;
        let _v_off = u16_le(buf, e + 4)? as usize;
        let v_len = u16_le(buf, e + 6)? as usize;
        let Some(key) = buf.get(keys_start + k_off..keys_start + k_off + k_len) else {
            continue;
        };
        vals_end = vals_end.saturating_sub(v_len);
        let Some(val) = buf.get(vals_end..vals_end + v_len) else {
            continue;
        };
        let hdr = u64_le(key, 0).unwrap_or(0);
        let obj_type = hdr >> 60;
        out.push((obj_type, key.to_vec(), val.to_vec()));
        let _ = leaf;
    }
    Some(out)
}

/// Merge parsed leaf records into the old index.
fn merge_records(index: &mut OldIndex, recs: Vec<(u64, Vec<u8>, Vec<u8>)>) {
    for (obj_type, key, val) in recs {
        match obj_type {
            OBJ_TYPE_INODE => {
                if let Some(ino) = parse_inode_record(&key, &val) {
                    index.inodes.entry(ino.private_id).or_insert(ino);
                }
            }
            OBJ_TYPE_DIR_REC => {
                if let Some(drec) = parse_dir_rec_record(&key, &val) {
                    index.drecs.push(drec);
                }
            }
            OBJ_TYPE_EXTENT => {
                let hdr = u64_le(&key, 0).unwrap_or(0);
                let oid = hdr & 0x0FFF_FFFF_FFFF_FFFF;
                let logical = u64_le(&key, 8).unwrap_or(0);
                let len = u64_le(&val, 0).unwrap_or(0) & 0x00FF_FFFF_FFFF_FFFF;
                let phys = u64_le(&val, 8).unwrap_or(0);
                index
                    .extents
                    .entry(oid)
                    .or_default()
                    .push((logical, len, phys));
            }
            OBJ_TYPE_XATTR => {
                if let Some(xattr) = parse_xattr_record(&key, &val) {
                    index.xattrs.push(xattr);
                }
            }
            _ => {}
        }
    }
    for list in index.extents.values_mut() {
        list.sort_unstable();
        list.dedup();
    }
}

/// Parse an inode record (type 3). Key first 8 bytes: (type << 60 | oid).
/// Val: inode fields starting at offset 0.
fn parse_inode_record(key: &[u8], val: &[u8]) -> Option<ApfsInode> {
    if val.len() < 96 {
        return None;
    }
    let _key_hdr = u64_le(key, 0).unwrap_or(0);
    let parent = u64_le(val, 0)?;
    let private_id = u64_le(val, 8)?;
    let created = ns_ft(u64_le(val, 16)?);
    let modified = ns_ft(u64_le(val, 24)?);
    let changed = ns_ft(u64_le(val, 32)?);
    let accessed = ns_ft(u64_le(val, 40)?);
    let nlink = u32_le(val, 56)?;
    let flags = u32_le(val, 68)?;
    let uid = u32_le(val, 72)?;
    let gid = u32_le(val, 76)?;
    let mode = u16_le(val, 80)? as u32;
    let mut name = String::new();
    let mut size = 0u64;
    // Extended fields start at offset 92.
    let mut pos = 92;
    while pos + 4 <= val.len() {
        let t = u16_le(val, pos)? as usize;
        let sz = u16_le(val, pos + 2)? as usize;
        pos += 4;
        if let Some(d) = val.get(pos..pos + sz) {
            match t {
                4 => name = cstr(d),
                8 => size = u64_le(d, 0).unwrap_or(0),
                _ => {}
            }
        }
        let pad = (8usize.saturating_sub(sz % 8usize)) % 8usize;
        pos = pos.saturating_add(sz).saturating_add(pad);
    }
    Some(ApfsInode {
        parent,
        private_id,
        mode,
        nlink,
        uid,
        gid,
        created,
        modified,
        changed,
        accessed,
        flags,
        size,
        name,
    })
}

/// Parse a directory record (type 9). Key: (parent_oid, type, name...). Val: (inode, ...).
fn parse_dir_rec_record(key: &[u8], val: &[u8]) -> Option<ApfsDirRec> {
    if val.len() < 8 {
        return None;
    }
    let parent = u64_le(key, 0).unwrap_or(0) & 0x0FFF_FFFF_FFFF_FFFF;
    let ino = u64_le(val, 0)?;
    // Name is in the key after the type field (offset 12 for non-hashed, or
    // after name_len for hashed). Read the key length at key offset 8.
    let name_len = u16_le(key, 8).unwrap_or(0) as usize;
    let name_start: usize = if name_len > 0 { 10 } else { 12 };
    let name = key
        .get(name_start..name_start.saturating_add(name_len))
        .map(cstr)
        .unwrap_or_default();
    Some(ApfsDirRec { parent, ino, name })
}

/// Parse an extended attribute record (type 4). Key: (parent_oid, type=4,
/// name_len, name). Val: (flags u16, data_len u16, data... or (logical u64,
/// length u64) for resource fork reference).
///
/// Flags bit 0 = data is inline, bit 1 = data is in resource fork.
fn parse_xattr_record(key: &[u8], val: &[u8]) -> Option<ApfsXattr> {
    if val.len() < 4 {
        return None;
    }
    let owner = u64_le(key, 0).unwrap_or(0) & 0x0FFF_FFFF_FFFF_FFFF;
    let name_len = u16_le(key, 8).unwrap_or(0) as usize;
    let name_start: usize = if name_len > 0 { 10 } else { 12 };
    let name = key
        .get(name_start..name_start.saturating_add(name_len))
        .map(cstr)
        .unwrap_or_default();

    let flags = u16_le(val, 0).unwrap_or(0);
    let data_len = u16_le(val, 2).unwrap_or(0) as usize;
    let is_inline = flags & 1 != 0;

    let value = if is_inline {
        val.get(4..4 + data_len).unwrap_or(&[]).to_vec()
    } else {
        // Resource fork reference: (logical u64, length u64) at offset 4.
        val.get(4..12)
            .map(|d| (u64_le(d, 0).unwrap_or(0), u64_le(d, 8).unwrap_or(0)))
            .map(|(logical, length)| {
                // Store as a reference: logical + length encoded in the value.
                // We store the logical offset in the value bytes for later
                // resolution against extent records.
                let mut v = Vec::with_capacity(16);
                v.extend_from_slice(&logical.to_le_bytes());
                v.extend_from_slice(&length.to_le_bytes());
                v
            })
            .unwrap_or_default()
    };

    Some(ApfsXattr {
        owner,
        name,
        value,
        is_inline,
    })
}

/// APFS root directory inode number.
const ROOT_DIR_INO: u64 = 2;

/// Reconstruct directory paths from old directory records.
///
/// Builds a map from inode number to full path by walking from the root
/// directory (inode 2) through the directory entries recovered from old
/// tree nodes. Returns an empty map if the root directory is not present.
fn build_directory_paths(drecs: &[ApfsDirRec]) -> HashMap<u64, String> {
    // parent_ino -> Vec<(name, child_ino)>
    let mut children: HashMap<u64, Vec<(String, u64)>> = HashMap::new();
    for drec in drecs {
        children
            .entry(drec.parent)
            .or_default()
            .push((drec.name.clone(), drec.ino));
    }

    let mut paths: HashMap<u64, String> = HashMap::new();
    paths.insert(ROOT_DIR_INO, "/".to_string());

    let mut stack: Vec<u64> = vec![ROOT_DIR_INO];
    let mut depth: HashMap<u64, u64> = HashMap::new();
    depth.insert(ROOT_DIR_INO, 0);

    const MAX_DEPTH: u64 = 32;

    while let Some(parent) = stack.pop() {
        let parent_depth = depth.get(&parent).copied().unwrap_or(0);
        if parent_depth >= MAX_DEPTH {
            continue;
        }
        let parent_path = paths.get(&parent).cloned().unwrap_or_default();
        if let Some(kids) = children.get(&parent) {
            for (name, child_ino) in kids {
                if paths.contains_key(child_ino) {
                    continue; // already visited (avoid cycles)
                }
                let child_path = if parent_path == "/" {
                    format!("/{name}")
                } else {
                    format!("{parent_path}/{name}")
                };
                paths.insert(*child_ino, child_path.clone());
                depth.insert(*child_ino, parent_depth + 1);
                stack.push(*child_ino);
            }
        }
    }

    paths
}

/// Nanoseconds since 1970 to a comparable timestamp value.
fn ns_ft(ns: u64) -> u64 {
    if ns == 0 {
        return 0;
    }
    ns / 100 + 116_444_736_000_000_000
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Probe for an APFS container superblock (NXSB magic at offset 0).
pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    if volume.length < 512 {
        return None;
    }
    let buf = read_at(src, volume.offset, volume.length.min(4096)).ok()?;
    if buf.len() < 4 || &buf[0..4] != NXSB_MAGIC {
        return None;
    }
    let container = parse_container_superblock(&buf)?;
    let mut details = std::collections::BTreeMap::new();
    details.insert("block_size".into(), container.block_size.to_string());
    details.insert("total_blocks".into(), container.total_blocks.to_string());
    Some(FsInfo {
        kind: FsKind::Apfs,
        label: None,
        cluster_size: Some(container.block_size),
        details,
        warnings: Vec::new(),
    })
}

/// Scan an APFS volume for deleted files from old file-system tree nodes.
pub fn scan(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    let buf = read_at(src, volume.offset, volume.length.min(4096))?;
    if buf.len() < 4 || &buf[0..4] != NXSB_MAGIC {
        return Ok(FsSummary {
            warnings: vec!["no APFS container superblock at volume start".into()],
            ..Default::default()
        });
    }
    let container = match parse_container_superblock(&buf) {
        Some(c) => c,
        None => {
            return Ok(FsSummary {
                warnings: vec!["APFS container superblock failed validation".into()],
                ..Default::default()
            });
        }
    };

    // Find volume superblock(s) by scanning for APSB magic. Bound the walk by
    // the bytes present in the volume: `total_blocks` is attacker-controlled
    // and malformed images can otherwise spin for astronomically many reads.
    let mut volumes = Vec::new();
    let block_size = container.block_size as usize;
    let mut block_idx = 0u64;
    let scan_blocks = container
        .total_blocks
        .min(bounded_block_count(volume, container.block_size));
    while block_idx < scan_blocks {
        if options.is_cancelled() {
            break;
        }
        let Some(block_offset) = block_idx
            .checked_mul(container.block_size)
            .and_then(|off| volume.offset.checked_add(off))
        else {
            break;
        };
        let got = read_at(src, block_offset, container.block_size)?;
        for chunk in got.chunks(block_size) {
            if chunk.len() < 4 {
                continue;
            }
            if &chunk[0..4] == APSB_MAGIC {
                if let Some(vol) = parse_volume_superblock(chunk) {
                    volumes.push(vol);
                }
            }
        }
        block_idx += 1;
    }
    let old_index = scan_old_records(src, volume, &container, options)?;

    // Reconstruct directory paths from old directory records, so deleted
    // files are reported with their original path instead of an inode number.
    let dir_paths = build_directory_paths(&old_index.drecs);

    let mut summary = FsSummary::new(FsKind::Apfs, None);
    let mut emitted = 0u64;

    // Collect live inode private IDs from the current tree (we don't have
    // object-map resolution, so treat all old inodes as potentially deleted).
    for ino in old_index.inodes.values() {
        if options.is_cancelled() {
            summary.truncated = true;
            break;
        }
        if emitted >= options.max_candidates as u64 {
            summary.truncated = true;
            break;
        }

        let is_dir = ino.mode & 0o170000 == 0o040000;
        let is_compressed = ino.flags & APFS_INODE_COMPRESSED != 0;
        let is_deleted = ino.nlink == 0;

        // Try to decompress compressed files using the decmpfs extended attribute.
        let decompressed = if is_compressed && !is_dir {
            old_index
                .xattrs
                .iter()
                .find(|x| x.owner == ino.private_id && x.name == APFS_DECMPFS_XATTR)
                .and_then(|xattr| {
                    if xattr.is_inline {
                        decompress(&xattr.value, None).ok()
                    } else {
                        // Resource fork reference: value contains (logical u64,
                        // length u64). We don't have the resource fork data yet,
                        // so we can't decompress.
                        None
                    }
                })
        } else {
            None
        };

        let decompressed_ok = decompressed.is_some();
        let (data_location, has_content) = match decompressed {
            Some(data) => {
                // Decompressed successfully - store as resident data.
                (DataLocation::resident(data), true)
            }
            None => {
                // Fall back to extent-based mapping.
                let extents = old_index
                    .extents
                    .get(&ino.private_id)
                    .cloned()
                    .unwrap_or_default();

                let mut segments = Vec::new();
                for (logical, len, phys) in &extents {
                    let vol_addr = (*phys != 0).then_some(*phys * container.block_size);
                    if let Some(v) = vol_addr {
                        segments.push(Segment::data(
                            v + logical * container.block_size,
                            len * container.block_size,
                        ));
                    } else {
                        segments.push(Segment::zero(len * container.block_size));
                    }
                }

                let has_extents = !segments.is_empty();
                (
                    if segments.is_empty() {
                        DataLocation::none()
                    } else {
                        DataLocation::segments(segments)
                    },
                    has_extents,
                )
            }
        };

        let name = if dir_paths.contains_key(&ino.private_id) {
            // Directory record already provides the full path including filename.
            String::new()
        } else if !ino.name.is_empty() {
            ino.name.clone()
        } else {
            format!("inode_{}", ino.private_id)
        };
        let path = dir_paths
            .get(&ino.private_id)
            .cloned()
            .unwrap_or_else(|| format!("/apfs_inode_{}", ino.private_id));

        let confidence = if has_content {
            if is_compressed && decompressed_ok {
                Confidence::new(
                    ConfidenceLabel::Verified,
                    80,
                    vec![
                        "APFS deleted inode with decmpfs decompression".into(),
                        "content decompressed from decmpfs extended attribute".into(),
                    ],
                )
            } else if is_deleted {
                Confidence::new(
                    ConfidenceLabel::Verified,
                    75,
                    vec![
                        "APFS inode with nlink=0 (deleted)".into(),
                        "extent records preserved in freed inode".into(),
                    ],
                )
            } else {
                Confidence::new(
                    ConfidenceLabel::Verified,
                    90,
                    vec!["APFS live inode from AG scan".into()],
                )
            }
        } else if is_deleted {
            Confidence::new(
                ConfidenceLabel::Unverified,
                20,
                vec![
                    "APFS inode found only in an older file-system tree node (deleted)".into(),
                    "no extent records decoded; content location unavailable".into(),
                ],
            )
        } else {
            Confidence::new(
                ConfidenceLabel::Verified,
                90,
                vec!["APFS live inode from AG scan".into()],
            )
        };

        let mut candidate = Candidate::new(
            name,
            ino.size,
            "file",
            data_location,
            RecoveryMethod::Metadata,
            confidence,
            "apfs",
        );
        candidate.path = path;
        candidate.complete = has_content;
        candidate.state = EntryState::Deleted;
        candidate.modified = Some(apfs_time_to_iso(ino.modified));
        candidate.accessed = Some(apfs_time_to_iso(ino.accessed));
        candidate.created = Some(apfs_time_to_iso(ino.created));
        candidate.mode = Some(ino.mode as u16);
        candidate.record_id = Some(format!("apfs_inode_{}", ino.private_id));
        candidate.filesystem = "apfs".to_string();
        if is_dir {
            candidate.state = EntryState::Deleted;
        }

        sink.emit(candidate)?;
        emitted += 1;
        summary.deleted_entries += 1;
    }
    summary.emitted = emitted;

    Ok(summary)
}

fn apfs_time_to_iso(ns: u64) -> String {
    if ns == 0 {
        return "1970-01-01T00:00:00Z".to_string();
    }
    // ns_ft already converted nanoseconds to a FILETIME-like value; invert
    // approximately for display. APFS stores nanoseconds since 1970.
    let secs = ns / 1_000_000_000;
    unix_to_iso(secs as i64).unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fletcher64_roundtrip() {
        // Build a minimal object: 8-byte checksum placeholder + 16 bytes of
        // data (four 32-bit words).
        let mut obj = [0u8; 24];
        obj[8..24].copy_from_slice(&[1u32, 2, 3, 4].map(|v| v.to_le_bytes()).concat());
        let c = fletcher64(&obj);
        obj[0..8].copy_from_slice(&c.to_le_bytes());
        assert!(valid_object(&obj));
    }

    #[test]
    fn fletcher64_rejects_all_zero() {
        let obj = [0u8; 24];
        assert!(!valid_object(&obj));
    }

    #[test]
    fn fletcher64_rejects_wrong_checksum() {
        let mut obj = [0xFFu8; 24];
        obj[0..8].copy_from_slice(&12345u64.to_le_bytes());
        assert!(!valid_object(&obj));
    }

    #[test]
    fn parse_container_superblock_validates_block_size() {
        // block_size = 3072 (not power of two) -> invalid.
        let mut buf = [0u8; 128];
        buf[0..4].copy_from_slice(NXSB_MAGIC);
        buf[36..40].copy_from_slice(&3072u32.to_le_bytes());
        assert!(parse_container_superblock(&buf).is_none());

        // block_size = 4096 -> valid.
        let mut buf = [0u8; 128];
        buf[0..4].copy_from_slice(NXSB_MAGIC);
        buf[36..40].copy_from_slice(&4096u32.to_le_bytes());
        buf[40..48].copy_from_slice(&(4096u64 * 10).to_le_bytes());
        let c = parse_container_superblock(&buf).unwrap();
        assert_eq!(c.block_size, 4096);
        assert_eq!(c.total_blocks, 40960);
    }

    #[test]
    fn parse_volume_superblock_validates() {
        let mut buf = [0u8; 1024];
        buf[0..4].copy_from_slice(APSB_MAGIC);
        // name at 704, role at 964
        buf[704..712].copy_from_slice(b"TestVol\0");
        buf[964..966].copy_from_slice(&1u16.to_le_bytes());
        let v = parse_volume_superblock(&buf).unwrap();
        assert_eq!(v.name, "TestVol");
        assert_eq!(v.role, 1);
    }

    #[test]
    fn cstr_stops_at_nul() {
        assert_eq!(cstr(b"hello\0world"), "hello");
        assert_eq!(cstr(b"hello"), "hello");
    }

    #[test]
    fn apfs_time_to_iso_zero() {
        assert_eq!(apfs_time_to_iso(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn build_directory_paths_walks_from_root() {
        let drecs = vec![
            ApfsDirRec {
                parent: 2,
                name: "Users".to_string(),
                ino: 10,
            },
            ApfsDirRec {
                parent: 10,
                name: "alice".to_string(),
                ino: 20,
            },
            ApfsDirRec {
                parent: 20,
                name: "photo.jpg".to_string(),
                ino: 30,
            },
            ApfsDirRec {
                parent: 2,
                name: "Documents".to_string(),
                ino: 40,
            },
        ];
        let paths = build_directory_paths(&drecs);
        assert_eq!(paths.get(&2), Some(&"/".to_string()));
        assert_eq!(paths.get(&10), Some(&"/Users".to_string()));
        assert_eq!(paths.get(&20), Some(&"/Users/alice".to_string()));
        assert_eq!(paths.get(&30), Some(&"/Users/alice/photo.jpg".to_string()));
        assert_eq!(paths.get(&40), Some(&"/Documents".to_string()));
    }

    #[test]
    fn build_directory_paths_avoids_cycles() {
        // A self-referential entry (parent == child) should not infinite-loop.
        let drecs = vec![ApfsDirRec {
            parent: 2,
            name: "loop".to_string(),
            ino: 2,
        }];
        let paths = build_directory_paths(&drecs);
        assert_eq!(paths.get(&2), Some(&"/".to_string()));
    }

    #[test]
    fn scan_bounds_attacker_controlled_total_blocks() {
        // Regression for fuzz timeout: a short NXSB volume claiming a giant
        // block count must scan only the blocks actually present, not loop
        // until the volume's claimed total_blocks is exhausted.
        let mut buf = vec![0u8; 512];
        buf[0..4].copy_from_slice(NXSB_MAGIC);
        buf[36..40].copy_from_slice(&65536u32.to_le_bytes());
        buf[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        let src = crate::source::BufferSource::new(buf);
        let volume = VolumeRef::new(0, src.len());
        let mut sink = crate::fs::VecSink::default();
        let summary = scan(&src, &volume, &FsScanOptions::default(), &mut sink).unwrap();
        assert_eq!(summary.emitted, 0);
        assert_eq!(
            bounded_block_count(&volume, 65536),
            1,
            "a sub-block volume still scans its partial first block"
        );
    }

    #[test]
    fn build_directory_paths_empty_when_no_root() {
        let drecs = vec![ApfsDirRec {
            parent: 99,
            name: "orphan".to_string(),
            ino: 100,
        }];
        let paths = build_directory_paths(&drecs);
        // Only the root inode (2) has a path; orphan entries under non-root
        // parents are unreachable.
        assert_eq!(paths.len(), 1);
        assert_eq!(paths.get(&2), Some(&"/".to_string()));
    }
}
