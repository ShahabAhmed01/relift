//! Btrfs metadata recovery.
//!
//! Btrfs is a copy-on-write filesystem with a tree-of-trees structure. The root
//! tree points to subvolume trees, which contain file and directory items.
//! Deleted files can be recovered from older tree roots (snapshots) or by
//! scanning for unreferenced items in the current tree.

use std::collections::HashMap;

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod,
};
use crate::error::{Error, Result};
use crate::fs::{
    read_at_volume, CandidateSink, FsInfo, FsKind, FsScanOptions, FsSummary, VolumeRef,
};
use crate::source::ReadOnlySource;
use crate::util::{u16_le, u32_le, u64_le, u8_at};

const BTRFS_MAGIC: &[u8] = b"_BHRfS_M";
const BTRFS_SUPERBLOCK_OFFSET: u64 = 0x10000;
const BTRFS_SUPERBLOCK_SIZE: u64 = 4096;
const BTRFS_MAGIC_OFFSET: usize = 0x40;
const BTRFS_MAX_ROOTS: usize = 256;
/// Size of `struct btrfs_header` on disk.
const BTRFS_HEADER_SIZE: usize = 101;
/// Size of `struct btrfs_item` (disk key + offset + size).
const BTRFS_ITEM_SIZE: usize = 25;
/// Size of `struct btrfs_key_ptr` (disk key + blockptr + generation).
const BTRFS_KEY_PTR_SIZE: usize = 33;
/// Size of `struct btrfs_inode_item`.
const BTRFS_INODE_ITEM_SIZE: usize = 160;
/// Fixed prefix of `struct btrfs_dir_item` before the name bytes.
const BTRFS_DIR_ITEM_PREFIX: usize = 30;
const BTRFS_INODE_ITEM_KEY: u8 = 1;
const BTRFS_DIR_ITEM_KEY: u8 = 84;
const BTRFS_DIR_INDEX_KEY: u8 = 96;

#[derive(Debug, Clone)]
struct BtrfsSuperblock {
    csum: [u8; 32],
    fsid: [u8; 16],
    bytenr: u64,
    flags: u64,
    magic: [u8; 8],
    generation: u64,
    root: u64,
    chunk_root: u64,
    log_root: u64,
    log_root_transid: u64,
    total_bytes: u64,
    bytes_used: u64,
    root_dir_objectid: u64,
    num_devices: u64,
    sectorsize: u32,
    nodesize: u32,
    leafsize: u32,
    stripesize: u32,
    sys_chunk_array_size: u32,
    chunk_root_generation: u64,
    compat_flags: u64,
    compat_ro_flags: u64,
    incompat_flags: u64,
    csum_type: u16,
    root_level: u8,
    chunk_root_level: u8,
    log_root_level: u8,
    warnings: Vec<String>,
}

impl BtrfsSuperblock {
    fn parse(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Result<Self> {
        if volume.length < BTRFS_SUPERBLOCK_OFFSET + BTRFS_SUPERBLOCK_SIZE {
            return Err(Error::invalid("volume too small for Btrfs superblock"));
        }
        let buf = read_at_volume(src, volume, BTRFS_SUPERBLOCK_OFFSET, BTRFS_SUPERBLOCK_SIZE)?;
        if buf.len() < BTRFS_SUPERBLOCK_SIZE as usize {
            return Err(Error::invalid("truncated Btrfs superblock"));
        }
        if buf.get(BTRFS_MAGIC_OFFSET..BTRFS_MAGIC_OFFSET + BTRFS_MAGIC.len()) != Some(BTRFS_MAGIC)
        {
            return Err(Error::invalid("missing Btrfs magic"));
        }

        let mut warnings = Vec::new();
        let bytenr = u64_le(&buf, 0x30).unwrap_or(0);
        let flags = u64_le(&buf, 0x38).unwrap_or(0);
        let magic = buf[BTRFS_MAGIC_OFFSET..BTRFS_MAGIC_OFFSET + BTRFS_MAGIC.len()]
            .try_into()
            .unwrap();
        let generation = u64_le(&buf, 0x48).unwrap_or(0);
        let root = u64_le(&buf, 0x50).unwrap_or(0);
        let chunk_root = u64_le(&buf, 0x58).unwrap_or(0);
        let log_root = u64_le(&buf, 0x60).unwrap_or(0);
        let log_root_transid = u64_le(&buf, 0x68).unwrap_or(0);
        let total_bytes = u64_le(&buf, 0x70).unwrap_or(0);
        let bytes_used = u64_le(&buf, 0x78).unwrap_or(0);
        let root_dir_objectid = u64_le(&buf, 0x80).unwrap_or(0);
        let num_devices = u64_le(&buf, 0x88).unwrap_or(0);
        let sectorsize = u32_le(&buf, 0x90).unwrap_or(4096);
        let nodesize = u32_le(&buf, 0x94).unwrap_or(16384);
        let leafsize = u32_le(&buf, 0x98).unwrap_or(16384);
        let stripesize = u32_le(&buf, 0x9C).unwrap_or(4096);
        let sys_chunk_array_size = u32_le(&buf, 0xA0).unwrap_or(0);
        let chunk_root_generation = u64_le(&buf, 0xA4).unwrap_or(0);
        let compat_flags = u64_le(&buf, 0xAC).unwrap_or(0);
        let compat_ro_flags = u64_le(&buf, 0xB4).unwrap_or(0);
        let incompat_flags = u64_le(&buf, 0xBC).unwrap_or(0);
        let csum_type = u16_le(&buf, 0xC4).unwrap_or(0);
        let root_level = u8_at(&buf, 0xC6).unwrap_or(0);
        let chunk_root_level = u8_at(&buf, 0xC7).unwrap_or(0);
        let log_root_level = u8_at(&buf, 0xC8).unwrap_or(0);

        if incompat_flags & 0x1 != 0 {
            warnings
                .push("Btrfs has mixed block groups (RAID56); recovery may be incomplete".into());
        }
        if incompat_flags & 0x2 != 0 {
            warnings.push("Btrfs uses compression; compressed extents need decompression".into());
        }
        if incompat_flags & 0x10 != 0 {
            warnings.push("Btrfs has skinny metadata extents".into());
        }

        Ok(Self {
            csum: buf[0..32].try_into().unwrap(),
            fsid: buf[32..48].try_into().unwrap(),
            bytenr,
            flags,
            magic,
            generation,
            root,
            chunk_root,
            log_root,
            log_root_transid,
            total_bytes,
            bytes_used,
            root_dir_objectid,
            num_devices,
            sectorsize,
            nodesize,
            leafsize,
            stripesize,
            sys_chunk_array_size,
            chunk_root_generation,
            compat_flags,
            compat_ro_flags,
            incompat_flags,
            csum_type,
            root_level,
            chunk_root_level,
            log_root_level,
            warnings,
        })
    }
}

#[derive(Debug, Clone)]
struct BtrfsKey {
    objectid: u64,
    type_: u8,
    offset: u64,
}

impl BtrfsKey {
    fn parse(buf: &[u8], offset: usize) -> Option<Self> {
        if offset.checked_add(17)? > buf.len() {
            return None;
        }
        let objectid = u64_le(buf, offset)?;
        let type_ = u8_at(buf, offset + 8)?;
        let offset_val = u64_le(buf, offset + 9)?;
        Some(Self {
            objectid,
            type_,
            offset: offset_val,
        })
    }
}

#[derive(Debug, Clone)]
struct BtrfsItem {
    key: BtrfsKey,
    data_offset: u32,
    data_size: u32,
}

impl BtrfsItem {
    fn parse(buf: &[u8], offset: usize) -> Option<Self> {
        if offset.checked_add(BTRFS_ITEM_SIZE)? > buf.len() {
            return None;
        }
        let key = BtrfsKey::parse(buf, offset)?;
        let data_offset = u32_le(buf, offset + 17)?;
        let data_size = u32_le(buf, offset + 21)?;
        Some(Self {
            key,
            data_offset,
            data_size,
        })
    }
}

#[derive(Debug, Clone)]
struct BtrfsLeafHeader {
    csum: [u8; 32],
    fsid: [u8; 16],
    bytenr: u64,
    flags: u64,
    generation: u64,
    owner: u64,
    nritems: u32,
    level: u8,
}

impl BtrfsLeafHeader {
    fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < BTRFS_HEADER_SIZE {
            return None;
        }
        Some(Self {
            csum: buf[0..32].try_into().unwrap(),
            fsid: buf[32..48].try_into().unwrap(),
            bytenr: u64_le(buf, 48)?,
            flags: u64_le(buf, 56)?,
            generation: u64_le(buf, 80)?,
            owner: u64_le(buf, 88)?,
            nritems: u32_le(buf, 96)?,
            level: u8_at(buf, 100)?,
        })
    }
}

#[derive(Debug, Clone)]
struct BtrfsInodeItem {
    generation: u64,
    transid: u64,
    size: u64,
    nbytes: u64,
    block_group: u64,
    nlink: u32,
    uid: u32,
    gid: u32,
    mode: u32,
    rdev: u64,
    flags: u64,
    sequence: u64,
    reserved: [u64; 4],
    atime: BtrfsTimespec,
    ctime: BtrfsTimespec,
    mtime: BtrfsTimespec,
    otime: BtrfsTimespec,
}

#[derive(Debug, Clone)]
struct BtrfsTimespec {
    sec: u64,
    nsec: u32,
}

impl BtrfsInodeItem {
    fn parse(buf: &[u8], offset: usize) -> Option<Self> {
        if offset.checked_add(BTRFS_INODE_ITEM_SIZE)? > buf.len() {
            return None;
        }
        Some(Self {
            generation: u64_le(buf, offset)?,
            transid: u64_le(buf, offset + 8)?,
            size: u64_le(buf, offset + 16)?,
            nbytes: u64_le(buf, offset + 24)?,
            block_group: u64_le(buf, offset + 32)?,
            nlink: u32_le(buf, offset + 40)?,
            uid: u32_le(buf, offset + 44)?,
            gid: u32_le(buf, offset + 48)?,
            mode: u32_le(buf, offset + 52)?,
            rdev: u64_le(buf, offset + 56)?,
            flags: u64_le(buf, offset + 64)?,
            sequence: u64_le(buf, offset + 72)?,
            reserved: [
                u64_le(buf, offset + 80)?,
                u64_le(buf, offset + 88)?,
                u64_le(buf, offset + 96)?,
                u64_le(buf, offset + 104)?,
            ],
            atime: BtrfsTimespec {
                sec: u64_le(buf, offset + 112)?,
                nsec: u32_le(buf, offset + 120)?,
            },
            ctime: BtrfsTimespec {
                sec: u64_le(buf, offset + 124)?,
                nsec: u32_le(buf, offset + 132)?,
            },
            mtime: BtrfsTimespec {
                sec: u64_le(buf, offset + 136)?,
                nsec: u32_le(buf, offset + 144)?,
            },
            otime: BtrfsTimespec {
                sec: u64_le(buf, offset + 148)?,
                nsec: u32_le(buf, offset + 156)?,
            },
        })
    }
}

#[derive(Debug, Clone)]
struct BtrfsDirItem {
    location: BtrfsKey,
    transid: u64,
    data_len: u16,
    name_len: u16,
    type_: u8,
}

impl BtrfsDirItem {
    fn parse(buf: &[u8], offset: usize) -> Option<Self> {
        if offset.checked_add(BTRFS_DIR_ITEM_PREFIX)? > buf.len() {
            return None;
        }
        let location = BtrfsKey::parse(buf, offset)?;
        let transid = u64_le(buf, offset + 17)?;
        let data_len = u16_le(buf, offset + 25)?;
        let name_len = u16_le(buf, offset + 27)?;
        let type_ = u8_at(buf, offset + 29)?;
        Some(Self {
            location,
            transid,
            data_len,
            name_len,
            type_,
        })
    }
}

#[derive(Debug, Clone)]
struct BtrfsExtentItem {
    generation: u64,
    ram_bytes: u64,
}

impl BtrfsExtentItem {
    fn parse(buf: &[u8], offset: usize) -> Option<Self> {
        if offset + 16 > buf.len() {
            return None;
        }
        Some(Self {
            generation: u64_le(buf, offset)?,
            ram_bytes: u64_le(buf, offset + 8)?,
        })
    }
}

pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    if volume.length < BTRFS_SUPERBLOCK_OFFSET + BTRFS_SUPERBLOCK_SIZE {
        return None;
    }
    let buf = read_at_volume(src, volume, BTRFS_SUPERBLOCK_OFFSET, BTRFS_SUPERBLOCK_SIZE).ok()?;
    if buf.len() < BTRFS_SUPERBLOCK_SIZE as usize
        || buf.get(BTRFS_MAGIC_OFFSET..BTRFS_MAGIC_OFFSET + BTRFS_MAGIC.len()) != Some(BTRFS_MAGIC)
    {
        return None;
    }

    let sb = BtrfsSuperblock::parse(src, volume).ok()?;
    let mut details = std::collections::BTreeMap::new();
    details.insert("sectorsize".into(), sb.sectorsize.to_string());
    details.insert("nodesize".into(), sb.nodesize.to_string());
    details.insert("leafsize".into(), sb.leafsize.to_string());
    details.insert("stripesize".into(), sb.stripesize.to_string());
    details.insert("root_objectid".into(), sb.root.to_string());
    details.insert("chunk_root".into(), sb.chunk_root.to_string());
    details.insert("generation".into(), sb.generation.to_string());
    details.insert("total_bytes".into(), sb.total_bytes.to_string());
    details.insert("bytes_used".into(), sb.bytes_used.to_string());

    let mut warnings = sb.warnings.clone();
    warnings.push(
        "Btrfs metadata recovery is experimental; extent tree and device tree not fully parsed"
            .into(),
    );

    Some(FsInfo {
        kind: FsKind::Btrfs,
        label: None,
        cluster_size: Some(sb.sectorsize as u64),
        details,
        warnings,
    })
}

pub fn scan(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    let sb = match BtrfsSuperblock::parse(src, volume) {
        Ok(sb) => sb,
        Err(_) => {
            return Ok(FsSummary {
                warnings: vec!["failed to parse Btrfs superblock".into()],
                ..Default::default()
            });
        }
    };

    let mut summary = FsSummary::new(FsKind::Btrfs, None);
    let mut path_map: HashMap<u64, String> = HashMap::new();
    path_map.insert(sb.root_dir_objectid, "/".to_string());

    let nodesize = sb.nodesize as usize;
    let volume_offset = volume.offset;
    let block_size = sb.sectorsize as u64;

    let mut visited = std::collections::HashSet::new();
    let mut stack = vec![sb.root];
    let mut names: HashMap<u64, String> = HashMap::new();

    while let Some(tree_bytenr) = stack.pop() {
        if options.is_cancelled() {
            summary.truncated = true;
            break;
        }
        if !visited.insert(tree_bytenr) {
            continue;
        }
        if summary.emitted as usize >= options.max_candidates {
            summary.truncated = true;
            break;
        }

        let node_offset = tree_bytenr;
        let Some(node_end) = node_offset.checked_add(nodesize as u64) else {
            continue;
        };
        if node_end > volume.length {
            continue;
        }
        let buf = read_at_volume(src, volume, node_offset, nodesize as u64)?;
        let header = match BtrfsLeafHeader::parse(&buf) {
            Some(h) => h,
            None => continue,
        };

        if header.level == 0 {
            let Some(item_table_end) = (header.nritems as usize)
                .checked_mul(BTRFS_ITEM_SIZE)
                .and_then(|items| BTRFS_HEADER_SIZE.checked_add(items))
            else {
                continue;
            };
            if item_table_end > buf.len() {
                continue;
            }
            for index in 0..header.nritems {
                if options.is_cancelled() {
                    summary.truncated = true;
                    break;
                }
                if summary.emitted as usize >= options.max_candidates {
                    summary.truncated = true;
                    break;
                }
                let Some(offset) = (index as usize)
                    .checked_mul(BTRFS_ITEM_SIZE)
                    .and_then(|items| BTRFS_HEADER_SIZE.checked_add(items))
                else {
                    break;
                };
                let item = match BtrfsItem::parse(&buf, offset) {
                    Some(item) => item,
                    None => break,
                };

                let Some(data_start) = BTRFS_HEADER_SIZE.checked_add(item.data_offset as usize)
                else {
                    continue;
                };
                let Some(data_end) = data_start.checked_add(item.data_size as usize) else {
                    continue;
                };
                if data_start < item_table_end || data_end > buf.len() {
                    continue;
                }
                let data = &buf[data_start..data_end];

                match item.key.type_ {
                    BTRFS_INODE_ITEM_KEY => {
                        if let Some(inode) = BtrfsInodeItem::parse(data, 0) {
                            if inode.nlink == 0 || options.include_live {
                                summary.deleted_entries += if inode.nlink == 0 { 1 } else { 0 };
                                summary.live_entries += if inode.nlink > 0 { 1 } else { 0 };

                                let (path, name) =
                                    btrfs_display_location(&path_map, &names, &inode, &item.key);
                                emit_btrfs_candidate(
                                    sink,
                                    &mut summary,
                                    &name,
                                    &path,
                                    &inode,
                                    volume_offset,
                                    block_size,
                                    item.key.objectid,
                                    inode.nlink == 0,
                                )?;
                            }
                        }
                    }
                    BTRFS_DIR_ITEM_KEY | BTRFS_DIR_INDEX_KEY => {
                        if let Some(dir_item) = BtrfsDirItem::parse(data, 0) {
                            let name_len = dir_item.name_len as usize;
                            let Some(name_end) = BTRFS_DIR_ITEM_PREFIX.checked_add(name_len) else {
                                continue;
                            };
                            if name_end > data.len() {
                                continue;
                            }
                            let name_bytes = &data[BTRFS_DIR_ITEM_PREFIX..name_end];
                            if let Ok(name) = std::str::from_utf8(name_bytes) {
                                let parent_path = path_map
                                    .get(&item.key.objectid)
                                    .cloned()
                                    .unwrap_or_else(|| "/".to_string());
                                let full_path = if parent_path == "/" {
                                    format!("/{name}")
                                } else {
                                    format!("{parent_path}/{name}")
                                };
                                path_map.insert(dir_item.location.objectid, full_path);
                                names.insert(dir_item.location.objectid, name.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
        } else {
            let Some(ptr_table_end) = (header.nritems as usize)
                .checked_mul(BTRFS_KEY_PTR_SIZE)
                .and_then(|ptrs| BTRFS_HEADER_SIZE.checked_add(ptrs))
            else {
                continue;
            };
            if ptr_table_end > buf.len() {
                continue;
            }
            for index in 0..header.nritems {
                let Some(ptr_off) = (index as usize)
                    .checked_mul(BTRFS_KEY_PTR_SIZE)
                    .and_then(|ptrs| BTRFS_HEADER_SIZE.checked_add(ptrs))
                else {
                    break;
                };
                // struct btrfs_key_ptr: disk_key(17) + blockptr(8) + generation(8).
                let Some(blockptr_off) = ptr_off.checked_add(17) else {
                    break;
                };
                let Some(child_bytenr) = u64_le(&buf, blockptr_off) else {
                    break;
                };
                if child_bytenr != 0 {
                    stack.push(child_bytenr);
                }
            }
        }
    }

    Ok(summary)
}

fn btrfs_display_location(
    path_map: &HashMap<u64, String>,
    names: &HashMap<u64, String>,
    inode: &BtrfsInodeItem,
    key: &BtrfsKey,
) -> (String, String) {
    if let Some(name) = names.get(&key.objectid) {
        if let Some(full_path) = path_map.get(&key.objectid) {
            if let Some((parent, _)) = full_path.rsplit_once('/') {
                return (
                    if parent.is_empty() { "/" } else { parent }.to_string(),
                    name.clone(),
                );
            }
        }
        return ("/".to_string(), name.clone());
    }
    (
        build_btrfs_path(path_map, inode.flags, key.objectid),
        format!("inode_{}", key.objectid),
    )
}

fn build_btrfs_path(path_map: &HashMap<u64, String>, flags: u64, objectid: u64) -> String {
    if flags & 0x1 != 0 {
        // Subvolume
        return format!("/subvol_{}", objectid);
    }
    path_map
        .get(&objectid)
        .cloned()
        .unwrap_or_else(|| format!("/inode_{}", objectid))
}

#[allow(clippy::too_many_arguments)]
fn emit_btrfs_candidate(
    sink: &mut dyn CandidateSink,
    summary: &mut FsSummary,
    name: &str,
    path: &str,
    inode: &BtrfsInodeItem,
    _volume_offset: u64,
    _block_size: u64,
    inode_id: u64,
    is_deleted: bool,
) -> Result<()> {
    let total_size = inode.size;
    let data_location = if total_size == 0 {
        DataLocation::resident(Vec::new())
    } else {
        // This scanner has not resolved the inode's file extent items to
        // physical addresses. Never pretend that the bytes start at source
        // offset zero merely because the inode itself was parsed.
        DataLocation::None
    };

    let confidence = if total_size != 0 {
        Confidence::new(
            ConfidenceLabel::Unverified,
            20,
            vec![
                if is_deleted {
                    "Btrfs inode with nlink=0 (deleted)".into()
                } else {
                    "Btrfs live inode from tree".into()
                },
                "file extents are not mapped; content location is unavailable".into(),
            ],
        )
    } else if is_deleted {
        Confidence::new(
            ConfidenceLabel::Verified,
            75,
            vec![
                "Btrfs inode with nlink=0 (deleted)".into(),
                "zero-length inode has no data extents".into(),
            ],
        )
    } else {
        Confidence::new(
            ConfidenceLabel::Verified,
            90,
            vec![
                "Btrfs live inode from tree".into(),
                "zero-length inode has no data extents".into(),
            ],
        )
    };

    let mut candidate = Candidate::new(
        name.to_string(),
        total_size,
        "file",
        data_location,
        RecoveryMethod::Metadata,
        confidence,
        "btrfs",
    );
    candidate.path = path.to_string();
    candidate.complete = total_size == 0;
    candidate.state = if is_deleted {
        EntryState::Deleted
    } else {
        EntryState::Live
    };
    candidate.modified = Some(btrfs_time_to_iso(inode.mtime.sec, inode.mtime.nsec));
    candidate.accessed = Some(btrfs_time_to_iso(inode.atime.sec, inode.atime.nsec));
    candidate.created = Some(btrfs_time_to_iso(inode.otime.sec, inode.otime.nsec));
    candidate.mode = Some(inode.mode as u16);
    candidate.record_id = Some(format!("btrfs_inode_{}", inode_id));

    sink.emit(candidate)?;
    summary.emitted += 1;
    Ok(())
}

fn btrfs_time_to_iso(sec: u64, nsec: u32) -> String {
    if sec == 0 {
        return "1970-01-01T00:00:00Z".to_string();
    }
    crate::util::unix_to_iso_nanos(sec as i64, nsec)
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::VecSink;
    use crate::source::BufferSource;

    const SUPERBLOCK: usize = 0x10000;
    const LEAF: usize = 0x20000;
    const INTERNAL: usize = 0x20000;
    const SECOND_LEAF: usize = 0x21000;

    fn put_u16(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(buf: &mut [u8], offset: usize, value: u64) {
        buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn write_superblock(bytes: &mut [u8], root: u64) {
        let total_len = bytes.len() as u64;
        let sb = &mut bytes[SUPERBLOCK..SUPERBLOCK + 4096];
        put_u64(sb, 0x30, SUPERBLOCK as u64);
        sb[0x40..0x48].copy_from_slice(BTRFS_MAGIC);
        put_u64(sb, 0x48, 1);
        put_u64(sb, 0x50, root);
        put_u64(sb, 0x70, total_len);
        put_u64(sb, 0x80, 256);
        put_u64(sb, 0x88, 1);
        put_u32(sb, 0x90, 4096);
        put_u32(sb, 0x94, 4096);
        put_u32(sb, 0x98, 4096);
        put_u32(sb, 0x9C, 4096);
    }

    fn write_header(bytes: &mut [u8], node: usize, bytenr: u64, nritems: u32, level: u8) {
        let head = &mut bytes[node..node + BTRFS_HEADER_SIZE];
        put_u64(head, 48, bytenr);
        put_u64(head, 80, 1);
        put_u64(head, 88, 1);
        put_u32(head, 96, nritems);
        head[100] = level;
    }

    fn write_item(
        bytes: &mut [u8],
        node: usize,
        index: usize,
        objectid: u64,
        type_: u8,
        offset: u64,
        data_offset: u32,
        data_size: u32,
    ) {
        let item = node + BTRFS_HEADER_SIZE + index * BTRFS_ITEM_SIZE;
        put_u64(bytes, item, objectid);
        bytes[item + 8] = type_;
        put_u64(bytes, item + 9, offset);
        put_u32(bytes, item + 17, data_offset);
        put_u32(bytes, item + 21, data_size);
    }

    fn write_inode(bytes: &mut [u8], at: usize) {
        put_u64(bytes, at, 1);
        put_u64(bytes, at + 8, 1);
        put_u32(bytes, at + 40, 0); // nlink = 0 => deleted
        put_u32(bytes, at + 44, 1000);
        put_u32(bytes, at + 48, 1000);
        put_u32(bytes, at + 52, 0o100644);
        put_u64(bytes, at + 112, 1_704_067_200);
        put_u64(bytes, at + 124, 1_704_067_200);
        put_u64(bytes, at + 136, 1_704_067_200);
        put_u64(bytes, at + 148, 1_704_067_200);
    }

    fn write_leaf(bytes: &mut [u8], node: usize) {
        write_header(bytes, node, node as u64, 2, 0);

        let name = b"deleted.txt";
        let dir_size = BTRFS_DIR_ITEM_PREFIX + name.len();
        let inode_offset = 4096 - BTRFS_HEADER_SIZE - BTRFS_INODE_ITEM_SIZE;
        let dir_offset = inode_offset - dir_size;

        // DIR_ITEM key (parent objectid 256, type 84) sorts before the child
        // inode key (objectid 257, type 1), so the name is known when the
        // inode is emitted.
        write_item(
            bytes,
            node,
            0,
            256,
            BTRFS_DIR_ITEM_KEY,
            0,
            dir_offset as u32,
            dir_size as u32,
        );
        write_item(
            bytes,
            node,
            1,
            257,
            BTRFS_INODE_ITEM_KEY,
            0,
            inode_offset as u32,
            BTRFS_INODE_ITEM_SIZE as u32,
        );

        let dir = node + BTRFS_HEADER_SIZE + dir_offset;
        put_u64(bytes, dir, 257);
        bytes[dir + 8] = BTRFS_INODE_ITEM_KEY;
        put_u64(bytes, dir + 17, 1);
        put_u16(bytes, dir + 27, name.len() as u16);
        bytes[dir + 29] = 1; // regular file
        bytes[dir + BTRFS_DIR_ITEM_PREFIX..dir + BTRFS_DIR_ITEM_PREFIX + name.len()]
            .copy_from_slice(name);

        write_inode(bytes, node + BTRFS_HEADER_SIZE + inode_offset);
    }

    fn scan_image(bytes: Vec<u8>) -> (VecSink, FsSummary) {
        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        let summary = scan(&src, &volume, &options, &mut sink).unwrap();
        (sink, summary)
    }

    #[test]
    fn parses_leaf_item_and_directory_layout() {
        let mut bytes = vec![0u8; LEAF + 4096];
        write_superblock(&mut bytes, LEAF as u64);
        write_leaf(&mut bytes, LEAF);

        let (sink, summary) = scan_image(bytes);
        assert_eq!(summary.deleted_entries, 1);
        assert_eq!(sink.items.len(), 1);
        let candidate = &sink.items[0];
        assert_eq!(candidate.name, "deleted.txt");
        assert_eq!(candidate.display_path(), "deleted.txt");
        assert_eq!(candidate.size, 0);
        assert_eq!(candidate.state, EntryState::Deleted);
        assert_eq!(
            candidate.mode,
            Some(0o100644u32 as u16),
            "mode is stored as a u16 candidate field"
        );
    }

    #[test]
    fn follows_internal_key_pointer_stride() {
        let mut bytes = vec![0u8; SECOND_LEAF + 4096];
        write_superblock(&mut bytes, INTERNAL as u64);
        write_header(&mut bytes, INTERNAL, INTERNAL as u64, 1, 1);
        let ptr = INTERNAL + BTRFS_HEADER_SIZE;
        put_u64(&mut bytes, ptr, 256);
        bytes[ptr + 8] = BTRFS_INODE_ITEM_KEY;
        put_u64(&mut bytes, ptr + 17, SECOND_LEAF as u64);
        put_u64(&mut bytes, ptr + 25, 1);
        write_leaf(&mut bytes, SECOND_LEAF);

        let (sink, summary) = scan_image(bytes);
        assert_eq!(summary.deleted_entries, 1);
        assert_eq!(sink.items.len(), 1);
        assert_eq!(sink.items[0].display_path(), "deleted.txt");
    }

    #[test]
    fn crafted_root_bytenr_does_not_overflow() {
        let mut bytes = vec![0u8; LEAF + 4096];
        write_superblock(&mut bytes, u64::MAX);
        let (sink, summary) = scan_image(bytes);
        assert!(sink.items.is_empty());
        assert_eq!(summary.deleted_entries, 0);
    }

    #[test]
    fn crafted_item_offsets_are_rejected_without_panicking() {
        let mut bytes = vec![0u8; LEAF + 4096];
        write_superblock(&mut bytes, LEAF as u64);
        write_leaf(&mut bytes, LEAF);
        // Second item: the deleted inode. Point its payload past the node.
        let inode_item = LEAF + BTRFS_HEADER_SIZE + BTRFS_ITEM_SIZE;
        put_u32(&mut bytes, inode_item + 17, u32::MAX);

        let (sink, summary) = scan_image(bytes);
        assert!(sink.items.is_empty());
        assert_eq!(summary.deleted_entries, 0);
    }

    #[test]
    fn crafted_item_counts_are_rejected_without_panicking() {
        let mut leaf = vec![0u8; LEAF + 4096];
        write_superblock(&mut leaf, LEAF as u64);
        write_header(&mut leaf, LEAF, LEAF as u64, u32::MAX, 0);
        let (sink, summary) = scan_image(leaf);
        assert!(sink.items.is_empty());
        assert_eq!(summary.deleted_entries, 0);

        let mut internal = vec![0u8; SECOND_LEAF + 4096];
        write_superblock(&mut internal, INTERNAL as u64);
        write_header(&mut internal, INTERNAL, INTERNAL as u64, u32::MAX, 1);
        let (sink, summary) = scan_image(internal);
        assert!(sink.items.is_empty());
        assert_eq!(summary.deleted_entries, 0);
    }
}
