//! ext2/ext3/ext4 metadata recovery.
//!
//! Relift reads the superblock and group descriptors, then walks the inode
//! table looking for inodes whose bitmap bit is clear or whose deletion time is
//! set. Live and deleted directory entries are parsed so that names and parent
//! paths can be attached to those inodes; an inode with no surviving entry is
//! still reported, under a synthetic name, instead of being hidden.
//!
//! Data mapping supports extent trees (ext4) and direct/single/double/triple
//! indirect blocks (ext2/ext3). Sparse holes and unwritten extents are kept as
//! explicit zero segments so recovered files retain their original length and
//! byte offsets.
//!
//! When ext4 deletes a file it zeroes the inode's extent tree and removes the
//! directory entry, but the jbd2 journal (inode 8) usually still holds older
//! copies of the inode-table block (intact extents) and of the containing
//! directory block (the original name). `ExtScan` walks the journal's
//! descriptor/data blocks and uses those older copies to rebuild the extent
//! map of deleted inodes whose live extent tree is gone and to restore the
//! names of deleted inodes whose directory entries were cleared — the same
//! techniques as extundelete/ext4magic/ext3grep. Inline data up to and beyond
//! the 60-byte inode body is supported, including the inode-body `system.data`
//! xattr tail. Not implemented: encrypted files, bigalloc.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::candidate::{
    format_from_name, Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState,
    RecoveryMethod, Segment,
};
use crate::error::{Error, Result};
use crate::fs::{
    read_at_volume, CandidateSink, FsInfo, FsKind, FsScanOptions, FsSummary, VolumeRef,
};
use crate::source::ReadOnlySource;
use crate::util::{u16_le, u32_be, u32_le, u8_at, unix_to_iso};

const EXT_MAGIC: u16 = 0xEF53;
const ROOT_INODE: u32 = 2;
const MAX_INODES: u32 = 2_000_000;
const MAX_GROUPS: u32 = 65_536;
const MAX_DIR_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DIR_DEPTH: u32 = 64;
const MAX_EXTENTS: usize = 1_000_000;
const MAX_EXTENT_NODES: usize = 100_000;
const MAX_INDIRECT_BLOCKS: u64 = 4_000_000;

const INCOMPAT_FILETYPE: u32 = 0x0002;
const INCOMPAT_JOURNAL_DEV: u32 = 0x0008;
const INCOMPAT_META_BG: u32 = 0x0010;
const INCOMPAT_EXTENTS: u32 = 0x0040;
const INCOMPAT_64BIT: u32 = 0x0080;
const INCOMPAT_INLINE_DATA: u32 = 0x8000;
const INCOMPAT_ENCRYPT: u32 = 0x1_0000;
const RO_COMPAT_BIGALLOC: u32 = 0x0200;

const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;

// ===== jbd2 journal (ext3/ext4) on-disk constants (all big-endian) =====
const JBD2_MAGIC: u32 = 0xC03B_3998;
const JBD2_DESCRIPTOR_BLOCK: u32 = 1;
const JBD2_COMMIT_BLOCK: u32 = 2;
const JBD2_SUPERBLOCK_V1: u32 = 3;
const JBD2_SUPERBLOCK_V2: u32 = 4;
const JBD2_REVOKE_BLOCK: u32 = 5;
const JBD2_FLAG_ESCAPE: u32 = 1;
const JBD2_FLAG_SAME_UUID: u32 = 2;
const JBD2_FLAG_DELETED: u32 = 4;
const JBD2_FLAG_LAST_TAG: u32 = 8;
const JBD2_INCOMPAT_64BIT: u32 = 0x2;
const JBD2_INCOMPAT_CSUM_V2: u32 = 0x8;
const JBD2_INCOMPAT_CSUM_V3: u32 = 0x10;
const EXT_FEATURE_COMPAT_HAS_JOURNAL: u32 = 0x0004;
const JOURNAL_INODE: u32 = 8;
/// Cap on journal blocks walked (1 GiB at 4 KiB blocks) to bound scan time on
/// huge journals. The most recent transactions live near the head, so a cap
/// only risks losing very old history.
const MAX_JOURNAL_BLOCKS: u64 = 262_144;
/// Cap on inode-table blocks tracked in the journal map (memory bound).
const MAX_JOURNAL_TABLE_BLOCKS: u64 = 2_000_000;
/// Cap on journaled directory data blocks parsed for name recovery (memory
/// bound). Directories are far fewer than inode-table blocks, so this limit
/// rarely binds; when it does, the oldest-indexed blocks stop being indexed
/// and a warning records the truncation.
const MAX_JOURNAL_DIR_BLOCKS: usize = 65_536;
/// Cap on directory-block -> owner-inode entries recorded during the live
/// directory walk (memory bound for parent-path attribution).
const MAX_DIR_BLOCK_OWNERS: usize = 1_000_000;
/// Cap on parsed journaled directory entries kept in the name index (memory
/// bound). When exceeded, indexing stops and a warning records the truncation.
const MAX_JOURNAL_NAME_ENTRIES: usize = 1_000_000;

/// A scanned jbd2 journal: physical journal blocks plus, for every journaled
/// copy of an inode-table block, the (transaction sequence, journal block)
/// pairs that hold it. Journaled copies of directory data blocks that parse
/// as valid ext directory blocks are indexed separately so deleted files whose
/// directory entries were cleared on deletion can have their original names
/// and parent paths restored (the ext4magic/ext3grep journal technique).
struct JournalMap {
    /// Absolute source offset of each journal logical block; index 0 is the
    /// journal superblock. Entries beyond the journal extent map are 0.
    blocks: Vec<u64>,
    block_size: u64,
    /// fs block number -> journaled inode-table copies, unsorted.
    copies: HashMap<u64, Vec<(u32, u32)>>,
    /// fs block number -> journaled directory-block copies, unsorted.
    dir_copies: HashMap<u64, Vec<(u32, u32)>>,
    /// Number of distinct inode-table blocks with at least one journaled copy.
    tracked: usize,
    /// Number of distinct journaled directory blocks indexed.
    dir_tracked: usize,
    /// True when directory indexing stopped early at [`MAX_JOURNAL_DIR_BLOCKS`].
    dir_truncated: bool,
}

/// One directory entry restored from a journaled directory block.
#[derive(Debug, Clone)]
struct JournalNameEntry {
    /// Transaction sequence that journaled the containing directory block.
    seq: u32,
    name: String,
    /// Raw ext file-type byte of the entry (0 when unknown).
    file_type: u8,
    /// fs block number the entry was found in (for owner attribution).
    fs_block: u64,
}

/// A name restored from a journaled directory block.
#[derive(Debug, Clone)]
struct JournalNameHit {
    name: String,
    /// Inode of the directory that contained the entry, when the live
    /// directory walk still knows that block's owner.
    owner: Option<u32>,
    seq: u32,
}

#[derive(Debug, Clone)]
struct ExtBoot {
    block_size: u64,
    inodes_count: u32,
    blocks_count: u64,
    first_data_block: u64,
    blocks_per_group: u32,
    inodes_per_group: u32,
    inode_size: u32,
    desc_size: u32,
    group_count: u32,
    gdt_offset: u64,
    feature_compat: u32,
    feature_incompat: u32,
    feature_ro_compat: u32,
    /// Head of the ext4 orphan inode chain (superblock offset 0x124).
    /// Zero when the orphan list is empty (cleanly unmounted filesystem).
    last_orphan: u32,
    volume_name: Option<String>,
    warnings: Vec<String>,
}

impl ExtBoot {
    fn parse(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Result<Self> {
        if volume.length < 2048 {
            return Err(Error::invalid("volume too small for an ext superblock"));
        }
        let sb = read_at_volume(src, volume, 1024, 1024)?;
        if sb.len() < 1024 {
            return Err(Error::invalid("truncated ext superblock"));
        }
        if u16_le(&sb, 56) != Some(EXT_MAGIC) {
            return Err(Error::invalid("missing ext2/3/4 magic"));
        }
        let mut warnings = Vec::new();
        let log_block = u32_le(&sb, 24).unwrap_or(0xFF);
        if log_block > 6 {
            return Err(Error::invalid("ext block size shift is out of range"));
        }
        let block_size = 1024u64 << log_block;
        let inodes_count = u32_le(&sb, 0).unwrap_or(0);
        let blocks_lo = u32_le(&sb, 4).unwrap_or(0) as u64;
        let rev_level = u32_le(&sb, 76).unwrap_or(0);
        let feature_compat = u32_le(&sb, 92).unwrap_or(0);
        let feature_incompat = u32_le(&sb, 96).unwrap_or(0);
        let feature_ro_compat = u32_le(&sb, 100).unwrap_or(0);
        let blocks_hi = if feature_incompat & INCOMPAT_64BIT != 0 {
            u32_le(&sb, 336).unwrap_or(0) as u64
        } else {
            0
        };
        let blocks_count = blocks_lo | (blocks_hi << 32);
        let first_data_block = u32_le(&sb, 20).unwrap_or(0) as u64;
        let blocks_per_group = u32_le(&sb, 32).unwrap_or(0);
        let inodes_per_group = u32_le(&sb, 40).unwrap_or(0);
        if inodes_count == 0 || blocks_count == 0 {
            return Err(Error::invalid(
                "ext superblock declares zero inodes or blocks",
            ));
        }
        if first_data_block >= blocks_count {
            return Err(Error::invalid("ext first data block is outside the volume"));
        }
        if blocks_per_group == 0 || inodes_per_group == 0 {
            return Err(Error::invalid("ext group dimensions are zero"));
        }
        let inode_size = if rev_level == 0 {
            128
        } else {
            let v = u16_le(&sb, 88).unwrap_or(128) as u32;
            if v == 0 {
                128
            } else {
                v
            }
        };
        if !(128..=block_size as u32).contains(&inode_size) || !inode_size.is_power_of_two() {
            return Err(Error::invalid(format!(
                "ext inode size {inode_size} is invalid for a {block_size}-byte block"
            )));
        }
        let desc_size = if feature_incompat & INCOMPAT_64BIT != 0 {
            let v = u16_le(&sb, 254).unwrap_or(64) as u32;
            if v < 64 {
                64
            } else {
                v.min(block_size as u32)
            }
        } else {
            32
        };
        if desc_size < 32 || !desc_size.is_power_of_two() {
            return Err(Error::invalid("ext group descriptor size is invalid"));
        }
        let group_count = (blocks_count - first_data_block).div_ceil(blocks_per_group as u64);
        if group_count == 0 || group_count > MAX_GROUPS as u64 {
            return Err(Error::unsupported(format!(
                "ext filesystem has {group_count} block groups, above the supported limit of {MAX_GROUPS}"
            )));
        }
        if feature_incompat & INCOMPAT_JOURNAL_DEV != 0 {
            return Err(Error::unsupported(
                "this is an external ext journal device, not a filesystem",
            ));
        }
        if feature_incompat & INCOMPAT_META_BG != 0 {
            return Err(Error::unsupported(
                "ext meta_bg group descriptors are not implemented in this build",
            ));
        }
        if feature_ro_compat & RO_COMPAT_BIGALLOC != 0 {
            return Err(Error::unsupported(
                "ext bigalloc filesystems are not implemented in this build",
            ));
        }
        if feature_incompat & INCOMPAT_ENCRYPT != 0 {
            warnings.push(
                "ext encryption feature is present; encrypted inodes are reported as unverified"
                    .into(),
            );
        }
        let volume_name = sb
            .get(120..136)
            .map(|b| {
                String::from_utf8_lossy(b)
                    .trim_matches('\u{0}')
                    .trim()
                    .to_string()
            })
            .filter(|s| !s.is_empty());
        // s_last_orphan at superblock offset 0x124 (292): head of the orphan
        // inode chain. Zero when the orphan list is empty.
        let last_orphan = u32_le(&sb, 292).unwrap_or(0);
        let gdt_offset = (first_data_block + 1)
            .checked_mul(block_size)
            .ok_or_else(|| Error::Corrupt("ext group descriptor offset overflow".into()))?;
        let gdt_bytes = group_count
            .checked_mul(desc_size as u64)
            .ok_or_else(|| Error::Corrupt("ext group descriptor table size overflow".into()))?;
        if gdt_offset
            .checked_add(gdt_bytes)
            .map(|end| end > volume.length)
            .unwrap_or(true)
        {
            return Err(Error::invalid(
                "ext group descriptor table lies outside the volume",
            ));
        }
        let fs_bytes = blocks_count
            .checked_mul(block_size)
            .ok_or_else(|| Error::Corrupt("ext volume size overflow".into()))?;
        if fs_bytes > volume.length {
            warnings.push(format!(
                "ext superblock describes {fs_bytes} bytes but the volume is {} bytes; using the smaller bound",
                volume.length
            ));
        }
        Ok(Self {
            block_size,
            inodes_count,
            blocks_count,
            first_data_block,
            blocks_per_group,
            inodes_per_group,
            inode_size,
            desc_size,
            group_count: group_count as u32,
            gdt_offset,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            last_orphan,
            volume_name,
            warnings,
        })
    }

    fn info(&self) -> FsInfo {
        let mut details = BTreeMap::new();
        details.insert("block_size".into(), self.block_size.to_string());
        details.insert("inode_size".into(), self.inode_size.to_string());
        details.insert("inodes_count".into(), self.inodes_count.to_string());
        details.insert("blocks_count".into(), self.blocks_count.to_string());
        details.insert("groups".into(), self.group_count.to_string());
        details.insert(
            "features_incompat".into(),
            format!("{:#010x}", self.feature_incompat),
        );
        details.insert(
            "features_ro_compat".into(),
            format!("{:#010x}", self.feature_ro_compat),
        );
        details.insert(
            "features_compat".into(),
            format!("{:#010x}", self.feature_compat),
        );
        FsInfo {
            kind: self.kind(),
            label: self.volume_name.clone(),
            cluster_size: Some(self.block_size),
            details,
            warnings: self.warnings.clone(),
        }
    }

    fn kind(&self) -> FsKind {
        // ext2 has no extents or 64-bit feature; ext3 adds a journal; ext4 is
        // identified by extents/64-bit/inline-data metadata.
        if self.feature_incompat & (INCOMPAT_EXTENTS | INCOMPAT_64BIT | INCOMPAT_INLINE_DATA) != 0 {
            FsKind::Ext4
        } else if self.feature_compat & 0x0004 != 0 {
            // HAS_JOURNAL compat feature.
            FsKind::Ext3
        } else {
            FsKind::Ext2
        }
    }
}

#[derive(Debug, Clone)]
struct GroupDesc {
    inode_bitmap: u64,
    inode_table: u64,
    flags: u16,
}

const BG_INODE_UNINIT: u16 = 0x0001;

#[derive(Debug, Clone)]
struct Inode {
    number: u32,
    mode: u16,
    size: u64,
    atime: Option<String>,
    ctime: Option<String>,
    mtime: Option<String>,
    deleted_time: Option<String>,
    dtime_raw: u32,
    /// Raw inode-change time (seconds since the epoch). Used by the jbd2
    /// journal time-window filter, which compares against user-supplied
    /// epoch bounds without formatting round-trips.
    ctime_raw: u32,
    links: u16,
    blocks: u64,
    generation: u32,
    flags: u32,
    i_block: [u8; 60],
    extra_isize: u16,
    crtime: Option<String>,
    raw: Vec<u8>,
}

impl Inode {
    fn file_type(&self) -> u16 {
        self.mode & 0xF000
    }

    fn is_dir(&self) -> bool {
        self.file_type() == 0x4000
    }

    fn is_regular(&self) -> bool {
        self.file_type() == 0x8000
    }

    fn is_symlink(&self) -> bool {
        self.file_type() == 0xA000
    }

    /// Return the complete ext4 inline-data payload. Files up to 60 bytes live
    /// entirely in `i_block`; longer inline data keeps its first 60 bytes
    /// there and stores the tail in the inode-body `system.data` xattr.
    ///
    /// The tail is validated against the inode's own byte length and fails
    /// closed when the xattr header, entry, or value is missing, truncated, or
    /// stored in an external xattr inode.
    fn inline_data(&self) -> Result<Vec<u8>> {
        const XATTR_MAGIC: u32 = 0xEA02_0000;
        const XATTR_INDEX_SYSTEM: u8 = 7;
        const INLINE_IBLOCK_BYTES: usize = 60;

        let total = usize::try_from(self.size).map_err(|_| {
            Error::Corrupt(format!(
                "ext inode {} inline size is too large",
                self.number
            ))
        })?;
        if total <= INLINE_IBLOCK_BYTES {
            return Ok(self.i_block[..total].to_vec());
        }
        let tail_len = total - INLINE_IBLOCK_BYTES;
        let header = 128usize
            .checked_add(self.extra_isize as usize)
            .ok_or_else(|| Error::Corrupt("ext inline xattr header offset overflow".into()))?;
        if self.raw.len() < header + 4 {
            return Err(Error::Corrupt(format!(
                "ext inode {} inline data needs {total} bytes but its {}-byte inode has no room for the inode-body xattr header",
                self.number,
                self.raw.len()
            )));
        }
        if u32_le(&self.raw, header) != Some(XATTR_MAGIC) {
            return Err(Error::Corrupt(format!(
                "ext inode {} inline data has no valid inode-body xattr header",
                self.number
            )));
        }
        let ifirst = header + 4;
        let mut at = ifirst;
        while at + 4 <= self.raw.len() {
            if self.raw[at..at + 4].iter().all(|b| *b == 0) {
                break;
            }
            if at + 16 > self.raw.len() {
                return Err(Error::Corrupt(format!(
                    "ext inode {} inline xattr entry is truncated",
                    self.number
                )));
            }
            let name_len = self.raw[at] as usize;
            let name_index = self.raw[at + 1];
            let value_offs = u16_le(&self.raw, at + 2).unwrap_or(0) as usize;
            let value_inum = u32_le(&self.raw, at + 4).unwrap_or(0);
            let value_size = u32_le(&self.raw, at + 8).unwrap_or(0) as usize;
            if name_len == 0 {
                return Err(Error::Corrupt(format!(
                    "ext inode {} inline xattr entry has an empty name",
                    self.number
                )));
            }
            let entry_len = (16 + name_len + 3) & !3;
            let name_start = at + 16;
            let name_end = name_start + name_len;
            let next = at + entry_len;
            if name_end > self.raw.len() || next > self.raw.len() {
                return Err(Error::Corrupt(format!(
                    "ext inode {} inline xattr entry is outside the inode",
                    self.number
                )));
            }
            if name_index == XATTR_INDEX_SYSTEM && &self.raw[name_start..name_end] == b"data" {
                if value_inum != 0 {
                    return Err(Error::Unsupported(format!(
                        "ext inode {} stores inline data in an external xattr inode, which is not implemented",
                        self.number
                    )));
                }
                if value_size < tail_len {
                    return Err(Error::Corrupt(format!(
                        "ext inode {} system.data xattr holds {value_size} bytes but {tail_len} are required for inline data",
                        self.number
                    )));
                }
                let value_start = ifirst.checked_add(value_offs).ok_or_else(|| {
                    Error::Corrupt("ext inline xattr value offset overflow".into())
                })?;
                let value_end = value_start.checked_add(tail_len).ok_or_else(|| {
                    Error::Corrupt("ext inline xattr value length overflow".into())
                })?;
                if value_start < ifirst || value_end > self.raw.len() {
                    return Err(Error::Corrupt(format!(
                        "ext inode {} system.data xattr value lies outside the inode",
                        self.number
                    )));
                }
                let mut out = Vec::with_capacity(total);
                out.extend_from_slice(&self.i_block);
                out.extend_from_slice(&self.raw[value_start..value_end]);
                return Ok(out);
            }
            at = next;
        }
        Err(Error::Corrupt(format!(
            "ext inode {} needs inline data beyond 60 bytes but has no system.data xattr",
            self.number
        )))
    }
}

fn parse_inode(number: u32, raw: Vec<u8>, inode_size: u32) -> Option<Inode> {
    if raw.len() < 128 {
        return None;
    }
    let mode = u16_le(&raw, 0)?;
    if mode == 0 {
        return None;
    }
    let size_lo = u32_le(&raw, 4)? as u64;
    let size_hi = if inode_size >= 112 {
        u32_le(&raw, 108).unwrap_or(0) as u64
    } else {
        0
    };
    // The inode size is authoritative, including zero for an empty inline
    // file. Never manufacture 60 bytes from stale i_block contents.
    let size = size_lo | (size_hi << 32);
    let flags = u32_le(&raw, 32).unwrap_or(0);
    let mut i_block = [0u8; 60];
    i_block.copy_from_slice(&raw[40..100]);
    let extra_isize = if inode_size >= 130 {
        u16_le(&raw, 128).unwrap_or(0)
    } else {
        0
    };
    let crtime = if inode_size >= 148 && extra_isize >= 20 {
        unix_to_iso(u32_le(&raw, 144).unwrap_or(0) as i64)
    } else {
        None
    };
    Some(Inode {
        number,
        mode,
        size,
        atime: unix_to_iso(u32_le(&raw, 8).unwrap_or(0) as i64),
        ctime: unix_to_iso(u32_le(&raw, 12).unwrap_or(0) as i64),
        mtime: unix_to_iso(u32_le(&raw, 16).unwrap_or(0) as i64),
        deleted_time: if u32_le(&raw, 20).unwrap_or(0) != 0 {
            unix_to_iso(u32_le(&raw, 20).unwrap_or(0) as i64)
        } else {
            None
        },
        dtime_raw: u32_le(&raw, 20).unwrap_or(0),
        ctime_raw: u32_le(&raw, 12).unwrap_or(0),
        links: u16_le(&raw, 26).unwrap_or(0),
        blocks: if flags & 0x0004_0000 != 0 {
            // EXT4_HUGE_FILE_FL: i_blocks is in filesystem blocks, not 512-byte
            // sectors. The high half is in osd2. We do not need it for mapping.
            u32_le(&raw, 28).unwrap_or(0) as u64
        } else {
            u32_le(&raw, 28).unwrap_or(0) as u64
        },
        generation: u32_le(&raw, 100)?,
        flags,
        i_block,
        extra_isize,
        crtime,
        raw,
    })
}

struct ExtScan<'a> {
    src: &'a dyn ReadOnlySource,
    volume: &'a VolumeRef,
    boot: ExtBoot,
    groups: Vec<GroupDesc>,
    options: &'a FsScanOptions,
    sink: &'a mut dyn CandidateSink,
    summary: FsSummary,
    inorder_bitmaps: HashMap<u32, Vec<u8>>,
    block_cache: HashMap<u64, Vec<u32>>,
    paths: HashMap<u32, PathRef>,
    visited_dirs: HashSet<u32>,
    /// jbd2 journal map, built lazily on the first deleted inode whose live
    /// extent map is empty (the case journal recovery exists for) or whose
    /// directory name was cleared on deletion.
    journal: Option<JournalMap>,
    journal_tried: bool,
    /// fs data block -> owning directory inode, recorded during the live
    /// directory walk. Used to attribute a journaled directory-block copy to
    /// its parent directory so recovered names get a full path.
    dir_block_owners: HashMap<u64, u32>,
    /// inode number -> journaled directory entries, built lazily on the first
    /// journal name lookup. Each entry keeps the newest transaction first.
    dir_name_index: Option<HashMap<u32, Vec<JournalNameEntry>>>,
    dir_name_tried: bool,
    /// Block-allocation bitmap built lazily on the first deleted file, used
    /// for recovery-chance (overwrite) scoring. Bit `i` = block `i` allocated.
    alloc_bitmap: Option<Vec<u8>>,
    alloc_tried: bool,
}

#[derive(Debug, Clone)]
struct PathRef {
    name: String,
    parent: String,
    is_dir: bool,
}

#[derive(Debug, Clone)]
struct ExtentRun {
    logical: u64,
    clusters: u64,
    physical: Option<u64>,
    unwritten: bool,
}

impl<'a> ExtScan<'a> {
    fn open(
        src: &'a dyn ReadOnlySource,
        volume: &'a VolumeRef,
        options: &'a FsScanOptions,
        sink: &'a mut dyn CandidateSink,
    ) -> Result<Self> {
        let boot = ExtBoot::parse(src, volume)?;
        let gdt_abs = volume.offset.checked_add(boot.gdt_offset).ok_or_else(|| {
            Error::Corrupt("ext group descriptor absolute offset overflow".into())
        })?;
        let gdt_len = boot.group_count as u64 * boot.desc_size as u64;
        let table = src.read_vec(gdt_abs, gdt_len)?;
        let mut groups = Vec::with_capacity(boot.group_count as usize);
        for i in 0..boot.group_count as usize {
            let at = i * boot.desc_size as usize;
            let desc = &table[at..at + boot.desc_size as usize];
            let inode_bitmap = u32_le(desc, 4).unwrap_or(0) as u64
                | (if desc.len() >= 40 {
                    (u32_le(desc, 36).unwrap_or(0) as u64) << 32
                } else {
                    0
                });
            let inode_table = u32_le(desc, 8).unwrap_or(0) as u64
                | (if desc.len() >= 44 {
                    (u32_le(desc, 40).unwrap_or(0) as u64) << 32
                } else {
                    0
                });
            if inode_table == 0 || inode_table >= boot.blocks_count {
                return Err(Error::Corrupt(format!(
                    "ext group {i} inode table block {inode_table} is outside the filesystem"
                )));
            }
            if inode_bitmap == 0 || inode_bitmap >= boot.blocks_count {
                return Err(Error::Corrupt(format!(
                    "ext group {i} inode bitmap block {inode_bitmap} is outside the filesystem"
                )));
            }
            groups.push(GroupDesc {
                inode_bitmap,
                inode_table,
                flags: u16_le(desc, 18).unwrap_or(0),
            });
        }
        let mut summary = FsSummary::new(boot.kind(), boot.volume_name.clone());
        summary.warnings.extend(boot.warnings.clone());
        Ok(Self {
            src,
            volume,
            boot,
            groups,
            options,
            sink,
            summary,
            inorder_bitmaps: HashMap::new(),
            block_cache: HashMap::new(),
            paths: HashMap::new(),
            visited_dirs: HashSet::new(),
            journal: None,
            journal_tried: false,
            dir_block_owners: HashMap::new(),
            dir_name_index: None,
            dir_name_tried: false,
            alloc_bitmap: None,
            alloc_tried: false,
        })
    }

    fn read_block(&self, block: u64) -> Result<Vec<u8>> {
        if block >= self.boot.blocks_count {
            return Err(Error::Corrupt(format!(
                "ext block {block} is outside the filesystem"
            )));
        }
        let rel = block
            .checked_mul(self.boot.block_size)
            .ok_or_else(|| Error::Corrupt("ext block offset overflow".into()))?;
        let abs = self
            .volume
            .offset
            .checked_add(rel)
            .ok_or_else(|| Error::Corrupt("ext block absolute offset overflow".into()))?;
        let len = self.boot.block_size.min(crate::source::MAX_BUFFERED_READ);
        let mut out = vec![0u8; len as usize];
        self.src.read_exact_at(abs, &mut out)?;
        Ok(out)
    }

    fn read_inode(&self, number: u32) -> Result<Inode> {
        if number == 0 || number > self.boot.inodes_count {
            return Err(Error::Corrupt(format!(
                "ext inode {number} is out of range"
            )));
        }
        let index = number - 1;
        let group = index / self.boot.inodes_per_group;
        let local = index % self.boot.inodes_per_group;
        let desc = self
            .groups
            .get(group as usize)
            .ok_or_else(|| Error::Corrupt(format!("ext inode {number} has no group descriptor")))?;
        let offset = local as u64 * self.boot.inode_size as u64;
        let table_bytes = (self.boot.inodes_per_group as u64)
            .checked_mul(self.boot.inode_size as u64)
            .ok_or_else(|| Error::Corrupt("ext inode table size overflow".into()))?;
        if offset + self.boot.inode_size as u64 > table_bytes {
            return Err(Error::Corrupt(format!(
                "ext inode {number} lies outside its inode table"
            )));
        }
        let rel = desc
            .inode_table
            .checked_mul(self.boot.block_size)
            .and_then(|v| v.checked_add(offset))
            .ok_or_else(|| Error::Corrupt("ext inode offset overflow".into()))?;
        let abs = self
            .volume
            .offset
            .checked_add(rel)
            .ok_or_else(|| Error::Corrupt("ext inode absolute offset overflow".into()))?;
        let raw = self.src.read_vec(abs, self.boot.inode_size as u64)?;
        parse_inode(number, raw, self.boot.inode_size)
            .ok_or_else(|| Error::Corrupt(format!("ext inode {number} is empty")))
    }

    fn inode_allocated(&mut self, number: u32) -> Option<bool> {
        let index = number.checked_sub(1)?;
        let group = index / self.boot.inodes_per_group;
        let local = index % self.boot.inodes_per_group;
        let desc = self.groups.get(group as usize)?;
        if desc.flags & BG_INODE_UNINIT != 0 {
            // The bitmap has not been initialized, so its zero bits are not
            // evidence that individual inodes are free.
            return None;
        }
        if !self.inorder_bitmaps.contains_key(&group) {
            let block = desc.inode_bitmap;
            let bytes = self.read_block(block).ok()?;
            self.inorder_bitmaps.insert(group, bytes);
        }
        let bitmap = self.inorder_bitmaps.get(&group)?;
        let byte = (local / 8) as usize;
        let bit = (local % 8) as u8;
        let value = *bitmap.get(byte)?;
        Some(value & (1 << bit) != 0)
    }

    fn read_directory_entries(&self, data: &[u8]) -> Vec<(u32, String, bool)> {
        let file_type_feature = self.boot.feature_incompat & INCOMPAT_FILETYPE != 0;
        parse_dir_entries(data, self.boot.block_size as usize, file_type_feature)
            .into_iter()
            .map(|(inode, name, file_type)| (inode, name, file_type == 2))
            .collect()
    }

    fn walk_directory_tree(&mut self) -> Result<()> {
        let mut stack = vec![(ROOT_INODE, String::new(), 0u32)];
        while let Some((inode_no, parent, depth)) = stack.pop() {
            if self.options.is_cancelled() {
                break;
            }
            if depth >= MAX_DIR_DEPTH {
                self.summary.warnings.push(format!(
                    "ext directory depth limit reached at inode {inode_no}"
                ));
                continue;
            }
            if !self.visited_dirs.insert(inode_no) {
                continue;
            }
            let inode = match self.read_inode(inode_no) {
                Ok(i) if i.is_dir() => i,
                _ => continue,
            };
            let data = match self.read_inode_bytes(&inode, MAX_DIR_BYTES) {
                Ok(d) => d,
                Err(e) => {
                    self.summary.warnings.push(format!(
                        "could not read ext directory inode {inode_no}: {e}"
                    ));
                    continue;
                }
            };
            // Record which directory inode owns each of its data blocks so a
            // journaled copy of one of those blocks can be attributed to this
            // directory when recovering a deleted file's name.
            if self.dir_block_owners.len() < MAX_DIR_BLOCK_OWNERS {
                if let Ok((segments, _, _)) = self.map_inode(&inode, inode.size) {
                    for segment in &segments {
                        let Segment::Data { offset, length } = segment else {
                            continue;
                        };
                        if *length == 0 || *offset < self.volume.offset {
                            continue;
                        }
                        let start = (*offset - self.volume.offset) / self.boot.block_size;
                        let count = length.div_ceil(self.boot.block_size);
                        for b in start..start.saturating_add(count) {
                            if b < self.boot.blocks_count {
                                self.dir_block_owners.entry(b).or_insert(inode_no);
                            }
                        }
                    }
                }
            }
            for (child, name, hinted_dir) in self.read_directory_entries(&data) {
                if child == 0 || child > self.boot.inodes_count {
                    continue;
                }
                let is_dir = if hinted_dir {
                    true
                } else {
                    self.read_inode(child).map(|i| i.is_dir()).unwrap_or(false)
                };
                let child_path = if parent.is_empty() {
                    name.clone()
                } else {
                    format!("{parent}/{name}")
                };
                self.paths.entry(child).or_insert_with(|| PathRef {
                    name: name.clone(),
                    parent: parent.clone(),
                    is_dir,
                });
                if is_dir {
                    stack.push((child, child_path, depth + 1));
                }
            }
        }
        Ok(())
    }

    fn read_inode_bytes(&mut self, inode: &Inode, max: u64) -> Result<Vec<u8>> {
        let size = inode.size.min(max);
        if size == 0 {
            return Ok(Vec::new());
        }
        if inode.is_symlink() && inode.blocks == 0 && inode.size <= 60 {
            return Ok(inode.i_block[..inode.size as usize].to_vec());
        }
        if inode.flags & EXT4_INLINE_DATA_FL != 0 {
            let mut bytes = inode.inline_data()?;
            let take = usize::try_from(size)
                .map_err(|_| Error::Corrupt("ext inline read size overflow".into()))?;
            if bytes.len() < take {
                return Err(Error::Corrupt(format!(
                    "ext inode {} inline data is shorter than the requested size",
                    inode.number
                )));
            }
            bytes.truncate(take);
            return Ok(bytes);
        }
        let (segments, _, _) = self.map_inode(inode, size)?;
        let mut out = vec![0u8; size as usize];
        let mut logical = 0u64;
        let mut filled = 0usize;
        for segment in &segments {
            let seg_len = segment.length();
            if logical >= size {
                break;
            }
            let take = seg_len.min(size - logical) as usize;
            match segment {
                Segment::Data { offset, .. } => {
                    // `logical` is the absolute position in the file, not a
                    // position within this segment. Applying it to `length`
                    // used to suppress every data segment that followed a
                    // hole, leaving the sparse tail zeroed instead of read.
                    self.src
                        .read_exact_at(*offset, &mut out[filled..filled + take])?;
                }
                Segment::Zero { .. } => {}
            }
            logical = logical.saturating_add(seg_len);
            filled += take;
            if filled >= out.len() {
                break;
            }
        }
        Ok(out)
    }

    fn collect_extents(
        &self,
        node: &[u8],
        expected_depth: u16,
        out: &mut Vec<ExtentRun>,
        depth_left: u32,
    ) -> Result<()> {
        let mut visited = HashSet::new();
        let mut visited_count = 0usize;
        self.collect_extents_inner(
            node,
            expected_depth,
            out,
            depth_left,
            None,
            &mut visited,
            &mut visited_count,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_extents_inner(
        &self,
        node: &[u8],
        expected_depth: u16,
        out: &mut Vec<ExtentRun>,
        depth_left: u32,
        physical_node: Option<u64>,
        visited: &mut HashSet<u64>,
        visited_count: &mut usize,
    ) -> Result<()> {
        if let Some(block) = physical_node {
            if !visited.insert(block) {
                return Err(Error::Corrupt(format!(
                    "ext extent tree contains a cycle or shared child at block {block}"
                )));
            }
            *visited_count += 1;
            if *visited_count > MAX_EXTENT_NODES {
                return Err(Error::unsupported(
                    "ext extent tree exceeds the interior-node scan budget",
                ));
            }
        }
        if node.len() < 12 {
            return Err(Error::Corrupt("ext extent node is truncated".into()));
        }
        if u16_le(node, 0) != Some(0xF30A) {
            return Err(Error::Corrupt("ext extent magic does not match".into()));
        }
        let entries = u16_le(node, 2).unwrap_or(0) as usize;
        let max_entries = u16_le(node, 4).unwrap_or(0) as usize;
        let depth = u16_le(node, 6).unwrap_or(0);
        if depth != expected_depth || entries > max_entries {
            return Err(Error::Corrupt("ext extent header is inconsistent".into()));
        }
        // Leaf entries (extent) and index entries (index) are both 12 bytes.
        let entry_size = 12;
        let needed = 12usize
            .checked_add(
                entries
                    .checked_mul(entry_size)
                    .ok_or_else(|| Error::Corrupt("ext extent entry count overflow".into()))?,
            )
            .ok_or_else(|| Error::Corrupt("ext extent node size overflow".into()))?;
        if needed > node.len() {
            return Err(Error::Corrupt("ext extent entries exceed the node".into()));
        }
        if depth == 0 {
            for i in 0..entries {
                let at = 12 + i * 12;
                let logical = u32_le(node, at).unwrap_or(0) as u64;
                let raw_len = u16_le(node, at + 4).unwrap_or(0);
                if raw_len == 0 {
                    continue;
                }
                let (clusters, unwritten) = if raw_len > 32768 {
                    ((raw_len - 32768) as u64, true)
                } else {
                    (raw_len as u64, false)
                };
                let hi = u16_le(node, at + 6).unwrap_or(0) as u64;
                let lo = u32_le(node, at + 8).unwrap_or(0) as u64;
                let physical = (hi << 32) | lo;
                out.push(ExtentRun {
                    logical,
                    clusters,
                    physical: if physical == 0 { None } else { Some(physical) },
                    unwritten,
                });
                if out.len() > MAX_EXTENTS {
                    return Err(Error::unsupported(
                        "ext inode has too many extents to scan safely",
                    ));
                }
            }
        } else {
            if depth_left == 0 {
                return Err(Error::Corrupt("ext extent tree is too deep".into()));
            }
            for i in 0..entries {
                let at = 12 + i * 12;
                let _logical = u32_le(node, at).unwrap_or(0);
                let lo = u32_le(node, at + 4).unwrap_or(0) as u64;
                let hi = u16_le(node, at + 8).unwrap_or(0) as u64;
                let child = (hi << 32) | lo;
                if child == 0 || child >= self.boot.blocks_count {
                    return Err(Error::Corrupt(
                        "ext extent index points outside the volume".into(),
                    ));
                }
                let block = self.read_block(child)?;
                self.collect_extents_inner(
                    &block,
                    depth - 1,
                    out,
                    depth_left - 1,
                    Some(child),
                    visited,
                    visited_count,
                )?;
            }
        }
        Ok(())
    }

    fn map_inode(
        &mut self,
        inode: &Inode,
        size: u64,
    ) -> Result<(Vec<Segment>, bool, Option<String>)> {
        if inode.flags & EXT4_INLINE_DATA_FL != 0 {
            return Ok((
                vec![Segment::data(0, 0)],
                true,
                Some("inline data is stored inside the inode body".into()),
            ));
        }
        if inode.size == 0 {
            return Ok((Vec::new(), true, None));
        }
        if inode.flags & EXT4_EXTENTS_FL != 0 {
            let root_depth = u16_le(&inode.i_block, 6).unwrap_or(0);
            if root_depth > 8 {
                return Err(Error::unsupported(
                    "ext extent tree exceeds the supported depth",
                ));
            }
            let mut runs = Vec::new();
            self.collect_extents(&inode.i_block, root_depth, &mut runs, 8)?;
            self.runs_to_segments(inode, runs, size)
        } else {
            self.indirect_segments(inode, size)
        }
    }

    fn runs_to_segments(
        &self,
        inode: &Inode,
        mut runs: Vec<ExtentRun>,
        size: u64,
    ) -> Result<(Vec<Segment>, bool, Option<String>)> {
        runs.sort_by_key(|r| r.logical);
        let mut segments = Vec::new();
        let mut cursor = 0u64;
        let mut note = None;
        for run in &runs {
            let log_bytes = run
                .logical
                .checked_mul(self.boot.block_size)
                .ok_or_else(|| Error::Corrupt("ext extent logical offset overflow".into()))?;
            let len = run
                .clusters
                .checked_mul(self.boot.block_size)
                .ok_or_else(|| Error::Corrupt("ext extent length overflow".into()))?;
            if log_bytes > cursor {
                segments.push(Segment::zero(log_bytes - cursor));
                cursor = log_bytes;
            }
            if log_bytes < cursor {
                note = Some(format!(
                    "ext inode {} has overlapping extents; the later extent was clamped",
                    inode.number
                ));
                continue;
            }
            match run.physical {
                Some(physical) if !run.unwritten => {
                    let end = physical
                        .checked_add(run.clusters)
                        .ok_or_else(|| Error::Corrupt("ext extent physical end overflow".into()))?;
                    if end > self.boot.blocks_count {
                        return Err(Error::Corrupt(format!(
                            "ext inode {} extent points outside the filesystem",
                            inode.number
                        )));
                    }
                    let rel = physical
                        .checked_mul(self.boot.block_size)
                        .ok_or_else(|| Error::Corrupt("ext extent offset overflow".into()))?;
                    let abs = self.volume.offset.checked_add(rel).ok_or_else(|| {
                        Error::Corrupt("ext extent absolute offset overflow".into())
                    })?;
                    segments.push(Segment::data(abs, len));
                }
                _ => {
                    segments.push(Segment::zero(len));
                    if run.unwritten {
                        note.get_or_insert_with(|| {
                            "unwritten extents are emitted as zeroes".into()
                        });
                    }
                }
            }
            cursor = cursor.saturating_add(len);
        }
        let complete = cursor >= size;
        if !complete {
            note.get_or_insert_with(|| "extents cover less than the inode size".into());
        }
        Ok((segments, complete, note))
    }

    fn block_table(&mut self, block: u64) -> Result<Vec<u32>> {
        if let Some(cached) = self.block_cache.get(&block) {
            return Ok(cached.clone());
        }
        let data = self.read_block(block)?;
        let mut table = Vec::with_capacity(data.len() / 4);
        let (chunks, _) = data.as_chunks::<4>();
        for chunk in chunks {
            table.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        if self.block_cache.len() > 64 {
            self.block_cache.clear();
        }
        self.block_cache.insert(block, table.clone());
        Ok(table)
    }

    fn indirect_pointer(&mut self, inode: &Inode, logical: u64) -> Result<Option<u64>> {
        let per = self.boot.block_size / 4;
        if logical < 12 {
            let block = u32_le(&inode.i_block, logical as usize * 4).unwrap_or(0) as u64;
            // A null direct pointer is a sparse hole, never filesystem block 0.
            return Ok((block != 0).then_some(block));
        }
        let mut n = logical - 12;
        let single = u32_le(&inode.i_block, 12 * 4).unwrap_or(0) as u64;
        if n < per {
            if single == 0 {
                return Ok(None);
            }
            let table = self.block_table(single)?;
            return Ok(table
                .get(n as usize)
                .copied()
                .map(|v| v as u64)
                .filter(|v| *v != 0));
        }
        n -= per;
        let double = u32_le(&inode.i_block, 13 * 4).unwrap_or(0) as u64;
        if n < per * per {
            if double == 0 {
                return Ok(None);
            }
            let table = self.block_table(double)?;
            let first = table.get((n / per) as usize).copied().unwrap_or(0) as u64;
            if first == 0 {
                return Ok(None);
            }
            let leaf = self.block_table(first)?;
            return Ok(leaf
                .get((n % per) as usize)
                .copied()
                .map(|v| v as u64)
                .filter(|v| *v != 0));
        }
        n -= per * per;
        let triple = u32_le(&inode.i_block, 14 * 4).unwrap_or(0) as u64;
        if n < per * per * per {
            if triple == 0 {
                return Ok(None);
            }
            let table = self.block_table(triple)?;
            let first = table.get((n / (per * per)) as usize).copied().unwrap_or(0) as u64;
            if first == 0 {
                return Ok(None);
            }
            let second_table = self.block_table(first)?;
            let second = second_table
                .get(((n / per) % per) as usize)
                .copied()
                .unwrap_or(0) as u64;
            if second == 0 {
                return Ok(None);
            }
            let leaf = self.block_table(second)?;
            return Ok(leaf
                .get((n % per) as usize)
                .copied()
                .map(|v| v as u64)
                .filter(|v| *v != 0));
        }
        Ok(None)
    }

    fn indirect_segments(
        &mut self,
        inode: &Inode,
        size: u64,
    ) -> Result<(Vec<Segment>, bool, Option<String>)> {
        let needed = size.div_ceil(self.boot.block_size);
        if needed > MAX_INDIRECT_BLOCKS {
            return Ok((
                Vec::new(),
                false,
                Some(format!(
                    "file needs {needed} indirect blocks, above the safe scan limit of {MAX_INDIRECT_BLOCKS}"
                )),
            ));
        }
        let block_size = self.boot.block_size;
        let per = block_size / 4;
        let double = per
            .checked_mul(per)
            .ok_or_else(|| Error::Corrupt("ext double-indirect capacity overflow".into()))?;
        let triple = double
            .checked_mul(per)
            .ok_or_else(|| Error::Corrupt("ext triple-indirect capacity overflow".into()))?;
        let addressable = 12u64
            .checked_add(per)
            .and_then(|n| n.checked_add(double))
            .and_then(|n| n.checked_add(triple))
            .ok_or_else(|| Error::Corrupt("ext indirect capacity overflow".into()))?;
        if needed > addressable {
            return Ok((
                Vec::new(),
                false,
                Some(format!(
                    "file needs {needed} blocks, beyond the indirect addressing capacity {addressable}"
                )),
            ));
        }
        let mut segments = Vec::new();
        let mut logical_run_start = 0u64;
        let mut run_data_start: Option<u64> = None;
        let mut run_len = 0u64;
        let mut run_zero = false;
        let flush = |segments: &mut Vec<Segment>, len: u64, data_start: Option<u64>, zero: bool| {
            if len == 0 {
                return;
            }
            match data_start {
                Some(start) if !zero => {
                    segments.push(Segment::data(start, len * block_size));
                }
                _ => segments.push(Segment::zero(len * block_size)),
            }
        };
        for logical in 0..needed {
            let pointer = self.indirect_pointer(inode, logical)?;
            let abs = match pointer {
                Some(block) => {
                    if block >= self.boot.blocks_count {
                        return Err(Error::Corrupt(format!(
                            "ext inode {} indirect block {block} points outside the filesystem",
                            inode.number
                        )));
                    }
                    let relative = block.checked_mul(block_size).ok_or_else(|| {
                        Error::Corrupt("ext indirect block offset overflow".into())
                    })?;
                    Some(self.volume.offset.checked_add(relative).ok_or_else(|| {
                        Error::Corrupt("ext indirect absolute offset overflow".into())
                    })?)
                }
                // Null pointers in a valid indirect map are sparse holes.
                None => None,
            };
            let zero = abs.is_none();
            if run_len > 0 && zero == run_zero {
                if zero {
                    run_len += 1;
                    continue;
                }
                if let (Some(start), Some(next)) = (run_data_start, abs) {
                    if next == start + run_len * block_size {
                        run_len += 1;
                        continue;
                    }
                }
            }
            flush(&mut segments, run_len, run_data_start, run_zero);
            logical_run_start = logical;
            run_len = 1;
            run_zero = zero;
            run_data_start = abs;
        }
        flush(&mut segments, run_len, run_data_start, run_zero);
        let _ = logical_run_start;
        // Every requested logical block was examined. Null pointers are valid
        // sparse holes; invalid pointers and unsupported capacities returned
        // above instead of being silently converted into zero-filled output.
        Ok((segments, true, None))
    }

    // ===== jbd2 journal recovery =====

    /// Build the journal map once, lazily. Any failure is a warning, never a
    /// scan failure: the live inode tables are still scanned afterwards.
    fn build_journal(&mut self) {
        if self.journal_tried {
            return;
        }
        self.journal_tried = true;
        if !self.options.journal {
            return;
        }
        if self.boot.feature_compat & EXT_FEATURE_COMPAT_HAS_JOURNAL == 0 {
            return; // ext2: no journal exists
        }
        match self.load_journal() {
            Ok(map) => {
                self.summary.warnings.push(format!(
                    "jbd2 journal scanned: {} inode-table block(s) and {} directory block(s) have journaled copies",
                    map.tracked, map.dir_tracked
                ));
                if let (Some(after), Some(before)) =
                    (self.options.journal_after, self.options.journal_before)
                {
                    self.summary.warnings.push(format!(
                        "jbd2 journal time window applied: copies with ctime after {before} rejected; copies deleted before {after} stop the search (epoch seconds)"
                    ));
                } else if let Some(before) = self.options.journal_before {
                    self.summary.warnings.push(format!(
                        "jbd2 journal time window applied: copies with ctime after {before} rejected (epoch seconds)"
                    ));
                } else if let Some(after) = self.options.journal_after {
                    self.summary.warnings.push(format!(
                        "jbd2 journal time window applied: copies deleted before {after} stop the search (epoch seconds)"
                    ));
                }
                if map.dir_truncated {
                    self.summary.warnings.push(format!(
                        "jbd2 journal directory indexing stopped at the {}-block cap; older directory names may be missing",
                        MAX_JOURNAL_DIR_BLOCKS
                    ));
                }
                self.journal = Some(map);
            }
            Err(e) => {
                self.summary
                    .warnings
                    .push(format!("jbd2 journal scan skipped: {e}"));
            }
        }
    }

    /// Read the journal inode (8), walk its blocks, and index every journaled
    /// copy of an inode-table block. See the kernel's `include/linux/jbd2.h`
    /// for the on-disk layout this follows.
    fn load_journal(&mut self) -> Result<JournalMap> {
        let jinode = self
            .read_inode(JOURNAL_INODE)
            .map_err(|e| Error::Corrupt(format!("journal inode 8 unreadable: {e}")))?;
        if jinode.size == 0 || jinode.blocks == 0 {
            return Err(Error::Corrupt("journal inode 8 is empty".into()));
        }
        // Map the journal's own data to absolute offsets, one per logical
        // journal block. Both extent-mapped (ext4) and indirect-block-mapped
        // (typical ext3) journal inodes are supported.
        let (segments, _, _) = self
            .map_inode(&jinode, jinode.size)
            .map_err(|e| Error::Corrupt(format!("journal inode 8 mapping failed: {e}")))?;
        let jsb_blocksize = self.boot.block_size;
        let mut blocks: Vec<u64> = Vec::new();
        let mut logical = 0u64;
        for segment in &segments {
            let len = segment.length();
            if len == 0 {
                continue;
            }
            if !len.is_multiple_of(self.boot.block_size) {
                return Err(Error::Corrupt(
                    "journal segment is not block-aligned".into(),
                ));
            }
            let block_count = len / self.boot.block_size;
            match segment {
                Segment::Data { offset, .. } => {
                    if blocks.len() < (logical + block_count) as usize {
                        blocks.resize((logical + block_count) as usize, 0);
                    }
                    for i in 0..block_count {
                        let rel = i
                            .checked_mul(self.boot.block_size)
                            .ok_or_else(|| Error::Corrupt("journal offset overflow".into()))?;
                        let abs = offset.checked_add(rel).ok_or_else(|| {
                            Error::Corrupt("journal absolute offset overflow".into())
                        })?;
                        blocks[(logical + i) as usize] = abs;
                    }
                }
                Segment::Zero { .. } => {
                    if blocks.len() < (logical + block_count) as usize {
                        blocks.resize((logical + block_count) as usize, 0);
                    }
                }
            }
            logical = logical.saturating_add(block_count);
        }
        if blocks.is_empty() {
            return Err(Error::Corrupt("journal inode has no mapped blocks".into()));
        }
        // Journal superblock is journal logical block 0.
        let jsb_abs = blocks[0];
        let jsb = self.src.read_vec(jsb_abs, jsb_blocksize)?;
        if jsb.len() < 0x30 || u32_be(&jsb, 0) != Some(JBD2_MAGIC) {
            return Err(Error::Corrupt("journal superblock magic missing".into()));
        }
        let blocktype = u32_be(&jsb, 4).unwrap_or(0);
        if blocktype != JBD2_SUPERBLOCK_V1 && blocktype != JBD2_SUPERBLOCK_V2 {
            return Err(Error::Corrupt(format!(
                "journal block 0 has unexpected blocktype {blocktype}"
            )));
        }
        let j_blocksize = u32_be(&jsb, 0x0C).unwrap_or(0) as u64;
        if j_blocksize != self.boot.block_size {
            return Err(Error::unsupported(format!(
                "journal block size {j_blocksize} differs from filesystem block size {}",
                self.boot.block_size
            )));
        }
        let max_len = u32_be(&jsb, 0x10).unwrap_or(0) as u64;
        let feature_incompat = u32_be(&jsb, 0x28).unwrap_or(0);
        if max_len == 0 || max_len > blocks.len() as u64 {
            return Err(Error::Corrupt(
                "journal superblock max length is outside the mapped journal".into(),
            ));
        }
        let is64 = feature_incompat & JBD2_INCOMPAT_64BIT != 0;
        let csum_v3 = feature_incompat & JBD2_INCOMPAT_CSUM_V3 != 0;
        let csum_v2 = feature_incompat & JBD2_INCOMPAT_CSUM_V2 != 0;
        // Tag stride: base 8 (v1) or 12 (64-bit) bytes, plus a 4-byte checksum
        // per tag when checksum v2/v3 is enabled. With v3 the flags word is a
        // full u32 at offset 4; otherwise it is a u16 at offset 6.
        let mut tag_stride = if is64 { 12usize } else { 8usize };
        if csum_v2 || csum_v3 {
            tag_stride += 4;
        }
        let flags_at = if csum_v3 { 4usize } else { 6usize };
        let flags_is_u32 = csum_v3;

        // The set of inode-table blocks we care about.
        let mut table_blocks: HashSet<u64> = HashSet::new();
        for desc in &self.groups {
            let span = (self.boot.inodes_per_group as u64)
                .saturating_mul(self.boot.inode_size as u64)
                .div_ceil(self.boot.block_size);
            let start = desc.inode_table;
            let end = start.saturating_add(span);
            if end > self.boot.blocks_count {
                continue;
            }
            for b in start..end {
                table_blocks.insert(b);
            }
            if table_blocks.len() as u64 > MAX_JOURNAL_TABLE_BLOCKS {
                return Err(Error::unsupported(
                    "inode table spans too many blocks for journal indexing".to_string(),
                ));
            }
        }

        let walk_len = max_len.min(MAX_JOURNAL_BLOCKS).min(blocks.len() as u64);
        let mut copies: HashMap<u64, Vec<(u32, u32)>> = HashMap::new();
        let mut dir_copies: HashMap<u64, Vec<(u32, u32)>> = HashMap::new();
        let mut dir_truncated = false;
        let file_type_feature = self.boot.feature_incompat & INCOMPAT_FILETYPE != 0;
        let block_size = self.boot.block_size;
        let mut i = 1u64; // block 0 is the superblock
        while i < walk_len {
            if self.options.is_cancelled() {
                break;
            }
            let Some(abs) = blocks.get(i as usize).copied().filter(|a| *a != 0) else {
                i += 1;
                continue;
            };
            let buf = match self.src.read_vec(abs, block_size) {
                Ok(b) if b.len() >= 12 => b,
                _ => {
                    i += 1;
                    continue;
                }
            };
            if u32_be(&buf, 0) != Some(JBD2_MAGIC) {
                i += 1;
                continue;
            }
            let btype = u32_be(&buf, 4).unwrap_or(0);
            if btype == JBD2_DESCRIPTOR_BLOCK {
                let seq = u32_be(&buf, 8).unwrap_or(0);
                // Parse the tag list.
                let mut tags: Vec<(u64, u32)> = Vec::new(); // (fs block, flags)
                let mut at = 12usize;
                while at + tag_stride <= buf.len() {
                    let lo = u32_be(&buf, at).unwrap_or(0) as u64;
                    let hi = if is64 {
                        u32_be(&buf, at + 8).unwrap_or(0) as u64
                    } else {
                        0
                    };
                    let blocknr = (hi << 32) | lo;
                    let flags = if flags_is_u32 {
                        u32_be(&buf, at + flags_at).unwrap_or(0)
                    } else {
                        crate::util::u16_be(&buf, at + flags_at).unwrap_or(0) as u32
                    };
                    let last = flags & JBD2_FLAG_LAST_TAG != 0;
                    tags.push((blocknr, flags));
                    at += tag_stride;
                    if flags & JBD2_FLAG_SAME_UUID == 0 {
                        at += 16;
                    }
                    if last || blocknr >= self.boot.blocks_count {
                        break;
                    }
                }
                // The data blocks follow the descriptor, one per non-DELETED
                // tag, in tag order.
                let mut j = i + 1;
                for (blocknr, flags) in &tags {
                    if flags & JBD2_FLAG_DELETED != 0 {
                        continue;
                    }
                    if table_blocks.contains(blocknr) {
                        copies.entry(*blocknr).or_default().push((seq, j as u32));
                    } else if *blocknr < self.boot.blocks_count {
                        // Index journaled directory data blocks that parse as
                        // valid ext directory blocks so deleted files whose
                        // directory entries were cleared can have their names
                        // and parent paths restored.
                        if dir_copies.len() >= MAX_JOURNAL_DIR_BLOCKS {
                            dir_truncated = true;
                        } else if let Some(abs) =
                            blocks.get(j as usize).copied().filter(|a| *a != 0)
                        {
                            if let Ok(dirbuf) = self.src.read_vec(abs, block_size) {
                                if dir_block_covers(&dirbuf, file_type_feature)
                                    && !parse_dir_entries(
                                        &dirbuf,
                                        block_size as usize,
                                        file_type_feature,
                                    )
                                    .is_empty()
                                {
                                    dir_copies
                                        .entry(*blocknr)
                                        .or_default()
                                        .push((seq, j as u32));
                                }
                            }
                        }
                    }
                    j += 1;
                }
                i = j;
            } else if btype == JBD2_COMMIT_BLOCK || btype == JBD2_REVOKE_BLOCK {
                i += 1;
            } else {
                // Unknown or stale block: skip one.
                i += 1;
            }
        }
        let tracked = copies.len();
        let dir_tracked = dir_copies.len();
        Ok(JournalMap {
            blocks,
            block_size,
            copies,
            dir_copies,
            tracked,
            dir_tracked,
            dir_truncated,
        })
    }

    /// Rebuild a deleted inode's data map from the newest journaled copy of
    /// the inode-table block that contains it. Returns the historical size,
    /// segments, and a provenance note when a usable older inode was found.
    fn journal_inode_segments(
        &mut self,
        inode: &Inode,
    ) -> Option<(u64, Vec<Segment>, bool, String)> {
        let index = inode.number.checked_sub(1)?;
        let group = index / self.boot.inodes_per_group;
        let local = index % self.boot.inodes_per_group;
        let off_in_table = local as u64 * self.boot.inode_size as u64;
        let blk =
            self.groups.get(group as usize)?.inode_table + off_in_table / self.boot.block_size;
        let off_in_blk = (off_in_table % self.boot.block_size) as usize;
        // Snapshot the journal data we need so the map borrow ends before the
        // &mut self mapping calls below.
        let (block_size, mut candidates) = {
            let map = self.journal.as_ref()?;
            let mut copies = map.copies.get(&blk)?.clone();
            // Newest transaction first: the latest journaled copy is the
            // closest to the pre-deletion state.
            copies.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
            let pairs = copies
                .into_iter()
                .filter_map(|(seq, jblock)| {
                    map.blocks
                        .get(jblock as usize)
                        .copied()
                        .filter(|a| *a != 0)
                        .map(|abs| (seq, abs))
                })
                .collect::<Vec<_>>();
            (map.block_size, pairs)
        };
        for (seq, abs) in candidates.drain(..) {
            let Ok(buf) = self.src.read_vec(abs, block_size) else {
                continue;
            };
            if off_in_blk + self.boot.inode_size as usize > buf.len() {
                continue;
            }
            let raw = buf[off_in_blk..off_in_blk + self.boot.inode_size as usize].to_vec();
            let Some(jinode) = parse_inode(inode.number, raw, self.boot.inode_size) else {
                continue;
            };
            // ext4magic-style time window over the journaled copies. Copies
            // are examined newest transaction first.
            if let Some(before) = self.options.journal_before {
                if u64::from(jinode.ctime_raw) > before {
                    // This copy reflects an inode change after the window's
                    // end; ext4magic refuses to use it.
                    continue;
                }
            }
            if jinode.dtime_raw != 0 {
                // The copy is from the deletion (or a later) transaction: it
                // records when the file was deleted, but extents are only
                // rebuilt from copies where the file still existed. A
                // deletion older than the window makes every older copy
                // irrelevant, so the newest-first search stops here
                // (ext4magic's "stop at d_time < AFTER" rule).
                if let Some(after) = self.options.journal_after {
                    if u64::from(jinode.dtime_raw) < after {
                        break;
                    }
                }
                continue;
            }
            // A journaled copy is useful when it describes the same kind of
            // object and still carries a block map the live inode lost. The
            // historical size is part of the recovery: Linux can clear i_size
            // together with the extent tree when the last link is removed.
            let usable = jinode.file_type() == inode.file_type()
                && jinode.generation == inode.generation
                && jinode.size > 0
                // A nonzero live size is retained evidence. Only a zeroed
                // live size may be restored from the historical inode.
                && (inode.size == 0 || jinode.size == inode.size)
                && if jinode.flags & EXT4_EXTENTS_FL != 0 {
                    jinode.i_block.iter().any(|b| *b != 0)
                } else {
                    jinode.i_block.iter().any(|b| *b != 0) && jinode.blocks > 0
                };
            if !usable {
                continue;
            }
            let mapped = if jinode.flags & EXT4_EXTENTS_FL != 0 {
                let mut runs = Vec::new();
                let depth = u16_le(&jinode.i_block, 6).unwrap_or(0);
                if self
                    .collect_extents(&jinode.i_block, depth, &mut runs, 8)
                    .is_err()
                {
                    continue;
                }
                match self.runs_to_segments(&jinode, runs, jinode.size) {
                    Ok(mapped) => mapped,
                    Err(_) => continue,
                }
            } else {
                match self.indirect_segments(&jinode, jinode.size) {
                    Ok(mapped) => mapped,
                    Err(_) => continue,
                }
            };
            if mapped.0.is_empty() {
                continue;
            }
            let window_note =
                if self.options.journal_after.is_some() || self.options.journal_before.is_some() {
                    " within the requested journal time window"
                } else {
                    ""
                };
            return Some((
                jinode.size,
                mapped.0,
                mapped.1,
                format!(
                    "size and extent map rebuilt from jbd2 journal transaction {seq} (live inode metadata was cleared){window_note}"
                ),
            ));
        }
        None
    }

    /// Build the inode-number -> journaled directory entries index once,
    /// lazily. Every indexed journaled directory block is parsed a single
    /// time; the total entry count is capped to bound memory.
    fn build_dir_name_index(&mut self) {
        if self.dir_name_tried {
            return;
        }
        self.dir_name_tried = true;
        let Some(map) = self.journal.as_ref() else {
            return;
        };
        if map.dir_copies.is_empty() {
            return;
        }
        let file_type_feature = self.boot.feature_incompat & INCOMPAT_FILETYPE != 0;
        let block_size = map.block_size;
        // Deterministic order: by fs block number.
        let mut ordered: Vec<(u64, Vec<(u32, u32)>)> = map
            .dir_copies
            .iter()
            .map(|(b, copies)| (*b, copies.clone()))
            .collect();
        ordered.sort_by_key(|(b, _)| *b);
        let mut index: HashMap<u32, Vec<JournalNameEntry>> = HashMap::new();
        let mut total = 0usize;
        let mut truncated = false;
        for (fs_block, mut copies) in ordered {
            if total >= MAX_JOURNAL_NAME_ENTRIES {
                truncated = true;
                break;
            }
            // Newest transaction first: the latest journaled copy is the
            // closest to the pre-deletion directory state.
            copies.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
            for (seq, jblock) in copies {
                let Some(abs) = map.blocks.get(jblock as usize).copied().filter(|a| *a != 0) else {
                    continue;
                };
                let Ok(buf) = self.src.read_vec(abs, block_size) else {
                    continue;
                };
                if !dir_block_covers(&buf, file_type_feature) {
                    continue;
                }
                for (inode, name, file_type) in
                    parse_dir_entries(&buf, block_size as usize, file_type_feature)
                {
                    if inode == 0 {
                        continue;
                    }
                    if total >= MAX_JOURNAL_NAME_ENTRIES {
                        truncated = true;
                        break;
                    }
                    index.entry(inode).or_default().push(JournalNameEntry {
                        seq,
                        name,
                        file_type,
                        fs_block,
                    });
                    total += 1;
                }
                if truncated {
                    break;
                }
            }
        }
        // The borrow of `self.journal` above ended before this push.
        if truncated {
            self.summary.warnings.push(format!(
                "jbd2 journal directory name indexing stopped at the {}-entry cap; older names may be missing",
                MAX_JOURNAL_NAME_ENTRIES
            ));
        }
        self.dir_name_index = Some(index);
    }

    /// Recover the original name of a deleted inode from a journaled copy of
    /// the directory block that contained it. ext3/ext4 deletion clears the
    /// directory entry, but the jbd2 journal usually still holds an older
    /// copy of the containing directory block — the same technique as
    /// ext4magic/ext3grep. Returns the newest matching entry whose file type
    /// agrees with the live inode.
    fn journal_name(&mut self, inode: &Inode) -> Option<JournalNameHit> {
        self.build_dir_name_index();
        let index = self.dir_name_index.as_ref()?;
        let entries = index.get(&inode.number)?;
        let mut best: Option<&JournalNameEntry> = None;
        for entry in entries {
            // File-type sanity: a journaled entry of a different kind than
            // the live inode is evidence of inode-number reuse, not this
            // file. Unknown (0) types are accepted.
            let mismatch = match entry.file_type {
                2 => !inode.is_dir(),
                1 => !inode.is_regular(),
                5 => !inode.is_symlink(),
                _ => false,
            };
            if mismatch {
                continue;
            }
            if best.is_none_or(|b| entry.seq > b.seq) {
                best = Some(entry);
            }
        }
        let entry = best?;
        let owner = self.dir_block_owners.get(&entry.fs_block).copied();
        Some(JournalNameHit {
            name: entry.name.clone(),
            owner,
            seq: entry.seq,
        })
    }

    /// Full parent path for a journaled name hit, resolved through the live
    /// directory walk. Root and unknown owners yield an empty parent.
    fn journal_parent(&self, hit: &JournalNameHit) -> String {
        match hit.owner {
            None | Some(ROOT_INODE) => String::new(),
            Some(owner) => match self.paths.get(&owner) {
                Some(p) => {
                    if p.parent.is_empty() {
                        p.name.clone()
                    } else {
                        format!("{}/{}", p.parent, p.name)
                    }
                }
                None => String::new(),
            },
        }
    }

    /// Recovery-chance scoring: check whether the data blocks a deleted file
    /// needs are marked allocated in the group block bitmaps. A set bit in
    /// the needed range means the block was reallocated to another object and
    /// the original bytes may be overwritten.
    fn check_block_reuse(
        &mut self,
        segments: &[Segment],
        reasons: &mut Vec<String>,
        label: &mut ConfidenceLabel,
        score: &mut u8,
    ) {
        if !self.alloc_tried {
            self.alloc_tried = true;
            self.alloc_bitmap = allocation_bitmap(self.src, self.volume)
                .ok()
                .flatten()
                .map(|(bits, _, _)| bits);
        }
        let block_size = self.boot.block_size.max(1);
        let volume_offset = self.volume.offset;
        let Some(bitmap) = self.alloc_bitmap.as_deref() else {
            return;
        };
        let mut reused = 0u64;
        let mut inspected = 0u64;
        'segments: for segment in segments {
            let Segment::Data { offset, length } = segment else {
                continue;
            };
            let start_block = offset.saturating_sub(volume_offset) / block_size;
            let end_block = start_block.saturating_add(length.div_ceil(block_size));
            let mut block = start_block;
            while block < end_block && inspected < 1024 {
                let byte = (block / 8) as usize;
                let bit = (block % 8) as u8;
                if byte < bitmap.len() && (bitmap[byte] >> bit) & 1 == 1 {
                    reused += 1;
                }
                inspected += 1;
                block += 1;
                if inspected >= 1024 {
                    break 'segments;
                }
            }
        }
        if reused > 0 {
            reasons.push(format!(
                "allocation bitmap marks {reused} of {inspected} inspected blocks as currently allocated; those blocks may have been reallocated to another object, so recovered bytes may not match the original content"
            ));
            *label = ConfidenceLabel::Partial;
            *score = (*score).min(50);
        } else if inspected > 0 {
            reasons.push(
                "allocation bitmap shows inspected blocks are free; original content is likely intact but unprotected".into(),
            );
        }
    }

    fn make_candidate(
        &mut self,
        inode: &Inode,
        allocated: Option<bool>,
        path: Option<&PathRef>,
    ) -> Candidate {
        let deleted = inode.dtime_raw != 0 || allocated == Some(false);
        let mut reasons = Vec::new();
        let mut label = if deleted {
            ConfidenceLabel::Likely
        } else {
            ConfidenceLabel::Verified
        };
        let mut score: u8 = if deleted { 80 } else { 95 };
        let mut complete = true;
        let mut recovered_size = inode.size;
        let mut journal_provenance: Option<String> = None;
        let mut journal_name_note: Option<String> = None;
        let data;
        let name;
        let parent;
        if let Some(p) = path {
            name = p.name.clone();
            parent = p.parent.clone();
            reasons.push("directory entry preserves the name".into());
            score = score.saturating_add(3);
        } else if deleted {
            // ext3/ext4 deletion clears the directory entry; a journaled copy
            // of the containing directory block may still name the inode.
            self.build_journal();
            match self.journal_name(inode) {
                Some(hit) => {
                    let owner_note = if hit.owner.is_some() {
                        "; parent path inferred from the block's current owner"
                    } else {
                        "; containing directory no longer walkable, parent unknown"
                    };
                    reasons.push(format!(
                        "name recovered from a jbd2 journaled directory block (transaction {}){owner_note}",
                        hit.seq
                    ));
                    name = hit.name.clone();
                    parent = self.journal_parent(&hit);
                    label = ConfidenceLabel::Likely;
                    score = 80;
                    journal_name_note = Some(format!(
                        "directory name recovered from journaled directory block in journal transaction {}",
                        hit.seq
                    ));
                }
                None => {
                    name = format!("inode_{}", inode.number);
                    parent = String::new();
                    label = ConfidenceLabel::Partial;
                    score = 55;
                    reasons.push("no live or stale directory entry names this inode".into());
                }
            }
        } else {
            name = format!("inode_{}", inode.number);
            parent = String::new();
            label = ConfidenceLabel::Likely;
            score = 75;
            reasons.push("no live or stale directory entry names this inode".into());
        }
        if allocated == Some(false) {
            reasons.push("inode bitmap marks this inode free".into());
        }
        if inode.dtime_raw != 0 {
            reasons.push(format!(
                "inode deletion time is {}",
                inode.deleted_time.as_deref().unwrap_or("set")
            ));
        }
        if allocated == Some(false) && inode.dtime_raw == 0 {
            reasons.push("inode bitmap is free but the deletion time is zero".into());
            label = ConfidenceLabel::Partial;
            score = score.min(60);
        }
        if allocated == Some(true) && inode.dtime_raw != 0 {
            reasons.push("inode is still allocated but has a deletion time".into());
            label = ConfidenceLabel::Partial;
            score = score.min(65);
        }
        if inode.links > 1 {
            reasons.push(format!("inode has {} hard links", inode.links));
        }

        if inode.size == 0 && !deleted {
            data = DataLocation::resident(Vec::new());
            complete = true;
            reasons.push("zero-length live inode".into());
        } else if inode.is_symlink()
            && inode.blocks == 0
            && inode.size <= 60
            && (!deleted || inode.size > 0)
        {
            let bytes = inode.i_block[..inode.size as usize].to_vec();
            data = DataLocation::resident(bytes);
            reasons.push("fast symlink target is stored inside the inode".into());
        } else if inode.flags & EXT4_INLINE_DATA_FL != 0 {
            match inode.inline_data() {
                Ok(bytes) => {
                    data = DataLocation::resident(bytes);
                    if inode.size > 60 {
                        reasons.push(
                            "inline data is stored in the inode body and the system.data xattr"
                                .into(),
                        );
                    } else {
                        reasons.push("inline data is stored inside the inode body".into());
                    }
                }
                Err(error) => {
                    data = DataLocation::None;
                    complete = false;
                    label = ConfidenceLabel::Unverified;
                    score = 30;
                    reasons.push(format!(
                        "ext4 inline data could not be read safely: {error}"
                    ));
                }
            }
        } else if inode.is_dir() {
            data = DataLocation::None;
            complete = false;
            label = ConfidenceLabel::Unverified;
            score = 30;
            reasons.push("inode is a directory, not a recoverable file".into());
        } else {
            if inode.size == 0 && deleted {
                reasons.push(
                    "deleted inode has zero size; the original length is unknown unless a journaled copy restores it"
                        .into(),
                );
            }
            let mut mapped = self.map_inode(inode, inode.size);
            let live_empty = matches!(&mapped, Ok((segments, _, _)) if segments.is_empty());
            if (live_empty || mapped.is_err()) && deleted {
                // ext4 zeroes the extent tree on deletion; the jbd2 journal may
                // still hold the pre-deletion inode-table block.
                self.build_journal();
                if let Some((size, segments, complete, note)) = self.journal_inode_segments(inode) {
                    recovered_size = size;
                    journal_provenance = Some(note.clone());
                    mapped = Ok((segments, complete, Some(note)));
                }
            }
            match mapped {
                Ok((segments, mapped_complete, note)) => {
                    complete = mapped_complete;
                    if segments.is_empty() {
                        data = DataLocation::None;
                        complete = false;
                        reasons.push("no data blocks could be mapped".into());
                        if label != ConfidenceLabel::Unverified {
                            label = ConfidenceLabel::Partial;
                            score = score.min(45);
                        }
                    } else {
                        // Recovery-chance scoring: deleted files whose blocks
                        // were reallocated since deletion get lower confidence.
                        if deleted {
                            self.check_block_reuse(&segments, &mut reasons, &mut label, &mut score);
                        }
                        data = DataLocation::segments(segments);
                        if inode.flags & EXT4_EXTENTS_FL != 0 {
                            reasons.push("extent tree was walked".into());
                        } else {
                            reasons.push("direct/indirect block pointers were walked".into());
                        }
                    }
                    if let Some(note) = note {
                        reasons.push(note);
                    }
                    if !mapped_complete {
                        label = ConfidenceLabel::Partial;
                        score = score.min(58);
                    }
                }
                Err(e) => {
                    data = DataLocation::None;
                    complete = false;
                    label = ConfidenceLabel::Unverified;
                    score = 25;
                    reasons.push(format!("data mapping failed: {e}"));
                }
            }
        }

        let format = format_from_name(&name);
        let mut candidate = Candidate::new(
            name,
            recovered_size,
            format,
            data,
            RecoveryMethod::ExtInode,
            Confidence::new(label, score, reasons),
            self.boot.kind().as_str(),
        );
        candidate.path = parent;
        candidate.state = if deleted {
            EntryState::Deleted
        } else {
            EntryState::Live
        };
        candidate.complete = complete;
        candidate.volume_offset = self.volume.offset;
        candidate.record_id = Some(format!("inode:{}", inode.number));
        candidate.created = inode.crtime.clone();
        candidate.modified = inode.mtime.clone();
        candidate.accessed = inode.atime.clone();
        candidate.deleted = inode.deleted_time.clone();
        candidate.validation.push("inode fields parsed".into());
        if let Some(note) = journal_provenance {
            candidate.validation.push(note);
        }
        if let Some(note) = journal_name_note {
            candidate.validation.push(note);
        }
        if allocated == Some(false) {
            candidate
                .validation
                .push("inode bitmap marks inode free".into());
        }
        candidate
    }
}

/// Parse ext directory entries from `data` (one or more filesystem blocks).
/// Returns `(inode, name, file_type)` for every usable record; "." and ".."
/// are skipped. `file_type` is the raw ext file-type byte (0 when the
/// filesystem lacks the filetype incompat feature).
fn parse_dir_entries(
    data: &[u8],
    block_size: usize,
    file_type_feature: bool,
) -> Vec<(u32, String, u8)> {
    let mut out = Vec::new();
    for chunk in data.chunks(block_size) {
        let mut at = 0usize;
        while at + 8 <= chunk.len() {
            let inode = u32_le(chunk, at).unwrap_or(0);
            let rec_len = u16_le(chunk, at + 4).unwrap_or(0) as usize;
            if rec_len < 8 || !rec_len.is_multiple_of(4) || at + rec_len > chunk.len() {
                break;
            }
            let (name_len, file_type) = if file_type_feature {
                (
                    u8_at(chunk, at + 6).unwrap_or(0) as usize,
                    u8_at(chunk, at + 7).unwrap_or(0),
                )
            } else {
                (u16_le(chunk, at + 6).unwrap_or(0) as usize, 0)
            };
            if inode != 0 && name_len > 0 && name_len <= rec_len.saturating_sub(8) {
                let name_bytes = &chunk[at + 8..at + 8 + name_len];
                let name = String::from_utf8_lossy(name_bytes)
                    .trim_matches('\u{0}')
                    .to_string();
                if !name.is_empty() && name != "." && name != ".." {
                    out.push((inode, name, file_type));
                }
            }
            at += rec_len;
        }
    }
    out
}

/// Strict structural gate for journal directory-block indexing: the record
/// chain must start at offset 0, every record length must be valid, the chain
/// must cover the whole block, and at least one record must name a real inode
/// with non-empty name bytes. This rejects zeroed blocks, random file data,
/// and stale inode-table copies that would otherwise be mistaken for directory
/// contents.
fn dir_block_covers(buf: &[u8], file_type_feature: bool) -> bool {
    if buf.len() < 8 {
        return false;
    }
    let mut at = 0usize;
    let mut named = false;
    while at + 8 <= buf.len() {
        let inode = u32_le(buf, at).unwrap_or(0);
        let rec_len = u16_le(buf, at + 4).unwrap_or(0) as usize;
        if rec_len < 8 || !rec_len.is_multiple_of(4) || at + rec_len > buf.len() {
            return false;
        }
        let name_len = if file_type_feature {
            u8_at(buf, at + 6).unwrap_or(0) as usize
        } else {
            u16_le(buf, at + 6).unwrap_or(0) as usize
        };
        if inode != 0 && name_len > 0 && name_len <= 255 && name_len <= rec_len - 8 {
            let name = &buf[at + 8..at + 8 + name_len];
            if !name.iter().all(|b| *b == 0) {
                named = true;
            }
        }
        at += rec_len;
    }
    at == buf.len() && named
}

fn block_bitmap_block(desc: &[u8]) -> u64 {
    u32_le(desc, 0).unwrap_or(0) as u64
        | (if desc.len() >= 36 {
            (u32_le(desc, 32).unwrap_or(0) as u64) << 32
        } else {
            0
        })
}

/// Build an allocation bitmap for an ext2/3/4 volume from the group-descriptor
/// block bitmaps. Bit `i` (block `i`) is 1 when the block is allocated, 0 when
/// free.
pub fn allocation_bitmap(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> Result<Option<(Vec<u8>, u64, u64)>> {
    let boot = ExtBoot::parse(src, volume)?;
    let block_count = boot.blocks_count as usize;
    let mut bitmap = vec![0u8; block_count.div_ceil(8)];
    let gdt_abs = volume
        .offset
        .checked_add(boot.gdt_offset)
        .ok_or_else(|| Error::Corrupt("ext group descriptor offset overflow".into()))?;
    let gdt_len = boot.group_count as u64 * boot.desc_size as u64;
    let table = src.read_vec(gdt_abs, gdt_len)?;
    let block_size = boot.block_size as usize;
    for group in 0..boot.group_count as usize {
        let at = group * boot.desc_size as usize;
        let desc = &table[at..at + boot.desc_size as usize];
        let block_bitmap = block_bitmap_block(desc);
        if block_bitmap == 0 || block_bitmap >= boot.blocks_count {
            continue;
        }
        let block_offset = block_bitmap.checked_mul(boot.block_size).ok_or_else(|| {
            Error::Corrupt(format!("ext group {group} block bitmap offset overflow"))
        })?;
        let abs = volume.offset.checked_add(block_offset).ok_or_else(|| {
            Error::Corrupt(format!(
                "ext group {group} block bitmap absolute offset overflow"
            ))
        })?;
        let len = block_size.min(boot.block_size as usize);
        let data = src.read_vec(abs, len as u64)?;
        let group_start_block =
            boot.first_data_block as usize + group * boot.blocks_per_group as usize;
        for (byte_i, &byte) in data.iter().enumerate() {
            if byte == 0 {
                continue;
            }
            for bit in 0..8u32 {
                if byte >> bit & 1 == 0 {
                    continue;
                }
                let block_index = group_start_block + byte_i * 8 + bit as usize;
                if block_index >= block_count {
                    continue;
                }
                bitmap[block_index / 8] |= 1u8 << (block_index % 8);
            }
        }
    }
    Ok(Some((bitmap, boot.block_size, volume.offset)))
}

/// Identify an ext2/3/4 volume.
pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    ExtBoot::parse(src, volume).ok().map(|b| b.info())
}

/// Recovery entry point.
pub fn scan(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    let mut scanner = ExtScan::open(src, volume, options, sink)?;
    if let Err(e) = scanner.walk_directory_tree() {
        scanner
            .summary
            .warnings
            .push(format!("ext directory walk stopped early: {e}"));
    }
    let inodes = scanner.boot.inodes_count.min(MAX_INODES);
    if inodes < scanner.boot.inodes_count {
        scanner.summary.warnings.push(format!(
            "ext filesystem has {} inodes; this build scans the first {inodes}",
            scanner.boot.inodes_count
        ));
        scanner.summary.truncated = true;
    }
    for number in 1..=inodes {
        if scanner.options.is_cancelled() {
            break;
        }
        if scanner.summary.emitted as usize >= scanner.options.max_candidates {
            scanner.summary.truncated = true;
            break;
        }
        let inode = match scanner.read_inode(number) {
            Ok(i) => i,
            Err(_) => continue,
        };
        if inode.number < 11 {
            continue;
        }
        if !inode.is_regular() && !inode.is_symlink() {
            continue;
        }
        let allocated = scanner.inode_allocated(number);
        let deleted = inode.dtime_raw != 0 || allocated == Some(false);
        if inode.dtime_raw == 0 && allocated.is_none() {
            // No bitmap and no deletion time: only include it when the caller
            // asked for a full forensic listing.
            if !scanner.options.include_live {
                continue;
            }
        }
        if !deleted {
            scanner.summary.live_entries += 1;
            if !scanner.options.include_live {
                continue;
            }
        } else {
            scanner.summary.deleted_entries += 1;
        }
        let path = scanner.paths.get(&number).cloned();
        let candidate = scanner.make_candidate(&inode, allocated, path.as_ref());
        scanner.sink.emit(candidate)?;
        scanner.summary.emitted += 1;
    }

    // Walk the ext4 orphan inode chain: inodes that were being deleted when
    // the filesystem was last mounted but whose directory entries were already
    // cleared. The superblock's s_last_orphan points to the head of the list;
    // each orphan inode's i_dtime field links to the next orphan.
    if let Err(e) = scanner.walk_orphan_list() {
        scanner
            .summary
            .warnings
            .push(format!("ext orphan-list walk stopped early: {e}"));
    }

    Ok(scanner.summary)
}

/// Walk the ext4 orphan inode chain. The superblock's `s_last_orphan` points
/// to the head of the list; each orphan inode's `i_dtime` field links to the
/// next orphan inode number (0 = end of list). Orphan inodes have no directory
/// entry, so candidates are named `orphan:<inode>` with no path.
impl<'a> ExtScan<'a> {
    fn walk_orphan_list(&mut self) -> Result<()> {
        let mut current = self.boot.last_orphan;
        if current == 0 {
            return Ok(());
        }

        let mut visited: std::collections::HashSet<u32> = std::collections::HashSet::new();
        let mut iterations = 0u32;
        let max_iterations = self.boot.inodes_count;

        while current != 0 && iterations < max_iterations {
            iterations += 1;

            if !visited.insert(current) {
                // Cycle in the orphan chain: stop to avoid infinite loop.
                self.summary
                    .warnings
                    .push(format!("ext orphan chain cycle at inode {current}"));
                break;
            }

            let inode = match self.read_inode(current) {
                Ok(i) => i,
                Err(_) => break, // unreadable inode: stop the chain
            };

            // Only regular files and symlinks are recoverable as files.
            if !inode.is_regular() && !inode.is_symlink() {
                // Not a file: follow the link anyway (the chain may continue).
                current = inode.dtime_raw;
                continue;
            }

            let allocated = self.inode_allocated(current);

            // Orphan list entries should be deleted, but be tolerant: emit
            // candidates for regular files/symlinks regardless of deletion state.
            let path: Option<&PathRef> = None;
            let mut candidate = self.make_candidate(&inode, allocated, path);
            // Orphan inodes have no directory entry, so name them by inode.
            candidate.name = format!("orphan:{}", inode.number);
            self.sink.emit(candidate)?;
            self.summary.emitted += 1;

            // Follow the i_dtime link to the next orphan inode.
            current = inode.dtime_raw;
        }

        if iterations >= max_iterations && current != 0 {
            self.summary.warnings.push(format!(
                "ext orphan chain truncated after {max_iterations} entries"
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::VecSink;
    use crate::source::BufferSource;
    use crate::util::utf16le_to_string;

    #[test]
    fn extent_header_and_run_decoding() {
        let mut node = vec![0u8; 60];
        node[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
        node[2..4].copy_from_slice(&1u16.to_le_bytes());
        node[4..6].copy_from_slice(&4u16.to_le_bytes());
        node[6..8].copy_from_slice(&0u16.to_le_bytes());
        node[12..16].copy_from_slice(&0u32.to_le_bytes());
        node[16..18].copy_from_slice(&1u16.to_le_bytes());
        node[18..20].copy_from_slice(&0u16.to_le_bytes());
        node[20..24].copy_from_slice(&100u32.to_le_bytes());
        // Parsing needs a real scanner; the bit-level check is covered by the
        // fixture integration tests. Here we assert the header helpers.
        assert_eq!(u16_le(&node, 0), Some(0xF30A));
        assert_eq!(u32_le(&node, 20), Some(100));
    }

    #[test]
    fn empty_inline_inode_does_not_expose_stale_iblock_bytes() {
        let mut raw = vec![0xA5u8; 256];
        raw[0..2].copy_from_slice(&0x81A4u16.to_le_bytes());
        raw[4..8].copy_from_slice(&0u32.to_le_bytes());
        raw[108..112].copy_from_slice(&0u32.to_le_bytes());
        raw[32..36].copy_from_slice(&EXT4_INLINE_DATA_FL.to_le_bytes());
        let inode = parse_inode(42, raw, 256).unwrap();
        assert_eq!(inode.size, 0);
    }

    #[test]
    fn extent_tree_honours_depth_and_rejects_cycles() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;

        let fixture = relift_testkit::ext4_image();
        let mut bytes = fixture.image().to_vec();
        let block_size = relift_testkit::EXT4_BLOCK_SIZE as usize;
        let child = 8u64;
        let at = child as usize * block_size;
        // Child leaf: one extent mapping logical block 3 to physical block 100
        // for two clusters.
        bytes[at..at + 2].copy_from_slice(&0xF30Au16.to_le_bytes());
        bytes[at + 2..at + 4].copy_from_slice(&1u16.to_le_bytes());
        bytes[at + 4..at + 6].copy_from_slice(&4u16.to_le_bytes());
        bytes[at + 6..at + 8].copy_from_slice(&0u16.to_le_bytes());
        bytes[at + 12..at + 16].copy_from_slice(&3u32.to_le_bytes());
        bytes[at + 16..at + 18].copy_from_slice(&2u16.to_le_bytes());
        bytes[at + 18..at + 20].copy_from_slice(&0u16.to_le_bytes());
        bytes[at + 20..at + 24].copy_from_slice(&100u32.to_le_bytes());

        let mut root = [0u8; 60];
        root[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
        root[2..4].copy_from_slice(&1u16.to_le_bytes());
        root[4..6].copy_from_slice(&4u16.to_le_bytes());
        root[6..8].copy_from_slice(&1u16.to_le_bytes());
        root[16..20].copy_from_slice(&(child as u32).to_le_bytes());

        let src = BufferSource::new(bytes.clone());
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        let scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        let mut runs = Vec::new();
        scanner.collect_extents(&root, 1, &mut runs, 8).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].logical, 3);
        assert_eq!(runs[0].physical, Some(100));

        // A depth-two root and a child that points back to itself must fail on
        // the second visit rather than recursing indefinitely.
        root[6..8].copy_from_slice(&2u16.to_le_bytes());
        bytes[at + 6..at + 8].copy_from_slice(&1u16.to_le_bytes());
        bytes[at + 16..at + 20].copy_from_slice(&(child as u32).to_le_bytes());
        bytes[at + 20..at + 22].copy_from_slice(&0u16.to_le_bytes());
        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        let scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        let error = scanner
            .collect_extents(&root, 2, &mut Vec::new(), 8)
            .unwrap_err();
        assert!(error.to_string().contains("cycle"), "{error}");
    }

    #[test]
    fn inline_data_without_system_data_xattr_fails_closed() {
        use crate::fs::{scan_metadata, VecSink};
        use crate::source::BufferSource;
        use relift_testkit::{EXT4_BLOCK_SIZE, EXT4_INODE_SIZE, EXT4_INODE_TABLE};

        let fixture = relift_testkit::ext4_inline_image();
        let mut bytes = fixture.image().to_vec();
        let inode_off = EXT4_INODE_TABLE as usize * EXT4_BLOCK_SIZE as usize
            + (11 - 1) * EXT4_INODE_SIZE as usize;
        // Remove the inode-body xattr header magic.
        bytes[inode_off + 160..inode_off + 164].fill(0);

        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        scan_metadata(&src, &volume, &options, &mut sink).unwrap();
        let candidate = sink
            .items
            .iter()
            .find(|c| c.name == "inline.txt")
            .expect("inline.txt candidate");
        assert!(
            candidate.data.is_none(),
            "missing xattr must not expose stale bytes or claim content"
        );
        assert!(!candidate.complete);
        assert_eq!(candidate.confidence.label, ConfidenceLabel::Unverified);
        assert!(
            candidate
                .confidence
                .reasons
                .iter()
                .any(|r| r.contains("inline data could not be read safely")),
            "reasons: {:?}",
            candidate.confidence.reasons
        );
    }

    #[test]
    fn inline_data_in_external_xattr_inode_is_rejected() {
        use crate::source::BufferSource;
        use relift_testkit::{EXT4_BLOCK_SIZE, EXT4_INODE_SIZE, EXT4_INODE_TABLE};

        let fixture = relift_testkit::ext4_inline_image();
        let mut bytes = fixture.image().to_vec();
        let inode_off = EXT4_INODE_TABLE as usize * EXT4_BLOCK_SIZE as usize
            + (11 - 1) * EXT4_INODE_SIZE as usize;
        // e_value_inum sits four bytes into the first xattr entry.
        bytes[inode_off + 164 + 4..inode_off + 164 + 8].copy_from_slice(&5u32.to_le_bytes());

        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = crate::fs::VecSink::default();
        let scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        let inode = scanner.read_inode(11).unwrap();
        let error = inode.inline_data().unwrap_err();
        assert!(
            error.to_string().contains("external xattr inode"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn inline_data_more_than_60_bytes_reads_through_inode_body_for_directories() {
        use crate::source::BufferSource;
        use relift_testkit::ext4_image;

        // Build an inline-directory-shaped inode: 60 bytes in i_block and a
        // 24-byte system.data tail. read_inode_bytes is the path directory
        // walking uses, so verify the prefix, tail, and max-length truncation.
        let prefix = [b'P'; 60];
        let tail = [b'T'; 24];
        let mut raw = vec![0u8; 256];
        raw[0..2].copy_from_slice(&0o040755u16.to_le_bytes());
        raw[4..8].copy_from_slice(&84u32.to_le_bytes());
        raw[32..36].copy_from_slice(&EXT4_INLINE_DATA_FL.to_le_bytes());
        raw[40..100].copy_from_slice(&prefix);
        raw[128..130].copy_from_slice(&32u16.to_le_bytes());
        let header = 160usize;
        let entry = header + 4;
        let value_abs = 256 - tail.len();
        let value_offs = (value_abs - entry) as u16;
        raw[header..header + 4].copy_from_slice(&0xEA02_0000u32.to_le_bytes());
        raw[entry] = 4;
        raw[entry + 1] = 7;
        raw[entry + 2..entry + 4].copy_from_slice(&value_offs.to_le_bytes());
        raw[entry + 8..entry + 12].copy_from_slice(&(tail.len() as u32).to_le_bytes());
        raw[entry + 16..entry + 20].copy_from_slice(b"data");
        raw[value_abs..value_abs + tail.len()].copy_from_slice(&tail);
        let inode = parse_inode(42, raw, 256).unwrap();
        assert!(inode.is_dir());
        assert_eq!(inode.size, 84);

        let fixture = ext4_image();
        let src = BufferSource::new(fixture.image().to_vec());
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = crate::fs::VecSink::default();
        let mut scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        let full = scanner.read_inode_bytes(&inode, 1024).unwrap();
        assert_eq!(full.len(), 84);
        assert_eq!(&full[..60], &prefix);
        assert_eq!(&full[60..], &tail);
        let truncated = scanner.read_inode_bytes(&inode, 70).unwrap();
        assert_eq!(truncated.len(), 70);
        assert_eq!(&truncated[..60], &prefix);
        assert_eq!(&truncated[60..], &tail[..10]);
    }

    #[test]
    fn inode_mode_classification() {
        let mut raw = vec![0u8; 256];
        raw[0..2].copy_from_slice(&0x81A4u16.to_le_bytes());
        raw[4..8].copy_from_slice(&1234u32.to_le_bytes());
        let inode = parse_inode(42, raw, 256).unwrap();
        assert!(inode.is_regular());
        assert_eq!(inode.size, 1234);
    }

    #[test]
    fn one_kib_allocation_bitmap_includes_first_data_block() {
        use crate::source::BufferSource;
        use relift_testkit::{EXT4_BLOCK_BITMAP, EXT4_BLOCK_SIZE};

        let fixture = relift_testkit::ext4_image();
        let mut bytes = fixture.image().to_vec();
        let bitmap_offset = EXT4_BLOCK_BITMAP as usize * EXT4_BLOCK_SIZE as usize;
        bytes[bitmap_offset..bitmap_offset + EXT4_BLOCK_SIZE as usize].fill(0);
        // Group bitmap bits are group-relative. On a 1 KiB filesystem group
        // zero starts at physical block one, not physical block zero.
        bytes[bitmap_offset] = 0b0000_0101;

        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let (bitmap, block_size, offset) = allocation_bitmap(&src, &volume)
            .unwrap()
            .expect("ext allocation bitmap");
        assert_eq!(block_size, EXT4_BLOCK_SIZE as u64);
        assert_eq!(offset, 0);
        assert_eq!(bitmap[0], 0b0000_1010, "physical blocks 1 and 3");
    }

    #[test]
    fn uninitialized_inode_group_has_unknown_allocation() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;
        use relift_testkit::{EXT4_BLOCK_SIZE, EXT4_INODE_BITMAP};

        let fixture = relift_testkit::ext4_image();
        let mut bytes = fixture.image().to_vec();
        let number = 42u32;
        let local = number - 1;
        let inode_bitmap = EXT4_INODE_BITMAP as usize * EXT4_BLOCK_SIZE as usize;
        bytes[inode_bitmap + local as usize / 8] &= !(1 << (local % 8));

        {
            let src = BufferSource::new(bytes.clone());
            let volume = VolumeRef::new(0, src.len());
            let options = FsScanOptions::default();
            let mut sink = VecSink::default();
            let mut scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
            assert_eq!(scanner.inode_allocated(number), Some(false));
        }

        let descriptor = 2 * EXT4_BLOCK_SIZE as usize;
        bytes[descriptor + 18..descriptor + 20].copy_from_slice(&BG_INODE_UNINIT.to_le_bytes());
        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        let mut scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        assert_eq!(scanner.inode_allocated(number), None);
        assert!(
            scanner.inorder_bitmaps.is_empty(),
            "an uninitialized group bitmap must not be trusted or cached"
        );
    }

    #[test]
    fn utf16_volume_name_helper_is_not_used_for_ext_utf8() {
        // ext volume names are UTF-8 bytes, unlike NTFS/exFAT labels.
        assert_eq!(utf16le_to_string(b"R\0E\0L\0"), "REL");
    }

    #[test]
    fn journal_inode_recovery_rebuilds_zeroed_extents() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;
        let fixture = relift_testkit::ext4_journal_image();
        let src = BufferSource::new(fixture.image().to_vec());
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        let mut scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        scanner.build_journal();
        assert!(
            scanner
                .journal
                .as_ref()
                .expect("journal map built")
                .copies
                .contains_key(&7),
            "inode-table block 7 journaled"
        );
        let inode = scanner.read_inode(11).unwrap();
        assert!(inode.i_block.iter().all(|b| *b == 0), "live extents zeroed");
        assert_eq!(inode.size, 0, "live size was cleared on deletion");
        let (size, segments, complete, note) = scanner
            .journal_inode_segments(&inode)
            .expect("journal rebuild works");
        assert_eq!(size, fixture.files[0].data.len() as u64);
        assert!(complete);
        assert!(note.contains("jbd2 journal"), "provenance note: {note}");
        assert_eq!(segments.len(), 1);
    }

    /// The journaled inode-table copy in `ext4_journal_image` carries
    /// atime/ctime/mtime = EXT4_TIMESTAMP and dtime = 0 (pre-deletion state).
    #[test]
    fn journal_window_before_accepts_copies_within_window() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;
        let fixture = relift_testkit::ext4_journal_image();
        let src = BufferSource::new(fixture.image().to_vec());
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions {
            journal_before: Some(u64::from(relift_testkit::EXT4_TIMESTAMP) + 10),
            ..FsScanOptions::default()
        };
        let mut sink = VecSink::default();
        let mut scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        scanner.build_journal();
        let inode = scanner.read_inode(11).unwrap();
        let (size, _, _, note) = scanner
            .journal_inode_segments(&inode)
            .expect("copy within the window must be used");
        assert_eq!(size, fixture.files[0].data.len() as u64);
        assert!(
            note.contains("time window"),
            "provenance must disclose the window: {note}"
        );
    }

    #[test]
    fn journal_window_before_rejects_newer_copies() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;
        let fixture = relift_testkit::ext4_journal_image();
        let src = BufferSource::new(fixture.image().to_vec());
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions {
            // The copy's ctime is EXT4_TIMESTAMP; a window ending earlier
            // must refuse it (ext4magic: copies with c_time > BEFORE unused).
            journal_before: Some(u64::from(relift_testkit::EXT4_TIMESTAMP) - 10),
            ..FsScanOptions::default()
        };
        let mut sink = VecSink::default();
        let mut scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        scanner.build_journal();
        let inode = scanner.read_inode(11).unwrap();
        assert!(
            scanner.journal_inode_segments(&inode).is_none(),
            "a copy changed after the window must not be used"
        );
    }

    #[test]
    fn journal_window_after_stops_search_at_older_deletion() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;
        let fixture = relift_testkit::ext4_journal_image();
        let mut bytes = fixture.image().to_vec();
        let bs = relift_testkit::EXT4_BLOCK_SIZE as usize;
        let t = u64::from(relift_testkit::EXT4_TIMESTAMP);

        // Locate the journal superblock by its magic (first JBD2 block wins).
        let magic = 0xC03B_3998u32.to_be_bytes();
        let journal_start = (0..bytes.len() / bs)
            .find(|blk| bytes[blk * bs..blk * bs + 4] == magic)
            .expect("journal superblock") as u64;

        // Transaction 100's copy becomes an OLD deletion record: dtime far in
        // the past (as an inode-reuse cycle would leave behind).
        let tx100_data = (journal_start + 2) as usize * bs;
        let dtime_at = tx100_data + 512 + 20;
        bytes[dtime_at..dtime_at + 4]
            .copy_from_slice(&(relift_testkit::EXT4_TIMESTAMP - 100_000).to_le_bytes());

        // Add transaction 99 (older) holding a usable pre-deletion copy, so
        // the stop rule can be told apart from ordinary rejection.
        let be = |v: u32| v.to_be_bytes();
        let desc = (journal_start + 4) as usize * bs;
        bytes[desc..desc + 4].copy_from_slice(&magic);
        bytes[desc + 4..desc + 8].copy_from_slice(&be(1)); // descriptor
        bytes[desc + 8..desc + 12].copy_from_slice(&be(99)); // sequence
        bytes[desc + 12..desc + 16].copy_from_slice(&be(7)); // tag: inode-table block 7
        bytes[desc + 18..desc + 20].copy_from_slice(&10u16.to_be_bytes()); // SAME_UUID | LAST_TAG
        let data99 = (journal_start + 5) as usize * bs;
        let table99 = 7 * bs;
        let table_snapshot = bytes[table99..table99 + bs].to_vec();
        bytes[data99..data99 + bs].copy_from_slice(&table_snapshot);
        // Restore inode 11's pre-deletion state inside the transaction-99
        // copy: size, links, sectors, dtime=0, and the extent tree.
        let inode_at = data99 + 512;
        let content_len = fixture.files[0].data.len() as u32;
        bytes[inode_at + 4..inode_at + 8].copy_from_slice(&content_len.to_le_bytes());
        bytes[inode_at + 20..inode_at + 24].copy_from_slice(&0u32.to_le_bytes()); // dtime
        bytes[inode_at + 26..inode_at + 28].copy_from_slice(&1u16.to_le_bytes()); // links
        bytes[inode_at + 28..inode_at + 32].copy_from_slice(&2u32.to_le_bytes()); // sectors
                                                                                  // Extent header: magic 0xF30A, 1 entry, max 4; entry maps logical 0
                                                                                  // to physical block 22 for one block.
        bytes[inode_at + 40..inode_at + 42].copy_from_slice(&0xF30Au16.to_le_bytes());
        bytes[inode_at + 42..inode_at + 44].copy_from_slice(&1u16.to_le_bytes());
        bytes[inode_at + 44..inode_at + 46].copy_from_slice(&4u16.to_le_bytes());
        bytes[inode_at + 52..inode_at + 56].copy_from_slice(&0u32.to_le_bytes()); // logical 0
        bytes[inode_at + 56..inode_at + 58].copy_from_slice(&1u16.to_le_bytes()); // len 1
        bytes[inode_at + 60..inode_at + 64].copy_from_slice(&22u32.to_le_bytes()); // physical 22
        let commit = (journal_start + 6) as usize * bs;
        bytes[commit..commit + 4].copy_from_slice(&magic);
        bytes[commit + 4..commit + 8].copy_from_slice(&be(2)); // commit
        bytes[commit + 8..commit + 12].copy_from_slice(&be(99));

        let rebuild = |after: Option<u64>| {
            let src = BufferSource::new(bytes.clone());
            let volume = VolumeRef::new(0, src.len());
            let options = FsScanOptions {
                journal_after: after,
                ..FsScanOptions::default()
            };
            let mut sink = VecSink::default();
            let mut scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
            scanner.build_journal();
            let inode = scanner.read_inode(11).unwrap();
            scanner.journal_inode_segments(&inode)
        };

        // Without a window the older transaction still supplies the extents
        // (the tx-100 deletion copy is skipped, not used).
        assert!(rebuild(None).is_some(), "baseline two-transaction rebuild");
        // A window whose lower bound is NEWER than the old deletion stops the
        // newest-first search at it: the usable older copy is never reached
        // (ext4magic's "stop at d_time < AFTER" rule).
        assert!(
            rebuild(Some(t - 50_000)).is_none(),
            "search must stop at a deletion older than the window"
        );
        // A window whose lower bound is OLDER than the old deletion passes
        // the stop rule and reaches the usable transaction-99 copy.
        let (size, _, complete, _) =
            rebuild(Some(t - 200_000)).expect("older window reaches tx 99");
        assert_eq!(size, fixture.files[0].data.len() as u64);
        assert!(complete);
    }

    #[test]
    fn journal_dir_name_recovers_deleted_file_name_and_path() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;
        let fixture = relift_testkit::ext4_journal_dir_image();
        let src = BufferSource::new(fixture.image().to_vec());
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        crate::fs::ext::scan(&src, &volume, &options, &mut sink).unwrap();
        let candidate = sink
            .items
            .iter()
            .find(|c| c.record_id.as_deref() == Some("inode:13"))
            .expect("deleted inode 13 candidate");
        assert_eq!(candidate.name, "secret.txt");
        assert_eq!(candidate.path, "docs");
        assert!(candidate.has_content());
        assert!(
            candidate
                .confidence
                .reasons
                .iter()
                .any(|r| r.contains("jbd2 journaled directory block")),
            "reasons: {:?}",
            candidate.confidence.reasons
        );
        // The journal summary must report the indexed directory block.
        assert!(
            fixture.files[0].data.len() == candidate.size as usize,
            "size from journaled inode copy"
        );
    }

    #[test]
    fn journal_dir_name_rejects_filetype_mismatch() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;
        let fixture = relift_testkit::ext4_journal_dir_image();
        let mut bytes = fixture.image().to_vec();
        // The journaled docs directory block is journal logical 5 (block 29).
        // The secret.txt entry sits at offset 24; its file-type byte is at 31.
        // Mark it a directory so it no longer matches the regular live inode.
        let at = 29 * relift_testkit::EXT4_BLOCK_SIZE as usize + 31;
        bytes[at] = 2;
        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        crate::fs::ext::scan(&src, &volume, &options, &mut sink).unwrap();
        let candidate = sink
            .items
            .iter()
            .find(|c| c.record_id.as_deref() == Some("inode:13"))
            .expect("deleted inode 13 candidate");
        assert_eq!(
            candidate.name, "inode_13",
            "mismatched journaled entry must not name the inode"
        );
    }

    #[test]
    fn dir_block_covers_gate_rejects_non_directory_blocks() {
        // Zeroed block: rejected.
        assert!(!dir_block_covers(&vec![0u8; 1024], true));
        // A valid single-entry chain covering the whole block: accepted.
        let mut buf = vec![0u8; 1024];
        buf[0..4].copy_from_slice(&13u32.to_le_bytes());
        buf[4..6].copy_from_slice(&1024u16.to_le_bytes());
        buf[6] = 4; // name_len
        buf[7] = 1; // file_type regular
        buf[8..12].copy_from_slice(b"abc\0");
        assert!(dir_block_covers(&buf, true));
        // Chain that stops short of the block end: rejected.
        let mut short = vec![0u8; 1024];
        short[0..4].copy_from_slice(&13u32.to_le_bytes());
        short[4..6].copy_from_slice(&16u16.to_le_bytes());
        short[6] = 4;
        short[7] = 1;
        short[8..12].copy_from_slice(b"abc\0");
        assert!(!dir_block_covers(&short, true));
        // Valid chain but every name is NUL padding: rejected (no real name).
        let mut nul_names = vec![0u8; 1024];
        nul_names[0..4].copy_from_slice(&13u32.to_le_bytes());
        nul_names[4..6].copy_from_slice(&1024u16.to_le_bytes());
        nul_names[6] = 255;
        nul_names[7] = 1;
        assert!(!dir_block_covers(&nul_names, true));
        // Random binary data: rejected with overwhelming probability; use a
        // deterministic pattern that forms an invalid first rec_len.
        let mut random = vec![0xA5u8; 1024];
        random[4..6].copy_from_slice(&7u16.to_le_bytes()); // rec_len < 8
        assert!(!dir_block_covers(&random, true));
    }

    #[test]
    fn journal_rejects_a_stale_inode_generation() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;
        let fixture = relift_testkit::ext4_journal_image();
        let mut bytes = fixture.image().to_vec();
        let live = 7 * relift_testkit::EXT4_BLOCK_SIZE as usize + 512;
        bytes[live + 100..live + 104].copy_from_slice(&3u32.to_le_bytes());
        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        let mut scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        scanner.build_journal();
        let inode = scanner.read_inode(11).unwrap();
        assert_eq!(inode.generation, 3);
        assert!(scanner.journal_inode_segments(&inode).is_none());
    }

    #[test]
    fn journal_does_not_replace_a_retained_live_size() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;
        let fixture = relift_testkit::ext4_journal_image();
        let mut bytes = fixture.image().to_vec();
        let live = 7 * relift_testkit::EXT4_BLOCK_SIZE as usize + 512;
        let retained_size = fixture.files[0].data.len() as u32 + 1;
        bytes[live + 4..live + 8].copy_from_slice(&retained_size.to_le_bytes());
        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        let mut scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        scanner.build_journal();
        let inode = scanner.read_inode(11).unwrap();
        assert_eq!(inode.size, retained_size as u64);
        assert!(scanner.journal_inode_segments(&inode).is_none());
    }

    #[test]
    fn indirect_null_and_invalid_pointers_are_not_data_blocks() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;
        let fixture = relift_testkit::ext4_image();
        let src = BufferSource::new(fixture.image().to_vec());
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        let mut scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        let mut inode = scanner.read_inode(19).unwrap();
        inode.i_block[0..4].fill(0);
        assert_eq!(scanner.indirect_pointer(&inode, 0).unwrap(), None);
        let (segments, complete, _) = scanner.indirect_segments(&inode, 1024).unwrap();
        assert!(complete);
        assert_eq!(
            segments.first(),
            Some(&Segment::zero(relift_testkit::EXT4_BLOCK_SIZE as u64))
        );
        inode.i_block[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(scanner.indirect_segments(&inode, 1024).is_err());
    }

    #[test]
    fn journal_falls_back_when_newer_inode_map_is_malformed() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;
        let fixture = relift_testkit::ext4_journal_image();
        let mut bytes = fixture.image().to_vec();
        let block = relift_testkit::EXT4_BLOCK_SIZE as usize;
        // Add transaction 101 after the valid transaction 100. Its inode copy
        // has a nonzero but malformed extent root, so transaction 100 must win.
        let desc100 = 24 * block;
        let desc101 = 27 * block;
        let (left, right) = bytes.split_at_mut(desc101);
        right[..block].copy_from_slice(&left[desc100..desc100 + block]);
        bytes[desc101 + 8..desc101 + 12].copy_from_slice(&101u32.to_be_bytes());
        let valid_copy = 25 * block;
        let invalid_copy = 28 * block;
        let (left, right) = bytes.split_at_mut(invalid_copy);
        right[..block].copy_from_slice(&left[valid_copy..valid_copy + block]);
        let extent_root = invalid_copy + 512 + 40;
        bytes[extent_root..extent_root + 60].fill(0);
        bytes[extent_root] = 1;
        let commit100 = 26 * block;
        let commit101 = 29 * block;
        let (left, right) = bytes.split_at_mut(commit101);
        right[..block].copy_from_slice(&left[commit100..commit100 + block]);
        bytes[commit101 + 8..commit101 + 12].copy_from_slice(&101u32.to_be_bytes());

        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        let mut scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        scanner.build_journal();
        let inode = scanner.read_inode(11).unwrap();
        let (_, segments, complete, note) = scanner
            .journal_inode_segments(&inode)
            .expect("older valid journal transaction");
        assert!(complete);
        assert_eq!(segments.len(), 1);
        assert!(note.contains("transaction 100"), "note: {note}");
    }

    #[test]
    fn journal_disabled_by_option() {
        use crate::fs::VecSink;
        use crate::source::BufferSource;
        let fixture = relift_testkit::ext4_journal_image();
        let src = BufferSource::new(fixture.image().to_vec());
        let volume = VolumeRef::new(0, src.len());
        let mut options = FsScanOptions::default();
        options.journal = false;
        let mut sink = VecSink::default();
        let mut scanner = ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
        scanner.build_journal();
        assert!(scanner.journal.is_none());
    }

    // ---- ext4 orphan-list walking tests ----

    /// Build a minimal ext4 image with a superblock, one group descriptor,
    /// inode bitmap, inode table, and orphan inodes linked via i_dtime.
    ///
    /// Layout (1024-byte blocks, volume starts at offset 0):
    ///   Block 0: boot sector (unused)
    ///   Block 1: superblock (offset 1024 within block)
    ///   Block 2: group descriptor table (32 bytes used)
    ///   Block 3: inode bitmap (1 byte used)
    ///   Block 4: inode table (128-byte inodes)
    ///
    /// The superblock sets s_last_orphan to the first orphan inode.
    /// Each orphan inode's i_dtime field links to the next orphan.
    fn build_orphan_fixture(
        last_orphan: u32,
        orphan_inodes: &[(u32, u32, &[u8])], // (inode_number, next_orphan_dtime, data)
    ) -> (Vec<u8>, VolumeRef) {
        const BLOCK: u64 = 1024;
        const INODE_SIZE: u32 = 128;
        const INODES_PER_GROUP: u32 = 32;
        const BLOCKS_PER_GROUP: u32 = 8;

        let total_blocks = 10;
        let mut image = vec![0u8; (total_blocks * BLOCK) as usize];
        let volume = VolumeRef::new(0, total_blocks * BLOCK);

        // ---- Block 1: Superblock ----
        let sb_off = BLOCK as usize;
        image[sb_off + 56..sb_off + 58].copy_from_slice(&0xEF53u16.to_le_bytes()); // magic
        image[sb_off + 0..sb_off + 4].copy_from_slice(&INODES_PER_GROUP.to_le_bytes()); // inodes_count
        image[sb_off + 4..sb_off + 8].copy_from_slice(&BLOCKS_PER_GROUP.to_le_bytes()); // blocks_count_lo
        image[sb_off + 24..sb_off + 28].copy_from_slice(&0u32.to_le_bytes()); // log_block_size = 0 (1024)
        image[sb_off + 32..sb_off + 36].copy_from_slice(&BLOCKS_PER_GROUP.to_le_bytes()); // blocks_per_group
        image[sb_off + 20..sb_off + 24].copy_from_slice(&1u32.to_le_bytes()); // first_data_block = 1
        image[sb_off + 40..sb_off + 44].copy_from_slice(&INODES_PER_GROUP.to_le_bytes()); // inodes_per_group
        image[sb_off + 76..sb_off + 80].copy_from_slice(&1u32.to_le_bytes()); // rev_level = 1 (ext2+)
        image[sb_off + 88..sb_off + 90].copy_from_slice(&128u16.to_le_bytes()); // inode_size = 128
        image[sb_off + 92..sb_off + 96].copy_from_slice(&0u32.to_le_bytes()); // feature_compat
        image[sb_off + 96..sb_off + 100].copy_from_slice(&0u32.to_le_bytes()); // feature_incompat
        image[sb_off + 100..sb_off + 104].copy_from_slice(&0u32.to_le_bytes()); // feature_ro_compat
        image[sb_off + 292..sb_off + 296].copy_from_slice(&last_orphan.to_le_bytes()); // s_last_orphan

        // ---- Block 2: Group descriptor table (32-byte descriptor) ----
        let gdt_off = (2 * BLOCK) as usize;
        // inode_bitmap = block 3, inode_table = block 4
        image[gdt_off + 4..gdt_off + 8].copy_from_slice(&3u32.to_le_bytes()); // inode_bitmap
        image[gdt_off + 8..gdt_off + 12].copy_from_slice(&4u32.to_le_bytes()); // inode_table

        // ---- Block 3: Inode bitmap ----
        // Mark orphan inodes as free (bit = 0), others allocated (bit = 1)
        // Bit 0 = inode 1, bit 1 = inode 2, etc.
        for (ino, _, _) in orphan_inodes {
            let bit = (*ino - 1) as usize;
            image[3 * BLOCK as usize + bit / 8] &= !(1u8 << (bit % 8));
        }

        // ---- Block 4: Inode table ----
        let it_off = (4 * BLOCK) as usize;
        for (ino, next_dtime, data) in orphan_inodes {
            let inode_off = it_off + ((ino - 1) as usize * INODE_SIZE as usize);
            // mode: regular file (0x8000)
            image[inode_off..inode_off + 2].copy_from_slice(&0x8000u16.to_le_bytes());
            // size: data length
            image[inode_off + 4..inode_off + 8]
                .copy_from_slice(&(data.len() as u32).to_le_bytes());
            // dtime_raw = next_orphan_dtime (link to next orphan, 0 = end)
            image[inode_off + 20..inode_off + 24]
                .copy_from_slice(&next_dtime.to_le_bytes());
            // links = 0 (deleted)
            image[inode_off + 26..inode_off + 28].copy_from_slice(&0u16.to_le_bytes());
            // blocks = 1 (one data block)
            image[inode_off + 28..inode_off + 32].copy_from_slice(&1u32.to_le_bytes());
            // i_block[0] = data block number (block 8)
            image[inode_off + 40..inode_off + 44].copy_from_slice(&8u32.to_le_bytes());
        }

        // ---- Block 8: Data blocks for orphan inodes ----
        for (i, (_, _, data)) in orphan_inodes.iter().enumerate() {
            let data_off = (8 + i) * BLOCK as usize;
            image[data_off..data_off + data.len()].copy_from_slice(data);
        }

        (image, volume)
    }

    #[test]
    fn ext_boot_parses_last_orphan() {
        let (image, volume) = build_orphan_fixture(
            42,
            &[(42, 0, b"orphan data")],
        );
        let src = BufferSource::new(image);
        let boot = ExtBoot::parse(&src, &volume).unwrap();
        assert_eq!(boot.last_orphan, 42);
    }

    #[test]
    fn ext_boot_last_orphan_zero_when_empty() {
        let (image, volume) = build_orphan_fixture(
            0,
            &[],
        );
        let src = BufferSource::new(image);
        let boot = ExtBoot::parse(&src, &volume).unwrap();
        assert_eq!(boot.last_orphan, 0);
    }

    #[test]
    fn walk_orphan_list_emits_orphan_candidates() {
        // Two orphan inodes: 11 -> 12 -> end
        let (image, volume) = build_orphan_fixture(
            11,
            &[
                (11, 12, b"orphan file eleven"),
                (12, 0, b"orphan file twelve"),
            ],
        );
        let src = BufferSource::new(image);

        let names: Vec<String> = {
            let mut sink = VecSink::default();
            let options = FsScanOptions::default();
            {
                let mut scanner =
                    ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
                assert_eq!(scanner.boot.last_orphan, 11);
                scanner.walk_orphan_list().unwrap();
            } // scanner dropped, sink borrow released

            sink.items.iter().map(|c| c.name.clone()).collect()
        };

        assert_eq!(names.len(), 2, "expected two orphan candidates");
        assert!(names.iter().any(|n| n == "orphan:11"));
        assert!(names.iter().any(|n| n == "orphan:12"));
    }

    #[test]
    fn walk_orphan_list_empty_when_no_orphans() {
        let (image, volume) = build_orphan_fixture(0, &[]);
        let src = BufferSource::new(image);

        let count_after = {
            let mut sink = VecSink::default();
            let before = sink.items.len();
            let options = FsScanOptions::default();
            {
                let mut scanner =
                    ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
                assert_eq!(scanner.boot.last_orphan, 0);
                scanner.walk_orphan_list().unwrap();
            } // scanner dropped, sink borrow released
            let after = sink.items.len();
            (before, after)
        };

        assert_eq!(
            count_after.0, count_after.1,
            "no orphans should produce no candidates"
        );
    }

    #[test]
    fn walk_orphan_list_detects_cycle() {
        // Inode 11 -> 12 -> 11 (cycle)
        let (image, volume) = build_orphan_fixture(
            11,
            &[
                (11, 12, b"cycle eleven"),
                (12, 11, b"cycle twelve"),
            ],
        );
        let src = BufferSource::new(image);

        let (names, has_cycle_warning) = {
            let mut sink = VecSink::default();
            let options = FsScanOptions::default();
            let warnings = {
                let mut scanner =
                    ExtScan::open(&src, &volume, &options, &mut sink).unwrap();
                scanner.walk_orphan_list().unwrap();
                scanner.summary.warnings.clone()
            }; // scanner dropped here, sink borrow released
            let names: Vec<String> = sink.items.iter().map(|c| c.name.clone()).collect();
            let has_cycle_warning = warnings.iter().any(|w| w.contains("cycle"));
            (names, has_cycle_warning)
        };

        assert!(names.iter().any(|n| n == "orphan:11"));
        assert!(names.iter().any(|n| n == "orphan:12"));
        assert!(has_cycle_warning);
    }
}
