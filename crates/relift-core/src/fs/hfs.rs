//! HFS+ (Mac OS Extended) metadata recovery.
//!
//! HFS+ uses B-trees for its catalog and extents overflow. Deleted files leave
//! entries in the catalog B-tree with a "deleted" flag, and their extents may
//! remain in the extents overflow B-tree until reused.

use std::collections::{HashMap, HashSet};

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::{Error, Result};
use crate::fs::{
    read_at_volume, CandidateSink, FsInfo, FsKind, FsScanOptions, FsSummary, VolumeRef,
};
use crate::source::ReadOnlySource;
use crate::util::{u16_be, u32_be, u64_be, u8_at};

const HFS_PLUS_MAGIC: u16 = 0x482B; // 'H+'
const HFSX_MAGIC: u16 = 0x4858; // 'HX'
const HFS_MIN_SIZE: u64 = 512 * 1024; // 512 KB minimum

#[derive(Debug, Clone)]
struct HfsPlusVolumeHeader {
    signature: u16,
    version: u16,
    attributes: u32,
    last_mounted_version: u32,
    journal_info_block: u32,
    create_date: u32,
    modify_date: u32,
    backup_date: u32,
    checked_date: u32,
    file_count: u32,
    folder_count: u32,
    block_size: u32,
    total_blocks: u32,
    free_blocks: u32,
    next_allocation: u32,
    rsrc_clump_sz: u32,
    data_clump_sz: u32,
    next_cnid: u32,
    write_count: u32,
    encodings_bitmap: u64,
    finder_info: [u32; 8],
    allocation_file: BTreeRef,
    extents_file: BTreeRef,
    catalog_file: BTreeRef,
    attributes_file: BTreeRef,
    startup_file: BTreeRef,
}

#[derive(Debug, Clone, Default)]
struct BTreeRef {
    tree_depth: u16,
    root_node: u32,
    leaf_records: u32,
    first_leaf_node: u32,
    last_leaf_node: u32,
    node_size: u16,
    max_key_length: u16,
    total_nodes: u32,
    free_nodes: u32,
    reserved1: u16,
    reserved2: u32,
    clump_size: u32,
    btree_type: u8,
    key_compare_type: u8,
    attributes: u32,
}

impl HfsPlusVolumeHeader {
    fn parse(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Result<Self> {
        if volume.length < 1024 {
            return Err(Error::invalid("volume too small for HFS+ header"));
        }
        let buf = read_at_volume(src, volume, 1024, 512)?;
        if buf.len() < 512 {
            return Err(Error::invalid("truncated HFS+ volume header"));
        }
        let signature = u16_be(&buf, 0).unwrap_or(0);
        if signature != HFS_PLUS_MAGIC && signature != HFSX_MAGIC {
            return Err(Error::invalid("missing HFS+ signature"));
        }

        Ok(Self {
            signature,
            version: u16_be(&buf, 2).unwrap_or(0),
            attributes: u32_be(&buf, 4).unwrap_or(0),
            last_mounted_version: u32_be(&buf, 8).unwrap_or(0),
            journal_info_block: u32_be(&buf, 12).unwrap_or(0),
            create_date: u32_be(&buf, 16).unwrap_or(0),
            modify_date: u32_be(&buf, 20).unwrap_or(0),
            backup_date: u32_be(&buf, 24).unwrap_or(0),
            checked_date: u32_be(&buf, 28).unwrap_or(0),
            file_count: u32_be(&buf, 32).unwrap_or(0),
            folder_count: u32_be(&buf, 36).unwrap_or(0),
            block_size: u32_be(&buf, 40).unwrap_or(4096),
            total_blocks: u32_be(&buf, 44).unwrap_or(0),
            free_blocks: u32_be(&buf, 48).unwrap_or(0),
            next_allocation: u32_be(&buf, 52).unwrap_or(0),
            rsrc_clump_sz: u32_be(&buf, 56).unwrap_or(0),
            data_clump_sz: u32_be(&buf, 60).unwrap_or(0),
            next_cnid: u32_be(&buf, 64).unwrap_or(0),
            write_count: u32_be(&buf, 68).unwrap_or(0),
            encodings_bitmap: u64_be(&buf, 72).unwrap_or(0),
            finder_info: [
                u32_be(&buf, 80).unwrap_or(0),
                u32_be(&buf, 84).unwrap_or(0),
                u32_be(&buf, 88).unwrap_or(0),
                u32_be(&buf, 92).unwrap_or(0),
                u32_be(&buf, 96).unwrap_or(0),
                u32_be(&buf, 100).unwrap_or(0),
                u32_be(&buf, 104).unwrap_or(0),
                u32_be(&buf, 108).unwrap_or(0),
            ],
            allocation_file: BTreeRef::parse(&buf, 112)
                .ok_or_else(|| Error::Corrupt("invalid allocation file btree".into()))?,
            extents_file: BTreeRef::parse(&buf, 160)
                .ok_or_else(|| Error::Corrupt("invalid extents file btree".into()))?,
            catalog_file: BTreeRef::parse(&buf, 208)
                .ok_or_else(|| Error::Corrupt("invalid catalog file btree".into()))?,
            attributes_file: BTreeRef::parse(&buf, 256)
                .ok_or_else(|| Error::Corrupt("invalid attributes file btree".into()))?,
            startup_file: BTreeRef::parse(&buf, 304)
                .ok_or_else(|| Error::Corrupt("invalid startup file btree".into()))?,
        })
    }
}

impl BTreeRef {
    fn parse(buf: &[u8], offset: usize) -> Option<Self> {
        if offset + 48 > buf.len() {
            return None;
        }
        Some(Self {
            tree_depth: u16_be(buf, offset)?,
            root_node: u32_be(buf, offset + 2)?,
            leaf_records: u32_be(buf, offset + 4)?,
            first_leaf_node: u32_be(buf, offset + 8)?,
            last_leaf_node: u32_be(buf, offset + 12)?,
            node_size: u16_be(buf, offset + 14)?,
            max_key_length: u16_be(buf, offset + 16)?,
            total_nodes: u32_be(buf, offset + 18)?,
            free_nodes: u32_be(buf, offset + 22)?,
            reserved1: u16_be(buf, offset + 26)?,
            reserved2: u32_be(buf, offset + 28)?,
            clump_size: u32_be(buf, offset + 32)?,
            btree_type: u8_at(buf, offset + 36)?,
            key_compare_type: u8_at(buf, offset + 37)?,
            attributes: u32_be(buf, offset + 38)?,
        })
    }
}

// Catalog B-tree node types.
const BT_NODE_INDEX: u8 = 0x00;
const BT_NODE_HEADER: u8 = 0x01;
const BT_NODE_MAP: u8 = 0x02;
const BT_NODE_LEAF: u8 = 0xFE;

// Catalog record types.
const CATALOG_FOLDER_THREAD: u16 = 0x0001;
const CATALOG_FILE_THREAD: u16 = 0x0002;
const CATALOG_FOLDER: u16 = 0x0003;
const CATALOG_FILE: u16 = 0x0004;

const HFS_ROOT_CNID: u32 = 2;
const HFS_PARENT_OF_ROOT: u32 = 1;

/// Parse a catalog B-tree key at `at`: `keyLength u16 | parentID u32 |
/// nameLength u16 | UTF-16BE name`. `keyLength` counts itself, so the key
/// occupies `2 + key_len` bytes and the record type follows immediately.
/// Returns `(key_len, parent_cnid, name)`.
fn parse_catalog_key(buf: &[u8], at: usize) -> Option<(usize, u32, String)> {
    let key_len = u16_be(buf, at)? as usize;
    if key_len < 8 {
        return None;
    }
    let key_end = at.checked_add(2)?.checked_add(key_len)?;
    if key_end > buf.len() {
        return None;
    }
    let parent = u32_be(buf, at + 2)?;
    let name_len = u16_be(buf, at + 6)? as usize;
    if 8 + name_len.checked_mul(2)? > key_len {
        return None;
    }
    let chars: Vec<u16> = (0..name_len)
        .map(|i| u16_be(buf, at + 8 + i * 2).unwrap_or(0))
        .collect();
    let name = String::from_utf16(&chars).ok()?;
    Some((key_len, parent, name))
}

/// Names in slack-recovered records must look like real catalog names: valid
/// UTF-16; folder/file keys carry a non-empty name without control characters.
fn plausible_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c >= '\u{20}' && c != '\u{7F}')
}

/// Minimal record-body size (after the record-type u16) per record type.
fn min_body_len(record_type: u16) -> Option<usize> {
    match record_type {
        CATALOG_FOLDER_THREAD | CATALOG_FILE_THREAD => Some(4),
        CATALOG_FOLDER => Some(142),
        CATALOG_FILE => Some(310),
        _ => None,
    }
}

/// One catalog record found either through the B-tree record offsets
/// (`from_slack == false`) or by scanning node slack space for orphaned
/// records left behind after deletion (`from_slack == true`).
#[derive(Debug, Clone)]
struct RawRecord {
    record_type: u16,
    key_parent: u32,
    key_name: String,
    body: Vec<u8>,
    from_slack: bool,
}

/// Parse a linked record spanning `buf[start..end]`.
/// `buf[start..]` layout: [record_type u16][key][body] (total_len prefix is
/// consumed by the caller via `rec_off + 2`).
fn parse_linked_record(buf: &[u8], start: usize, end: usize) -> Option<RawRecord> {
    if start + 2 > end {
        return None;
    }
    let rtype = u16_be(buf, start)?;
    let key_start = start + 2;
    let (key_len, parent, name) = match parse_catalog_key(buf, key_start) {
        Some((kl, p, n)) => (kl, p, n),
        None => return None,
    };
    let body_off = key_start + key_len; // key_len includes its own 2-byte field
    let min = match min_body_len(rtype) {
        Some(m) => m,
        None => return None,
    };
    if body_off + min > end {
        return None;
    }
    Some(RawRecord {
        record_type: rtype,
        key_parent: parent,
        key_name: name,
        body: buf[body_off..end].to_vec(),
        from_slack: false,
    })
}

/// Extra sanity check for a slack-candidate file record body: nonzero CNID
/// and a data fork whose logical size fits inside the volume and is covered
/// by its block count.
fn plausible_file_body(body: &[u8], volume_len: u64, block_size: u32) -> bool {
    if body.len() < 310 {
        return false;
    }
    if u32_be(body, 10).unwrap_or(0) == 0 {
        return false;
    }
    let logical = u64_be(body, 150).unwrap_or(0);
    let total_blocks = u32_be(body, 162).unwrap_or(0);
    if logical > volume_len {
        return false;
    }
    if logical > 0 && (total_blocks as u64) * (block_size as u64) < logical {
        return false;
    }
    true
}

/// Folder-record slack sanity check: nonzero CNID, bounded valence.
fn plausible_folder_body(body: &[u8]) -> bool {
    if body.len() < 142 {
        return false;
    }
    u32_be(body, 6).unwrap_or(0) != 0 && u32_be(body, 2).unwrap_or(u32::MAX) < 1_000_000
}

/// Scan a catalog node's raw bytes for orphaned records that are no longer
/// referenced by the record-offset array. Deleted catalog entries typically
/// survive in the node's free space until the node is reused, which is where
/// most "deleted" HFS+ files are actually found forensically.
fn slack_scan_node(
    buf: &[u8],
    records: &mut Vec<RawRecord>,
    seen: &mut std::collections::HashSet<(u16, u32, String)>,
    volume_len: u64,
    block_size: u32,
) {
    let limit = buf.len().saturating_sub(2);
    let mut at = 16usize; // records start after the 14-byte descriptor
    while at + 4 <= limit {
        // Slack records use the same [record_type u16][key][body] layout.
        let Some(rtype) = u16_be(buf, at) else {
            at += 1;
            continue;
        };
        let key_start = at + 2;
        let parsed = parse_catalog_key(buf, key_start).and_then(|(key_len, parent, name)| {
            let body_off = key_start + key_len; // key_len includes its own 2-byte field
            let min = min_body_len(rtype)?;
            if body_off + min > limit || !plausible_name(&name) {
                return None;
            }
            Some((rtype, parent, name, body_off, min))
        });
        if let Some((rtype, parent, name, body_off, min)) = parsed {
            let body = &buf[body_off..body_off + min];
            let plausible = match rtype {
                CATALOG_FILE => plausible_file_body(body, volume_len, block_size),
                CATALOG_FOLDER => plausible_folder_body(body),
                _ => true,
            };
            if plausible && seen.insert((rtype, parent, name.clone())) {
                records.push(RawRecord {
                    record_type: rtype,
                    key_parent: parent,
                    key_name: name,
                    body: body.to_vec(),
                    from_slack: true,
                });
            }
            at = body_off + min; // skip past this record
            continue;
        }
        at += 1;
    }
}

/// Resolve the full path of a CNID by walking parent thread/folder records.
fn resolve_path(node_info: &HashMap<u32, (u32, String)>, start_cnid: u32) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = start_cnid;
    for _ in 0..64 {
        if cur == 0 || cur == HFS_ROOT_CNID || cur == HFS_PARENT_OF_ROOT {
            break;
        }
        let Some((parent, name)) = node_info.get(&cur) else {
            break;
        };
        if !name.is_empty() {
            parts.push(name.clone());
        }
        if *parent == cur || *parent == HFS_PARENT_OF_ROOT {
            break;
        }
        cur = *parent;
    }
    parts.reverse();
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

#[derive(Debug, Clone)]
struct FolderRecord {
    flags: u16,
    valence: u32,
    cnid: u32,
    create_date: u32,
    content_mod_date: u32,
    attribute_mod_date: u32,
    access_date: u32,
    backup_date: u32,
    permissions: Permissions,
    user_info: FolderUserInfo,
    finder_info: [u32; 16],
    text_encoding: u32,
    reserved: u32,
}

impl FolderRecord {
    /// Parse from the record body (after the record-type u16), per the
    /// HFSPlusCatalogFolder layout.
    fn parse(buf: &[u8], offset: usize) -> Option<Self> {
        if offset + 142 > buf.len() {
            return None;
        }
        let permissions = Permissions {
            owner_id: u32_be(buf, offset + 30)?,
            group_id: u32_be(buf, offset + 34)?,
            admin_flags: u8_at(buf, offset + 38)? as u32,
            owner_flags: u8_at(buf, offset + 39)? as u32,
            mode: u16_be(buf, offset + 40)?,
            reserved: u16_be(buf, offset + 42)?,
        };
        let user_info = FolderUserInfo {
            window: [
                i16::from_be_bytes(buf.get(offset + 46..offset + 48)?.try_into().ok()?),
                i16::from_be_bytes(buf.get(offset + 48..offset + 50)?.try_into().ok()?),
                i16::from_be_bytes(buf.get(offset + 50..offset + 52)?.try_into().ok()?),
                i16::from_be_bytes(buf.get(offset + 52..offset + 54)?.try_into().ok()?),
            ],
            reserved: [
                i32::from_be_bytes(buf.get(offset + 54..offset + 58)?.try_into().ok()?),
                i32::from_be_bytes(buf.get(offset + 58..offset + 62)?.try_into().ok()?),
                i32::from_be_bytes(buf.get(offset + 62..offset + 66)?.try_into().ok()?),
                i32::from_be_bytes(buf.get(offset + 66..offset + 70)?.try_into().ok()?),
            ],
        };
        let mut finder_info = [0u32; 16];
        for (i, slot) in finder_info.iter_mut().enumerate() {
            *slot = u32_be(buf, offset + 70 + i * 4)?;
        }
        Some(Self {
            flags: u16_be(buf, offset)?,
            valence: u32_be(buf, offset + 2)?,
            cnid: u32_be(buf, offset + 6)?,
            create_date: u32_be(buf, offset + 10)?,
            content_mod_date: u32_be(buf, offset + 14)?,
            attribute_mod_date: u32_be(buf, offset + 18)?,
            access_date: u32_be(buf, offset + 22)?,
            backup_date: u32_be(buf, offset + 26)?,
            permissions,
            user_info,
            finder_info,
            text_encoding: u32_be(buf, offset + 134)?,
            reserved: u32_be(buf, offset + 138)?,
        })
    }
}

#[derive(Debug, Clone)]
struct Permissions {
    owner_id: u32,
    group_id: u32,
    admin_flags: u32,
    owner_flags: u32,
    mode: u16,
    reserved: u16,
}

#[derive(Debug, Clone)]
struct FolderUserInfo {
    window: [i16; 4],
    reserved: [i32; 4],
}

#[derive(Debug, Clone)]
struct FileRecord {
    flags: u16,
    file_type: u32,
    file_creator: u32,
    cnid: u32,
    create_date: u32,
    content_mod_date: u32,
    attribute_mod_date: u32,
    access_date: u32,
    backup_date: u32,
    permissions: Permissions,
    user_info: FileUserInfo,
    finder_info: [u32; 16],
    text_encoding: u32,
    reserved: u32,
    data_fork: ForkData,
    resource_fork: ForkData,
}

#[derive(Debug, Clone)]
struct FileUserInfo {
    window: [i16; 4],
    reserved: [i32; 4],
}

#[derive(Debug, Clone)]
struct ForkData {
    logical_size: u64,
    clump_size: u32,
    total_blocks: u32,
    extents: [ExtentDescriptor; 8],
}

#[derive(Debug, Clone, Copy)]
struct ExtentDescriptor {
    start_block: u32,
    block_count: u32,
}

impl ExtentDescriptor {
    fn parse(buf: &[u8], offset: usize) -> Option<Self> {
        if offset + 8 > buf.len() {
            return None;
        }
        Some(Self {
            start_block: u32_be(buf, offset)?,
            block_count: u32_be(buf, offset + 4)?,
        })
    }
}

impl FileRecord {
    fn parse(buf: &[u8], offset: usize) -> Option<Self> {
        if offset + 200 > buf.len() {
            return None;
        }
        let flags = u16_be(buf, offset)?;
        let file_type = u32_be(buf, offset + 2)?;
        let file_creator = u32_be(buf, offset + 6)?;
        let cnid = u32_be(buf, offset + 10)?;
        let create_date = u32_be(buf, offset + 14)?;
        let content_mod_date = u32_be(buf, offset + 18)?;
        let attribute_mod_date = u32_be(buf, offset + 22)?;
        let access_date = u32_be(buf, offset + 26)?;
        let backup_date = u32_be(buf, offset + 30)?;

        let permissions = Permissions {
            owner_id: u32_be(buf, offset + 34)?,
            group_id: u32_be(buf, offset + 38)?,
            admin_flags: u32_be(buf, offset + 42)?,
            owner_flags: u32_be(buf, offset + 46)?,
            mode: u16_be(buf, offset + 50)?,
            reserved: u16_be(buf, offset + 52)?,
        };

        let user_info = FileUserInfo {
            window: [
                i16::from_be_bytes(buf.get(offset + 54..offset + 56)?.try_into().ok()?),
                i16::from_be_bytes(buf.get(offset + 56..offset + 58)?.try_into().ok()?),
                i16::from_be_bytes(buf.get(offset + 58..offset + 60)?.try_into().ok()?),
                i16::from_be_bytes(buf.get(offset + 60..offset + 62)?.try_into().ok()?),
            ],
            reserved: [
                i32::from_be_bytes(buf.get(offset + 62..offset + 66)?.try_into().ok()?),
                i32::from_be_bytes(buf.get(offset + 66..offset + 70)?.try_into().ok()?),
                i32::from_be_bytes(buf.get(offset + 70..offset + 74)?.try_into().ok()?),
                i32::from_be_bytes(buf.get(offset + 74..offset + 78)?.try_into().ok()?),
            ],
        };

        let mut finder_info = [0u32; 16];
        for (i, slot) in finder_info.iter_mut().enumerate() {
            *slot = u32_be(buf, offset + 78 + i * 4)?;
        }

        let text_encoding = u32_be(buf, offset + 142)?;
        let reserved = u32_be(buf, offset + 146)?;

        let data_fork = ForkData::parse(buf, offset + 150)?;
        let resource_fork = ForkData::parse(buf, offset + 230)?;

        Some(Self {
            flags,
            file_type,
            file_creator,
            cnid,
            create_date,
            content_mod_date,
            attribute_mod_date,
            access_date,
            backup_date,
            permissions,
            user_info,
            finder_info,
            text_encoding,
            reserved,
            data_fork,
            resource_fork,
        })
    }

    fn is_deleted(&self) -> bool {
        self.flags & 0x0001 != 0
    }
}

impl ForkData {
    fn parse(buf: &[u8], offset: usize) -> Option<Self> {
        if offset + 80 > buf.len() {
            return None;
        }
        let logical_size = u64_be(buf, offset)?;
        let clump_size = u32_be(buf, offset + 8)?;
        let total_blocks = u32_be(buf, offset + 12)?;
        let mut extents = [ExtentDescriptor {
            start_block: 0,
            block_count: 0,
        }; 8];
        for (i, slot) in extents.iter_mut().enumerate() {
            if let Some(e) = ExtentDescriptor::parse(buf, offset + 16 + i * 8) {
                *slot = e;
            }
        }
        Some(Self {
            logical_size,
            clump_size,
            total_blocks,
            extents,
        })
    }
}

#[derive(Debug, Clone)]
struct BTreeNode {
    node_type: u8,
    height: u8,
    num_records: u16,
    data: Vec<u8>,
}

impl BTreeNode {
    fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 14 {
            return None;
        }
        let _f_link = u32_be(buf, 0)?;
        let _b_link = u32_be(buf, 4)?;
        let node_type = u8_at(buf, 8)?;
        let height = u8_at(buf, 9)?;
        let num_records = u16_be(buf, 10)?;
        let _reserved = u16_be(buf, 12)?;
        Some(Self {
            node_type,
            height,
            num_records,
            data: buf[14..].to_vec(),
        })
    }
}

pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    if volume.length < 2048 {
        return None;
    }
    let buf = read_at_volume(src, volume, 1024, 512).ok()?;
    if buf.len() < 512 {
        return None;
    }
    let signature = u16_be(&buf, 0)?;
    if signature != HFS_PLUS_MAGIC && signature != HFSX_MAGIC {
        return None;
    }

    let header = HfsPlusVolumeHeader::parse(src, volume).ok()?;
    let mut details = std::collections::BTreeMap::new();
    details.insert("version".into(), header.version.to_string());
    details.insert("block_size".into(), header.block_size.to_string());
    details.insert("total_blocks".into(), header.total_blocks.to_string());
    details.insert("file_count".into(), header.file_count.to_string());
    details.insert("folder_count".into(), header.folder_count.to_string());
    details.insert(
        "catalog_node_size".into(),
        header.catalog_file.node_size.to_string(),
    );
    details.insert(
        "extents_node_size".into(),
        header.extents_file.node_size.to_string(),
    );

    let mut warnings = Vec::new();
    if header.attributes & 0x80000000 != 0 {
        warnings.push("HFS+ volume is case-sensitive (HFSX)".into());
    }
    if header.journal_info_block != 0 {
        warnings.push("HFS+ journal present; not yet replayed".into());
    }
    warnings.push(
        "HFS+ metadata recovery is experimental; extents overflow B-tree not fully parsed".into(),
    );

    Some(FsInfo {
        kind: FsKind::HfsPlus,
        label: None,
        cluster_size: Some(header.block_size as u64),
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
    let header = match HfsPlusVolumeHeader::parse(src, volume) {
        Ok(h) => h,
        Err(_) => {
            return Ok(FsSummary {
                warnings: vec!["failed to parse HFS+ volume header".into()],
                ..Default::default()
            });
        }
    };

    let mut summary = FsSummary::new(FsKind::HfsPlus, None);
    let mut path_map: HashMap<u32, String> = HashMap::new();
    path_map.insert(1, "/".to_string()); // Root folder CNID is typically 2, but 1 is parent of root

    let catalog_ref = header.catalog_file;
    let node_size = catalog_ref.node_size as usize;
    if !(512..=32768).contains(&node_size) || !node_size.is_power_of_two() {
        summary.warnings.push("invalid catalog node size".into());
        return Ok(summary);
    }

    let mut visited = std::collections::HashSet::new();
    let mut stack = vec![catalog_ref.root_node];

    let volume_offset = volume.offset;
    let block_size = header.block_size;

    // All catalog records discovered across every node, linked or slack-
    // recovered. Collected first so thread records in any node can resolve
    // paths for file records in any other node.
    let mut all_records: Vec<RawRecord> = Vec::new();
    let mut seen_keys: HashSet<(u16, u32, String)> = HashSet::new();

    while let Some(node_num) = stack.pop() {
        if options.is_cancelled() {
            summary.truncated = true;
            break;
        }
        if !visited.insert(node_num) {
            continue;
        }
        if summary.emitted as usize >= options.max_candidates {
            summary.truncated = true;
            break;
        }

        let node_offset = volume_offset + node_num as u64 * block_size as u64;
        if node_offset + node_size as u64 > volume_offset + volume.length {
            continue;
        }
        let buf = read_at_volume(
            src,
            volume,
            node_num as u64 * block_size as u64,
            node_size as u64,
        )?;
        let Some(node) = BTreeNode::parse(&buf) else {
            continue;
        };

        match node.node_type {
            0xFF => {
                // Leaf node — collect linked records and slack-scan free space.
                let record_offsets: Vec<u16> = (0..node.num_records)
                    .filter_map(|i| {
                        let off = node.data.len().checked_sub((i + 1) as usize * 2)?;
                        u16_be(&node.data, off)
                    })
                    .collect();
                for &rec_off in &record_offsets {
                    let rec_off = rec_off as usize;
                    if rec_off >= node.data.len() {
                        continue;
                    }
                    let rec_len = u16_be(&node.data, rec_off).unwrap_or(0) as usize;
                    if rec_off + 2 + rec_len > node.data.len() {
                        continue;
                    }
                    let record_data = &node.data[rec_off + 2..rec_off + 2 + rec_len];
                    if record_data.len() < 6 {
                        continue;
                    }
                    if let Some(rec) = parse_linked_record(record_data, 0, record_data.len()) {
                        if seen_keys.insert((rec.record_type, rec.key_parent, rec.key_name.clone()))
                        {
                            all_records.push(rec);
                        }
                    }
                }

                // Slack scan: orphaned records in free space that the offset
                // array no longer references — the primary source of deleted-
                // file recovery on HFS+.
                slack_scan_node(
                    &buf,
                    &mut all_records,
                    &mut seen_keys,
                    volume.length,
                    block_size,
                );
            }
            0x00 => {
                // Index node — recurse into children. An all-zeros/free node
                // has num_records == 0, so there is nothing to push.
                if node.num_records > 0 {
                    for i in 0..node.num_records {
                        let child_off = 2 + i as usize * 2;
                        if child_off + 2 <= node.data.len() {
                            let child_node = u32_be(&node.data, child_off).unwrap_or(0);
                            if child_node != 0 {
                                stack.push(child_node);
                            }
                        }
                    }
                }
            }
            _ => {
                // Header (0x01), map (0x02), or unknown node type — skip.
                continue;
            }
        }
    }

    // Build CNID -> (parent_cnid, name) from thread records. Thread record
    // keys carry (parent_cnid, name); the body's first u32 is the node's CNID.
    let mut node_info: HashMap<u32, (u32, String)> = HashMap::new();
    node_info.insert(HFS_ROOT_CNID, (HFS_PARENT_OF_ROOT, String::new()));
    for rec in &all_records {
        if rec.record_type == CATALOG_FOLDER_THREAD || rec.record_type == CATALOG_FILE_THREAD {
            if let Some(cnid) = u32_be(&rec.body, 0) {
                if cnid != 0 {
                    node_info.insert(cnid, (rec.key_parent, rec.key_name.clone()));
                }
            }
        }
    }

    let mut deleted_entries = 0u64;
    let mut live_entries = 0u64;

    for rec in &all_records {
        if options.is_cancelled() {
            summary.truncated = true;
            break;
        }
        if summary.emitted as usize >= options.max_candidates {
            summary.truncated = true;
            break;
        }
        if rec.record_type != CATALOG_FILE {
            continue;
        }

        let file = match FileRecord::parse(&rec.body, 0) {
            Some(f) => f,
            None => continue,
        };
        if !file.is_deleted() && !options.include_live {
            continue;
        }

        deleted_entries += if file.is_deleted() { 1 } else { 0 };
        live_entries += if !file.is_deleted() { 1 } else { 0 };

        let name = if rec.key_name.is_empty() {
            format!("file_{}", file.cnid)
        } else {
            rec.key_name.clone()
        };
        // resolve_path(CNID) returns the full path including the file name.
        // If the file's CNID is in node_info, strip the last component to get
        // the parent directory. Otherwise fall back to the key's parent_cnid,
        // whose resolve_path is already a directory path.
        let path = if node_info.contains_key(&file.cnid) {
            let full = resolve_path(&node_info, file.cnid);
            if let Some(idx) = full.rfind('/') {
                if idx == 0 {
                    "/".to_string()
                } else {
                    full[..idx].to_string()
                }
            } else {
                "/".to_string()
            }
        } else if rec.key_parent != 0 {
            resolve_path(&node_info, rec.key_parent)
        } else {
            "/".to_string()
        };

        emit_hfs_file_candidate(
            sink,
            &mut summary,
            &name,
            &path,
            &file,
            volume_offset,
            block_size,
            file.is_deleted(),
            rec.from_slack,
        )?;
    }

    summary.deleted_entries = deleted_entries;
    summary.live_entries = live_entries;

    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
fn emit_hfs_file_candidate(
    sink: &mut dyn CandidateSink,
    summary: &mut FsSummary,
    name: &str,
    path: &str,
    file: &FileRecord,
    volume_offset: u64,
    block_size: u32,
    is_deleted: bool,
    from_slack: bool,
) -> Result<()> {
    let mut extents = Vec::new();
    for extent in &file.data_fork.extents {
        if extent.block_count == 0 {
            continue;
        }
        let start = volume_offset + extent.start_block as u64 * block_size as u64;
        let len = extent.block_count as u64 * block_size as u64;
        extents.push(Segment::Data {
            offset: start,
            length: len,
        });
    }

    // Also handle resource fork if present
    for extent in &file.resource_fork.extents {
        if extent.block_count == 0 {
            continue;
        }
        let start = volume_offset + extent.start_block as u64 * block_size as u64;
        let len = extent.block_count as u64 * block_size as u64;
        extents.push(Segment::Data {
            offset: start,
            length: len,
        });
    }

    let data_location = if extents.is_empty() {
        DataLocation::Raw {
            offset: 0,
            length: 0,
        }
    } else {
        DataLocation::Segments { segments: extents }
    };

    // Candidate size is the logical file size, not the full extent length
    // (the last block may contain slack beyond the file's real size).
    let logical_size = file.data_fork.logical_size;

    let mut reasons: Vec<String> = if is_deleted {
        vec![
            "HFS+ catalog record marked deleted".into(),
            "Extent descriptors preserved".into(),
        ]
    } else {
        vec![
            "HFS+ live catalog record".into(),
            "Full metadata available".into(),
        ]
    };
    if from_slack {
        reasons.push("Recovered from catalog node slack space (orphaned record)".into());
    }
    let (label, score) = if is_deleted {
        if from_slack {
            (ConfidenceLabel::Likely, 72)
        } else {
            (ConfidenceLabel::Verified, 80)
        }
    } else {
        (ConfidenceLabel::Verified, 95)
    };
    let confidence = Confidence::new(label, score, reasons);

    let mut candidate = Candidate::new(
        name.to_string(),
        logical_size,
        "file",
        data_location,
        RecoveryMethod::Metadata,
        confidence,
        "hfs+",
    );
    candidate.path = path.to_string();
    candidate.state = if is_deleted {
        EntryState::Deleted
    } else {
        EntryState::Live
    };
    candidate.complete = true;
    candidate.modified = Some(hfs_time_to_iso(file.content_mod_date));
    candidate.accessed = Some(hfs_time_to_iso(file.access_date));
    candidate.created = Some(hfs_time_to_iso(file.create_date));
    candidate.mode = Some(file.permissions.mode);
    candidate.record_id = Some(format!("hfs_cnid_{}", file.cnid));

    sink.emit(candidate)?;
    summary.emitted += 1;
    Ok(())
}

fn hfs_time_to_iso(mac_time: u32) -> String {
    if mac_time == 0 {
        return "1904-01-01T00:00:00Z".to_string();
    }
    // HFS+ uses seconds since Jan 1, 1904
    let unix_time = mac_time as i64 - 2082844800; // 1904 to 1970 offset
    if unix_time <= 0 {
        return "1970-01-01T00:00:00Z".to_string();
    }
    crate::util::unix_to_iso(unix_time).unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}
