//! Windows Volume Shadow Copy (VSS) shadow-store inspection and read-only
//! snapshot reconstruction.
//!
//! Windows keeps point-in-time copies of an NTFS volume inside the volume
//! itself (`System Volume Information`) using copy-on-write. Before a 16 KiB
//! block is overwritten after a snapshot is taken, its previous contents are
//! copied into that snapshot's **store**. The volume header at byte offset
//! `0x1e00` of the NTFS volume points to a catalog of snapshots; each
//! snapshot's store carries a block list mapping original volume blocks to
//! their saved copies.
//!
//! This module is a pure-Rust, read-only decoder for that on-disk format. It
//! never writes to the source: [`VssCatalog::read`] lists the snapshots (GUIDs,
//! creation times, machine names, store locations) and
//! [`VssCatalog::open_snapshot`] produces a [`VssSnapshotSource`] that
//! reconstructs a snapshot's view of the volume by layering the selected
//! store and every newer store over the current volume. The reconstructed
//! view implements [`ReadOnlySource`], so existing parsers can read the
//! snapshot directly, and the CLI exports it to a new image on a separate
//! volume for recovery.
//!
//! The decoder follows the same semantics libvshadow documents for its
//! read-only mount: descriptors are applied in list order (later descriptors
//! amend earlier ones), forwarders redirect a block to the next newer store,
//! overlays contribute only their marked 512-byte sectors, and when the
//! newest snapshot is read, blocks its current and previous bitmaps mark as
//! not in use (and that no forwarder targets) read as zeros rather than as
//! current live content.
//!
//! Validation scope: synthetic fixture tests cover the documented structures
//! (volume header, catalog, store information, block lists, forwarders,
//! overlays, bitmaps, sorted snapshot chain, and damaged metadata). The
//! decoder has not yet been validated against real Windows-created shadow
//! copies. Damage never panics: every unreadable or inconsistent structure
//! is reported in [`VssCatalog::problems`] or
//! [`VssSnapshotSource::problems`], and exporting a snapshot with any
//! recorded problem is refused by the CLI so partial reconstructions cannot
//! be mistaken for complete ones.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::error::{Error, Result};
use crate::fs::VolumeRef;
use crate::source::{
    derive_virtual_fingerprint, ReadOnlySource, SourceDescription, SourceIdentity, SourceKind,
};
use crate::util::{filetime_to_iso, u16_le, u32_le, u64_le, utf16le_to_string};

/// The 16-byte VSS identifier (`_VSP_DIFF_AREA_FILE_GUID`, stored in mixed
/// endian GUID byte order): `3808876b-c176-4e48-b7ae-04046e6cc752`.
pub const VSS_IDENTIFIER: [u8; 16] = [
    0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e, 0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52,
];

/// Offset of the VSS volume header from the start of the NTFS volume, inside
/// the NTFS boot sector's reserved area.
pub const VOLUME_HEADER_OFFSET: u64 = 0x1e00;
/// Size of the VSS volume header sector.
const VOLUME_HEADER_SIZE: u64 = 512;
/// Metadata blocks and store data blocks are 16 KiB.
pub const BLOCK_SIZE: u64 = 0x4000;
/// Every VSS block starts with a 128-byte header.
const HEADER_SIZE: usize = 128;
/// Catalog entries are 128 bytes after the block header.
const CATALOG_ENTRY_SIZE: usize = 128;
/// Block-list descriptors are 32 bytes after the block header.
const DESCRIPTOR_SIZE: usize = 32;
/// The only metadata block version understood by the parser.
const BLOCK_VERSION: u32 = 1;
/// Refuse to buffer an unused-block bitmap larger than this (64 MiB, which
/// would describe a 512 TiB volume in 16 KiB blocks).
const MAX_BITMAP_BYTES: u64 = 64 * 1024 * 1024;

// Keep the internal field offsets in one place so the parsers and the
// synthetic fixture builder cannot drift apart.
const HDR_VERSION: usize = 16;
const HDR_RECORD_TYPE: usize = 20;
const HDR_NEXT: usize = 40;

const RECORD_VOLUME_HEADER: u32 = 1;
const RECORD_CATALOG: u32 = 2;
const RECORD_BLOCK_LIST: u32 = 3;
const RECORD_STORE_HEADER: u32 = 4;
const RECORD_BLOCK_RANGE_LIST: u32 = 5;
const RECORD_BITMAP: u32 = 6;

const CATALOG_UNUSED_ZERO: u64 = 0;
const CATALOG_UNUSED_ONE: u64 = 1;
const CATALOG_SNAPSHOT: u64 = 2;
const CATALOG_STORE: u64 = 3;

const DESCRIPTOR_FLAG_FORWARDER: u32 = 0x1;
const DESCRIPTOR_FLAG_OVERLAY: u32 = 0x2;
const DESCRIPTOR_FLAG_NOT_USED: u32 = 0x4;
const SECTOR_SIZE: u64 = 512;
const BLOCK_SECTORS: u32 = (BLOCK_SIZE / SECTOR_SIZE) as u32;

/// Attribute flag names for [`VssStoreInfo::attribute_flags`].
const ATTRIBUTE_NAMES: [(u32, &str); 17] = [
    (0x0000_0001, "persistent"),
    (0x0000_0002, "no_auto_recovery"),
    (0x0000_0004, "client_accessible"),
    (0x0000_0008, "no_auto_release"),
    (0x0000_0010, "no_writers"),
    (0x0000_0020, "transportable"),
    (0x0000_0040, "not_surfaced"),
    (0x0000_0080, "not_transacted"),
    (0x0001_0000, "hardware_assisted"),
    (0x0002_0000, "differential"),
    (0x0004_0000, "plex"),
    (0x0008_0000, "imported"),
    (0x0010_0000, "exposed_locally"),
    (0x0020_0000, "exposed_remotely"),
    (0x0040_0000, "auto_recover"),
    (0x0080_0000, "rollback_recovery"),
    (0x0100_0000, "delayed_post_snapshot"),
];

/// Decode a 16-byte on-disk GUID into its canonical braced string form
/// (`{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`): the first three fields are
/// little-endian, the last eight bytes are stored in order.
fn guid_to_string(bytes: &[u8]) -> String {
    let mut raw = [0u8; 16];
    if bytes.len() >= 16 {
        raw.copy_from_slice(&bytes[..16]);
    }
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    format!(
        "{{{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

/// A non-fatal inconsistency or unreadable structure found while decoding
/// VSS metadata. `offset` is relative to the start of the NTFS volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VssProblem {
    /// Byte offset relative to the start of the volume.
    pub offset: u64,
    /// Short machine-readable category.
    pub kind: String,
    /// Human-readable detail.
    pub detail: String,
}

impl VssProblem {
    fn new(offset: u64, kind: &str, detail: impl Into<String>) -> Self {
        Self {
            offset,
            kind: kind.to_string(),
            detail: detail.into(),
        }
    }
}

/// The VSS volume header found at byte offset `0x1e00` of the volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VssHeader {
    /// Header version: 1 for Windows Vista/7, 2 from Windows 8 onward.
    pub version: u32,
    /// Byte offset of the first catalog block in the volume (0 when VSS is
    /// enabled but no snapshot has been taken).
    pub catalog_offset: u64,
    /// Upper bound on store space in bytes (0 means no configured limit).
    pub maximum_size: u64,
    /// Identifier of this volume.
    pub volume_id: String,
    /// Identifier of the volume that holds the stores.
    pub storage_volume_id: String,
}

/// Where a snapshot's store metadata lives, from the catalog's store entry.
/// All values are byte offsets relative to the start of the volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VssStoreLocation {
    /// First block-list block (maps original volume blocks to saved copies).
    pub block_list_offset: u64,
    /// Store header block (followed by store information).
    pub header_offset: u64,
    /// First block-range-list block (where the store's own data lives).
    pub block_range_list_offset: u64,
    /// First block of the current (in-use) bitmap chain.
    pub bitmap_offset: u64,
    /// First block of the inherited previous bitmap chain, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_bitmap_offset: Option<u64>,
    /// NTFS file reference number of the store file.
    pub file_reference: u64,
    /// Allocated size of the store file in bytes, as catalogued.
    pub allocated_size: u64,
}

/// Information from a store header block, describing the shadow copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VssStoreInfo {
    /// First GUID of the store information (purpose unknown).
    pub identifier: String,
    /// The shadow copy identifier (`vssadmin list shadows` shows this).
    pub copy_id: String,
    /// Identifier shared by shadow copies created as one set.
    pub copy_set_id: String,
    /// Snapshot context value (0 backup, 9 persistent, 0x1d client-accessible).
    pub context: u32,
    /// Provider value (1 for the system provider).
    pub provider: u32,
    /// Raw shadow-copy attribute flags.
    pub attribute_flags: u32,
    /// Decoded names for known bits in `attribute_flags`.
    pub attribute_names: Vec<String>,
    /// Originating ("operating") machine name.
    pub operating_machine: String,
    /// Service machine name.
    pub service_machine: String,
}

/// One shadow copy listed by the volume's catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VssSnapshot {
    /// Zero-based position after sorting by creation time (oldest is 0).
    pub index: usize,
    /// Creation time as an ISO-8601 UTC string when representable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creation_time: Option<String>,
    /// Raw creation time in Windows FILETIME units (100 ns since 1601 UTC).
    pub creation_filetime: u64,
    /// GUID of the snapshot's store (named `{GUID}{3808876b-...}` on disk).
    pub store_id: String,
    /// Volume size in bytes when the snapshot was taken (view length).
    pub volume_size: u64,
    /// Catalog sequence number for the snapshot.
    pub sequence: u64,
    /// Raw catalog flags.
    pub catalog_flags: u64,
    /// Store metadata location, when the catalog has a matching store entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store: Option<VssStoreLocation>,
    /// Parsed store header information, when readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<VssStoreInfo>,
}

/// Result of reading a volume's VSS header, catalog, and store headers.
#[derive(Debug, Clone, Default, Serialize)]
pub struct VssCatalog {
    /// Whether a VSS volume header is present at `0x1e00`.
    pub present: bool,
    /// The decoded volume header.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<VssHeader>,
    /// Snapshots ordered oldest first (by creation time, then catalog order).
    pub snapshots: Vec<VssSnapshot>,
    /// Non-fatal problems encountered while decoding metadata.
    pub problems: Vec<VssProblem>,
}

/// Validate that `volume` lies inside `src`.
fn validate_volume(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Result<()> {
    let end = volume
        .offset
        .checked_add(volume.length)
        .ok_or_else(|| Error::invalid("VSS volume range overflows the offset space"))?;
    if end > src.len() || volume.offset > src.len() {
        return Err(Error::invalid(format!(
            "VSS volume range {:#x}..{end:#x} lies outside the {}-byte source",
            volume.offset,
            src.len()
        )));
    }
    Ok(())
}

/// Read `length` bytes at a volume-relative offset, failing if the range
/// leaves the volume rather than reading bytes past the volume end.
fn read_volume_range(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    relative: u64,
    length: u64,
) -> Result<Vec<u8>> {
    let relative_end = relative
        .checked_add(length)
        .ok_or_else(|| Error::Corrupt("VSS volume-relative read overflows".into()))?;
    if relative_end > volume.length || length > usize::MAX as u64 {
        return Err(Error::UnexpectedEof {
            offset: relative,
            wanted: usize::try_from(length).unwrap_or(usize::MAX),
            got: 0,
        });
    }
    let absolute = volume
        .offset
        .checked_add(relative)
        .ok_or_else(|| Error::Corrupt("VSS absolute read offset overflows".into()))?;
    let bytes = src.read_vec(absolute, length)?;
    if bytes.len() as u64 != length {
        return Err(Error::UnexpectedEof {
            offset: relative,
            wanted: length as usize,
            got: bytes.len(),
        });
    }
    Ok(bytes)
}

/// Decode the VSS volume header without walking the catalog. Returns `None`
/// when the header identifier/type is absent or the sector cannot be read.
pub fn probe_vss_header(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<VssHeader> {
    if validate_volume(src, volume).is_err() {
        return None;
    }
    if volume.length < VOLUME_HEADER_OFFSET.saturating_add(VOLUME_HEADER_SIZE) {
        return None;
    }
    let sector = read_volume_range(src, volume, VOLUME_HEADER_OFFSET, VOLUME_HEADER_SIZE).ok()?;
    if sector.get(..16) != Some(&VSS_IDENTIFIER[..]) {
        return None;
    }
    if u32_le(&sector, HDR_RECORD_TYPE)? != RECORD_VOLUME_HEADER {
        return None;
    }
    Some(VssHeader {
        version: u32_le(&sector, HDR_VERSION)?,
        catalog_offset: u64_le(&sector, 48)?,
        maximum_size: u64_le(&sector, 56)?,
        volume_id: guid_to_string(&sector[64..80]),
        storage_volume_id: guid_to_string(&sector[80..96]),
    })
}

/// Return the VSS record type of a 16 KiB metadata block when the identifier,
/// block version, and type header all match.
fn metadata_record_type(block: &[u8]) -> Option<u32> {
    if block.len() < HEADER_SIZE || block.get(..16) != Some(&VSS_IDENTIFIER[..]) {
        return None;
    }
    if u32_le(block, HDR_VERSION)? != BLOCK_VERSION {
        return None;
    }
    u32_le(block, HDR_RECORD_TYPE)
}

/// Walk a linked chain of 16 KiB metadata blocks starting at `first` and call
/// `visit(block_offset, block)` for each valid block. A zero link ends the
/// chain; a loop, invalid block header, or block past the volume records a
/// problem and stops the chain. Other I/O errors propagate.
fn walk_chain(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    first: u64,
    expected_type: u32,
    structure: &str,
    problems: &mut Vec<VssProblem>,
    mut visit: impl FnMut(u64, &[u8]),
) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut offset = first;
    while offset != 0 {
        if !seen.insert(offset) {
            problems.push(VssProblem::new(
                offset,
                "loop",
                format!("{structure} block chain loops back to {offset:#x}"),
            ));
            break;
        }
        let block = match read_volume_range(src, volume, offset, BLOCK_SIZE) {
            Ok(block) => block,
            Err(Error::UnexpectedEof { .. }) => {
                problems.push(VssProblem::new(
                    offset,
                    "truncated",
                    format!("{structure} block at {offset:#x} extends past the volume end"),
                ));
                break;
            }
            Err(error) => return Err(error),
        };
        match metadata_record_type(&block) {
            Some(record_type) if record_type == expected_type => {}
            Some(record_type) => {
                problems.push(VssProblem::new(
                    offset,
                    "wrong_block_type",
                    format!(
                        "{structure} chain expected record type {expected_type} but found {record_type} at {offset:#x}"
                    ),
                ));
                break;
            }
            None => {
                problems.push(VssProblem::new(
                    offset,
                    "invalid_block",
                    format!("{structure} block at {offset:#x} has an invalid VSS block header"),
                ));
                break;
            }
        }
        visit(offset, &block);
        offset = u64_le(&block, HDR_NEXT).unwrap_or(0);
    }
    Ok(())
}

/// Raw catalog snapshot entry collected before pairing with store entries.
struct PendingSnapshot {
    filetime: u64,
    volume_size: u64,
    store_guid: [u8; 16],
    sequence: u64,
    catalog_flags: u64,
    entry_offset: u64,
}

/// Raw catalog store entry keyed by store GUID.
struct PendingStore {
    guid: [u8; 16],
    location: VssStoreLocation,
    entry_offset: u64,
}

fn parse_catalog_entry(
    entry: &[u8],
    entry_offset: u64,
    snapshots: &mut Vec<PendingSnapshot>,
    stores: &mut Vec<PendingStore>,
    seen_snapshot_guids: &mut BTreeSet<[u8; 16]>,
    seen_store_guids: &mut BTreeSet<[u8; 16]>,
    problems: &mut Vec<VssProblem>,
) {
    let Some(entry_type) = u64_le(entry, 0) else {
        return;
    };
    if entry_type == CATALOG_UNUSED_ZERO || entry_type == CATALOG_UNUSED_ONE {
        return;
    }
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&entry[16..32]);
    match entry_type {
        CATALOG_SNAPSHOT => {
            if !seen_snapshot_guids.insert(guid) {
                problems.push(VssProblem::new(
                    entry_offset,
                    "duplicate_snapshot",
                    "catalog repeats a snapshot store GUID; the later entry was ignored",
                ));
                return;
            }
            let Some(filetime) = u64_le(entry, 48) else {
                return;
            };
            snapshots.push(PendingSnapshot {
                filetime,
                volume_size: u64_le(entry, 8).unwrap_or(0),
                store_guid: guid,
                sequence: u64_le(entry, 32).unwrap_or(0),
                catalog_flags: u64_le(entry, 40).unwrap_or(0),
                entry_offset,
            });
        }
        CATALOG_STORE => {
            if !seen_store_guids.insert(guid) {
                problems.push(VssProblem::new(
                    entry_offset,
                    "duplicate_store_entry",
                    "catalog repeats a store entry for one store GUID; the later entry was ignored",
                ));
                return;
            }
            let previous = u64_le(entry, 72).unwrap_or(0);
            stores.push(PendingStore {
                guid,
                location: VssStoreLocation {
                    block_list_offset: u64_le(entry, 8).unwrap_or(0),
                    header_offset: u64_le(entry, 32).unwrap_or(0),
                    block_range_list_offset: u64_le(entry, 40).unwrap_or(0),
                    bitmap_offset: u64_le(entry, 48).unwrap_or(0),
                    previous_bitmap_offset: (previous != 0).then_some(previous),
                    file_reference: u64_le(entry, 56).unwrap_or(0),
                    allocated_size: u64_le(entry, 64).unwrap_or(0),
                },
                entry_offset,
            });
        }
        other => problems.push(VssProblem::new(
            entry_offset,
            "unknown_catalog_entry",
            format!("catalog entry has unknown type {other}"),
        )),
    }
}

fn parse_utf16_name(info: &[u8], at: &mut usize) -> std::result::Result<String, ()> {
    let byte_len = usize::from(u16_le(info, *at).ok_or(())?);
    let start = at.checked_add(2).ok_or(())?;
    let end = start.checked_add(byte_len).ok_or(())?;
    let bytes = info.get(start..end).ok_or(())?;
    if byte_len % 2 != 0 {
        return Err(());
    }
    *at = end;
    Ok(utf16le_to_string(bytes))
}

/// Read and decode the store header block at `header_offset`.
fn read_store_info(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    header_offset: u64,
    problems: &mut Vec<VssProblem>,
) -> Result<Option<VssStoreInfo>> {
    if header_offset == 0 {
        problems.push(VssProblem::new(
            0,
            "missing_store_header",
            "store entry declares no store header block",
        ));
        return Ok(None);
    }
    let block = match read_volume_range(src, volume, header_offset, BLOCK_SIZE) {
        Ok(block) => block,
        Err(Error::UnexpectedEof { .. }) => {
            problems.push(VssProblem::new(
                header_offset,
                "truncated",
                format!("store header block at {header_offset:#x} extends past the volume end"),
            ));
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    if metadata_record_type(&block) != Some(RECORD_STORE_HEADER) {
        problems.push(VssProblem::new(
            header_offset,
            "invalid_store_header",
            format!("block at {header_offset:#x} is not a valid VSS store header"),
        ));
        return Ok(None);
    }
    let info = &block[HEADER_SIZE..];
    // The fixed part is 64 bytes: three GUIDs, context, provider, flags, and
    // the start of the machine-name fields.
    if info.len() < 64 {
        problems.push(VssProblem::new(
            header_offset,
            "bad_store_information",
            "store header has no room for the fixed store information fields",
        ));
        return Ok(None);
    }
    let attribute_flags = u32_le(info, 56).unwrap_or(0);
    let mut names_ok = true;
    let mut at = 64usize;
    let operating_machine = match parse_utf16_name(info, &mut at) {
        Ok(name) => name,
        Err(()) => {
            names_ok = false;
            String::new()
        }
    };
    let service_machine = if names_ok {
        match parse_utf16_name(info, &mut at) {
            Ok(name) => name,
            Err(()) => {
                names_ok = false;
                String::new()
            }
        }
    } else {
        String::new()
    };
    if !names_ok {
        problems.push(VssProblem::new(
            header_offset,
            "bad_store_information",
            "store machine names do not fit inside the store header block",
        ));
    }
    let attribute_names = ATTRIBUTE_NAMES
        .iter()
        .filter(|(bit, _)| attribute_flags & bit != 0)
        .map(|(_, name)| (*name).to_string())
        .collect();
    Ok(Some(VssStoreInfo {
        identifier: guid_to_string(&info[0..16]),
        copy_id: guid_to_string(&info[16..32]),
        copy_set_id: guid_to_string(&info[32..48]),
        context: u32_le(info, 48).unwrap_or(0),
        provider: u32_le(info, 52).unwrap_or(0),
        attribute_flags,
        attribute_names,
        operating_machine,
        service_machine,
    }))
}

impl VssCatalog {
    /// Read the VSS volume header, catalog, and store information for
    /// `volume`. A volume without a VSS header returns `present = false` with
    /// no snapshots and no problems; it is not an error.
    ///
    /// Only genuine I/O or range errors propagate. Damaged metadata is
    /// recorded in [`VssCatalog::problems`] and the readable part is kept.
    pub fn read(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Result<Self> {
        validate_volume(src, volume)?;
        let Some(header) = probe_vss_header(src, volume) else {
            return Ok(Self::default());
        };
        let mut problems = Vec::new();
        if !matches!(header.version, 1 | 2) {
            problems.push(VssProblem::new(
                VOLUME_HEADER_OFFSET,
                "unknown_version",
                format!(
                    "VSS volume header version {} is not recognized",
                    header.version
                ),
            ));
        }
        if header.catalog_offset == 0 {
            return Ok(Self {
                present: true,
                header: Some(header),
                snapshots: Vec::new(),
                problems,
            });
        }

        let mut pending_snapshots = Vec::new();
        let mut pending_stores = Vec::new();
        let mut seen_snapshot_guids = BTreeSet::new();
        let mut seen_store_guids = BTreeSet::new();
        let mut entry_problems = Vec::new();
        walk_chain(
            src,
            volume,
            header.catalog_offset,
            RECORD_CATALOG,
            "catalog",
            &mut problems,
            |block_offset, block| {
                let data = &block[HEADER_SIZE..];
                for (slot, entry) in data.chunks_exact(CATALOG_ENTRY_SIZE).enumerate() {
                    let entry_offset = block_offset
                        .saturating_add(HEADER_SIZE as u64)
                        .saturating_add((slot * CATALOG_ENTRY_SIZE) as u64);
                    parse_catalog_entry(
                        entry,
                        entry_offset,
                        &mut pending_snapshots,
                        &mut pending_stores,
                        &mut seen_snapshot_guids,
                        &mut seen_store_guids,
                        &mut entry_problems,
                    );
                }
            },
        )?;
        problems.extend(entry_problems);

        // Pair store entries with snapshots by store GUID, independent of
        // catalog order. Store entries without a snapshot are reported.
        let mut stores_by_guid: BTreeMap<[u8; 16], PendingStore> = BTreeMap::new();
        for store in pending_stores {
            stores_by_guid.insert(store.guid, store);
        }
        for (guid, store) in &stores_by_guid {
            if !pending_snapshots.iter().any(|s| &s.store_guid == guid) {
                problems.push(VssProblem::new(
                    store.entry_offset,
                    "orphan_store",
                    format!(
                        "store entry {} has no matching snapshot entry",
                        guid_to_string(guid)
                    ),
                ));
            }
        }

        // Oldest first; Rust's sort_by_key is stable, so equal timestamps keep
        // their catalog order.
        pending_snapshots.sort_by_key(|snapshot| snapshot.filetime);

        let mut snapshots = Vec::with_capacity(pending_snapshots.len());
        for (index, pending) in pending_snapshots.into_iter().enumerate() {
            let store = stores_by_guid.remove(&pending.store_guid);
            if store.is_none() {
                problems.push(VssProblem::new(
                    pending.entry_offset,
                    "no_store",
                    format!(
                        "snapshot {} has no matching store entry in the catalog",
                        guid_to_string(&pending.store_guid)
                    ),
                ));
            }
            if pending.volume_size == 0 {
                problems.push(VssProblem::new(
                    pending.entry_offset,
                    "zero_volume_size",
                    "snapshot declares a zero-byte volume",
                ));
            } else if pending.volume_size > volume.length {
                problems.push(VssProblem::new(
                    pending.entry_offset,
                    "volume_size_exceeds_volume",
                    format!(
                        "snapshot declares a {}-byte volume, larger than the {}-byte opened volume",
                        pending.volume_size, volume.length
                    ),
                ));
            }
            let info = match &store {
                Some(store) => {
                    read_store_info(src, volume, store.location.header_offset, &mut problems)?
                }
                None => None,
            };
            snapshots.push(VssSnapshot {
                index,
                creation_time: filetime_to_iso(pending.filetime),
                creation_filetime: pending.filetime,
                store_id: guid_to_string(&pending.store_guid),
                volume_size: pending.volume_size,
                sequence: pending.sequence,
                catalog_flags: pending.catalog_flags,
                store: store.map(|store| store.location),
                info,
            });
        }

        problems.sort_by_key(|problem| problem.offset);
        Ok(Self {
            present: true,
            header: Some(header),
            snapshots,
            problems,
        })
    }

    /// Whether this volume has at least one listed snapshot.
    pub fn has_snapshots(&self) -> bool {
        !self.snapshots.is_empty()
    }

    /// Build a read-only reconstructed view of snapshot `index` (0 is the
    /// oldest). The returned reader layers this snapshot's store and every
    /// newer store over the current volume, following forwarders and
    /// overlays and applying the newest store's unused-block bitmaps when the
    /// newest snapshot is requested.
    ///
    /// Damage found in the store block lists or bitmaps is recorded in
    /// [`VssSnapshotSource::problems`]; callers that need a complete
    /// reconstruction (such as exporting a snapshot image) must refuse when
    /// `problems` is non-empty.
    pub fn open_snapshot(
        &self,
        src: Box<dyn ReadOnlySource>,
        volume: &VolumeRef,
        index: usize,
    ) -> Result<VssSnapshotSource> {
        validate_volume(src.as_ref(), volume)?;
        let chain = self
            .snapshots
            .get(index..)
            .filter(|chain| !chain.is_empty())
            .ok_or_else(|| {
                Error::invalid(format!(
                    "shadow copy {index} does not exist (the volume lists {} snapshot(s))",
                    self.snapshots.len()
                ))
            })?;
        let size = chain[0].volume_size;
        if size == 0 {
            return Err(Error::invalid(format!(
                "shadow copy {index} declares a zero-byte volume"
            )));
        }
        if size > volume.length {
            return Err(Error::invalid(format!(
                "shadow copy {index} declares a {size}-byte volume, larger than the {}-byte opened volume",
                volume.length
            )));
        }

        let mut problems = Vec::new();
        let mut stores = Vec::with_capacity(chain.len());
        let mut descriptor_count = 0usize;
        for (position, snapshot) in chain.iter().enumerate() {
            match &snapshot.store {
                Some(location) => {
                    let built =
                        build_store_map(src.as_ref(), volume, location, size, &mut problems)?;
                    if position == 0 {
                        descriptor_count = built.descriptor_count;
                    }
                    stores.push(built.map);
                }
                None => {
                    if position == 0 {
                        problems.push(VssProblem::new(
                            0,
                            "no_store",
                            format!(
                                "shadow copy {index} has no store entry; it cannot be reconstructed from its own snapshot"
                            ),
                        ));
                    }
                    stores.push(StoreMap::default());
                }
            }
        }

        // Only the newest snapshot has an "unused blocks read as zero" view:
        // it is the only one with no newer store to fall back to. Matching
        // libvshadow, the current bitmap and, if present, the previous
        // inherited bitmap must both mark a block free.
        let unused = if chain.len() == 1 {
            match chain[0].store.as_ref() {
                Some(location) if location.bitmap_offset != 0 => {
                    let current = read_bitmap_chain(
                        src.as_ref(),
                        volume,
                        location.bitmap_offset,
                        size,
                        "current bitmap",
                        &mut problems,
                    )?;
                    let previous = match location.previous_bitmap_offset {
                        Some(first) => read_bitmap_chain(
                            src.as_ref(),
                            volume,
                            first,
                            size,
                            "previous bitmap",
                            &mut problems,
                        )?,
                        None => None,
                    };
                    current.map(|current| Unused { current, previous })
                }
                Some(_) => {
                    problems.push(VssProblem::new(
                        0,
                        "missing_bitmap",
                        "newest snapshot's store declares no current bitmap; unused blocks cannot be zeroed reliably",
                    ));
                    None
                }
                None => None,
            }
        } else {
            None
        };

        problems.sort_by_key(|problem| problem.offset);
        let inner_identity = src.identity();
        let mut view = VssSnapshotSource {
            inner: src,
            volume_offset: volume.offset,
            volume_length: volume.length,
            size,
            stores,
            unused,
            problems,
            snapshot_index: index,
            descriptor_count,
            source_identity: SourceIdentity {
                kind: SourceKind::Image,
                path: format!("{}#vss-snapshot-{index}", inner_identity.path),
                device_id: None,
                storage_id: inner_identity.storage_id.clone(),
                backing_storage_ids: inner_identity.backing_storage_ids.clone(),
                size,
                fingerprint: String::new(),
            },
        };
        let fingerprint = derive_virtual_fingerprint(&view, "vss-snapshot-v1")?;
        view.source_identity.fingerprint = fingerprint;
        Ok(view)
    }
}

/// One 16 KiB block-list entry as stored in a store's block list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockDescriptor {
    original_offset: u64,
    relative_offset: u64,
    store_offset: u64,
    flags: u32,
    allocation_bitmap: u32,
}

impl BlockDescriptor {
    fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < DESCRIPTOR_SIZE || bytes.iter().all(|&byte| byte == 0) {
            return None;
        }
        Some(Self {
            original_offset: u64_le(bytes, 0)?,
            relative_offset: u64_le(bytes, 8)?,
            store_offset: u64_le(bytes, 16)?,
            flags: u32_le(bytes, 24)?,
            allocation_bitmap: u32_le(bytes, 28)?,
        })
    }

    fn is_forwarder(self) -> bool {
        self.flags & DESCRIPTOR_FLAG_FORWARDER != 0
    }

    fn is_overlay(self) -> bool {
        self.flags & DESCRIPTOR_FLAG_OVERLAY != 0
    }

    fn is_not_used(self) -> bool {
        self.flags & DESCRIPTOR_FLAG_NOT_USED != 0
    }
}

/// Where a store's saved copy of one volume block lives.
#[derive(Debug, Clone, Copy)]
enum SavedCopy {
    /// Bytes stored in the volume at this absolute volume-relative offset.
    Stored(u64),
    /// Read the block at this volume offset in the next newer store's view.
    Forwarded(u64),
}

/// Sectors (512 bytes each) of one block held by an overlay descriptor.
#[derive(Debug, Clone, Copy)]
struct OverlayCopy {
    store_offset: u64,
    sectors: u32,
}

#[derive(Debug, Clone, Copy, Default)]
struct BlockSlot {
    copy: Option<SavedCopy>,
    overlay: Option<OverlayCopy>,
}

/// Resolved interpretation of one store's block list.
#[derive(Debug, Default)]
struct StoreMap {
    /// Keyed by original volume block number (`offset / BLOCK_SIZE`).
    slots: BTreeMap<u64, BlockSlot>,
    /// For every block number targeted by an earlier forwarder, maps to the
    /// original volume offset that forwarder described. A later regular
    /// descriptor for the target block re-attributes its copy to that
    /// original block instead.
    redirects: BTreeMap<u64, u64>,
}

/// What a store map says about a byte offset in the snapshot view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lookup {
    /// Read from the volume at this offset (the store's saved data or the
    /// live volume, depending on the caller's resolution step).
    Volume(u64),
    /// Read at this offset from the next newer store's view.
    Newer(u64),
    /// This store holds nothing for the block; ask the next newer store or
    /// fall back to the current volume.
    NotCopied,
}

impl StoreMap {
    /// Apply one block-list descriptor. Later descriptors amend earlier ones:
    /// NOT_USED is ignored; a non-overlay descriptor for a block that an
    /// earlier forwarder redirects to describes the forwarder's block
    /// instead; a forwarder that ends up forwarding a block to itself is
    /// dropped; overlays union their sector bitmaps; regular copies replace
    /// the saved copy while keeping any overlay.
    fn insert(
        &mut self,
        descriptor: &BlockDescriptor,
        volume_size: u64,
    ) -> std::result::Result<(), &'static str> {
        if descriptor.is_not_used() {
            return Ok(());
        }
        let overlay = descriptor.is_overlay();
        let forwarder = descriptor.is_forwarder() && !overlay;
        let mut original = descriptor.original_offset;
        if !overlay {
            if let Some(first) = self.redirects.remove(&(original / BLOCK_SIZE)) {
                original = first;
            }
        }
        if forwarder && original == descriptor.relative_offset {
            return Ok(());
        }
        if original >= volume_size {
            return Err("block descriptor targets an offset outside the snapshot volume");
        }
        let block = original / BLOCK_SIZE;
        let slot = self.slots.entry(block).or_default();
        if overlay {
            match &mut slot.overlay {
                Some(existing) => existing.sectors |= descriptor.allocation_bitmap,
                None => {
                    slot.overlay = Some(OverlayCopy {
                        store_offset: descriptor.store_offset,
                        sectors: descriptor.allocation_bitmap,
                    });
                }
            }
        } else if forwarder {
            slot.copy = Some(SavedCopy::Forwarded(descriptor.relative_offset));
            self.redirects
                .insert(descriptor.relative_offset / BLOCK_SIZE, original);
        } else {
            slot.copy = Some(SavedCopy::Stored(descriptor.store_offset));
        }
        Ok(())
    }

    /// Resolve a byte offset and return the lookup plus the number of bytes
    /// (at most to the end of the 16 KiB block) resolved the same way. An
    /// overlay applies only while reading its own store's snapshot
    /// (`active`); bytes outside a forwarder chain use the stored copy.
    fn lookup(&self, offset: u64, active: bool) -> (Lookup, u64) {
        let within = offset % BLOCK_SIZE;
        let to_block_end = BLOCK_SIZE - within;
        let Some(slot) = self.slots.get(&(offset / BLOCK_SIZE)) else {
            return (Lookup::NotCopied, to_block_end);
        };
        let copy_at = |copy: Option<SavedCopy>| match copy {
            Some(SavedCopy::Stored(at)) => Lookup::Volume(at.saturating_add(within)),
            Some(SavedCopy::Forwarded(at)) => Lookup::Newer(at.saturating_add(within)),
            None => Lookup::NotCopied,
        };
        if let Some(overlay) = slot.overlay.filter(|_| active) {
            let (held, run) = overlay_sector_run(overlay.sectors, within);
            if held {
                (
                    Lookup::Volume(overlay.store_offset.saturating_add(within)),
                    run,
                )
            } else {
                (copy_at(slot.copy), run)
            }
        } else {
            (copy_at(slot.copy), to_block_end)
        }
    }

    fn is_forward_target(&self, offset: u64) -> bool {
        self.redirects.contains_key(&(offset / BLOCK_SIZE))
    }
}

/// Whether an overlay bitmap holds the 512-byte sector containing `within`
/// and how many bytes from `within` share that state (bounded by the block).
fn overlay_sector_run(sectors: u32, within: u64) -> (bool, u64) {
    let sector = (within / SECTOR_SIZE) as u32;
    let remaining = sectors >> sector;
    let held = remaining & 1 != 0;
    let same_sectors = if held {
        (!remaining).trailing_zeros()
    } else {
        remaining.trailing_zeros()
    }
    .min(BLOCK_SECTORS.saturating_sub(sector));
    let run = u64::from(same_sectors) * SECTOR_SIZE - within % SECTOR_SIZE;
    (held, run)
}

struct BuiltStoreMap {
    map: StoreMap,
    descriptor_count: usize,
}

/// Walk a store's block-list chain and resolve its descriptors into a map.
/// Zero-filled descriptor slots are skipped; malformed targets are reported
/// as problems and ignored.
fn build_store_map(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    location: &VssStoreLocation,
    volume_size: u64,
    problems: &mut Vec<VssProblem>,
) -> Result<BuiltStoreMap> {
    let mut map = StoreMap::default();
    let mut descriptor_count = 0usize;
    if location.block_list_offset == 0 {
        problems.push(VssProblem::new(
            0,
            "missing_block_list",
            "store entry declares no block-list block",
        ));
        return Ok(BuiltStoreMap {
            map,
            descriptor_count,
        });
    }
    let mut descriptor_problems = Vec::new();
    walk_chain(
        src,
        volume,
        location.block_list_offset,
        RECORD_BLOCK_LIST,
        "block list",
        problems,
        |block_offset, block| {
            let data = &block[HEADER_SIZE..];
            for (slot, bytes) in data.chunks_exact(DESCRIPTOR_SIZE).enumerate() {
                let Some(descriptor) = BlockDescriptor::parse(bytes) else {
                    continue;
                };
                descriptor_count += 1;
                let descriptor_offset = block_offset
                    .saturating_add(HEADER_SIZE as u64)
                    .saturating_add((slot * DESCRIPTOR_SIZE) as u64);
                if let Err(reason) = map.insert(&descriptor, volume_size) {
                    descriptor_problems.push(VssProblem::new(
                        descriptor_offset,
                        "bad_descriptor",
                        reason,
                    ));
                }
            }
        },
    )?;
    problems.extend(descriptor_problems);
    Ok(BuiltStoreMap {
        map,
        descriptor_count,
    })
}

/// Read a bitmap chain: one bit per 16 KiB block of the volume, lowest bit
/// first, set for blocks not in use. Bytes past the volume's block count are
/// dropped; bits that were not stored stay unset.
fn read_bitmap_chain(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    first: u64,
    volume_size: u64,
    structure: &str,
    problems: &mut Vec<VssProblem>,
) -> Result<Option<Vec<u8>>> {
    let blocks = volume_size.div_ceil(BLOCK_SIZE);
    let wanted_u64 = blocks.div_ceil(8);
    if wanted_u64 > MAX_BITMAP_BYTES {
        problems.push(VssProblem::new(
            first,
            "bitmap_too_large",
            format!(
                "{structure} would need {wanted_u64} bytes (limit {MAX_BITMAP_BYTES}); unused blocks are not zeroed"
            ),
        ));
        return Ok(None);
    }
    let wanted = wanted_u64 as usize;
    let mut bits = Vec::with_capacity(wanted.min(1024 * 1024));
    walk_chain(
        src,
        volume,
        first,
        RECORD_BITMAP,
        structure,
        problems,
        |_, block| {
            let room = wanted.saturating_sub(bits.len());
            if room == 0 {
                return;
            }
            let data = &block[HEADER_SIZE..];
            bits.extend_from_slice(&data[..data.len().min(room)]);
        },
    )?;
    if bits.len() < wanted {
        problems.push(VssProblem::new(
            first,
            "short_bitmap",
            format!(
                "{structure} stored {} of {wanted} bytes; missing bits are treated as in use",
                bits.len()
            ),
        ));
    }
    Ok(Some(bits))
}

/// The newest store's bitmaps, used to zero blocks that were free when the
/// newest snapshot was taken.
#[derive(Debug)]
struct Unused {
    current: Vec<u8>,
    /// Inherited from a deleted store; when present, a block must be free in
    /// both bitmaps.
    previous: Option<Vec<u8>>,
}

fn bitmap_bit_is_set(bits: &[u8], offset: u64) -> bool {
    let block = offset / BLOCK_SIZE;
    let byte = match usize::try_from(block / 8) {
        Ok(index) => index,
        Err(_) => return false,
    };
    bits.get(byte)
        .is_some_and(|value| value >> (block % 8) & 1 != 0)
}

impl Unused {
    fn contains(&self, offset: u64) -> bool {
        bitmap_bit_is_set(&self.current, offset)
            && self
                .previous
                .as_ref()
                .is_none_or(|previous| bitmap_bit_is_set(previous, offset))
    }
}

/// Where a run of snapshot bytes comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ViewSource {
    /// Read from the opened volume at this volume-relative offset.
    Volume(u64),
    /// Synthesize zeros (block marked not in use in the newest snapshot).
    Zeros,
}

/// A read-only reconstructed view of one VSS snapshot, implementing
/// [`ReadOnlySource`] so existing parsers and scanners can read it directly.
pub struct VssSnapshotSource {
    inner: Box<dyn ReadOnlySource>,
    volume_offset: u64,
    volume_length: u64,
    size: u64,
    /// Stores from the selected snapshot (position 0) to the newest.
    stores: Vec<StoreMap>,
    /// Present only when the newest snapshot is being read.
    unused: Option<Unused>,
    problems: Vec<VssProblem>,
    snapshot_index: usize,
    descriptor_count: usize,
    source_identity: SourceIdentity,
}

impl std::fmt::Debug for VssSnapshotSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VssSnapshotSource")
            .field("volume_offset", &self.volume_offset)
            .field("volume_length", &self.volume_length)
            .field("size", &self.size)
            .field("stores", &self.stores.len())
            .field("unused_bitmap", &self.unused.is_some())
            .field("problems", &self.problems.len())
            .field("snapshot_index", &self.snapshot_index)
            .field("descriptor_count", &self.descriptor_count)
            .finish()
    }
}

impl VssSnapshotSource {
    /// Index of the snapshot this view reconstructs (0 is the oldest).
    pub fn snapshot_index(&self) -> usize {
        self.snapshot_index
    }

    /// Number of non-empty block descriptors read from this snapshot's own
    /// store (including descriptors later rejected as invalid).
    pub fn block_descriptor_count(&self) -> usize {
        self.descriptor_count
    }

    /// Metadata problems found while loading the snapshot's store chain and
    /// bitmaps. An empty list means the reconstruction metadata was
    /// internally consistent.
    pub fn problems(&self) -> &[VssProblem] {
        &self.problems
    }

    /// Whether the reconstruction metadata loaded without any problem.
    pub fn is_complete(&self) -> bool {
        self.problems.is_empty()
    }

    /// Length of the reconstructed snapshot volume in bytes.
    pub fn len(&self) -> u64 {
        self.size
    }

    /// Whether the reconstructed volume is empty.
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Resolve the snapshot byte at `offset` to its source and the length of
    /// the contiguous run with the same resolution.
    fn locate(&self, offset: u64) -> (ViewSource, u64) {
        let mut at = offset;
        let mut run = u64::MAX;
        for (position, store) in self.stores.iter().enumerate() {
            let active = position == 0;
            let newest = position + 1 == self.stores.len();
            let (found, length) = store.lookup(at, active);
            run = run.min(length);
            match found {
                Lookup::Volume(copy) => return (ViewSource::Volume(copy), run),
                Lookup::Newer(forwarded) if newest => {
                    return (ViewSource::Volume(forwarded), run);
                }
                Lookup::Newer(forwarded) => at = forwarded,
                Lookup::NotCopied if newest => {
                    let zeroed = active
                        && !store.is_forward_target(at)
                        && self
                            .unused
                            .as_ref()
                            .is_some_and(|unused| unused.contains(at));
                    let source = if zeroed {
                        ViewSource::Zeros
                    } else {
                        ViewSource::Volume(at)
                    };
                    return (source, run);
                }
                Lookup::NotCopied => {}
            }
        }
        (ViewSource::Volume(at), run)
    }

    fn read_snapshot(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.size {
            return Ok(0);
        }
        let mut done = 0usize;
        while done < buf.len() {
            let position = offset
                .checked_add(done as u64)
                .ok_or_else(|| Error::Corrupt("VSS snapshot read offset overflows".into()))?;
            if position >= self.size {
                break;
            }
            let (source, run) = self.locate(position);
            let remaining = self.size - position;
            // A run never crosses the end of a 16 KiB block, so it always
            // fits in usize.
            let want = (buf.len() - done).min(run.min(remaining) as usize);
            if want == 0 {
                return Err(Error::Corrupt(
                    "VSS snapshot reader could not make progress".into(),
                ));
            }
            match source {
                ViewSource::Zeros => {
                    buf[done..done + want].fill(0);
                    done += want;
                }
                ViewSource::Volume(relative) => {
                    let end = relative.checked_add(want as u64);
                    if end.is_none_or(|end| end > self.volume_length) {
                        return Err(Error::UnexpectedEof {
                            offset: relative,
                            wanted: want,
                            got: 0,
                        });
                    }
                    let absolute = self.volume_offset.checked_add(relative).ok_or_else(|| {
                        Error::Corrupt("VSS absolute read offset overflows".into())
                    })?;
                    let read = self.inner.read_at(absolute, &mut buf[done..done + want])?;
                    if read == 0 {
                        return Err(Error::UnexpectedEof {
                            offset: absolute,
                            wanted: want,
                            got: 0,
                        });
                    }
                    done += read;
                }
            }
        }
        Ok(done)
    }
}

impl ReadOnlySource for VssSnapshotSource {
    fn len(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.read_snapshot(offset, buf)
    }

    fn identity(&self) -> SourceIdentity {
        self.source_identity.clone()
    }

    fn description(&self) -> SourceDescription {
        SourceDescription {
            identity: self.identity(),
            sector_size: 512,
            read_only: true,
            warnings: vec![format!(
                "source is a reconstructed VSS shadow copy (#{}); export it to a new image on a separate volume with `relift vss <source> --store {} --out <file>` before recovering, because candidate offsets refer to the snapshot view",
                self.snapshot_index, self.snapshot_index
            )],
        }
    }
}

/// Copy a reconstructed snapshot to `writer`, returning the number of bytes
/// written and the lowercase hex SHA-256 of the copied bytes.
///
/// This is a read-only operation on the source: only `writer` is written.
pub fn write_snapshot_to<W: std::io::Write>(
    snapshot: &VssSnapshotSource,
    writer: &mut W,
) -> Result<(u64, String)> {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    let total = snapshot.len();
    let mut buffer = vec![0u8; 4 * 1024 * 1024];
    let mut position = 0u64;
    while position < total {
        let want = ((total - position) as usize).min(buffer.len());
        let read = snapshot.read_snapshot(position, &mut buffer[..want])?;
        if read == 0 {
            return Err(Error::UnexpectedEof {
                offset: position,
                wanted: want,
                got: 0,
            });
        }
        writer
            .write_all(&buffer[..read])
            .map_err(|error| Error::io(position, error))?;
        hasher.update(&buffer[..read]);
        position += read as u64;
    }
    writer.flush().map_err(|error| Error::io(position, error))?;
    let digest = hasher.finalize();
    let mut hex_digest = String::with_capacity(64);
    for byte in digest {
        hex_digest.push_str(&format!("{byte:02x}"));
    }
    Ok((position, hex_digest))
}

// Constant sanity: the block-list and block-range-list record types are
// documented for completeness even though reading a snapshot only needs the
// block list and bitmaps.
const _: [u32; 6] = [
    RECORD_VOLUME_HEADER,
    RECORD_CATALOG,
    RECORD_BLOCK_LIST,
    RECORD_STORE_HEADER,
    RECORD_BLOCK_RANGE_LIST,
    RECORD_BITMAP,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    const B: u64 = BLOCK_SIZE;
    const VOLUME_BLOCKS: u64 = 64;
    const CATALOG_BLOCK: u64 = 48;
    const A_BLOCK_LIST: u64 = 49;
    const A_HEADER: u64 = 50;
    const A_BITMAP: u64 = 51;
    const A_COPY5: u64 = 52;
    const A_OVERLAY10: u64 = 53;
    const B_BLOCK_LIST: u64 = 54;
    const B_HEADER: u64 = 55;
    const B_BITMAP: u64 = 56;
    const B_PREV_BITMAP: u64 = 57;
    const B_COPY9: u64 = 58;

    const GUID_A: [u8; 16] = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0,
        0x01,
    ];
    const GUID_B: [u8; 16] = [
        0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
        0x12,
    ];
    const COPY_A: [u8; 16] = [0xaa; 16];
    const COPY_B: [u8; 16] = [0xbb; 16];
    const TIME_A: u64 = 133_485_408_000_000_000; // 2024-01-01T00:00:00Z
    const TIME_B: u64 = TIME_A + 36_000_000_000; // one hour later

    fn put_u16(buf: &mut [u8], off: usize, value: u16) {
        buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], off: usize, value: u32) {
        buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(buf: &mut [u8], off: usize, value: u64) {
        buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn metadata_block(record_type: u32, next: u64) -> Vec<u8> {
        let mut block = vec![0u8; B as usize];
        block[..16].copy_from_slice(&VSS_IDENTIFIER);
        put_u32(&mut block, HDR_VERSION, BLOCK_VERSION);
        put_u32(&mut block, HDR_RECORD_TYPE, record_type);
        put_u64(&mut block, HDR_NEXT, next);
        block
    }

    fn write_store_header(block: &mut [u8], copy_id: &[u8; 16], machine: &str) {
        block[HEADER_SIZE..HEADER_SIZE + 16].fill(0x77);
        block[HEADER_SIZE + 16..HEADER_SIZE + 32].copy_from_slice(copy_id);
        block[HEADER_SIZE + 32..HEADER_SIZE + 48].fill(0x88);
        put_u32(block, HEADER_SIZE + 48, 9);
        put_u32(block, HEADER_SIZE + 52, 1);
        put_u32(block, HEADER_SIZE + 56, 0x0002_0001);
        let mut at = HEADER_SIZE + 64;
        for name in [machine, "service-host"] {
            let utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            put_u16(block, at, utf16.len() as u16);
            at += 2;
            block[at..at + utf16.len()].copy_from_slice(&utf16);
            at += utf16.len();
        }
    }

    fn snapshot_entry(store: &[u8; 16], volume_size: u64, filetime: u64, sequence: u64) -> Vec<u8> {
        let mut entry = vec![0u8; CATALOG_ENTRY_SIZE];
        put_u64(&mut entry, 0, CATALOG_SNAPSHOT);
        put_u64(&mut entry, 8, volume_size);
        entry[16..32].copy_from_slice(store);
        put_u64(&mut entry, 32, sequence);
        put_u64(&mut entry, 40, 0x440);
        put_u64(&mut entry, 48, filetime);
        entry
    }

    fn store_entry(
        store: &[u8; 16],
        block_list: u64,
        header: u64,
        bitmap: u64,
        previous_bitmap: u64,
    ) -> Vec<u8> {
        let mut entry = vec![0u8; CATALOG_ENTRY_SIZE];
        put_u64(&mut entry, 0, CATALOG_STORE);
        put_u64(&mut entry, 8, block_list * B);
        entry[16..32].copy_from_slice(store);
        put_u64(&mut entry, 32, header * B);
        put_u64(&mut entry, 40, 0);
        put_u64(&mut entry, 48, bitmap * B);
        put_u64(&mut entry, 56, 0x1234);
        put_u64(&mut entry, 64, 0x4000);
        put_u64(&mut entry, 72, previous_bitmap * B);
        entry
    }

    fn descriptor(
        original_block: u64,
        relative_block: u64,
        store_block: u64,
        flags: u32,
        bitmap: u32,
    ) -> [u8; DESCRIPTOR_SIZE] {
        let mut bytes = [0u8; DESCRIPTOR_SIZE];
        put_u64(&mut bytes, 0, original_block * B);
        put_u64(&mut bytes, 8, relative_block * B);
        put_u64(&mut bytes, 16, store_block * B);
        put_u32(&mut bytes, 24, flags);
        put_u32(&mut bytes, 28, bitmap);
        bytes
    }

    fn write_descriptors(block: &mut [u8], descriptors: &[[u8; DESCRIPTOR_SIZE]]) {
        for (slot, bytes) in descriptors.iter().enumerate() {
            let at = HEADER_SIZE + slot * DESCRIPTOR_SIZE;
            block[at..at + DESCRIPTOR_SIZE].copy_from_slice(bytes);
        }
    }

    fn current_byte(block: u64, sector: u64) -> u8 {
        (block as u8)
            .wrapping_mul(13)
            .wrapping_add(sector as u8)
            .wrapping_add(0x40)
    }

    fn fill_current(block: &mut [u8], index: u64) {
        for (sector, chunk) in block.chunks_exact_mut(512).enumerate() {
            chunk.fill(current_byte(index, sector as u64));
        }
    }

    /// Build a 1 MiB VSS volume with two snapshots (A older, B newer):
    /// - A saves block 5, forwards block 9 to B's saved copy, and overlays
    ///   the first two sectors of block 10.
    /// - B saves block 9; its current and previous bitmaps mark block 16 as
    ///   unused.
    fn fixture_image() -> Vec<u8> {
        let mut image = vec![0u8; (VOLUME_BLOCKS * B) as usize];
        for block in 0..48u64 {
            let at = (block * B) as usize;
            fill_current(&mut image[at..at + B as usize], block);
        }

        // Volume header at 0x1e00 inside block 0.
        let h = VOLUME_HEADER_OFFSET as usize;
        image[h..h + 16].copy_from_slice(&VSS_IDENTIFIER);
        put_u32(&mut image, h + HDR_VERSION, 2);
        put_u32(&mut image, h + HDR_RECORD_TYPE, RECORD_VOLUME_HEADER);
        put_u64(&mut image, h + 48, CATALOG_BLOCK * B);
        put_u64(&mut image, h + 56, 0);
        image[h + 64..h + 80].copy_from_slice(&[0x01; 16]);
        image[h + 80..h + 96].copy_from_slice(&[0x02; 16]);

        // Catalog block: snapshot B listed before snapshot A, and store B
        // before store A, to exercise pairing and chronological sorting.
        let mut catalog = metadata_block(RECORD_CATALOG, 0);
        let entries = [
            snapshot_entry(&GUID_B, VOLUME_BLOCKS * B, TIME_B, 2),
            snapshot_entry(&GUID_A, VOLUME_BLOCKS * B, TIME_A, 1),
            store_entry(&GUID_B, B_BLOCK_LIST, B_HEADER, B_BITMAP, B_PREV_BITMAP),
            store_entry(&GUID_A, A_BLOCK_LIST, A_HEADER, A_BITMAP, 0),
        ];
        for (slot, entry) in entries.iter().enumerate() {
            let at = HEADER_SIZE + slot * CATALOG_ENTRY_SIZE;
            catalog[at..at + CATALOG_ENTRY_SIZE].copy_from_slice(entry);
        }
        image[(CATALOG_BLOCK * B) as usize..((CATALOG_BLOCK + 1) * B) as usize]
            .copy_from_slice(&catalog);

        // Store A: header, block list, bitmap, saved block 5, overlay block.
        let mut a_header = metadata_block(RECORD_STORE_HEADER, 0);
        write_store_header(&mut a_header, &COPY_A, "host-a");
        image[(A_HEADER * B) as usize..((A_HEADER + 1) * B) as usize].copy_from_slice(&a_header);

        let mut a_list = metadata_block(RECORD_BLOCK_LIST, 0);
        write_descriptors(
            &mut a_list,
            &[
                descriptor(5, 0, A_COPY5, 0, 0),
                descriptor(9, 9, 0, DESCRIPTOR_FLAG_FORWARDER, 0),
                descriptor(10, 0, A_OVERLAY10, DESCRIPTOR_FLAG_OVERLAY, 0b11),
            ],
        );
        image[(A_BLOCK_LIST * B) as usize..((A_BLOCK_LIST + 1) * B) as usize]
            .copy_from_slice(&a_list);

        let a_bitmap = metadata_block(RECORD_BITMAP, 0);
        image[(A_BITMAP * B) as usize..((A_BITMAP + 1) * B) as usize].copy_from_slice(&a_bitmap);

        image[(A_COPY5 * B) as usize..((A_COPY5 + 1) * B) as usize].fill(0x11);
        image[(A_OVERLAY10 * B) as usize..((A_OVERLAY10 + 1) * B) as usize].fill(0x33);

        // Store B: header, block list, current + previous bitmap, saved block 9.
        let mut b_header = metadata_block(RECORD_STORE_HEADER, 0);
        write_store_header(&mut b_header, &COPY_B, "host-b");
        image[(B_HEADER * B) as usize..((B_HEADER + 1) * B) as usize].copy_from_slice(&b_header);

        let mut b_list = metadata_block(RECORD_BLOCK_LIST, 0);
        write_descriptors(&mut b_list, &[descriptor(9, 0, B_COPY9, 0, 0)]);
        image[(B_BLOCK_LIST * B) as usize..((B_BLOCK_LIST + 1) * B) as usize]
            .copy_from_slice(&b_list);

        let mut current_bitmap = metadata_block(RECORD_BITMAP, 0);
        let mut previous_bitmap = metadata_block(RECORD_BITMAP, 0);
        // Block 16 is free in both bitmaps: byte 2, bit 0.
        current_bitmap[HEADER_SIZE + 2] = 1;
        previous_bitmap[HEADER_SIZE + 2] = 1;
        image[(B_BITMAP * B) as usize..((B_BITMAP + 1) * B) as usize]
            .copy_from_slice(&current_bitmap);
        image[(B_PREV_BITMAP * B) as usize..((B_PREV_BITMAP + 1) * B) as usize]
            .copy_from_slice(&previous_bitmap);

        image[(B_COPY9 * B) as usize..((B_COPY9 + 1) * B) as usize].fill(0x22);
        image
    }

    fn catalog_for(image: &[u8]) -> VssCatalog {
        let source = BufferSource::new(image.to_vec());
        let volume = VolumeRef::new(0, image.len() as u64);
        VssCatalog::read(&source, &volume).unwrap()
    }

    fn view(image: &[u8], catalog: &VssCatalog, index: usize) -> VssSnapshotSource {
        let source = Box::new(BufferSource::new(image.to_vec()));
        catalog
            .open_snapshot(source, &VolumeRef::new(0, image.len() as u64), index)
            .unwrap()
    }

    fn full_view(source: &VssSnapshotSource) -> Vec<u8> {
        let mut bytes = vec![0u8; source.len() as usize];
        source.read_exact_at(0, &mut bytes).unwrap();
        bytes
    }

    fn block_range(source: &VssSnapshotSource, block: u64) -> Vec<u8> {
        source.read_vec(block * B, B).unwrap()
    }

    #[test]
    fn guid_is_formatted_in_mixed_endian_canonical_form() {
        let bytes: [u8; 16] = [
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        assert_eq!(
            guid_to_string(&bytes),
            "{00112233-4455-6677-8899-aabbccddeeff}"
        );
    }

    #[test]
    fn volume_without_a_header_is_absent_not_an_error() {
        let image = vec![0u8; 64 * 1024];
        let source = BufferSource::new(image.clone());
        let volume = VolumeRef::new(0, image.len() as u64);
        assert!(probe_vss_header(&source, &volume).is_none());
        let catalog = VssCatalog::read(&source, &volume).unwrap();
        assert!(!catalog.present);
        assert!(catalog.header.is_none());
        assert!(catalog.snapshots.is_empty());
        assert!(catalog.problems.is_empty());
    }

    #[test]
    fn tiny_or_misaligned_volume_reports_absent_header() {
        let source = BufferSource::new(vec![0u8; 100]);
        let volume = VolumeRef::new(0, 100);
        assert!(probe_vss_header(&source, &volume).is_none());
        let catalog = VssCatalog::read(&source, &volume).unwrap();
        assert!(!catalog.present);

        let image = fixture_image();
        let source = BufferSource::new(image.clone());
        let outside = VolumeRef::new(0, image.len() as u64 + 16);
        assert!(VssCatalog::read(&source, &outside).is_err());
    }

    #[test]
    fn catalog_lists_snapshots_oldest_first_with_store_info() {
        let image = fixture_image();
        let catalog = catalog_for(&image);
        assert!(catalog.present);
        assert!(catalog.problems.is_empty(), "{:?}", catalog.problems);
        let header = catalog.header.as_ref().unwrap();
        assert_eq!(header.version, 2);
        assert_eq!(header.catalog_offset, CATALOG_BLOCK * B);
        assert_eq!(header.volume_id, "{01010101-0101-0101-0101-010101010101}");
        assert_eq!(catalog.snapshots.len(), 2);

        let oldest = &catalog.snapshots[0];
        assert_eq!(oldest.index, 0);
        assert_eq!(
            oldest.creation_time.as_deref(),
            Some("2024-01-01T00:00:00Z")
        );
        assert_eq!(oldest.creation_filetime, TIME_A);
        assert_eq!(oldest.volume_size, VOLUME_BLOCKS * B);
        assert_eq!(oldest.sequence, 1);
        assert_eq!(oldest.catalog_flags, 0x440);
        assert_eq!(oldest.store_id, guid_to_string(&GUID_A));
        let store = oldest.store.as_ref().unwrap();
        assert_eq!(store.block_list_offset, A_BLOCK_LIST * B);
        assert_eq!(store.header_offset, A_HEADER * B);
        assert_eq!(store.bitmap_offset, A_BITMAP * B);
        assert_eq!(store.previous_bitmap_offset, None);
        assert_eq!(store.file_reference, 0x1234);
        let info = oldest.info.as_ref().unwrap();
        assert_eq!(info.copy_id, guid_to_string(&COPY_A));
        assert_eq!(info.context, 9);
        assert_eq!(info.provider, 1);
        assert_eq!(info.attribute_flags, 0x0002_0001);
        assert_eq!(info.attribute_names, vec!["persistent", "differential"]);
        assert_eq!(info.operating_machine, "host-a");
        assert_eq!(info.service_machine, "service-host");

        let newest = &catalog.snapshots[1];
        assert_eq!(newest.index, 1);
        assert_eq!(
            newest.creation_time.as_deref(),
            Some("2024-01-01T01:00:00Z")
        );
        assert_eq!(newest.store_id, guid_to_string(&GUID_B));
        assert_eq!(
            newest.store.as_ref().unwrap().previous_bitmap_offset,
            Some(B_PREV_BITMAP * B)
        );
        assert_eq!(newest.info.as_ref().unwrap().operating_machine, "host-b");
    }

    #[test]
    fn oldest_snapshot_reconstructs_forwarders_overlays_and_live_fallback() {
        let image = fixture_image();
        let catalog = catalog_for(&image);
        let snapshot = view(&image, &catalog, 0);
        assert_eq!(snapshot.snapshot_index(), 0);
        assert_eq!(snapshot.len(), VOLUME_BLOCKS * B);
        assert!(!snapshot.is_empty());
        assert!(snapshot.problems().is_empty(), "{:?}", snapshot.problems());
        assert!(snapshot.is_complete());
        assert_eq!(snapshot.block_descriptor_count(), 3);

        // Saved copy replaces the live block entirely.
        assert!(block_range(&snapshot, 5).iter().all(|&b| b == 0x11));
        // Forwarder resolves to the newer store's saved copy.
        assert!(block_range(&snapshot, 9).iter().all(|&b| b == 0x22));
        // Overlay supplies only the first two sectors of block 10; the rest
        // comes from the current volume.
        let block10 = block_range(&snapshot, 10);
        let live10_at = (10 * B) as usize;
        let live10 = &image[live10_at..live10_at + B as usize];
        assert!(block10[..1024].iter().all(|&b| b == 0x33));
        assert_eq!(&block10[1024..], &live10[1024..]);
        // Older snapshots do not apply the newest bitmap's unused zeroing.
        let block16 = block_range(&snapshot, 16);
        let live16_at = (16 * B) as usize;
        assert_eq!(&block16[..], &image[live16_at..live16_at + B as usize]);

        // Build the full expected image independently.
        let mut expected = image.clone();
        expected[(5 * B) as usize..((5 + 1) * B) as usize].fill(0x11);
        expected[(9 * B) as usize..((9 + 1) * B) as usize].fill(0x22);
        expected[(10 * B) as usize..(10 * B + 1024) as usize].fill(0x33);
        assert_eq!(full_view(&snapshot), expected);
    }

    #[test]
    fn newest_snapshot_reconstructs_saved_blocks_and_zeroes_unused_blocks() {
        let image = fixture_image();
        let catalog = catalog_for(&image);
        let snapshot = view(&image, &catalog, 1);
        assert!(snapshot.problems().is_empty(), "{:?}", snapshot.problems());
        assert_eq!(snapshot.block_descriptor_count(), 1);
        assert!(snapshot.is_complete());

        // A's saved copy of block 5 is not part of B's view.
        let live5_at = (5 * B) as usize;
        assert_eq!(
            block_range(&snapshot, 5),
            image[live5_at..live5_at + B as usize]
        );
        assert!(block_range(&snapshot, 9).iter().all(|&b| b == 0x22));
        let live10_at = (10 * B) as usize;
        assert_eq!(
            block_range(&snapshot, 10),
            image[live10_at..live10_at + B as usize]
        );
        // Block 16 is marked unused in both the current and previous bitmap.
        assert!(block_range(&snapshot, 16).iter().all(|&b| b == 0));

        let mut expected = image.clone();
        expected[(9 * B) as usize..((9 + 1) * B) as usize].fill(0x22);
        expected[(16 * B) as usize..((16 + 1) * B) as usize].fill(0);
        assert_eq!(full_view(&snapshot), expected);
    }

    #[test]
    fn reads_cross_block_boundaries_and_handle_eof() {
        let image = fixture_image();
        let catalog = catalog_for(&image);
        let snapshot = view(&image, &catalog, 0);
        let start = 9 * B - 10;
        let mut cross = vec![0u8; 30];
        assert_eq!(snapshot.read_at(start, &mut cross).unwrap(), 30);
        assert_eq!(&cross[..10], &image[(start as usize)..(9 * B) as usize]);
        assert!(cross[10..].iter().all(|&b| b == 0x22));

        // Reading exactly at EOF yields zero bytes; reading past EOF errors.
        assert_eq!(snapshot.read_at(snapshot.len(), &mut [0u8; 8]).unwrap(), 0);
        assert!(snapshot.read_vec(snapshot.len() - 4, 8).is_err());

        // A zero-filled read returns Ok(0).
        let mut empty = [];
        assert_eq!(snapshot.read_at(0, &mut empty).unwrap(), 0);
    }

    #[test]
    fn snapshot_source_identity_is_distinct_and_content_derived() {
        let image = fixture_image();
        let catalog = catalog_for(&image);
        let a = view(&image, &catalog, 0);
        let b = view(&image, &catalog, 1);
        let a_again = view(&image, &catalog, 0);
        let id_a = a.identity();
        assert_eq!(id_a, a_again.identity());
        assert_eq!(id_a.size, a.len());
        assert_eq!(id_a.fingerprint.len(), 64);
        assert!(id_a.path.ends_with("#vss-snapshot-0"));
        assert_eq!(id_a.kind, SourceKind::Image);
        assert_ne!(id_a.fingerprint, b.identity().fingerprint);
        let description = a.description();
        assert!(description.read_only);
        assert!(description
            .warnings
            .iter()
            .any(|warning| warning.contains("reconstructed VSS shadow copy")));
    }

    #[test]
    fn write_snapshot_to_streams_expected_bytes_and_hash() {
        let image = fixture_image();
        let catalog = catalog_for(&image);
        let snapshot = view(&image, &catalog, 1);
        let expected = full_view(&snapshot);
        let mut copied = Vec::new();
        let (written, digest) = write_snapshot_to(&snapshot, &mut copied).unwrap();
        assert_eq!(written, expected.len() as u64);
        assert_eq!(copied, expected);
        assert_eq!(
            digest,
            crate::hash::hash_bytes_with(crate::hash::HashAlgorithm::Sha256, &expected)
        );
    }

    #[test]
    fn catalog_chain_loop_is_reported_and_still_yields_entries() {
        let mut image = fixture_image();
        // Point the catalog block's next link back at itself.
        let at = (CATALOG_BLOCK * B) as usize + HDR_NEXT;
        put_u64(&mut image, at, CATALOG_BLOCK * B);
        let catalog = catalog_for(&image);
        assert!(catalog
            .problems
            .iter()
            .any(|problem| problem.kind == "loop"));
        assert_eq!(catalog.snapshots.len(), 2);
    }

    #[test]
    fn invalid_catalog_block_type_is_reported_without_snapshots() {
        let mut image = fixture_image();
        let at = (CATALOG_BLOCK * B) as usize + HDR_RECORD_TYPE;
        put_u32(&mut image, at, RECORD_BITMAP);
        let catalog = catalog_for(&image);
        assert!(catalog.present);
        assert!(catalog.snapshots.is_empty());
        assert!(catalog
            .problems
            .iter()
            .any(|problem| problem.kind == "wrong_block_type"));
    }

    #[test]
    fn truncated_catalog_is_reported() {
        // Keep only up to the middle of the catalog block.
        let image = fixture_image();
        let cut = (CATALOG_BLOCK * B + 1024) as usize;
        let source = BufferSource::new(image[..cut].to_vec());
        let volume = VolumeRef::new(0, cut as u64);
        let catalog = VssCatalog::read(&source, &volume).unwrap();
        assert!(catalog.present);
        assert!(catalog
            .problems
            .iter()
            .any(|problem| problem.kind == "truncated"));
    }

    #[test]
    fn catalog_reports_unknown_duplicate_and_orphan_entries() {
        let mut image = fixture_image();
        let base = (CATALOG_BLOCK * B) as usize;
        // Slot 4: unknown entry type.
        let slot4 = base + HEADER_SIZE + 4 * CATALOG_ENTRY_SIZE;
        put_u64(&mut image, slot4, 9);
        // Slot 5: duplicate snapshot for GUID A.
        let slot5 = base + HEADER_SIZE + 5 * CATALOG_ENTRY_SIZE;
        let duplicate = snapshot_entry(&GUID_A, VOLUME_BLOCKS * B, TIME_A + 1, 3);
        image[slot5..slot5 + CATALOG_ENTRY_SIZE].copy_from_slice(&duplicate);
        // Slot 6: store entry for a GUID with no snapshot.
        let slot6 = base + HEADER_SIZE + 6 * CATALOG_ENTRY_SIZE;
        let orphan = store_entry(&[0x99; 16], A_BLOCK_LIST, A_HEADER, A_BITMAP, 0);
        image[slot6..slot6 + CATALOG_ENTRY_SIZE].copy_from_slice(&orphan);
        let catalog = catalog_for(&image);
        let kinds: Vec<&str> = catalog
            .problems
            .iter()
            .map(|problem| problem.kind.as_str())
            .collect();
        assert!(kinds.contains(&"unknown_catalog_entry"), "{kinds:?}");
        assert!(kinds.contains(&"duplicate_snapshot"), "{kinds:?}");
        assert!(kinds.contains(&"orphan_store"), "{kinds:?}");
        assert_eq!(catalog.snapshots.len(), 2);
    }

    #[test]
    fn snapshot_without_store_entry_is_flagged_and_cannot_open() {
        let mut image = fixture_image();
        let base = (CATALOG_BLOCK * B) as usize;
        // Blank out A's store entry (slot 3).
        let slot3 = base + HEADER_SIZE + 3 * CATALOG_ENTRY_SIZE;
        image[slot3..slot3 + CATALOG_ENTRY_SIZE].fill(0);
        let catalog = catalog_for(&image);
        assert!(catalog.snapshots[0].store.is_none());
        assert!(catalog.problems.iter().any(|p| p.kind == "no_store"));
        let source = Box::new(BufferSource::new(image.clone()));
        let opened = catalog
            .open_snapshot(source, &VolumeRef::new(0, image.len() as u64), 0)
            .unwrap();
        assert!(opened.problems().iter().any(|p| p.kind == "no_store"));
        assert!(!opened.is_complete());
    }

    #[test]
    fn missing_newest_bitmap_is_reported_and_prevents_complete_reconstruction() {
        let mut image = fixture_image();
        let base = (CATALOG_BLOCK * B) as usize;
        // Clear B's bitmap offset at slot 2 (+48).
        let slot2 = base + HEADER_SIZE + 2 * CATALOG_ENTRY_SIZE;
        put_u64(&mut image, slot2 + 48, 0);
        let catalog = catalog_for(&image);
        assert_eq!(
            catalog.snapshots[1].store.as_ref().unwrap().bitmap_offset,
            0
        );
        let snapshot = view(&image, &catalog, 1);
        assert!(snapshot
            .problems()
            .iter()
            .any(|problem| problem.kind == "missing_bitmap"));
        assert!(!snapshot.is_complete());
        // Without the bitmap, the unused block falls back to live content.
        let live16_at = (16 * B) as usize;
        assert_eq!(
            block_range(&snapshot, 16),
            image[live16_at..live16_at + B as usize]
        );
    }

    #[test]
    fn descriptor_outside_volume_is_reported() {
        let mut image = fixture_image();
        let list = (A_BLOCK_LIST * B) as usize;
        let bad = descriptor(100, 0, A_COPY5, 0, 0);
        image[list + HEADER_SIZE + 3 * DESCRIPTOR_SIZE..list + HEADER_SIZE + 4 * DESCRIPTOR_SIZE]
            .copy_from_slice(&bad);
        let catalog = catalog_for(&image);
        let snapshot = view(&image, &catalog, 0);
        assert!(snapshot
            .problems()
            .iter()
            .any(|problem| problem.kind == "bad_descriptor"));
        assert_eq!(snapshot.block_descriptor_count(), 4);
        assert!(!snapshot.is_complete());
    }

    #[test]
    fn snapshot_declaring_too_large_a_volume_cannot_open() {
        let mut image = fixture_image();
        let base = (CATALOG_BLOCK * B) as usize;
        // Slot 0 is B's snapshot entry; raise its volume_size past the image.
        let slot0 = base + HEADER_SIZE;
        put_u64(&mut image, slot0 + 8, VOLUME_BLOCKS * B * 2);
        let catalog = catalog_for(&image);
        assert!(catalog
            .problems
            .iter()
            .any(|problem| problem.kind == "volume_size_exceeds_volume"));
        let source = Box::new(BufferSource::new(image.clone()));
        assert!(catalog
            .open_snapshot(source, &VolumeRef::new(0, image.len() as u64), 1)
            .is_err());
    }

    #[test]
    fn out_of_range_snapshot_index_errors() {
        let image = fixture_image();
        let catalog = catalog_for(&image);
        let source = Box::new(BufferSource::new(image.clone()));
        assert!(catalog
            .open_snapshot(source, &VolumeRef::new(0, image.len() as u64), 2)
            .is_err());
    }

    #[test]
    fn bad_store_header_type_yields_no_info_and_a_problem() {
        let mut image = fixture_image();
        let at = (B_HEADER * B) as usize + HDR_RECORD_TYPE;
        put_u32(&mut image, at, RECORD_BITMAP);
        let catalog = catalog_for(&image);
        assert!(catalog.snapshots[1].info.is_none());
        assert!(catalog
            .problems
            .iter()
            .any(|problem| problem.kind == "invalid_store_header"));
    }

    #[test]
    fn malformed_machine_name_is_reported_but_other_fields_survive() {
        let mut image = fixture_image();
        let header = (A_HEADER * B) as usize;
        // Give the first machine name a byte count far beyond the block.
        put_u16(&mut image, header + HEADER_SIZE + 64, 0xffff);
        let catalog = catalog_for(&image);
        let info = catalog.snapshots[0].info.as_ref().unwrap();
        assert_eq!(info.operating_machine, "");
        assert_eq!(info.service_machine, "");
        assert!(catalog
            .problems
            .iter()
            .any(|problem| problem.kind == "bad_store_information"));
    }

    #[test]
    fn volume_header_with_zero_catalog_lists_no_snapshots_but_is_present() {
        let mut image = fixture_image();
        let h = VOLUME_HEADER_OFFSET as usize;
        put_u64(&mut image, h + 48, 0);
        let catalog = catalog_for(&image);
        assert!(catalog.present);
        assert!(catalog.snapshots.is_empty());
        assert!(catalog.problems.is_empty());
        assert!(!catalog.has_snapshots());
    }

    // --- Focused StoreMap semantics -------------------------------------

    fn desc(original: u64, relative: u64, store: u64, flags: u32, bitmap: u32) -> BlockDescriptor {
        BlockDescriptor {
            original_offset: original,
            relative_offset: relative,
            store_offset: store,
            flags,
            allocation_bitmap: bitmap,
        }
    }

    #[test]
    fn store_map_later_descriptors_replace_and_not_used_is_ignored() {
        let mut map = StoreMap::default();
        let volume_size = 100 * B;
        for descriptor in [
            desc(2 * B, 0, 50 * B, 0, 0),
            desc(2 * B, 0, 51 * B, 0, 0),
            desc(2 * B, 0, 52 * B, DESCRIPTOR_FLAG_NOT_USED, 0),
        ] {
            assert_eq!(map.insert(&descriptor, volume_size), Ok(()));
        }
        assert_eq!(
            map.lookup(2 * B + 5, true),
            (Lookup::Volume(51 * B + 5), B - 5)
        );
        assert_eq!(map.lookup(3 * B, true), (Lookup::NotCopied, B));
    }

    #[test]
    fn store_map_forwarder_redirects_later_descriptor_and_cancels_self_loops() {
        let mut map = StoreMap::default();
        let volume_size = 100 * B;
        map.insert(
            &desc(2 * B, 7 * B, 0, DESCRIPTOR_FLAG_FORWARDER, 0),
            volume_size,
        )
        .unwrap();
        map.insert(&desc(7 * B, 0, 60 * B, 0, 0), volume_size)
            .unwrap();
        // The regular descriptor for the forward target describes block 2
        // instead, and block 7 is no longer a forward target.
        assert_eq!(map.lookup(2 * B, true).0, Lookup::Volume(60 * B));
        assert_eq!(map.lookup(7 * B, true).0, Lookup::NotCopied);
        assert!(!map.is_forward_target(7 * B));

        // Two forwarders that point at each other cancel the redirect.
        let mut map = StoreMap::default();
        map.insert(
            &desc(2 * B, 7 * B, 0, DESCRIPTOR_FLAG_FORWARDER, 0),
            volume_size,
        )
        .unwrap();
        map.insert(
            &desc(7 * B, 2 * B, 0, DESCRIPTOR_FLAG_FORWARDER, 0),
            volume_size,
        )
        .unwrap();
        assert_eq!(map.lookup(2 * B, true).0, Lookup::Newer(7 * B));
        assert!(!map.is_forward_target(7 * B) && !map.is_forward_target(2 * B));
    }

    #[test]
    fn store_map_overlays_union_sectors_and_fall_back_to_saved_copy() {
        let mut map = StoreMap::default();
        let volume_size = 100 * B;
        map.insert(
            &desc(2 * B, 1, 70 * B, DESCRIPTOR_FLAG_OVERLAY, 0b0110),
            volume_size,
        )
        .unwrap();
        map.insert(
            &desc(2 * B, 1, 71 * B, DESCRIPTOR_FLAG_OVERLAY, 0b1000_0000),
            volume_size,
        )
        .unwrap();
        assert_eq!(map.lookup(2 * B, true), (Lookup::NotCopied, 512));
        assert_eq!(
            map.lookup(2 * B + 512, true),
            (Lookup::Volume(70 * B + 512), 1024)
        );
        // Second overlay contributes its sector from the first overlay's
        // store block (union semantics keep the original store offset).
        assert_eq!(
            map.lookup(2 * B + 7 * 512, true).0,
            Lookup::Volume(70 * B + 7 * 512)
        );
        assert_eq!(
            map.lookup(2 * B + 8 * 512, true),
            (Lookup::NotCopied, B - 8 * 512)
        );
        // Overlays apply only while reading their own snapshot.
        assert_eq!(map.lookup(2 * B + 512, false), (Lookup::NotCopied, B - 512));

        // A saved copy under an overlay fills the sectors the overlay lacks.
        let mut map = StoreMap::default();
        map.insert(
            &desc(2 * B, 0, 70 * B, DESCRIPTOR_FLAG_OVERLAY, u32::MAX << 31),
            volume_size,
        )
        .unwrap();
        map.insert(&desc(2 * B, 0, 50 * B, 0, 0), volume_size)
            .unwrap();
        assert_eq!(map.lookup(2 * B, true), (Lookup::Volume(50 * B), B - 512));
        assert_eq!(
            map.lookup(3 * B - 512, true),
            (Lookup::Volume(70 * B + B - 512), 512)
        );
        assert_eq!(
            map.lookup(3 * B - 512, false),
            (Lookup::Volume(51 * B - 512), 512)
        );
    }

    #[test]
    fn unused_bitmap_requires_both_current_and_previous_bits() {
        let unused = Unused {
            current: vec![0b0000_0010, 0b1000_0000],
            previous: Some(vec![0b0000_0010, 0b1000_0000]),
        };
        assert!(!unused.contains(0));
        assert!(unused.contains(BLOCK_SIZE));
        assert!(unused.contains(2 * BLOCK_SIZE - 1));
        assert!(unused.contains(15 * BLOCK_SIZE));
        assert!(!unused.contains(16 * BLOCK_SIZE));
        assert!(!unused.contains(u64::MAX));
        let only_current = Unused {
            current: vec![0b0000_0010],
            previous: Some(vec![0]),
        };
        assert!(!only_current.contains(BLOCK_SIZE));
        let no_previous = Unused {
            current: vec![0b0000_0010],
            previous: None,
        };
        assert!(no_previous.contains(BLOCK_SIZE));
    }
}
