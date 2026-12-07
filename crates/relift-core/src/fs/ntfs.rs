//! NTFS Master File Table recovery.
//!
//! Every NTFS file, directory and metadata object is described by a 1024-byte
//! (typically) `FILE` record in the Master File Table. When a file is deleted,
//! Windows clears the in-use flag in the record header and frees the clusters,
//! but the `$FILE_NAME`, `$STANDARD_INFORMATION` and `$DATA` attributes usually
//! remain until the record is reused. Relift reads the MFT runlist from record
//! 0, applies the update-sequence fixup to each record, reconstructs resident
//! data or non-resident data runs, and resolves parent directory paths.
//!
//! `$ATTRIBUTE_LIST` continuation records are followed for data and named
//! streams, and named alternate data streams are emitted as separate
//! candidates. NTFS LZNT1-compressed `$DATA` is decompressed during recovery.
//! EFS encryption and `$UsnJrnl` replay are not implemented; those cases are
//! reported as unsupported instead of being emitted as if the bytes were
//! complete.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::candidate::{
    format_from_name, Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState,
    EvidenceTag, NtfsCompressedUnit, RecoveryMethod, Segment,
};
use crate::error::{Error, Result};
use crate::fs::{
    read_at_volume, CandidateSink, FsInfo, FsKind, FsScanOptions, FsSummary, VolumeRef,
};
use crate::source::ReadOnlySource;
use crate::util::{filetime_to_iso, u16_le, u32_le, u64_le, u8_at, utf16le_to_string};

const MAX_MFT_RECORDS: u64 = 1_000_000;
const MAX_RUNS: usize = 1_000_000;
const MAX_NAME_UNITS: usize = 255;

const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_VOLUME_NAME: u32 = 0x60;
const ATTR_DATA: u32 = 0x80;
const ATTR_INDEX_ROOT: u32 = 0x90;
const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
const ATTR_END: u32 = 0xFFFF_FFFF;

const ROOT_RECORD: u64 = 5;

/// Bound on extension records followed per base record via $ATTRIBUTE_LIST.
const MAX_ATTRIBUTE_LIST_REFERENCES: usize = 64;

#[derive(Debug, Clone)]
struct NtfsBoot {
    bytes_per_sector: u32,
    sectors_per_cluster: u32,
    cluster_size: u64,
    total_sectors: u64,
    cluster_count: u64,
    mft_lcn: u64,
    mft_mirror_lcn: u64,
    record_size: u64,
    index_record_size: u64,
    serial: u64,
    warnings: Vec<String>,
}

impl NtfsBoot {
    fn parse(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Result<Self> {
        if volume.length < 512 {
            return Err(Error::invalid("volume too small for an NTFS boot sector"));
        }
        let bs = read_at_volume(src, volume, 0, 512)?;
        if bs.len() < 512 {
            return Err(Error::invalid("truncated NTFS boot sector"));
        }
        if bs.get(3..11) != Some(b"NTFS    ") {
            return Err(Error::invalid("missing NTFS OEM signature"));
        }
        let mut warnings = Vec::new();
        let bytes_per_sector = u16_le(&bs, 11).unwrap_or(0) as u32;
        let sectors_per_cluster = u8_at(&bs, 13).unwrap_or(0) as u32;
        if !(512..=4096).contains(&bytes_per_sector)
            || !bytes_per_sector.is_power_of_two()
            || sectors_per_cluster == 0
            || sectors_per_cluster > 128
            || !sectors_per_cluster.is_power_of_two()
        {
            return Err(Error::invalid(
                "NTFS BPB has invalid sector or cluster size",
            ));
        }
        let cluster_size = bytes_per_sector as u64 * sectors_per_cluster as u64;
        if cluster_size > 2 * 1024 * 1024 {
            return Err(Error::invalid("NTFS cluster size is unreasonably large"));
        }
        let total_sectors = u64_le(&bs, 40).unwrap_or(0);
        if total_sectors == 0 {
            return Err(Error::invalid("NTFS BPB declares zero sectors"));
        }
        let volume_bytes = total_sectors
            .checked_mul(bytes_per_sector as u64)
            .ok_or_else(|| Error::Corrupt("NTFS volume size overflow".into()))?;
        if volume_bytes > volume.length {
            warnings.push(format!(
                "NTFS boot sector describes {volume_bytes} bytes but the volume is {} bytes; using the smaller bound",
                volume.length
            ));
        }
        let mft_lcn = u64_le(&bs, 48).unwrap_or(0);
        let mft_mirror_lcn = u64_le(&bs, 56).unwrap_or(0);
        let record_clusters = u8_at(&bs, 64).unwrap_or(0) as i8;
        let index_clusters = u8_at(&bs, 68).unwrap_or(0) as i8;
        let record_size = record_size_from(record_clusters, cluster_size)?;
        let index_record_size = record_size_from(index_clusters, cluster_size)?;
        if !(512..=64 * 1024).contains(&record_size) || !record_size.is_power_of_two() {
            return Err(Error::invalid("NTFS MFT record size is out of range"));
        }
        let cluster_count = volume_bytes / cluster_size;
        if mft_lcn >= cluster_count {
            return Err(Error::invalid("NTFS MFT LCN is outside the volume"));
        }
        if mft_mirror_lcn >= cluster_count {
            warnings.push("NTFS MFT mirror LCN is outside the volume".into());
        }
        let serial = u64_le(&bs, 72).unwrap_or(0);
        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            cluster_size,
            total_sectors,
            cluster_count,
            mft_lcn,
            mft_mirror_lcn,
            record_size,
            index_record_size,
            serial,
            warnings,
        })
    }

    fn cluster_offset(&self, lcn: u64) -> Option<u64> {
        lcn.checked_mul(self.cluster_size)
    }

    fn info(&self) -> FsInfo {
        let mut details = BTreeMap::new();
        details.insert("bytes_per_sector".into(), self.bytes_per_sector.to_string());
        details.insert(
            "sectors_per_cluster".into(),
            self.sectors_per_cluster.to_string(),
        );
        details.insert("cluster_size".into(), self.cluster_size.to_string());
        details.insert("mft_record_size".into(), self.record_size.to_string());
        details.insert("mft_lcn".into(), self.mft_lcn.to_string());
        details.insert("total_sectors".into(), self.total_sectors.to_string());
        details.insert("serial".into(), format!("{:016X}", self.serial));
        FsInfo {
            kind: FsKind::Ntfs,
            label: None,
            cluster_size: Some(self.cluster_size),
            details,
            warnings: self.warnings.clone(),
        }
    }
}

fn record_size_from(clusters: i8, cluster_size: u64) -> Result<u64> {
    let size = if clusters < 0 {
        let shift = (-(clusters as i32)) as u32;
        if shift == 0 || shift > 24 {
            return Err(Error::invalid("NTFS record-size shift is out of range"));
        }
        1u64 << shift
    } else if clusters > 0 {
        (clusters as u64)
            .checked_mul(cluster_size)
            .ok_or_else(|| Error::Corrupt("NTFS record size overflow".into()))?
    } else {
        return Err(Error::invalid("NTFS record size field is zero"));
    };
    Ok(size)
}

#[derive(Debug, Clone)]
struct NtfsName {
    name: String,
    parent: u64,
    parent_sequence: u16,
    namespace: u8,
    created: Option<String>,
    modified: Option<String>,
    accessed: Option<String>,
    real_size: u64,
    allocated_size: u64,
    flags: u32,
}

impl NtfsName {
    fn priority(&self) -> u8 {
        match self.namespace {
            3 => 4, // Win32 + DOS
            1 => 3, // Win32
            0 => 2, // POSIX
            2 => 1, // DOS-only alias
            _ => 0,
        }
    }
}

#[derive(Debug, Clone)]
struct Run {
    vcn: u64,
    clusters: u64,
    lcn: Option<u64>, // None = sparse
}

#[derive(Debug, Clone)]
struct NtfsData {
    resident: bool,
    resident_bytes: Vec<u8>,
    real_size: u64,
    allocated_size: u64,
    initialized_size: u64,
    runs: Vec<Run>,
    compressed: bool,
    encrypted: bool,
    sparse: bool,
    named: bool,
}

impl NtfsData {
    fn empty() -> Self {
        Self {
            resident: true,
            resident_bytes: Vec::new(),
            real_size: 0,
            allocated_size: 0,
            initialized_size: 0,
            runs: Vec::new(),
            compressed: false,
            encrypted: false,
            sparse: false,
            named: false,
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedRecord {
    number: u64,
    sequence: u16,
    in_use: bool,
    is_dir: bool,
    base_record: u64,
    fixup_ok: bool,
    names: Vec<NtfsName>,
    data: Option<NtfsData>,
    /// Named alternate data streams ($DATA attributes with a name), in
    /// attribute order: (stream name, data description).
    streams: Vec<(String, NtfsData)>,
    /// Raw resident $ATTRIBUTE_LIST value, used to find attributes that live
    /// in extension records of this base record.
    attribute_list: Option<Vec<u8>>,
    /// Raw resident $I30 index root attribute value, if present.
    index_root: Option<Vec<u8>>,
    /// Non-resident $I30 index allocation attribute data, if present.
    index_data: Option<NtfsData>,
    standard_created: Option<String>,
    standard_modified: Option<String>,
    standard_accessed: Option<String>,
    volume_name: Option<String>,
    warnings: Vec<String>,
}

impl ParsedRecord {
    fn bare(
        number: u64,
        sequence: u16,
        in_use: bool,
        is_dir: bool,
        base_record: u64,
        fixup_ok: bool,
        warnings: Vec<String>,
    ) -> Self {
        Self {
            number,
            sequence,
            in_use,
            is_dir,
            base_record,
            fixup_ok,
            names: Vec::new(),
            data: None,
            streams: Vec::new(),
            attribute_list: None,
            index_root: None,
            index_data: None,
            standard_created: None,
            standard_modified: None,
            standard_accessed: None,
            volume_name: None,
            warnings,
        }
    }
}

impl ParsedRecord {
    fn primary_name(&self) -> Option<&NtfsName> {
        self.names.iter().max_by_key(|n| n.priority())
    }

    fn best_times(&self) -> (Option<String>, Option<String>, Option<String>) {
        if self.standard_created.is_some()
            || self.standard_modified.is_some()
            || self.standard_accessed.is_some()
        {
            return (
                self.standard_created.clone(),
                self.standard_modified.clone(),
                self.standard_accessed.clone(),
            );
        }
        match self.primary_name() {
            Some(n) => (n.created.clone(), n.modified.clone(), n.accessed.clone()),
            None => (None, None, None),
        }
    }
}

fn apply_fixup(record: &mut [u8], sector_size: usize) -> bool {
    let Some(usa_off) = u16_le(record, 4).map(usize::from) else {
        return false;
    };
    let Some(usa_count) = u16_le(record, 6).map(usize::from) else {
        return false;
    };
    if usa_count < 2 || usa_off + usa_count * 2 > record.len() {
        return false;
    }
    let expected = record.len() / sector_size + 1;
    if usa_count != expected {
        return false;
    }
    let Some(usn) = u16_le(record, usa_off) else {
        return false;
    };
    for i in 1..usa_count {
        let pos = i * sector_size - 2;
        let Some(found) = u16_le(record, pos) else {
            return false;
        };
        if found != usn {
            return false;
        }
        let replacement = u16_le(record, usa_off + i * 2).unwrap_or(0);
        record[pos..pos + 2].copy_from_slice(&replacement.to_le_bytes());
    }
    true
}

fn parse_record(
    mut record: Vec<u8>,
    number: u64,
    boot: &NtfsBoot,
    volume: &VolumeRef,
) -> Option<ParsedRecord> {
    let sector_size = boot.bytes_per_sector as usize;
    if record.len() < 48 || record.get(0..4) != Some(b"FILE") {
        return None;
    }
    let fixup_ok = apply_fixup(&mut record, sector_size);
    let mut warnings = Vec::new();
    if !fixup_ok {
        warnings.push("update-sequence fixup did not validate".to_string());
        return Some(ParsedRecord::bare(
            number,
            u16_le(&record, 16).unwrap_or(0),
            u16_le(&record, 22).unwrap_or(0) & 1 != 0,
            u16_le(&record, 22).unwrap_or(0) & 2 != 0,
            u64_le(&record, 32).unwrap_or(0) & 0x0000_FFFF_FFFF_FFFF,
            false,
            warnings,
        ));
    }

    let flags = u16_le(&record, 22).unwrap_or(0);
    let base_record = u64_le(&record, 32).unwrap_or(0) & 0x0000_FFFF_FFFF_FFFF;
    let attrs_offset = u16_le(&record, 20).unwrap_or(0) as usize;
    let used_size = (u32_le(&record, 24).unwrap_or(0) as usize).min(record.len());
    if attrs_offset < 48 || attrs_offset >= used_size {
        warnings.push("attribute offset is outside the used record size".into());
        return Some(ParsedRecord::bare(
            number,
            u16_le(&record, 16).unwrap_or(0),
            flags & 1 != 0,
            flags & 2 != 0,
            base_record,
            true,
            warnings,
        ));
    }

    let mut names = Vec::new();
    let mut data: Option<NtfsData> = None;
    let mut streams: Vec<(String, NtfsData)> = Vec::new();
    let mut attribute_list: Option<Vec<u8>> = None;
    let mut index_root: Option<Vec<u8>> = None;
    let mut index_data: Option<NtfsData> = None;
    let mut volume_name = None;
    let mut standard_created = None;
    let mut standard_modified = None;
    let mut standard_accessed = None;

    let mut at = attrs_offset;
    let mut steps = 0usize;
    while at + 4 <= used_size && steps < 4096 {
        steps += 1;
        let attr_type = u32_le(&record, at).unwrap_or(ATTR_END);
        if attr_type == ATTR_END || attr_type == 0 {
            break;
        }
        let attr_len = u32_le(&record, at + 4).unwrap_or(0) as usize;
        if attr_len < 24
            || at
                .checked_add(attr_len)
                .map(|e| e > used_size)
                .unwrap_or(true)
        {
            warnings.push(format!(
                "attribute at record offset {at:#x} has an invalid length {attr_len}"
            ));
            break;
        }
        let attr = &record[at..at + attr_len];
        let non_resident = u8_at(attr, 8).unwrap_or(0) != 0;
        let name_len = u8_at(attr, 9).unwrap_or(0) as usize;
        let name_off = u16_le(attr, 10).unwrap_or(0) as usize;
        let attr_name = if name_len > 0 && name_off + name_len * 2 <= attr.len() {
            utf16le_to_string(&attr[name_off..name_off + name_len * 2])
        } else {
            String::new()
        };

        match attr_type {
            ATTR_STANDARD_INFORMATION if !non_resident => {
                if let Some(value) = resident_value(attr, &record) {
                    if value.len() >= 32 {
                        standard_created = filetime_to_iso(u64_le(value, 0).unwrap_or(0));
                        standard_modified = filetime_to_iso(u64_le(value, 8).unwrap_or(0));
                        standard_accessed = filetime_to_iso(u64_le(value, 24).unwrap_or(0));
                    }
                }
            }
            ATTR_FILE_NAME if !non_resident => {
                if let Some(value) = resident_value(attr, &record) {
                    if let Some(name) = parse_file_name(value) {
                        names.push(name);
                    } else {
                        warnings.push("$FILE_NAME attribute is malformed".into());
                    }
                }
            }
            ATTR_VOLUME_NAME if !non_resident => {
                if let Some(value) = resident_value(attr, &record) {
                    let name = utf16le_to_string(value);
                    if !name.is_empty() {
                        volume_name = Some(name);
                    }
                }
            }
            ATTR_ATTRIBUTE_LIST if !non_resident => {
                if let Some(value) = resident_value(attr, &record) {
                    if value.len() <= 64 * 1024 * 1024 {
                        attribute_list = Some(value.to_vec());
                    }
                }
            }
            ATTR_INDEX_ROOT if !non_resident => {
                if let Some(value) = resident_value(attr, &record) {
                    if index_root.is_none() && value.len() <= 64 * 1024 * 1024 {
                        index_root = Some(value.to_vec());
                    }
                }
            }
            ATTR_INDEX_ALLOCATION => {
                if non_resident {
                    if index_data.is_none() {
                        index_data = parse_nonresident_data(attr, boot, volume, number);
                    }
                }
            }
            ATTR_DATA => {
                let candidate = if non_resident {
                    parse_nonresident_data(attr, boot, volume, number)
                } else {
                    resident_value(attr, &record).map(|value| {
                        let mut d = NtfsData::empty();
                        d.resident_bytes = value.to_vec();
                        d.real_size = value.len() as u64;
                        d.allocated_size = value.len() as u64;
                        d.initialized_size = value.len() as u64;
                        d.named = !attr_name.is_empty();
                        d
                    })
                };
                match candidate {
                    Some(mut d) => {
                        if !attr_name.is_empty() {
                            d.named = true;
                            // Named alternate data stream: keep it as its own
                            // recoverable stream (file:stream).
                            streams.push((attr_name.clone(), d));
                        } else if data.is_none() {
                            data = Some(d);
                        }
                    }
                    None => warnings.push("$DATA attribute could not be parsed".into()),
                }
            }
            _ => {}
        }
        let aligned = (attr_len + 7) & !7;
        if aligned == 0 {
            break;
        }
        at = match at.checked_add(aligned) {
            Some(v) => v,
            None => break,
        };
    }

    Some(ParsedRecord {
        number,
        sequence: u16_le(&record, 16).unwrap_or(0),
        in_use: flags & 1 != 0,
        is_dir: flags & 2 != 0,
        base_record,
        fixup_ok: true,
        names,
        data,
        streams,
        attribute_list,
        index_root,
        index_data,
        standard_created,
        standard_modified,
        standard_accessed,
        volume_name,
        warnings,
    })
}

/// Parse a resident $ATTRIBUTE_LIST value into entries of
/// (attribute type, base record number, stream name). The layout per entry is:
/// type u32 @0, length u16 @4, name_len u8 @6, name_off u8 @7, vcn u64 @8,
/// base file reference u64 @16, then the UTF-16LE name at name_off.
fn parse_attribute_list(value: &[u8]) -> Vec<(u32, u64, String)> {
    let mut out = Vec::new();
    let mut at = 0usize;
    let mut steps = 0usize;
    while at + 26 <= value.len() && steps < 4096 {
        steps += 1;
        let Some(entry_len) = u16_le(value, at + 4).map(|v| v as usize) else {
            break;
        };
        if entry_len < 26 || at + entry_len > value.len() {
            break;
        }
        let atype = u32_le(value, at).unwrap_or(0);
        let name_len = u8_at(value, at + 6).unwrap_or(0) as usize;
        let name_off = u8_at(value, at + 7).unwrap_or(0) as usize;
        let base = u64_le(value, at + 16).unwrap_or(0) & 0x0000_FFFF_FFFF_FFFF;
        let name = if name_len > 0 && name_off + name_len * 2 <= entry_len {
            utf16le_to_string(&value[at + name_off..at + name_off + name_len * 2])
        } else {
            String::new()
        };
        out.push((atype, base, name));
        at += entry_len;
    }
    out
}

/// Resident attribute values are stored inside the attribute record; their
/// value offset is relative to the start of the attribute, not the MFT record.
fn resident_value<'a>(attr: &'a [u8], _record: &'a [u8]) -> Option<&'a [u8]> {
    if u8_at(attr, 8).unwrap_or(1) != 0 {
        return None;
    }
    let value_len = u32_le(attr, 16)? as usize;
    let value_off = u16_le(attr, 20)? as usize;
    let end = value_off.checked_add(value_len)?;
    if value_off < 24 || end > attr.len() || value_len > 1024 * 1024 {
        return None;
    }
    attr.get(value_off..end)
}

fn parse_file_name(value: &[u8]) -> Option<NtfsName> {
    if value.len() < 66 {
        return None;
    }
    let parent_ref = u64_le(value, 0)?;
    let parent = parent_ref & 0x0000_FFFF_FFFF_FFFF;
    let parent_sequence = (parent_ref >> 48) as u16;
    let name_len = u8_at(value, 64)? as usize;
    if name_len == 0 || name_len > MAX_NAME_UNITS {
        return None;
    }
    let end = 66usize.checked_add(name_len * 2)?;
    if end > value.len() {
        return None;
    }
    let name = utf16le_to_string(&value[66..end]);
    if name.is_empty() {
        return None;
    }
    Some(NtfsName {
        name,
        parent,
        parent_sequence,
        namespace: u8_at(value, 65).unwrap_or(0),
        created: filetime_to_iso(u64_le(value, 8).unwrap_or(0)),
        modified: filetime_to_iso(u64_le(value, 16).unwrap_or(0)),
        accessed: filetime_to_iso(u64_le(value, 32).unwrap_or(0)),
        real_size: u64_le(value, 48).unwrap_or(0),
        allocated_size: u64_le(value, 40).unwrap_or(0),
        flags: u32_le(value, 56).unwrap_or(0),
    })
}

/// An index entry parsed from an NTFS `$I30` index block (root or allocation).
///
/// Index entries live in directory index buffers. Each entry references an MFT
/// record and carries a `$FILE_NAME` attribute. When a file is deleted from a
/// directory, its index entry may remain in slack space between valid entries
/// or after the last entry in the block.
#[derive(Debug, Clone)]
struct I30IndexEntry {
    /// MFT record number referenced by this entry.
    mft_ref: u64,
    /// Sequence number of the referenced MFT record.
    mft_seq: u16,
    /// Offset of the next entry within the index block.
    entry_size: u16,
    /// Index entry flags: bit 0 = has subnode, bit 1 = deleted/last.
    flags: u16,
    /// Parent directory MFT reference (from the embedded $FILE_NAME).
    parent: u64,
    /// Parent sequence number.
    parent_sequence: u16,
    /// Recovered file name.
    name: String,
    /// FILE_NAME namespace (1 = DOS 8.3, 2 = Win32).
    namespace: u8,
    /// Timestamps from the embedded $FILE_NAME.
    created: Option<String>,
    modified: Option<String>,
    accessed: Option<String>,
    /// File sizes from the embedded $FILE_NAME.
    real_size: u64,
    allocated_size: u64,
    /// Whether the entry appears deleted (flag bit 1 set).
    is_deleted: bool,
    /// Absolute source offset of the index block containing this entry.
    block_offset: u64,
    /// Offset of this entry's start within the index block.
    entry_offset: u64,
}

/// Parse `$I30` index entries from a single index block buffer.
///
/// Returns valid entries plus "slack" entries that appear to be deleted
/// remnants found between valid entries or in the unused tail of the block.
///
/// `block_offset` is the absolute source offset of this block's start.
/// `block_end` is the offset of the first byte past the last valid entry
/// (i.e. the start of slack space).
fn parse_i30_block(
    buf: &[u8],
    block_offset: u64,
    block_end: u64,
    entries: &mut Vec<I30IndexEntry>,
    slack_entries: &mut Vec<I30IndexEntry>,
) {
    if buf.len() < 16 {
        return;
    }
    // Index block header (for allocation blocks). Root buffers start with
    // entries directly; we detect this by checking for the "INDX" magic.
    let mut at = 0usize;
    if buf.get(0..4) == Some(b"INDX") {
        at = u16_le(&buf, 4).unwrap_or(0) as usize;
        if at < 16 {
            at = 16;
        }
        if at > buf.len() {
            return;
        }
    }

    while at + 18 <= buf.len() {
        let mft_ref = u64_le(&buf, at).unwrap_or(0);
        if mft_ref == 0 {
            // Zero entry: could be slack or a gap. Try to interpret as a
            // deleted entry anyway if there's a plausible $FILE_NAME after
            // the fixed header.
            if let Some(entry) = try_parse_i30_slack_entry(&buf[at..], block_offset, at as u64) {
                slack_entries.push(entry);
            }
            break;
        }
        let entry_size = u16_le(&buf, at + 8).unwrap_or(0) as usize;
        let flags = u16_le(&buf, at + 10).unwrap_or(0);
        if entry_size == 0 || entry_size > buf.len() - at {
            // Corrupt entry size: try slack parsing from here.
            if let Some(entry) = try_parse_i30_slack_entry(&buf[at..], block_offset, at as u64) {
                slack_entries.push(entry);
            }
            at = buf.len(); // Prevent slack scanning from re-processing this region
            break;
        }
        let is_deleted = (flags & 0x0002) != 0;

        // Try to parse the embedded $FILE_NAME attribute (starts at +18).
        let fname_start = at + 18;
        let fname_buf = &buf[fname_start..at + entry_size];
        let name_opt = parse_file_name_from_slice(fname_buf);

        if let Some(name) = name_opt {
            entries.push(I30IndexEntry {
                mft_ref: mft_ref & 0x0000_FFFF_FFFF_FFFF,
                mft_seq: (mft_ref >> 48) as u16,
                entry_size: entry_size as u16,
                flags,
                parent: name.parent,
                parent_sequence: name.parent_sequence,
                name: name.name,
                namespace: name.namespace,
                created: name.created,
                modified: name.modified,
                accessed: name.accessed,
                real_size: name.real_size,
                allocated_size: name.allocated_size,
                is_deleted,
                block_offset,
                entry_offset: at as u64,
            });
        } else if is_deleted {
            // Deleted entry with unparseable name: still record it as slack.
            slack_entries.push(I30IndexEntry {
                mft_ref: mft_ref & 0x0000_FFFF_FFFF_FFFF,
                mft_seq: (mft_ref >> 48) as u16,
                entry_size: entry_size as u16,
                flags,
                parent: 0,
                parent_sequence: 0,
                name: String::new(),
                namespace: 0,
                created: None,
                modified: None,
                accessed: None,
                real_size: 0,
                allocated_size: 0,
                is_deleted: true,
                block_offset,
                entry_offset: at as u64,
            });
        }

        at += entry_size;
    }

    // Anything from `at` to `block_end` is slack: try to recover $FILE_NAME
    // attributes from it (deleted entries whose header was wiped but data
    // remains).
    if at < block_end as usize && at < buf.len() {
        let slack_buf = &buf[at..block_end.min(buf.len() as u64) as usize];
        let mut scan_at = 0usize;
        while scan_at + 18 <= slack_buf.len() {
            if let Some(entry) = try_parse_i30_slack_entry(
                &slack_buf[scan_at..],
                block_offset,
                (at + scan_at) as u64,
            ) {
                let step = entry.entry_size.max(1) as usize;
                slack_entries.push(entry);
                scan_at += step;
            } else {
                scan_at += 1;
            }
        }
    }
}

/// Try to parse a deleted `$I30` entry from a buffer that may start mid-entry.
/// Returns `None` if no plausible `$FILE_NAME` can be found.
fn try_parse_i30_slack_entry(
    buf: &[u8],
    block_offset: u64,
    entry_offset: u64,
) -> Option<I30IndexEntry> {
    if buf.len() < 18 {
        return None;
    }
    let mft_ref = u64_le(&buf, 0).unwrap_or(0);
    if mft_ref == 0 {
        return None;
    }
    let entry_size = u16_le(&buf, 8).unwrap_or(0) as usize;
    let flags = u16_le(&buf, 10).unwrap_or(0);
    let is_deleted = (flags & 0x0002) != 0;

    let fname_buf = &buf[18..buf.len().min(18 + 120)];
    let name_opt = parse_file_name_from_slice(fname_buf);

    match name_opt {
        Some(name) => Some(I30IndexEntry {
            mft_ref: mft_ref & 0x0000_FFFF_FFFF_FFFF,
            mft_seq: (mft_ref >> 48) as u16,
            entry_size: entry_size as u16,
            flags,
            parent: name.parent,
            parent_sequence: name.parent_sequence,
            name: name.name,
            namespace: name.namespace,
            created: name.created,
            modified: name.modified,
            accessed: name.accessed,
            real_size: name.real_size,
            allocated_size: name.allocated_size,
            is_deleted,
            block_offset,
            entry_offset,
        }),
        None => {
            // Even without a parseable name, record deleted entries with a
            // valid MFT reference.
            if is_deleted {
                Some(I30IndexEntry {
                    mft_ref: mft_ref & 0x0000_FFFF_FFFF_FFFF,
                    mft_seq: (mft_ref >> 48) as u16,
                    entry_size: entry_size as u16,
                    flags,
                    parent: 0,
                    parent_sequence: 0,
                    name: String::new(),
                    namespace: 0,
                    created: None,
                    modified: None,
                    accessed: None,
                    real_size: 0,
                    allocated_size: 0,
                    is_deleted: true,
                    block_offset,
                    entry_offset,
                })
            } else {
                None
            }
        }
    }
}

/// Parse a `$FILE_NAME` attribute from a slice that starts at the attribute
/// beginning (not at offset 18 within an index entry).
fn parse_file_name_from_slice(value: &[u8]) -> Option<NtfsName> {
    if value.len() < 66 {
        return None;
    }
    let parent_ref = u64_le(value, 0)?;
    let parent = parent_ref & 0x0000_FFFF_FFFF_FFFF;
    let parent_sequence = (parent_ref >> 48) as u16;
    let name_len = u8_at(value, 64)? as usize;
    if name_len == 0 || name_len > MAX_NAME_UNITS {
        return None;
    }
    let end = 66usize.checked_add(name_len * 2)?;
    if end > value.len() {
        return None;
    }
    let name = utf16le_to_string(&value[66..end]);
    if name.is_empty() {
        return None;
    }
    Some(NtfsName {
        name,
        parent,
        parent_sequence,
        namespace: u8_at(value, 65).unwrap_or(0),
        created: filetime_to_iso(u64_le(value, 8).unwrap_or(0)),
        modified: filetime_to_iso(u64_le(value, 16).unwrap_or(0)),
        accessed: filetime_to_iso(u64_le(value, 32).unwrap_or(0)),
        real_size: u64_le(value, 48).unwrap_or(0),
        allocated_size: u64_le(value, 40).unwrap_or(0),
        flags: u32_le(value, 56).unwrap_or(0),
    })
}

/// Read all bytes of a (possibly non-resident) attribute's data.
fn read_data(
    data: &NtfsData,
    src: &dyn ReadOnlySource,
    boot: &NtfsBoot,
    volume: &VolumeRef,
) -> Result<Option<Vec<u8>>> {
    if data.resident {
        return Ok(Some(data.resident_bytes.clone()));
    }
    let (segments, _complete, _note) = segments_from_data(data, boot, volume);
    if segments.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(data.real_size as usize);
    let mut filled = 0u64;
    for segment in &segments {
        if filled >= data.real_size {
            break;
        }
        let remaining = data.real_size - filled;
        match segment {
            Segment::Data { offset, length } => {
                let take = (*length).min(remaining) as usize;
                let mut buf = vec![0u8; take];
                src.read_exact_at(*offset, &mut buf)?;
                out.extend_from_slice(&buf);
                filled += take as u64;
            }
            Segment::Zero { length } => {
                let take = (*length).min(remaining) as usize;
                out.extend(std::iter::repeat_n(0u8, take));
                filled += take as u64;
            }
        }
    }
    out.resize(data.real_size as usize, 0);
    Ok(Some(out))
}

/// Scan a directory's `$I30` index root and index allocation for deleted
/// entries lingering in slack space. Emits one candidate per recovered
/// `$FILE_NAME` found.
///
/// `parsed` must be a directory MFT record with `$I30` attributes already
/// captured (via `parse_record`).
fn scan_i30_slack(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    boot: &NtfsBoot,
    parsed: &ParsedRecord,
    mft_index: u64,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
    summary: &mut FsSummary,
) -> Result<()> {
    let mut entries = Vec::new();
    let mut slack_entries = Vec::new();

    // 1. Parse resident $I30 index root (if present).
    if let Some(root) = &parsed.index_root {
        let buf = root.as_slice();
        let block_offset = volume.offset;
        parse_i30_block(
            buf,
            block_offset,
            u64::MAX,
            &mut entries,
            &mut slack_entries,
        );
    }

    // 2. Parse non-resident $I30 index allocation blocks (if present).
    if let Some(data) = &parsed.index_data {
        if let Ok(Some(bytes)) = read_data(data, src, boot, volume) {
            let block_size = boot.index_record_size.max(boot.cluster_size);
            let mut at = 0u64;
            while at + block_size <= bytes.len() as u64 {
                let block = &bytes[at as usize..(at + block_size) as usize];
                let block_offset = volume.offset.checked_add(at).unwrap_or(volume.offset);
                parse_i30_block(
                    block,
                    block_offset,
                    u64::MAX,
                    &mut entries,
                    &mut slack_entries,
                );
                at += block_size;
            }
        }
    }

    // Emit candidates for deleted slack entries with parseable names.
    for entry in slack_entries.iter().chain(entries.iter()) {
        if !entry.is_deleted || entry.name.is_empty() {
            continue;
        }
        if summary.emitted as usize >= options.max_candidates {
            break;
        }

        let mut reasons = vec![
            "directory index slack entry ($I30 deleted record)".to_string(),
            format!(
                "referenced MFT record {} (sequence {})",
                entry.mft_ref, entry.mft_seq
            ),
        ];
        if entry.namespace == 1 || entry.namespace == 3 {
            reasons.push("$FILE_NAME is a Win32 name".into());
        }

        let label = ConfidenceLabel::Partial;
        let score = 45u8;

        let mut candidate = Candidate::new(
            entry.name.clone(),
            entry.real_size,
            format_from_name(&entry.name),
            DataLocation::None,
            RecoveryMethod::MetadataOnly,
            Confidence::new(label, score, reasons),
            "ntfs",
        );
        candidate.state = EntryState::Deleted;
        candidate.path = String::new(); // path unknown from slack alone
        candidate.volume_offset = volume.offset;
        candidate.record_id = Some(format!(
            "mft:{}:i30-slack:{}",
            mft_index, entry.entry_offset
        ));
        candidate
            .validation
            .push("directory index slack entry parsed".into());

        sink.emit(candidate)?;
        summary.emitted += 1;
    }

    Ok(())
}

fn parse_nonresident_data(
    attr: &[u8],
    boot: &NtfsBoot,
    volume: &VolumeRef,
    _record_number: u64,
) -> Option<NtfsData> {
    if attr.len() < 64 {
        return None;
    }
    let flags = u16_le(attr, 12).unwrap_or(0);
    let lowest_vcn = u64_le(attr, 16).unwrap_or(0);
    let mapping_off = u16_le(attr, 32).unwrap_or(0) as usize;
    let allocated_size = u64_le(attr, 40).unwrap_or(0);
    let real_size = u64_le(attr, 48).unwrap_or(0);
    let initialized_size = u64_le(attr, 56).unwrap_or(0);
    if mapping_off < 64 || mapping_off >= attr.len() {
        return None;
    }
    let mut runs = Vec::new();
    let mut at = mapping_off;
    let mut vcn = lowest_vcn;
    let mut lcn: i64 = 0;
    while at < attr.len() && runs.len() < MAX_RUNS {
        let header = attr[at];
        if header == 0 {
            break;
        }
        let len_bytes = (header & 0x0F) as usize;
        let off_bytes = (header >> 4) as usize;
        at += 1;
        if len_bytes == 0
            || len_bytes > 8
            || off_bytes > 8
            || at + len_bytes + off_bytes > attr.len()
        {
            return None;
        }
        let cluster_count = read_unsigned(&attr[at..at + len_bytes]);
        at += len_bytes;
        if cluster_count == 0 {
            return None;
        }
        let sparse = off_bytes == 0;
        let lcn_value = if sparse {
            None
        } else {
            let delta = read_signed(&attr[at..at + off_bytes]);
            at += off_bytes;
            let next = lcn.checked_add(delta)?;
            if next < 0 {
                return None;
            }
            lcn = next;
            Some(lcn as u64)
        };
        if let Some(start) = lcn_value {
            let end = start.checked_add(cluster_count)?;
            if end > boot.cluster_count {
                return None;
            }
            boot.cluster_offset(start)
                .map(|v| v.saturating_add(volume.offset))?;
        }
        runs.push(Run {
            vcn,
            clusters: cluster_count,
            lcn: lcn_value,
        });
        vcn = vcn.checked_add(cluster_count)?;
        if at >= attr.len() {
            break;
        }
    }
    // A continuation record carries lowest_vcn > 0. It is attached by
    // $ATTRIBUTE_LIST, which this build does not follow.
    if lowest_vcn > 0 {
        return None;
    }
    Some(NtfsData {
        resident: false,
        resident_bytes: Vec::new(),
        real_size,
        allocated_size,
        initialized_size,
        runs,
        compressed: flags & 0x0001 != 0,
        encrypted: flags & 0x4000 != 0,
        sparse: flags & 0x8000 != 0,
        named: false,
    })
}

fn read_unsigned(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for (i, b) in bytes.iter().enumerate().take(8) {
        value |= (*b as u64) << (i * 8);
    }
    value
}

fn read_signed(bytes: &[u8]) -> i64 {
    let mut raw = 0u64;
    for (i, b) in bytes.iter().enumerate().take(8) {
        raw |= (*b as u64) << (i * 8);
    }
    let shift = 64 - 8 * bytes.len().min(8) as u32;
    ((raw << shift) as i64) >> shift
}

struct MftReader<'a> {
    src: &'a dyn ReadOnlySource,
    segments: Vec<Segment>,
    size: u64,
    record_size: u64,
    resident: Option<Vec<u8>>,
}

impl<'a> MftReader<'a> {
    fn open(src: &'a dyn ReadOnlySource, volume: &VolumeRef, boot: &NtfsBoot) -> Result<Self> {
        let abs = volume
            .offset
            .checked_add(
                boot.cluster_offset(boot.mft_lcn)
                    .ok_or_else(|| Error::Corrupt("NTFS MFT offset overflow".into()))?,
            )
            .ok_or_else(|| Error::Corrupt("NTFS MFT absolute offset overflow".into()))?;
        let record_size = boot.record_size as usize;
        if record_size > crate::source::MAX_BUFFERED_READ as usize {
            return Err(Error::unsupported("NTFS MFT record is too large"));
        }
        let mut record0 = vec![0u8; record_size];
        src.read_exact_at(abs, &mut record0)?;
        let parsed = parse_record(record0, 0, boot, volume)
            .ok_or_else(|| Error::Corrupt("NTFS MFT record 0 is not a FILE record".into()))?;
        if !parsed.fixup_ok {
            return Err(Error::Corrupt(
                "NTFS MFT record 0 failed the fixup check".into(),
            ));
        }
        let data = parsed
            .data
            .ok_or_else(|| Error::Corrupt("NTFS MFT record 0 has no $DATA attribute".into()))?;
        if data.encrypted || data.compressed {
            return Err(Error::unsupported(
                "NTFS MFT is compressed or encrypted; this build cannot read it",
            ));
        }
        let mut segments = Vec::new();
        let mut size = data.real_size;
        let mut resident = None;
        if data.resident {
            size = data.resident_bytes.len() as u64;
            resident = Some(data.resident_bytes.clone());
        } else {
            let mut logical = 0u64;
            let mut runs = data.runs.clone();
            runs.sort_by_key(|r| r.vcn);
            for run in &runs {
                let run_vcn_bytes = run
                    .vcn
                    .checked_mul(boot.cluster_size)
                    .ok_or_else(|| Error::Corrupt("NTFS MFT VCN overflow".into()))?;
                if run_vcn_bytes > logical {
                    let gap = run_vcn_bytes - logical;
                    segments.push(Segment::zero(gap));
                    logical = run_vcn_bytes;
                }
                let len = run
                    .clusters
                    .checked_mul(boot.cluster_size)
                    .ok_or_else(|| Error::Corrupt("NTFS MFT run length overflow".into()))?;
                match run.lcn {
                    Some(lcn) => {
                        let rel = boot
                            .cluster_offset(lcn)
                            .ok_or_else(|| Error::Corrupt("NTFS MFT run LCN overflow".into()))?;
                        let absolute = volume
                            .offset
                            .checked_add(rel)
                            .ok_or_else(|| Error::Corrupt("NTFS MFT run offset overflow".into()))?;
                        segments.push(Segment::data(absolute, len));
                    }
                    None => segments.push(Segment::zero(len)),
                }
                logical = logical.saturating_add(len);
            }
            if size == 0 {
                size = logical;
            }
        }
        if size == 0 {
            return Err(Error::invalid("NTFS MFT is empty"));
        }
        Ok(Self {
            src,
            segments,
            size,
            record_size: boot.record_size,
            resident,
        })
    }

    fn record_count(&self) -> u64 {
        self.size / self.record_size
    }

    fn read_record(&self, index: u64) -> Result<Vec<u8>> {
        let offset = index
            .checked_mul(self.record_size)
            .ok_or_else(|| Error::Corrupt("NTFS MFT record offset overflow".into()))?;
        if offset
            .checked_add(self.record_size)
            .map(|e| e > self.size)
            .unwrap_or(true)
        {
            return Err(Error::Corrupt(
                "NTFS MFT record index is out of range".into(),
            ));
        }
        if let Some(bytes) = &self.resident {
            let start = offset as usize;
            let end = start + self.record_size as usize;
            return Ok(bytes[start..end].to_vec());
        }
        read_segments(self.src, &self.segments, offset, self.record_size)
    }
}

fn read_segments(
    src: &dyn ReadOnlySource,
    segments: &[Segment],
    offset: u64,
    len: u64,
) -> Result<Vec<u8>> {
    if len > crate::source::MAX_BUFFERED_READ {
        return Err(Error::unsupported("requested stream read is too large"));
    }
    let mut out = vec![0u8; len as usize];
    let mut wanted = offset;
    let mut logical = 0u64;
    let mut filled = 0usize;
    for segment in segments {
        let seg_len = segment.length();
        let seg_end = logical
            .checked_add(seg_len)
            .ok_or_else(|| Error::Corrupt("stream segment overflow".into()))?;
        if wanted >= seg_end {
            logical = seg_end;
            continue;
        }
        let within = wanted.saturating_sub(logical);
        let take = (seg_len - within).min(len - filled as u64) as usize;
        if take == 0 {
            break;
        }
        match segment {
            Segment::Data { offset, length: _ } => {
                let abs = offset
                    .checked_add(within)
                    .ok_or_else(|| Error::Corrupt("stream data offset overflow".into()))?;
                src.read_exact_at(abs, &mut out[filled..filled + take])?;
            }
            Segment::Zero { .. } => {}
        }
        filled += take;
        wanted = wanted.saturating_add(take as u64);
        logical = seg_end;
        if filled == out.len() {
            break;
        }
    }
    if filled != out.len() {
        return Err(Error::Corrupt(format!(
            "stream ends before requested range ({filled} of {} bytes read)",
            out.len()
        )));
    }
    Ok(out)
}

fn segments_from_data(
    data: &NtfsData,
    boot: &NtfsBoot,
    volume: &VolumeRef,
) -> (Vec<Segment>, bool, Option<String>) {
    if data.resident {
        // Resident data is not addressed by physical extent.
        return (Vec::new(), true, None);
    }
    let mut segments = Vec::new();
    let mut logical = 0u64;
    let mut gaps = false;
    let mut runs = data.runs.clone();
    runs.sort_by_key(|r| r.vcn);
    for run in &runs {
        let run_off = match run.vcn.checked_mul(boot.cluster_size) {
            Some(v) => v,
            None => return (segments, false, Some("run VCN overflow".into())),
        };
        if run_off < logical {
            return (
                Vec::new(),
                false,
                Some(format!(
                    "data run at VCN {:#x} overlaps an earlier run ending at logical byte {logical:#x}",
                    run.vcn
                )),
            );
        }
        if run_off > logical {
            gaps = true;
            segments.push(Segment::zero(run_off - logical));
            logical = run_off;
        }
        let len = match run.clusters.checked_mul(boot.cluster_size) {
            Some(v) => v,
            None => return (segments, false, Some("run length overflow".into())),
        };
        match run.lcn {
            Some(lcn) => match boot
                .cluster_offset(lcn)
                .and_then(|rel| volume.offset.checked_add(rel))
            {
                Some(abs) => segments.push(Segment::data(abs, len)),
                None => return (segments, false, Some("run LCN is out of range".into())),
            },
            None => segments.push(Segment::zero(len)),
        }
        logical = logical.saturating_add(len);
    }
    let mapped = logical;
    let complete = !gaps && mapped >= data.real_size;

    // NTFS allocated length can exceed both initialized and real size. Bytes
    // beyond initialized_size are logically zero; copying the physical cluster
    // tail would expose stale data from a previous allocation.
    let uninitialized_tail = data.initialized_size < data.real_size;
    if uninitialized_tail {
        let initialized = data.initialized_size;
        let mut cursor = 0u64;
        let mut bounded = Vec::with_capacity(segments.len());
        for segment in segments {
            let length = segment.length();
            let start = cursor;
            let end = start.saturating_add(length);
            if start >= initialized {
                bounded.push(Segment::zero(length));
            } else if end <= initialized {
                bounded.push(segment);
            } else {
                let initialized_len = initialized - start;
                match segment {
                    Segment::Data { offset, .. } => {
                        bounded.push(Segment::data(offset, initialized_len));
                    }
                    Segment::Zero { .. } => bounded.push(Segment::zero(initialized_len)),
                }
                bounded.push(Segment::zero(end - initialized));
            }
            cursor = end;
        }
        segments = bounded;
    }

    let note = if gaps {
        Some("data runs contain a logical gap; missing bytes were emitted as zeroes".into())
    } else if mapped < data.real_size {
        Some("data runs cover less than the recorded file size".into())
    } else {
        None
    };
    (segments, complete, note)
}

fn compression_units(
    data: &NtfsData,
    boot: &NtfsBoot,
    volume: &VolumeRef,
) -> Option<Vec<NtfsCompressedUnit>> {
    const MAX_UNITS: u64 = 1_000_000;
    if data.real_size == 0 {
        return Some(Vec::new());
    }
    let unit_clusters = crate::lznt1::NTFS_UNIT_CLUSTERS;
    let unit_size = unit_clusters.checked_mul(boot.cluster_size)?;
    if unit_size == 0 || data.real_size.div_ceil(unit_size) > MAX_UNITS {
        return None;
    }
    let count = data.real_size.div_ceil(unit_size);
    let mut runs = data.runs.clone();
    runs.sort_by_key(|run| run.vcn);
    let mut units = Vec::with_capacity(count as usize);
    for index in 0..count {
        let unit_start = index.checked_mul(unit_clusters)?;
        let unit_end = unit_start.checked_add(unit_clusters)?;
        let logical = data
            .real_size
            .saturating_sub(index.checked_mul(unit_size)?)
            .min(unit_size);
        let mut segments = Vec::new();
        let mut stored = 0u64;
        for run in &runs {
            let run_start = run.vcn;
            let run_end = run.vcn.checked_add(run.clusters)?;
            let start = run_start.max(unit_start);
            let end = run_end.min(unit_end);
            if start >= end {
                continue;
            }
            let Some(base_lcn) = run.lcn else {
                continue; // sparse tail of a compressed unit
            };
            let lcn = base_lcn.checked_add(start - run_start)?;
            let absolute = boot.cluster_offset(lcn)?.checked_add(volume.offset)?;
            let length = (end - start).checked_mul(boot.cluster_size)?;
            segments.push(Segment::data(absolute, length));
            stored = stored.checked_add(length)?;
        }
        units.push(NtfsCompressedUnit {
            segments,
            stored,
            logical,
        });
    }
    Some(units)
}

fn data_location(
    data: &NtfsData,
    boot: &NtfsBoot,
    volume: &VolumeRef,
) -> (DataLocation, bool, Option<String>) {
    if data.encrypted {
        return (
            DataLocation::None,
            false,
            Some("EFS-encrypted $DATA is not decrypted by this build".into()),
        );
    }
    if data.compressed {
        return match compression_units(data, boot, volume) {
            Some(units) if !units.is_empty() => (DataLocation::ntfs_compressed(units), true, None),
            _ => (
                DataLocation::None,
                false,
                Some("NTFS-compressed $DATA has no usable compression units".into()),
            ),
        };
    }
    if data.resident {
        return (
            DataLocation::resident(data.resident_bytes.clone()),
            true,
            None,
        );
    }
    let (segments, complete, note) = segments_from_data(data, boot, volume);
    if segments.is_empty() {
        (
            DataLocation::None,
            false,
            Some(note.unwrap_or_else(|| "no data runs are present".into())),
        )
    } else {
        (DataLocation::segments(segments), complete, note)
    }
}

/// Read the volume's `$Bitmap` attribute from MFT record 6 and return its raw
/// allocation bits. Bit `lcn` of the bitmap is 1 when cluster `lcn` is currently
/// allocated and 0 when it is free. Returns `Ok(None)` when the bitmap cannot be
/// located or parsed, so callers can report "reuse status unknown" instead of
/// guessing.
///
/// The bitmap can be large (volume size / cluster size / 8 bytes). Reads are
/// bounded so a corrupt or enormous `$DATA` attribute cannot exhaust memory.
fn read_volume_bitmap(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    boot: &NtfsBoot,
) -> Result<Option<Vec<u8>>> {
    let mft_offset = volume
        .offset
        .checked_add(
            boot.cluster_offset(boot.mft_lcn)
                .ok_or_else(|| Error::Corrupt("NTFS MFT offset overflow".into()))?,
        )
        .ok_or_else(|| Error::Corrupt("NTFS MFT absolute offset overflow".into()))?;
    let record6_off = mft_offset
        .checked_add(
            6u64.checked_mul(boot.record_size)
                .ok_or_else(|| Error::Corrupt("NTFS record 6 offset overflow".into()))?,
        )
        .ok_or_else(|| Error::Corrupt("NTFS record 6 absolute offset overflow".into()))?;
    let record_size = boot.record_size as usize;
    let mut record = vec![0u8; record_size];
    if src.read_exact_at(record6_off, &mut record).is_err() {
        return Ok(None);
    }
    let Some(parsed) = parse_record(record, 6, boot, volume) else {
        return Ok(None);
    };
    let Some(data) = parsed.data else {
        return Ok(None);
    };
    if data.encrypted || data.compressed {
        return Ok(None);
    }
    const MAX_BITMAP_BYTES: u64 = 256 * 1024 * 1024;
    if data.real_size > MAX_BITMAP_BYTES {
        return Ok(None);
    }
    let bytes = if data.resident {
        data.resident_bytes
    } else {
        let (segments, _complete, _note) = segments_from_data(&data, boot, volume);
        if segments.is_empty() {
            return Ok(None);
        }
        let mut out = Vec::with_capacity(data.real_size.min(MAX_BITMAP_BYTES) as usize);
        let mut filled = 0u64;
        for segment in &segments {
            if filled >= data.real_size {
                break;
            }
            let remaining = data.real_size - filled;
            match segment {
                Segment::Data { offset, length } => {
                    let take = (*length).min(remaining) as usize;
                    let mut buf = vec![0u8; take];
                    src.read_exact_at(*offset, &mut buf)?;
                    out.extend_from_slice(&buf);
                    filled += take as u64;
                }
                Segment::Zero { length } => {
                    let take = (*length).min(remaining) as usize;
                    out.extend(std::iter::repeat_n(0u8, take));
                    filled += take as u64;
                }
            }
        }
        out.resize(data.real_size as usize, 0);
        out
    };
    Ok(Some(bytes))
}

/// Assess whether a deleted file's data clusters have been reallocated.
///
/// NTFS marks a deleted file's clusters free in `$Bitmap` immediately after
/// deletion. If any of those clusters are currently allocated, another object
/// has probably taken them over, so the bytes at those LCNs are no longer the
/// original file's content. Reports the finding through `reasons` and adjusts
/// `label`/`score`. A bitmap that cannot be read is reported as unknown and does
/// not by itself change the classification.
fn assess_cluster_reuse(
    bitmap: &Option<Vec<u8>>,
    data: &NtfsData,
    reasons: &mut Vec<String>,
    label: &mut ConfidenceLabel,
    score: &mut u8,
    evidence: &mut Vec<EvidenceTag>,
) {
    let Some(bitmap) = bitmap else {
        reasons.push(
            "could not read the volume allocation bitmap; cluster-reuse status unknown".into(),
        );
        return;
    };
    evidence.push(EvidenceTag::FilesystemMetadata);
    const LIMIT: u64 = 4096;
    let mut reused = 0u64;
    let mut inspected = 0u64;
    for run in &data.runs {
        let Some(lcn) = run.lcn else {
            continue;
        };
        let end = lcn.saturating_add(run.clusters);
        let mut cluster = lcn;
        while cluster < end && inspected < LIMIT {
            let byte = cluster / 8;
            let bit = cluster % 8;
            let allocated = bitmap
                .get(byte as usize)
                .map(|b| b & (1u8 << bit) != 0)
                .unwrap_or(false);
            if allocated {
                reused += 1;
            }
            inspected += 1;
            cluster += 1;
        }
        if inspected >= LIMIT {
            break;
        }
    }
    if reused > 0 {
        reasons.push(format!(
            "allocation bitmap marks {reused} of {inspected} inspected data clusters as currently allocated; the clusters were likely reallocated to another object, so recovered bytes may not be the original content",
        ));
        evidence.push(EvidenceTag::AllocationBitmapReused);
        *label = ConfidenceLabel::Partial;
        *score = (*score).min(45);
    } else if inspected > 0 {
        reasons.push(
            "allocation bitmap shows all inspected data clusters are free; original content is likely intact but unprotected".into(),
        );
        evidence.push(EvidenceTag::AllocationBitmapFree);
    }
}

fn resolve_parent_path(
    record: u64,
    summaries: &HashMap<u64, RecordSummary>,
    memo: &mut HashMap<u64, String>,
    visiting: &mut HashSet<u64>,
) -> (String, bool) {
    if record == ROOT_RECORD || record == 0 {
        return (String::new(), false);
    }
    if let Some(path) = memo.get(&record) {
        return (path.clone(), false);
    }
    if !visiting.insert(record) {
        return (String::new(), true);
    }
    let Some(summary) = summaries.get(&record) else {
        visiting.remove(&record);
        return (String::new(), true);
    };
    let (mut parent_path, cycle) = resolve_parent_path(summary.parent, summaries, memo, visiting);
    if !parent_path.is_empty() {
        parent_path.push('/');
    }
    parent_path.push_str(&summary.name);
    visiting.remove(&record);
    memo.insert(record, parent_path.clone());
    (parent_path, cycle)
}

#[derive(Debug, Clone)]
struct RecordSummary {
    name: String,
    parent: u64,
    in_use: bool,
    is_dir: bool,
    sequence: u16,
}

/// Build an allocation bitmap for an NTFS volume from `$Bitmap` (MFT record 6).
/// Bit `i` (LCN `i`) is 1 when the cluster is allocated, 0 when free.
pub fn allocation_bitmap(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> Result<Option<(Vec<u8>, u64, u64)>> {
    let boot = NtfsBoot::parse(src, volume)?;
    let Some(bitmap) = read_volume_bitmap(src, volume, &boot)? else {
        return Ok(None);
    };
    Ok(Some((bitmap, boot.cluster_size, volume.offset)))
}

/// Identify an NTFS volume.
pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    NtfsBoot::parse(src, volume).ok().map(|b| b.info())
}

/// Recovery entry point.
pub fn scan(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    let boot = NtfsBoot::parse(src, volume)?;
    let mft = MftReader::open(src, volume, &boot)?;
    let mut summary = FsSummary::new(FsKind::Ntfs, None);
    summary.warnings.extend(boot.warnings.clone());

    let total_records = mft.record_count();
    let scan_records = total_records.min(MAX_MFT_RECORDS);
    if total_records > scan_records {
        summary.warnings.push(format!(
            "MFT has {total_records} records; this build scans the first {scan_records}. Records after the limit were not examined"
        ));
        summary.truncated = true;
    }

    let mut summaries: HashMap<u64, RecordSummary> = HashMap::new();
    for index in 0..scan_records {
        if options.is_cancelled() {
            break;
        }
        let record = match mft.read_record(index) {
            Ok(r) => r,
            Err(e) => {
                summary
                    .warnings
                    .push(format!("could not read MFT record {index}: {e}"));
                continue;
            }
        };
        let Some(parsed) = parse_record(record, index, &boot, volume) else {
            continue;
        };
        if let Some(ref label) = parsed.volume_name {
            if summary.label.is_none() {
                summary.label = Some(label.clone());
            }
        }
        if parsed.base_record != 0 {
            continue;
        }
        if let Some(primary) = parsed.primary_name() {
            summaries.insert(
                index,
                RecordSummary {
                    name: primary.name.clone(),
                    parent: primary.parent,
                    in_use: parsed.in_use,
                    is_dir: parsed.is_dir,
                    sequence: parsed.sequence,
                },
            );
        }
    }
    if !summaries.contains_key(&ROOT_RECORD) {
        summary.warnings.push(
            "NTFS root directory record 5 is missing; recovered paths may be incomplete".into(),
        );
    }

    // Read the volume allocation bitmap once. It tells us whether a deleted
    // file's data clusters have been reallocated by another object, which is
    // the single most important correctness signal for deleted-file recovery.
    let bitmap = read_volume_bitmap(src, volume, &boot).ok().flatten();

    let mut path_memo: HashMap<u64, String> = HashMap::new();
    let mut visiting = HashSet::new();
    for index in 0..scan_records {
        if options.is_cancelled() {
            break;
        }
        if summary.emitted as usize >= options.max_candidates {
            summary.truncated = true;
            break;
        }
        let record = match mft.read_record(index) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let Some(mut parsed) = parse_record(record, index, &boot, volume) else {
            continue;
        };
        if parsed.base_record != 0 {
            // Extension record; its base record owns the attributes.
            continue;
        }
        // Collect named alternate data streams, following $ATTRIBUTE_LIST into
        // extension records (bounded) when the base record references them.
        let mut streams = parsed.streams.clone();
        if let Some(al) = &parsed.attribute_list {
            let mut followed = 0usize;
            for (atype, base, name) in parse_attribute_list(al) {
                if atype != ATTR_DATA || base == index || base >= scan_records {
                    continue;
                }
                if followed >= MAX_ATTRIBUTE_LIST_REFERENCES {
                    summary.warnings.push(format!(
                        "MFT record {index} references more than {MAX_ATTRIBUTE_LIST_REFERENCES} extension records; the rest were not followed"
                    ));
                    break;
                }
                followed += 1;
                let Ok(rec) = mft.read_record(base) else {
                    continue;
                };
                let Some(ext) = parse_record(rec, base, &boot, volume) else {
                    continue;
                };
                if name.is_empty() && parsed.data.is_none() {
                    if let Some(d) = ext.data {
                        // The unnamed $DATA lives in an extension record.
                        streams.push((String::new(), d));
                    }
                }
                streams.extend(ext.streams.iter().cloned());
            }
        }
        // An unnamed $DATA found in an extension record belongs to the base
        // record's main stream.
        if parsed.data.is_none() {
            if let Some(pos) = streams.iter().position(|(n, _)| n.is_empty()) {
                let (_, d) = streams.remove(pos);
                parsed.data = Some(d);
            }
        }
        if parsed.is_dir {
            if parsed.in_use {
                summary.live_entries += 1;
            } else {
                summary.deleted_entries += 1;
            }
            // Scan $I30 index root and allocation for deleted directory
            // entries that linger in slack space. This recovers files whose
            // MFT records are gone but whose $FILE_NAME attributes survive in
            // directory index blocks.
            if options.include_live || !parsed.in_use {
                scan_i30_slack(
                    src,
                    volume,
                    &boot,
                    &parsed,
                    index,
                    options,
                    sink,
                    &mut summary,
                )?;
            }
            continue;
        }
        let Some(primary) = parsed.primary_name() else {
            continue;
        };
        if parsed.in_use {
            summary.live_entries += 1;
        } else {
            summary.deleted_entries += 1;
        }
        if parsed.in_use && !options.include_live {
            continue;
        }
        // Records 0..15 are NTFS metadata objects. They are enumerated for the
        // parent map but are not user data, so they are not emitted.
        if index < 16 {
            continue;
        }

        let (mut parent_path, cycle) =
            resolve_parent_path(primary.parent, &summaries, &mut path_memo, &mut visiting);
        if cycle {
            parent_path.clear();
        }
        let mut reasons = vec![if parsed.in_use {
            "live MFT record (forensic listing)".to_string()
        } else {
            "MFT record is not in use".to_string()
        }];
        let mut label = if parsed.in_use {
            ConfidenceLabel::Verified
        } else {
            ConfidenceLabel::Likely
        };
        let mut score: u8 = if parsed.in_use { 96 } else { 86 };
        let size = primary.real_size;

        if !parsed.fixup_ok {
            label = ConfidenceLabel::Partial;
            score = score.min(35);
            reasons.push("update-sequence fixup did not validate; the record may be torn".into());
        }
        if parsed.warnings.len() > 8 {
            summary.warnings.push(format!(
                "MFT record {index} produced {} parser warnings; using the first ones",
                parsed.warnings.len()
            ));
        }
        for warning in parsed.warnings.iter().take(8) {
            reasons.push(warning.clone());
        }

        let format = format_from_name(&primary.name);

        // Create candidate early so we can add evidence tags during assessment
        let mut candidate = Candidate::new(
            primary.name.clone(),
            size,
            format,
            DataLocation::None,
            RecoveryMethod::MetadataOnly,
            Confidence::new(label, score, reasons),
            "ntfs",
        );
        candidate.path = parent_path.clone();
        candidate.state = if parsed.in_use {
            EntryState::Live
        } else {
            EntryState::Deleted
        };
        candidate.volume_offset = volume.offset;
        candidate.record_id = Some(format!("mft:{index}"));

        match &parsed.data {
            Some(d) => {
                // $DATA owns the stream length, including an authoritative
                // zero. $FILE_NAME may retain a stale pre-deletion size.
                candidate.size = d.real_size;
                let (location, data_complete, note) = data_location(d, &boot, volume);
                candidate.data = location;
                candidate.complete = data_complete;
                if let Some(note) = note {
                    candidate.confidence.reasons.push(note);
                    if !candidate.data.is_none() {
                        candidate.confidence.label = ConfidenceLabel::Partial;
                        candidate.confidence.score = candidate.confidence.score.min(62);
                    }
                }
                if d.resident {
                    candidate
                        .confidence
                        .reasons
                        .push("data is resident inside the MFT record".into());
                    candidate.confidence.score = candidate.confidence.score.saturating_add(3);
                    candidate.confidence = candidate
                        .confidence
                        .with_evidence(EvidenceTag::ResidentData);
                } else if !parsed.in_use {
                    // Deleted non-resident data: check whether its clusters have
                    // been reallocated by another object. This is the decisive
                    // signal for whether the recovered bytes are original content.
                    candidate
                        .confidence
                        .reasons
                        .push("data is described by non-resident runs".into());
                    let mut evidence_tags = Vec::new();
                    assess_cluster_reuse(
                        &bitmap,
                        d,
                        &mut candidate.confidence.reasons,
                        &mut candidate.confidence.label,
                        &mut candidate.confidence.score,
                        &mut evidence_tags,
                    );
                    candidate.confidence.evidence.extend(evidence_tags);
                } else {
                    candidate
                        .confidence
                        .reasons
                        .push("data is described by non-resident runs".into());
                }
                if d.encrypted {
                    candidate.confidence.label = ConfidenceLabel::Unverified;
                    candidate.confidence.score = 25;
                    candidate.complete = false;
                    candidate.confidence =
                        candidate.confidence.with_evidence(EvidenceTag::Encrypted);
                } else if d.compressed {
                    candidate.confidence.reasons.push(
                        "NTFS LZNT1 compression: content is decompressed during recovery".into(),
                    );
                    candidate.confidence =
                        candidate.confidence.with_evidence(EvidenceTag::Compressed);
                } else if d.initialized_size < d.real_size {
                    candidate.confidence.reasons.push(format!(
                        "initialized size {} is shorter than the file size {}; the tail was never written",
                        d.initialized_size, d.real_size
                    ));
                }
                if d.named {
                    candidate.confidence.reasons.push(
                        "only a named alternate data stream was found; unnamed data is unavailable"
                            .into(),
                    );
                    candidate.data = DataLocation::None;
                    candidate.complete = false;
                    candidate.confidence.label = ConfidenceLabel::Unverified;
                    candidate.confidence.score = 30;
                }
            }
            None => {
                candidate
                    .confidence
                    .reasons
                    .push("no $DATA attribute is present; content cannot be located".into());
                candidate.confidence.label = ConfidenceLabel::Unverified;
                candidate.confidence.score = 25;
                candidate.data = DataLocation::None;
                candidate.complete = primary.real_size == 0;
            }
        }

        if primary.namespace == 2 {
            candidate
                .confidence
                .reasons
                .push("only a DOS 8.3 alias was preserved".into());
            candidate.confidence.score = candidate.confidence.score.min(55);
            candidate.confidence.label = ConfidenceLabel::Partial;
        } else if primary.namespace == 1 || primary.namespace == 3 {
            candidate
                .confidence
                .reasons
                .push("$FILE_NAME is a Win32 name".into());
            candidate.confidence = candidate
                .confidence
                .with_evidence(EvidenceTag::OriginalName);
        }
        if case_insensitive_eq(&primary.name, "$MFT") {
            candidate
                .confidence
                .reasons
                .push("system metadata file".into());
        }
        if let Some(parent) = summaries.get(&primary.parent) {
            if !parent.is_dir {
                candidate
                    .confidence
                    .reasons
                    .push("parent reference does not point at a directory".into());
                candidate.confidence.label = ConfidenceLabel::Partial;
                candidate.confidence.score = candidate.confidence.score.min(60);
            }
            if parent.sequence != primary.parent_sequence {
                candidate.confidence.reasons.push(format!(
                    "parent reference sequence {} does not match the current parent sequence {}",
                    primary.parent_sequence, parent.sequence
                ));
            }
            if !parent.in_use {
                candidate
                    .confidence
                    .reasons
                    .push("the parent directory record is itself deleted".into());
            }
        } else if primary.parent != ROOT_RECORD {
            candidate
                .confidence
                .reasons
                .push("parent record is unavailable; the path is incomplete".into());
        }
        if cycle {
            candidate
                .confidence
                .reasons
                .push("the parent chain contains a cycle; recovered path is empty".into());
            candidate.confidence.label = ConfidenceLabel::Partial;
            candidate.confidence.score = candidate.confidence.score.min(55);
        }

        sink.emit(candidate)?;
        summary.emitted += 1;

        // Emit one candidate per named alternate data stream (file:stream).
        for (stream_name, sdata) in &streams {
            if stream_name.is_empty() {
                continue;
            }
            if options.is_cancelled() {
                break;
            }
            if summary.emitted as usize >= options.max_candidates {
                summary.truncated = true;
                break;
            }
            // An ADS may be empty even when the unnamed stream is not.
            let stream_size = sdata.real_size;
            let mut stream_reasons = vec![
                "named alternate data stream ($DATA attribute with a name)".to_string(),
                if parsed.in_use {
                    "live MFT record (forensic listing)".to_string()
                } else {
                    "MFT record is not in use".to_string()
                },
            ];
            let (location, stream_complete, note) = data_location(sdata, &boot, volume);
            if let Some(n) = note {
                stream_reasons.push(n);
            }
            let mut stream_label = label;
            let mut stream_score = score;
            if !stream_complete {
                stream_label = ConfidenceLabel::Partial;
                stream_score = stream_score.min(62);
            }
            if sdata.encrypted {
                stream_label = ConfidenceLabel::Unverified;
                stream_score = 25;
            } else if sdata.compressed {
                stream_reasons
                    .push("NTFS LZNT1 compression: content is decompressed during recovery".into());
            }
            let mut sc = Candidate::new(
                format!("{}:{}", primary.name, stream_name),
                stream_size,
                format_from_name(&primary.name),
                location,
                RecoveryMethod::MetadataOnly,
                Confidence::new(stream_label, stream_score, stream_reasons),
                "ntfs",
            );
            sc.path = parent_path.clone();
            sc.state = if parsed.in_use {
                EntryState::Live
            } else {
                EntryState::Deleted
            };
            sc.complete = stream_complete;
            sc.volume_offset = volume.offset;
            sc.record_id = Some(format!("mft:{index}:ads:{stream_name}"));
            if sdata.resident {
                sc.confidence = sc.confidence.with_evidence(EvidenceTag::ResidentData);
            }
            sc.validation.push("named $DATA stream parsed".into());
            sink.emit(sc)?;
            summary.emitted += 1;
        }
    }

    Ok(summary)
}

fn case_insensitive_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_run_deltas_decode() {
        assert_eq!(read_signed(&[0x10]), 16);
        assert_eq!(read_signed(&[0xF0]), -16);
        assert_eq!(read_signed(&[0xFF, 0xFF]), -1);
        assert_eq!(read_signed(&[0x00, 0x01]), 256);
    }

    #[test]
    fn uninitialized_nonresident_tail_is_zero_not_stale_cluster_data() {
        let boot = NtfsBoot {
            bytes_per_sector: 512,
            sectors_per_cluster: 1,
            cluster_size: 512,
            total_sectors: 100,
            cluster_count: 100,
            mft_lcn: 2,
            mft_mirror_lcn: 3,
            record_size: 1024,
            index_record_size: 4096,
            serial: 1,
            warnings: Vec::new(),
        };
        let data = NtfsData {
            resident: false,
            real_size: 1024,
            initialized_size: 512,
            runs: vec![Run {
                vcn: 0,
                clusters: 2,
                lcn: Some(4),
            }],
            ..NtfsData::empty()
        };
        let volume = VolumeRef::new(0, 100 * 512);
        let (segments, complete, _) = segments_from_data(&data, &boot, &volume);
        assert!(complete);
        assert_eq!(segments, vec![Segment::data(2048, 512), Segment::zero(512)]);
        let source = crate::source::BufferSource::new(vec![0xAB; 100 * 512]);
        let output = read_segments(&source, &segments, 0, 1024).unwrap();
        assert_eq!(&output[..512], &[0xAB; 512]);
        assert_eq!(&output[512..], &[0u8; 512]);
    }

    #[test]
    fn fixture_mft_is_readable() {
        let image = relift_testkit::ntfs_image();
        let dir = std::env::temp_dir().join(format!("relift-ntfs-debug-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("ntfs.img");
        std::fs::write(&path, image.image()).unwrap();
        let src = crate::source::FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let boot = NtfsBoot::parse(&src, &volume).unwrap();
        let mft = MftReader::open(&src, &volume, &boot).unwrap();
        assert_eq!(mft.record_count(), 64);
        let rec = mft.read_record(5).unwrap();
        let parsed = parse_record(rec, 5, &boot, &volume).unwrap();
        assert!(parsed.fixup_ok, "fixup failed");
        assert_eq!(parsed.names.len(), 1, "names {:?}", parsed.names);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_size_encoding() {
        assert_eq!(record_size_from(-10, 4096).unwrap(), 1024);
        assert_eq!(record_size_from(2, 4096).unwrap(), 8192);
        assert!(record_size_from(0, 4096).is_err());
    }

    #[test]
    fn attribute_list_entries_parse() {
        // Two entries: unnamed $DATA in extension record 30, named $DATA
        // "secret" in extension record 31.
        let mut value = Vec::new();
        let push_entry = |value: &mut Vec<u8>, atype: u32, base: u64, name: &str| {
            let units: Vec<u16> = name.encode_utf16().collect();
            let name_off = 26usize;
            let len = name_off + units.len() * 2;
            let mut e = vec![0u8; len];
            e[0..4].copy_from_slice(&atype.to_le_bytes());
            e[4..6].copy_from_slice(&(len as u16).to_le_bytes());
            e[6] = units.len() as u8;
            e[7] = name_off as u8;
            e[8..16].copy_from_slice(&0u64.to_le_bytes());
            e[16..24].copy_from_slice(&base.to_le_bytes());
            for (i, u) in units.iter().enumerate() {
                e[name_off + i * 2..name_off + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            value.extend_from_slice(&e);
        };
        push_entry(&mut value, ATTR_DATA, 30, "");
        push_entry(&mut value, ATTR_DATA, 31, "secret");
        let entries = parse_attribute_list(&value);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], (ATTR_DATA, 30, String::new()));
        assert_eq!(entries[1], (ATTR_DATA, 31, "secret".to_string()));
        // Garbage is rejected without panicking.
        assert!(parse_attribute_list(&[0u8; 10]).is_empty());
        assert!(parse_attribute_list(&[0xFFu8; 64]).is_empty());
    }

    #[test]
    fn fixture_record_with_ads_exposes_stream() {
        let image = relift_testkit::ntfs_image();
        let dir = std::env::temp_dir().join(format!("relift-ntfs-ads-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("ntfs.img");
        std::fs::write(&path, image.image()).unwrap();
        let src = crate::source::FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let boot = NtfsBoot::parse(&src, &volume).unwrap();
        let mft = MftReader::open(&src, &volume, &boot).unwrap();
        let rec = mft.read_record(25).unwrap();
        let parsed = parse_record(rec, 25, &boot, &volume).unwrap();
        assert!(parsed.data.is_some(), "unnamed $DATA present");
        assert_eq!(parsed.streams.len(), 1);
        assert_eq!(parsed.streams[0].0, "$ALTERNATE");
        assert_eq!(parsed.streams[0].1.real_size, 36);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A deleted non-resident file whose clusters are all free in the bitmap
    /// stays Likely; reallocated clusters downgrade it to Partial.
    fn make_runs(lcns: &[(u64, u64)]) -> Vec<Run> {
        lcns.iter()
            .map(|(lcn, clusters)| Run {
                vcn: 0,
                clusters: *clusters,
                lcn: Some(*lcn),
            })
            .collect()
    }

    #[test]
    fn cluster_reuse_downgrades_to_partial() {
        let mut label = ConfidenceLabel::Likely;
        let mut score = 86u8;
        let mut reasons = Vec::new();
        // Cluster 10 is allocated in the bitmap (byte 1, bit 2).
        let mut bitmap = vec![0u8; 16];
        bitmap[1] |= 1 << 2;
        let data = NtfsData {
            resident: false,
            resident_bytes: Vec::new(),
            real_size: 4096,
            allocated_size: 4096,
            initialized_size: 4096,
            runs: make_runs(&[(10, 8)]),
            compressed: false,
            encrypted: false,
            sparse: false,
            named: false,
        };
        let mut evidence_tags = Vec::new();
        assess_cluster_reuse(
            &Some(bitmap),
            &data,
            &mut reasons,
            &mut label,
            &mut score,
            &mut evidence_tags,
        );
        assert_eq!(label, ConfidenceLabel::Partial);
        assert!(score <= 45);
        assert!(reasons.iter().any(|r| r.contains("allocated")));
        assert!(evidence_tags.contains(&EvidenceTag::AllocationBitmapReused));
    }

    #[test]
    fn cluster_free_keeps_likely() {
        let mut label = ConfidenceLabel::Likely;
        let mut score = 86u8;
        let mut reasons = Vec::new();
        let mut evidence_tags = Vec::new();
        // All-zero bitmap: clusters are free.
        let bitmap = vec![0u8; 16];
        let data = NtfsData {
            resident: false,
            resident_bytes: Vec::new(),
            real_size: 4096,
            allocated_size: 4096,
            initialized_size: 4096,
            runs: make_runs(&[(10, 8)]),
            compressed: false,
            encrypted: false,
            sparse: false,
            named: false,
        };
        assess_cluster_reuse(
            &Some(bitmap),
            &data,
            &mut reasons,
            &mut label,
            &mut score,
            &mut evidence_tags,
        );
        assert_eq!(label, ConfidenceLabel::Likely);
        assert!(reasons.iter().any(|r| r.contains("free")));
        assert!(evidence_tags.contains(&EvidenceTag::AllocationBitmapFree));
    }

    #[test]
    fn bitmap_unavailable_reports_unknown() {
        let mut label = ConfidenceLabel::Likely;
        let mut score = 86u8;
        let mut reasons = Vec::new();
        let data = NtfsData {
            resident: false,
            resident_bytes: Vec::new(),
            real_size: 4096,
            allocated_size: 4096,
            initialized_size: 4096,
            runs: make_runs(&[(10, 8)]),
            compressed: false,
            encrypted: false,
            sparse: false,
            named: false,
        };
        let mut evidence_tags = Vec::<EvidenceTag>::new();
        assess_cluster_reuse(
            &None,
            &data,
            &mut reasons,
            &mut label,
            &mut score,
            &mut evidence_tags,
        );
        assert_eq!(label, ConfidenceLabel::Likely);
        assert!(reasons.iter().any(|r| r.contains("unknown")));
    }

    /// `$I30` slack parsing recovers deleted directory entries whose
    /// `$FILE_NAME` attributes survive in index block slack space.
    #[test]
    fn i30_slack_recovers_deleted_directory_entries() {
        // Build a resident $I30 index root with:
        //   - one valid live entry for "keep.txt"
        //   - slack space containing a deleted entry for "secret.txt"
        let mut buf = Vec::new();

        // Valid entry for "keep.txt" at offset 0 (index root starts directly
        // with entries; "INDX" magic is only in index allocation blocks).
        let keep_entry = build_i30_entry_with_fname(
            100,    // mft_ref
            1,      // mft_seq
            0x0001, // flags (not deleted)
            "keep.txt", 5, // parent
            1, // parent_seq
        );
        buf.extend_from_slice(&keep_entry);

        // Slack: deleted entry for "secret.txt" right after the valid entry.
        let secret_entry = build_i30_entry_with_fname(
            200,    // mft_ref
            1,      // mft_seq
            0x0002, // flags (deleted bit set)
            "secret.txt",
            5, // parent
            1, // parent_seq
        );
        buf.extend_from_slice(&secret_entry);

        let mut valid_entries = Vec::new();
        let mut slack_entries = Vec::new();
        parse_i30_block(&buf, 0, u64::MAX, &mut valid_entries, &mut slack_entries);

        // Valid entry should be in valid_entries, plus the deleted entry
        // (it has a parseable name, so it's in entries not slack).
        assert_eq!(valid_entries.len(), 2);
        assert_eq!(valid_entries[0].name, "keep.txt");
        assert!(!valid_entries[0].is_deleted);

        // Deleted entry with parseable name is also in valid_entries.
        let deleted: Vec<_> = valid_entries.iter().filter(|e| e.is_deleted).collect();
        assert_eq!(deleted.len(), 1);
        assert_eq!(deleted[0].name, "secret.txt");
        assert_eq!(deleted[0].mft_ref, 200);
        assert_eq!(deleted[0].mft_seq, 1);
        assert_eq!(deleted[0].parent, 5);

        // No pure slack entries (nothing without a name).
        assert!(slack_entries.is_empty());
    }

    /// `$I30` slack parsing handles entries with no parseable name (deleted
    /// entries whose `$FILE_NAME` was zeroed but header remains).
    #[test]
    fn i30_slack_records_deleted_entry_without_name() {
        let mut buf = Vec::new();

        // Deleted entry header with no valid $FILE_NAME after it.
        let entry_size = 48u16;
        buf.extend_from_slice(&42u64.to_le_bytes()); // mft_ref
        buf.extend_from_slice(&entry_size.to_le_bytes());
        buf.extend_from_slice(&0x0002u16.to_le_bytes()); // deleted flag
        buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved

        let mut valid_entries = Vec::new();
        let mut slack_entries = Vec::new();
        parse_i30_block(&buf, 0, u64::MAX, &mut valid_entries, &mut slack_entries);

        assert!(valid_entries.is_empty());
        assert_eq!(slack_entries.len(), 1);
        assert!(slack_entries[0].is_deleted);
        assert_eq!(slack_entries[0].mft_ref, 42);
        assert!(slack_entries[0].name.is_empty());
    }

    /// `$I30` slack parsing recovers `$FILE_NAME` attributes found in raw
    /// slack bytes, even without a valid entry header.
    #[test]
    fn i30_slack_recover_from_raw_bytes() {
        // Raw slack containing a deleted $FILE_NAME with an entry header.
        let fname = build_file_name_value(
            5, // parent
            1, // parent_seq
            "recovered.txt",
        );
        let mut slack = Vec::new();
        slack.extend_from_slice(&(300u64 | ((1u64) << 48)).to_le_bytes());
        slack.extend_from_slice(&((18 + fname.len()) as u16).to_le_bytes());
        slack.extend_from_slice(&0x0002u16.to_le_bytes()); // deleted flag
        slack.extend_from_slice(&0u32.to_le_bytes()); // reserved 4 bytes
        slack.extend_from_slice(&0u16.to_le_bytes()); // reserved 2 bytes (total 6 reserved)
        slack.extend_from_slice(&fname);

        let entry = try_parse_i30_slack_entry(&slack, 0, 0);
        assert!(entry.is_some());
        let entry = entry.unwrap();
        assert_eq!(entry.name, "recovered.txt");
        assert_eq!(entry.parent, 5);
        assert_eq!(entry.mft_ref, 300);
        assert_eq!(entry.mft_seq, 1);
        assert!(entry.is_deleted);
    }
}

/// Build an `$I30` index entry with an embedded `$FILE_NAME` attribute.
fn build_i30_entry_with_fname(
    mft_ref: u64,
    mft_seq: u16,
    flags: u16,
    name: &str,
    parent: u64,
    parent_seq: u16,
) -> Vec<u8> {
    let fname = build_file_name_value(parent, parent_seq, name);
    let entry_size = 18 + fname.len();
    let mut e = Vec::new();
    e.extend_from_slice(&(mft_ref | ((mft_seq as u64) << 48)).to_le_bytes());
    e.extend_from_slice(&(entry_size as u16).to_le_bytes()); // offset 8
    e.extend_from_slice(&flags.to_le_bytes()); // offset 10
    e.extend_from_slice(&0u32.to_le_bytes()); // reserved 4 bytes (offset 12)
    e.extend_from_slice(&0u16.to_le_bytes()); // reserved 2 bytes (offset 16, total 18)
    e.extend_from_slice(&fname);
    e
}

/// Build a `$FILE_NAME` attribute value.
fn build_file_name_value(parent: u64, parent_seq: u16, name: &str) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let name_len = units.len() as u8;
    let mut v = vec![0u8; 66 + units.len() * 2];
    v[0..8].copy_from_slice(&(parent | ((parent_seq as u64) << 48)).to_le_bytes());
    v[8..16].copy_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes()); // created
    v[16..24].copy_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes()); // modified
    v[24..32].copy_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes()); // accessed
    v[32..40].copy_from_slice(&(name.len() as u64).to_le_bytes()); // real_size
    v[40..48].copy_from_slice(&(name.len() as u64).to_le_bytes()); // allocated_size
    v[48..52].copy_from_slice(&0u32.to_le_bytes()); // flags
    v[52..56].copy_from_slice(&0u32.to_le_bytes()); // reserved
    v[56..60].copy_from_slice(&0u32.to_le_bytes()); // reserved
    v[60..64].copy_from_slice(&0u32.to_le_bytes()); // reserved
    v[64] = name_len;
    v[65] = 2; // Win32 namespace
    for (i, u) in units.iter().enumerate() {
        v[66 + i * 2..66 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    v
}
