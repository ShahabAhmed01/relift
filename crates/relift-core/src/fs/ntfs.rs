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
    EvidenceTag, Extent, NtfsCompressedUnit, RecoveryMethod, Segment,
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
const MAX_ATTRIBUTE_LIST_ENTRIES: usize = 4096;
const MAX_ATTRIBUTE_LIST_BYTES: u64 = 16 * 1024 * 1024;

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
    /// Parse the NTFS boot sector for `volume`. The primary boot sector sits at
    /// the volume start. When it is damaged or unreadable, NTFS keeps a backup
    /// boot sector in the volume's last sector, so the geometry is recovered by
    /// trial over the standard sector sizes; every candidate is held to the
    /// same strict validation and must self-report the sector size that located
    /// it. If neither the primary nor any backup validates, the original
    /// primary error is returned (fail closed).
    fn parse(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Result<Self> {
        match Self::parse_boot_sector(src, volume, 0, None) {
            Ok(boot) => Ok(boot),
            Err(primary_err) => {
                for bps in [512u32, 1024, 2048, 4096] {
                    let backup_offset = volume.length.saturating_sub(bps as u64);
                    let Ok(mut boot) =
                        Self::parse_boot_sector(src, volume, backup_offset, Some(bps))
                    else {
                        continue;
                    };
                    boot.warnings.push(format!(
                        "the primary NTFS boot sector is damaged; volume geometry was recovered from the backup boot sector in the volume's last {bps}-byte sector"
                    ));
                    return Ok(boot);
                }
                Err(primary_err)
            }
        }
    }

    /// Parse and validate an NTFS boot sector at volume-relative `offset`. When
    /// `expect_bps` is `Some`, the parsed bytes-per-sector field must equal it,
    /// confirming a backup sector was read at the geometry that located it.
    fn parse_boot_sector(
        src: &dyn ReadOnlySource,
        volume: &VolumeRef,
        offset: u64,
        expect_bps: Option<u32>,
    ) -> Result<Self> {
        if volume.length < 512 || offset + 512 > volume.length {
            return Err(Error::invalid("volume too small for an NTFS boot sector"));
        }
        let bs = read_at_volume(src, volume, offset, 512)?;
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
        if let Some(expected) = expect_bps {
            if bytes_per_sector != expected {
                return Err(Error::invalid(
                    "NTFS backup boot sector does not match the sector size that located it",
                ));
            }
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
struct NonresidentAttribute {
    attr_type: u32,
    id: u16,
    name: String,
    lowest_vcn: u64,
    highest_vcn: u64,
    data: NtfsData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AttributeListEntry {
    attr_type: u32,
    lowest_vcn: u64,
    record: u64,
    sequence: u16,
    id: u16,
    name: String,
}

#[derive(Debug, Clone)]
struct ParsedRecord {
    number: u64,
    sequence: u16,
    in_use: bool,
    is_dir: bool,
    base_record: u64,
    base_sequence: u16,
    fixup_ok: bool,
    names: Vec<NtfsName>,
    data: Option<NtfsData>,
    /// Named alternate data streams ($DATA attributes with a name), in
    /// attribute order: (stream name, data description).
    streams: Vec<(String, NtfsData)>,
    /// Raw resident $ATTRIBUTE_LIST value, used to find attributes that live
    /// in extension records of this base record.
    attribute_list: Option<Vec<u8>>,
    /// Non-resident extents retained until the complete attribute list can be
    /// validated. A base extent by itself is never treated as a complete
    /// multi-record stream.
    nonresident_attributes: Vec<NonresidentAttribute>,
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
            base_sequence: 0,
            fixup_ok,
            names: Vec::new(),
            data: None,
            streams: Vec::new(),
            attribute_list: None,
            nonresident_attributes: Vec::new(),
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
    let base_reference = u64_le(&record, 32).unwrap_or(0);
    let base_record = base_reference & 0x0000_FFFF_FFFF_FFFF;
    let base_sequence = (base_reference >> 48) as u16;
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
    let mut nonresident_attributes = Vec::new();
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
            ATTR_ATTRIBUTE_LIST => {
                if non_resident {
                    match parse_nonresident_attribute(
                        attr,
                        attr_type,
                        attr_name.clone(),
                        boot,
                        volume,
                        number,
                    ) {
                        Some(extent) => nonresident_attributes.push(extent),
                        None => {
                            warnings.push("non-resident $ATTRIBUTE_LIST could not be parsed".into())
                        }
                    }
                } else if let Some(value) = resident_value(attr, &record) {
                    if value.len() as u64 <= MAX_ATTRIBUTE_LIST_BYTES {
                        attribute_list = Some(value.to_vec());
                    }
                }
            }
            ATTR_INDEX_ROOT if !non_resident && attr_name == "$I30" => {
                if let Some(value) = resident_value(attr, &record) {
                    if index_root.is_none() && value.len() <= 64 * 1024 * 1024 {
                        index_root = Some(value.to_vec());
                    }
                }
            }
            ATTR_INDEX_ALLOCATION if non_resident && attr_name == "$I30" => {
                match parse_nonresident_attribute(
                    attr,
                    attr_type,
                    attr_name.clone(),
                    boot,
                    volume,
                    number,
                ) {
                    Some(extent) => {
                        if extent.lowest_vcn == 0 && index_data.is_none() {
                            index_data = Some(extent.data.clone());
                        }
                        nonresident_attributes.push(extent);
                    }
                    None => {
                        warnings.push("non-resident $INDEX_ALLOCATION could not be parsed".into())
                    }
                }
            }
            ATTR_DATA => {
                let mut malformed_data = false;
                let candidate = if non_resident {
                    match parse_nonresident_attribute(
                        attr,
                        attr_type,
                        attr_name.clone(),
                        boot,
                        volume,
                        number,
                    ) {
                        Some(extent) => {
                            let candidate = if extent.lowest_vcn == 0 {
                                Some(extent.data.clone())
                            } else {
                                None
                            };
                            nonresident_attributes.push(extent);
                            candidate
                        }
                        None => {
                            malformed_data = true;
                            None
                        }
                    }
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
                    None if malformed_data || !non_resident => {
                        warnings.push("$DATA attribute could not be parsed".into())
                    }
                    None => {}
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
        base_sequence,
        fixup_ok: true,
        names,
        data,
        streams,
        attribute_list,
        nonresident_attributes,
        index_root,
        index_data,
        standard_created,
        standard_modified,
        standard_accessed,
        volume_name,
        warnings,
    })
}

/// Attribute names have explicit lengths, not FAT-style NUL/0xFFFF padding.
/// Reject ill-formed UTF-16 rather than allowing two distinct names to collide
/// through lossy replacement characters during extent matching.
fn decode_attribute_name(bytes: &[u8]) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

/// Parse an $ATTRIBUTE_LIST value. The file reference contains both the MFT
/// record number and its sequence; the attribute identifier at +24 is required
/// to distinguish extents of different streams with the same type and name.
fn parse_attribute_list(value: &[u8]) -> Result<Vec<AttributeListEntry>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < value.len() {
        if out.len() >= MAX_ATTRIBUTE_LIST_ENTRIES {
            return Err(Error::unsupported(
                "$ATTRIBUTE_LIST has too many entries to validate safely",
            ));
        }
        if value.len() - at < 26 {
            return Err(Error::Corrupt(
                "$ATTRIBUTE_LIST ends with a truncated entry".into(),
            ));
        }
        let entry_len = u16_le(value, at + 4).unwrap_or(0) as usize;
        let entry_end = at
            .checked_add(entry_len)
            .ok_or_else(|| Error::Corrupt("$ATTRIBUTE_LIST entry offset overflow".into()))?;
        if entry_len < 26 || entry_end > value.len() {
            return Err(Error::Corrupt(
                "$ATTRIBUTE_LIST entry has an invalid length".into(),
            ));
        }
        let attr_type = u32_le(value, at).unwrap_or(0);
        if attr_type == 0 || attr_type == ATTR_END {
            return Err(Error::Corrupt(
                "$ATTRIBUTE_LIST entry has an invalid attribute type".into(),
            ));
        }
        let name_len = u8_at(value, at + 6).unwrap_or(0) as usize;
        let name_off = u8_at(value, at + 7).unwrap_or(0) as usize;
        let name = if name_len == 0 {
            String::new()
        } else {
            let name_bytes = name_len
                .checked_mul(2)
                .ok_or_else(|| Error::Corrupt("$ATTRIBUTE_LIST name overflow".into()))?;
            let name_start = at
                .checked_add(name_off)
                .ok_or_else(|| Error::Corrupt("$ATTRIBUTE_LIST name overflow".into()))?;
            let name_end = name_start
                .checked_add(name_bytes)
                .ok_or_else(|| Error::Corrupt("$ATTRIBUTE_LIST name overflow".into()))?;
            if name_off < 26 || name_end > entry_end {
                return Err(Error::Corrupt(
                    "$ATTRIBUTE_LIST entry name is outside the entry".into(),
                ));
            }
            decode_attribute_name(&value[name_start..name_end]).ok_or_else(|| {
                Error::Corrupt("$ATTRIBUTE_LIST entry name is not valid UTF-16".into())
            })?
        };
        let file_reference = u64_le(value, at + 16).unwrap_or(0);
        out.push(AttributeListEntry {
            attr_type,
            lowest_vcn: u64_le(value, at + 8).unwrap_or(0),
            record: file_reference & 0x0000_FFFF_FFFF_FFFF,
            sequence: (file_reference >> 48) as u16,
            id: u16_le(value, at + 24).unwrap_or(0),
            name,
        });
        at = entry_end;
    }
    if out.is_empty() {
        return Err(Error::Corrupt("$ATTRIBUTE_LIST is empty".into()));
    }
    Ok(out)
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

const I30_ENTRY_HAS_SUBNODE: u32 = 0x0001;
const I30_ENTRY_LAST: u32 = 0x0002;
const I30_ENTRY_HEADER_SIZE: usize = 16;
const I30_INDEX_HEADER_SIZE: usize = 16;

/// An index entry parsed from an NTFS `$I30` index root or allocation record.
///
/// Active entries and entries recovered from unused index space are kept
/// separate. In particular, `I30_ENTRY_LAST` terminates the active list; it is
/// not a deletion flag.
#[derive(Debug, Clone)]
struct I30IndexEntry {
    /// MFT record number referenced by this entry.
    mft_ref: u64,
    /// Sequence number of the referenced MFT record.
    mft_seq: u16,
    /// Total size of this index entry, including alignment and any subnode VCN.
    entry_size: u16,
    /// Index entry flags: bit 0 = has subnode, bit 1 = last active entry.
    flags: u32,
    /// Parent directory MFT reference (from the embedded $FILE_NAME).
    parent: u64,
    /// Parent sequence number.
    parent_sequence: u16,
    /// Recovered file name.
    name: String,
    /// FILE_NAME namespace (0 = POSIX, 1 = Win32, 2 = DOS, 3 = Win32 + DOS).
    namespace: u8,
    /// Timestamps from the embedded $FILE_NAME.
    created: Option<String>,
    modified: Option<String>,
    accessed: Option<String>,
    /// File sizes from the embedded $FILE_NAME.
    real_size: u64,
    allocated_size: u64,
    /// Whether this entry was outside the active, header-declared entry list.
    from_slack: bool,
    /// Absolute source offset of the index block containing this entry.
    block_offset: u64,
    /// Offset of this entry's start within the index block.
    entry_offset: u64,
}

/// Parse a complete resident `$INDEX_ROOT` value or `$INDEX_ALLOCATION` record.
///
/// Only the allocated-but-unused tail described by the index header is treated
/// as slack. Active entries, including the last-entry marker, are never used as
/// deletion evidence. A malformed active list or an invalid INDX update
/// sequence invalidates the whole block so that its tail is not misidentified
/// as slack.
fn parse_i30_block(
    buf: &[u8],
    sector_size: usize,
    block_offset: u64,
    entries: &mut Vec<I30IndexEntry>,
    slack_entries: &mut Vec<I30IndexEntry>,
) {
    let mut fixed = Vec::new();
    let is_allocation = buf.get(0..4) == Some(b"INDX");
    let (buf, index_header) = if is_allocation {
        if sector_size < 2 || buf.len() % sector_size != 0 {
            return;
        }
        fixed.extend_from_slice(buf);
        if !apply_fixup(&mut fixed, sector_size) {
            return;
        }
        (fixed.as_slice(), 24usize)
    } else {
        // $INDEX_ROOT starts with a 16-byte root header followed by the common
        // index header. Restrict recovery to filename indexes ($I30).
        if buf.len() < 16 + I30_INDEX_HEADER_SIZE || u32_le(buf, 0) != Some(ATTR_FILE_NAME) {
            return;
        }
        (buf, 16usize)
    };

    let Some(header_end) = index_header.checked_add(I30_INDEX_HEADER_SIZE) else {
        return;
    };
    if header_end > buf.len() {
        return;
    }
    let entries_offset = u32_le(buf, index_header).unwrap_or(0) as usize;
    let used_size = u32_le(buf, index_header + 4).unwrap_or(0) as usize;
    let allocated_size = u32_le(buf, index_header + 8).unwrap_or(0) as usize;
    if entries_offset < I30_INDEX_HEADER_SIZE
        || entries_offset % 8 != 0
        || used_size < entries_offset
        || allocated_size < used_size
    {
        return;
    }
    let (Some(entries_start), Some(used_end), Some(allocated_end)) = (
        index_header.checked_add(entries_offset),
        index_header.checked_add(used_size),
        index_header.checked_add(allocated_size),
    ) else {
        return;
    };
    if entries_start > used_end || used_end > allocated_end || allocated_end > buf.len() {
        return;
    }

    // Parse into locals: do not expose apparently valid entries or scan the
    // tail unless the active list reaches a well-formed last-entry marker.
    let mut parsed_entries = Vec::new();
    let mut parsed_slack = Vec::new();
    let mut at = entries_start;
    let mut saw_last = false;
    while at < used_end {
        if used_end - at < I30_ENTRY_HEADER_SIZE {
            return;
        }
        let entry_size = u16_le(buf, at + 8).unwrap_or(0) as usize;
        let flags = u32_le(buf, at + 12).unwrap_or(u32::MAX);
        if entry_size < I30_ENTRY_HEADER_SIZE
            || entry_size % 8 != 0
            || entry_size > used_end - at
            || flags & !(I30_ENTRY_HAS_SUBNODE | I30_ENTRY_LAST) != 0
        {
            return;
        }
        let entry_end = at + entry_size;
        if flags & I30_ENTRY_LAST != 0 {
            // The last entry is structural metadata, even if stale bytes in it
            // happen to resemble an MFT reference or a $FILE_NAME value.
            if entry_end != used_end {
                return;
            }
            at = entry_end;
            saw_last = true;
            break;
        }
        let Some(entry) = parse_i30_named_entry(&buf[at..used_end], block_offset, at as u64, false)
        else {
            return;
        };
        parsed_entries.push(entry);
        at = entry_end;
    }
    if !saw_last || at != used_end {
        return;
    }

    // Index entries are 8-byte aligned. Preserve that alignment while looking
    // for complete old entries in the header-declared unused tail. A byte-wise
    // scan would make it too easy to fabricate a name from overlapping data.
    let mut scan_at = used_end;
    while allocated_end - scan_at >= I30_ENTRY_HEADER_SIZE + 66 {
        if let Some(entry) = parse_i30_named_entry(
            &buf[scan_at..allocated_end],
            block_offset,
            scan_at as u64,
            true,
        ) {
            scan_at += entry.entry_size as usize;
            parsed_slack.push(entry);
        } else {
            scan_at += 8;
        }
    }

    entries.extend(parsed_entries);
    slack_entries.extend(parsed_slack);
}

/// Parse a named, non-last `$I30` entry from active space or known slack.
/// `from_slack` records the location evidence; the entry flags do not indicate
/// deletion.
fn parse_i30_named_entry(
    buf: &[u8],
    block_offset: u64,
    entry_offset: u64,
    from_slack: bool,
) -> Option<I30IndexEntry> {
    if buf.len() < I30_ENTRY_HEADER_SIZE + 66 {
        return None;
    }
    let raw_mft_ref = u64_le(buf, 0)?;
    let mft_ref = raw_mft_ref & 0x0000_FFFF_FFFF_FFFF;
    if mft_ref == 0 {
        return None;
    }
    let entry_size = u16_le(buf, 8)? as usize;
    let stream_size = u16_le(buf, 10)? as usize;
    let flags = u32_le(buf, 12)?;
    if entry_size < I30_ENTRY_HEADER_SIZE + 66
        || entry_size % 8 != 0
        || entry_size > buf.len()
        || flags & !(I30_ENTRY_HAS_SUBNODE | I30_ENTRY_LAST) != 0
        || flags & I30_ENTRY_LAST != 0
    {
        return None;
    }
    let content_end = if flags & I30_ENTRY_HAS_SUBNODE != 0 {
        entry_size.checked_sub(8)?
    } else {
        entry_size
    };
    let stream_end = I30_ENTRY_HEADER_SIZE.checked_add(stream_size)?;
    if stream_size < 66 || stream_end > content_end {
        return None;
    }
    let name_units = u8_at(buf, I30_ENTRY_HEADER_SIZE + 64)? as usize;
    if name_units == 0
        || name_units > MAX_NAME_UNITS
        || 66usize.checked_add(name_units.checked_mul(2)?)? != stream_size
        || u8_at(buf, I30_ENTRY_HEADER_SIZE + 65)? > 3
    {
        return None;
    }
    let name = parse_file_name_from_slice(&buf[I30_ENTRY_HEADER_SIZE..stream_end])?;

    Some(I30IndexEntry {
        mft_ref,
        mft_seq: (raw_mft_ref >> 48) as u16,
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
        from_slack,
        block_offset,
        entry_offset,
    })
}

/// Try to parse a complete old `$I30` entry from known index slack.
fn try_parse_i30_slack_entry(
    buf: &[u8],
    block_offset: u64,
    entry_offset: u64,
) -> Option<I30IndexEntry> {
    parse_i30_named_entry(buf, block_offset, entry_offset, true)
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
            boot.bytes_per_sector as usize,
            block_offset,
            &mut entries,
            &mut slack_entries,
        );
    }

    // 2. Parse non-resident $I30 index allocation blocks (if present).
    if let Some(data) = &parsed.index_data {
        if let Ok(Some(bytes)) = read_data(data, src, boot, volume) {
            let block_size = boot.index_record_size;
            let mut at = 0u64;
            while at + block_size <= bytes.len() as u64 {
                let block = &bytes[at as usize..(at + block_size) as usize];
                let block_offset = volume.offset.checked_add(at).unwrap_or(volume.offset);
                parse_i30_block(
                    block,
                    boot.bytes_per_sector as usize,
                    block_offset,
                    &mut entries,
                    &mut slack_entries,
                );
                at += block_size;
            }
        }
    }

    // Only entries outside the active list are deletion/staleness evidence.
    // Require the embedded parent to name this exact directory incarnation;
    // otherwise a plausible name cannot be attributed to this directory.
    for entry in &slack_entries {
        if !entry.from_slack
            || entry.parent != mft_index
            || entry.parent_sequence != parsed.sequence
        {
            continue;
        }
        if summary.emitted as usize >= options.max_candidates {
            summary.truncated = true;
            break;
        }

        let mut reasons = vec![
            "complete entry in allocated but unused $I30 directory index space; likely deleted or stale"
                .to_string(),
            format!(
                "referenced MFT record {} (sequence {})",
                entry.mft_ref, entry.mft_seq
            ),
            "embedded parent reference matches this directory record and sequence".to_string(),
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

fn parse_nonresident_attribute(
    attr: &[u8],
    attr_type: u32,
    name: String,
    boot: &NtfsBoot,
    volume: &VolumeRef,
    record_number: u64,
) -> Option<NonresidentAttribute> {
    if u8_at(attr, 8)? != 1 {
        return None;
    }
    let name_len = u8_at(attr, 9)? as usize;
    let name_off = u16_le(attr, 10)? as usize;
    let actual_name = if name_len == 0 {
        String::new()
    } else {
        let name_end = name_off.checked_add(name_len.checked_mul(2)?)?;
        if name_off < 64 || name_end > attr.len() {
            return None;
        }
        decode_attribute_name(&attr[name_off..name_end])?
    };
    if actual_name != name {
        return None;
    }
    Some(NonresidentAttribute {
        attr_type,
        id: u16_le(attr, 14)?,
        name,
        lowest_vcn: u64_le(attr, 16)?,
        highest_vcn: u64_le(attr, 24)?,
        data: parse_nonresident_data(attr, boot, volume, record_number)?,
    })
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
    let mut terminated = false;
    while at < attr.len() && runs.len() < MAX_RUNS {
        let header = attr[at];
        if header == 0 {
            terminated = true;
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
            let volume_clusters = volume.length / boot.cluster_size;
            if end > boot.cluster_count.min(volume_clusters) {
                return None;
            }
            let relative = boot.cluster_offset(start)?;
            volume.offset.checked_add(relative)?;
        }
        runs.push(Run {
            vcn,
            clusters: cluster_count,
            lcn: lcn_value,
        });
        vcn = vcn.checked_add(cluster_count)?;
    }
    if !terminated {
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

fn merge_nonresident_extents(
    mut extents: Vec<NonresidentAttribute>,
    boot: &NtfsBoot,
    volume: &VolumeRef,
) -> Result<NtfsData> {
    if extents.is_empty() {
        return Err(Error::Corrupt(
            "non-resident attribute has no extents".into(),
        ));
    }
    extents.sort_by_key(|extent| extent.lowest_vcn);
    let description = format!(
        "attribute type {:#x}, id {}, name {:?}",
        extents[0].attr_type, extents[0].id, extents[0].name
    );
    if extents[0].lowest_vcn != 0 {
        return Err(Error::Corrupt(format!(
            "{description} has no extent starting at VCN 0"
        )));
    }

    let first = &extents[0];
    let mut merged = first.data.clone();
    merged.runs.clear();
    let mut expected_vcn = 0u64;
    for extent in &extents {
        if extent.lowest_vcn < expected_vcn {
            return Err(Error::Corrupt(format!(
                "{description} has duplicate or overlapping runs at VCN {}",
                extent.lowest_vcn
            )));
        }
        if extent.lowest_vcn > expected_vcn {
            return Err(Error::Corrupt(format!(
                "{description} has a VCN gap: expected {expected_vcn}, found {}",
                extent.lowest_vcn
            )));
        }
        if extent.data.compressed != merged.compressed
            || extent.data.encrypted != merged.encrypted
            || extent.data.sparse != merged.sparse
        {
            return Err(Error::Corrupt(format!(
                "{description} has inconsistent flags between extents"
            )));
        }

        let mut next_vcn = extent.lowest_vcn;
        for run in &extent.data.runs {
            if run.vcn != next_vcn || run.clusters == 0 {
                return Err(Error::Corrupt(format!(
                    "{description} has an invalid internal run at VCN {}",
                    run.vcn
                )));
            }
            next_vcn = next_vcn
                .checked_add(run.clusters)
                .ok_or_else(|| Error::Corrupt(format!("{description} VCN overflow")))?;
            if let Some(lcn) = run.lcn {
                let end = lcn
                    .checked_add(run.clusters)
                    .ok_or_else(|| Error::Corrupt(format!("{description} LCN overflow")))?;
                let volume_clusters = volume.length / boot.cluster_size;
                if end > boot.cluster_count.min(volume_clusters) {
                    return Err(Error::Corrupt(format!(
                        "{description} has a run outside the volume at LCN {lcn}"
                    )));
                }
                let relative = boot
                    .cluster_offset(lcn)
                    .ok_or_else(|| Error::Corrupt(format!("{description} LCN overflow")))?;
                volume
                    .offset
                    .checked_add(relative)
                    .ok_or_else(|| Error::Corrupt(format!("{description} offset overflow")))?;
            }
        }
        if extent.data.runs.is_empty() {
            if extent.lowest_vcn != 0 || extent.highest_vcn != 0 || extent.data.real_size != 0 {
                return Err(Error::Corrupt(format!(
                    "{description} has an empty runlist with a nonzero VCN range or size"
                )));
            }
        } else if extent.highest_vcn != next_vcn - 1 {
            return Err(Error::Corrupt(format!(
                "{description} declares highest VCN {} but its runs end at VCN {}",
                extent.highest_vcn,
                next_vcn - 1
            )));
        }
        expected_vcn = next_vcn;
        merged.runs.extend(extent.data.runs.iter().cloned());
    }

    let mapped_bytes = expected_vcn
        .checked_mul(boot.cluster_size)
        .ok_or_else(|| Error::Corrupt(format!("{description} mapped size overflow")))?;
    if merged.initialized_size > merged.real_size || merged.real_size > mapped_bytes {
        return Err(Error::Corrupt(format!(
            "{description} sizes are invalid or its runs cover less than the declared data size"
        )));
    }
    if merged.allocated_size != mapped_bytes {
        return Err(Error::Corrupt(format!(
            "{description} declares {} allocated bytes but its runs map {mapped_bytes}",
            merged.allocated_size
        )));
    }
    merged.named = !extents[0].name.is_empty();
    Ok(merged)
}

fn read_attribute_list_value(
    base: &ParsedRecord,
    src: &dyn ReadOnlySource,
    boot: &NtfsBoot,
    volume: &VolumeRef,
) -> Result<Option<Vec<u8>>> {
    let nonresident: Vec<_> = base
        .nonresident_attributes
        .iter()
        .filter(|extent| extent.attr_type == ATTR_ATTRIBUTE_LIST)
        .cloned()
        .collect();
    if base.attribute_list.is_some() && !nonresident.is_empty() {
        return Err(Error::Corrupt(
            "both resident and non-resident $ATTRIBUTE_LIST attributes are present".into(),
        ));
    }
    if let Some(value) = &base.attribute_list {
        if value.len() as u64 > MAX_ATTRIBUTE_LIST_BYTES {
            return Err(Error::unsupported("$ATTRIBUTE_LIST is too large to buffer"));
        }
        return Ok(Some(value.clone()));
    }
    if nonresident.is_empty() {
        return Ok(None);
    }
    if nonresident.len() != 1 || nonresident[0].lowest_vcn != 0 {
        return Err(Error::unsupported(
            "a non-resident $ATTRIBUTE_LIST split across multiple attribute extents is not supported",
        ));
    }
    let extent = &nonresident[0];
    if extent.data.real_size > MAX_ATTRIBUTE_LIST_BYTES {
        return Err(Error::unsupported(format!(
            "non-resident $ATTRIBUTE_LIST is {} bytes; the safe read limit is {MAX_ATTRIBUTE_LIST_BYTES}",
            extent.data.real_size
        )));
    }
    if extent.data.compressed || extent.data.encrypted {
        return Err(Error::unsupported(
            "compressed or encrypted $ATTRIBUTE_LIST values are not supported",
        ));
    }
    if extent.data.initialized_size != extent.data.real_size {
        return Err(Error::Corrupt(
            "$ATTRIBUTE_LIST has uninitialized bytes and cannot be validated".into(),
        ));
    }
    let data = merge_nonresident_extents(nonresident, boot, volume)?;
    let (segments, complete, note) = segments_from_data(&data, boot, volume);
    if !complete || note.is_some() {
        return Err(Error::Corrupt(
            "$ATTRIBUTE_LIST runlist is incomplete".into(),
        ));
    }
    let bytes = read_segments(src, &segments, 0, data.real_size)?;
    Ok(Some(bytes))
}

/// Resolve every non-resident data/index stream as a transaction. In
/// particular, a base extent is never combined with an extension merely
/// because their record numbers appear in the same list: type, attribute ID,
/// name, VCN, sequence and base-record ownership must all agree.
fn resolve_record_attributes(
    base: &ParsedRecord,
    src: &dyn ReadOnlySource,
    boot: &NtfsBoot,
    volume: &VolumeRef,
    read_record: &mut dyn FnMut(u64) -> Result<Vec<u8>>,
) -> Result<ParsedRecord> {
    let list_value = read_attribute_list_value(base, src, boot, volume)?;
    let has_list = list_value.is_some();
    let entries = if let Some(value) = list_value {
        parse_attribute_list(&value)?
    } else {
        base.nonresident_attributes
            .iter()
            .filter(|extent| {
                extent.attr_type == ATTR_DATA
                    || (extent.attr_type == ATTR_INDEX_ALLOCATION && extent.name == "$I30")
            })
            .map(|extent| AttributeListEntry {
                attr_type: extent.attr_type,
                lowest_vcn: extent.lowest_vcn,
                record: base.number,
                sequence: base.sequence,
                id: extent.id,
                name: extent.name.clone(),
            })
            .collect()
    };

    let mut records: HashMap<u64, ParsedRecord> = HashMap::new();
    records.insert(base.number, base.clone());
    let mut list_keys = HashSet::new();
    let mut followed = 0usize;
    if has_list {
        for entry in &entries {
            if !list_keys.insert((
                entry.attr_type,
                entry.id,
                entry.name.clone(),
                entry.lowest_vcn,
                entry.record,
            )) {
                return Err(Error::Corrupt(format!(
                    "$ATTRIBUTE_LIST contains a duplicate entry for record {} VCN {}",
                    entry.record, entry.lowest_vcn
                )));
            }
            if entry.attr_type == ATTR_ATTRIBUTE_LIST
                && (entry.record != base.number || entry.lowest_vcn != 0)
            {
                return Err(Error::unsupported(
                    "$ATTRIBUTE_LIST extents in other records are not supported",
                ));
            }
            if entry.record == base.number {
                if entry.sequence != base.sequence {
                    return Err(Error::Corrupt(format!(
                        "$ATTRIBUTE_LIST base-reference sequence {} does not match record {} sequence {}",
                        entry.sequence, base.number, base.sequence
                    )));
                }
                continue;
            }
            followed += 1;
            if followed > MAX_ATTRIBUTE_LIST_REFERENCES {
                return Err(Error::unsupported(format!(
                    "$ATTRIBUTE_LIST requires more than {MAX_ATTRIBUTE_LIST_REFERENCES} extension references"
                )));
            }
            if let Some(extension) = records.get(&entry.record) {
                if extension.sequence != entry.sequence {
                    return Err(Error::Corrupt(format!(
                        "$ATTRIBUTE_LIST reference sequence {} does not match extension record {} sequence {}",
                        entry.sequence, entry.record, extension.sequence
                    )));
                }
                continue;
            }
            let bytes = read_record(entry.record).map_err(|error| {
                Error::Corrupt(format!(
                    "could not read $ATTRIBUTE_LIST extension record {}: {error}",
                    entry.record
                ))
            })?;
            let extension = parse_record(bytes, entry.record, boot, volume).ok_or_else(|| {
                Error::Corrupt(format!(
                    "$ATTRIBUTE_LIST reference {} is not a FILE record",
                    entry.record
                ))
            })?;
            if !extension.fixup_ok {
                return Err(Error::Corrupt(format!(
                    "$ATTRIBUTE_LIST extension record {} failed fixup validation",
                    entry.record
                )));
            }
            if extension.sequence != entry.sequence {
                return Err(Error::Corrupt(format!(
                    "$ATTRIBUTE_LIST reference sequence {} does not match extension record {} sequence {}",
                    entry.sequence, entry.record, extension.sequence
                )));
            }
            if extension.base_record == extension.number {
                return Err(Error::Corrupt(format!(
                    "$ATTRIBUTE_LIST ownership cycle: extension record {} points to itself",
                    extension.number
                )));
            }
            if extension.base_record != base.number || extension.base_sequence != base.sequence {
                return Err(Error::Corrupt(format!(
                    "extension record {} has base reference {}:{}; expected {}:{}",
                    extension.number,
                    extension.base_record,
                    extension.base_sequence,
                    base.number,
                    base.sequence
                )));
            }
            records.insert(entry.record, extension);
        }
    }

    let mut groups: BTreeMap<(u32, u16, String), Vec<AttributeListEntry>> = BTreeMap::new();
    for entry in entries {
        if entry.attr_type != ATTR_DATA
            && !(entry.attr_type == ATTR_INDEX_ALLOCATION && entry.name == "$I30")
        {
            continue;
        }
        groups
            .entry((entry.attr_type, entry.id, entry.name.clone()))
            .or_default()
            .push(entry);
    }
    if has_list {
        let listed_extents: HashSet<_> = groups
            .values()
            .flatten()
            .map(|entry| {
                (
                    entry.record,
                    entry.attr_type,
                    entry.id,
                    entry.name.clone(),
                    entry.lowest_vcn,
                )
            })
            .collect();
        for (record_number, record) in &records {
            for extent in &record.nonresident_attributes {
                if extent.attr_type != ATTR_DATA
                    && !(extent.attr_type == ATTR_INDEX_ALLOCATION && extent.name == "$I30")
                {
                    continue;
                }
                let key = (
                    *record_number,
                    extent.attr_type,
                    extent.id,
                    extent.name.clone(),
                    extent.lowest_vcn,
                );
                if !listed_extents.contains(&key) {
                    return Err(Error::Corrupt(format!(
                        "record {record_number} has unlisted non-resident attribute type {:#x}, id {}, name {:?} at VCN {}",
                        extent.attr_type, extent.id, extent.name, extent.lowest_vcn
                    )));
                }
            }
        }
    }

    let mut resolved = base.clone();
    resolved.data = base.data.as_ref().filter(|data| data.resident).cloned();
    resolved.streams = base
        .streams
        .iter()
        .filter(|(_, data)| data.resident)
        .cloned()
        .collect();
    resolved.index_data = None;

    for ((attr_type, id, name), mut group_entries) in groups {
        group_entries.sort_by_key(|entry| entry.lowest_vcn);
        let mut extents = Vec::with_capacity(group_entries.len());
        for entry in group_entries {
            let record = records.get(&entry.record).ok_or_else(|| {
                Error::Corrupt(format!(
                    "$ATTRIBUTE_LIST record {} was not validated",
                    entry.record
                ))
            })?;
            let mut matching = record.nonresident_attributes.iter().filter(|extent| {
                extent.attr_type == attr_type
                    && extent.id == id
                    && extent.name == name
                    && extent.lowest_vcn == entry.lowest_vcn
            });
            let extent = matching.next().ok_or_else(|| {
                Error::Corrupt(format!(
                    "record {} has no attribute type {attr_type:#x}, id {id}, name {name:?} at VCN {}",
                    entry.record, entry.lowest_vcn
                ))
            })?;
            if matching.next().is_some() {
                return Err(Error::Corrupt(format!(
                    "record {} contains duplicate attribute extents for type {attr_type:#x}, id {id}, name {name:?} at VCN {}",
                    entry.record, entry.lowest_vcn
                )));
            }
            extents.push(extent.clone());
        }
        let data = merge_nonresident_extents(extents, boot, volume)?;
        if attr_type == ATTR_DATA {
            if name.is_empty() {
                if resolved.data.is_some() {
                    return Err(Error::Corrupt(
                        "multiple unnamed $DATA attributes are present".into(),
                    ));
                }
                resolved.data = Some(data);
            } else {
                if resolved
                    .streams
                    .iter()
                    .any(|(existing, _)| existing == &name)
                {
                    return Err(Error::Corrupt(format!(
                        "multiple named $DATA streams named {name:?} are present"
                    )));
                }
                resolved.streams.push((name, data));
            }
        } else if resolved.index_data.replace(data).is_some() {
            return Err(Error::Corrupt(
                "multiple non-resident $I30 indexes are present".into(),
            ));
        }
    }
    Ok(resolved)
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
    /// The $DATA attribute's declared real size. Rescue planning must not
    /// substitute the allocated run length for this value.
    declared_size: u64,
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
        let initial_data = parsed.data.as_ref().ok_or_else(|| {
            Error::Corrupt("NTFS MFT record 0 has no initial $DATA extent".into())
        })?;

        // Record 0's first extent is the only mapping available before the MFT
        // can be read. It may be used to reach extension records, but never to
        // claim that the complete MFT has been reconstructed.
        let bootstrap = Self::from_data(src, volume, boot, initial_data, true)?;
        let mut read_bootstrap_record = |index: u64| {
            bootstrap.read_record(index).map_err(|error| {
                Error::Corrupt(format!(
                    "MFT extension record {index} is not readable through the record-0 bootstrap extent: {error}"
                ))
            })
        };
        let resolved =
            resolve_record_attributes(&parsed, src, boot, volume, &mut read_bootstrap_record)?;
        let data = resolved.data.as_ref().ok_or_else(|| {
            Error::Corrupt("NTFS MFT has no reconstructed $DATA attribute".into())
        })?;
        Self::from_data(src, volume, boot, data, false)
    }

    fn from_data(
        src: &'a dyn ReadOnlySource,
        volume: &VolumeRef,
        boot: &NtfsBoot,
        data: &NtfsData,
        allow_partial_bootstrap: bool,
    ) -> Result<Self> {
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
            if data.sparse {
                return Err(Error::unsupported("a sparse NTFS MFT is not supported"));
            }
            let mut expected_vcn = 0u64;
            let mut logical = 0u64;
            let mut runs = data.runs.clone();
            runs.sort_by_key(|run| run.vcn);
            for run in &runs {
                if run.vcn != expected_vcn || run.clusters == 0 {
                    return Err(Error::Corrupt(format!(
                        "NTFS MFT runlist has a gap, overlap, or empty run at VCN {}; expected {expected_vcn}",
                        run.vcn
                    )));
                }
                expected_vcn = expected_vcn
                    .checked_add(run.clusters)
                    .ok_or_else(|| Error::Corrupt("NTFS MFT VCN overflow".into()))?;
                let len = run
                    .clusters
                    .checked_mul(boot.cluster_size)
                    .ok_or_else(|| Error::Corrupt("NTFS MFT run length overflow".into()))?;
                let lcn = run.lcn.ok_or_else(|| {
                    Error::Corrupt("NTFS MFT runlist contains a sparse run".into())
                })?;
                let end = lcn
                    .checked_add(run.clusters)
                    .ok_or_else(|| Error::Corrupt("NTFS MFT run LCN overflow".into()))?;
                if end > boot.cluster_count.min(volume.length / boot.cluster_size) {
                    return Err(Error::Corrupt(
                        "NTFS MFT runlist points outside the volume".into(),
                    ));
                }
                let rel = boot
                    .cluster_offset(lcn)
                    .ok_or_else(|| Error::Corrupt("NTFS MFT run LCN overflow".into()))?;
                let absolute = volume
                    .offset
                    .checked_add(rel)
                    .ok_or_else(|| Error::Corrupt("NTFS MFT run offset overflow".into()))?;
                segments.push(Segment::data(absolute, len));
                logical = logical
                    .checked_add(len)
                    .ok_or_else(|| Error::Corrupt("NTFS MFT mapped size overflow".into()))?;
            }
            if !allow_partial_bootstrap && logical < size {
                return Err(Error::Corrupt(format!(
                    "NTFS MFT runs cover {logical} bytes, less than its declared {size} bytes"
                )));
            }
            if size == 0 {
                size = logical;
            }
        }
        if size == 0 || segments.is_empty() && resident.is_none() {
            return Err(Error::invalid("NTFS MFT is empty"));
        }
        if !allow_partial_bootstrap && size % boot.record_size != 0 {
            return Err(Error::Corrupt(
                "NTFS MFT size is not a multiple of the record size".into(),
            ));
        }
        Ok(Self {
            src,
            segments,
            declared_size: data.real_size,
            size,
            record_size: boot.record_size,
            resident,
        })
    }

    fn record_count(&self) -> u64 {
        self.size / self.record_size
    }

    /// Absolute source ranges covered by the live $MFT data extents. The
    /// extra-found pass excludes these so a record already covered by the
    /// normal MFT scan is never emitted twice.
    fn covered_ranges(&self) -> Vec<(u64, u64)> {
        self.segments
            .iter()
            .filter_map(|segment| match segment {
                Segment::Data { offset, length } => Some((*offset, *length)),
                Segment::Zero { .. } => None,
            })
            .collect()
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

/// One NTFS metadata stream and the exact source ranges selected by its parsed
/// runlist. Extents are absolute offsets in the opened source, not volume-
/// relative offsets. `declared_size` is the $DATA real size; it is never
/// inferred from a file name or from the allocated cluster count.
#[derive(Debug, Clone, serde::Serialize)]
pub struct NtfsMetadataRegion {
    pub name: String,
    pub record: u64,
    pub declared_size: u64,
    pub mapped_size: u64,
    pub resident_in_mft: bool,
    pub extents: Vec<Extent>,
}

/// Read-only NTFS bootstrap/metadata description used by the metadata-first
/// rescue planner. The primary and backup boot extents belong to phase 1;
/// `regions` belongs to phase 2.
#[derive(Debug, Clone, serde::Serialize)]
pub struct NtfsVolumeRescuePlan {
    pub volume_offset: u64,
    pub volume_length: u64,
    pub declared_volume_bytes: u64,
    pub bytes_per_sector: u32,
    pub cluster_size: u64,
    pub mft_record_size: u64,
    pub mft_record_count: u64,
    pub primary_boot: Extent,
    pub backup_boot: Extent,
    pub regions: Vec<NtfsMetadataRegion>,
    pub warnings: Vec<String>,
}

fn metadata_region_from_data(
    name: String,
    record: u64,
    data: &NtfsData,
    boot: &NtfsBoot,
    volume: &VolumeRef,
    source_size: u64,
) -> Result<NtfsMetadataRegion> {
    if data.resident {
        return Ok(NtfsMetadataRegion {
            name,
            record,
            declared_size: data.real_size,
            mapped_size: data.resident_bytes.len() as u64,
            resident_in_mft: true,
            extents: Vec::new(),
        });
    }
    if data.compressed || data.encrypted {
        return Err(Error::unsupported(format!(
            "{name} is compressed or encrypted; its complete metadata mapping is unavailable"
        )));
    }
    if data.sparse {
        return Err(Error::unsupported(format!(
            "{name} is sparse; metadata-first rescue does not infer physical ranges for sparse metadata"
        )));
    }
    if data.initialized_size > data.real_size {
        return Err(Error::Corrupt(format!(
            "{name} has an initialized size larger than its declared data size"
        )));
    }

    let mut runs = data.runs.clone();
    runs.sort_by_key(|run| run.vcn);
    let mut expected_vcn = 0u64;
    let mut mapped = 0u64;
    let mut remaining = data.real_size;
    let mut extents = Vec::with_capacity(runs.len());
    for run in runs {
        if run.vcn != expected_vcn || run.clusters == 0 {
            return Err(Error::Corrupt(format!(
                "{name} runlist has a gap, overlap, or empty run at VCN {}; expected {expected_vcn}",
                run.vcn
            )));
        }
        expected_vcn = expected_vcn
            .checked_add(run.clusters)
            .ok_or_else(|| Error::Corrupt(format!("{name} VCN overflow")))?;
        let run_bytes = run
            .clusters
            .checked_mul(boot.cluster_size)
            .ok_or_else(|| Error::Corrupt(format!("{name} run length overflow")))?;
        mapped = mapped
            .checked_add(run_bytes)
            .ok_or_else(|| Error::Corrupt(format!("{name} mapped size overflow")))?;
        let lcn = run.lcn.ok_or_else(|| {
            Error::unsupported(format!(
                "{name} contains a sparse run with no physical mapping"
            ))
        })?;
        let run_end = lcn
            .checked_add(run.clusters)
            .ok_or_else(|| Error::Corrupt(format!("{name} LCN overflow")))?;
        if run_end > boot.cluster_count.min(volume.length / boot.cluster_size) {
            return Err(Error::Corrupt(format!(
                "{name} runlist points outside the volume at LCN {lcn}"
            )));
        }
        let relative = boot
            .cluster_offset(lcn)
            .ok_or_else(|| Error::Corrupt(format!("{name} LCN overflow")))?;
        let absolute = volume
            .offset
            .checked_add(relative)
            .ok_or_else(|| Error::Corrupt(format!("{name} absolute offset overflow")))?;

        // The allocated run can include cluster slack. Select only the declared
        // data size here; the domain builder performs source-sector alignment.
        let take = run_bytes.min(remaining);
        if take > 0 {
            let end = absolute
                .checked_add(take)
                .ok_or_else(|| Error::Corrupt(format!("{name} extent overflow")))?;
            if end > source_size {
                return Err(Error::Corrupt(format!(
                    "{name} extent {absolute:#x}+{take:#x} lies outside the source"
                )));
            }
            extents.push(Extent::new(absolute, take));
            remaining -= take;
        }
    }
    if mapped < data.real_size || remaining != 0 {
        return Err(Error::Corrupt(format!(
            "{name} runs cover {mapped} bytes, less than its declared {} bytes",
            data.real_size
        )));
    }
    if data.allocated_size != mapped {
        return Err(Error::Corrupt(format!(
            "{name} declares {} allocated bytes but its runs map {mapped}",
            data.allocated_size
        )));
    }
    Ok(NtfsMetadataRegion {
        name,
        record,
        declared_size: data.real_size,
        mapped_size: data.real_size,
        resident_in_mft: false,
        extents,
    })
}

fn required_metadata_region(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    boot: &NtfsBoot,
    mft: &MftReader<'_>,
    record: u64,
    name: &str,
) -> Result<NtfsMetadataRegion> {
    let bytes = mft.read_record(record).map_err(|error| {
        Error::Corrupt(format!(
            "could not read required NTFS {name} record {record}: {error}"
        ))
    })?;
    let parsed = parse_record(bytes, record, boot, volume).ok_or_else(|| {
        Error::Corrupt(format!(
            "required NTFS {name} record {record} is not a FILE record"
        ))
    })?;
    if !parsed.fixup_ok {
        return Err(Error::Corrupt(format!(
            "required NTFS {name} record {record} failed fixup validation"
        )));
    }
    if parsed.base_record != 0 || parsed.base_sequence != 0 {
        return Err(Error::Corrupt(format!(
            "required NTFS {name} record {record} is an attribute extension, not the base system record"
        )));
    }
    let mut read_mft_record = |index| mft.read_record(index);
    let resolved = resolve_record_attributes(&parsed, src, boot, volume, &mut read_mft_record)
        .map_err(|error| {
            Error::Corrupt(format!(
                "could not reconstruct required NTFS {name} record {record}: {error}"
            ))
        })?;
    let data = resolved.data.as_ref().ok_or_else(|| {
        Error::Corrupt(format!(
            "required NTFS {name} record has no unnamed $DATA attribute"
        ))
    })?;
    if data.real_size == 0 {
        return Err(Error::Corrupt(format!(
            "required NTFS {name} stream has a zero declared data size"
        )));
    }
    metadata_region_from_data(name.to_string(), record, data, boot, volume, src.len())
}

/// Parse the NTFS boot sector, complete MFT mapping, and metadata streams used
/// by normal recovery. No range is inferred from a candidate's file size and
/// the MFT is never assumed to be contiguous. Failure to reconstruct bootstrap
/// or required system metadata aborts planning rather than emitting a partial
/// map labelled as complete.
pub fn rescue_metadata(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> Result<NtfsVolumeRescuePlan> {
    let volume_end = volume
        .offset
        .checked_add(volume.length)
        .ok_or_else(|| Error::Corrupt("NTFS volume bounds overflow".into()))?;
    if volume_end > src.len() {
        return Err(Error::Corrupt(format!(
            "NTFS volume {:#x}+{:#x} lies outside the {}-byte source",
            volume.offset,
            volume.length,
            src.len()
        )));
    }
    let boot = NtfsBoot::parse(src, volume)?;
    let mft = MftReader::open(src, volume, &boot)?;
    if mft.resident.is_some() || mft.declared_size == 0 {
        return Err(Error::unsupported(
            "NTFS rescue planning requires a non-resident MFT with a nonzero declared data size",
        ));
    }
    if mft.declared_size > MAX_MFT_RECORDS.saturating_mul(boot.record_size) {
        return Err(Error::unsupported(format!(
            "NTFS MFT has more than {MAX_MFT_RECORDS} records; auxiliary metadata planning would be incomplete"
        )));
    }

    let bootstrap_absolute = volume
        .offset
        .checked_add(
            boot.cluster_offset(boot.mft_lcn)
                .ok_or_else(|| Error::Corrupt("NTFS MFT bootstrap offset overflow".into()))?,
        )
        .ok_or_else(|| Error::Corrupt("NTFS MFT bootstrap absolute offset overflow".into()))?;
    if !matches!(
        mft.segments.first(),
        Some(Segment::Data { offset, .. }) if *offset == bootstrap_absolute
    ) {
        return Err(Error::Corrupt(
            "NTFS MFT runlist does not map its first record at the boot sector's MFT LCN".into(),
        ));
    }

    let mut remaining = mft.declared_size;
    let mut mft_extents = Vec::with_capacity(mft.segments.len());
    for segment in &mft.segments {
        let Segment::Data { offset, length } = segment else {
            return Err(Error::unsupported(
                "NTFS MFT contains a non-physical segment",
            ));
        };
        let take = (*length).min(remaining);
        if take > 0 {
            let end = offset
                .checked_add(take)
                .ok_or_else(|| Error::Corrupt("NTFS MFT extent overflow".into()))?;
            if end > src.len() {
                return Err(Error::Corrupt(
                    "NTFS MFT extent lies outside the opened source".into(),
                ));
            }
            mft_extents.push(Extent::new(*offset, take));
            remaining -= take;
        }
    }
    if remaining != 0 {
        return Err(Error::Corrupt(
            "NTFS MFT runlist ends before its declared data size".into(),
        ));
    }
    let mut regions = vec![NtfsMetadataRegion {
        name: "$MFT".into(),
        record: 0,
        declared_size: mft.declared_size,
        mapped_size: mft.declared_size,
        resident_in_mft: false,
        extents: mft_extents,
    }];
    let mirror = required_metadata_region(src, volume, &boot, &mft, 1, "$MFTMirr")?;
    let mirror_bootstrap = volume
        .offset
        .checked_add(
            boot.cluster_offset(boot.mft_mirror_lcn)
                .ok_or_else(|| Error::Corrupt("NTFS MFTMirr bootstrap offset overflow".into()))?,
        )
        .ok_or_else(|| Error::Corrupt("NTFS MFTMirr absolute offset overflow".into()))?;
    if mirror.resident_in_mft
        || mirror
            .extents
            .first()
            .is_none_or(|extent| extent.offset != mirror_bootstrap)
    {
        return Err(Error::Corrupt(
            "NTFS $MFTMirr runlist does not start at the boot sector's mirror LCN".into(),
        ));
    }
    regions.push(mirror);
    regions.push(required_metadata_region(
        src, volume, &boot, &mft, 2, "$LogFile",
    )?);
    regions.push(required_metadata_region(
        src, volume, &boot, &mft, 6, "$Bitmap",
    )?);

    // A non-resident $ATTRIBUTE_LIST and a directory's $I30 allocation live
    // outside the MFT. Normal record reconstruction and index-slack recovery
    // read them, so include their actual runlists as metadata too. Extension
    // records themselves are already covered by the complete MFT.
    for index in 0..mft.record_count() {
        let bytes = mft.read_record(index).map_err(|error| {
            Error::Corrupt(format!(
                "could not audit MFT record {index} for external metadata runlists: {error}"
            ))
        })?;
        let Some(parsed) = parse_record(bytes, index, &boot, volume) else {
            continue;
        };
        if !parsed.fixup_ok {
            return Err(Error::Corrupt(format!(
                "MFT record {index} failed fixup validation during the external-metadata audit"
            )));
        }
        if index != 0 && (parsed.base_record != 0 || parsed.base_sequence != 0) {
            continue;
        }
        let lists: Vec<_> = parsed
            .nonresident_attributes
            .iter()
            .filter(|attribute| attribute.attr_type == ATTR_ATTRIBUTE_LIST)
            .cloned()
            .collect();
        if !lists.is_empty() {
            if lists.len() != 1 || lists[0].lowest_vcn != 0 {
                return Err(Error::unsupported(format!(
                    "MFT record {index} has a split non-resident $ATTRIBUTE_LIST; complete metadata mapping is unavailable"
                )));
            }
            let list = merge_nonresident_extents(lists, &boot, volume)?;
            if list.real_size > 0 {
                regions.push(metadata_region_from_data(
                    format!("$ATTRIBUTE_LIST[{index}]"),
                    index,
                    &list,
                    &boot,
                    volume,
                    src.len(),
                )?);
            }
        }
        if parsed.is_dir
            && (parsed.attribute_list.is_some() || !parsed.nonresident_attributes.is_empty())
        {
            let mut read_mft_record = |record| mft.read_record(record);
            let resolved =
                resolve_record_attributes(&parsed, src, &boot, volume, &mut read_mft_record)
                    .map_err(|error| {
                        Error::Corrupt(format!(
                            "could not map directory metadata in MFT record {index}: {error}"
                        ))
                    })?;
            if let Some(index_data) = resolved
                .index_data
                .as_ref()
                .filter(|data| data.real_size > 0)
            {
                regions.push(metadata_region_from_data(
                    format!("$I30[{index}]"),
                    index,
                    index_data,
                    &boot,
                    volume,
                    src.len(),
                )?);
            }
        }
    }

    let declared_volume_bytes = boot
        .total_sectors
        .checked_mul(boot.bytes_per_sector as u64)
        .ok_or_else(|| Error::Corrupt("NTFS volume size overflow".into()))?;
    if declared_volume_bytes > volume.length {
        return Err(Error::Corrupt(
            "NTFS boot sector declares bytes beyond the session volume; the backup boot location is not safely mappable".into(),
        ));
    }
    if declared_volume_bytes < boot.bytes_per_sector as u64 {
        return Err(Error::Corrupt(
            "NTFS volume is too small for its backup boot sector".into(),
        ));
    }
    let primary_boot = Extent::new(volume.offset, boot.bytes_per_sector as u64);
    let backup_boot = Extent::new(
        volume
            .offset
            .checked_add(declared_volume_bytes - boot.bytes_per_sector as u64)
            .ok_or_else(|| Error::Corrupt("NTFS backup boot offset overflow".into()))?,
        boot.bytes_per_sector as u64,
    );
    for extent in [primary_boot, backup_boot] {
        if extent.end().is_none_or(|end| end > src.len()) {
            return Err(Error::Corrupt(
                "NTFS boot extent lies outside the opened source".into(),
            ));
        }
    }
    Ok(NtfsVolumeRescuePlan {
        volume_offset: volume.offset,
        volume_length: volume.length,
        declared_volume_bytes,
        bytes_per_sector: boot.bytes_per_sector,
        cluster_size: boot.cluster_size,
        mft_record_size: boot.record_size,
        mft_record_count: mft.record_count(),
        primary_boot,
        backup_boot,
        regions,
        warnings: boot.warnings.clone(),
    })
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
    // Record 6 is addressed through the reconstructed MFT runlist, not by
    // adding 6 * record_size to the first MFT LCN: the MFT itself may be
    // fragmented or described by continuation records.
    let mft = match MftReader::open(src, volume, boot) {
        Ok(mft) => mft,
        Err(_) => return Ok(None),
    };
    let record = match mft.read_record(6) {
        Ok(record) => record,
        Err(_) => return Ok(None),
    };
    let Some(parsed) = parse_record(record, 6, boot, volume) else {
        return Ok(None);
    };
    let mut read_mft_record = |index: u64| mft.read_record(index);
    let parsed = match resolve_record_attributes(&parsed, src, boot, volume, &mut read_mft_record) {
        Ok(parsed) => parsed,
        Err(_) => return Ok(None),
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
/// the confidence label/score. A bitmap that cannot be read is reported as
/// unknown and does not by itself change the classification.
fn assess_cluster_reuse(
    bitmap: &Option<Vec<u8>>,
    data: &NtfsData,
    confidence: &mut Confidence,
    evidence: &mut Vec<EvidenceTag>,
) {
    let Some(bitmap) = bitmap else {
        confidence.reasons.push(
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
        confidence.reasons.push(format!(
            "allocation bitmap marks {reused} of {inspected} inspected data clusters as currently allocated; the clusters were likely reallocated to another object, so recovered bytes may not be the original content",
        ));
        evidence.push(EvidenceTag::AllocationBitmapReused);
        confidence.set_label(ConfidenceLabel::Partial);
        confidence.score = confidence.score.min(45);
    } else if inspected > 0 {
        confidence.reasons.push(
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
        if parsed.attribute_list.is_some() || !parsed.nonresident_attributes.is_empty() {
            let mut read_mft_record = |record: u64| mft.read_record(record);
            match resolve_record_attributes(&parsed, src, &boot, volume, &mut read_mft_record) {
                Ok(complete) => parsed = complete,
                Err(error) => {
                    let warning = format!(
                        "non-resident attribute reconstruction failed; affected streams were withheld: {error}"
                    );
                    summary
                        .warnings
                        .push(format!("MFT record {index}: {warning}"));
                    parsed.warnings.push(warning);
                    parsed.data = parsed.data.as_ref().filter(|data| data.resident).cloned();
                    parsed.streams.retain(|(_, data)| data.resident);
                    parsed.index_data = None;
                }
            }
        }
        let streams = parsed.streams.clone();
        if parsed.is_dir {
            if parsed.in_use {
                summary.live_entries += 1;
            } else {
                summary.deleted_entries += 1;
            }
            // Live directories are where deleted children's $I30 slack most
            // often survives. Scan them even during a deleted-only scan; the
            // scanner emits only validated unused-space entries, not the live
            // directory or its active children.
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
                        candidate.confidence.set_label(ConfidenceLabel::Partial);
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
                    assess_cluster_reuse(&bitmap, d, &mut candidate.confidence, &mut evidence_tags);
                    candidate.confidence.evidence.extend(evidence_tags);
                } else {
                    candidate
                        .confidence
                        .reasons
                        .push("data is described by non-resident runs".into());
                }
                if d.encrypted {
                    candidate.confidence.set_label(ConfidenceLabel::Unverified);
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
                    candidate.confidence.set_label(ConfidenceLabel::Unverified);
                    candidate.confidence.score = 30;
                }
            }
            None => {
                candidate
                    .confidence
                    .reasons
                    .push("no $DATA attribute is present; content cannot be located".into());
                candidate.confidence.set_label(ConfidenceLabel::Unverified);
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
            candidate.confidence.set_label(ConfidenceLabel::Partial);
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
                candidate.confidence.set_label(ConfidenceLabel::Partial);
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
            candidate.confidence.set_label(ConfidenceLabel::Partial);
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

    if options.ntfs_extra_found {
        scan_extra_found(
            src,
            volume,
            &boot,
            &mft.covered_ranges(),
            &summaries,
            options,
            sink,
            &mut summary,
        )?;
    }

    Ok(summary)
}

/// R-Studio/DMDE-style "extra found files" pass. Professional recovery suites
/// scan the raw volume for NTFS FILE records that survive *outside* the live
/// $MFT extent — a moved or extended table, an older MFT location, or a record
/// overwritten into free space. Every hit must pass the same structural
/// validation as the live MFT scan (update-sequence fixup, bounds-checked
/// attribute chain, at least one `$FILE_NAME`), so random data that happens to
/// contain the four-byte magic is never emitted.
///
/// Emitted candidates carry `record_id` `mft-extra:<absolute offset>` and
/// Partial confidence: the record structure is proven, but its place in the
/// volume's history is not, so its data extents may have been reused. The
/// live $MFT extents, the first metadata records at the declared MFT LCN, and
/// the $MFTMirr copy area are excluded so nothing already covered by the
/// normal scan is emitted twice.
fn scan_extra_found(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    boot: &NtfsBoot,
    mft_ranges: &[(u64, u64)],
    summaries: &HashMap<u64, RecordSummary>,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
    summary: &mut FsSummary,
) -> Result<()> {
    const CHUNK: u64 = 4 * 1024 * 1024;
    let record_size = boot.record_size as usize;

    // Excluded absolute ranges: the live $MFT extents, the first metadata
    // records at the declared MFT LCN (covers a resident $MFT and the records
    // the live scan never emits as user data), and the $MFTMirr area.
    let mut excluded: Vec<(u64, u64)> = mft_ranges.to_vec();
    if let Some(rel) = boot.cluster_offset(boot.mft_lcn) {
        excluded.push((
            volume.offset.saturating_add(rel),
            boot.record_size.saturating_mul(16).min(volume.length),
        ));
    }
    if boot.mft_mirror_lcn < boot.cluster_count {
        if let Some(rel) = boot.cluster_offset(boot.mft_mirror_lcn) {
            excluded.push((
                volume.offset.saturating_add(rel),
                boot.record_size.saturating_mul(16).min(volume.length),
            ));
        }
    }
    let in_excluded = |abs: u64| {
        excluded
            .iter()
            .any(|(start, len)| abs >= *start && abs < start.saturating_add(*len))
    };

    // Deduplicate orphan copies of the same record (name, sequence, size):
    // an old MFT fragment and a leftover mirror copy must not be emitted twice.
    let mut seen: HashSet<(String, u16, u64)> = HashSet::new();
    let mut emitted = 0u64;
    let mut hits = 0u64;
    let mut pos = 0u64;
    while pos < volume.length {
        if options.is_cancelled() {
            break;
        }
        if summary.emitted as usize >= options.max_candidates {
            summary.truncated = true;
            break;
        }
        // Read a little past the chunk so a record straddling the boundary is
        // still fully covered by this iteration's buffer; hits at or beyond
        // `chunk_end` are left to the next (overlapping) iteration.
        let take = CHUNK.saturating_add(3).min(volume.length - pos);
        let buf = match src.read_vec(volume.offset + pos, take) {
            Ok(b) => b,
            Err(e) => {
                summary.warnings.push(format!(
                    "extra-found scan could not read volume region {:#x}: {e}",
                    volume.offset + pos
                ));
                break;
            }
        };
        let chunk_end = pos.saturating_add(CHUNK).min(volume.length);
        for found in memchr::memmem::find_iter(&buf, b"FILE") {
            let rel = pos + found as u64;
            if rel >= chunk_end {
                // This hit lies in the next chunk's window; the overlapping
                // re-read there picks it up.
                break;
            }
            if rel + record_size as u64 > volume.length {
                continue;
            }
            if in_excluded(volume.offset + rel) {
                continue;
            }
            hits += 1;
            let mut record = vec![0u8; record_size];
            if src.read_exact_at(volume.offset + rel, &mut record).is_err() {
                continue;
            }
            let Some(parsed) = parse_record(record, 0, boot, volume) else {
                continue;
            };
            // Only self-contained base records with a validated fixup and a
            // real name are candidates. `$`-prefixed names are NTFS metadata
            // objects, not user files.
            if !parsed.fixup_ok || parsed.base_record != 0 {
                continue;
            }
            let Some(primary) = parsed.primary_name() else {
                continue;
            };
            if primary.name.is_empty() || primary.name.starts_with('$') {
                continue;
            }
            if parsed.in_use && !options.include_live {
                continue;
            }
            let key = (primary.name.clone(), parsed.sequence, primary.real_size);
            if !seen.insert(key) {
                continue;
            }

            let mut path_memo: HashMap<u64, String> = HashMap::new();
            let mut visiting = HashSet::new();
            let (parent_path, cycle) =
                resolve_parent_path(primary.parent, summaries, &mut path_memo, &mut visiting);
            let mut reasons = vec![
                "FILE record found outside the live $MFT extent (extra found)".to_string(),
                "update-sequence fixup validated".to_string(),
            ];
            if cycle {
                reasons.push("the parent chain contains a cycle; recovered path is empty".into());
            }
            let mut candidate = Candidate::new(
                primary.name.clone(),
                primary.real_size,
                format_from_name(&primary.name),
                DataLocation::None,
                RecoveryMethod::MetadataOnly,
                Confidence::new(ConfidenceLabel::Partial, 48, reasons),
                "ntfs",
            );
            candidate.path = parent_path;
            candidate.state = if parsed.in_use {
                EntryState::Live
            } else {
                EntryState::Deleted
            };
            candidate.volume_offset = volume.offset;
            candidate.record_id = Some(format!("mft-extra:{:#x}", volume.offset + rel));
            candidate
                .validation
                .push("extra-found FILE record passed structural validation".into());

            match &parsed.data {
                Some(d) => {
                    candidate.size = d.real_size;
                    let (location, data_complete, note) = data_location(d, boot, volume);
                    candidate.data = location;
                    candidate.complete = data_complete;
                    if let Some(note) = note {
                        candidate.confidence.reasons.push(note);
                        if !candidate.data.is_none() {
                            candidate.confidence.score = candidate.confidence.score.min(62);
                        }
                    }
                    if d.resident {
                        candidate
                            .confidence
                            .reasons
                            .push("data is resident inside the orphan record".into());
                    }
                    if d.encrypted {
                        candidate.confidence.set_label(ConfidenceLabel::Unverified);
                        candidate.confidence.score = 25;
                        candidate.complete = false;
                    }
                }
                None => {
                    candidate
                        .confidence
                        .reasons
                        .push("no $DATA attribute is present; content cannot be located".into());
                    candidate.confidence.set_label(ConfidenceLabel::Unverified);
                    candidate.confidence.score = 25;
                    candidate.complete = primary.real_size == 0;
                }
            }

            sink.emit(candidate)?;
            summary.emitted += 1;
            emitted += 1;
        }
        pos = pos.saturating_add(CHUNK);
    }
    if emitted > 0 {
        summary.warnings.push(format!(
            "extra-found scan examined {hits} FILE signature(s) outside the live $MFT and emitted {emitted} orphan record candidate(s)"
        ));
    }
    Ok(())
}

fn case_insensitive_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reconstruction_boot() -> NtfsBoot {
        NtfsBoot {
            bytes_per_sector: 512,
            sectors_per_cluster: 1,
            cluster_size: 512,
            total_sectors: 100,
            cluster_count: 100,
            mft_lcn: 10,
            mft_mirror_lcn: 3,
            record_size: 1024,
            index_record_size: 1024,
            serial: 1,
            warnings: Vec::new(),
        }
    }

    fn reconstruction_volume() -> VolumeRef {
        VolumeRef::new(0, 100 * 512)
    }

    fn byte_built_resident_attribute(attr_type: u32, id: u16, value: &[u8]) -> Vec<u8> {
        let value_offset = 24usize;
        let length = (value_offset + value.len() + 7) & !7;
        let mut attr = vec![0u8; length];
        attr[0..4].copy_from_slice(&attr_type.to_le_bytes());
        attr[4..8].copy_from_slice(&(length as u32).to_le_bytes());
        attr[14..16].copy_from_slice(&id.to_le_bytes());
        attr[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
        attr[20..22].copy_from_slice(&(value_offset as u16).to_le_bytes());
        attr[value_offset..value_offset + value.len()].copy_from_slice(value);
        attr
    }

    fn byte_built_nonresident_attribute(
        attr_type: u32,
        id: u16,
        name: &str,
        lowest_vcn: u64,
        highest_vcn: u64,
        allocated_size: u64,
        real_size: u64,
        initialized_size: u64,
        mapping_pairs: &[u8],
    ) -> Vec<u8> {
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = name_units.len() * 2;
        let mapping_offset = (64 + name_bytes + 7) & !7;
        let length = (mapping_offset + mapping_pairs.len() + 1 + 7) & !7;
        let mut attr = vec![0u8; length];
        attr[0..4].copy_from_slice(&attr_type.to_le_bytes());
        attr[4..8].copy_from_slice(&(length as u32).to_le_bytes());
        attr[8] = 1;
        attr[9] = name_units.len() as u8;
        attr[10..12].copy_from_slice(&64u16.to_le_bytes());
        attr[14..16].copy_from_slice(&id.to_le_bytes());
        attr[16..24].copy_from_slice(&lowest_vcn.to_le_bytes());
        attr[24..32].copy_from_slice(&highest_vcn.to_le_bytes());
        attr[32..34].copy_from_slice(&(mapping_offset as u16).to_le_bytes());
        attr[40..48].copy_from_slice(&allocated_size.to_le_bytes());
        attr[48..56].copy_from_slice(&real_size.to_le_bytes());
        attr[56..64].copy_from_slice(&initialized_size.to_le_bytes());
        for (index, unit) in name_units.iter().enumerate() {
            attr[64 + index * 2..66 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        attr[mapping_offset..mapping_offset + mapping_pairs.len()].copy_from_slice(mapping_pairs);
        // The zero-filled byte after mapping_pairs is the required terminator.
        attr
    }

    fn byte_built_file_record(
        number: u64,
        sequence: u16,
        base_reference: Option<(u64, u16)>,
        attributes: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut record = vec![0u8; 1024];
        record[0..4].copy_from_slice(b"FILE");
        record[4..6].copy_from_slice(&48u16.to_le_bytes());
        record[6..8].copy_from_slice(&3u16.to_le_bytes());
        record[16..18].copy_from_slice(&sequence.to_le_bytes());
        record[20..22].copy_from_slice(&56u16.to_le_bytes());
        record[22..24].copy_from_slice(&1u16.to_le_bytes());
        record[44..48].copy_from_slice(&(number as u32).to_le_bytes());
        if let Some((base, base_sequence)) = base_reference {
            let reference = base | ((base_sequence as u64) << 48);
            record[32..40].copy_from_slice(&reference.to_le_bytes());
        }
        let mut at = 56usize;
        for attr in attributes {
            assert_eq!(attr.len() % 8, 0);
            assert!(at + attr.len() + 8 <= record.len());
            record[at..at + attr.len()].copy_from_slice(attr);
            at += attr.len();
        }
        record[at..at + 4].copy_from_slice(&ATTR_END.to_le_bytes());
        record[24..28].copy_from_slice(&((at + 8) as u32).to_le_bytes());

        let update_sequence = 0x6c91u16;
        record[48..50].copy_from_slice(&update_sequence.to_le_bytes());
        for sector in 1..3usize {
            let sector_end = sector * 512 - 2;
            let original = [record[sector_end], record[sector_end + 1]];
            record[48 + sector * 2..50 + sector * 2].copy_from_slice(&original);
            record[sector_end..sector_end + 2].copy_from_slice(&update_sequence.to_le_bytes());
        }
        record
    }

    fn list_entry(
        attr_type: u32,
        id: u16,
        name: &str,
        lowest_vcn: u64,
        record: u64,
        sequence: u16,
    ) -> AttributeListEntry {
        AttributeListEntry {
            attr_type,
            lowest_vcn,
            record,
            sequence,
            id,
            name: name.to_string(),
        }
    }

    fn byte_built_attribute_list(entries: &[AttributeListEntry]) -> Vec<u8> {
        let mut value = Vec::new();
        for entry in entries {
            let name_units: Vec<u16> = entry.name.encode_utf16().collect();
            let length = (26 + name_units.len() * 2 + 7) & !7;
            let start = value.len();
            value.resize(start + length, 0);
            let bytes = &mut value[start..start + length];
            bytes[0..4].copy_from_slice(&entry.attr_type.to_le_bytes());
            bytes[4..6].copy_from_slice(&(length as u16).to_le_bytes());
            bytes[6] = name_units.len() as u8;
            bytes[7] = 26;
            bytes[8..16].copy_from_slice(&entry.lowest_vcn.to_le_bytes());
            let reference = entry.record | ((entry.sequence as u64) << 48);
            bytes[16..24].copy_from_slice(&reference.to_le_bytes());
            bytes[24..26].copy_from_slice(&entry.id.to_le_bytes());
            for (index, unit) in name_units.iter().enumerate() {
                bytes[26 + index * 2..28 + index * 2].copy_from_slice(&unit.to_le_bytes());
            }
        }
        value
    }

    fn split_data_entries(
        continuation_vcn: u64,
        extension_sequence: u16,
    ) -> Vec<AttributeListEntry> {
        vec![
            list_entry(ATTR_DATA, 5, "", 0, 40, 7),
            list_entry(ATTR_DATA, 5, "", continuation_vcn, 41, extension_sequence),
        ]
    }

    fn split_data_base_record(entries: &[AttributeListEntry]) -> Vec<u8> {
        let list = byte_built_attribute_list(entries);
        byte_built_file_record(
            40,
            7,
            None,
            &[
                byte_built_resident_attribute(ATTR_ATTRIBUTE_LIST, 1, &list),
                // Two clusters at LCN 10; the complete stream is four clusters.
                byte_built_nonresident_attribute(
                    ATTR_DATA,
                    5,
                    "",
                    0,
                    1,
                    4 * 512,
                    4 * 512,
                    4 * 512,
                    &[0x11, 0x02, 0x0A],
                ),
            ],
        )
    }

    fn split_data_extension_record(
        number: u64,
        sequence: u16,
        base_reference: (u64, u16),
        continuation_vcn: u64,
    ) -> Vec<u8> {
        byte_built_file_record(
            number,
            sequence,
            Some(base_reference),
            &[
                // LCN deltas restart in each extent: two clusters at LCN 20.
                byte_built_nonresident_attribute(
                    ATTR_DATA,
                    5,
                    "",
                    continuation_vcn,
                    continuation_vcn + 1,
                    0,
                    0,
                    0,
                    &[0x11, 0x02, 0x14],
                ),
            ],
        )
    }

    fn resolve_byte_built_record(
        source: &crate::source::BufferSource,
        base_bytes: Vec<u8>,
        extensions: &[(u64, Vec<u8>)],
    ) -> Result<ParsedRecord> {
        let boot = reconstruction_boot();
        let volume = reconstruction_volume();
        let base = parse_record(base_bytes, 40, &boot, &volume).unwrap();
        let mut read_record = |number: u64| {
            extensions
                .iter()
                .find(|(record, _)| *record == number)
                .map(|(_, bytes)| bytes.clone())
                .ok_or_else(|| Error::Corrupt(format!("missing test record {number}")))
        };
        resolve_record_attributes(&base, source, &boot, &volume, &mut read_record)
    }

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

    /// Build a boot-only NTFS fixture: a valid primary boot sector at offset 0
    /// and an identical backup boot sector in the volume's last sector. Only
    /// the boot geometry is populated; the MFT is not needed for parse tests.
    fn boot_only_fixture(
        bytes_per_sector: u16,
        sectors_per_cluster: u8,
        total_sectors: u64,
    ) -> (Vec<u8>, VolumeRef) {
        let bps = bytes_per_sector as u64;
        let volume_bytes = (total_sectors * bps) as usize;
        let volume = VolumeRef::new(0, volume_bytes as u64);
        let mut image = vec![0u8; volume_bytes];
        let backup_off = volume_bytes - bytes_per_sector as usize;
        for boot_off in [0usize, backup_off] {
            image[boot_off..boot_off + 3].copy_from_slice(&[0xEB, 0x52, 0x90]);
            image[boot_off + 3..boot_off + 11].copy_from_slice(b"NTFS    ");
            image[boot_off + 11..boot_off + 13].copy_from_slice(&bytes_per_sector.to_le_bytes());
            image[boot_off + 13] = sectors_per_cluster;
            image[boot_off + 40..boot_off + 48].copy_from_slice(&total_sectors.to_le_bytes());
            image[boot_off + 48..boot_off + 56].copy_from_slice(&10u64.to_le_bytes()); // $MFT LCN
            image[boot_off + 56..boot_off + 64].copy_from_slice(&60u64.to_le_bytes()); // mirror LCN
            image[boot_off + 64] = (-10i8) as u8; // 1024-byte MFT records
            image[boot_off + 68] = 1; // index record size = cluster
            image[boot_off + 72..boot_off + 80].copy_from_slice(&0xDEAD_BEEF_u64.to_le_bytes());
            image[boot_off + 510..boot_off + 512].copy_from_slice(&[0x55, 0xAA]);
        }
        (image, volume)
    }

    #[test]
    fn ntfs_parse_uses_backup_when_primary_damaged() {
        let (mut image, volume) = boot_only_fixture(512, 1, 160);
        // Corrupt the primary boot sector only; the backup stays valid.
        for b in image[..512].iter_mut() {
            *b = 0xFF;
        }
        let src = crate::source::BufferSource::new(image);
        let boot = NtfsBoot::parse(&src, &volume).unwrap();
        assert_eq!(boot.bytes_per_sector, 512);
        assert_eq!(boot.serial, 0xDEAD_BEEF);
        assert!(
            boot.warnings
                .iter()
                .any(|w| w.contains("backup boot sector")),
            "expected a backup-recovery warning, got {:?}",
            boot.warnings
        );
    }

    #[test]
    fn ntfs_parse_fails_closed_without_backup() {
        let (mut image, volume) = boot_only_fixture(512, 1, 160);
        // Corrupt both the primary and the backup boot sector.
        for b in image[..512].iter_mut() {
            *b = 0xFF;
        }
        let backup_off = volume.length as usize - 512;
        for b in image[backup_off..].iter_mut() {
            *b = 0xFF;
        }
        let src = crate::source::BufferSource::new(image);
        assert!(
            NtfsBoot::parse(&src, &volume).is_err(),
            "damaged primary and backup must fail closed"
        );
    }

    #[test]
    fn ntfs_parse_locates_backup_for_larger_sector_size() {
        // 4096-byte sectors: the backup is the last 4096-byte sector, so the
        // trial must not mistake the last 512 bytes for it.
        let (mut image, volume) = boot_only_fixture(4096, 1, 20);
        // Corrupt the primary boot sector (first 512 bytes hold the BPB).
        for b in image[..512].iter_mut() {
            *b = 0xFF;
        }
        let src = crate::source::BufferSource::new(image);
        let boot = NtfsBoot::parse(&src, &volume).unwrap();
        assert_eq!(boot.bytes_per_sector, 4096);
        assert!(boot.warnings.iter().any(|w| w.contains("backup")));
    }

    #[test]
    fn ntfs_parse_healthy_primary_never_touches_backup() {
        let (image, volume) = boot_only_fixture(512, 1, 160);
        let src = crate::source::BufferSource::new(image);
        let boot = NtfsBoot::parse(&src, &volume).unwrap();
        assert_eq!(boot.bytes_per_sector, 512);
        assert!(
            boot.warnings.is_empty(),
            "a healthy primary must not emit a backup-recovery warning"
        );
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
        let entries = parse_attribute_list(&value).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].attr_type, ATTR_DATA);
        assert_eq!(entries[0].record, 30);
        assert_eq!(entries[0].name, String::new());
        assert_eq!(entries[1].attr_type, ATTR_DATA);
        assert_eq!(entries[1].record, 31);
        assert_eq!(entries[1].name, "secret");
        // Garbage is rejected without panicking.
        assert!(parse_attribute_list(&[0u8; 10]).is_err());
        assert!(parse_attribute_list(&[0xFFu8; 64]).is_err());
    }

    #[test]
    fn multi_record_data_merges_matching_extents_and_reads_split_bytes() {
        let mut image = vec![0u8; 100 * 512];
        image[10 * 512..12 * 512].fill(0xA1);
        image[20 * 512..22 * 512].fill(0xB2);
        let source = crate::source::BufferSource::new(image);
        let base = split_data_base_record(&split_data_entries(2, 9));
        let extension = split_data_extension_record(41, 9, (40, 7), 2);
        let resolved = resolve_byte_built_record(&source, base, &[(41, extension)]).unwrap();
        let data = resolved.data.unwrap();
        assert_eq!(data.real_size, 4 * 512);
        assert_eq!(data.runs.len(), 2);
        assert_eq!((data.runs[0].vcn, data.runs[0].lcn), (0, Some(10)));
        assert_eq!((data.runs[1].vcn, data.runs[1].lcn), (2, Some(20)));

        let (segments, complete, note) =
            segments_from_data(&data, &reconstruction_boot(), &reconstruction_volume());
        assert!(complete);
        assert!(note.is_none());
        let bytes = read_segments(&source, &segments, 0, 4 * 512).unwrap();
        assert_eq!(&bytes[..2 * 512], &[0xA1; 2 * 512]);
        assert_eq!(&bytes[2 * 512..], &[0xB2; 2 * 512]);
    }

    #[test]
    fn multi_record_data_rejects_vcn_gaps() {
        let source = crate::source::BufferSource::new(vec![0u8; 100 * 512]);
        let base = split_data_base_record(&split_data_entries(3, 9));
        let extension = split_data_extension_record(41, 9, (40, 7), 3);
        let error = resolve_byte_built_record(&source, base, &[(41, extension)]).unwrap_err();
        assert!(format!("{error}").contains("gap"), "{error}");
    }

    #[test]
    fn multi_record_data_rejects_duplicate_list_entries() {
        let source = crate::source::BufferSource::new(vec![0u8; 100 * 512]);
        let mut entries = split_data_entries(2, 9);
        entries.push(entries[1].clone());
        let base = split_data_base_record(&entries);
        let extension = split_data_extension_record(41, 9, (40, 7), 2);
        let error = resolve_byte_built_record(&source, base, &[(41, extension)]).unwrap_err();
        assert!(format!("{error}").contains("duplicate"), "{error}");
    }

    #[test]
    fn multi_record_data_rejects_overlapping_extents() {
        let source = crate::source::BufferSource::new(vec![0u8; 100 * 512]);
        let mut entries = split_data_entries(2, 9);
        entries.push(list_entry(ATTR_DATA, 5, "", 2, 42, 4));
        let base = split_data_base_record(&entries);
        let first = split_data_extension_record(41, 9, (40, 7), 2);
        let second = split_data_extension_record(42, 4, (40, 7), 2);
        let error =
            resolve_byte_built_record(&source, base, &[(41, first), (42, second)]).unwrap_err();
        let message = format!("{error}");
        assert!(
            message.contains("overlap") || message.contains("duplicate"),
            "{error}"
        );
    }

    #[test]
    fn multi_record_data_rejects_ownership_cycles() {
        let source = crate::source::BufferSource::new(vec![0u8; 100 * 512]);
        let base = split_data_base_record(&split_data_entries(2, 9));
        let extension = split_data_extension_record(41, 9, (41, 9), 2);
        let error = resolve_byte_built_record(&source, base, &[(41, extension)]).unwrap_err();
        assert!(format!("{error}").contains("cycle"), "{error}");
    }

    #[test]
    fn multi_record_data_rejects_wrong_reference_sequence() {
        let source = crate::source::BufferSource::new(vec![0u8; 100 * 512]);
        let base = split_data_base_record(&split_data_entries(2, 8));
        let extension = split_data_extension_record(41, 9, (40, 7), 2);
        let error = resolve_byte_built_record(&source, base, &[(41, extension)]).unwrap_err();
        assert!(format!("{error}").contains("sequence"), "{error}");
    }

    #[test]
    fn multi_record_data_rejects_wrong_base_reference() {
        let source = crate::source::BufferSource::new(vec![0u8; 100 * 512]);
        let base = split_data_base_record(&split_data_entries(2, 9));
        let extension = split_data_extension_record(41, 9, (39, 7), 2);
        let error = resolve_byte_built_record(&source, base, &[(41, extension)]).unwrap_err();
        assert!(format!("{error}").contains("base reference"), "{error}");
    }

    #[test]
    fn nonresident_runs_outside_the_volume_are_rejected() {
        let boot = reconstruction_boot();
        let volume = reconstruction_volume();
        let attr = byte_built_nonresident_attribute(
            ATTR_DATA,
            5,
            "",
            0,
            0,
            512,
            512,
            512,
            &[0x11, 0x01, 0x64],
        );
        assert!(
            parse_nonresident_attribute(&attr, ATTR_DATA, String::new(), &boot, &volume, 40)
                .is_none()
        );
        let record = byte_built_file_record(40, 7, None, &[attr]);
        let parsed = parse_record(record, 40, &boot, &volume).unwrap();
        assert!(parsed.data.is_none());
        assert!(parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("could not be parsed")));
    }

    #[test]
    fn nonresident_attribute_list_is_read_with_a_bounded_complete_mapping() {
        let entries = split_data_entries(2, 9);
        let list = byte_built_attribute_list(&entries);
        let mut image = vec![0u8; 100 * 512];
        image[8 * 512..8 * 512 + list.len()].copy_from_slice(&list);
        let source = crate::source::BufferSource::new(image);
        let base = byte_built_file_record(
            40,
            7,
            None,
            &[
                byte_built_nonresident_attribute(
                    ATTR_ATTRIBUTE_LIST,
                    1,
                    "",
                    0,
                    0,
                    512,
                    list.len() as u64,
                    list.len() as u64,
                    &[0x11, 0x01, 0x08],
                ),
                byte_built_nonresident_attribute(
                    ATTR_DATA,
                    5,
                    "",
                    0,
                    1,
                    4 * 512,
                    4 * 512,
                    4 * 512,
                    &[0x11, 0x02, 0x0A],
                ),
            ],
        );
        let extension = split_data_extension_record(41, 9, (40, 7), 2);
        let resolved = resolve_byte_built_record(&source, base, &[(41, extension)]).unwrap();
        assert_eq!(resolved.data.unwrap().runs.len(), 2);

        let oversized = byte_built_file_record(
            40,
            7,
            None,
            &[byte_built_nonresident_attribute(
                ATTR_ATTRIBUTE_LIST,
                1,
                "",
                0,
                0,
                512,
                MAX_ATTRIBUTE_LIST_BYTES + 1,
                MAX_ATTRIBUTE_LIST_BYTES + 1,
                &[0x11, 0x01, 0x08],
            )],
        );
        let error = resolve_byte_built_record(&source, oversized, &[]).unwrap_err();
        assert!(format!("{error}").contains("safe read limit"), "{error}");
    }

    #[test]
    fn split_mft_runlist_reads_fragmented_bitmap_record() {
        let mut image = vec![0u8; 100 * 512];
        let mft_entries = vec![
            list_entry(ATTR_DATA, 2, "", 0, 0, 1),
            list_entry(ATTR_DATA, 2, "", 8, 1, 1),
        ];
        let mft_list = byte_built_attribute_list(&mft_entries);
        let record0 = byte_built_file_record(
            0,
            1,
            None,
            &[
                byte_built_resident_attribute(ATTR_ATTRIBUTE_LIST, 1, &mft_list),
                byte_built_nonresident_attribute(
                    ATTR_DATA,
                    2,
                    "",
                    0,
                    7,
                    8 * 1024,
                    8 * 1024,
                    8 * 1024,
                    &[0x11, 0x08, 0x0A],
                ),
            ],
        );
        let record1 = byte_built_file_record(
            1,
            1,
            Some((0, 1)),
            &[byte_built_nonresident_attribute(
                ATTR_DATA,
                2,
                "",
                8,
                15,
                0,
                0,
                0,
                &[0x11, 0x08, 0x1E],
            )],
        );
        let bitmap = [0x5A, 0xC3, 0x00, 0xFF];
        let record6 = byte_built_file_record(
            6,
            1,
            None,
            &[byte_built_resident_attribute(ATTR_DATA, 1, &bitmap)],
        );
        image[10 * 512..10 * 512 + 1024].copy_from_slice(&record0);
        image[12 * 512..12 * 512 + 1024].copy_from_slice(&record1);
        // Logical record 6 is in the second MFT extent, not at first_lcn + 6.
        image[34 * 512..34 * 512 + 1024].copy_from_slice(&record6);
        let source = crate::source::BufferSource::new(image);
        let boot = reconstruction_boot();
        let volume = reconstruction_volume();
        let mft = MftReader::open(&source, &volume, &boot).unwrap();
        assert_eq!(mft.record_count(), 8);
        assert_eq!(
            mft.segments,
            vec![
                Segment::data(10 * 512, 8 * 512),
                Segment::data(30 * 512, 8 * 512),
            ]
        );
        assert_eq!(mft.read_record(6).unwrap(), record6);
        assert_eq!(
            read_volume_bitmap(&source, &volume, &boot).unwrap(),
            Some(bitmap.to_vec())
        );
    }

    /// Independently byte-built NTFS geometry for rescue planning. The MFT has
    /// two discontinuous runs, its continuation lives in record 16, and the
    /// volume starts at a nonzero source offset. Required system streams have
    /// different declared and allocated sizes where that distinction matters.
    fn independent_rescue_fixture() -> (Vec<u8>, VolumeRef) {
        const VOLUME_OFFSET: usize = 4096;
        const VOLUME_CLUSTERS: usize = 160;
        const VOLUME_BYTES: usize = VOLUME_CLUSTERS * 512;
        const MFT_RECORDS: usize = 32;
        let volume = VolumeRef::new(VOLUME_OFFSET as u64, VOLUME_BYTES as u64);
        let mut image = vec![0u8; VOLUME_OFFSET + VOLUME_BYTES + 4096];
        image[..VOLUME_OFFSET].fill(0xA7);
        let boot_at = VOLUME_OFFSET;
        image[boot_at..boot_at + 3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        image[boot_at + 3..boot_at + 11].copy_from_slice(b"NTFS    ");
        image[boot_at + 11..boot_at + 13].copy_from_slice(&512u16.to_le_bytes());
        image[boot_at + 13] = 1;
        image[boot_at + 40..boot_at + 48].copy_from_slice(&(VOLUME_CLUSTERS as u64).to_le_bytes());
        image[boot_at + 48..boot_at + 56].copy_from_slice(&10u64.to_le_bytes());
        image[boot_at + 56..boot_at + 64].copy_from_slice(&60u64.to_le_bytes());
        image[boot_at + 64] = (-10i8) as u8;
        image[boot_at + 68] = 1;
        image[boot_at + 72..boot_at + 80].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        image[boot_at + 510..boot_at + 512].copy_from_slice(&[0x55, 0xAA]);
        let backup_at = VOLUME_OFFSET + VOLUME_BYTES - 512;
        image.copy_within(boot_at..boot_at + 512, backup_at);

        let mft_entries = vec![
            list_entry(ATTR_DATA, 2, "", 0, 0, 1),
            list_entry(ATTR_DATA, 2, "", 40, 16, 1),
        ];
        let mft_list = byte_built_attribute_list(&mft_entries);
        let record0 = byte_built_file_record(
            0,
            1,
            None,
            &[
                byte_built_resident_attribute(ATTR_ATTRIBUTE_LIST, 1, &mft_list),
                byte_built_nonresident_attribute(
                    ATTR_DATA,
                    2,
                    "",
                    0,
                    39,
                    (MFT_RECORDS * 1024) as u64,
                    (MFT_RECORDS * 1024) as u64,
                    (MFT_RECORDS * 1024) as u64,
                    &[0x11, 0x28, 0x0A], // 40 clusters at LCN 10
                ),
            ],
        );
        let record16 = byte_built_file_record(
            16,
            1,
            Some((0, 1)),
            &[byte_built_nonresident_attribute(
                ATTR_DATA,
                2,
                "",
                40,
                63,
                0,
                0,
                0,
                &[0x11, 0x18, 0x64], // 24 clusters at LCN 100
            )],
        );
        let mirror = byte_built_file_record(
            1,
            1,
            None,
            &[byte_built_nonresident_attribute(
                ATTR_DATA,
                1,
                "",
                0,
                7,
                4096,
                4096,
                4096,
                &[0x11, 0x08, 0x3C], // eight clusters at LCN 60
            )],
        );
        let logfile = byte_built_file_record(
            2,
            1,
            None,
            &[byte_built_nonresident_attribute(
                ATTR_DATA,
                1,
                "",
                0,
                1,
                1024,
                1024,
                1024,
                &[0x11, 0x02, 0x46], // two clusters at LCN 70
            )],
        );
        let bitmap = byte_built_file_record(
            6,
            1,
            None,
            &[byte_built_nonresident_attribute(
                ATTR_DATA,
                1,
                "",
                0,
                0,
                512,
                20,
                20,
                &[0x11, 0x01, 0x4B], // one cluster at LCN 75, only 20 data bytes
            )],
        );
        let write_logical_record = |image: &mut [u8], index: usize, record: &[u8]| {
            let relative = if index < 20 {
                10 * 512 + index * 1024
            } else {
                100 * 512 + (index - 20) * 1024
            };
            let at = VOLUME_OFFSET + relative;
            image[at..at + 1024].copy_from_slice(record);
        };
        for (index, record) in [
            (0, record0),
            (1, mirror),
            (2, logfile),
            (16, record16),
            (6, bitmap),
        ] {
            write_logical_record(&mut image, index, &record);
        }
        (image, volume)
    }

    #[test]
    fn rescue_plan_uses_fragmented_runlists_and_absolute_volume_offsets() {
        let (image, volume) = independent_rescue_fixture();
        let source = crate::source::BufferSource::new(image);
        let metadata = rescue_metadata(&source, &volume).unwrap();
        assert_eq!(metadata.volume_offset, 4096);
        assert_eq!(metadata.mft_record_count, 32);
        assert_eq!(metadata.regions[0].name, "$MFT");
        assert_eq!(metadata.regions[0].declared_size, 32 * 1024);
        assert_eq!(
            metadata.regions[0].extents,
            vec![
                Extent::new(4096 + 10 * 512, 40 * 512),
                Extent::new(4096 + 100 * 512, 24 * 512),
            ]
        );
        let mirror = metadata
            .regions
            .iter()
            .find(|region| region.name == "$MFTMirr")
            .unwrap();
        assert_eq!(mirror.extents, vec![Extent::new(4096 + 60 * 512, 4096)]);
        let bitmap = metadata
            .regions
            .iter()
            .find(|region| region.name == "$Bitmap")
            .unwrap();
        assert_eq!(bitmap.declared_size, 20);
        assert_eq!(bitmap.extents, vec![Extent::new(4096 + 75 * 512, 20)]);
        assert!(metadata
            .regions
            .iter()
            .any(|region| region.name == "$LogFile"));

        let mut builder = crate::rescue_domain::RescuePlanBuilder::new(&source).unwrap();
        builder.add_ntfs_volume(&source, 7, &volume).unwrap();
        let mut overlapping = Candidate::new(
            "overlap.bin",
            100,
            "bin",
            DataLocation::raw(4096 + 70 * 512 + 100, 100),
            RecoveryMethod::Metadata,
            Confidence::new(ConfidenceLabel::Likely, 50, Vec::new()),
            "independent-fixture",
        );
        overlapping.id = 90;
        builder.add_candidate(&overlapping).unwrap();
        let mut separate = Candidate::new(
            "separate.bin",
            600,
            "bin",
            DataLocation::raw(4096 + 140 * 512, 600),
            RecoveryMethod::Metadata,
            Confidence::new(ConfidenceLabel::Likely, 50, Vec::new()),
            "independent-fixture",
        );
        separate.id = 91;
        builder.add_candidate(&separate).unwrap();
        let mut resident = Candidate::new(
            "resident.txt",
            4,
            "txt",
            DataLocation::resident(b"data".to_vec()),
            RecoveryMethod::NtfsMftResident,
            Confidence::new(ConfidenceLabel::Likely, 50, Vec::new()),
            "independent-fixture",
        );
        resident.id = 92;
        builder.add_candidate(&resident).unwrap();
        let plan = builder.finish("fragmented-offset-fixture").unwrap();
        assert_eq!(plan.phases.len(), 4);
        assert_eq!(plan.candidates_seen, 3);
        assert_eq!(plan.candidates_with_ranges, 2);
        assert_eq!(plan.candidates_uncovered, 1);
        assert_eq!(plan.phases[2].overlap_with_previous_bytes, 512);
        assert!(plan.overlap_accounting.duplicate_priority_bytes >= 512);
        assert_eq!(plan.execution.native_phase_execution, "not_implemented");
        assert_eq!(plan.execution.native_phase_resume, "not_implemented");
        let manifest = serde_json::to_value(&plan).unwrap();
        assert_eq!(manifest["planning_only"], true);
        assert_eq!(manifest["execution"]["status"], "planned_not_acquired");
        assert_eq!(manifest["phases"].as_array().unwrap().len(), 4);
        assert!(manifest["unknown_coverage"]
            .as_str()
            .unwrap()
            .contains("source_size"));
        for phase in &plan.phases {
            crate::mapfile::validate_runs(&phase.runs, source.len()).unwrap();
            let parsed = crate::mapfile::parse_mapfile(&phase.mapfile_text()).unwrap();
            crate::mapfile::validate_runs(&parsed.runs, source.len()).unwrap();
            assert_eq!(parsed.good_bytes(), phase.selected_bytes);
            assert_eq!(parsed.unknown_bytes(), phase.unknown_bytes);
            assert_eq!(phase.selected_bytes + phase.unknown_bytes, source.len());
        }
        let metadata_runs = &plan.phases[1].runs;
        assert!(metadata_runs.iter().any(|run| {
            run.status == crate::mapfile::MapRunStatus::Good
                && run.pos == 4096 + 100 * 512
                && run.size == 24 * 512
        }));
        assert!(!metadata_runs.iter().any(|run| {
            run.status == crate::mapfile::MapRunStatus::Good && run.pos == 100 * 512
        }));
        assert!(plan.remainder_instructions().contains("PLANNING ONLY"));
    }

    #[test]
    fn rescue_plan_fails_closed_when_fragmented_mft_bootstrap_is_unreadable() {
        let (mut image, volume) = independent_rescue_fixture();
        // Record 16 owns the second MFT run. Invalidating it must not leave a
        // boot-sector-only or first-run-only map presented as complete metadata.
        let extension_at = volume.offset as usize + 10 * 512 + 16 * 1024;
        image[extension_at..extension_at + 4].copy_from_slice(b"BAD!");
        let source = crate::source::BufferSource::new(image);
        let error = rescue_metadata(&source, &volume).unwrap_err();
        assert!(error.to_string().contains("reference 16"), "{error}");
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

    // ===== extra found (orphan MFT record) pass =====

    /// Fixture geometry: 1 MiB volume, 512-byte sectors/clusters, MFT at LCN 16
    /// (128 clusters = 64 records of 1024 bytes), $MFTMirr declared at LCN 144.
    /// LCN 500 (byte 256000) is free space in the fixture.
    const EXTRA_TEST_FREE_OFFSET: u64 = 500 * 512;

    fn scan_with_extra(image: Vec<u8>, extra: bool, include_live: bool) -> Vec<Candidate> {
        let src = crate::source::BufferSource::new(image);
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions {
            include_live,
            ntfs_extra_found: extra,
            ..FsScanOptions::default()
        };
        let mut sink = crate::fs::VecSink::default();
        scan(&src, &volume, &options, &mut sink).unwrap();
        sink.items
    }

    #[test]
    fn extra_found_emits_orphan_record_outside_the_live_mft() {
        let mut image = relift_testkit::ntfs_image().image().to_vec();
        // Copy deleted record 18 ("deleted.txt", resident data) into free
        // space outside every $MFT extent, as a moved/overwritten table
        // would leave it.
        let record_at = relift_testkit::NTFS_MFT_LCN as usize
            * relift_testkit::NTFS_CLUSTER_SIZE as usize
            + 18 * 1024;
        let record = image[record_at..record_at + 1024].to_vec();
        let free = EXTRA_TEST_FREE_OFFSET as usize;
        image[free..free + 1024].copy_from_slice(&record);

        let candidates = scan_with_extra(image.clone(), true, false);
        let extras: Vec<&Candidate> = candidates
            .iter()
            .filter(|c| {
                c.record_id
                    .as_deref()
                    .is_some_and(|r| r.starts_with("mft-extra:"))
            })
            .collect();
        assert_eq!(extras.len(), 1, "exactly one orphan candidate expected");
        let extra = extras[0];
        assert_eq!(extra.name, "deleted.txt");
        assert_eq!(extra.state, EntryState::Deleted);
        assert_eq!(
            extra.record_id.as_deref(),
            Some(format!("mft-extra:{:#x}", EXTRA_TEST_FREE_OFFSET).as_str())
        );
        // The live MFT copy is still emitted separately.
        assert!(
            candidates
                .iter()
                .any(|c| c.record_id.as_deref() == Some("mft:18")),
            "live MFT record 18 must still be emitted"
        );
        // Resident data inside the orphan record is locatable.
        assert!(
            !matches!(extra.data, DataLocation::None),
            "orphan resident data must have a location"
        );

        // The pass is opt-in: with the flag off nothing extra is emitted.
        let off = scan_with_extra(image, false, false);
        assert!(
            !off.iter().any(|c| c
                .record_id
                .as_deref()
                .is_some_and(|r| r.starts_with("mft-extra:"))),
            "no orphan candidates without the flag"
        );
    }

    #[test]
    fn extra_found_rejects_false_positive_file_magic() {
        let mut image = relift_testkit::ntfs_image().image().to_vec();
        // Random data that happens to contain the magic but no valid record
        // structure (zeroed fixup area) must never be emitted.
        let free = EXTRA_TEST_FREE_OFFSET as usize;
        image[free..free + 4].copy_from_slice(b"FILE");
        let candidates = scan_with_extra(image, true, false);
        assert!(
            !candidates.iter().any(|c| c
                .record_id
                .as_deref()
                .is_some_and(|r| r.starts_with("mft-extra:"))),
            "structural validation must reject garbage after the magic"
        );
    }

    #[test]
    fn extra_found_deduplicates_copies_of_the_same_record() {
        let mut image = relift_testkit::ntfs_image().image().to_vec();
        let record_at = relift_testkit::NTFS_MFT_LCN as usize
            * relift_testkit::NTFS_CLUSTER_SIZE as usize
            + 19 * 1024;
        let record = image[record_at..record_at + 1024].to_vec();
        // The same record survives at two orphan locations (old table plus a
        // stray copy); it must be emitted once.
        let free = EXTRA_TEST_FREE_OFFSET as usize;
        image[free..free + 1024].copy_from_slice(&record);
        let free2 = (free + 4096) as u64;
        image[free2 as usize..free2 as usize + 1024].copy_from_slice(&record);

        let candidates = scan_with_extra(image, true, false);
        let extras: Vec<&Candidate> = candidates
            .iter()
            .filter(|c| {
                c.record_id
                    .as_deref()
                    .is_some_and(|r| r.starts_with("mft-extra:"))
            })
            .collect();
        assert_eq!(extras.len(), 1, "duplicate orphan copies collapse to one");
        assert_eq!(extras[0].name, "photo.jpg");
    }

    #[test]
    fn extra_found_emits_nothing_on_an_undamaged_volume() {
        // A healthy volume keeps every record inside the live $MFT, so the
        // extra-found pass must stay silent (mirrors the 2026-12-27 physical
        // run on a 119 GB NTFS volume, which emitted zero candidates).
        let image = relift_testkit::ntfs_image().image().to_vec();
        let candidates = scan_with_extra(image, true, false);
        assert!(
            !candidates.iter().any(|c| c
                .record_id
                .as_deref()
                .is_some_and(|r| r.starts_with("mft-extra:"))),
            "an undamaged volume has no orphan records to emit"
        );
    }

    #[test]
    fn extra_found_finds_orphans_straddling_chunk_boundary() {
        // The extra-found scanner reads the volume in 4 MiB chunks with a
        // 3-byte overlap. Build a volume larger than one chunk and place two
        // orphan records around the 4 MiB boundary: one whose FILE magic
        // starts two bytes before the boundary (exercising the overlap path)
        // and one inside the second chunk. Both must be found exactly once,
        // each attributed to its true absolute offset.
        const TOTAL_SECTORS: u32 = 16_384; // 8 MiB
        let mut image = relift_testkit::ntfs_image_sized(TOTAL_SECTORS)
            .image()
            .to_vec();
        let mft =
            relift_testkit::NTFS_MFT_LCN as usize * relift_testkit::NTFS_CLUSTER_SIZE as usize;
        let record18 = image[mft + 18 * 1024..mft + 19 * 1024].to_vec(); // deleted.txt
        let record19 = image[mft + 19 * 1024..mft + 20 * 1024].to_vec(); // photo.jpg

        const CHUNK: usize = 4 * 1024 * 1024;
        // Orphan A: FILE magic starts two bytes before the chunk boundary.
        let off_a = CHUNK - 2;
        image[off_a..off_a + 1024].copy_from_slice(&record18);
        // Orphan B: well inside the second chunk, clear of orphan A.
        let off_b = CHUNK + 2048;
        image[off_b..off_b + 1024].copy_from_slice(&record19);

        let candidates = scan_with_extra(image, true, false);
        let extras: Vec<&Candidate> = candidates
            .iter()
            .filter(|c| {
                c.record_id
                    .as_deref()
                    .is_some_and(|r| r.starts_with("mft-extra:"))
            })
            .collect();
        assert_eq!(
            extras.len(),
            2,
            "both boundary orphans must be found exactly once each"
        );
        let mut names: Vec<&str> = extras.iter().map(|c| c.name.as_str()).collect();
        names.sort();
        assert_eq!(names, vec!["deleted.txt", "photo.jpg"]);
        assert!(
            extras
                .iter()
                .any(|c| c.record_id.as_deref() == Some(format!("mft-extra:{off_a:#x}").as_str())),
            "the straddling orphan must keep its true absolute offset"
        );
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
        let mut confidence = Confidence::new(ConfidenceLabel::Likely, 86, vec![]);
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
        assess_cluster_reuse(&Some(bitmap), &data, &mut confidence, &mut evidence_tags);
        assert_eq!(confidence.label, ConfidenceLabel::Partial);
        assert_eq!(
            confidence.likelihood,
            crate::candidate::RecoveryLikelihood::Partial
        );
        assert!(confidence.score <= 45);
        assert!(confidence.reasons.iter().any(|r| r.contains("allocated")));
        assert!(evidence_tags.contains(&EvidenceTag::AllocationBitmapReused));
    }

    #[test]
    fn cluster_free_keeps_likely() {
        let mut confidence = Confidence::new(ConfidenceLabel::Likely, 86, vec![]);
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
        assess_cluster_reuse(&Some(bitmap), &data, &mut confidence, &mut evidence_tags);
        assert_eq!(confidence.label, ConfidenceLabel::Likely);
        assert!(confidence.reasons.iter().any(|r| r.contains("free")));
        assert!(evidence_tags.contains(&EvidenceTag::AllocationBitmapFree));
    }

    #[test]
    fn bitmap_unavailable_reports_unknown() {
        let mut confidence = Confidence::new(ConfidenceLabel::Likely, 86, vec![]);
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
        assess_cluster_reuse(&None, &data, &mut confidence, &mut evidence_tags);
        assert_eq!(confidence.label, ConfidenceLabel::Likely);
        assert!(confidence.reasons.iter().any(|r| r.contains("unknown")));
    }

    #[test]
    fn i30_slack_recovers_deleted_directory_entries() {
        let keep = build_i30_entry_with_fname(100, 1, 0, "keep.txt", 5, 1);
        let last = build_i30_last_entry();
        let secret = build_i30_entry_with_fname(200, 3, 0, "secret.txt", 5, 1);
        let mut active = keep;
        active.extend_from_slice(&last);
        let root = build_i30_root(&active, &secret);

        let mut entries = Vec::new();
        let mut slack = Vec::new();
        parse_i30_block(&root, 512, 0, &mut entries, &mut slack);

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "keep.txt");
        assert!(!entries[0].from_slack);
        assert_eq!(slack.len(), 1);
        assert_eq!(slack[0].name, "secret.txt");
        assert_eq!(slack[0].mft_ref, 200);
        assert_eq!(slack[0].mft_seq, 3);
        assert_eq!(slack[0].parent, 5);
        assert_eq!(slack[0].flags, 0, "slack does not need a deletion flag");
        assert!(slack[0].from_slack);
    }

    #[test]
    fn i30_live_last_entry_is_not_deleted_or_recovered() {
        let keep = build_i30_entry_with_fname(100, 1, 0, "keep.txt", 5, 1);
        // Adversarial: a last marker containing plausible reference/name bytes.
        // Bit 0x0002 still means LAST, never DELETED.
        let last = build_i30_entry_with_fname(200, 1, I30_ENTRY_LAST, "ordinary-last.txt", 5, 1);
        assert!(try_parse_i30_slack_entry(&last, 0, 0).is_none());
        let mut active = keep;
        active.extend_from_slice(&last);
        let root = build_i30_root(&active, &[]);

        let mut entries = Vec::new();
        let mut slack = Vec::new();
        parse_i30_block(&root, 512, 0, &mut entries, &mut slack);

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "keep.txt");
        assert!(slack.is_empty());
        assert!(entries.iter().all(|entry| !entry.from_slack));
    }

    #[test]
    fn i30_slack_rejects_incomplete_or_unnamed_entries() {
        let mut unnamed = vec![0u8; 48];
        unnamed[0..8].copy_from_slice(&42u64.to_le_bytes());
        unnamed[8..10].copy_from_slice(&48u16.to_le_bytes());
        // No stream length and no $FILE_NAME: an MFT reference alone is not
        // defensible deletion evidence.
        let root = build_i30_root(&build_i30_last_entry(), &unnamed);
        let mut entries = Vec::new();
        let mut slack = Vec::new();
        parse_i30_block(&root, 512, 0, &mut entries, &mut slack);
        assert!(entries.is_empty());
        assert!(slack.is_empty());

        let mut truncated = build_i30_entry_with_fname(200, 1, 0, "short.txt", 5, 1);
        truncated.truncate(truncated.len() - 1);
        assert!(try_parse_i30_slack_entry(&truncated, 0, 0).is_none());
    }

    #[test]
    fn i30_indx_uses_fixup_and_index_header_offsets() {
        // The character at UTF-16 code unit 190 occupies bytes 510..512 of
        // this record. Its original bytes therefore live in the USA and must
        // be restored before parsing the active entry's name.
        let keep_name = format!("{}\u{1234}{}", "a".repeat(190), "b".repeat(33));
        let keep = build_i30_entry_with_fname(100, 1, 0, &keep_name, 5, 1);
        let last = build_i30_last_entry();
        let secret = build_i30_entry_with_fname(200, 1, 0, "indx-slack.txt", 5, 1);
        let mut active = keep;
        active.extend_from_slice(&last);
        let block = build_i30_allocation_record(1024, 512, &active, &secret);

        let mut entries = Vec::new();
        let mut slack = Vec::new();
        parse_i30_block(&block, 512, 0, &mut entries, &mut slack);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, keep_name);
        assert_eq!(slack.len(), 1);
        assert_eq!(slack[0].name, "indx-slack.txt");

        // A torn sector must fail closed, including for otherwise plausible
        // slack later in the same INDX record.
        let mut torn = block;
        torn[1022] ^= 0x01;
        let mut entries = Vec::new();
        let mut slack = Vec::new();
        parse_i30_block(&torn, 512, 0, &mut entries, &mut slack);
        assert!(entries.is_empty());
        assert!(slack.is_empty());
    }

    #[test]
    fn deleted_only_i30_scan_checks_live_directory_and_emits_only_slack() {
        let keep = build_i30_entry_with_fname(100, 1, 0, "keep.txt", 5, 7);
        let last = build_i30_entry_with_fname(101, 1, I30_ENTRY_LAST, "ordinary-last.txt", 5, 7);
        let secret = build_i30_entry_with_fname(200, 3, 0, "secret.txt", 5, 7);
        let mut active = keep;
        active.extend_from_slice(&last);
        let root = build_i30_root(&active, &secret);

        let mut parsed = ParsedRecord::bare(5, 7, true, true, 0, true, Vec::new());
        parsed.index_root = Some(root);
        let boot = NtfsBoot {
            bytes_per_sector: 512,
            sectors_per_cluster: 1,
            cluster_size: 512,
            total_sectors: 0,
            cluster_count: 0,
            mft_lcn: 0,
            mft_mirror_lcn: 0,
            record_size: 1024,
            index_record_size: 1024,
            serial: 1,
            warnings: Vec::new(),
        };
        let src = crate::source::BufferSource::new(Vec::new());
        let volume = VolumeRef::new(0, 0);
        let options = FsScanOptions::default();
        assert!(!options.include_live);
        let mut sink = crate::fs::VecSink::default();
        let mut summary = FsSummary::default();
        scan_i30_slack(
            &src,
            &volume,
            &boot,
            &parsed,
            5,
            &options,
            &mut sink,
            &mut summary,
        )
        .unwrap();

        assert_eq!(sink.items.len(), 1);
        assert_eq!(sink.items[0].name, "secret.txt");
        assert_eq!(sink.items[0].state, EntryState::Deleted);
        assert_eq!(sink.items[0].confidence.label, ConfidenceLabel::Partial);
        assert!(sink.items[0].confidence.score <= 45);
        assert_eq!(summary.emitted, 1);

        // The same bytes are not attributable to a different incarnation of
        // the parent directory and must not fabricate a candidate.
        parsed.sequence = 8;
        let mut sink = crate::fs::VecSink::default();
        let mut summary = FsSummary::default();
        scan_i30_slack(
            &src,
            &volume,
            &boot,
            &parsed,
            5,
            &options,
            &mut sink,
            &mut summary,
        )
        .unwrap();
        assert!(sink.items.is_empty());
        assert_eq!(summary.emitted, 0);
    }
}

/// Build an `$I30` index entry with an embedded `$FILE_NAME` value.
fn build_i30_entry_with_fname(
    mft_ref: u64,
    mft_seq: u16,
    flags: u32,
    name: &str,
    parent: u64,
    parent_seq: u16,
) -> Vec<u8> {
    let fname = build_file_name_value(parent, parent_seq, name);
    let subnode_size = if flags & I30_ENTRY_HAS_SUBNODE != 0 {
        8
    } else {
        0
    };
    let entry_size = (I30_ENTRY_HEADER_SIZE + fname.len() + 7) & !7;
    let total_size = entry_size + subnode_size;
    let mut entry = vec![0u8; total_size];
    entry[0..8].copy_from_slice(&(mft_ref | ((mft_seq as u64) << 48)).to_le_bytes());
    entry[8..10].copy_from_slice(&(total_size as u16).to_le_bytes());
    entry[10..12].copy_from_slice(&(fname.len() as u16).to_le_bytes());
    entry[12..16].copy_from_slice(&flags.to_le_bytes());
    entry[16..16 + fname.len()].copy_from_slice(&fname);
    entry
}

fn build_i30_last_entry() -> Vec<u8> {
    let mut last = vec![0u8; 16];
    last[8..10].copy_from_slice(&16u16.to_le_bytes());
    last[12..16].copy_from_slice(&I30_ENTRY_LAST.to_le_bytes());
    last
}

/// Build a resident $INDEX_ROOT value with separate active and unused space.
fn build_i30_root(active: &[u8], slack: &[u8]) -> Vec<u8> {
    let entries_offset = I30_INDEX_HEADER_SIZE;
    let used_size = entries_offset + active.len();
    let allocated_size = used_size + slack.len();
    let mut root = vec![0u8; 16 + allocated_size];
    root[0..4].copy_from_slice(&ATTR_FILE_NAME.to_le_bytes());
    root[4..8].copy_from_slice(&1u32.to_le_bytes()); // Unicode filename collation
    root[8..12].copy_from_slice(&4096u32.to_le_bytes());
    root[12] = 1;
    root[16..20].copy_from_slice(&(entries_offset as u32).to_le_bytes());
    root[20..24].copy_from_slice(&(used_size as u32).to_le_bytes());
    root[24..28].copy_from_slice(&(allocated_size as u32).to_le_bytes());
    root[32..32 + active.len()].copy_from_slice(active);
    root[32 + active.len()..].copy_from_slice(slack);
    root
}

/// Build an INDX record with a valid update-sequence array. The entry list
/// starts after the USA, at the offset declared by the index header at +24.
fn build_i30_allocation_record(
    block_size: usize,
    sector_size: usize,
    active: &[u8],
    slack: &[u8],
) -> Vec<u8> {
    assert!(block_size >= 512 && block_size % sector_size == 0);
    let usa_offset = 40usize;
    let usa_count = block_size / sector_size + 1;
    let entries_start = (usa_offset + usa_count * 2 + 7) & !7;
    let index_header = 24usize;
    let entries_offset = entries_start - index_header;
    let used_size = entries_offset + active.len();
    let allocated_size = block_size - index_header;
    assert!(index_header + used_size + slack.len() <= block_size);

    let mut block = vec![0u8; block_size];
    block[0..4].copy_from_slice(b"INDX");
    block[4..6].copy_from_slice(&(usa_offset as u16).to_le_bytes());
    block[6..8].copy_from_slice(&(usa_count as u16).to_le_bytes());
    block[index_header..index_header + 4].copy_from_slice(&(entries_offset as u32).to_le_bytes());
    block[index_header + 4..index_header + 8].copy_from_slice(&(used_size as u32).to_le_bytes());
    block[index_header + 8..index_header + 12]
        .copy_from_slice(&(allocated_size as u32).to_le_bytes());
    block[entries_start..entries_start + active.len()].copy_from_slice(active);
    block[entries_start + active.len()..entries_start + active.len() + slack.len()]
        .copy_from_slice(slack);

    let update_sequence = 0x4a3bu16;
    block[usa_offset..usa_offset + 2].copy_from_slice(&update_sequence.to_le_bytes());
    for index in 1..usa_count {
        let sector_end = index * sector_size - 2;
        let original = [block[sector_end], block[sector_end + 1]];
        block[usa_offset + index * 2..usa_offset + index * 2 + 2].copy_from_slice(&original);
        block[sector_end..sector_end + 2].copy_from_slice(&update_sequence.to_le_bytes());
    }
    block
}

/// Build a `$FILE_NAME` attribute value.
fn build_file_name_value(parent: u64, parent_seq: u16, name: &str) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let name_len = units.len() as u8;
    let byte_len = name.len() as u64;
    let mut value = vec![0u8; 66 + units.len() * 2];
    value[0..8].copy_from_slice(&(parent | ((parent_seq as u64) << 48)).to_le_bytes());
    value[8..16].copy_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes());
    value[16..24].copy_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes());
    value[24..32].copy_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes());
    value[32..40].copy_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes());
    value[40..48].copy_from_slice(&byte_len.to_le_bytes());
    value[48..56].copy_from_slice(&byte_len.to_le_bytes());
    value[64] = name_len;
    value[65] = 1; // Win32 namespace
    for (index, unit) in units.iter().enumerate() {
        value[66 + index * 2..66 + index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    value
}
