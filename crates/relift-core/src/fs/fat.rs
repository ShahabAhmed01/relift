//! FAT12/16/32 metadata recovery.
//!
//! Deleted FAT directory entries keep their name bytes, sizes and timestamps;
//! only the first character of an 8.3 name is overwritten with `0xE5`, and the
//! FAT chain is often cleared. Relift recovers the long filename when it is
//! intact, follows the chain when present, and otherwise assumes contiguous
//! allocation with a *lower* confidence and an explicit reason.

use std::collections::{BTreeMap, HashSet};

use crate::candidate::{
    coalesce_extents, format_from_name, Candidate, Confidence, ConfidenceLabel, DataLocation,
    EntryState, Extent, RecoveryMethod,
};
use crate::error::{Error, Result};
use crate::fs::{
    cluster_size as checked_cluster_size, read_at_volume, CandidateSink, FatTableChoice, FsInfo,
    FsKind, FsScanOptions, FsSummary, VolumeRef,
};
use crate::source::ReadOnlySource;
use crate::util::{align_up, fat_datetime_to_iso, u16_le, u32_le, u8_at, utf16le_to_string};

const FAT12_EOC: u32 = 0x0FF8;
const FAT16_EOC: u32 = 0xFFF8;
const FAT32_EOC: u32 = 0x0FFF_FFF8;
const FAT32_BAD: u32 = 0x0FFF_FFF7;
const MAX_FAT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_DIR_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CHAIN_CLUSTERS: u64 = 4 * 1024 * 1024;
const MAX_DEPTH: u32 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FatType {
    Fat12,
    Fat16,
    Fat32,
}

impl FatType {
    fn kind(self) -> FsKind {
        match self {
            Self::Fat12 => FsKind::Fat12,
            Self::Fat16 => FsKind::Fat16,
            Self::Fat32 => FsKind::Fat32,
        }
    }

    fn eoc(self) -> u32 {
        match self {
            Self::Fat12 => FAT12_EOC,
            Self::Fat16 => FAT16_EOC,
            Self::Fat32 => FAT32_EOC,
        }
    }

    fn bad(self) -> u32 {
        match self {
            Self::Fat12 => 0x0FF7,
            Self::Fat16 => 0xFFF7,
            Self::Fat32 => FAT32_BAD,
        }
    }

    fn max_cluster(self) -> u32 {
        match self {
            Self::Fat12 => 0x0FFF,
            Self::Fat16 => 0xFFFF,
            Self::Fat32 => 0x0FFF_FFFF,
        }
    }
}

#[derive(Debug, Clone)]
struct FatBoot {
    fat_type: FatType,
    bytes_per_sector: u32,
    sectors_per_cluster: u32,
    cluster_size: u64,
    reserved_sectors: u32,
    num_fats: u32,
    root_entries: u32,
    total_sectors: u64,
    fat_size_sectors: u32,
    root_cluster: u32,
    cluster_count: u32,
    fat_offset: u64,
    root_dir_offset: u64,
    root_dir_sectors: u32,
    data_offset: u64,
    volume_label: Option<String>,
    serial: u32,
}

impl FatBoot {
    fn parse(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Result<Self> {
        if volume.length < 512 {
            return Err(Error::invalid("volume too small for a FAT boot sector"));
        }
        let bs = read_at_volume(src, volume, 0, 512)?;
        if bs.len() < 512 {
            return Err(Error::invalid("truncated FAT boot sector"));
        }
        if bs.get(3..11) == Some(b"NTFS    ") || bs.get(3..11) == Some(b"EXFAT   ") {
            return Err(Error::invalid("not a FAT boot sector"));
        }
        let jump = bs[0];
        let has_jump = matches!(jump, 0xEB | 0xE9 | 0x90);
        let label = bs.get(54..62).and_then(ascii_label);
        let label32 = bs.get(82..90).and_then(ascii_label);
        if label.is_none() && label32.is_none() && !has_jump {
            return Err(Error::invalid("no FAT boot-sector signature"));
        }

        let bytes_per_sector = u16_le(&bs, 11).unwrap_or(0) as u32;
        let sectors_per_cluster = u8_at(&bs, 13).unwrap_or(0) as u32;
        let reserved_sectors = u16_le(&bs, 14).unwrap_or(0) as u32;
        let num_fats = u8_at(&bs, 16).unwrap_or(0) as u32;
        let root_entries = u16_le(&bs, 17).unwrap_or(0) as u32;
        let total16 = u16_le(&bs, 19).unwrap_or(0) as u64;
        let total32 = u32_le(&bs, 32).unwrap_or(0) as u64;
        let fat_size16 = u16_le(&bs, 22).unwrap_or(0) as u32;
        let fat_size32 = u32_le(&bs, 36).unwrap_or(0) as u32;
        let root_cluster = u32_le(&bs, 44).unwrap_or(0);
        let serial = u32_le(&bs, 39).unwrap_or(0);

        let Some(cluster_size) = checked_cluster_size(bytes_per_sector, sectors_per_cluster) else {
            return Err(Error::invalid("FAT BPB has an invalid sector/cluster size"));
        };
        if reserved_sectors == 0 || !(1..=4).contains(&num_fats) {
            return Err(Error::invalid("FAT BPB has invalid reserved/FAT count"));
        }
        let fat_size_sectors = if fat_size16 != 0 {
            fat_size16
        } else {
            fat_size32
        };
        if fat_size_sectors == 0 {
            return Err(Error::invalid("FAT BPB has zero FAT size"));
        }
        let total_sectors = if total16 != 0 { total16 } else { total32 };
        if total_sectors == 0 {
            return Err(Error::invalid("FAT BPB has zero total sectors"));
        }
        let root_dir_bytes = (root_entries as u64)
            .checked_mul(32)
            .ok_or_else(|| Error::Corrupt("FAT root directory size overflow".into()))?;
        let root_dir_sectors = align_up(root_dir_bytes, bytes_per_sector as u64)
            .ok_or_else(|| Error::Corrupt("FAT root directory size overflow".into()))?
            / bytes_per_sector as u64;
        let root_dir_sectors = u32::try_from(root_dir_sectors)
            .map_err(|_| Error::Corrupt("FAT root directory is too large".into()))?;

        let metadata_sectors = (reserved_sectors as u64)
            .checked_add(num_fats as u64 * fat_size_sectors as u64)
            .and_then(|v| v.checked_add(root_dir_sectors as u64))
            .ok_or_else(|| Error::Corrupt("FAT metadata size overflow".into()))?;
        if metadata_sectors >= total_sectors {
            return Err(Error::invalid("FAT metadata consumes the whole volume"));
        }
        let data_sectors = total_sectors - metadata_sectors;
        let cluster_count = (data_sectors / sectors_per_cluster as u64) as u32;
        if cluster_count == 0 {
            return Err(Error::invalid("FAT volume has no data clusters"));
        }
        // Small volumes can be explicitly formatted as FAT32 even when their
        // cluster count falls into the heuristic FAT12/16 ranges. FAT32 has a
        // distinct BPB layout: FAT16 size is zero, FAT32 size is present, and
        // the root is cluster-based rather than a fixed directory region.
        let fat32_layout = fat_size16 == 0 && fat_size32 != 0 && root_entries == 0;
        let fat_type = if fat32_layout {
            FatType::Fat32
        } else if cluster_count < 4085 {
            FatType::Fat12
        } else if cluster_count < 65_525 {
            FatType::Fat16
        } else {
            FatType::Fat32
        };
        if fat_type == FatType::Fat32 && root_entries != 0 {
            return Err(Error::invalid(
                "FAT32 boot sector declares a fixed root directory",
            ));
        }
        if fat_type != FatType::Fat32 && root_entries == 0 {
            return Err(Error::invalid(
                "FAT12/16 boot sector declares no fixed root directory",
            ));
        }
        if fat_type == FatType::Fat32
            && !(2..=cluster_count.saturating_add(1)).contains(&root_cluster)
        {
            return Err(Error::invalid("FAT32 root cluster is out of range"));
        }

        let fat_bytes = fat_size_sectors as u64 * bytes_per_sector as u64;
        if fat_bytes > MAX_FAT_BYTES {
            return Err(Error::unsupported(format!(
                "FAT is {} bytes, above the supported limit of {} bytes",
                fat_bytes, MAX_FAT_BYTES
            )));
        }
        let fat_offset = reserved_sectors as u64 * bytes_per_sector as u64;
        let root_dir_offset = (reserved_sectors as u64 + num_fats as u64 * fat_size_sectors as u64)
            * bytes_per_sector as u64;
        let data_offset = metadata_sectors * bytes_per_sector as u64;
        let fs_bytes = total_sectors
            .checked_mul(bytes_per_sector as u64)
            .ok_or_else(|| Error::Corrupt("FAT volume size overflow".into()))?;
        if fs_bytes > volume.length {
            return Err(Error::invalid(format!(
                "FAT BPB describes {fs_bytes} bytes but the volume is only {} bytes",
                volume.length
            )));
        }

        let volume_label = label32.or(label).filter(|s| !s.is_empty());
        Ok(Self {
            fat_type,
            bytes_per_sector,
            sectors_per_cluster,
            cluster_size,
            reserved_sectors,
            num_fats,
            root_entries,
            total_sectors,
            fat_size_sectors,
            root_cluster,
            cluster_count,
            fat_offset,
            root_dir_offset,
            root_dir_sectors,
            data_offset,
            volume_label,
            serial,
        })
    }

    fn info(&self) -> FsInfo {
        let mut details = BTreeMap::new();
        details.insert("fat_type".into(), self.fat_type.kind().as_str().into());
        details.insert("bytes_per_sector".into(), self.bytes_per_sector.to_string());
        details.insert(
            "sectors_per_cluster".into(),
            self.sectors_per_cluster.to_string(),
        );
        details.insert("cluster_size".into(), self.cluster_size.to_string());
        details.insert("cluster_count".into(), self.cluster_count.to_string());
        details.insert("fat_copies".into(), self.num_fats.to_string());
        details.insert("serial".into(), format!("{:08X}", self.serial));
        FsInfo {
            kind: self.fat_type.kind(),
            label: self.volume_label.clone(),
            cluster_size: Some(self.cluster_size),
            details,
            warnings: Vec::new(),
        }
    }

    fn cluster_offset(&self, cluster: u32) -> Option<u64> {
        if cluster < 2 || cluster > self.cluster_count.saturating_add(1) {
            return None;
        }
        self.data_offset
            .checked_add((cluster as u64 - 2).checked_mul(self.cluster_size)?)
    }
}

fn ascii_label(bytes: &[u8]) -> Option<String> {
    if !bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        return None;
    }
    let s = String::from_utf8_lossy(bytes).trim().to_string();
    if s == "FAT12" || s == "FAT16" || s == "FAT32" {
        Some(s)
    } else {
        None
    }
}

/// Identify a FAT volume.
pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    FatBoot::parse(src, volume).ok().map(|b| b.info())
}

struct Fat {
    bytes: Vec<u8>,
    kind: FatType,
}

impl Fat {
    /// Read one FAT copy. `copy` 0 is the primary allocation table, 1 is the
    /// first backup copy (FAT2). Reading a specific copy lets the scanner use
    /// FAT2 as evidence when FAT1 has been damaged or zeroed on delete.
    fn read_copy(
        src: &dyn ReadOnlySource,
        volume: &VolumeRef,
        boot: &FatBoot,
        copy: u32,
    ) -> Result<Self> {
        let fat_bytes = boot.fat_size_sectors as u64 * boot.bytes_per_sector as u64;
        let relative = boot
            .fat_offset
            .checked_add(copy as u64 * fat_bytes)
            .ok_or_else(|| Error::Corrupt("FAT copy offset overflow".into()))?;
        let absolute = volume
            .offset
            .checked_add(relative)
            .ok_or_else(|| Error::Corrupt("FAT offset overflow".into()))?;
        let bytes = src.read_vec(absolute, fat_bytes)?;
        Ok(Self {
            bytes,
            kind: boot.fat_type,
        })
    }

    fn read(src: &dyn ReadOnlySource, volume: &VolumeRef, boot: &FatBoot) -> Result<Self> {
        Self::read_copy(src, volume, boot, 0)
    }

    /// Best-effort backup FAT. A missing or unreadable FAT2 is not an error:
    /// it only means chain reconstruction has one fewer source of evidence.
    fn read_backup(src: &dyn ReadOnlySource, volume: &VolumeRef, boot: &FatBoot) -> Option<Self> {
        if boot.num_fats < 2 {
            return None;
        }
        Self::read_copy(src, volume, boot, 1).ok()
    }

    fn entry(&self, cluster: u32) -> Option<u32> {
        if cluster > self.kind.max_cluster() {
            return None;
        }
        match self.kind {
            FatType::Fat12 => {
                let off = (cluster as usize) + (cluster as usize / 2);
                let v = u16_le(&self.bytes, off)?;
                Some(if cluster & 1 == 0 { v & 0x0FFF } else { v >> 4 } as u32)
            }
            FatType::Fat16 => u16_le(&self.bytes, cluster as usize * 2).map(|v| v as u32),
            FatType::Fat32 => u32_le(&self.bytes, cluster as usize * 4).map(|v| v & 0x0FFF_FFFF),
        }
    }

    fn is_eoc(&self, v: u32) -> bool {
        v >= self.kind.eoc()
    }

    fn is_free(&self, v: u32) -> bool {
        v == 0
    }

    fn is_bad(&self, v: u32) -> bool {
        v == self.kind.bad()
    }
}

/// Number of bytes where the two FAT copies differ. Both copies are already
/// in memory, so this is a linear scan over the shorter copy.
fn fat_copy_disagreement(f1: &Fat, f2: &Fat) -> usize {
    let n = f1.bytes.len().min(f2.bytes.len());
    f1.bytes[..n]
        .iter()
        .zip(&f2.bytes[..n])
        .filter(|(a, b)| a != b)
        .count()
}

fn follow_chain(
    fat: &Fat,
    boot: &FatBoot,
    start: u32,
    needed_clusters: u64,
) -> (Vec<u32>, bool, &'static str) {
    if start < 2 || start > boot.cluster_count.saturating_add(1) {
        return (Vec::new(), false, "first cluster is out of range");
    }
    let target = needed_clusters.min(MAX_CHAIN_CLUSTERS);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = start;
    let mut exact = true;
    loop {
        if out.len() as u64 >= target {
            break;
        }
        if !seen.insert(cur) {
            exact = false;
            break;
        }
        if cur < 2 || cur > boot.cluster_count.saturating_add(1) {
            exact = false;
            break;
        }
        out.push(cur);
        let Some(next) = fat.entry(cur) else {
            exact = false;
            break;
        };
        if fat.is_eoc(next) {
            break;
        }
        if fat.is_free(next) {
            exact = false;
            break;
        }
        if fat.is_bad(next) {
            exact = false;
            break;
        }
        cur = next;
    }
    let reason = if !exact {
        "FAT chain ended before the file size was covered"
    } else if (out.len() as u64) < target {
        "FAT chain is shorter than the file size"
    } else {
        "FAT chain covers the file size"
    };
    (out, exact, reason)
}

fn contiguous_chain(boot: &FatBoot, start: u32, needed: u64) -> (Vec<u32>, bool) {
    if start < 2 || start > boot.cluster_count.saturating_add(1) {
        return (Vec::new(), false);
    }
    let available = (boot.cluster_count as u64 + 2).saturating_sub(start as u64);
    let take = needed.min(available);
    let mut out = Vec::with_capacity(take as usize);
    for i in 0..take {
        out.push(start + i as u32);
    }
    (out, take >= needed)
}

fn clusters_to_extents(boot: &FatBoot, volume: &VolumeRef, clusters: &[u32]) -> Vec<Extent> {
    let mut extents = Vec::new();
    for &c in clusters {
        let Some(rel) = boot.cluster_offset(c) else {
            continue;
        };
        let Some(abs) = volume.offset.checked_add(rel) else {
            continue;
        };
        extents.push(Extent::new(abs, boot.cluster_size));
    }
    coalesce_extents(extents)
}

#[derive(Debug, Clone)]
struct DirEntry {
    name: String,
    short_name: String,
    attr: u8,
    first_cluster: u32,
    size: u32,
    created: Option<String>,
    modified: Option<String>,
    accessed: Option<String>,
    deleted: bool,
    lfn_checksum_ok: bool,
    first_char_lost: bool,
    first_char_recovered: bool,
    raw_offset: usize,
}

impl DirEntry {
    fn is_dir(&self) -> bool {
        self.attr & 0x10 != 0
    }
    fn is_volume_label(&self) -> bool {
        self.attr & 0x08 != 0
    }
}

fn lfn_checksum(short: &[u8]) -> u8 {
    let mut sum = 0u8;
    for b in short {
        sum = sum.rotate_right(1).wrapping_add(*b);
    }
    sum
}

/// Recover the first byte of a deleted 8.3 name from the LFN checksum.
///
/// Deleting a FAT directory entry overwrites the first byte of the short name
/// with `0xE5`, but every associated LFN entry still stores the checksum of the
/// original 11-byte short name. Trying all 256 candidates and matching that
/// checksum restores the character exactly (the checksum is 8-bit, so a
/// collision is possible; printable candidates are preferred).
fn recover_first_short_byte(raw: &[u8; 11], checksum: u8) -> Option<u8> {
    let mut fallback = None;
    for candidate in 0u8..=0xFF {
        let mut probe = *raw;
        probe[0] = candidate;
        if lfn_checksum(&probe) == checksum {
            if (0x20..0x7F).contains(&candidate) {
                return Some(candidate);
            }
            fallback.get_or_insert(candidate);
        }
    }
    fallback
}

fn parse_short_name(raw: &[u8]) -> (String, bool) {
    let mut name = [b' '; 8];
    name.copy_from_slice(&raw[..8]);
    let mut ext = [b' '; 3];
    ext.copy_from_slice(&raw[8..11]);
    let mut lost = false;
    if name[0] == 0xE5 {
        lost = true;
        name[0] = b'_';
    } else if name[0] == 0x05 {
        name[0] = 0xE5;
    }
    let base = String::from_utf8_lossy(&name).trim_end().to_string();
    let ext = String::from_utf8_lossy(&ext).trim_end().to_string();
    let full = if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    };
    (full.trim_start_matches('.').to_string(), lost)
}

// The LFN checksum is informational only: a mismatch does not invalidate the
// decoded name, because recovery intentionally reads stale/deleted metadata.
fn decode_lfn(parts: &[(u8, String)], _checksum_ok: bool) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    let mut ordered: Vec<&(u8, String)> = parts.iter().collect();
    let orders_valid = parts
        .iter()
        .all(|(o, _)| (1..=20).contains(o) && *o != 0xE5);
    if orders_valid {
        ordered.sort_by_key(|(o, _)| *o);
    } else {
        // LFN entries are stored in reverse order before the short entry.
        ordered.reverse();
    }
    let joined = ordered.iter().map(|(_, s)| s.as_str()).collect::<String>();
    let trimmed = joined.trim_end_matches('\u{0}').trim_end().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn parse_dir_entries(data: &[u8], base: u64) -> Vec<DirEntry> {
    let mut out = Vec::new();
    let mut lfn: Vec<(u8, String)> = Vec::new();
    let mut pending_lfn_checksum: Option<u8> = None;
    let mut i = 0usize;
    while i + 32 <= data.len() {
        let e = &data[i..i + 32];
        if e[0] == 0x00 {
            break;
        }
        let attr = e[11];
        if attr == 0x0F {
            let order = e[0];
            let mut text = Vec::with_capacity(13 * 2);
            text.extend_from_slice(&e[1..11]);
            text.extend_from_slice(&e[14..26]);
            text.extend_from_slice(&e[28..32]);
            let s = utf16le_to_string(&text);
            lfn.push((order, s));
            if pending_lfn_checksum.is_none() {
                pending_lfn_checksum = Some(e[13]);
            }
            i += 32;
            continue;
        }
        let deleted = e[0] == 0xE5;
        let mut raw_short = [0u8; 11];
        raw_short.copy_from_slice(&e[0..11]);
        let (mut short_name, mut first_char_lost) = parse_short_name(&raw_short);
        let mut first_char_recovered = false;
        if deleted && first_char_lost {
            if let Some(checksum) = pending_lfn_checksum {
                if let Some(original) = recover_first_short_byte(&raw_short, checksum) {
                    raw_short[0] = original;
                    let (repaired, lost) = parse_short_name(&raw_short);
                    short_name = repaired;
                    first_char_lost = lost;
                    first_char_recovered = !lost;
                }
            }
        }
        if short_name.is_empty() || short_name == "." || short_name == ".." {
            lfn.clear();
            pending_lfn_checksum = None;
            i += 32;
            continue;
        }
        let checksum_ok = pending_lfn_checksum
            .map(|c| c == lfn_checksum(&e[0..11]))
            .unwrap_or(false);
        let name = decode_lfn(&lfn, checksum_ok).unwrap_or_else(|| short_name.clone());
        let high = u16_le(e, 20).unwrap_or(0) as u32;
        let low = u16_le(e, 26).unwrap_or(0) as u32;
        let first_cluster = (high << 16) | low;
        let size = u32_le(e, 28).unwrap_or(0);
        let created = fat_datetime_to_iso(u16_le(e, 16).unwrap_or(0), u16_le(e, 14).unwrap_or(0));
        let accessed_date = u16_le(e, 18).unwrap_or(0);
        let accessed = if accessed_date != 0 {
            fat_datetime_to_iso(accessed_date, 0)
        } else {
            None
        };
        let modified = fat_datetime_to_iso(u16_le(e, 24).unwrap_or(0), u16_le(e, 22).unwrap_or(0));
        out.push(DirEntry {
            name,
            short_name,
            attr,
            first_cluster,
            size,
            created,
            modified,
            accessed,
            deleted,
            lfn_checksum_ok: checksum_ok,
            first_char_lost,
            first_char_recovered,
            raw_offset: (base + i as u64) as usize,
        });
        lfn.clear();
        pending_lfn_checksum = None;
        i += 32;
    }
    out
}

struct FatScan<'a> {
    src: &'a dyn ReadOnlySource,
    volume: &'a VolumeRef,
    boot: FatBoot,
    fat: Fat,
    fat2: Option<Fat>,
    options: &'a FsScanOptions,
    sink: &'a mut dyn CandidateSink,
    summary: FsSummary,
    visited_dirs: HashSet<u32>,
}

impl<'a> FatScan<'a> {
    /// Follow a cluster chain. The default (`Both`) uses FAT1, then prefers
    /// FAT2 when the primary copy stops early: a stale FAT2 is exactly what
    /// remains after some delete/format paths, so it can still describe the
    /// deleted chain. `Fat1`/`Fat2` force a single copy (the examiner's
    /// explicit choice) and never mix the two; `Fat2` falls back to FAT1 only
    /// when FAT2 is unreadable/absent. The trailing bool reports whether the
    /// returned chain came from the backup copy, for provenance.
    fn chain_for(&self, start: u32, needed: u64) -> (Vec<u32>, bool, &'static str, bool) {
        // Forced-FAT2 mode: use the backup copy as the primary source.
        let forced_backup = self.options.fat_table == FatTableChoice::Fat2 && self.fat2.is_some();
        if forced_backup {
            let backup = self.fat2.as_ref().expect("forced_backup implies fat2");
            let (clusters, exact, reason) = follow_chain(backup, &self.boot, start, needed);
            return (clusters, exact, reason, true);
        }
        let (clusters, exact, reason) = follow_chain(&self.fat, &self.boot, start, needed);
        // Forced-FAT1 mode: never consult the backup copy.
        if self.options.fat_table == FatTableChoice::Fat1 {
            return (clusters, exact, reason, false);
        }
        let Some(backup) = &self.fat2 else {
            return (clusters, exact, reason, false);
        };
        let (alt, alt_exact, alt_reason) = follow_chain(backup, &self.boot, start, needed);
        let prefer =
            alt.len() > clusters.len() || (alt_exact && !exact && alt.len() == clusters.len());
        if prefer {
            (alt, alt_exact, alt_reason, true)
        } else {
            (clusters, exact, reason, false)
        }
    }

    fn read_chain(&self, start: u32) -> Result<Vec<u8>> {
        let (clusters, _exact, _reason, _) = self.chain_for(start, MAX_CHAIN_CLUSTERS);
        let mut out = Vec::new();
        for c in clusters {
            let Some(rel) = self.boot.cluster_offset(c) else {
                break;
            };
            let abs = self
                .volume
                .offset
                .checked_add(rel)
                .ok_or_else(|| Error::Corrupt("cluster offset overflow".into()))?;
            let len = self
                .boot
                .cluster_size
                .min(MAX_DIR_BYTES.saturating_sub(out.len() as u64));
            if len == 0 {
                break;
            }
            let mut buf = vec![0u8; len as usize];
            self.src.read_exact_at(abs, &mut buf)?;
            out.extend_from_slice(&buf);
            if out.len() as u64 >= MAX_DIR_BYTES {
                break;
            }
        }
        Ok(out)
    }

    /// Assess whether the clusters needed by a deleted file have been reused
    /// (reallocated to another object) since deletion. Walks up to `limit`
    /// clusters starting at `first_cluster` and checks each FAT entry: if any
    /// entry is nonzero, the cluster has likely been reallocated and the
    /// original bytes may be overwritten.
    fn check_cluster_reuse(
        &self,
        first_cluster: u32,
        needed_clusters: u64,
        reasons: &mut Vec<String>,
        label: &mut ConfidenceLabel,
        score: &mut u8,
    ) {
        let limit = needed_clusters.min(1024);
        let mut reused = 0u64;
        let mut inspected = 0u64;
        let mut cluster = first_cluster;
        while inspected < limit {
            let entry = self.fat.entry(cluster);
            let is_free = entry.map(|v| self.fat.is_free(v)).unwrap_or(false);
            if !is_free {
                reused += 1;
            }
            inspected += 1;
            cluster = cluster.saturating_add(1);
        }
        if reused > 0 {
            reasons.push(format!(
                "allocation table marks {reused} of {inspected} inspected clusters as currently allocated; those clusters may have been reallocated to another object, so recovered bytes may not match the original content"
            ));
            *label = ConfidenceLabel::Partial;
            *score = (*score).min(50);
        } else if inspected > 0 {
            reasons.push(
                "allocation table shows inspected clusters are free; original content is likely intact but unprotected".into(),
            );
        }
    }

    fn read_root(&self) -> Result<Vec<u8>> {
        if self.boot.fat_type == FatType::Fat32 {
            self.read_chain(self.boot.root_cluster)
        } else {
            let bytes = self.boot.root_dir_sectors as u64 * self.boot.bytes_per_sector as u64;
            let abs = self
                .volume
                .offset
                .checked_add(self.boot.root_dir_offset)
                .ok_or_else(|| Error::Corrupt("root directory offset overflow".into()))?;
            self.src.read_vec(abs, bytes.min(MAX_DIR_BYTES))
        }
    }

    fn scan_root(&mut self) -> Result<()> {
        let data = self.read_root()?;
        let base = if self.boot.fat_type == FatType::Fat32 {
            self.volume
                .offset
                .checked_add(
                    self.boot
                        .cluster_offset(self.boot.root_cluster)
                        .unwrap_or(0),
                )
                .unwrap_or(self.volume.offset)
        } else {
            self.volume
                .offset
                .checked_add(self.boot.root_dir_offset)
                .unwrap_or(self.volume.offset)
        };
        self.scan_dir_data(&data, base, "", 0)?;
        Ok(())
    }

    fn scan_dir_data(&mut self, data: &[u8], base: u64, path: &str, depth: u32) -> Result<()> {
        if self.options.is_cancelled() {
            return Ok(());
        }
        let entries = parse_dir_entries(data, base);
        for entry in entries {
            if self.options.is_cancelled() {
                return Ok(());
            }
            if entry.is_volume_label() {
                if self.boot.volume_label.is_none() && !entry.deleted {
                    self.summary.label = Some(entry.name.trim_end_matches('.').to_string());
                }
                continue;
            }
            if entry.name.is_empty() {
                continue;
            }
            if entry.deleted {
                self.summary.deleted_entries += 1;
            } else {
                self.summary.live_entries += 1;
            }

            let child_path = if path.is_empty() {
                String::new()
            } else {
                path.to_string()
            };

            if entry.is_dir() {
                if depth >= MAX_DEPTH {
                    self.summary
                        .warnings
                        .push(format!("directory depth limit reached at {path}"));
                    continue;
                }
                if !entry.deleted && !entry.first_cluster_is_valid(&self.boot) {
                    continue;
                }
                if entry.deleted && !entry.first_cluster_is_valid(&self.boot) {
                    continue;
                }
                if !self.visited_dirs.insert(entry.first_cluster) {
                    continue;
                }
                let sub = if child_path.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{child_path}/{}", entry.name)
                };
                if entry.deleted {
                    if let Ok(subdata) = self.read_chain(entry.first_cluster) {
                        let abs = self.volume.offset.saturating_add(
                            self.boot.cluster_offset(entry.first_cluster).unwrap_or(0),
                        );
                        self.scan_dir_data(&subdata, abs, &sub, depth + 1)?;
                    }
                } else {
                    let subdata = self.read_chain(entry.first_cluster)?;
                    let abs = self
                        .volume
                        .offset
                        .saturating_add(self.boot.cluster_offset(entry.first_cluster).unwrap_or(0));
                    self.scan_dir_data(&subdata, abs, &sub, depth + 1)?;
                }
                continue;
            }

            if entry.deleted || self.options.include_live {
                if self.summary.emitted as usize >= self.options.max_candidates {
                    self.summary.truncated = true;
                    return Ok(());
                }
                let candidate = self.make_candidate(&entry, path);
                self.sink.emit(candidate)?;
                self.summary.emitted += 1;
            }
        }
        Ok(())
    }

    fn make_candidate(&self, entry: &DirEntry, parent_path: &str) -> Candidate {
        let mut reasons = vec!["deleted FAT directory entry".to_string()];
        let needed = if entry.size == 0 {
            0
        } else {
            (entry.size as u64).div_ceil(self.boot.cluster_size)
        };
        let mut data = DataLocation::None;
        let mut complete = true;
        let mut label = ConfidenceLabel::Likely;
        let mut score = 84u8;

        if entry.name.is_empty() {
            label = ConfidenceLabel::Partial;
            score = 40;
            reasons.push("name is empty".into());
        }

        if entry.size == 0 {
            data = DataLocation::resident(Vec::new());
            complete = true;
            label = ConfidenceLabel::Verified;
            score = 92;
            reasons.push("zero-length file entry is internally consistent".into());
        } else if entry.first_cluster < 2 {
            label = ConfidenceLabel::Unverified;
            score = 20;
            complete = false;
            reasons.push("first cluster is unavailable; content cannot be located".into());
        } else if entry.first_cluster > self.boot.cluster_count.saturating_add(1) {
            label = ConfidenceLabel::Unverified;
            score = 15;
            complete = false;
            reasons.push("first cluster is outside the volume".into());
        } else {
            let (mut clusters, chain_exact, chain_reason, from_backup) =
                self.chain_for(entry.first_cluster, needed);
            if from_backup {
                reasons.push("cluster chain recovered from the secondary FAT copy (FAT2)".into());
                score = score.saturating_add(4);
            }
            if (clusters.len() as u64) < needed {
                let (contig, enough) = contiguous_chain(&self.boot, entry.first_cluster, needed);
                if !contig.is_empty() {
                    clusters = contig;
                    reasons
                        .push("FAT chain is incomplete; contiguous allocation was assumed".into());
                    label = ConfidenceLabel::Partial;
                    score = 58;
                    complete = enough;
                    if !enough {
                        reasons.push("contiguous run also ends before the file size".into());
                    }
                } else {
                    label = ConfidenceLabel::Partial;
                    score = 35;
                    complete = false;
                    reasons.push("no usable cluster chain could be reconstructed".into());
                }
            } else {
                reasons.push(chain_reason.into());
                if chain_exact {
                    reasons.push("all data clusters were described by the FAT".into());
                } else {
                    label = ConfidenceLabel::Partial;
                    score = 62;
                    // The directory entry size is authoritative. When the
                    // chain covers every cluster the size needs, the bytes are
                    // complete even though the terminator was lost.
                    reasons.push(
                        "FAT chain terminator is missing but all needed clusters are mapped".into(),
                    );
                }
            }
            if clusters.is_empty() {
                data = DataLocation::None;
                complete = false;
                if label != ConfidenceLabel::Unverified {
                    label = ConfidenceLabel::Partial;
                    score = 30;
                }
            } else {
                let total = clusters.len() as u64 * self.boot.cluster_size;
                if total < entry.size as u64 {
                    complete = false;
                    label = ConfidenceLabel::Partial;
                    score = score.min(55);
                    reasons
                        .push("reconstructed clusters are shorter than the recorded size".into());
                }
                data =
                    DataLocation::extents(clusters_to_extents(&self.boot, self.volume, &clusters));
            }

            // Recovery-chance scoring: check if the needed clusters have been
            // reallocated since deletion. Only meaningful for deleted entries
            // with a valid first cluster.
            if entry.deleted && entry.first_cluster >= 2 && needed > 0 {
                self.check_cluster_reuse(
                    entry.first_cluster,
                    needed,
                    &mut reasons,
                    &mut label,
                    &mut score,
                );
            }
        }

        if entry.lfn_checksum_ok {
            reasons.push("long filename checksum is valid".into());
            score = score.saturating_add(3);
        } else if entry.name.contains('_') && entry.first_char_lost {
            reasons.push(
                "first character of the 8.3 name was overwritten by the delete marker".into(),
            );
        }
        if entry.first_char_recovered {
            reasons.push(
                "first character of the deleted 8.3 name reconstructed from the LFN checksum"
                    .into(),
            );
            score = score.saturating_add(2);
        }
        if entry.first_char_lost && entry.lfn_checksum_ok {
            reasons.push("long filename preserves the original name".into());
        }

        let name = if entry.name.is_empty() {
            "unnamed".to_string()
        } else {
            entry.name.clone()
        };
        let format = format_from_name(&name);
        let mut c = Candidate::new(
            name,
            entry.size as u64,
            format,
            data,
            RecoveryMethod::FatDirectory,
            Confidence::new(label, score, reasons),
            self.boot.fat_type.kind().as_str(),
        );
        c.path = parent_path.to_string();
        c.state = if entry.deleted {
            EntryState::Deleted
        } else {
            EntryState::Live
        };
        c.created = entry.created.clone();
        c.modified = entry.modified.clone();
        c.accessed = entry.accessed.clone();
        c.complete = complete;
        c.volume_offset = self.volume.offset;
        c.record_id = Some(format!("dir-entry@{}", entry.raw_offset));
        if entry.short_name != entry.name {
            c.notes.push(format!("8.3 alias: {}", entry.short_name));
        }
        c
    }
}

trait ClusterCheck {
    fn first_cluster_is_valid(&self, boot: &FatBoot) -> bool;
}

impl ClusterCheck for DirEntry {
    fn first_cluster_is_valid(&self, boot: &FatBoot) -> bool {
        self.first_cluster >= 2 && self.first_cluster <= boot.cluster_count.saturating_add(1)
    }
}

/// Build an allocation bitmap for a FAT volume: bit `i` (cluster `i + 2`) is
/// 1 when the cluster is allocated (nonzero FAT entry), 0 when free.
pub fn allocation_bitmap(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> Result<Option<(Vec<u8>, u64, u64)>> {
    let boot = FatBoot::parse(src, volume)?;
    let fat = Fat::read(src, volume, &boot)?;
    let fat2 = Fat::read_backup(src, volume, &boot);
    let cluster_count = boot.cluster_count as usize;
    let mut bitmap = vec![0u8; cluster_count.div_ceil(8)];
    for cluster in 2usize..=cluster_count.saturating_add(1) {
        let bit_index = cluster - 2;
        let allocated = |table: &Fat| {
            table
                .entry(cluster as u32)
                .map(|entry| !table.is_free(entry))
                .unwrap_or(false)
        };
        // Treat a cluster as allocated when either FAT copy says so. The
        // secondary table may still describe a chain that the primary copy
        // has already released, and marking it allocated keeps the carver
        // from overwriting that recoverable content.
        if allocated(&fat) || fat2.as_ref().map(allocated).unwrap_or(false) {
            bitmap[bit_index / 8] |= 1u8 << (bit_index % 8);
        }
    }
    let block_offset = volume
        .offset
        .checked_add(boot.data_offset)
        .ok_or_else(|| Error::Corrupt("FAT data-heap offset overflow".into()))?;
    Ok(Some((bitmap, boot.cluster_size, block_offset)))
}

/// Recovery entry point.
pub fn scan(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    let boot = FatBoot::parse(src, volume)?;
    let fat = Fat::read(src, volume, &boot)?;
    let fat2 = Fat::read_backup(src, volume, &boot);
    let mut summary = FsSummary::new(boot.fat_type.kind(), boot.volume_label.clone());
    summary.warnings.append(&mut Vec::new());
    // A healthy volume writes both FAT copies identically, so any disagreement
    // is a genuine signal of a stale or partially corrupted allocation table.
    // Surface it instead of silently papering over it with the fallback logic.
    if let Some(fat2) = &fat2 {
        let diff = fat_copy_disagreement(&fat, fat2);
        if diff > 0 {
            summary.warnings.push(format!(
                "FAT1 and FAT2 disagree on {diff} byte(s) of the allocation table; the copies may be stale or the volume partially corrupted. Unless a single copy is forced, chain recovery prefers whichever copy better describes each chain."
            ));
        }
    }
    let mut scanner = FatScan {
        src,
        volume,
        boot,
        fat,
        fat2,
        options,
        sink,
        summary,
        visited_dirs: HashSet::new(),
    };
    scanner.scan_root()?;
    Ok(scanner.summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_name_decoding_handles_delete_marker() {
        let mut raw = [b' '; 11];
        raw[..5].copy_from_slice(b"\xE5OOBJ");
        raw[8..].copy_from_slice(b"JPG");
        let (name, lost) = parse_short_name(&raw);
        assert!(lost);
        assert!(name.ends_with(".JPG"));
        assert!(name.starts_with('_'));
    }

    #[test]
    fn small_forced_fat32_layout_is_not_downgraded_by_cluster_count() {
        let mut bytes = relift_testkit::fat32_image().image().to_vec();
        bytes[19..21].copy_from_slice(&0u16.to_le_bytes());
        bytes[32..36].copy_from_slice(&1000u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&8u32.to_le_bytes());
        let src = crate::source::BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let info = probe(&src, &volume).expect("forced FAT32 layout must be recognized");
        assert_eq!(info.kind, FsKind::Fat32);
    }

    #[test]
    fn lfn_checksum_is_stable() {
        let mut short = [b' '; 11];
        short[..8].copy_from_slice(b"LONGFILE");
        short[8..].copy_from_slice(b"TXT");
        assert_eq!(lfn_checksum(&short), lfn_checksum(&short));
    }

    #[test]
    fn first_short_byte_is_reconstructed_from_checksum() {
        let mut short = [b' '; 11];
        short[..8].copy_from_slice(b"PHOTO   ");
        short[8..].copy_from_slice(b"JPG");
        let checksum = lfn_checksum(&short);
        let mut deleted = short;
        deleted[0] = 0xE5;
        assert_eq!(recover_first_short_byte(&deleted, checksum), Some(b'P'));
    }

    fn lfn_entry(order: u8, checksum: u8, text: &str) -> [u8; 32] {
        let mut entry = [0xFFu8; 32];
        entry[0] = order;
        entry[11] = 0x0F;
        entry[13] = checksum;
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut index = 0usize;
        for (start, count) in [(1usize, 5usize), (14, 6), (28, 2)] {
            for slot in 0..count {
                let value = units.get(index).copied().unwrap_or(0);
                let at = start + slot * 2;
                entry[at..at + 2].copy_from_slice(&value.to_le_bytes());
                index += 1;
            }
        }
        entry
    }

    #[test]
    fn deleted_lfn_and_first_character_are_recovered_together() {
        let mut short = [b' '; 11];
        short[..8].copy_from_slice(b"PHOTO   ");
        short[8..].copy_from_slice(b"JPG");
        let checksum = lfn_checksum(&short);
        let mut data = Vec::new();
        data.extend_from_slice(&lfn_entry(1, checksum, "Photo.jpg"));
        let mut deleted = [0u8; 32];
        deleted[..11].copy_from_slice(&short);
        deleted[0] = 0xE5;
        deleted[11] = 0x20;
        deleted[28..32].copy_from_slice(&4096u32.to_le_bytes());
        data.extend_from_slice(&deleted);

        let entries = parse_dir_entries(&data, 0);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "Photo.jpg");
        assert_eq!(entries[0].short_name, "PHOTO.JPG");
        assert!(entries[0].first_char_recovered);
        assert!(!entries[0].first_char_lost);
    }

    #[test]
    fn deleted_chain_is_recovered_from_the_secondary_fat() {
        use crate::fs::{scan_metadata, VecSink};
        use crate::source::BufferSource;

        let fixture = relift_testkit::fat32_image();
        let deleted = fixture
            .files
            .iter()
            .find(|f| f.deleted && f.chain_retained && f.data.len() > 1024)
            .expect("a multi-cluster deleted fixture file");
        let mut bytes = fixture.image().to_vec();
        let fat1 = relift_testkit::FAT32_RESERVED_SECTORS as usize
            * relift_testkit::FAT32_BYTES_PER_SECTOR as usize;
        let clusters = deleted
            .data
            .len()
            .div_ceil(relift_testkit::FAT32_CLUSTER_SIZE as usize) as u32;
        for i in 0..clusters {
            let at = fat1 + (deleted.first_cluster + i) as usize * 4;
            bytes[at..at + 4].fill(0);
        }

        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions::default();
        let mut sink = VecSink::default();
        scan_metadata(&src, &volume, &options, &mut sink).unwrap();

        let candidate = sink
            .items
            .iter()
            .find(|c| c.name == deleted.name())
            .unwrap_or_else(|| {
                panic!(
                    "deleted file not recovered; candidates: {:?}",
                    sink.items.iter().map(|c| &c.name).collect::<Vec<_>>()
                )
            });
        assert_eq!(candidate.size, deleted.data.len() as u64);
        assert!(
            candidate
                .confidence
                .reasons
                .iter()
                .any(|r| r.contains("secondary FAT")),
            "FAT2 provenance should be recorded: {:?}",
            candidate.confidence.reasons
        );
        assert!(
            !candidate.data.is_none(),
            "candidate should carry locatable content"
        );
    }

    /// Zeroing the primary FAT for a deleted chain makes FAT1 and FAT2
    /// disagree; the scanner must surface that instead of silently papering
    /// over it.
    #[test]
    fn fat_copy_disagreement_is_reported() {
        use crate::fs::{scan_metadata, VecSink};
        use crate::source::BufferSource;

        let fixture = relift_testkit::fat32_image();
        let deleted = fixture
            .files
            .iter()
            .find(|f| f.deleted && f.chain_retained && f.data.len() > 1024)
            .expect("a multi-cluster deleted fixture file");
        let mut bytes = fixture.image().to_vec();
        let fat1 = relift_testkit::FAT32_RESERVED_SECTORS as usize
            * relift_testkit::FAT32_BYTES_PER_SECTOR as usize;
        let clusters = deleted
            .data
            .len()
            .div_ceil(relift_testkit::FAT32_CLUSTER_SIZE as usize) as u32;
        for i in 0..clusters {
            let at = fat1 + (deleted.first_cluster + i) as usize * 4;
            bytes[at..at + 4].fill(0);
        }

        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let summary = scan_metadata(&src, &volume, &FsScanOptions::default(), &mut sink).unwrap();
        assert!(
            summary
                .warnings
                .iter()
                .any(|w| w.contains("FAT1 and FAT2 disagree")),
            "a zeroed FAT1 chain must trip the disagreement warning: {:?}",
            summary.warnings
        );
    }

    /// Forcing `fat_table = Fat1` must never fall back to the secondary copy,
    /// even when FAT2 still describes the deleted chain.
    #[test]
    fn fat_table_fat1_ignores_secondary_copy() {
        use crate::fs::{scan_metadata, VecSink};
        use crate::source::BufferSource;

        let fixture = relift_testkit::fat32_image();
        let deleted = fixture
            .files
            .iter()
            .find(|f| f.deleted && f.chain_retained && f.data.len() > 1024)
            .expect("a multi-cluster deleted fixture file");
        let mut bytes = fixture.image().to_vec();
        let fat1 = relift_testkit::FAT32_RESERVED_SECTORS as usize
            * relift_testkit::FAT32_BYTES_PER_SECTOR as usize;
        let clusters = deleted
            .data
            .len()
            .div_ceil(relift_testkit::FAT32_CLUSTER_SIZE as usize) as u32;
        for i in 0..clusters {
            let at = fat1 + (deleted.first_cluster + i) as usize * 4;
            bytes[at..at + 4].fill(0);
        }

        let src = BufferSource::new(bytes);
        let volume = VolumeRef::new(0, src.len());
        let options = FsScanOptions {
            fat_table: FatTableChoice::Fat1,
            ..FsScanOptions::default()
        };
        let mut sink = VecSink::default();
        scan_metadata(&src, &volume, &options, &mut sink).unwrap();

        let candidate = sink
            .items
            .iter()
            .find(|c| c.name == deleted.name())
            .expect("deleted file is still listed from its directory entry");
        assert!(
            !candidate
                .confidence
                .reasons
                .iter()
                .any(|r| r.contains("secondary FAT")),
            "forced Fat1 must not use the secondary copy: {:?}",
            candidate.confidence.reasons
        );
    }
}
