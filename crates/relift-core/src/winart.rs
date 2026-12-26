//! Carving of Windows deletion artifacts.
//!
//! Two structures survive deletion unusually well and directly answer "what
//! was deleted, when, and where was it before?":
//!
//! * `$Recycle.Bin\<SID>\$I<id>` — a small metadata file written next to every
//!   recycled item. Version 1 stores a 520-byte ANSI original path; version 2
//!   stores a length-prefixed UTF-16LE path. Both store the original size and
//!   the deletion time as a Windows FILETIME.
//! * `$Extend\$UsnJrnl:$J` — the NTFS change journal. Each `USN_RECORD_V2` or
//!   `_V3` entry records a file reference, parent reference, timestamp, reason
//!   flags (including `FILE_DELETE` and the two rename flags), attributes and
//!   the file name. Journal records are sparse and are frequently found in
//!   unallocated space after the journal wraps.
//!
//! Both scanners are structural: a candidate is accepted only when every
//! length, offset, alignment and timestamp field is consistent. That keeps the
//! false-positive rate low enough to be useful on raw unallocated space.
//! Both stream the source in bounded windows (16 MiB with 128 KiB overlap),
//! so full multi-terabyte disk images are scanned with constant memory; a
//! record straddling a window boundary is picked up by the overlapping
//! window. Results are evidence leads, not proof of deletion; correlate with
//! `$MFT`, `$LogFile` and application metadata.

use memchr::memmem;
use serde_json::json;

use crate::error::Result;
use crate::source::ReadOnlySource;

/// Largest USN record accepted by the scanner (the format uses a `u32`, but
/// real records are far smaller; the bound limits false positives).
const MAX_USN_RECORD: usize = 64 * 1024;
/// Size of a version-1 `$I` record (test fixture helper).
#[cfg(test)]
const RECYCLE_V1_LEN: usize = 544;
/// Maximum characters in a version-2 `$I` path.
const RECYCLE_V2_MAX_CHARS: usize = 32 * 1024;

#[derive(Debug, Clone)]
pub struct WinArtifactOptions {
    pub max_records: usize,
    /// Accept timestamps between these years (inclusive). Zero timestamps are
    /// always accepted as "unknown".
    pub min_year: i64,
    pub max_year: i64,
}

impl Default for WinArtifactOptions {
    fn default() -> Self {
        Self {
            max_records: 100_000,
            min_year: 1980,
            max_year: 2200,
        }
    }
}

/// A Windows FILETIME with a derived Unix timestamp and ISO-8601 rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filetime {
    pub raw: u64,
    pub unix_seconds: i64,
    pub iso: String,
}

impl Filetime {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "raw": self.raw,
            "unix": self.unix_seconds,
            "iso": self.iso,
        })
    }
}

/// A carved `$I` record.
#[derive(Debug, Clone)]
pub struct RecycleBinEntry {
    /// Absolute offset in the source.
    pub offset: u64,
    pub version: u32,
    pub original_size: u64,
    pub deleted_at: Option<Filetime>,
    pub original_path: String,
    /// True when the record is structurally complete; always true for entries
    /// returned by the scanner (kept for forward compatibility).
    pub complete: bool,
}

impl RecycleBinEntry {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "offset": self.offset,
            "version": self.version,
            "original_size": self.original_size,
            "deleted_at": self.deleted_at.as_ref().map(Filetime::to_json),
            "original_path": self.original_path,
            "complete": self.complete,
        })
    }
}

/// A carved USN journal record.
#[derive(Debug, Clone)]
pub struct UsnRecord {
    pub offset: u64,
    pub length: u32,
    pub major: u16,
    pub minor: u16,
    pub file_reference: u64,
    pub parent_reference: u64,
    pub usn: i64,
    pub timestamp: Option<Filetime>,
    pub reason: u32,
    pub reason_names: Vec<&'static str>,
    pub source_info: u32,
    pub security_id: u32,
    pub attributes: u32,
    pub name: String,
}

impl UsnRecord {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "offset": self.offset,
            "length": self.length,
            "version": format!("{}.{}", self.major, self.minor),
            "file_reference": self.file_reference,
            "parent_reference": self.parent_reference,
            "usn": self.usn,
            "timestamp": self.timestamp.as_ref().map(Filetime::to_json),
            "reason": self.reason,
            "reason_names": self.reason_names,
            "source_info": self.source_info,
            "security_id": self.security_id,
            "attributes": self.attributes,
            "name": self.name,
        })
    }

    pub fn is_deletion(&self) -> bool {
        self.reason & REASON_FILE_DELETE != 0
    }
}

/// Combined result of a Windows-artifact scan.
#[derive(Debug, Clone, Default)]
pub struct WindowsArtifactScan {
    pub recyclebin: Vec<RecycleBinEntry>,
    pub usn: Vec<UsnRecord>,
    pub warnings: Vec<String>,
}

impl WindowsArtifactScan {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "recyclebin": self.recyclebin.iter().map(RecycleBinEntry::to_json).collect::<Vec<_>>(),
            "usn": self.usn.iter().map(UsnRecord::to_json).collect::<Vec<_>>(),
            "warnings": self.warnings,
        })
    }
}

/// Scan a window for both artifact families.
pub fn scan(
    source: &dyn ReadOnlySource,
    base: u64,
    length: u64,
    options: &WinArtifactOptions,
) -> Result<WindowsArtifactScan> {
    let (recyclebin, mut warnings) = scan_recyclebin(source, base, length, options)?;
    let (usn, usn_warnings) = scan_usn(source, base, length, options)?;
    warnings.extend(usn_warnings);
    Ok(WindowsArtifactScan {
        recyclebin,
        usn,
        warnings,
    })
}

/// Streaming window size (bytes). Bounded memory regardless of source size,
/// so full multi-terabyte disk images can be scanned without buffering them.
const SCAN_WINDOW: u64 = 16 * 1024 * 1024;
/// Overlap between consecutive windows. Must be at least [`MAX_USN_RECORD`]
/// and the largest `$I` record, so a record straddling a window boundary is
/// fully visible in exactly one of the two windows that cover it.
const SCAN_OVERLAP: u64 = 128 * 1024;

/// Scan a window for `$I` recycle-bin metadata records. The source is read in
/// bounded streaming windows, never buffered whole.
pub fn scan_recyclebin(
    source: &dyn ReadOnlySource,
    base: u64,
    length: u64,
    options: &WinArtifactOptions,
) -> Result<(Vec<RecycleBinEntry>, Vec<String>)> {
    scan_recyclebin_windowed(source, base, length, options, SCAN_WINDOW, SCAN_OVERLAP)
}

fn scan_recyclebin_windowed(
    source: &dyn ReadOnlySource,
    base: u64,
    length: u64,
    options: &WinArtifactOptions,
    window: u64,
    overlap: u64,
) -> Result<(Vec<RecycleBinEntry>, Vec<String>)> {
    let end = base.saturating_add(length).min(source.len());
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    // Absolute offset before which every record has been consumed or emitted;
    // prevents double-emitting records visible in two overlapping windows.
    let mut consumed = base;
    let mut start = base;
    while start < end {
        let win_end = start.saturating_add(window + overlap).min(end);
        let buf = match source.read_vec(start, win_end.saturating_sub(start)) {
            Ok(b) => b,
            Err(e) => {
                warnings.push(format!("recycle-bin window read failed at {start:#x}: {e}"));
                break;
            }
        };
        let mut candidates = Vec::new();
        for pattern in [[1u8, 0, 0, 0, 0, 0, 0, 0], [2u8, 0, 0, 0, 0, 0, 0, 0]] {
            for hit in memmem::find_iter(&buf, pattern.as_slice()) {
                candidates.push(hit);
            }
        }
        candidates.sort_unstable();
        candidates.dedup();

        let mut next_free = start;
        for at in candidates {
            if out.len() >= options.max_records {
                warnings.push(format!("recycle-bin limit {} reached", options.max_records));
                return Ok((out, warnings));
            }
            let abs = start + at as u64;
            if abs < consumed.max(next_free) {
                continue;
            }
            if let Some((entry, record_end)) = parse_recyclebin_at(&buf, at, start, options) {
                // `record_end` is buffer-relative; the watermarks are absolute.
                next_free = next_free.max(start + record_end as u64);
                consumed = consumed.max(next_free);
                out.push(entry);
            }
        }
        if win_end >= end {
            break;
        }
        start = start.saturating_add(window);
    }
    Ok((out, warnings))
}

/// Scan a window for `$UsnJrnl:$J` records. The source is read in bounded
/// streaming windows, never buffered whole, so a full disk image can be
/// scanned with constant memory.
pub fn scan_usn(
    source: &dyn ReadOnlySource,
    base: u64,
    length: u64,
    options: &WinArtifactOptions,
) -> Result<(Vec<UsnRecord>, Vec<String>)> {
    scan_usn_windowed(source, base, length, options, SCAN_WINDOW, SCAN_OVERLAP)
}

fn scan_usn_windowed(
    source: &dyn ReadOnlySource,
    base: u64,
    length: u64,
    options: &WinArtifactOptions,
    window: u64,
    overlap: u64,
) -> Result<(Vec<UsnRecord>, Vec<String>)> {
    let end = base.saturating_add(length).min(source.len());
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    // Absolute offset before which every record has been consumed or emitted;
    // prevents double-emitting records visible in two overlapping windows.
    let mut consumed = base;
    let mut start = base;
    while start < end {
        let win_end = start.saturating_add(window + overlap).min(end);
        let buf = match source.read_vec(start, win_end.saturating_sub(start)) {
            Ok(b) => b,
            Err(e) => {
                warnings.push(format!("USN window read failed at {start:#x}: {e}"));
                break;
            }
        };
        let mut candidates = Vec::new();
        for pattern in [[2u8, 0, 0, 0], [3u8, 0, 0, 0]] {
            for hit in memmem::find_iter(&buf, pattern.as_slice()) {
                if hit >= 4 {
                    candidates.push(hit - 4);
                }
            }
        }
        candidates.sort_unstable();
        candidates.dedup();

        let mut next_free = start;
        for at in candidates {
            if out.len() >= options.max_records {
                warnings.push(format!("USN limit {} reached", options.max_records));
                return Ok((out, warnings));
            }
            let abs = start + at as u64;
            if abs < consumed.max(next_free) {
                continue;
            }
            if let Some(record) = parse_usn_at(&buf, at, start, options) {
                next_free = next_free.max(abs + record.length as u64);
                consumed = consumed.max(next_free);
                out.push(record);
            }
        }
        if win_end >= end {
            break;
        }
        start = start.saturating_add(window);
    }
    Ok((out, warnings))
}

fn parse_recyclebin_at(
    buf: &[u8],
    at: usize,
    base: u64,
    options: &WinArtifactOptions,
) -> Option<(RecycleBinEntry, usize)> {
    let version_raw = le64(buf, at)?;
    let version = u32::try_from(version_raw).ok()?;
    if version != 1 && version != 2 {
        return None;
    }
    let original_size = le64(buf, at + 8)?;
    if original_size > (1u64 << 60) {
        return None;
    }
    let raw_time = le64(buf, at + 16)?;
    let deleted_at = filetime(raw_time, options);

    if version == 1 {
        let name_start = at + 24;
        let name_end = name_start.checked_add(520)?;
        if name_end > buf.len() {
            return None;
        }
        let name_bytes = &buf[name_start..name_end];
        let nul = name_bytes.iter().position(|&b| b == 0)?;
        if nul == 0 {
            return None;
        }
        let original_path = decode_ansi(&name_bytes[..nul]);
        if original_path.is_empty() {
            return None;
        }
        Some((
            RecycleBinEntry {
                offset: base + at as u64,
                version,
                original_size,
                deleted_at,
                original_path,
                complete: true,
            },
            name_end,
        ))
    } else {
        let chars = le32(buf, at + 24)? as usize;
        if chars == 0 || chars > RECYCLE_V2_MAX_CHARS {
            return None;
        }
        let name_start = at + 28;
        let name_end = name_start.checked_add(chars.checked_mul(2)?)?;
        if name_end > buf.len() {
            return None;
        }
        let units: Vec<u16> = buf[name_start..name_end]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|unit| *unit != 0)
            .collect();
        if units.is_empty() {
            return None;
        }
        let original_path = String::from_utf16_lossy(&units);
        if original_path.is_empty() {
            return None;
        }
        Some((
            RecycleBinEntry {
                offset: base + at as u64,
                version,
                original_size,
                deleted_at,
                original_path,
                complete: true,
            },
            name_end,
        ))
    }
}

/// Parse one `$J` record at `at`. The layout follows MS-FSCC 2.3.62.2
/// (`USN_RECORD_V2`): `RecordLength` at 0x00, `MajorVersion`/`MinorVersion`
/// at 0x04/0x06, 64-bit file and parent references at 0x08/0x10, `Usn` at
/// 0x18, `TimeStamp` at 0x20, `Reason` at 0x28, `SourceInfo`/`SecurityId`/
/// `FileAttributes` at 0x2C/0x30/0x34, `FileNameLength`/`FileNameOffset` at
/// 0x38/0x3A, and the UTF-16LE name at `FileNameOffset`. Records whose
/// `FileNameOffset` is not 60 (for example the 128-bit-file-id V3 variant
/// seen on ReFS) are rejected fail-closed rather than misparsed; NTFS
/// journals contain V2 records.
fn parse_usn_at(
    buf: &[u8],
    at: usize,
    base: u64,
    options: &WinArtifactOptions,
) -> Option<UsnRecord> {
    let length = le32(buf, at)? as usize;
    if !(60..=MAX_USN_RECORD).contains(&length) || length % 8 != 0 {
        return None;
    }
    if at.checked_add(length)? > buf.len() {
        return None;
    }
    let major = le16(buf, at + 4)?;
    let minor = le16(buf, at + 6)?;
    if !(major == 2 || major == 3) || minor != 0 {
        return None;
    }
    let file_reference = le64(buf, at + 8)?;
    let parent_reference = le64(buf, at + 16)?;
    let usn = le64(buf, at + 24)? as i64;
    let timestamp = filetime(le64(buf, at + 32)?, options);
    let reason = le32(buf, at + 40)?;
    let source_info = le32(buf, at + 44)?;
    let security_id = le32(buf, at + 48)?;
    let attributes = le32(buf, at + 52)?;
    let name_len = le16(buf, at + 56)? as usize;
    let name_off = le16(buf, at + 58)? as usize;
    if name_off != 60 || name_len == 0 || name_len % 2 != 0 {
        return None;
    }
    if name_len > length - 60 {
        return None;
    }
    // Records are eight-byte aligned. `FileNameLength` may or may not include
    // the terminating null, so accept either aligned size.
    let min_len = (60 + name_len).div_ceil(8) * 8;
    let max_len = (60 + name_len + 2).div_ceil(8) * 8;
    if length < min_len || length > max_len {
        return None;
    }
    let name_bytes = &buf[at + 60..at + 60 + name_len];
    let units: Vec<u16> = name_bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    if units.is_empty() {
        return None;
    }
    let name = String::from_utf16_lossy(&units);
    if name.is_empty() {
        return None;
    }
    Some(UsnRecord {
        offset: base + at as u64,
        length: length as u32,
        major,
        minor,
        file_reference,
        parent_reference,
        usn,
        timestamp,
        reason,
        reason_names: reason_names(reason),
        source_info,
        security_id,
        attributes,
        name,
    })
}

fn decode_ansi(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    }
}

fn filetime(raw: u64, options: &WinArtifactOptions) -> Option<Filetime> {
    if raw == 0 {
        return None;
    }
    const TICKS_PER_SECOND: u64 = 10_000_000;
    const UNIX_EPOCH_TICKS: u64 = 11_644_473_600;
    let seconds = raw / TICKS_PER_SECOND;
    if seconds < UNIX_EPOCH_TICKS {
        return None;
    }
    let unix_seconds = (seconds - UNIX_EPOCH_TICKS) as i64;
    let iso = iso8601(unix_seconds);
    let year: i64 = iso.get(0..4)?.parse().ok()?;
    if year < options.min_year || year > options.max_year {
        return None;
    }
    Some(Filetime {
        raw,
        unix_seconds,
        iso,
    })
}

fn iso8601(unix_seconds: i64) -> String {
    let days = unix_seconds.div_euclid(86_400);
    let secs = unix_seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs / 3600;
    let minute = (secs % 3600) / 60;
    let second = secs % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *bytes.get(at)?,
        *bytes.get(at + 1)?,
        *bytes.get(at + 2)?,
        *bytes.get(at + 3)?,
    ]))
}

fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes([
        *bytes.get(at)?,
        *bytes.get(at + 1)?,
        *bytes.get(at + 2)?,
        *bytes.get(at + 3)?,
        *bytes.get(at + 4)?,
        *bytes.get(at + 5)?,
        *bytes.get(at + 6)?,
        *bytes.get(at + 7)?,
    ]))
}

pub const REASON_DATA_OVERWRITE: u32 = 0x0000_0001;
pub const REASON_DATA_EXTEND: u32 = 0x0000_0002;
pub const REASON_DATA_TRUNCATION: u32 = 0x0000_0004;
pub const REASON_FILE_CREATE: u32 = 0x0000_0100;
pub const REASON_FILE_DELETE: u32 = 0x0000_0200;
pub const REASON_EA_CHANGE: u32 = 0x0000_0400;
pub const REASON_SECURITY_CHANGE: u32 = 0x0000_0800;
pub const REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
pub const REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;
pub const REASON_BASIC_INFO_CHANGE: u32 = 0x0000_8000;
pub const REASON_HARD_LINK_CHANGE: u32 = 0x0001_0000;
pub const REASON_COMPRESSION_CHANGE: u32 = 0x0002_0000;
pub const REASON_ENCRYPTION_CHANGE: u32 = 0x0004_0000;
pub const REASON_CLOSE: u32 = 0x8000_0000;

fn reason_names(reason: u32) -> Vec<&'static str> {
    const FLAGS: &[(u32, &str)] = &[
        (REASON_DATA_OVERWRITE, "DATA_OVERWRITE"),
        (REASON_DATA_EXTEND, "DATA_EXTEND"),
        (REASON_DATA_TRUNCATION, "DATA_TRUNCATION"),
        (0x0000_0010, "NAMED_DATA_OVERWRITE"),
        (0x0000_0020, "NAMED_DATA_EXTEND"),
        (0x0000_0040, "NAMED_DATA_TRUNCATION"),
        (REASON_FILE_CREATE, "FILE_CREATE"),
        (REASON_FILE_DELETE, "FILE_DELETE"),
        (REASON_EA_CHANGE, "EA_CHANGE"),
        (REASON_SECURITY_CHANGE, "SECURITY_CHANGE"),
        (REASON_RENAME_OLD_NAME, "RENAME_OLD_NAME"),
        (REASON_RENAME_NEW_NAME, "RENAME_NEW_NAME"),
        (0x0000_4000, "INDEXABLE_CHANGE"),
        (REASON_BASIC_INFO_CHANGE, "BASIC_INFO_CHANGE"),
        (REASON_HARD_LINK_CHANGE, "HARD_LINK_CHANGE"),
        (REASON_COMPRESSION_CHANGE, "COMPRESSION_CHANGE"),
        (REASON_ENCRYPTION_CHANGE, "ENCRYPTION_CHANGE"),
        (0x0008_0000, "OBJECT_ID_CHANGE"),
        (0x0010_0000, "REPARSE_POINT_CHANGE"),
        (0x0020_0000, "STREAM_CHANGE"),
        (0x0040_0000, "TRANSACTED_CHANGE"),
        (0x0080_0000, "INTEGRITY_CHANGE"),
        (REASON_CLOSE, "CLOSE"),
    ];
    FLAGS
        .iter()
        .filter(|(flag, _)| reason & flag != 0)
        .map(|(_, name)| *name)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    fn put_u64(buf: &mut [u8], at: usize, value: u64) {
        buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], at: usize, value: u32) {
        buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u16(buf: &mut [u8], at: usize, value: u16) {
        buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn filetime_for(unix_seconds: i64) -> u64 {
        (unix_seconds as u64 + 11_644_473_600) * 10_000_000
    }

    fn recycle_v2(size: u64, unix: i64, path: &str) -> Vec<u8> {
        let units: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = vec![0u8; 28 + units.len() * 2];
        put_u64(&mut buf, 0, 2);
        put_u64(&mut buf, 8, size);
        put_u64(&mut buf, 16, filetime_for(unix));
        put_u32(&mut buf, 24, units.len() as u32);
        for (i, unit) in units.iter().enumerate() {
            put_u16(&mut buf, 28 + i * 2, *unit);
        }
        buf
    }

    fn recycle_v1(size: u64, unix: i64, path: &str) -> Vec<u8> {
        let mut buf = vec![0u8; RECYCLE_V1_LEN];
        put_u64(&mut buf, 0, 1);
        put_u64(&mut buf, 8, size);
        put_u64(&mut buf, 16, filetime_for(unix));
        let bytes = path.as_bytes();
        buf[24..24 + bytes.len()].copy_from_slice(bytes);
        buf
    }

    fn usn_record(major: u16, reason: u32, name: &str) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let name_len = units.len() * 2;
        let length = (60 + name_len).div_ceil(8) * 8;
        let mut buf = vec![0u8; length];
        put_u32(&mut buf, 0, length as u32);
        put_u16(&mut buf, 4, major);
        put_u16(&mut buf, 6, 0);
        put_u64(&mut buf, 8, 0x1234_5678);
        put_u64(&mut buf, 16, 0x9abc_def0);
        put_u64(&mut buf, 24, 42);
        put_u64(&mut buf, 32, filetime_for(1_700_000_000));
        put_u32(&mut buf, 40, reason);
        put_u32(&mut buf, 44, 1);
        put_u32(&mut buf, 48, 7);
        put_u32(&mut buf, 52, 0x20);
        put_u16(&mut buf, 56, name_len as u16);
        put_u16(&mut buf, 58, 60);
        for (i, unit) in units.iter().enumerate() {
            put_u16(&mut buf, 60 + i * 2, *unit);
        }
        buf
    }

    #[test]
    fn carves_recyclebin_v1_and_v2() {
        let mut data = vec![0u8; 64];
        let v1 = recycle_v1(4096, 1_700_000_000, "C:\\Windows\\notepad.exe");
        data.extend_from_slice(&v1);
        data.extend_from_slice(&[0u8; 32]);
        let v2 = recycle_v2(8192, 1_710_000_000, "C:\\Users\\analyst\\secret.docx");
        data.extend_from_slice(&v2);
        let source = BufferSource::new(data);
        let (entries, warnings) =
            scan_recyclebin(&source, 0, source.len(), &WinArtifactOptions::default()).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(entries.len(), 2, "{entries:#?}");
        assert_eq!(entries[0].version, 1);
        assert_eq!(entries[0].original_size, 4096);
        assert_eq!(entries[0].original_path, "C:\\Windows\\notepad.exe");
        assert_eq!(entries[1].version, 2);
        assert_eq!(entries[1].original_path, "C:\\Users\\analyst\\secret.docx");
        assert!(entries[0].deleted_at.is_some());
    }

    #[test]
    fn carves_usn_v2_and_v3_deletions() {
        let mut data = vec![0xAAu8; 128];
        let v2 = usn_record(
            2,
            REASON_FILE_DELETE | REASON_CLOSE,
            "C:\\Users\\analyst\\deleted.txt",
        );
        data.extend_from_slice(&v2);
        data.extend_from_slice(&[0u8; 16]);
        let v3 = usn_record(
            3,
            REASON_RENAME_OLD_NAME | REASON_RENAME_NEW_NAME,
            "C:\\Temp\\renamed.bin",
        );
        data.extend_from_slice(&v3);
        let source = BufferSource::new(data);
        let (records, warnings) =
            scan_usn(&source, 0, source.len(), &WinArtifactOptions::default()).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(records.len(), 2, "{records:#?}");
        assert_eq!(records[0].major, 2);
        assert!(records[0].is_deletion());
        assert!(records[0].reason_names.contains(&"FILE_DELETE"));
        assert_eq!(records[0].name, "C:\\Users\\analyst\\deleted.txt");
        assert_eq!(records[1].major, 3);
        assert!(records[1].reason_names.contains(&"RENAME_OLD_NAME"));
        assert!(records[1].reason_names.contains(&"RENAME_NEW_NAME"));
    }

    #[test]
    fn rejects_random_bytes() {
        let mut data = vec![0u8; 4096];
        let mut x = 0xdead_beefu32;
        for b in &mut data {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = (x & 0xff) as u8;
        }
        let source = BufferSource::new(data);
        let scan = scan(&source, 0, source.len(), &WinArtifactOptions::default()).unwrap();
        assert!(scan.recyclebin.is_empty());
        assert!(scan.usn.is_empty());
    }

    #[test]
    fn usn_scan_streams_across_window_boundaries() {
        // window=100, overlap=64: rec_c straddles the first window's end and
        // is only fully visible in the second window. All three records must
        // be emitted exactly once.
        let mut data = Vec::new();
        let rec_a = usn_record(2, REASON_FILE_CREATE, "a.txt");
        let rec_b = usn_record(2, REASON_FILE_DELETE, "b.txt");
        let rec_c = usn_record(2, REASON_CLOSE, "c.txt");
        data.extend_from_slice(&rec_a);
        data.extend_from_slice(&rec_b);
        data.extend_from_slice(&rec_c);
        data.extend(std::iter::repeat_n(0xAAu8, 84));
        let source = BufferSource::new(data);
        let (records, warnings) = scan_usn_windowed(
            &source,
            0,
            source.len() as u64,
            &WinArtifactOptions::default(),
            100,
            64,
        )
        .unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let names: Vec<&str> = records.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "b.txt", "c.txt"]);
        // Offsets must be absolute source offsets, not window-relative.
        assert_eq!(records[0].offset, 0);
        assert_eq!(records[1].offset, rec_a.len() as u64);
        assert_eq!(records[2].offset, (rec_a.len() + rec_b.len()) as u64);
    }

    #[test]
    fn recyclebin_scan_streams_across_window_boundaries() {
        // V1 records are 544 bytes; window=600, overlap=600 so the third
        // record straddles the first window and is found in the second.
        let mut data = Vec::new();
        let v1 = recycle_v1(1000, 1_700_000_000, "C:\\one.txt");
        let v2 = recycle_v1(2000, 1_700_000_100, "C:\\two.txt");
        let v3 = recycle_v1(3000, 1_700_000_200, "C:\\three.txt");
        data.extend_from_slice(&v1);
        data.extend_from_slice(&v2);
        data.extend_from_slice(&v3);
        data.extend(std::iter::repeat_n(0xAAu8, 168));
        let source = BufferSource::new(data);
        let (entries, warnings) = scan_recyclebin_windowed(
            &source,
            0,
            source.len() as u64,
            &WinArtifactOptions::default(),
            600,
            600,
        )
        .unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let paths: Vec<&str> = entries.iter().map(|e| e.original_path.as_str()).collect();
        assert_eq!(paths, vec!["C:\\one.txt", "C:\\two.txt", "C:\\three.txt"]);
        assert_eq!(entries[0].offset, 0);
        assert_eq!(entries[1].offset, 544);
        assert_eq!(entries[2].offset, 1088);
    }

    #[test]
    fn filetime_conversion_is_correct() {
        // 1980-01-01 is the earliest timestamp the default policy accepts.
        let ft = filetime_for(315_532_800);
        let parsed = filetime(ft, &WinArtifactOptions::default()).unwrap();
        assert_eq!(parsed.iso, "1980-01-01T00:00:00Z");
        let ft = filetime_for(1_700_000_000);
        let parsed = filetime(ft, &WinArtifactOptions::default()).unwrap();
        assert_eq!(parsed.iso, "2023-11-14T22:13:20Z");
    }
}
