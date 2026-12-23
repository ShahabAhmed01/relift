//! Bounds-checked little/big-endian readers and timestamp formatting.
//!
//! Every parser in Relift reads attacker-controlled bytes. These helpers return
//! `None` instead of panicking so a fuzzed or corrupted image can never bring
//! the process down through an out-of-range slice.

use crate::error::{Error, Result};

#[inline]
pub fn u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
pub fn u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

#[inline]
pub fn u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
pub fn u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
pub fn u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

#[inline]
pub fn u64_be(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

#[inline]
pub fn i8_at(buf: &[u8], off: usize) -> Option<i8> {
    buf.get(off).copied().map(|v| v as i8)
}

#[inline]
pub fn u8_at(buf: &[u8], off: usize) -> Option<u8> {
    buf.get(off).copied()
}

#[inline]
pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    memchr::memmem::find(haystack, needle)
}

#[inline]
pub fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    memchr::memmem::rfind(haystack, needle)
}

/// Round `value` up to a multiple of `align`. Returns `None` on overflow.
#[inline]
pub fn align_up(value: u64, align: u64) -> Option<u64> {
    if align == 0 {
        return None;
    }
    let rem = value % align;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(align - rem)
    }
}

/// Checked range validation.
#[inline]
pub fn checked_range(offset: u64, len: u64, total: u64) -> Result<()> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| Error::Corrupt("offset arithmetic overflow".to_string()))?;
    if end > total {
        return Err(Error::Corrupt(format!(
            "structure claims bytes {offset:#x}..{end:#x} beyond source length {total:#x}"
        )));
    }
    Ok(())
}

/// Read a u16 from an owned buffer, or return an `UnexpectedEof` error.
pub fn require_u16_le(buf: &[u8], off: usize, what: &str) -> Result<u16> {
    u16_le(buf, off).ok_or_else(|| Error::Corrupt(format!("{what}: truncated u16 at {off}")))
}

pub fn require_u32_le(buf: &[u8], off: usize, what: &str) -> Result<u32> {
    u32_le(buf, off).ok_or_else(|| Error::Corrupt(format!("{what}: truncated u32 at {off}")))
}

pub fn require_u64_le(buf: &[u8], off: usize, what: &str) -> Result<u64> {
    u64_le(buf, off).ok_or_else(|| Error::Corrupt(format!("{what}: truncated u64 at {off}")))
}

/// Parse an RFC 3339-like timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`)
/// into Unix seconds. A timestamp without a zone suffix is interpreted as UTC;
/// callers that handle zone-less timestamps should document that assumption.
pub fn rfc3339_to_unix(value: &str) -> Option<i64> {
    let value = value.trim();
    let (date, rest) = value.split_once(['T', 't', ' '])?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: u32 = date_parts.next()?.parse().ok()?;
    let day: u32 = date_parts.next()?.parse().ok()?;
    if date_parts.next().is_some() || !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    if !(1..=max_day).contains(&day) {
        return None;
    }
    let (time, zone) = if let Some(stripped) = rest.strip_suffix(['Z', 'z']) {
        (stripped, 0i64)
    } else if let Some(pos) = rest.rfind(['+', '-']) {
        let (time, offset) = rest.split_at(pos);
        let sign = if offset.starts_with('-') { -1i64 } else { 1 };
        let offset = &offset[1..];
        let (hours, minutes) = offset.split_once(':')?;
        let hours: i64 = hours.parse().ok()?;
        let minutes: i64 = minutes.parse().ok()?;
        if !(0..=23).contains(&hours) || !(0..=59).contains(&minutes) {
            return None;
        }
        (time, sign * (hours * 3600 + minutes * 60))
    } else {
        (rest, 0i64)
    };
    let time = time.split('.').next().unwrap_or(time);
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some()
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    // Howard Hinnant's `days_from_civil`.
    let year_adjusted = if month <= 2 { year - 1 } else { year };
    let era = if year_adjusted >= 0 {
        year_adjusted
    } else {
        year_adjusted - 399
    } / 400;
    let yoe = year_adjusted - era * 400;
    let month_prime = (i64::from(month) + 9) % 12;
    let doy = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?;
    seconds.checked_sub(zone)
}

/// Convert Unix seconds to a civil UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// Implemented locally to avoid a date/time dependency in the engine. Handles
/// the full range representable by `i64` seconds; returns `None` for years
/// outside 1..=9999.
pub fn unix_to_iso(secs: i64) -> Option<String> {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    if !(1..=9999).contains(&y) {
        return None;
    }
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    Some(format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z"))
}

/// Convert Unix seconds plus nanoseconds to a civil UTC timestamp.
///
/// Fractional seconds use 0, 3, 6, or 9 digits, matching the precision policy
/// of the RFC 3339 formatter this replaced, so session output stays stable.
pub fn unix_to_iso_nanos(secs: i64, nsec: u32) -> Option<String> {
    let base = unix_to_iso(secs)?;
    if nsec == 0 {
        return Some(base);
    }
    let digits = if nsec.is_multiple_of(1_000_000) {
        3
    } else if nsec.is_multiple_of(1_000) {
        6
    } else {
        9
    };
    let frac = match digits {
        3 => format!("{:03}", nsec / 1_000_000),
        6 => format!("{:06}", nsec / 1_000),
        _ => format!("{nsec:09}"),
    };
    Some(format!("{}.{frac}Z", &base[..base.len() - 1]))
}

/// Howard Hinnant's `civil_from_days` algorithm.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Convert a Windows FILETIME (100 ns units since 1601-01-01) to ISO-8601 UTC.
pub fn filetime_to_iso(ft: u64) -> Option<String> {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let secs = ft / 10_000_000;
    if secs < EPOCH_DIFF_SECS {
        return None;
    }
    unix_to_iso((secs - EPOCH_DIFF_SECS) as i64)
}

/// Convert a FAT date/time pair to ISO-8601-like local time without a zone.
///
/// FAT timestamps have no timezone. We deliberately do not pretend they do; the
/// returned string carries no `Z` suffix and callers label it as local time.
pub fn fat_datetime_to_iso(date: u16, time: u16) -> Option<String> {
    if date == 0 {
        return None;
    }
    let year = 1980 + ((date >> 9) & 0x7f) as i64;
    let month = ((date >> 5) & 0x0f) as u32;
    let day = (date & 0x1f) as u32;
    let hour = ((time >> 11) & 0x1f) as u32;
    let minute = ((time >> 5) & 0x3f) as u32;
    let second = ((time & 0x1f) * 2) as u32;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
    ))
}

/// Convert an exFAT timestamp (DOS date/time in a packed u32) to ISO-like local.
pub fn exfat_datetime_to_iso(raw: u32) -> Option<String> {
    if raw == 0 {
        return None;
    }
    let time = (raw & 0xffff) as u16;
    let date = (raw >> 16) as u16;
    fat_datetime_to_iso(date, time)
}

/// Shannon entropy of a byte buffer, in bits per byte (0.0..=8.0).
///
/// Used as a heuristic signal for carved candidates: unrecognized content
/// with entropy near 8.0 is usually random (overwritten or compressed), while
/// structured/text-like content sits lower. Recognized formats short-circuit
/// this check because legitimately compressed/encrypted files are also
/// near 8.0. This is a hint, never proof.
pub fn shannon_entropy(buf: &[u8]) -> f64 {
    if buf.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in buf {
        counts[b as usize] += 1;
    }
    let total = buf.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count == 0 {
            continue;
        }
        let p = count as f64 / total;
        entropy -= p * p.log2();
    }
    entropy
}

/// Parse a byte size with optional binary suffix: `512`, `4K`, `16MiB`,
/// `2G`, `1TiB` (case-insensitive, `KB`/`KiB`/`K` all mean 1024).
pub fn parse_size(text: &str) -> Option<u64> {
    let text = text.trim().to_ascii_lowercase();
    if text.is_empty() {
        return None;
    }
    let (digits, mult) =
        if let Some(stripped) = text.strip_suffix("tib").or_else(|| text.strip_suffix('t')) {
            (stripped, 1u64 << 40)
        } else if let Some(stripped) = text.strip_suffix("gib").or_else(|| text.strip_suffix('g')) {
            (stripped, 1u64 << 30)
        } else if let Some(stripped) = text.strip_suffix("mib").or_else(|| text.strip_suffix('m')) {
            (stripped, 1u64 << 20)
        } else if let Some(stripped) = text.strip_suffix("kib").or_else(|| text.strip_suffix('k')) {
            (stripped, 1u64 << 10)
        } else if let Some(stripped) = text.strip_suffix("b") {
            (stripped, 1u64)
        } else {
            (text.as_str(), 1u64)
        };
    let digits = digits.trim_end_matches("ib").trim();
    if digits.is_empty() {
        return None;
    }
    let value: u64 = digits.parse().ok()?;
    value.checked_mul(mult)
}

/// Human-readable byte count.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut value = n as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Format seconds as `h:mm:ss` / `m:ss`.
pub fn human_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

/// Decode UTF-16LE bytes into a `String`, replacing unpaired surrogates.
/// Decode a NUL-terminated UTF-16LE field.
///
/// Long-file-name entries pad the final slot with `0x0000` and then
/// `0xFFFF`; GPT label fields and exFAT names also use NUL termination.
/// Both padding forms are treated as end-of-string so recovered names never
/// carry replacement characters into the output path.
pub fn utf16le_to_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0 && *u != 0xFFFF)
        .collect();
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_bounds_checked() {
        let buf = [1u8, 2, 3];
        assert_eq!(u16_le(&buf, 1), Some(0x0302));
        assert_eq!(u32_le(&buf, 1), None);
        assert_eq!(u64_le(&buf, 0), None);
        assert_eq!(i8_at(&buf, 9), None);
    }

    #[test]
    fn utf16_fields_stop_at_nul_or_ffff_padding() {
        assert_eq!(utf16le_to_string(b"n\0a\0m\0e\0\0\0"), "name");
        assert_eq!(utf16le_to_string(b"x\0y\0\xff\xff\xff\xff"), "xy");
    }

    #[test]
    fn epoch_formats_correctly() {
        assert_eq!(unix_to_iso(0).as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(
            unix_to_iso(1_700_000_000).as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
        assert_eq!(unix_to_iso(-1).as_deref(), Some("1969-12-31T23:59:59Z"));
    }

    #[test]
    fn filetime_epoch_converts() {
        // 2024-01-01T00:00:00Z
        assert_eq!(
            filetime_to_iso(133_485_408_000_000_000).as_deref(),
            Some("2024-01-01T00:00:00Z")
        );
    }

    #[test]
    fn align_and_ranges() {
        assert_eq!(align_up(5, 4), Some(8));
        assert_eq!(align_up(u64::MAX, 2), None);
        assert!(checked_range(10, 5, 16).is_ok());
        assert!(checked_range(10, 7, 16).is_err());
    }
}
