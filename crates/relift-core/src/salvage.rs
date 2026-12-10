//! ZIP archive salvage ("repair a damaged archive").
//!
//! A ZIP central directory is the first thing lost when an archive is
//! truncated, overwritten, or carved out of unallocated space. The local file
//! headers are much more resilient: each entry repeats its name, method, CRC
//! and (usually) sizes immediately before its data. This module scans for
//! `PK\x03\x04` local headers, inflates each entry independently, verifies the
//! CRC-32, and writes the survivors into a fresh archive. That is the same
//! recovery strategy as Info-ZIP's `zip -FF`, implemented read-only.
//!
//! Supported: stored (method 0) and deflate (method 8) entries, entries with a
//! data descriptor (`flag & 0x08`), UTF-8 and legacy file names, and
//! CRC-verified output. Not supported: encryption, ZIP64, and methods other
//! than stored/deflate. Encrypted entries are reported but not extracted.
//!
//! Every extracted byte is validated before it is written. The source is never
//! modified; output goes through the same destination-safety checks as file
//! recovery.

use std::collections::HashSet;
use std::io::{self, Write};
use std::path::Path;

use memchr::memmem;
use serde_json::json;

use crate::error::{Error, Result};
use crate::safety::{self, DestinationDirectory};
use crate::source::ReadOnlySource;

const LOCAL_SIG: &[u8; 4] = b"PK\x03\x04";
const DESCRIPTOR_SIG: &[u8; 4] = b"PK\x07\x08";
const FIND_CHUNK: u64 = 8 * 1024 * 1024;
/// Upper bound on a single entry read. `ReadOnlySource::read_vec` caps a
/// buffered read at 64 MiB, so leave headroom for the local header.
const MAX_ENTRY_READ: u64 = 56 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SalvageOptions {
    /// Maximum uncompressed bytes per entry. Larger entries are skipped.
    pub max_entry_bytes: usize,
    /// Reject entries whose CRC-32 does not match. When false the entry is
    /// returned with `crc_ok: false`.
    pub require_crc: bool,
    /// Maximum entries returned.
    pub max_entries: usize,
}

impl Default for SalvageOptions {
    fn default() -> Self {
        Self {
            max_entry_bytes: 32 * 1024 * 1024,
            require_crc: true,
            max_entries: 10_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionMethod {
    Stored,
    Deflated,
}

impl CompressionMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Deflated => "deflate",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SalvagedEntry {
    /// Absolute offset of the local header in the source.
    pub offset: u64,
    pub name: String,
    pub method: CompressionMethod,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    pub computed_crc32: u32,
    pub crc_ok: bool,
    pub flags: u16,
    pub used_data_descriptor: bool,
    pub data: Vec<u8>,
}

impl SalvagedEntry {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "offset": self.offset,
            "name": self.name,
            "method": self.method.as_str(),
            "compressed_size": self.compressed_size,
            "uncompressed_size": self.uncompressed_size,
            "crc32": format!("{:08x}", self.crc32),
            "computed_crc32": format!("{:08x}", self.computed_crc32),
            "crc_ok": self.crc_ok,
            "flags": self.flags,
            "data_descriptor": self.used_data_descriptor,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct SalvageReport {
    pub entries: Vec<SalvagedEntry>,
    pub warnings: Vec<String>,
    /// Number of bytes searched.
    pub scanned_bytes: u64,
}

impl SalvageReport {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "entries": self.entries.iter().map(SalvagedEntry::to_json).collect::<Vec<_>>(),
            "warnings": self.warnings,
            "scanned_bytes": self.scanned_bytes,
        })
    }

    pub fn recovered_bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.data.len() as u64).sum()
    }
}

/// Scan a window for ZIP local headers and recover every entry that validates.
pub fn salvage_zip(
    source: &dyn ReadOnlySource,
    base: u64,
    length: u64,
    options: &SalvageOptions,
) -> Result<SalvageReport> {
    let base = base.min(source.len());
    let end = base.saturating_add(length).min(source.len());
    let mut report = SalvageReport {
        scanned_bytes: end.saturating_sub(base),
        ..SalvageReport::default()
    };
    if end <= base {
        report.warnings.push("empty source window".into());
        return Ok(report);
    }

    // Stream hits instead of collecting every local-header offset first. A
    // crafted source can contain a signature every four bytes; materialising
    // that list before `max_entries` is applied is an unbounded allocation.
    let mut covered_until = 0u64;
    let mut seen_offsets = HashSet::new();
    let mut pos = base;
    'scan: while pos < end {
        let take = (end - pos).min(FIND_CHUNK);
        let chunk = source.read_vec(pos, take)?;
        for hit in memmem::find_iter(&chunk, LOCAL_SIG) {
            if report.entries.len() >= options.max_entries {
                report
                    .warnings
                    .push(format!("entry limit {} reached", options.max_entries));
                break 'scan;
            }
            let offset = pos + hit as u64;
            if offset < covered_until || !seen_offsets.insert(offset) {
                continue;
            }
            let available = end - offset;
            let want = available.min(MAX_ENTRY_READ);
            let buf = match source.read_vec(offset, want) {
                Ok(buf) => buf,
                Err(err) => {
                    report.warnings.push(format!("read at {offset:#x}: {err}"));
                    continue;
                }
            };
            match parse_entry(&buf, offset, options) {
                Ok(Some((entry, consumed))) => {
                    covered_until = offset + consumed;
                    report.entries.push(entry);
                }
                Ok(None) => {}
                Err(message) => report
                    .warnings
                    .push(format!("entry at {offset:#x}: {message}")),
            }
        }
        if take <= LOCAL_SIG.len() as u64 {
            break;
        }
        pos += take - (LOCAL_SIG.len() as u64 - 1);
    }
    Ok(report)
}

fn parse_entry(
    buf: &[u8],
    offset: u64,
    options: &SalvageOptions,
) -> std::result::Result<Option<(SalvagedEntry, u64)>, String> {
    if buf.len() < 30 || &buf[..4] != LOCAL_SIG {
        return Ok(None);
    }
    let flags = le16(buf, 6);
    let method_raw = le16(buf, 8);
    let crc = le32(buf, 14);
    let compressed_size = le32(buf, 18) as u64;
    let uncompressed_size = le32(buf, 22) as u64;
    let name_len = le16(buf, 26) as usize;
    let extra_len = le16(buf, 28) as usize;
    if name_len == 0 || name_len > 4096 {
        return Ok(None);
    }
    let data_start = 30usize
        .checked_add(name_len)
        .and_then(|v| v.checked_add(extra_len))
        .ok_or("header length overflow")?;
    if data_start > buf.len() {
        return Ok(None);
    }
    if flags & 0x0001 != 0 {
        return Ok(None); // encrypted; cannot validate or extract
    }
    if compressed_size == u32::MAX as u64
        || uncompressed_size == u32::MAX as u64
        || compressed_size == 0xffff_ffff
    {
        return Err("ZIP64 entries are not supported".into());
    }
    let method = match method_raw {
        0 => CompressionMethod::Stored,
        8 => CompressionMethod::Deflated,
        other => return Err(format!("unsupported compression method {other}")),
    };
    let has_descriptor = flags & 0x0008 != 0;
    let name = decode_name(&buf[30..30 + name_len], flags & 0x0800 != 0);

    let (data, compressed_used, descriptor) = if has_descriptor {
        match method {
            CompressionMethod::Deflated => {
                let (data, used) = inflate(&buf[data_start..], options.max_entry_bytes)
                    .ok_or("deflate stream did not terminate within the entry limit")?;
                let descriptor_at = data_start + used;
                let descriptor = parse_descriptor(buf, descriptor_at);
                (data, used, descriptor)
            }
            CompressionMethod::Stored => {
                let Some(descriptor_at) =
                    memmem::find(&buf[data_start..], DESCRIPTOR_SIG).map(|p| data_start + p)
                else {
                    return Err("stored entry has a data descriptor that was not found".into());
                };
                let data = buf[data_start..descriptor_at].to_vec();
                let descriptor = parse_descriptor(buf, descriptor_at);
                let used = descriptor_at - data_start;
                (data, used, descriptor)
            }
        }
    } else {
        let compressed = usize::try_from(compressed_size).map_err(|_| "size overflow")?;
        if data_start
            .checked_add(compressed)
            .map(|end| end > buf.len())
            .unwrap_or(true)
        {
            return Err("entry extends beyond the readable window".into());
        }
        let raw = &buf[data_start..data_start + compressed];
        let data = match method {
            CompressionMethod::Stored => raw.to_vec(),
            CompressionMethod::Deflated => {
                let (data, used) = inflate(raw, options.max_entry_bytes).ok_or("deflate failed")?;
                if used != raw.len() {
                    return Err(format!(
                        "deflate consumed {used} of {} compressed bytes",
                        raw.len()
                    ));
                }
                data
            }
        };
        (data, compressed, None)
    };

    if data.len() > options.max_entry_bytes {
        return Err("uncompressed entry exceeds the entry limit".into());
    }
    let computed = crc32fast::hash(&data);
    let (crc32, expected_uncompressed, descriptor_len) = match descriptor {
        Some((crc, uncompressed, len)) => (crc, uncompressed, len),
        None => (crc, uncompressed_size, 0usize),
    };
    let crc_ok = computed == crc32;
    if !crc_ok && options.require_crc {
        return Err(format!(
            "CRC mismatch (header {crc32:08x}, computed {computed:08x})"
        ));
    }
    if expected_uncompressed != 0 && expected_uncompressed != data.len() as u64 {
        return Err(format!(
            "uncompressed size mismatch (header {expected_uncompressed}, got {})",
            data.len()
        ));
    }
    let consumed = data_start as u64 + compressed_used as u64 + descriptor_len as u64;
    Ok(Some((
        SalvagedEntry {
            offset,
            name,
            method,
            compressed_size: compressed_used as u64,
            uncompressed_size: data.len() as u64,
            crc32,
            computed_crc32: computed,
            crc_ok,
            flags,
            used_data_descriptor: has_descriptor,
            data,
        },
        consumed,
    )))
}

/// Parse a data descriptor at `at`. Returns (crc, uncompressed size, length).
/// The optional `PK\x07\x08` signature is accepted with or without its
/// signature.
fn parse_descriptor(buf: &[u8], at: usize) -> Option<(u32, u64, usize)> {
    if buf.get(at..at + 4) == Some(DESCRIPTOR_SIG) {
        if at + 16 > buf.len() {
            return None;
        }
        Some((le32(buf, at + 4), le32(buf, at + 12) as u64, 16))
    } else {
        if at + 12 > buf.len() {
            return None;
        }
        Some((le32(buf, at), le32(buf, at + 8) as u64, 12))
    }
}

fn decode_name(bytes: &[u8], utf8: bool) -> String {
    if utf8 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    }
}

fn inflate(data: &[u8], max_output: usize) -> Option<(Vec<u8>, usize)> {
    let mut decoder = flate2::Decompress::new(false);
    let mut out = Vec::new();
    let mut input = 0usize;
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let status = decoder
            .decompress(&data[input..], &mut chunk, flate2::FlushDecompress::None)
            .ok()?;
        let consumed = (decoder.total_in() - before_in) as usize;
        let produced = (decoder.total_out() - before_out) as usize;
        input += consumed;
        if out.len() + produced > max_output {
            return None;
        }
        out.extend_from_slice(&chunk[..produced]);
        match status {
            flate2::Status::StreamEnd => return Some((out, input)),
            flate2::Status::Ok => {
                if consumed == 0 && produced == 0 {
                    return None;
                }
            }
            flate2::Status::BufError => return None,
        }
    }
}

/// Write a fresh, stored-only ZIP archive containing the salvaged entries.
///
/// Storing instead of re-deflating guarantees that the output is byte-for-byte
/// identical to the verified payload and keeps the writer small and auditable.
pub fn write_repaired_zip<W: Write>(entries: &[SalvagedEntry], out: &mut W) -> io::Result<()> {
    let mut central = Vec::new();
    let mut names = HashSet::new();
    let mut offset = 0u64;
    for entry in entries {
        let name = unique_name(&safe_entry_name(&entry.name), &mut names);
        let name_bytes = name.as_bytes();
        let local_offset = offset;
        let crc = crc32fast::hash(&entry.data);
        write_u32(out, 0x0403_4b50)?;
        write_u16(out, 20)?;
        write_u16(out, 0x0800)?;
        write_u16(out, 0)?; // stored
        write_u16(out, 0)?; // time
        write_u16(out, 0)?; // date
        write_u32(out, crc)?;
        write_u32(out, entry.data.len() as u32)?;
        write_u32(out, entry.data.len() as u32)?;
        write_u16(out, name_bytes.len() as u16)?;
        write_u16(out, 0)?;
        out.write_all(name_bytes)?;
        out.write_all(&entry.data)?;
        offset += 30 + name_bytes.len() as u64 + entry.data.len() as u64;

        write_u32(&mut central, 0x0201_4b50)?;
        write_u16(&mut central, 20)?;
        write_u16(&mut central, 20)?;
        write_u16(&mut central, 0x0800)?;
        write_u16(&mut central, 0)?;
        write_u16(&mut central, 0)?;
        write_u16(&mut central, 0)?;
        write_u32(&mut central, crc)?;
        write_u32(&mut central, entry.data.len() as u32)?;
        write_u32(&mut central, entry.data.len() as u32)?;
        write_u16(&mut central, name_bytes.len() as u16)?;
        write_u16(&mut central, 0)?;
        write_u16(&mut central, 0)?;
        write_u16(&mut central, 0)?;
        write_u16(&mut central, 0)?;
        write_u32(&mut central, 0)?;
        write_u32(&mut central, local_offset as u32)?;
        central.write_all(name_bytes)?;
    }
    let central_offset = offset;
    out.write_all(&central)?;
    write_u32(out, 0x0605_4b50)?;
    write_u16(out, 0)?;
    write_u16(out, 0)?;
    write_u16(out, entries.len() as u16)?;
    write_u16(out, entries.len() as u16)?;
    write_u32(out, central.len() as u32)?;
    write_u32(out, central_offset as u32)?;
    write_u16(out, 0)?;
    Ok(())
}

fn write_u16<W: Write>(out: &mut W, value: u16) -> io::Result<()> {
    out.write_all(&value.to_le_bytes())
}

fn write_u32<W: Write>(out: &mut W, value: u32) -> io::Result<()> {
    out.write_all(&value.to_le_bytes())
}

fn safe_entry_name(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("recovered")
        .trim();
    let sanitized = safety::sanitize_filename(base, "recovered");
    if sanitized.is_empty() {
        "recovered".into()
    } else {
        sanitized
    }
}

fn unique_name(name: &str, used: &mut HashSet<String>) -> String {
    if used.insert(name.to_string()) {
        return name.to_string();
    }
    let (stem, extension) = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, format!(".{ext}")),
        _ => (name, String::new()),
    };
    for i in 2..100_000u32 {
        let candidate = format!("{stem} ({i}){extension}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    format!("{stem}-copy{extension}")
}

/// Recover entries from `source` and write them as a repaired ZIP plus a JSON
/// manifest into `dest`.
///
/// The destination is validated with the same source-separation rules as file
/// recovery. Returns `(zip_path, manifest_path, report)`.
pub fn salvage_to_directory(
    source: &dyn ReadOnlySource,
    base: u64,
    length: u64,
    dest: &Path,
    options: &SalvageOptions,
) -> Result<(std::path::PathBuf, std::path::PathBuf, SalvageReport)> {
    let identity = source.identity();
    let canonical = safety::validate_destination(&identity, dest)?;
    let report = salvage_zip(source, base, length, options)?;
    let directory = DestinationDirectory::open(&canonical)?;

    let zip_name = Path::new("recovered.zip");
    let mut zip_file = directory.create_new_file(zip_name)?;
    {
        let file = zip_file
            .file
            .as_mut()
            .ok_or_else(|| Error::Session("destination file closed".into()))?;
        write_repaired_zip(&report.entries, file).map_err(|source| Error::io(0, source))?;
        file.flush().map_err(|source| Error::io(0, source))?;
    }
    let zip_path = zip_file.path.clone();
    zip_file.file = None;

    let manifest_name = Path::new("salvage-manifest.json");
    let mut manifest_file = directory.create_new_file(manifest_name)?;
    {
        let file = manifest_file
            .file
            .as_mut()
            .ok_or_else(|| Error::Session("destination file closed".into()))?;
        let mut writer = std::io::BufWriter::new(file);
        serde_json::to_writer_pretty(&mut writer, &report.to_json())
            .map_err(|e| Error::Corrupt(format!("manifest: {e}")))?;
        writer.flush().map_err(|source| Error::io(0, source))?;
    }
    let manifest_path = manifest_file.path.clone();
    manifest_file.file = None;
    Ok((zip_path, manifest_path, report))
}

/// Write each salvaged entry as a separate file in `dest` (basename only).
pub fn salvage_files_to_directory(
    source: &dyn ReadOnlySource,
    base: u64,
    length: u64,
    dest: &Path,
    options: &SalvageOptions,
) -> Result<(Vec<std::path::PathBuf>, SalvageReport)> {
    let identity = source.identity();
    let canonical = safety::validate_destination(&identity, dest)?;
    let report = salvage_zip(source, base, length, options)?;
    let directory = DestinationDirectory::open(&canonical)?;
    let mut names = HashSet::new();
    let mut paths = Vec::new();
    for entry in &report.entries {
        let name = unique_name(&safe_entry_name(&entry.name), &mut names);
        let mut file = directory.create_new_file(Path::new(&name))?;
        {
            let handle = file
                .file
                .as_mut()
                .ok_or_else(|| Error::Session("destination file closed".into()))?;
            handle
                .write_all(&entry.data)
                .map_err(|source| Error::io(0, source))?;
            handle.flush().map_err(|source| Error::io(0, source))?;
        }
        paths.push(file.path.clone());
        file.file = None;
    }
    Ok((paths, report))
}

fn le16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    fn local_header(
        name: &str,
        method: u16,
        flags: u16,
        crc: u32,
        compressed: u32,
        uncompressed: u32,
        data: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(LOCAL_SIG);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&compressed.to_le_bytes());
        out.extend_from_slice(&uncompressed.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        out
    }

    fn deflate(data: &[u8]) -> Vec<u8> {
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn recovers_stored_and_deflated_entries() {
        let stored = b"stored payload".to_vec();
        let deflated_raw = b"deflated payload that is longer than a few bytes".repeat(20);
        let deflated = deflate(&deflated_raw);
        let mut archive = Vec::new();
        archive.extend_from_slice(&local_header(
            "stored.txt",
            0,
            0,
            crc32fast::hash(&stored),
            stored.len() as u32,
            stored.len() as u32,
            &stored,
        ));
        archive.extend_from_slice(&[0u8; 16]);
        archive.extend_from_slice(&local_header(
            "deflated.txt",
            8,
            0,
            crc32fast::hash(&deflated_raw),
            deflated.len() as u32,
            deflated_raw.len() as u32,
            &deflated,
        ));
        let source = BufferSource::new(archive);
        let report = salvage_zip(&source, 0, source.len(), &SalvageOptions::default()).unwrap();
        assert_eq!(report.entries.len(), 2, "{:#?}", report.warnings);
        assert_eq!(report.entries[0].name, "stored.txt");
        assert_eq!(report.entries[0].data, stored);
        assert_eq!(report.entries[1].name, "deflated.txt");
        assert_eq!(report.entries[1].data, deflated_raw);
        assert!(report.entries.iter().all(|e| e.crc_ok));
    }

    #[test]
    fn recovers_deflated_entry_with_data_descriptor() {
        let raw = b"descriptor entry contents".repeat(30);
        let compressed = deflate(&raw);
        let crc = crc32fast::hash(&raw);
        let mut archive = local_header("descriptor.bin", 8, 0x0008, 0, 0, 0, &compressed);
        archive.extend_from_slice(DESCRIPTOR_SIG);
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        archive.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        let source = BufferSource::new(archive);
        let report = salvage_zip(&source, 0, source.len(), &SalvageOptions::default()).unwrap();
        assert_eq!(report.entries.len(), 1, "{:#?}", report.warnings);
        assert_eq!(report.entries[0].data, raw);
        assert!(report.entries[0].used_data_descriptor);
        assert!(report.entries[0].crc_ok);
    }

    #[test]
    fn rejects_crc_mismatch_by_default() {
        let data = b"corrupted".to_vec();
        let mut archive = local_header(
            "bad.bin",
            0,
            0,
            0xdead_beef,
            data.len() as u32,
            data.len() as u32,
            &data,
        );
        archive.extend_from_slice(&[0u8; 8]);
        let source = BufferSource::new(archive);
        let report = salvage_zip(&source, 0, source.len(), &SalvageOptions::default()).unwrap();
        assert!(report.entries.is_empty());
        assert!(report.warnings.iter().any(|w| w.contains("CRC")));
        let options = SalvageOptions {
            require_crc: false,
            ..SalvageOptions::default()
        };
        let report = salvage_zip(&source, 0, source.len(), &options).unwrap();
        assert_eq!(report.entries.len(), 1);
        assert!(!report.entries[0].crc_ok);
    }

    #[test]
    fn repaired_zip_roundtrips_through_the_salvager() {
        let entries = vec![
            SalvagedEntry {
                offset: 0,
                name: "a.txt".into(),
                method: CompressionMethod::Stored,
                compressed_size: 5,
                uncompressed_size: 5,
                crc32: crc32fast::hash(b"hello"),
                computed_crc32: crc32fast::hash(b"hello"),
                crc_ok: true,
                flags: 0,
                used_data_descriptor: false,
                data: b"hello".to_vec(),
            },
            SalvagedEntry {
                offset: 0,
                name: "dir/b.txt".into(),
                method: CompressionMethod::Stored,
                compressed_size: 5,
                uncompressed_size: 5,
                crc32: crc32fast::hash(b"world"),
                computed_crc32: crc32fast::hash(b"world"),
                crc_ok: true,
                flags: 0,
                used_data_descriptor: false,
                data: b"world".to_vec(),
            },
        ];
        let mut zip = Vec::new();
        write_repaired_zip(&entries, &mut zip).unwrap();
        assert_eq!(&zip[..4], LOCAL_SIG);
        let source = BufferSource::new(zip);
        let report = salvage_zip(&source, 0, source.len(), &SalvageOptions::default()).unwrap();
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.entries[0].data, b"hello");
        assert_eq!(report.entries[1].name, "b.txt");
        assert_eq!(report.entries[1].data, b"world");
    }

    #[test]
    fn names_cannot_escape_the_destination() {
        assert_eq!(safe_entry_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_entry_name("C:\\Windows\\evil.exe"), "evil.exe");
        assert_eq!(safe_entry_name("..\\..\\x"), "x");
        assert_eq!(safe_entry_name(""), "recovered");
    }
}
