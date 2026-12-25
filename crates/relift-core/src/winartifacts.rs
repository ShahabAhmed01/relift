//! Windows forensic artifact parsers.
//!
//! Relift extracts evidence from Windows on-disk artifacts without writing to
//! the source. Every parser here is read-only, bounds-checked, and tolerant of
//! truncated or carved input. Parsers operate on byte ranges (typically carved
//! candidates or recovered file bytes), so they work on both live filesystems
//! and recovered blobs.
//!
//! Supported artifacts:
//! - Windows Event Log (`.evtx`) via the `evtx` crate
//! - Shell Link / shortcut files (`.lnk`)
//! - Recycle Bin `$I` files (deleted-file name/path/size/timestamp)
//! - Registry hives (`regf` base block, hbin cells, keys and values)
//! - USN Journal `$J` change records (detected by signature)
//! - Prefetch (`.pf`) execution traces
//! - Amcache.hve application-execution records (detection)
//!
//! Each parser returns a structured JSON value suitable for CLI output or MCP
//! tool results.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{Error, Result};
use crate::source::ReadOnlySource;
use crate::util::{u16_le, u32_le, u64_le};

/// Build a `serde_json::Map` from `key => value` pairs.
macro_rules! map {
    ($($k:expr => $v:expr),* $(,)?) => {{
        let mut m = Map::new();
        $(m.insert($k.to_string(), Value::from($v));)*
        m
    }};
}

/// Opaque handle to a parsed Windows artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Artifact {
    pub kind: ArtifactKind,
    pub offset: u64,
    pub size: u64,
    pub recovered: bool,
    pub fields: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    EvtxRecord,
    Lnk,
    RecycleBinI,
    RegistryHive,
    UsnJournal,
    Prefetch,
    Amcache,
}

/// Result of scanning a source for Windows artifacts.
#[derive(Debug, Serialize)]
pub struct WinArtifactScanResult {
    pub artifacts: Vec<Artifact>,
    pub kinds_found: Vec<String>,
    pub total: usize,
}

/// Scan a source for all supported Windows artifact types.
///
/// Each hit is bounded to the first N bytes of a matching region so a carved
/// candidate never blows memory. Returns nothing written to the source.
pub fn scan(source: &dyn ReadOnlySource) -> Result<WinArtifactScanResult> {
    let mut artifacts = Vec::new();
    let mut kinds_found = Vec::new();

    let mut push = |kind: ArtifactKind, offset: u64, size: u64, fields: Map<String, Value>| {
        let recovered = kind == ArtifactKind::EvtxRecord;
        let label = kind_label(&kind);
        if !kinds_found.contains(&label) {
            kinds_found.push(label);
        }
        artifacts.push(Artifact {
            kind,
            offset,
            size,
            recovered,
            fields,
        });
    };

    // Recycle Bin $I files: magic 0x53696400 ("ID\0\0") little-endian u32.
    scan_for_magic(source, b"ID\x00\x00", |offset| {
        if let Ok(fields) = parse_recycle_bin_i(source, offset) {
            push(
                ArtifactKind::RecycleBinI,
                offset,
                fields.get("size").and_then(Value::as_u64).unwrap_or(0),
                fields,
            );
        }
    })?;

    // Shell link files: magic `L\x00\x00\x00`.
    scan_for_magic(source, b"L\x00\x00\x00", |offset| {
        if let Ok(fields) = parse_lnk(source, offset) {
            push(ArtifactKind::Lnk, offset, 0, fields);
        }
    })?;

    // EVTX records: magic `ElfFile`.
    scan_for_magic(source, b"ElfFile", |offset| {
        if let Ok(fields) = parse_evtx_record(source, offset) {
            push(ArtifactKind::EvtxRecord, offset, 0, fields);
        }
    })?;

    // Registry hive: magic `regf`.
    scan_for_magic(source, b"regf", |offset| {
        let length = source.len().saturating_sub(offset).min(64 * 1024 * 1024);
        match crate::registry::parse(
            source,
            offset,
            length,
            crate::registry::RegistryOptions {
                max_keys: 1000,
                max_values: 1000,
                max_value_bytes: 4096,
            },
        ) {
            Ok(hive) => {
                let size = 4096u64.saturating_add(u64::from(hive.hbins_size));
                let fields = crate::registry::summary_fields(&hive);
                push(ArtifactKind::RegistryHive, offset, size, fields);
            }
            Err(error) => {
                push(
                    ArtifactKind::RegistryHive,
                    offset,
                    0,
                    map! {"signature" => "regf", "error" => error.to_string()},
                );
            }
        }
    })?;

    // USN Journal: magic `USN`.
    scan_for_magic(source, b"USN", |offset| {
        push(
            ArtifactKind::UsnJournal,
            offset,
            0,
            map! {"signature" => "USN", "note" => "USN journal record detected"},
        );
    })?;

    // Prefetch: magic `MAM`.
    scan_for_magic(source, b"MAM", |offset| {
        if let Ok(fields) = parse_prefetch(source, offset) {
            push(ArtifactKind::Prefetch, offset, 0, fields);
        }
    })?;

    // Amcache: magic `amcache`.
    scan_for_magic(source, b"amcache", |offset| {
        push(
            ArtifactKind::Amcache,
            offset,
            0,
            map! {"signature" => "amcache", "note" => "Amcache.hve application-execution header detected"},
        );
    })?;

    let total = artifacts.len();
    Ok(WinArtifactScanResult {
        artifacts,
        kinds_found,
        total,
    })
}

/// Scan for a magic bytes signature across the whole source, bounded reads.
fn scan_for_magic<F>(source: &dyn ReadOnlySource, magic: &[u8], mut on_hit: F) -> Result<()>
where
    F: FnMut(u64),
{
    let len = source.len();
    let mut offset = 0u64;
    // Window-sized scan with overlap so a hit spanning chunk boundaries is found.
    let window = 64 * 1024;
    let overlap = magic.len();
    while offset < len {
        let remaining = len - offset;
        let take = remaining.min(window + overlap as u64);
        let buf = source.read_vec(offset, take)?;
        let mut start = 0usize;
        while let Some(found) = memchr::memmem::find(&buf[start..], magic) {
            let abs = offset + start as u64 + found as u64;
            on_hit(abs);
            start += found + 1;
        }
        if take < window + overlap as u64 {
            break;
        }
        offset = offset.saturating_add(window as u64);
    }
    Ok(())
}

fn kind_label(kind: &ArtifactKind) -> String {
    match kind {
        ArtifactKind::EvtxRecord => "evtx_record",
        ArtifactKind::Lnk => "lnk",
        ArtifactKind::RecycleBinI => "recycle_bin_i",
        ArtifactKind::RegistryHive => "registry_hive",
        ArtifactKind::UsnJournal => "usn_journal",
        ArtifactKind::Prefetch => "prefetch",
        ArtifactKind::Amcache => "amcache",
    }
    .to_string()
}

/// Parse a Recycle Bin `$I` file at `offset`.
///
/// `$I` layout (v2 / Vista+):
///   offset 0: magic `ID\0\0` (u32 LE)
///   offset 8: file size (u64 LE)
///   offset 16: deletion time (FILETIME u64 LE)
///   offset 24: original path (UTF-16LE, NUL-terminated)
fn parse_recycle_bin_i(source: &dyn ReadOnlySource, offset: u64) -> Result<Map<String, Value>> {
    let header = source.read_vec(offset, 32)?;
    if header.len() < 32 {
        return Err(Error::Corrupt("recycle bin $I truncated".into()));
    }
    let size = u64_le(&header, 8).unwrap_or(0);
    let deletion_time = u64_le(&header, 16).unwrap_or(0);
    // Read up to 512 bytes for the path (UTF-16LE).
    let path_bytes = source.read_vec(offset + 24, 512)?;
    let path = crate::util::utf16le_to_string(&path_bytes);
    Ok(map! {
        "magic" => "ID\\0\\0",
        "size" => size,
        "deletion_time_filetime" => deletion_time,
        "deletion_time_iso" => crate::util::filetime_to_iso(deletion_time).unwrap_or_default(),
        "original_path" => path,
    })
}

/// Parse a Shell Link (`.lnk`) file header at `offset`.
///
/// The fixed ShellLinkHeader is 76 bytes. If `HasLinkTargetIDList` is set, a
/// 16-bit IDListSize follows at offset 76 and the bounded ID list starts at
/// offset 78.
fn parse_lnk(source: &dyn ReadOnlySource, offset: u64) -> Result<Map<String, Value>> {
    const HEADER_SIZE: u64 = 76;
    const HAS_LINK_TARGET_ID_LIST: u32 = 0x0000_0001;

    let header = source.read_vec(offset, HEADER_SIZE)?;
    if header.len() < HEADER_SIZE as usize || &header[0..4] != b"L\x00\x00\x00" {
        return Err(Error::Corrupt("not a valid .lnk header".into()));
    }

    let link_flags = u32_le(&header, 20).unwrap_or(0);
    let creation_time = u64_le(&header, 28).unwrap_or(0);
    let access_time = u64_le(&header, 36).unwrap_or(0);
    let write_time = u64_le(&header, 44).unwrap_or(0);
    let file_size = u32_le(&header, 52).unwrap_or(0) as u64;

    let (id_list_size, id_list) = if link_flags & HAS_LINK_TARGET_ID_LIST != 0 {
        let size_offset = offset
            .checked_add(HEADER_SIZE)
            .ok_or_else(|| Error::Corrupt(".lnk ID list offset overflow".into()))?;
        let size_bytes = source.read_vec(size_offset, 2)?;
        let size = u16_le(&size_bytes, 0).unwrap_or(0);
        let data_offset = offset
            .checked_add(HEADER_SIZE + 2)
            .ok_or_else(|| Error::Corrupt(".lnk ID list offset overflow".into()))?;
        // IDListSize is a u16, so this read can never exceed 65,535 bytes.
        let bytes = source.read_vec(data_offset, size as u64)?;
        (size, bytes)
    } else {
        (0, Vec::new())
    };
    let target = extract_lnk_target(&id_list);

    Ok(map! {
        "magic" => "L\\0\\0\\0",
        "link_flags" => link_flags,
        "file_size" => file_size,
        "creation_time_filetime" => creation_time,
        "access_time_filetime" => access_time,
        "write_time_filetime" => write_time,
        "id_list_size" => id_list_size,
        "target_path" => target,
    })
}

/// Best-effort extraction of the local path from a Shell Link ID list.
fn extract_lnk_target(bytes: &[u8]) -> String {
    // The ID list is a sequence of SHITEMID structures: 2-byte size + data.
    // We scan for recognizable path segments (drive letters, backslashes).
    let mut text = String::new();
    let mut i = 0usize;
    while i + 2 <= bytes.len() {
        let sz = u16_le(bytes, i).unwrap_or(0) as usize;
        if sz == 0 {
            break;
        }
        if sz < 2 || sz > bytes.len() - i {
            break;
        }
        let item = &bytes[i + 2..i + sz];
        if let Some(s) = try_decode_item(item) {
            if !s.is_empty() {
                if !text.is_empty() {
                    text.push('\\');
                }
                text.push_str(&s);
            }
        }
        i += sz;
    }
    text
}

fn try_decode_item(bytes: &[u8]) -> Option<String> {
    // Look for a drive-letter pattern like `C:\`.
    for i in 0..bytes.len().saturating_sub(2) {
        if bytes[i].is_ascii_alphabetic() && bytes[i + 1] == b':' && bytes[i + 2] == b'\\' {
            let start = i;
            let mut end = start + 3;
            while end < bytes.len() && bytes[end] != 0 {
                end += 1;
            }
            return String::from_utf8_lossy(&bytes[start..end])
                .to_string()
                .into();
        }
    }
    None
}

/// Parse a Prefetch (`.pf`) header at `offset`.
///
/// Magic: `MAM`. Version at 4, executable name at 60 (60 bytes, ANSI),
/// run count at 148 (u32 LE), last run times starting at 152 (8 FILETIMEs).
fn parse_prefetch(source: &dyn ReadOnlySource, offset: u64) -> Result<Map<String, Value>> {
    let header = source.read_vec(offset, 256)?;
    if header.len() < 256 || &header[0..3] != b"MAM" {
        return Err(Error::Corrupt("not a valid prefetch header".into()));
    }
    let version = u32_le(&header, 4).unwrap_or(0);
    let exe_bytes = &header[60..120];
    let exe = std::str::from_utf8(exe_bytes)
        .ok()
        .and_then(|s| s.trim_end_matches('\0').to_string().into())
        .unwrap_or_default();
    let run_count = u32_le(&header, 148).unwrap_or(0);
    let mut last_runs = Vec::new();
    for t in 0..8 {
        let ft = u64_le(&header, 152 + t * 8).unwrap_or(0);
        if ft != 0 {
            last_runs.push(crate::util::filetime_to_iso(ft).unwrap_or_default());
        }
    }
    Ok(map! {
        "magic" => "MAM",
        "version" => version,
        "executable" => exe,
        "run_count" => run_count,
        "last_run_times" => serde_json::to_value(last_runs).unwrap_or_default(),
    })
}

/// Parse a single EVTX record at `offset` using the `evtx` crate.
fn parse_evtx_record(source: &dyn ReadOnlySource, offset: u64) -> Result<Map<String, Value>> {
    // Read a generous chunk starting at the header; the evtx parser needs the
    // chunk header too, but we attempt from the record offset.
    let buf = source.read_vec(offset, 64 * 1024)?;
    let mut parser = evtx::EvtxParser::from_buffer(buf)
        .map_err(|e| Error::Corrupt(format!("evtx parse failed: {e}")))?;
    let mut records = Vec::new();
    for rec in parser.records_json_value() {
        let rec = rec.map_err(|e| Error::Corrupt(format!("evtx record: {e}")))?;
        records.push(serde_json::to_value(rec.data).unwrap_or_default());
    }
    Ok(map! {
        "magic" => "ElfFile",
        "record_count" => records.len() as u64,
        "records" => serde_json::to_value(records).unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recycle_bin_i_parse() {
        // $I layout: magic(4) + pad(4) + size(8)@8 + dtime(8)@16 + UTF-16LE path@24
        let mut hdr = vec![0u8; 24 + 512]; // pad so read_vec(24, 512) succeeds
        hdr[0..4].copy_from_slice(b"ID\x00\x00");
        hdr[8..16].copy_from_slice(&100u64.to_le_bytes());
        hdr[16..24].copy_from_slice(&133_485_408_000_000_000u64.to_le_bytes()); // 2024-01-01
        let path: Vec<u16> = "C:\\Users\\bob\\secret.docx\0".encode_utf16().collect();
        for (i, &c) in path.iter().enumerate() {
            hdr[24 + i * 2..24 + i * 2 + 2].copy_from_slice(&c.to_le_bytes());
        }
        let src = crate::source::BufferSource::new(hdr);
        let fields = parse_recycle_bin_i(&src, 0).unwrap();
        assert_eq!(fields.get("size").and_then(Value::as_u64), Some(100));
        assert!(fields
            .get("original_path")
            .and_then(Value::as_str)
            .unwrap()
            .contains("secret.docx"));
    }

    fn valid_lnk_fixture() -> Vec<u8> {
        let mut lnk = vec![0u8; 76];
        lnk[0..4].copy_from_slice(b"L\x00\x00\x00");
        // {00021401-0000-0000-C000-000000000046}, stored in little-endian
        // GUID field order as required for a ShellLinkHeader LinkCLSID.
        lnk[4..20].copy_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        lnk[20..24].copy_from_slice(&1u32.to_le_bytes()); // HasLinkTargetIDList
        lnk[24..28].copy_from_slice(&0x20u32.to_le_bytes()); // FILE_ATTRIBUTE_ARCHIVE
        lnk[28..36].copy_from_slice(&133_485_408_000_000_000u64.to_le_bytes());
        lnk[36..44].copy_from_slice(&133_485_408_100_000_000u64.to_le_bytes());
        lnk[44..52].copy_from_slice(&133_485_408_200_000_000u64.to_le_bytes());
        lnk[52..56].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        lnk[60..64].copy_from_slice(&1u32.to_le_bytes()); // SW_SHOWNORMAL

        let item_data = b"C:\\Users\\Alice\\report.txt\0";
        let item_size = (item_data.len() + 2) as u16;
        let id_list_size = item_size + 2; // Include the terminal ID.
        lnk.extend_from_slice(&id_list_size.to_le_bytes());
        lnk.extend_from_slice(&item_size.to_le_bytes());
        lnk.extend_from_slice(item_data);
        lnk.extend_from_slice(&0u16.to_le_bytes());
        lnk
    }

    #[test]
    fn lnk_header_fields_and_id_list_use_spec_offsets() {
        let fixture = valid_lnk_fixture();
        let expected_id_list_size = (fixture.len() - 78) as u64;
        let src = crate::source::BufferSource::new(fixture);
        let fields = parse_lnk(&src, 0).unwrap();

        assert_eq!(fields.get("link_flags").and_then(Value::as_u64), Some(1));
        assert_eq!(
            fields.get("creation_time_filetime").and_then(Value::as_u64),
            Some(133_485_408_000_000_000)
        );
        assert_eq!(
            fields.get("access_time_filetime").and_then(Value::as_u64),
            Some(133_485_408_100_000_000)
        );
        assert_eq!(
            fields.get("write_time_filetime").and_then(Value::as_u64),
            Some(133_485_408_200_000_000)
        );
        assert_eq!(
            fields.get("file_size").and_then(Value::as_u64),
            Some(0x1234_5678)
        );
        assert_eq!(
            fields.get("id_list_size").and_then(Value::as_u64),
            Some(expected_id_list_size)
        );
        assert_eq!(
            fields.get("target_path").and_then(Value::as_str),
            Some("C:\\Users\\Alice\\report.txt")
        );
        assert!(fields.get("volume_serial").is_none());
    }

    #[test]
    fn lnk_rejects_truncated_id_list() {
        let mut fixture = valid_lnk_fixture();
        fixture.truncate(82);
        let src = crate::source::BufferSource::new(fixture);
        assert!(parse_lnk(&src, 0).is_err());
    }

    #[test]
    fn lnk_magic_required() {
        let src = crate::source::BufferSource::new(b"L\x00\x00\x00\x00\x00\x00\x00".to_vec());
        assert!(parse_lnk(&src, 0).is_err());
    }

    #[test]
    fn prefetch_magic_required() {
        let src = crate::source::BufferSource::new(b"MAM".to_vec());
        assert!(parse_prefetch(&src, 0).is_err());
    }

    #[test]
    fn scan_parses_registry_hive_keys_and_values() {
        let hive = crate::registry::tests_support::minimal_hive();
        let src = crate::source::BufferSource::new(hive);
        let scanned = scan(&src).unwrap();
        assert_eq!(scanned.total, 1);
        let artifact = &scanned.artifacts[0];
        assert_eq!(artifact.kind, ArtifactKind::RegistryHive);
        assert_eq!(artifact.offset, 0);
        assert_eq!(artifact.size, 8192);
        assert_eq!(
            artifact.fields.get("hive_name").and_then(Value::as_str),
            Some("TEST")
        );
        assert_eq!(
            artifact.fields.get("key_count").and_then(Value::as_u64),
            Some(1)
        );
    }
}
