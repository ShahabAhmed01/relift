//! ISO 9660 filesystem metadata recovery.
//
//! ISO 9660 is the standard filesystem for optical disc media (CD-ROM, DVD-ROM).
//! It is read-only by design, so there are no "deleted files" in the traditional
//! sense. However, Relift can parse the Primary Volume Descriptor and directory
//! records to enumerate files and map their content extents, which is useful
//! when the disc cannot be mounted by the host OS.
//!
//! Key structures:
//!   - Boot record at sector 0 (offset 0)
//!   - Primary Volume Descriptor at sector 16 (offset 32768) with "CD001" magic
//!   - Volume Descriptor Set Terminator at sector 17
//!   - Directory records within directory blocks
//!
//! Strategy:
//!   1. Parse the Primary Volume Descriptor for geometry (block size, path table).
//!   2. Read the root directory record from the PVD.
//!   3. Walk directory entries to enumerate files and directories.
//!   4. Map extent block pointers for content recovery.
//!
//! Not yet implemented: Rock Ridge extensions, Joliet extensions, multi-session,
//! boot catalog parsing.

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::{Error, Result};
use crate::fs::{
    read_at_volume, CandidateSink, FsInfo, FsKind, FsScanOptions, FsSummary, VolumeRef,
};
use crate::source::ReadOnlySource;
use crate::util::{u16_le, u32_le, u8_at};

// ISO 9660 Primary Volume Descriptor magic.
const ISO9660_PVD_MAGIC: &[u8] = b"CD001";

// ISO 9660 volume descriptor types.
const VD_BOOT_RECORD: u8 = 0;
const VD_PRIMARY: u8 = 1;
const VD_ENHANCED: u8 = 2;
const VD_TERMINATOR: u8 = 255;

// ISO 9660 Primary Volume Descriptor fields (little-endian unless noted).
#[derive(Debug, Clone)]
struct Iso9660Pvd {
    volume_set_size: u16,
    volume_set_sequence: u16,
    logical_block_size: u32,
    path_table_size: u32,
    l_path_table_loc: u32,
    m_path_table_loc: u32,
    root_directory_record: [u8; 34],
    volume_set_id: [u8; 128],
    volume_id: [u8; 32],
    publisher_id: [u8; 128],
    preparer_id: [u8; 128],
    application_id: [u8; 128],
}

/// One recovered ISO 9660 directory entry.
#[derive(Debug, Clone)]
struct Iso9660DirEntry {
    extent_location: u32,
    extent_size: u32,
    name: String,
    is_dir: bool,
    parent: u32,
}

/// Parsed ISO 9660 state: PVD and recovered directory entries.
#[derive(Debug, Default, Clone)]
struct Iso9660State {
    pvd: Option<Iso9660Pvd>,
    entries: Vec<Iso9660DirEntry>,
}

/// Read `len` bytes at `offset` from `source`, bounded to the source length.
fn read_at(src: &dyn ReadOnlySource, volume: &VolumeRef, offset: u64, len: u64) -> Result<Vec<u8>> {
    read_at_volume(src, volume, offset, len)
}

/// Probe for an ISO 9660 Primary Volume Descriptor (magic "CD001" at offset 1
/// of sector 16, i.e., absolute offset 32769).
pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    // ISO 9660 PVD is at logical sector 16 (2048 bytes/sector).
    let pvd_offset = 16 * 2048;
    if pvd_offset + 7 > volume.length {
        return None;
    }
    let buf = read_at(src, volume, pvd_offset, 7).ok()?;
    if buf.len() < 7 {
        return None;
    }
    // Volume descriptor type byte at offset 0, magic at offset 1..6.
    if buf[0] != VD_PRIMARY || &buf[1..6] != b"CD001" {
        return None;
    }
    let mut details = std::collections::BTreeMap::new();
    details.insert("magic".into(), "CD001".to_string());
    Some(FsInfo {
        kind: FsKind::Iso9660,
        label: None,
        cluster_size: None,
        details,
        warnings: Vec::new(),
    })
}

/// Parse an ISO 9660 Primary Volume Descriptor from a 2048-byte buffer.
fn parse_pvd(buf: &[u8]) -> Option<Iso9660Pvd> {
    if buf.len() < 2048 {
        return None;
    }
    if buf[0] != VD_PRIMARY || &buf[1..6] != b"CD001" {
        return None;
    }
    // Volume set size at offset 124 (2 bytes LE).
    let volume_set_size = u16_le(buf, 124)? as u16;
    // Volume set sequence number at offset 126 (2 bytes LE).
    let volume_set_sequence = u16_le(buf, 126)? as u16;
    // Logical block size at offset 128 (4 bytes LE).
    let logical_block_size = u32_le(buf, 128)?;
    // Path table size at offset 140 (4 bytes LE).
    let path_table_size = u32_le(buf, 140)?;
    // L-path table location at offset 154 (4 bytes LE).
    let l_path_table_loc = u32_le(buf, 154)?;
    // M-path table location at offset 158 (4 bytes LE).
    let m_path_table_loc = u32_le(buf, 158)?;
    // Root directory record at offset 156 (34 bytes).
    let mut root_directory_record = [0u8; 34];
    root_directory_record.copy_from_slice(&buf[156..190]);
    // Volume set ID at offset 277 (128 bytes).
    let mut volume_set_id = [0u8; 128];
    volume_set_id.copy_from_slice(&buf[277..405]);
    // Volume ID at offset 405 (32 bytes).
    let mut volume_id = [0u8; 32];
    volume_id.copy_from_slice(&buf[405..437]);
    // Publisher ID at offset 449 (128 bytes).
    let mut publisher_id = [0u8; 128];
    publisher_id.copy_from_slice(&buf[449..577]);
    // Preparer ID at offset 581 (128 bytes).
    let mut preparer_id = [0u8; 128];
    preparer_id.copy_from_slice(&buf[581..709]);
    // Application ID at offset 713 (128 bytes).
    let mut application_id = [0u8; 128];
    application_id.copy_from_slice(&buf[713..841]);

    Some(Iso9660Pvd {
        volume_set_size,
        volume_set_sequence,
        logical_block_size,
        path_table_size,
        l_path_table_loc,
        m_path_table_loc,
        root_directory_record,
        volume_set_id,
        volume_id,
        publisher_id,
        preparer_id,
        application_id,
    })
}

/// Parse an ISO 9660 directory record from a buffer.
///
/// Directory record layout (little-endian):
///   length: u8 at offset 0 (total record length including this byte)
///   extent_location: u32 LE at offset 2
///   extent_size: u32 LE at offset 10
///   name: bytes at offset 33..length-1
///   name_len: u8 at offset 32
fn parse_directory_record(buf: &[u8], parent: u32) -> Option<Iso9660DirEntry> {
    if buf.len() < 34 {
        return None;
    }
    let record_len = u8_at(buf, 0)? as usize;
    if record_len < 34 || record_len > buf.len() {
        return None;
    }
    let extent_location = u32_le(buf, 2)?;
    let extent_size = u32_le(buf, 10)?;
    let name_len = u8_at(buf, 32)? as usize;
    if 33 + name_len > record_len {
        return None;
    }
    let name_bytes = &buf[33..33 + name_len];
    // ISO 9660 names are D.1 format, semicolon-separated version.
    let name = String::from_utf8_lossy(name_bytes).into_owned();
    // Directory flag: bit 0 of byte at offset 25 (file attributes).
    let is_dir = u8_at(buf, 25)? & 0x02 != 0;

    Some(Iso9660DirEntry {
        extent_location,
        extent_size,
        name,
        is_dir,
        parent,
    })
}

/// Scan directory records from a directory block buffer.
fn scan_directory_records(buf: &[u8], parent: u32, state: &mut Iso9660State) -> Result<()> {
    let mut offset = 0;
    while offset + 34 <= buf.len() {
        let record_len = match u8_at(buf, offset) {
            Some(v) => v as usize,
            None => break,
        };
        if record_len == 0 {
            break; // End of directory records (padding).
        }
        if offset + record_len > buf.len() {
            break;
        }
        if let Some(entry) = parse_directory_record(&buf[offset..offset + record_len], parent) {
            // Skip "." and ".." entries.
            if entry.name != "\0" && entry.name != "\0\0" {
                state.entries.push(entry);
            }
        }
        offset += record_len;
    }
    Ok(())
}

/// Scan an ISO 9660 volume for directory entries and file extents.
pub fn scan(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    // Read the Primary Volume Descriptor at sector 16 (offset 32768).
    let pvd_offset = 16 * 2048;
    if pvd_offset + 2048 > volume.length {
        return Ok(FsSummary {
            warnings: vec!["volume too small for ISO 9660 PVD".into()],
            ..Default::default()
        });
    }
    let pvd_buf = read_at(src, volume, pvd_offset, 2048)?;
    if pvd_buf.len() < 6 || &pvd_buf[1..6] != b"CD001" {
        return Ok(FsSummary {
            warnings: vec!["no ISO 9660 Primary Volume Descriptor found".into()],
            ..Default::default()
        });
    }

    let pvd = match parse_pvd(&pvd_buf) {
        Some(pvd) => pvd,
        None => {
            return Ok(FsSummary {
                warnings: vec!["ISO 9660 PVD failed validation".into()],
                ..Default::default()
            });
        }
    };

    let block_size = pvd.logical_block_size.max(2048);
    let mut state = Iso9660State {
        pvd: Some(pvd.clone()),
        ..Default::default()
    };

    let mut summary = FsSummary::new(FsKind::Iso9660, None);
    let mut emitted = 0u64;

    // Read the root directory record from the PVD.
    let root_record = &pvd.root_directory_record;
    let root_extent = u32_le(root_record, 2)
        .ok_or_else(|| Error::corrupt("ISO 9660 root directory extent out of bounds"))?;
    let root_size = u32_le(root_record, 10)
        .ok_or_else(|| Error::corrupt("ISO 9660 root directory size out of bounds"))?;

    // Read the root directory block.
    let root_offset = root_extent as u64 * block_size as u64;
    if root_offset + root_size as u64 > volume.length {
        return Ok(FsSummary {
            warnings: vec!["root directory extends beyond volume".into()],
            ..Default::default()
        });
    }
    let root_buf = read_at(src, volume, root_offset, root_size as u64)?;
    scan_directory_records(&root_buf, 0, &mut state)?;

    // Emit directory entries as candidates.
    for entry in &state.entries {
        if options.is_cancelled() {
            summary.truncated = true;
            break;
        }
        if emitted >= options.max_candidates as u64 {
            summary.truncated = true;
            break;
        }

        let has_extent = entry.extent_size > 0;
        let data_location = if has_extent {
            DataLocation::segments(vec![Segment::data(
                entry.extent_location as u64 * block_size as u64,
                entry.extent_size as u64,
            )])
        } else {
            DataLocation::none()
        };

        let name = if entry.name.is_empty() {
            format!("iso_entry_{}", entry.extent_location)
        } else {
            entry.name.clone()
        };
        let path = format!("/{}", name);

        let confidence = if has_extent {
            Confidence::new(
                ConfidenceLabel::Verified,
                90,
                vec!["ISO 9660 directory entry with extent".into()],
            )
        } else {
            Confidence::new(
                ConfidenceLabel::Unverified,
                30,
                vec!["ISO 9660 directory entry without extent".into()],
            )
        };

        let mut candidate = Candidate::new(
            name,
            entry.extent_size as u64,
            "file",
            data_location,
            RecoveryMethod::Metadata,
            confidence,
            "iso9660",
        );
        candidate.path = path;
        candidate.complete = has_extent;
        candidate.state = EntryState::Live;
        candidate.mode = Some(if entry.is_dir { 0o040000 } else { 0o100000 });
        candidate.record_id = Some(format!("iso9660_entry_{}", entry.extent_location));
        candidate.filesystem = "iso9660".to_string();

        sink.emit(candidate)?;
        emitted += 1;
        summary.emitted = emitted;
        summary.live_entries += 1;
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_detects_iso9660() {
        let mut buf = [0u8; 32768 + 7];
        buf[32768] = VD_PRIMARY;
        buf[32769..32774].copy_from_slice(b"CD001");

        let src = crate::source::BufferSource::new(buf.to_vec());
        let vol = VolumeRef::new(0, buf.len() as u64);
        let info = probe(&src, &vol).unwrap();
        assert_eq!(info.kind, FsKind::Iso9660);
    }

    #[test]
    fn probe_rejects_wrong_magic() {
        let buf = [0x00u8; 32768 + 7];
        let src = crate::source::BufferSource::new(buf.to_vec());
        let vol = VolumeRef::new(0, buf.len() as u64);
        assert!(probe(&src, &vol).is_none());
    }

    #[test]
    fn parse_pvd_reads_fields() {
        let mut buf = [0u8; 2048];
        buf[0] = VD_PRIMARY;
        buf[1..6].copy_from_slice(b"CD001");
        // Logical block size at offset 128.
        buf[128..132].copy_from_slice(&(2048u32).to_le_bytes());
        // Path table size at offset 140.
        buf[140..144].copy_from_slice(&(4096u32).to_le_bytes());
        // L-path table location at offset 154.
        buf[154..158].copy_from_slice(&(100u32).to_le_bytes());
        // Volume ID at offset 405.
        buf[405..413].copy_from_slice(b"TESTDISC");

        let pvd = parse_pvd(&buf).unwrap();
        assert_eq!(pvd.logical_block_size, 2048);
        assert_eq!(pvd.path_table_size, 4096);
        assert_eq!(pvd.l_path_table_loc, 100);
    }

    #[test]
    fn parse_pvd_rejects_wrong_magic() {
        let mut buf = [0u8; 2048];
        buf[0] = VD_PRIMARY;
        buf[1..6].copy_from_slice(b"XXXXX");
        assert!(parse_pvd(&buf).is_none());
    }

    #[test]
    fn parse_directory_record_test() {
        let mut buf = [0u8; 50];
        // Record length at offset 0.
        buf[0] = 44;
        // Extent location at offset 2.
        buf[2..6].copy_from_slice(&(500u32).to_le_bytes());
        // Extent size at offset 10.
        buf[10..14].copy_from_slice(&(2048u32).to_le_bytes());
        // File attributes at offset 25 (not a directory).
        buf[25] = 0x00;
        // Name length at offset 32.
        buf[32] = 10;
        // Name at offset 33.
        buf[33..43].copy_from_slice(b"README.TXT");

        let entry = super::parse_directory_record(&buf, 0).unwrap();
        assert_eq!(entry.extent_location, 500);
        assert_eq!(entry.extent_size, 2048);
        assert_eq!(entry.name, "README.TXT");
        assert!(!entry.is_dir);
    }

    #[test]
    fn scan_directory_records_reads_multiple() {
        let mut buf = [0u8; 2048];
        // First record: "FILE1.TXT" at extent 100, size 512.
        buf[0] = 42;
        buf[2..6].copy_from_slice(&(100u32).to_le_bytes());
        buf[10..14].copy_from_slice(&(512u32).to_le_bytes());
        buf[32] = 9;
        buf[33..42].copy_from_slice(b"FILE1.TXT");
        // Second record: "FILE2.TXT" at extent 200, size 1024.
        buf[42] = 42;
        buf[44..48].copy_from_slice(&(200u32).to_le_bytes());
        buf[52..56].copy_from_slice(&(1024u32).to_le_bytes());
        buf[74] = 9;
        buf[75..84].copy_from_slice(b"FILE2.TXT");
        // Terminator.
        buf[84] = 0;

        let mut state = Iso9660State::default();
        scan_directory_records(&buf, 0, &mut state).unwrap();
        assert_eq!(state.entries.len(), 2);
        assert_eq!(state.entries[0].name, "FILE1.TXT");
        assert_eq!(state.entries[1].name, "FILE2.TXT");
    }
}
