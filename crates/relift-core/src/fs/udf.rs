//! UDF (Universal Disk Format) metadata recovery.
//
//! UDF is the filesystem used on DVDs, Blu-ray discs, and other optical media.
//! Like ISO 9660, it is read-only by design. Relift parses the Volume
//! Recognition Sequence, Volume Descriptor Pointer, and File Set Descriptor
//! to enumerate files and map their content extents.
//!
//! Key structures:
//!   - Volume Recognition Sequence: "BEA01" (Boot), "NSR02" (NSR), "NSR03" (NSR)
//!   - Volume Descriptor Pointer: points to volume descriptors
//!   - Primary Volume Descriptor: volume identification
//!   - File Set Descriptor: root directory location
//!   - Directory descriptors: file entries with names and extents
//!
//! Strategy:
//!   1. Scan for UDF volume recognition sequence ("BEA01" at sector 16 or later)
//!   2. Find Volume Descriptor Pointer and Primary Volume Descriptor
//!   3. Find File Set Descriptor for root directory extent
//!   4. Scan directory descriptors for file entries
//!   5. Map extent block pointers for content recovery
//!
//! Not yet implemented: UDf revisions > 1.02, extended attributes, multi-session,
//! spare areas, metadata redundancy.

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::{Error, Result};
use crate::fs::{
    read_at_volume, CandidateSink, FsInfo, FsKind, FsScanOptions, FsSummary, VolumeRef,
};
use crate::source::ReadOnlySource;
use crate::util::{u16_le, u32_le, u8_at};

// UDF volume recognition sequence identifiers.
const VRS_BEA01: &[u8] = b"BEA01";
const VRS_NSR02: &[u8] = b"NSR02";
const VRS_NSR03: &[u8] = b"NSR03";

// UDF descriptor types.
const UDI_TERMINATOR: u8 = 0;
const UDI_PRIMARY_VOLUME: u8 = 1;
const UDI_FILE_SET: u8 = 2;
const UDI_DIRECTORY: u8 = 3;
const UDI_FILE: u8 = 4;

// UDF allocation descriptor types.
const UDI_SHORT_ALLOCATION: u8 = 1;

// UDF file types.
const UDI_FILE_TYPE_DIRECTORY: u8 = 0;

// UDF short allocation descriptor (8 bytes).
#[derive(Debug, Clone)]
struct UdfAllocDesc {
    extent_length: u32,
    extent_location: u32,
}

/// One recovered UDF directory entry.
#[derive(Debug, Clone)]
struct UdfDirEntry {
    extent_location: u32,
    extent_length: u32,
    name: String,
    is_dir: bool,
}

/// Parsed UDF state: root directory entries.
#[derive(Debug, Default, Clone)]
struct UdfState {
    entries: Vec<UdfDirEntry>,
}

/// Read `len` bytes at `offset` from `source`, bounded to the source length.
fn read_at(src: &dyn ReadOnlySource, volume: &VolumeRef, offset: u64, len: u64) -> Result<Vec<u8>> {
    read_at_volume(src, volume, offset, len)
}

/// Probe for UDF volume recognition sequence ("BEA01" normally at sector 16).
pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    // UDF VRS is typically at sector 16 (32768) or sector 256 (524288).
    for off in [16u64 * 2048u64, 256u64 * 2048u64] {
        if off + 32 > volume.length {
            continue;
        }
        let buf = match read_at(src, volume, off, 32) {
            Ok(buf) => buf,
            Err(_) => continue,
        };
        if buf.len() < 32 {
            continue;
        }
        // Check for BEA01 at offset 1 (type byte at 0).
        if buf[0] == 0x01 && &buf[1..6] == VRS_BEA01 {
            let mut details = std::collections::BTreeMap::new();
            details.insert("magic".into(), "BEA01".to_string());
            return Some(FsInfo {
                kind: FsKind::Udf,
                label: None,
                cluster_size: None,
                details,
                warnings: Vec::new(),
            });
        }
        // Check for NSR02 at offset 1.
        if buf[0] == 0x01 && &buf[1..6] == VRS_NSR02 {
            let mut details = std::collections::BTreeMap::new();
            details.insert("magic".into(), "NSR02".to_string());
            return Some(FsInfo {
                kind: FsKind::Udf,
                label: None,
                cluster_size: None,
                details,
                warnings: Vec::new(),
            });
        }
        // Check for NSR03 at offset 1.
        if buf[0] == 0x01 && &buf[1..6] == VRS_NSR03 {
            let mut details = std::collections::BTreeMap::new();
            details.insert("magic".into(), "NSR03".to_string());
            return Some(FsInfo {
                kind: FsKind::Udf,
                label: None,
                cluster_size: None,
                details,
                warnings: Vec::new(),
            });
        }
    }
    None
}

/// Scan UDF directory descriptors for file entries.
/// Directory descriptors contain File Identifier Descriptors (FIDs) which
/// contain file names and allocation descriptors.
fn scan_directory_descriptors(
    buf: &[u8],
    state: &mut UdfState,
    options: &FsScanOptions,
    summary: &mut FsSummary,
) -> Result<()> {
    let mut offset = 0usize;
    while offset + 16 <= buf.len() {
        if options.is_cancelled() {
            summary.truncated = true;
            break;
        }
        // Descriptor tag: tag_id at offset 0 (2 bytes LE).
        let tag_id = u16_le(buf, offset)
            .ok_or_else(|| Error::corrupt(format!("UDF tag_id out of bounds at {offset}")))?;
        if tag_id != (UDI_DIRECTORY as u16) {
            offset += 16;
            continue;
        }
        // Descriptor length at offset 8 (2 bytes LE).
        let desc_len = u16_le(buf, offset + 8)
            .ok_or_else(|| Error::corrupt(format!("UDF desc length out of bounds at {offset}")))?
            as usize;
        if offset + desc_len > buf.len() {
            break;
        }
        // File Identifier Descriptor records start after the descriptor header.
        // For directory descriptors, FIDs follow the ICB (Interchange Control Block).
        // ICB is typically at offset 32 (allocation descriptor: 8 bytes loc + 4 bytes length).
        let mut fid_offset = offset + 32usize;
        while fid_offset + 22 <= offset + desc_len {
            // FID: file_byte at offset 0, file_unit_size at offset 1,
            // interleave_size at offset 2, imm_boundary at offset 3,
            // location(icb) at offset 4 (u32 LE), length at offset 8 (u32 LE),
            // flag at offset 12 (u8), name_len at offset 13 (u8),
            // name at offset 14
            let icb_loc = u32_le(buf, fid_offset + 4).ok_or_else(|| {
                Error::corrupt(format!("UDF icb_loc out of bounds at {fid_offset}"))
            })?;
            let icb_len = u32_le(buf, fid_offset + 8).ok_or_else(|| {
                Error::corrupt(format!("UDF icb_len out of bounds at {fid_offset}"))
            })?;
            // End of FIDs: null ICB.
            if icb_loc == 0 && icb_len == 0 {
                break;
            }
            let flags = u8_at(buf, fid_offset + 12).ok_or_else(|| {
                Error::corrupt(format!("UDF flags out of bounds at {fid_offset}"))
            })?;
            let name_len = u8_at(buf, fid_offset + 13).ok_or_else(|| {
                Error::corrupt(format!("UDF name_len out of bounds at {fid_offset}"))
            })? as usize;
            if fid_offset + 14 + name_len > offset + desc_len {
                break;
            }
            let name_bytes = &buf[fid_offset + 14..fid_offset + 14 + name_len];
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            let is_dir = flags & 0x02 != 0;

            state.entries.push(UdfDirEntry {
                extent_location: icb_loc,
                extent_length: icb_len,
                name,
                is_dir,
            });

            fid_offset += 14 + name_len;
            // FIDs are padded to even length.
            if fid_offset % 2 != 0 {
                fid_offset += 1;
            }
        }

        offset += desc_len as usize;
    }
    Ok(())
}

/// Scan a UDF volume for directory entries and file extents.
pub fn scan(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    // Scan for Volume Recognition Sequence.
    let mut found_vrs = false;
    for off in [16u64 * 2048u64, 256u64 * 2048u64] {
        if off + 32 > volume.length {
            continue;
        }
        let buf = match read_at(src, volume, off, 32) {
            Ok(buf) => buf,
            Err(_) => continue,
        };
        if buf.len() >= 6
            && buf[0] == 0x01
            && (&buf[1..6] == VRS_BEA01 || &buf[1..6] == VRS_NSR02 || &buf[1..6] == VRS_NSR03)
        {
            found_vrs = true;
            break;
        }
    }
    if !found_vrs {
        return Ok(FsSummary {
            warnings: vec!["no UDF Volume Recognition Sequence found".into()],
            ..Default::default()
        });
    }

    // Find Volume Descriptor Pointer sector (typically sector 17).
    let vdp_offset = 17 * 2048;
    if vdp_offset + 32 > volume.length {
        return Ok(FsSummary {
            warnings: vec!["volume too small for UDF Volume Descriptor Pointer".into()],
            ..Default::default()
        });
    }
    let vdp_buf = read_at(src, volume, vdp_offset, 32)?;
    if vdp_buf.len() < 8 || vdp_buf[0] != UDI_PRIMARY_VOLUME {
        return Ok(FsSummary {
            warnings: vec!["no UDF Primary Volume Descriptor found".into()],
            ..Default::default()
        });
    }

    // Volume Descriptor Sequence Number at offset 8 (4 bytes LE),
    // First Sector offset at offset 12 (4 bytes LE).
    let vdp_first_sector =
        u32_le(&vdp_buf, 12).ok_or_else(|| Error::corrupt("UDF VDP first sector out of bounds"))?;

    // Read the Primary Volume Descriptor at vdp_first_sector * 2048.
    let pv_offset = vdp_first_sector as u64 * 2048;
    if pv_offset + 2048 > volume.length {
        return Ok(FsSummary {
            warnings: vec!["UDF Primary Volume Descriptor extends beyond volume".into()],
            ..Default::default()
        });
    }
    let pv_buf = read_at(src, volume, pv_offset, 2048)?;
    if pv_buf.len() < 32 || pv_buf[0] != UDI_PRIMARY_VOLUME {
        return Ok(FsSummary {
            warnings: vec!["no UDF Primary Volume Descriptor found".into()],
            ..Default::default()
        });
    }

    // Block size at offset 112 (4 bytes LE).
    let block_size =
        u32_le(&pv_buf, 112).ok_or_else(|| Error::corrupt("UDF PVD block size out of bounds"))?;

    // Find File Set Descriptor by scanning the Volume Descriptor sequence
    // starting after the Primary Volume Descriptor.
    let mut fsd_offset = pv_offset + 2048;
    let mut root_extent = None;
    let mut root_length = None;
    let max_scan = pv_offset + 2048 * 16; // Scan up to 16 VDs
    while fsd_offset + 32 <= max_scan && fsd_offset + 32 <= volume.length {
        let fsd_buf = read_at(src, volume, fsd_offset, 32)?;
        if fsd_buf.len() < 4 {
            break;
        }
        if fsd_buf[0] == UDI_FILE_SET {
            // FSD: File Set Descriptor.
            // Root directory ICB at offset 246 (u32 LE location, u32 LE length).
            root_extent = Some(
                u32_le(&fsd_buf, 246)
                    .ok_or_else(|| Error::corrupt("UDF root extent location out of bounds"))?,
            );
            root_length = Some(
                u32_le(&fsd_buf, 250)
                    .ok_or_else(|| Error::corrupt("UDF root extent length out of bounds"))?,
            );
            break;
        }
        if fsd_buf[0] == UDI_TERMINATOR {
            break;
        }
        fsd_offset += 2048;
    }

    let (root_extent_loc, root_extent_len) = match (root_extent, root_length) {
        (Some(loc), Some(len)) => (loc, len),
        _ => {
            return Ok(FsSummary {
                warnings: vec!["no UDF File Set Descriptor found".into()],
                ..Default::default()
            });
        }
    };

    let mut state = UdfState::default();
    let mut summary = FsSummary::new(FsKind::Udf, None);
    let mut emitted = 0u64;

    // Read the root directory block.
    let root_offset = root_extent_loc as u64 * block_size as u64;
    if root_offset + root_extent_len as u64 > volume.length {
        return Ok(FsSummary {
            warnings: vec!["root directory extends beyond volume".into()],
            ..Default::default()
        });
    }
    let root_buf = read_at(src, volume, root_offset, root_extent_len as u64)?;
    scan_directory_descriptors(&root_buf, &mut state, options, &mut summary)?;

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

        let has_extent = entry.extent_length > 0;
        let data_location = if has_extent {
            DataLocation::segments(vec![Segment::data(
                entry.extent_location as u64 * block_size as u64,
                entry.extent_length as u64,
            )])
        } else {
            DataLocation::none()
        };

        let name = if entry.name.is_empty() {
            format!("udf_entry_{}", entry.extent_location)
        } else {
            entry.name.clone()
        };
        let path = format!("/{}", name);

        let confidence = if has_extent {
            Confidence::new(
                ConfidenceLabel::Verified,
                90,
                vec!["UDF directory entry with extent".into()],
            )
        } else {
            Confidence::new(
                ConfidenceLabel::Unverified,
                30,
                vec!["UDF directory entry without extent".into()],
            )
        };

        let mut candidate = Candidate::new(
            name,
            entry.extent_length as u64,
            "file",
            data_location,
            RecoveryMethod::Metadata,
            confidence,
            "udf",
        );
        candidate.path = path;
        candidate.complete = has_extent;
        candidate.state = EntryState::Live;
        candidate.mode = Some(if entry.is_dir { 0o040000 } else { 0o100000 });
        candidate.record_id = Some(format!("udf_entry_{}", entry.extent_location));
        candidate.filesystem = "udf".to_string();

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
    fn probe_detects_udf_bea01() {
        let mut buf = [0u8; 32768 + 32];
        buf[32768] = 0x01;
        buf[32769..32774].copy_from_slice(VRS_BEA01);

        let src = crate::source::BufferSource::new(buf.to_vec());
        let vol = VolumeRef::new(0, buf.len() as u64);
        let info = probe(&src, &vol).unwrap();
        assert_eq!(info.kind, FsKind::Udf);
    }

    #[test]
    fn probe_detects_udf_nsr02() {
        let mut buf = [0u8; 32768 + 32];
        buf[32768] = 0x01;
        buf[32769..32774].copy_from_slice(VRS_NSR02);

        let src = crate::source::BufferSource::new(buf.to_vec());
        let vol = VolumeRef::new(0, buf.len() as u64);
        let info = probe(&src, &vol).unwrap();
        assert_eq!(info.kind, FsKind::Udf);
    }

    #[test]
    fn probe_rejects_wrong_magic() {
        let buf = [0x00u8; 32768 + 32];
        let src = crate::source::BufferSource::new(buf.to_vec());
        let vol = VolumeRef::new(0, buf.len() as u64);
        assert!(probe(&src, &vol).is_none());
    }

    #[test]
    fn scan_directory_descriptors_reads_files() {
        let mut buf = [0u8; 2048];
        // Descriptor tag: type=UDI_DIRECTORY (3) at offset 0.
        buf[0..2].copy_from_slice(&(UDI_DIRECTORY as u16).to_le_bytes());
        // Descriptor length at offset 8.
        buf[8..10].copy_from_slice(&(200u16).to_le_bytes());
        // ICB location at offset 36.
        buf[36..40].copy_from_slice(&(100u32).to_le_bytes());
        // ICB length at offset 40.
        buf[40..44].copy_from_slice(&(512u32).to_le_bytes());
        // Flags at offset 44.
        buf[44] = 0x00;
        // Name length at offset 45.
        buf[45] = 10;
        // Name at offset 46.
        buf[46..56].copy_from_slice(b"README.TXT");
        // Terminator descriptor at offset 66.
        buf[66] = UDI_TERMINATOR;

        let mut state = UdfState::default();
        let mut summary = FsSummary::new(FsKind::Udf, None);
        let options = FsScanOptions::default();

        scan_directory_descriptors(&buf, &mut state, &options, &mut summary).unwrap();

        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.entries[0].name, "README.TXT");
        assert_eq!(state.entries[0].extent_location, 100);
        assert_eq!(state.entries[0].extent_length, 512);
        assert!(!state.entries[0].is_dir);
    }
}
