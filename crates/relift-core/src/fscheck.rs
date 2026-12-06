//! Boot-sector / superblock redundancy diagnostics.
//!
//! Relift is read-only by construction: this module never writes to media.
//! It inspects the primary boot/superblock and every documented redundant
//! copy, reporting which are intact and which are damaged or missing. That
//! is the read-only equivalent of TestDisk's boot-sector analysis and
//! DMDE's superblock/backup analysis, surfaced so a human can decide
//! whether recovery should proceed, where to start carving from, and which
//! backup to use for repair planning.
//!
//! All checks are read-only: they only read the source. Nothing here
//! modifies media, and no in-place repair is offered (in-place repair is
//! outside Relift's safety model — recovery only goes to a separate
//! destination).
//!
//! See [`check_volume`] for the entry point.

use crate::error::{Error, Result};
use crate::fs::VolumeRef;
use crate::source::ReadOnlySource;

/// One boot-sector/superblock copy found at `offset` within a volume.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BootCopy {
    /// Absolute byte offset of the copy within the opened source.
    pub offset: u64,
    /// Human-readable label, e.g. "primary", "FAT32 backup sector 6".
    pub label: String,
    /// Whether the copy passed its structural checks.
    pub intact: bool,
    /// Reason it failed, if any.
    pub failure: Option<String>,
    /// Human-readable diagnostic summary.
    pub summary: String,
}

/// Result of [`check_volume`]: every boot/superblock copy examined.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FsCheckReport {
    /// Filesystem kind detected at the primary location.
    pub kind: String,
    /// Absolute byte offset of the volume.
    pub volume_offset: u64,
    /// Volume length in bytes (as far as could be determined).
    pub volume_length: u64,
    /// Every copy examined, primary first.
    pub copies: Vec<BootCopy>,
    /// Human-readable verdict.
    pub verdict: String,
    /// Whether at least one intact copy exists (so repair from backup is
    /// conceivable, though Relift never performs the repair itself).
    pub any_intact: bool,
}

/// Read-only check of every boot-sector / superblock copy of `volume`.
///
/// # Read-only guarantee
///
/// This function only calls [`ReadOnlySource::read_vec`]. It never writes.
pub fn check_volume(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Result<FsCheckReport> {
    validate_volume(src, volume)?;
    let kind = crate::fs::probe(src, volume)
        .map(|info| info.kind.as_str().to_string())
        .unwrap_or_else(|| "unknown".into());
    let probes = probe_copies(src, volume)?;
    let mut copies = Vec::with_capacity(probes.len());
    let mut any_intact = false;
    for probe in &probes {
        let result = probe.check(src, volume);
        if result.intact {
            any_intact = true;
        }
        copies.push(result);
    }
    let verdict = if copies.iter().all(|c| c.intact) {
        "all boot-sector / superblock copies are intact".into()
    } else if any_intact {
        format!(
            "{} of {} copies intact; a backup copy can support repair planning",
            copies.iter().filter(|c| c.intact).count(),
            copies.len()
        )
    } else {
        "no intact boot-sector / superblock copy found; carving is the only path".into()
    };
    Ok(FsCheckReport {
        kind,
        volume_offset: volume.offset,
        volume_length: volume.length,
        copies,
        verdict,
        any_intact,
    })
}

fn validate_volume(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Result<()> {
    if volume.length < 512 {
        return Err(Error::invalid(
            "fs-check requires a volume length of at least 512 bytes",
        ));
    }
    let end = volume
        .offset
        .checked_add(volume.length)
        .ok_or_else(|| Error::invalid("volume range overflows the source offset space"))?;
    if volume.offset >= src.len() || end > src.len() {
        return Err(Error::invalid(format!(
            "volume range {:#x}..{end:#x} lies outside the {}-byte source",
            volume.offset,
            src.len()
        )));
    }
    Ok(())
}

/// Read a bounded volume-relative range after checking both the volume and
/// opened-source bounds. Corrupt on-disk geometry must never wrap an offset.
fn read_volume_bytes(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    relative: u64,
    length: u64,
) -> Result<Vec<u8>> {
    let relative_end = relative
        .checked_add(length)
        .ok_or_else(|| Error::Corrupt("volume-relative read overflow".into()))?;
    if relative_end > volume.length {
        return Err(Error::Corrupt(format!(
            "read {relative:#x}..{relative_end:#x} lies outside the volume length {:#x}",
            volume.length
        )));
    }
    let absolute = volume
        .offset
        .checked_add(relative)
        .ok_or_else(|| Error::Corrupt("absolute read offset overflow".into()))?;
    let absolute_end = absolute
        .checked_add(length)
        .ok_or_else(|| Error::Corrupt("absolute read range overflow".into()))?;
    if absolute_end > src.len() {
        return Err(Error::UnexpectedEof {
            offset: absolute,
            wanted: length as usize,
            got: src.len().saturating_sub(absolute) as usize,
        });
    }
    src.read_vec(absolute, length)
}

fn absolute_offset(volume: &VolumeRef, relative: u64) -> u64 {
    volume.offset.saturating_add(relative)
}

trait BootCopyProbe {
    /// Human label for the copy.
    fn label(&self) -> &str;
    /// Check one copy; `Ok` means structurally intact.
    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy;
}

#[derive(Debug, Clone)]
struct PrimaryProbe;

impl BootCopyProbe for PrimaryProbe {
    fn label(&self) -> &str {
        "primary"
    }

    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let info = match crate::fs::probe(src, volume) {
            Some(info) => info,
            None => {
                return BootCopy {
                    offset: volume.offset,
                    label: self.label().into(),
                    intact: false,
                    failure: Some(
                        "no recognized filesystem signature at the primary offset".into(),
                    ),
                    summary: "no recognized filesystem signature".into(),
                };
            }
        };
        BootCopy {
            offset: volume.offset,
            label: self.label().into(),
            intact: true,
            failure: None,
            summary: format!("{} signature present", info.kind.as_str()),
        }
    }
}

fn probe_copies(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> Result<Vec<Box<dyn BootCopyProbe>>> {
    let mut probes: Vec<Box<dyn BootCopyProbe>> = vec![Box::new(PrimaryProbe)];
    let Some(boot) = read_volume_bytes(src, volume, 0, 512)
        .ok()
        .filter(|bytes| bytes.len() == 512)
    else {
        return Ok(probes);
    };

    if boot.get(82..90) == Some(b"FAT32   ") {
        let bytes_per_sector = u16_le(&boot, 11).unwrap_or(0) as u64;
        if (512..=4096).contains(&bytes_per_sector) && bytes_per_sector.is_power_of_two() {
            let fsinfo_sector = u16_le(&boot, 48).unwrap_or(0) as u64;
            if fsinfo_sector > 0 {
                probes.push(Box::new(Fat32FsinfoCopy {
                    sector: fsinfo_sector,
                    bytes_per_sector,
                    label: format!("FAT32 primary FSInfo sector (sector {fsinfo_sector})"),
                }));
            }
            // BPB_BkBootSec is normally 6, but the BPB value is authoritative.
            // The backup FSInfo follows the backup boot sector.
            let backup_sector = u16_le(&boot, 50).unwrap_or(0) as u64;
            if backup_sector > 0 {
                probes.push(Box::new(Fat32BackupCopy {
                    sector: backup_sector,
                    bytes_per_sector,
                    label: format!("FAT32 backup boot sector (sector {backup_sector})"),
                }));
                if let Some(backup_fsinfo) = backup_sector.checked_add(1) {
                    probes.push(Box::new(Fat32FsinfoCopy {
                        sector: backup_fsinfo,
                        bytes_per_sector,
                        label: format!("FAT32 backup FSInfo sector (sector {backup_fsinfo})"),
                    }));
                }
            }
        }
    }

    if boot.get(3..11) == Some(b"EXFAT   ") {
        let sector_shift = boot[108];
        if (9..=12).contains(&sector_shift) {
            let bytes_per_sector = 1u64 << sector_shift;
            probes.push(Box::new(ExfatBootRegionCopy {
                sector: 0,
                bytes_per_sector,
                label: "exFAT main boot region checksum (sector 11)".into(),
            }));
            probes.push(Box::new(ExfatBootRegionCopy {
                sector: 12,
                bytes_per_sector,
                label: "exFAT backup boot region (sector 12)".into(),
            }));
        }
    }

    if boot.get(3..11) == Some(b"NTFS    ") {
        probes.push(Box::new(NtfsMirrorProbe));
    }
    Ok(probes)
}

struct Fat32BackupCopy {
    sector: u64,
    bytes_per_sector: u64,
    label: String,
}

impl BootCopyProbe for Fat32BackupCopy {
    fn label(&self) -> &str {
        &self.label
    }

    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let relative = self.sector.checked_mul(self.bytes_per_sector);
        let offset = relative
            .map(|value| absolute_offset(volume, value))
            .unwrap_or(u64::MAX);
        let result = relative
            .ok_or_else(|| Error::Corrupt("FAT32 backup-sector offset overflow".into()))
            .and_then(|relative| check_fat32_boot_at(src, volume, relative));
        match result {
            Ok(summary) => BootCopy {
                offset,
                label: self.label().into(),
                intact: true,
                failure: None,
                summary,
            },
            Err(failure) => BootCopy {
                offset,
                label: self.label().into(),
                intact: false,
                failure: Some(failure.to_string()),
                summary: format!("backup boot sector damaged: {failure}"),
            },
        }
    }
}

struct Fat32FsinfoCopy {
    sector: u64,
    bytes_per_sector: u64,
    label: String,
}

impl BootCopyProbe for Fat32FsinfoCopy {
    fn label(&self) -> &str {
        &self.label
    }

    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let relative = self.sector.checked_mul(self.bytes_per_sector);
        let offset = relative
            .map(|value| absolute_offset(volume, value))
            .unwrap_or(u64::MAX);
        let result = relative
            .ok_or_else(|| Error::Corrupt("FAT32 FSInfo offset overflow".into()))
            .and_then(|relative| {
                let bytes = read_volume_bytes(src, volume, relative, 512)?;
                check_fat32_fsinfo(&bytes)
            });
        match result {
            Ok(summary) => BootCopy {
                offset,
                label: self.label().into(),
                intact: true,
                failure: None,
                summary,
            },
            Err(failure) => BootCopy {
                offset,
                label: self.label().into(),
                intact: false,
                failure: Some(failure.to_string()),
                summary: format!("FSInfo damaged: {failure}"),
            },
        }
    }
}

struct ExfatBootRegionCopy {
    sector: u64,
    bytes_per_sector: u64,
    label: String,
}

impl BootCopyProbe for ExfatBootRegionCopy {
    fn label(&self) -> &str {
        &self.label
    }

    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let relative = self.sector.checked_mul(self.bytes_per_sector);
        let offset = relative
            .map(|value| absolute_offset(volume, value))
            .unwrap_or(u64::MAX);
        let result = relative
            .ok_or_else(|| Error::Corrupt("exFAT boot-region offset overflow".into()))
            .and_then(|relative| {
                let region_len = self
                    .bytes_per_sector
                    .checked_mul(12)
                    .ok_or_else(|| Error::Corrupt("exFAT boot-region length overflow".into()))?;
                let bytes = read_volume_bytes(src, volume, relative, region_len)?;
                check_exfat_boot_region(&bytes, self.bytes_per_sector as usize)
            });
        match result {
            Ok(summary) => BootCopy {
                offset,
                label: self.label().into(),
                intact: true,
                failure: None,
                summary,
            },
            Err(failure) => BootCopy {
                offset,
                label: self.label().into(),
                intact: false,
                failure: Some(failure.to_string()),
                summary: format!("exFAT boot region damaged: {failure}"),
            },
        }
    }
}

struct NtfsMirrorProbe;

impl BootCopyProbe for NtfsMirrorProbe {
    fn label(&self) -> &str {
        "NTFS $MFTMirr location (declared in boot sector)"
    }

    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let result = check_ntfs_mirror(src, volume);
        match result {
            Ok((offset, summary)) => BootCopy {
                offset,
                label: self.label().into(),
                intact: true,
                failure: None,
                summary,
            },
            Err((offset, failure)) => BootCopy {
                offset,
                label: self.label().into(),
                intact: false,
                failure: Some(failure.to_string()),
                summary: format!("$MFTMirr invalid: {failure}"),
            },
        }
    }
}

fn check_fat32_boot_at(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    relative: u64,
) -> Result<String> {
    let bytes = read_volume_bytes(src, volume, relative, 512)?;
    if bytes.len() < 512 {
        return Err(Error::invalid("truncated FAT32 boot sector"));
    }
    if bytes.get(510..512) != Some(&[0x55, 0xAA]) {
        return Err(Error::invalid("FAT32 boot signature 0x55AA missing"));
    }
    if bytes.get(82..90) != Some(b"FAT32   ") {
        return Err(Error::invalid("FAT32 OEM signature missing"));
    }
    Ok("FAT32 signature and 0x55AA boot signature present".into())
}

fn check_fat32_fsinfo(bytes: &[u8]) -> Result<String> {
    if bytes.len() < 512 {
        return Err(Error::invalid("truncated FAT32 FSInfo sector"));
    }
    if bytes.get(0..4) != Some(&0x4161_5252u32.to_le_bytes()) {
        return Err(Error::invalid(
            "FSInfo lead signature (0x41615252) missing at offset 0",
        ));
    }
    if bytes.get(484..488) != Some(&0x6141_7272u32.to_le_bytes()) {
        return Err(Error::invalid(
            "FSInfo structure signature (0x61417272) missing at offset 484",
        ));
    }
    if bytes.get(508..512) != Some(&0xAA55_0000u32.to_le_bytes()) {
        return Err(Error::invalid(
            "FSInfo trail signature (0xAA550000) missing at offset 508",
        ));
    }
    Ok("FSInfo lead, structure, and trail signatures are valid".into())
}

fn check_exfat_boot_region(bytes: &[u8], bytes_per_sector: usize) -> Result<String> {
    let region_len = bytes_per_sector
        .checked_mul(12)
        .ok_or_else(|| Error::Corrupt("exFAT boot-region length overflow".into()))?;
    if bytes.len() != region_len {
        return Err(Error::invalid(format!(
            "truncated exFAT boot region: got {} bytes, expected {region_len}",
            bytes.len()
        )));
    }
    if bytes.get(3..11) != Some(b"EXFAT   ") {
        return Err(Error::invalid("EXFAT signature missing from boot region"));
    }
    if bytes.get(510..512) != Some(&[0x55, 0xAA]) {
        return Err(Error::invalid("exFAT boot signature 0x55AA missing"));
    }

    let checksum_sector = &bytes[11 * bytes_per_sector..region_len];
    let expected = u32::from_le_bytes(
        checksum_sector[0..4]
            .try_into()
            .map_err(|_| Error::Corrupt("missing exFAT boot checksum".into()))?,
    );
    if checksum_sector
        .chunks_exact(4)
        .any(|chunk| chunk != expected.to_le_bytes())
    {
        return Err(Error::invalid(
            "exFAT checksum sector does not repeat one 32-bit checksum",
        ));
    }

    let mut actual = 0u32;
    for (index, byte) in bytes[..11 * bytes_per_sector].iter().enumerate() {
        // VolumeFlags (106..107) and PercentInUse (112) are excluded by the
        // exFAT specification because they can change without a boot rewrite.
        if matches!(index, 106 | 107 | 112) {
            continue;
        }
        actual = actual.rotate_right(1).wrapping_add(*byte as u32);
    }
    if actual != expected {
        return Err(Error::invalid(format!(
            "exFAT boot-region checksum mismatch: stored {expected:#010x}, computed {actual:#010x}"
        )));
    }
    Ok(format!(
        "EXFAT signature, 12-sector region, and checksum {expected:#010x} are valid"
    ))
}

fn check_ntfs_mirror(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> std::result::Result<(u64, String), (u64, Error)> {
    let boot = read_volume_bytes(src, volume, 0, 512).map_err(|error| (volume.offset, error))?;
    let bytes_per_sector = u16_le(&boot, 11).unwrap_or(0) as u64;
    let sectors_per_cluster = boot[13] as u64;
    if !(512..=4096).contains(&bytes_per_sector)
        || !bytes_per_sector.is_power_of_two()
        || sectors_per_cluster == 0
        || sectors_per_cluster > 128
        || !sectors_per_cluster.is_power_of_two()
    {
        return Err((
            volume.offset,
            Error::invalid("NTFS BPB has invalid sector or cluster geometry"),
        ));
    }
    let cluster_size = bytes_per_sector
        .checked_mul(sectors_per_cluster)
        .ok_or_else(|| {
            (
                volume.offset,
                Error::Corrupt("NTFS cluster size overflow".into()),
            )
        })?;
    let mirror_lcn = u64_le(&boot, 56).unwrap_or(0);
    if mirror_lcn == 0 {
        return Err((
            volume.offset,
            Error::invalid("NTFS boot sector declares zero $MFTMirr LCN"),
        ));
    }
    let record_size =
        ntfs_record_size(&boot, cluster_size).map_err(|error| (volume.offset, error))?;
    let relative = mirror_lcn.checked_mul(cluster_size).ok_or_else(|| {
        (
            volume.offset,
            Error::Corrupt("$MFTMirr LCN multiplication overflow".into()),
        )
    })?;
    let offset = absolute_offset(volume, relative);
    let record =
        read_volume_bytes(src, volume, relative, record_size).map_err(|error| (offset, error))?;
    validate_ntfs_record(&record, bytes_per_sector as usize).map_err(|error| (offset, error))?;
    Ok((
        offset,
        format!(
            "$MFTMirr at LCN {mirror_lcn} (cluster size {cluster_size}, offset {offset:#x}) has a valid FILE record and update-sequence fixup"
        ),
    ))
}

fn ntfs_record_size(boot: &[u8], cluster_size: u64) -> Result<u64> {
    let encoded = boot[64] as i8;
    let size = if encoded < 0 {
        let shift = (-(encoded as i32)) as u32;
        if shift == 0 || shift > 24 {
            return Err(Error::invalid("NTFS MFT record-size shift is invalid"));
        }
        1u64 << shift
    } else if encoded > 0 {
        (encoded as u64)
            .checked_mul(cluster_size)
            .ok_or_else(|| Error::Corrupt("NTFS MFT record size overflow".into()))?
    } else {
        return Err(Error::invalid("NTFS MFT record-size field is zero"));
    };
    if !(512..=64 * 1024).contains(&size) || !size.is_power_of_two() {
        return Err(Error::invalid("NTFS MFT record size is out of range"));
    }
    Ok(size)
}

fn validate_ntfs_record(record: &[u8], bytes_per_sector: usize) -> Result<()> {
    if record.get(0..4) != Some(b"FILE") {
        return Err(Error::invalid("$MFTMirr does not start with a FILE record"));
    }
    if bytes_per_sector == 0 || !record.len().is_multiple_of(bytes_per_sector) {
        return Err(Error::invalid(
            "NTFS FILE record length is not sector-aligned",
        ));
    }
    let usa_offset = u16_le(record, 4).unwrap_or(0) as usize;
    let usa_count = u16_le(record, 6).unwrap_or(0) as usize;
    let expected_count = record.len() / bytes_per_sector + 1;
    if usa_count != expected_count {
        return Err(Error::invalid(format!(
            "NTFS update-sequence count {usa_count} does not match record geometry {expected_count}"
        )));
    }
    let usa_len = usa_count
        .checked_mul(2)
        .ok_or_else(|| Error::Corrupt("NTFS update-sequence length overflow".into()))?;
    let usa_end = usa_offset
        .checked_add(usa_len)
        .ok_or_else(|| Error::Corrupt("NTFS update-sequence offset overflow".into()))?;
    if usa_end > record.len() || usa_offset < 8 {
        return Err(Error::invalid(
            "NTFS update-sequence array lies outside the FILE record",
        ));
    }
    let sequence = &record[usa_offset..usa_offset + 2];
    for sector in 1..usa_count {
        let tail = sector * bytes_per_sector - 2;
        if record.get(tail..tail + 2) != Some(sequence) {
            return Err(Error::invalid(format!(
                "NTFS update-sequence fixup mismatch in sector {sector}"
            )));
        }
    }
    Ok(())
}

fn u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let bytes = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let bytes = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

impl FsCheckReport {
    /// Return the candidate (if any) that carries the boot-sector
    /// redundancy verdict as a note, so the CLI can attach it to a
    /// session-level diagnostic.
    pub fn note(&self) -> String {
        format!(
            "{} boot-sector/superblock redundancy check: {}. {} intact copy(s).",
            self.kind,
            self.verdict,
            self.copies.iter().filter(|c| c.intact).count()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::FileSource;
    use relift_testkit::{exfat_image, fat32_image, ntfs_image};
    use std::path::PathBuf;

    fn temp_image(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.img");
        std::fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    fn check(bytes: &[u8]) -> FsCheckReport {
        let (_dir, path) = temp_image(bytes);
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        check_volume(&src, &volume).unwrap()
    }

    #[test]
    fn fat32_primary_and_backups_are_intact() {
        let report = check(fat32_image().image());
        assert_eq!(report.kind, "fat32");
        assert!(report.any_intact);
        assert_eq!(report.copies[0].label, "primary");
        assert!(
            report.copies.iter().all(|copy| copy.intact),
            "every specification-valid copy must pass: {:?}",
            report.copies
        );
        for label in [
            "FAT32 primary FSInfo sector",
            "FAT32 backup boot sector",
            "FAT32 backup FSInfo sector",
        ] {
            assert!(report
                .copies
                .iter()
                .any(|copy| copy.label.starts_with(label)));
        }
    }

    #[test]
    fn damaged_fat32_backup_is_flagged() {
        let mut bytes = fat32_image().image().to_vec();
        bytes[6 * 512 + 510] = 0;
        bytes[6 * 512 + 511] = 0;
        let report = check(&bytes);
        let backup = report
            .copies
            .iter()
            .find(|copy| copy.label.starts_with("FAT32 backup boot sector"))
            .unwrap();
        assert!(!backup.intact);
        assert!(backup.failure.as_deref().unwrap().contains("0x55AA"));
        assert!(report.copies[0].intact);
    }

    #[test]
    fn fat32_fsinfo_checks_all_three_specification_signatures() {
        for (offset, expected) in [
            (0usize, "lead signature"),
            (484, "structure signature"),
            (508, "trail signature"),
        ] {
            let mut bytes = fat32_image().image().to_vec();
            bytes[7 * 512 + offset] ^= 0xFF;
            let report = check(&bytes);
            let backup = report
                .copies
                .iter()
                .find(|copy| copy.label.starts_with("FAT32 backup FSInfo sector"))
                .unwrap();
            assert!(!backup.intact, "offset {offset} was not validated");
            assert!(
                backup.failure.as_deref().unwrap().contains(expected),
                "unexpected failure for offset {offset}: {:?}",
                backup.failure
            );
        }
    }

    #[test]
    fn exfat_main_and_backup_boot_region_checksums_are_checked() {
        let report = check(exfat_image().image());
        assert_eq!(report.kind, "exfat");
        assert!(
            report.copies.iter().all(|copy| copy.intact),
            "{:?}",
            report.copies
        );

        let mut bytes = exfat_image().image().to_vec();
        // Keep the EXFAT signature but damage a checksummed extended-boot byte.
        bytes[12 * 512 + 1024] ^= 0x80;
        let report = check(&bytes);
        let backup = report
            .copies
            .iter()
            .find(|copy| copy.label.starts_with("exFAT backup boot region"))
            .unwrap();
        assert!(!backup.intact);
        assert!(backup
            .failure
            .as_deref()
            .unwrap()
            .contains("checksum mismatch"));
    }

    #[test]
    fn exfat_checksum_sector_must_repeat_the_same_value() {
        let mut bytes = exfat_image().image().to_vec();
        bytes[23 * 512 + 4] ^= 1;
        let report = check(&bytes);
        let backup = report
            .copies
            .iter()
            .find(|copy| copy.label.starts_with("exFAT backup boot region"))
            .unwrap();
        assert!(!backup.intact);
        assert!(backup.failure.as_deref().unwrap().contains("repeat"));
    }

    fn ntfs_with_mirror() -> Vec<u8> {
        let mut bytes = ntfs_image().image().to_vec();
        // The base recovery fixture does not need $MFTMirr, so add a valid
        // mirror of FILE record 0 immediately after the MFT for these tests.
        let mft = 16 * 512;
        let mirror = 144 * 512;
        let record = bytes[mft..mft + 1024].to_vec();
        bytes[mirror..mirror + 1024].copy_from_slice(&record);
        bytes
    }

    #[test]
    fn ntfs_mirror_uses_cluster_geometry_not_512_byte_assumption() {
        let mut bytes = ntfs_with_mirror();
        // The fixture's mirror is at byte 144*512. Describe it as LCN 18 with
        // 8 sectors per cluster; both refer to byte 18*4096 = 144*512.
        bytes[13] = 8;
        bytes[56..64].copy_from_slice(&18u64.to_le_bytes());
        let report = check(&bytes);
        let mirror = report
            .copies
            .iter()
            .find(|copy| copy.label.starts_with("NTFS $MFTMirr"))
            .unwrap();
        assert!(mirror.intact, "{:?}", mirror.failure);
        assert_eq!(mirror.offset, 18 * 4096);
    }

    #[test]
    fn ntfs_mirror_requires_a_valid_update_sequence_fixup() {
        let mut bytes = ntfs_with_mirror();
        let mirror = 144 * 512;
        bytes[mirror + 510] ^= 0xFF;
        let report = check(&bytes);
        let mirror = report
            .copies
            .iter()
            .find(|copy| copy.label.starts_with("NTFS $MFTMirr"))
            .unwrap();
        assert!(!mirror.intact);
        assert!(mirror
            .failure
            .as_deref()
            .unwrap()
            .contains("fixup mismatch"));
    }

    #[test]
    fn out_of_bounds_volume_is_rejected_before_probing() {
        let fixture = fat32_image();
        let (_dir, path) = temp_image(fixture.image());
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(src.len() - 512, 1024);
        assert!(check_volume(&src, &volume).is_err());
        let zero = VolumeRef::new(0, 0);
        assert!(check_volume(&src, &zero).is_err());
    }
}
