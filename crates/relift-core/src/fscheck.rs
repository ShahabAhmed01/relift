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

use std::collections::BTreeMap;

use crate::candidate::Candidate;
use crate::error::{Error, Result};
use crate::fs::{read_at_volume, VolumeRef};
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
pub fn check_volume(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> Result<FsCheckReport> {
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
    let kind = probes
        .first()
        .map(|p| p.label().to_string())
        .unwrap_or_else(|| "unknown".into());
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

trait BootCopyProbe {
    /// Human label for the copy.
    fn label(&self) -> &str;
    /// Check one copy; `Ok` means structurally intact.
    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy;
}

#[derive(Debug, Clone)]
struct PrimaryProbe {
    fs: String,
}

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
                    failure: Some("no recognized filesystem signature at the primary offset".into()),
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
    let mut probes: Vec<Box<dyn BootCopyProbe>> = Vec::new();
    probes.push(Box::new(PrimaryProbe {
        fs: "unknown".into(),
    }));
    // FAT32 backup boot sector at sector 6 (and its FSInfo at sector 7) are
    // the documented redundant copies Relift can inspect read-only.
    if let Some(buf) = src.read_vec(volume.offset, 512).ok().filter(|b| b.len() >= 90) {
        if buf.get(82..90) == Some(b"FAT32   ") {
            probes.push(Box::new(Fat32BackupCopy));
            probes.push(Box::new(Fat32FsinfoBackup));
        }
    }
    // exFAT keeps a repeating 12-sector boot region: main at offset 0 and a
    // backup at sector 12.
    if let Some(buf) = src.read_vec(volume.offset, 512).ok().filter(|b| b.len() >= 11) {
        if buf.get(3..11) == Some(b"EXFAT   ") {
            probes.push(Box::new(ExfatBackupCopy));
        }
    }
    // NTFS: the boot sector is at offset 0; NTFS does not store a second
    // boot sector, but the MFT mirror ($MFTMirr) is the redundant structure
    // worth flagging — point the report at its declared location.
    if let Some(buf) = src.read_vec(volume.offset, 512).ok().filter(|b| b.len() >= 512) {
        if buf.get(3..11) == Some(b"NTFS    ") {
            probes.push(Box::new(NtfsMirrorProbe));
        }
    }
    Ok(probes)
}

struct Fat32BackupCopy;
impl BootCopyProbe for Fat32BackupCopy {
    fn label(&self) -> &str {
        "FAT32 backup boot sector (sector 6)"
    }
    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let offset = volume.offset + 6 * 512;
        match check_fat32_boot_at(src, offset) {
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

struct Fat32FsinfoBackup;
impl BootCopyProbe for Fat32FsinfoBackup {
    fn label(&self) -> &str {
        "FAT32 backup FSInfo sector (sector 7)"
    }
    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let offset = volume.offset + 7 * 512;
        let buf = match src.read_vec(offset, 512) {
            Ok(b) if b.len() == 512 => b,
            Ok(_) => {
                return BootCopy {
                    offset,
                    label: self.label().into(),
                    intact: false,
                    failure: Some("truncated backup FSInfo sector".into()),
                    summary: "truncated".into(),
                };
            }
            Err(e) => {
                return BootCopy {
                    offset,
                    label: self.label().into(),
                    intact: false,
                    failure: Some(format!("could not read backup FSInfo sector: {e}")),
                    summary: "unreadable".into(),
                };
            }
        };
        if buf.get(484..488) != Some(&0x6141_7272u32.to_le_bytes()) {
            return BootCopy {
                offset,
                label: self.label().into(),
                intact: false,
                failure: Some("FSInfo lead signature (0x61417272) missing".into()),
                summary: "lead signature missing".into(),
            };
        }
        if buf.get(496..500) != Some(&0xFFFF_FFFFu32.to_le_bytes()) {
            return BootCopy {
                offset,
                label: self.label().into(),
                intact: false,
                failure: Some("FSInfo tail signature (0xFFFFFFFF) missing".into()),
                summary: "tail signature missing".into(),
            };
        }
        BootCopy {
            offset,
            label: self.label().into(),
            intact: true,
            failure: None,
            summary: "FSInfo signatures present".into(),
        }
    }
}

struct ExfatBackupCopy;
impl BootCopyProbe for ExfatBackupCopy {
    fn label(&self) -> &str {
        "exFAT backup boot region (sector 12)"
    }
    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let offset = volume.offset + 12 * 512;
        match src.read_vec(offset, 512) {
            Ok(buf) if buf.len() == 512 && buf.get(3..11) == Some(b"EXFAT   ") => BootCopy {
                offset,
                label: self.label().into(),
                intact: true,
                failure: None,
                summary: "EXFAT signature present at backup boot region".into(),
            },
            Ok(buf) => BootCopy {
                offset,
                label: self.label().into(),
                intact: false,
                failure: Some("EXFAT signature missing at backup boot region".into()),
                summary: format!("signature absent (first bytes: {})", hex_prefix(&buf)),
            },
            Err(e) => BootCopy {
                offset,
                label: self.label().into(),
                intact: false,
                failure: Some(format!("could not read backup boot region: {e}")),
                summary: "unreadable".into(),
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
        let bs = match src.read_vec(volume.offset, 512) {
            Ok(b) if b.len() == 512 => b,
            Ok(_) => {
                return BootCopy {
                    offset: volume.offset,
                    label: self.label().into(),
                    intact: false,
                    failure: Some("could not read primary NTFS boot sector".into()),
                    summary: "primary unreadable".into(),
                };
            }
            Err(e) => {
                return BootCopy {
                    offset: volume.offset,
                    label: self.label().into(),
                    intact: false,
                    failure: Some(format!("could not read primary NTFS boot sector: {e}")),
                    summary: "primary unreadable".into(),
                };
            }
        };
        let mft_mirror_lcn = u64_le(&bs, 56).unwrap_or(0);
        if mft_mirror_lcn == 0 {
            return BootCopy {
                offset: volume.offset,
                label: self.label().into(),
                intact: false,
                failure: Some("NTFS boot sector declares zero $MFTMirr LCN".into()),
                summary: "$MFTMirr LCN is zero".into(),
            };
        }
        let abs = match volume.offset.checked_add(mft_mirror_lcn * 512) {
            Some(abs) => abs,
            None => {
                return BootCopy {
                    offset: volume.offset,
                    label: self.label().into(),
                    intact: false,
                    failure: Some("$MFTMirr LCN overflows volume offset".into()),
                    summary: "offset overflow".into(),
                };
            }
        };
        match src.read_vec(abs, 512) {
            Ok(buf) if buf.len() == 512 && buf.get(0..4) == Some(b"FILE") => BootCopy {
                offset: abs,
                label: self.label().into(),
                intact: true,
                failure: None,
                summary: format!(
                    "$MFTMirr at LCN {mft_mirror_lcn} (offset {abs:#x}) reads as a FILE record"
                ),
            },
            Ok(_) => BootCopy {
                offset: abs,
                label: self.label().into(),
                intact: false,
                failure: Some("$MFTMirr is not a valid FILE record".into()),
                summary: "$MFTMirr record invalid".into(),
            },
            Err(e) => BootCopy {
                offset: abs,
                label: self.label().into(),
                intact: false,
                failure: Some(format!("could not read $MFTMirr at {abs:#x}: {e}")),
                summary: "unreadable".into(),
            },
        }
    }
}

fn check_fat32_boot_at(src: &dyn ReadOnlySource, offset: u64) -> Result<String> {
    let bs = src.read_vec(offset, 512)?;
    if bs.len() < 512 {
        return Err(Error::invalid("truncated FAT32 boot sector"));
    }
    if bs.get(510..512) != Some(&[0x55, 0xAA]) {
        return Err(Error::invalid("FAT32 boot signature 0x55AA missing"));
    }
    if bs.get(82..90) != Some(b"FAT32   ") {
        return Err(Error::invalid("FAT32 OEM signature missing"));
    }
    Ok("FAT32 signature and 0x55AA boot signature present".into())
}

fn hex_prefix(buf: &[u8]) -> String {
    buf.iter().take(16).fold(String::new(), |mut out, b| {
        out.push_str(&format!("{b:02x} "));
        out
    })
}

fn u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let b = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

impl FsCheckReport {
    /// Return the candidate (if any) that carries the boot-sector
    /// redundancy verdict as a note, so the CLI can attach it to a
    /// session-level diagnostic.
    pub fn note(&self) -> String {
        format!(
            "{} boot-sector/superblock redundancy check: {}. {} intact copy(s).",
            self.kind, self.verdict, self.copies.iter().filter(|c| c.intact).count()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::FileSource;
    use relift_testkit::fat32_image;
    use std::io::Write;
    use std::path::PathBuf;

    fn temp_image(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.img");
        std::fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    #[test]
    fn fat32_primary_and_backups_are_intact() {
        let fixture = fat32_image();
        let (_dir, path) = temp_image(fixture.image());
        let src = FileSource::open(&path).unwrap();
        let vol = VolumeRef::new(0, src.len());
        let report = check_volume(&src, &vol).unwrap();
        assert!(report.any_intact);
        assert_eq!(
            report.copies[0].label,
            "primary",
            "primary first: {:?}",
            report.copies
        );
        assert!(report.copies[0].intact);
        assert!(report
            .copies
            .iter()
            .any(|c| c.label.starts_with("FAT32 backup boot sector")));
        assert!(report
            .copies
            .iter()
            .any(|c| c.label.starts_with("FAT32 backup FSInfo")));
    }

    #[test]
    fn damaged_fat32_backup_is_flagged() {
        let fixture = fat32_image();
        let mut bytes = fixture.image().to_vec();
        // Corrupt the backup boot sector at sector 6: clear the 0x55AA signature.
        bytes[6 * 512 + 510] = 0;
        bytes[6 * 512 + 511] = 0;
        let (_dir, path) = temp_image(&bytes);
        let src = FileSource::open(&path).unwrap();
        let vol = VolumeRef::new(0, src.len());
        let report = check_volume(&src, &vol).unwrap();
        let backup = report
            .copies
            .iter()
            .find(|c| c.label.starts_with("FAT32 backup boot sector"))
            .unwrap();
        assert!(!backup.intact);
        assert!(backup.failure.is_some());
        let primary = report
            .copies
            .iter()
            .find(|c| c.label == "primary")
            .unwrap();
        assert!(primary.intact);
    }

    #[test]
    fn exfat_backup_boot_region_is_checked() {
        let fixture = relift_testkit::exfat_image();
        let (_dir, path) = temp_image(fixture.image());
        let src = FileSource::open(&path).unwrap();
        let vol = VolumeRef::new(0, src.len());
        let report = check_volume(&src, &vol).unwrap();
        let backup = report
            .copies
            .iter()
            .find(|c| c.label.starts_with("exFAT backup boot region"))
            .unwrap();
        assert!(backup.intact, "{:?}", backup.failure);
    }
}
