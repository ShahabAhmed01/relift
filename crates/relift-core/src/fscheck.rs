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

use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::fs::VolumeRef;
use crate::source::ReadOnlySource;
use crate::util::{u16_be, u16_le, u32_be, u32_le, u64_le};

/// Result of [`probe_copies`]: the list of superblock probes plus warnings.
type ProbeResult = Result<(Vec<Box<dyn BootCopyProbe>>, Vec<String>)>;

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
    /// Non-fatal notes about copies that were intentionally not enumerated
    /// (for example, an unbounded list of XFS allocation groups).
    #[serde(default)]
    pub warnings: Vec<String>,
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
    let (probes, warnings) = probe_copies(src, volume)?;
    let mut copies = Vec::with_capacity(probes.len());
    let mut any_intact = false;
    for probe in &probes {
        let result = probe.check(src, volume);
        if result.intact {
            any_intact = true;
        }
        copies.push(result);
    }
    let verdict = if copies.len() == 1 {
        if any_intact {
            "the primary copy is intact; this filesystem declares no redundant copy to compare"
                .into()
        } else {
            "the only boot-sector / superblock copy found is damaged; carving is the only path"
                .into()
        }
    } else if copies.iter().all(|c| c.intact) {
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
        warnings,
    })
}

/// One proposed byte-copy repair action in a [`BootRepairPlan`]. The action
/// describes copying validated backup bytes over a damaged primary location
/// (the boot sector/region or, for FAT32, the FSInfo sector); Relift never
/// performs the copy itself.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BootRepairAction {
    /// Human-readable description of what would be restored and from where.
    pub description: String,
    /// Absolute source offset of the damaged primary location to overwrite.
    pub target_offset: u64,
    /// Absolute source offset of the validated intact backup.
    pub source_offset: u64,
    /// Number of bytes the action would copy.
    pub bytes_len: u64,
    /// SHA-256 of the exact backup bytes the action would copy. An operator
    /// (or a future bundle export) re-reads `source_offset` and verifies this
    /// hash before applying the copy with an external tool.
    pub proposed_sha256: String,
}

/// A read-only boot-sector repair proposal. `read_only` is always true: this
/// is a reviewable plan, never an in-place repair. An empty `actions` list
/// means no backup-based repair is proposed (the primary is intact, or no
/// validated backup exists, or the filesystem has no backup-copy repair).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BootRepairPlan {
    /// Filesystem the plan would repair (`fat32`, `exfat`, or `ntfs`), or `none`.
    pub kind: String,
    /// Absolute byte offset of the volume.
    pub volume_offset: u64,
    /// Total source size, so a bundle/export step can re-verify the source.
    pub source_bytes: u64,
    /// Always true: this is a reviewable plan, never an in-place repair.
    pub read_only: bool,
    /// Proposed byte-copy actions, in application order.
    pub actions: Vec<BootRepairAction>,
    /// Non-fatal notes (why no repair is proposed, caps, assumptions).
    pub warnings: Vec<String>,
}

/// Standard FAT32/exFAT/NTFS sector sizes to try when the primary boot sector
/// is destroyed and its BPB (which declares `bytes_per_sector`) is unreadable.
/// Each candidate backup is validated by its own internal structure, so a
/// wrong size simply fails validation; only the real size finds a backup.
const BOOT_REPAIR_SECTOR_SIZES: [u64; 4] = [512, 1024, 2048, 4096];
/// FAT32 `BPB_BkBootSec` is 6 on effectively every real volume; the field is
/// unreadable when the primary is destroyed, so the standard location is tried.
const FAT32_BACKUP_SECTOR: u64 = 6;
/// The exFAT specification mandates the backup boot region at sector 12.
const EXFAT_BACKUP_SECTOR: u64 = 12;

/// Propose a read-only boot-sector/FSInfo repair for `volume` from validated
/// redundant copies.
///
/// This is the safe, reviewable equivalent of TestDisk's "recover boot sector
/// from backup": Relift never writes to the source. The planner is driven by
/// the geometry-recovery problem a destroyed primary creates — the BPB that
/// declares the sector size and backup location lives in the primary boot
/// sector itself — so it recovers geometry by trial: for each standard sector
/// size it reads the standard backup location (FAT32 sector 6, exFAT sector
/// 12, NTFS last sector) and accepts it only when strict validators
/// (`check_fat32_boot_at`, `check_exfat_boot_region`, or the NTFS boot-geometry
/// validator) confirm it. For NTFS, the trial candidate must also describe
/// exactly the opened volume length and carry in-bounds `$MFT`/`$MFTMirr`
/// locations, so a stale or foreign last-sector copy is refused. For FAT32,
/// a damaged primary FSInfo sector (whose location is read from the validated
/// BPB) is additionally proposed for restoration from the validated backup
/// FSInfo immediately after the backup boot sector. This works both when the
/// primary boot sector is destroyed (FSInfo is the second action) and when
/// only the primary FSInfo is damaged (FSInfo is the only action). A plan is
/// proposed only when the relevant primary structure is damaged and a
/// validated backup exists; otherwise the action list is empty with an
/// explanatory warning.
///
/// FAT12/16 variants and NTFS boot-sector *rebuild* (which reconstructs from
/// `$MFTMirr` rather than copying a backup) remain deliberate follow-ups;
/// see `docs/research/COMPETITOR_UPDATE_2026-12-26.md`.
pub fn plan_boot_repair(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Result<BootRepairPlan> {
    let report = check_volume(src, volume)?;
    let plan = |kind: &str, actions: Vec<BootRepairAction>, warnings: Vec<String>| BootRepairPlan {
        kind: kind.to_string(),
        volume_offset: volume.offset,
        source_bytes: src.len(),
        read_only: true,
        actions,
        warnings,
    };

    match report.kind.as_str() {
        // The primary signature is intact. FAT32 can still have a damaged
        // FSInfo sector, which has its own validated backup after the backup
        // boot sector; no other primary structure is proposed for repair here.
        "fat32" => {
            let mut warnings =
                vec!["the primary boot sector is intact; no boot-sector repair is proposed".into()];
            let mut actions = Vec::new();
            if let Ok(boot) = read_volume_bytes(src, volume, 0, 512) {
                let bps = u16_le(&boot, 11).unwrap_or(0) as u64;
                if (512..=4096).contains(&bps) && bps.is_power_of_two() {
                    let fsinfo_sector = u16_le(&boot, 48).unwrap_or(0) as u64;
                    let backup_sector = u16_le(&boot, 50).unwrap_or(0) as u64;
                    match plan_fat32_fsinfo_restore(
                        src,
                        volume,
                        bps,
                        fsinfo_sector,
                        backup_sector,
                    ) {
                        FsInfoPlan::Intact => {}
                        FsInfoPlan::Restore {
                            action,
                            mut warning,
                        } => {
                            actions.push(action);
                            warning.push_str("; the primary boot sector is intact, only the FSInfo sector is proposed");
                            warnings.push(warning);
                        }
                        FsInfoPlan::Unavailable(warning) => warnings.push(warning),
                    }
                }
            }
            Ok(plan(
                if actions.is_empty() { "none" } else { "fat32" },
                actions,
                warnings,
            ))
        }
        // A recognized non-FAT32 primary is intact; fs-check's primary probe
        // is signature-level, so no backup-copy proposal is made.
        "fat12" | "fat16" | "exfat" => Ok(plan(
            "none",
            Vec::new(),
            vec![
                "the primary boot sector is intact; no backup-based repair is proposed".into(),
            ],
        )),
        "ntfs" => Ok(plan(
            "none",
            Vec::new(),
            vec!["the primary NTFS boot sector is intact; no backup-based repair is proposed".into()],
        )),
        // The primary is destroyed or unrecognizable. Recover geometry by
        // trial over the standard backup locations and sector sizes.
        "unknown" => {
            if let Some(found) = try_fat32_backup_repair(src, volume)? {
                return Ok(found);
            }
            if let Some(found) = try_exfat_backup_repair(src, volume)? {
                return Ok(found);
            }
            if let Some(found) = try_ntfs_backup_repair(src, volume)? {
                return Ok(found);
            }
            Ok(plan(
                "none",
                Vec::new(),
                vec![
                    "the primary boot sector is damaged and no validated FAT32/exFAT backup was found at the standard locations, nor a validated NTFS backup in the volume's last sector; carving is the only path"
                        .into(),
                ],
            ))
        }
        other => Ok(plan(
            "none",
            Vec::new(),
            vec![format!(
                "backup-based boot repair is not defined for {other}; only FAT32, exFAT, and NTFS backup boot-sector restores are implemented"
            )],
        )),
    }
}

/// SHA-256 of the exact bytes a repair action would copy.
fn boot_repair_sha256(bytes: &[u8]) -> String {
    crate::hash::hash_bytes_with(crate::hash::HashAlgorithm::Sha256, bytes)
}

fn try_fat32_backup_repair(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> Result<Option<BootRepairPlan>> {
    for &bps in &BOOT_REPAIR_SECTOR_SIZES {
        let backup_rel = FAT32_BACKUP_SECTOR.saturating_mul(bps);
        if backup_rel.saturating_add(bps) > volume.length {
            continue;
        }
        // Validate the candidate backup boot sector with the strict existing
        // checker (0x55AA + "FAT32   " signatures).
        if check_fat32_boot_at(src, volume, backup_rel).is_err() {
            continue;
        }
        // Read the full boot sector (its true size is the BPB-declared
        // bytes_per_sector, recovered from the backup's own BPB).
        let boot = match read_volume_bytes(src, volume, backup_rel, bps) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let boot_bps = u16_le(&boot, 11).unwrap_or(0) as u64;
        // The backup's own BPB must agree with the sector size that located
        // it; a mismatch means this is not a consistent FAT32 boot sector.
        if boot_bps != bps {
            continue;
        }
        let boot_action = BootRepairAction {
            description: format!(
                "Restore the FAT32 boot sector ({bps} bytes) from the validated backup at sector {FAT32_BACKUP_SECTOR}"
            ),
            target_offset: volume.offset,
            source_offset: volume.offset.saturating_add(backup_rel),
            bytes_len: bps,
            proposed_sha256: boot_repair_sha256(&boot),
        };
        let mut actions = vec![boot_action];
        let mut warnings = vec![format!(
            "geometry recovered by trial: a validated FAT32 backup boot sector was found at sector {FAT32_BACKUP_SECTOR} with {bps}-byte sectors; its BPB is authoritative for the restored copy"
        )];
        // The primary BPB is unreadable, so the FSInfo location comes from the
        // validated backup boot sector's own BPB. The backup FSInfo immediately
        // follows the backup boot sector.
        let fsinfo_sector = u16_le(&boot, 48).unwrap_or(0) as u64;
        match plan_fat32_fsinfo_restore(src, volume, bps, fsinfo_sector, FAT32_BACKUP_SECTOR) {
            FsInfoPlan::Intact => {}
            FsInfoPlan::Restore { action, warning } => {
                actions.push(action);
                warnings.push(warning);
            }
            FsInfoPlan::Unavailable(warning) => warnings.push(warning),
        }
        return Ok(Some(BootRepairPlan {
            kind: "fat32".to_string(),
            volume_offset: volume.offset,
            source_bytes: src.len(),
            read_only: true,
            actions,
            warnings,
        }));
    }
    Ok(None)
}

/// Outcome of evaluating whether a FAT32 primary FSInfo sector can be restored
/// from its validated backup.
enum FsInfoPlan {
    /// No FSInfo sector is declared (`0` or `0xFFFF`), or the primary copy is
    /// already valid.
    Intact,
    /// A validated backup FSInfo exists and the primary copy is damaged.
    Restore {
        action: BootRepairAction,
        warning: String,
    },
    /// The primary FSInfo is damaged but no safe validated backup is available.
    Unavailable(String),
}

fn ranges_overlap(first_start: u64, first_len: u64, second_start: u64, second_len: u64) -> bool {
    let first_end = first_start.saturating_add(first_len);
    let second_end = second_start.saturating_add(second_len);
    first_start < second_end && second_start < first_end
}

/// Check a FAT32 primary FSInfo sector against its backup. The primary FSInfo
/// location comes from the BPB (`BPB_FSInfo`); the backup FSInfo is the sector
/// immediately following the backup boot sector.
fn plan_fat32_fsinfo_restore(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    bytes_per_sector: u64,
    fsinfo_sector: u64,
    backup_boot_sector: u64,
) -> FsInfoPlan {
    // 0 and 0xFFFF both mean the BPB does not declare an FSInfo sector.
    if fsinfo_sector == 0 || fsinfo_sector == u16::MAX as u64 {
        return FsInfoPlan::Intact;
    }
    let Some(target_rel) = fsinfo_sector.checked_mul(bytes_per_sector) else {
        return FsInfoPlan::Unavailable(format!(
            "the FAT32 FSInfo sector {fsinfo_sector} offset overflows; FSInfo was not assessed"
        ));
    };
    if target_rel.saturating_add(bytes_per_sector) > volume.length {
        return FsInfoPlan::Unavailable(format!(
            "the FAT32 FSInfo sector {fsinfo_sector} lies outside the volume; FSInfo was not assessed"
        ));
    }

    let primary_ok = read_volume_bytes(src, volume, target_rel, bytes_per_sector)
        .ok()
        .filter(|bytes| bytes.len() as u64 == bytes_per_sector)
        .is_some_and(|bytes| check_fat32_fsinfo(&bytes).is_ok());
    if primary_ok {
        return FsInfoPlan::Intact;
    }

    if backup_boot_sector == 0 {
        return FsInfoPlan::Unavailable(format!(
            "the primary FAT32 FSInfo sector (sector {fsinfo_sector}) is damaged but the BPB declares no backup boot sector; no FSInfo repair is proposed"
        ));
    }
    let Some(backup_fsinfo_sector) = backup_boot_sector.checked_add(1) else {
        return FsInfoPlan::Unavailable(
            "the FAT32 backup boot sector number overflows; no FSInfo repair is proposed".into(),
        );
    };
    let Some(backup_boot_rel) = backup_boot_sector.checked_mul(bytes_per_sector) else {
        return FsInfoPlan::Unavailable(format!(
            "the FAT32 backup boot sector {backup_boot_sector} offset overflows; no FSInfo repair is proposed"
        ));
    };
    let Some(backup_rel) = backup_fsinfo_sector.checked_mul(bytes_per_sector) else {
        return FsInfoPlan::Unavailable(format!(
            "the FAT32 backup FSInfo sector {backup_fsinfo_sector} offset overflows; no FSInfo repair is proposed"
        ));
    };
    if backup_rel.saturating_add(bytes_per_sector) > volume.length {
        return FsInfoPlan::Unavailable(format!(
            "the FAT32 backup FSInfo sector {backup_fsinfo_sector} lies outside the volume; no FSInfo repair is proposed"
        ));
    }

    // Never propose overwriting the primary boot sector, the backup boot
    // sector, or the backup FSInfo source with FSInfo bytes, even if a
    // corrupted BPB points at them.
    if ranges_overlap(target_rel, bytes_per_sector, 0, bytes_per_sector)
        || ranges_overlap(
            target_rel,
            bytes_per_sector,
            backup_boot_rel,
            bytes_per_sector,
        )
        || ranges_overlap(target_rel, bytes_per_sector, backup_rel, bytes_per_sector)
    {
        return FsInfoPlan::Unavailable(format!(
            "the primary FAT32 FSInfo sector (sector {fsinfo_sector}) overlaps a boot or backup location and was refused; FSInfo was not proposed"
        ));
    }

    let backup = match read_volume_bytes(src, volume, backup_rel, bytes_per_sector) {
        Ok(bytes) if bytes.len() as u64 == bytes_per_sector => bytes,
        _ => {
            return FsInfoPlan::Unavailable(format!(
                "the primary FAT32 FSInfo sector (sector {fsinfo_sector}) is damaged and the backup FSInfo at sector {backup_fsinfo_sector} could not be read; only other validated repair actions, if any, are proposed"
            ))
        }
    };
    if let Err(failure) = check_fat32_fsinfo(&backup) {
        return FsInfoPlan::Unavailable(format!(
            "the primary FAT32 FSInfo sector (sector {fsinfo_sector}) is damaged but the backup FSInfo at sector {backup_fsinfo_sector} is not valid ({failure}); no FSInfo repair is proposed"
        ));
    }

    FsInfoPlan::Restore {
        action: BootRepairAction {
            description: format!(
                "Restore the FAT32 FSInfo sector (sector {fsinfo_sector}, {bytes_per_sector} bytes) from the validated backup FSInfo at sector {backup_fsinfo_sector}"
            ),
            target_offset: volume.offset.saturating_add(target_rel),
            source_offset: volume.offset.saturating_add(backup_rel),
            bytes_len: bytes_per_sector,
            proposed_sha256: boot_repair_sha256(&backup),
        },
        warning: format!(
            "the primary FAT32 FSInfo sector (sector {fsinfo_sector}) is damaged; a validated backup FSInfo at sector {backup_fsinfo_sector} is proposed for restoration"
        ),
    }
}

fn try_exfat_backup_repair(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> Result<Option<BootRepairPlan>> {
    for &bps in &BOOT_REPAIR_SECTOR_SIZES {
        let backup_rel = EXFAT_BACKUP_SECTOR.saturating_mul(bps);
        let region_len = 12u64.saturating_mul(bps);
        if backup_rel.saturating_add(region_len) > volume.length {
            continue;
        }
        let region = match read_volume_bytes(src, volume, backup_rel, region_len) {
            Ok(r) => r,
            Err(_) => continue,
        };
        // The strict existing checker validates the EXFAT signature, the
        // 12-sector region length, and the repeated checksum sector.
        if check_exfat_boot_region(&region, bps as usize).is_err() {
            continue;
        }
        // The region's own sector shift must agree with the size that located
        // it; a mismatch means inconsistency.
        let shift = region.get(108).copied().unwrap_or(0);
        if !(9..=12).contains(&shift) || (1u64 << shift) != bps {
            continue;
        }
        let action = BootRepairAction {
            description: format!(
                "Restore the exFAT boot region ({region_len} bytes, 12 sectors) from the validated backup at sector {EXFAT_BACKUP_SECTOR}"
            ),
            target_offset: volume.offset,
            source_offset: volume.offset.saturating_add(backup_rel),
            bytes_len: region_len,
            proposed_sha256: boot_repair_sha256(&region),
        };
        return Ok(Some(BootRepairPlan {
            kind: "exfat".to_string(),
            volume_offset: volume.offset,
            source_bytes: src.len(),
            read_only: true,
            actions: vec![action],
            warnings: vec![format!(
                "geometry recovered by trial: a validated exFAT backup boot region was found at sector {EXFAT_BACKUP_SECTOR} with {bps}-byte sectors; its checksum verifies the restored copy"
            )],
        }));
    }
    Ok(None)
}

fn try_ntfs_backup_repair(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> Result<Option<BootRepairPlan>> {
    for &bps in &BOOT_REPAIR_SECTOR_SIZES {
        // The primary occupies [0, bps) and the backup occupies the last
        // sector. A volume shorter than two sectors cannot hold a distinct
        // backup, and a candidate must describe exactly the opened volume.
        if volume.length < bps.saturating_mul(2) {
            continue;
        }
        let backup_rel = volume.length - bps;
        if ranges_overlap(0, bps, backup_rel, bps) {
            continue;
        }
        let backup = match read_volume_bytes(src, volume, backup_rel, bps) {
            Ok(bytes) if bytes.len() as u64 == bps => bytes,
            _ => continue,
        };
        let geometry = match parse_ntfs_boot_geometry(&backup) {
            Ok(geometry) => geometry,
            Err(_) => continue,
        };
        // The sector size that located the backup must agree with the
        // backup's own BPB, and the geometry must describe exactly this
        // volume rather than a truncated or foreign last-sector remnant.
        if geometry.bytes_per_sector != bps || geometry.volume_bytes != volume.length {
            continue;
        }
        let action = BootRepairAction {
            description: format!(
                "Restore the NTFS boot sector ({bps} bytes) from the validated backup in the volume's last sector"
            ),
            target_offset: volume.offset,
            source_offset: volume.offset.saturating_add(backup_rel),
            bytes_len: bps,
            proposed_sha256: boot_repair_sha256(&backup),
        };
        return Ok(Some(BootRepairPlan {
            kind: "ntfs".to_string(),
            volume_offset: volume.offset,
            source_bytes: src.len(),
            read_only: true,
            actions: vec![action],
            warnings: vec![format!(
                "geometry recovered by trial: a validated NTFS backup boot sector was found in the volume's last sector with {bps}-byte sectors and {} total sectors; its BPB is authoritative for the restored copy",
                geometry.total_sectors
            )],
        }));
    }
    Ok(None)
}

/// Schema version of the read-only boot repair bundle manifest.
pub const BOOT_REPAIR_BUNDLE_SCHEMA: u32 = 1;

/// One exported patch in a [`BootRepairManifest`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BootRepairPatch {
    /// Zero-based index of the matching action in [`BootRepairPlan`].
    pub action_index: usize,
    pub description: String,
    pub target_offset: u64,
    pub source_offset: u64,
    pub bytes_len: u64,
    pub sha256: String,
    /// File name relative to the bundle directory.
    pub patch_file: String,
}

/// Manifest written as `manifest.json` inside a boot repair bundle.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BootRepairManifest {
    pub schema: u32,
    pub kind: String,
    pub tool_version: String,
    pub created: String,
    pub source: crate::source::SourceIdentity,
    pub plan: BootRepairPlan,
    pub patches: Vec<BootRepairPatch>,
    pub apply_instructions: String,
}

/// Result of exporting a read-only boot repair bundle.
#[derive(Debug, Clone)]
pub struct BootRepairBundle {
    pub output_directory: PathBuf,
    pub manifest: PathBuf,
    pub patch_files: Vec<PathBuf>,
    pub bundle: BootRepairManifest,
}

/// Export a [`BootRepairPlan`]'s proposed bytes into a new or empty directory
/// as hash-verified patch files plus a `manifest.json`.
///
/// This is the safe, reviewable equivalent of an in-place boot-sector repair:
/// the source is only ever read, every patch file is created without replacing
/// existing entries, and each patch's bytes are re-read from `source_offset`
/// and verified against the plan's recorded SHA-256 before anything is written.
/// The manifest records the source identity, hashes, target offsets, and apply
/// instructions so an operator can review the proposal before applying any
/// patch with a validated external tool to a separate copy.
pub fn export_boot_repair_bundle(
    src: &dyn ReadOnlySource,
    plan: &BootRepairPlan,
    out_dir: &Path,
) -> Result<BootRepairBundle> {
    if !plan.read_only {
        return Err(Error::Corrupt(
            "boot repair bundle requires a read-only plan".into(),
        ));
    }
    if plan.source_bytes != src.len() {
        return Err(Error::SourceMismatch(format!(
            "boot repair plan covers {} source bytes but the opened source has {} bytes",
            plan.source_bytes,
            src.len()
        )));
    }
    if plan.actions.is_empty() {
        return Err(Error::invalid("boot repair plan has no actions to export"));
    }
    let source_identity = src.identity();
    let out = crate::safety::open_auxiliary_directory(&source_identity, out_dir)?;
    let mut entries =
        std::fs::read_dir(out.path()).map_err(|source| Error::Io { offset: 0, source })?;
    if entries
        .next()
        .transpose()
        .map_err(|source| Error::Io { offset: 0, source })?
        .is_some()
    {
        return Err(Error::UnsafeDestination(format!(
            "boot repair bundle output {} is not empty; choose a new or empty directory",
            out.path().display()
        )));
    }

    let mut patches = Vec::with_capacity(plan.actions.len());
    let mut patch_files = Vec::new();
    for (index, action) in plan.actions.iter().enumerate() {
        // Re-read the validated backup bytes and verify the recorded hash
        // before writing the patch file.
        let bytes = src.read_vec(action.source_offset, action.bytes_len)?;
        if bytes.len() as u64 != action.bytes_len {
            return Err(Error::Corrupt(format!(
                "boot repair action {index} expected {} bytes but read {}",
                action.bytes_len,
                bytes.len()
            )));
        }
        let actual = crate::hash::hash_bytes_with(crate::hash::HashAlgorithm::Sha256, &bytes);
        if actual != action.proposed_sha256 {
            return Err(Error::Corrupt(format!(
                "boot repair action {index} source bytes do not match the recorded SHA-256"
            )));
        }
        let name = format!("patch-{:02}-{}.bin", index + 1, plan.kind);
        let mut file = out.create_new_file(Path::new(&name))?;
        file.file
            .write_all(&bytes)
            .map_err(|source| Error::Io { offset: 0, source })?;
        file.file
            .sync_all()
            .map_err(|source| Error::Io { offset: 0, source })?;
        patch_files.push(out.path().join(&name));
        patches.push(BootRepairPatch {
            action_index: index,
            description: action.description.clone(),
            target_offset: action.target_offset,
            source_offset: action.source_offset,
            bytes_len: action.bytes_len,
            sha256: action.proposed_sha256.clone(),
            patch_file: name,
        });
    }

    let manifest = BootRepairManifest {
        schema: BOOT_REPAIR_BUNDLE_SCHEMA,
        kind: "relift-boot-repair-bundle".into(),
        tool_version: crate::VERSION.into(),
        created: crate::session::now_iso(),
        source: source_identity,
        plan: plan.clone(),
        patches,
        apply_instructions: "Review manifest.json and every patch file first. Relift never writes proposed bytes to the source. Verify the source identity and SHA-256 values, then copy each patch file's bytes over its target_offset with a validated external tool only to a separate copy, and never in place on original evidence.".into(),
    };
    let mut manifest_file = out.create_new_file(Path::new("manifest.json"))?;
    serde_json::to_writer_pretty(&mut manifest_file.file, &manifest)
        .map_err(|error| Error::Other(format!("serialize boot repair manifest: {error}")))?;
    manifest_file
        .file
        .write_all(b"\n")
        .map_err(|source| Error::Io { offset: 0, source })?;
    manifest_file
        .file
        .sync_all()
        .map_err(|source| Error::Io { offset: 0, source })?;
    let manifest_path = manifest_file.path.clone();
    drop(manifest_file);

    Ok(BootRepairBundle {
        output_directory: out.path().to_path_buf(),
        manifest: manifest_path,
        patch_files,
        bundle: manifest,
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

fn probe_copies(src: &dyn ReadOnlySource, volume: &VolumeRef) -> ProbeResult {
    let mut warnings = Vec::new();

    // ext2/3/4: the primary superblock is at byte 1024. Its documented
    // backups live at the start of sparse-super group numbers (or at the two
    // groups named by the sparse_super2 feature). Validate each copy against
    // the primary so a half-overwritten primary cannot masquerade as healthy.
    if let Some(sb) = read_volume_bytes(src, volume, EXT_SB_OFFSET, EXT_SB_SIZE)
        .ok()
        .filter(|bytes| u16_le(bytes, 56) == Some(EXT_MAGIC))
    {
        if let Ok(layout) = ExtLayout::parse(&sb) {
            let mut probes: Vec<Box<dyn BootCopyProbe>> = vec![Box::new(ExtCopyProbe {
                group: None,
                layout: layout.clone(),
                label: "primary ext superblock".into(),
            })];
            let (groups, warning) = ext_backup_groups(&layout, &sb);
            if let Some(warning) = warning {
                warnings.push(warning);
            }
            for group in groups {
                let relative = layout
                    .backup_offset(group)
                    .filter(|offset| offset.saturating_add(EXT_SB_SIZE) <= volume.length);
                if let Some(relative) = relative {
                    probes.push(Box::new(ExtCopyProbe {
                        group: Some(group),
                        layout: layout.clone(),
                        label: format!("ext backup superblock (group {group})"),
                        // `relative` is recomputed in check(); kept here only
                        // for the probe-construction bounds check above.
                    }));
                    let _ = relative;
                }
            }
            return Ok((probes, warnings));
        }
    }

    // Btrfs: three superblock wells at fixed physical addresses. The primary
    // is at 64 KiB; the documented mirrors are at 64 MiB and 256 GiB.
    if read_volume_bytes(src, volume, BTRFS_SB_OFFSET + BTRFS_MAGIC_OFFSET as u64, 8)
        .ok()
        .is_some_and(|magic| magic == BTRFS_MAGIC)
    {
        let primary = read_volume_bytes(src, volume, BTRFS_SB_OFFSET, BTRFS_SB_SIZE)
            .ok()
            .and_then(|bytes| BtrfsIdentity::parse(&bytes).ok());
        let mut probes: Vec<Box<dyn BootCopyProbe>> = Vec::new();
        for (offset, label) in BTRFS_SUPERBLOCK_OFFSETS {
            if offset != BTRFS_SB_OFFSET && offset.saturating_add(BTRFS_SB_SIZE) > volume.length {
                continue;
            }
            probes.push(Box::new(BtrfsCopyProbe {
                offset,
                label: label.into(),
                primary: primary.clone(),
            }));
        }
        return Ok((probes, warnings));
    }

    // HFS+ has a primary volume header at byte 1024 and an alternate copy in
    // the second-to-last 512-byte sector of the volume.
    if let Some(header) = read_volume_bytes(src, volume, 1024, 512)
        .ok()
        .filter(|bytes| is_hfs_plus_signature(u16_be(bytes, 0)))
    {
        let geometry = HfsGeometry::parse(&header).ok();
        let mut probes: Vec<Box<dyn BootCopyProbe>> = vec![Box::new(PrimaryProbe)];
        if volume.length > 1024 {
            probes.push(Box::new(HfsAlternateProbe {
                relative: volume.length - 1024,
                primary: geometry,
            }));
        }
        return Ok((probes, warnings));
    }

    // XFS keeps a superblock in every allocation group. The primary is at
    // offset 0; each AG copy is at agno * agblocks * blocksize.
    if let Some(sb) = read_volume_bytes(src, volume, 0, 512)
        .ok()
        .filter(|bytes| bytes.get(0..4) == Some(b"XFSB"))
    {
        if let Ok(geometry) = XfsGeometry::parse(&sb) {
            let mut probes: Vec<Box<dyn BootCopyProbe>> = vec![Box::new(PrimaryProbe)];
            if geometry.ag_count > 1 {
                let check_limit = geometry.ag_count.saturating_sub(1).min(XFS_MAX_AG_CHECKS);
                for agno in 1..=check_limit {
                    let Some(relative) = geometry.ag_offset(agno) else {
                        break;
                    };
                    if relative.saturating_add(512) > volume.length {
                        warnings.push(format!(
                            "XFS AG {agno} superblock lies outside the opened volume; the image may be truncated"
                        ));
                        break;
                    }
                    probes.push(Box::new(XfsAgProbe {
                        agno,
                        geometry: geometry.clone(),
                    }));
                }
                if geometry.ag_count.saturating_sub(1) > check_limit {
                    warnings.push(format!(
                        "XFS declares {} allocation groups; only the first {check_limit} AG superblocks were checked",
                        geometry.ag_count - 1
                    ));
                }
            }
            return Ok((probes, warnings));
        }
    }

    // APFS: the container superblock is at block 0. The checkpoint descriptor
    // area can contain later NXSB copies; validate any that are present.
    if let Some(primary) = read_volume_bytes(src, volume, 0, 4096)
        .ok()
        .filter(|bytes| bytes.get(0..4) == Some(b"NXSB"))
        .and_then(|bytes| ApfsContainer::parse(&bytes).ok())
    {
        let mut probes: Vec<Box<dyn BootCopyProbe>> = vec![Box::new(PrimaryProbe)];
        if primary.checkpoint_blocks > 0 && primary.checkpoint_base > 0 {
            let relative = primary.checkpoint_base.checked_mul(primary.block_size);
            if let Some(relative) = relative.filter(|offset| *offset < volume.length) {
                probes.push(Box::new(ApfsCheckpointProbe {
                    relative,
                    blocks: primary.checkpoint_blocks.min(APFS_MAX_CHECKPOINT_BLOCKS),
                    block_size: primary.block_size,
                    uuid: primary.uuid,
                }));
            }
        }
        return Ok((probes, warnings));
    }

    let mut probes: Vec<Box<dyn BootCopyProbe>> = vec![Box::new(PrimaryProbe)];
    let Some(boot) = read_volume_bytes(src, volume, 0, 512)
        .ok()
        .filter(|bytes| bytes.len() == 512)
    else {
        return Ok((probes, warnings));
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
        let (primary, primary_failure) = match parse_ntfs_boot_geometry(&boot) {
            Ok(geometry) => (Some(geometry), None),
            Err(error) => (None, Some(error.to_string())),
        };
        probes.push(Box::new(NtfsBackupBootProbe {
            primary,
            primary_failure,
        }));
        probes.push(Box::new(NtfsMirrorProbe));
    }
    Ok((probes, warnings))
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

struct NtfsBackupBootProbe {
    primary: Option<NtfsBootGeometry>,
    primary_failure: Option<String>,
}

impl BootCopyProbe for NtfsBackupBootProbe {
    fn label(&self) -> &str {
        "NTFS backup boot sector (last sector)"
    }

    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let Some(primary) = self.primary.as_ref() else {
            let reason = self
                .primary_failure
                .clone()
                .unwrap_or_else(|| "primary NTFS boot sector geometry is unavailable".into());
            return BootCopy {
                offset: volume.offset,
                label: self.label().into(),
                intact: false,
                failure: Some(reason.clone()),
                summary: format!("NTFS backup boot sector location unknown: {reason}"),
            };
        };
        let bps = primary.bytes_per_sector;
        // The backup lives in the last sector of the NTFS volume declared by
        // the primary BPB, not necessarily at the end of a larger containing
        // range. If the BPB declares a single sector there is no distinct
        // backup location.
        let relative = primary.volume_bytes.checked_sub(bps);
        let offset = relative
            .map(|value| absolute_offset(volume, value))
            .unwrap_or(u64::MAX);
        let result = (|| -> Result<String> {
            let relative = relative.ok_or_else(|| {
                Error::invalid("NTFS boot sector declares no room for a backup sector")
            })?;
            if primary.volume_bytes < bps.saturating_mul(2) || ranges_overlap(0, bps, relative, bps)
            {
                return Err(Error::invalid(
                    "NTFS volume is too small for a distinct backup boot sector",
                ));
            }
            if primary.volume_bytes > volume.length {
                return Err(Error::invalid(format!(
                    "NTFS boot sector declares {} bytes but the opened volume has only {}; the backup lies outside the volume",
                    primary.volume_bytes, volume.length
                )));
            }
            let backup = read_volume_bytes(src, volume, relative, bps)?;
            let backup_geometry = parse_ntfs_boot_geometry(&backup)?;
            if backup_geometry.bytes_per_sector != bps {
                return Err(Error::invalid(format!(
                    "backup declares {}-byte sectors but was located using {bps}-byte sectors from the primary",
                    backup_geometry.bytes_per_sector
                )));
            }
            if let Some(difference) = describe_ntfs_geometry_difference(primary, &backup_geometry) {
                return Err(Error::invalid(difference));
            }
            Ok(format!(
                "NTFS backup boot sector in the last sector matches primary OEM/0x55AA signature, geometry, and serial {:016X} ({bps}-byte sectors, {} total sectors)",
                backup_geometry.serial, backup_geometry.total_sectors
            ))
        })();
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
                summary: format!("NTFS backup boot sector damaged: {failure}"),
            },
        }
    }
}

fn describe_ntfs_geometry_difference(
    primary: &NtfsBootGeometry,
    backup: &NtfsBootGeometry,
) -> Option<String> {
    if backup.bytes_per_sector != primary.bytes_per_sector {
        return Some(format!(
            "bytes per sector {} differs from primary {}",
            backup.bytes_per_sector, primary.bytes_per_sector
        ));
    }
    if backup.sectors_per_cluster != primary.sectors_per_cluster {
        return Some(format!(
            "sectors per cluster {} differs from primary {}",
            backup.sectors_per_cluster, primary.sectors_per_cluster
        ));
    }
    if backup.total_sectors != primary.total_sectors {
        return Some(format!(
            "total sectors {} differs from primary {} (stale or foreign copy)",
            backup.total_sectors, primary.total_sectors
        ));
    }
    if backup.mft_lcn != primary.mft_lcn {
        return Some(format!(
            "$MFT LCN {} differs from primary {}",
            backup.mft_lcn, primary.mft_lcn
        ));
    }
    if backup.mft_mirror_lcn != primary.mft_mirror_lcn {
        return Some(format!(
            "$MFTMirr LCN {} differs from primary {}",
            backup.mft_mirror_lcn, primary.mft_mirror_lcn
        ));
    }
    if backup.record_size != primary.record_size {
        return Some(format!(
            "MFT record size {} differs from primary {}",
            backup.record_size, primary.record_size
        ));
    }
    if backup.index_record_size != primary.index_record_size {
        return Some(format!(
            "index record size {} differs from primary {}",
            backup.index_record_size, primary.index_record_size
        ));
    }
    if backup.serial != primary.serial {
        return Some(format!(
            "volume serial {:016X} differs from primary {:016X} (stale or foreign copy)",
            backup.serial, primary.serial
        ));
    }
    None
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

// ---------------------------------------------------------------------------
// ext2/3/4 redundancy
// ---------------------------------------------------------------------------

const EXT_SB_OFFSET: u64 = 1024;
const EXT_SB_SIZE: u64 = 1024;
const EXT_MAGIC: u16 = 0xEF53;
const EXT_FEATURE_COMPAT_SPARSE_SUPER: u32 = 0x0001;
const EXT_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
const EXT_FEATURE_INCOMPAT_SPARSE_SUPER2: u32 = 0x0200;
const EXT_FEATURE_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
/// `s_backup_bgs[2]` in the superblock for the sparse_super2 feature.
const EXT_BACKUP_BGS_OFFSET: usize = 0x24C;
const EXT_MAX_BACKUP_GROUPS: usize = 32;

#[derive(Debug, Clone)]
struct ExtLayout {
    block_size: u64,
    blocks_count: u64,
    first_data_block: u64,
    blocks_per_group: u32,
    inode_size: u32,
    uuid: [u8; 16],
    feature_compat: u32,
    feature_incompat: u32,
    feature_ro_compat: u32,
}

impl ExtLayout {
    fn parse(sb: &[u8]) -> Result<Self> {
        if sb.len() < EXT_SB_SIZE as usize {
            return Err(Error::invalid("truncated ext superblock"));
        }
        if u16_le(sb, 56) != Some(EXT_MAGIC) {
            return Err(Error::invalid("missing ext2/3/4 magic"));
        }
        let log_block = u32_le(sb, 24).unwrap_or(0xFF);
        if log_block > 6 {
            return Err(Error::invalid("ext block-size shift is out of range"));
        }
        let block_size = 1024u64 << log_block;
        let blocks_lo = u32_le(sb, 4).unwrap_or(0) as u64;
        let feature_incompat = u32_le(sb, 96).unwrap_or(0);
        let blocks_hi = if feature_incompat & EXT_FEATURE_INCOMPAT_64BIT != 0 {
            u32_le(sb, 336).unwrap_or(0) as u64
        } else {
            0
        };
        let blocks_count = blocks_lo | (blocks_hi << 32);
        let first_data_block = u32_le(sb, 20).unwrap_or(0) as u64;
        let blocks_per_group = u32_le(sb, 32).unwrap_or(0);
        let rev_level = u32_le(sb, 76).unwrap_or(0);
        let inode_size = if rev_level == 0 {
            128
        } else {
            u16_le(sb, 88).unwrap_or(128) as u32
        };
        if blocks_count == 0 || blocks_per_group == 0 || first_data_block >= blocks_count {
            return Err(Error::invalid(
                "ext superblock declares invalid block geometry",
            ));
        }
        if !(128..=block_size as u32).contains(&inode_size) || !inode_size.is_power_of_two() {
            return Err(Error::invalid(
                "ext superblock declares an invalid inode size",
            ));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(
            sb.get(104..120)
                .ok_or_else(|| Error::invalid("truncated ext UUID"))?,
        );
        Ok(Self {
            block_size,
            blocks_count,
            first_data_block,
            blocks_per_group,
            inode_size,
            uuid,
            feature_compat: u32_le(sb, 92).unwrap_or(0),
            feature_incompat,
            feature_ro_compat: u32_le(sb, 100).unwrap_or(0),
        })
    }

    fn group_count(&self) -> u64 {
        (self.blocks_count - self.first_data_block).div_ceil(self.blocks_per_group as u64)
    }

    fn backup_offset(&self, group: u32) -> Option<u64> {
        let group_start = self
            .first_data_block
            .checked_add((group as u64).checked_mul(self.blocks_per_group as u64)?)?;
        group_start.checked_mul(self.block_size)
    }

    fn metadata_csum(&self) -> bool {
        self.feature_ro_compat & EXT_FEATURE_RO_COMPAT_METADATA_CSUM != 0
    }
}

struct ExtCopyProbe {
    group: Option<u32>,
    layout: ExtLayout,
    label: String,
}

impl BootCopyProbe for ExtCopyProbe {
    fn label(&self) -> &str {
        &self.label
    }

    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let relative = match self.group {
            Some(group) => self.layout.backup_offset(group),
            None => Some(EXT_SB_OFFSET),
        };
        let offset = relative
            .map(|value| absolute_offset(volume, value))
            .unwrap_or(u64::MAX);
        let result = relative
            .ok_or_else(|| Error::Corrupt("ext backup-superblock offset overflow".into()))
            .and_then(|relative| {
                let bytes = read_volume_bytes(src, volume, relative, EXT_SB_SIZE)?;
                validate_ext_copy(&bytes, &self.layout)
            });
        match result {
            Ok(summary) => BootCopy {
                offset,
                label: self.label.clone(),
                intact: true,
                failure: None,
                summary,
            },
            Err(failure) => BootCopy {
                offset,
                label: self.label.clone(),
                intact: false,
                failure: Some(failure.to_string()),
                summary: format!("ext superblock invalid: {failure}"),
            },
        }
    }
}

fn validate_ext_copy(bytes: &[u8], primary: &ExtLayout) -> Result<String> {
    let copy = ExtLayout::parse(bytes)?;
    if copy.uuid != primary.uuid {
        return Err(Error::invalid(
            "UUID differs from the primary superblock (stale or foreign copy)",
        ));
    }
    if copy.block_size != primary.block_size {
        return Err(Error::invalid(format!(
            "block size {} differs from primary {}",
            copy.block_size, primary.block_size
        )));
    }
    if copy.blocks_count != primary.blocks_count {
        return Err(Error::invalid(format!(
            "block count {} differs from primary {}",
            copy.blocks_count, primary.blocks_count
        )));
    }
    if copy.inode_size != primary.inode_size {
        return Err(Error::invalid(format!(
            "inode size {} differs from primary {}",
            copy.inode_size, primary.inode_size
        )));
    }
    if copy.first_data_block != primary.first_data_block
        || copy.blocks_per_group != primary.blocks_per_group
    {
        return Err(Error::invalid(
            "group geometry differs from the primary superblock",
        ));
    }
    let checksum = if primary.metadata_csum() {
        let stored = u32_le(bytes, 1020)
            .ok_or_else(|| Error::Corrupt("missing ext superblock checksum".into()))?;
        let actual = crc32c_raw(!0, &bytes[..1020]);
        if stored != actual {
            return Err(Error::invalid(format!(
                "metadata_csum mismatch: stored {stored:#010x}, computed {actual:#010x}"
            )));
        }
        format!("; metadata_csum {stored:#010x} valid")
    } else {
        String::new()
    };
    Ok(format!(
        "UUID and geometry match primary ({} bytes/block, {} blocks, {} groups){checksum}",
        copy.block_size,
        copy.blocks_count,
        copy.group_count()
    ))
}

/// Sparse-super backup block groups, in ascending order.
///
/// ext2/3/4 without `sparse_super` has a backup in every group. With
/// `sparse_super` it has backups only in groups that are powers of 3, 5, or 7.
/// With `sparse_super2` it has exactly the two groups stored in the
/// superblock. The group numbers are bounded by the declared group count.
fn ext_backup_groups(layout: &ExtLayout, sb: &[u8]) -> (Vec<u32>, Option<String>) {
    let group_count = layout.group_count();
    if group_count <= 1 {
        return (Vec::new(), None);
    }
    let max_group = (group_count - 1).min(u32::MAX as u64) as u32;

    if layout.feature_incompat & EXT_FEATURE_INCOMPAT_SPARSE_SUPER2 != 0 {
        let mut groups = Vec::new();
        for slot in 0..2 {
            let at = EXT_BACKUP_BGS_OFFSET + slot * 4;
            if let Some(group) = u32_le(sb, at) {
                if group > 0 && group <= max_group && !groups.contains(&group) {
                    groups.push(group);
                }
            }
        }
        groups.sort_unstable();
        if groups.is_empty() {
            return (
                Vec::new(),
                Some(
                    "ext sparse_super2 is set but s_backup_bgs names no usable backup group".into(),
                ),
            );
        }
        return (groups, None);
    }

    if layout.feature_compat & EXT_FEATURE_COMPAT_SPARSE_SUPER == 0 {
        let total = group_count - 1;
        let checked = total.min(EXT_MAX_BACKUP_GROUPS as u64) as u32;
        let warning = (total > checked as u64).then(|| {
            format!(
                "ext declares {total} backup groups (sparse_super is off); only the first {checked} were checked"
            )
        });
        return ((1..=checked).collect(), warning);
    }

    let mut groups = Vec::new();
    for base in [3u64, 5, 7] {
        let mut group = 1u32;
        while group <= max_group {
            if !groups.contains(&group) {
                groups.push(group);
            }
            match group.checked_mul(base as u32) {
                Some(next) => group = next,
                None => break,
            }
        }
    }
    groups.sort_unstable();
    (groups, None)
}

/// Verify the CRC32C used by ext4 `metadata_csum` and Btrfs, without the final
/// xor. The standard CRC32C of "123456789" is `0xE306_9283`.
fn crc32c_raw(seed: u32, data: &[u8]) -> u32 {
    let mut crc = seed;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    crc
}

fn crc32c(data: &[u8]) -> u32 {
    !crc32c_raw(!0, data)
}

// ---------------------------------------------------------------------------
// Btrfs redundancy
// ---------------------------------------------------------------------------

const BTRFS_MAGIC: &[u8] = b"_BHRfS_M";
const BTRFS_MAGIC_OFFSET: usize = 0x40;
const BTRFS_SB_OFFSET: u64 = 0x1_0000;
const BTRFS_SB_SIZE: u64 = 4096;
const BTRFS_SUPERBLOCK_OFFSETS: [(u64, &str); 3] = [
    (0x1_0000, "primary Btrfs superblock (64 KiB)"),
    (0x400_0000, "Btrfs superblock mirror (64 MiB)"),
    (0x40_0000_0000, "Btrfs superblock mirror (256 GiB)"),
];

#[derive(Debug, Clone)]
struct BtrfsIdentity {
    fsid: [u8; 16],
    total_bytes: u64,
}

impl BtrfsIdentity {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < BTRFS_SB_SIZE as usize {
            return Err(Error::invalid("truncated Btrfs superblock"));
        }
        if bytes.get(BTRFS_MAGIC_OFFSET..BTRFS_MAGIC_OFFSET + BTRFS_MAGIC.len())
            != Some(BTRFS_MAGIC)
        {
            return Err(Error::invalid("missing Btrfs magic"));
        }
        let mut fsid = [0u8; 16];
        fsid.copy_from_slice(
            bytes
                .get(32..48)
                .ok_or_else(|| Error::invalid("truncated Btrfs fsid"))?,
        );
        Ok(Self {
            fsid,
            total_bytes: u64_le(bytes, 0x70).unwrap_or(0),
        })
    }
}

struct BtrfsCopyProbe {
    offset: u64,
    label: String,
    primary: Option<BtrfsIdentity>,
}

impl BootCopyProbe for BtrfsCopyProbe {
    fn label(&self) -> &str {
        &self.label
    }

    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let offset = absolute_offset(volume, self.offset);
        let result = read_volume_bytes(src, volume, self.offset, BTRFS_SB_SIZE)
            .and_then(|bytes| validate_btrfs_copy(&bytes, self.offset, self.primary.as_ref()));
        match result {
            Ok(summary) => BootCopy {
                offset,
                label: self.label.clone(),
                intact: true,
                failure: None,
                summary,
            },
            Err(failure) => BootCopy {
                offset,
                label: self.label.clone(),
                intact: false,
                failure: Some(failure.to_string()),
                summary: format!("Btrfs superblock invalid: {failure}"),
            },
        }
    }
}

fn validate_btrfs_copy(
    bytes: &[u8],
    expected_bytenr: u64,
    primary: Option<&BtrfsIdentity>,
) -> Result<String> {
    let identity = BtrfsIdentity::parse(bytes)?;
    let bytenr = u64_le(bytes, 0x30).unwrap_or(0);
    if bytenr != expected_bytenr {
        return Err(Error::invalid(format!(
            "bytenr {bytenr:#x} does not match the documented location {expected_bytenr:#x}"
        )));
    }
    if let Some(primary) = primary {
        if identity.fsid != primary.fsid {
            return Err(Error::invalid(
                "fsid differs from the primary superblock (foreign or stale copy)",
            ));
        }
        if identity.total_bytes != primary.total_bytes {
            return Err(Error::invalid(format!(
                "total_bytes {} differs from primary {} (stale copy)",
                identity.total_bytes, primary.total_bytes
            )));
        }
    }
    let csum_type = u16_le(bytes, 0xC4).unwrap_or(0);
    if csum_type == 0 {
        let stored =
            u32_le(bytes, 0).ok_or_else(|| Error::Corrupt("missing Btrfs checksum".into()))?;
        let actual = crc32c(&bytes[32..]);
        if stored != actual {
            return Err(Error::invalid(format!(
                "Btrfs CRC32C mismatch: stored {stored:#010x}, computed {actual:#010x}"
            )));
        }
    }
    let generation = u64_le(bytes, 0x48).unwrap_or(0);
    Ok(format!(
        "Btrfs superblock at {bytenr:#x}, generation {generation}, fsid matches; {}",
        if csum_type == 0 {
            "CRC32C valid".to_string()
        } else {
            format!("checksum type {csum_type} is not CRC32C and was not verified")
        }
    ))
}

// ---------------------------------------------------------------------------
// HFS+ alternate volume header
// ---------------------------------------------------------------------------

const HFS_PLUS_SIGNATURES: [u16; 2] = [0x482B, 0x4858];

#[derive(Debug, Clone)]
struct HfsGeometry {
    block_size: u32,
    total_blocks: u32,
}

impl HfsGeometry {
    fn parse(header: &[u8]) -> Result<Self> {
        if header.len() < 512 {
            return Err(Error::invalid("truncated HFS+ volume header"));
        }
        if !is_hfs_plus_signature(u16_be(header, 0)) {
            return Err(Error::invalid("missing HFS+ volume-header signature"));
        }
        let block_size = u32_be(header, 40).unwrap_or(0);
        let total_blocks = u32_be(header, 44).unwrap_or(0);
        if block_size < 512 || !block_size.is_power_of_two() || total_blocks == 0 {
            return Err(Error::invalid(
                "HFS+ volume header declares invalid block geometry",
            ));
        }
        Ok(Self {
            block_size,
            total_blocks,
        })
    }
}

struct HfsAlternateProbe {
    relative: u64,
    primary: Option<HfsGeometry>,
}

impl BootCopyProbe for HfsAlternateProbe {
    fn label(&self) -> &str {
        "HFS+ alternate volume header (second-to-last 512-byte sector)"
    }

    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let offset = absolute_offset(volume, self.relative);
        let result = read_volume_bytes(src, volume, self.relative, 512)
            .and_then(|bytes| validate_hfs_alternate(&bytes, self.primary.as_ref()));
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
                summary: format!("HFS+ alternate header damaged: {failure}"),
            },
        }
    }
}

fn validate_hfs_alternate(bytes: &[u8], primary: Option<&HfsGeometry>) -> Result<String> {
    let alternate = HfsGeometry::parse(bytes)?;
    if let Some(primary) = primary {
        if alternate.block_size != primary.block_size {
            return Err(Error::invalid(format!(
                "block size {} differs from primary {}",
                alternate.block_size, primary.block_size
            )));
        }
        if alternate.total_blocks != primary.total_blocks {
            return Err(Error::invalid(format!(
                "total blocks {} differs from primary {}",
                alternate.total_blocks, primary.total_blocks
            )));
        }
    }
    Ok(format!(
        "HFS+ alternate signature and geometry match primary ({} bytes/block, {} blocks)",
        alternate.block_size, alternate.total_blocks
    ))
}

fn is_hfs_plus_signature(signature: Option<u16>) -> bool {
    signature.is_some_and(|value| HFS_PLUS_SIGNATURES.contains(&value))
}

// ---------------------------------------------------------------------------
// XFS allocation-group superblocks
// ---------------------------------------------------------------------------

const XFS_MAX_AG_CHECKS: u32 = 16;

#[derive(Debug, Clone)]
struct XfsGeometry {
    block_size: u64,
    ag_blocks: u64,
    ag_count: u32,
    uuid: [u8; 16],
}

impl XfsGeometry {
    fn parse(sb: &[u8]) -> Result<Self> {
        if sb.len() < 512 || sb.get(0..4) != Some(b"XFSB") {
            return Err(Error::invalid("missing XFS superblock"));
        }
        let block_size = u32_be(sb, 4).unwrap_or(0) as u64;
        let ag_blocks = u32_be(sb, 84).unwrap_or(0) as u64;
        let ag_count = u32_be(sb, 88).unwrap_or(0);
        if !(512..=65536).contains(&block_size)
            || !block_size.is_power_of_two()
            || ag_blocks == 0
            || ag_count == 0
        {
            return Err(Error::invalid("XFS superblock declares invalid geometry"));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(
            sb.get(32..48)
                .ok_or_else(|| Error::invalid("truncated XFS UUID"))?,
        );
        Ok(Self {
            block_size,
            ag_blocks,
            ag_count,
            uuid,
        })
    }

    fn ag_offset(&self, agno: u32) -> Option<u64> {
        (agno as u64)
            .checked_mul(self.ag_blocks)?
            .checked_mul(self.block_size)
    }
}

struct XfsAgProbe {
    agno: u32,
    geometry: XfsGeometry,
}

impl BootCopyProbe for XfsAgProbe {
    fn label(&self) -> &str {
        // The label is formatted lazily so the struct stays small.
        "XFS allocation-group superblock"
    }

    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let relative = self.geometry.ag_offset(self.agno);
        let offset = relative
            .map(|value| absolute_offset(volume, value))
            .unwrap_or(u64::MAX);
        let label = format!("XFS allocation-group {} superblock", self.agno);
        let result = relative
            .ok_or_else(|| Error::Corrupt("XFS AG offset overflow".into()))
            .and_then(|relative| {
                let bytes = read_volume_bytes(src, volume, relative, 512)?;
                validate_xfs_ag(&bytes, &self.geometry)
            });
        match result {
            Ok(summary) => BootCopy {
                offset,
                label,
                intact: true,
                failure: None,
                summary,
            },
            Err(failure) => BootCopy {
                offset,
                label,
                intact: false,
                failure: Some(failure.to_string()),
                summary: format!("XFS AG superblock invalid: {failure}"),
            },
        }
    }
}

fn validate_xfs_ag(bytes: &[u8], primary: &XfsGeometry) -> Result<String> {
    let ag = XfsGeometry::parse(bytes)?;
    if ag.uuid != primary.uuid {
        return Err(Error::invalid(
            "UUID differs from the primary superblock (stale or foreign copy)",
        ));
    }
    if ag.block_size != primary.block_size {
        return Err(Error::invalid(format!(
            "block size {} differs from primary {}",
            ag.block_size, primary.block_size
        )));
    }
    if ag.ag_blocks != primary.ag_blocks {
        return Err(Error::invalid(format!(
            "AG size {} differs from primary {}",
            ag.ag_blocks, primary.ag_blocks
        )));
    }
    Ok(format!(
        "XFS AG superblock UUID and geometry match primary ({} bytes/block, {} blocks/AG)",
        ag.block_size, ag.ag_blocks
    ))
}

// ---------------------------------------------------------------------------
// APFS checkpoint descriptor copies
// ---------------------------------------------------------------------------

const APFS_MAX_CHECKPOINT_BLOCKS: u32 = 16;

#[derive(Debug, Clone)]
struct ApfsContainer {
    block_size: u64,
    uuid: [u8; 16],
    checkpoint_blocks: u32,
    checkpoint_base: u64,
}

impl ApfsContainer {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 120 || bytes.get(0..4) != Some(b"NXSB") {
            return Err(Error::invalid("missing APFS container superblock"));
        }
        let block_size = u32_le(bytes, 36).unwrap_or(0) as u64;
        if !(4096..=65536).contains(&block_size) || !block_size.is_power_of_two() {
            return Err(Error::invalid(
                "APFS container declares an invalid block size",
            ));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(
            bytes
                .get(72..88)
                .ok_or_else(|| Error::invalid("truncated APFS UUID"))?,
        );
        Ok(Self {
            block_size,
            uuid,
            checkpoint_blocks: u32_le(bytes, 104).unwrap_or(0),
            checkpoint_base: u64_le(bytes, 112).unwrap_or(0),
        })
    }
}

struct ApfsCheckpointProbe {
    relative: u64,
    blocks: u32,
    block_size: u64,
    uuid: [u8; 16],
}

impl BootCopyProbe for ApfsCheckpointProbe {
    fn label(&self) -> &str {
        "APFS checkpoint descriptor area (NXSB copies)"
    }

    fn check(&self, src: &dyn ReadOnlySource, volume: &VolumeRef) -> BootCopy {
        let offset = absolute_offset(volume, self.relative);
        let length = self.block_size.saturating_mul(self.blocks as u64);
        let result = read_volume_bytes(src, volume, self.relative, length)
            .and_then(|bytes| validate_apfs_checkpoints(&bytes, self.block_size, &self.uuid));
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
                summary: format!("APFS checkpoint copies invalid: {failure}"),
            },
        }
    }
}

fn validate_apfs_checkpoints(bytes: &[u8], block_size: u64, uuid: &[u8; 16]) -> Result<String> {
    let block_size = block_size as usize;
    if block_size == 0 || !bytes.len().is_multiple_of(block_size) {
        return Err(Error::invalid("truncated APFS checkpoint descriptor area"));
    }
    let mut valid = 0usize;
    let mut examined = 0usize;
    for block in bytes.chunks_exact(block_size) {
        examined += 1;
        if block.get(0..4) != Some(b"NXSB") {
            continue;
        }
        if block.len() < 88 || block[72..88] != *uuid {
            continue;
        }
        valid += 1;
    }
    if valid == 0 {
        return Err(Error::invalid(format!(
            "no NXSB copy for this container was found in {examined} checkpoint block(s)"
        )));
    }
    Ok(format!(
        "{valid} of {examined} checkpoint descriptor block(s) contain an NXSB copy for the primary container"
    ))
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

/// Strict NTFS boot-sector geometry used to compare backup copies and to
/// validate a trial-recovered repair candidate. It mirrors the structural
/// rules of `fs::ntfs::NtfsBoot::parse` while also requiring the 0x55AA boot
/// signature and in-bounds, nonzero `$MFT`/`$MFTMirr` locations.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NtfsBootGeometry {
    bytes_per_sector: u64,
    sectors_per_cluster: u64,
    cluster_size: u64,
    total_sectors: u64,
    volume_bytes: u64,
    mft_lcn: u64,
    mft_mirror_lcn: u64,
    record_size: u64,
    index_record_size: u64,
    serial: u64,
}

fn parse_ntfs_boot_geometry(boot: &[u8]) -> Result<NtfsBootGeometry> {
    if boot.len() < 512 {
        return Err(Error::invalid("truncated NTFS boot sector"));
    }
    if boot.get(3..11) != Some(b"NTFS    ") {
        return Err(Error::invalid("missing NTFS OEM signature"));
    }
    if boot.get(510..512) != Some(&[0x55, 0xAA]) {
        return Err(Error::invalid("NTFS boot signature 0x55AA missing"));
    }
    let bytes_per_sector = u16_le(boot, 11).unwrap_or(0) as u64;
    let sectors_per_cluster = boot[13] as u64;
    if !(512..=4096).contains(&bytes_per_sector)
        || !bytes_per_sector.is_power_of_two()
        || sectors_per_cluster == 0
        || sectors_per_cluster > 128
        || !sectors_per_cluster.is_power_of_two()
    {
        return Err(Error::invalid(
            "NTFS BPB has invalid sector or cluster geometry",
        ));
    }
    let cluster_size = bytes_per_sector
        .checked_mul(sectors_per_cluster)
        .ok_or_else(|| Error::Corrupt("NTFS cluster size overflow".into()))?;
    if cluster_size > 2 * 1024 * 1024 {
        return Err(Error::invalid("NTFS cluster size is unreasonably large"));
    }
    let total_sectors = u64_le(boot, 40).unwrap_or(0);
    if total_sectors == 0 {
        return Err(Error::invalid("NTFS BPB declares zero sectors"));
    }
    let volume_bytes = total_sectors
        .checked_mul(bytes_per_sector)
        .ok_or_else(|| Error::Corrupt("NTFS volume size overflow".into()))?;
    let cluster_count = volume_bytes / cluster_size;
    let mft_lcn = u64_le(boot, 48).unwrap_or(0);
    let mft_mirror_lcn = u64_le(boot, 56).unwrap_or(0);
    if mft_lcn == 0 {
        return Err(Error::invalid("NTFS boot sector declares zero $MFT LCN"));
    }
    if mft_mirror_lcn == 0 {
        return Err(Error::invalid(
            "NTFS boot sector declares zero $MFTMirr LCN",
        ));
    }
    if mft_lcn >= cluster_count {
        return Err(Error::invalid("NTFS $MFT LCN is outside the volume"));
    }
    if mft_mirror_lcn >= cluster_count {
        return Err(Error::invalid("NTFS $MFTMirr LCN is outside the volume"));
    }
    let record_size = ntfs_record_size(boot, cluster_size)?;
    let index_record_size = ntfs_index_record_size(boot, cluster_size)?;
    let serial = u64_le(boot, 72).unwrap_or(0);
    Ok(NtfsBootGeometry {
        bytes_per_sector,
        sectors_per_cluster,
        cluster_size,
        total_sectors,
        volume_bytes,
        mft_lcn,
        mft_mirror_lcn,
        record_size,
        index_record_size,
        serial,
    })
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

fn ntfs_index_record_size(boot: &[u8], cluster_size: u64) -> Result<u64> {
    let encoded = boot[68] as i8;
    let size = if encoded < 0 {
        let shift = (-(encoded as i32)) as u32;
        if shift == 0 || shift > 24 {
            return Err(Error::invalid("NTFS index record-size shift is invalid"));
        }
        1u64 << shift
    } else if encoded > 0 {
        (encoded as u64)
            .checked_mul(cluster_size)
            .ok_or_else(|| Error::Corrupt("NTFS index record size overflow".into()))?
    } else {
        return Err(Error::invalid("NTFS index record-size field is zero"));
    };
    if !(512..=64 * 1024).contains(&size) || !size.is_power_of_two() {
        return Err(Error::invalid("NTFS index record size is out of range"));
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

    fn plan(bytes: &[u8]) -> BootRepairPlan {
        let (_dir, path) = temp_image(bytes);
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        plan_boot_repair(&src, &volume).unwrap()
    }

    #[test]
    fn fat32_damaged_primary_proposes_backup_restore() {
        let original = fat32_image();
        let mut bytes = original.image().to_vec();
        // Destroy the primary boot sector (sector 0) so the volume is no
        // longer recognizable; the sector 6 backup stays intact.
        for b in bytes.iter_mut().take(512) {
            *b = 0;
        }
        let plan = plan(&bytes);
        assert_eq!(plan.kind, "fat32");
        assert!(plan.read_only);
        assert_eq!(plan.actions.len(), 1);
        let action = &plan.actions[0];
        assert_eq!(action.target_offset, 0);
        assert_eq!(action.source_offset, 6 * 512);
        assert_eq!(action.bytes_len, 512);
        // The proposed hash must match the intact backup boot sector bytes.
        let expected_backup = &original.image()[6 * 512..7 * 512];
        assert_eq!(action.proposed_sha256, boot_repair_sha256(expected_backup));
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("geometry recovered by trial")));
    }

    #[test]
    fn fat32_damaged_primary_and_fsinfo_propose_boot_then_fsinfo_restore() {
        let original = fat32_image();
        let mut bytes = original.image().to_vec();
        // Destroy both the primary boot sector and primary FSInfo sector; the
        // sector 6 backup boot and sector 7 backup FSInfo stay intact.
        for b in bytes.iter_mut().take(1024) {
            *b = 0;
        }
        let plan = plan(&bytes);
        assert_eq!(plan.kind, "fat32");
        assert!(plan.read_only);
        assert_eq!(plan.actions.len(), 2);
        assert_eq!(plan.actions[0].target_offset, 0);
        assert_eq!(plan.actions[0].source_offset, 6 * 512);
        assert_eq!(plan.actions[1].target_offset, 512);
        assert_eq!(plan.actions[1].source_offset, 7 * 512);
        assert_eq!(plan.actions[1].bytes_len, 512);
        assert!(plan.actions[1].description.contains("FSInfo"));
        let expected_fsinfo = &original.image()[7 * 512..8 * 512];
        assert_eq!(
            plan.actions[1].proposed_sha256,
            boot_repair_sha256(expected_fsinfo)
        );
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("primary FAT32 FSInfo sector (sector 1) is damaged")));
    }

    #[test]
    fn fat32_intact_boot_with_damaged_fsinfo_proposes_fsinfo_only() {
        let original = fat32_image();
        let mut bytes = original.image().to_vec();
        // Destroy only the primary FSInfo signatures; the boot sector stays
        // intact, so the volume is still recognized as FAT32.
        for b in bytes.iter_mut().skip(512).take(512) {
            *b = 0;
        }
        let plan = plan(&bytes);
        assert_eq!(plan.kind, "fat32");
        assert_eq!(plan.actions.len(), 1);
        let action = &plan.actions[0];
        assert_eq!(action.target_offset, 512);
        assert_eq!(action.source_offset, 7 * 512);
        assert_eq!(action.bytes_len, 512);
        assert!(action
            .description
            .contains("Restore the FAT32 FSInfo sector"));
        let expected_fsinfo = &original.image()[7 * 512..8 * 512];
        assert_eq!(action.proposed_sha256, boot_repair_sha256(expected_fsinfo));
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("primary boot sector is intact") && w.contains("only the FSInfo")));
    }

    #[test]
    fn fat32_damaged_fsinfo_without_valid_backup_keeps_boot_restore_and_warns() {
        let mut bytes = fat32_image().image().to_vec();
        for b in bytes.iter_mut().take(1024) {
            *b = 0;
        }
        // Also destroy the backup FSInfo at sector 7.
        for b in bytes.iter_mut().skip(7 * 512).take(512) {
            *b = 0;
        }
        let plan = plan(&bytes);
        assert_eq!(plan.kind, "fat32");
        assert_eq!(plan.actions.len(), 1);
        assert_eq!(plan.actions[0].target_offset, 0);
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("backup FSInfo") && w.contains("not valid")));
    }

    #[test]
    fn fat32_fsinfo_target_overlapping_backup_region_is_refused() {
        let mut bytes = fat32_image().image().to_vec();
        for b in bytes.iter_mut().take(1024) {
            *b = 0;
        }
        // Tamper the backup boot sector's BPB_FSInfo so it points at the
        // backup boot sector itself. The planner must refuse to overwrite it.
        bytes[6 * 512 + 48..6 * 512 + 50].copy_from_slice(&6u16.to_le_bytes());
        let plan = plan(&bytes);
        assert_eq!(plan.kind, "fat32");
        assert_eq!(plan.actions.len(), 1);
        assert_eq!(plan.actions[0].target_offset, 0);
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("overlaps a boot or backup location")));
    }

    #[test]
    fn boot_repair_bundle_export_includes_fsinfo_patch() {
        let original = fat32_image();
        let mut bytes = original.image().to_vec();
        for b in bytes.iter_mut().take(1024) {
            *b = 0;
        }
        let (_dir, path) = temp_image(&bytes);
        let src = crate::source::SyntheticVolumeSource::new(FileSource::open(&path).unwrap());
        let plan = plan_boot_repair(&src, &VolumeRef::new(0, src.len())).unwrap();
        assert_eq!(plan.actions.len(), 2);
        let out = tempfile::tempdir().unwrap();
        let bundle = export_boot_repair_bundle(&src, &plan, out.path()).unwrap();
        assert_eq!(bundle.bundle.patches.len(), 2);
        assert_eq!(bundle.bundle.patches[0].patch_file, "patch-01-fat32.bin");
        assert_eq!(bundle.bundle.patches[1].patch_file, "patch-02-fat32.bin");
        assert_eq!(
            std::fs::read(out.path().join("patch-01-fat32.bin")).unwrap(),
            &original.image()[6 * 512..7 * 512]
        );
        assert_eq!(
            std::fs::read(out.path().join("patch-02-fat32.bin")).unwrap(),
            &original.image()[7 * 512..8 * 512]
        );
        let manifest: BootRepairManifest =
            serde_json::from_slice(&std::fs::read(&bundle.manifest).unwrap()).unwrap();
        assert_eq!(manifest.plan.actions.len(), 2);
        assert_eq!(manifest.patches[1].target_offset, 512);
        assert_eq!(manifest.patches[1].source_offset, 7 * 512);
    }

    #[test]
    fn exfat_damaged_primary_proposes_backup_restore() {
        let original = exfat_image();
        let mut bytes = original.image().to_vec();
        // Destroy the primary exFAT boot sector (sector 0, EXFAT signature);
        // the sector 12 backup region stays intact and checksum-valid.
        for b in bytes.iter_mut().take(512) {
            *b = 0;
        }
        let plan = plan(&bytes);
        assert_eq!(plan.kind, "exfat");
        assert!(plan.read_only);
        assert_eq!(plan.actions.len(), 1);
        let action = &plan.actions[0];
        assert_eq!(action.target_offset, 0);
        assert_eq!(action.source_offset, 12 * 512);
        assert_eq!(action.bytes_len, 12 * 512);
        let expected_backup = &original.image()[12 * 512..24 * 512];
        assert_eq!(action.proposed_sha256, boot_repair_sha256(expected_backup));
    }

    #[test]
    fn intact_fat32_primary_proposes_no_repair() {
        let plan = plan(fat32_image().image());
        assert_eq!(plan.kind, "none");
        assert!(plan.actions.is_empty());
        assert!(plan.read_only);
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("primary boot sector is intact")));
    }

    #[test]
    fn damaged_fat32_primary_without_backup_proposes_no_repair() {
        let mut bytes = fat32_image().image().to_vec();
        // Destroy both the primary (sector 0) and the backup (sector 6).
        for b in bytes.iter_mut().take(512) {
            *b = 0;
        }
        for b in bytes.iter_mut().skip(6 * 512).take(512) {
            *b = 0;
        }
        let plan = plan(&bytes);
        assert_eq!(plan.kind, "none");
        assert!(plan.actions.is_empty());
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("no validated FAT32/exFAT backup")));
    }

    #[test]
    fn ntfs_intact_primary_proposes_no_repair() {
        let plan = plan(ntfs_image().image());
        assert_eq!(plan.kind, "none");
        assert!(plan.actions.is_empty());
        assert!(plan.read_only);
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("primary NTFS boot sector is intact")));
    }

    #[test]
    fn ntfs_primary_backup_and_mirror_are_intact() {
        let report = check(&ntfs_with_mirror());
        assert_eq!(report.kind, "ntfs");
        let primary = &report.copies[0];
        assert_eq!(primary.label, "primary");
        assert!(primary.intact, "{:?}", primary.failure);

        let backup = report
            .copies
            .iter()
            .find(|copy| copy.label.starts_with("NTFS backup boot sector"))
            .expect("the last-sector backup boot copy must be enumerated");
        assert!(backup.intact, "{:?}", backup.failure);
        let last_sector = ntfs_image().image().len() as u64 - 512;
        assert_eq!(backup.offset, last_sector);
        assert!(backup.summary.contains("matches primary"));

        let mirror = report
            .copies
            .iter()
            .find(|copy| copy.label.starts_with("NTFS $MFTMirr"))
            .expect("the declared $MFTMirr copy must be enumerated");
        assert!(mirror.intact, "{:?}", mirror.failure);
        assert!(report.copies.iter().all(|copy| copy.intact));
    }

    #[test]
    fn ntfs_damaged_backup_boot_sector_is_flagged() {
        let mut bytes = ntfs_with_mirror();
        // The backup is the primary's last sector; clear its boot signature.
        let last_sector = bytes.len() - 512;
        bytes[last_sector + 510] = 0;
        bytes[last_sector + 511] = 0;
        let report = check(&bytes);
        let backup = report
            .copies
            .iter()
            .find(|copy| copy.label.starts_with("NTFS backup boot sector"))
            .unwrap();
        assert!(!backup.intact);
        assert!(backup.failure.as_deref().unwrap().contains("0x55AA"));
        assert!(report.copies[0].intact);
    }

    #[test]
    fn ntfs_backup_boot_sector_with_stale_serial_is_flagged() {
        let mut bytes = ntfs_with_mirror();
        let last_sector = bytes.len() - 512;
        bytes[last_sector + 72] ^= 0xFF;
        let report = check(&bytes);
        let backup = report
            .copies
            .iter()
            .find(|copy| copy.label.starts_with("NTFS backup boot sector"))
            .unwrap();
        assert!(!backup.intact);
        assert!(backup.failure.as_deref().unwrap().contains("volume serial"));
        assert!(report.copies[0].intact);
    }

    #[test]
    fn ntfs_damaged_primary_proposes_last_sector_backup_restore() {
        let original = ntfs_image();
        let mut bytes = original.image().to_vec();
        for b in bytes.iter_mut().take(512) {
            *b = 0;
        }
        let plan = plan(&bytes);
        assert_eq!(plan.kind, "ntfs");
        assert!(plan.read_only);
        assert_eq!(plan.actions.len(), 1);
        let action = &plan.actions[0];
        let last_sector = original.image().len() as u64 - 512;
        assert_eq!(action.target_offset, 0);
        assert_eq!(action.source_offset, last_sector);
        assert_eq!(action.bytes_len, 512);
        assert_eq!(
            action.proposed_sha256,
            boot_repair_sha256(&original.image()[last_sector as usize..])
        );
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("geometry recovered by trial")
                && w.contains("NTFS backup boot sector")));
    }

    #[test]
    fn ntfs_damaged_primary_without_valid_backup_proposes_no_repair() {
        let mut bytes = ntfs_image().image().to_vec();
        let last_sector = bytes.len() - 512;
        for b in bytes.iter_mut().take(512) {
            *b = 0;
        }
        for b in bytes.iter_mut().skip(last_sector).take(512) {
            *b = 0;
        }
        let plan = plan(&bytes);
        assert_eq!(plan.kind, "none");
        assert!(plan.actions.is_empty());
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("no validated FAT32/exFAT backup")
                && w.contains("NTFS backup in the volume's last sector")));
    }

    #[test]
    fn ntfs_repair_trial_rejects_geometry_that_describes_another_size() {
        let mut bytes = ntfs_image().image().to_vec();
        let last_sector = bytes.len() - 512;
        for b in bytes.iter_mut().take(512) {
            *b = 0;
        }
        // The backup remains structurally valid NTFS, but now declares one
        // fewer sector than the opened volume. Restoring it would be wrong,
        // so the trial must reject it and propose nothing.
        let sector_count = bytes.len() / 512 - 1;
        bytes[last_sector + 40..last_sector + 48]
            .copy_from_slice(&(sector_count as u64).to_le_bytes());
        let rejected = plan(&bytes);
        assert_eq!(rejected.kind, "none");
        assert!(rejected.actions.is_empty());
        assert!(rejected
            .warnings
            .iter()
            .any(|w| w.contains("NTFS backup in the volume's last sector")));
    }

    #[test]
    fn ntfs_repair_trial_rejects_out_of_bounds_and_wrong_sector_size() {
        let base = ntfs_image().image().to_vec();
        let last_sector = base.len() - 512;

        // An out-of-bounds $MFT LCN is not a safely restorable geometry.
        let mut out_of_bounds = base.clone();
        for b in out_of_bounds.iter_mut().take(512) {
            *b = 0;
        }
        out_of_bounds[last_sector + 48..last_sector + 56]
            .copy_from_slice(&(u64::MAX - 1).to_le_bytes());
        let rejected = plan(&out_of_bounds);
        assert_eq!(rejected.kind, "none");
        assert!(rejected.actions.is_empty());

        // A backup whose BPB declares 1024-byte sectors cannot describe the
        // 512-byte sector that located it.
        let mut wrong_sector_size = base;
        for b in wrong_sector_size.iter_mut().take(512) {
            *b = 0;
        }
        wrong_sector_size[last_sector + 11..last_sector + 13]
            .copy_from_slice(&1024u16.to_le_bytes());
        let rejected = plan(&wrong_sector_size);
        assert_eq!(rejected.kind, "none");
        assert!(rejected.actions.is_empty());
    }

    #[test]
    fn ntfs_repair_trial_refuses_a_tiny_volume_without_distinct_backup_sector() {
        // One 512-byte sector cannot hold both a primary and a last-sector
        // backup. The trial helper must refuse the overlapping candidate even
        // though its bytes are a structurally valid NTFS boot sector.
        let bytes = ntfs_image().image()[..512].to_vec();
        let source = crate::source::BufferSource::new(bytes.clone());
        let volume = VolumeRef::new(0, 512);
        let found = try_ntfs_backup_repair(&source, &volume).unwrap();
        assert!(found.is_none());

        // At full size the same bytes are an intact primary, so the repair
        // planner still proposes no action.
        let plan = plan(&bytes);
        assert_eq!(plan.kind, "none");
        assert!(plan.actions.is_empty());
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("primary NTFS boot sector is intact")));
    }

    #[test]
    fn ntfs_boot_repair_bundle_export_writes_verified_patch() {
        let original = ntfs_image();
        let mut bytes = original.image().to_vec();
        for b in bytes.iter_mut().take(512) {
            *b = 0;
        }
        let original = bytes.clone();
        let (_dir, path) = temp_image(&bytes);
        let src = crate::source::SyntheticVolumeSource::new(FileSource::open(&path).unwrap());
        let plan = plan_boot_repair(&src, &VolumeRef::new(0, src.len())).unwrap();
        assert_eq!(plan.kind, "ntfs");
        assert_eq!(plan.actions.len(), 1);

        let out = tempfile::tempdir().unwrap();
        let bundle = export_boot_repair_bundle(&src, &plan, out.path()).unwrap();
        assert_eq!(bundle.bundle.schema, BOOT_REPAIR_BUNDLE_SCHEMA);
        assert_eq!(bundle.bundle.patches.len(), 1);
        assert_eq!(bundle.bundle.patches[0].patch_file, "patch-01-ntfs.bin");

        let patch = &bundle.bundle.patches[0];
        let patch_bytes = std::fs::read(out.path().join(&patch.patch_file)).unwrap();
        assert_eq!(patch_bytes.len() as u64, patch.bytes_len);
        let actual = crate::hash::hash_bytes_with(crate::hash::HashAlgorithm::Sha256, &patch_bytes);
        assert_eq!(actual, patch.sha256);
        assert_eq!(actual, plan.actions[0].proposed_sha256);
        let last_sector = original.len() - 512;
        assert_eq!(patch_bytes, &original[last_sector..]);
        assert_eq!(std::fs::read(&path).unwrap(), original);

        let manifest: BootRepairManifest =
            serde_json::from_slice(&std::fs::read(&bundle.manifest).unwrap()).unwrap();
        assert_eq!(manifest.plan.kind, "ntfs");
        assert_eq!(manifest.plan.actions.len(), 1);
        assert_eq!(manifest.schema, BOOT_REPAIR_BUNDLE_SCHEMA);
    }

    #[test]
    fn boot_repair_bundle_export_writes_verified_patches() {
        // A FAT32 image with a destroyed primary boot sector (sector 0); the
        // sector 6 backup stays intact.
        let mut bytes = fat32_image().image().to_vec();
        for b in bytes.iter_mut().take(512) {
            *b = 0;
        }
        let original = bytes.clone();
        let (_dir, path) = temp_image(&bytes);
        let src = crate::source::SyntheticVolumeSource::new(FileSource::open(&path).unwrap());
        let plan = plan_boot_repair(&src, &VolumeRef::new(0, src.len())).unwrap();
        assert_eq!(plan.kind, "fat32");
        assert_eq!(plan.actions.len(), 1);

        let out = tempfile::tempdir().unwrap();
        let bundle = export_boot_repair_bundle(&src, &plan, out.path()).unwrap();
        assert_eq!(bundle.bundle.schema, BOOT_REPAIR_BUNDLE_SCHEMA);
        assert_eq!(bundle.bundle.patches.len(), 1);
        assert_eq!(
            bundle.manifest,
            bundle.output_directory.join("manifest.json")
        );
        assert!(bundle.manifest.exists());
        // The source is untouched by the export.
        assert_eq!(std::fs::read(&path).unwrap(), original);

        // The patch file holds exactly the validated backup bytes, matching
        // both the recorded and the recomputed SHA-256.
        let patch = &bundle.bundle.patches[0];
        let patch_bytes = std::fs::read(out.path().join(&patch.patch_file)).unwrap();
        assert_eq!(patch_bytes.len() as u64, patch.bytes_len);
        let actual = crate::hash::hash_bytes_with(crate::hash::HashAlgorithm::Sha256, &patch_bytes);
        assert_eq!(actual, patch.sha256);
        assert_eq!(actual, plan.actions[0].proposed_sha256);
        assert_eq!(patch_bytes, &fat32_image().image()[6 * 512..7 * 512]);

        // The manifest round-trips and records the plan.
        let manifest: BootRepairManifest =
            serde_json::from_slice(&std::fs::read(&bundle.manifest).unwrap()).unwrap();
        assert_eq!(manifest.plan.actions.len(), 1);
        assert_eq!(manifest.schema, BOOT_REPAIR_BUNDLE_SCHEMA);

        // Re-exporting into the now-non-empty directory is refused without
        // touching it.
        let before = std::fs::read_dir(out.path()).unwrap().count();
        let err = export_boot_repair_bundle(&src, &plan, out.path()).unwrap_err();
        assert!(matches!(err, Error::UnsafeDestination(_)), "{err:?}");
        assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), before);
    }

    #[test]
    fn boot_repair_bundle_export_refuses_empty_plan() {
        // A healthy FAT32 image yields an empty plan; export must refuse it
        // before creating any output.
        let (_dir, path) = temp_image(fat32_image().image());
        let src = FileSource::open(&path).unwrap();
        let plan = plan_boot_repair(&src, &VolumeRef::new(0, src.len())).unwrap();
        assert!(plan.actions.is_empty());
        let out = tempfile::tempdir().unwrap();
        let err = export_boot_repair_bundle(&src, &plan, out.path()).unwrap_err();
        assert!(matches!(err, Error::InvalidSource(_)), "{err:?}");
        assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 0);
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

    // -----------------------------------------------------------------------
    // ext2/3/4 backup superblock tests
    // -----------------------------------------------------------------------

    const EXT_TEST_UUID: [u8; 16] = *b"RELIFTESTUUID1!!";

    /// Build a minimal ext2 superblock (1024 bytes) with the given geometry.
    /// No metadata_csum, sparse_super off, so a backup exists in every group.
    fn build_ext_superblock(
        blocks_count: u64,
        blocks_per_group: u32,
        first_data_block: u64,
        block_size_shift: u32,
        uuid: &[u8; 16],
    ) -> Vec<u8> {
        let mut sb = vec![0u8; 1024];
        sb[0..4].copy_from_slice(&128u32.to_le_bytes()); // inodes_count
        sb[4..8].copy_from_slice(&(blocks_count as u32).to_le_bytes()); // blocks_count_lo
        sb[20..24].copy_from_slice(&(first_data_block as u32).to_le_bytes());
        sb[24..28].copy_from_slice(&block_size_shift.to_le_bytes()); // log block size
        sb[32..36].copy_from_slice(&blocks_per_group.to_le_bytes());
        sb[40..44].copy_from_slice(&128u32.to_le_bytes()); // inodes_per_group
        sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes()); // magic
        sb[76..80].copy_from_slice(&1u32.to_le_bytes()); // rev_level = 1
        sb[88..90].copy_from_slice(&128u16.to_le_bytes()); // inode_size
        sb[104..120].copy_from_slice(uuid);
        sb
    }

    /// Build an ext2 image with a primary superblock at 1024 and a backup in
    /// group 1 at the offset `backup_offset(1)` computes.
    fn ext_image_with_backup() -> Vec<u8> {
        let block_size: u64 = 1024;
        let blocks_per_group: u32 = 1024;
        let blocks_count: u64 = 4096; // 4 MiB, groups = (4096-1)/1024 = 4
        let first_data_block: u64 = 1;

        let mut bytes = vec![0u8; (blocks_count * block_size) as usize];

        // Primary superblock at offset 1024 (block 1 for 1KiB blocks).
        let primary = build_ext_superblock(
            blocks_count,
            blocks_per_group,
            first_data_block,
            0, // 1024-byte blocks
            &EXT_TEST_UUID,
        );
        bytes[1024..1024 + 1024].copy_from_slice(&primary);

        // Backup superblock in group 1 at block first_data_block + 1*blocks_per_group.
        let group1_block = first_data_block + blocks_per_group as u64;
        let backup_offset = group1_block * block_size;
        let backup = build_ext_superblock(
            blocks_count,
            blocks_per_group,
            first_data_block,
            0,
            &EXT_TEST_UUID,
        );
        // Same block count etc. as primary -> geometry matches.
        bytes[backup_offset as usize..(backup_offset + 1024) as usize].copy_from_slice(&backup);

        bytes
    }

    #[test]
    fn ext_backup_superblock_in_group_is_found_and_intact() {
        let report = check(&ext_image_with_backup());
        assert!(
            report.kind.starts_with("ext"),
            "unexpected kind: {}",
            report.kind
        );
        assert!(report.any_intact);
        let primary = &report.copies[0];
        assert!(
            primary.intact,
            "primary must be intact: {:?}",
            primary.failure
        );

        let backup = report
            .copies
            .iter()
            .find(|copy| copy.label.starts_with("ext backup superblock (group 1)"))
            .expect("group 1 backup should be enumerated");
        assert!(backup.intact, "backup must be intact: {:?}", backup.failure);
        assert!(backup.summary.contains("UUID and geometry match primary"));
    }

    #[test]
    fn ext_backup_with_wrong_uuid_is_flagged() {
        let mut bytes = ext_image_with_backup();
        let block_size: u64 = 1024;
        let blocks_per_group: u32 = 1024;
        let first_data_block: u64 = 1;
        let group1_block = first_data_block + blocks_per_group as u64;
        let backup_offset = group1_block * block_size;

        // Corrupt the backup's UUID (offset 104 within the superblock).
        bytes[backup_offset as usize + 104] ^= 0xFF;

        let report = check(&bytes);
        let backup = report
            .copies
            .iter()
            .find(|copy| copy.label.starts_with("ext backup superblock (group 1)"))
            .unwrap();
        assert!(!backup.intact);
        assert!(backup.failure.as_deref().unwrap().contains("UUID differs"));
    }

    #[test]
    fn ext_single_group_has_no_backup_groups() {
        // ext4_image() has blocks_per_group=8192, blocks_count=1024, so only 1 group.
        let report = check(relift_testkit::ext4_image().image());
        assert_eq!(report.kind, "ext4");
        // Primary is the only copy (group_count <= 1 means no backups enumerated).
        let backups: Vec<_> = report
            .copies
            .iter()
            .filter(|copy| copy.label.starts_with("ext backup"))
            .collect();
        assert!(backups.is_empty(), "no backup groups expected: {report:?}");
        assert!(report.copies[0].intact);
    }

    // -----------------------------------------------------------------------
    // Btrfs superblock mirror tests
    // -----------------------------------------------------------------------

    /// Build a minimal valid Btrfs superblock (4096 bytes) at the given
    /// `bytenr` with the given fsid. The CRC32C field (bytes 0..4) is set to
    /// the CRC of bytes[32..].
    fn build_btrfs_superblock(bytenr: u64, fsid: &[u8; 16], total_bytes: u64) -> Vec<u8> {
        let mut sb = vec![0u8; 4096];
        sb[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
        sb[32..48].copy_from_slice(fsid);
        sb[0x48..0x50].copy_from_slice(&1u64.to_le_bytes()); // generation
        sb[0x70..0x78].copy_from_slice(&total_bytes.to_le_bytes());
        sb[0x40..0x48].copy_from_slice(b"_BHRfS_M"); // magic
        let csum = crate::fscheck::crc32c(&sb[32..]);
        sb[0..4].copy_from_slice(&csum.to_le_bytes());
        sb
    }

    fn btrfs_image_with_mirror() -> Vec<u8> {
        let fsid = *b"RELIFBTURSFSID12";
        // Large enough for the 64 MiB mirror at 0x400_0000 plus its 4 KiB block.
        let total_bytes = 0x400_1000u64;

        let mut bytes = vec![0u8; (total_bytes + 4096) as usize];

        // Primary at 64 KiB.
        let primary = build_btrfs_superblock(0x1_0000, &fsid, total_bytes);
        bytes[0x1_0000..0x1_0000 + 4096].copy_from_slice(&primary);

        // Mirror at 64 MiB.
        let mirror64 = build_btrfs_superblock(0x400_0000, &fsid, total_bytes);
        bytes[0x400_0000..0x400_0000 + 4096].copy_from_slice(&mirror64);

        bytes
    }

    #[test]
    fn btrfs_primary_and_mirrors_are_checked() {
        let report = check(&btrfs_image_with_mirror());
        assert_eq!(report.kind, "btrfs");
        assert!(report.any_intact);

        let primary = &report.copies[0];
        assert!(
            primary.intact,
            "primary must be intact: {:?}",
            primary.failure
        );
        assert_eq!(primary.label, "primary Btrfs superblock (64 KiB)");

        let mirror64 = report
            .copies
            .iter()
            .find(|copy| copy.label.contains("64 MiB"))
            .expect("64 MiB mirror should be enumerated");
        assert!(
            mirror64.intact,
            "64 MiB mirror must be intact: {:?}",
            mirror64.failure
        );
        assert!(mirror64.summary.contains("fsid matches"));
    }

    #[test]
    fn btrfs_mirror_with_wrong_fsid_is_flagged() {
        let mut bytes = btrfs_image_with_mirror();

        // Build a mirror at 64 MiB with a different fsid and place it.
        let bad_mirror = build_btrfs_superblock(0x400_0000, &[0xAAu8; 16], 0x400_1000);
        bytes[0x400_0000..0x400_0000 + 4096].copy_from_slice(&bad_mirror);

        let report = check(&bytes);
        let mirror = report
            .copies
            .iter()
            .find(|copy| copy.label.contains("64 MiB"))
            .unwrap();
        assert!(!mirror.intact);
        assert!(mirror.failure.as_deref().unwrap().contains("fsid differs"));
    }

    // -----------------------------------------------------------------------
    // HFS+ alternate volume header tests
    // -----------------------------------------------------------------------

    /// Build a minimal HFS+ image with a primary volume header at 1024 and an
    /// alternate header in the second-to-last 512-byte sector.
    fn hfsplus_image_with_alternate() -> Vec<u8> {
        let block_size: u32 = 4096;
        let total_blocks: u32 = 1024;
        let volume_len: u64 = 1024 * 1024; // 1 MiB

        let mut bytes = vec![0u8; volume_len as usize];

        // Primary volume header at offset 1024.
        let mut primary = [0u8; 512];
        primary[0..2].copy_from_slice(&0x482Bu16.to_be_bytes()); // 'H+'
        primary[40..44].copy_from_slice(&block_size.to_be_bytes());
        primary[44..48].copy_from_slice(&total_blocks.to_be_bytes());
        bytes[1024..1024 + 512].copy_from_slice(&primary);

        // Alternate volume header at volume_len - 1024.
        let alt_offset = volume_len - 1024;
        let mut alternate = [0u8; 512];
        alternate[0..2].copy_from_slice(&0x482Bu16.to_be_bytes());
        alternate[40..44].copy_from_slice(&block_size.to_be_bytes());
        alternate[44..48].copy_from_slice(&total_blocks.to_be_bytes());
        bytes[alt_offset as usize..(alt_offset + 512) as usize].copy_from_slice(&alternate);

        bytes
    }

    #[test]
    fn hfsplus_alternate_header_matches_primary() {
        let report = check(&hfsplus_image_with_alternate());
        assert_eq!(report.kind, "hfs+");
        assert!(report.any_intact);

        let primary = &report.copies[0];
        assert!(
            primary.intact,
            "primary must be intact: {:?}",
            primary.failure
        );

        let alternate = report
            .copies
            .iter()
            .find(|copy| copy.label.contains("alternate"))
            .expect("alternate header should be enumerated");
        assert!(
            alternate.intact,
            "alternate must be intact: {:?}",
            alternate.failure
        );
        assert!(alternate.summary.contains("geometry match primary"));
    }

    #[test]
    fn hfsplus_alternate_with_wrong_geometry_is_flagged() {
        let mut bytes = hfsplus_image_with_alternate();
        let alt_offset = 1024 * 1024 - 1024;
        // Corrupt the alternate's block size (offset 40 within the header).
        bytes[alt_offset as usize + 40] ^= 0xFF;

        let report = check(&bytes);
        let alternate = report
            .copies
            .iter()
            .find(|copy| copy.label.contains("alternate"))
            .unwrap();
        assert!(!alternate.intact);
        assert!(alternate
            .failure
            .as_deref()
            .unwrap()
            .contains("block geometry"));
    }

    // -----------------------------------------------------------------------
    // XFS allocation-group superblock tests
    // -----------------------------------------------------------------------

    /// Build a minimal XFS image with a primary superblock at 0 and an AG1
    /// superblock at ag_blocks * block_size.
    fn xfs_image_with_ag() -> Vec<u8> {
        let block_size: u64 = 4096;
        let ag_blocks: u64 = 256; // 1 MiB per AG
        let ag_count: u32 = 4;
        let volume_len: u64 = ag_blocks * block_size * ag_count as u64;

        let mut bytes = vec![0u8; volume_len as usize];

        // Primary superblock at offset 0.
        let mut primary = [0u8; 512];
        primary[0..4].copy_from_slice(b"XFSB");
        primary[4..8].copy_from_slice(&(block_size as u32).to_be_bytes());
        primary[32..48].copy_from_slice(&[0xABu8; 16]); // UUID
        primary[84..88].copy_from_slice(&(ag_blocks as u32).to_be_bytes());
        primary[88..92].copy_from_slice(&ag_count.to_be_bytes());
        bytes[0..512].copy_from_slice(&primary);

        // AG1 superblock at ag_blocks * block_size.
        let ag1_offset = ag_blocks * block_size;
        let mut ag1 = [0u8; 512];
        ag1[0..4].copy_from_slice(b"XFSB");
        ag1[4..8].copy_from_slice(&(block_size as u32).to_be_bytes());
        ag1[32..48].copy_from_slice(&[0xABu8; 16]); // same UUID
        ag1[84..88].copy_from_slice(&(ag_blocks as u32).to_be_bytes());
        ag1[88..92].copy_from_slice(&ag_count.to_be_bytes());
        bytes[ag1_offset as usize..(ag1_offset + 512) as usize].copy_from_slice(&ag1);

        bytes
    }

    #[test]
    fn xfs_ag_superblocks_are_checked() {
        let report = check(&xfs_image_with_ag());
        assert_eq!(report.kind, "xfs");
        assert!(report.any_intact);

        let primary = &report.copies[0];
        assert!(
            primary.intact,
            "primary must be intact: {:?}",
            primary.failure
        );

        let ag1 = report
            .copies
            .iter()
            .find(|copy| copy.label.contains("allocation-group 1"))
            .expect("AG1 superblock should be enumerated");
        assert!(ag1.intact, "AG1 must be intact: {:?}", ag1.failure);
        assert!(ag1.summary.contains("UUID and geometry match primary"));
    }

    #[test]
    fn xfs_ag_with_wrong_uuid_is_flagged() {
        let mut bytes = xfs_image_with_ag();
        let ag_blocks: u64 = 256;
        let ag1_offset = ag_blocks * 4096;
        // Corrupt the AG1 UUID (offset 32 within the superblock).
        bytes[ag1_offset as usize + 32] ^= 0xFF;

        let report = check(&bytes);
        let ag1 = report
            .copies
            .iter()
            .find(|copy| copy.label.contains("allocation-group 1"))
            .unwrap();
        assert!(!ag1.intact);
        assert!(ag1.failure.as_deref().unwrap().contains("UUID differs"));
    }

    // -----------------------------------------------------------------------
    // APFS checkpoint descriptor tests
    // -----------------------------------------------------------------------

    /// Build a minimal APFS image with a container superblock at 0 and a
    /// checksummed NXSB copy in the checkpoint descriptor area.
    fn apfs_image_with_checkpoint() -> Vec<u8> {
        let block_size: u64 = 4096;
        let uuid = [0xCDu8; 16];
        let checkpoint_blocks: u32 = 2;
        let checkpoint_base: u64 = 2; // blocks, so offset = 2 * 4096 = 8192
                                      // Container(0) + unused(1) + checkpoint blocks(2) = 4 blocks total
        let volume_len: u64 = 4 * block_size;

        let mut bytes = vec![0u8; volume_len as usize];

        // Container superblock at offset 0.
        let mut container = [0u8; 4096];
        container[0..4].copy_from_slice(b"NXSB");
        container[36..40].copy_from_slice(&(block_size as u32).to_le_bytes());
        container[72..88].copy_from_slice(&uuid);
        container[104..108].copy_from_slice(&checkpoint_blocks.to_le_bytes());
        container[112..120].copy_from_slice(&checkpoint_base.to_le_bytes());
        bytes[0..4096].copy_from_slice(&container);

        // Checkpoint NXSB copy at block 2 (offset 8192).
        let mut checkpoint = [0u8; 4096];
        checkpoint[0..4].copy_from_slice(b"NXSB");
        checkpoint[72..88].copy_from_slice(&uuid);
        bytes[8192..8192 + 4096].copy_from_slice(&checkpoint);

        bytes
    }

    #[test]
    fn apfs_checkpoint_nxsb_copy_is_found() {
        let image = apfs_image_with_checkpoint();
        let report = check(&image);
        // The probe may report "unknown" for APFS (experimental parser), but
        // probe_copies independently detects the NXSB signature.
        assert!(!report.kind.is_empty());
        assert!(report.any_intact);

        let primary = &report.copies[0];
        assert!(
            primary.intact,
            "primary must be intact: {:?}",
            primary.failure
        );

        let checkpoint = report
            .copies
            .iter()
            .find(|copy| copy.label.contains("checkpoint"))
            .expect("checkpoint descriptor should be enumerated");
        assert!(
            checkpoint.intact,
            "checkpoint must be intact: {:?}",
            checkpoint.failure
        );
        assert!(checkpoint.summary.contains("NXSB copy"));
    }

    #[test]
    fn apfs_checkpoint_without_valid_copy_is_flagged() {
        // Image with container superblock but checkpoint blocks contain no valid NXSB.
        let block_size: u64 = 4096;
        let uuid = [0xCDu8; 16];
        // Container(0) + unused(1) + checkpoint blocks(2) = 4 blocks total
        let volume_len: u64 = 4 * block_size;

        let mut bytes = vec![0u8; volume_len as usize];

        let mut container = [0u8; 4096];
        container[0..4].copy_from_slice(b"NXSB");
        container[36..40].copy_from_slice(&(block_size as u32).to_le_bytes());
        container[72..88].copy_from_slice(&uuid);
        container[104..108].copy_from_slice(&2u32.to_le_bytes()); // checkpoint_blocks = 2
        container[112..120].copy_from_slice(&2u64.to_le_bytes()); // checkpoint_base = 2
        bytes[0..4096].copy_from_slice(&container);
        // Checkpoint area is all zeros -> no valid NXSB copy.

        let report = check(&bytes);
        let checkpoint = report
            .copies
            .iter()
            .find(|copy| copy.label.contains("checkpoint"))
            .unwrap();
        assert!(!checkpoint.intact);
        assert!(checkpoint
            .failure
            .as_deref()
            .unwrap()
            .contains("no NXSB copy"));
    }
}
