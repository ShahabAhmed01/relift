//! Filesystem identification and metadata recovery.
//!
//! Support is deliberately tiered. Normal metadata recovery is limited to
//! parsers with byte-exact end-to-end fixtures and reviewed on-disk semantics.
//! Experimental parsers without independent real-format conformance evidence
//! are quarantined: they are identified but cannot emit recovery candidates in
//! the normal scan path. Raw carving may still find content.

// On-disk format definitions intentionally keep every documented field (and
// parsers for key types not yet wired into the recovery path) so the structs
// remain faithful to the published layouts and usable by follow-up work.
#![allow(dead_code)]

pub mod apfs;
pub mod apfs_decmpfs;
pub mod btrfs;
pub mod exfat;
pub mod ext;
pub mod f2fs;
pub mod fat;
pub mod hfs;
pub mod identify;
pub mod iso9660;
pub mod ntfs;
pub mod refs;
pub mod reiserfs;
pub mod udf;
pub mod xfs;
pub mod zfs;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::candidate::Candidate;
use crate::error::Result;
use crate::source::ReadOnlySource;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsKind {
    Ntfs,
    Fat12,
    Fat16,
    Fat32,
    ExFat,
    Ext2,
    Ext3,
    Ext4,
    HfsPlus,
    Hfs,
    Apfs,
    Btrfs,
    Xfs,
    Refs,
    Iso9660,
    Udf,
    F2fs,
    ReiserFs,
    Jfs,
    Ufs,
    Minix,
    Zfs,
    Bcachefs,
    Nilfs2,
    Erofs,
    SquashFs,
    CramFs,
    Jffs2,
    RomFs,
    Ocfs2,
    LinuxSwap,
    Lvm2PhysicalVolume,
    LinuxMdRaid,
    Unknown,
}

impl FsKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ntfs => "ntfs",
            Self::Fat12 => "fat12",
            Self::Fat16 => "fat16",
            Self::Fat32 => "fat32",
            Self::ExFat => "exfat",
            Self::Ext2 => "ext2",
            Self::Ext3 => "ext3",
            Self::Ext4 => "ext4",
            Self::HfsPlus => "hfs+",
            Self::Hfs => "hfs",
            Self::Apfs => "apfs",
            Self::Btrfs => "btrfs",
            Self::Xfs => "xfs",
            Self::Refs => "refs",
            Self::Iso9660 => "iso9660",
            Self::Udf => "udf",
            Self::F2fs => "f2fs",
            Self::ReiserFs => "reiserfs",
            Self::Jfs => "jfs",
            Self::Ufs => "ufs",
            Self::Minix => "minix",
            Self::Zfs => "zfs",
            Self::Bcachefs => "bcachefs",
            Self::Nilfs2 => "nilfs2",
            Self::Erofs => "erofs",
            Self::SquashFs => "squashfs",
            Self::CramFs => "cramfs",
            Self::Jffs2 => "jffs2",
            Self::RomFs => "romfs",
            Self::Ocfs2 => "ocfs2",
            Self::LinuxSwap => "linux-swap",
            Self::Lvm2PhysicalVolume => "lvm2-pv",
            Self::LinuxMdRaid => "linux-md-raid",
            Self::Unknown => "unknown",
        }
    }

    pub fn metadata_supported(self) -> bool {
        // Only the parsers with end-to-end byte-exact fixtures and layouts that
        // have received sustained correctness review run in the normal path.
        // Secondary experimental parsers remain available to targeted tests but
        // are quarantined until independent, real-format conformance images
        // prove their extent mapping and deleted/live semantics. Identification
        // and deep carving are still available for every recognized filesystem.
        matches!(
            self,
            Self::Ntfs
                | Self::Fat12
                | Self::Fat16
                | Self::Fat32
                | Self::ExFat
                | Self::Ext2
                | Self::Ext3
                | Self::Ext4
                | Self::HfsPlus
                | Self::Apfs
        )
    }

    pub fn is_fat(self) -> bool {
        matches!(self, Self::Fat12 | Self::Fat16 | Self::Fat32)
    }

    pub fn is_ext(self) -> bool {
        matches!(self, Self::Ext2 | Self::Ext3 | Self::Ext4)
    }
}

#[derive(Debug, Clone)]
pub struct VolumeRef {
    pub offset: u64,
    pub length: u64,
    /// Human label from the partition table, if any.
    pub label: Option<String>,
}

impl VolumeRef {
    pub fn new(offset: u64, length: u64) -> Self {
        Self {
            offset,
            length,
            label: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsInfo {
    pub kind: FsKind,
    pub label: Option<String>,
    pub cluster_size: Option<u64>,
    pub details: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

/// Which FAT allocation-table copy the scanner may use for cluster chains.
/// FAT volumes keep two copies; examiners occasionally need to force one when
/// a copy is damaged or stale. `Both` (the default) preserves Relift's
/// historical behaviour: FAT1 is primary and FAT2 is used as fallback
/// evidence, preferring whichever copy better describes each chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FatTableChoice {
    /// Use whichever copy best describes each chain (default).
    #[default]
    Both,
    /// Use only the primary FAT (FAT1); never fall back to FAT2.
    Fat1,
    /// Use only the backup FAT (FAT2) where readable; fall back to FAT1 only
    /// when FAT2 is absent.
    Fat2,
}

#[derive(Debug, Clone)]
pub struct FsScanOptions {
    /// Include entries that are still allocated (forensic listing). Default is
    /// deleted-only.
    pub include_live: bool,
    /// Hard cap on emitted candidates for this scan.
    pub max_candidates: usize,
    /// Which FAT copy chain recovery may use (FAT12/16/32 only). Default
    /// `Both` preserves the historical FAT1-primary / FAT2-fallback behaviour.
    pub fat_table: FatTableChoice,
    /// For ext3/ext4, consult the jbd2 journal for older copies of inode-table
    /// blocks when a deleted inode's extent tree was zeroed on deletion.
    pub journal: bool,
    /// ext4magic-style time window for jbd2 journal inode-copy selection, as
    /// Unix epoch seconds. `journal_before` rejects journaled copies whose
    /// inode ctime is later than the bound; `journal_after` stops the
    /// newest-first search at a journaled deletion older than the bound.
    /// `None` (the default) applies no window and preserves the historical
    /// newest-copy-first behaviour.
    pub journal_after: Option<u64>,
    pub journal_before: Option<u64>,
    /// For NTFS, also scan the volume for FILE records that survive outside the
    /// live $MFT extent (an "extra found" pass, the technique professional
    /// recovery suites use for moved, extended, or partially overwritten MFTs).
    /// Every hit must pass the same structural validation as the live scan.
    /// Opt-in; default false.
    pub ntfs_extra_found: bool,
    pub cancelled: Arc<AtomicBool>,
}

impl Default for FsScanOptions {
    fn default() -> Self {
        Self {
            include_live: false,
            max_candidates: 1_000_000,
            fat_table: FatTableChoice::default(),
            journal: true,
            journal_after: None,
            journal_before: None,
            ntfs_extra_found: false,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl FsScanOptions {
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

/// Receives candidates as they are discovered. Implementations must be
/// streaming; the engine does not buffer a whole volume's results in memory.
pub trait CandidateSink {
    fn emit(&mut self, candidate: Candidate) -> Result<()>;
}

/// Collects candidates in memory. Intended for tests and small volumes.
#[derive(Debug, Default)]
pub struct VecSink {
    pub items: Vec<Candidate>,
}

impl CandidateSink for VecSink {
    fn emit(&mut self, candidate: Candidate) -> Result<()> {
        self.items.push(candidate);
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FsSummary {
    pub kind: Option<FsKind>,
    pub label: Option<String>,
    pub live_entries: u64,
    pub deleted_entries: u64,
    pub emitted: u64,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

impl FsSummary {
    pub fn new(kind: FsKind, label: Option<String>) -> Self {
        Self {
            kind: Some(kind),
            label,
            ..Default::default()
        }
    }
}

/// Identify a filesystem at `volume.offset` without trusting the partition
/// table type byte.
pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    if volume.length < 512 || volume.offset >= src.len() {
        return None;
    }
    let read_len = volume.length.min(128 * 1024);
    let buf = src.read_vec(volume.offset, read_len).ok()?;

    if buf.len() >= 512 && buf.get(3..11) == Some(b"NTFS    ") {
        return ntfs::probe(src, volume);
    }
    if buf.len() >= 512 && buf.get(3..11) == Some(b"EXFAT   ") {
        return exfat::probe(src, volume);
    }
    if let Some(info) = fat::probe(src, volume) {
        return Some(info);
    }
    if let Some(info) = ext::probe(src, volume) {
        return Some(info);
    }

    // Identify common filesystems we do not yet parse, so the UI can be honest
    // instead of silently returning "no deleted files".
    //
    // HFS+: the volume header lives at block 2 (offset 1024 for 512-byte
    // sectors); its 'H+'/0x482B signature is at the start of that block.
    // APFS: the container superblock is at offset 0 of the container; its
    // 'NXSB' magic is at the start of that block. The previous offsets
    // (1026 and 1027 respectively) were off and would miss real volumes.
    if buf.len() >= 2048 {
        if u16_be_at(&buf, 1024) == Some(0x482B) || u16_be_at(&buf, 1024) == Some(0x4858) {
            return Some(identify_fs(FsKind::HfsPlus, "HFS+ volume header"));
        }
        // HFS classic: volume header ('BD') at offset 1024.
        if u16_be_at(&buf, 1024) == Some(0x4244) {
            return Some(identify_fs(FsKind::Hfs, "HFS volume header"));
        }
        if buf.get(0..4) == Some(b"NXSB") {
            return Some(identify_fs(FsKind::Apfs, "APFS container superblock"));
        }
        if buf.get(0x10040..0x10048) == Some(b"_BHRfS_M") {
            return Some(identify_fs(FsKind::Btrfs, "Btrfs superblock"));
        }
        if buf.get(0..4) == Some(b"XFSB") {
            return Some(identify_fs(FsKind::Xfs, "XFS superblock"));
        }
        if buf.get(3..7) == Some(b"ReFS") {
            return Some(identify_fs(FsKind::Refs, "ReFS volume header"));
        }
        // UDF volume recognition sequence wins over the ISO primary volume
        // descriptor when an image is bridged (UDF+ISO9660).
        if let Some(udf) = identify::identify(src, volume, &buf) {
            if udf.kind == FsKind::Udf {
                return Some(udf);
            }
        }
        if buf.get(0x8001..0x8006) == Some(b"CD001") {
            return Some(identify_fs(
                FsKind::Iso9660,
                "ISO 9660 primary volume descriptor",
            ));
        }
    }

    identify::identify(src, volume, &buf)
}

pub use identify::VolumeWrapper;

/// Identify an encryption/container wrapper around a volume. Wrappers are
/// reported separately from filesystems: a LUKS header is not a filesystem and
/// must never be presented as one.
pub fn probe_wrapper(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
) -> Option<identify::VolumeWrapper> {
    if volume.length < 512 || volume.offset >= src.len() {
        return None;
    }
    let buf = src.read_vec(volume.offset, volume.length.min(512)).ok()?;

    // Signature-based wrappers that need only the first 512 bytes: LUKS,
    // BitLocker. These are checked first because they are cheap and
    // unambiguous.
    if let Some(w) = identify::identify_wrapper(volume, &buf) {
        return Some(w);
    }

    // APFS FileVault: detection requires reading the container superblock
    // (NXSB) and then a volume superblock (APSB) to check the encrypted flag.
    // This reads actual APFS metadata structures, not short markers, so it
    // does not guess. Identification only — unlock remains fail-closed.
    if let Some(encrypted) = crate::fs::apfs::detect_encrypted_volume(src, volume) {
        if encrypted {
            return Some(identify::VolumeWrapper {
                kind: "apfs-fv".into(),
                detail: "APFS FileVault-encrypted volume".into(),
                offset: volume.offset,
                guidance: "APFS volume is encrypted (FileVault). Relift identifies the encryption but cannot unlock it; unlock or convert a separate copy with a validated external tool, then scan the plaintext copy.".into(),
            });
        }
    }

    None
}

/// Build an identification-only [`FsInfo`] for a filesystem Relift can name but
/// not walk for deleted files. The warning states the limitation explicitly.
fn identify_fs(kind: FsKind, detail: &str) -> FsInfo {
    let mut details = BTreeMap::new();
    details.insert("signature".to_string(), detail.to_string());
    let warnings = if kind.metadata_supported() {
        Vec::new()
    } else {
        vec![format!(
            "{} is identified, but its experimental metadata parser is disabled pending real-format conformance validation; deep carving remains available",
            kind.as_str()
        )]
    };
    FsInfo {
        kind,
        label: None,
        cluster_size: None,
        details,
        warnings,
    }
}

fn u16_be_at(buf: &[u8], off: usize) -> Option<u16> {
    crate::util::u16_be(buf, off)
}

/// Run the metadata recovery engine for the filesystem detected in `volume`.
pub fn scan_metadata(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    let Some(info) = probe(src, volume) else {
        return Ok(FsSummary {
            warnings: vec![
                "no known filesystem signature at this offset; use deep carving instead".into(),
            ],
            ..Default::default()
        });
    };
    if !info.kind.metadata_supported() {
        let mut warnings = info.warnings.clone();
        let message = format!(
            "{} is identified, but its experimental metadata parser is disabled pending real-format conformance validation; no files were enumerated",
            info.kind.as_str()
        );
        if !warnings.contains(&message) {
            warnings.push(message);
        }
        return Ok(FsSummary {
            kind: Some(info.kind),
            label: info.label,
            warnings,
            ..Default::default()
        });
    }
    match info.kind {
        FsKind::Ntfs => ntfs::scan(src, volume, options, sink),
        FsKind::ExFat => exfat::scan(src, volume, options, sink),
        FsKind::Apfs => apfs::scan(src, volume, options, sink),
        FsKind::HfsPlus => hfs::scan(src, volume, options, sink),
        FsKind::Btrfs => btrfs::scan(src, volume, options, sink),
        FsKind::Xfs => xfs::scan(src, volume, options, sink),
        FsKind::Zfs => zfs::scan(src, volume, options, sink),
        FsKind::F2fs => f2fs::scan(src, volume, options, sink),
        FsKind::Refs => refs::scan(src, volume, options, sink),
        FsKind::ReiserFs => reiserfs::scan(src, volume, options, sink),
        FsKind::Iso9660 => iso9660::scan(src, volume, options, sink),
        FsKind::Udf => udf::scan(src, volume, options, sink),
        k if k.is_fat() => fat::scan(src, volume, options, sink),
        k if k.is_ext() => ext::scan(src, volume, options, sink),
        other => Ok(FsSummary {
            kind: Some(other),
            label: info.label,
            warnings: vec![format!(
                "{} is identified but metadata recovery is not implemented; no files were enumerated",
                other.as_str()
            )],
            ..Default::default()
        }),
    }
}

/// Probe helper that reads and validates a boot sector for a specific parser.
pub(crate) fn read_at_volume(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    offset: u64,
    len: u64,
) -> Result<Vec<u8>> {
    let abs = volume
        .offset
        .checked_add(offset)
        .ok_or_else(|| crate::error::Error::Corrupt("volume-relative offset overflow".into()))?;
    if offset
        .checked_add(len)
        .map(|end| end > volume.length)
        .unwrap_or(true)
    {
        return Err(crate::error::Error::Corrupt(format!(
            "read {offset:#x}..+{len:#x} outside volume length {:#x}",
            volume.length
        )));
    }
    let max = len.min(crate::source::MAX_BUFFERED_READ);
    src.read_vec(abs, max)
}

/// Build an allocation bitmap for `volume` when the filesystem is one we can
/// read allocation metadata for. Returns `Ok(None)` when the kind is not
/// supported for allocation mapping (so `--unallocated` carving can report a
/// clear error instead of silently carving everything).
///
/// Returns `(bitmap, block_size, block_offset)`. Bit `i` is 1 when the block
/// at `block_offset + i * block_size` is currently allocated, 0 when free.
/// The offset is the filesystem's data heap for FAT/exFAT and the volume start
/// for NTFS/ext. Callers use this to skip allocated blocks during
/// unallocated-space carving so live files aren't re-carved.
pub fn allocation_bitmap(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    kind: FsKind,
) -> Result<Option<(Vec<u8>, u64, u64)>> {
    match kind {
        FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32 => fat::allocation_bitmap(src, volume),
        FsKind::ExFat => exfat::allocation_bitmap(src, volume),
        FsKind::Ntfs => ntfs::allocation_bitmap(src, volume),
        FsKind::Ext2 | FsKind::Ext3 | FsKind::Ext4 => ext::allocation_bitmap(src, volume),
        _ => Ok(None),
    }
}

/// Compute cluster size from BPB values with sanity bounds.
pub(crate) fn cluster_size(bytes_per_sector: u32, sectors_per_cluster: u32) -> Option<u64> {
    if !(128..=4096).contains(&bytes_per_sector)
        || !bytes_per_sector.is_power_of_two()
        || sectors_per_cluster == 0
        || sectors_per_cluster > 4096
        || !sectors_per_cluster.is_power_of_two()
    {
        return None;
    }
    let size = bytes_per_sector as u64 * sectors_per_cluster as u64;
    if size > 1024 * 1024 {
        return None;
    }
    Some(size)
}
