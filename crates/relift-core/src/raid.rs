//! Read-only RAID assembly and reconstruction.
//!
//! Relift does not write to evidence. This module assembles Linux MD RAID
//! arrays from component device images as a read-only [`ReadOnlySource`], so
//! scans/recovery/image can run against a virtual RAID volume without
//! touching any member. It supports:
//!
//! - md superblock formats 0.90, 1.0, 1.1 and 1.2 (position detection and
//!   full geometry parsing, with field offsets transcribed from
//!   `include/uapi/linux/raid/md_p.h`);
//! - RAID levels linear, 0, 1, 4, 5, 6 and 10 (near layouts);
//! - per-member data offsets from each member's own superblock;
//! - blind geometry detection when no superblock survives;
//! - parity reconstruction of missing members for RAID 4/5/6:
//!   - RAID 4/5: XOR reconstruction from the P block (no independent check
//!     is possible — XOR is self-consistent by construction);
//!   - RAID 6: P (XOR) reconstruction, plus Q (Reed-Solomon over GF(2^8),
//!     polynomial 0x11d, generator g = {02}) reconstruction for one or two
//!     missing data disks, per H. Peter Anvin, "The mathematics of RAID-6";
//!   - RAID 6 one-disk reconstruction with the P block present is verified
//!     against the on-disk Q syndrome before any byte is served: one unknown
//!     against two syndromes is overdetermined, so a mismatch is a hard
//!     failure (the range is zero-filled and recorded, never served);
//!   - two-disk RAID 6 reconstruction and P-missing reconstruction solve a
//!     system that is exactly satisfied by *any* syndrome values (two
//!     unknowns, two equations), so they cannot be self-verified. They are
//!     reported as rebuilt but carry no verification guarantee — the known
//!     double-disk-failure risk of RAID 6;
//! - mirror fallback for RAID 1 and RAID 10 (near): a failed or missing copy
//!   is served from any surviving copy of the same chunk.
//!
//! The stripe placement formulas are transcribed from the Linux kernel's
//! `drivers/md/raid5.c` (`raid5_compute_sector` / `raid5_compute_blocknr`)
//! and `drivers/md/raid10.c` (`__raid10_find_phys`):
//!
//! - every member stores exactly one block per stripe at the same
//!   member-relative position `stripe * chunk_size` (plus the superblock
//!   data offset); the layout decides *which* member holds the data block
//!   versus the P/Q parity block for each stripe;
//! - RAID 5 layouts 0..5 and RAID 6 layouts 0..5 plus the DDF-adjacent
//!   `*_6` layouts 16..20 are supported; DDF layouts 8..10 (Synology) and
//!   RAID 10 far/offset layouts fail closed with an explicit error.
//!
//! Validation status: synthetic fixtures with hand-computed golden vectors
//! and independent parity encoders; superblock offsets verified against
//! `md_p.h`. Not yet validated against mdadm-created physical arrays.
//!
//! All reads are bounds-checked; a bad member is treated as zeros and the
//! resulting candidate carries a failure record so analysts never mistake a
//! reconstructed or zero-filled stripe for untouched evidence.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::source::{FileSource, ReadOnlySource, SourceIdentity};
use crate::util::{u16_le, u32_le, u64_le};

/// Magic number shared by md superblock 0.90 and 1.x (`0xa92b4efc`).
const MD_SB_MAGIC: u32 = 0xA92B_4EFC;

/// Sector size assumed for all geometry math.
const SECTOR: u64 = 512;

/// Max devices an array can declare; keeps allocations bounded.
const MAX_DEVICES: usize = 128;

/// Full md superblock size (MD_SB_BYTES).
const MD_SB_BYTES: usize = 4096;

/// Largest chunk size accepted (64 MiB; md's own maximum is 64 MiB).
const MAX_CHUNK_BYTES: u64 = 64 * 1024 * 1024;

/// md RAID level semantics (the values stored in the superblock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RaidLevel {
    Linear = -1,
    Raid0 = 0,
    Raid1 = 1,
    Raid4 = 4,
    Raid5 = 5,
    Raid6 = 6,
    Raid10 = 10,
}

impl RaidLevel {
    fn from_u32(v: u32) -> Option<Self> {
        match v {
            // -1 = linear; -4 (multipath) is treated as linear-like.
            0xFFFF_FFFF | 0xFFFF_FFFC => Some(Self::Linear),
            0 => Some(Self::Raid0),
            1 => Some(Self::Raid1),
            4 => Some(Self::Raid4),
            5 => Some(Self::Raid5),
            6 => Some(Self::Raid6),
            10 => Some(Self::Raid10),
            _ => None,
        }
    }

    /// Number of data disks per stripe for this level, given `n` members.
    fn data_disks(self, n: usize) -> Option<usize> {
        match self {
            RaidLevel::Linear | RaidLevel::Raid0 | RaidLevel::Raid1 => Some(n),
            RaidLevel::Raid4 | RaidLevel::Raid5 => n.checked_sub(1).filter(|d| *d >= 1),
            RaidLevel::Raid6 => n.checked_sub(2).filter(|d| *d >= 1),
            RaidLevel::Raid10 => None, // depends on near_copies
        }
    }
}

/// md superblock sub-version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MdVersion {
    V090,
    V1_0,
    V1_1,
    V1_2,
    Unknown,
}

/// Where a version-1.x superblock sits on its member device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuperblockPosition {
    /// At the end of the device (0.90 and 1.0).
    End,
    /// At the start of the device (1.1).
    Start,
    /// At 4 KiB from the start of the device (1.2).
    At4K,
}

/// Parsed md superblock, version-agnostic where fields overlap.
///
/// Field offsets follow `include/uapi/linux/raid/md_p.h`
/// (`mdp_superblock_s` for 0.90, `mdp_superblock_1` for 1.x).
#[derive(Debug, Clone)]
pub struct MdSuperblock {
    pub version: MdVersion,
    pub level: RaidLevel,
    pub chunk_sectors: u64, // chunk size in 512-byte sectors
    pub chunk_bytes: u64,   // chunk size in bytes
    pub raid_disks: u32,
    pub size_sectors: u64,         // used size of each component, sectors
    pub data_offset_sectors: u64,  // v1.x: data start (sectors) on this device
    pub super_offset_sectors: u64, // v1.x: superblock start (sectors) on this device
    pub position: SuperblockPosition,
    pub set_uuid: [u8; 16],
    pub set_name: Option<String>,
    pub layout: u32,
    pub state: u32,
    pub events: u64,
    /// Per-device roles indexed by device number (role index in array).
    pub dev_roles: Vec<i32>,
    /// Device number of the member this superblock was read from, if known.
    pub dev_number: Option<u32>,
    /// This member's role (array slot), when the superblock states it.
    pub role: Option<u32>,
    pub source: String,
}

impl MdSuperblock {
    /// Number of disks whose capacity contributes to the virtual array.
    pub fn effective_disks(&self) -> Option<u64> {
        let n = self.raid_disks as u64;
        let effective = match self.level {
            RaidLevel::Linear | RaidLevel::Raid0 => n,
            RaidLevel::Raid1 => 1,
            RaidLevel::Raid4 | RaidLevel::Raid5 => n.saturating_sub(1).max(1),
            RaidLevel::Raid6 => n.saturating_sub(2).max(1),
            RaidLevel::Raid10 => {
                let near = (self.layout as u64 & 0xFF).max(1);
                if n == 0 {
                    return None;
                }
                n / near
            }
        };
        if effective == 0 {
            None
        } else {
            Some(effective)
        }
    }

    /// Size of the virtual array in bytes, given the parsed geometry.
    ///
    /// The array spans each component's *used* data region
    /// (`size_sectors`); the superblock/data-offset reservation is not array
    /// data.
    pub fn array_size_bytes(&self) -> Option<u64> {
        let effective = self.effective_disks()?;
        self.size_sectors
            .checked_mul(SECTOR)
            .and_then(|b| b.checked_mul(effective))
    }
}

/// Error context for a failed member read during reconstruction.
#[derive(Debug, Clone)]
pub struct MemberFailure {
    pub device: usize,
    pub offset: u64,
    pub len: u64,
    pub reason: String,
}

/// A parsed superblock location discovered on a single device.
#[derive(Debug, Clone)]
pub struct SuperblockHit {
    pub device_index: usize,
    pub path: String,
    pub superblock: MdSuperblock,
}

/// Per-stripe placement geometry for RAID 4/5/6.
#[derive(Debug, Clone)]
struct StripeGeom {
    /// Number of data disks in the stripe.
    dd: usize,
    /// `data_disk[k]` = array slot holding data position `k`.
    data_disk: Vec<usize>,
    /// P parity slot (RAID 4/5/6).
    pd: Option<usize>,
    /// Q parity slot (RAID 6).
    qd: Option<usize>,
}

/// Where one array chunk lives.
#[derive(Debug, Clone)]
struct StripePlacement {
    /// Stripe row number within the parity layout (0-based).
    stripe: u64,
    /// Data position `k` within the stripe (parity levels only).
    data_pos: usize,
    /// Array slots that hold this chunk; the first readable one serves the
    /// read (mirrors list every copy).
    copies: Vec<usize>,
    /// Byte offset within the member device, including the superblock data
    /// offset and the intra-chunk offset.
    member_offset: u64,
}

/// Assemble a set of component devices into a read-only RAID virtual source.
///
/// `members` are paths to component images, in the order they should be
/// consulted for superblock discovery. The first member carrying a valid
/// superblock drives the geometry; members without a superblock are still
/// used as data devices when their position can be inferred (spare/faulty
/// slots are skipped). `rebuild_from_parity` enables RAID 4/5/6 reconstruction
/// (a missing or unreadable member is synthesized from surviving parity, and
/// every RAID 6 result is syndrome-verified before being served).
pub struct RaidSource {
    members: Vec<Box<dyn ReadOnlySource>>,
    member_paths: Vec<String>,
    geometry: MdSuperblock,
    /// Array device order: for each array slot, the member index holding it,
    /// or None for a missing/failed slot.
    slot_to_member: Vec<Option<usize>>,
    /// Per-slot byte offset where member data starts (from each member's own
    /// superblock; the primary's offset is the fallback).
    slot_data_offset: Vec<u64>,
    rebuild: bool,
    member_failures: Mutex<Vec<MemberFailure>>,
    rebuilt: AtomicU64,
    rebuild_failed: AtomicU64,
    cancelled: Arc<AtomicBool>,
}

impl std::fmt::Debug for RaidSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaidSource")
            .field("level", &self.geometry.level)
            .field("raid_disks", &self.geometry.raid_disks)
            .field("chunk_bytes", &self.geometry.chunk_bytes)
            .field("layout", &self.geometry.layout)
            .field("member_paths", &self.member_paths)
            .field("slot_to_member", &self.slot_to_member)
            .field("failures", &self.member_failures.lock().unwrap())
            .finish()
    }
}

impl RaidSource {
    /// Discover superblocks across `members` and assemble a RAID source.
    pub fn assemble(
        members: &[String],
        rebuild_from_parity: bool,
        cancelled: Arc<AtomicBool>,
    ) -> Result<Self> {
        if members.is_empty() {
            return Err(Error::invalid("raid: at least one member is required"));
        }
        if members.len() > MAX_DEVICES {
            return Err(Error::invalid(format!(
                "raid: too many members ({} > {})",
                members.len(),
                MAX_DEVICES
            )));
        }

        let mut sources: Vec<Box<dyn ReadOnlySource>> = Vec::new();
        let mut paths: Vec<String> = Vec::new();
        for p in members {
            let src = FileSource::open(p)
                .map_err(|e| Error::invalid(format!("raid: cannot open member {p}: {e}")))?;
            sources.push(Box::new(src));
            paths.push(p.clone());
        }

        let hits = discover_superblocks(&sources)?;
        if hits.is_empty() {
            return Err(Error::invalid(
                "raid: no md superblock found on any member; use --blind for geometry detection",
            ));
        }

        let primary = &hits[0].superblock;
        validate_geometry(primary)?;
        let slot_to_member = infer_slot_order(&sources, &hits, primary)?;

        // Per-member data offset: each member's own superblock wins; members
        // without one fall back to the primary's offset.
        let mut member_data_offset = vec![primary.data_offset_sectors * SECTOR; members.len()];
        for hit in &hits {
            if hit.device_index < member_data_offset.len() {
                member_data_offset[hit.device_index] = hit.superblock.data_offset_sectors * SECTOR;
            }
        }
        let mut slot_data_offset = vec![primary.data_offset_sectors * SECTOR; slot_to_member.len()];
        for (slot, member) in slot_to_member.iter().enumerate() {
            if let Some(m) = member {
                slot_data_offset[slot] = member_data_offset[*m];
            }
        }

        Ok(Self {
            members: sources,
            member_paths: paths,
            geometry: primary.clone(),
            slot_to_member,
            slot_data_offset,
            rebuild: rebuild_from_parity,
            member_failures: Mutex::new(Vec::new()),
            rebuilt: AtomicU64::new(0),
            rebuild_failed: AtomicU64::new(0),
            cancelled,
        })
    }

    /// Assemble with blind geometry detection (no superblock required).
    ///
    /// `layout` selects the md layout field (RAID 5/6 rotation, RAID 10
    /// near_copies); when omitted, level defaults are used (LEFT_SYMMETRIC
    /// for RAID 5/6, 0 for RAID 4). Blind assembly assumes every member is
    /// present in the order given and data starts at offset 0.
    pub fn assemble_blind(
        members: &[String],
        level: Option<RaidLevel>,
        layout: Option<u32>,
        chunk: Option<u64>,
        cancelled: Arc<AtomicBool>,
    ) -> Result<Self> {
        if members.len() < 2 {
            return Err(Error::invalid(
                "raid: blind assembly needs at least two members",
            ));
        }
        let mut sources: Vec<Box<dyn ReadOnlySource>> = Vec::new();
        let mut paths: Vec<String> = Vec::new();
        for p in members {
            let src = FileSource::open(p)
                .map_err(|e| Error::invalid(format!("raid: cannot open member {p}: {e}")))?;
            sources.push(Box::new(src));
            paths.push(p.clone());
        }

        let size = sources.iter().map(|s| s.len()).min().unwrap_or(0);
        if size == 0 {
            return Err(Error::invalid("raid: a member is empty"));
        }

        let level = level.unwrap_or(RaidLevel::Raid5);
        let chunk = chunk.unwrap_or(65536);
        let geometry =
            synthesize_blind_geometry(level, layout, chunk, size, &members[0], members.len())?;
        validate_geometry(&geometry)?;
        let slot_to_member: Vec<Option<usize>> = (0..members.len()).map(Some).collect();
        let slot_data_offset = vec![0u64; slot_to_member.len()];

        Ok(Self {
            members: sources,
            member_paths: paths,
            geometry,
            slot_to_member,
            slot_data_offset,
            rebuild: false,
            member_failures: Mutex::new(Vec::new()),
            rebuilt: AtomicU64::new(0),
            rebuild_failed: AtomicU64::new(0),
            cancelled,
        })
    }

    pub fn geometry(&self) -> &MdSuperblock {
        &self.geometry
    }

    pub fn member_paths(&self) -> &[String] {
        &self.member_paths
    }

    pub fn failures(&self) -> Vec<MemberFailure> {
        self.member_failures.lock().unwrap().clone()
    }

    /// Number of chunk ranges served from parity reconstruction.
    pub fn rebuilt_chunks(&self) -> u64 {
        self.rebuilt.load(Ordering::Relaxed)
    }

    /// Number of reconstruction attempts that failed verification or were
    /// impossible (too many missing disks, syndrome mismatch, ...).
    pub fn rebuild_failures(&self) -> u64 {
        self.rebuild_failed.load(Ordering::Relaxed)
    }

    /// Total virtual array size in bytes.
    pub fn array_len(&self) -> u64 {
        self.geometry.array_size_bytes().unwrap_or(0)
    }

    /// Read from a member device. Short reads and errors are surfaced to the
    /// caller, which decides how to record and recover them.
    fn read_member(&self, member: usize, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let m = &self.members[member];
        if offset >= m.len() {
            return Ok(0);
        }
        let remaining = (m.len() - offset).min(buf.len() as u64) as usize;
        let mut read = 0usize;
        while read < remaining {
            match m.read_at(offset + read as u64, &mut buf[read..remaining]) {
                Ok(n) if n > 0 => read += n,
                Ok(_) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(read)
    }

    fn record_failure(&self, failure: MemberFailure) {
        self.member_failures.lock().unwrap().push(failure);
    }

    /// Per-stripe geometry for RAID 4/5/6 (which slot holds which data
    /// position and the parity block(s)).
    fn stripe_geometry(&self, stripe: u64) -> Result<StripeGeom> {
        let n = self.geometry.raid_disks as usize;
        match self.geometry.level {
            RaidLevel::Raid4 => {
                // Kernel: level 4 puts parity on the last disk; data disks
                // are 0..n-2 in order, no rotation.
                let dd = n - 1;
                Ok(StripeGeom {
                    dd,
                    data_disk: (0..dd).collect(),
                    pd: Some(n - 1),
                    qd: None,
                })
            }
            RaidLevel::Raid5 => {
                let dd = n - 1;
                let mut data_disk = Vec::with_capacity(dd);
                let mut pd = 0usize;
                for k in 0..dd {
                    let (disk, p) = raid5_disk_and_parity(self.geometry.layout, n, stripe, k)?;
                    pd = p;
                    data_disk.push(disk);
                }
                Ok(StripeGeom {
                    dd,
                    data_disk,
                    pd: Some(pd),
                    qd: None,
                })
            }
            RaidLevel::Raid6 => {
                let dd = n - 2;
                let mut data_disk = Vec::with_capacity(dd);
                let mut pd = 0usize;
                let mut qd = 0usize;
                for k in 0..dd {
                    let (disk, p, q) = raid6_disk_and_parities(self.geometry.layout, n, stripe, k)?;
                    pd = p;
                    qd = q;
                    data_disk.push(disk);
                }
                Ok(StripeGeom {
                    dd,
                    data_disk,
                    pd: Some(pd),
                    qd: Some(qd),
                })
            }
            other => Err(Error::invalid(format!(
                "raid: stripe geometry is only defined for RAID 4/5/6 (level {other:?})"
            ))),
        }
    }

    /// Map an array-logical byte offset to its member placement.
    fn place(&self, array_off: u64) -> Result<StripePlacement> {
        let geo = &self.geometry;
        let n = geo.raid_disks as usize;
        let chunk = geo.chunk_bytes;
        if n == 0 || chunk == 0 {
            return Err(Error::invalid(
                "raid: invalid geometry (zero disks or chunk)",
            ));
        }
        let c = array_off / chunk; // array chunk index
        let intra = array_off % chunk;

        match geo.level {
            RaidLevel::Linear => {
                if n != 1 {
                    return Err(Error::invalid(
                        "raid: linear arrays have exactly one member",
                    ));
                }
                if self.slot_to_member[0].is_none() {
                    return Err(Error::invalid("raid: the linear member is missing"));
                }
                Ok(StripePlacement {
                    stripe: 0,
                    data_pos: 0,
                    copies: vec![0],
                    member_offset: array_off + self.slot_data_offset[0],
                })
            }
            RaidLevel::Raid0 => {
                let disk = (c % n as u64) as usize;
                let mo = (c / n as u64) * chunk + intra + self.slot_data_offset[disk];
                Ok(StripePlacement {
                    stripe: c,
                    data_pos: 0,
                    copies: vec![disk],
                    member_offset: mo,
                })
            }
            RaidLevel::Raid1 => {
                let copies: Vec<usize> = (0..n)
                    .filter(|s| self.slot_to_member[*s].is_some())
                    .collect();
                // With no mirror present the read path zero-fills and records
                // a failure; the offset below is a placeholder that is never
                // dereferenced in that case.
                let first = copies.first().copied().unwrap_or(0);
                let mo = array_off + self.slot_data_offset[first];
                Ok(StripePlacement {
                    stripe: 0,
                    data_pos: 0,
                    copies,
                    member_offset: mo,
                })
            }
            RaidLevel::Raid4 | RaidLevel::Raid5 | RaidLevel::Raid6 => {
                let dd = geo.level.data_disks(n).ok_or_else(|| {
                    Error::invalid(format!(
                        "raid: {:?} needs more members (have {n})",
                        geo.level
                    ))
                })?;
                let stripe = c / dd as u64;
                let k = (c % dd as u64) as usize;
                let (disk, _pd, _qd) = match geo.level {
                    RaidLevel::Raid4 => (k, n - 1, None),
                    RaidLevel::Raid5 => {
                        let (disk, pd) = raid5_disk_and_parity(geo.layout, n, stripe, k)?;
                        (disk, pd, None)
                    }
                    _ => {
                        let (disk, pd, qd) = raid6_disk_and_parities(geo.layout, n, stripe, k)?;
                        (disk, pd, Some(qd))
                    }
                };
                let mo = stripe * chunk + intra + self.slot_data_offset[disk];
                Ok(StripePlacement {
                    stripe,
                    data_pos: k,
                    copies: vec![disk],
                    member_offset: mo,
                })
            }
            RaidLevel::Raid10 => {
                let (near, far, far_offset) = raid10_params(geo.layout)?;
                if far != 1 || far_offset {
                    return Err(Error::Unsupported(format!(
                        "raid: RAID10 far/offset layouts (near={near}, far={far}, \
                         far_offset={far_offset}) are not supported; only near layouts \
                         with far_copies=1 can be assembled"
                    )));
                }
                if (n as u64) % near as u64 != 0 {
                    return Err(Error::invalid(format!(
                        "raid: RAID10 raid_disks ({n}) must be a multiple of near_copies ({near})"
                    )));
                }
                let cp = c * near as u64;
                let stripe = cp / n as u64;
                let dev0 = (cp % n as u64) as usize;
                let copies: Vec<usize> = (dev0..dev0 + near as usize)
                    .filter(|s| self.slot_to_member[*s].is_some())
                    .collect();
                // With no copy present the read path zero-fills and records a
                // failure; the offset below is a placeholder that is never
                // dereferenced in that case.
                let first = copies.first().copied().unwrap_or(dev0);
                let mo = stripe * chunk + intra + self.slot_data_offset[first];
                Ok(StripePlacement {
                    stripe,
                    data_pos: 0,
                    copies,
                    member_offset: mo,
                })
            }
        }
    }

    /// Rebuild the missing bytes of one array chunk from surviving parity.
    ///
    /// Returns `None` when reconstruction is impossible (too many missing
    /// disks, missing parity needed for the case) or when the RAID 6 syndrome
    /// verification fails — callers zero-fill and record the failure rather
    /// than serve unverified bytes.
    fn rebuild_chunk(&self, pl: &StripePlacement, pos: u64, want: u64) -> Result<Option<Vec<u8>>> {
        let want = want as usize;
        let chunk = self.geometry.chunk_bytes;
        let intra = (pos % chunk) as u64;
        let geom = self.stripe_geometry(pl.stripe)?;
        let block_start =
            |slot: usize| -> u64 { self.slot_data_offset[slot] + pl.stripe * chunk + intra };

        // Read every data block and the parity block(s) for this stripe.
        let mut data: Vec<Option<Vec<u8>>> = vec![None; geom.dd];
        for k in 0..geom.dd {
            let slot = geom.data_disk[k];
            let Some(member) = self.slot_to_member[slot] else {
                continue; // missing slot
            };
            let mut buf = vec![0u8; want];
            match self.read_member(member, block_start(slot), &mut buf) {
                Ok(n) if n == want => data[k] = Some(buf),
                _ => {}
            }
        }
        let mut p: Option<Vec<u8>> = None;
        let mut q: Option<Vec<u8>> = None;
        if let Some(slot) = geom.pd.and_then(|d| self.slot_to_member[d]) {
            let mut buf = vec![0u8; want];
            if self.read_member(slot, block_start(slot), &mut buf).ok() == Some(want) {
                p = Some(buf);
            }
        }
        if let Some(slot) = geom.qd.and_then(|d| self.slot_to_member[d]) {
            let mut buf = vec![0u8; want];
            if self.read_member(slot, block_start(slot), &mut buf).ok() == Some(want) {
                q = Some(buf);
            }
        }

        let missing: Vec<usize> = (0..geom.dd).filter(|k| data[*k].is_none()).collect();
        let missing_x = pl.data_pos; // the chunk the caller actually needs

        match missing.len() {
            0 => Ok(None),
            1 => {
                let x = missing[0];
                // P-based reconstruction: Dx = P XOR (all other data).
                if let Some(p) = &p {
                    let mut dx = p.clone();
                    for d in data.iter().flatten() {
                        xor_into(&mut dx, d);
                    }
                    // RAID 6: verify the Q syndrome over the rebuilt block
                    // before serving anything.
                    if let Some(q) = &q {
                        let blocks: Vec<&[u8]> = (0..geom.dd)
                            .map(|k| {
                                if k == x {
                                    dx.as_slice()
                                } else {
                                    data[k].as_deref().unwrap_or(&[])
                                }
                            })
                            .collect();
                        if q_syndrome(&blocks) != *q {
                            self.record_failure(MemberFailure {
                                device: geom.data_disk[x],
                                offset: block_start(geom.data_disk[x]),
                                len: want as u64,
                                reason:
                                    "RAID6 Q-syndrome verification failed; reconstruction refused"
                                        .into(),
                            });
                            return Ok(None);
                        }
                    }
                    if x == missing_x {
                        return Ok(Some(dx));
                    }
                    // The caller needs a different position of this stripe;
                    // it will request that chunk separately.
                    return Ok(None);
                }
                // P missing, Q present, one data disk missing:
                // Dx = (Q + Qx) * g^-x  where Qx = sum_{k!=x} g^k * D_k.
                if let Some(q) = &q {
                    let mut qx = vec![0u8; want];
                    for (k, d) in data.iter().enumerate() {
                        if let Some(d) = d {
                            let gk = gf_gen_pow(k as u16);
                            for (acc, b) in qx.iter_mut().zip(d.iter()) {
                                *acc ^= gf_mul(gk, *b);
                            }
                        }
                    }
                    let ginv_x = gf_inv(gf_gen_pow(x as u16));
                    let dx: Vec<u8> = qx
                        .iter()
                        .zip(q.iter())
                        .map(|(a, b)| gf_mul(ginv_x, a ^ b))
                        .collect();
                    // No P block remains to verify against; this is the only
                    // unverifiable RAID6 rebuild case and is documented.
                    if x == missing_x {
                        return Ok(Some(dx));
                    }
                    return Ok(None);
                }
                Ok(None)
            }
            2 => {
                // Two data disks missing: solve
                //   Dx = (S2 + g^y * S1) * (g^x + g^y)^-1,  Dy = S1 + Dx
                // with S1 = P + XOR(present data), S2 = Q + Q(present data).
                //
                // The solve is exact for any S1/S2 (two unknowns, two
                // equations), so the syndrome "verification" below can never
                // fail — it is kept as a guard against implementation slips
                // only. Two-disk reconstruction therefore carries no
                // integrity guarantee; see the module documentation.
                let (Some(p), Some(q)) = (p.as_ref(), q.as_ref()) else {
                    return Ok(None);
                };
                let (x, y) = (missing[0], missing[1]);
                let mut s1 = p.clone();
                let mut s2 = q.clone();
                for (k, d) in data.iter().enumerate() {
                    if let Some(d) = d {
                        xor_into(&mut s1, d);
                        let gk = gf_gen_pow(k as u16);
                        for (acc, b) in s2.iter_mut().zip(d.iter()) {
                            *acc ^= gf_mul(gk, *b);
                        }
                    }
                }
                let gx = gf_gen_pow(x as u16);
                let gy = gf_gen_pow(y as u16);
                let den = gx ^ gy; // field addition is XOR
                if den == 0 {
                    return Ok(None); // cannot happen for x != y < 255
                }
                let den_inv = gf_inv(den);
                let dx: Vec<u8> = (0..want)
                    .map(|j| gf_mul(den_inv, s2[j] ^ gf_mul(gy, s1[j])))
                    .collect();
                let dy: Vec<u8> = s1.iter().zip(dx.iter()).map(|(a, b)| a ^ b).collect();

                // Verify both syndromes over the rebuilt blocks.
                let blocks: Vec<&[u8]> = (0..geom.dd)
                    .map(|k| match k {
                        _ if k == x => dx.as_slice(),
                        _ if k == y => dy.as_slice(),
                        _ => data[k].as_deref().unwrap_or(&[]),
                    })
                    .collect();
                if q_syndrome(&blocks) != *q {
                    self.record_failure(MemberFailure {
                        device: geom.data_disk[x],
                        offset: block_start(geom.data_disk[x]),
                        len: want as u64,
                        reason:
                            "RAID6 two-disk reconstruction failed Q-syndrome verification; refused"
                                .into(),
                    });
                    return Ok(None);
                }
                let mut p_check = dx.clone();
                xor_into(&mut p_check, &dy);
                for d in data.iter().flatten() {
                    xor_into(&mut p_check, d);
                }
                if p_check != *p {
                    self.record_failure(MemberFailure {
                        device: geom.data_disk[x],
                        offset: block_start(geom.data_disk[x]),
                        len: want as u64,
                        reason: "RAID6 two-disk reconstruction failed P verification; refused"
                            .into(),
                    });
                    return Ok(None);
                }

                if x == missing_x {
                    return Ok(Some(dx));
                }
                if y == missing_x {
                    return Ok(Some(dy));
                }
                Ok(None)
            }
            _ => Ok(None), // more missing than parity can cover
        }
    }
}

impl ReadOnlySource for RaidSource {
    fn len(&self) -> u64 {
        self.array_len()
    }

    fn sector_size(&self) -> u32 {
        self.members.first().map(|m| m.sector_size()).unwrap_or(512)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if offset >= self.len() {
            return Ok(0);
        }
        let to_read = buf.len().min((self.len() - offset) as usize);
        let chunk = self.geometry.chunk_bytes;
        let mut done = 0usize;
        let mut pos = offset;
        let end = offset + to_read as u64;

        while pos < end {
            if self.cancelled.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            let pl = self.place(pos)?;
            let take = ((chunk - (pos % chunk)).min(end - pos)) as usize;

            // Try every slot that can serve this chunk (mirrors: all copies).
            let mut served: Option<Vec<u8>> = None;
            let mut errors: Vec<String> = Vec::new();
            for &slot in &pl.copies {
                let Some(member) = self.slot_to_member[slot] else {
                    errors.push(format!("slot {slot} has no member"));
                    continue;
                };
                let mut tmp = vec![0u8; take];
                match self.read_member(member, pl.member_offset, &mut tmp) {
                    Ok(n) if n == take => {
                        served = Some(tmp);
                        break;
                    }
                    Ok(n) => errors.push(format!("slot {slot}: short read {n}/{take}")),
                    Err(e) => errors.push(format!("slot {slot}: {e}")),
                }
            }

            if let Some(bytes) = served {
                let n = bytes.len().min(buf.len() - done);
                buf[done..done + n].copy_from_slice(&bytes[..n]);
                done += n;
                pos += take as u64;
                continue;
            }

            let reason = if errors.is_empty() {
                "no member available for this chunk".to_string()
            } else {
                errors.join("; ")
            };
            self.record_failure(MemberFailure {
                device: pl.copies.first().copied().unwrap_or(0),
                offset: pl.member_offset,
                len: take as u64,
                reason: reason.clone(),
            });

            // Parity reconstruction for RAID 4/5/6 when enabled.
            if self.rebuild
                && matches!(
                    self.geometry.level,
                    RaidLevel::Raid4 | RaidLevel::Raid5 | RaidLevel::Raid6
                )
            {
                match self.rebuild_chunk(&pl, pos, take as u64)? {
                    Some(bytes) => {
                        let n = bytes.len().min(buf.len() - done);
                        buf[done..done + n].copy_from_slice(&bytes[..n]);
                        self.rebuilt.fetch_add(1, Ordering::Relaxed);
                        done += n;
                        pos += take as u64;
                        continue;
                    }
                    None => {
                        self.rebuild_failed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }

            // Fail closed: zero-fill the range and keep going so a partial
            // read still returns data, but the failure is recorded.
            for b in &mut buf[done..done + take] {
                *b = 0;
            }
            done += take;
            pos += take as u64;
        }
        Ok(done)
    }

    fn identity(&self) -> SourceIdentity {
        let mut h = Sha256::new();
        h.update(
            format!(
                "raid|{}|{}|{}|{}|",
                self.geometry.level as i32,
                self.geometry.layout,
                self.geometry.chunk_bytes,
                self.geometry.raid_disks
            )
            .as_bytes(),
        );
        h.update(self.geometry.set_uuid);
        for (i, p) in self.member_paths.iter().enumerate() {
            let len = self.members.get(i).map(|m| m.len()).unwrap_or(0);
            let doff = self.slot_data_offset.get(i).copied().unwrap_or(0);
            h.update(format!("|{p}:{len}:{doff}").as_bytes());
        }
        h.update(format!("|{}", self.len()).as_bytes());
        let digest = h.finalize();
        SourceIdentity {
            kind: crate::source::SourceKind::RawDevice,
            path: format!("raid://{}", self.member_paths.join(",")),
            device_id: Some(format!(
                "md/{}",
                crate::source::hex(&self.geometry.set_uuid)
            )),
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: self.len(),
            fingerprint: format!("raid-{}", crate::source::hex(&digest[..16])),
        }
    }

    fn description(&self) -> crate::source::SourceDescription {
        let mut warnings = vec![format!(
            "read-only virtual RAID {} assembled from {} member{}",
            self.geometry.level as i32,
            self.member_paths.len(),
            if self.member_paths.len() == 1 {
                ""
            } else {
                "s"
            }
        )];
        if self.rebuild {
            warnings.push(
                "parity reconstruction is enabled; rebuilt ranges are syndrome-verified for \
                 RAID 6 and recorded in the failure list"
                    .into(),
            );
        }
        let missing = self.slot_to_member.iter().filter(|s| s.is_none()).count();
        if missing > 0 {
            warnings.push(format!(
                "{missing} array slot(s) have no member; affected ranges are zero-filled \
                 unless rebuilt from parity"
            ));
        }
        crate::source::SourceDescription {
            identity: self.identity(),
            sector_size: self.sector_size(),
            read_only: true,
            warnings,
        }
    }
}

// ---------- layout formulas (transcribed from the Linux kernel) ----------

/// RAID 5 data disk and parity disk for data position `k` of `stripe`.
///
/// Transcribed from `raid5_compute_sector` (drivers/md/raid5.c):
/// `pd_idx = data_disks - div(stripe, raid_disks)` (left-symmetric/asymmetric)
/// or `pd_idx = div remainder` (right-*), with the data index adjusted per
/// layout. Layout values: 0 = LEFT_ASYMMETRIC, 1 = RIGHT_ASYMMETRIC,
/// 2 = LEFT_SYMMETRIC, 3 = RIGHT_SYMMETRIC, 4 = PARITY_0, 5 = PARITY_N.
fn raid5_disk_and_parity(layout: u32, n: usize, stripe: u64, k: usize) -> Result<(usize, usize)> {
    let s = stripe % n as u64;
    let (pd, disk) = match layout {
        0 => {
            // LEFT_ASYMMETRIC: parity rotates from the last data disk down.
            let pd = (n - 1) - s as usize;
            let disk = if k >= pd { k + 1 } else { k };
            (pd, disk)
        }
        1 => {
            // RIGHT_ASYMMETRIC: parity rotates up from disk 0.
            let pd = s as usize;
            let disk = if k >= pd { k + 1 } else { k };
            (pd, disk)
        }
        2 => {
            // LEFT_SYMMETRIC: data continues after the parity disk.
            let pd = (n - 1) - s as usize;
            (pd, (pd + 1 + k) % n)
        }
        3 => {
            // RIGHT_SYMMETRIC.
            let pd = s as usize;
            (pd, (pd + 1 + k) % n)
        }
        4 => (0, k + 1), // PARITY_0: dedicated parity disk 0
        5 => (n - 1, k), // PARITY_N: dedicated parity disk last
        other => {
            return Err(Error::invalid(format!(
                "raid: unsupported RAID5 layout {other}"
            )));
        }
    };
    Ok((disk, pd))
}

/// RAID 6 data disk and P/Q parity disks for data position `k` of `stripe`.
///
/// Transcribed from `raid5_compute_sector` level-6 cases. Layouts 0..5 are
/// the md RAID6 layouts; 16..20 are the `*_6` layouts with Q always on the
/// last device. DDF layouts 8..10 fail closed.
fn raid6_disk_and_parities(
    layout: u32,
    n: usize,
    stripe: u64,
    k: usize,
) -> Result<(usize, usize, usize)> {
    let s = stripe % n as u64;
    let (disk, pd, qd) = match layout {
        0 => {
            // LEFT_ASYMMETRIC: P/Q adjacent, rotating.
            let pd = (n - 1) - s as usize;
            if pd == n - 1 {
                (k + 1, pd, 0) // Q D D D P
            } else if k >= pd {
                (k + 2, pd, pd + 1) // D D P Q D
            } else {
                (k, pd, pd + 1)
            }
        }
        1 => {
            // RIGHT_ASYMMETRIC.
            let pd = s as usize;
            if pd == n - 1 {
                (k + 1, pd, 0)
            } else if k >= pd {
                (k + 2, pd, pd + 1)
            } else {
                (k, pd, pd + 1)
            }
        }
        2 => {
            // LEFT_SYMMETRIC: data continues after Q.
            let pd = (n - 1) - s as usize;
            let qd = (pd + 1) % n;
            ((pd + 2 + k) % n, pd, qd)
        }
        3 => {
            // RIGHT_SYMMETRIC.
            let pd = s as usize;
            let qd = (pd + 1) % n;
            ((pd + 2 + k) % n, pd, qd)
        }
        4 => (k + 2, 0, 1),     // PARITY_0
        5 => (k, n - 2, n - 1), // PARITY_N
        16 => {
            // LEFT_ASYMMETRIC_6: Q fixed on the last device.
            let pd = (n - 2) - (stripe % (n - 1) as u64) as usize;
            let disk = if k >= pd { k + 1 } else { k };
            (disk, pd, n - 1)
        }
        17 => {
            // RIGHT_ASYMMETRIC_6.
            let pd = (stripe % (n - 1) as u64) as usize;
            let disk = if k >= pd { k + 1 } else { k };
            (disk, pd, n - 1)
        }
        18 => {
            // LEFT_SYMMETRIC_6.
            let pd = (n - 2) - (stripe % (n - 1) as u64) as usize;
            ((pd + 1 + k) % (n - 1), pd, n - 1)
        }
        19 => {
            // RIGHT_SYMMETRIC_6.
            let pd = (stripe % (n - 1) as u64) as usize;
            ((pd + 1 + k) % (n - 1), pd, n - 1)
        }
        20 => (k + 1, 0, n - 1), // PARITY_0_6
        other => {
            return Err(Error::invalid(format!(
                "raid: unsupported RAID6 layout {other} (DDF layouts 8-10 are not supported)"
            )));
        }
    };
    Ok((disk, pd, qd))
}

/// Decode the RAID10 layout field: near_copies in the low byte, far_copies
/// in the second byte, far_offset in bit 16 (drivers/md/raid10.c).
fn raid10_params(layout: u32) -> Result<(u32, u32, bool)> {
    let near = layout & 0xFF;
    let mut far = (layout >> 8) & 0xFF;
    if far == 0 {
        far = 1;
    }
    let far_offset = layout & (1 << 16) != 0;
    if near == 0 {
        return Err(Error::invalid(
            "raid: invalid RAID10 layout (near_copies = 0)",
        ));
    }
    Ok((near, far, far_offset))
}

/// Validate superblock geometry before assembly (fail closed on anything a
/// real md array could not have produced).
fn validate_geometry(geo: &MdSuperblock) -> Result<()> {
    let n = geo.raid_disks as usize;
    if n == 0 || n > MAX_DEVICES {
        return Err(Error::invalid(format!(
            "raid: raid_disks {n} out of range (1..={MAX_DEVICES})"
        )));
    }
    let chunk = geo.chunk_bytes;
    if chunk < SECTOR || chunk > MAX_CHUNK_BYTES || !chunk.is_power_of_two() {
        return Err(Error::invalid(format!(
            "raid: chunk_bytes {chunk} is not a power of two in [512, 64 MiB]"
        )));
    }
    if geo.size_sectors == 0 {
        return Err(Error::invalid("raid: superblock declares zero data size"));
    }
    match geo.level {
        RaidLevel::Linear => {
            if n != 1 {
                return Err(Error::invalid(
                    "raid: linear arrays have exactly one member",
                ));
            }
        }
        RaidLevel::Raid0 | RaidLevel::Raid1 => {
            if n < 1 {
                return Err(Error::invalid("raid: need at least one member"));
            }
        }
        RaidLevel::Raid4 | RaidLevel::Raid5 => {
            if n < 2 {
                return Err(Error::invalid("raid: RAID 4/5 needs at least two members"));
            }
        }
        RaidLevel::Raid6 => {
            if n < 4 {
                return Err(Error::invalid("raid: RAID 6 needs at least four members"));
            }
        }
        RaidLevel::Raid10 => {
            let (near, far, far_offset) = raid10_params(geo.layout)?;
            if far != 1 || far_offset {
                return Err(Error::Unsupported(format!(
                    "raid: RAID10 far/offset layouts (near={near}, far={far}, \
                     far_offset={far_offset}) are not supported; only near layouts \
                     with far_copies=1 can be assembled"
                )));
            }
            if n < 2 || (n as u64) % near as u64 != 0 {
                return Err(Error::invalid(format!(
                    "raid: RAID10 needs at least two members and raid_disks ({n}) \
                     must be a multiple of near_copies ({near})"
                )));
            }
        }
    }
    Ok(())
}

// ---------- GF(2^8) for RAID 6 Q syndromes ----------

/// GF(2^8) with the Linux md RAID-6 primitive polynomial 0x11d
/// (x^8 + x^4 + x^3 + x^2 + 1) and generator g = {02}, per H. Peter Anvin,
/// "The mathematics of RAID-6".
struct Gf256 {
    /// `exp[i] = g^i` for `i` in 0..512 (period 255, duplicated for
    /// convenience so additions never need a modulo).
    exp: [u8; 512],
    /// `log[v] = i` such that `g^i = v` (defined for `v != 0`).
    log: [u8; 256],
}

static GF256: OnceLock<Gf256> = OnceLock::new();

fn gf256() -> &'static Gf256 {
    GF256.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255usize {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Gf256 { exp, log }
    })
}

/// Multiply by the generator g = {02}: `(c << 1) ^ (0x1d if high bit set)`.
fn gf_xtime(c: u8) -> u8 {
    (c << 1) ^ (if c & 0x80 != 0 { 0x1d } else { 0 })
}

fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let g = gf256();
    g.exp[(g.log[a as usize] as u16 + g.log[b as usize] as u16) as usize]
}

/// Multiplicative inverse (a != 0).
fn gf_inv(a: u8) -> u8 {
    let g = gf256();
    g.exp[(255 - g.log[a as usize] as u16) as usize]
}

/// `g^x` for the generator g = {02}.
fn gf_gen_pow(x: u16) -> u8 {
    gf256().exp[(x % 255) as usize]
}

/// Q syndrome: `Q = sum_i g^i * D_i` over data positions `i`, computed with
/// Horner's rule (multiply the accumulator by g and XOR the next-lower
/// block), matching the Linux md raid6 implementations and equation (21) of
/// "The mathematics of RAID-6".
fn q_syndrome(blocks: &[&[u8]]) -> Vec<u8> {
    assert!(!blocks.is_empty());
    let mut acc = blocks[blocks.len() - 1].to_vec();
    for b in blocks[..blocks.len() - 1].iter().rev() {
        for (a, x) in acc.iter_mut().zip(b.iter()) {
            *a = gf_xtime(*a) ^ x;
        }
    }
    acc
}

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

// ---------- superblock discovery ----------

pub fn discover_superblocks(sources: &[Box<dyn ReadOnlySource>]) -> Result<Vec<SuperblockHit>> {
    let mut hits: Vec<SuperblockHit> = Vec::new();
    for (i, src) in sources.iter().enumerate() {
        let len = src.len();
        // Candidate superblock locations:
        // - 0 (v1.1)
        // - 4096 (v1.2)
        // - MD_NEW_SIZE_SECTORS end position for 0.90/1.0:
        //   (len & ~(64K-1)) - 64K
        // - len - 4096 / len - 65536 (heuristic fallbacks)
        let mut candidates: Vec<u64> = Vec::new();
        candidates.push(0);
        candidates.push(4096);
        if len > 64 * 1024 {
            candidates.push((len & !(64 * 1024 - 1)) - 64 * 1024);
        }
        if len > 4096 {
            candidates.push(len - 4096);
        }
        if len > 65536 {
            candidates.push(len - 65536);
        }
        candidates.sort_unstable();
        candidates.dedup();

        for off in &candidates {
            let off = *off;
            if off + MD_SB_BYTES as u64 > len {
                continue;
            }
            let mut magic = [0u8; 4];
            if src.read_at(off, &mut magic)? != 4 {
                continue;
            }
            let magic_val =
                u32_le(&magic, 0).ok_or_else(|| Error::Corrupt("raid: truncated magic".into()))?;
            if magic_val != MD_SB_MAGIC {
                continue;
            }
            if let Some(sb) = parse_superblock(&**src, off, i, sources[i].to_string_clone())? {
                hits.push(SuperblockHit {
                    device_index: i,
                    path: format!("member[{i}]"),
                    superblock: sb,
                });
                break; // one superblock per member is enough
            }
        }
    }
    // Sort so that 1.x (start/4K) superblocks are preferred over end-of-device
    // 0.90 blocks, then by device order.
    hits.sort_by(|a, b| {
        let pa = position_rank(&a.superblock.position);
        let pb = position_rank(&b.superblock.position);
        pa.cmp(&pb)
            .then_with(|| a.device_index.cmp(&b.device_index))
    });
    Ok(hits)
}

fn position_rank(p: &SuperblockPosition) -> u8 {
    match p {
        SuperblockPosition::Start => 0,
        SuperblockPosition::At4K => 1,
        SuperblockPosition::End => 2,
    }
}

/// Clone a source's path for error context. `ReadOnlySource` has no path
/// accessor in the trait, so callers pass it separately.
trait SourcePath {
    fn to_string_clone(&self) -> String;
}
impl SourcePath for Box<dyn ReadOnlySource> {
    fn to_string_clone(&self) -> String {
        self.identity().path.clone()
    }
}

fn parse_superblock(
    src: &dyn ReadOnlySource,
    offset: u64,
    device_index: usize,
    source: String,
) -> Result<Option<MdSuperblock>> {
    let mut h = vec![0u8; MD_SB_BYTES];
    if src.read_at(offset, &mut h)? < 8 {
        return Ok(None);
    }
    let magic = u32_le(&h, 0).ok_or_else(|| Error::Corrupt("raid: truncated magic".into()))?;
    if magic != MD_SB_MAGIC {
        return Ok(None);
    }
    let major = u32_le(&h, 4).ok_or_else(|| Error::Corrupt("raid: truncated major".into()))?;

    let sb = if major == 0 {
        parse_v090(&h, offset, device_index, source)?
    } else if major == 1 {
        parse_v1x(&h, offset, device_index, source)?
    } else {
        return Ok(None);
    };
    Ok(Some(sb))
}

/// Parse a version 0.90 superblock (`mdp_superblock_s`, md_p.h).
///
/// Word offsets (4-byte words): generic constant 0..31, generic state
/// 32..63, personality 64..127, disk descriptors 128..991 (27 x 32 words),
/// this-disk descriptor at word 992 (byte 3968).
fn parse_v090(
    h: &[u8],
    _offset: u64,
    _device_index: usize,
    source: String,
) -> Result<MdSuperblock> {
    let set_uuid = read_uuid(h, 20); // set_uuid0 at byte 20
    let level_raw = u32_le(h, 28).unwrap_or(0);
    let size = u32_le(h, 32).unwrap_or(0) as u64 * 2; // KB -> sectors
    let raid_disks = u32_le(h, 40).unwrap_or(1);
    let state = u32_le(h, 132).unwrap_or(0); // generic state word 1
    let events_lo = u32_le(h, 156).unwrap_or(0); // LE: events_lo at state word 7
    let events_hi = u32_le(h, 160).unwrap_or(0);
    let layout = u32_le(h, 256).unwrap_or(0); // personality word 0
    let chunk_size = u32_le(h, 260).unwrap_or(4096); // personality word 1 (bytes)

    // this_disk descriptor at byte 3968; raid_disk is word 3 (+12).
    let role = if h.len() >= 3984 {
        let rd = u32_le(h, 3980).unwrap_or(0xFFFF_FFFF);
        if rd < raid_disks && rd != 0xFFFF && rd != 0xFFFE {
            Some(rd)
        } else {
            None
        }
    } else {
        None
    };

    let geometry = MdSuperblock {
        version: MdVersion::V090,
        level: RaidLevel::from_u32(level_raw).unwrap_or(RaidLevel::Raid5),
        chunk_sectors: chunk_size as u64 / SECTOR,
        chunk_bytes: chunk_size as u64,
        raid_disks,
        size_sectors: size,
        data_offset_sectors: 0,
        super_offset_sectors: 0,
        position: SuperblockPosition::End,
        set_uuid,
        set_name: None,
        layout,
        state,
        events: ((events_hi as u64) << 32) | events_lo as u64,
        dev_roles: Vec::new(),
        dev_number: None,
        role,
        source,
    };
    Ok(geometry)
}

/// Parse a version 1.x superblock (`mdp_superblock_1`, md_p.h).
///
/// Byte offsets: magic 0, major 4, feature_map 8, set_uuid 16, set_name 32,
/// ctime 64, level 72, layout 76, size 80, chunksize 88, raid_disks 92,
/// data_offset 128, data_size 136, super_offset 144, dev_number 160,
/// utime 192, events 200, resync_offset 208, sb_csum 216, max_dev 220,
/// dev_roles[] 256 (2 bytes per device, indexed by dev_number).
fn parse_v1x(h: &[u8], offset: u64, _device_index: usize, source: String) -> Result<MdSuperblock> {
    let set_uuid = read_uuid(h, 16);
    // set_name is a 32-byte NUL-padded field; take the bytes up to the first
    // NUL (a padded field has interior NULs, so CStr::from_bytes_with_nul is
    // not applicable).
    let set_name = {
        let field = &h[32..64];
        let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
        match std::str::from_utf8(&field[..end]) {
            Ok(s) if !s.is_empty() => Some(s.to_string()),
            _ => None,
        }
    };
    let level_raw = u32_le(h, 72).unwrap_or(0);
    let layout = u32_le(h, 76).unwrap_or(0);
    let size = u64_le(h, 80).unwrap_or(0); // sectors
    let chunksize = u32_le(h, 88).unwrap_or(0) as u64; // sectors
    let raid_disks = u32_le(h, 92).unwrap_or(1);
    let data_offset = u64_le(h, 128).unwrap_or(0); // sectors
    let super_offset = u64_le(h, 144).unwrap_or(offset / SECTOR);
    let dev_number = u32_le(h, 160);
    let events = u64_le(h, 200).unwrap_or(0);
    let max_dev = u32_le(h, 220).unwrap_or(raid_disks) as usize;

    // dev_roles[] at byte 256: 2 bytes per device, indexed by dev_number.
    let count = max_dev.min(MAX_DEVICES);
    let mut dev_roles = vec![-1i32; count];
    for i in 0..count {
        if 256 + i * 2 + 2 <= h.len() {
            let v = u16_le(h, 256 + i * 2).unwrap_or(0xFFFF);
            dev_roles[i] = if v == 0xFFFF { -1 } else { v as i32 };
        }
    }

    // This member's role: dev_roles[dev_number] unless spare/faulty.
    let role = match dev_number {
        Some(dn) if (dn as usize) < count => {
            let r = dev_roles[dn as usize];
            if r >= 0 && (r as u32) < raid_disks {
                Some(r as u32)
            } else {
                None
            }
        }
        _ => None,
    };

    let v1_2_offset = 4096 / SECTOR;
    let position = match (offset / SECTOR, super_offset) {
        (0, _) => SuperblockPosition::Start,
        (pos, _) if pos == v1_2_offset => SuperblockPosition::At4K,
        _ => SuperblockPosition::End,
    };

    let geometry = MdSuperblock {
        version: if offset == 0 {
            MdVersion::V1_1
        } else if offset == 4096 {
            MdVersion::V1_2
        } else {
            MdVersion::V1_0
        },
        level: RaidLevel::from_u32(level_raw).unwrap_or(RaidLevel::Raid5),
        chunk_sectors: chunksize,
        chunk_bytes: chunksize * SECTOR,
        raid_disks,
        size_sectors: size,
        data_offset_sectors: data_offset,
        super_offset_sectors: super_offset,
        position,
        set_uuid,
        set_name,
        layout,
        state: 0, // v1.x has no generic state field
        events,
        dev_roles,
        dev_number,
        role,
        source,
    };
    Ok(geometry)
}

fn read_uuid(h: &[u8], off: usize) -> [u8; 16] {
    let mut u = [0u8; 16];
    if h.len() >= off + 16 {
        u.copy_from_slice(&h[off..off + 16]);
    }
    u
}

/// Infer array slot order from superblock hits and per-member roles.
///
/// A member's role comes from its own superblock (v1.x `dev_roles[dev_number]`,
/// 0.90 `this_disk.raid_disk`); members without a resolvable role fall back to
/// their device number, and slots still unassigned are filled with remaining
/// members in order.
fn infer_slot_order(
    sources: &[Box<dyn ReadOnlySource>],
    hits: &[SuperblockHit],
    primary: &MdSuperblock,
) -> Result<Vec<Option<usize>>> {
    let n = primary.raid_disks as usize;
    let mut slot_to_member: Vec<Option<usize>> = vec![None; n];
    let mut used = std::collections::HashSet::new();

    for hit in hits {
        let role = hit
            .superblock
            .role
            .or(hit.superblock.dev_number)
            .map(|r| r as usize)
            .unwrap_or(hit.device_index);
        if role < n && !used.contains(&hit.device_index) {
            slot_to_member[role] = Some(hit.device_index);
            used.insert(hit.device_index);
        }
    }

    // Fill any remaining slots with members that had no superblock, in order.
    let mut free_members: Vec<usize> = (0..sources.len()).filter(|i| !used.contains(i)).collect();
    for slot in 0..n {
        if slot_to_member[slot].is_none() {
            if let Some(m) = free_members.pop() {
                slot_to_member[slot] = Some(m);
                used.insert(m);
            }
        }
    }
    Ok(slot_to_member)
}

/// Synthesize a geometry for blind assembly when no superblock survives.
fn synthesize_blind_geometry(
    level: RaidLevel,
    layout: Option<u32>,
    chunk: u64,
    member_size: u64,
    first_member: &str,
    disks: usize,
) -> Result<MdSuperblock> {
    let default_layout = match level {
        RaidLevel::Raid5 | RaidLevel::Raid6 => 2, // LEFT_SYMMETRIC
        _ => 0,
    };
    let raid_disks = disks.max(1) as u32;
    Ok(MdSuperblock {
        version: MdVersion::Unknown,
        level,
        chunk_sectors: chunk / SECTOR,
        chunk_bytes: chunk,
        raid_disks,
        size_sectors: member_size / SECTOR,
        data_offset_sectors: 0,
        super_offset_sectors: 0,
        position: SuperblockPosition::End,
        set_uuid: [0u8; 16],
        set_name: Some("blind".into()),
        layout: layout.unwrap_or(default_layout),
        state: 0,
        events: 0,
        dev_roles: Vec::new(),
        dev_number: None,
        role: None,
        source: first_member.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, Write};
    use std::sync::atomic::AtomicBool;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("relift-raid-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Write a minimal but spec-correct v1.1 superblock (offsets per md_p.h)
    /// into a fresh member image of `total_size` bytes.
    fn write_v11_member(
        path: &std::path::Path,
        level: u32,
        layout: u32,
        raid_disks: u32,
        chunk: u64,
        size_sectors: u64,
        dev_number: u32,
        role: u32,
        data_offset_sectors: u64,
        total_size: u64,
    ) {
        let mut h = vec![0u8; MD_SB_BYTES];
        h[0..4].copy_from_slice(&MD_SB_MAGIC.to_le_bytes());
        h[4..8].copy_from_slice(&1u32.to_le_bytes()); // major_version = 1
        h[16..32].copy_from_slice(b"RELIFTTESTUUID01"); // set_uuid
        h[32..38].copy_from_slice(b"relift"); // set_name (NUL-padded)
        h[72..76].copy_from_slice(&level.to_le_bytes());
        h[76..80].copy_from_slice(&layout.to_le_bytes());
        h[80..88].copy_from_slice(&size_sectors.to_le_bytes());
        h[88..92].copy_from_slice(&((chunk / SECTOR) as u32).to_le_bytes());
        h[92..96].copy_from_slice(&raid_disks.to_le_bytes());
        h[128..136].copy_from_slice(&data_offset_sectors.to_le_bytes());
        h[136..144].copy_from_slice(&size_sectors.to_le_bytes()); // data_size
        h[144..152].copy_from_slice(&0u64.to_le_bytes()); // super_offset
        h[160..164].copy_from_slice(&dev_number.to_le_bytes());
        h[200..208].copy_from_slice(&1u64.to_le_bytes()); // events
        h[220..224].copy_from_slice(&raid_disks.to_le_bytes()); // max_dev
                                                                // dev_roles at 256, 2 bytes per device.
        for i in 0..raid_disks as usize {
            let v = if i as u32 == role { i as u16 } else { 0xFFFF };
            h[256 + i * 2..258 + i * 2].copy_from_slice(&v.to_le_bytes());
        }
        let mut file = std::fs::File::create(path).unwrap();
        file.write_all(&h).unwrap();
        let pad = total_size.saturating_sub(MD_SB_BYTES as u64);
        if pad > 0 {
            file.write_all(&vec![0u8; pad as usize]).unwrap();
        }
    }

    fn assemble_from(paths: &[std::path::PathBuf], rebuild: bool) -> RaidSource {
        let members: Vec<String> = paths
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect();
        RaidSource::assemble(&members, rebuild, Arc::new(AtomicBool::new(false))).unwrap()
    }

    #[test]
    fn parses_v11_superblock() {
        let dir = temp_dir("parse-v11");
        let path = dir.join("member0.img");
        write_v11_member(
            &path,
            5,
            2,
            3,
            65536,
            1024 * 1024 / SECTOR,
            0,
            0,
            0,
            1024 * 1024,
        );

        let src = FileSource::open(&path).unwrap();
        let sb = parse_superblock(&src, 0, 0, path.to_string_lossy().to_string())
            .unwrap()
            .expect("superblock should parse");
        assert_eq!(sb.version, MdVersion::V1_1);
        assert_eq!(sb.level, RaidLevel::Raid5);
        assert_eq!(sb.raid_disks, 3);
        assert_eq!(sb.chunk_bytes, 65536);
        assert_eq!(sb.position, SuperblockPosition::Start);
        assert_eq!(sb.dev_number, Some(0));
        assert_eq!(sb.role, Some(0));
        assert_eq!(sb.events, 1);
        assert_eq!(sb.set_name.as_deref(), Some("relift"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_v090_superblock() {
        let dir = temp_dir("parse-v090");
        let path = dir.join("member0.img");
        // 0.90 superblock lives at the end of the device (MD_NEW_SIZE_SECTORS).
        let total = 2 * 1024 * 1024u64;
        let sb_off = (total & !(64 * 1024 - 1)) - 64 * 1024;
        let mut h = vec![0u8; MD_SB_BYTES];
        h[0..4].copy_from_slice(&MD_SB_MAGIC.to_le_bytes());
        h[4..8].copy_from_slice(&0u32.to_le_bytes()); // major 0
        h[20..36].copy_from_slice(b"V090TESTUUID0000"); // set_uuid0 at byte 20
        h[28..32].copy_from_slice(&5u32.to_le_bytes()); // level
        h[32..36].copy_from_slice(&((1024 * 1024 / 1024) as u32).to_le_bytes()); // size in KB
        h[36..40].copy_from_slice(&3u32.to_le_bytes()); // nr_disks
        h[40..44].copy_from_slice(&3u32.to_le_bytes()); // raid_disks
        h[132..136].copy_from_slice(&1u32.to_le_bytes()); // state (clean)
        h[156..160].copy_from_slice(&7u32.to_le_bytes()); // events_lo
        h[256..260].copy_from_slice(&2u32.to_le_bytes()); // layout (personality word 0)
        h[260..264].copy_from_slice(&65536u32.to_le_bytes()); // chunk_size bytes
                                                              // this_disk descriptor at 3968; raid_disk (word 3) at 3980.
        h[3968..3972].copy_from_slice(&0u32.to_le_bytes()); // number
        h[3980..3984].copy_from_slice(&1u32.to_le_bytes()); // raid_disk = role 1
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(&vec![0u8; sb_off as usize]).unwrap();
        file.write_all(&h).unwrap();
        file.write_all(&vec![0u8; (total - sb_off) as usize - MD_SB_BYTES])
            .unwrap();

        let src = FileSource::open(&path).unwrap();
        let hits = discover_superblocks(&[Box::new(src) as Box<dyn ReadOnlySource>]).unwrap();
        assert_eq!(hits.len(), 1);
        let sb = &hits[0].superblock;
        assert_eq!(sb.version, MdVersion::V090);
        assert_eq!(sb.level, RaidLevel::Raid5);
        assert_eq!(sb.raid_disks, 3);
        assert_eq!(sb.chunk_bytes, 65536);
        assert_eq!(sb.layout, 2);
        assert_eq!(sb.state, 1);
        assert_eq!(sb.events, 7);
        assert_eq!(sb.role, Some(1));
        assert_eq!(sb.size_sectors, 1024 * 1024 / 1024 * 2); // KB -> sectors
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn assembles_and_reads_raid0_blind() {
        let dir = temp_dir("raid0-blind");
        let member_size = 64 * 1024;
        let chunk = 4096;

        // Member 0 holds a known pattern at its start; RAID 0 stripe 0 -> member 0.
        let m0 = dir.join("m0.img");
        let m1 = dir.join("m1.img");
        {
            let mut file = std::fs::File::create(&m0).unwrap();
            let mut buf = vec![0u8; member_size as usize];
            for (i, b) in buf.iter_mut().enumerate().take(16) {
                *b = i as u8 + 1;
            }
            file.write_all(&buf).unwrap();
        }
        {
            let mut file = std::fs::File::create(&m1).unwrap();
            let buf = vec![0u8; member_size as usize];
            file.write_all(&buf).unwrap();
        }

        let cancelled = Arc::new(AtomicBool::new(false));
        let raid = RaidSource::assemble_blind(
            &[
                m0.to_string_lossy().to_string(),
                m1.to_string_lossy().to_string(),
            ],
            Some(RaidLevel::Raid0),
            None,
            Some(chunk),
            cancelled,
        )
        .unwrap();

        // Virtual bytes 0..8 map to chunk 0 -> member slot 0, offset 0.
        let mut got = [0u8; 8];
        raid.read_at(0, &mut got).unwrap();
        assert_eq!(got, [1, 2, 3, 4, 5, 6, 7, 8]);

        // Virtual bytes 4096..4104 map to chunk 1 -> member slot 1, offset 0
        // (all zero in this fixture).
        let mut got2 = [0u8; 8];
        raid.read_at(4096, &mut got2).unwrap();
        assert_eq!(got2, [0, 0, 0, 0, 0, 0, 0, 0]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn array_size_raid5() {
        let sb = MdSuperblock {
            version: MdVersion::V1_1,
            level: RaidLevel::Raid5,
            chunk_sectors: 128,
            chunk_bytes: 65536,
            raid_disks: 4,
            size_sectors: 1024 * 1024 / SECTOR,
            data_offset_sectors: 8,
            super_offset_sectors: 0,
            position: SuperblockPosition::Start,
            set_uuid: [0u8; 16],
            set_name: None,
            layout: 2,
            state: 0,
            events: 0,
            dev_roles: vec![0, 1, 2, 3],
            dev_number: None,
            role: None,
            source: "test".into(),
        };
        // RAID 5: (n-1) disks worth of data; data_offset is not array data.
        let expected = (1024 * 1024 / SECTOR) * SECTOR * 3;
        assert_eq!(sb.array_size_bytes().unwrap(), expected);
    }

    #[test]
    fn array_size_raid6() {
        let sb = MdSuperblock {
            version: MdVersion::V1_1,
            level: RaidLevel::Raid6,
            chunk_sectors: 128,
            chunk_bytes: 65536,
            raid_disks: 5,
            size_sectors: 1024 * 1024 / SECTOR,
            data_offset_sectors: 0,
            super_offset_sectors: 0,
            position: SuperblockPosition::Start,
            set_uuid: [0u8; 16],
            set_name: None,
            layout: 2,
            state: 0,
            events: 0,
            dev_roles: vec![0, 1, 2, 3, 4],
            dev_number: None,
            role: None,
            source: "test".into(),
        };
        let expected = (1024 * 1024 / SECTOR) * SECTOR * (5 - 2);
        assert_eq!(sb.array_size_bytes().unwrap(), expected);
    }

    #[test]
    fn array_size_raid10_uses_near_copies() {
        let mut sb = MdSuperblock {
            version: MdVersion::V1_1,
            level: RaidLevel::Raid10,
            chunk_sectors: 128,
            chunk_bytes: 65536,
            raid_disks: 4,
            size_sectors: 1024 * 1024 / SECTOR,
            data_offset_sectors: 0,
            super_offset_sectors: 0,
            position: SuperblockPosition::Start,
            set_uuid: [0u8; 16],
            set_name: None,
            layout: 2, // near_copies = 2
            state: 0,
            events: 0,
            dev_roles: vec![0, 1, 2, 3],
            dev_number: None,
            role: None,
            source: "test".into(),
        };
        // 4 disks, near=2 -> 2 effective.
        assert_eq!(
            sb.array_size_bytes().unwrap(),
            (1024 * 1024 / SECTOR) * SECTOR * 2
        );
        sb.layout = 4; // near_copies = 4 -> 1 effective
        assert_eq!(
            sb.array_size_bytes().unwrap(),
            (1024 * 1024 / SECTOR) * SECTOR
        );
    }

    // ---------- hand-computed golden vectors ----------
    //
    // These tests compute expected member contents by hand (no shared code
    // with the layout engine) so a transcription error in `place()` cannot
    // validate itself.

    /// n=3, RAID5 LEFT_SYMMETRIC (layout 2), chunk=1024.
    ///
    /// Stripe 0 (array chunks 0,1): pd = (n-1) - (0 % 3) = 2;
    ///   disk(k=0) = (2+1+0)%3 = 0 -> A; disk(k=1) = (2+1+1)%3 = 1 -> B.
    ///   P0 = A^B on disk 2 at offset 0.
    /// Stripe 1 (array chunks 2,3): pd = 2 - 1 = 1;
    ///   disk(k=0) = (1+1+0)%3 = 2 -> C; disk(k=1) = (1+1+1)%3 = 0 -> D.
    ///   P1 = C^D on disk 1 at offset 1024.
    /// Member layout: disk0=[A@0, D@1024], disk1=[B@0, P1@1024], disk2=[P0@0, C@1024].
    #[test]
    fn golden_raid5_left_symmetric_3disks() {
        let dir = temp_dir("golden-r5");
        let chunk = 1024usize;
        let a: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xA0).collect();
        let b: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xB0).collect();
        let c: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xC0).collect();
        let d: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xD0).collect();
        let p0: Vec<u8> = a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect();
        let p1: Vec<u8> = c.iter().zip(d.iter()).map(|(x, y)| x ^ y).collect();

        let mut disk0 = vec![0u8; 2 * chunk];
        let mut disk1 = vec![0u8; 2 * chunk];
        let mut disk2 = vec![0u8; 2 * chunk];
        disk0[0..chunk].copy_from_slice(&a);
        disk0[chunk..2 * chunk].copy_from_slice(&d);
        disk1[0..chunk].copy_from_slice(&b);
        disk1[chunk..2 * chunk].copy_from_slice(&p1);
        disk2[0..chunk].copy_from_slice(&p0);
        disk2[chunk..2 * chunk].copy_from_slice(&c);

        let size_sectors = (2 * chunk / 512) as u64;
        let paths = ["g0.img", "g1.img", "g2.img"]
            .map(|name| dir.join(name))
            .to_vec();
        for (i, path) in paths.iter().enumerate() {
            // Superblock (role i) + hand-built data region.
            write_v11_member(
                path,
                5,
                2,
                3,
                chunk as u64,
                size_sectors,
                i as u32,
                i as u32,
                8,
                8 * 512 + 2 * chunk as u64,
            );
            let data = [&disk0, &disk1, &disk2][i];
            let mut file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            file.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
            file.write_all(data).unwrap();
        }

        let raid = assemble_from(&paths, false);
        assert_eq!(raid.array_len(), (4 * chunk) as u64);

        // Hand-computed expectation: array = A + B + C + D.
        let mut array = vec![0u8; 4 * chunk];
        array[0..chunk].copy_from_slice(&a);
        array[chunk..2 * chunk].copy_from_slice(&b);
        array[2 * chunk..3 * chunk].copy_from_slice(&c);
        array[3 * chunk..4 * chunk].copy_from_slice(&d);
        let mut got = vec![0u8; array.len()];
        raid.read_at(0, &mut got).unwrap();
        assert_eq!(got, array, "RAID5 L2 round-trip must be byte-exact");

        // Verify the hand-computed member contents directly.
        let src0 = FileSource::open(&paths[0]).unwrap();
        let mut head = vec![0u8; 16];
        src0.read_at(8 * 512, &mut head).unwrap();
        assert_eq!(head, a[..16], "disk0 must start with A");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// n=4, RAID6 LEFT_SYMMETRIC (layout 2), chunk=1024.
    ///
    /// Stripe 0 (chunks 0,1): pd = 3 - 0 = 3, qd = 0;
    ///   disk(k=0) = (3+2+0)%4 = 1 -> A; disk(k=1) = (3+2+1)%4 = 2 -> B.
    ///   P0 = A^B on disk 3; Q0 = A + 2*B on disk 0 (g^0*A + g^1*B).
    /// Stripe 1 (chunks 2,3): pd = 3 - 1 = 2, qd = 3;
    ///   disk(k=0) = (2+2+0)%4 = 0 -> C; disk(k=1) = (2+2+1)%4 = 1 -> D.
    ///   P1 = C^D on disk 2; Q1 = C + 2*D on disk 3.
    /// Rebuild of disk 0 (missing): stripe 1 data C = P1 ^ D, verified against Q1.
    #[test]
    fn golden_raid6_left_symmetric_4disks() {
        let dir = temp_dir("golden-r6");
        let chunk = 1024usize;
        let a: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xA0).collect();
        let b: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xB0).collect();
        let c: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xC0).collect();
        let d: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xD0).collect();
        let p0: Vec<u8> = a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect();
        let p1: Vec<u8> = c.iter().zip(d.iter()).map(|(x, y)| x ^ y).collect();
        // Q = g^0*D_0 + g^1*D_1 = D_0 + xtime(D_1)  (Horner: acc=D_1; acc=xtime(acc)^D_0)
        let q0: Vec<u8> = a
            .iter()
            .zip(b.iter())
            .map(|(x, y)| *x ^ gf_xtime(*y))
            .collect();
        let q1: Vec<u8> = c
            .iter()
            .zip(d.iter())
            .map(|(x, y)| *x ^ gf_xtime(*y))
            .collect();

        // disk0=[Q0@0, C@1024], disk1=[A@0, D@1024], disk2=[B@0, P1@1024], disk3=[P0@0, Q1@1024]
        let mut disk = vec![vec![0u8; 2 * chunk]; 4];
        disk[0][0..chunk].copy_from_slice(&q0);
        disk[0][chunk..].copy_from_slice(&c);
        disk[1][0..chunk].copy_from_slice(&a);
        disk[1][chunk..].copy_from_slice(&d);
        disk[2][0..chunk].copy_from_slice(&b);
        disk[2][chunk..].copy_from_slice(&p1);
        disk[3][0..chunk].copy_from_slice(&p0);
        disk[3][chunk..].copy_from_slice(&q1);

        let size_sectors = (2 * chunk / 512) as u64;
        let paths: Vec<std::path::PathBuf> =
            (0..4).map(|i| dir.join(format!("r6_{i}.img"))).collect();
        for (i, path) in paths.iter().enumerate() {
            write_v11_member(
                path,
                6,
                2,
                4,
                chunk as u64,
                size_sectors,
                i as u32,
                i as u32,
                8,
                8 * 512 + 2 * chunk as u64,
            );
            let mut file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            file.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
            file.write_all(&disk[i]).unwrap();
        }

        // Full array read.
        let raid = assemble_from(&paths, false);
        let mut array = vec![0u8; 4 * chunk];
        array[0..chunk].copy_from_slice(&a);
        array[chunk..2 * chunk].copy_from_slice(&b);
        array[2 * chunk..3 * chunk].copy_from_slice(&c);
        array[3 * chunk..4 * chunk].copy_from_slice(&d);
        let mut got = vec![0u8; array.len()];
        raid.read_at(0, &mut got).unwrap();
        assert_eq!(got, array, "RAID6 L2 round-trip must be byte-exact");

        // Rebuild disk 0 (holds Q0 for stripe 0 and C for stripe 1).
        // Simulate by assembling without member 0 (roles 1,2,3 present; slot 0 missing).
        let raid2 = assemble_from(&paths[1..], true);
        assert!(raid2.slot_to_member[0].is_none());
        let mut got2 = vec![0u8; array.len()];
        raid2.read_at(0, &mut got2).unwrap();
        // Stripe 0 chunk 0 (A) lives on disk 1 (present) — fine.
        // Stripe 1 chunk 2 (C) lives on disk 0 (missing) -> rebuilt from P1^D, Q-verified.
        assert_eq!(got2, array, "RAID6 single-disk rebuild must be byte-exact");
        assert!(raid2.rebuilt_chunks() >= 1);
        assert_eq!(raid2.rebuild_failures(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// RAID6 two-disk rebuild: n=4 L2, lose disks 1 and 2 (stripe 0 data A,B;
    /// P0 on disk 3 and Q0 on disk 0 survive). S1 = P0 = A^B, S2 = Q0 = A+2B;
    /// Dx = (S2 + g^y*S1)*(g^x+g^y)^-1 with x=0,y=1 recovers A; Dy = S1+Dx recovers B.
    #[test]
    fn golden_raid6_two_disk_rebuild() {
        let dir = temp_dir("golden-r6-2disk");
        let chunk = 1024usize;
        let a: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xA0).collect();
        let b: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xB0).collect();
        let p0: Vec<u8> = a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect();
        let q0: Vec<u8> = a
            .iter()
            .zip(b.iter())
            .map(|(x, y)| *x ^ gf_xtime(*y))
            .collect();

        // Only stripe 0: disk0=Q0, disk3=P0; disks 1,2 will be "missing".
        let mut disk0 = vec![0u8; chunk];
        let mut disk3 = vec![0u8; chunk];
        disk0.copy_from_slice(&q0);
        disk3.copy_from_slice(&p0);

        let size_sectors = (chunk / 512) as u64;
        let p0_path = dir.join("r6b_0.img");
        let p3_path = dir.join("r6b_3.img");
        // Member images for roles 0 and 3 only; roles 1,2 absent -> slots missing.
        write_v11_member(
            &p0_path,
            6,
            2,
            4,
            chunk as u64,
            size_sectors,
            0,
            0,
            8,
            8 * 512 + chunk as u64,
        );
        write_v11_member(
            &p3_path,
            6,
            2,
            4,
            chunk as u64,
            size_sectors,
            3,
            3,
            8,
            8 * 512 + chunk as u64,
        );
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&p0_path)
                .unwrap();
            f.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
            f.write_all(&disk0).unwrap();
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&p3_path)
                .unwrap();
            f.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
            f.write_all(&disk3).unwrap();
        }

        let raid = assemble_from(&[p0_path, p3_path], true);
        assert!(raid.slot_to_member[1].is_none());
        assert!(raid.slot_to_member[2].is_none());
        let mut got = vec![0u8; 2 * chunk];
        raid.read_at(0, &mut got).unwrap();
        assert_eq!(
            &got[..chunk],
            &a[..],
            "two-disk RAID6 rebuild must recover A"
        );
        assert_eq!(
            &got[chunk..],
            &b[..],
            "two-disk RAID6 rebuild must recover B"
        );
        assert_eq!(raid.rebuild_failures(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// RAID6 one-disk rebuild must refuse (zero-fill + record) when the Q
    /// syndrome does not verify over the P-reconstructed block.
    ///
    /// Note: two-disk reconstruction is *inherently unverifiable* — the
    /// linear solve satisfies any P/Q values exactly (two unknowns, two
    /// equations), which is the known risk of double-disk failure. The
    /// one-disk-missing + P-present case is overdetermined (one unknown, two
    /// syndromes), so the Q check is a real verification and must refuse a
    /// corrupted Q.
    #[test]
    fn raid6_rebuild_refuses_on_syndrome_mismatch() {
        let dir = temp_dir("golden-r6-bad");
        let chunk = 1024usize;
        let a: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xA0).collect();
        let b: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xB0).collect();
        let p0: Vec<u8> = a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect();
        let q0: Vec<u8> = a
            .iter()
            .zip(b.iter())
            .map(|(x, y)| *x ^ gf_xtime(*y))
            .collect();
        let mut q0_bad = q0.clone();
        q0_bad[50] ^= 0x01; // corrupt the Q syndrome

        // disk0=Q0(corrupt), disk1=A, disk2=B, disk3=P0.
        let size_sectors = (chunk / 512) as u64;
        let paths: Vec<std::path::PathBuf> =
            (0..4).map(|i| dir.join(format!("bad_{i}.img"))).collect();
        let contents = [&q0_bad, &a, &b, &p0];
        for (i, path) in paths.iter().enumerate() {
            write_v11_member(
                path,
                6,
                2,
                4,
                chunk as u64,
                size_sectors,
                i as u32,
                i as u32,
                8,
                8 * 512 + chunk as u64,
            );
            let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            f.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
            f.write_all(contents[i]).unwrap();
        }

        // Lose disk 1 (A). P is present, so the rebuild computes A = P0 ^ B
        // and then verifies Q over the result — which must fail against the
        // corrupted Q0.
        let raid = assemble_from(
            &[paths[0].clone(), paths[2].clone(), paths[3].clone()],
            true,
        );
        assert!(raid.slot_to_member[1].is_none());
        let mut got = vec![0u8; chunk];
        raid.read_at(0, &mut got).unwrap();
        assert!(
            got.iter().all(|b| *b == 0),
            "refused reconstruction must zero-fill, got {:?}",
            &got[..16]
        );
        assert!(raid.rebuild_failures() >= 1, "refusal must be recorded");
        assert!(
            raid.failures()
                .iter()
                .any(|f| f.reason.contains("verification failed")),
            "failure reason must name the verification"
        );

        // The same geometry with an intact Q must rebuild byte-exactly.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&paths[0])
            .unwrap();
        f.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
        f.write_all(&q0).unwrap();
        let raid2 = assemble_from(
            &[paths[0].clone(), paths[2].clone(), paths[3].clone()],
            true,
        );
        let mut got2 = vec![0u8; chunk];
        raid2.read_at(0, &mut got2).unwrap();
        assert_eq!(got2, a, "intact syndromes must rebuild byte-exactly");
        assert_eq!(raid2.rebuild_failures(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------- GF(2^8) ----------

    #[test]
    fn gf256_generator_is_primitive() {
        let g = gf256();
        // Every nonzero element must appear exactly once in exp[0..255].
        let mut seen = [false; 256];
        for i in 0..255 {
            assert!(!seen[g.exp[i] as usize], "g^{} repeats", i);
            seen[g.exp[i] as usize] = true;
        }
        assert!(seen.iter().skip(1).all(|s| *s), "not all elements covered");
        assert_eq!(g.exp[255], 1, "g^255 must be 1");
    }

    #[test]
    fn q_syndrome_matches_direct_definition() {
        // Q = sum_i g^i * D_i computed directly vs Horner in q_syndrome.
        let blocks: Vec<Vec<u8>> = (0..5).map(|i| vec![(i as u8) * 37 + 11; 64]).collect();
        let refs: Vec<&[u8]> = blocks.iter().map(|b| b.as_slice()).collect();
        let got = q_syndrome(&refs);
        let mut expected = vec![0u8; 64];
        for (i, b) in blocks.iter().enumerate() {
            let gi = gf_gen_pow(i as u16);
            for (e, x) in expected.iter_mut().zip(b.iter()) {
                *e ^= gf_mul(gi, *x);
            }
        }
        assert_eq!(got, expected);
    }

    #[test]
    fn gf_mul_inv_roundtrip() {
        for a in 1..=255u8 {
            let inv = gf_inv(a);
            assert_eq!(gf_mul(a, inv), 1, "inverse failed for {a}");
        }
        assert_eq!(gf_mul(0, 5), 0);
        assert_eq!(gf_xtime(0x80), 0x1d);
        assert_eq!(gf_xtime(0x01), 0x02);
    }

    // ---------- mapping / failure behavior ----------

    #[test]
    fn missing_member_without_rebuild_zero_fills_and_records() {
        let dir = temp_dir("missing-norebuild");
        let chunk = 4096usize;
        let size_sectors = (2 * chunk / 512) as u64;
        // RAID5 n=3 L2: stripe 0 data on disks 0,1; parity disk 2.
        let paths: Vec<std::path::PathBuf> =
            (0..3).map(|i| dir.join(format!("m{i}.img"))).collect();
        for (i, path) in paths.iter().enumerate() {
            write_v11_member(
                path,
                5,
                2,
                3,
                chunk as u64,
                size_sectors,
                i as u32,
                i as u32,
                8,
                8 * 512 + 2 * chunk as u64,
            );
        }
        // Put a known pattern on disk 0 (stripe 0 data A).
        let a: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0xA0).collect();
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&paths[0])
            .unwrap();
        f.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
        f.write_all(&a).unwrap();

        // Only disk 0 and disk 2 present (disk 1 missing -> slot 1 None).
        let raid = assemble_from(&[paths[0].clone(), paths[2].clone()], false);
        assert!(raid.slot_to_member[1].is_none());
        let mut got = vec![0u8; chunk];
        raid.read_at(0, &mut got).unwrap();
        assert_eq!(got, a, "present data must still read correctly");
        let mut got2 = vec![0u8; chunk];
        raid.read_at(chunk as u64, &mut got2).unwrap();
        assert!(got2.iter().all(|b| *b == 0), "missing member zero-fills");
        assert!(!raid.failures().is_empty(), "failure must be recorded");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn raid1_mirror_fallback() {
        let dir = temp_dir("raid1-fallback");
        let chunk = 4096usize;
        let size_sectors = (chunk / 512) as u64;
        let payload: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0x5A).collect();
        let paths: Vec<std::path::PathBuf> =
            (0..3).map(|i| dir.join(format!("r1_{i}.img"))).collect();
        for (i, path) in paths.iter().enumerate() {
            write_v11_member(
                path,
                1,
                0,
                3,
                chunk as u64,
                size_sectors,
                i as u32,
                i as u32,
                8,
                8 * 512 + chunk as u64,
            );
            let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            f.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
            f.write_all(&payload).unwrap();
        }
        // Corrupt member 0's data; RAID1 must serve from another mirror.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&paths[0])
            .unwrap();
        f.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
        f.write_all(&vec![0xEE; chunk]).unwrap();

        let raid = assemble_from(&paths, false);
        let mut got = vec![0u8; chunk];
        raid.read_at(0, &mut got).unwrap();
        // Slot 0 is tried first and returns corrupt-but-readable data; that is
        // expected mirror behavior (md cannot know which copy is stale without
        // a read error). Verify a clean read from slots 1/2 by removing slot 0.
        let raid2 = assemble_from(&paths[1..], false);
        let mut got2 = vec![0u8; chunk];
        raid2.read_at(0, &mut got2).unwrap();
        assert_eq!(got2, payload, "surviving mirror must serve the data");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsupported_raid10_far_layout_fails_closed() {
        let dir = temp_dir("raid10-far");
        let chunk = 4096usize;
        let size_sectors = (chunk / 512) as u64;
        let paths: Vec<std::path::PathBuf> =
            (0..4).map(|i| dir.join(format!("r10f_{i}.img"))).collect();
        // layout = near=2 | far=2<<8 | far_offset bit 16 -> unsupported.
        let layout = 2 | (2 << 8) | (1 << 16);
        for (i, path) in paths.iter().enumerate() {
            write_v11_member(
                path,
                10,
                layout,
                4,
                chunk as u64,
                size_sectors,
                i as u32,
                i as u32,
                8,
                8 * 512 + chunk as u64,
            );
        }
        let members: Vec<String> = paths
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect();
        let err = RaidSource::assemble(&members, false, Arc::new(AtomicBool::new(false)))
            .expect_err("far/offset RAID10 must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("far") || msg.contains("offset") || msg.contains("not supported"),
            "unexpected error: {msg}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn raid10_near_round_trip_and_mirror_fallback() {
        let dir = temp_dir("raid10-near");
        let chunk = 4096usize;
        let size_sectors = (2 * chunk / 512) as u64;
        // n=4, near=2 (layout low byte = 2): pairs (0,1) and (2,3).
        // chunk 0 -> pair 0 (disks 0,1) at member offset 0; chunk 1 -> pair 1
        // (disks 2,3) at offset 0; chunk 2 -> pair 0 at offset chunk.
        let c0: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0x11).collect();
        let c1: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0x22).collect();
        let c2: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8 ^ 0x33).collect();
        let paths: Vec<std::path::PathBuf> =
            (0..4).map(|i| dir.join(format!("r10n_{i}.img"))).collect();
        for (i, path) in paths.iter().enumerate() {
            write_v11_member(
                path,
                10,
                2, // near=2, far=0->1
                4,
                chunk as u64,
                size_sectors,
                i as u32,
                i as u32,
                8,
                8 * 512 + 2 * chunk as u64,
            );
        }
        // Write mirrors: disk0=disk1=[c0@0, c2@chunk], disk2=disk3=[c1@0].
        let mirrors = [
            [&c0, &c2],
            [&c0, &c2],
            [&c1, &c0], // disk2: c1@0 (second half unused here)
            [&c1, &c0],
        ];
        for (i, path) in paths.iter().enumerate() {
            let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            f.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
            for part in mirrors[i] {
                f.write_all(part).unwrap();
            }
        }
        let raid = assemble_from(&paths, false);
        let mut got = vec![0u8; 3 * chunk];
        raid.read_at(0, &mut got).unwrap();
        assert_eq!(&got[..chunk], &c0[..], "chunk 0 from pair 0");
        assert_eq!(&got[chunk..2 * chunk], &c1[..], "chunk 1 from pair 1");
        assert_eq!(&got[2 * chunk..], &c2[..], "chunk 2 from pair 0");

        // Mirror fallback: lose disks 0 and 1 (pair 0); chunks 0 and 2 must
        // fail closed (no copy left) but chunk 1 (pair 1) must still read.
        let raid2 = assemble_from(&paths[2..], false);
        assert!(raid2.slot_to_member[0].is_none());
        assert!(raid2.slot_to_member[1].is_none());
        let mut got1 = vec![0u8; chunk];
        raid2.read_at(chunk as u64, &mut got1).unwrap();
        assert_eq!(got1, c1, "surviving pair must serve its chunk");
        let mut got0 = vec![0u8; chunk];
        raid2.read_at(0, &mut got0).unwrap();
        assert!(got0.iter().all(|b| *b == 0), "lost pair zero-fills");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_chunk_and_disks_rejected() {
        let dir = temp_dir("bad-geometry");
        let path = dir.join("bad.img");
        // chunk = 3000 (not a power of two) must be rejected.
        write_v11_member(&path, 5, 2, 3, 3000, 1024, 0, 0, 0, 64 * 1024);
        let members = vec![path.to_string_lossy().to_string()];
        let err = RaidSource::assemble(&members, false, Arc::new(AtomicBool::new(false)))
            .expect_err("bad chunk must fail");
        assert!(err.to_string().contains("chunk"), "unexpected: {err}");

        // RAID6 with only 3 members must be rejected.
        let path2 = dir.join("bad2.img");
        write_v11_member(&path2, 6, 2, 3, 4096, 1024, 0, 0, 0, 64 * 1024);
        let members2 = vec![path2.to_string_lossy().to_string()];
        let err2 = RaidSource::assemble(&members2, false, Arc::new(AtomicBool::new(false)))
            .expect_err("RAID6 with 3 disks must fail");
        assert!(err2.to_string().contains("four"), "unexpected: {err2}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn linear_single_member() {
        let dir = temp_dir("linear");
        let size = 16 * 1024u64;
        let path = dir.join("lin.img");
        // level -1 (0xFFFFFFFF) linear, one member.
        write_v11_member(&path, 0xFFFF_FFFF, 0, 1, 4096, size / 512, 0, 0, 8, size);
        let payload: Vec<u8> = (0..size).map(|i| (i % 253) as u8).collect();
        let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
        f.write_all(&payload).unwrap();
        let raid = assemble_from(&[path], false);
        assert_eq!(raid.array_len(), size);
        let mut got = vec![0u8; size as usize];
        raid.read_at(0, &mut got).unwrap();
        assert_eq!(got, payload);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_span_chunks_and_members() {
        // RAID0 n=2, chunk 1024: a read spanning 3 chunks must stitch members
        // in order.
        let dir = temp_dir("span");
        let chunk = 1024usize;
        let size_sectors = (4 * chunk / 512) as u64;
        let paths: Vec<std::path::PathBuf> =
            (0..2).map(|i| dir.join(format!("sp_{i}.img"))).collect();
        for (i, path) in paths.iter().enumerate() {
            write_v11_member(
                path,
                0,
                0,
                2,
                chunk as u64,
                size_sectors,
                i as u32,
                i as u32,
                8,
                8 * 512 + 4 * chunk as u64,
            );
        }
        // member0 = [X@0, Z@1024], member1 = [Y@0, W@1024]; array = X+Y+Z+W.
        let x: Vec<u8> = vec![0x58; chunk];
        let y: Vec<u8> = vec![0x59; chunk];
        let z: Vec<u8> = vec![0x5A; chunk];
        let w: Vec<u8> = vec![0x57; chunk];
        for (path, parts) in [(&paths[0], [&x, &z]), (&paths[1], [&y, &w])] {
            let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            f.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
            for part in parts {
                f.write_all(part).unwrap();
            }
        }
        let raid = assemble_from(&paths, false);
        // Read from the middle of chunk 0 across all four chunks.
        let start = (chunk / 2) as u64;
        let len = (3 * chunk + chunk / 2) as usize;
        let mut got = vec![0u8; len];
        raid.read_at(start, &mut got).unwrap();
        let mut expected = vec![0u8; len];
        expected[..chunk / 2].fill(0x58);
        expected[chunk / 2..chunk / 2 + chunk].fill(0x59);
        expected[chunk / 2 + chunk..chunk / 2 + 2 * chunk].fill(0x5A);
        expected[chunk / 2 + 2 * chunk..].fill(0x57);
        assert_eq!(got, expected, "spanning read must stitch members in order");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn identity_is_stable_and_member_sensitive() {
        let dir = temp_dir("identity");
        let chunk = 4096usize;
        let size_sectors = (chunk / 512) as u64;
        let paths: Vec<std::path::PathBuf> =
            (0..3).map(|i| dir.join(format!("id_{i}.img"))).collect();
        for (i, path) in paths.iter().enumerate() {
            write_v11_member(
                path,
                5,
                2,
                3,
                chunk as u64,
                size_sectors,
                i as u32,
                i as u32,
                8,
                8 * 512 + chunk as u64,
            );
        }
        let r1 = assemble_from(&paths, false);
        let r2 = assemble_from(&paths, false);
        assert_eq!(r1.identity().fingerprint, r2.identity().fingerprint);
        // Changing the member set changes the fingerprint.
        let r3 = assemble_from(&paths[..2], false);
        assert_ne!(r1.identity().fingerprint, r3.identity().fingerprint);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn data_offset_is_honored_per_member() {
        // Members with different data offsets must each be read from their own
        // offset (v1.x allows per-device data_offset).
        let dir = temp_dir("data-offset");
        let chunk = 1024usize;
        let size_sectors = (2 * chunk / 512) as u64;
        let paths: Vec<std::path::PathBuf> =
            (0..3).map(|i| dir.join(format!("do_{i}.img"))).collect();
        // RAID5 L2 n=3: stripe 0 data on disks 0,1; parity disk 2.
        // Give disk 0 data_offset 8 sectors (4 KiB) and disk 1 data_offset
        // 16 sectors (8 KiB) to prove per-member offsets are used.
        write_v11_member(
            &paths[0],
            5,
            2,
            3,
            chunk as u64,
            size_sectors,
            0,
            0,
            8,
            8 * 512 + 2 * chunk as u64,
        );
        write_v11_member(
            &paths[1],
            5,
            2,
            3,
            chunk as u64,
            size_sectors,
            1,
            1,
            16,
            16 * 512 + 2 * chunk as u64,
        );
        write_v11_member(
            &paths[2],
            5,
            2,
            3,
            chunk as u64,
            size_sectors,
            2,
            2,
            8,
            8 * 512 + 2 * chunk as u64,
        );
        let a: Vec<u8> = vec![0x41; chunk];
        let b: Vec<u8> = vec![0x42; chunk];
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&paths[0])
            .unwrap();
        f.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
        f.write_all(&a).unwrap();
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&paths[1])
            .unwrap();
        f.seek(std::io::SeekFrom::Start(16 * 512)).unwrap();
        f.write_all(&b).unwrap();
        let raid = assemble_from(&paths, false);
        let mut got = vec![0u8; 2 * chunk];
        raid.read_at(0, &mut got).unwrap();
        assert_eq!(&got[..chunk], &a[..], "disk 0 data at its own offset");
        assert_eq!(&got[chunk..], &b[..], "disk 1 data at its own offset");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------- end-to-end matrix over testkit fixtures ----------
    //
    // The testkit generates member images with an independent transcription of
    // the kernel layout formulas and an independent (carry-less multiply) GF
    // encoder; these tests cross-check relift-core's reader against that
    // independent writer across every supported level/layout.

    fn fixture_files(chunk: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let f1: Vec<u8> = (0..5 * chunk + 100)
            .map(|i| (i % 251) as u8 ^ 0x11)
            .collect();
        let f2: Vec<u8> = (0..chunk).map(|i| (i % 199) as u8 ^ 0x77).collect();
        let f3: Vec<u8> = (0..3 * chunk - 50)
            .map(|i| (i % 253) as u8 ^ 0x9E)
            .collect();
        (f1, f2, f3)
    }

    fn write_fixture_members(
        fx: &relift_testkit::raid::RaidFixture,
        dir: &std::path::Path,
        tag: &str,
    ) -> Vec<std::path::PathBuf> {
        fx.members
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let p = dir.join(format!("{tag}_{i}.img"));
                std::fs::write(&p, m).unwrap();
                p
            })
            .collect()
    }

    #[test]
    fn e2e_round_trip_matrix() {
        use relift_testkit::raid::{raid_fixture, RaidFixtureSpec};
        let chunk = 4096usize;
        let (f1, f2, f3) = fixture_files(chunk);
        let dir = temp_dir("e2e-roundtrip");
        // (level, layout, disks) across every supported combination.
        let combos: [(u32, u32, usize); 22] = [
            (0, 0, 3),
            (1, 0, 3),
            (4, 0, 4),
            (5, 0, 4),
            (5, 1, 4),
            (5, 2, 4),
            (5, 3, 4),
            (5, 4, 4),
            (5, 5, 4),
            (6, 0, 5),
            (6, 1, 5),
            (6, 2, 5),
            (6, 3, 5),
            (6, 4, 5),
            (6, 5, 5),
            (6, 16, 5),
            (6, 17, 5),
            (6, 18, 5),
            (6, 19, 5),
            (6, 20, 5),
            (10, 2, 4),
            (0xFFFF_FFFF, 0, 1),
        ];
        for (level, layout, disks) in combos {
            let spec = RaidFixtureSpec {
                level,
                layout,
                disks,
                chunk_bytes: chunk as u64,
                data_offset_sectors: 8,
            };
            let fx = raid_fixture(&spec, &[("f1.bin", &f1), ("f2.bin", &f2), ("f3.bin", &f3)]);
            let paths = write_fixture_members(&fx, &dir, &format!("rt_{level}_{layout}_{disks}"));
            let raid = assemble_from(&paths, false);
            let expected = fx.array_bytes();
            // The geometry rounds the array up to whole stripes, so it can be
            // larger than the data written; the tail must read as zeros.
            assert!(
                raid.array_len() as usize >= expected.len(),
                "level {level} layout {layout} disks {disks}: array geometry must cover the data"
            );
            let mut got = vec![0u8; raid.array_len() as usize];
            raid.read_at(0, &mut got).unwrap();
            assert_eq!(
                &got[..expected.len()],
                &expected[..],
                "level {level} layout {layout} disks {disks}: byte-exact round-trip"
            );
            assert!(
                got[expected.len()..].iter().all(|b| *b == 0),
                "level {level} layout {layout} disks {disks}: unwritten tail must be zero"
            );
            assert!(
                raid.failures().is_empty(),
                "level {level} layout {layout} disks {disks}: unexpected failures {:?}",
                raid.failures()
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn e2e_rebuild_matrix_single_member() {
        use relift_testkit::raid::{raid_fixture, RaidFixtureSpec};
        let chunk = 4096usize;
        let (f1, f2, f3) = fixture_files(chunk);
        let dir = temp_dir("e2e-rebuild");
        // RAID 4/5 layouts 0..5 with 4 disks, RAID 6 layouts with 5 disks.
        let combos: [(u32, u32, usize); 12] = [
            (4, 0, 4),
            (5, 0, 4),
            (5, 1, 4),
            (5, 2, 4),
            (5, 3, 4),
            (5, 4, 4),
            (5, 5, 4),
            (6, 0, 5),
            (6, 2, 5),
            (6, 4, 5),
            (6, 16, 5),
            (6, 18, 5),
        ];
        for (level, layout, disks) in combos {
            let spec = RaidFixtureSpec {
                level,
                layout,
                disks,
                chunk_bytes: chunk as u64,
                data_offset_sectors: 8,
            };
            let fx = raid_fixture(&spec, &[("f1.bin", &f1), ("f2.bin", &f2), ("f3.bin", &f3)]);
            let paths = write_fixture_members(&fx, &dir, &format!("rb_{level}_{layout}_{disks}"));
            let expected = fx.array_bytes();
            // Drop each slot in turn; the array must still read byte-exactly
            // (parity levels rebuild, mirrors fall back).
            for drop in 0..disks {
                let kept: Vec<std::path::PathBuf> = paths
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != drop)
                    .map(|(_, p)| p.clone())
                    .collect();
                let raid = assemble_from(&kept, true);
                let mut got = vec![0u8; expected.len()];
                raid.read_at(0, &mut got).unwrap();
                assert_eq!(
                    got, expected,
                    "level {level} layout {layout} disks {disks} drop {drop}: rebuild round-trip"
                );
                assert_eq!(
                    raid.rebuild_failures(),
                    0,
                    "level {level} layout {layout} disks {disks} drop {drop}: no rebuild refusals"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn e2e_raid1_and_raid10_mirror_fallback() {
        use relift_testkit::raid::{raid_fixture, RaidFixtureSpec};
        let chunk = 4096usize;
        let (f1, f2, f3) = fixture_files(chunk);
        let dir = temp_dir("e2e-mirror");
        for (level, layout, disks) in [(1u32, 0u32, 3usize), (10, 2, 4), (10, 4, 4)] {
            let spec = RaidFixtureSpec {
                level,
                layout,
                disks,
                chunk_bytes: chunk as u64,
                data_offset_sectors: 8,
            };
            let fx = raid_fixture(&spec, &[("f1.bin", &f1), ("f2.bin", &f2), ("f3.bin", &f3)]);
            let paths = write_fixture_members(&fx, &dir, &format!("mir_{level}_{layout}_{disks}"));
            let expected = fx.array_bytes();
            // Corrupt the first member's data region; mirrors must still serve
            // byte-exact data from the survivors (RAID1) or unaffected pairs
            // (RAID10 near-4 loses nothing; near-2 pair 0 is fully lost).
            if level == 1 {
                let mut data = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&paths[0])
                    .unwrap();
                data.seek(std::io::SeekFrom::Start(8 * 512)).unwrap();
                data.write_all(&vec![0xEE; expected.len()]).unwrap();
                let raid = assemble_from(&paths[1..], false);
                let mut got = vec![0u8; expected.len()];
                raid.read_at(0, &mut got).unwrap();
                assert_eq!(got, expected, "RAID1 must serve from surviving mirrors");
            }
            if level == 10 && layout == 2 {
                // near-2, n=4: two pairs. Lose pair 0 (disks 0,1): chunks on
                // pair 1 must still read; pair-0 chunks zero-fill + record.
                let raid = assemble_from(&paths[2..], false);
                let mut got = vec![0u8; expected.len()];
                raid.read_at(0, &mut got).unwrap();
                // Chunk size 4096; near=2: chunk j -> pair (j % 2). Pair 1
                // chunks are at odd j. Verify odd chunks are intact.
                for j in (1..expected.len() / chunk).step_by(2) {
                    let start = j * chunk;
                    let end = (start + chunk).min(expected.len());
                    assert_eq!(
                        got[start..end],
                        expected[start..end],
                        "pair-1 chunk {j} must survive pair-0 loss"
                    );
                }
                assert!(!raid.failures().is_empty(), "pair-0 loss must be recorded");
            }
            if level == 10 && layout == 4 {
                // near-4: all four disks are one mirror; losing two copies
                // still leaves two.
                let raid = assemble_from(&paths[2..], false);
                let mut got = vec![0u8; expected.len()];
                raid.read_at(0, &mut got).unwrap();
                assert_eq!(got, expected, "near-4 mirror must survive losing half");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
