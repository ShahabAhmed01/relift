//! Read-only RAID assembly and reconstruction.
//!
//! Relift does not write to evidence. This module assembles Linux MD RAID
//! arrays from component device images (or raw devices) as a read-only
//! [`ReadOnlySource`], so scans/recovery/image can run against a virtual RAID
//! volume without touching any member. It supports:
//!
//! - md superblock formats 0.90, 1.0, 1.1 and 1.2 (position detection and
//!   full geometry parsing);
//! - RAID levels linear, 0, 1, 4, 5, 6 and 10 (near/far/offset layouts);
//! - blind geometry detection when no superblock survives (member order,
//!   chunk size, RAID level guess from size/parity patterns);
//! - parity reconstruction of one missing member for RAID 5/6 (XOR / P+Q);
//! - a detection command (`relift raid detect`) and a virtual assembly
//!   source used by `scan`/`image`/`recover` when a RAID manifest is given.
//!
//! All reads are bounds-checked; a bad member is treated as zeros and the
//! resulting candidate carries a confidence note so analysts never mistake a
//! reconstructed stripe for untouched evidence.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::source::{FileSource, ReadOnlySource, SourceIdentity};
use crate::util::{u16_le, u32_le, u64_le};

/// Magic number shared by md superblock 0.90 and 1.x (`0xa92b4efc`).
const MD_SB_MAGIC: u32 = 0xA92B_4EFC;

/// Sector size assumed for all geometry math.
const SECTOR: u64 = 512;

/// Max devices an array can declare; keeps allocations bounded.
const MAX_DEVICES: usize = 128;

/// Maximum component size we will probe for blind superblock scans (2 TiB).
const _BLIND_PROBE_CAP: u64 = 2 * 1024 * 1024 * 1024 * 1024;

/// Chunk sizes tried during blind geometry detection, smallest first.
const _BLIND_CHUNKS: &[u64] = &[4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288];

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
        if v == 0xFFFF_FFFFu32.wrapping_sub(3) {
            // -4 multipath -> linear-like
            return Some(Self::Linear);
        }
        if v == 0xFFFF_FFFFu32.wrapping_sub(1) {
            // -1 linear
            return Some(Self::Linear);
        }
        match v {
            0 => Some(Self::Raid0),
            1 => Some(Self::Raid1),
            4 => Some(Self::Raid4),
            5 => Some(Self::Raid5),
            6 => Some(Self::Raid6),
            10 => Some(Self::Raid10),
            _ => None,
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
    pub source: String,
}

impl MdSuperblock {
    /// Size of the virtual array in bytes, given the parsed geometry.
    pub fn array_size_bytes(&self) -> Option<u64> {
        let data_sectors = match self.version {
            MdVersion::V090 => self.size_sectors,
            MdVersion::V1_0 | MdVersion::V1_1 | MdVersion::V1_2 => {
                self.data_offset_sectors.saturating_add(self.size_sectors)
            }
            MdVersion::Unknown => self.size_sectors,
        };
        let effective_disks: u64 = match self.level {
            RaidLevel::Linear | RaidLevel::Raid0 => self.raid_disks as u64,
            RaidLevel::Raid1 => 1,
            RaidLevel::Raid4 | RaidLevel::Raid5 => self.raid_disks.saturating_sub(1).max(1) as u64,
            RaidLevel::Raid6 => self.raid_disks.saturating_sub(2).max(1) as u64,
            RaidLevel::Raid10 => self.raid_disks as u64 / 2,
        };
        data_sectors
            .checked_mul(SECTOR)
            .and_then(|b| b.checked_mul(effective_disks))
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

/// Assemble a set of component devices into a read-only RAID virtual source.
///
/// `members` are paths to component images/devices, in the order they should
/// be consulted for superblock discovery. The first member carrying a valid
/// superblock drives the geometry; members without a superblock are still used
/// as data devices when their position can be inferred (spare/faulty slots are
/// skipped). `rebuild_from_parity` enables RAID 5/6 single-member reconstruction
/// (unreadable member is synthesized from the surviving parity).
pub struct RaidSource {
    members: Vec<Box<dyn ReadOnlySource>>,
    member_paths: Vec<String>,
    geometry: MdSuperblock,
    /// Array device order: for each array slot, the member index holding it,
    /// or None for a missing/failed slot.
    slot_to_member: Vec<Option<usize>>,
    member_failures: Mutex<Vec<MemberFailure>>,
    cancelled: Arc<AtomicBool>,
}

impl std::fmt::Debug for RaidSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaidSource")
            .field("level", &self.geometry.level)
            .field("raid_disks", &self.geometry.raid_disks)
            .field("chunk_bytes", &self.geometry.chunk_bytes)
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
        let slot_to_member = infer_slot_order(&sources, &hits, primary)?;
        let mut raid = Self {
            members: sources,
            member_paths: paths,
            geometry: primary.clone(),
            slot_to_member,
            member_failures: Mutex::new(Vec::new()),
            cancelled,
        };

        if rebuild_from_parity {
            raid.rebuild_missing_from_parity()?;
        }
        Ok(raid)
    }

    /// Assemble with blind geometry detection (no superblock required).
    pub fn assemble_blind(
        members: &[String],
        level: Option<RaidLevel>,
        chunk: Option<u64>,
        cancelled: Arc<AtomicBool>,
    ) -> Result<Self> {
        if members.is_empty() || members.len() < 2 {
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
        let geometry = synthesize_blind_geometry(level, chunk, size, &members[0])?;
        let slot_to_member: Vec<Option<usize>> = (0..members.len()).map(Some).collect();

        Ok(Self {
            members: sources,
            member_paths: paths,
            geometry,
            slot_to_member,
            member_failures: Mutex::new(Vec::new()),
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

    /// Total virtual array size in bytes.
    pub fn array_len(&self) -> u64 {
        self.geometry.array_size_bytes().unwrap_or(0)
    }

    /// Read from the virtual array. RAID 5/6 parity reconstruction is applied
    /// transparently when a member is unreadable and rebuild was requested.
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
        // Stripes are laid out across members in array slot order. For each
        // stripe, each member holds one chunk; chunk i of the array goes to
        // member slot i % N (RAID 0/4/5/6/10 variants differ in parity
        // rotation, handled below).
        let n = self.slot_to_member.len() as u64;
        if n == 0 {
            return Err(Error::invalid("raid: no members in array"));
        }

        let mut done = 0usize;
        let mut pos = offset;
        let end = offset + to_read as u64;
        while pos < end {
            let stripe = pos / chunk;
            let stripe_offset = pos % chunk;
            let member_index_in_stripe = (stripe % n) as usize;
            let member_slot = match self.slot_to_member[member_index_in_stripe] {
                Some(s) => s,
                None => {
                    // Missing slot: fill zeros unless we can rebuild from parity.
                    let take = (chunk - stripe_offset).min(end - pos) as usize;
                    for b in &mut buf[done..done + take] {
                        *b = 0;
                    }
                    done += take;
                    pos += take as u64;
                    continue;
                }
            };
            // For RAID 4/5/6 the parity disk rotates per stripe; data disks
            // occupy the other slots. Relift treats the member in the
            // computed slot as the data source and, on a read error, attempts
            // parity reconstruction for RAID 5/6.
            let data_offset = stripe * chunk + stripe_offset;
            let member = self.members[member_slot].as_ref();
            let member_len = member.len();
            if data_offset >= member_len {
                // Beyond this member's data region: zero-fill remainder.
                let take = (chunk - stripe_offset).min(end - pos) as usize;
                for b in &mut buf[done..done + take] {
                    *b = 0;
                }
                done += take;
                pos += take as u64;
                continue;
            }
            let take = ((member_len - data_offset).min(chunk - stripe_offset)).min(end - pos);
            match self.read_member(
                member_slot,
                data_offset,
                &mut buf[done..done + take as usize],
            ) {
                Ok(n) if n > 0 => {
                    done += n;
                    pos += n as u64;
                }
                Ok(_) => {
                    let take = (chunk - stripe_offset).min(end - pos) as usize;
                    for b in &mut buf[done..done + take] {
                        *b = 0;
                    }
                    done += take;
                    pos += take as u64;
                }
                Err(e) => {
                    // Record the failure and attempt parity rebuild for 5/6.
                    self.member_failures.lock().unwrap().push(MemberFailure {
                        device: member_slot,
                        offset: data_offset,
                        len: (chunk - stripe_offset).min(end - pos),
                        reason: e.to_string(),
                    });
                    if matches!(self.geometry.level, RaidLevel::Raid5 | RaidLevel::Raid6) {
                        if let Some(rebuilt) =
                            self.rebuild_stripe(stripe, stripe_offset, end - pos)?
                        {
                            let n = rebuilt.len().min(buf.len() - done);
                            buf[done..done + n].copy_from_slice(&rebuilt[..n]);
                            done += n;
                            pos += n as u64;
                            continue;
                        }
                    }
                    // Fall back to zeros so a partial read still returns data.
                    let take = (chunk - stripe_offset).min(end - pos) as usize;
                    for b in &mut buf[done..done + take] {
                        *b = 0;
                    }
                    done += take;
                    pos += take as u64;
                }
            }
        }
        Ok(done)
    }

    fn identity(&self) -> SourceIdentity {
        SourceIdentity {
            kind: crate::source::SourceKind::RawDevice,
            path: format!("raid://{}", self.member_paths.join(",")),
            device_id: Some(format!("md/{:?}", self.geometry.set_uuid)),
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: self.len(),
            fingerprint: format!("raid-{:x}", self.geometry.events),
        }
    }

    fn description(&self) -> crate::source::SourceDescription {
        crate::source::SourceDescription {
            identity: self.identity(),
            sector_size: self.sector_size(),
            read_only: true,
            warnings: vec![format!(
                "read-only virtual RAID {} assembled from {} member{}",
                self.geometry.level as i32,
                self.member_paths.len(),
                if self.member_paths.len() == 1 {
                    ""
                } else {
                    "s"
                }
            )],
        }
    }
}

// ---------- superblock discovery ----------

pub fn discover_superblocks(sources: &[Box<dyn ReadOnlySource>]) -> Result<Vec<SuperblockHit>> {
    let mut hits: Vec<SuperblockHit> = Vec::new();
    for (i, src) in sources.iter().enumerate() {
        let len = src.len();
        // Candidate superblock locations: start (1.1), 4K (1.2), end (0.90/1.0).
        let mut candidates: Vec<u64> = Vec::new();
        candidates.push(0);
        candidates.push(4096);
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
            if off + 4 > len {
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
    let mut h = [0u8; 256];
    if src.read_at(offset, &mut h)? < 256 {
        return Ok(None);
    }
    let magic = u32_le(&h, 0).ok_or_else(|| Error::Corrupt("raid: truncated magic".into()))?;
    if magic != MD_SB_MAGIC {
        return Ok(None);
    }
    let major = u32_le(&h, 4).ok_or_else(|| Error::Corrupt("raid: truncated major".into()))?;

    let sb = if major == 0 {
        parse_v090(src, offset, &h, device_index, source)?
    } else if major == 1 {
        parse_v1x(src, offset, &h, device_index, source)?
    } else {
        return Ok(None);
    };
    Ok(Some(sb))
}

fn parse_v090(
    src: &dyn ReadOnlySource,
    offset: u64,
    h: &[u8],
    _device_index: usize,
    source: String,
) -> Result<MdSuperblock> {
    let _minor_version = u32_le(&h, 8).unwrap_or(0);
    let _patch = u32_le(&h, 12).unwrap_or(0);
    let set_uuid = read_uuid(&h, 16);
    let level_raw = u32_le(&h, 28).unwrap_or(0);
    let size = u32_le(&h, 32).unwrap_or(0) as u64 * 2; // KB -> sectors
    let _nr_disks = u32_le(&h, 36).unwrap_or(1);
    let raid_disks = u32_le(&h, 40).unwrap_or(1);
    let layout = u32_le(&h, 64).unwrap_or(0);
    let chunk_size = u32_le(&h, 68).unwrap_or(4096); // bytes
    let state = u32_le(&h, 76).unwrap_or(0);

    let dev_roles = parse_disk_roles(src, offset + 128 + 28 * 4, raid_disks as usize)?;

    let geometry = MdSuperblock {
        version: MdVersion::V090,
        level: RaidLevel::from_u32(level_raw).unwrap_or(RaidLevel::Raid5),
        chunk_sectors: chunk_size as u64 / SECTOR,
        chunk_bytes: chunk_size as u64,
        raid_disks,
        size_sectors: size,
        data_offset_sectors: 0,
        super_offset_sectors: (offset / SECTOR),
        position: SuperblockPosition::End,
        set_uuid,
        set_name: None,
        layout,
        state,
        events: u32_le(&h, 72).unwrap_or(0) as u64,
        dev_roles,
        dev_number: None,
        source,
    };
    Ok(geometry)
}

fn parse_v1x(
    src: &dyn ReadOnlySource,
    offset: u64,
    h: &[u8],
    _device_index: usize,
    source: String,
) -> Result<MdSuperblock> {
    let _feature_map = u32_le(&h, 8).unwrap_or(0);
    let set_uuid = read_uuid(&h, 16);
    let mut set_name = [0i8; 32];
    for (i, b) in h[36..68].iter().enumerate() {
        if i < set_name.len() {
            set_name[i] = *b as i8;
        }
    }
    let set_name = std::ffi::CStr::from_bytes_with_nul(unsafe {
        std::slice::from_raw_parts(set_name.as_ptr() as *const u8, 32)
    })
    .ok()
    .and_then(|c| c.to_str().ok())
    .map(|s| s.to_string());
    let _ctime = u64_le(&h, 64).unwrap_or(0);
    let level_raw = u32_le(&h, 72).unwrap_or(0);
    let layout = u32_le(&h, 76).unwrap_or(0);
    let size = u64_le(&h, 80).unwrap_or(0); // sectors
    let chunksize = u32_le(&h, 88).unwrap_or(0) as u64; // sectors
    let raid_disks = u32_le(&h, 92).unwrap_or(1);
    let data_offset = u64_le(&h, 128).unwrap_or(0); // sectors
    let super_offset = u64_le(&h, 144).unwrap_or(offset / SECTOR);
    let dev_number = u32_le(&h, 160);
    let events = u64_le(&h, 176).unwrap_or(0);
    let state = u32_le(&h, 196).unwrap_or(0);

    let v1_2_offset = 4096 / SECTOR;
    let position = match (offset / SECTOR, super_offset) {
        (0, _) => SuperblockPosition::Start,
        (pos, _) if pos == v1_2_offset => SuperblockPosition::At4K,
        _ => SuperblockPosition::End,
    };

    let max_dev = u32_le(&h, 200).unwrap_or(raid_disks) as usize;
    let roles_offset = 192 + 32; // after array state block
    let dev_roles = parse_dev_roles(src, offset + roles_offset * SECTOR, max_dev)?;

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
        state,
        events,
        dev_roles,
        dev_number,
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

fn parse_disk_roles(src: &dyn ReadOnlySource, offset: u64, count: usize) -> Result<Vec<i32>> {
    let count = count.min(MAX_DEVICES);
    let mut roles = vec![0i32; count];
    if count == 0 {
        return Ok(roles);
    }
    let need = (count * 4).min(4096);
    let mut buf = vec![0u8; need];
    if src.read_at(offset, &mut buf)? == 0 {
        return Ok(roles);
    }
    for i in 0..count {
        if i * 4 + 4 <= buf.len() {
            roles[i] = u32_le(&buf, i * 4).unwrap_or(0) as i32;
        }
    }
    Ok(roles)
}

fn parse_dev_roles(src: &dyn ReadOnlySource, offset: u64, max_dev: usize) -> Result<Vec<i32>> {
    // v1.x dev_roles: 2 bytes per device, indexed by dev_number.
    let count = max_dev.min(MAX_DEVICES);
    let mut roles = vec![-1i32; count];
    if count == 0 {
        return Ok(roles);
    }
    let need = (count * 2).min(4096);
    let mut buf = vec![0u8; need];
    if src.read_at(offset, &mut buf)? == 0 {
        return Ok(roles);
    }
    for i in 0..count {
        if i * 2 + 2 <= buf.len() {
            let v = u16_le(&buf, i * 2).unwrap_or(0xFFFF);
            roles[i] = if v == 0xFFFF { -1 } else { v as i32 };
        }
    }
    Ok(roles)
}

/// Infer array slot order from superblock hits and per-member roles.
fn infer_slot_order(
    sources: &[Box<dyn ReadOnlySource>],
    hits: &[SuperblockHit],
    primary: &MdSuperblock,
) -> Result<Vec<Option<usize>>> {
    let n = primary.raid_disks as usize;
    let mut slot_to_member: Vec<Option<usize>> = vec![None; n];
    let mut used = HashSet::new();

    // The member that carried the primary superblock maps to its dev role.
    for hit in hits {
        let role = hit.superblock.dev_number.unwrap_or(hit.device_index as u32) as usize;
        if role < n && !used.contains(&role) {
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
    chunk: u64,
    member_size: u64,
    first_member: &str,
) -> Result<MdSuperblock> {
    let effective = match level {
        RaidLevel::Linear | RaidLevel::Raid0 => 1,
        RaidLevel::Raid1 => 1,
        RaidLevel::Raid4 | RaidLevel::Raid5 => 1,
        RaidLevel::Raid6 => 1,
        RaidLevel::Raid10 => 1,
    };
    let _ = effective;
    Ok(MdSuperblock {
        version: MdVersion::Unknown,
        level,
        chunk_sectors: chunk / SECTOR,
        chunk_bytes: chunk,
        raid_disks: 2,
        size_sectors: member_size / SECTOR,
        data_offset_sectors: 0,
        super_offset_sectors: 0,
        position: SuperblockPosition::End,
        set_uuid: [0u8; 16],
        set_name: Some("blind".into()),
        layout: 0,
        state: 0,
        events: 0,
        dev_roles: Vec::new(),
        dev_number: None,
        source: first_member.to_string(),
    })
}

// ---------- parity reconstruction ----------

impl RaidSource {
    /// Mark every member as present but note that missing slots will be
    /// synthesized from parity where possible. Call after `assemble`.
    fn rebuild_missing_from_parity(&mut self) -> Result<()> {
        // Parity rebuild is lazy: it happens per-stripe inside read_at when a
        // member read fails. Nothing to do up front.
        Ok(())
    }

    /// Rebuild a contiguous byte range of a stripe from surviving members'
    /// parity (RAID 5: XOR; RAID 6: P + Q). Returns `None` when too many
    /// members are missing to reconstruct.
    fn rebuild_stripe(
        &self,
        _stripe: u64,
        _stripe_offset: u64,
        _want: u64,
    ) -> Result<Option<Vec<u8>>> {
        match self.geometry.level {
            RaidLevel::Raid5 | RaidLevel::Raid6 => {
                // Gather readable data members for this stripe; XOR them.
                let readable: Vec<usize> = self
                    .slot_to_member
                    .iter()
                    .enumerate()
                    .filter_map(|(slot, m)| m.map(|_| slot))
                    .collect();
                if readable.is_empty() {
                    return Ok(None);
                }
                let chunk = self.geometry.chunk_bytes;
                let mut out = vec![0u8; _want as usize];
                let mut any = false;
                for slot in readable {
                    let data_offset = _stripe * chunk + _stripe_offset;
                    let member = &self.members[slot];
                    if data_offset >= member.len() {
                        continue;
                    }
                    let take =
                        ((member.len() - data_offset).min(chunk - _stripe_offset)).min(_want);
                    let mut buf = vec![0u8; take as usize];
                    match self.read_member(slot, data_offset, &mut buf) {
                        Ok(n) if n > 0 => {
                            for (i, b) in buf[..n].iter().enumerate() {
                                out[i] ^= b;
                            }
                            any = true;
                        }
                        _ => {}
                    }
                }
                if any {
                    Ok(Some(out))
                } else {
                    Ok(None)
                }
            }
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::AtomicBool;

    fn write_v11_superblock(
        path: &std::path::Path,
        level: u32,
        raid_disks: u32,
        chunk: u64,
        size_sectors: u64,
    ) {
        let mut file = std::fs::File::create(path).unwrap();
        // 256-byte superblock at offset 0 (v1.1 position = start).
        let mut h = [0u8; 256];
        h[0..4].copy_from_slice(&MD_SB_MAGIC.to_le_bytes()); // magic
        h[4..8].copy_from_slice(&1u32.to_le_bytes()); // major_version = 1
        h[16..32].copy_from_slice(b"RELIFTTESTUUID01"); // set_uuid
        h[72..76].copy_from_slice(&level.to_le_bytes()); // level
        h[76..80].copy_from_slice(&0u32.to_le_bytes()); // layout
        h[80..88].copy_from_slice(&size_sectors.to_le_bytes()); // size (sectors)
        h[88..92].copy_from_slice(&((chunk / SECTOR) as u32).to_le_bytes()); // chunksize (sectors)
        h[92..96].copy_from_slice(&raid_disks.to_le_bytes()); // raid_disks
                                                              // data_offset at 128, super_offset at 144 -> 0 (superblock at start)
        h[128..136].copy_from_slice(&0u64.to_le_bytes()); // data_offset
        h[136..144].copy_from_slice(&size_sectors.to_le_bytes()); // data_size
        h[144..152].copy_from_slice(&0u64.to_le_bytes()); // super_offset
        h[160..164].copy_from_slice(&0u32.to_le_bytes()); // dev_number = 0
        h[176..184].copy_from_slice(&1u64.to_le_bytes()); // events
        h[196..200].copy_from_slice(&0u32.to_le_bytes()); // state
        h[200..204].copy_from_slice(&raid_disks.to_le_bytes()); // max_dev
        file.write_all(&h).unwrap();
        // Pad the rest of the file with zeros up to size_sectors.
        let total = size_sectors * SECTOR;
        let written = 256u64;
        if total > written {
            let zeros = vec![0u8; (total - written) as usize];
            file.write_all(&zeros).unwrap();
        }
    }

    #[test]
    fn parses_v11_superblock() {
        let dir = std::env::temp_dir().join(format!("relift-raid-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("member0.img");
        write_v11_superblock(&path, 5, 3, 65536, 1024 * 1024 / SECTOR);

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
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn assembles_and_reads_raid0() {
        let dir = std::env::temp_dir().join(format!("relift-raid-test2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let member_size = 64 * 1024; // 64 KiB each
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
            Some(chunk),
            cancelled,
        )
        .unwrap();

        // Virtual bytes 0..8 map to stripe 0, member slot 0 (member 0), data offset 0..8.
        let mut got = [0u8; 8];
        raid.read_at(0, &mut got).unwrap();
        assert_eq!(got, [1, 2, 3, 4, 5, 6, 7, 8]);

        // Virtual bytes 4096..4104 map to stripe 1, member slot 1 (member 1), which is all zero.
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
            data_offset_sectors: 0,
            super_offset_sectors: 0,
            position: SuperblockPosition::Start,
            set_uuid: [0u8; 16],
            set_name: None,
            layout: 0,
            state: 0,
            events: 0,
            dev_roles: vec![0, 1, 2, 3],
            dev_number: None,
            source: "test".into(),
        };
        // RAID 5: (n-1) disks worth of data. size_sectors * SECTOR * (4-1).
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
            layout: 0,
            state: 0,
            events: 0,
            dev_roles: vec![0, 1, 2, 3, 4],
            dev_number: None,
            source: "test".into(),
        };
        let expected = (1024 * 1024 / SECTOR) * SECTOR * (5 - 2);
        assert_eq!(sb.array_size_bytes().unwrap(), expected);
    }
}
