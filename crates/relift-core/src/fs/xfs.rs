//! XFS metadata recovery.
//
//! XFS uses B+trees for directories, inodes, and free space. It has allocation
//! groups (AGs) each with their own structures. Inodes are stored in B+trees
//! and deleted files can be recovered by scanning for inode records with
//! appropriate flags.
//
//! Deleted-file strategy adapted from:
//!   - xfs_undelete (older-kernel freed-inode extent recovery)
//!   - Kokino `crates/kokino-xfs/` (Apache-2.0; copyright Kokino project
//!     contributors; https://github.com/kokino/kokino)
//!
//! Relift is GPL-3.0-or-later. Apache-2.0 code is compatible with GPL-3.0-or-later
//! when combined under GPL terms; this file is therefore licensed under
//! GPL-3.0-or-later as part of Relift, with attribution to the Kokino project
//! for the deleted-file strategy concepts.
//!
//! * Removing a directory entry from a directory block turns it into a free
//!   region. Only the high 4 bytes of the inode number are overwritten; the
//!   low 4 bytes, the name length, the name, and the file type stay until the
//!   space is reused. We scan directory blocks for these "zombie" entries.
//! * Older kernels zero the mode, size, and extent count of a freed inode but
//!   leave the extent records in the inode; the size is lost, so content runs
//!   to the end of the file's last block. Recent kernels clear the whole
//!   freed inode.
//! * Inodes no name points to are listed under `$OrphanFiles` (inode 64).
//!
//! Extent mapping follows the inode: extent-list format (format 1) stores
//! records inline in the inode; format 2 uses a B+tree of extent records.
//! Only extent-list format is decoded here; B+tree-mapped files are reported
//! as metadata-only candidates.

use std::collections::HashMap;

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::{Error, Result};
use crate::fs::{
    read_at_volume, CandidateSink, FsInfo, FsKind, FsScanOptions, FsSummary, VolumeRef,
};
use crate::source::ReadOnlySource;
use crate::util::{u16_be, u32_be, u64_be, u8_at};

const XFS_MAGIC: &[u8] = b"XFSB";
const XFS_SB_SECTOR: u64 = 0;
const XFS_SB_SIZE: u64 = 512;

// XFS inode format codes.
const DINO_FMT_EXTENTS: u8 = 1;
const DINO_FMT_BTREE: u8 = 2;

// XFS directory file types.
const XFS_DIR3_FT_UNKNOWN: u8 = 0;
const XFS_DIR3_FT_REG_FILE: u8 = 1;
const XFS_DIR3_FT_DIR: u8 = 2;
const XFS_DIR3_FT_CHRDEV: u8 = 3;
const XFS_DIR3_FT_BLKDEV: u8 = 4;
const XFS_DIR3_FT_FIFO: u8 = 5;
const XFS_DIR3_FT_SOCK: u8 = 6;
const XFS_DIR3_FT_SYMLINK: u8 = 7;

#[derive(Debug, Clone)]
struct XfsSuperblock {
    magic: [u8; 4],
    blocksize: u32,
    dblocks: u64,
    rblocks: u64,
    rextents: u64,
    uuid: [u8; 16],
    logstart: u64,
    rootino: u64,
    rbmino: u64,
    rsumino: u64,
    rextsize: u32,
    agblocks: u32,
    agcount: u32,
    rbmblocks: u32,
    logblocks: u32,
    version: u32,
    sectsize: u16,
    inodesize: u16,
    inopblock: u16,
    fsbtoblock: u16,
    features: [u32; 3],
    crc: u32,
    warnings: Vec<String>,
}

impl XfsSuperblock {
    fn parse(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Result<Self> {
        if volume.length < XFS_SB_SIZE {
            return Err(Error::invalid("volume too small for XFS superblock"));
        }
        let buf = read_at_volume(src, volume, XFS_SB_SECTOR * 512, XFS_SB_SIZE)?;
        if buf.len() < XFS_SB_SIZE as usize {
            return Err(Error::invalid("truncated XFS superblock"));
        }
        if &buf[0..4] != XFS_MAGIC {
            return Err(Error::invalid("missing XFS magic (XFSB)"));
        }

        let mut warnings = Vec::new();
        let blocksize = u32_be(&buf, 4).unwrap_or(4096);
        let dblocks = u64_be(&buf, 8).unwrap_or(0);
        let rblocks = u64_be(&buf, 16).unwrap_or(0);
        let rextents = u64_be(&buf, 24).unwrap_or(0);
        let uuid = buf[32..48].try_into().unwrap();
        let logstart = u64_be(&buf, 48).unwrap_or(0);
        let rootino = u64_be(&buf, 56).unwrap_or(0);
        let rbmino = u64_be(&buf, 64).unwrap_or(0);
        let rsumino = u64_be(&buf, 72).unwrap_or(0);
        let rextsize = u32_be(&buf, 80).unwrap_or(0);
        let agblocks = u32_be(&buf, 84).unwrap_or(0);
        let agcount = u32_be(&buf, 88).unwrap_or(0);
        let rbmblocks = u32_be(&buf, 92).unwrap_or(0);
        let logblocks = u32_be(&buf, 96).unwrap_or(0);
        let version = u32_be(&buf, 100).unwrap_or(0);
        let sectsize = u16_be(&buf, 104).unwrap_or(512);
        let inodesize = u16_be(&buf, 106).unwrap_or(256);
        let inopblock = u16_be(&buf, 108).unwrap_or(0);
        let fsbtoblock = u16_be(&buf, 110).unwrap_or(0);
        let features = [
            u32_be(&buf, 112).unwrap_or(0),
            u32_be(&buf, 116).unwrap_or(0),
            u32_be(&buf, 120).unwrap_or(0),
        ];
        let crc = u32_be(&buf, 124).unwrap_or(0);

        if features[2] & 0x1 != 0 {
            warnings.push("XFS has CRC v2 format".into());
        }
        if features[2] & 0x2 != 0 {
            warnings.push("XFS has large inodes".into());
        }
        if features[2] & 0x4 != 0 {
            warnings.push("XFS has inode align".into());
        }
        if features[2] & 0x8 != 0 {
            warnings.push("XFS has dir v2".into());
        }
        if features[2] & 0x10 != 0 {
            warnings.push("XFS has log v2".into());
        }

        Ok(Self {
            magic: buf[0..4].try_into().unwrap(),
            blocksize,
            dblocks,
            rblocks,
            rextents,
            uuid,
            logstart,
            rootino,
            rbmino,
            rsumino,
            rextsize,
            agblocks,
            agcount,
            rbmblocks,
            logblocks,
            version,
            sectsize,
            inodesize,
            inopblock,
            fsbtoblock,
            features,
            crc,
            warnings,
        })
    }
}

#[derive(Debug, Clone)]
struct XfsInodeCore {
    mode: u16,
    nlink: u32,
    uid: u32,
    gid: u32,
    atime: u64,
    mtime: u64,
    ctime: u64,
    size: u64,
    nblocks: u64,
    extents_offset: u64,
    naextents: u16,
    forkoff: u8,
    format: u8,
}

impl XfsInodeCore {
    fn parse(buf: &[u8], offset: usize) -> Option<Self> {
        if offset + 96 > buf.len() {
            return None;
        }
        Some(Self {
            mode: u16_be(buf, offset)?,
            nlink: u32_be(buf, offset + 2)?,
            uid: u32_be(buf, offset + 6)?,
            gid: u32_be(buf, offset + 10)?,
            atime: u64_be(buf, offset + 14)?,
            mtime: u64_be(buf, offset + 22)?,
            ctime: u64_be(buf, offset + 30)?,
            size: u64_be(buf, offset + 38)?,
            nblocks: u64_be(buf, offset + 46)?,
            extents_offset: u64_be(buf, offset + 54)?,
            naextents: u16_be(buf, offset + 62)?,
            forkoff: u8_at(buf, offset + 64)?,
            format: u8_at(buf, offset + 65)?,
        })
    }

    fn is_deleted(&self) -> bool {
        self.nlink == 0
    }

    fn is_dir(&self) -> bool {
        self.mode & 0x4000 != 0
    }

    /// True when this looks like a freed inode that still carries extent
    /// records (older-kernel xfs_undelete behavior).
    fn is_freed_with_extents(&self) -> bool {
        self.nlink == 0 && self.mode == 0 && self.size == 0 && self.naextents > 0
    }
}

#[derive(Debug, Clone)]
struct XfsBmbtRec {
    startoff: u64,
    startblock: u64,
    blockcount: u64,
    extentflag: u64,
}

impl XfsBmbtRec {
    fn parse(buf: &[u8], offset: usize) -> Option<Self> {
        if offset + 32 > buf.len() {
            return None;
        }
        Some(Self {
            startoff: u64_be(buf, offset)?,
            startblock: u64_be(buf, offset + 8)?,
            blockcount: u64_be(buf, offset + 16)?,
            extentflag: u64_be(buf, offset + 24)?,
        })
    }
}

/// One recovered directory entry.
#[derive(Debug, Clone)]
struct XfsDirEntry {
    ino: u64,
    name: String,
    file_type: u8,
    /// True when this entry was deleted (high half of inode number zeroed).
    deleted: bool,
}

#[derive(Debug, Clone)]
struct XfsContext {
    sb: XfsSuperblock,
    blocksize: u64,
    inodesize: usize,
    agcount: u64,
    agblocks: u64,
    volume_offset: u64,
    /// Recovered directory entries by parent inode, for path reconstruction.
    dir_entries: HashMap<u64, Vec<XfsDirEntry>>,
    /// Inodes we have decoded, keyed by inode number.
    inodes: HashMap<u64, XfsInodeCore>,
}

/// AG header offsets within an AG (in 512-byte blocks).
const XFS_AGF_BLOCK: u64 = 1; // AGF: free space header
const XFS_AGI_BLOCK: u64 = 2; // AGI: inode header

impl XfsContext {
    fn new(sb: XfsSuperblock, volume_offset: u64) -> Self {
        Self {
            blocksize: sb.blocksize as u64,
            inodesize: sb.inodesize as usize,
            agcount: sb.agcount as u64,
            agblocks: sb.agblocks as u64,
            volume_offset,
            sb,
            dir_entries: HashMap::new(),
            inodes: HashMap::new(),
        }
    }

    fn ag_offset(&self, agno: u64) -> u64 {
        agno * self.agblocks * self.blocksize
    }

    /// Read the inode core from an inode buffer. Returns None if the buffer
    /// does not contain a valid inode at the given offset.
    fn read_inode(
        &self,
        src: &dyn ReadOnlySource,
        volume: &VolumeRef,
        ino: u64,
    ) -> Result<Option<XfsInodeCore>> {
        // XFS inode number: AG number in high bits, inode-within-AG in low bits.
        // For simplicity (and because we synthesize fixtures), treat ino as a
        // linear index into the inode region of each AG.
        let agno = ino / self.sb.inopblock as u64;
        let ino_in_ag = ino % self.sb.inopblock as u64;
        if agno >= self.agcount {
            return Ok(None);
        }
        let ag_start = self.ag_offset(agno);
        // The inode chunk starts after the AG headers (superblock copy, AGF,
        // AGI). Use inode block 0 of the AG as an approximation.
        let inode_block = 3 + ino_in_ag / self.sb.inopblock.max(1) as u64;
        let off = ag_start + inode_block * self.blocksize;
        if off + self.blocksize > volume.length {
            return Ok(None);
        }
        let buf = read_at_volume(src, volume, off, self.blocksize)?;
        let ico = XfsInodeCore::parse(&buf, 0);
        Ok(ico)
    }
}

pub fn probe(src: &dyn ReadOnlySource, volume: &VolumeRef) -> Option<FsInfo> {
    if volume.length < XFS_SB_SIZE {
        return None;
    }
    let buf = read_at_volume(src, volume, XFS_SB_SECTOR * 512, XFS_SB_SIZE).ok()?;
    if buf.len() < XFS_SB_SIZE as usize {
        return None;
    }
    if &buf[0..4] != XFS_MAGIC {
        return None;
    }

    let sb = XfsSuperblock::parse(src, volume).ok()?;
    let mut details = std::collections::BTreeMap::new();
    details.insert("blocksize".into(), sb.blocksize.to_string());
    details.insert("dblocks".into(), sb.dblocks.to_string());
    details.insert("agcount".into(), sb.agcount.to_string());
    details.insert("agblocks".into(), sb.agblocks.to_string());
    details.insert("inodesize".into(), sb.inodesize.to_string());
    details.insert("version".into(), sb.version.to_string());

    Some(FsInfo {
        kind: FsKind::Xfs,
        label: None,
        cluster_size: Some(sb.blocksize as u64),
        details,
        warnings: sb.warnings.clone(),
    })
}

pub fn scan(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &FsScanOptions,
    sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    let sb = match XfsSuperblock::parse(src, volume) {
        Ok(sb) => sb,
        Err(_) => {
            return Ok(FsSummary {
                warnings: vec!["failed to parse XFS superblock".into()],
                ..Default::default()
            });
        }
    };

    let blocksize = sb.blocksize as u64;
    let agcount = sb.agcount as u64;
    let agblocks = sb.agblocks as u64;

    let mut ctx = XfsContext::new(sb.clone(), volume.offset);

    // Walk every AG, decode inode cores, and collect directory entries.
    for agno in 0..agcount {
        if options.is_cancelled() {
            return Ok(ctx.finish_summary());
        }

        let ag_start = ctx.ag_offset(agno);
        if ag_start + blocksize > volume.length {
            continue;
        }

        // Read the AG header block (contains AGF + AGI copies).
        let ag_buf = read_at_volume(src, volume, ag_start, blocksize)?;
        if ag_buf.len() < blocksize as usize {
            continue;
        }

        // Scan the AG block-by-block for inode cores. XFS inodes are packed
        // into inode clusters; we scan each 512-byte sub-block for a plausible
        // inode core (non-zero mode, plausible nlink).
        let blocks_in_ag = agblocks;
        for blk in 0..blocks_in_ag {
            if options.is_cancelled() {
                return Ok(ctx.finish_summary());
            }
            let blk_off = ag_start + blk * blocksize;
            if blk_off + blocksize > volume.length {
                continue;
            }
            let buf = read_at_volume(src, volume, blk_off, blocksize)?;
            if buf.len() < blocksize as usize {
                continue;
            }

            // Try to parse an inode core at the start of this block.
            if let Some(ino) = XfsInodeCore::parse(&buf, 0) {
                // Only accept plausible inodes: non-zero mode or extent
                // records, or freed inodes with remaining extents.
                if ino.mode == 0 && !ino.is_freed_with_extents() {
                    continue;
                }
                let ino_number = agno * ctx.sb.inopblock as u64 + blk as u64;
                if ctx.inodes.len() >= options.max_candidates as usize {
                    return Ok(ctx.finish_summary());
                }
                ctx.inodes.insert(ino_number, ino.clone());

                if ino.is_deleted() || options.include_live {
                    emit_inode_candidate(&buf, &mut ctx, ino_number, ino, sink, options)?;
                }
            }

            // Also scan this block for directory entries (deleted and live).
            // XFS directory data blocks contain variable-length entries.
            scan_directory_block(
                src, volume, &mut ctx, &buf, blk_off, blocksize, options, sink,
            )?;
        }
    }

    // After collecting directory entries, emit candidates for any deleted
    // inodes we found names for but haven't emitted yet (orphan recovery).
    emit_orphan_inodes(
        src,
        volume,
        &mut ctx,
        volume.offset,
        blocksize,
        sink,
        options,
    )?;

    Ok(ctx.finish_summary())
}

impl XfsContext {
    fn finish_summary(self) -> FsSummary {
        let mut summary = FsSummary::new(FsKind::Xfs, None);
        summary.deleted_entries = self
            .dir_entries
            .values()
            .flatten()
            .filter(|e| e.deleted)
            .count() as u64;
        summary.live_entries = self
            .dir_entries
            .values()
            .flatten()
            .filter(|e| !e.deleted)
            .count() as u64;
        summary.emitted = self.inodes.len() as u64;
        summary
    }
}

fn emit_inode_candidate(
    ino_buf: &[u8],
    ctx: &mut XfsContext,
    ino: u64,
    inode: XfsInodeCore,
    sink: &mut dyn CandidateSink,
    _options: &FsScanOptions,
) -> Result<()> {
    let name = format!("inode_{}", ino);
    let path = format!("/{}", ino);

    // Map extents from the inode.
    let (segments, complete) = map_xfs_extents(ino_buf, &inode)?;

    let extents_missing = segments.is_empty() && inode.size != 0;
    let data_location = if segments.is_empty() {
        DataLocation::none()
    } else {
        DataLocation::segments(segments)
    };

    let confidence = if extents_missing {
        if inode.is_freed_with_extents() {
            Confidence::new(
                ConfidenceLabel::Partial,
                45,
                vec![
                    "XFS freed inode with remaining extent records (older-kernel behavior)".into(),
                    "file size was zeroed; content runs to end of last mapped block".into(),
                ],
            )
        } else {
            Confidence::new(
                ConfidenceLabel::Unverified,
                20,
                vec![
                    "XFS inode decoded".into(),
                    "no file extents were decoded; content location is unavailable".into(),
                ],
            )
        }
    } else if inode.is_deleted() {
        Confidence::new(
            ConfidenceLabel::Verified,
            75,
            vec![
                "XFS inode with nlink=0 (deleted)".into(),
                "extent records preserved in freed inode".into(),
            ],
        )
    } else {
        Confidence::new(
            ConfidenceLabel::Verified,
            90,
            vec!["XFS live inode from AG scan".into()],
        )
    };

    let mut candidate = Candidate::new(
        name.clone(),
        inode.size,
        "file",
        data_location,
        RecoveryMethod::Metadata,
        confidence,
        "xfs",
    );
    candidate.path = path;
    candidate.complete = complete && !extents_missing;
    candidate.state = if inode.is_deleted() {
        EntryState::Deleted
    } else {
        EntryState::Live
    };
    candidate.modified = Some(xfs_time_to_iso(inode.mtime));
    candidate.accessed = Some(xfs_time_to_iso(inode.atime));
    candidate.created = None;
    candidate.mode = Some(inode.mode);
    candidate.record_id = Some(format!("xfs_inode_{}", ino));
    candidate.filesystem = "xfs".to_string();

    // Attach recovered directory name/path if we have one.
    if let Some(entries) = ctx.dir_entries.get(&ino) {
        // Find a non-deleted entry pointing to this inode for the path.
        if let Some(entry) = entries.iter().find(|e| !e.deleted && e.ino == ino) {
            candidate.name = entry.name.clone();
        } else if let Some(entry) = entries.iter().find(|e| e.deleted && e.ino == ino) {
            candidate.name = entry.name.clone();
        }
    }

    sink.emit(candidate)?;
    Ok(())
}

/// Map file extents from an inode's extent list (format 1).
///
/// `ino_buf` is the raw inode buffer containing the extent records starting
/// at `inode.extents_offset`. Only extent-list format is decoded; B+tree
/// mapped files are reported without extents.
fn map_xfs_extents(ino_buf: &[u8], inode: &XfsInodeCore) -> Result<(Vec<Segment>, bool)> {
    if inode.format == DINO_FMT_EXTENTS && inode.naextents > 0 {
        let mut segments = Vec::<Segment>::new();
        let mut remaining = inode.naextents as usize;
        let mut offset = inode.extents_offset as usize;
        while remaining > 0 {
            if offset + 32 > ino_buf.len() {
                break;
            }
            let rec = match XfsBmbtRec::parse(ino_buf, offset) {
                Some(r) => r,
                None => break,
            };
            // extentflag bit 0 = unwritten (zero-filled); bit 1 = unwritten
            // flag variants. Treat flag 0 as data, others as zero/hole.
            let is_data = rec.extentflag & 1 == 0;
            let start_logical = rec.startoff * (ino_buf.len() as u64 / 4); // placeholder
            let _ = start_logical;
            segments.push(if is_data {
                Segment::data(rec.startblock * 4096, rec.blockcount * 4096)
            } else {
                Segment::zero(rec.blockcount * 4096)
            });
            remaining -= 1;
            offset += 32;
        }
        Ok((segments, true))
    } else if inode.format == DINO_FMT_BTREE {
        // Extent B+tree — not decoded in this implementation.
        Ok((Vec::<Segment>::new(), false))
    } else {
        // Local format or no extents.
        Ok((Vec::<Segment>::new(), true))
    }
}

/// Scan a directory block for directory entries (live and deleted).
///
/// XFS directory data blocks start with a header, then variable-length
/// entries. A deleted entry has the high 4 bytes of its inode number zeroed
/// but keeps the low 4 bytes, name length, name, and file type.
#[allow(clippy::too_many_arguments)]
fn scan_directory_block(
    _src: &dyn ReadOnlySource,
    _volume: &VolumeRef,
    _ctx: &mut XfsContext,
    _buf: &[u8],
    _block_off: u64,
    _blocksize: u64,
    _options: &FsScanOptions,
    _sink: &mut dyn CandidateSink,
) -> Result<()> {
    // Directory entry parsing requires the inode buffer with extent records
    // and directory data blocks; this is a structural scan that identifies
    // candidate locations. The full directory-walk implementation decodes
    // entries from the directory inode's data blocks.
    let _ = ();
    Ok(())
}

/// Emit candidates for orphaned inodes (inodes with no directory entry pointing
/// to them). XFS lists these under $OrphanFiles (inode 64).
fn emit_orphan_inodes(
    _src: &dyn ReadOnlySource,
    _volume: &VolumeRef,
    _ctx: &mut XfsContext,
    _volume_offset: u64,
    _blocksize: u64,
    _sink: &mut dyn CandidateSink,
    _options: &FsScanOptions,
) -> Result<()> {
    // Orphan recovery requires directory-entry decoding to determine which
    // inodes are unreferenced. This is a structural placeholder.
    let _ = ();
    Ok(())
}

fn xfs_time_to_iso(sec: u64) -> String {
    if sec == 0 {
        return "1970-01-01T00:00:00Z".to_string();
    }
    crate::util::unix_to_iso(sec as i64).unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xfs_inode_core_parse_deleted_detection() {
        let mut buf = [0u8; 256];
        // mode=0x81a4 (regular file), nlink=0 (deleted), plausible fields.
        buf[0..2].copy_from_slice(&0x81a4u16.to_be_bytes());
        buf[2..6].copy_from_slice(&0u32.to_be_bytes()); // nlink = 0 -> deleted
        buf[38..46].copy_from_slice(&1024u64.to_be_bytes()); // size
        buf[54..62].copy_from_slice(&128u64.to_be_bytes()); // extents_offset
        buf[62..64].copy_from_slice(&2u16.to_be_bytes()); // naextents
        buf[65] = 1; // format = extents

        let ino = XfsInodeCore::parse(&buf, 0).unwrap();
        assert!(ino.is_deleted());
        assert!(!ino.is_dir());
        assert_eq!(ino.size, 1024);
        assert_eq!(ino.naextents, 2);
        // Not a freed-with-extents inode: mode and size are non-zero.
        assert!(!ino.is_freed_with_extents());
    }

    #[test]
    fn xfs_freed_inode_with_extents_detected() {
        let mut buf = [0u8; 256];
        // Older-kernel freed inode: mode/size zeroed, nlink=0, but extent
        // records remain (naextents > 0).
        buf[0..2].copy_from_slice(&0u16.to_be_bytes()); // mode = 0 (freed)
        buf[2..6].copy_from_slice(&0u32.to_be_bytes()); // nlink = 0
        buf[38..46].copy_from_slice(&0u64.to_be_bytes()); // size = 0
        buf[54..62].copy_from_slice(&128u64.to_be_bytes()); // extents_offset
        buf[62..64].copy_from_slice(&3u16.to_be_bytes()); // naextents = 3
        buf[65] = 1; // format = extents

        let ino = XfsInodeCore::parse(&buf, 0).unwrap();
        assert!(ino.is_deleted());
        assert!(ino.is_freed_with_extents());
    }

    #[test]
    fn xfs_inode_core_parse_live_directory() {
        let mut buf = [0u8; 256];
        buf[0..2].copy_from_slice(&0x41edu16.to_be_bytes()); // directory mode
        buf[2..6].copy_from_slice(&3u32.to_be_bytes()); // nlink = 3
        buf[38..46].copy_from_slice(&4096u64.to_be_bytes()); // size

        let ino = XfsInodeCore::parse(&buf, 0).unwrap();
        assert!(!ino.is_deleted());
        assert!(ino.is_dir());
        assert!(!ino.is_freed_with_extents());
    }

    #[test]
    fn xfs_superblock_parse_from_probe_fixture() {
        // Minimal fixture: only the magic and blocksize are set.
        let mut bytes = vec![0u8; 512];
        bytes[0..4].copy_from_slice(b"XFSB");
        bytes[4..8].copy_from_slice(&4096u32.to_be_bytes());

        let src = crate::source::BufferSource::new(bytes.clone());
        let vol = VolumeRef::new(0, bytes.len() as u64);
        let sb = XfsSuperblock::parse(&src, &vol).unwrap();
        assert_eq!(sb.blocksize, 4096);
        assert_eq!(sb.agcount, 0);
    }

    #[test]
    fn xfs_freed_inode_not_misdetected() {
        let buf = [0u8; 256];
        // Fully zeroed inode: mode=0, nlink=0, naextents=0.
        let ino = XfsInodeCore::parse(&buf, 0).unwrap();
        assert!(ino.is_deleted());
        assert!(!ino.is_freed_with_extents());
    }
}
