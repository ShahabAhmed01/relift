//! TIFF-based RAW photo fragment reassembly.
//!
//! Camera RAW files (CR2, NEF, ARW, DNG, ORF, PEF, RW2, 3FR, KDC) are TIFF
//! containers: an 8-byte header (`II*\0` / `MM\0*` plus the first-IFD offset),
//! a chain of IFDs (image file directories), and the strip/tile image data the
//! IFD entries reference by offset. Because every strip and tile has an exact
//! `(offset, length)` pair in the directory, a fragmented RAW file's required
//! data extents are known up front from the header alone — the same evidence
//! model the HEIC iloc carver uses.
//!
//! Reassembly model:
//!
//! - [`RawTiffFormat::find_header`] validates the TIFF header and identifies
//!   the vendor from the IFD0 `Make` tag (0x010F), except DNG which is
//!   identified by its mandatory `DNGVersion` tag (0xC614). A file whose
//!   identity cannot be established fails closed — a plain `.tif` is never
//!   reported as a camera RAW format.
//! - The IFD chain is walked inside the header's free range to build the
//!   prefix fragment and to collect every strip/tile/JPEG-interchange extent.
//! - [`RawTiffFormat::attach_range`] only accepts free ranges that overlap a
//!   still-required extent, and terminates the chain once a range covers the
//!   end of the last extent.
//! - [`RawTiffFormat::validate_assembled`] re-assembles the fragments and
//!   re-validates the complete TIFF structure on the joined bytes: IFD chain
//!   integrity, entry sanity, strip/tile array readability, and every extent
//!   landing inside the assembled file. Offset sanity is enforced for the
//!   structure-critical tags (strip/tile offsets and counts, JPEG interchange);
//!   optional metadata whose location cannot be proven across fragments is not
//!   held against the reconstruction.
//! - The vendor identity is re-checked on the assembled bytes, so a generic
//!   TIFF can never be emitted under a RAW format name.
//!
//! Zero or multiple valid chains produce no candidate (fail closed). A
//! successful reconstruction is `likely`, never `verified`.
//!
//! Little-endian (`II*\0`) headers are located by the fast signature scan;
//! big-endian TIFFs are only reached through the byte-wise fallback when no
//! signature is configured. RAW cameras overwhelmingly write little-endian.

use std::fmt;

use crate::error::Result;
use crate::fragment_graph::{
    AttachResult, BlockRange, ContinuationState, FragmentEvidence, FragmentFormat,
    FragmentMetadata, HeaderParseResult, HeaderSignature, SearchBudget, ValidatedFragment,
    ValidationState,
};
use crate::source::ReadOnlySource;

/// TIFF IFD0 `Make` tag (ASCII).
const TAG_MAKE: u16 = 0x010F;
/// Adobe DNG `DNGVersion` tag; its presence identifies a DNG file.
const TAG_DNG_VERSION: u16 = 0xC614;
/// Strip offsets (array of per-strip file offsets).
const TAG_STRIP_OFFSETS: u16 = 0x0111;
/// Strip byte counts (array matching strip offsets).
const TAG_STRIP_BYTE_COUNTS: u16 = 0x0117;
/// Tile offsets.
const TAG_TILE_OFFSETS: u16 = 0x0145;
/// Tile byte counts.
const TAG_TILE_BYTE_COUNTS: u16 = 0x0146;
/// JPEG interchange format offset (used by some compressed RAW/thumbnails).
const TAG_JPEG_IF_OFFSET: u16 = 0x0201;
/// JPEG interchange format length.
const TAG_JPEG_IF_LENGTH: u16 = 0x0202;

/// Maximum IFDs followed in one chain (IFD0, thumbnail IFD, extensions).
const MAX_IFDS: usize = 16;
/// Maximum entries in one IFD (TIFF spec practical limit).
const MAX_IFD_ENTRIES: u64 = 2048;
/// Maximum reconstructed RAW file size.
pub const MAX_RAW_FILE_SIZE: u64 = 512 * 1024 * 1024;
/// Maximum Make string bytes read for identification.
const MAX_MAKE_LEN: u64 = 512;

/// TIFF-based RAW formats with fragment reassembly support.
///
/// Registration order matters only for determinism; each format identifies
/// itself from file content, so the instances are mutually exclusive.
pub const RAW_TIFF_FORMATS: &[&str] = &[
    "dng", "cr2", "nef", "arw", "orf", "pef", "rw2", "3fr", "kdc",
];

/// One parsed 12-byte TIFF IFD entry.
#[derive(Debug, Clone, Copy)]
struct IfdEntry {
    tag: u16,
    type_id: u16,
    count: u64,
    /// Raw 4-byte value/offset field.
    value: [u8; 4],
}

impl IfdEntry {
    fn value_u32(&self, little: bool) -> u64 {
        if little {
            u64::from(u32::from_le_bytes([
                self.value[0],
                self.value[1],
                self.value[2],
                self.value[3],
            ]))
        } else {
            u64::from(u32::from_be_bytes([
                self.value[0],
                self.value[1],
                self.value[2],
                self.value[3],
            ]))
        }
    }
}

/// TIFF byte size of a field type, if valid.
fn type_size(type_id: u16) -> Option<u64> {
    match type_id {
        1 | 2 | 6 | 7 => Some(1),     // BYTE, ASCII, SBYTE, UNDEFINED
        3 | 8 => Some(2),             // SHORT, SSHORT
        4 | 9 | 11 => Some(4),        // LONG, SLONG, FLOAT
        5 | 10 | 12 => Some(8),       // RATIONAL, SRATIONAL, DOUBLE
        13 | 16 | 17 | 18 => Some(4), // IFD, LONG8 (size capped), SLONG8, IFD8
        _ => None,
    }
}

fn read_u16(src: &dyn ReadOnlySource, offset: u64, little: bool) -> Result<Option<u16>> {
    if offset + 2 > src.len() {
        return Ok(None);
    }
    let b = src.read_vec(offset, 2)?;
    Ok(Some(if little {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    }))
}

fn read_u32(src: &dyn ReadOnlySource, offset: u64, little: bool) -> Result<Option<u32>> {
    if offset + 4 > src.len() {
        return Ok(None);
    }
    let b = src.read_vec(offset, 4)?;
    Ok(Some(if little {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }))
}

/// Validate the 8-byte TIFF header at `offset`; return `(little_endian,
/// ifd0_offset_relative)`.
fn read_tiff_header(src: &dyn ReadOnlySource, offset: u64) -> Result<Option<(bool, u64)>> {
    if offset + 8 > src.len() {
        return Ok(None);
    }
    let h = src.read_vec(offset, 8)?;
    let little = match h[0..2] {
        [b'I', b'I'] => true,
        [b'M', b'M'] => false,
        _ => return Ok(None),
    };
    let magic = u16::from_le_bytes([h[2], h[3]]);
    let magic_mm = u16::from_be_bytes([h[2], h[3]]);
    let ok = if little { magic == 42 } else { magic_mm == 42 };
    if !ok {
        return Ok(None);
    }
    let ifd0 = if little {
        u32::from_le_bytes([h[4], h[5], h[6], h[7]])
    } else {
        u32::from_be_bytes([h[4], h[5], h[6], h[7]])
    } as u64;
    // The first IFD must sit after the 8-byte header and inside the source.
    if ifd0 < 8 || offset + ifd0 >= src.len() {
        return Ok(None);
    }
    Ok(Some((little, ifd0)))
}

/// Read one IFD at absolute `ifd_abs`. Returns the entries and the absolute
/// offset of the next IFD (0 = end of chain). Fails closed when the IFD does
/// not fit entirely before `limit`.
fn read_ifd(
    src: &dyn ReadOnlySource,
    ifd_abs: u64,
    little: bool,
    limit: u64,
) -> Result<Option<(Vec<IfdEntry>, u64)>> {
    if ifd_abs + 2 > limit {
        return Ok(None);
    }
    let count = match read_u16(src, ifd_abs, little)? {
        Some(c) => c,
        None => return Ok(None),
    } as u64;
    if count > MAX_IFD_ENTRIES {
        return Ok(None);
    }
    let entries_end = ifd_abs
        .checked_add(2)
        .and_then(|e| e.checked_add(count.saturating_mul(12)))
        .and_then(|e| e.checked_add(4));
    let Some(entries_end) = entries_end else {
        return Ok(None);
    };
    if entries_end > limit || entries_end > src.len() {
        return Ok(None);
    }
    let mut entries = Vec::with_capacity(count as usize);
    for i in 0..count {
        let at = ifd_abs + 2 + i * 12;
        let tag = match read_u16(src, at, little)? {
            Some(t) => t,
            None => return Ok(None),
        };
        let type_id = match read_u16(src, at + 2, little)? {
            Some(t) => t,
            None => return Ok(None),
        };
        if type_size(type_id).is_none() {
            return Ok(None);
        }
        let cnt = match read_u32(src, at + 4, little)? {
            Some(c) => u64::from(c),
            None => return Ok(None),
        };
        if cnt == 0 || cnt > 1 << 24 {
            return Ok(None);
        }
        let value = src.read_vec(at + 8, 4)?;
        entries.push(IfdEntry {
            tag,
            type_id,
            count: cnt,
            value: [value[0], value[1], value[2], value[3]],
        });
    }
    let next = read_u32(src, entries_end - 4, little)?.unwrap_or(0) as u64;
    Ok(Some((entries, next)))
}

/// Read a LONG/SHORT offset-array entry value. Returns absolute offsets when
/// the array lives elsewhere in the file, or the inline values. `base` is the
/// TIFF header start (offsets in the array are relative to it).
fn read_offset_array(
    src: &dyn ReadOnlySource,
    base: u64,
    entry: &IfdEntry,
    little: bool,
    limit: u64,
) -> Result<Option<Vec<u64>>> {
    if entry.type_id != 3 && entry.type_id != 4 {
        return Ok(None);
    }
    let elem = if entry.type_id == 3 { 2u64 } else { 4u64 };
    let total = entry.count.saturating_mul(elem);
    if total == 0 || total > 64 * 1024 * 1024 {
        return Ok(None);
    }
    let data: Vec<u8> = if total <= 4 {
        entry.value[..total as usize].to_vec()
    } else {
        let data_abs = base.saturating_add(entry.value_u32(little));
        if data_abs + total > limit || data_abs + total > src.len() {
            return Ok(None);
        }
        src.read_vec(data_abs, total)?
    };
    let mut out = Vec::with_capacity(entry.count as usize);
    for i in 0..entry.count as usize {
        let v = if elem == 2 {
            let at = i * 2;
            if little {
                u64::from(u16::from_le_bytes([data[at], data[at + 1]]))
            } else {
                u64::from(u16::from_be_bytes([data[at], data[at + 1]]))
            }
        } else {
            let at = i * 4;
            if little {
                u64::from(u32::from_le_bytes([
                    data[at],
                    data[at + 1],
                    data[at + 2],
                    data[at + 3],
                ]))
            } else {
                u64::from(u32::from_be_bytes([
                    data[at],
                    data[at + 1],
                    data[at + 2],
                    data[at + 3],
                ]))
            }
        };
        out.push(v);
    }
    Ok(Some(out))
}

/// Collect the image-data extents `(relative_start, length)` an IFD's entries
/// reference: strips, tiles, or the JPEG interchange region. Returns an empty
/// vec when the IFD carries no image-data reference.
fn collect_ifd_extents(
    src: &dyn ReadOnlySource,
    base: u64,
    entries: &[IfdEntry],
    little: bool,
    limit: u64,
) -> Result<Vec<(u64, u64)>> {
    let mut extents = Vec::new();

    let strip_offsets = entries
        .iter()
        .find(|e| e.tag == TAG_STRIP_OFFSETS)
        .and_then(|e| {
            read_offset_array(src, base, e, little, limit)
                .ok()
                .flatten()
        });
    let strip_counts = entries
        .iter()
        .find(|e| e.tag == TAG_STRIP_BYTE_COUNTS)
        .and_then(|e| {
            read_offset_array(src, base, e, little, limit)
                .ok()
                .flatten()
        });
    if let (Some(offsets), Some(counts)) = (strip_offsets, strip_counts) {
        if offsets.len() == counts.len() && !offsets.is_empty() {
            for (o, c) in offsets.iter().zip(counts.iter()) {
                if *c > 0 {
                    extents.push((*o, *c));
                }
            }
        }
    }

    if extents.is_empty() {
        let tile_offsets = entries
            .iter()
            .find(|e| e.tag == TAG_TILE_OFFSETS)
            .and_then(|e| {
                read_offset_array(src, base, e, little, limit)
                    .ok()
                    .flatten()
            });
        let tile_counts = entries
            .iter()
            .find(|e| e.tag == TAG_TILE_BYTE_COUNTS)
            .and_then(|e| {
                read_offset_array(src, base, e, little, limit)
                    .ok()
                    .flatten()
            });
        if let (Some(offsets), Some(counts)) = (tile_offsets, tile_counts) {
            if offsets.len() == counts.len() && !offsets.is_empty() {
                for (o, c) in offsets.iter().zip(counts.iter()) {
                    if *c > 0 {
                        extents.push((*o, *c));
                    }
                }
            }
        }
    }

    if extents.is_empty() {
        if let Some(je) = entries.iter().find(|e| e.tag == TAG_JPEG_IF_OFFSET) {
            if let Some(jl) = entries.iter().find(|e| e.tag == TAG_JPEG_IF_LENGTH) {
                let off = if je.type_id == 4 {
                    je.value_u32(little)
                } else {
                    0
                };
                let len = if jl.type_id == 4 || jl.type_id == 3 {
                    if jl.count == 1 && jl.type_id == 3 {
                        jl.value_u32(little) & 0xFFFF
                    } else if jl.type_id == 4 {
                        jl.value_u32(little)
                    } else {
                        0
                    }
                } else {
                    0
                };
                if off > 0 && len > 0 {
                    extents.push((off, len));
                }
            }
        }
    }

    Ok(extents)
}

/// `(ifd_end_absolute, extents_relative, ifd_count, chain_complete)`.
type IfdChainWalk = (u64, Vec<(u64, u64)>, usize, bool);

/// Walk the IFD chain from the header, collecting every image-data extent.
/// Returns `(ifd_end_absolute, extents_relative, ifd_count, chain_complete)`
/// where `chain_complete` means the chain terminated (next offset = 0) within
/// `limit`.
fn walk_chain(
    src: &dyn ReadOnlySource,
    base: u64,
    little: bool,
    ifd0_rel: u64,
    limit: u64,
) -> Result<Option<IfdChainWalk>> {
    let mut ifd_rel = ifd0_rel;
    let mut extents = Vec::new();
    let mut ifd_count = 0usize;
    let mut ifd_end = base;

    for _ in 0..MAX_IFDS {
        let ifd_abs = base.saturating_add(ifd_rel);
        let (entries, next) = match read_ifd(src, ifd_abs, little, limit)? {
            Some(v) => v,
            None => return Ok(None),
        };
        ifd_count += 1;
        let next_end = ifd_abs + 2 + entries.len() as u64 * 12 + 4;
        ifd_end = next_end;

        let mut ifd_extents = collect_ifd_extents(src, base, &entries, little, limit)?;
        // Sanity: extents must stay inside the reconstructed size bound.
        if ifd_extents
            .iter()
            .any(|(o, l)| o.saturating_add(*l) > MAX_RAW_FILE_SIZE)
        {
            return Ok(None);
        }
        extents.append(&mut ifd_extents);

        if next == 0 {
            return Ok(Some((ifd_end, extents, ifd_count, true)));
        }
        if next <= ifd_rel {
            // Backward or self-referencing next offset: loop or corruption.
            return Ok(None);
        }
        ifd_rel = next;
        if base.saturating_add(ifd_rel) >= limit {
            return Ok(Some((ifd_end, extents, ifd_count, false)));
        }
    }
    Ok(Some((ifd_end, extents, ifd_count, false)))
}

/// Identify the RAW vendor of a TIFF file at `offset` from its IFD0 tags.
/// Returns the registered format name or `None` when the identity cannot be
/// established (fail closed: plain TIFFs are never reported as RAW).
fn tiff_identity(src: &dyn ReadOnlySource, offset: u64) -> Result<Option<&'static str>> {
    let Some((little, ifd0_rel)) = read_tiff_header(src, offset)? else {
        return Ok(None);
    };
    let ifd_abs = offset.saturating_add(ifd0_rel);
    if ifd_abs + 2 > src.len() {
        return Ok(None);
    }
    let count = match read_u16(src, ifd_abs, little)? {
        Some(c) => c,
        None => return Ok(None),
    } as u64;
    if count == 0 || count > MAX_IFD_ENTRIES {
        return Ok(None);
    }
    let entries_end = ifd_abs + 2 + count * 12;
    if entries_end + 4 > src.len() {
        return Ok(None);
    }

    let mut has_dng_version = false;
    let mut make: Option<IfdEntry> = None;
    for i in 0..count {
        let at = ifd_abs + 2 + i * 12;
        let tag = read_u16(src, at, little)?.unwrap_or(0xFFFF);
        if tag == TAG_DNG_VERSION {
            has_dng_version = true;
        } else if tag == TAG_MAKE && make.is_none() {
            let type_id = read_u16(src, at + 2, little)?.unwrap_or(0);
            let cnt = read_u32(src, at + 4, little)?.unwrap_or(0);
            let value = src.read_vec(at + 8, 4)?;
            if type_id == 2 && cnt >= 1 && u64::from(cnt) <= MAX_MAKE_LEN {
                make = Some(IfdEntry {
                    tag,
                    type_id,
                    count: u64::from(cnt),
                    value: [value[0], value[1], value[2], value[3]],
                });
            }
        }
        if has_dng_version && make.is_some() {
            break;
        }
    }

    if has_dng_version {
        return Ok(Some("dng"));
    }

    let Some(make_entry) = make else {
        return Ok(None);
    };
    let make_len = make_entry.count.min(MAX_MAKE_LEN);
    let raw = if make_entry.count <= 4 {
        make_entry.value[..make_len as usize].to_vec()
    } else {
        let data_abs = offset.saturating_add(make_entry.value_u32(little));
        if data_abs + make_len > src.len() {
            return Ok(None);
        }
        src.read_vec(data_abs, make_len)?
    };
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let text = String::from_utf8_lossy(&raw[..end]);
    Ok(make_to_format(&text))
}

/// Map an IFD0 `Make` string to a registered RAW format name.
fn make_to_format(make: &str) -> Option<&'static str> {
    let cleaned: String = make.chars().filter(|c| !c.is_control()).collect();
    let m = cleaned.trim().to_uppercase();
    if m.starts_with("CANON") {
        Some("cr2")
    } else if m.starts_with("NIKON") {
        Some("nef")
    } else if m.starts_with("SONY") {
        Some("arw")
    } else if m.starts_with("OLYMPUS") || m.starts_with("OM SYSTEM") || m.starts_with("OM DIGITAL")
    {
        Some("orf")
    } else if m.starts_with("PENTAX") || m.starts_with("ASAHI PENTAX") {
        Some("pef")
    } else if m.starts_with("PANASONIC") {
        Some("rw2")
    } else if m.starts_with("PHASE ONE") || m.starts_with("HASSELBLAD") {
        Some("3fr")
    } else if m.starts_with("EASTMAN") || m == "KODAK" {
        Some("kdc")
    } else {
        None
    }
}

/// TIFF-based RAW format implementation for the fragment graph. One instance
/// per registered format name; each instance only claims files whose content
/// identifies as that format.
#[derive(Debug, Clone)]
pub struct RawTiffFormat {
    name: &'static str,
}

impl RawTiffFormat {
    /// Create a carver for one registered RAW format name.
    pub fn new(name: &'static str) -> Self {
        Self { name }
    }

    /// All registered TIFF-based RAW formats as trait objects, ready for the
    /// fragment graph wiring.
    pub fn all() -> Vec<Box<dyn FragmentFormat>> {
        RAW_TIFF_FORMATS
            .iter()
            .map(|&name| Box::new(RawTiffFormat::new(name)) as Box<dyn FragmentFormat>)
            .collect()
    }

    /// Positive skip length for the header scanner: distance from the file
    /// start to the end of IFD0 (header + gap + directory block).
    fn ifd0_block_len(&self, src: &dyn ReadOnlySource, offset: u64) -> Result<u64> {
        let Some((little, ifd0_rel)) = read_tiff_header(src, offset)? else {
            return Ok(8);
        };
        let ifd_abs = offset.saturating_add(ifd0_rel);
        let count = read_u16(src, ifd_abs, little)?.unwrap_or(0) as u64;
        let block = ifd0_rel
            .saturating_add(2)
            .saturating_add(count.saturating_mul(12))
            .saturating_add(4);
        Ok(block.max(8))
    }
}

impl FragmentFormat for RawTiffFormat {
    fn name(&self) -> &'static str {
        self.name
    }

    fn max_size(&self) -> u64 {
        MAX_RAW_FILE_SIZE
    }

    fn header_signature(&self) -> Option<HeaderSignature> {
        Some(HeaderSignature {
            pattern: b"II*\x00",
            anchor_offset: 0,
        })
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        if tiff_identity(source, offset)?.is_some_and(|n| n == self.name) {
            Ok(Some(self.ifd0_block_len(source, offset)?))
        } else {
            Ok(None)
        }
    }

    fn find_contiguous_end(
        &self,
        source: &dyn ReadOnlySource,
        header_offset: u64,
        max_len: u64,
    ) -> Result<Option<u64>> {
        let Some((little, ifd0_rel)) = read_tiff_header(source, header_offset)? else {
            return Ok(None);
        };
        if tiff_identity(source, header_offset)?.is_none_or(|n| n != self.name) {
            return Ok(None);
        }
        let limit = header_offset.saturating_add(max_len).min(source.len());
        let Some((ifd_end, extents, _, complete)) =
            walk_chain(source, header_offset, little, ifd0_rel, limit)?
        else {
            return Ok(None);
        };
        if !complete {
            return Ok(None);
        }
        // Every image-data extent must fit entirely inside the contiguous
        // extent for this to be a complete contiguous file.
        let mut data_end = ifd_end.saturating_sub(header_offset);
        for (o, l) in &extents {
            let end = o.saturating_add(*l);
            if end > max_len || *o < 8 {
                return Ok(None);
            }
            data_end = data_end.max(end);
        }
        if extents.is_empty() || data_end == 0 {
            return Ok(None);
        }
        Ok(Some(data_end))
    }

    fn parse_header(
        &self,
        source: &dyn ReadOnlySource,
        header_offset: u64,
        range_end: u64,
    ) -> Result<Option<HeaderParseResult>> {
        let limit = range_end.min(source.len());
        let Some((little, ifd0_rel)) = read_tiff_header(source, header_offset)? else {
            return Ok(None);
        };
        if tiff_identity(source, header_offset)?.is_none_or(|n| n != self.name) {
            return Ok(None);
        }
        let Some((ifd_end, extents, ifd_count, complete)) =
            walk_chain(source, header_offset, little, ifd0_rel, limit)?
        else {
            return Ok(None);
        };
        if ifd_end <= header_offset || ifd_end > limit {
            return Ok(None);
        }

        // The prefix fragment covers the whole header range: TIFF header,
        // IFD chain, and as much strip data as the range holds. When the
        // reconstruction is fragmented the file's data provably continues
        // past this range (find_contiguous_end already declined complete
        // files), so every byte of the range belongs to the file and none
        // may be dropped from the join.
        let range_len = limit.saturating_sub(header_offset);
        let fragments = vec![ValidatedFragment {
            range: BlockRange::new(header_offset, range_len),
            logical_offset: 0,
            evidence: FragmentEvidence::RawIfdSequence {
                verified_ifds: ifd_count as u64,
            },
            confidence: 90,
            metadata: FragmentMetadata::default(),
        }];

        // Extents already fully inside the prefix are satisfied by it; the
        // rest are the pending continuation requirements (absolute coords).
        let pending: Vec<BlockRange> = extents
            .iter()
            .filter_map(|(o, l)| {
                let abs = header_offset.saturating_add(*o);
                let range = BlockRange::new(abs, *l);
                if range.end <= limit {
                    None // covered by the prefix
                } else {
                    Some(range)
                }
            })
            .collect();

        if complete && pending.is_empty() {
            // Fully contained in this range: the primary carver owns it.
            return Ok(Some(HeaderParseResult {
                prefix_end: limit,
                state: ContinuationState::Terminal,
                fragments,
                is_complete: true,
            }));
        }

        Ok(Some(HeaderParseResult {
            prefix_end: ifd_end,
            state: ContinuationState::MidStructure {
                description: "TIFF RAW image-data continuation".to_string(),
                consumed: 0,
                expected: pending.iter().map(|r| r.length()).sum(),
                validation: ValidationState::PendingExtents {
                    pending_extents: pending,
                },
            },
            fragments,
            is_complete: false,
        }))
    }

    fn attach_range(
        &self,
        source: &dyn ReadOnlySource,
        range: BlockRange,
        state: &ContinuationState,
    ) -> Result<AttachResult> {
        let pending = match state {
            ContinuationState::MidStructure {
                validation: ValidationState::PendingExtents { pending_extents },
                ..
            } => pending_extents,
            _ => return Ok(AttachResult::None),
        };

        // Only ranges overlapping a still-required extent are plausible.
        if !pending.iter().any(|e| e.overlaps(&range)) {
            return Ok(AttachResult::None);
        }
        if range.length() == 0 {
            return Ok(AttachResult::None);
        }
        // Verify readability before accepting.
        if source.read_vec(range.start, range.length()).is_err() {
            return Ok(AttachResult::None);
        }

        let fragment = ValidatedFragment {
            range,
            logical_offset: 0,
            evidence: FragmentEvidence::RawIfdSequence { verified_ifds: 1 },
            confidence: 80,
            metadata: FragmentMetadata::default(),
        };

        // Terminate once this range covers the end of the last extent; final
        // structural proof happens in validate_assembled.
        let last_extent_end = pending.iter().map(|e| e.end).max().unwrap_or(0);
        let remaining: Vec<BlockRange> = pending
            .iter()
            .cloned()
            .filter(|e| e.end > range.end)
            .collect();

        if range.end >= last_extent_end || remaining.is_empty() {
            Ok(AttachResult::Complete {
                fragment,
                chunks_added: range.length(),
            })
        } else {
            Ok(AttachResult::Continue {
                fragment,
                new_state: ContinuationState::MidStructure {
                    description: "TIFF RAW image-data continuation".to_string(),
                    consumed: 0,
                    expected: remaining.iter().map(|r| r.length()).sum(),
                    validation: ValidationState::PendingExtents {
                        pending_extents: remaining,
                    },
                },
                chunks_added: range.length(),
            })
        }
    }

    fn validate_assembled(
        &self,
        source: &dyn ReadOnlySource,
        fragments: &[ValidatedFragment],
    ) -> Result<bool> {
        let mut assembled = Vec::new();
        for frag in fragments {
            if frag.range.length() == 0 {
                return Ok(false);
            }
            let bytes = source.read_vec(frag.range.start, frag.range.length())?;
            assembled.extend_from_slice(&bytes);
        }
        if assembled.len() < 64 || assembled.len() as u64 > MAX_RAW_FILE_SIZE {
            return Ok(false);
        }

        // The assembled bytes must identify as this same RAW format.
        let identity_src = crate::source::BufferSource::new(assembled.clone());
        if tiff_identity(&identity_src, 0)?.is_none_or(|n| n != self.name) {
            return Ok(false);
        }

        let Some((little, ifd0_rel)) = read_tiff_header(&identity_src, 0)? else {
            return Ok(false);
        };
        let limit = assembled.len() as u64;
        let Some((ifd_end, extents, ifd_count, complete)) =
            walk_chain(&identity_src, 0, little, ifd0_rel, limit)?
        else {
            return Ok(false);
        };
        if !complete || ifd_count == 0 || ifd_end > limit {
            return Ok(false);
        }
        // A RAW image must carry image data.
        if extents.is_empty() {
            return Ok(false);
        }
        // Every extent must land inside the assembled file.
        for (o, l) in &extents {
            if *o < 8 || o.saturating_add(*l) > limit {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn search_budget(&self) -> SearchBudget {
        SearchBudget {
            max_nodes: 4096,
            max_leaves: 8,
            max_depth: 256,
            max_total_size: MAX_RAW_FILE_SIZE,
        }
    }

    fn evidence_type(&self) -> FragmentEvidence {
        FragmentEvidence::RawIfdSequence { verified_ifds: 0 }
    }

    fn make_validator_source(&self, bytes: Vec<u8>) -> Box<dyn ReadOnlySource> {
        Box::new(crate::source::BufferSource::new(bytes))
    }
}

impl fmt::Display for RawTiffFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    /// Build a minimal little-endian TIFF RAW file with a Make string, one
    /// strip, and a next-IFD-terminated chain. Returns the file bytes; the
    /// strip data starts right after the IFD region.
    fn build_raw_tif(make: &[u8], strip_len: u32) -> Vec<u8> {
        // Layout:
        //   0..8    header (II, 42, ifd0=8)
        //   8..     IFD0: count=3 entries (ImageWidth, Make, StripOffsets,
        //           StripByteCounts => 4 entries) + next=0
        // entries:
        //   0x0100 ImageWidth  LONG 1 = 640        (inline)
        //   0x010F Make        ASCII n             (offset -> after IFD)
        //   0x0111 StripOffsets LONG 1 = data_off  (inline)
        //   0x0117 StripByteCounts LONG 1 = strip_len (inline)
        let n_entries = 4u16;
        let ifd_size = 2 + n_entries as u64 * 12 + 4; // 54
        let make_off = 8 + ifd_size;
        let data_off = make_off + make.len() as u64;

        let mut out = Vec::new();
        out.extend_from_slice(b"II*\x00");
        out.extend_from_slice(&8u32.to_le_bytes()); // ifd0 offset

        out.extend_from_slice(&n_entries.to_le_bytes());
        // ImageWidth
        out.extend_from_slice(&0x0100u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes()); // LONG
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&640u32.to_le_bytes());
        // Make (offset to string)
        out.extend_from_slice(&TAG_MAKE.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes()); // ASCII
        out.extend_from_slice(&(make.len() as u32).to_le_bytes());
        out.extend_from_slice(&(make_off as u32).to_le_bytes());
        // StripOffsets
        out.extend_from_slice(&TAG_STRIP_OFFSETS.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(data_off as u32).to_le_bytes());
        // StripByteCounts
        out.extend_from_slice(&TAG_STRIP_BYTE_COUNTS.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&strip_len.to_le_bytes());
        // next IFD = 0
        out.extend_from_slice(&0u32.to_le_bytes());

        out.extend_from_slice(make);
        out.resize(data_off as usize + strip_len as usize, 0xAB); // strip data
        out
    }

    #[test]
    fn identity_maps_make_to_format() {
        let cr2 = build_raw_tif(b"CANON INC.\0", 128);
        let src = BufferSource::new(cr2);
        assert_eq!(tiff_identity(&src, 0).unwrap(), Some("cr2"));

        let nef = build_raw_tif(b"Nikon Corporation\0", 128);
        let src = BufferSource::new(nef);
        assert_eq!(tiff_identity(&src, 0).unwrap(), Some("nef"));

        let arw = build_raw_tif(b"SONY\0", 128);
        let src = BufferSource::new(arw);
        assert_eq!(tiff_identity(&src, 0).unwrap(), Some("arw"));
    }

    #[test]
    fn plain_tiff_without_make_is_not_raw() {
        let tif = build_raw_tif(b"", 128); // empty Make -> no 0x010F match
                                           // Rebuild without the Make entry entirely:
        let mut out = Vec::new();
        out.extend_from_slice(b"II*\x00");
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes()); // 2 entries
        out.extend_from_slice(&0x0100u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&640u32.to_le_bytes());
        out.extend_from_slice(&TAG_STRIP_OFFSETS.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&((8 + 2 + 2 * 12 + 4) as u32).to_le_bytes());
        out.extend_from_slice(&TAG_STRIP_BYTE_COUNTS.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&64u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&[0u8; 64]);
        let _ = tif;
        let src = BufferSource::new(out);
        for fmt in RAW_TIFF_FORMATS {
            let f = RawTiffFormat::new(fmt);
            assert_eq!(
                f.find_header(&src, 0).unwrap(),
                None,
                "plain TIFF must not identify as {fmt}"
            );
        }
    }

    #[test]
    fn validate_assembled_accepts_whole_file() {
        let data = build_raw_tif(b"CANON INC.\0", 256);
        let src = BufferSource::new(data.clone());
        let f = RawTiffFormat::new("cr2");
        assert!(f.find_header(&src, 0).unwrap().unwrap() > 0);
        let frag = ValidatedFragment {
            range: BlockRange::new(0, data.len() as u64),
            logical_offset: 0,
            evidence: FragmentEvidence::ExactContiguous,
            confidence: 100,
            metadata: FragmentMetadata::default(),
        };
        assert!(f.validate_assembled(&src, &[frag]).unwrap());
    }

    #[test]
    fn contiguous_end_is_reported_for_whole_file() {
        let data = build_raw_tif(b"Nikon Corporation\0", 256);
        let src = BufferSource::new(data.clone());
        let f = RawTiffFormat::new("nef");
        let end = f
            .find_contiguous_end(&src, 0, data.len() as u64 + 1024)
            .unwrap();
        assert_eq!(end, Some(data.len() as u64));
    }

    #[test]
    fn fragmented_raw_reconstructs_through_graph() {
        // Split a synthetic CR2 across two free ranges separated by an
        // allocated gap: header+IFD+part of the strip in range 1, the rest
        // of the strip in range 2. The join must reproduce the original.
        let data = build_raw_tif(b"CANON INC.\0", 4096);
        let split = 64 + (data.len() - 64) / 2; // cut inside the strip data
        let gap = 512u64; // simulated allocated region between fragments

        let mut media = Vec::new();
        media.extend_from_slice(&data[..split]);
        media.extend_from_slice(&vec![0xCD; gap as usize]);
        media.extend_from_slice(&data[split..]);
        let src = BufferSource::new(media);

        let ranges = vec![
            BlockRange::new(0, split as u64),
            BlockRange::new(split as u64 + gap, src.len() - split as u64 - gap),
        ];

        let graph = crate::fragment_graph::FragmentGraph::new(
            Box::new(RawTiffFormat::new("cr2")),
            &src,
            ranges,
            Arc::new(AtomicBool::new(false)),
        );
        let results = graph.reconstruct_all().unwrap();
        assert_eq!(results.len(), 1, "expected exactly one reconstruction");
        let rec = &results[0];
        assert_eq!(rec.format, "cr2");
        assert_eq!(rec.fragments.len(), 2);
        assert!(rec.complete);
        assert_eq!(rec.total_size, data.len() as u64);

        // The reassembled bytes must equal the original file.
        let mut assembled = Vec::new();
        for frag in &rec.fragments {
            assembled
                .extend_from_slice(&src.read_vec(frag.range.start, frag.range.length()).unwrap());
        }
        assert_eq!(assembled, data);
    }

    #[test]
    fn wrong_vendor_instance_rejects() {
        let data = build_raw_tif(b"SONY\0", 128);
        let src = BufferSource::new(data);
        let f = RawTiffFormat::new("nef");
        assert_eq!(f.find_header(&src, 0).unwrap(), None);
    }
}
