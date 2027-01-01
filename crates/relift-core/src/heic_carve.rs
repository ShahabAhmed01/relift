//! HEIC/AVIF Fragment Reassembly
//!
//! HEIC (HEIF) and AVIF are ISO-BMFF based formats. Fragment reassembly uses
//! the item location (iloc) box to guide fragment chaining: the primary item's
//! extents (base offset + extent offset/length pairs) point at the mdat
//! payload, which may be split across free ranges.
//!
//! Box parsing follows ISO/IEC 14496-12:
//! - FullBox: version(1) + flags(3)
//! - iloc v0/v1: offset_size, length_size, base_offset_size, index_size
//!   (4 separate u8), item_count(u16), per-item: item_ID(u16),
//!   construction_method(u16), data_reference_index(u16), base_offset,
//!   extent_count(u16), per-extent: extent_offset, extent_length
//! - iloc v2: same sizes, item_count(u32), per-item: item_ID(u32),
//!   construction_method(u16), data_reference_index(u16), extent_count(u16),
//!   base_offset, per-extent: `[extent_index,]` extent_offset, extent_length
//! - pitm: v0/v1 u16 item_id, v2 u32 item_id
//! - ipma: version(1)+flags(3), entry_count(u32), per-entry: item_id(u32),
//!   association_count(u16), per-assoc: essential(1 bit)+property_index(31 bits)

// Some box/property constants and parsed fields are retained for format
// completeness and upcoming validation even when the current reassembly path
// does not read every one.
#![allow(dead_code)]

use std::fmt;

use crate::error::Result;
use crate::fragment_graph::{
    AttachResult, BlockRange, BoxHeader, ContinuationState, FragmentEvidence, FragmentFormat,
    FragmentMetadata, HeaderParseResult, HeaderSignature, HeicItemLocation as FragHeicItemLocation,
    HeicItemPropertyAssociation, HeicMeta, SearchBudget, ValidatedFragment, ValidationState,
};
use crate::source::ReadOnlySource;

// HEIC major brands (ISO-BMFF brand at ftyp offset 8)
const HEIC_BRANDS: &[&[u8; 4]] = &[
    b"heic", // HEIC
    b"heix", // HEIC with HEVC
    b"hevc", // HEVC
    b"hev1", // HEVC
    b"mif1", // Multi-image HEIF
    b"msf1", // Multi-image Single File HEIF
];

// AVIF major brands
const AVIF_BRANDS: &[&[u8; 4]] = &[b"avif", b"avis"];

const FTYP_BOX: &[u8; 4] = b"ftyp";
const META_BOX: &[u8; 4] = b"meta";
const MDAT_BOX: &[u8; 4] = b"mdat";
const HDLR_BOX: &[u8; 4] = b"hdlr";
const PITM_BOX: &[u8; 4] = b"pitm";
const IINF_BOX: &[u8; 4] = b"iinf";
const ILOC_BOX: &[u8; 4] = b"iloc";
const IPRP_BOX: &[u8; 4] = b"iprp";
const IPCO_BOX: &[u8; 4] = b"ipco";
const ISPE_BOX: &[u8; 4] = b"ispe";
const IPMA_BOX: &[u8; 4] = b"ipma";
const INFE_BOX: &[u8; 4] = b"infe";

fn is_heic_brand(brand: &[u8; 4]) -> bool {
    HEIC_BRANDS.iter().any(|b| **b == *brand)
}

fn is_avif_brand(brand: &[u8; 4]) -> bool {
    AVIF_BRANDS.iter().any(|b| **b == *brand)
}

fn is_heic_or_avif_brand(brand: &[u8; 4]) -> bool {
    is_heic_brand(brand) || is_avif_brand(brand)
}

/// HEIC/AVIF format implementation for fragment graph
#[derive(Debug, Clone, Default)]
pub struct HeicFormat {
    brand: [u8; 4],
}

impl HeicFormat {
    pub fn new() -> Self {
        Self { brand: *b"heic" }
    }

    pub fn with_brand(brand: [u8; 4]) -> Self {
        Self { brand }
    }

    fn brand_of(&self) -> &'static str {
        if is_avif_brand(&self.brand) {
            "avif"
        } else {
            "heic"
        }
    }

    fn read_box_header(&self, src: &dyn ReadOnlySource, offset: u64) -> Result<Option<BoxHeader>> {
        if offset + 8 > src.len() {
            return Ok(None);
        }
        let header = src.read_vec(offset, 8)?;
        let size32 = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let boxtype = [header[4], header[5], header[6], header[7]];

        match size32 {
            0 => Ok(Some(BoxHeader {
                boxtype,
                size: src.len().saturating_sub(offset),
                header_size: 8,
                extended: false,
            })),
            1 => {
                if offset + 16 > src.len() {
                    return Ok(None);
                }
                let ext = src.read_vec(offset + 8, 8)?;
                let size = u64::from_be_bytes([
                    ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
                ]);
                Ok(Some(BoxHeader {
                    boxtype,
                    size,
                    header_size: 16,
                    extended: true,
                }))
            }
            size if size >= 8 => Ok(Some(BoxHeader {
                boxtype,
                size: size as u64,
                header_size: 8,
                extended: false,
            })),
            _ => Ok(None),
        }
    }

    /// Parse an iloc box and return item locations.
    fn parse_iloc_box(
        &self,
        src: &dyn ReadOnlySource,
        start: u64,
        end: u64,
    ) -> Result<Vec<FragHeicItemLocation>> {
        if start + 4 > end {
            return Ok(Vec::new());
        }
        let version_flags = src.read_vec(start, 4)?;
        let version = version_flags[0];

        // offset_size, length_size, base_offset_size, index_size (4 separate u8)
        if start + 8 > end {
            return Ok(Vec::new());
        }
        let sizes = src.read_vec(start + 4, 4)?;
        let offset_size = sizes[0];
        let length_size = sizes[1];
        let base_offset_size = sizes[2];
        let index_size = sizes[3];

        let mut offset = start + 8;

        let item_count = if version < 2 {
            if offset + 2 > end {
                return Ok(Vec::new());
            }
            let data = src.read_vec(offset, 2)?;
            u16::from_be_bytes([data[0], data[1]]) as u32
        } else {
            if offset + 4 > end {
                return Ok(Vec::new());
            }
            let data = src.read_vec(offset, 4)?;
            u32::from_be_bytes([data[0], data[1], data[2], data[3]])
        };
        offset += if version < 2 { 2 } else { 4 };

        let mut items = Vec::new();

        for _ in 0..item_count {
            let item_id = if version < 2 {
                if offset + 2 > end {
                    break;
                }
                let data = src.read_vec(offset, 2)?;
                u16::from_be_bytes([data[0], data[1]]) as u32
            } else {
                if offset + 4 > end {
                    break;
                }
                let data = src.read_vec(offset, 4)?;
                u32::from_be_bytes([data[0], data[1], data[2], data[3]])
            };
            offset += if version < 2 { 2 } else { 4 };

            // construction_method: 1 byte
            if offset + 1 > end {
                break;
            }
            let _construction_method = src.read_vec(offset, 1)?[0];
            offset += 1;

            // data_reference_index: 1 byte
            if offset + 1 > end {
                break;
            }
            let _data_reference_index = src.read_vec(offset, 1)?[0];
            offset += 1;

            // base_offset comes before extent_count
            let base_offset = if base_offset_size > 0 {
                if offset + base_offset_size as u64 > end {
                    break;
                }
                self.read_sized_int(src, offset, base_offset_size)? as u64
            } else {
                0
            };
            offset += base_offset_size as u64;

            // The v0/v1 and v2 item-count field is a u16 at this point; the
            // version-dependent width differences apply to later fields.
            let extent_count = {
                if offset + 2 > end {
                    break;
                }
                let data = src.read_vec(offset, 2)?;
                u16::from_be_bytes([data[0], data[1]]) as u32
            };
            offset += 2;

            let mut extents = Vec::new();
            for _ in 0..extent_count {
                if version >= 2 && index_size > 0 {
                    // Skip extent index
                    if offset + index_size as u64 > end {
                        break;
                    }
                    offset += index_size as u64;
                }
                if offset + offset_size as u64 + length_size as u64 > end {
                    break;
                }
                let extent_offset = self.read_sized_int(src, offset, offset_size)? as u64;
                offset += offset_size as u64;
                let extent_length = self.read_sized_int(src, offset, length_size)? as u64;
                offset += length_size as u64;

                let absolute_offset = base_offset.saturating_add(extent_offset);
                extents.push(BlockRange::new(absolute_offset, extent_length));
            }

            items.push(FragHeicItemLocation {
                item_id,
                construction_method: 0,
                data_reference_index: 0,
                base_offset,
                extents,
                item_type: [0, 0, 0, 0],
                complete: false,
            });
        }

        Ok(items)
    }

    /// Parse a pitm box and return the primary item ID.
    fn parse_pitm_box(
        &self,
        src: &dyn ReadOnlySource,
        start: u64,
        end: u64,
        version: u8,
    ) -> Result<Option<u32>> {
        if version < 2 {
            if start + 2 > end {
                return Ok(None);
            }
            let data = src.read_vec(start, 2)?;
            Ok(Some(u16::from_be_bytes([data[0], data[1]]) as u32))
        } else {
            if start + 4 > end {
                return Ok(None);
            }
            let data = src.read_vec(start, 4)?;
            Ok(Some(u32::from_be_bytes([
                data[0], data[1], data[2], data[3],
            ])))
        }
    }

    /// Parse a meta box: skip version/flags (4 bytes), then parse sub-boxes.
    /// `meta_data_start` is the offset right after the 8-byte box header.
    fn parse_meta_box(
        &self,
        src: &dyn ReadOnlySource,
        meta_data_start: u64,
        meta_end: u64,
    ) -> Result<Option<HeicMeta>> {
        // meta box content: 4 bytes version/flags + sub-boxes
        let mut offset = meta_data_start + 4; // skip version/flags inside fullbox content
        let mut pitm: Option<u32> = None;
        let mut iloc: Option<Vec<FragHeicItemLocation>> = None;
        let mut ipma: Option<Vec<HeicItemPropertyAssociation>> = None;
        let mut pitm_version = 0u8;

        while offset + 8 <= meta_end {
            if let Some(box_header) = self.read_box_header(src, offset)? {
                let content_start = offset + box_header.header_size as u64;
                let content_end = content_start
                    + box_header
                        .size
                        .saturating_sub(box_header.header_size as u64);

                match box_header.boxtype {
                    b if b == *PITM_BOX => {
                        // Read the pitm FullBox version to determine id size
                        if content_start < content_end {
                            let vf = src.read_vec(content_start, 1)?;
                            pitm_version = vf[0];
                        }
                        if let Some(id) =
                            self.parse_pitm_box(src, content_start + 4, content_end, pitm_version)?
                        {
                            pitm = Some(id);
                        }
                    }
                    b if b == *ILOC_BOX => {
                        iloc = Some(self.parse_iloc_box(src, content_start, content_end)?);
                    }
                    b if b == *IPMA_BOX => {
                        ipma = Some(self.parse_ipma_box(src, content_start, content_end)?);
                    }
                    _ => {}
                }

                offset = content_end;
            } else {
                break;
            }
        }

        Ok(Some(HeicMeta { pitm, iloc, ipma }))
    }

    fn parse_ipma_box(
        &self,
        src: &dyn ReadOnlySource,
        start: u64,
        end: u64,
    ) -> Result<Vec<HeicItemPropertyAssociation>> {
        if start + 8 > end {
            return Ok(Vec::new());
        }
        let _version_flags = src.read_vec(start, 4)?;
        // ipma is a FullBox: start+4 skips version/flags, then entry_count(u32)
        let mut offset = start + 8;
        if offset + 4 > end {
            return Ok(Vec::new());
        }
        let entry_count = u32::from_be_bytes([
            src.read_vec(offset, 4)?[0],
            src.read_vec(offset + 1, 4)?[1],
            src.read_vec(offset + 2, 4)?[2],
            src.read_vec(offset + 3, 4)?[3],
        ]);
        offset += 4;

        let mut associations = Vec::new();

        for _ in 0..entry_count {
            if offset + 4 > end {
                break;
            }
            let item_id = u32::from_be_bytes([
                src.read_vec(offset, 4)?[0],
                src.read_vec(offset + 1, 4)?[1],
                src.read_vec(offset + 2, 4)?[2],
                src.read_vec(offset + 3, 4)?[3],
            ]);
            offset += 4;

            if offset + 2 > end {
                break;
            }
            let association_count =
                u16::from_be_bytes([src.read_vec(offset, 2)?[0], src.read_vec(offset + 1, 2)?[1]]);
            offset += 2;

            for _ in 0..association_count {
                if offset + 4 > end {
                    break;
                }
                let b0 = src.read_vec(offset, 4)?[0];
                let b1 = src.read_vec(offset + 1, 4)?[1];
                let b2 = src.read_vec(offset + 2, 4)?[2];
                let b3 = src.read_vec(offset + 3, 4)?[3];
                let essential = (b0 & 0x80) != 0;
                let property_index = ((u32::from(b0 & 0x7F) << 24)
                    | (u32::from(b1) << 16)
                    | (u32::from(b2) << 8)
                    | u32::from(b3))
                    >> 8; // 24-bit property index
                offset += 4;

                associations.push(HeicItemPropertyAssociation {
                    item_id,
                    property_index,
                    essential,
                });
            }
        }

        Ok(associations)
    }

    fn read_sized_int(&self, src: &dyn ReadOnlySource, offset: u64, size: u8) -> Result<u32> {
        let bytes = src.read_vec(offset, size as u64)?;
        let mut val = 0u32;
        for b in bytes {
            val = (val << 8) | b as u32;
        }
        Ok(val)
    }

    /// Get the primary item's locations from the iloc box inside a meta box.
    /// `source_base` is added to each extent's absolute offset so that
    /// file-relative iloc offsets map to source-relative offsets.
    fn get_primary_item_locations(
        &self,
        src: &dyn ReadOnlySource,
        meta_start: u64,
        meta_end: u64,
        source_base: u64,
    ) -> Result<Vec<FragHeicItemLocation>> {
        let meta = match self.parse_meta_box(src, meta_start, meta_end)? {
            Some(m) => m,
            None => return Ok(Vec::new()),
        };

        let pitm = match meta.pitm {
            Some(id) => id,
            None => return Ok(Vec::new()),
        };

        let iloc = match meta.iloc {
            Some(items) => items,
            None => return Ok(Vec::new()),
        };

        Ok(iloc
            .into_iter()
            .filter(|item| item.item_id == pitm)
            .map(|item| FragHeicItemLocation {
                item_id: item.item_id,
                construction_method: item.construction_method,
                data_reference_index: item.data_reference_index,
                base_offset: item.base_offset.saturating_add(source_base),
                extents: item
                    .extents
                    .into_iter()
                    .map(|e| BlockRange::new(e.start.saturating_add(source_base), e.length()))
                    .collect(),
                item_type: item.item_type,
                complete: item.complete,
            })
            .collect::<Vec<_>>())
    }
}

impl FragmentFormat for HeicFormat {
    fn name(&self) -> &'static str {
        self.brand_of()
    }

    fn max_size(&self) -> u64 {
        4 * 1024 * 1024 * 1024 // 4 GB
    }

    fn header_signature(&self) -> Option<HeaderSignature> {
        Some(HeaderSignature {
            pattern: b"ftyp",
            anchor_offset: 4,
        })
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        if offset + 16 > source.len() {
            return Ok(None);
        }
        let head = source.read_vec(offset, 16)?;
        if head.len() < 8 || &head[4..8] != FTYP_BOX {
            return Ok(None);
        }
        let size32 = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        let brand = [head[8], head[9], head[10], head[11]];
        if !is_heic_or_avif_brand(&brand) {
            return Ok(None);
        }
        match size32 {
            1 => Ok(Some(16)),
            size if size >= 8 => Ok(Some(8)),
            _ => Ok(None),
        }
    }

    fn find_contiguous_end(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        max_len: u64,
    ) -> Result<Option<u64>> {
        let limit = start.saturating_add(max_len).min(source.len());
        let mut offset = start;
        let mut found_meta = false;
        let mut found_mdat = false;

        while offset + 8 <= limit {
            if let Some(box_header) = self.read_box_header(source, offset)? {
                let box_end = offset.saturating_add(box_header.size);
                if box_end > limit {
                    return Ok(None);
                }

                match box_header.boxtype {
                    b if b == *META_BOX => found_meta = true,
                    b if b == *MDAT_BOX => found_mdat = true,
                    _ => {}
                }

                offset = box_end;
            } else {
                return Ok(None);
            }
        }

        if found_meta && found_mdat && offset == limit {
            Ok(Some(limit - start))
        } else {
            Ok(None)
        }
    }

    fn parse_header(
        &self,
        source: &dyn ReadOnlySource,
        header_offset: u64,
        range_end: u64,
    ) -> Result<Option<HeaderParseResult>> {
        let limit = range_end.min(source.len());

        // Parse ftyp
        let ftyp_header = match self.read_box_header(source, header_offset)? {
            Some(h) if &h.boxtype == FTYP_BOX => {
                // Check brand at offset 8
                if header_offset + 12 > source.len() {
                    return Ok(None);
                }
                let brand_data = source.read_vec(header_offset + 8, 4)?;
                let brand = [brand_data[0], brand_data[1], brand_data[2], brand_data[3]];
                if is_heic_or_avif_brand(&brand) {
                    h
                } else {
                    return Ok(None);
                }
            }
            _ => return Ok(None),
        };
        let mut offset = header_offset.saturating_add(ftyp_header.size);

        // Find meta and mdat boxes
        let mut meta_start = None;
        let mut meta_end = None;
        let mut mdat_start = None;
        let mut mdat_end = None;

        while offset + 8 <= limit {
            if let Some(box_header) = self.read_box_header(source, offset)? {
                let box_end = offset.saturating_add(box_header.size);

                // Record box starts even when the box extends past the limit
                // (fragmented case), so we know what structures began here.
                match box_header.boxtype {
                    b if b == *META_BOX => {
                        meta_start = Some(offset);
                        if box_end <= limit {
                            meta_end = Some(box_end);
                        }
                    }
                    b if b == *MDAT_BOX => {
                        mdat_start = Some(offset);
                        if box_end <= limit {
                            mdat_end = Some(box_end);
                        }
                    }
                    _ => {}
                }

                if box_end > limit {
                    break; // incomplete - fragmented
                }

                offset = box_end;
            } else {
                break;
            }
        }

        // If we have complete structure in this range, it's contiguous
        if meta_start.is_some()
            && mdat_start.is_some()
            && mdat_end == Some(limit)
            && offset == limit
        {
            return Ok(Some(HeaderParseResult {
                prefix_end: limit,
                state: ContinuationState::Terminal,
                fragments: vec![ValidatedFragment {
                    range: BlockRange::new(header_offset, limit - header_offset),
                    logical_offset: 0,
                    evidence: FragmentEvidence::ExactContiguous,
                    confidence: 100,
                    metadata: FragmentMetadata::default(),
                }],
                is_complete: true,
            }));
        }

        // Parse meta to get primary item locations (with extents)
        let item_locations = if let (Some(ms), Some(me)) = (meta_start, meta_end) {
            self.get_primary_item_locations(source, ms + 8, me, header_offset)?
        } else {
            Vec::new()
        };

        // Build initial fragments from parsed boxes
        let mut fragments = Vec::new();
        let mut logical_offset = 0u64;

        // ftyp fragment
        fragments.push(ValidatedFragment {
            range: BlockRange::new(header_offset, ftyp_header.size),
            logical_offset,
            evidence: FragmentEvidence::HeicItemLocationSequence { verified_items: 0 },
            confidence: 90,
            metadata: FragmentMetadata {
                heic_item_type: Some(*FTYP_BOX),
                ..Default::default()
            },
        });
        logical_offset += ftyp_header.size;

        // meta fragment
        if let (Some(ms), Some(me)) = (meta_start, meta_end) {
            fragments.push(ValidatedFragment {
                range: BlockRange::new(ms, me.saturating_sub(ms)),
                logical_offset,
                evidence: FragmentEvidence::HeicItemLocationSequence { verified_items: 0 },
                confidence: 85,
                metadata: FragmentMetadata {
                    heic_item_type: Some(*META_BOX),
                    ..Default::default()
                },
            });
            logical_offset += me.saturating_sub(ms);
        }

        // mdat fragment (what we have in this range)
        if let Some(mds) = mdat_start {
            let available = limit.saturating_sub(mds);
            if available > 0 {
                fragments.push(ValidatedFragment {
                    range: BlockRange::new(mds, available),
                    logical_offset,
                    evidence: FragmentEvidence::HeicItemLocationSequence { verified_items: 0 },
                    confidence: 70,
                    metadata: FragmentMetadata {
                        heic_item_type: Some(*MDAT_BOX),
                        ..Default::default()
                    },
                });
            }
        }

        // Build continuation state
        let state = if mdat_start.is_some() && mdat_end.is_none() {
            let total_extent_size: u64 = item_locations
                .iter()
                .flat_map(|il| &il.extents)
                .map(|e| e.length())
                .sum();
            let mdat_consumed = offset.saturating_sub(mdat_start.unwrap_or(0));
            ContinuationState::MidStructure {
                description: "HEIC mdat continuation".to_string(),
                consumed: mdat_consumed,
                expected: total_extent_size.saturating_sub(mdat_consumed),
                validation: ValidationState::Heic { item_locations },
            }
        } else {
            ContinuationState::Boundary
        };

        Ok(Some(HeaderParseResult {
            prefix_end: offset,
            state,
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
        let item_locations = match &state {
            ContinuationState::MidStructure {
                validation: ValidationState::Heic { item_locations },
                ..
            } => item_locations,
            _ => return Ok(AttachResult::None),
        };

        // Collect all expected extents from item locations
        let mut all_expected_extents: Vec<BlockRange> = Vec::new();
        for item_loc in item_locations {
            all_expected_extents.extend(item_loc.extents.iter().cloned());
        }

        // Check if this range overlaps any expected extent. If so, use the
        // WHOLE range as the fragment (the extent only guides range selection;
        // the actual data boundaries are determined by the box structure and
        // validated at the end via validate_assembled).
        let overlaps_any_extent = all_expected_extents
            .iter()
            .any(|extent| extent.overlaps(&range));

        if !overlaps_any_extent {
            return Ok(AttachResult::None);
        }

        // Verify the fragment can be read
        let _ = source.read_vec(range.start, range.length())?;

        let fragment = ValidatedFragment {
            range,
            logical_offset: 0, // will be set during assembly
            evidence: FragmentEvidence::HeicItemLocationSequence { verified_items: 1 },
            confidence: 80,
            metadata: FragmentMetadata {
                heic_item_id: item_locations.first().map(|il| il.item_id),
                heic_item_type: Some(*MDAT_BOX),
                ..Default::default()
            },
        };

        // This fragment covers the end of an extent. Assuming earlier fragments
        // (from parse_header) covered the beginning, the extent is complete.
        let covers_extent_end = all_expected_extents.iter().any(|e| range.end >= e.end);

        if covers_extent_end {
            Ok(AttachResult::Complete {
                fragment,
                chunks_added: range.length(),
            })
        } else {
            Ok(AttachResult::Continue {
                fragment,
                new_state: ContinuationState::MidStructure {
                    description: "HEIC mdat continuation".to_string(),
                    consumed: 0,
                    expected: 0,
                    validation: ValidationState::Heic {
                        item_locations: item_locations.clone(),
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
        // Assemble bytes in fragment order
        let mut assembled = Vec::new();
        for frag in fragments {
            let bytes = source.read_vec(frag.range.start, frag.range.length())?;
            assembled.extend_from_slice(&bytes);
        }

        if assembled.len() < 16 {
            return Ok(false);
        }

        // Validate ftyp
        if &assembled[4..8] != FTYP_BOX {
            return Ok(false);
        }
        let brand = [assembled[8], assembled[9], assembled[10], assembled[11]];
        if !is_heic_or_avif_brand(&brand) {
            return Ok(false);
        }

        // Walk boxes to find meta and mdat, verify exact closure
        let mut offset = 0usize;
        let mut found_meta = false;
        let mut found_mdat = false;

        while offset + 8 <= assembled.len() {
            let size32 = u32::from_be_bytes([
                assembled[offset],
                assembled[offset + 1],
                assembled[offset + 2],
                assembled[offset + 3],
            ]);
            let boxtype = [
                assembled[offset + 4],
                assembled[offset + 5],
                assembled[offset + 6],
                assembled[offset + 7],
            ];

            let (box_size, _header_size) = if size32 == 1 {
                if offset + 16 > assembled.len() {
                    return Ok(false);
                }
                let ext = u64::from_be_bytes([
                    assembled[offset + 8],
                    assembled[offset + 9],
                    assembled[offset + 10],
                    assembled[offset + 11],
                    assembled[offset + 12],
                    assembled[offset + 13],
                    assembled[offset + 14],
                    assembled[offset + 15],
                ]);
                (ext, 16)
            } else if size32 >= 8 {
                (size32 as u64, 8)
            } else {
                return Ok(false);
            };

            let box_end = (offset as u64).saturating_add(box_size);
            if box_end > assembled.len() as u64 {
                return Ok(false);
            }

            match boxtype {
                b if b == *META_BOX => found_meta = true,
                b if b == *MDAT_BOX => found_mdat = true,
                _ => {}
            }

            offset = box_end as usize;
        }

        Ok(found_meta && found_mdat && offset == assembled.len())
    }

    fn search_budget(&self) -> SearchBudget {
        SearchBudget {
            max_nodes: 4096,
            max_leaves: 8,
            max_depth: 1024,
            max_total_size: 4 * 1024 * 1024 * 1024,
        }
    }

    fn evidence_type(&self) -> FragmentEvidence {
        FragmentEvidence::HeicItemLocationSequence { verified_items: 0 }
    }

    fn make_validator_source(&self, bytes: Vec<u8>) -> Box<dyn ReadOnlySource> {
        Box::new(crate::source::BufferSource::new(bytes))
    }
}

/// AVIF format (same structure, different brands)
#[derive(Debug, Clone, Default)]
pub struct AvifFormat {
    inner: HeicFormat,
}

impl AvifFormat {
    pub fn new() -> Self {
        Self {
            inner: HeicFormat::with_brand(*b"avif"),
        }
    }
}

impl FragmentFormat for AvifFormat {
    fn name(&self) -> &'static str {
        "avif"
    }

    fn max_size(&self) -> u64 {
        self.inner.max_size()
    }

    fn header_signature(&self) -> Option<HeaderSignature> {
        self.inner.header_signature()
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        // AVIF only: check for avif/avis brand specifically
        if offset + 16 > source.len() {
            return Ok(None);
        }
        let head = source.read_vec(offset, 16)?;
        if head.len() < 8 || &head[4..8] != FTYP_BOX {
            return Ok(None);
        }
        let size32 = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        let brand = [head[8], head[9], head[10], head[11]];
        if !is_avif_brand(&brand) {
            return Ok(None);
        }
        match size32 {
            1 => Ok(Some(16)),
            size if size >= 8 => Ok(Some(8)),
            _ => Ok(None),
        }
    }

    fn find_contiguous_end(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        max_len: u64,
    ) -> Result<Option<u64>> {
        self.inner.find_contiguous_end(source, start, max_len)
    }

    fn parse_header(
        &self,
        source: &dyn ReadOnlySource,
        header_offset: u64,
        range_end: u64,
    ) -> Result<Option<HeaderParseResult>> {
        self.inner.parse_header(source, header_offset, range_end)
    }

    fn attach_range(
        &self,
        source: &dyn ReadOnlySource,
        range: BlockRange,
        state: &ContinuationState,
    ) -> Result<AttachResult> {
        self.inner.attach_range(source, range, state)
    }

    fn validate_assembled(
        &self,
        source: &dyn ReadOnlySource,
        fragments: &[ValidatedFragment],
    ) -> Result<bool> {
        self.inner.validate_assembled(source, fragments)
    }

    fn search_budget(&self) -> SearchBudget {
        self.inner.search_budget()
    }

    fn evidence_type(&self) -> FragmentEvidence {
        self.inner.evidence_type()
    }

    fn make_validator_source(&self, bytes: Vec<u8>) -> Box<dyn ReadOnlySource> {
        self.inner.make_validator_source(bytes)
    }
}

impl fmt::Display for AvifFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AVIF")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    #[test]
    fn test_heic_brand_detection() {
        assert!(is_heic_brand(b"heic"));
        assert!(is_heic_brand(b"heix"));
        assert!(is_heic_brand(b"hevc"));
        assert!(is_heic_brand(b"hev1"));
        assert!(is_heic_brand(b"mif1"));
        assert!(is_heic_brand(b"msf1"));
        assert!(!is_heic_brand(b"avif"));
        assert!(!is_heic_brand(b"avis"));
        assert!(!is_heic_brand(b"mp4 "));
        assert!(!is_heic_brand(b"isom"));
    }

    #[test]
    fn test_avif_brand_detection() {
        assert!(is_avif_brand(b"avif"));
        assert!(is_avif_brand(b"avis"));
        assert!(!is_avif_brand(b"heic"));
        assert!(!is_avif_brand(b"mp4 "));
    }

    #[test]
    fn test_heic_header_detection() {
        let heic = HeicFormat::new();

        // Build minimal HEIC ftyp (size=24, brand=heic)
        let mut data = Vec::new();
        data.extend_from_slice(&24u32.to_be_bytes());
        data.extend_from_slice(b"ftyp");
        data.extend_from_slice(b"heic");
        data.extend_from_slice(&0u32.to_be_bytes()); // minor version
        data.extend_from_slice(b"heic"); // compatible brand 1
        data.extend_from_slice(b"mif1"); // compatible brand 2

        let source = BufferSource::new(data);
        assert_eq!(heic.find_header(&source, 0).unwrap(), Some(8));
    }

    #[test]
    fn test_avif_header_detection() {
        let avif = AvifFormat::new();

        let mut data = Vec::new();
        data.extend_from_slice(&32u32.to_be_bytes());
        data.extend_from_slice(b"ftyp");
        data.extend_from_slice(b"avif");
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(b"avif");
        data.extend_from_slice(b"mif1");
        data.extend_from_slice(b"miaf");
        data.extend_from_slice(b"MA1B");

        let source = BufferSource::new(data);
        assert_eq!(avif.find_header(&source, 0).unwrap(), Some(8));
    }

    #[test]
    fn test_iloc_parsing_v0() {
        let heic = HeicFormat::new();

        // Build a minimal iloc box v0:
        // version=0, flags=0, offset_size=4, length_size=4,
        // base_offset_size=4, index_size=0, item_count=1
        // item_id=1, construction_method=0, data_reference_index=0,
        // base_offset=417, extent_count=1, extent_offset=0, extent_length=2805
        let mut iloc_payload = Vec::new();
        iloc_payload.extend_from_slice(&[0u8, 0, 0, 0]); // version=0, flags=0
        iloc_payload.extend_from_slice(&[4u8, 4, 4, 0]); // sizes
        iloc_payload.extend_from_slice(&1u16.to_be_bytes()); // item_count=1
        iloc_payload.extend_from_slice(&1u16.to_be_bytes()); // item_id=1
        iloc_payload.extend_from_slice(&[0u8]); // construction_method=0 (1 byte)
        iloc_payload.extend_from_slice(&[0u8]); // data_reference_index=0 (1 byte)
        iloc_payload.extend_from_slice(&417u32.to_be_bytes()); // base_offset=417
        iloc_payload.extend_from_slice(&1u16.to_be_bytes()); // extent_count=1
        iloc_payload.extend_from_slice(&0u32.to_be_bytes()); // extent_offset=0
        iloc_payload.extend_from_slice(&2805u32.to_be_bytes()); // extent_length=2805

        let total_size = 8 + iloc_payload.len() as u64; // box header + payload
        let mut data = Vec::new();
        data.extend_from_slice(&(total_size as u32).to_be_bytes());
        data.extend_from_slice(ILOC_BOX);
        data.extend_from_slice(&iloc_payload);

        let source = BufferSource::new(data);
        let items = heic.parse_iloc_box(&source, 8, total_size).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].item_id, 1);
        assert_eq!(items[0].extents.len(), 1);
        assert_eq!(items[0].extents[0].start, 417);
        assert_eq!(items[0].extents[0].length(), 2805);
    }

    #[test]
    fn test_heic_find_contiguous_end_accepts_complete() {
        let heic = HeicFormat::new();

        // Build: ftyp(20) + meta(20) + mdat(12) = 52 bytes
        let mut data = Vec::new();
        // ftyp box: size=20, type=ftyp, brand=heic, minor=0, compatible=heic
        data.extend_from_slice(&20u32.to_be_bytes());
        data.extend_from_slice(b"ftyp");
        data.extend_from_slice(b"heic");
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(b"heic");
        // meta box: size=20, type=meta, version=0, flags=0
        data.extend_from_slice(&20u32.to_be_bytes());
        data.extend_from_slice(b"meta");
        data.extend_from_slice(&[0u8, 0, 0, 0]); // version=0, flags=0
        data.extend_from_slice(&[0u8; 8]); // padding
                                           // mdat box: size=12, type=mdat, payload=4 bytes
        data.extend_from_slice(&12u32.to_be_bytes());
        data.extend_from_slice(b"mdat");
        data.extend_from_slice(&[0u8; 4]);

        let source = BufferSource::new(data.clone());
        let result = heic
            .find_contiguous_end(&source, 0, data.len() as u64)
            .unwrap();
        assert_eq!(result, Some(data.len() as u64));
    }

    #[test]
    fn test_validate_assembled_accepts_valid_heic() {
        let heic = HeicFormat::new();

        let mut data = Vec::new();
        data.extend_from_slice(&20u32.to_be_bytes());
        data.extend_from_slice(b"ftyp");
        data.extend_from_slice(b"heic");
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(b"heic");
        data.extend_from_slice(&20u32.to_be_bytes());
        data.extend_from_slice(b"meta");
        data.extend_from_slice(&[0u8, 0, 0, 0]);
        data.extend_from_slice(&[0u8; 8]);
        data.extend_from_slice(&12u32.to_be_bytes());
        data.extend_from_slice(b"mdat");
        data.extend_from_slice(&[0u8; 4]);

        let source = BufferSource::new(data.clone());
        let frag = ValidatedFragment {
            range: BlockRange::new(0, data.len() as u64),
            logical_offset: 0,
            evidence: FragmentEvidence::ExactContiguous,
            confidence: 100,
            metadata: FragmentMetadata::default(),
        };
        assert!(heic.validate_assembled(&source, &[frag]).unwrap());
    }
}
