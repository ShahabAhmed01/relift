//! HEIC/AVIF Fragment Reassembly
//!
//! HEIC (HEIF) and AVIF are ISO-BMFF based formats with specific structures:
//! - ftyp box (brand: 'heic', 'mif1', 'heix', 'avif', 'avis')
//! - meta box containing:
//!   - hdlr (handler)
//!   - pitm (primary item)
//!   - iinf (item info)
//!   - iloc (item location) - CRITICAL for fragment reassembly
//!   - iprp (item properties)
//! - mdat box containing item data
//! - Optional: irot, imir, clap, auxl, etc.
//!
//! Fragment reassembly strategy:
//! 1. Find ftyp with HEIC/AVIF brand
//! 2. Parse meta box to get item locations from iloc
//! 3. Use iloc extents to guide fragment chaining across free ranges
//! 4. Validate by checking item data integrity and structure

use std::fmt;

use crate::error::Result;
use crate::fragment_graph::{
    AttachResult, BlockRange, ContinuationState, FragmentEvidence, FragmentFormat,
    FragmentMetadata, HeaderParseResult, SearchBudget, ValidatedFragment, ValidationState,
};
use crate::source::ReadOnlySource;

// HEIC/AVIF brand identifiers
const HEIC_BRANDS: &[&[u8]] = &[
    b"heic", // HEIC
    b"heix", // HEIC with HEVC
    b"hevc", // HEVC
    b"hev1", // HEVC
    b"mif1", // Multi-image HEIF
    b"msf1", // Multi-image HEIF
    b"avif", // AVIF
    b"avis", // AVIF sequence
];

const FTYP_BOX: &[u8; 4] = b"ftyp";
const META_BOX: &[u8; 4] = b"meta";
const MDAT_BOX: &[u8; 4] = b"mdat";
const HDLR_BOX: &[u8; 4] = b"hdlr";
const PITM_BOX: &[u8; 4] = b"pitm";
const IINF_BOX: &[u8; 4] = b"iinf";
const ILOC_BOX: &[u8; 4] = b"iloc";
const IPRP_BOX: &[u8; 4] = b"iprp";
const IROT_BOX: &[u8; 4] = b"irot";
const IMIR_BOX: &[u8; 4] = b"imir";
const CLAP_BOX: &[u8; 4] = b"clap";
const AUXL_BOX: &[u8; 4] = b"auxl";
const IPCO_BOX: &[u8; 4] = b"ipco";
const ISPE_BOX: &[u8; 4] = b"ispe";
const IPMA_BOX: &[u8; 4] = b"ipma";

/// HEIC/AVIF format implementation for fragment graph
#[derive(Debug, Clone, Default)]
pub struct HeicFormat;

impl HeicFormat {
    pub fn new() -> Self {
        Self
    }

    fn is_heic_brand(&self, brand: &[u8; 4]) -> bool {
        HEIC_BRANDS.iter().any(|b| b.len() == 4 && b == brand)
    }

    fn read_box_header(&self, src: &dyn ReadOnlySource, offset: u64) -> Result<Option<BoxHeader>> {
        if offset + 8 > src.len() {
            return Ok(None);
        }
        let header = src.read_vec(offset, 8)?;
        let size32 = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let boxtype = [header[4], header[5], header[6], header[7]];
        
        match size32 {
            0 => {
                // Box extends to end of file
                Ok(Some(BoxHeader {
                    boxtype,
                    size: src.len().saturating_sub(offset),
                    header_size: 8,
                    extended: false,
                }))
            }
            1 => {
                // Extended size (64-bit)
                if offset + 16 > src.len() {
                    return Ok(None);
                }
                let ext = src.read_vec(offset + 8, 8)?;
                let size = u64::from_be_bytes([
                    ext[0], ext[1], ext[2], ext[3],
                    ext[4], ext[5], ext[6], ext[7],
                ]);
                Ok(Some(BoxHeader {
                    boxtype,
                    size,
                    header_size: 16,
                    extended: true,
                }))
            }
            size if size >= 8 => {
                Ok(Some(BoxHeader {
                    boxtype,
                    size: size as u64,
                    header_size: 8,
                    extended: false,
                }))
            }
            _ => Ok(None),
        }
    }

    fn parse_meta_box(&self, src: &dyn ReadOnlySource, meta_start: u64, meta_end: u64) -> Result<Option<HeicMeta>> {
        // meta box structure: 4 bytes version/flags, then sub-boxes
        let mut offset = meta_start + 4;
        let mut pitm: Option<u32> = None;
        let mut iloc: Option<Vec<HeicItemLocation>> = None;
        let mut ipma: Option<Vec<HeicItemPropertyAssociation>> = None;

        while offset + 8 <= meta_end {
            if let Some(box_header) = self.read_box_header(src, offset)? {
                let content_start = offset + box_header.header_size as u64;
                let content_end = content_start + box_header.size.saturating_sub(box_header.header_size as u64);
                
                match box_header.boxtype {
                    b if b == *PITM_BOX => {
                        if content_start + 4 <= content_end {
                            let data = src.read_vec(content_start, 4)?;
                            pitm = Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]));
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

    fn parse_iloc_box(&self, src: &dyn ReadOnlySource, start: u64, end: u64) -> Result<Vec<HeicItemLocation>> {
        if start + 4 > end {
            return Ok(Vec::new());
        }
        let version_flags = src.read_vec(start, 4)?;
        let version = version_flags[0];
        let offset_size = (version_flags[1] >> 4) & 0x0F;
        let length_size = version_flags[1] & 0x0F;
        let base_offset_size = (version_flags[2] >> 4) & 0x0F;
        let index_size = version_flags[2] & 0x0F;
        
        let item_count = if version < 2 {
            u16::from_be_bytes([version_flags[2], version_flags[3]]) as u32
        } else {
            u32::from_be_bytes([version_flags[0], version_flags[1], version_flags[2], version_flags[3]])
        };

        let mut offset = start + 4;
        let mut items = Vec::new();

        for _ in 0..item_count {
            if offset + 2 > end { break; }
            let item_id = if version < 2 {
                u16::from_be_bytes(src.read_vec(offset, 2)?.try_into().unwrap()) as u32
            } else {
                u32::from_be_bytes(src.read_vec(offset, 4)?.try_into().unwrap())
            };
            offset += if version < 2 { 2 } else { 4 };

            if offset + 2 > end { break; }
            let construction_method = src.read_vec(offset, 2)?[0];
            offset += 2;

            if offset + 2 > end { break; }
            let data_reference_index = u16::from_be_bytes(src.read_vec(offset, 2)?.try_into().unwrap());
            offset += 2;

            let base_offset = if base_offset_size > 0 {
                self.read_sized_int(src, offset, base_offset_size)? as u64
            } else { 0 };
            offset += base_offset_size as u64;

            let extent_count = if version < 2 {
                u16::from_be_bytes(src.read_vec(offset, 2)?.try_into().unwrap()) as u32
            } else {
                u32::from_be_bytes(src.read_vec(offset, 4)?.try_into().unwrap())
            };
            offset += if version < 2 { 2 } else { 4 };

            let mut extents = Vec::new();
            for _ in 0..extent_count {
                let extent_offset = self.read_sized_int(src, offset, offset_size)? as u64;
                offset += offset_size as u64;
                let extent_length = self.read_sized_int(src, offset, length_size)? as u64;
                offset += length_size as u64;
                
                let absolute_offset = base_offset + extent_offset;
                extents.push(BlockRange::new(absolute_offset, extent_length));
            }

            items.push(HeicItemLocation {
                item_id,
                construction_method,
                data_reference_index,
                base_offset,
                extents,
                item_type: [0, 0, 0, 0],
                complete: false,
            });
        }

        Ok(items)
    }

    fn parse_ipma_box(&self, src: &dyn ReadOnlySource, start: u64, end: u64) -> Result<Vec<HeicItemPropertyAssociation>> {
        if start + 8 > end {
            return Ok(Vec::new());
        }
        let header = src.read_vec(start, 8)?;
        let entry_count = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let mut offset = start + 8;
        let mut associations = Vec::new();

        for _ in 0..entry_count {
            if offset + 4 > end { break; }
            let item_id = u32::from_be_bytes(src.read_vec(offset, 4)?.try_into().unwrap());
            offset += 4;

            if offset + 2 > end { break; }
            let association_count = u16::from_be_bytes(src.read_vec(offset, 2)?.try_into().unwrap());
            offset += 2;

            for _ in 0..association_count {
                if offset + 4 > end { break; }
                let essential = src.read_vec(offset, 1)?[0] & 0x80 != 0;
                let property_index = u32::from_be_bytes([
                    src.read_vec(offset, 1)?[0] & 0x7F,
                    src.read_vec(offset + 1, 1)?[0],
                    src.read_vec(offset + 2, 1)?[0],
                    src.read_vec(offset + 3, 1)?[0],
                ]) >> 8; // Actually 24-bit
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

    /// Find the primary item's extents from iloc
    fn get_primary_item_extents(
        &self,
        src: &dyn ReadOnlySource,
        meta_start: u64,
        meta_end: u64,
    ) -> Result<Vec<BlockRange>> {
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

        for item in iloc {
            if item.item_id == pitm {
                return Ok(item.extents);
            }
        }

        Ok(Vec::new())
    }
}

#[derive(Debug, Clone)]
struct BoxHeader {
    boxtype: [u8; 4],
    size: u64,
    header_size: u8,
    extended: bool,
}

#[derive(Debug, Clone)]
struct HeicMeta {
    pitm: Option<u32>,
    iloc: Option<Vec<HeicItemLocation>>,
    ipma: Option<Vec<HeicItemPropertyAssociation>>,
}

#[derive(Debug, Clone, PartialEq)]
struct HeicItemLocation {
    item_id: u32,
    construction_method: u8,
    data_reference_index: u16,
    base_offset: u64,
    extents: Vec<BlockRange>,
    item_type: [u8; 4],
    complete: bool,
}

#[derive(Debug, Clone)]
struct HeicItemPropertyAssociation {
    item_id: u32,
    property_index: u32,
    essential: bool,
}

// HEIC continuation state
#[derive(Debug, Clone, PartialEq)]
struct HeicContinuationState {
    /// Expected item ID we're currently assembling
    current_item_id: Option<u32>,
    /// Current extent index within the item
    current_extent_index: usize,
    /// Item locations from iloc
    item_locations: Vec<HeicItemLocation>,
    /// Primary item ID from pitm
    primary_item_id: Option<u32>,
    /// Whether we're in mdat
    in_mdat: bool,
    /// mdat end offset
    mdat_end: Option<u64>,
}

impl FragmentFormat for HeicFormat {
    fn name(&self) -> &'static str {
        "heic"
    }

    fn max_size(&self) -> u64 {
        4 * 1024 * 1024 * 1024 // 4 GB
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
        match size32 {
            1 => {
                // Extended size - need 16 bytes for ftyp header
                if head.len() < 16 { return Ok(None); }
                let brand = [head[8], head[9], head[10], head[11]];
                if self.is_heic_brand(&brand) {
                    Ok(Some(16))
                } else {
                    Ok(None)
                }
            }
            size if size >= 8 => {
                let brand = [head[8], head[9], head[10], head[11]];
                if self.is_heic_brand(&brand) {
                    Ok(Some(8))
                } else {
                    Ok(None)
                }
            }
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
        // Walk boxes to find complete structure
        let mut offset = start;
        let mut found_meta = false;
        let mut found_mdat = false;
        let mut mdat_end = None;

        while offset + 8 <= limit {
            if let Some(box_header) = self.read_box_header(source, offset)? {
                let box_end = offset + box_header.size;
                if box_end > limit {
                    return Ok(None); // Incomplete box
                }

                match box_header.boxtype {
                    b if b == *META_BOX => found_meta = true,
                    b if b == *MDAT_BOX => {
                        found_mdat = true;
                        mdat_end = Some(box_end);
                    }
                    _ => {}
                }

                offset = box_end;
            } else {
                return Ok(None);
            }
        }

        if found_meta && found_mdat && mdat_end == Some(limit) {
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
            Some(h) if &h.boxtype == FTYP_BOX && self.is_heic_brand(&[h.boxtype[0], h.boxtype[1], h.boxtype[2], h.boxtype[3]]) => h,
            _ => return Ok(None),
        };
        let mut offset = header_offset + ftyp_header.size;

        // Find meta and mdat boxes
        let mut meta_start = None;
        let mut meta_end = None;
        let mut mdat_start = None;
        let mut mdat_end = None;

        while offset + 8 <= limit {
            if let Some(box_header) = self.read_box_header(source, offset)? {
                let box_end = offset + box_header.size;
                if box_end > limit {
                    break; // Incomplete - fragmented
                }

                match box_header.boxtype {
                    b if b == *META_BOX => {
                        meta_start = Some(offset);
                        meta_end = Some(box_end);
                    }
                    b if b == *MDAT_BOX => {
                        mdat_start = Some(offset);
                        mdat_end = Some(box_end);
                    }
                    _ => {}
                }

                offset = box_end;
            } else {
                break;
            }
        }

        // If we have complete structure in this range, it's contiguous
        if meta_start.is_some() && mdat_start.is_some() && mdat_end == Some(limit) {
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

        // Parse meta to get item locations
        let item_locations = if let (Some(ms), Some(me)) = (meta_start, meta_end) {
            self.parse_meta_box(source, ms + 4, me)?
                .map(|m| m.iloc.unwrap_or_default())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let primary_item_id = if let (Some(ms), Some(me)) = (meta_start, meta_end) {
            self.parse_meta_box(source, ms + 4, me)?
                .and_then(|m| m.pitm)
        } else {
            None
        };

        // Build initial fragments from parsed boxes
        let mut fragments = Vec::new();
        let mut logical_offset = 0;

        // ftyp fragment
        fragments.push(ValidatedFragment {
            range: BlockRange::new(header_offset, ftyp_header.size),
            logical_offset,
            evidence: FragmentEvidence::HeicItemLocationSequence { verified_items: 0 },
            confidence: 90,
            metadata: FragmentMetadata {
                heic_item_type: Some(ftyp_header.boxtype),
                ..Default::default()
            },
        });
        logical_offset += ftyp_header.size;

        // meta fragment
        if let (Some(ms), Some(me)) = (meta_start, meta_end) {
            fragments.push(ValidatedFragment {
                range: BlockRange::new(ms, me - ms),
                logical_offset,
                evidence: FragmentEvidence::HeicItemLocationSequence { verified_items: 0 },
                confidence: 85,
                metadata: FragmentMetadata {
                    heic_item_type: Some(*META_BOX),
                    ..Default::default()
                },
            });
            logical_offset += me - ms;
        }

        // mdat fragment (what we have)
        if let (Some(mds), Some(_)) = (mdat_start, mdat_end) {
            let available = limit - mds;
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
            // We're in mdat, need to continue
            ContinuationState::MidStructure {
                description: "HEIC mdat continuation".to_string(),
                consumed: offset.saturating_sub(mdat_start.unwrap_or(0)),
                expected: mdat_end.unwrap_or(0).saturating_sub(mdat_start.unwrap_or(0)),
                validation: ValidationState::Heic {
                    item_locations: item_locations.into_iter().map(|il| crate::fragment_graph::HeicItemLocation {
                        item_id: il.item_id,
                        item_type: [0,0,0,0],
                        extents: il.extents,
                        complete: false,
                    }).collect(),
                },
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
            ContinuationState::MidStructure { validation, .. } => {
                if let ValidationState::Heic { item_locations } = validation {
                    item_locations
                } else {
                    return Ok(AttachResult::None);
                }
            }
            _ => return Ok(AttachResult::None),
        };

        // Check if this range covers any expected item extents
        let mut matched_extents = Vec::new();
        for item_loc in item_locations {
            for extent in &item_loc.extents {
                if extent.overlaps(&range) {
                    matched_extents.push((item_loc.item_id, extent.clone()));
                }
            }
        }

        if matched_extents.is_empty() {
            return Ok(AttachResult::None);
        }

        // Create fragment for the matched portion
        let fragment_start = range.start;
        let fragment_end = range.end.min(source.len());
        
        // Verify the fragment can be read
        let _ = source.read_vec(fragment_start, fragment_end.saturating_sub(fragment_start))?;

        let fragment = ValidatedFragment {
            range: BlockRange::new(fragment_start, fragment_end.saturating_sub(fragment_start)),
            logical_offset: 0, // Will be set during assembly
            evidence: FragmentEvidence::HeicItemLocationSequence { 
                verified_items: matched_extents.len() as u64 
            },
            confidence: 80,
            metadata: FragmentMetadata {
                heic_item_id: matched_extents.first().map(|(id, _)| *id),
                heic_item_type: Some(*MDAT_BOX),
                ..Default::default()
            },
        };

        // Check if we've covered all primary item extents
        let primary_id = item_locations.first().map(|il| il.item_id);
        let all_covered = if let Some(pid) = primary_id {
            item_locations.iter()
                .filter(|il| il.item_id == pid)
                .flat_map(|il| &il.extents)
                .all(|extent| {
                    matched_extents.iter().any(|(_, mextent)| {
                        mextent.start <= extent.start && mextent.end >= extent.end
                    })
                })
        } else {
            false
        };

        if all_covered {
            Ok(AttachResult::Complete {
                fragment,
                chunks_added: 1,
            })
        } else {
            Ok(AttachResult::Continue {
                fragment,
                new_state: ContinuationState::MidStructure {
                    description: "HEIC mdat continuation".to_string(),
                    consumed: 0,
                    expected: 0,
                    validation: ValidationState::Heic { 
                        item_locations: item_locations.clone() 
                    },
                },
                chunks_added: 1,
            })
        }
    }

    fn validate_assembled(
        &self,
        source: &dyn ReadOnlySource,
        fragments: &[ValidatedFragment],
    ) -> Result<bool> {
        // Assemble bytes and validate structure
        let mut assembled = Vec::new();
        for frag in fragments {
            match &frag.range {
                BlockRange { start, end } => {
                    let bytes = source.read_vec(*start, end - start)?;
                    assembled.extend_from_slice(&bytes);
                }
            }
        }

        if assembled.len() < 16 {
            return Ok(false);
        }

        // Validate ftyp
        if &assembled[4..8] != FTYP_BOX {
            return Ok(false);
        }
        let brand = [assembled[8], assembled[9], assembled[10], assembled[11]];
        if !self.is_heic_brand(&brand) {
            return Ok(false);
        }

        // Walk boxes to find meta and mdat
        let mut offset = 0;
        let mut found_meta = false;
        let mut found_mdat = false;

        while offset + 8 <= assembled.len() {
            let size32 = u32::from_be_bytes([
                assembled[offset], assembled[offset+1], 
                assembled[offset+2], assembled[offset+3]
            ]);
            let boxtype = [
                assembled[offset+4], assembled[offset+5],
                assembled[offset+6], assembled[offset+7]
            ];

            let (box_size, header_size) = if size32 == 1 {
                if offset + 16 > assembled.len() { return Ok(false); }
                let ext = u64::from_be_bytes([
                    assembled[offset+8], assembled[offset+9],
                    assembled[offset+10], assembled[offset+11],
                    assembled[offset+12], assembled[offset+13],
                    assembled[offset+14], assembled[offset+15],
                ]);
                (ext, 16)
            } else if size32 >= 8 {
                (size32 as u64, 8)
            } else {
                return Ok(false);
            };

            if (offset as u64) + box_size > assembled.len() as u64 {
                return Ok(false);
            }

            match boxtype {
                b if b == *META_BOX => found_meta = true,
                b if b == *MDAT_BOX => found_mdat = true,
                _ => {}
            }

            offset = (offset as u64).saturating_add(box_size) as usize;
        }

        Ok(found_meta && found_mdat && (offset as u64) == assembled.len() as u64)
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

impl fmt::Display for HeicFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HEIC/AVIF")
    }
}

/// AVIF format (same structure, different brands)
#[derive(Debug, Clone, Default)]
pub struct AvifFormat;

impl AvifFormat {
    pub fn new() -> Self {
        Self
    }
}

impl FragmentFormat for AvifFormat {
    fn name(&self) -> &'static str {
        "avif"
    }

    fn max_size(&self) -> u64 {
        4 * 1024 * 1024 * 1024
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        let heic = HeicFormat::new();
        heic.find_header(source, offset)
    }

    fn find_contiguous_end(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        max_len: u64,
    ) -> Result<Option<u64>> {
        let heic = HeicFormat::new();
        heic.find_contiguous_end(source, start, max_len)
    }

    fn parse_header(
        &self,
        source: &dyn ReadOnlySource,
        header_offset: u64,
        range_end: u64,
    ) -> Result<Option<HeaderParseResult>> {
        let heic = HeicFormat::new();
        heic.parse_header(source, header_offset, range_end)
    }

    fn attach_range(
        &self,
        source: &dyn ReadOnlySource,
        range: BlockRange,
        state: &ContinuationState,
    ) -> Result<AttachResult> {
        let heic = HeicFormat::new();
        heic.attach_range(source, range, state)
    }

    fn validate_assembled(
        &self,
        source: &dyn ReadOnlySource,
        fragments: &[ValidatedFragment],
    ) -> Result<bool> {
        let heic = HeicFormat::new();
        heic.validate_assembled(source, fragments)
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
        let heic = HeicFormat::new();
        assert!(heic.is_heic_brand(b"heic"));
        assert!(heic.is_heic_brand(b"heix"));
        assert!(heic.is_heic_brand(b"avif"));
        assert!(heic.is_heic_brand(b"avis"));
        assert!(heic.is_heic_brand(b"mif1"));
        assert!(!heic.is_heic_brand(b"mp4 "));
        assert!(!heic.is_heic_brand(b"isom"));
    }

    #[test]
    fn test_heic_header_detection() {
        let heic = HeicFormat::new();
        
        // Build minimal HEIC ftyp
        let mut data = Vec::new();
        // size (32-bit) = 24
        data.extend_from_slice(&24u32.to_be_bytes());
        // ftyp
        data.extend_from_slice(b"ftyp");
        // major brand = heic
        data.extend_from_slice(b"heic");
        // minor version
        data.extend_from_slice(&0u32.to_be_bytes());
        // compatible brands
        data.extend_from_slice(b"heic");
        data.extend_from_slice(b"mif1");
        
        let source = BufferSource::new(data);
        // find_header returns the header size (8 for standard box), not the box size
        assert_eq!(heic.find_header(&source, 0).unwrap(), Some(8));
    }

    #[test]
    fn test_avif_header_detection() {
        let avif = AvifFormat::new();
        
        let mut data = Vec::new();
        data.extend_from_slice(&24u32.to_be_bytes());
        data.extend_from_slice(b"ftyp");
        data.extend_from_slice(b"avif");
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(b"avif");
        data.extend_from_slice(b"avis");
        
        let source = BufferSource::new(data);
        // find_header returns the header size (8 for standard box), not the box size
        assert_eq!(avif.find_header(&source, 0).unwrap(), Some(8));
    }
}