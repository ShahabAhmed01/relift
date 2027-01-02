//! MKV/WebM (EBML) Fragment Reassembly
//!
//! MKV and WebM are EBML (Extensible Binary Meta Language) containers. Fragment
//! reassembly walks the EBML element tree: each element carries a declared ID
//! and data size, so a fragmented element's data can be chained across free
//! ranges by following size-declared element boundaries. CRC-32 elements (e.g.
//! the Segment CRC-32 in the SeekHead/Info region when present) provide
//! structural evidence for fragment association.
//!
//! EBML encoding (ISO/IEC 23001 / Matroska spec):
//! - Element ID: variable-length integer whose leading bits encode the length:
//!   `1xxxxxxx` = 1 byte, `01xxxxxx` = 2 bytes, `001xxxxx` = 3 bytes, etc.
//! - Element data size: variable-length integer with the same width coding,
//!   except size `0x00...` (all width bits clear) means "unknown size" (used
//!   by the top-level Segment element).
//!
//! Reassembly anchors on the EBML header (`\x1A\x45\xDF\xA3`) and reads the
//! Segment's declared size to establish the file's exact logical end. The
//! remaining segment body becomes a required extent: free ranges overlapping
//! it are chained until the extent is covered, and the assembled bytes are
//! re-validated end to end (EBML header + declared-size Segment + child
//! elements consuming the segment exactly).
//!
//! Segments with an unknown size (all width bits clear) have no provable end,
//! so fragmented reassembly declines them fail-closed; complete unknown-size
//! files are still emitted by the primary carver.

use std::fmt;

use crate::error::Result;

/// `(id_bytes, id_len, data_start, data_len, total_len)`.
type ElementHeader = (u64, u64, u64, u64, u64);

use crate::fragment_graph::{
    AttachResult, BlockRange, ContinuationState, FragmentEvidence, FragmentFormat,
    FragmentMetadata, HeaderParseResult, HeaderSignature, SearchBudget, ValidatedFragment,
    ValidationState,
};
use crate::source::ReadOnlySource;

const EBML_HEADER_ID: &[u8; 4] = b"\x1A\x45\xDF\xA3";
const SEGMENT_ID: &[u8; 4] = b"\x18\x53\x80\x67";
/// Decoded Segment element ID (`\x18\x53\x80\x67` with width bits kept).
const SEGMENT_ID_VALUE: u64 = 0x1853_8067;

/// MKV/WebM format implementation for fragment graph
#[derive(Debug, Clone, Default)]
pub struct MkvFormat;

impl MkvFormat {
    pub fn new() -> Self {
        Self
    }

    /// Read an EBML variable-length integer (ID or size coding). Returns the
    /// decoded value and the number of bytes consumed. On an unknown-size
    /// marker (all width bits clear for size coding) returns `Ok(None)`.
    fn read_ebml_int(
        src: &dyn ReadOnlySource,
        offset: u64,
        is_size: bool,
    ) -> Result<Option<(u64, u64)>> {
        if offset >= src.len() {
            return Ok(None);
        }
        let first = src.read_vec(offset, 1)?[0];

        let width = match first {
            0x80..=0xFF => 1usize,
            0x40..=0x7F => 2,
            0x20..=0x3F => 3,
            0x10..=0x1F => 4,
            0x08..=0x0F => 5,
            0x04..=0x07 => 6,
            0x02..=0x03 => 7,
            0x01 => 8,
            0x00 => {
                // Size coding only: unknown size.
                if is_size {
                    return Ok(Some((0, 1)));
                }
                return Ok(None);
            }
        };

        if offset + width as u64 > src.len() {
            return Ok(None);
        }
        let bytes = src.read_vec(offset, width as u64)?;
        let mut val: u64 = 0;
        for (i, &b) in bytes.iter().enumerate() {
            if i == 0 {
                if is_size {
                    // Size coding: mask out the width-indicating bits.
                    let mask = 0xFFu8 >> width;
                    val = u64::from(b & mask);
                } else {
                    // ID coding: the leading bits are part of the ID value.
                    val = u64::from(b);
                }
            } else {
                val = (val << 8) | u64::from(b);
            }
        }
        Ok(Some((val, width as u64)))
    }

    /// Read one complete EBML element at `offset`. Returns `(id_bytes, id_len,
    /// data_start, data_len, total_len)` or None if the element header is
    /// incomplete or not a valid element start.
    fn read_element_header(
        src: &dyn ReadOnlySource,
        offset: u64,
        limit: u64,
    ) -> Result<Option<ElementHeader>> {
        let id_opt = Self::read_ebml_int(src, offset, false)?;
        let (id, id_len) = match id_opt {
            Some(v) => v,
            None => return Ok(None),
        };
        let size_start = offset + id_len;
        if size_start >= limit {
            return Ok(None);
        }
        let size_opt = Self::read_ebml_int(src, size_start, true)?;
        let (data_size, size_len) = match size_opt {
            Some((0, _)) => return Ok(None), // unknown size - not a complete element here
            Some(v) => v,
            None => return Ok(None),
        };
        let data_start = size_start + size_len;
        let total_len = id_len + size_len + data_size;
        Ok(Some((id, id_len, data_start, data_size, total_len)))
    }

    /// Walk a contiguous run of complete EBML elements from `offset` up to
    /// `limit`, returning the offset just past the last fully-contained element
    /// and whether a Segment element was seen.
    fn walk_elements(
        &self,
        src: &dyn ReadOnlySource,
        mut offset: u64,
        limit: u64,
    ) -> Result<(u64, bool)> {
        let mut saw_segment = false;
        while offset < limit {
            match MkvFormat::read_element_header(src, offset, limit)? {
                Some((_id, id_len, _data_start, _data_size, total_len)) => {
                    let element_end = offset + total_len;
                    if element_end > limit {
                        // Element extends past the available bytes: fragmented.
                        break;
                    }
                    // Check the four-byte ID prefix for known MKV IDs.
                    if element_end > offset + 4 {
                        let id_bytes = src.read_vec(offset, id_len.min(4) as u64)?;
                        if id_bytes.as_slice() == SEGMENT_ID {
                            saw_segment = true;
                        }
                    }
                    offset = element_end;
                }
                None => break,
            }
        }
        Ok((offset, saw_segment))
    }
}

impl FragmentFormat for MkvFormat {
    fn name(&self) -> &'static str {
        "mkv"
    }

    fn max_size(&self) -> u64 {
        8 * 1024 * 1024 * 1024 // 8 GB
    }

    fn header_signature(&self) -> Option<HeaderSignature> {
        Some(HeaderSignature {
            pattern: EBML_HEADER_ID,
            anchor_offset: 0,
        })
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        if offset + 4 > source.len() {
            return Ok(None);
        }
        let head = source.read_vec(offset, 4)?;
        if head.as_slice() != EBML_HEADER_ID {
            return Ok(None);
        }
        // Return the full EBML header element length so callers know where it ends.
        match MkvFormat::read_element_header(source, offset, source.len())? {
            Some((_, _, _, _, total_len)) => Ok(Some(total_len)),
            None => Ok(Some(4)), // at least the ID is a valid EBML header start
        }
    }

    fn find_contiguous_end(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        max_len: u64,
    ) -> Result<Option<u64>> {
        let limit = start.saturating_add(max_len).min(source.len());

        // EBML header element.
        let Some((_, _, _, _, header_len)) = MkvFormat::read_element_header(source, start, limit)?
        else {
            return Ok(None);
        };
        let after_header = start.saturating_add(header_len);
        if after_header >= limit {
            return Ok(None);
        }

        // Segment element with a declared size.
        let Some((seg_id, _, seg_data_start, seg_size, _)) =
            MkvFormat::read_element_header(source, after_header, limit)?
        else {
            return Ok(None);
        };
        if seg_id != SEGMENT_ID_VALUE || seg_size == 0 {
            // Unknown-size Segment: the file end cannot be proven.
            return Ok(None);
        }
        let seg_end = seg_data_start.saturating_add(seg_size);
        if seg_end <= limit {
            Ok(Some(seg_end.saturating_sub(start)))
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

        // Read the EBML header element fully to establish where it ends.
        let Some((_, _, _, _, header_len)) =
            MkvFormat::read_element_header(source, header_offset, limit)?
        else {
            return Ok(None);
        };
        let header_end = header_offset.saturating_add(header_len);
        if header_end > limit {
            return Ok(None);
        }

        // The element directly after the EBML header must be the Segment.
        let Some((seg_id, _, seg_data_start, seg_size, _)) =
            MkvFormat::read_element_header(source, header_end, limit)?
        else {
            return Ok(None);
        };
        if seg_id != SEGMENT_ID_VALUE {
            return Ok(None);
        }
        if seg_size == 0 {
            // Unknown-size Segment: no declared end exists, so no fragment
            // chain can be completed with structural evidence. Fail closed —
            // the primary carver still handles complete unknown-size files.
            return Ok(None);
        }
        let seg_end = seg_data_start.saturating_add(seg_size);

        // Walk the Segment's child elements within this range.
        let walk_limit = limit.min(seg_end);
        let (walk_end, _saw_segment) = self.walk_elements(source, seg_data_start, walk_limit)?;

        // Complete contiguous file inside this range: the primary carver
        // owns it (find_contiguous_end normally declines it first).
        if walk_end >= seg_end && seg_end <= limit {
            return Ok(Some(HeaderParseResult {
                prefix_end: seg_end,
                state: ContinuationState::Terminal,
                fragments: vec![ValidatedFragment {
                    range: BlockRange::new(header_offset, seg_end - header_offset),
                    logical_offset: 0,
                    evidence: FragmentEvidence::ExactContiguous,
                    confidence: 100,
                    metadata: FragmentMetadata::default(),
                }],
                is_complete: true,
            }));
        }

        // The prefix fragment covers the whole header range. Because
        // find_contiguous_end already declined any file whose segment ends
        // inside this range, the segment provably continues past it: every
        // byte of the range — complete elements and the cut element's
        // header/data alike — belongs to the file and must join.
        let range_len = limit.saturating_sub(header_offset);
        let fragments = vec![ValidatedFragment {
            range: BlockRange::new(header_offset, range_len),
            logical_offset: 0,
            evidence: FragmentEvidence::MkvElementSequence {
                verified_elements: 0,
            },
            confidence: 90,
            metadata: FragmentMetadata::default(),
        }];

        // Segment body still required beyond this range (absolute coords).
        let pending = if limit < seg_end {
            vec![BlockRange::new(limit, seg_end - limit)]
        } else {
            Vec::new()
        };

        Ok(Some(HeaderParseResult {
            prefix_end: limit,
            state: ContinuationState::MidStructure {
                description: "MKV segment body continuation".to_string(),
                consumed: walk_end.saturating_sub(header_end),
                expected: seg_end.saturating_sub(walk_end),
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

        // Only ranges overlapping the still-required segment body are
        // plausible continuations.
        if !pending.iter().any(|e| e.overlaps(&range)) {
            return Ok(AttachResult::None);
        }
        if range.length() == 0 {
            return Ok(AttachResult::None);
        }
        if source.read_vec(range.start, range.length()).is_err() {
            return Ok(AttachResult::None);
        }

        let fragment = ValidatedFragment {
            range,
            logical_offset: 0,
            evidence: FragmentEvidence::MkvElementSequence {
                verified_elements: 1,
            },
            confidence: 80,
            metadata: FragmentMetadata::default(),
        };

        // Terminate once this range covers the end of the declared segment;
        // final structural proof happens in validate_assembled.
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
                    description: "MKV segment body continuation".to_string(),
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
        if assembled.len() < 16 {
            return Ok(false);
        }

        // Must start with the EBML header ID.
        if assembled[..4] != *EBML_HEADER_ID {
            return Ok(false);
        }

        let vsrc = crate::source::BufferSource::new(assembled);
        let limit = vsrc.len();

        // EBML header element.
        let Some((_, _, _, _, header_len)) = MkvFormat::read_element_header(&vsrc, 0, limit)?
        else {
            return Ok(false);
        };
        if header_len == 0 || header_len >= limit {
            return Ok(false);
        }

        // Segment with a declared size.
        let Some((seg_id, _, seg_data_start, seg_size, _)) =
            MkvFormat::read_element_header(&vsrc, header_len, limit)?
        else {
            return Ok(false);
        };
        if seg_id != SEGMENT_ID_VALUE || seg_size == 0 {
            return Ok(false);
        }
        let seg_end = seg_data_start.saturating_add(seg_size);
        if seg_end > limit {
            // Segment body truncated: the chain lost bytes.
            return Ok(false);
        }

        // Every child element must consume the segment body exactly. Bytes
        // after the declared segment end are trailing free space inside the
        // last fragment and are tolerated (the file's logical end is the
        // segment end).
        let (walk_end, _) = MkvFormat::new().walk_elements(&vsrc, seg_data_start, seg_end)?;
        Ok(walk_end == seg_end)
    }

    fn search_budget(&self) -> SearchBudget {
        SearchBudget {
            max_nodes: 4096,
            max_leaves: 8,
            max_depth: 1024,
            max_total_size: 8 * 1024 * 1024 * 1024,
        }
    }

    fn evidence_type(&self) -> FragmentEvidence {
        FragmentEvidence::MkvElementSequence {
            verified_elements: 0,
        }
    }

    fn make_validator_source(&self, bytes: Vec<u8>) -> Box<dyn ReadOnlySource> {
        Box::new(crate::source::BufferSource::new(bytes))
    }
}

/// WebM format (MKV profile, EBML doc type `webm`)
#[derive(Debug, Clone, Default)]
pub struct WebMFormat;

impl WebMFormat {
    pub fn new() -> Self {
        Self
    }
}

impl FragmentFormat for WebMFormat {
    fn name(&self) -> &'static str {
        "webm"
    }

    fn max_size(&self) -> u64 {
        8 * 1024 * 1024 * 1024
    }

    fn header_signature(&self) -> Option<HeaderSignature> {
        Some(HeaderSignature {
            pattern: EBML_HEADER_ID,
            anchor_offset: 0,
        })
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        if offset + 4 > source.len() {
            return Ok(None);
        }
        let head = source.read_vec(offset, 4)?;
        if head.as_slice() != EBML_HEADER_ID {
            return Ok(None);
        }
        // WebM: EBML header doc type must be "webm" at the doc-type element.
        // Do a cheap check: read more of the header and look for "webm" ASCII.
        let head_more = source.read_vec(offset, 64).ok();
        if let Some(h) = head_more {
            if h.windows(4).any(|w| w == b"webm") {
                // Return the full EBML header element length.
                match MkvFormat::read_element_header(source, offset, source.len())? {
                    Some((_, _, _, _, total_len)) => return Ok(Some(total_len)),
                    None => return Ok(Some(4)),
                }
            }
        }
        Ok(None)
    }

    fn find_contiguous_end(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        max_len: u64,
    ) -> Result<Option<u64>> {
        MkvFormat.find_contiguous_end(source, start, max_len)
    }

    fn parse_header(
        &self,
        source: &dyn ReadOnlySource,
        header_offset: u64,
        range_end: u64,
    ) -> Result<Option<HeaderParseResult>> {
        MkvFormat.parse_header(source, header_offset, range_end)
    }

    fn attach_range(
        &self,
        source: &dyn ReadOnlySource,
        range: BlockRange,
        state: &ContinuationState,
    ) -> Result<AttachResult> {
        MkvFormat.attach_range(source, range, state)
    }

    fn validate_assembled(
        &self,
        source: &dyn ReadOnlySource,
        fragments: &[ValidatedFragment],
    ) -> Result<bool> {
        MkvFormat.validate_assembled(source, fragments)
    }

    fn search_budget(&self) -> SearchBudget {
        MkvFormat.search_budget()
    }

    fn evidence_type(&self) -> FragmentEvidence {
        FragmentEvidence::MkvElementSequence {
            verified_elements: 0,
        }
    }

    fn make_validator_source(&self, bytes: Vec<u8>) -> Box<dyn ReadOnlySource> {
        Box::new(crate::source::BufferSource::new(bytes))
    }
}

impl fmt::Display for WebMFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WebM")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    /// Build a minimal valid EBML segment: EBML header (size=5 data) +
    /// Segment (declared size 4) containing one valid child element, so
    /// `validate_assembled` accepts it end to end.
    fn minimal_mkv() -> Vec<u8> {
        let mut data = Vec::new();
        // EBML header: ID(4) + size(1)=5 + data(5 bytes)
        data.extend_from_slice(EBML_HEADER_ID);
        data.extend_from_slice(&[0x85]); // size = 5
        data.extend_from_slice(&[1, 1, 4, 8, 0]); // 5 bytes of header data
                                                  // Segment: ID(4) + size(1)=4 + one child element (4 bytes)
        data.extend_from_slice(SEGMENT_ID);
        data.extend_from_slice(&[0x84]); // size = 4
                                         // Child: EBMLVersion (ID 0x4282), size 1, value 1
        data.extend_from_slice(&[0x42, 0x82, 0x81, 0x01]);
        data
    }

    /// Build an MKV with a declared-size Segment and a large child element
    /// whose payload can be split for fragment tests.
    fn segmented_mkv(payload_len: u64) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(EBML_HEADER_ID);
        data.extend_from_slice(&[0x85]);
        data.extend_from_slice(&[1, 1, 4, 8, 0]);
        // Segment: ID(4) + 2-byte size + children.
        let seg_size = 4 + 4 + payload_len; // child A (4) + child B header (4) + payload
        data.extend_from_slice(SEGMENT_ID);
        data.push(0x40 | (((seg_size >> 8) as u8) & 0x3F));
        data.push((seg_size & 0xFF) as u8);
        // Child A: EBMLVersion (ID 0x4282), size 1, value 1.
        data.extend_from_slice(&[0x42, 0x82, 0x81, 0x01]);
        // Child B: ID 0x4285, 2-byte size, payload.
        data.extend_from_slice(&[0x42, 0x85]);
        data.push(0x40 | (((payload_len >> 8) as u8) & 0x3F));
        data.push((payload_len & 0xFF) as u8);
        data.extend_from_slice(&vec![0x5A; payload_len as usize]);
        data
    }

    #[test]
    fn test_ebml_header_detection() {
        let mkv = MkvFormat;
        let source = BufferSource::new(minimal_mkv());
        assert_eq!(mkv.find_header(&source, 0).unwrap(), Some(10));
    }

    #[test]
    fn test_webm_doc_type_detection() {
        let webm = WebMFormat;
        let mut data = Vec::new();
        data.extend_from_slice(EBML_HEADER_ID);
        data.extend_from_slice(&[0x86]); // size 6
        data.extend_from_slice(&[1, 1, 4, 8]); // header fields
        data.extend_from_slice(b"webm"); // docType
                                         // Pad so the 64-byte probe read in find_header succeeds.
        data.resize(64, 0);
        let source = BufferSource::new(data);
        assert_eq!(webm.find_header(&source, 0).unwrap(), Some(11));
    }

    #[test]
    fn test_validate_assembled_accepts_valid_mkv() {
        let mkv = MkvFormat;
        let data = minimal_mkv();
        let source = BufferSource::new(data.clone());
        let frag = ValidatedFragment {
            range: BlockRange::new(0, data.len() as u64),
            logical_offset: 0,
            evidence: FragmentEvidence::ExactContiguous,
            confidence: 100,
            metadata: FragmentMetadata::default(),
        };
        assert!(mkv.validate_assembled(&source, &[frag]).unwrap());
    }

    #[test]
    fn test_fragmented_mkv_reconstructs_through_graph() {
        use crate::fragment_graph::FragmentGraph;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let payload = 2000u64;
        let data = segmented_mkv(payload);
        // Child B payload starts at offset 24 (header 10 + segment 6 + child A 4
        // + child B header 4). Cut inside the payload.
        let split = 24 + (payload as usize) / 2;
        let gap = 512u64;

        let mut media = Vec::new();
        media.extend_from_slice(&data[..split]);
        media.extend_from_slice(&vec![0xCD; gap as usize]);
        media.extend_from_slice(&data[split..]);
        let src = BufferSource::new(media);

        let ranges = vec![
            BlockRange::new(0, split as u64),
            BlockRange::new(split as u64 + gap, src.len() - split as u64 - gap),
        ];

        let graph = FragmentGraph::new(
            Box::new(MkvFormat::new()),
            &src,
            ranges,
            Arc::new(AtomicBool::new(false)),
        );
        let results = graph.reconstruct_all().unwrap();
        assert_eq!(results.len(), 1, "expected exactly one reconstruction");
        let rec = &results[0];
        assert_eq!(rec.format, "mkv");
        assert!(rec.complete);
        assert_eq!(rec.total_size, data.len() as u64);

        let mut assembled = Vec::new();
        for frag in &rec.fragments {
            assembled
                .extend_from_slice(&src.read_vec(frag.range.start, frag.range.length()).unwrap());
        }
        assert_eq!(assembled, data);
    }

    #[test]
    fn test_unknown_size_segment_is_declined() {
        let mut data = Vec::new();
        data.extend_from_slice(EBML_HEADER_ID);
        data.extend_from_slice(&[0x85]);
        data.extend_from_slice(&[1, 1, 4, 8, 0]);
        data.extend_from_slice(SEGMENT_ID);
        data.push(0x01); // unknown-size size coding
        data.extend_from_slice(&[0x42, 0x82, 0x81, 0x01]);
        let src = BufferSource::new(data);

        let f = MkvFormat::new();
        // The EBML header is still detected...
        assert!(f.find_header(&src, 0).unwrap().is_some());
        // ...but without a declared segment size no chain can be completed
        // with evidence, so the header parse declines (fail closed).
        assert!(f.parse_header(&src, 0, src.len()).unwrap().is_none());
    }

    #[test]
    fn test_truncated_segment_fails_validation() {
        let data = segmented_mkv(2000);
        // Only the first fragment: the segment body is truncated.
        let src = BufferSource::new(data[..1024].to_vec());
        let frag = ValidatedFragment {
            range: BlockRange::new(0, 1024),
            logical_offset: 0,
            evidence: FragmentEvidence::ExactContiguous,
            confidence: 100,
            metadata: FragmentMetadata::default(),
        };
        assert!(!MkvFormat.validate_assembled(&src, &[frag]).unwrap());
    }
}
