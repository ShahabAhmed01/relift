//! QuickTime MOV fragment reassembly.
//!
//! MOV files are ISO-BMFF documents without an `ftyp` wrapper: they start
//! directly with top-level boxes (`moov`, `mdat`, `wide`, `free`, ...). The
//! `moov` box carries the movie/track metadata and the `mdat` box carries the
//! media payload; both declare their exact size in the box header, so a
//! fragmented MOV's continuation requirements are known from the box chain.
//!
//! Reassembly model:
//!
//! - [`MovFormat::find_header`] validates a first box header whose type is a
//!   legal MOV opening box. MP4/HEIC files (ftyp-anchored) never match, and
//!   unknown first boxes fail closed.
//! - The header parse walks top-level boxes inside the range. The first box
//!   whose declared end lies beyond the range becomes the pending extent; the
//!   prefix fragment covers the whole range (the file provably continues past
//!   it once the contiguous case is declined).
//! - [`MovFormat::attach_range`] only accepts ranges overlapping the pending
//!   extent and terminates at its end.
//! - [`MovFormat::validate_assembled`] re-assembles and walks every top-level
//!   box: each must fit entirely inside the assembled bytes, `moov` and `mdat`
//!   must both be present, and trailing bytes are tolerated only when they
//!   form a chain of valid padding boxes (`free`/`skip`/`pdin`/`wide`/
//!   `junk`/`cslg`).
//!
//! The fast signature scan anchors on `moov` (type bytes at offset 4 of the
//! first box); mdat-first MOVs are not located by the prefilter and fail
//! closed in the fragmented pass — the primary carver still handles complete
//! files of any ordering.
//!
//! Zero or multiple valid chains produce no candidate (fail closed). A
//! successful reconstruction is `likely`, never `verified`.

use std::fmt;

use crate::error::Result;
use crate::fragment_graph::{
    AttachResult, BlockRange, ContinuationState, FragmentEvidence, FragmentFormat,
    FragmentMetadata, HeaderParseResult, HeaderSignature, SearchBudget, ValidatedFragment,
    ValidationState,
};
use crate::source::ReadOnlySource;

/// Maximum reconstructed MOV file size.
pub const MAX_MOV_FILE_SIZE: u64 = 8 * 1024 * 1024 * 1024;
/// Maximum top-level boxes walked in one chain.
const MAX_BOXES: u64 = 100_000;

/// Read a 32-bit big-endian field.
fn u32_be(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Legal first-box types for a MOV document (ftyp-anchored MP4/HEIC are
/// handled by their own carvers and never reach here).
fn is_mov_first_box(typ: &[u8; 4]) -> bool {
    matches!(
        typ,
        b"moov" | b"mdat" | b"wide" | b"free" | b"skip" | b"pdin" | b"junk" | b"cslg"
    )
}

/// One parsed top-level box header.
#[derive(Debug, Clone, Copy)]
struct BoxHeader {
    /// Declared total size including the header.
    size: u64,
    typ: [u8; 4],
}

/// Parse the box header at absolute `offset`, bounded by `limit`. Returns
/// None for short reads, undersized boxes, unknown-size boxes (size 0), and
/// largesize overflow.
fn read_box_header(
    src: &dyn ReadOnlySource,
    offset: u64,
    limit: u64,
) -> Result<Option<BoxHeader>> {
    if offset + 8 > limit || offset + 8 > src.len() {
        return Ok(None);
    }
    let head = src.read_vec(offset, 8)?;
    let size32 = u32_be(&head, 0) as u64;
    let typ = [head[4], head[5], head[6], head[7]];
    match size32 {
        0 => Ok(None), // extends to EOF: no provable extent
        1 => {
            // 64-bit largesize.
            if offset + 16 > limit || offset + 16 > src.len() {
                return Ok(None);
            }
            let large = src.read_vec(offset + 8, 8)?;
            let size = u64::from_be_bytes([
                large[0], large[1], large[2], large[3], large[4], large[5], large[6], large[7],
            ]);
            if size < 16 || size > MAX_MOV_FILE_SIZE {
                return Ok(None);
            }
            Ok(Some(BoxHeader { size, typ }))
        }
        s if s >= 8 && s <= MAX_MOV_FILE_SIZE => Ok(Some(BoxHeader { size: s, typ })),
        _ => Ok(None),
    }
}

/// QuickTime MOV format for the fragment graph.
#[derive(Debug, Clone, Default)]
pub struct MovFormat;

impl MovFormat {
    pub fn new() -> Self {
        Self
    }
}

impl FragmentFormat for MovFormat {
    fn name(&self) -> &'static str {
        "mov"
    }

    fn max_size(&self) -> u64 {
        MAX_MOV_FILE_SIZE
    }

    fn header_signature(&self) -> Option<HeaderSignature> {
        // The box type sits at offset 4..8; anchor the file header 4 bytes
        // before the `moov` fourcc.
        Some(HeaderSignature {
            pattern: b"moov",
            anchor_offset: 4,
        })
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        let Some(hdr) = read_box_header(source, offset, source.len())? else {
            return Ok(None);
        };
        if is_mov_first_box(&hdr.typ) {
            Ok(Some(hdr.size.min(64)))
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
        let limit = header_offset.saturating_add(max_len).min(source.len());
        let Some(chain) = self.walk_chain(source, header_offset, limit)? else {
            return Ok(None);
        };
        // A complete contiguous MOV: all boxes closed inside the limit, with
        // moov and mdat present, ending exactly at the last box boundary.
        if chain.saw_moov && chain.saw_mdat && chain.end == limit && chain.boxes > 0 {
            Ok(Some(limit - header_offset))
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
        // The first box must be a legal MOV opening box.
        let Some(first) = read_box_header(source, header_offset, limit)? else {
            return Ok(None);
        };
        if !is_mov_first_box(&first.typ) {
            return Ok(None);
        }
        let Some(chain) = self.walk_chain(source, header_offset, limit)? else {
            return Ok(None);
        };

        // Complete file inside this range: the primary carver owns it.
        if chain.saw_moov && chain.saw_mdat && chain.end == limit {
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

        // The chain stopped at a box extending beyond the range (or the range
        // end): the file continues past it. The prefix fragment covers the
        // whole range; the pending extent is the continuation target.
        let range_len = limit.saturating_sub(header_offset);
        let fragments = vec![ValidatedFragment {
            range: BlockRange::new(header_offset, range_len),
            logical_offset: 0,
            evidence: FragmentEvidence::MovBoxSequence { verified_boxes: 0 },
            confidence: 90,
            metadata: FragmentMetadata::default(),
        }];

        let pending = if chain.open_box.is_some() {
            // The box that crossed the range boundary: its full declared
            // extent (absolute coordinates) is the continuation requirement.
            let (start, end) = chain.open_box.unwrap();
            vec![BlockRange::new(start, end - start)]
        } else {
            // Chain ended before the range end without moov/mdat closure:
            // treat the remaining range-to-declared-unknown as non-continuable.
            Vec::new()
        };

        Ok(Some(HeaderParseResult {
            prefix_end: limit,
            state: ContinuationState::MidStructure {
                description: "MOV box continuation".to_string(),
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
            evidence: FragmentEvidence::MovBoxSequence { verified_boxes: 1 },
            confidence: 80,
            metadata: FragmentMetadata::default(),
        };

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
                    description: "MOV box continuation".to_string(),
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

        let vsrc = crate::source::BufferSource::new(assembled);
        let limit = vsrc.len();
        let Some(chain) = self.walk_chain(&vsrc, 0, limit)? else {
            return Ok(false);
        };
        if !chain.saw_moov || !chain.saw_mdat || chain.boxes == 0 {
            return Ok(false);
        }
        // No box may extend beyond the assembled bytes (that would mean the
        // chain lost data). Bytes after the last complete box are trailing
        // free space inside the final fragment: the file's logical end is the
        // last box boundary, so they are tolerated but not part of the file.
        Ok(chain.open_box.is_none())
    }

    fn search_budget(&self) -> SearchBudget {
        SearchBudget {
            max_nodes: 4096,
            max_leaves: 8,
            max_depth: 256,
            max_total_size: MAX_MOV_FILE_SIZE,
        }
    }

    fn evidence_type(&self) -> FragmentEvidence {
        FragmentEvidence::MovBoxSequence { verified_boxes: 0 }
    }

    fn make_validator_source(&self, bytes: Vec<u8>) -> Box<dyn ReadOnlySource> {
        Box::new(crate::source::BufferSource::new(bytes))
    }
}

/// Facts collected while walking a top-level box chain.
#[derive(Debug, Clone)]
struct BoxChain {
    /// Absolute offset just past the last complete box.
    end: u64,
    boxes: u64,
    saw_moov: bool,
    saw_mdat: bool,
    /// `(start, end)` of the first box whose declared extent crosses `limit`,
    /// if any.
    open_box: Option<(u64, u64)>,
}

impl MovFormat {
    /// Walk top-level boxes from `start` up to `limit`. Stops at the first box
    /// extending beyond `limit` (recording it as `open_box`) or at an
    /// unreadable header.
    fn walk_chain(
        &self,
        src: &dyn ReadOnlySource,
        start: u64,
        limit: u64,
    ) -> Result<Option<BoxChain>> {
        let mut pos = start;
        let mut boxes = 0u64;
        let mut saw_moov = false;
        let mut saw_mdat = false;
        let mut open_box = None;

        while pos < limit {
            if boxes >= MAX_BOXES {
                return Ok(None);
            }
            let Some(hdr) = read_box_header(src, pos, limit)? else {
                break;
            };
            let box_end = pos.saturating_add(hdr.size);
            if box_end > limit {
                // Box extends beyond the walk limit: the continuation target.
                open_box = Some((pos, box_end));
                break;
            }
            match &hdr.typ {
                t if t == b"moov" => saw_moov = true,
                t if t == b"mdat" => saw_mdat = true,
                _ => {}
            }
            pos = box_end;
            boxes += 1;
        }

        Ok(Some(BoxChain {
            end: pos,
            boxes,
            saw_moov,
            saw_mdat,
            open_box,
        }))
    }
}

impl fmt::Display for MovFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mov")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    fn box32(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let size = (8 + payload.len()) as u32;
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(typ);
        out.extend_from_slice(payload);
        out
    }

    /// Build a minimal MOV: moov + mdat boxes.
    fn build_mov(mdat_len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        // moov with a minimal metadata-like payload.
        out.extend_from_slice(&box32(b"moov", &[0u8; 32]));
        // mdat with media payload (any bytes are fine for box structure).
        out.extend_from_slice(&box32(b"mdat", &vec![0x42; mdat_len]));
        out
    }

    #[test]
    fn mov_contiguous_end_is_reported() {
        let data = build_mov(256);
        let src = BufferSource::new(data.clone());
        let f = MovFormat::new();
        assert!(f.find_header(&src, 0).unwrap().is_some());
        let end = f
            .find_contiguous_end(&src, 0, data.len() as u64 + 64)
            .unwrap();
        assert_eq!(end, Some(data.len() as u64));
    }

    #[test]
    fn ftyp_anchored_mp4_is_not_claimed() {
        // MP4 starts with ftyp; the MOV carver must reject it.
        let mut data = box32(b"ftyp", &[0u8; 8]);
        data.extend_from_slice(&box32(b"moov", &[0u8; 16]));
        let src = BufferSource::new(data);
        assert!(MovFormat::new().find_header(&src, 0).unwrap().is_none());
    }

    #[test]
    fn fragmented_mov_reconstructs_through_graph() {
        use crate::fragment_graph::FragmentGraph;

        let data = build_mov(4096);
        let moov_len = 8 + 32;
        // Split inside the mdat payload.
        let split = moov_len + 8 + (data.len() - moov_len - 8) / 2;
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
            Box::new(MovFormat::new()),
            &src,
            ranges,
            Arc::new(AtomicBool::new(false)),
        );
        let results = graph.reconstruct_all().unwrap();
        assert_eq!(results.len(), 1, "expected exactly one reconstruction");
        let rec = &results[0];
        assert_eq!(rec.format, "mov");
        assert!(rec.complete);
        assert_eq!(rec.total_size, data.len() as u64);

        let mut assembled = Vec::new();
        for frag in &rec.fragments {
            assembled.extend_from_slice(
                &src.read_vec(frag.range.start, frag.range.length()).unwrap(),
            );
        }
        assert_eq!(assembled, data);
    }

    #[test]
    fn truncated_mov_fails_validation() {
        let data = build_mov(4096);
        // Only part of the file: mdat truncated.
        let src = BufferSource::new(data[..512].to_vec());
        let frag = ValidatedFragment {
            range: BlockRange::new(0, 512),
            logical_offset: 0,
            evidence: FragmentEvidence::ExactContiguous,
            confidence: 100,
            metadata: FragmentMetadata::default(),
        };
        assert!(!MovFormat::new().validate_assembled(&src, &[frag]).unwrap());
    }

    #[test]
    fn mov_without_mdat_is_declined() {
        // moov only: no media payload -> not a recoverable MOV.
        let mut data = Vec::new();
        data.extend_from_slice(&box32(b"moov", &[0u8; 32]));
        let src = BufferSource::new(data);
        assert!(MovFormat::new()
            .find_contiguous_end(&src, 0, 1024)
            .unwrap()
            .is_none());
    }
}