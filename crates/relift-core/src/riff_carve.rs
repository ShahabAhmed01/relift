//! RIFF container (AVI/WAV) fragment reassembly.
//!
//! RIFF files open with `"RIFF"` + a 32-bit little-endian size field (bytes
//! after the 8-byte RIFF header) + a 4-byte form type (`"AVI "` or `"WAVE"`),
//! followed by chunks: 4-byte ID + 32-bit LE size + payload, odd-sized
//! payloads padded to even. Because the declared RIFF size fixes the file's
//! exact logical end, a fragmented RIFF file's required continuation extent is
//! known up front — the same evidence model as the MKV segment carver.
//!
//! Reassembly model:
//!
//! - [`RiffFormat::find_header`] validates the RIFF header and form type.
//!   OpenDML oversized files (size field `0xFFFFFFFF`) have no usable declared
//!   end and fail closed.
//! - The prefix fragment covers the whole header range (the file provably
//!   continues past it once [`RiffFormat::find_contiguous_end`] declines the
//!   complete case); the remaining bytes up to the declared end form the
//!   pending extent.
//! - [`RiffFormat::attach_range`] only accepts ranges overlapping the pending
//!   extent and terminates at its end.
//! - [`RiffFormat::validate_assembled`] re-assembles and walks every top-level
//!   chunk: each must have a readable declared size, odd payloads must be
//!   padded, the chain must consume exactly to the declared end, and the
//!   format's required container chunk must be present (AVI: a `LIST` with
//!   form `"movi"`; WAV: a `data` chunk).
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

/// Maximum reconstructed RIFF file size. The 32-bit size field caps real
/// files near 4 GiB; the cap leaves room for the 8-byte header.
pub const MAX_RIFF_FILE_SIZE: u64 = 4 * 1024 * 1024 * 1024 + 64;
/// OpenDML oversized marker in the RIFF size field.
const RIFF_OPENDML_SIZE: u32 = 0xFFFF_FFFF;
/// Maximum top-level chunks walked during validation.
const MAX_CHUNKS: u64 = 1_000_000;

/// Read a 32-bit little-endian field.
fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        bytes[at],
        bytes[at + 1],
        bytes[at + 2],
        bytes[at + 3],
    ]))
}

/// RIFF container format for the fragment graph. One instance per form type.
#[derive(Debug, Clone)]
pub struct RiffFormat {
    name: &'static str,
    form_type: [u8; 4],
    /// Required container evidence: AVI needs a `LIST`/`movi`, WAV a `data`.
    require_movi_list: bool,
}

impl RiffFormat {
    /// AVI carrier (`"AVI "` form type).
    pub fn avi() -> Self {
        Self {
            name: "avi",
            form_type: *b"AVI ",
            require_movi_list: true,
        }
    }

    /// WAV sound container (`"WAVE"` form type).
    pub fn wav() -> Self {
        Self {
            name: "wav",
            form_type: *b"WAVE",
            require_movi_list: false,
        }
    }

    /// Declared file length from the RIFF header at `offset`, or None when
    /// the header is invalid or oversized (OpenDML).
    fn declared_len(&self, src: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        if offset + 12 > src.len() {
            return Ok(None);
        }
        let head = src.read_vec(offset, 12)?;
        if &head[0..4] != b"RIFF" || head[8..12] != self.form_type {
            return Ok(None);
        }
        let Some(size) = u32_le(&head, 4) else {
            return Ok(None);
        };
        if size == RIFF_OPENDML_SIZE {
            return Ok(None);
        }
        let total = 8u64.saturating_add(u64::from(size));
        if total < 12 || total > MAX_RIFF_FILE_SIZE {
            return Ok(None);
        }
        Ok(Some(total))
    }

    /// Walk top-level chunks from `start` to `limit` (both relative to the
    /// assembled file in validation, or absolute in probing). Returns
    /// `(end_offset, chunks_walked, saw_required_container)` or None when a
    /// chunk is unreadable/mis-sized. `limit` bounds the walk; the chain is
    /// only "exact" when `end == limit`.
    fn walk_chunks(
        &self,
        src: &dyn ReadOnlySource,
        start: u64,
        limit: u64,
    ) -> Result<Option<(u64, u64, bool)>> {
        let mut pos = start;
        let mut chunks = 0u64;
        let mut saw_container = false;
        while pos < limit {
            if chunks >= MAX_CHUNKS {
                return Ok(None);
            }
            if pos + 8 > limit || pos + 8 > src.len() {
                return Ok(None);
            }
            let hdr = src.read_vec(pos, 8)?;
            let id = [hdr[0], hdr[1], hdr[2], hdr[3]];
            let Some(size) = u32_le(&hdr, 4) else {
                return Ok(None);
            };
            let size = u64::from(size);
            // Chunk payload, padded to even.
            let payload = size.saturating_add(size & 1);
            let end = pos.saturating_add(8).saturating_add(payload);
            if end > limit || end > src.len() {
                return Ok(None);
            }
            if id == *b"LIST" && size >= 4 {
                // LIST payload starts with a 4-byte form type.
                let form = src.read_vec(pos + 8, 4)?;
                if self.require_movi_list && form.as_slice() == b"movi" {
                    saw_container = true;
                }
            } else if !self.require_movi_list && id == *b"data" {
                saw_container = true;
            }
            pos = end;
            chunks += 1;
        }
        Ok(Some((pos, chunks, saw_container)))
    }
}

impl FragmentFormat for RiffFormat {
    fn name(&self) -> &'static str {
        self.name
    }

    fn max_size(&self) -> u64 {
        MAX_RIFF_FILE_SIZE
    }

    fn header_signature(&self) -> Option<HeaderSignature> {
        Some(HeaderSignature {
            pattern: b"RIFF",
            anchor_offset: 0,
        })
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        Ok(self.declared_len(source, offset)?.map(|_| 12u64))
    }

    fn find_contiguous_end(
        &self,
        source: &dyn ReadOnlySource,
        header_offset: u64,
        max_len: u64,
    ) -> Result<Option<u64>> {
        let Some(total) = self.declared_len(source, header_offset)? else {
            return Ok(None);
        };
        if total > max_len {
            return Ok(None);
        }
        let limit = header_offset.saturating_add(total).min(source.len());
        // The chunk chain must consume the declared extent exactly, with the
        // format's container present, to prove a complete contiguous file.
        let Some((end, _chunks, saw_container)) =
            self.walk_chunks(source, header_offset + 12, limit)?
        else {
            return Ok(None);
        };
        if end == limit && saw_container {
            Ok(Some(total))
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
        let Some(total) = self.declared_len(source, header_offset)? else {
            return Ok(None);
        };
        let file_end = header_offset.saturating_add(total);

        // Complete file inside this range: the primary carver owns it.
        if file_end <= limit {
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

        // The prefix fragment covers the whole header range: the file
        // provably continues past it, so every byte belongs to the file.
        let range_len = limit.saturating_sub(header_offset);
        let fragments = vec![ValidatedFragment {
            range: BlockRange::new(header_offset, range_len),
            logical_offset: 0,
            evidence: FragmentEvidence::RiffChunkSequence { verified_chunks: 0 },
            confidence: 90,
            metadata: FragmentMetadata::default(),
        }];

        let pending = vec![BlockRange::new(limit, file_end - limit)];

        Ok(Some(HeaderParseResult {
            prefix_end: limit,
            state: ContinuationState::MidStructure {
                description: "RIFF chunk continuation".to_string(),
                consumed: 0,
                expected: file_end - limit,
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
            evidence: FragmentEvidence::RiffChunkSequence { verified_chunks: 1 },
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
                    description: "RIFF chunk continuation".to_string(),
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
        if assembled.len() < 12 {
            return Ok(false);
        }

        let vsrc = crate::source::BufferSource::new(assembled);
        let Some(total) = self.declared_len(&vsrc, 0)? else {
            return Ok(false);
        };
        let total = total as usize;
        if total > vsrc.len() as usize {
            // Declared end beyond the assembled bytes: the chain lost data.
            return Ok(false);
        }
        // Walk chunks to the declared end exactly. Bytes past the declared end
        // are trailing free space inside the last fragment and tolerated.
        let Some((end, _chunks, saw_container)) = self.walk_chunks(&vsrc, 12, total as u64)?
        else {
            return Ok(false);
        };
        Ok(end == total as u64 && saw_container)
    }

    fn search_budget(&self) -> SearchBudget {
        SearchBudget {
            max_nodes: 4096,
            max_leaves: 8,
            max_depth: 256,
            max_total_size: MAX_RIFF_FILE_SIZE,
        }
    }

    fn evidence_type(&self) -> FragmentEvidence {
        FragmentEvidence::RiffChunkSequence { verified_chunks: 0 }
    }

    fn make_validator_source(&self, bytes: Vec<u8>) -> Box<dyn ReadOnlySource> {
        Box::new(crate::source::BufferSource::new(bytes))
    }
}

impl fmt::Display for RiffFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    /// Build a minimal WAV file: RIFF/WAVE with fmt and data chunks.
    fn build_wav(data_len: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        // size filled below: everything after the 8-byte RIFF header.
        let size_pos = out.len();
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(b"WAVE");
        // fmt chunk: 16 bytes payload (PCM).
        out.extend_from_slice(b"fmt ");
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&[
            1, 0, 1, 0, 16, 0, 0, 0, 0x44, 0xAC, 0, 0, 0x10, 0x01, 0, 0,
        ]);
        // data chunk.
        out.extend_from_slice(b"data");
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&vec![0x7F; data_len as usize]);
        let size = (out.len() - 8) as u32;
        out[size_pos..size_pos + 4].copy_from_slice(&size.to_le_bytes());
        out
    }

    /// Build a minimal AVI file: RIFF/AVI with a movi LIST and idx1 LIST.
    fn build_avi(payload_len: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        let size_pos = out.len();
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(b"AVI ");
        // hdrl LIST containing one avih chunk: LIST payload = "avih" chunk
        // (4 id + 4 size + 56 data) = 64, plus the 4-byte list form type.
        out.extend_from_slice(b"LIST");
        out.extend_from_slice(&68u32.to_le_bytes());
        out.extend_from_slice(b"hdrl");
        out.extend_from_slice(b"avih");
        out.extend_from_slice(&56u32.to_le_bytes());
        out.extend_from_slice(&vec![0u8; 56]);
        // movi LIST with one chunk; odd payloads get the RIFF pad byte.
        let pad = if payload_len % 2 == 1 { 1usize } else { 0 };
        let movi_payload = 4 + 8 + payload_len as usize + pad; // "movi" + chunk hdr + data + pad
        out.extend_from_slice(b"LIST");
        out.extend_from_slice(&(movi_payload as u32).to_le_bytes());
        out.extend_from_slice(b"movi");
        out.extend_from_slice(b"00db");
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&vec![0x5A; payload_len as usize]);
        if pad == 1 {
            out.push(0x00); // pad byte for odd payload
        }
        let size = (out.len() - 8) as u32;
        out[size_pos..size_pos + 4].copy_from_slice(&size.to_le_bytes());
        out
    }

    #[test]
    fn wav_contiguous_end_is_reported() {
        let data = build_wav(256);
        let src = BufferSource::new(data.clone());
        let f = RiffFormat::wav();
        assert!(f.find_header(&src, 0).unwrap().is_some());
        let end = f
            .find_contiguous_end(&src, 0, data.len() as u64 + 64)
            .unwrap();
        assert_eq!(end, Some(data.len() as u64));
    }

    #[test]
    fn avi_contiguous_end_is_reported() {
        let data = build_avi(101); // odd payload exercises padding
        let src = BufferSource::new(data.clone());
        let f = RiffFormat::avi();
        assert!(f.find_header(&src, 0).unwrap().is_some());
        let end = f
            .find_contiguous_end(&src, 0, data.len() as u64 + 64)
            .unwrap();
        assert_eq!(end, Some(data.len() as u64));
    }

    #[test]
    fn wav_is_not_claimed_as_avi() {
        let data = build_wav(64);
        let src = BufferSource::new(data);
        assert!(RiffFormat::avi().find_header(&src, 0).unwrap().is_none());
        assert!(RiffFormat::wav().find_header(&src, 0).unwrap().is_some());
    }

    #[test]
    fn fragmented_wav_reconstructs_through_graph() {
        use crate::fragment_graph::FragmentGraph;

        let data = build_wav(4096);
        let split = 64 + (data.len() - 64) / 2; // cut inside the data chunk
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
            Box::new(RiffFormat::wav()),
            &src,
            ranges,
            Arc::new(AtomicBool::new(false)),
        );
        let results = graph.reconstruct_all().unwrap();
        assert_eq!(results.len(), 1, "expected exactly one reconstruction");
        let rec = &results[0];
        assert_eq!(rec.format, "wav");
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
    fn fragmented_avi_reconstructs_through_graph() {
        use crate::fragment_graph::FragmentGraph;

        let data = build_avi(2000);
        let split = 64; // cut inside the movi LIST payload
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
            Box::new(RiffFormat::avi()),
            &src,
            ranges,
            Arc::new(AtomicBool::new(false)),
        );
        let results = graph.reconstruct_all().unwrap();
        assert_eq!(results.len(), 1, "expected exactly one reconstruction");
        let rec = &results[0];
        assert_eq!(rec.format, "avi");
        assert!(rec.complete);

        let mut assembled = Vec::new();
        for frag in &rec.fragments {
            assembled.extend_from_slice(
                &src.read_vec(frag.range.start, frag.range.length()).unwrap(),
            );
        }
        assert_eq!(assembled, data);
    }

    #[test]
    fn truncated_riff_fails_validation() {
        let data = build_wav(4096);
        // Only part of the file: declared end beyond assembled bytes.
        let src = BufferSource::new(data[..1024].to_vec());
        let frag = ValidatedFragment {
            range: BlockRange::new(0, 1024),
            logical_offset: 0,
            evidence: FragmentEvidence::ExactContiguous,
            confidence: 100,
            metadata: FragmentMetadata::default(),
        };
        assert!(!RiffFormat::wav().validate_assembled(&src, &[frag]).unwrap());
    }
}