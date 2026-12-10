//! Conservative validation for the fragmented-carving workflow.
//!
//! JPEG and MP4 candidates are bounded with the same structural validators used
//! by normal signature carving. Offsets are absolute bytes in the opened source.
//!
//! Non-contiguous fragment stitching is **not implemented**. The former
//! implementation joined isolated markers from unrelated free-space content,
//! omitted intervening bytes, and could call the result complete. Ambiguous or
//! truncated inputs now produce no reconstruction. This module never invents a
//! fragment association merely to increase candidate counts.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::candidate::{
    Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::Result;
use crate::fs::VolumeRef;
use crate::source::ReadOnlySource;

/// A contiguous fragment of a potentially fragmented file.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Fragment {
    /// Absolute offset within the opened source.
    pub offset: u64,
    /// Length of this fragment in bytes.
    pub length: u64,
    /// Sequence number within the reconstructed file (0 = first).
    pub sequence: u32,
    /// Confidence that this fragment belongs to this file (0-100).
    pub confidence: u8,
}

/// Result of fragmented carving for a single file.
#[derive(Debug, Clone)]
pub struct FragmentedCarveResult {
    /// Canonical registry format name (`jpg` or `mp4`).
    pub format: String,
    /// Absolute source offset where the file header was found.
    pub start_offset: u64,
    /// All fragments in sequence order. This build emits only one exact range.
    pub fragments: Vec<Fragment>,
    /// Total reconstructed size (sum of fragment lengths).
    pub total_size: u64,
    /// Whether a complete structural extent was established.
    pub complete: bool,
    /// Overall confidence label.
    pub confidence: ConfidenceLabel,
    /// Human-readable reason for the confidence assessment.
    pub reason: String,
}

/// Trait for formats that can establish an exact contiguous candidate range.
pub trait FragmentedFormat: Send + Sync {
    /// Canonical registry format name.
    fn name(&self) -> &'static str;

    /// Check whether `offset` starts this format and return the first box/SOI
    /// length when it is meaningful to the caller.
    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>>;

    /// Return the complete file length relative to `start`, or `None` when the
    /// structural validator cannot establish a complete extent.
    fn find_end(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        max_len: u64,
    ) -> Result<Option<u64>>;

    /// Maximum file size to consider.
    fn max_size(&self) -> u64;
}

/// JPEG structural probing shared with the normal carver.
#[derive(Debug, Clone)]
pub struct JpegFormat;

impl FragmentedFormat for JpegFormat {
    fn name(&self) -> &'static str {
        "jpg"
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        let head = source.read_vec(offset, 2)?;
        if head == [0xFF, 0xD8] {
            return Ok(Some(2));
        }
        Ok(None)
    }

    fn find_end(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        max_len: u64,
    ) -> Result<Option<u64>> {
        let limit = start.saturating_add(max_len).min(source.len());
        Ok(crate::carve::jpeg_file_extent(source, start, limit))
    }

    fn max_size(&self) -> u64 {
        1024 * 1024 * 1024
    }
}

/// MP4 / ISO-BMFF structural probing shared with the normal carver.
#[derive(Debug, Clone)]
pub struct Mp4Format;

impl FragmentedFormat for Mp4Format {
    fn name(&self) -> &'static str {
        "mp4"
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        let head = source.read_vec(offset, 16)?;
        if head.len() < 8 || &head[4..8] != b"ftyp" {
            return Ok(None);
        }
        let size32 = u32::from_be_bytes(
            head[0..4]
                .try_into()
                .map_err(|_| crate::error::Error::Corrupt("short MP4 size field".into()))?,
        );
        match size32 {
            0 => Ok(None),
            1 if head.len() >= 16 => {
                let size = u64::from_be_bytes(head[8..16].try_into().map_err(|_| {
                    crate::error::Error::Corrupt("short MP4 extended size field".into())
                })?);
                Ok((size >= 16).then_some(size))
            }
            1 => Ok(None),
            size if size >= 8 => Ok(Some(size as u64)),
            _ => Ok(None),
        }
    }

    fn find_end(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        max_len: u64,
    ) -> Result<Option<u64>> {
        let limit = start.saturating_add(max_len).min(source.len());
        Ok(crate::carve::mp4_file_extent(source, start, limit))
    }

    fn max_size(&self) -> u64 {
        64 * 1024 * 1024 * 1024
    }
}

/// Conservative fragmented-carving coordinator.
pub struct FragmentedCarver {
    formats: Vec<Box<dyn FragmentedFormat>>,
    cancelled: Arc<AtomicBool>,
}

impl fmt::Debug for FragmentedCarver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.formats.iter().map(|format| format.name()).collect();
        f.debug_struct("FragmentedCarver")
            .field("formats", &names)
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl FragmentedCarver {
    pub fn new() -> Self {
        Self {
            formats: vec![Box::new(JpegFormat), Box::new(Mp4Format)],
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    /// Validate complete contiguous files at known header offsets.
    ///
    /// `headers` contains `(absolute_source_offset, format_name)` pairs. The
    /// legacy `jpeg` alias is accepted, while emitted candidates always use the
    /// registry's canonical `jpg` name. `unallocated_ranges` is retained for
    /// API compatibility but is not used to guess fragment ownership.
    pub fn carve_fragmented(
        &self,
        source: &dyn ReadOnlySource,
        headers: &[(u64, String)],
        _unallocated_ranges: &[(u64, u64)],
    ) -> Result<Vec<FragmentedCarveResult>> {
        let mut results = Vec::new();

        for &(offset, ref format_name) in headers {
            if self.is_cancelled() {
                break;
            }
            let canonical = if format_name == "jpeg" {
                "jpg"
            } else {
                format_name.as_str()
            };
            let Some(format) = self.formats.iter().find(|f| f.name() == canonical) else {
                continue;
            };
            if format.find_header(source, offset)?.is_none() {
                continue;
            }
            let Some(length) = format.find_end(source, offset, format.max_size())? else {
                // No reliable association exists for a non-contiguous suffix.
                // Do not turn arbitrary free-space markers into a candidate.
                continue;
            };
            let Some(end) = offset.checked_add(length) else {
                continue;
            };
            if length == 0 || end > source.len() {
                continue;
            }

            results.push(FragmentedCarveResult {
                format: format.name().to_string(),
                start_offset: offset,
                fragments: vec![Fragment {
                    offset,
                    length,
                    sequence: 0,
                    confidence: 100,
                }],
                total_size: length,
                complete: true,
                confidence: ConfidenceLabel::Verified,
                reason: "complete contiguous structure validated; no fragment stitching required"
                    .to_string(),
            });
        }

        Ok(results)
    }

    /// Convert exact, volume-confined results into candidates.
    ///
    /// Multi-fragment inputs are deliberately rejected until fragment
    /// association can be established with independent structural evidence.
    pub fn to_candidates(
        &self,
        results: &[FragmentedCarveResult],
        volume: &VolumeRef,
        next_id: &mut u64,
    ) -> Vec<crate::candidate::Candidate> {
        let mut candidates = Vec::new();
        let volume_end = volume.offset.saturating_add(volume.length);
        for result in results {
            if self.is_cancelled() || !result.complete || result.fragments.len() != 1 {
                continue;
            }
            let fragment = &result.fragments[0];
            let in_volume = fragment.offset >= volume.offset
                && fragment
                    .offset
                    .checked_add(fragment.length)
                    .is_some_and(|end| end <= volume_end);
            if !in_volume || result.total_size != fragment.length {
                continue;
            }

            *next_id += 1;
            let id = *next_id;
            let confidence = Confidence::new(
                result.confidence,
                if result.complete { 90 } else { 50 },
                vec![result.reason.clone()],
            );
            let mut candidate = crate::candidate::Candidate::new(
                format!("fragmented_{}_{}", result.format, id),
                result.total_size,
                result.format.clone(),
                DataLocation::Segments {
                    segments: vec![Segment::data(fragment.offset, fragment.length)],
                },
                RecoveryMethod::Carved,
                confidence,
                "carved",
            );
            candidate.id = id;
            candidate.complete = true;
            candidate.state = EntryState::Carved;
            candidate.volume_offset = volume.offset;
            candidate.record_id = Some(format!("carve@{:#x}", fragment.offset));
            candidates.push(candidate);
        }
        candidates
    }
}

impl Default for FragmentedCarver {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidate::EntryState;
    use crate::source::BufferSource;

    fn valid_jpeg() -> Vec<u8> {
        let mut data = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x08];
        data.extend_from_slice(&[0x08, 0x00, 0x01, 0x00, 0x01, 0x01]);
        data.extend_from_slice(&[0xFF, 0xD9]);
        data
    }

    fn box32(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }

    fn extended_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = 1u32.to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(&((payload.len() + 16) as u64).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn valid_mp4(extended: bool) -> Vec<u8> {
        let mut out = if extended {
            extended_box(b"ftyp", &[0; 8])
        } else {
            box32(b"ftyp", &[0; 8])
        };
        out.extend_from_slice(&box32(b"moov", &[]));
        out.extend_from_slice(&box32(b"mdat", &[]));
        out
    }

    #[test]
    fn jpeg_find_header() {
        let format = JpegFormat;
        let source = BufferSource::new(vec![0xFF, 0xD8, 0xFF, 0xE0]);
        assert_eq!(format.find_header(&source, 0).unwrap(), Some(2));
    }

    #[test]
    fn jpeg_find_header_rejects_non_jpeg() {
        let format = JpegFormat;
        let source = BufferSource::new(vec![0x00, 0x00, 0x00, 0x00]);
        assert_eq!(format.find_header(&source, 0).unwrap(), None);
    }

    #[test]
    fn contiguous_jpeg_uses_the_registry_name_and_exact_extent() {
        let data = valid_jpeg();
        let data_len = data.len() as u64;
        let source = BufferSource::new(data);
        let format = JpegFormat;
        assert_eq!(
            format.find_end(&source, 0, data_len).unwrap(),
            Some(data_len)
        );

        let results = FragmentedCarver::new()
            .carve_fragmented(&source, &[(0, "jpg".into())], &[])
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].format, "jpg");
        assert_eq!(results[0].total_size, data_len);
        assert_eq!(results[0].fragments[0].length, data_len);
    }

    #[test]
    fn jpeg_find_end_truncated() {
        let format = JpegFormat;
        let data = vec![0xFF, 0xD8, 0x00, 0x00, 0x00];
        let data_len = data.len() as u64;
        let source = BufferSource::new(data);
        let end = format.find_end(&source, 0, data_len).unwrap();
        assert_eq!(end, None);
    }

    #[test]
    fn mp4_header_and_extent_support_standard_and_extended_sizes() {
        for extended in [false, true] {
            let data = valid_mp4(extended);
            let data_len = data.len() as u64;
            let source = BufferSource::new(data);
            let format = Mp4Format;
            let expected_header = if extended { 24 } else { 16 };
            assert_eq!(
                format.find_header(&source, 0).unwrap(),
                Some(expected_header)
            );
            assert_eq!(
                format.find_end(&source, 0, data_len).unwrap(),
                Some(data_len)
            );
        }
    }

    #[test]
    fn zero_length_mp4_boxes_are_rejected_instead_of_truncating_the_extent() {
        let mut data = box32(b"ftyp", &[0; 8]);
        data.extend_from_slice(&box32(b"moov", &[]));
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(b"mdat");
        data.extend_from_slice(&[1, 2, 3, 4]);
        let source = BufferSource::new(data);
        assert_eq!(Mp4Format.find_end(&source, 0, 64).unwrap(), None);
    }

    #[test]
    fn ambiguous_or_out_of_bounds_fragments_are_not_emitted() {
        let mut data = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0xFF];
        data.extend_from_slice(&[0u8; 16]);
        let len = data.len() as u64;
        let source = BufferSource::new(data);
        let results = FragmentedCarver::new()
            .carve_fragmented(&source, &[(0, "jpg".into())], &[(0, len)])
            .unwrap();
        assert!(results.is_empty(), "ambiguous fragments must fail closed");
    }

    #[test]
    fn carver_creation() {
        let carver = FragmentedCarver::new();
        assert!(!carver.is_cancelled());
    }

    #[test]
    fn candidate_conversion_preserves_absolute_offsets_and_completion() {
        let carver = FragmentedCarver::new();
        let volume = VolumeRef::new(4096, 16 * 1024);
        let results = vec![FragmentedCarveResult {
            format: "jpg".to_string(),
            start_offset: 8192,
            fragments: vec![Fragment {
                offset: 8192,
                length: 100,
                sequence: 0,
                confidence: 100,
            }],
            total_size: 100,
            complete: true,
            confidence: ConfidenceLabel::Verified,
            reason: "test".to_string(),
        }];
        let mut next_id = 0u64;
        let candidates = carver.to_candidates(&results, &volume, &mut next_id);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].id, 1);
        assert_eq!(next_id, 1);
        assert!(candidates[0].complete);
        assert_eq!(candidates[0].state, EntryState::Carved);
        assert_eq!(candidates[0].volume_offset, 4096);
        match candidates[0].data {
            DataLocation::Segments { ref segments } => {
                assert_eq!(segments[0], Segment::data(8192, 100));
            }
            ref other => panic!("unexpected data location: {other:?}"),
        }
    }

    #[test]
    fn candidate_conversion_rejects_multi_fragment_guesses() {
        let carver = FragmentedCarver::new();
        let volume = VolumeRef::new(0, 1024);
        let results = vec![FragmentedCarveResult {
            format: "jpg".to_string(),
            start_offset: 0,
            fragments: vec![
                Fragment {
                    offset: 0,
                    length: 2,
                    sequence: 0,
                    confidence: 100,
                },
                Fragment {
                    offset: 512,
                    length: 2,
                    sequence: 1,
                    confidence: 10,
                },
            ],
            total_size: 4,
            complete: true,
            confidence: ConfidenceLabel::Likely,
            reason: "unproven association".to_string(),
        }];
        assert!(carver.to_candidates(&results, &volume, &mut 0).is_empty());
    }
}
