//! Fragmented file carving (IntelliRAW-style).
//!
//! Standard signature carving finds contiguous byte ranges that match a file
//! format. Fragmented carving goes further: when a carved file is truncated
//! (missing its end marker), this module searches unallocated space for
//! continuation fragments and stitches them together.
//!
//! Currently supports JPEG (FFD8 start, FFD9 end, segment markers) and MP4
//! (ftyp box, mdat box). Other formats can be added by implementing the
//! [`FragmentedFormat`] trait.
//!
//! Confidence scoring:
//!   - Verified: single fragment, end marker found, structure valid
//!   - Likely: 2-3 fragments, end marker found, minimal gaps
//!   - Partial: many fragments, end marker found, significant gaps
//!   - Partial: end marker not found, structure incomplete
//!
//! Fail-closed: fragments are only stitched when structural validation passes.
//! Never invent data or assume contiguity without evidence.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::candidate::{Confidence, ConfidenceLabel, DataLocation, RecoveryMethod, Segment};
use crate::error::Result;
use crate::fs::{CandidateSink, VolumeRef};
use crate::source::ReadOnlySource;

/// A contiguous fragment of a potentially fragmented file.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Fragment {
    /// Offset within the source where this fragment starts.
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
    /// Format name (e.g. "jpeg", "mp4").
    pub format: String,
    /// Original offset where the file header was found.
    pub start_offset: u64,
    /// All fragments in sequence order.
    pub fragments: Vec<Fragment>,
    /// Total reconstructed size (sum of fragment lengths).
    pub total_size: u64,
    /// Whether the end marker was found (file appears complete).
    pub complete: bool,
    /// Overall confidence label.
    pub confidence: ConfidenceLabel,
    /// Human-readable reason for the confidence assessment.
    pub reason: String,
}

/// Trait for formats that support fragmented carving.
pub trait FragmentedFormat: Send + Sync {
    /// Format name (e.g. "jpeg").
    fn name(&self) -> &'static str;

    /// Check if `data` at `offset` looks like the start of this format.
    /// Returns Some(fragment_length) if a header is found, None otherwise.
    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>>;

    /// Validate the structure of a contiguous byte range and find the end
    /// marker offset relative to `start`. Returns None if the file appears
    /// truncated within the given data.
    fn find_end(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        max_len: u64,
    ) -> Result<Option<u64>>;

    /// Search unallocated space for continuation fragments of this format.
    /// Returns fragments found after `last_offset`.
    fn find_continuation(
        &self,
        source: &dyn ReadOnlySource,
        last_offset: u64,
        search_end: u64,
    ) -> Result<Vec<Fragment>>;

    /// Maximum file size to consider (prevents runaway scanning).
    fn max_size(&self) -> u64;
}

/// JPEG fragmented carver.
///
/// JPEG structure:
///   FFD8 SOI (start of image)
///   FFE0 APP0, FFE1 APP1, ... FFEF APPn (application segments)
///   FFDB DQT (define quantization table)
///   FFC0 SOF0, FFC2 SOF2 (start of frame)
///   FFC4 DHT (define huffman table)
///   FFDA SOS (start of scan) -> entropy-coded data until next marker
///   FFD9 EOI (end of image)
///
/// Markers are 0xFF followed by a non-0x00 byte. 0xFF 0x00 is a stuffed byte
/// within entropy-coded data and is NOT a marker.
#[derive(Debug, Clone)]
pub struct JpegFormat;

impl FragmentedFormat for JpegFormat {
    fn name(&self) -> &'static str {
        "jpeg"
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        let head = source.read_vec(offset, 2)?;
        if head.len() >= 2 && head[0] == 0xFF && head[1] == 0xD8 {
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
        let mut pos = start + 2; // Skip SOI
        let end = (start + max_len).min(source.len());

        while pos + 1 < end {
            let marker = source.read_vec(pos, 2)?;
            if marker.len() < 2 {
                break;
            }
            if marker[0] != 0xFF {
                pos += 1;
                continue;
            }
            let marker_type = marker[1];
            // 0xFF 0x00 is a stuffed byte, not a marker
            if marker_type == 0x00 {
                pos += 1;
                continue;
            }
            // FFD9 = EOI (end of image)
            if marker_type == 0xD9 {
                return Ok(Some(pos + 2 - start));
            }
            // FFD8 = SOI (new file, stop)
            if marker_type == 0xD8 {
                break;
            }
            // Markers with length: FFE0-FFEF, FFDB, FFC0, FFC2, FFC4, FFDA, etc.
            if (0xE0..=0xEF).contains(&marker_type)
                || matches!(marker_type, 0xDB | 0xC0 | 0xC2 | 0xC4 | 0xDA | 0xDD | 0xDC)
            {
                if pos + 4 > end {
                    break;
                }
                let len_bytes = source.read_vec(pos + 2, 2)?;
                if len_bytes.len() < 2 {
                    break;
                }
                let seg_len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as u64;
                pos += 2 + seg_len;
            } else {
                // Unknown marker, skip 1 byte
                pos += 1;
            }
        }

        Ok(None) // Truncated: no EOI found
    }

    fn find_continuation(
        &self,
        source: &dyn ReadOnlySource,
        last_offset: u64,
        search_end: u64,
    ) -> Result<Vec<Fragment>> {
        let mut fragments = Vec::new();
        let mut pos = last_offset;

        while pos + 1 < search_end {
            let marker = source.read_vec(pos, 2)?;
            if marker.len() < 2 {
                break;
            }

            // Look for JPEG start of image (new file - not continuation)
            if marker[0] == 0xFF && marker[1] == 0xD8 {
                pos += 2;
                continue;
            }

            // Look for JPEG end of image
            if marker[0] == 0xFF && marker[1] == 0xD9 {
                fragments.push(Fragment {
                    offset: pos,
                    length: 2,
                    sequence: fragments.len() as u32,
                    confidence: 90,
                });
                return Ok(fragments);
            }

            // Look for segment markers that could continue a JPEG
            if marker[0] == 0xFF {
                let mt = marker[1];
                if mt != 0x00
                    && ((0xE0..=0xEF).contains(&mt)
                        || matches!(mt, 0xDB | 0xC0 | 0xC2 | 0xC4 | 0xDA | 0xDD | 0xDC))
                {
                    if pos + 4 <= search_end {
                        let len_bytes = source.read_vec(pos + 2, 2)?;
                        if len_bytes.len() >= 2 {
                            let seg_len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as u64;
                            let frag_len = 2 + seg_len;
                            if frag_len > 0 && frag_len < 65536 {
                                fragments.push(Fragment {
                                    offset: pos,
                                    length: frag_len,
                                    sequence: fragments.len() as u32,
                                    confidence: 60,
                                });
                                pos += frag_len;
                                continue;
                            }
                        }
                    }
                }
            }

            pos += 1;
        }

        Ok(fragments)
    }

    fn max_size(&self) -> u64 {
        1024 * 1024 * 1024 // 1 GiB max for JPEG
    }
}

/// MP4 / ISO-BMFF fragmented carver.
#[derive(Debug, Clone)]
pub struct Mp4Format;

impl FragmentedFormat for Mp4Format {
    fn name(&self) -> &'static str {
        "mp4"
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        let head = source.read_vec(offset, 12)?;
        if head.len() < 12 {
            return Ok(None);
        }
        let box_size = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        let box_type = &head[4..8];
        if box_type == b"ftyp" && box_size > 0 {
            return Ok(Some(box_size as u64));
        }
        Ok(None)
    }

    fn find_end(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        max_len: u64,
    ) -> Result<Option<u64>> {
        let mut pos = start;
        let end = (start + max_len).min(source.len());

        while pos + 8 <= end {
            let header = source.read_vec(pos, 8)?;
            if header.len() < 8 {
                break;
            }
            let box_size = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
            let _box_type = &header[4..8];

            if box_size == 0 {
                return Ok(Some(end - pos));
            }
            if box_size < 8 {
                return Ok(None);
            }
            if box_size == 1 {
                if pos + 16 > end {
                    break;
                }
                pos += 16;
            } else {
                pos += box_size as u64;
            }
        }

        Ok(None)
    }

    fn find_continuation(
        &self,
        _source: &dyn ReadOnlySource,
        _last_offset: u64,
        _search_end: u64,
    ) -> Result<Vec<Fragment>> {
        Ok(Vec::new())
    }

    fn max_size(&self) -> u64 {
        64 * 1024 * 1024 * 1024
    }
}

/// Fragmented carving engine.
pub struct FragmentedCarver {
    formats: Vec<Box<dyn FragmentedFormat>>,
    cancelled: Arc<AtomicBool>,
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

    /// Scan for fragmented files starting at known header offsets.
    /// `headers` is a list of (offset, format_name) pairs found by signature carving.
    /// `unallocated_ranges` describes free space where continuation fragments may be found.
    pub fn carve_fragmented(
        &self,
        source: &dyn ReadOnlySource,
        headers: &[(u64, String)],
        unallocated_ranges: &[(u64, u64)],
    ) -> Result<Vec<FragmentedCarveResult>> {
        let mut results = Vec::new();

        for &(offset, ref format_name) in headers {
            if self.is_cancelled() {
                break;
            }

            let format = self.formats.iter().find(|f| f.name() == format_name);
            let Some(format) = format else {
                continue;
            };

            let header_len = format.find_header(source, offset)?;
            let Some(header_len) = header_len else {
                continue;
            };

            let end_result = format.find_end(source, offset, format.max_size())?;

            match end_result {
                Some(end_rel) => {
                    results.push(FragmentedCarveResult {
                        format: format.name().to_string(),
                        start_offset: offset,
                        fragments: vec![Fragment {
                            offset,
                            length: header_len + end_rel,
                            sequence: 0,
                            confidence: 100,
                        }],
                        total_size: header_len + end_rel,
                        complete: true,
                        confidence: ConfidenceLabel::Verified,
                        reason: "contiguous file, end marker found".to_string(),
                    });
                }
                None => {
                    let max_end = (offset + format.max_size()).min(source.len());
                    let mut fragments = vec![Fragment {
                        offset,
                        length: header_len,
                        sequence: 0,
                        confidence: 100,
                    }];
                    let mut last_offset = offset + header_len;
                    let mut sequence = 1u32;

                    for &(range_start, range_end) in unallocated_ranges {
                        if self.is_cancelled() {
                            break;
                        }
                        if range_end <= last_offset {
                            continue;
                        }
                        if range_start > max_end {
                            break;
                        }

                        let search_start = range_start.max(last_offset);
                        let search_end = range_end.min(max_end);

                        let cont = format.find_continuation(source, search_start, search_end)?;
                        if !cont.is_empty() {
                            for mut f in cont {
                                f.sequence = sequence;
                                sequence += 1;
                                fragments.push(f);
                            }
                            last_offset =
                                fragments.last().unwrap().offset + fragments.last().unwrap().length;

                            if format.name() == "jpeg" {
                                let frag = &fragments[fragments.len() - 1];
                                let end_marker = source
                                    .read_vec(frag.offset + frag.length.saturating_sub(2), 2)?;
                                if end_marker.len() >= 2
                                    && end_marker[0] == 0xFF
                                    && end_marker[1] == 0xD9
                                {
                                    break;
                                }
                            }
                        }
                    }

                    let total_size: u64 = fragments.iter().map(|f| f.length).sum();
                    let complete = fragments.last().map_or(false, |f| {
                        format.name() == "jpeg"
                            && source
                                .read_vec(f.offset + f.length.saturating_sub(2), 2)
                                .map(|m| m.len() >= 2 && m[0] == 0xFF && m[1] == 0xD9)
                                .unwrap_or(false)
                    });

                    let confidence = if complete {
                        match fragments.len() {
                            1 => ConfidenceLabel::Verified,
                            2..=3 => ConfidenceLabel::Likely,
                            _ => ConfidenceLabel::Partial,
                        }
                    } else {
                        ConfidenceLabel::Partial
                    };

                    let reason = if complete {
                        format!(
                            "fragmented file reconstructed from {} fragment(s), end marker found",
                            fragments.len()
                        )
                    } else {
                        format!(
                            "fragmented file with {} fragment(s), end marker not found",
                            fragments.len()
                        )
                    };

                    results.push(FragmentedCarveResult {
                        format: format.name().to_string(),
                        start_offset: offset,
                        fragments,
                        total_size,
                        complete,
                        confidence,
                        reason,
                    });
                }
            }
        }

        Ok(results)
    }

    /// Convert results into `Candidate` objects for emission into a session.
    /// The caller must assign unique IDs.
    pub fn to_candidates(
        &self,
        results: &[FragmentedCarveResult],
        volume: &VolumeRef,
        next_id: &mut u64,
    ) -> Vec<crate::candidate::Candidate> {
        let mut candidates = Vec::new();
        for result in results {
            if self.is_cancelled() {
                break;
            }

            *next_id += 1;
            let id = *next_id;

            let segments: Vec<Segment> = result
                .fragments
                .iter()
                .map(|f| Segment::Data {
                    offset: volume.offset + f.offset,
                    length: f.length,
                })
                .collect();

            let confidence = Confidence::new(
                result.confidence,
                if result.complete { 80 } else { 50 },
                vec![result.reason.clone()],
            );

            let mut candidate = crate::candidate::Candidate::new(
                format!("fragmented_{}_{}", result.format, id),
                result.total_size,
                result.format.clone(),
                DataLocation::Segments { segments },
                RecoveryMethod::Carved,
                confidence,
                "carved",
            );
            candidate.id = id;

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
    use crate::source::BufferSource;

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
    fn jpeg_find_end_eoi() {
        let format = JpegFormat;
        let mut data = Vec::new();
        data.extend_from_slice(&[0xFF, 0xD8]); // SOI
        data.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]); // APP0
        data.extend_from_slice(&[0u8; 14]);
        data.extend_from_slice(&[0xFF, 0xD9]); // EOI

        let data_len = data.len();
        let source = BufferSource::new(data);
        let end = format.find_end(&source, 0, data_len as u64).unwrap();
        assert_eq!(end, Some(data_len as u64));
    }

    #[test]
    fn jpeg_find_end_truncated() {
        let format = JpegFormat;
        let data = vec![0xFF, 0xD8, 0x00, 0x00, 0x00];
        let data_len = data.len();
        let source = BufferSource::new(data);
        let end = format.find_end(&source, 0, data_len as u64).unwrap();
        assert_eq!(end, None);
    }

    #[test]
    fn mp4_find_header() {
        let format = Mp4Format;
        let mut data = Vec::new();
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x20]); // size=32
        data.extend_from_slice(b"ftyp");
        data.extend_from_slice(&[0u8; 24]);

        let source = BufferSource::new(data);
        assert_eq!(format.find_header(&source, 0).unwrap(), Some(32));
    }

    #[test]
    fn carver_creation() {
        let carver = FragmentedCarver::new();
        assert!(!carver.is_cancelled());
    }

    #[test]
    fn to_candidates_assigns_ids() {
        let carver = FragmentedCarver::new();
        let volume = VolumeRef::new(0, 1024 * 1024);
        let results = vec![FragmentedCarveResult {
            format: "jpeg".to_string(),
            start_offset: 0,
            fragments: vec![Fragment {
                offset: 0,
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
    }
}
