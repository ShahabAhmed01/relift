//! Conservative validation for fragment candidates and a narrow JPEG
//! restart-marker reassembler.
//!
//! JPEG and MP4 candidates are bounded with the same structural validators used
//! by normal signature carving. Offsets are absolute bytes in the opened source.
//!
//! JPEG reassembly is deliberately narrow: it requires a DRI restart interval,
//! an SOF, a contiguous non-EOI prefix, and a unique chain of later ranges
//! whose restart numbers continue the sequence and end at a real EOI. Every
//! plausible chain is explored; zero complete chains or multiple complete valid
//! chains produce no reconstruction. No fragment association is invented merely
//! to increase candidate counts. A successful reconstruction is still labeled
//! `likely`, never `verified`, because missing bytes inside a gap cannot be
//! proven absent from the original file.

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

/// Independent evidence backing a reconstruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentEvidence {
    /// One contiguous range validated end to end by the format validator.
    ExactContiguous,
    /// Multi-fragment reconstruction whose fragment order is proven by a
    /// continuous JPEG restart-marker (RSTn) sequence and whose assembled
    /// bytes re-validate as a complete JPEG. Not a byte-exactness guarantee:
    /// data lost inside a gap is simply absent from the output.
    RestartSequence,
}

/// Result of fragmented carving for a single file.
#[derive(Debug, Clone)]
pub struct FragmentedCarveResult {
    /// Canonical registry format name (`jpg` or `mp4`).
    pub format: String,
    /// Absolute source offset where the file header was found.
    pub start_offset: u64,
    /// All fragments in sequence order.
    pub fragments: Vec<Fragment>,
    /// Total reconstructed size (sum of fragment lengths).
    pub total_size: u64,
    /// Whether a complete structural extent was established.
    pub complete: bool,
    /// Overall confidence label.
    pub confidence: ConfidenceLabel,
    /// Human-readable reason for the confidence assessment.
    pub reason: String,
    /// Evidence class backing the fragment association.
    pub evidence: FragmentEvidence,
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
                evidence: FragmentEvidence::ExactContiguous,
            });
        }

        Ok(results)
    }

    /// Convert volume-confined results into candidates.
    ///
    /// Single-fragment results with an exact contiguous extent are emitted as
    /// verified. Multi-fragment results are emitted only when they carry
    /// [`FragmentEvidence::RestartSequence`], terminated at a real EOI marker,
    /// and are labeled `likely` (never `verified`): restart-marker continuity
    /// proves fragment order, not byte-exactness of the logical file. Anything
    /// else fails closed.
    pub fn to_candidates(
        &self,
        results: &[FragmentedCarveResult],
        volume: &VolumeRef,
        next_id: &mut u64,
    ) -> Vec<crate::candidate::Candidate> {
        let mut candidates = Vec::new();
        let volume_end = volume.offset.saturating_add(volume.length);
        for result in results {
            if self.is_cancelled() || !result.complete || result.fragments.is_empty() {
                continue;
            }
            let multi = result.fragments.len() > 1;
            if multi && result.evidence != FragmentEvidence::RestartSequence {
                continue;
            }
            let segments: Vec<Segment> = result
                .fragments
                .iter()
                .map(|f| Segment::data(f.offset, f.length))
                .collect();
            let total: u64 = segments.iter().map(|s| s.length()).sum();
            if total != result.total_size {
                continue;
            }
            let in_volume = segments.iter().all(|s| match s {
                Segment::Data { offset, length } => {
                    *offset >= volume.offset
                        && offset
                            .checked_add(*length)
                            .is_some_and(|end| end <= volume_end)
                }
                Segment::Zero { .. } => false,
            });
            if !in_volume {
                continue;
            }

            *next_id += 1;
            let id = *next_id;
            let (label, score) = if multi {
                (ConfidenceLabel::Likely, 70)
            } else {
                (result.confidence, 90)
            };
            let confidence = Confidence::new(label, score, vec![result.reason.clone()]);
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
            candidate.complete = true;
            candidate.state = EntryState::Carved;
            candidate.volume_offset = volume.offset;
            candidate.record_id = Some(format!("carve@{:#x}", result.start_offset));
            candidate.validation = vec![format!(
                "{} fragments; evidence: {:?}",
                result.fragments.len(),
                result.evidence
            )];
            candidates.push(candidate);
        }
        candidates
    }
}

/// Cap on the in-memory buffer used to re-validate an assembled JPEG. Files
/// larger than this are not reassembled (they fail closed instead).
pub const MAX_REASSEMBLY_TOTAL: u64 = 64 * 1024 * 1024;
/// Maximum continuation fragments followed for one header.
const MAX_FRAGMENTS: u32 = 1024;
/// Maximum SOI seeds offered to the reassembler per volume.
const MAX_JPEG_SEEDS: usize = 512;
/// Maximum candidate associations explored for one SOI. Exceeding the budget
/// fails closed rather than reporting the first path found.
const MAX_REASSEMBLY_NODES: u32 = 4096;
/// Maximum EOI-terminated chains whose bytes are re-validated for one SOI.
/// Two valid complete chains already prove the association ambiguous.
const MAX_REASSEMBLY_LEAVES: u32 = 8;
/// Maximum RST markers indexed from free space per volume.
const MAX_RST_INDEX: usize = 1_000_000;

/// How a scan-data walk terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Terminator {
    /// EOI marker found at this absolute offset.
    Eoi(u64),
    /// A non-RST, non-EOI marker (or the end of the walked range) here.
    Other(u64),
}

#[derive(Debug, Default)]
struct ScanWalk {
    /// `(absolute offset, marker number 0-7)` of each RST marker, in order.
    rst: Vec<(u64, u8)>,
    term: Option<Terminator>,
}

/// Scan entropy-coded data from `from` to `limit`, recording restart markers
/// and the terminator. `FF 00` byte stuffing and `FF FF` fill are skipped, so
/// only real markers are reported.
fn find_scan_markers(src: &dyn ReadOnlySource, from: u64, limit: u64) -> ScanWalk {
    let mut walk = ScanWalk::default();
    let mut buf = vec![0u8; 256 * 1024];
    let mut at = from;
    let mut pending: Option<u64> = None;
    while at < limit {
        let want = ((limit - at) as usize).min(buf.len());
        let Ok(n) = src.read_at(at, &mut buf[..want]) else {
            break;
        };
        if n == 0 {
            break;
        }
        for i in 0..n {
            let b = buf[i];
            if let Some(p) = pending {
                match b {
                    0x00 => pending = None,
                    0xFF => {}
                    0xD0..=0xD7 => {
                        walk.rst.push((p, b - 0xD0));
                        pending = None;
                    }
                    0xD9 => {
                        walk.term = Some(Terminator::Eoi(p));
                        return walk;
                    }
                    _ => {
                        walk.term = Some(Terminator::Other(p));
                        return walk;
                    }
                }
                continue;
            }
            if b == 0xFF {
                pending = Some(at + i as u64);
            }
        }
        at += n as u64;
    }
    let end = pending.unwrap_or(limit);
    walk.term = Some(Terminator::Other(end));
    walk
}

/// RST numbers in a walk must be consecutive modulo 8 starting at `base`.
fn rst_sequence_ok(rst: &[(u64, u8)], base: u8) -> bool {
    rst.iter()
        .enumerate()
        .all(|(i, &(_, n))| n as usize == (base as usize + i) % 8)
}

#[derive(Debug)]
struct JpegHeaderInfo {
    scan_start: u64,
    #[allow(dead_code)]
    restart_interval: u16,
}

/// Walk the JPEG marker segments from `start`. Returns the scan-data start
/// only when the header contains an SOF and a nonzero DRI (Define Restart
/// Interval): without restart markers there is no structural evidence to
/// order fragments, so callers fail closed.
fn parse_jpeg_header(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<JpegHeaderInfo> {
    if start + 2 > limit {
        return None;
    }
    let soi = src.read_vec(start, 2).ok()?;
    if soi != [0xFF, 0xD8] {
        return None;
    }
    let mut pos = start + 2;
    let mut restart_interval: Option<u16> = None;
    let mut saw_sof = false;
    let mut segments = 0u32;
    while pos + 2 <= limit {
        let b = src.read_vec(pos, 2).ok()?;
        if b[0] != 0xFF {
            return None;
        }
        if b[1] == 0xFF {
            pos += 1;
            continue;
        }
        let marker = b[1];
        match marker {
            0xD8 | 0xD9 => return None,
            0x01 | 0xD0..=0xD7 => {
                pos += 2;
                continue;
            }
            _ => {}
        }
        if pos + 4 > limit {
            return None;
        }
        let lenbuf = src.read_vec(pos + 2, 2).ok()?;
        let len = u16::from_be_bytes([lenbuf[0], lenbuf[1]]) as u64;
        if len < 2 || pos + 2 + len > limit {
            return None;
        }
        match marker {
            0xDD => {
                if len != 4 {
                    return None;
                }
                let payload = src.read_vec(pos + 4, 2).ok()?;
                restart_interval = Some(u16::from_be_bytes([payload[0], payload[1]]));
            }
            0xDA => {
                if !saw_sof {
                    return None;
                }
                let interval = restart_interval?;
                if interval == 0 {
                    return None;
                }
                return Some(JpegHeaderInfo {
                    scan_start: pos + 2 + len,
                    restart_interval: interval,
                });
            }
            _ => {}
        }
        if matches!(
            marker,
            0xC0 | 0xC1
                | 0xC2
                | 0xC3
                | 0xC5
                | 0xC6
                | 0xC7
                | 0xC9
                | 0xCA
                | 0xCB
                | 0xCD
                | 0xCE
                | 0xCF
        ) {
            saw_sof = true;
        }
        pos += 2 + len;
        segments += 1;
        if segments > 100_000 {
            return None;
        }
    }
    None
}

/// A restart-marker-proven reconstruction of one fragmented JPEG.
#[derive(Debug, Clone)]
pub struct JpegReassembly {
    /// Absolute offset of the SOI header.
    pub start_offset: u64,
    /// Source segments in file order; concatenating them yields the
    /// reconstructed stream (which ends at the EOI marker).
    pub segments: Vec<Segment>,
    /// Sum of segment lengths.
    pub total_size: u64,
    /// Number of restart markers that established the fragment order.
    pub restart_markers: usize,
}

/// One later free range that can continue an entropy scan starting at a
/// specific restart-marker number.
#[derive(Debug, Clone)]
struct Continuation {
    range_index: usize,
    offset: u64,
    length: u64,
    rst_count: usize,
    ends_at_eoi: bool,
}

struct ReassemblySearch<'a> {
    src: &'a dyn ReadOnlySource,
    continuations: &'a [Vec<Continuation>; 8],
    segments: Vec<Segment>,
    total: u64,
    restart_markers: usize,
    max_total: u64,
    nodes: u32,
    leaves: u32,
    /// Budget exhaustion or another unmodelled failure. The caller must not
    /// trust a partial search even if one solution was found.
    aborted: bool,
    solutions: Vec<(Vec<Segment>, u64, usize)>,
}

impl ReassemblySearch<'_> {
    fn search(&mut self, next_index: usize, expected: u8, fragments: usize) {
        if self.aborted || self.solutions.len() > 1 {
            return;
        }
        if fragments as u32 >= MAX_FRAGMENTS {
            return;
        }
        let candidate_count = self.continuations[expected as usize].len();
        for candidate_index in 0..candidate_count {
            let continuation = self.continuations[expected as usize][candidate_index].clone();
            if continuation.range_index < next_index {
                continue;
            }
            self.nodes += 1;
            if self.nodes > MAX_REASSEMBLY_NODES {
                self.aborted = true;
                return;
            }
            let Some(new_total) = self.total.checked_add(continuation.length) else {
                self.aborted = true;
                return;
            };
            if new_total > self.max_total {
                continue;
            }

            let saved_total = self.total;
            let saved_markers = self.restart_markers;
            self.segments
                .push(Segment::data(continuation.offset, continuation.length));
            self.total = new_total;
            self.restart_markers += continuation.rst_count;

            if continuation.ends_at_eoi {
                self.leaves += 1;
                if self.leaves > MAX_REASSEMBLY_LEAVES {
                    self.aborted = true;
                } else if self.segments.len() >= 2 && self.revalidates_as_complete_jpeg() {
                    self.solutions
                        .push((self.segments.clone(), self.total, self.restart_markers));
                }
            } else {
                let next_expected = ((expected as usize + continuation.rst_count) % 8) as u8;
                self.search(continuation.range_index + 1, next_expected, fragments + 1);
            }

            self.segments.pop();
            self.total = saved_total;
            self.restart_markers = saved_markers;
            if self.aborted || self.solutions.len() > 1 {
                return;
            }
        }
    }

    /// Re-validate the assembled stream end to end with the ordinary JPEG
    /// validator: a claimed reconstruction must parse as one complete JPEG.
    fn revalidates_as_complete_jpeg(&self) -> bool {
        let mut assembled = Vec::with_capacity(self.total as usize);
        for segment in &self.segments {
            match segment {
                Segment::Data { offset, length } => {
                    let Ok(bytes) = self.src.read_vec(*offset, *length) else {
                        return false;
                    };
                    assembled.extend_from_slice(&bytes);
                }
                Segment::Zero { .. } => return false,
            }
        }
        if assembled.len() as u64 != self.total {
            return false;
        }
        let check = crate::source::BufferSource::new(assembled);
        crate::carve::jpeg_file_extent(&check, 0, check.len()) == Some(self.total)
    }
}

/// Reassemble a fragmented JPEG using restart-marker sequence continuity.
///
/// Evidence required: a DRI header, an SOF, a contiguous prefix inside the
/// header's own free range without EOI, then continuation fragments that each
/// begin with the exactly expected next RST number (mod 8) and lie in strictly
/// later free ranges. Every possible association is explored; exactly one must
/// reach a real EOI and re-validate as a complete JPEG through the ordinary
/// validator. Zero or multiple complete chains fail closed (`None`).
///
/// `free_ranges` are the searched (unallocated) byte ranges `(start, end)`.
pub fn reassemble_fragmented_jpeg(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    free_ranges: &[(u64, u64)],
    max_total: u64,
) -> Option<JpegReassembly> {
    let max_total = max_total.min(MAX_REASSEMBLY_TOTAL);
    // The range order and partition logic below require sorted, non-overlapping
    // free ranges. Refuse malformed input instead of searching a different set
    // than the caller believes it supplied.
    if free_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return None;
    }
    let limit = src.len().min(header_offset.saturating_add(max_total));
    // The header must sit inside a searched range, and walks never cross a
    // range boundary: bytes outside free space cannot belong to a deleted
    // file's contiguous run.
    let header_range = free_ranges
        .iter()
        .find(|&&(s, e)| header_offset >= s && header_offset < e)?;
    let header = parse_jpeg_header(src, header_offset, limit)?;
    let prefix_limit = limit.min(header_range.1);
    let prefix = find_scan_markers(src, header.scan_start.min(prefix_limit), prefix_limit);
    if matches!(prefix.term, Some(Terminator::Eoi(_))) {
        return None; // contiguous and complete; not fragmented
    }
    if !rst_sequence_ok(&prefix.rst, 0) {
        return None;
    }
    // If the prefix walk ran to the end of the header's free range, the range
    // boundary (an allocated block) is a hard separator and the whole tail is
    // contiguous file data. If it stopped at a mid-range marker instead, only
    // bytes up to the last contiguous RST are attributed — anything after that
    // is ambiguous and left out rather than stitched speculatively.
    let prefix_at_range_end =
        matches!(prefix.term, Some(Terminator::Other(m)) if m >= prefix_limit);
    let prefix_end = if prefix_at_range_end {
        prefix_limit
    } else {
        prefix
            .rst
            .last()
            .map(|&(p, _)| p + 2)
            .unwrap_or(header.scan_start)
            .min(prefix_limit)
    };
    if prefix_end <= header_offset {
        return None;
    }
    let segments = vec![Segment::data(header_offset, prefix_end - header_offset)];
    let total = prefix_end - header_offset;
    let restart_markers = prefix.rst.len();

    // Continuations are whole free ranges after the header's own range. A range
    // qualifies for an RST number only when that marker is first and the rest of
    // its markers continue consecutively. Ranges that can serve multiple paths
    // remain available to every path; the search below is what decides whether
    // the source proves one association or several.
    let mut continuations: [Vec<Continuation>; 8] = std::array::from_fn(|_| Vec::new());
    let continuation_start = free_ranges.partition_point(|&(s, _)| s < header_range.1);
    for (range_index, &(rs, re)) in free_ranges.iter().enumerate().skip(continuation_start) {
        let walk_limit = limit.min(re);
        if walk_limit <= rs {
            continue;
        }
        let walk = find_scan_markers(src, rs, walk_limit);
        let Some(&(_, first)) = walk.rst.first() else {
            continue;
        };
        if !rst_sequence_ok(&walk.rst, first) {
            continue;
        }
        let (end, ends_at_eoi) = match walk.term {
            Some(Terminator::Eoi(e)) => (e + 2, true),
            _ => (walk_limit, false),
        };
        if end <= rs {
            continue;
        }
        continuations[first as usize].push(Continuation {
            range_index,
            offset: rs,
            length: end - rs,
            rst_count: walk.rst.len(),
            ends_at_eoi,
        });
    }

    let mut search = ReassemblySearch {
        src,
        continuations: &continuations,
        segments,
        total,
        restart_markers,
        max_total,
        nodes: 0,
        leaves: 0,
        aborted: false,
        solutions: Vec::new(),
    };
    search.search(continuation_start, (restart_markers % 8) as u8, 1);
    if search.aborted || search.solutions.len() != 1 {
        return None;
    }
    let (segments, total, restart_markers) = search.solutions.pop()?;
    if segments.len() < 2 || total > MAX_REASSEMBLY_TOTAL {
        return None;
    }
    Some(JpegReassembly {
        start_offset: header_offset,
        segments,
        total_size: total,
        restart_markers,
    })
}

/// Index every restart marker (`FF D0`-`FF D7`) inside `ranges`, sorted by
/// offset. Indexing stops at `MAX_RST_INDEX` entries; beyond that the
/// reassembler simply finds no continuations and fails closed.
pub fn index_restart_markers(
    src: &dyn ReadOnlySource,
    ranges: &[(u64, u64)],
) -> Result<Vec<(u64, u8)>> {
    let mut out: Vec<(u64, u8)> = Vec::new();
    let mut buf = vec![0u8; 256 * 1024 + 1];
    for &(range_start, range_end) in ranges {
        let hi = range_end.min(src.len());
        let mut at = range_start.min(hi);
        let mut carry = 0usize;
        while at < hi {
            if out.len() >= MAX_RST_INDEX {
                return Ok(out);
            }
            let want = ((hi - at) as usize).min(buf.len() - carry);
            if want == 0 {
                break;
            }
            let n = src.read_at(at, &mut buf[carry..carry + want])?;
            if n == 0 {
                break;
            }
            let window_len = carry + n;
            {
                let window = &buf[..window_len];
                let mut i = 0;
                while let Some(rel) = memchr::memchr(0xFF, &window[i..]) {
                    let at_ff = i + rel;
                    if at_ff + 1 < window.len() {
                        let b = window[at_ff + 1];
                        if (0xD0..=0xD7).contains(&b) {
                            out.push((at - carry as u64 + at_ff as u64, b - 0xD0));
                        }
                    }
                    i = at_ff + 1;
                }
            }
            carry = 1.min(window_len);
            buf.copy_within(window_len - carry.., 0);
            at += n as u64;
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

impl FragmentedCarver {
    /// Seed fragmented JPEG reassembly from SOI markers in the searched
    /// ranges. Headers with a complete contiguous extent are skipped (the
    /// primary carver already emitted them); the rest go through the
    /// restart-marker reassembler, which only returns EOI-terminated,
    /// RST-proven reconstructions.
    pub fn carve_fragmented_jpegs(
        &self,
        source: &dyn ReadOnlySource,
        free_ranges: &[(u64, u64)],
        max_total: u64,
    ) -> Result<Vec<FragmentedCarveResult>> {
        let mut results = Vec::new();
        let mut seen_headers: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut buf = vec![0u8; 256 * 1024 + 3];
        'ranges: for &(range_start, range_end) in free_ranges {
            let hi = range_end.min(source.len());
            let mut at = range_start.min(hi);
            let mut carry = 0usize;
            while at < hi {
                if self.is_cancelled() {
                    break 'ranges;
                }
                let want = ((hi - at) as usize).min(buf.len() - carry);
                if want == 0 {
                    break;
                }
                let n = source.read_at(at, &mut buf[carry..carry + want])?;
                if n == 0 {
                    break;
                }
                let window_len = carry + n;
                {
                    let window = &buf[..window_len];
                    let mut i = 0;
                    while let Some(rel) = memchr::memmem::find(&window[i..], b"\xFF\xD8\xFF") {
                        let pos = at - carry as u64 + i as u64 + rel as u64;
                        i += rel + 1;
                        if pos + 3 > hi || !seen_headers.insert(pos) {
                            continue;
                        }
                        if results.len() >= MAX_JPEG_SEEDS {
                            break 'ranges;
                        }
                        let Some(&(_, header_range_end)) =
                            free_ranges.iter().find(|&&(s, e)| pos >= s && pos < e)
                        else {
                            continue;
                        };
                        let limit = source
                            .len()
                            .min(pos.saturating_add(max_total))
                            .min(header_range_end);
                        // Complete contiguous files (EOI inside the header's own
                        // free range) were already emitted by the primary
                        // signature carver; only fragmented headers are
                        // interesting here.
                        if crate::carve::jpeg_file_extent(source, pos, limit).is_some() {
                            continue;
                        }
                        let Some(reassembly) =
                            reassemble_fragmented_jpeg(source, pos, free_ranges, max_total)
                        else {
                            continue;
                        };
                        let fragments: Vec<Fragment> = reassembly
                            .segments
                            .iter()
                            .enumerate()
                            .filter_map(|(i, segment)| match segment {
                                Segment::Data { offset, length } => Some(Fragment {
                                    offset: *offset,
                                    length: *length,
                                    sequence: i as u32,
                                    confidence: 70,
                                }),
                                Segment::Zero { .. } => None,
                            })
                            .collect();
                        results.push(FragmentedCarveResult {
                            format: "jpg".to_string(),
                            start_offset: reassembly.start_offset,
                            fragments,
                            total_size: reassembly.total_size,
                            complete: true,
                            confidence: ConfidenceLabel::Likely,
                            reason: format!(
                                "restart-marker sequence continuous across {} fragments \
                                 ({} RST markers); assembled bytes re-validate as a complete \
                                 JPEG, but byte-exactness is not guaranteed",
                                reassembly.segments.len(),
                                reassembly.restart_markers
                            ),
                            evidence: FragmentEvidence::RestartSequence,
                        });
                    }
                }
                carry = 3.min(window_len);
                buf.copy_within(window_len - carry.., 0);
                at += n as u64;
            }
        }
        Ok(results)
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
            evidence: FragmentEvidence::ExactContiguous,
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
            evidence: FragmentEvidence::ExactContiguous,
        }];
        assert!(carver.to_candidates(&results, &volume, &mut 0).is_empty());
    }

    // ---- restart-marker fragmented JPEG reassembly ----

    /// Build a structurally valid JPEG header with a DRI segment, then
    /// entropy scan data split into `parts` at RST boundaries.
    fn rst_jpeg(parts: &[&[u8]]) -> Vec<u8> {
        fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![0xFF, marker];
            out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
        let mut data = vec![0xFF, 0xD8];
        data.extend_from_slice(&seg(0xDD, &1u16.to_be_bytes())); // DRI: 1 MCU
        let sof = {
            let mut s = vec![8u8];
            s.extend_from_slice(&16u16.to_be_bytes());
            s.extend_from_slice(&16u16.to_be_bytes());
            s.push(1);
            s.extend_from_slice(&[1, 0x11, 0]);
            s
        };
        data.extend_from_slice(&seg(0xC0, &sof)); // SOF0
        data.extend_from_slice(&seg(0xC4, &[0u8; 25])); // DHT
        data.extend_from_slice(&seg(0xDA, &[1, 1, 0, 0, 63, 0])); // SOS
        for (i, part) in parts.iter().enumerate() {
            data.push(0xFF);
            data.push(0xD0 + (i % 8) as u8); // RSTi
            data.extend_from_slice(part);
        }
        data.extend_from_slice(&[0xFF, 0xD9]); // EOI
        data
    }

    /// Lay out `jpeg` split into fragments separated by `gap` bytes of noise.
    /// Returns (image, fragment free ranges `(start, end)` in the image).
    fn fragmented_image(
        jpeg: &[u8],
        split_after: &[usize],
        gap: &[u8],
    ) -> (Vec<u8>, Vec<(u64, u64)>) {
        let mut image = Vec::new();
        let mut frags = Vec::new();
        let mut cursor = 0usize;
        let mut boundaries: Vec<usize> = split_after.to_vec();
        boundaries.push(jpeg.len());
        for end in boundaries {
            let piece = &jpeg[cursor..end];
            let start = image.len() as u64;
            image.extend_from_slice(piece);
            frags.push((start, start + piece.len() as u64));
            cursor = end;
            if cursor < jpeg.len() {
                image.extend_from_slice(gap);
            }
        }
        (image, frags)
    }

    /// Offsets of the RST markers (FF D0..FF D7) inside `jpeg`.
    fn rst_positions(jpeg: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        for i in 0..jpeg.len() - 1 {
            if jpeg[i] == 0xFF && (0xD0..=0xD7).contains(&jpeg[i + 1]) {
                out.push(i);
            }
        }
        out
    }

    #[test]
    fn restart_marker_index_finds_only_rst_bytes_in_ranges() {
        // FF D0 and FF D7 are RSTs; FF 00 stuffing and FF D9 EOI are not.
        let data = [0xFF, 0xD0, 0xFF, 0x00, 0xFF, 0xD7, 0xFF, 0xD9, 0xFF, 0xD8];
        let src = BufferSource::new(data.to_vec());
        let index = index_restart_markers(&src, &[(0, data.len() as u64)]).unwrap();
        assert_eq!(index, vec![(0, 0), (4, 7)]);
        // ranges restrict the search
        let index = index_restart_markers(&src, &[(2, 6)]).unwrap();
        assert_eq!(index, vec![(4, 7)]);
    }

    #[test]
    fn rst_reassembly_reconstructs_a_fragmented_jpeg_byte_exactly() {
        // parts contain no 0xFF bytes so every FF Dn in the image is a real
        // RST marker placed by rst_jpeg.
        let parts: Vec<Vec<u8>> = (0..4).map(|i| vec![0x10 + i as u8; 40]).collect();
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        let jpeg = rst_jpeg(&refs);
        // Split exactly after the RST1 and RST2 markers: the free ranges then
        // line up with fragment boundaries and nothing has to be dropped.
        let rst = rst_positions(&jpeg);
        assert_eq!(rst.len(), 4);
        let split = [rst[1] + 2, rst[2] + 2];
        let (image, frags) = fragmented_image(&jpeg, &split, &[0x00; 37]);
        let src = BufferSource::new(image.clone());
        // Free ranges are the fragment extents; the zero gaps are "allocated".
        let ranges = frags.clone();

        let re = reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        // assembled stream equals the original logical jpeg
        let mut assembled = Vec::new();
        for seg in &re.segments {
            match seg {
                Segment::Data { offset, length } => {
                    assembled.extend_from_slice(&src.read_vec(*offset, *length).unwrap())
                }
                Segment::Zero { .. } => panic!("no zero segments expected"),
            }
        }
        assert_eq!(assembled, jpeg);
        assert_eq!(re.total_size, jpeg.len() as u64);
        assert!(re.segments.len() >= 2);
        assert!(re.restart_markers >= 4);
        // every laid-out free range is represented in the reconstruction
        for (start, end) in &frags {
            assert!(
                re.segments.iter().any(|s| matches!(
                    s,
                    Segment::Data { offset, length } if *offset == *start && offset + length == *end
                )),
                "fragment range {start}..{end} missing from {:?}",
                re.segments
            );
        }
    }

    #[test]
    fn rst_reassembly_fails_closed_without_dri() {
        // same layout but no DRI segment
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 8, 0, 16, 0, 16, 1, 1, 0x11, 0]);
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 63, 0]);
        jpeg.extend_from_slice(&[0xFF, 0xD0]);
        jpeg.extend_from_slice(&[7u8; 20]);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        let src = BufferSource::new(jpeg);
        let ranges = vec![(0u64, src.len())];
        assert!(reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn rst_reassembly_fails_closed_on_broken_sequence_or_missing_eoi() {
        let parts: Vec<Vec<u8>> = (0..3).map(|i| vec![0x20 + i as u8; 30]).collect();
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        let jpeg = rst_jpeg(&refs);

        // Case 1: the second RST marker carries the wrong number (RST5
        // instead of RST1), so the sequence is broken.
        let mut image = jpeg.clone();
        let mut corrupt_at = None;
        for i in 0..image.len() - 1 {
            if image[i] == 0xFF && image[i + 1] == 0xD1 {
                corrupt_at = Some(i + 1);
                break;
            }
        }
        image[corrupt_at.unwrap()] = 0xD5; // wrong number: sequence broken
        let src = BufferSource::new(image);
        let ranges = vec![(0u64, src.len())];
        assert!(reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // Case 2: EOI removed -> never complete -> None
        let mut image2 = jpeg.clone();
        let eoi = image2.len() - 2;
        image2[eoi] = 0x00;
        image2[eoi + 1] = 0x00;
        let src2 = BufferSource::new(image2);
        let ranges2 = vec![(0u64, src2.len())];
        assert!(reassemble_fragmented_jpeg(&src2, 0, &ranges2, MAX_REASSEMBLY_TOTAL).is_none());

        // Case 3: unsorted or overlapping free ranges are rejected before any
        // partition-point or forward-order assumption can misbehave.
        let split = rst_positions(&jpeg)[1] + 2;
        let (image3, mut ranges3) = fragmented_image(&jpeg, &[split], &[0x00; 13]);
        ranges3.reverse();
        let src3 = BufferSource::new(image3);
        assert!(reassemble_fragmented_jpeg(&src3, 0, &ranges3, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn rst_reassembly_fails_closed_when_two_ranges_match_the_next_marker() {
        let parts: Vec<Vec<u8>> = (0..3).map(|i| vec![0x40 + i as u8; 30]).collect();
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        let jpeg = rst_jpeg(&refs);
        let rst = rst_positions(&jpeg);
        assert_eq!(rst.len(), 3);
        let split = rst[1] + 2;

        // One header followed by two independent free ranges that both begin
        // with the expected RST2 sequence and end at a valid EOI. Choosing
        // either would be a guess, so the reassembler must return nothing.
        let mut image = jpeg[..split].to_vec();
        image.extend_from_slice(&[0x77; 23]);
        let second = image.len() as u64;
        image.extend_from_slice(&jpeg[split..]);
        image.extend_from_slice(&[0x66; 31]);
        let third = image.len() as u64;
        image.extend_from_slice(&jpeg[split..]);
        let ranges = vec![
            (0u64, split as u64),
            (second, second + (jpeg.len() - split) as u64),
            (third, third + (jpeg.len() - split) as u64),
        ];
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn rst_reassembly_skips_a_matching_range_that_dead_ends() {
        let parts: Vec<Vec<u8>> = (0..3).map(|i| vec![0x60 + i as u8; 30]).collect();
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        let jpeg = rst_jpeg(&refs);
        let rst = rst_positions(&jpeg);
        let split = rst[1] + 2;

        // A decoy range begins with the expected RST2 but hits a non-RST
        // marker, so it cannot lead to an EOI. The true continuation later in
        // the source also begins with RST2 and completes the file. A merely
        // "take the earliest match" rule would fail here; a search that stops
        // at the first match would too. Only the unique complete chain wins.
        let mut image = jpeg[..split].to_vec();
        image.extend_from_slice(&[0x77; 23]);
        let decoy_start = image.len() as u64;
        image.extend_from_slice(&[0xFF, 0xD2, 0x00, 0x11, 0x22, 0x33, 0xFF, 0xC0, 0x00, 0x02]);
        let decoy_end = image.len() as u64;
        image.extend_from_slice(&[0x66; 31]);
        let tail_start = image.len() as u64;
        image.extend_from_slice(&jpeg[split..]);
        let tail_end = image.len() as u64;
        let ranges = vec![
            (0u64, split as u64),
            (decoy_start, decoy_end),
            (tail_start, tail_end),
        ];
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        let mut assembled = Vec::new();
        for segment in &re.segments {
            match segment {
                Segment::Data { offset, length } => {
                    assembled.extend_from_slice(&src.read_vec(*offset, *length).unwrap())
                }
                Segment::Zero { .. } => panic!("no zero segments expected"),
            }
        }
        assert_eq!(assembled, jpeg);
    }

    #[test]
    fn rst_reassembly_rejects_contiguous_complete_jpeg() {
        let parts: Vec<Vec<u8>> = vec![vec![0x42; 30]];
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        let jpeg = rst_jpeg(&refs);
        let src = BufferSource::new(jpeg);
        let ranges = vec![(0u64, src.len())];
        // contiguous file: reassembler must decline (primary carver owns it)
        assert!(reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn fragmented_jpeg_candidates_are_likely_not_verified() {
        let parts: Vec<Vec<u8>> = (0..3).map(|i| vec![0x30 + i as u8; 30]).collect();
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        let jpeg = rst_jpeg(&refs);
        let rst = rst_positions(&jpeg);
        assert_eq!(rst.len(), 3);
        let split = [rst[1] + 2];
        let (image, frags) = fragmented_image(&jpeg, &split, &[0x00; 11]);
        let src = BufferSource::new(image);
        let ranges = frags;
        let carver = FragmentedCarver::new();
        let results = carver
            .carve_fragmented_jpegs(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].evidence, FragmentEvidence::RestartSequence);
        assert!(results[0].fragments.len() >= 2);
        let volume = VolumeRef::new(0, src.len());
        let candidates = carver.to_candidates(&results, &volume, &mut 0);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].confidence.label, ConfidenceLabel::Likely);
        match &candidates[0].data {
            DataLocation::Segments { segments } => assert!(segments.len() >= 2),
            other => panic!("expected segments, got {other:?}"),
        }
    }
}
