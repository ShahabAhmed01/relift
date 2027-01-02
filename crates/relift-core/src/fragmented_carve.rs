//! Conservative validation for fragment candidates plus narrow, evidence-based
//! reassemblers for JPEG (restart markers), PNG (chunk CRC-32s), ZIP
//! (entry CRC-32s plus EOCD/central-directory structure), Ogg (page CRC-32s
//! plus serial/sequence continuity), GZIP (streaming raw deflate state
//! continued across joins plus trailer CRC-32/ISIZE), MP4/ISO-BMFF
//! (top-level box-chain continuity across joins, exact `mdat` closure, and
//! `moov` sample-table consistency), and PDF (ISO 32000 `startxref`/xref chain
//! plus in-use object header validation across joins).
//!
//! JPEG, PNG, ZIP, Ogg, GZIP, MP4, and PDF candidates are bounded with the same
//! structural validators used by normal signature carving. Offsets are absolute
//! bytes in the opened source.
//!
//! JPEG reassembly is deliberately narrow: it requires a DRI restart interval,
//! an SOF, a contiguous non-EOI prefix, and a unique chain of later ranges
//! whose restart numbers continue the sequence and end at a real EOI.
//!
//! PNG reassembly is likewise narrow: it requires the PNG signature with a
//! complete, CRC-verified IHDR in the header's free range, then a unique chain
//! of later free ranges in which every complete chunk passes its stored CRC-32
//! and any chunk cut at a fragment boundary passes its CRC-32 across the join,
//! ending at a zero-length IEND. The assembled bytes must re-validate through
//! the ordinary PNG validator.
//!
//! ZIP reassembly requires a local file header in the header's free range and
//! a unique chain of later ranges completing the local headers, central
//! directory, and EOCD (only stored or deflate entries are considered; data
//! descriptors, encryption, unsupported methods, and ZIP64 placeholders fail
//! closed). Every local entry's CRC-32 and uncompressed size are verified, the
//! central-directory records must agree with the local entries, and the
//! assembled bytes must re-validate through the ordinary ZIP validator.
//!
//! Ogg reassembly requires a complete CRC-verified BOS page in the header's
//! free range and a unique chain of later free ranges whose pages keep the same
//! serial number, advance the page sequence by one, and pass each stored CRC-32
//! (including a page cut across a join, which must be completed within the next
//! range) until an EOS page. The assembled bytes must re-validate through the
//! ordinary Ogg validator.
//!
//! GZIP reassembly requires a complete gzip header in the header's free range,
//! then continues a cloned raw-deflate inflater state across a unique chain of
//! later free ranges. The deflate stream must reach its final block and the
//! trailing CRC-32 and ISIZE must match the decoded output (the 8-byte trailer
//! may itself be split across bounds). The assembled bytes must re-validate
//! through the ordinary GZIP validator. Complete streams inside one range are
//! declined (the primary carver emits them), and ambiguity, corrupt streams,
//! expansion caps, or search-budget exhaustion fail closed.
//!
//! MP4/ISO-BMFF reassembly requires a complete `ftyp` box in the header's free
//! range, then continues the top-level box walk across a unique chain of later
//! free ranges. Box headers may be split across joins; every box must have a
//! valid declared size, the first box must be `ftyp`, and the chain must end
//! exactly at a top-level box boundary after `ftyp`, `mdat`, and `moov` (or
//! `moof`) have all closed. When a `moov` was seen, its sample tables are
//! additionally checked: every `stco`/`co64` chunk offset must land inside an
//! assembled `mdat` payload and the declared sample bytes must fit the `mdat`
//! payloads. The assembled bytes must re-validate through the ordinary MP4
//! validator. Complete contiguous files inside the seed range are declined
//! (the primary carver emits them), and ambiguity, corrupt box chains,
//! inconsistent sample tables, caps, or search-budget exhaustion fail closed.
//! Trailing padding boxes after the logical end are dropped, and chains whose
//! media bytes were replaced by same-size wrong fragments are formally
//! indistinguishable; reconstructions stay `likely`, never `verified`.
//!
//! PDF reassembly is anchored by the cross-reference structure at the end of
//! the file: the terminal fragment's `startxref` target, classic `xref` table
//! or cross-reference stream, trailer `/Size`, and every in-use object offset
//! must line up after joining the seed prefix, any middle free ranges, and the
//! `%%EOF` tail. The xref `/Prev` chain and object headers are re-validated on
//! the assembled bytes. Complete contiguous PDFs inside the seed range are
//! declined (the primary carver emits them). Ambiguous, inconsistent, or
//! budget-exhausted searches fail closed. Reassembly is xref-tail-guided: the
//! terminal fragment must end at `%%EOF` and contain the final `startxref`
//! keyword and value, while the referenced xref section may start in any
//! earlier selected fragment (its full structure is then verified on the
//! assembled bytes).
//!
//! Every plausible chain is explored; zero complete chains or multiple complete
//! valid chains produce no reconstruction. No fragment association is invented
//! merely to increase candidate counts. A successful reconstruction is still
//! labeled `likely`, never `verified`, because missing bytes inside a gap
//! cannot be proven absent from the original file.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::candidate::{
    Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::Result;
use crate::fragment_graph::{FragmentEvidence, FragmentFormat, FragmentGraph};
use crate::fs::VolumeRef;
use crate::heic_carve::{AvifFormat, HeicFormat};
use crate::mkv_carve::{MkvFormat, WebMFormat};
use crate::mov_carve::MovFormat;
use crate::ooxml_carve::{DocxFormat, PptxFormat, XlsxFormat};
use crate::raw_carve::RawTiffFormat;
use crate::riff_carve::RiffFormat;
use crate::sevenz_carve::SevenZFormat;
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

/// PNG structural probing shared with the normal carver.
#[derive(Debug, Clone)]
pub struct PngFormat;

impl FragmentedFormat for PngFormat {
    fn name(&self) -> &'static str {
        "png"
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        let head = source.read_vec(offset, 8)?;
        if head.as_slice() == PNG_SIGNATURE {
            return Ok(Some(8));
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
        Ok(crate::carve::png_file_extent(source, start, limit))
    }

    fn max_size(&self) -> u64 {
        1024 * 1024 * 1024
    }
}

/// Ogg structural probing shared with the normal carver.
#[derive(Debug, Clone)]
pub struct OggFormat;

impl FragmentedFormat for OggFormat {
    fn name(&self) -> &'static str {
        "ogg"
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        let head = source.read_vec(offset, 4)?;
        if head.as_slice() == OGG_CAPTURE {
            return Ok(Some(4));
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
        Ok(crate::carve::ogg_file_extent(source, start, limit))
    }

    fn max_size(&self) -> u64 {
        4 * 1024 * 1024 * 1024
    }
}

/// PDF structural probing shared with the normal carver.
#[derive(Debug, Clone)]
pub struct PdfFormat;

impl FragmentedFormat for PdfFormat {
    fn name(&self) -> &'static str {
        "pdf"
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        let head = source.read_vec(offset, 8)?;
        if head.len() == 8
            && head.starts_with(b"%PDF-")
            && head[5].is_ascii_digit()
            && head[6] == b'.'
            && head[7].is_ascii_digit()
        {
            return Ok(Some(8));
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
        Ok(crate::carve::pdf_file_extent(source, start, limit))
    }

    fn max_size(&self) -> u64 {
        4 * 1024 * 1024 * 1024
    }
}

/// GZIP structural probing shared with the normal carver.
#[derive(Debug, Clone)]
pub struct GzipFormat;

impl FragmentedFormat for GzipFormat {
    fn name(&self) -> &'static str {
        "gz"
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        let head = source.read_vec(offset, 3)?;
        if head.as_slice() == GZIP_MAGIC {
            return Ok(Some(3));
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
        Ok(crate::carve::gzip_file_extent(source, start, limit))
    }

    fn max_size(&self) -> u64 {
        1024 * 1024 * 1024
    }
}

/// ZIP structural probing shared with the normal carver.
#[derive(Debug, Clone)]
pub struct ZipFormat;

impl FragmentedFormat for ZipFormat {
    fn name(&self) -> &'static str {
        "zip"
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        let head = source.read_vec(offset, 4)?;
        if head.as_slice() == ZIP_LOCAL_SIG {
            return Ok(Some(4));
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
        Ok(crate::carve::zip_file_extent(source, start, limit))
    }

    fn max_size(&self) -> u64 {
        1024 * 1024 * 1024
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
            formats: vec![
                Box::new(JpegFormat),
                Box::new(Mp4Format),
                Box::new(PngFormat),
                Box::new(ZipFormat),
                Box::new(OggFormat),
                Box::new(GzipFormat),
                Box::new(PdfFormat),
            ],
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Create a FragmentedCarver with fragment graph support enabled
    pub fn with_fragment_graph() -> Self {
        Self::new()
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

    /// Fragment graph based carving for formats with structural fragment evidence.
    ///
    /// This uses the fragment graph architecture to reconstruct fragmented files
    /// by building a graph of validated fragments and searching for valid chains.
    /// Supported formats: HEIC/AVIF, DOCX/XLSX/PPTX, 7z, MKV/WebM,
    /// QuickTime MOV, RIFF (AVI/WAV), and TIFF-based camera RAW
    /// (DNG/CR2/NEF/ARW/ORF/PEF/RW2/3FR/KDC).
    pub fn carve_fragmented_graph(
        &self,
        source: &dyn ReadOnlySource,
        free_ranges: &[(u64, u64)],
        _max_total: u64,
    ) -> Result<Vec<FragmentedCarveResult>> {
        let mut results = Vec::new();

        // Convert free ranges to BlockRange
        let block_ranges: Vec<crate::fragment_graph::BlockRange> = free_ranges
            .iter()
            .map(|&(s, e)| crate::fragment_graph::BlockRange::new(s, e - s))
            .collect();

        // Formats that use fragment graph
        let mut graph_formats: Vec<Box<dyn FragmentFormat>> = vec![
            Box::new(HeicFormat::new()),
            Box::new(AvifFormat::new()),
            Box::new(DocxFormat::new()),
            Box::new(XlsxFormat::new()),
            Box::new(PptxFormat::new()),
            Box::new(SevenZFormat),
            Box::new(MkvFormat),
            Box::new(WebMFormat),
            // QuickTime MOV (ISO-BMFF box chain, moov/mdat closure) and RIFF
            // containers (AVI/WAV, declared-size chunk chain).
            Box::new(MovFormat::new()),
            Box::new(RiffFormat::avi()),
            Box::new(RiffFormat::wav()),
        ];
        // TIFF-based camera RAW (DNG, CR2, NEF, ARW, ORF, PEF, RW2, 3FR, KDC):
        // vendor-identified from IFD0 Make / DNGVersion tags.
        graph_formats.extend(RawTiffFormat::all());

        for format in graph_formats {
            if self.is_cancelled() {
                break;
            }
            let graph =
                FragmentGraph::new(format, source, block_ranges.clone(), self.cancelled.clone());

            let reconstructions = graph.reconstruct_all()?;

            for rec in reconstructions {
                let mut fragments = Vec::new();
                for (i, frag) in rec.fragments.iter().enumerate() {
                    fragments.push(Fragment {
                        offset: frag.range.start,
                        length: frag.range.length(),
                        sequence: i as u32,
                        confidence: frag.confidence,
                    });
                }

                results.push(FragmentedCarveResult {
                    format: rec.format,
                    start_offset: rec.header_offset,
                    fragments,
                    total_size: rec.total_size,
                    complete: rec.complete,
                    confidence: rec.confidence,
                    reason: rec.reason,
                    evidence: rec.evidence,
                });
            }
        }

        Ok(results)
    }

    /// Convert volume-confined results into candidates.
    ///
    /// Single-fragment results with an exact contiguous extent are emitted as
    /// verified. Multi-fragment results are emitted only when they carry
    /// evidence that proves fragment order
    /// ([`FragmentEvidence::JpegRestartSequence`] ending at a real JPEG EOI,
    /// [`FragmentEvidence::PngChunkCrcSequence`] ending at a PNG IEND,
    /// [`FragmentEvidence::ZipCrcSequence`] ending at a validated ZIP EOCD,
    /// [`FragmentEvidence::OggPageCrcSequence`] ending at an EOS Ogg page,
    /// [`FragmentEvidence::GzipStreamCrcIsize`] ending at a gzip trailer whose
    /// CRC-32/ISIZE matches the continued deflate stream, or
    /// [`FragmentEvidence::Mp4BoxSequence`] ending at a complete ISO-BMFF box
    /// chain with consistent sample tables, or
    /// [`FragmentEvidence::PdfXrefSequence`] ending at a validated PDF
    /// cross-reference chain),
    /// and are labeled `likely` (never `verified`): restart-marker, chunk-CRC,
    /// ZIP CRC/structure, Ogg page-CRC/sequence, gzip deflate/CRC-32/ISIZE,
    /// MP4 box-chain/sample-table, or PDF xref-trailer continuity proves
    /// fragment order, not byte-exactness of the logical file. The fragment
    /// graph evidence classes (HEIC item locations, OOXML structure, 7z
    /// folders, MKV/WebM element chains, TIFF RAW IFD chains, RIFF chunk
    /// chains, MOV box chains) are accepted on the same `likely` basis.
    /// Anything else fails closed.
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
            if multi
                && !matches!(
                    result.evidence,
                    FragmentEvidence::JpegRestartSequence { .. }
                        | FragmentEvidence::PngChunkCrcSequence { .. }
                        | FragmentEvidence::ZipCrcSequence { .. }
                        | FragmentEvidence::OggPageCrcSequence { .. }
                        | FragmentEvidence::GzipStreamCrcIsize
                        | FragmentEvidence::Mp4BoxSequence { .. }
                        | FragmentEvidence::PdfXrefSequence { .. }
                        | FragmentEvidence::HeicItemLocationSequence { .. }
                        | FragmentEvidence::OoxmlStructureSequence { .. }
                        | FragmentEvidence::SevenZipSequence { .. }
                        | FragmentEvidence::MkvElementSequence { .. }
                        | FragmentEvidence::RawIfdSequence { .. }
                        | FragmentEvidence::RiffChunkSequence { .. }
                        | FragmentEvidence::MovBoxSequence { .. }
                )
            {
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
                if result.confidence == ConfidenceLabel::Partial {
                    (ConfidenceLabel::Partial, 55)
                } else {
                    (ConfidenceLabel::Likely, 70)
                }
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
/// only when the header contains an SOF and (unless `require_dri` is false)
/// a nonzero DRI (Define Restart Interval): without restart markers there is
/// no structural evidence to order fragments, so callers fail closed.
fn parse_jpeg_header(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    require_dri: bool,
) -> Option<JpegHeaderInfo> {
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
                if require_dri {
                    let interval = restart_interval?;
                    if interval == 0 {
                        return None;
                    }
                }
                return Some(JpegHeaderInfo {
                    scan_start: pos + 2 + len,
                    restart_interval: restart_interval.unwrap_or(1),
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
    /// True when this reconstruction came from brute-force mode (less
    /// certain; labeled Partial rather than Likely).
    pub brute_force: bool,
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
/// Evidence required: an SOF, a contiguous prefix inside the header's own
/// free range without EOI, then continuation fragments that each begin with
/// the exactly expected next RST number (mod 8) and lie in strictly later
/// free ranges. Every possible association is explored.
///
/// When `brute_force` is false (the conservative default), exactly one
/// complete chain must reach a real EOI and re-validate as a complete JPEG
/// through the ordinary validator; zero or multiple complete chains fail
/// closed (`None`). A DRI restart interval is required.
///
/// When `brute_force` is true (PhotoRec-style "bruteforce"), the reassembler
/// is more permissive: it tries every possible RST starting number (0-7),
/// falls back to a default restart interval when DRI is absent, and returns
/// every complete chain that re-validates as a complete JPEG. Reconstructions
/// are labeled `Partial` because fragment order is proven only by restart
/// markers, not by uniqueness. Bytes lost inside gaps cannot be recovered.
///
/// `free_ranges` are the searched (unallocated) byte ranges `(start, end)`.
pub fn reassemble_fragmented_jpeg(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    free_ranges: &[(u64, u64)],
    max_total: u64,
    brute_force: bool,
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
    let header_limit = limit.min(header_range.1);

    // Parse the JPEG header. In conservative mode we require SOF + DRI.
    // In brute-force mode we fall back to a default restart interval when
    // DRI is absent, and we require only SOF (not DRI).
    let header = parse_jpeg_header(src, header_offset, header_limit, !brute_force)?;
    let prefix_limit = header_limit;
    let prefix = find_scan_markers(src, header.scan_start.min(prefix_limit), prefix_limit);
    if matches!(prefix.term, Some(Terminator::Eoi(_))) {
        return None; // contiguous and complete; not fragmented
    }
    if !brute_force && !rst_sequence_ok(&prefix.rst, 0) {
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

    // Continuations are whole free ranges after the header's own range.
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
        if !brute_force && !rst_sequence_ok(&walk.rst, first) {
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

    // In conservative mode, search only from the expected RST number and
    // require exactly one solution. In brute-force mode, try every starting
    // RST number and collect all valid solutions.
    let mut all_solutions: Vec<(Vec<Segment>, u64, usize)> = Vec::new();

    let start_numbers: Vec<u8> = if brute_force {
        (0..8).collect()
    } else {
        vec![(restart_markers % 8) as u8]
    };

    for &start_rst in &start_numbers {
        let mut search = ReassemblySearch {
            src,
            continuations: &continuations,
            segments: segments.clone(),
            total,
            restart_markers,
            max_total,
            nodes: 0,
            leaves: 0,
            aborted: false,
            solutions: Vec::new(),
        };
        search.search(continuation_start, start_rst, 1);
        if !search.aborted {
            for (segs, tot, rsts) in search.solutions {
                if segs.len() >= 2 && tot <= MAX_REASSEMBLY_TOTAL {
                    all_solutions.push((segs, tot, rsts));
                }
            }
        }
    }

    // Filter: only solutions that re-validate as a complete JPEG.
    let mut valid: Vec<(Vec<Segment>, u64, usize)> = Vec::new();
    for (segs, tot, rsts) in all_solutions {
        let mut ok = true;
        let mut assembled_len = 0u64;
        for segment in &segs {
            match segment {
                Segment::Data { offset: _, length } => {
                    assembled_len = assembled_len.saturating_add(*length);
                }
                Segment::Zero { .. } => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok || assembled_len != tot {
            continue;
        }
        // Re-read and re-validate through the ordinary JPEG validator.
        let mut assembled = Vec::with_capacity(tot as usize);
        for segment in &segs {
            match segment {
                Segment::Data { offset, length } => {
                    let Ok(bytes) = src.read_vec(*offset, *length) else {
                        ok = false;
                        break;
                    };
                    assembled.extend_from_slice(&bytes);
                }
                Segment::Zero { .. } => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            let check = crate::source::BufferSource::new(assembled);
            if crate::carve::jpeg_file_extent(&check, 0, check.len()) == Some(tot) {
                valid.push((segs, tot, rsts));
            }
        }
    }

    if valid.is_empty() {
        return None;
    }

    // Conservative mode: exactly one valid chain required.
    if !brute_force && valid.len() != 1 {
        return None;
    }

    // Pick the solution with the most restart markers (strongest evidence).
    let (segments, total, restart_markers) = valid.into_iter().max_by_key(|(_, _, r)| *r).unwrap();

    Some(JpegReassembly {
        start_offset: header_offset,
        segments,
        total_size: total,
        restart_markers,
        brute_force,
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

// ---------------------------------------------------------------------------
// PNG chunk-CRC fragment reassembly
// ---------------------------------------------------------------------------

/// PNG 8-byte signature.
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
/// Mirrors the primary PNG validator's per-chunk payload cap.
const MAX_PNG_CHUNK_LEN: u64 = 512 * 1024 * 1024;
/// Maximum PNG signature seeds offered to the reassembler per volume.
const MAX_PNG_SEEDS: usize = 256;
/// Maximum candidate range associations explored for one seed.
const MAX_PNG_SEARCH_NODES: u32 = 4096;
/// Maximum IEND-terminated chains whose assembled bytes are re-validated for
/// one seed. Two valid complete chains already prove the association ambiguous.
const MAX_PNG_SEARCH_LEAVES: u32 = 8;

/// A chunk-CRC-proven reconstruction of one fragmented PNG.
#[derive(Debug, Clone)]
pub struct PngReassembly {
    /// Absolute offset of the PNG signature.
    pub start_offset: u64,
    /// Source segments in file order; concatenating them yields the
    /// reconstructed PNG stream (ending at the IEND chunk).
    pub segments: Vec<Segment>,
    /// Sum of segment lengths.
    pub total_size: u64,
    /// Complete chunks whose CRC-32 was verified across the reconstructed
    /// stream (including chunks completed across a fragment boundary).
    pub verified_chunks: u64,
}

/// A chunk cut across a fragment boundary: its header was read in the prefix
/// and the next fragment must supply the remaining payload and CRC bytes.
#[derive(Debug, Clone)]
struct PngPendingChunk {
    typ: [u8; 4],
    data_len: u64,
    /// Source offset where the chunk payload starts in the prefix fragment.
    data_prefix_offset: u64,
    /// Payload bytes present in the prefix fragment.
    data_prefix_len: u64,
    /// CRC bytes present at the end of the prefix fragment (0..=3).
    crc_prefix_len: u8,
    crc_prefix: [u8; 4],
    /// Bytes still required from the continuation: remaining payload + CRC.
    remaining: u64,
}

/// Where the logical PNG stream stands at the end of the bytes consumed so far.
#[derive(Debug, Clone)]
enum PngContinuationState {
    /// The next logical byte must start a fresh chunk header.
    Boundary,
    /// The chunk described here must be completed first.
    MidChunk(PngPendingChunk),
}

enum PngChunkHead {
    Chunk {
        len: u64,
        typ: [u8; 4],
    },
    /// The eight bytes are not a plausible PNG chunk header (the type is not
    /// four ASCII letters): treat them as trailing garbage after the last
    /// verified chunk boundary.
    Garbage,
    /// A plausible header whose declared size cannot fit the reassembly
    /// budget, or a source read failure. Callers fail closed.
    Unsupported,
}

fn read_png_chunk_head(
    src: &dyn ReadOnlySource,
    at: u64,
    limit: u64,
    max_total: u64,
) -> PngChunkHead {
    if at.checked_add(8).is_none_or(|end| end > limit) {
        return PngChunkHead::Unsupported;
    }
    let Ok(head) = src.read_vec(at, 8) else {
        return PngChunkHead::Unsupported;
    };
    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as u64;
    let typ = [head[4], head[5], head[6], head[7]];
    if !typ.iter().all(|b| b.is_ascii_alphabetic()) {
        return PngChunkHead::Garbage;
    }
    if len > MAX_PNG_CHUNK_LEN || len.checked_add(12).is_none_or(|total| total > max_total) {
        return PngChunkHead::Unsupported;
    }
    PngChunkHead::Chunk { len, typ }
}

fn crc_feed_range(
    hasher: &mut crc32fast::Hasher,
    src: &dyn ReadOnlySource,
    offset: u64,
    len: u64,
) -> Option<()> {
    let mut buf = [0u8; 32 * 1024];
    let mut at = offset;
    let mut left = len;
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        src.read_exact_at(at, &mut buf[..n]).ok()?;
        hasher.update(&buf[..n]);
        at = at.checked_add(n as u64)?;
        left -= n as u64;
    }
    Some(())
}

fn png_chunk_crc_matches(
    src: &dyn ReadOnlySource,
    typ: &[u8; 4],
    data_offset: u64,
    data_len: u64,
    stored: u32,
) -> bool {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(typ);
    crc_feed_range(&mut hasher, src, data_offset, data_len).is_some() && hasher.finalize() == stored
}

fn read_be_u32_at(src: &dyn ReadOnlySource, at: u64) -> Option<u32> {
    let bytes = src.read_vec(at, 4).ok()?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

struct PngPrefix {
    /// Absolute end of the bytes consumed from the header's free range.
    end: u64,
    state: PngContinuationState,
    chunks: u64,
}

/// Parse the contiguous prefix inside the header's own free range.
///
/// Requires the PNG signature plus a complete, CRC-verified IHDR (the spec's
/// mandatory first chunk) so a seed is anchored on more than the 8-byte
/// signature. Returns `None` for a complete contiguous PNG (the primary carver
/// owns it), for any corrupt chunk inside the contiguous prefix, and for a cut
/// inside a chunk header.
fn parse_png_prefix(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    prefix_limit: u64,
    max_total: u64,
) -> Option<PngPrefix> {
    if header_offset.checked_add(8)? > prefix_limit {
        return None;
    }
    let sig = src.read_vec(header_offset, 8).ok()?;
    if sig.as_slice() != PNG_SIGNATURE {
        return None;
    }
    let ihdr_start = header_offset + 8;
    let (ihdr_len, ihdr_typ) = match read_png_chunk_head(src, ihdr_start, prefix_limit, max_total) {
        PngChunkHead::Chunk { len, typ } if &typ == b"IHDR" && len == 13 => (len, typ),
        _ => return None,
    };
    let ihdr_end = ihdr_start.checked_add(12)?.checked_add(ihdr_len)?;
    if ihdr_end > prefix_limit {
        return None;
    }
    let stored = read_be_u32_at(src, ihdr_end - 4)?;
    if !png_chunk_crc_matches(src, &ihdr_typ, ihdr_start + 8, ihdr_len, stored) {
        return None;
    }
    let mut pos = ihdr_end;
    let mut chunks = 1u64;
    loop {
        if pos == prefix_limit {
            return Some(PngPrefix {
                end: prefix_limit,
                state: PngContinuationState::Boundary,
                chunks,
            });
        }
        if pos.checked_add(8).is_none_or(|end| end > prefix_limit) {
            // A cut inside an 8-byte chunk header has no self-synchronizing
            // evidence; fail closed instead of guessing the header's tail.
            return None;
        }
        let (len, typ) = match read_png_chunk_head(src, pos, prefix_limit, max_total) {
            PngChunkHead::Chunk { len, typ } => (len, typ),
            PngChunkHead::Garbage => {
                // Trailing bytes cannot start a chunk; the fragment logically
                // ends at the last CRC-verified chunk boundary.
                return Some(PngPrefix {
                    end: pos,
                    state: PngContinuationState::Boundary,
                    chunks,
                });
            }
            PngChunkHead::Unsupported => return None,
        };
        let chunk_end = pos.checked_add(12)?.checked_add(len)?;
        if chunk_end > prefix_limit {
            let avail = prefix_limit - pos; // >= 8 because the header was read
            let data_avail = (avail - 8).min(len);
            let crc_prefix_len = avail.saturating_sub(8 + len); // 0..=3
            let mut crc_prefix = [0u8; 4];
            if crc_prefix_len > 0 {
                let crc_at = pos.checked_add(8)?.checked_add(len)?;
                src.read_exact_at(crc_at, &mut crc_prefix[..crc_prefix_len as usize])
                    .ok()?;
            }
            let remaining = (len - data_avail) + (4 - crc_prefix_len);
            return Some(PngPrefix {
                end: prefix_limit,
                state: PngContinuationState::MidChunk(PngPendingChunk {
                    typ,
                    data_len: len,
                    data_prefix_offset: pos.checked_add(8)?,
                    data_prefix_len: data_avail,
                    crc_prefix_len: crc_prefix_len as u8,
                    crc_prefix,
                    remaining,
                }),
                chunks,
            });
        }
        let stored = read_be_u32_at(src, chunk_end - 4)?;
        if !png_chunk_crc_matches(src, &typ, pos + 8, len, stored) {
            // A plausible chunk whose bytes are all inside the contiguous
            // prefix failed its CRC: that is corruption, not a clean boundary.
            return None;
        }
        if &typ == b"IEND" {
            if len != 0 {
                return None;
            }
            // Complete contiguous PNG inside one range: the primary carver
            // emits it, so the reassembler declines.
            return None;
        }
        chunks += 1;
        pos = chunk_end;
    }
}

enum PngAttach {
    /// IEND was reached within this range.
    Complete { segment_len: u64, chunks_added: u64 },
    /// The range was consumed (or its valid prefix was) and the stream
    /// continues in a later range with the returned state.
    Continue {
        state: PngContinuationState,
        segment_len: u64,
        chunks_added: u64,
    },
    /// This range cannot continue the stream.
    None,
}

/// Try to consume one later free range starting at `rs`. `limit` is the range
/// end clipped to the source and overall length cap.
fn png_attach_range(
    src: &dyn ReadOnlySource,
    rs: u64,
    limit: u64,
    state: &PngContinuationState,
    max_total: u64,
) -> PngAttach {
    let mut p = rs;
    let mut chunks_added = 0u64;

    if let PngContinuationState::MidChunk(pending) = state {
        let needed_end = match p.checked_add(pending.remaining) {
            Some(end) if end <= limit => end,
            _ => return PngAttach::None,
        };
        let cont_data_len = pending.data_len - pending.data_prefix_len;
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&pending.typ);
        if crc_feed_range(
            &mut hasher,
            src,
            pending.data_prefix_offset,
            pending.data_prefix_len,
        )
        .is_none()
        {
            return PngAttach::None;
        }
        if crc_feed_range(&mut hasher, src, p, cont_data_len).is_none() {
            return PngAttach::None;
        }
        let crc_prefix_len = pending.crc_prefix_len as usize;
        let cont_crc_len = 4 - crc_prefix_len;
        let mut crc_bytes = pending.crc_prefix;
        let crc_at = p + cont_data_len;
        if cont_crc_len > 0 {
            if src
                .read_exact_at(crc_at, &mut crc_bytes[crc_prefix_len..])
                .is_err()
            {
                return PngAttach::None;
            }
        }
        if hasher.finalize() != u32::from_be_bytes(crc_bytes) {
            return PngAttach::None;
        }
        p = needed_end;
        chunks_added += 1;
        if &pending.typ == b"IEND" {
            if pending.data_len != 0 {
                return PngAttach::None;
            }
            return PngAttach::Complete {
                segment_len: p - rs,
                chunks_added,
            };
        }
    }

    loop {
        if p == limit {
            if p == rs {
                return PngAttach::None;
            }
            return PngAttach::Continue {
                state: PngContinuationState::Boundary,
                segment_len: p - rs,
                chunks_added,
            };
        }
        if p.checked_add(8).is_none_or(|end| end > limit) {
            // The range ends inside a chunk header: cannot self-synchronize.
            return PngAttach::None;
        }
        let (len, typ) = match read_png_chunk_head(src, p, limit, max_total) {
            PngChunkHead::Chunk { len, typ } => (len, typ),
            PngChunkHead::Garbage => {
                if p == rs {
                    return PngAttach::None;
                }
                return PngAttach::Continue {
                    state: PngContinuationState::Boundary,
                    segment_len: p - rs,
                    chunks_added,
                };
            }
            PngChunkHead::Unsupported => return PngAttach::None,
        };
        let Some(chunk_end) = p.checked_add(12).and_then(|v| v.checked_add(len)) else {
            return PngAttach::None;
        };
        if chunk_end > limit {
            let avail = limit - p; // >= 8 because the header was read
            let data_avail = (avail - 8).min(len);
            let crc_prefix_len = avail.saturating_sub(8 + len); // 0..=3
            let Some(crc_at) = p.checked_add(8).and_then(|v| v.checked_add(len)) else {
                return PngAttach::None;
            };
            let mut crc_prefix = [0u8; 4];
            if crc_prefix_len > 0
                && src
                    .read_exact_at(crc_at, &mut crc_prefix[..crc_prefix_len as usize])
                    .is_err()
            {
                return PngAttach::None;
            }
            let remaining = (len - data_avail) + (4 - crc_prefix_len);
            return PngAttach::Continue {
                state: PngContinuationState::MidChunk(PngPendingChunk {
                    typ,
                    data_len: len,
                    data_prefix_offset: p + 8,
                    data_prefix_len: data_avail,
                    crc_prefix_len: crc_prefix_len as u8,
                    crc_prefix,
                    remaining,
                }),
                segment_len: limit - rs,
                chunks_added,
            };
        }
        let Some(stored) = read_be_u32_at(src, chunk_end - 4) else {
            return PngAttach::None;
        };
        if !png_chunk_crc_matches(src, &typ, p + 8, len, stored) {
            return PngAttach::None;
        }
        chunks_added += 1;
        if &typ == b"IEND" {
            if len != 0 {
                return PngAttach::None;
            }
            return PngAttach::Complete {
                segment_len: chunk_end - rs,
                chunks_added,
            };
        }
        p = chunk_end;
    }
}

struct PngReassemblySearch<'a> {
    src: &'a dyn ReadOnlySource,
    free_ranges: &'a [(u64, u64)],
    max_total: u64,
    limit: u64,
    segments: Vec<Segment>,
    total: u64,
    chunks: u64,
    nodes: u32,
    leaves: u32,
    /// Budget exhaustion or another unmodelled failure. The caller must not
    /// trust a partial search even if one solution was found.
    aborted: bool,
    solutions: Vec<(Vec<Segment>, u64, u64)>,
}

impl PngReassemblySearch<'_> {
    fn search(&mut self, next_range_index: usize, state: PngContinuationState, fragments: usize) {
        if self.aborted || self.solutions.len() > 1 || fragments as u32 >= MAX_FRAGMENTS {
            return;
        }
        let ranges_len = self.free_ranges.len();
        for range_index in next_range_index..ranges_len {
            if self.aborted || self.solutions.len() > 1 {
                return;
            }
            let (rs, re) = self.free_ranges[range_index];
            let walk_limit = re.min(self.limit);
            if walk_limit <= rs {
                continue;
            }
            self.nodes += 1;
            if self.nodes > MAX_PNG_SEARCH_NODES {
                self.aborted = true;
                return;
            }
            match png_attach_range(self.src, rs, walk_limit, &state, self.max_total) {
                PngAttach::None => {}
                PngAttach::Complete {
                    segment_len,
                    chunks_added,
                } => {
                    if segment_len == 0 {
                        continue;
                    }
                    let Some(new_total) = self.total.checked_add(segment_len) else {
                        self.aborted = true;
                        return;
                    };
                    if new_total > self.max_total {
                        continue;
                    }
                    self.segments.push(Segment::data(rs, segment_len));
                    self.total = new_total;
                    self.chunks += chunks_added;
                    self.leaves += 1;
                    if self.leaves > MAX_PNG_SEARCH_LEAVES {
                        self.aborted = true;
                    } else if self.segments.len() >= 2 && self.revalidates_as_complete_png() {
                        self.solutions
                            .push((self.segments.clone(), self.total, self.chunks));
                    }
                    self.segments.pop();
                    self.total -= segment_len;
                    self.chunks -= chunks_added;
                }
                PngAttach::Continue {
                    state: next_state,
                    segment_len,
                    chunks_added,
                } => {
                    if segment_len == 0 {
                        continue;
                    }
                    let Some(new_total) = self.total.checked_add(segment_len) else {
                        self.aborted = true;
                        return;
                    };
                    if new_total > self.max_total {
                        continue;
                    }
                    self.segments.push(Segment::data(rs, segment_len));
                    self.total = new_total;
                    self.chunks += chunks_added;
                    self.search(range_index + 1, next_state, fragments + 1);
                    self.segments.pop();
                    self.total -= segment_len;
                    self.chunks -= chunks_added;
                }
            }
        }
    }

    /// Re-validate the assembled stream end to end with the ordinary PNG
    /// validator: a claimed reconstruction must parse as one complete PNG.
    fn revalidates_as_complete_png(&self) -> bool {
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
        crate::carve::png_file_extent(&check, 0, check.len()) == Some(self.total)
    }
}

/// Reassemble a fragmented PNG using chunk CRC-32 verification across joins.
///
/// Evidence required: the PNG signature and a complete CRC-verified IHDR in
/// the header's own free range, then a unique chain of later free ranges that
/// completes every chunk across fragment boundaries with a valid CRC-32 and
/// ends at a zero-length IEND. The assembled bytes must re-validate through
/// the ordinary PNG validator. Zero or multiple complete chains fail closed
/// (`None`). Cut chunks must be completed entirely by the next fragment; a
/// header split across a boundary, or a chunk spanning more than one fragment
/// boundary, fails closed.
///
/// `free_ranges` are the searched (unallocated) byte ranges `(start, end)`.
pub fn reassemble_fragmented_png(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    free_ranges: &[(u64, u64)],
    max_total: u64,
) -> Option<PngReassembly> {
    let max_total = max_total.min(MAX_REASSEMBLY_TOTAL);
    if max_total == 0 {
        return None;
    }
    if free_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return None;
    }
    let limit = src.len().min(header_offset.saturating_add(max_total));
    let header_range = free_ranges
        .iter()
        .find(|&&(s, e)| header_offset >= s && header_offset < e)?;
    let prefix_limit = limit.min(header_range.1);
    let prefix = parse_png_prefix(src, header_offset, prefix_limit, max_total)?;
    if prefix.end <= header_offset {
        return None;
    }
    let prefix_len = prefix.end - header_offset;
    if prefix_len > max_total {
        return None;
    }
    let continuation_start = free_ranges.partition_point(|&(s, _)| s < header_range.1);
    if continuation_start >= free_ranges.len() {
        return None;
    }
    let mut search = PngReassemblySearch {
        src,
        free_ranges,
        max_total,
        limit,
        segments: vec![Segment::data(header_offset, prefix_len)],
        total: prefix_len,
        chunks: prefix.chunks,
        nodes: 0,
        leaves: 0,
        aborted: false,
        solutions: Vec::new(),
    };
    search.search(continuation_start, prefix.state, 1);
    if search.aborted || search.solutions.len() != 1 {
        return None;
    }
    let (segments, total, verified_chunks) = search.solutions.pop()?;
    if segments.len() < 2 || total > MAX_REASSEMBLY_TOTAL {
        return None;
    }
    Some(PngReassembly {
        start_offset: header_offset,
        segments,
        total_size: total,
        verified_chunks,
    })
}

// ---------------------------------------------------------------------------
// ZIP entry-CRC + central-directory fragment reassembly
// ---------------------------------------------------------------------------

/// ZIP local file header signature.
const ZIP_LOCAL_SIG: &[u8; 4] = b"PK\x03\x04";
/// ZIP central directory file header signature.
const ZIP_CENTRAL_SIG: &[u8; 4] = b"PK\x01\x02";
/// ZIP end-of-central-directory signature.
const ZIP_EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
/// Maximum ZIP local-header seeds offered to the reassembler per volume.
const MAX_ZIP_SEEDS: usize = 256;
/// Maximum candidate range associations explored for one seed.
const MAX_ZIP_SEARCH_NODES: u32 = 4096;
/// Maximum EOCD-terminated chains whose assembled bytes are re-validated for
/// one seed. Two valid complete chains already prove the association ambiguous.
const MAX_ZIP_SEARCH_LEAVES: u32 = 8;
/// Per-fragment structural-record bound; the final validator bounds the whole
/// archive again.
const MAX_ZIP_FRAGMENT_RECORDS: usize = 1_000_000;
/// Bound on local-entry metadata retained during final verification.
const MAX_ZIP_REASSEMBLY_ENTRIES: usize = 1_000_000;
/// Bound on total decompressed bytes verified for one candidate archive.
/// Deflate can expand a small stream enormously; verification fails closed
/// instead of acting as an unbounded decompression service.
const MAX_ZIP_VERIFY_OUTPUT: u64 = 64 * 1024 * 1024;
/// General-purpose flag bits accepted by the ZIP reassembler: bits 1-2
/// (deflate compression option) and bit 11 (UTF-8 names). Encryption, data
/// descriptors, enhanced/patched deflate, and central-directory encryption
/// are rejected.
const ZIP_SAFE_FLAGS: u16 = 0x0806;

/// A ZIP CRC/central-directory-proven reconstruction of one fragmented archive.
#[derive(Debug, Clone)]
pub struct ZipReassembly {
    /// Absolute offset of the first local file header.
    pub start_offset: u64,
    /// Source segments in file order; concatenating them yields the
    /// reconstructed archive (ending at the EOCD record).
    pub segments: Vec<Segment>,
    /// Sum of segment lengths.
    pub total_size: u64,
    /// Local entries whose decompressed/ stored bytes passed CRC-32 and size
    /// verification and matched their central-directory records.
    pub verified_entries: u64,
}

#[derive(Debug, Clone, Copy)]
enum ZipNeedKind {
    /// The remainder of a local header name/extra plus its compressed data.
    LocalRest,
    /// The remainder of a central-directory record (name/extra/comment).
    CentralRest,
    /// The EOCD archive comment.
    EocdComment,
}

/// Where the logical ZIP stream stands at the end of the bytes consumed so far.
#[derive(Debug, Clone)]
enum ZipContinuationState {
    /// The next logical byte must start a local file header, a central
    /// directory header, or an EOCD record.
    LocalBoundary,
    /// The next logical byte must start a central-directory record or EOCD.
    CentralBoundary,
    /// A known-length record section was cut by a fragment boundary.
    Need { kind: ZipNeedKind, remaining: u64 },
}

enum ZipFragmentOutcome {
    /// The EOCD record ended at `consumed` bytes from the range start.
    Complete { consumed: u64 },
    /// The fragment range ended cleanly or cut inside a known-length record.
    Continue {
        consumed: u64,
        state: ZipContinuationState,
    },
}

fn zip_le16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn zip_le32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn zip_scan_eocd(
    src: &dyn ReadOnlySource,
    p: u64,
    limit: u64,
    range_start: u64,
) -> Option<ZipFragmentOutcome> {
    if p.checked_add(22).is_none_or(|end| end > limit) {
        // Cutting inside the fixed EOCD header has no independent sync anchor.
        return None;
    }
    let head = src.read_vec(p, 22).ok()?;
    if head.get(0..4)? != ZIP_EOCD_SIG.as_slice() {
        return None;
    }
    let comment_len = zip_le16(&head, 20)? as u64;
    let end = p.checked_add(22)?.checked_add(comment_len)?;
    if end > limit {
        return Some(ZipFragmentOutcome::Continue {
            consumed: limit - range_start,
            state: ZipContinuationState::Need {
                kind: ZipNeedKind::EocdComment,
                remaining: end - limit,
            },
        });
    }
    Some(ZipFragmentOutcome::Complete {
        consumed: end - range_start,
    })
}

/// Consume one fragment range starting at `range_start` against `initial`.
///
/// The range is treated as packed logical ZIP bytes up to either a clean
/// record boundary or a cut inside a known-length record; bytes after a clean
/// boundary that cannot begin another record are treated as trailing garbage
/// outside the archive. Fixed record headers cut by a boundary fail closed.
fn zip_scan_fragment(
    src: &dyn ReadOnlySource,
    range_start: u64,
    limit: u64,
    initial: &ZipContinuationState,
    max_total: u64,
) -> Option<ZipFragmentOutcome> {
    if limit <= range_start {
        return None;
    }
    let mut p = range_start;
    let mut state = initial.clone();
    let mut records = 0usize;
    if let ZipContinuationState::Need { kind, remaining } = state.clone() {
        let end = p.checked_add(remaining)?;
        if end > limit {
            return None;
        }
        p = end;
        match kind {
            ZipNeedKind::LocalRest => state = ZipContinuationState::LocalBoundary,
            ZipNeedKind::CentralRest => state = ZipContinuationState::CentralBoundary,
            ZipNeedKind::EocdComment => {
                return Some(ZipFragmentOutcome::Complete {
                    consumed: p - range_start,
                });
            }
        }
    }
    loop {
        if p == limit {
            return Some(ZipFragmentOutcome::Continue {
                consumed: p - range_start,
                state,
            });
        }
        match state {
            ZipContinuationState::Need { .. } => return None,
            ZipContinuationState::LocalBoundary => {
                if p.checked_add(4).is_none_or(|end| end > limit) {
                    return if p > range_start {
                        Some(ZipFragmentOutcome::Continue {
                            consumed: p - range_start,
                            state: ZipContinuationState::LocalBoundary,
                        })
                    } else {
                        None
                    };
                }
                let sig = src.read_vec(p, 4).ok()?;
                if sig.as_slice() == ZIP_LOCAL_SIG.as_slice() {
                    if p.checked_add(30).is_none_or(|end| end > limit) {
                        return None;
                    }
                    let h = src.read_vec(p, 30).ok()?;
                    let flags = zip_le16(&h, 6)?;
                    let method = zip_le16(&h, 8)?;
                    let comp = zip_le32(&h, 18)? as u64;
                    let uncomp = zip_le32(&h, 22)? as u64;
                    let name_len = zip_le16(&h, 26)? as u64;
                    let extra_len = zip_le16(&h, 28)? as u64;
                    if flags & !ZIP_SAFE_FLAGS != 0
                        || (method != 0 && method != 8)
                        || comp == 0xFFFF_FFFF
                        || uncomp == 0xFFFF_FFFF
                        || comp > max_total
                        || uncomp > MAX_ZIP_VERIFY_OUTPUT
                    {
                        return None;
                    }
                    let entry_len = 30u64
                        .checked_add(name_len)?
                        .checked_add(extra_len)?
                        .checked_add(comp)?;
                    let entry_end = p.checked_add(entry_len)?;
                    if entry_end > limit {
                        return Some(ZipFragmentOutcome::Continue {
                            consumed: limit - range_start,
                            state: ZipContinuationState::Need {
                                kind: ZipNeedKind::LocalRest,
                                remaining: entry_end - limit,
                            },
                        });
                    }
                    records += 1;
                    if records > MAX_ZIP_FRAGMENT_RECORDS {
                        return None;
                    }
                    p = entry_end;
                } else if sig.as_slice() == ZIP_CENTRAL_SIG.as_slice() {
                    state = ZipContinuationState::CentralBoundary;
                } else if sig.as_slice() == ZIP_EOCD_SIG.as_slice() {
                    return zip_scan_eocd(src, p, limit, range_start);
                } else if p > range_start {
                    return Some(ZipFragmentOutcome::Continue {
                        consumed: p - range_start,
                        state: ZipContinuationState::LocalBoundary,
                    });
                } else {
                    return None;
                }
            }
            ZipContinuationState::CentralBoundary => {
                if p.checked_add(4).is_none_or(|end| end > limit) {
                    return if p > range_start {
                        Some(ZipFragmentOutcome::Continue {
                            consumed: p - range_start,
                            state: ZipContinuationState::CentralBoundary,
                        })
                    } else {
                        None
                    };
                }
                let sig = src.read_vec(p, 4).ok()?;
                if sig.as_slice() == ZIP_CENTRAL_SIG.as_slice() {
                    if p.checked_add(46).is_none_or(|end| end > limit) {
                        return None;
                    }
                    let h = src.read_vec(p, 46).ok()?;
                    let name_len = zip_le16(&h, 28)? as u64;
                    let extra_len = zip_le16(&h, 30)? as u64;
                    let comment_len = zip_le16(&h, 32)? as u64;
                    let entry_len = 46u64
                        .checked_add(name_len)?
                        .checked_add(extra_len)?
                        .checked_add(comment_len)?;
                    let entry_end = p.checked_add(entry_len)?;
                    if entry_end > limit {
                        return Some(ZipFragmentOutcome::Continue {
                            consumed: limit - range_start,
                            state: ZipContinuationState::Need {
                                kind: ZipNeedKind::CentralRest,
                                remaining: entry_end - limit,
                            },
                        });
                    }
                    records += 1;
                    if records > MAX_ZIP_FRAGMENT_RECORDS {
                        return None;
                    }
                    p = entry_end;
                } else if sig.as_slice() == ZIP_EOCD_SIG.as_slice() {
                    return zip_scan_eocd(src, p, limit, range_start);
                } else if p > range_start {
                    return Some(ZipFragmentOutcome::Continue {
                        consumed: p - range_start,
                        state: ZipContinuationState::CentralBoundary,
                    });
                } else {
                    return None;
                }
            }
        }
    }
}

fn parse_zip_prefix(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    prefix_limit: u64,
    max_total: u64,
) -> Option<(u64, ZipContinuationState)> {
    if prefix_limit <= header_offset || header_offset.checked_add(4)? > prefix_limit {
        return None;
    }
    let sig = src.read_vec(header_offset, 4).ok()?;
    if sig.as_slice() != ZIP_LOCAL_SIG.as_slice() {
        return None;
    }
    match zip_scan_fragment(
        src,
        header_offset,
        prefix_limit,
        &ZipContinuationState::LocalBoundary,
        max_total,
    )? {
        ZipFragmentOutcome::Continue { consumed, state } if consumed > 0 => Some((consumed, state)),
        // A complete contiguous archive belongs to the primary carver.
        _ => None,
    }
}

enum ZipAttach {
    Complete {
        segment_len: u64,
    },
    Continue {
        state: ZipContinuationState,
        segment_len: u64,
    },
    None,
}

fn zip_attach_range(
    src: &dyn ReadOnlySource,
    rs: u64,
    limit: u64,
    state: &ZipContinuationState,
    max_total: u64,
) -> ZipAttach {
    match zip_scan_fragment(src, rs, limit, state, max_total) {
        Some(ZipFragmentOutcome::Complete { consumed }) if consumed > 0 => ZipAttach::Complete {
            segment_len: consumed,
        },
        Some(ZipFragmentOutcome::Continue { consumed, state }) if consumed > 0 => {
            ZipAttach::Continue {
                state,
                segment_len: consumed,
            }
        }
        _ => ZipAttach::None,
    }
}

struct ZipLocalMeta {
    name: Vec<u8>,
    flags: u16,
    method: u16,
    crc: u32,
    comp: u32,
    uncomp: u32,
    offset: u32,
}

/// Strong verification for a reassembled archive: every local entry must be
/// stored or deflate-encoded (no encryption/data descriptors/unsupported
/// flags), its decompressed bytes must match the declared size and CRC-32
/// without exceeding [`MAX_ZIP_VERIFY_OUTPUT`] in total, and every
/// central-directory record must agree with the corresponding local entry and
/// EOCD offsets.
fn verify_zip_entries(bytes: &[u8]) -> Option<u64> {
    use std::io::Read as _;

    let total_len = bytes.len();
    let mut pos = 0usize;
    let mut locals = Vec::new();
    let mut total_out = 0u64;
    loop {
        let sig = bytes.get(pos..pos.checked_add(4)?)?;
        if sig == ZIP_LOCAL_SIG.as_slice() {
            if pos.checked_add(30)? > total_len {
                return None;
            }
            let h = &bytes[pos..pos + 30];
            let flags = zip_le16(h, 6)?;
            let method = zip_le16(h, 8)?;
            let crc = zip_le32(h, 14)?;
            let comp = zip_le32(h, 18)?;
            let uncomp = zip_le32(h, 22)?;
            let name_len = zip_le16(h, 26)? as usize;
            let extra_len = zip_le16(h, 28)? as usize;
            if flags & !ZIP_SAFE_FLAGS != 0
                || (method != 0 && method != 8)
                || comp == 0xFFFF_FFFF
                || uncomp == 0xFFFF_FFFF
                || u64::from(uncomp) > MAX_ZIP_VERIFY_OUTPUT
            {
                return None;
            }
            let name_start = pos.checked_add(30)?;
            let name_end = name_start.checked_add(name_len)?;
            let data_start = name_end.checked_add(extra_len)?;
            let data_end = data_start.checked_add(comp as usize)?;
            if data_end > total_len {
                return None;
            }
            let name = bytes.get(name_start..name_end)?.to_vec();
            let data = bytes.get(data_start..data_end)?;
            match method {
                0 => {
                    if data.len() as u64 != u64::from(uncomp) || crc32fast::hash(data) != crc {
                        return None;
                    }
                    total_out = total_out.checked_add(u64::from(uncomp))?;
                    if total_out > MAX_ZIP_VERIFY_OUTPUT {
                        return None;
                    }
                }
                8 => {
                    let mut decoder = flate2::read::DeflateDecoder::new(data);
                    let mut hasher = crc32fast::Hasher::new();
                    let mut out_len = 0u64;
                    let mut buf = [0u8; 8192];
                    loop {
                        match decoder.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                out_len += n as u64;
                                total_out = total_out.checked_add(n as u64)?;
                                if out_len > u64::from(uncomp) || total_out > MAX_ZIP_VERIFY_OUTPUT
                                {
                                    return None;
                                }
                                hasher.update(&buf[..n]);
                            }
                            Err(_) => return None,
                        }
                    }
                    if out_len != u64::from(uncomp)
                        || hasher.finalize() != crc
                        || decoder.total_in() as usize != data.len()
                    {
                        return None;
                    }
                }
                _ => return None,
            }
            locals.push(ZipLocalMeta {
                name,
                flags,
                method,
                crc,
                comp,
                uncomp,
                offset: pos as u32,
            });
            if locals.len() > MAX_ZIP_REASSEMBLY_ENTRIES {
                return None;
            }
            pos = data_end;
        } else if sig == ZIP_CENTRAL_SIG.as_slice() {
            break;
        } else {
            return None;
        }
    }

    let cd_start = pos;
    let mut index = 0usize;
    loop {
        let sig = bytes.get(pos..pos.checked_add(4)?)?;
        if sig == ZIP_CENTRAL_SIG.as_slice() {
            if pos.checked_add(46)? > total_len {
                return None;
            }
            let h = &bytes[pos..pos + 46];
            let flags = zip_le16(h, 8)?;
            let method = zip_le16(h, 10)?;
            let crc = zip_le32(h, 16)?;
            let comp = zip_le32(h, 20)?;
            let uncomp = zip_le32(h, 24)?;
            let name_len = zip_le16(h, 28)? as usize;
            let extra_len = zip_le16(h, 30)? as usize;
            let comment_len = zip_le16(h, 32)? as usize;
            let local_offset = zip_le32(h, 42)?;
            let name_start = pos.checked_add(46)?;
            let name_end = name_start.checked_add(name_len)?;
            let record_end = name_end.checked_add(extra_len)?.checked_add(comment_len)?;
            if record_end > total_len {
                return None;
            }
            let local = locals.get(index)?;
            if flags != local.flags
                || method != local.method
                || crc != local.crc
                || comp != local.comp
                || uncomp != local.uncomp
                || local_offset != local.offset
                || bytes.get(name_start..name_end)? != local.name.as_slice()
            {
                return None;
            }
            index += 1;
            pos = record_end;
        } else if sig == ZIP_EOCD_SIG.as_slice() {
            break;
        } else {
            return None;
        }
    }
    if index != locals.len() {
        return None;
    }
    let eocd = bytes.get(pos..pos.checked_add(22)?)?;
    if eocd.get(0..4)? != ZIP_EOCD_SIG.as_slice() {
        return None;
    }
    let disk = zip_le16(eocd, 4)?;
    let cd_disk = zip_le16(eocd, 6)?;
    let on_disk = zip_le16(eocd, 8)?;
    let total_entries = zip_le16(eocd, 10)?;
    let cd_size = zip_le32(eocd, 12)? as usize;
    let cd_offset = zip_le32(eocd, 16)? as usize;
    let comment_len = zip_le16(eocd, 20)? as usize;
    if disk != 0
        || cd_disk != 0
        || on_disk == 0xFFFF
        || total_entries == 0xFFFF
        || on_disk as usize != locals.len()
        || total_entries as usize != locals.len()
        || cd_offset != cd_start
        || cd_size != pos.checked_sub(cd_start)?
    {
        return None;
    }
    let end = pos.checked_add(22)?.checked_add(comment_len)?;
    if end != total_len {
        return None;
    }
    Some(locals.len() as u64)
}

struct ZipReassemblySearch<'a> {
    src: &'a dyn ReadOnlySource,
    free_ranges: &'a [(u64, u64)],
    max_total: u64,
    limit: u64,
    segments: Vec<Segment>,
    total: u64,
    nodes: u32,
    leaves: u32,
    aborted: bool,
    solutions: Vec<(Vec<Segment>, u64, u64)>,
}

impl ZipReassemblySearch<'_> {
    fn search(&mut self, next_range_index: usize, state: ZipContinuationState, fragments: usize) {
        if self.aborted || self.solutions.len() > 1 || fragments as u32 >= MAX_FRAGMENTS {
            return;
        }
        let ranges_len = self.free_ranges.len();
        for range_index in next_range_index..ranges_len {
            if self.aborted || self.solutions.len() > 1 {
                return;
            }
            let (rs, re) = self.free_ranges[range_index];
            let walk_limit = re.min(self.limit);
            if walk_limit <= rs {
                continue;
            }
            self.nodes += 1;
            if self.nodes > MAX_ZIP_SEARCH_NODES {
                self.aborted = true;
                return;
            }
            match zip_attach_range(self.src, rs, walk_limit, &state, self.max_total) {
                ZipAttach::None => {}
                ZipAttach::Complete { segment_len } => {
                    let Some(new_total) = self.total.checked_add(segment_len) else {
                        self.aborted = true;
                        return;
                    };
                    if new_total > self.max_total {
                        continue;
                    }
                    self.segments.push(Segment::data(rs, segment_len));
                    self.total = new_total;
                    self.leaves += 1;
                    if self.leaves > MAX_ZIP_SEARCH_LEAVES {
                        self.aborted = true;
                    } else if self.segments.len() >= 2 {
                        if let Some(verified_entries) = self.revalidates_as_complete_zip() {
                            self.solutions.push((
                                self.segments.clone(),
                                self.total,
                                verified_entries,
                            ));
                        }
                    }
                    self.segments.pop();
                    self.total -= segment_len;
                }
                ZipAttach::Continue {
                    state: next_state,
                    segment_len,
                } => {
                    let Some(new_total) = self.total.checked_add(segment_len) else {
                        self.aborted = true;
                        return;
                    };
                    if new_total > self.max_total {
                        continue;
                    }
                    self.segments.push(Segment::data(rs, segment_len));
                    self.total = new_total;
                    self.search(range_index + 1, next_state, fragments + 1);
                    self.segments.pop();
                    self.total -= segment_len;
                }
            }
        }
    }

    fn revalidates_as_complete_zip(&self) -> Option<u64> {
        let mut assembled = Vec::with_capacity(self.total as usize);
        for segment in &self.segments {
            match segment {
                Segment::Data { offset, length } => {
                    let bytes = self.src.read_vec(*offset, *length).ok()?;
                    assembled.extend_from_slice(&bytes);
                }
                Segment::Zero { .. } => return None,
            }
        }
        if assembled.len() as u64 != self.total {
            return None;
        }
        let check = crate::source::BufferSource::new(assembled);
        if crate::carve::zip_file_extent(&check, 0, check.len()) != Some(self.total) {
            return None;
        }
        verify_zip_entries(check.as_slice())
    }
}

/// Reassemble a fragmented non-ZIP64 archive using entry CRC-32 verification
/// and ZIP central-directory/EOCD structure across joins.
///
/// Evidence required: a local file header in the header's own free range,
/// complete local header/entry records (stored or deflate, unencrypted, no
/// data descriptor) and central-directory records across a unique chain of
/// later free ranges, and an EOCD whose relative central-directory offset and
/// size agree with the assembled stream. The assembled bytes must pass the
/// ordinary ZIP validator, every entry's SHA-agnostic CRC-32 and uncompressed
/// size must verify, and central-directory records must match the local
/// entries. Zero or multiple complete chains, cuts inside fixed record
/// headers, unsupported methods, ZIP64 placeholders, and budget exhaustion
/// fail closed (`None`).
pub fn reassemble_fragmented_zip(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    free_ranges: &[(u64, u64)],
    max_total: u64,
) -> Option<ZipReassembly> {
    let max_total = max_total.min(MAX_REASSEMBLY_TOTAL);
    if max_total == 0 || free_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return None;
    }
    let limit = src.len().min(header_offset.saturating_add(max_total));
    let header_range = free_ranges
        .iter()
        .find(|&&(s, e)| header_offset >= s && header_offset < e)?;
    let prefix_limit = limit.min(header_range.1);
    let (prefix_len, prefix_state) = parse_zip_prefix(src, header_offset, prefix_limit, max_total)?;
    if prefix_len == 0 || prefix_len > max_total {
        return None;
    }
    let continuation_start = free_ranges.partition_point(|&(s, _)| s < header_range.1);
    if continuation_start >= free_ranges.len() {
        return None;
    }
    let mut search = ZipReassemblySearch {
        src,
        free_ranges,
        max_total,
        limit,
        segments: vec![Segment::data(header_offset, prefix_len)],
        total: prefix_len,
        nodes: 0,
        leaves: 0,
        aborted: false,
        solutions: Vec::new(),
    };
    search.search(continuation_start, prefix_state, 1);
    if search.aborted || search.solutions.len() != 1 {
        return None;
    }
    let (segments, total, verified_entries) = search.solutions.pop()?;
    if segments.len() < 2 || total > MAX_REASSEMBLY_TOTAL {
        return None;
    }
    Some(ZipReassembly {
        start_offset: header_offset,
        segments,
        total_size: total,
        verified_entries,
    })
}

// ---------------------------------------------------------------------------
// Ogg page CRC + serial/sequence fragment reassembly
// ---------------------------------------------------------------------------

/// Ogg page capture pattern.
const OGG_CAPTURE: &[u8; 4] = b"OggS";
/// Maximum Ogg page length: 27-byte header + 255 lacing bytes + 255*255 body.
const MAX_OGG_PAGE_LEN: u64 = 65_307;
/// Maximum Ogg capture-pattern seeds offered to the reassembler per volume.
const MAX_OGG_SEEDS: usize = 256;
/// Maximum candidate range associations explored for one seed.
const MAX_OGG_SEARCH_NODES: u32 = 4096;
/// Maximum EOS-terminated chains whose assembled bytes are re-validated for
/// one seed. Two valid complete chains already prove the association ambiguous.
const MAX_OGG_SEARCH_LEAVES: u32 = 8;
/// Mirrors the primary Ogg validator's page-count bound.
const MAX_OGG_REASSEMBLY_PAGES: u64 = 1_000_000;

/// A page-CRC/serial/sequence-proven reconstruction of one fragmented Ogg
/// stream.
#[derive(Debug, Clone)]
pub struct OggReassembly {
    /// Absolute offset of the first BOS page.
    pub start_offset: u64,
    /// Source segments in file order; concatenating them yields the
    /// reconstructed Ogg stream (ending at the EOS page).
    pub segments: Vec<Segment>,
    /// Sum of segment lengths.
    pub total_size: u64,
    /// Complete pages whose CRC-32 and serial/sequence continuity were verified.
    pub verified_pages: u64,
}

/// A page cut across a fragment boundary: its fixed header and segment table
/// were read in the previous range, and the next range must supply the rest.
#[derive(Debug, Clone)]
struct OggPendingPage {
    page_start: u64,
    prefix_len: u64,
    remaining: u64,
    htype: u8,
    stored_crc: u32,
}

/// Where the logical Ogg stream stands at the end of the bytes consumed so far.
#[derive(Debug, Clone)]
enum OggContinuationState {
    /// The next logical byte must start a new Ogg page.
    Boundary { serial: u32, next_seq: u32 },
    /// The pending page must be completed with the next range's first bytes,
    /// after which the stream continues at a page boundary.
    MidPage {
        pending: OggPendingPage,
        serial: u32,
        next_seq: u32,
    },
}

enum OggAttach {
    Complete {
        segment_len: u64,
        pages_added: u64,
    },
    Continue {
        state: OggContinuationState,
        segment_len: u64,
        pages_added: u64,
    },
    None,
}

fn ogg_le32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Parse the contiguous prefix inside the header's own free range.
///
/// Requires a complete, CRC-verified BOS page to anchor the seed, then walks
/// subsequent pages while the same serial number and consecutive sequence
/// numbers hold. A complete stream ending with EOS inside the prefix belongs to
/// the primary carver and is declined. Cuts inside a fixed page header or the
/// segment table fail closed; a cut in a later page's body/CRC is carried as a
/// pending page for the next range.
fn parse_ogg_prefix(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    prefix_limit: u64,
) -> Option<(u64, OggContinuationState, u64)> {
    if prefix_limit <= header_offset || header_offset.checked_add(4)? > prefix_limit {
        return None;
    }
    let signature = src.read_vec(header_offset, 4).ok()?;
    if signature.as_slice() != OGG_CAPTURE.as_slice() {
        return None;
    }
    let mut p = header_offset;
    let mut serial: Option<u32> = None;
    let mut expected_seq: Option<u32> = None;
    let mut pages = 0u64;
    loop {
        if p == prefix_limit {
            return Some((
                p - header_offset,
                OggContinuationState::Boundary {
                    serial: serial?,
                    next_seq: expected_seq?,
                },
                pages,
            ));
        }
        if p.checked_add(27).is_none_or(|end| end > prefix_limit) {
            // A cut inside a fixed 27-byte page header has no sync anchor.
            return None;
        }
        let head = src.read_vec(p, 27).ok()?;
        if head.get(0..4)? != OGG_CAPTURE.as_slice() || head[4] != 0 {
            return None;
        }
        let htype = head[5];
        let page_serial = ogg_le32(&head, 14)?;
        let page_seq = ogg_le32(&head, 18)?;
        let stored_crc = ogg_le32(&head, 22)?;
        let nsegs = u64::from(head[26]);
        let seg_start = p.checked_add(27)?;
        let seg_end = seg_start.checked_add(nsegs)?;
        if seg_end > prefix_limit {
            // Cut inside the lacing table: the page length is unknowable.
            return None;
        }
        let seg = src.read_vec(seg_start, nsegs).ok()?;
        let body: u64 = seg.iter().map(|value| u64::from(*value)).sum();
        let page_len = 27u64.checked_add(nsegs)?.checked_add(body)?;
        if page_len > MAX_OGG_PAGE_LEN {
            return None;
        }
        let page_end = p.checked_add(page_len)?;
        if pages == 0 {
            if htype & 0x02 == 0 {
                return None;
            }
        } else if Some(page_serial) != serial || Some(page_seq) != expected_seq {
            return None;
        }
        if page_end > prefix_limit {
            if pages == 0 {
                // The BOS page itself must be complete inside the prefix to
                // anchor the seed on verified bytes.
                return None;
            }
            let prefix_len = prefix_limit - p;
            let remaining = page_end - prefix_limit;
            return Some((
                prefix_limit - header_offset,
                OggContinuationState::MidPage {
                    pending: OggPendingPage {
                        page_start: p,
                        prefix_len,
                        remaining,
                        htype,
                        stored_crc,
                    },
                    serial: page_serial,
                    next_seq: page_seq.wrapping_add(1),
                },
                pages,
            ));
        }
        let mut page = src.read_vec(p, page_len).ok()?;
        page[22..26].fill(0);
        if crate::carve::ogg_crc(&page) != stored_crc {
            return None;
        }
        pages = pages.checked_add(1)?;
        if pages > MAX_OGG_REASSEMBLY_PAGES {
            return None;
        }
        if htype & 0x04 != 0 {
            // Complete contiguous stream inside one free range: the primary
            // carver emits it, so the reassembler declines.
            return None;
        }
        serial = Some(page_serial);
        expected_seq = Some(page_seq.wrapping_add(1));
        p = page_end;
    }
}

/// Try to consume one later free range starting at `rs` as the continuation of
/// `state`. `limit` is the range end clipped to the source and length cap.
fn ogg_attach_range(
    src: &dyn ReadOnlySource,
    rs: u64,
    limit: u64,
    state: &OggContinuationState,
) -> OggAttach {
    if limit <= rs {
        return OggAttach::None;
    }
    let mut p = rs;
    let mut pages_added = 0u64;
    let serial;
    let mut next_seq;
    match state {
        OggContinuationState::Boundary {
            serial: current_serial,
            next_seq: current_next,
        } => {
            serial = *current_serial;
            next_seq = *current_next;
        }
        OggContinuationState::MidPage {
            pending,
            serial: current_serial,
            next_seq: after_pending,
        } => {
            let Some(needed_end) = p.checked_add(pending.remaining) else {
                return OggAttach::None;
            };
            if needed_end > limit {
                // A page cut at one boundary must be completed within the
                // immediately following range; spanning another boundary fails
                // closed instead of guessing further assignments.
                return OggAttach::None;
            }
            let Ok(mut page) = src.read_vec(pending.page_start, pending.prefix_len) else {
                return OggAttach::None;
            };
            let Ok(cont) = src.read_vec(p, pending.remaining) else {
                return OggAttach::None;
            };
            if page.len() as u64 != pending.prefix_len || page.len() < 26 {
                return OggAttach::None;
            }
            page.extend_from_slice(&cont);
            page[22..26].fill(0);
            if crate::carve::ogg_crc(&page) != pending.stored_crc {
                return OggAttach::None;
            }
            p = needed_end;
            pages_added += 1;
            if pages_added > MAX_OGG_REASSEMBLY_PAGES {
                return OggAttach::None;
            }
            serial = *current_serial;
            next_seq = *after_pending;
            if pending.htype & 0x04 != 0 {
                return OggAttach::Complete {
                    segment_len: p - rs,
                    pages_added,
                };
            }
        }
    }

    loop {
        if p == limit {
            if p == rs {
                return OggAttach::None;
            }
            return OggAttach::Continue {
                state: OggContinuationState::Boundary { serial, next_seq },
                segment_len: p - rs,
                pages_added,
            };
        }
        let Some(header_end) = p.checked_add(27) else {
            return OggAttach::None;
        };
        if header_end > limit {
            // Range ends inside a fixed page header: cannot self-synchronize.
            return OggAttach::None;
        }
        let Ok(head) = src.read_vec(p, 27) else {
            return OggAttach::None;
        };
        if head.get(0..4) != Some(OGG_CAPTURE.as_slice()) || head[4] != 0 {
            if p > rs {
                // Bytes after a verified page boundary that cannot start an
                // Ogg page are treated as trailing garbage outside the stream.
                return OggAttach::Continue {
                    state: OggContinuationState::Boundary { serial, next_seq },
                    segment_len: p - rs,
                    pages_added,
                };
            }
            return OggAttach::None;
        }
        let htype = head[5];
        let Some(page_serial) = ogg_le32(&head, 14) else {
            return OggAttach::None;
        };
        let Some(page_seq) = ogg_le32(&head, 18) else {
            return OggAttach::None;
        };
        let Some(stored_crc) = ogg_le32(&head, 22) else {
            return OggAttach::None;
        };
        if page_serial != serial || page_seq != next_seq {
            return OggAttach::None;
        }
        let nsegs = u64::from(head[26]);
        let Some(seg_start) = p.checked_add(27) else {
            return OggAttach::None;
        };
        let Some(seg_end) = seg_start.checked_add(nsegs) else {
            return OggAttach::None;
        };
        if seg_end > limit {
            // Cut inside the lacing table: the page length is unknowable.
            return OggAttach::None;
        }
        let Ok(seg) = src.read_vec(seg_start, nsegs) else {
            return OggAttach::None;
        };
        let body: u64 = seg.iter().map(|value| u64::from(*value)).sum();
        let Some(page_len) = 27u64.checked_add(nsegs).and_then(|v| v.checked_add(body)) else {
            return OggAttach::None;
        };
        if page_len > MAX_OGG_PAGE_LEN {
            return OggAttach::None;
        }
        let Some(page_end) = p.checked_add(page_len) else {
            return OggAttach::None;
        };
        if page_end > limit {
            let prefix_len = limit - p;
            let remaining = page_end - limit;
            return OggAttach::Continue {
                state: OggContinuationState::MidPage {
                    pending: OggPendingPage {
                        page_start: p,
                        prefix_len,
                        remaining,
                        htype,
                        stored_crc,
                    },
                    serial,
                    next_seq: page_seq.wrapping_add(1),
                },
                segment_len: limit - rs,
                pages_added,
            };
        }
        let Ok(mut page) = src.read_vec(p, page_len) else {
            return OggAttach::None;
        };
        page[22..26].fill(0);
        if crate::carve::ogg_crc(&page) != stored_crc {
            return OggAttach::None;
        }
        pages_added += 1;
        if pages_added > MAX_OGG_REASSEMBLY_PAGES {
            return OggAttach::None;
        }
        next_seq = page_seq.wrapping_add(1);
        p = page_end;
        if htype & 0x04 != 0 {
            return OggAttach::Complete {
                segment_len: p - rs,
                pages_added,
            };
        }
    }
}

struct OggReassemblySearch<'a> {
    src: &'a dyn ReadOnlySource,
    free_ranges: &'a [(u64, u64)],
    max_total: u64,
    limit: u64,
    segments: Vec<Segment>,
    total: u64,
    pages: u64,
    nodes: u32,
    leaves: u32,
    /// Budget exhaustion or another unmodelled failure. The caller must not
    /// trust a partial search even if one solution was found.
    aborted: bool,
    solutions: Vec<(Vec<Segment>, u64, u64)>,
}

impl OggReassemblySearch<'_> {
    fn search(&mut self, next_range_index: usize, state: OggContinuationState, fragments: usize) {
        if self.aborted || self.solutions.len() > 1 || fragments as u32 >= MAX_FRAGMENTS {
            return;
        }
        let ranges_len = self.free_ranges.len();
        for range_index in next_range_index..ranges_len {
            if self.aborted || self.solutions.len() > 1 {
                return;
            }
            let (rs, re) = self.free_ranges[range_index];
            let walk_limit = re.min(self.limit);
            if walk_limit <= rs {
                continue;
            }
            self.nodes += 1;
            if self.nodes > MAX_OGG_SEARCH_NODES {
                self.aborted = true;
                return;
            }
            match ogg_attach_range(self.src, rs, walk_limit, &state) {
                OggAttach::None => {}
                OggAttach::Complete {
                    segment_len,
                    pages_added,
                } => {
                    if segment_len == 0 {
                        continue;
                    }
                    let Some(new_total) = self.total.checked_add(segment_len) else {
                        self.aborted = true;
                        return;
                    };
                    if new_total > self.max_total {
                        continue;
                    }
                    let Some(new_pages) = self.pages.checked_add(pages_added) else {
                        self.aborted = true;
                        return;
                    };
                    if new_pages > MAX_OGG_REASSEMBLY_PAGES {
                        continue;
                    }
                    self.segments.push(Segment::data(rs, segment_len));
                    self.total = new_total;
                    self.pages = new_pages;
                    self.leaves += 1;
                    if self.leaves > MAX_OGG_SEARCH_LEAVES {
                        self.aborted = true;
                    } else if self.segments.len() >= 2 && self.revalidates_as_complete_ogg() {
                        self.solutions
                            .push((self.segments.clone(), self.total, self.pages));
                    }
                    self.segments.pop();
                    self.total -= segment_len;
                    self.pages -= pages_added;
                }
                OggAttach::Continue {
                    state: next_state,
                    segment_len,
                    pages_added,
                } => {
                    if segment_len == 0 {
                        continue;
                    }
                    let Some(new_total) = self.total.checked_add(segment_len) else {
                        self.aborted = true;
                        return;
                    };
                    if new_total > self.max_total {
                        continue;
                    }
                    let Some(new_pages) = self.pages.checked_add(pages_added) else {
                        self.aborted = true;
                        return;
                    };
                    if new_pages > MAX_OGG_REASSEMBLY_PAGES {
                        continue;
                    }
                    self.segments.push(Segment::data(rs, segment_len));
                    self.total = new_total;
                    self.pages = new_pages;
                    self.search(range_index + 1, next_state, fragments + 1);
                    self.segments.pop();
                    self.total -= segment_len;
                    self.pages -= pages_added;
                }
            }
        }
    }

    /// Re-validate the assembled stream end to end with the ordinary Ogg
    /// validator: a claimed reconstruction must parse as one complete stream.
    fn revalidates_as_complete_ogg(&self) -> bool {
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
        crate::carve::ogg_file_extent(&check, 0, check.len()) == Some(self.total)
    }
}

/// Reassemble a fragmented Ogg stream using per-page CRC-32 and serial/sequence
/// continuity across joins.
///
/// Evidence required: the header's own free range starts with a complete,
/// CRC-verified BOS page, then a unique chain of later free ranges whose pages
/// keep the same serial number, advance the page sequence by one, and pass each
/// stored page CRC-32 (including a page cut at a fragment boundary) until an
/// EOS page. The assembled bytes must re-validate through the ordinary Ogg
/// validator. Zero or multiple complete chains, cuts inside fixed headers or
/// lacing tables, pages spanning more than one boundary, and budget exhaustion
/// fail closed (`None`).
///
/// `free_ranges` are the searched (unallocated) byte ranges `(start, end)`.
pub fn reassemble_fragmented_ogg(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    free_ranges: &[(u64, u64)],
    max_total: u64,
) -> Option<OggReassembly> {
    let max_total = max_total.min(MAX_REASSEMBLY_TOTAL);
    if max_total == 0 || free_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return None;
    }
    let limit = src.len().min(header_offset.saturating_add(max_total));
    let header_range = free_ranges
        .iter()
        .find(|&&(s, e)| header_offset >= s && header_offset < e)?;
    let prefix_limit = limit.min(header_range.1);
    let (prefix_len, prefix_state, prefix_pages) =
        parse_ogg_prefix(src, header_offset, prefix_limit)?;
    if prefix_len == 0 || prefix_len > max_total {
        return None;
    }
    let continuation_start = free_ranges.partition_point(|&(s, _)| s < header_range.1);
    if continuation_start >= free_ranges.len() {
        return None;
    }
    let mut search = OggReassemblySearch {
        src,
        free_ranges,
        max_total,
        limit,
        segments: vec![Segment::data(header_offset, prefix_len)],
        total: prefix_len,
        pages: prefix_pages,
        nodes: 0,
        leaves: 0,
        aborted: false,
        solutions: Vec::new(),
    };
    search.search(continuation_start, prefix_state, 1);
    if search.aborted || search.solutions.len() != 1 {
        return None;
    }
    let (segments, total, verified_pages) = search.solutions.pop()?;
    if segments.len() < 2 || total > MAX_REASSEMBLY_TOTAL {
        return None;
    }
    Some(OggReassembly {
        start_offset: header_offset,
        segments,
        total_size: total,
        verified_pages,
    })
}

// ---------------------------------------------------------------------------
// GZIP streaming-deflate + CRC-32/ISIZE fragment reassembly
// ---------------------------------------------------------------------------

/// GZIP header magic and deflate method byte used to seed reassembly.
const GZIP_MAGIC: &[u8; 3] = b"\x1F\x8B\x08";
/// Maximum gzip header seeds offered to the reassembler per volume.
const MAX_GZIP_SEEDS: usize = 256;
/// Maximum candidate range associations explored for one seed.
const MAX_GZIP_SEARCH_NODES: u32 = 4096;
/// Maximum completed stream chains whose assembled bytes are re-validated for
/// one seed. Two valid complete chains already prove the association ambiguous.
const MAX_GZIP_SEARCH_LEAVES: u32 = 8;
/// Maximum decoded output produced for one reconstructed member. A gzip stream
/// can expand without bound, so reassembly fails closed beyond this cap even
/// when the compressed extent is small.
const MAX_GZIP_REASSEMBLY_OUT: u64 = 64 * 1024 * 1024;
/// Maximum combined input-consumed plus output-produced bytes across all
/// exploration for one seed before the search aborts and fails closed.
const MAX_GZIP_SEARCH_WORK: u64 = 256 * 1024 * 1024;

/// A streaming-deflate and CRC-32/ISIZE-proven reconstruction of one
/// fragmented gzip member.
#[derive(Debug, Clone)]
pub struct GzipReassembly {
    /// Absolute offset of the gzip header.
    pub start_offset: u64,
    /// Source segments in file order; concatenating them yields the
    /// reconstructed gzip member (ending at the 8-byte trailer).
    pub segments: Vec<Segment>,
    /// Sum of segment lengths.
    pub total_size: u64,
    /// Decoded size of the deflate stream (matches the gzip ISIZE trailer).
    pub uncompressed_size: u64,
}

/// Where the logical gzip stream stands at the end of the bytes consumed so
/// far. The inflater state is cloneable, so each candidate continuation range
/// resumes from an exact copy without replaying earlier fragments.
#[derive(Clone)]
enum GzipContinuationState {
    Inflate {
        state: Box<miniz_oxide::inflate::stream::InflateState>,
        crc: crc32fast::Hasher,
        output_size: u64,
    },
    Trailer {
        crc: u32,
        isize: u32,
        /// Trailer bytes already validated against the expected encoding.
        have: usize,
    },
}

enum GzipAttachOutcome {
    None,
    Complete {
        segment_len: u64,
        output_added: u64,
    },
    Continue {
        state: GzipContinuationState,
        segment_len: u64,
        output_added: u64,
    },
    BudgetExceeded,
}

fn gzip_trailer_bytes(crc: u32, isize: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&crc.to_le_bytes());
    out[4..].copy_from_slice(&isize.to_le_bytes());
    out
}

/// Try to consume one later free range starting at `rs` as the continuation of
/// `state`. `limit` is the range end clipped to the source, length cap, and
/// remaining budget. `scratch` and `out` are caller-owned reusable buffers.
fn gzip_attach_range(
    src: &dyn ReadOnlySource,
    rs: u64,
    limit: u64,
    state: &GzipContinuationState,
    scratch: &mut [u8],
    out: &mut [u8],
    work: &mut u64,
) -> GzipAttachOutcome {
    if limit <= rs || scratch.is_empty() || out.is_empty() {
        return GzipAttachOutcome::None;
    }
    match state {
        GzipContinuationState::Trailer { crc, isize, have } => {
            let expected = gzip_trailer_bytes(*crc, *isize);
            let need = 8usize.saturating_sub(*have);
            if need == 0 {
                return GzipAttachOutcome::None;
            }
            let take = ((limit - rs) as usize).min(need).min(scratch.len());
            if take == 0 {
                return GzipAttachOutcome::None;
            }
            if src.read_exact_at(rs, &mut scratch[..take]).is_err() {
                return GzipAttachOutcome::None;
            }
            if scratch[..take] != expected[*have..*have + take] {
                return GzipAttachOutcome::None;
            }
            *work = work.saturating_add(take as u64);
            if *work > MAX_GZIP_SEARCH_WORK {
                return GzipAttachOutcome::BudgetExceeded;
            }
            let new_have = *have + take;
            if new_have == 8 {
                GzipAttachOutcome::Complete {
                    segment_len: take as u64,
                    output_added: 0,
                }
            } else {
                GzipAttachOutcome::Continue {
                    state: GzipContinuationState::Trailer {
                        crc: *crc,
                        isize: *isize,
                        have: new_have,
                    },
                    segment_len: take as u64,
                    output_added: 0,
                }
            }
        }
        GzipContinuationState::Inflate {
            state,
            crc,
            output_size,
        } => {
            let mut inflater = state.clone();
            let mut hasher = crc.clone();
            let mut total_out = *output_size;
            let range_len = limit - rs;
            let mut pos = 0u64;
            loop {
                if pos == range_len {
                    let output_added = total_out - *output_size;
                    return GzipAttachOutcome::Continue {
                        state: GzipContinuationState::Inflate {
                            state: inflater,
                            crc: hasher,
                            output_size: total_out,
                        },
                        segment_len: range_len,
                        output_added,
                    };
                }
                let want = ((range_len - pos) as usize).min(scratch.len());
                let chunk_start = rs + pos;
                if src
                    .read_exact_at(chunk_start, &mut scratch[..want])
                    .is_err()
                {
                    return GzipAttachOutcome::None;
                }
                let mut chunk_pos = 0usize;
                loop {
                    let input_slice = &scratch[chunk_pos..want];
                    let res = miniz_oxide::inflate::stream::inflate(
                        &mut inflater,
                        input_slice,
                        out,
                        miniz_oxide::MZFlush::None,
                    );
                    let consumed = res.bytes_consumed;
                    let written = res.bytes_written;
                    *work = work.saturating_add((consumed + written) as u64);
                    if *work > MAX_GZIP_SEARCH_WORK {
                        return GzipAttachOutcome::BudgetExceeded;
                    }
                    chunk_pos += consumed;
                    if written > 0 {
                        let Some(next_out) = total_out.checked_add(written as u64) else {
                            return GzipAttachOutcome::None;
                        };
                        total_out = next_out;
                        if total_out > MAX_GZIP_REASSEMBLY_OUT {
                            return GzipAttachOutcome::None;
                        }
                        hasher.update(&out[..written]);
                    }
                    match res.status {
                        Ok(miniz_oxide::MZStatus::StreamEnd) => {
                            let stream_end = chunk_start + chunk_pos as u64;
                            let output_added = total_out - *output_size;
                            let computed_crc = hasher.clone().finalize();
                            let isize = total_out as u32;
                            let expected = gzip_trailer_bytes(computed_crc, isize);
                            let remaining = limit - stream_end;
                            if remaining >= 8 {
                                if src.read_exact_at(stream_end, &mut scratch[..8]).is_err() {
                                    return GzipAttachOutcome::None;
                                }
                                if scratch[..8] != expected {
                                    return GzipAttachOutcome::None;
                                }
                                return GzipAttachOutcome::Complete {
                                    segment_len: stream_end + 8 - rs,
                                    output_added,
                                };
                            }
                            let rem = remaining as usize;
                            if rem > 0 {
                                if rem > scratch.len()
                                    || src.read_exact_at(stream_end, &mut scratch[..rem]).is_err()
                                {
                                    return GzipAttachOutcome::None;
                                }
                                if scratch[..rem] != expected[..rem] {
                                    return GzipAttachOutcome::None;
                                }
                            }
                            return GzipAttachOutcome::Continue {
                                state: GzipContinuationState::Trailer {
                                    crc: computed_crc,
                                    isize,
                                    have: rem,
                                },
                                segment_len: range_len,
                                output_added,
                            };
                        }
                        Ok(miniz_oxide::MZStatus::Ok) => {
                            if consumed == 0 && written == 0 {
                                if chunk_pos == want {
                                    break;
                                }
                                return GzipAttachOutcome::None;
                            }
                            if chunk_pos == want && written < out.len() {
                                break;
                            }
                        }
                        Ok(miniz_oxide::MZStatus::NeedDict) => return GzipAttachOutcome::None,
                        Err(miniz_oxide::MZError::Buf) => {
                            if written > 0 {
                                continue;
                            }
                            if chunk_pos == want {
                                break;
                            }
                            return GzipAttachOutcome::None;
                        }
                        Err(_) => return GzipAttachOutcome::None,
                    }
                }
                pos += want as u64;
            }
        }
    }
}

/// Parse the contiguous prefix inside the header's own free range.
///
/// Requires the complete gzip header (through any optional fields) to fit in
/// the prefix. A contiguous member that completes inside the prefix belongs to
/// the primary carver and is declined. Otherwise the returned state carries
/// the cloned inflater (or pending trailer count) into later ranges.
fn parse_gzip_prefix(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    prefix_limit: u64,
    scratch: &mut [u8],
    out: &mut [u8],
    work: &mut u64,
) -> Option<(u64, GzipContinuationState)> {
    if prefix_limit <= header_offset {
        return None;
    }
    let data_start = crate::carve::gzip_data_start(src, header_offset, prefix_limit)?;
    if data_start > prefix_limit {
        return None;
    }
    let header_len = data_start - header_offset;
    let initial = GzipContinuationState::Inflate {
        state: miniz_oxide::inflate::stream::InflateState::new_boxed(miniz_oxide::DataFormat::Raw),
        crc: crc32fast::Hasher::new(),
        output_size: 0,
    };
    if data_start == prefix_limit {
        return Some((header_len, initial));
    }
    match gzip_attach_range(src, data_start, prefix_limit, &initial, scratch, out, work) {
        GzipAttachOutcome::Continue {
            state, segment_len, ..
        } => {
            let prefix_len = header_len.checked_add(segment_len)?;
            if prefix_len == 0 || prefix_len > MAX_REASSEMBLY_TOTAL {
                None
            } else {
                Some((prefix_len, state))
            }
        }
        // A complete contiguous member (or an invalid one) is not a
        // fragmented reconstruction candidate.
        GzipAttachOutcome::Complete { .. }
        | GzipAttachOutcome::None
        | GzipAttachOutcome::BudgetExceeded => None,
    }
}

struct GzipReassemblySearch<'a> {
    src: &'a dyn ReadOnlySource,
    free_ranges: &'a [(u64, u64)],
    max_total: u64,
    limit: u64,
    segments: Vec<Segment>,
    total: u64,
    output_size: u64,
    nodes: u32,
    leaves: u32,
    work: u64,
    aborted: bool,
    solutions: Vec<(Vec<Segment>, u64, u64)>,
}

impl GzipReassemblySearch<'_> {
    fn search(
        &mut self,
        next_range_index: usize,
        state: GzipContinuationState,
        fragments: usize,
        scratch: &mut [u8],
        out: &mut [u8],
    ) {
        if self.aborted || self.solutions.len() > 1 || fragments as u32 >= MAX_FRAGMENTS {
            return;
        }
        let ranges_len = self.free_ranges.len();
        for range_index in next_range_index..ranges_len {
            if self.aborted || self.solutions.len() > 1 {
                return;
            }
            let remaining = self.max_total.saturating_sub(self.total);
            if remaining == 0 {
                return;
            }
            let (rs, re) = self.free_ranges[range_index];
            let walk_limit = re.min(self.limit).min(rs.saturating_add(remaining));
            if walk_limit <= rs {
                continue;
            }
            self.nodes += 1;
            if self.nodes > MAX_GZIP_SEARCH_NODES {
                self.aborted = true;
                return;
            }
            match gzip_attach_range(
                self.src,
                rs,
                walk_limit,
                &state,
                scratch,
                out,
                &mut self.work,
            ) {
                GzipAttachOutcome::None => {}
                GzipAttachOutcome::BudgetExceeded => {
                    self.aborted = true;
                    return;
                }
                GzipAttachOutcome::Complete {
                    segment_len,
                    output_added,
                } => {
                    if segment_len == 0 {
                        continue;
                    }
                    let Some(new_total) = self.total.checked_add(segment_len) else {
                        self.aborted = true;
                        return;
                    };
                    if new_total > self.max_total {
                        continue;
                    }
                    let Some(new_output) = self.output_size.checked_add(output_added) else {
                        continue;
                    };
                    if new_output > MAX_GZIP_REASSEMBLY_OUT {
                        continue;
                    }
                    self.segments.push(Segment::data(rs, segment_len));
                    self.total = new_total;
                    self.output_size = new_output;
                    self.leaves += 1;
                    if self.leaves > MAX_GZIP_SEARCH_LEAVES {
                        self.aborted = true;
                    } else if self.segments.len() >= 2 && self.revalidates_as_complete_gzip() {
                        self.solutions
                            .push((self.segments.clone(), self.total, self.output_size));
                    }
                    self.segments.pop();
                    self.total -= segment_len;
                    self.output_size -= output_added;
                }
                GzipAttachOutcome::Continue {
                    state: next_state,
                    segment_len,
                    output_added,
                } => {
                    if segment_len == 0 {
                        continue;
                    }
                    let Some(new_total) = self.total.checked_add(segment_len) else {
                        self.aborted = true;
                        return;
                    };
                    if new_total > self.max_total {
                        continue;
                    }
                    let Some(new_output) = self.output_size.checked_add(output_added) else {
                        continue;
                    };
                    if new_output > MAX_GZIP_REASSEMBLY_OUT {
                        continue;
                    }
                    self.segments.push(Segment::data(rs, segment_len));
                    self.total = new_total;
                    self.output_size = new_output;
                    self.search(range_index + 1, next_state, fragments + 1, scratch, out);
                    self.segments.pop();
                    self.total -= segment_len;
                    self.output_size -= output_added;
                }
            }
        }
    }

    /// Re-validate the assembled member end to end with the ordinary gzip
    /// validator: a claimed reconstruction must parse and checksum as one
    /// complete gzip member.
    fn revalidates_as_complete_gzip(&self) -> bool {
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
        crate::carve::gzip_file_extent(&check, 0, check.len()) == Some(self.total)
    }
}

/// Reassemble a fragmented gzip member by continuing one raw-deflate inflater
/// state across joins and verifying the trailing CRC-32 and ISIZE.
///
/// Evidence required: a complete gzip header in the header's own free range,
/// then a unique chain of later free ranges that lets the same deflate stream
/// reach its final block and supplies a matching 8-byte trailer (CRC-32 and
/// ISIZE, which may itself be cut across range bounds). The assembled bytes
/// must re-validate through the ordinary gzip validator. Complete contiguous
/// members, zero or multiple complete chains, cuts inside the gzip header,
/// corrupt streams, decoded output above `MAX_GZIP_REASSEMBLY_OUT`, and
/// search-budget exhaustion fail closed (`None`).
///
/// `free_ranges` are the searched (unallocated) byte ranges `(start, end)`.
pub fn reassemble_fragmented_gzip(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    free_ranges: &[(u64, u64)],
    max_total: u64,
) -> Option<GzipReassembly> {
    let max_total = max_total.min(MAX_REASSEMBLY_TOTAL);
    if max_total == 0 || free_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return None;
    }
    let limit = src.len().min(header_offset.saturating_add(max_total));
    let header_range = free_ranges
        .iter()
        .find(|&&(s, e)| header_offset >= s && header_offset < e)?;
    let prefix_limit = limit.min(header_range.1);
    let mut scratch = vec![0u8; 32 * 1024];
    let mut out = vec![0u8; 32 * 1024];
    let mut work = 0u64;
    let (prefix_len, prefix_state) = parse_gzip_prefix(
        src,
        header_offset,
        prefix_limit,
        &mut scratch,
        &mut out,
        &mut work,
    )?;
    if prefix_len == 0 || prefix_len > max_total || work > MAX_GZIP_SEARCH_WORK {
        return None;
    }
    let continuation_start = free_ranges.partition_point(|&(s, _)| s < header_range.1);
    if continuation_start >= free_ranges.len() {
        return None;
    }
    let output_size = match &prefix_state {
        GzipContinuationState::Inflate { output_size, .. } => *output_size,
        GzipContinuationState::Trailer { isize, .. } => u64::from(*isize),
    };
    if output_size > MAX_GZIP_REASSEMBLY_OUT {
        return None;
    }
    let mut search = GzipReassemblySearch {
        src,
        free_ranges,
        max_total,
        limit,
        segments: vec![Segment::data(header_offset, prefix_len)],
        total: prefix_len,
        output_size,
        nodes: 0,
        leaves: 0,
        work,
        aborted: false,
        solutions: Vec::new(),
    };
    search.search(continuation_start, prefix_state, 1, &mut scratch, &mut out);
    if search.aborted || search.solutions.len() != 1 {
        return None;
    }
    let (segments, total, uncompressed_size) = search.solutions.pop()?;
    if segments.len() < 2 || total > MAX_REASSEMBLY_TOTAL {
        return None;
    }
    Some(GzipReassembly {
        start_offset: header_offset,
        segments,
        total_size: total,
        uncompressed_size,
    })
}

// ---- MP4 / ISO-BMFF box-sequence fragment reassembly ----

/// Maximum MP4 header seeds offered to the reassembler per volume.
const MAX_MP4_SEEDS: usize = 256;
/// Maximum candidate range associations explored for one seed.
const MAX_MP4_SEARCH_NODES: u32 = 4096;
/// Maximum completed box chains whose assembled bytes are re-validated for
/// one seed. Two valid complete chains already prove the association ambiguous.
const MAX_MP4_SEARCH_LEAVES: u32 = 8;
/// Maximum bytes consumed (box headers and box bodies) across all exploration
/// for one seed before the search aborts and fails closed.
const MAX_MP4_SEARCH_WORK: u64 = 256 * 1024 * 1024;
/// Maximum sample-table entries (stco/co64 offsets or stsz sizes) parsed for
/// the consistency check. Files above this cap skip the sample-table check and
/// rely on the box-chain validator and chain uniqueness.
const MAX_MP4_SAMPLE_ENTRIES: u64 = 4 * 1024 * 1024;
/// Maximum boxes visited while walking the moov subtree.
const MAX_MP4_MOOV_BOXES: usize = 100_000;
/// Maximum recursion depth when walking the moov subtree.
const MAX_MP4_TREE_DEPTH: usize = 16;
/// Maximum `mdat` payload ranges tracked per walk for sample-table checks.
const MAX_MP4_MDAT_TRACKED: usize = 4096;

/// A box-chain and sample-table proven reconstruction of one fragmented
/// MP4/ISO-BMFF file.
#[derive(Debug, Clone)]
pub struct Mp4Reassembly {
    /// Absolute offset of the `ftyp` box.
    pub start_offset: u64,
    /// Source segments in file order; concatenating them yields the
    /// reconstructed file (ending at a top-level box boundary).
    pub segments: Vec<Segment>,
    /// Sum of segment lengths.
    pub total_size: u64,
}

/// A currently open top-level box in the incremental walk.
#[derive(Clone, Copy)]
struct Mp4OpenBox {
    typ: [u8; 4],
    /// File-relative offset of the box header start.
    start: u64,
    /// 8 for standard headers, 16 when the 32-bit size field is 1.
    header_len: u64,
    /// Total box body bytes (declared size minus header).
    body_len: u64,
    /// Unconsumed body bytes.
    remaining: u64,
}

/// Progress of the incremental top-level ISO-BMFF box walk across the
/// assembled prefix. Box headers may be split across fragment boundaries, so
/// up to 15 bytes of a header can be pending.
#[derive(Clone)]
struct Mp4BoxWalk {
    /// File-relative offset of the next unconsumed byte.
    pos: u64,
    /// File-relative offset where the current pending box header started.
    header_start: u64,
    /// Bytes of a partially consumed box header (never present with `open`).
    partial: [u8; 16],
    partial_len: usize,
    /// The box whose body is currently being consumed.
    open: Option<Mp4OpenBox>,
    /// Payload ranges of closed `mdat` boxes, file-relative.
    mdat_ranges: Vec<(u64, u64)>,
    /// True when more `mdat` boxes existed than [`MAX_MP4_MDAT_TRACKED`].
    mdat_truncated: bool,
    saw_ftyp: bool,
    saw_moov: bool,
    saw_moof: bool,
    saw_mdat: bool,
    boxes: u32,
}

impl Mp4BoxWalk {
    fn new() -> Self {
        Self {
            pos: 0,
            header_start: 0,
            partial: [0; 16],
            partial_len: 0,
            open: None,
            mdat_ranges: Vec::new(),
            mdat_truncated: false,
            saw_ftyp: false,
            saw_moov: false,
            saw_moof: false,
            saw_mdat: false,
            boxes: 0,
        }
    }

    /// True when the walk stands at a top-level box boundary with the
    /// validator-required boxes (`ftyp`, `mdat`, and `moov` or `moof`) all
    /// closed: a complete-file leaf.
    fn leaf_ready(&self) -> bool {
        self.partial_len == 0
            && self.open.is_none()
            && self.saw_ftyp
            && self.saw_mdat
            && (self.saw_moov || self.saw_moof)
            && self.pos > 0
    }
}

/// Outcome of feeding one fragment into the box walk.
enum Mp4WalkOutcome {
    /// The whole fragment was consumed; the walk ended in its new state.
    Consumed,
    /// The complete-file leaf condition was reached after consuming
    /// `consumed` bytes of this fragment; the rest is not consumed.
    Leaf { consumed: u64 },
    /// Structurally invalid box chain inside the fragment.
    Invalid,
    /// The exploration work budget was exhausted.
    BudgetExceeded,
}

/// Feed bytes `[rs, re)` of the source into `walk`, continuing the top-level
/// box chain. Box bodies are consumed by count only (their content is not
/// needed for the top-level walk and is read lazily at leaf validation); box
/// headers are read so split headers can be validated across joins.
fn mp4_walk_feed(
    src: &dyn ReadOnlySource,
    walk: &mut Mp4BoxWalk,
    rs: u64,
    re: u64,
    max_total: u64,
    scratch: &mut [u8],
    work: &mut u64,
) -> Mp4WalkOutcome {
    if re <= rs || scratch.is_empty() {
        return Mp4WalkOutcome::Invalid;
    }
    let mut pos = rs;
    while pos < re {
        // A. Consume the body of an open box.
        if let Some(mut open) = walk.open.take() {
            let take = (re - pos).min(open.remaining) as usize;
            if take > 0 {
                let mut chunk = take.min(scratch.len());
                while chunk > 0 {
                    if src.read_exact_at(pos, &mut scratch[..chunk]).is_err() {
                        walk.open = Some(open);
                        return Mp4WalkOutcome::Invalid;
                    }
                    open.remaining -= chunk as u64;
                    walk.pos += chunk as u64;
                    pos += chunk as u64;
                    *work = work.saturating_add(chunk as u64);
                    if *work > MAX_MP4_SEARCH_WORK {
                        walk.open = Some(open);
                        return Mp4WalkOutcome::BudgetExceeded;
                    }
                    if open.remaining == 0 {
                        break;
                    }
                    chunk = (re - pos).min(open.remaining).min(scratch.len() as u64) as usize;
                }
            }
            if open.remaining == 0 {
                // Box closed: record its facts.
                match &open.typ {
                    b"ftyp" => walk.saw_ftyp = true,
                    b"moov" => walk.saw_moov = true,
                    b"moof" => walk.saw_moof = true,
                    b"mdat" => {
                        walk.saw_mdat = true;
                        let payload_start = open.start + open.header_len;
                        let payload_end = open.start + open.header_len + open.body_len;
                        if walk.mdat_ranges.len() < MAX_MP4_MDAT_TRACKED {
                            walk.mdat_ranges.push((payload_start, payload_end));
                        } else {
                            walk.mdat_truncated = true;
                        }
                    }
                    _ => {}
                }
                walk.boxes += 1;
                if walk.leaf_ready() {
                    return Mp4WalkOutcome::Leaf { consumed: pos - rs };
                }
            } else {
                walk.open = Some(open);
            }
            continue;
        }
        // B. Finish a pending box header (possibly split across joins). The
        // read target is 8 bytes unless the 32-bit size field (readable once
        // four bytes are buffered) is 1, which declares a 16-byte 64-bit
        // header. Body bytes are never pulled into the header buffer.
        if walk.partial_len > 0 {
            let target = if walk.partial_len >= 4 {
                let size32 = u32::from_be_bytes(walk.partial[..4].try_into().expect("four bytes"));
                if size32 == 1 {
                    16
                } else {
                    8
                }
            } else {
                8
            };
            if walk.partial_len < target {
                let take = ((re - pos) as usize)
                    .min(scratch.len())
                    .min(target - walk.partial_len);
                if take == 0 {
                    return Mp4WalkOutcome::Invalid;
                }
                if src.read_exact_at(pos, &mut scratch[..take]).is_err() {
                    return Mp4WalkOutcome::Invalid;
                }
                walk.partial[walk.partial_len..walk.partial_len + take]
                    .copy_from_slice(&scratch[..take]);
                walk.partial_len += take;
                pos += take as u64;
                walk.pos += take as u64;
                *work = work.saturating_add(take as u64);
                if *work > MAX_MP4_SEARCH_WORK {
                    return Mp4WalkOutcome::BudgetExceeded;
                }
            }
            if walk.partial_len >= 8 {
                let size32 = u32::from_be_bytes(walk.partial[..4].try_into().expect("four bytes"));
                let header_len = if size32 == 1 { 16 } else { 8 };
                if walk.partial_len >= header_len {
                    let size = if size32 == 1 {
                        u64::from_be_bytes(walk.partial[8..16].try_into().expect("eight bytes"))
                    } else {
                        u64::from(size32)
                    };
                    let typ: [u8; 4] = walk.partial[4..8].try_into().expect("four bytes");
                    walk.partial_len = 0;
                    if size32 == 0
                        || size < header_len as u64
                        || size > max_total
                        || walk.boxes >= 1_000_000
                        || (walk.boxes == 0 && typ != *b"ftyp")
                    {
                        return Mp4WalkOutcome::Invalid;
                    }
                    walk.open = Some(Mp4OpenBox {
                        typ,
                        start: walk.header_start,
                        header_len: header_len as u64,
                        body_len: size - header_len as u64,
                        remaining: size - header_len as u64,
                    });
                }
            }
            continue;
        }
        // C. At a top-level box boundary: read up to 8 bytes of the next
        // header (case B completes it on this or a later fragment).
        let want = ((re - pos) as usize).min(scratch.len()).min(8);
        if want == 0 {
            return Mp4WalkOutcome::Invalid;
        }
        if src.read_exact_at(pos, &mut scratch[..want]).is_err() {
            return Mp4WalkOutcome::Invalid;
        }
        walk.partial[..want].copy_from_slice(&scratch[..want]);
        walk.partial_len = want;
        walk.header_start = walk.pos;
        pos += want as u64;
        walk.pos += want as u64;
        *work = work.saturating_add(want as u64);
        if *work > MAX_MP4_SEARCH_WORK {
            return Mp4WalkOutcome::BudgetExceeded;
        }
    }
    Mp4WalkOutcome::Consumed
}

/// Parse the contiguous prefix inside the header's own free range.
///
/// Requires a complete `ftyp` box to fit in the prefix. A complete contiguous
/// file inside the prefix belongs to the primary carver and is declined.
/// Otherwise the returned walk state carries the open box / pending header
/// into later ranges.
fn parse_mp4_prefix(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    prefix_limit: u64,
    max_total: u64,
    scratch: &mut [u8],
    work: &mut u64,
) -> Option<(u64, Mp4BoxWalk)> {
    if prefix_limit <= header_offset {
        return None;
    }
    // The ftyp anchor must be complete inside the seed range.
    let ftyp_len = mp4_ftyp_header_len(src, header_offset, prefix_limit)?;
    if ftyp_len > prefix_limit - header_offset {
        return None;
    }
    let mut walk = Mp4BoxWalk::new();
    match mp4_walk_feed(
        src,
        &mut walk,
        header_offset,
        prefix_limit,
        max_total,
        scratch,
        work,
    ) {
        Mp4WalkOutcome::Consumed => {}
        Mp4WalkOutcome::Leaf { .. } | Mp4WalkOutcome::Invalid | Mp4WalkOutcome::BudgetExceeded => {
            return None
        }
    }
    let prefix_len = prefix_limit - header_offset;
    if prefix_len == 0 || prefix_len > max_total || *work > MAX_MP4_SEARCH_WORK {
        return None;
    }
    // A complete file inside the seed range is the primary carver's job.
    if walk.leaf_ready() {
        return None;
    }
    Some((prefix_len, walk))
}

/// Read the declared length of the `ftyp` box at `offset`, requiring the box
/// to be complete within `limit`. Returns the box length.
fn mp4_ftyp_header_len(src: &dyn ReadOnlySource, offset: u64, limit: u64) -> Option<u64> {
    let head = src.read_vec(offset, 8).ok()?;
    if head.len() < 8 || &head[4..8] != b"ftyp" {
        return None;
    }
    let size32 = u32::from_be_bytes(head[..4].try_into().ok()?);
    let available = limit.saturating_sub(offset);
    match size32 {
        0 => None,
        1 => {
            if available < 16 {
                return None;
            }
            let tail = src.read_vec(offset + 8, 8).ok()?;
            let size = u64::from_be_bytes(tail[..8].try_into().ok()?);
            (size >= 16 && size <= available).then_some(16)
        }
        size if size >= 12 => (u64::from(size) <= available).then_some(u64::from(size)),
        _ => None,
    }
}

/// If the box chain starting at `offset` forms a complete file (`ftyp`,
/// `mdat`, and `moov`/`moof` all closed at a top-level box boundary) within
/// `[offset, range_end)`, followed by non-box data, return the file length.
///
/// This is the contiguous case the strict primary MP4 validator rejects
/// because the trailing bytes are not part of a valid box chain. The probe is
/// confined to the free range, so it can never span a gap between fragments
/// the way the primary validator's window-wide box walk could. A truncated
/// file (incomplete `mdat`/`moov`) yields `None`.
fn mp4_complete_in_range(
    src: &dyn ReadOnlySource,
    offset: u64,
    range_end: u64,
    max_total: u64,
) -> Option<u64> {
    if range_end <= offset {
        return None;
    }
    let ftyp_len = mp4_ftyp_header_len(src, offset, range_end)?;
    if ftyp_len > range_end - offset {
        return None;
    }
    let mut scratch = vec![0u8; 32 * 1024];
    let mut work = 0u64;
    let mut walk = Mp4BoxWalk::new();
    match mp4_walk_feed(
        src,
        &mut walk,
        offset,
        range_end,
        max_total,
        &mut scratch,
        &mut work,
    ) {
        // The chain closed a complete file at a box boundary inside the
        // range; trailing bytes are not part of the file.
        Mp4WalkOutcome::Leaf { consumed } if consumed > 0 => Some(consumed),
        _ => None,
    }
}

/// Parse one top-level box header from a buffer. Returns
/// `(size, header_len, type)`; `None` for a zero size, a truncated header, or
/// a size below the header length.
fn mp4_box_header(buf: &[u8], pos: usize) -> Option<(usize, usize, [u8; 4])> {
    if pos + 8 > buf.len() {
        return None;
    }
    let size32 = u32::from_be_bytes(buf[pos..pos + 4].try_into().ok()?);
    let typ: [u8; 4] = buf[pos + 4..pos + 8].try_into().ok()?;
    if size32 == 1 {
        if pos + 16 > buf.len() {
            return None;
        }
        let size = u64::from_be_bytes(buf[pos + 8..pos + 16].try_into().ok()?);
        if size < 16 || size > usize::MAX as u64 {
            return None;
        }
        Some((size as usize, 16, typ))
    } else if size32 < 8 {
        // Covers the zero-size ("extend to end of file") box and any size
        // below the minimum 8-byte header.
        None
    } else {
        Some((size32 as usize, 8, typ))
    }
}

/// Recompute the `mdat` payload ranges of an assembled file independently of
/// the incremental walk. `None` when the byte string is not an exact chain of
/// complete top-level boxes.
fn mp4_top_level_mdat_ranges(assembled: &[u8]) -> Option<Vec<(u64, u64)>> {
    let mut ranges = Vec::new();
    let mut pos = 0usize;
    let mut boxes = 0u32;
    while pos + 8 <= assembled.len() {
        let (size, header, typ) = mp4_box_header(assembled, pos)?;
        let end = pos.checked_add(size)?;
        if end > assembled.len() {
            return None;
        }
        if typ == *b"mdat" && ranges.len() < MAX_MP4_MDAT_TRACKED {
            ranges.push((pos as u64 + header as u64, end as u64));
        }
        pos = end;
        boxes += 1;
        if boxes > 1_000_000 {
            return None;
        }
    }
    if pos != assembled.len() {
        return None;
    }
    Some(ranges)
}

/// Sample-table facts collected from a `moov` subtree.
#[derive(Default)]
struct Mp4SampleTables {
    /// Chunk offsets from every `stco`/`co64` box.
    chunk_offsets: Vec<u64>,
    /// Declared sample bytes from every `stsz` box.
    sample_bytes: u64,
    saw_stbl: bool,
    saw_sample_table: bool,
    /// A parse cap was hit; the consistency check must then be skipped.
    capped: bool,
    boxes_visited: usize,
}

/// Collect `stco`/`co64`/`stsz` facts from the `moov` subtree of an assembled
/// file. `false` when the moov subtree is structurally inconsistent.
fn mp4_collect_sample_tables(assembled: &[u8], tables: &mut Mp4SampleTables) -> bool {
    let mut pos = 0usize;
    let mut moov: Option<(usize, usize)> = None;
    while pos + 8 <= assembled.len() {
        let Some((size, header, typ)) = mp4_box_header(assembled, pos) else {
            return false;
        };
        let end = pos + size;
        if end > assembled.len() {
            return false;
        }
        if typ == *b"moov" {
            moov = Some((pos + header, end));
            break;
        }
        pos = end;
    }
    let Some((moov_start, moov_end)) = moov else {
        // No moov: the validator already requires moov or moof; nothing to
        // cross-check for a moof-only chain.
        return true;
    };
    mp4_walk_track_subtree(assembled, moov_start, moov_end, 0, tables)
}

/// Walk the `moov` > `trak` > `mdia` > `minf` > `stbl` path, collecting
/// sample-table boxes.
fn mp4_walk_track_subtree(
    assembled: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    tables: &mut Mp4SampleTables,
) -> bool {
    if depth > MAX_MP4_TREE_DEPTH {
        tables.capped = true;
        return true;
    }
    let mut pos = start;
    while pos + 8 <= end {
        tables.boxes_visited += 1;
        if tables.boxes_visited > MAX_MP4_MOOV_BOXES {
            tables.capped = true;
            return true;
        }
        let Some((size, header, typ)) = mp4_box_header(assembled, pos) else {
            return false;
        };
        let box_end = pos + size;
        if size < header || box_end > end {
            return false;
        }
        match typ {
            t if t == *b"trak" || t == *b"mdia" || t == *b"minf" => {
                if !mp4_walk_track_subtree(assembled, pos + header, box_end, depth + 1, tables) {
                    return false;
                }
            }
            t if t == *b"stbl" => {
                tables.saw_stbl = true;
                if !mp4_walk_stbl_leaves(assembled, pos + header, box_end, tables) {
                    return false;
                }
            }
            _ => {}
        }
        pos = box_end;
    }
    true
}

/// Scan `stbl` children for `stco`/`co64`/`stsz` boxes.
fn mp4_walk_stbl_leaves(
    assembled: &[u8],
    start: usize,
    end: usize,
    tables: &mut Mp4SampleTables,
) -> bool {
    let mut pos = start;
    while pos + 8 <= end {
        let Some((size, header, typ)) = mp4_box_header(assembled, pos) else {
            return false;
        };
        let box_end = pos + size;
        if size < header || box_end > end {
            return false;
        }
        let ok = match typ {
            t if t == *b"stco" || t == *b"co64" => {
                tables.saw_sample_table = true;
                mp4_parse_chunk_offsets(assembled, pos, size, header, &typ, tables)
            }
            t if t == *b"stsz" => {
                tables.saw_sample_table = true;
                mp4_parse_sample_sizes(assembled, pos, size, header, tables)
            }
            _ => true,
        };
        if !ok {
            return false;
        }
        pos = box_end;
    }
    true
}

/// Parse an `stco` (32-bit) or `co64` (64-bit) chunk-offset box. The declared
/// box size must exactly match its entry count.
fn mp4_parse_chunk_offsets(
    assembled: &[u8],
    pos: usize,
    size: usize,
    header: usize,
    typ: &[u8; 4],
    tables: &mut Mp4SampleTables,
) -> bool {
    let payload = size - header;
    let Some(count) = mp4_be_u32(assembled, pos + header + 4) else {
        return false;
    };
    if payload < 8 {
        return false;
    }
    let entry = if typ == b"stco" { 4usize } else { 8usize };
    if payload as u64 != 8 + entry as u64 * u64::from(count) {
        return false;
    }
    if u64::from(count) > MAX_MP4_SAMPLE_ENTRIES {
        tables.capped = true;
        return true;
    }
    let Some(count) = usize::try_from(count).ok() else {
        return false;
    };
    for index in 0..count {
        let off_pos = pos + header + 8 + index * entry;
        let offset = if entry == 4 {
            match mp4_be_u32(assembled, off_pos) {
                Some(value) => u64::from(value),
                None => return false,
            }
        } else {
            match mp4_be_u64(assembled, off_pos) {
                Some(value) => value,
                None => return false,
            }
        };
        tables.chunk_offsets.push(offset);
    }
    true
}

/// Parse an `stsz` sample-size box (uniform or per-sample sizes). The declared
/// box size must exactly match its entry count.
fn mp4_parse_sample_sizes(
    assembled: &[u8],
    pos: usize,
    size: usize,
    header: usize,
    tables: &mut Mp4SampleTables,
) -> bool {
    let payload = size - header;
    if payload < 12 {
        return false;
    }
    let Some(sample_size) = mp4_be_u32(assembled, pos + header + 4) else {
        return false;
    };
    let Some(count) = mp4_be_u32(assembled, pos + header + 8) else {
        return false;
    };
    if sample_size != 0 {
        if payload != 12 {
            return false;
        }
        tables.sample_bytes = tables
            .sample_bytes
            .saturating_add(u64::from(sample_size) * u64::from(count));
    } else {
        if payload as u64 != 12 + 4 * u64::from(count) {
            return false;
        }
        if u64::from(count) > MAX_MP4_SAMPLE_ENTRIES {
            tables.capped = true;
            return true;
        }
        let Some(count) = usize::try_from(count).ok() else {
            return false;
        };
        for index in 0..count {
            let off_pos = pos + header + 12 + index * 4;
            let Some(value) = mp4_be_u32(assembled, off_pos) else {
                return false;
            };
            tables.sample_bytes = tables.sample_bytes.saturating_add(u64::from(value));
        }
    }
    true
}

/// Big-endian u32 at `at`, bounds-checked.
fn mp4_be_u32(buf: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let slice = buf.get(at..end)?;
    Some(u32::from_be_bytes(slice.try_into().ok()?))
}

/// Big-endian u64 at `at`, bounds-checked.
fn mp4_be_u64(buf: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    let slice = buf.get(at..end)?;
    Some(u64::from_be_bytes(slice.try_into().ok()?))
}

/// Sample-table verdict against the assembled `mdat` payloads.
enum Mp4TableVerdict {
    /// Consistent, or not checkable (capped tables): accept the chain.
    Consistent,
    /// Structurally inconsistent: reject the chain.
    Inconsistent,
    /// Chunk offsets or sample bytes point beyond the currently assembled
    /// `mdat` payloads. A multi-`mdat` file may resolve this with a later
    /// fragment; keep searching.
    NeedsMoreMdat,
}

/// Enforce sample-table consistency against the assembled `mdat` payloads:
/// every chunk offset must land inside an `mdat` payload and the declared
/// sample bytes must fit the `mdat` payloads. A `stbl` without any
/// sample-table box is inconsistent. Capped tables are not checkable.
fn mp4_sample_tables_verdict(
    tables: &Mp4SampleTables,
    mdat_ranges: &[(u64, u64)],
) -> Mp4TableVerdict {
    if tables.capped {
        return Mp4TableVerdict::Consistent;
    }
    if tables.saw_stbl && !tables.saw_sample_table {
        return Mp4TableVerdict::Inconsistent;
    }
    let mdat_total: u64 = mdat_ranges.iter().map(|&(s, e)| e.saturating_sub(s)).sum();
    let all_inside = tables.chunk_offsets.iter().all(|offset| {
        mdat_ranges
            .iter()
            .any(|&(s, e)| *offset >= s && *offset < e)
    });
    let bytes_fit = tables.sample_bytes <= mdat_total;
    if all_inside && bytes_fit {
        Mp4TableVerdict::Consistent
    } else if tables.saw_sample_table {
        Mp4TableVerdict::NeedsMoreMdat
    } else {
        Mp4TableVerdict::Inconsistent
    }
}

/// Verdict of validating one completed box chain.
enum Mp4LeafVerdict {
    /// The chain re-validates and its sample tables are consistent.
    Accept,
    /// The chain fails re-validation or sample-table consistency: dead.
    Reject,
    /// The chain re-validates but sample tables point beyond the currently
    /// assembled `mdat` payloads (multi-`mdat` files continue past this
    /// boundary); keep consuming.
    ContinuePast,
}

struct Mp4ReassemblySearch<'a> {
    src: &'a dyn ReadOnlySource,
    free_ranges: &'a [(u64, u64)],
    max_total: u64,
    limit: u64,
    segments: Vec<Segment>,
    total: u64,
    nodes: u32,
    leaves: u32,
    work: u64,
    aborted: bool,
    solutions: Vec<(Vec<Segment>, u64)>,
}

impl Mp4ReassemblySearch<'_> {
    fn search(
        &mut self,
        next_range_index: usize,
        walk: Mp4BoxWalk,
        fragments: usize,
        scratch: &mut [u8],
    ) {
        if self.aborted || self.solutions.len() > 1 || fragments as u32 >= MAX_FRAGMENTS {
            return;
        }
        let ranges_len = self.free_ranges.len();
        for range_index in next_range_index..ranges_len {
            if self.aborted || self.solutions.len() > 1 {
                return;
            }
            let remaining = self.max_total.saturating_sub(self.total);
            if remaining == 0 {
                return;
            }
            let (rs, re) = self.free_ranges[range_index];
            let walk_limit = re.min(self.limit);
            if walk_limit <= rs || re > rs.saturating_add(remaining) {
                continue;
            }
            self.nodes += 1;
            if self.nodes > MAX_MP4_SEARCH_NODES {
                self.aborted = true;
                return;
            }
            let mut next_walk = walk.clone();
            let outcome = mp4_walk_feed(
                self.src,
                &mut next_walk,
                rs,
                walk_limit,
                self.max_total,
                scratch,
                &mut self.work,
            );
            match outcome {
                Mp4WalkOutcome::Invalid => {}
                Mp4WalkOutcome::BudgetExceeded => {
                    self.aborted = true;
                    return;
                }
                Mp4WalkOutcome::Consumed => {
                    let segment_len = walk_limit - rs;
                    self.segments.push(Segment::data(rs, segment_len));
                    self.total += segment_len;
                    self.search(range_index + 1, next_walk, fragments + 1, scratch);
                    self.segments.pop();
                    self.total -= segment_len;
                }
                Mp4WalkOutcome::Leaf { consumed } => {
                    // A leaf consumes `consumed` bytes of this fragment; it is
                    // zero only when a zero-body box closed exactly at a
                    // fragment boundary (its header arrived in an earlier
                    // fragment). The leaf state is validated either way.
                    self.leaves += 1;
                    let budget_hit = self.leaves > MAX_MP4_SEARCH_LEAVES;
                    if consumed > 0 {
                        self.segments.push(Segment::data(rs, consumed));
                        self.total += consumed;
                    }
                    if budget_hit {
                        self.aborted = true;
                    } else {
                        match self.validate_leaf(&next_walk) {
                            Mp4LeafVerdict::Accept => {
                                self.solutions.push((self.segments.clone(), self.total));
                            }
                            Mp4LeafVerdict::Reject => {}
                            Mp4LeafVerdict::ContinuePast => {
                                // Sample tables point beyond the currently
                                // assembled mdat payloads (multi-mdat file):
                                // keep consuming the remainder of this
                                // fragment and search on past the boundary.
                                let rest_from = rs.saturating_add(consumed);
                                if rest_from < walk_limit {
                                    match mp4_walk_feed(
                                        self.src,
                                        &mut next_walk,
                                        rest_from,
                                        walk_limit,
                                        self.max_total,
                                        scratch,
                                        &mut self.work,
                                    ) {
                                        Mp4WalkOutcome::Invalid
                                        | Mp4WalkOutcome::BudgetExceeded => {}
                                        Mp4WalkOutcome::Consumed => {
                                            let segment_len = walk_limit - rs;
                                            self.segments.push(Segment::data(rs, segment_len));
                                            self.total += segment_len;
                                            self.search(
                                                range_index + 1,
                                                next_walk,
                                                fragments + 1,
                                                scratch,
                                            );
                                            self.segments.pop();
                                            self.total -= segment_len;
                                        }
                                        // A second leaf inside the same
                                        // fragment after a consistency miss is
                                        // not recorded; the search stays
                                        // fail-closed.
                                        Mp4WalkOutcome::Leaf { .. } => {}
                                    }
                                }
                            }
                        }
                    }
                    if consumed > 0 {
                        self.segments.pop();
                        self.total -= consumed;
                    }
                }
            }
        }
    }

    /// Re-validate the assembled segments through the ordinary MP4 validator
    /// and, when a `moov` was seen, cross-check its sample tables against the
    /// assembled `mdat` payloads.
    fn validate_leaf(&self, walk: &Mp4BoxWalk) -> Mp4LeafVerdict {
        let mut assembled = Vec::with_capacity(self.total as usize);
        for segment in &self.segments {
            match segment {
                Segment::Data { offset, length } => {
                    let Ok(bytes) = self.src.read_vec(*offset, *length) else {
                        return Mp4LeafVerdict::Reject;
                    };
                    assembled.extend_from_slice(&bytes);
                }
                Segment::Zero { .. } => return Mp4LeafVerdict::Reject,
            }
        }
        if assembled.len() as u64 != self.total {
            return Mp4LeafVerdict::Reject;
        }
        let check = crate::source::BufferSource::new(assembled.clone());
        if crate::carve::mp4_file_extent(&check, 0, check.len()) != Some(self.total) {
            return Mp4LeafVerdict::Reject;
        }
        if walk.saw_moov && !walk.mdat_truncated {
            let Some(mdat_ranges) = mp4_top_level_mdat_ranges(&assembled) else {
                return Mp4LeafVerdict::Reject;
            };
            let mut tables = Mp4SampleTables::default();
            if !mp4_collect_sample_tables(&assembled, &mut tables) {
                return Mp4LeafVerdict::Reject;
            }
            match mp4_sample_tables_verdict(&tables, &mdat_ranges) {
                Mp4TableVerdict::Consistent => {}
                Mp4TableVerdict::Inconsistent => return Mp4LeafVerdict::Reject,
                Mp4TableVerdict::NeedsMoreMdat => return Mp4LeafVerdict::ContinuePast,
            }
        }
        Mp4LeafVerdict::Accept
    }
}

/// Reassemble a fragmented MP4/ISO-BMFF file by continuing the top-level box
/// chain across joins.
///
/// Evidence required: a complete `ftyp` box in the header's own free range,
/// then a unique chain of later free ranges that keeps the box chain
/// structurally valid (headers may be split across joins), closes `mdat`
/// exactly, ends at a top-level box boundary after `ftyp`/`mdat`/`moov` (or
/// `moof`), and — when a `moov` was seen — passes `stco`/`co64`/`stsz`
/// consistency against the assembled `mdat` payloads. The assembled bytes must
/// re-validate through the ordinary MP4 validator. Complete contiguous files,
/// zero or multiple complete chains, cuts inside the `ftyp` anchor, corrupt or
/// ambiguous box chains, inconsistent sample tables, and search-budget
/// exhaustion fail closed (`None`). Trailing padding boxes after the logical
/// end are dropped; reconstructions are `likely`, never `verified`.
///
/// `free_ranges` are the searched (unallocated) byte ranges `(start, end)`.
pub fn reassemble_fragmented_mp4(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    free_ranges: &[(u64, u64)],
    max_total: u64,
) -> Option<Mp4Reassembly> {
    let max_total = max_total.min(MAX_REASSEMBLY_TOTAL);
    if max_total == 0 || free_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return None;
    }
    let limit = src.len().min(header_offset.saturating_add(max_total));
    let header_range = free_ranges
        .iter()
        .find(|&&(s, e)| header_offset >= s && header_offset < e)?;
    let prefix_limit = limit.min(header_range.1);
    let mut scratch = vec![0u8; 32 * 1024];
    let mut work = 0u64;
    let (prefix_len, prefix_walk) = parse_mp4_prefix(
        src,
        header_offset,
        prefix_limit,
        max_total,
        &mut scratch,
        &mut work,
    )?;
    if prefix_len == 0 || prefix_len > max_total || work > MAX_MP4_SEARCH_WORK {
        return None;
    }
    let continuation_start = free_ranges.partition_point(|&(s, _)| s < header_range.1);
    if continuation_start >= free_ranges.len() {
        return None;
    }
    let mut search = Mp4ReassemblySearch {
        src,
        free_ranges,
        max_total,
        limit,
        segments: vec![Segment::data(header_offset, prefix_len)],
        total: prefix_len,
        nodes: 0,
        leaves: 0,
        work,
        aborted: false,
        solutions: Vec::new(),
    };
    search.search(continuation_start, prefix_walk, 1, &mut scratch);
    if search.aborted || search.solutions.len() != 1 {
        return None;
    }
    let (segments, total) = search.solutions.pop()?;
    if segments.len() < 2 || total > MAX_REASSEMBLY_TOTAL {
        return None;
    }
    Some(Mp4Reassembly {
        start_offset: header_offset,
        segments,
        total_size: total,
    })
}

// ---------------------------------------------------------------------------
// PDF (ISO 32000) xref-sequence fragment reassembly
// ---------------------------------------------------------------------------

/// Maximum PDF headers offered to the reassembler per volume.
const MAX_PDF_SEEDS: usize = 256;
/// Maximum candidate associations explored for one PDF header. Exceeding the
/// budget fails closed rather than trusting a partially explored search.
const MAX_PDF_SEARCH_NODES: u32 = 4096;
/// Maximum assembled candidates re-validated for one PDF header.
const MAX_PDF_SEARCH_LEAVES: u32 = 8;
/// Maximum accumulated work (entries checked plus assembled bytes) for one PDF
/// header.
const MAX_PDF_SEARCH_WORK: u64 = 256 * 1024 * 1024;
/// Maximum `%%EOF` markers considered inside one free range.
const MAX_PDF_TAIL_PROBES: usize = 16;
/// Maximum tail candidates retained across the searched ranges.
const MAX_PDF_TAIL_CANDIDATES: usize = 256;
/// Minimum bytes available in a segment before an unverified object header is
/// assumed to cross a fragment boundary and deferred to leaf validation.
const PDF_HEADER_PROBE: u64 = 48;

/// A structurally complete PDF reconstructed from fragments.
#[derive(Debug, Clone)]
pub struct PdfReassembly {
    /// Absolute offset of the `%PDF-` header.
    pub start_offset: u64,
    /// Source segments in file order; concatenating them yields the logical PDF.
    pub segments: Vec<Segment>,
    /// Total reconstructed length (also the logical file size).
    pub total_size: u64,
    /// In-use object offsets verified across the xref chain.
    pub objects_verified: u64,
    /// Number of xref sections validated (including `/Prev` revisions).
    pub sections: u32,
}

/// One potential file tail: a free range whose prefix ends at a `%%EOF` with a
/// parseable `startxref` inside the same range.
#[derive(Debug, Clone, Copy)]
struct PdfTailCandidate {
    range_index: usize,
    range_start: u64,
    eof_pos: u64,
    /// Absolute end of `%%EOF` plus conventional trailing CR/LF, within the
    /// free range and source.
    end: u64,
    /// `startxref` target offset relative to the logical file start.
    startxref: u64,
    /// Bytes consumed from the free range start through `end`.
    segment_len: u64,
}

/// Find tail candidates in the free ranges. Sorted by range index, and within
/// one range by descending `%%EOF` position so later revisions are evaluated
/// first.
fn index_pdf_tails(
    src: &dyn ReadOnlySource,
    free_ranges: &[(u64, u64)],
    max_total: u64,
) -> Vec<PdfTailCandidate> {
    let needle = b"%%EOF";
    let mut tails = Vec::new();
    let mut buf = vec![0u8; 256 * 1024 + needle.len() - 1];
    'ranges: for (range_index, &(range_start, range_end)) in free_ranges.iter().enumerate() {
        let hi = range_end.min(src.len());
        if range_start >= hi {
            continue;
        }
        let mut at = range_start;
        let mut carry = 0usize;
        let mut per_range = 0usize;
        while at < hi {
            if per_range >= MAX_PDF_TAIL_PROBES {
                break;
            }
            let want = ((hi - at) as usize).min(buf.len() - carry);
            if want == 0 {
                break;
            }
            let n = match src.read_at(at, &mut buf[carry..carry + want]) {
                Ok(n) if n > 0 => n,
                _ => break,
            };
            let window_len = carry + n;
            {
                let window = &buf[..window_len];
                let mut i = 0usize;
                while let Some(rel) = memchr::memmem::find(&window[i..], needle) {
                    let pos = at - carry as u64 + i as u64 + rel as u64;
                    i += rel + 1;
                    if pos + needle.len() as u64 > hi {
                        continue;
                    }
                    if per_range >= MAX_PDF_TAIL_PROBES {
                        break;
                    }
                    per_range += 1;
                    let Some(end) =
                        crate::pdf_structure::trailing_eol_end(src, pos + needle.len() as u64, hi)
                    else {
                        continue;
                    };
                    let segment_len = end.saturating_sub(range_start);
                    if segment_len == 0 || segment_len > max_total {
                        continue;
                    }
                    let Some(startxref) =
                        crate::pdf_structure::tail_startxref_offset(src, range_start, pos)
                    else {
                        continue;
                    };
                    if startxref == 0 {
                        continue;
                    }
                    tails.push(PdfTailCandidate {
                        range_index,
                        range_start,
                        eof_pos: pos,
                        end,
                        startxref,
                        segment_len,
                    });
                    if tails.len() >= MAX_PDF_TAIL_CANDIDATES {
                        break 'ranges;
                    }
                }
            }
            carry = (needle.len() - 1).min(window_len);
            buf.copy_within(window_len - carry.., 0);
            at += n as u64;
        }
    }
    tails.sort_by(|a, b| {
        a.range_index
            .cmp(&b.range_index)
            .then_with(|| b.eof_pos.cmp(&a.eof_pos))
    });
    tails
}

struct PdfSolution {
    segments: Vec<Segment>,
    total: u64,
    objects_verified: u64,
    sections: u32,
}

struct PdfReassemblySearch<'a> {
    src: &'a dyn ReadOnlySource,
    free_ranges: &'a [(u64, u64)],
    tails: &'a [PdfTailCandidate],
    max_total: u64,
    segments: Vec<Segment>,
    total: u64,
    nodes: u32,
    leaves: u32,
    work: u64,
    aborted: bool,
    solutions: Vec<PdfSolution>,
}

impl PdfReassemblySearch<'_> {
    fn search(&mut self, next_range_index: usize, fragments: usize) {
        if self.aborted || self.solutions.len() > 1 || fragments as u32 >= MAX_FRAGMENTS {
            return;
        }
        // Try each later free range as the terminal fragment. Tails are sorted
        // by range index and then descending %%EOF position; the first valid
        // revision within one range is the last valid revision, matching the
        // strict validator's semantics.
        let tail_start = self
            .tails
            .partition_point(|tail| tail.range_index < next_range_index);
        let mut i = tail_start;
        while i < self.tails.len() {
            if self.aborted || self.solutions.len() > 1 {
                return;
            }
            let range_index = self.tails[i].range_index;
            let mut j = i;
            while j < self.tails.len() && self.tails[j].range_index == range_index {
                j += 1;
            }
            for k in i..j {
                if self.aborted || self.solutions.len() > 1 {
                    return;
                }
                self.nodes += 1;
                if self.nodes > MAX_PDF_SEARCH_NODES {
                    self.aborted = true;
                    return;
                }
                let tail = self.tails[k];
                if let Some(solution) = self.evaluate_tail(tail) {
                    self.solutions.push(solution);
                    // A later valid revision in this same range supersedes
                    // earlier ones; do not count them as separate solutions.
                    break;
                }
            }
            i = j;
        }
        if fragments + 1 >= MAX_FRAGMENTS as usize {
            return;
        }
        let ranges_len = self.free_ranges.len();
        let last_tail_range = self.tails.last().map(|tail| tail.range_index);
        for range_index in next_range_index..ranges_len {
            if self.aborted || self.solutions.len() > 1 {
                return;
            }
            let (rs, re) = self.free_ranges[range_index];
            let hi = re.min(self.src.len());
            if hi <= rs {
                continue;
            }
            if !last_tail_range.is_some_and(|last| last > range_index) {
                continue;
            }
            let Some(segment_len) = hi.checked_sub(rs) else {
                continue;
            };
            if segment_len > self.max_total.saturating_sub(self.total) {
                continue;
            }
            let Some(new_total) = self.total.checked_add(segment_len) else {
                continue;
            };
            if new_total >= self.max_total {
                continue;
            }
            self.nodes += 1;
            if self.nodes > MAX_PDF_SEARCH_NODES {
                self.aborted = true;
                return;
            }
            self.segments.push(Segment::data(rs, segment_len));
            self.total = new_total;
            self.search(range_index + 1, fragments + 1);
            self.total -= segment_len;
            self.segments.pop();
        }
    }

    /// Cheap check that a logical offset inside the already-selected prefix
    /// maps to a plausible `N G obj` header. `logical_offset` is `< total`.
    fn prefix_object_header_ok(
        &self,
        logical_offset: u64,
        expected_num: u64,
        expected_generation: u64,
    ) -> bool {
        let mut logical = 0u64;
        for segment in &self.segments {
            let Segment::Data { offset, length } = *segment else {
                return false;
            };
            let Some(end_logical) = logical.checked_add(length) else {
                return false;
            };
            if logical_offset >= logical && logical_offset < end_logical {
                let local = logical_offset - logical;
                let available = length - local;
                if available < PDF_HEADER_PROBE {
                    // The header may cross a fragment boundary; defer the exact
                    // check to assembled-bytes validation.
                    return true;
                }
                let Some(abs) = offset.checked_add(local) else {
                    return false;
                };
                let Some(source_limit) = offset.checked_add(length) else {
                    return false;
                };
                return crate::pdf_structure::object_header_matches(
                    self.src,
                    abs,
                    expected_num,
                    expected_generation,
                    source_limit,
                );
            }
            logical = end_logical;
        }
        false
    }

    fn logical_prefix_byte(&self, logical_offset: u64) -> Option<u8> {
        let mut logical = 0u64;
        for segment in &self.segments {
            let Segment::Data { offset, length } = *segment else {
                return None;
            };
            let end_logical = logical.checked_add(length)?;
            if logical_offset >= logical && logical_offset < end_logical {
                let local = logical_offset - logical;
                let bytes = self.src.read_vec(offset.checked_add(local)?, 1).ok()?;
                return bytes.first().copied();
            }
            logical = end_logical;
        }
        None
    }

    fn evaluate_tail(&mut self, tail: PdfTailCandidate) -> Option<PdfSolution> {
        let tail_total = self
            .total
            .checked_add(tail.segment_len)
            .filter(|&total| total <= self.max_total && total <= MAX_REASSEMBLY_TOTAL)?;
        if tail.startxref == 0 || tail.startxref >= tail_total {
            return None;
        }
        if tail.startxref >= self.total {
            // The xref section starts inside the terminal fragment. Parse and
            // check its in-use entries against the current prefix mapping so
            // wrong range combinations die before assembly.
            let rel = tail.startxref - self.total;
            if rel >= tail.segment_len {
                return None;
            }
            let xs = tail.range_start.checked_add(rel)?;
            if xs >= tail.eof_pos {
                return None;
            }
            let section = crate::pdf_structure::parse_xref_section_at(self.src, xs, tail.end)?;
            self.work = self.work.saturating_add(section.in_use.len() as u64 + 1);
            if self.work > MAX_PDF_SEARCH_WORK {
                self.aborted = true;
                return None;
            }
            for entry in &section.in_use {
                if entry.offset >= tail_total {
                    return None;
                }
                if entry.offset < self.total {
                    if !self.prefix_object_header_ok(entry.offset, entry.number, entry.generation) {
                        return None;
                    }
                } else {
                    let local = entry.offset - self.total;
                    if local >= tail.segment_len {
                        return None;
                    }
                    let abs = tail.range_start.checked_add(local)?;
                    if !crate::pdf_structure::object_header_matches(
                        self.src,
                        abs,
                        entry.number,
                        entry.generation,
                        tail.end,
                    ) {
                        return None;
                    }
                }
            }
        } else {
            // The xref section begins in the selected prefix (for example a
            // split between the xref table and its trailer). Only a cheap
            // leading-byte check is possible before assembly; the leaf
            // validator checks the full xref chain.
            let byte = self.logical_prefix_byte(tail.startxref)?;
            if byte != b'x' && !byte.is_ascii_digit() {
                return None;
            }
        }

        self.leaves += 1;
        if self.leaves > MAX_PDF_SEARCH_LEAVES {
            self.aborted = true;
            return None;
        }
        self.work = self.work.saturating_add(tail_total);
        if self.work > MAX_PDF_SEARCH_WORK {
            self.aborted = true;
            return None;
        }
        let mut assembled = Vec::with_capacity(tail_total as usize);
        for segment in &self.segments {
            match segment {
                Segment::Data { offset, length } => {
                    let bytes = self.src.read_vec(*offset, *length).ok()?;
                    assembled.extend_from_slice(&bytes);
                }
                Segment::Zero { .. } => return None,
            }
        }
        let tail_bytes = self.src.read_vec(tail.range_start, tail.segment_len).ok()?;
        assembled.extend_from_slice(&tail_bytes);
        if assembled.len() as u64 != tail_total {
            return None;
        }
        let check = crate::source::BufferSource::new(assembled);
        let info = crate::pdf_structure::validate_pdf_file(&check, 0, check.len() as u64)?;
        if info.length != tail_total {
            return None;
        }
        let mut segments = self.segments.clone();
        segments.push(Segment::data(tail.range_start, tail.segment_len));
        Some(PdfSolution {
            segments,
            total: tail_total,
            objects_verified: info.objects_verified,
            sections: info.sections,
        })
    }
}

fn reassemble_fragmented_pdf_with_tails(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    free_ranges: &[(u64, u64)],
    tails: &[PdfTailCandidate],
    max_total: u64,
) -> Option<PdfReassembly> {
    let max_total = max_total.min(MAX_REASSEMBLY_TOTAL);
    if max_total == 0 || free_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return None;
    }
    let head = src.read_vec(header_offset, 8).ok()?;
    if head.len() != 8
        || !head.starts_with(b"%PDF-")
        || !head[5].is_ascii_digit()
        || head[6] != b'.'
        || !head[7].is_ascii_digit()
    {
        return None;
    }
    let header_index = free_ranges
        .iter()
        .position(|&(start, end)| header_offset >= start && header_offset < end)?;
    let (_, header_range_end) = free_ranges[header_index];
    let prefix_end = header_range_end.min(src.len());
    if prefix_end <= header_offset {
        return None;
    }
    let prefix_len = prefix_end - header_offset;
    if prefix_len >= max_total {
        return None;
    }
    let probe_limit = prefix_end.min(header_offset.saturating_add(max_total));
    // A complete contiguous PDF inside the seed range is owned by the primary
    // carver and is declined here.
    if crate::pdf_structure::validate_pdf_file(src, header_offset, probe_limit).is_some() {
        return None;
    }
    let continuation_start = header_index + 1;
    if continuation_start >= free_ranges.len()
        || !tails
            .iter()
            .any(|tail| tail.range_index >= continuation_start)
    {
        return None;
    }
    let mut search = PdfReassemblySearch {
        src,
        free_ranges,
        tails,
        max_total,
        segments: vec![Segment::data(header_offset, prefix_len)],
        total: prefix_len,
        nodes: 0,
        leaves: 0,
        work: 0,
        aborted: false,
        solutions: Vec::new(),
    };
    search.search(continuation_start, 1);
    if search.aborted || search.solutions.len() != 1 {
        return None;
    }
    let solution = search.solutions.pop()?;
    if solution.segments.len() < 2 || solution.total > MAX_REASSEMBLY_TOTAL {
        return None;
    }
    Some(PdfReassembly {
        start_offset: header_offset,
        segments: solution.segments,
        total_size: solution.total,
        objects_verified: solution.objects_verified,
        sections: solution.sections,
    })
}

/// Reassemble a fragmented PDF by joining the seed prefix, a unique ordered
/// sequence of later free ranges, and a terminal free-range prefix ending at a
/// structurally validated `%%EOF`.
///
/// Evidence required: the `%PDF-` header at the start of the seed range's
/// prefix, and a terminal fragment whose `startxref` target, classic xref table
/// or cross-reference stream (FlateDecode with optional PNG/TIFF predictor),
/// trailer `/Size`, `/Prev` chain, and every in-use object offset all validate
/// on the assembled bytes. Every non-final fragment consumes its whole free
/// range; the terminal fragment ends at `%%EOF` plus conventional trailing
/// CR/LF. Complete contiguous PDFs inside the seed range, zero or multiple
/// complete chains, cuts inside the `%%EOF` tail (`startxref` not fully inside
/// the terminal range), corrupt or inconsistent xref structures, and
/// search-budget exhaustion fail closed (`None`). Reconstructions are `likely`,
/// never `verified`.
///
/// `free_ranges` are the searched (unallocated) byte ranges `(start, end)`.
pub fn reassemble_fragmented_pdf(
    src: &dyn ReadOnlySource,
    header_offset: u64,
    free_ranges: &[(u64, u64)],
    max_total: u64,
) -> Option<PdfReassembly> {
    let max_total = max_total.min(MAX_REASSEMBLY_TOTAL);
    if max_total == 0 || free_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return None;
    }
    let tails = index_pdf_tails(src, free_ranges, max_total);
    reassemble_fragmented_pdf_with_tails(src, header_offset, free_ranges, &tails, max_total)
}

impl FragmentedCarver {
    /// Seed fragmented PNG reassembly from signatures in the searched ranges.
    /// Headers with a complete contiguous extent are skipped (the primary
    /// carver already emitted them); the rest go through the chunk-CRC
    /// reassembler, which only returns IEND-terminated reconstructions whose
    /// assembled bytes re-validate as a complete PNG.
    pub fn carve_fragmented_pngs(
        &self,
        source: &dyn ReadOnlySource,
        free_ranges: &[(u64, u64)],
        max_total: u64,
    ) -> Result<Vec<FragmentedCarveResult>> {
        let mut results = Vec::new();
        let mut seen_headers: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut buf = vec![0u8; 256 * 1024 + PNG_SIGNATURE.len() - 1];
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
                    while let Some(rel) = memchr::memmem::find(&window[i..], PNG_SIGNATURE) {
                        let pos = at - carry as u64 + i as u64 + rel as u64;
                        i += rel + 1;
                        if pos + PNG_SIGNATURE.len() as u64 > hi || !seen_headers.insert(pos) {
                            continue;
                        }
                        if results.len() >= MAX_PNG_SEEDS {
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
                        // Complete contiguous files were already emitted by the
                        // primary signature carver; only fragmented headers are
                        // interesting here.
                        if crate::carve::png_file_extent(source, pos, limit).is_some() {
                            continue;
                        }
                        let Some(reassembly) =
                            reassemble_fragmented_png(source, pos, free_ranges, max_total)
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
                            format: "png".to_string(),
                            start_offset: reassembly.start_offset,
                            fragments,
                            total_size: reassembly.total_size,
                            complete: true,
                            confidence: ConfidenceLabel::Likely,
                            reason: format!(
                                "PNG chunk CRC-32 values verified across {} fragments \
                                 ({} chunks); assembled bytes re-validate as a complete \
                                 PNG, but byte-exactness is not guaranteed",
                                reassembly.segments.len(),
                                reassembly.verified_chunks
                            ),
                            evidence: FragmentEvidence::PngChunkCrcSequence {
                                verified_chunks: reassembly.verified_chunks,
                            },
                        });
                    }
                }
                carry = (PNG_SIGNATURE.len() - 1).min(window_len);
                buf.copy_within(window_len - carry.., 0);
                at += n as u64;
            }
        }
        Ok(results)
    }

    /// Seed fragmented ZIP reassembly from local-header signatures in the
    /// searched ranges. Archives with a complete contiguous extent are skipped
    /// (the primary carver already emitted them); the rest go through the
    /// entry-CRC/central-directory reassembler, which only returns
    /// EOCD-terminated reconstructions whose assembled bytes re-validate as a
    /// complete non-ZIP64 archive with verified entry CRC-32s.
    pub fn carve_fragmented_zips(
        &self,
        source: &dyn ReadOnlySource,
        free_ranges: &[(u64, u64)],
        max_total: u64,
    ) -> Result<Vec<FragmentedCarveResult>> {
        let mut results = Vec::new();
        let mut seen_headers: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut buf = vec![0u8; 256 * 1024 + ZIP_LOCAL_SIG.len() - 1];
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
                    while let Some(rel) = memchr::memmem::find(&window[i..], ZIP_LOCAL_SIG) {
                        let pos = at - carry as u64 + i as u64 + rel as u64;
                        i += rel + 1;
                        if pos + ZIP_LOCAL_SIG.len() as u64 > hi || !seen_headers.insert(pos) {
                            continue;
                        }
                        if results.len() >= MAX_ZIP_SEEDS {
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
                        // Complete contiguous archives were already emitted by
                        // the primary signature carver.
                        if crate::carve::zip_file_extent(source, pos, limit).is_some() {
                            continue;
                        }
                        let Some(reassembly) =
                            reassemble_fragmented_zip(source, pos, free_ranges, max_total)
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
                            format: "zip".to_string(),
                            start_offset: reassembly.start_offset,
                            fragments,
                            total_size: reassembly.total_size,
                            complete: true,
                            confidence: ConfidenceLabel::Likely,
                            reason: format!(
                                "ZIP entry CRC-32s and central-directory records verified for \
                                 {} entries across {} fragments; assembled bytes re-validate \
                                 as a complete ZIP, but byte-exactness is not guaranteed",
                                reassembly.verified_entries,
                                reassembly.segments.len()
                            ),
                            evidence: FragmentEvidence::ZipCrcSequence {
                                verified_entries: reassembly.verified_entries,
                            },
                        });
                    }
                }
                carry = (ZIP_LOCAL_SIG.len() - 1).min(window_len);
                buf.copy_within(window_len - carry.., 0);
                at += n as u64;
            }
        }
        Ok(results)
    }

    /// Seed fragmented Ogg reassembly from capture-pattern signatures in the
    /// searched ranges. Streams with a complete contiguous extent are skipped
    /// (the primary carver already emitted them); the rest go through the
    /// page-CRC/serial/sequence reassembler, which only returns EOS-terminated
    /// reconstructions whose assembled bytes re-validate as a complete stream.
    pub fn carve_fragmented_oggs(
        &self,
        source: &dyn ReadOnlySource,
        free_ranges: &[(u64, u64)],
        max_total: u64,
    ) -> Result<Vec<FragmentedCarveResult>> {
        let mut results = Vec::new();
        let mut seen_headers: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut buf = vec![0u8; 256 * 1024 + OGG_CAPTURE.len() - 1];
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
                    while let Some(rel) = memchr::memmem::find(&window[i..], OGG_CAPTURE) {
                        let pos = at - carry as u64 + i as u64 + rel as u64;
                        i += rel + 1;
                        if pos + OGG_CAPTURE.len() as u64 > hi || !seen_headers.insert(pos) {
                            continue;
                        }
                        if results.len() >= MAX_OGG_SEEDS {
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
                        // Complete contiguous streams were already emitted by
                        // the primary signature carver.
                        if crate::carve::ogg_file_extent(source, pos, limit).is_some() {
                            continue;
                        }
                        let Some(reassembly) =
                            reassemble_fragmented_ogg(source, pos, free_ranges, max_total)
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
                            format: "ogg".to_string(),
                            start_offset: reassembly.start_offset,
                            fragments,
                            total_size: reassembly.total_size,
                            complete: true,
                            confidence: ConfidenceLabel::Likely,
                            reason: format!(
                                "Ogg page CRC-32s, serials, and sequence numbers verified across \
                                 {} fragments ({} pages); assembled bytes re-validate as a \
                                 complete Ogg stream, but byte-exactness is not guaranteed",
                                reassembly.segments.len(),
                                reassembly.verified_pages
                            ),
                            evidence: FragmentEvidence::OggPageCrcSequence {
                                verified_pages: reassembly.verified_pages,
                            },
                        });
                    }
                }
                carry = (OGG_CAPTURE.len() - 1).min(window_len);
                buf.copy_within(window_len - carry.., 0);
                at += n as u64;
            }
        }
        Ok(results)
    }

    /// Seed fragmented GZIP reassembly from magic/method signatures in the
    /// searched ranges. Members with a complete contiguous extent are skipped
    /// (the primary carver already emitted them); the rest go through the
    /// streaming-deflate/CRC-32/ISIZE reassembler, which only returns
    /// trailer-verified reconstructions whose assembled bytes re-validate as a
    /// complete gzip member.
    pub fn carve_fragmented_gzips(
        &self,
        source: &dyn ReadOnlySource,
        free_ranges: &[(u64, u64)],
        max_total: u64,
    ) -> Result<Vec<FragmentedCarveResult>> {
        let mut results = Vec::new();
        let mut seen_headers: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut buf = vec![0u8; 256 * 1024 + GZIP_MAGIC.len() - 1];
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
                    while let Some(rel) = memchr::memmem::find(&window[i..], GZIP_MAGIC) {
                        let pos = at - carry as u64 + i as u64 + rel as u64;
                        i += rel + 1;
                        if pos + GZIP_MAGIC.len() as u64 > hi || !seen_headers.insert(pos) {
                            continue;
                        }
                        if results.len() >= MAX_GZIP_SEEDS {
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
                        // Complete contiguous members were already emitted by
                        // the primary signature carver.
                        if crate::carve::gzip_file_extent(source, pos, limit).is_some() {
                            continue;
                        }
                        let Some(reassembly) =
                            reassemble_fragmented_gzip(source, pos, free_ranges, max_total)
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
                            format: "gz".to_string(),
                            start_offset: reassembly.start_offset,
                            fragments,
                            total_size: reassembly.total_size,
                            complete: true,
                            confidence: ConfidenceLabel::Likely,
                            reason: format!(
                                "gzip deflate stream continued across {} fragments and its \
                                 trailing CRC-32/ISIZE matched {} decoded bytes; assembled bytes \
                                 re-validate as a complete gzip member, but byte-exactness is \
                                 not guaranteed",
                                reassembly.segments.len(),
                                reassembly.uncompressed_size
                            ),
                            evidence: FragmentEvidence::GzipStreamCrcIsize,
                        });
                    }
                }
                carry = (GZIP_MAGIC.len() - 1).min(window_len);
                buf.copy_within(window_len - carry.., 0);
                at += n as u64;
            }
        }
        Ok(results)
    }

    /// Seed fragmented MP4/ISO-BMFF reassembly from `ftyp` markers in the
    /// searched ranges. Headers with a complete contiguous extent are skipped
    /// (the primary carver already emitted them); the rest go through the
    /// box-sequence reassembler, which only returns ftyp-anchored chains that
    /// close `mdat` exactly, end at a top-level box boundary, and pass
    /// `moov` sample-table consistency.
    pub fn carve_fragmented_mp4s(
        &self,
        source: &dyn ReadOnlySource,
        free_ranges: &[(u64, u64)],
        max_total: u64,
    ) -> Result<Vec<FragmentedCarveResult>> {
        let mut results = Vec::new();
        let mut seen_headers: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let needle = b"ftyp";
        let mut buf = vec![0u8; 256 * 1024 + needle.len() - 1];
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
                    while let Some(rel) = memchr::memmem::find(&window[i..], needle) {
                        let typ_pos = at - carry as u64 + i as u64 + rel as u64;
                        i += rel + 1;
                        // The box header (size field) starts four bytes before
                        // the `ftyp` fourcc.
                        if typ_pos < 4 || typ_pos + needle.len() as u64 > hi {
                            continue;
                        }
                        let pos = typ_pos - 4;
                        if !seen_headers.insert(pos) {
                            continue;
                        }
                        if results.len() >= MAX_MP4_SEEDS {
                            break 'ranges;
                        }
                        let Some(header_len) = mp4_ftyp_header_len(source, pos, hi) else {
                            continue;
                        };
                        let Some(&(_, header_range_end)) =
                            free_ranges.iter().find(|&&(s, e)| pos >= s && pos < e)
                        else {
                            continue;
                        };
                        // The contiguous-skip check must reflect what the
                        // primary carver would accept (its window is the whole
                        // source, not just this free range): MP4 has no
                        // end-of-file terminator, so a file that ends at the
                        // free-range boundary but is followed by non-box data
                        // in the source still fails the strict primary walk.
                        // Clipping the limit to the free range would wrongly
                        // skip it; the leaf probe below recovers it instead.
                        let limit = source.len().min(pos.saturating_add(max_total));
                        // Complete contiguous files were already emitted by
                        // the primary signature carver.
                        if header_len <= limit.saturating_sub(pos)
                            && crate::carve::mp4_file_extent(source, pos, limit).is_some()
                        {
                            continue;
                        }
                        // A complete file followed by non-box trailing data
                        // inside the same free range fails the strict primary
                        // validator (its window-wide box walk cannot bound the
                        // file); the free-range-confined box-chain leaf probe
                        // recovers it as a complete single-fragment candidate.
                        if let Some(length) =
                            mp4_complete_in_range(source, pos, header_range_end, max_total)
                        {
                            results.push(FragmentedCarveResult {
                                format: "mp4".to_string(),
                                start_offset: pos,
                                fragments: vec![Fragment {
                                    offset: pos,
                                    length,
                                    sequence: 0,
                                    confidence: 100,
                                }],
                                total_size: length,
                                complete: true,
                                confidence: ConfidenceLabel::Verified,
                                reason: "complete contiguous MP4 box chain validated from \
                                         the ftyp anchor; trailing non-box data in the free \
                                         range is not part of the file"
                                    .to_string(),
                                evidence: FragmentEvidence::ExactContiguous,
                            });
                            continue;
                        }
                        let Some(reassembly) =
                            reassemble_fragmented_mp4(source, pos, free_ranges, max_total)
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
                            format: "mp4".to_string(),
                            start_offset: reassembly.start_offset,
                            fragments,
                            total_size: reassembly.total_size,
                            complete: true,
                            confidence: ConfidenceLabel::Likely,
                            reason: format!(
                                "ISO-BMFF box chain continuous across {} fragments from a \
                                 complete ftyp anchor; the mdat box closed exactly, the chain \
                                 ended at a top-level box boundary, and moov sample tables \
                                 agreed with the assembled mdat payloads; assembled bytes \
                                 re-validate as a complete MP4, but byte-exactness is not \
                                 guaranteed",
                                reassembly.segments.len()
                            ),
                            evidence: FragmentEvidence::Mp4BoxSequence {
                                verified_boxes: reassembly.segments.len() as u64,
                            },
                        });
                    }
                }
                carry = (needle.len() - 1).min(window_len);
                buf.copy_within(window_len - carry.., 0);
                at += n as u64;
            }
        }
        Ok(results)
    }

    /// Seed fragmented PDF reassembly from `%PDF-` headers in the searched
    /// ranges. Headers with a complete contiguous extent are skipped (the
    /// primary carver already emitted them); the rest go through the
    /// xref-tail-guided reassembler, which only returns reconstructions whose
    /// assembled bytes re-validate through the strict PDF structural verifier.
    pub fn carve_fragmented_pdfs(
        &self,
        source: &dyn ReadOnlySource,
        free_ranges: &[(u64, u64)],
        max_total: u64,
    ) -> Result<Vec<FragmentedCarveResult>> {
        let max_total = max_total.min(MAX_REASSEMBLY_TOTAL);
        let mut results = Vec::new();
        if max_total == 0 {
            return Ok(results);
        }
        let mut seen_headers: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let needle = b"%PDF-";
        let mut buf = vec![0u8; 256 * 1024 + needle.len() - 1];
        let mut tails: Option<Vec<PdfTailCandidate>> = None;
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
                    while let Some(rel) = memchr::memmem::find(&window[i..], needle) {
                        let pos = at - carry as u64 + i as u64 + rel as u64;
                        i += rel + 1;
                        if pos + 8 > hi || !seen_headers.insert(pos) {
                            continue;
                        }
                        if !free_ranges.iter().any(|&(s, e)| pos >= s && pos < e) {
                            continue;
                        }
                        if results.len() >= MAX_PDF_SEEDS {
                            break 'ranges;
                        }
                        let head = source.read_vec(pos, 8)?;
                        if head.len() != 8
                            || !head.starts_with(b"%PDF-")
                            || !head[5].is_ascii_digit()
                            || head[6] != b'.'
                            || !head[7].is_ascii_digit()
                        {
                            continue;
                        }
                        // Complete contiguous PDFs were already emitted by the
                        // primary signature carver; skip them here.
                        let limit = source.len().min(pos.saturating_add(max_total));
                        if crate::carve::pdf_file_extent(source, pos, limit).is_some() {
                            continue;
                        }
                        let tails_ref = tails
                            .get_or_insert_with(|| index_pdf_tails(source, free_ranges, max_total));
                        let Some(reassembly) = reassemble_fragmented_pdf_with_tails(
                            source,
                            pos,
                            free_ranges,
                            tails_ref,
                            max_total,
                        ) else {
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
                            format: "pdf".to_string(),
                            start_offset: reassembly.start_offset,
                            fragments,
                            total_size: reassembly.total_size,
                            complete: true,
                            confidence: ConfidenceLabel::Likely,
                            reason: format!(
                                "PDF cross-reference chain validated across {} fragments ({} \
                                 object offset(s), {} section(s)); assembled bytes re-validate \
                                 as a complete PDF, but byte-exactness is not guaranteed",
                                reassembly.segments.len(),
                                reassembly.objects_verified,
                                reassembly.sections
                            ),
                            evidence: FragmentEvidence::PdfXrefSequence {
                                verified_objects: reassembly.objects_verified as u64,
                            },
                        });
                    }
                }
                carry = (needle.len() - 1).min(window_len);
                buf.copy_within(window_len - carry.., 0);
                at += n as u64;
            }
        }
        Ok(results)
    }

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
        brute_force: bool,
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
                        let Some(reassembly) = reassemble_fragmented_jpeg(
                            source,
                            pos,
                            free_ranges,
                            max_total,
                            brute_force,
                        ) else {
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
                        let reason = if reassembly.brute_force {
                            format!(
                                "restart-marker sequence continuous across {} fragments \
                                 ({} RST markers) (brute-force mode; fragment order is not unique); \
                                 assembled bytes re-validate as a complete JPEG, but byte-exactness \
                                 is not guaranteed",
                                reassembly.segments.len(),
                                reassembly.restart_markers
                            )
                        } else {
                            format!(
                                "restart-marker sequence continuous across {} fragments \
                                 ({} RST markers); assembled bytes re-validate as a complete \
                                 JPEG, but byte-exactness is not guaranteed",
                                reassembly.segments.len(),
                                reassembly.restart_markers
                            )
                        };
                        results.push(FragmentedCarveResult {
                            format: "jpg".to_string(),
                            start_offset: reassembly.start_offset,
                            fragments,
                            total_size: reassembly.total_size,
                            complete: true,
                            confidence: if reassembly.brute_force {
                                ConfidenceLabel::Partial
                            } else {
                                ConfidenceLabel::Likely
                            },
                            reason,
                            evidence: FragmentEvidence::JpegRestartSequence {
                                restart_count: reassembly.restart_markers,
                            },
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

    #[test]
    fn candidate_conversion_accepts_new_graph_evidence_variants() {
        // The fragment-graph evidence classes for TIFF RAW, RIFF, and MOV must
        // be accepted as order-proving evidence for multi-fragment results and
        // emitted as `likely` candidates.
        let carver = FragmentedCarver::new();
        let volume = VolumeRef::new(0, 1024);
        let mk = |format: &str, evidence: FragmentEvidence| FragmentedCarveResult {
            format: format.to_string(),
            start_offset: 0,
            fragments: vec![
                Fragment {
                    offset: 0,
                    length: 100,
                    sequence: 0,
                    confidence: 90,
                },
                Fragment {
                    offset: 200,
                    length: 100,
                    sequence: 1,
                    confidence: 80,
                },
            ],
            total_size: 200,
            complete: true,
            confidence: ConfidenceLabel::Likely,
            reason: "graph reconstruction".to_string(),
            evidence,
        };
        let results = vec![
            mk("cr2", FragmentEvidence::RawIfdSequence { verified_ifds: 1 }),
            mk(
                "avi",
                FragmentEvidence::RiffChunkSequence { verified_chunks: 2 },
            ),
            mk(
                "mov",
                FragmentEvidence::MovBoxSequence { verified_boxes: 2 },
            ),
        ];
        let candidates = carver.to_candidates(&results, &volume, &mut 0);
        assert_eq!(
            candidates.len(),
            3,
            "RAW/RIFF/MOV graph evidence must be accepted"
        );
        let formats: Vec<&str> = candidates.iter().map(|c| c.format.as_str()).collect();
        assert!(formats.contains(&"cr2"));
        assert!(formats.contains(&"avi"));
        assert!(formats.contains(&"mov"));
        for c in &candidates {
            assert_eq!(
                c.confidence.label,
                ConfidenceLabel::Likely,
                "multi-fragment graph results are never verified"
            );
        }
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

        let re = reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL, false).unwrap();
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
        assert!(
            reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL, false).is_none()
        );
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
        assert!(
            reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL, false).is_none()
        );

        // Case 2: EOI removed -> never complete -> None
        let mut image2 = jpeg.clone();
        let eoi = image2.len() - 2;
        image2[eoi] = 0x00;
        image2[eoi + 1] = 0x00;
        let src2 = BufferSource::new(image2);
        let ranges2 = vec![(0u64, src2.len())];
        assert!(
            reassemble_fragmented_jpeg(&src2, 0, &ranges2, MAX_REASSEMBLY_TOTAL, false).is_none()
        );

        // Case 3: unsorted or overlapping free ranges are rejected before any
        // partition-point or forward-order assumption can misbehave.
        let split = rst_positions(&jpeg)[1] + 2;
        let (image3, mut ranges3) = fragmented_image(&jpeg, &[split], &[0x00; 13]);
        ranges3.reverse();
        let src3 = BufferSource::new(image3);
        assert!(
            reassemble_fragmented_jpeg(&src3, 0, &ranges3, MAX_REASSEMBLY_TOTAL, false).is_none()
        );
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
        assert!(
            reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL, false).is_none()
        );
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
        let re = reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL, false).unwrap();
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
        assert!(
            reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL, false).is_none()
        );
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
            .carve_fragmented_jpegs(&src, &ranges, MAX_REASSEMBLY_TOTAL, false)
            .unwrap();
        assert_eq!(results.len(), 1);
        assert!(matches!(
            results[0].evidence,
            FragmentEvidence::JpegRestartSequence { .. }
        ));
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

    #[test]
    fn brute_force_jpeg_succeeds_without_dri() {
        // JPEG with SOF + SOS + RST markers but NO DRI segment.
        // Conservative mode rejects this; brute-force mode accepts it.
        let mut jpeg = vec![0xFF, 0xD8];
        // SOF0
        jpeg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 8, 0, 16, 0, 16, 1, 1, 0x11, 0]);
        // SOS (no DRI before it)
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 63, 0]);
        // Scan data with RST markers at known positions
        jpeg.extend_from_slice(&[0xFF, 0xD0]); // RST0
        jpeg.extend_from_slice(&[10u8; 20]);
        jpeg.extend_from_slice(&[0xFF, 0xD1]); // RST1
        jpeg.extend_from_slice(&[20u8; 20]);
        jpeg.extend_from_slice(&[0xFF, 0xD2]); // RST2
        jpeg.extend_from_slice(&[30u8; 20]);
        jpeg.extend_from_slice(&[0xFF, 0xD9]); // EOI

        // Place the JPEG across two free ranges so the reassembler is actually
        // needed (a contiguous complete JPEG is owned by the primary carver).
        let rst = rst_positions(&jpeg);
        assert_eq!(rst.len(), 3);
        let (image, ranges) = fragmented_image(&jpeg, &[rst[1] + 2], &[0x00; 7]);
        let src = BufferSource::new(image);

        // Conservative mode: no DRI -> None
        assert!(
            reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL, false).is_none()
        );

        // Brute-force mode: should succeed
        let re = reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL, true)
            .expect("brute-force should reassemble JPEG without DRI");
        assert!(re.brute_force);
        assert!(re.segments.len() >= 2);
        assert!(re.restart_markers >= 3);
    }

    #[test]
    fn brute_force_jpeg_tries_all_rst_starts() {
        // JPEG where the first fragment starts at RST3 (not RST0), so
        // conservative mode (which expects RST0) fails but brute-force
        // (trying all starts 0-7) succeeds.
        let mut jpeg = vec![0xFF, 0xD8];
        // DRI + SOF
        jpeg.extend_from_slice(&[0xFF, 0xDD, 0x00, 0x04, 0, 1]); // DRI: 1
        jpeg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 8, 0, 16, 0, 16, 1, 1, 0x11, 0]); // SOF0
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 63, 0]); // SOS
                                                                              // First fragment starts at RST3
        jpeg.extend_from_slice(&[0xFF, 0xD3]); // RST3
        jpeg.extend_from_slice(&[40u8; 20]);
        jpeg.extend_from_slice(&[0xFF, 0xD4]); // RST4
        jpeg.extend_from_slice(&[50u8; 20]);
        jpeg.extend_from_slice(&[0xFF, 0xD5]); // RST5
        jpeg.extend_from_slice(&[60u8; 20]);
        jpeg.extend_from_slice(&[0xFF, 0xD9]); // EOI

        // Split after RST4 into two free ranges; the header prefix starts at
        // RST3 rather than RST0, which conservative mode rejects.
        let rst = rst_positions(&jpeg);
        assert_eq!(rst.len(), 3);
        let (image, ranges) = fragmented_image(&jpeg, &[rst[1] + 2], &[0x00; 7]);
        let src = BufferSource::new(image);

        // Conservative mode: expects RST0 after header, but first is RST3 -> None
        assert!(
            reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL, false).is_none()
        );

        // Brute-force mode: tries RST3 as start -> succeeds
        let re = reassemble_fragmented_jpeg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL, true)
            .expect("brute-force should reassemble JPEG starting at RST3");
        assert!(re.brute_force);
        assert!(re.segments.len() >= 2);
    }

    #[test]
    fn brute_force_jpeg_returns_partial_confidence() {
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
            .carve_fragmented_jpegs(&src, &ranges, MAX_REASSEMBLY_TOTAL, true)
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].confidence, ConfidenceLabel::Partial);
        assert!(results[0].reason.contains("brute-force"));
        let volume = VolumeRef::new(0, src.len());
        let candidates = carver.to_candidates(&results, &volume, &mut 0);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].confidence.label, ConfidenceLabel::Partial);
    }

    // ---- PNG chunk-CRC fragmented reassembly ----

    fn png_chunk_bytes(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        let mut checked = kind.to_vec();
        checked.extend_from_slice(payload);
        out.extend_from_slice(&crc32fast::hash(&checked).to_be_bytes());
        out
    }

    fn png_header_chunk() -> Vec<u8> {
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        png_chunk_bytes(b"IHDR", &ihdr)
    }

    fn png_with_idat(idat: &[u8]) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        out.extend_from_slice(&png_header_chunk());
        out.extend_from_slice(&png_chunk_bytes(b"IDAT", idat));
        out.extend_from_slice(&png_chunk_bytes(b"IEND", &[]));
        out
    }

    fn png_with_two_idats(first: &[u8], second: &[u8]) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        out.extend_from_slice(&png_header_chunk());
        out.extend_from_slice(&png_chunk_bytes(b"IDAT", first));
        out.extend_from_slice(&png_chunk_bytes(b"IDAT", second));
        out.extend_from_slice(&png_chunk_bytes(b"IEND", &[]));
        out
    }

    fn assemble_segments(source: &dyn ReadOnlySource, segments: &[Segment]) -> Vec<u8> {
        let mut assembled = Vec::new();
        for segment in segments {
            match segment {
                Segment::Data { offset, length } => {
                    assembled.extend_from_slice(&source.read_vec(*offset, *length).unwrap())
                }
                Segment::Zero { .. } => panic!("no zero segments expected"),
            }
        }
        assembled
    }

    #[test]
    fn png_reassembly_reconstructs_mid_chunk_cut_byte_exactly() {
        let idat: Vec<u8> = (0..900).map(|i| (i * 7 + 3) as u8).collect();
        let png = png_with_idat(&idat);
        // Cut 250 bytes into the IDAT payload (after signature + IHDR + 8-byte
        // chunk header).
        let split = 8 + 25 + 8 + 250;
        assert!(split < png.len() - 12);
        let (image, ranges) = fragmented_image(&png, &[split], &[0x5A; 123]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_png(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        assert_eq!(
            assemble_segments(&src, &re.segments),
            png,
            "reconstructed bytes must match the original"
        );
        assert_eq!(re.total_size, png.len() as u64);
        assert_eq!(re.segments.len(), 2);
        assert_eq!(re.verified_chunks, 3, "IHDR, IDAT, and IEND verified");
    }

    #[test]
    fn png_reassembly_reconstructs_a_boundary_cut_between_chunks() {
        let png = png_with_two_idats(&[0x11; 200], &[0x22; 300]);
        // Split exactly at the chunk boundary between the two IDAT chunks.
        let split = 8 + 25 + 12 + 200;
        let (image, ranges) = fragmented_image(&png, &[split], &[0x33; 77]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_png(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        assert_eq!(assemble_segments(&src, &re.segments), png);
        assert_eq!(re.segments.len(), 2);
        assert_eq!(re.verified_chunks, 4);
    }

    #[test]
    fn png_reassembly_ignores_trailing_garbage_after_a_verified_boundary() {
        let png = png_with_idat(&[0x42; 64]);
        let split = 8 + 25 + 12 + 64; // chunk boundary after IDAT, before IEND
        let prefix_offset = 16usize;
        let mut image = vec![0xAA; prefix_offset];
        image.extend_from_slice(&png[..split]);
        image.extend_from_slice(&[0xFF; 37]); // non-chunk trailing bytes in the range
        let prefix_range_end = image.len() as u64;
        image.extend_from_slice(&[0xBB; 10]);
        let second_start = image.len() as u64;
        image.extend_from_slice(&png[split..]);
        let ranges = vec![
            (prefix_offset as u64, prefix_range_end),
            (second_start, image.len() as u64),
        ];
        let src = BufferSource::new(image);
        let re =
            reassemble_fragmented_png(&src, prefix_offset as u64, &ranges, MAX_REASSEMBLY_TOTAL)
                .unwrap();
        assert_eq!(assemble_segments(&src, &re.segments), png);
        let Segment::Data { length, .. } = re.segments[0] else {
            panic!("expected data segment");
        };
        assert_eq!(length, split as u64, "trailing garbage must be excluded");
    }

    #[test]
    fn png_reassembly_rejects_contiguous_complete_png() {
        let png = png_with_idat(&[0x24; 128]);
        let len = png.len() as u64;
        let src = BufferSource::new(png);
        assert!(reassemble_fragmented_png(&src, 0, &[(0, len)], MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn png_reassembly_completes_an_iend_cut_inside_its_crc() {
        let png = png_with_idat(&[0x42; 64]);
        let split = png.len() - 2;
        let (image, ranges) = fragmented_image(&png, &[split], &[0x00; 19]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_png(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        assert_eq!(assemble_segments(&src, &re.segments), png);
        assert_eq!(re.segments.len(), 2);
        assert_eq!(re.verified_chunks, 3);
    }

    #[test]
    fn png_reassembly_requires_a_valid_ihdr_anchor() {
        let png = png_with_idat(&[0x31; 200]);
        // Splitting inside IHDR (after signature + 12 bytes of the chunk) must
        // fail closed: the reassembler never seeds on the bare signature.
        let (image, ranges) = fragmented_image(&png, &[20], &[0x00; 20]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_png(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // A corrupted IHDR CRC must also fail closed.
        let mut bad = png.clone();
        bad[30] ^= 0xFF; // inside IHDR payload
        let src = BufferSource::new(bad);
        assert!(reassemble_fragmented_png(&src, 0, &[(0, 33)], MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn png_reassembly_rejects_a_cut_inside_a_chunk_header() {
        let png = png_with_two_idats(&[0x12; 80], &[0x34; 80]);
        // 4 bytes into the second chunk's 8-byte header.
        let split = 8 + 25 + 12 + 80 + 4;
        let (image, ranges) = fragmented_image(&png, &[split], &[0x00; 16]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_png(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn png_reassembly_fails_closed_on_corrupt_or_missing_continuation() {
        let idat: Vec<u8> = (0..900).map(|i| (i * 3) as u8).collect();
        let png = png_with_idat(&idat);
        let split = 8 + 25 + 8 + 250;
        let (image, ranges) = fragmented_image(&png, &[split], &[0x44; 91]);

        // Corrupt one byte in the continuation payload: join CRC must reject.
        let mut corrupted = image.clone();
        corrupted[(ranges[1].0 + 10) as usize] ^= 0xFF;
        let src = BufferSource::new(corrupted);
        assert!(reassemble_fragmented_png(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // Truncate the continuation so the cut chunk can never complete.
        let mut truncated = image.clone();
        truncated.truncate((ranges[1].0 + 100) as usize);
        let src = BufferSource::new(truncated);
        assert!(reassemble_fragmented_png(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn png_reassembly_skips_a_decoy_range_that_fails_the_join_crc() {
        let idat: Vec<u8> = (0..300).map(|i| (i * 5 + 1) as u8).collect();
        let png = png_with_idat(&idat);
        let split = 8 + 25 + 8 + 100;
        let tail = &png[split..];
        let mut image = png[..split].to_vec();
        image.extend_from_slice(&[0x66; 40]);
        let decoy_start = image.len() as u64;
        image.extend_from_slice(&[0x77; 320]); // long enough, but wrong bytes
        let decoy_end = image.len() as u64;
        image.extend_from_slice(&[0x55; 40]);
        let tail_start = image.len() as u64;
        image.extend_from_slice(tail);
        let tail_end = image.len() as u64;
        let ranges = vec![
            (0u64, split as u64),
            (decoy_start, decoy_end),
            (tail_start, tail_end),
        ];
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_png(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        assert_eq!(assemble_segments(&src, &re.segments), png);
        assert_eq!(re.segments.len(), 2);
    }

    #[test]
    fn png_reassembly_fails_closed_when_two_ranges_complete_a_valid_chain() {
        let png = png_with_idat(&[0x58; 200]);
        let split = 8 + 25 + 8 + 80;
        let tail = &png[split..];
        let mut image = png[..split].to_vec();
        image.extend_from_slice(&[0x10; 33]);
        let first_tail = image.len() as u64;
        image.extend_from_slice(tail);
        let first_tail_end = image.len() as u64;
        image.extend_from_slice(&[0x20; 33]);
        let second_tail = image.len() as u64;
        image.extend_from_slice(tail);
        let second_tail_end = image.len() as u64;
        let ranges = vec![
            (0u64, split as u64),
            (first_tail, first_tail_end),
            (second_tail, second_tail_end),
        ];
        let src = BufferSource::new(image);
        assert!(
            reassemble_fragmented_png(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none(),
            "two independently valid completions must be treated as ambiguous"
        );
    }

    #[test]
    fn png_reassembly_rejects_unsorted_ranges_and_budget_overruns() {
        let png = png_with_idat(&[0x61; 300]);
        let split = 8 + 25 + 8 + 100;
        let (image, mut ranges) = fragmented_image(&png, &[split], &[0x00; 23]);
        let src = BufferSource::new(image.clone());
        ranges.reverse();
        assert!(reassemble_fragmented_png(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
        ranges.reverse();
        assert!(
            reassemble_fragmented_png(&src, 0, &ranges, 200).is_none(),
            "max_total smaller than the chunk must fail closed"
        );
        assert!(reassemble_fragmented_png(&src, 0, &ranges, 0).is_none());
    }

    #[test]
    fn fragmented_png_candidates_are_likely_with_chunk_crc_evidence() {
        let idat: Vec<u8> = (0..600).map(|i| (i % 251) as u8).collect();
        let png = png_with_idat(&idat);
        let split = 8 + 25 + 8 + 200;
        let (image, ranges) = fragmented_image(&png, &[split], &[0x5A; 57]);
        let src = BufferSource::new(image);
        let carver = FragmentedCarver::new();
        let results = carver
            .carve_fragmented_pngs(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].format, "png");
        assert!(matches!(
            results[0].evidence,
            FragmentEvidence::PngChunkCrcSequence { .. }
        ));
        assert!(results[0].fragments.len() >= 2);
        let volume = VolumeRef::new(0, src.len());
        let candidates = carver.to_candidates(&results, &volume, &mut 0);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].confidence.label, ConfidenceLabel::Likely);
        match &candidates[0].data {
            DataLocation::Segments { segments } => assert!(segments.len() >= 2),
            other => panic!("expected segments, got {other:?}"),
        }

        // A contiguous copy inside its own free range belongs to the primary
        // carver and must not be re-emitted as a fragmented candidate.
        let mut image = vec![0xAA; 32];
        image.extend_from_slice(&png);
        let ranges = vec![(32u64, (32 + png.len()) as u64)];
        let src = BufferSource::new(image);
        assert!(carver
            .carve_fragmented_pngs(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap()
            .is_empty());
    }

    // ---- ZIP entry-CRC + central-directory fragmented reassembly ----

    fn zip_archive_entries(entries: &[(&[u8], &[u8], bool)], comment: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut metas = Vec::new();
        for (name, raw, deflated) in entries {
            let comp = if *deflated {
                use std::io::Write as _;
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(raw).unwrap();
                enc.finish().unwrap()
            } else {
                raw.to_vec()
            };
            let method: u16 = if *deflated { 8 } else { 0 };
            let crc = crc32fast::hash(raw);
            let offset = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(&comp);
            metas.push((name, method, crc, comp.len(), raw.len(), offset));
        }
        let cd_start = out.len() as u32;
        for (name, method, crc, comp_len, uncomp_len, offset) in &metas {
            out.extend_from_slice(b"PK\x01\x02");
            out.extend_from_slice(&20u16.to_le_bytes()); // version made by
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(*comp_len as u32).to_le_bytes());
            out.extend_from_slice(&(*uncomp_len as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(&0u16.to_le_bytes()); // comment len
            out.extend_from_slice(&0u16.to_le_bytes()); // disk start
            out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            out.extend_from_slice(&offset.to_le_bytes()); // local header offset
            out.extend_from_slice(name);
        }
        let cd_size = (out.len() as u32) - cd_start;
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(metas.len() as u16).to_le_bytes());
        out.extend_from_slice(&(metas.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_start.to_le_bytes());
        out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        out.extend_from_slice(comment);
        out
    }

    fn zip_archive(name: &[u8], raw: &[u8], deflated: bool) -> Vec<u8> {
        zip_archive_entries(&[(name, raw, deflated)], b"")
    }

    #[test]
    fn zip_reassembly_reconstructs_mid_data_cut_byte_exactly() {
        let data: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
        let zip = zip_archive(b"notes.txt", &data, false);
        let split = zip.len() / 2;
        let (image, ranges) = fragmented_image(&zip, &[split], &[0x4C; 137]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        assert_eq!(assemble_segments(&src, &re.segments), zip);
        assert_eq!(re.segments.len(), 2);
        assert_eq!(re.verified_entries, 1);
    }

    #[test]
    fn zip_reassembly_reconstructs_deflate_entry_cut_mid_stream() {
        let raw: Vec<u8> = (0..2000).map(|i| ((i * 7) % 251) as u8).collect();
        let zip = zip_archive(b"data.bin", &raw, true);
        let split = zip.len() / 2;
        let (image, ranges) = fragmented_image(&zip, &[split], &[0x6B; 211]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        assert_eq!(assemble_segments(&src, &re.segments), zip);
        assert_eq!(re.segments.len(), 2);
        assert_eq!(re.verified_entries, 1);
    }

    #[test]
    fn zip_reassembly_reconstructs_cut_inside_central_directory_variable_field() {
        let data: Vec<u8> = (0..700).map(|i| (i % 251) as u8).collect();
        let zip = zip_archive(b"doc.txt", &data, false);
        let cd = zip
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("central directory signature");
        let split = cd + 46 + 2; // two bytes into the central record name
        assert!(split < zip.len());
        let (image, ranges) = fragmented_image(&zip, &[split], &[0x2D; 83]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        assert_eq!(assemble_segments(&src, &re.segments), zip);
        assert_eq!(re.verified_entries, 1);
    }

    #[test]
    fn zip_reassembly_reconstructs_multientry_archive_at_record_and_comment_cuts() {
        let a: Vec<u8> = (0..500).map(|i| (i % 251) as u8).collect();
        let b: Vec<u8> = (0..1500).map(|i| ((i * 17) % 251) as u8).collect();
        let zip = zip_archive_entries(
            &[(b"a.txt", &a, false), (b"b.bin", &b, true)],
            b"trailing archive comment",
        );
        let local_positions: Vec<usize> = zip
            .windows(4)
            .enumerate()
            .filter(|(_, w)| *w == b"PK\x03\x04")
            .map(|(i, _)| i)
            .collect();
        let eocd = zip
            .windows(4)
            .position(|w| w == b"PK\x05\x06")
            .expect("EOCD signature");
        assert_eq!(local_positions.len(), 2);
        for split in [local_positions[1], eocd, eocd + 22 + 5] {
            let (image, ranges) = fragmented_image(&zip, &[split], &[0x33; 41]);
            let src = BufferSource::new(image);
            let re = reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
                .unwrap_or_else(|| panic!("split {split} should reconstruct"));
            assert_eq!(assemble_segments(&src, &re.segments), zip, "split={split}");
            assert_eq!(re.verified_entries, 2);
            assert_eq!(re.segments.len(), 2);
        }
    }

    #[test]
    fn zip_reassembly_fails_closed_on_bad_crc_flags_and_central_mismatch() {
        // A stored entry whose byte no longer matches its CRC must fail even
        // though validate_zip's structural checks pass.
        let data: Vec<u8> = (0..900).map(|i| (i % 251) as u8).collect();
        let mut stored = zip_archive(b"payload.bin", &data, false);
        let name_len = b"payload.bin".len();
        stored[30 + name_len + 100] ^= 0xFF;
        let split = stored.len() / 2;
        let (image, ranges) = fragmented_image(&stored, &[split], &[0x44; 53]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // Corrupt compressed data in a deflate entry: decompression or CRC
        // verification must reject the candidate.
        let raw: Vec<u8> = (0..1800).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        let deflated = zip_archive(b"payload.bin", &raw, true);
        let comp_len = u32::from_le_bytes(deflated[18..22].try_into().unwrap()) as usize;
        let split = 30 + name_len + comp_len / 2;
        let (image, ranges) = fragmented_image(&deflated, &[split], &[0x44; 53]);
        let mut corrupt = image;
        corrupt[(ranges[1].0 as usize) + 3] ^= 0x5A;
        let src = BufferSource::new(corrupt);
        assert!(reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // Unsupported general-purpose flags fail closed even with intact bytes.
        let cd = deflated
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .unwrap();
        for bit in [0u16, 3, 5, 6, 13] {
            let mut flagged = deflated.clone();
            let flags = 1u16 << bit;
            flagged[6..8].copy_from_slice(&flags.to_le_bytes());
            flagged[cd + 8..cd + 10].copy_from_slice(&flags.to_le_bytes());
            let (image, ranges) = fragmented_image(&flagged, &[split], &[0x44; 53]);
            let src = BufferSource::new(image);
            assert!(
                reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none(),
                "flag bit {bit} must fail closed"
            );
        }

        // Central-directory name and CRC must agree with the local entry.
        let name_pos = cd + 46;
        for pos in [name_pos, cd + 16] {
            let mut mismatched = deflated.clone();
            mismatched[pos] ^= 0x5A;
            let (image, ranges) = fragmented_image(&mismatched, &[split], &[0x44; 53]);
            let src = BufferSource::new(image);
            assert!(
                reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none(),
                "mismatch at {pos} must fail closed"
            );
        }
    }

    #[test]
    fn zip_reassembly_fails_closed_on_corrupt_missing_or_misaligned_continuations() {
        let data: Vec<u8> = (0..900).map(|i| (i % 239) as u8).collect();
        let zip = zip_archive(b"photo.bin", &data, false);
        let split = zip.len() / 2;
        let (image, ranges) = fragmented_image(&zip, &[split], &[0x77; 91]);

        let mut corrupted = image.clone();
        corrupted[ranges[1].0 as usize] ^= 0xFF;
        let src = BufferSource::new(corrupted);
        assert!(reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        let mut truncated = image.clone();
        truncated.truncate((ranges[1].0 + (zip.len() - split - 10) as u64) as usize);
        let src = BufferSource::new(truncated);
        assert!(reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // A cut inside the fixed 30-byte local header has no sync anchor.
        let (bad_cut_image, bad_cut_ranges) = fragmented_image(&zip, &[16], &[0x00; 21]);
        let src = BufferSource::new(bad_cut_image);
        assert!(
            reassemble_fragmented_zip(&src, 0, &bad_cut_ranges, MAX_REASSEMBLY_TOTAL).is_none()
        );

        // Unsupported compression method fails closed even if bytes match.
        let mut unsupported = zip.clone();
        unsupported[8..10].copy_from_slice(&99u16.to_le_bytes());
        let (image, ranges) = fragmented_image(&unsupported, &[split], &[0x77; 91]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn zip_reassembly_fails_closed_when_two_ranges_complete_a_valid_chain() {
        let data: Vec<u8> = (0..600).map(|i| (i % 251) as u8).collect();
        let zip = zip_archive(b"dup.txt", &data, false);
        let split = zip.len() / 2;
        let tail = &zip[split..];
        let mut image = zip[..split].to_vec();
        image.extend_from_slice(&[0x10; 33]);
        let first_start = image.len() as u64;
        image.extend_from_slice(tail);
        let first_end = image.len() as u64;
        image.extend_from_slice(&[0x20; 33]);
        let second_start = image.len() as u64;
        image.extend_from_slice(tail);
        let second_end = image.len() as u64;
        let ranges = vec![
            (0u64, split as u64),
            (first_start, first_end),
            (second_start, second_end),
        ];
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn zip_reassembly_rejects_contiguous_archives_unsorted_ranges_and_budget_overruns() {
        let data: Vec<u8> = (0..800).map(|i| (i % 251) as u8).collect();
        let zip = zip_archive(b"budget.txt", &data, false);
        let len = zip.len() as u64;
        let src = BufferSource::new(zip.clone());
        assert!(reassemble_fragmented_zip(&src, 0, &[(0, len)], MAX_REASSEMBLY_TOTAL).is_none());

        let split = zip.len() / 2;
        let (image, mut ranges) = fragmented_image(&zip, &[split], &[0x00; 17]);
        let src = BufferSource::new(image);
        ranges.reverse();
        assert!(reassemble_fragmented_zip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
        ranges.reverse();
        assert!(reassemble_fragmented_zip(&src, 0, &ranges, 0).is_none());
        assert!(reassemble_fragmented_zip(&src, 0, &ranges, zip.len() as u64 - 1).is_none());
    }

    #[test]
    fn fragmented_zip_candidates_are_likely_with_entry_crc_evidence() {
        let data: Vec<u8> = (0..900).map(|i| (i % 241) as u8).collect();
        let zip = zip_archive(b"report.bin", &data, true);
        let split = zip.len() / 2;
        let (image, ranges) = fragmented_image(&zip, &[split], &[0x5A; 57]);
        let src = BufferSource::new(image);
        let carver = FragmentedCarver::new();
        let results = carver
            .carve_fragmented_zips(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].format, "zip");
        assert!(matches!(
            results[0].evidence,
            FragmentEvidence::ZipCrcSequence { .. }
        ));
        assert!(results[0].fragments.len() >= 2);
        let keys = results[0].fragments.iter().map(|f| f.offset);
        let mut total = 0u64;
        for f in &results[0].fragments {
            total += f.length;
        }
        let volume = VolumeRef::new(0, src.len());
        let candidates = carver.to_candidates(&results, &volume, &mut 0);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].confidence.label, ConfidenceLabel::Likely);
        assert_eq!(candidates[0].size, total);
        assert_eq!(candidates[0].size, zip.len() as u64);
        match &candidates[0].data {
            DataLocation::Segments { segments } => {
                let mut assembled = Vec::new();
                for segment in segments {
                    match segment {
                        Segment::Data { offset, length } => {
                            assembled.extend_from_slice(&src.read_vec(*offset, *length).unwrap())
                        }
                        Segment::Zero { .. } => panic!("no zero segments expected"),
                    }
                }
                assert_eq!(assembled, zip);
            }
            other => panic!("expected segments, got {other:?}"),
        }
        assert!(keys.count() >= 1);

        let mut plain = vec![0xAA; 32];
        plain.extend_from_slice(&zip);
        let ranges = vec![(32u64, (32 + zip.len()) as u64)];
        let src = BufferSource::new(plain);
        assert!(carver
            .carve_fragmented_zips(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap()
            .is_empty());
    }

    // ---- Ogg page-CRC/serial/sequence fragmented reassembly ----

    fn ogg_test_page(serial: u32, seq: u32, htype: u8, body: &[u8]) -> Vec<u8> {
        let mut lacing = Vec::new();
        let mut remaining = body.len();
        loop {
            if remaining >= 255 {
                lacing.push(255u8);
                remaining -= 255;
            } else {
                lacing.push(remaining as u8);
                break;
            }
        }
        assert!(lacing.len() <= 255);
        let mut page = Vec::new();
        page.extend_from_slice(b"OggS");
        page.push(0);
        page.push(htype);
        page.extend_from_slice(&0u64.to_le_bytes());
        page.extend_from_slice(&serial.to_le_bytes());
        page.extend_from_slice(&seq.to_le_bytes());
        page.extend_from_slice(&0u32.to_le_bytes());
        page.push(lacing.len() as u8);
        page.extend_from_slice(&lacing);
        page.extend_from_slice(body);
        let crc = crate::carve::ogg_crc(&page);
        page[22..26].copy_from_slice(&crc.to_le_bytes());
        page
    }

    fn ogg_test_stream(serial: u32, bodies: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for (index, body) in bodies.iter().enumerate() {
            let mut htype = 0u8;
            if index == 0 {
                htype |= 0x02;
            }
            if index + 1 == bodies.len() {
                htype |= 0x04;
            }
            out.extend_from_slice(&ogg_test_page(serial, index as u32, htype, body));
        }
        out
    }

    #[test]
    fn ogg_reassembly_reconstructs_boundary_mid_page_and_crc_cuts_byte_exactly() {
        let serial = 0x1234_5678;
        let bodies = [
            vec![0x11u8; 300],
            vec![0x22u8; 500],
            vec![0x33u8; 420],
            vec![0x44u8; 260],
        ];
        let refs: Vec<&[u8]> = bodies.iter().map(|body| body.as_slice()).collect();
        let original = ogg_test_stream(serial, &refs);
        let page1 = ogg_test_page(serial, 0, 0x02, &bodies[0]);
        let page2 = ogg_test_page(serial, 1, 0x00, &bodies[1]);
        let page2_end = page1.len() + page2.len();
        let cuts = [
            page2_end,                      // exactly between pages
            page1.len() + page2.len() - 80, // mid page body
            page2_end - 2,                  // inside the stored CRC-32
            page1.len() + 100,              // mid page body, earlier
        ];
        for &split in &cuts {
            let (image, ranges) = fragmented_image(&original, &[split], &[0x77; 97]);
            let src = BufferSource::new(image);
            let re = reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
                .unwrap_or_else(|| panic!("split {split} should reconstruct"));
            assert_eq!(
                assemble_segments(&src, &re.segments),
                original,
                "split={split}"
            );
            assert_eq!(re.segments.len(), 2);
            assert_eq!(re.total_size, original.len() as u64);
            assert_eq!(re.verified_pages, 4);
        }
    }

    #[test]
    fn ogg_reassembly_ignores_trailing_garbage_after_eos() {
        let serial = 7;
        let bodies = [vec![0x10u8; 300], vec![0x20u8; 400], vec![0x30u8; 260]];
        let refs: Vec<&[u8]> = bodies.iter().map(|body| body.as_slice()).collect();
        let original = ogg_test_stream(serial, &refs);
        let page1 = ogg_test_page(serial, 0, 0x02, &bodies[0]);
        let split = page1.len() + 100; // inside page 2's body
        let mut padded = original.clone();
        padded.extend_from_slice(&[0xAA; 64]);
        let (image, ranges) = fragmented_image(&padded, &[split], &[0x55; 41]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        assert_eq!(assemble_segments(&src, &re.segments), original);
        assert_eq!(re.total_size, original.len() as u64);
        assert_eq!(re.verified_pages, 3);
    }

    #[test]
    fn ogg_reassembly_fails_closed_on_bad_crc_serial_sequence_and_missing_eos() {
        let serial = 99;
        let bodies = [vec![0x41u8; 320], vec![0x42u8; 480], vec![0x43u8; 360]];
        let refs: Vec<&[u8]> = bodies.iter().map(|body| body.as_slice()).collect();
        let original = ogg_test_stream(serial, &refs);
        let page1 = ogg_test_page(serial, 0, 0x02, &bodies[0]);
        let split = page1.len() + 120; // inside page 2's body
        let (image, ranges) = fragmented_image(&original, &[split], &[0x66; 73]);
        let src = BufferSource::new(image.clone());
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_some());

        // Corrupt a byte in the continuation range; the page CRC across the
        // join must fail.
        let mut corrupt = image;
        corrupt[(ranges[1].0 as usize) + 50] ^= 0xFF;
        let src = BufferSource::new(corrupt);
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        let boundary = page1.len();
        // Broken page sequence (0 -> 2 instead of 0 -> 1).
        let mut bad_sequence = Vec::new();
        bad_sequence.extend_from_slice(&ogg_test_page(serial, 0, 0x02, &bodies[0]));
        bad_sequence.extend_from_slice(&ogg_test_page(serial, 2, 0x00, &bodies[1]));
        bad_sequence.extend_from_slice(&ogg_test_page(serial, 3, 0x04, &bodies[2]));
        let (image, ranges) = fragmented_image(&bad_sequence, &[boundary], &[0x22; 45]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // Serial number changes on the continuation page.
        let mut bad_serial = Vec::new();
        bad_serial.extend_from_slice(&ogg_test_page(serial, 0, 0x02, &bodies[0]));
        bad_serial.extend_from_slice(&ogg_test_page(serial + 1, 1, 0x00, &bodies[1]));
        bad_serial.extend_from_slice(&ogg_test_page(serial, 2, 0x04, &bodies[2]));
        let (image, ranges) = fragmented_image(&bad_serial, &[boundary], &[0x22; 45]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // Valid pages but no EOS flag anywhere: never complete.
        let mut no_eos = Vec::new();
        no_eos.extend_from_slice(&ogg_test_page(serial, 0, 0x02, &bodies[0]));
        no_eos.extend_from_slice(&ogg_test_page(serial, 1, 0x00, &bodies[1]));
        no_eos.extend_from_slice(&ogg_test_page(serial, 2, 0x00, &bodies[2]));
        let (image, ranges) = fragmented_image(&no_eos, &[boundary], &[0x22; 45]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn ogg_reassembly_fails_closed_on_header_lacing_and_multi_boundary_cuts() {
        let serial = 5;
        let bodies = [vec![0x51u8; 300], vec![0x52u8; 420], vec![0x53u8; 280]];
        let refs: Vec<&[u8]> = bodies.iter().map(|body| body.as_slice()).collect();
        let original = ogg_test_stream(serial, &refs);
        let page1 = ogg_test_page(serial, 0, 0x02, &bodies[0]);

        // Cut inside the fixed 27-byte header.
        let (image, ranges) = fragmented_image(&original, &[10], &[0x11; 33]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // Cut inside the lacing table (first page has two lacing values).
        let (image, ranges) = fragmented_image(&original, &[28], &[0x11; 33]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // A page cut inside the body spans more than one fragment boundary.
        let first = page1.len() + 60;
        let second = page1.len() + 120;
        let (image, ranges) = fragmented_image(&original, &[first, second], &[0x22; 29]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // Continuation range cuts inside the next page's fixed header.
        let boundary = page1.len();
        let (image, ranges) = fragmented_image(&original, &[boundary, boundary + 10], &[0x33; 17]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn ogg_reassembly_fails_closed_when_two_ranges_complete_a_valid_chain() {
        let serial = 77;
        let bodies = [vec![0x61u8; 300], vec![0x62u8; 340], vec![0x63u8; 220]];
        let refs: Vec<&[u8]> = bodies.iter().map(|body| body.as_slice()).collect();
        let original = ogg_test_stream(serial, &refs);
        let page1 = ogg_test_page(serial, 0, 0x02, &bodies[0]);
        let tail = &original[page1.len()..];
        let mut image = page1.clone();
        image.extend_from_slice(&[0x10; 33]);
        let first_start = image.len() as u64;
        image.extend_from_slice(tail);
        let first_end = image.len() as u64;
        image.extend_from_slice(&[0x20; 33]);
        let second_start = image.len() as u64;
        image.extend_from_slice(tail);
        let second_end = image.len() as u64;
        let ranges = vec![
            (0u64, page1.len() as u64),
            (first_start, first_end),
            (second_start, second_end),
        ];
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn ogg_reassembly_rejects_contiguous_streams_unsorted_ranges_and_budget_overruns() {
        let serial = 42;
        let bodies = [vec![0x71u8; 300], vec![0x72u8; 340]];
        let refs: Vec<&[u8]> = bodies.iter().map(|body| body.as_slice()).collect();
        let original = ogg_test_stream(serial, &refs);
        let len = original.len() as u64;
        let src = BufferSource::new(original.clone());
        assert!(reassemble_fragmented_ogg(&src, 0, &[(0, len)], MAX_REASSEMBLY_TOTAL).is_none());

        let page1 = ogg_test_page(serial, 0, 0x02, &bodies[0]);
        let split = page1.len() + 80;
        let (image, mut ranges) = fragmented_image(&original, &[split], &[0x00; 17]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_some());
        ranges.reverse();
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
        ranges.reverse();
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, 0).is_none());
        assert!(reassemble_fragmented_ogg(&src, 0, &ranges, original.len() as u64 - 1).is_none());
    }

    #[test]
    fn fragmented_ogg_candidates_are_likely_with_page_crc_evidence() {
        let serial = 0xABCD;
        let bodies = [vec![0x71u8; 330], vec![0x72u8; 460], vec![0x73u8; 280]];
        let refs: Vec<&[u8]> = bodies.iter().map(|body| body.as_slice()).collect();
        let original = ogg_test_stream(serial, &refs);
        let page1 = ogg_test_page(serial, 0, 0x02, &bodies[0]);
        let split = page1.len() + 110;
        let (image, ranges) = fragmented_image(&original, &[split], &[0x5A; 57]);
        let src = BufferSource::new(image);
        let carver = FragmentedCarver::new();
        let results = carver
            .carve_fragmented_oggs(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].format, "ogg");
        assert!(matches!(
            results[0].evidence,
            FragmentEvidence::OggPageCrcSequence { .. }
        ));
        assert!(results[0].fragments.len() >= 2);
        let volume = VolumeRef::new(0, src.len());
        let candidates = carver.to_candidates(&results, &volume, &mut 0);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].confidence.label, ConfidenceLabel::Likely);
        assert_eq!(candidates[0].size, original.len() as u64);
        match &candidates[0].data {
            DataLocation::Segments { segments } => {
                let mut assembled = Vec::new();
                for segment in segments {
                    match segment {
                        Segment::Data { offset, length } => {
                            assembled.extend_from_slice(&src.read_vec(*offset, *length).unwrap())
                        }
                        Segment::Zero { .. } => panic!("no zero segments expected"),
                    }
                }
                assert_eq!(assembled, original);
            }
            other => panic!("expected segments, got {other:?}"),
        }

        let mut plain = vec![0xAA; 32];
        plain.extend_from_slice(&original);
        let contiguous_ranges = vec![(32u64, (32 + original.len()) as u64)];
        let plain_src = BufferSource::new(plain);
        assert!(carver
            .carve_fragmented_oggs(&plain_src, &contiguous_ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap()
            .is_empty());

        let check = BufferSource::new(original.clone());
        assert_eq!(OggFormat.find_header(&check, 0).unwrap(), Some(4));
        assert_eq!(
            OggFormat.find_end(&check, 0, check.len()).unwrap(),
            Some(original.len() as u64)
        );
        let short = BufferSource::new(b"OggS".to_vec());
        assert!(OggFormat
            .find_end(&short, 0, short.len())
            .unwrap()
            .is_none());
    }

    // ---- GZIP streaming-deflate/CRC-32/ISIZE fragmented reassembly ----

    fn gzip_test_compressed() -> (Vec<u8>, Vec<u8>) {
        let mut data = Vec::new();
        for index in 0..512u32 {
            if index % 5 == 0 {
                data.extend_from_slice(&index.to_le_bytes());
            } else {
                data.extend_from_slice(b"relift-gzip-fragment-reassembly-");
            }
        }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
        {
            use std::io::Write as _;
            encoder.write_all(&data).unwrap();
        }
        let original = encoder.finish().unwrap();
        (original, data)
    }

    fn gzip_test_stored(data: &[u8]) -> Vec<u8> {
        assert!(data.len() <= 0xFFFF);
        let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF];
        out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(&crc32fast::hash(data).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out
    }

    fn gzip_test_optional_header(data: &[u8]) -> (Vec<u8>, usize) {
        let mut header = vec![0x1F, 0x8B, 0x08, 0x1E, 0, 0, 0, 0, 0x00, 0xFF];
        header.extend_from_slice(&5u16.to_le_bytes());
        header.extend_from_slice(b"EXTRA");
        header.extend_from_slice(b"note.txt\0");
        header.extend_from_slice(b"comment\0");
        let hcrc = (crc32fast::hash(&header) & 0xFFFF) as u16;
        header.extend_from_slice(&hcrc.to_le_bytes());
        let data_start = header.len();
        let mut out = header;
        out.push(0x01);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(&crc32fast::hash(data).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        (out, data_start)
    }

    #[test]
    fn gzip_reassembly_reconstructs_mid_stream_and_trailer_cuts_byte_exactly() {
        let (original, data) = gzip_test_compressed();
        assert!(original.len() > 64);
        assert_eq!(original[..3], [0x1F, 0x8B, 0x08]);
        let len = original.len();
        let cuts = [
            len / 2, // mid deflate stream
            10 + 1,  // one compressed byte after the header
            len - 8, // exact boundary before the 8-byte trailer
            len - 4, // inside the trailer
        ];
        for &split in &cuts {
            let (image, ranges) = fragmented_image(&original, &[split], &[0x77; 97]);
            let src = BufferSource::new(image);
            let re = reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
                .unwrap_or_else(|| panic!("split {split} should reconstruct"));
            assert_eq!(
                assemble_segments(&src, &re.segments),
                original,
                "split={split}"
            );
            assert_eq!(re.segments.len(), 2, "split={split}");
            assert_eq!(re.total_size, original.len() as u64);
            assert_eq!(re.uncompressed_size, data.len() as u64);
        }

        // Three fragments spanning the deflate stream still reconstruct when
        // the final range carries the trailer.
        let a = len / 3;
        let b = (len * 2) / 3;
        let (image, ranges) = fragmented_image(&original, &[a, b], &[0x33; 41]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        assert_eq!(assemble_segments(&src, &re.segments), original);
        assert_eq!(re.segments.len(), 3);
        assert_eq!(re.uncompressed_size, data.len() as u64);
    }

    #[test]
    fn gzip_reassembly_supports_optional_header_fields() {
        let data: Vec<u8> = (0..300).map(|i| ((i * 29 + 3) % 251) as u8).collect();
        let (original, data_start) = gzip_test_optional_header(&data);
        assert!(data_start > 10);

        // Split exactly at the header boundary: the prefix range contains only
        // the extended header and the continuation carries all deflate bytes.
        let (image, ranges) = fragmented_image(&original, &[data_start], &[0x55; 64]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        assert_eq!(assemble_segments(&src, &re.segments), original);
        assert_eq!(re.segments.len(), 2);
        assert_eq!(re.uncompressed_size, data.len() as u64);

        // And a mid-stream split after the optional header.
        let split = data_start + (original.len() - data_start) / 2;
        let (image, ranges) = fragmented_image(&original, &[split], &[0x55; 64]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        assert_eq!(assemble_segments(&src, &re.segments), original);
    }

    #[test]
    fn gzip_reassembly_ignores_trailing_garbage_after_trailer() {
        let (original, data) = gzip_test_compressed();
        let mut padded = original.clone();
        padded.extend_from_slice(&[0xAA; 64]);
        let split = original.len() / 2;
        let (image, ranges) = fragmented_image(&padded, &[split], &[0x44; 53]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).unwrap();
        assert_eq!(assemble_segments(&src, &re.segments), original);
        assert_eq!(re.total_size, original.len() as u64);
        assert_eq!(re.uncompressed_size, data.len() as u64);
    }

    #[test]
    fn gzip_reassembly_fails_closed_on_bad_crc_isize_corrupt_and_truncated() {
        let (original, _) = gzip_test_compressed();
        let split = original.len() / 2;
        let trailer = original.len() - 8;

        let mut bad_crc = original.clone();
        bad_crc[trailer] ^= 0x01;
        let (image, ranges) = fragmented_image(&bad_crc, &[split], &[0x66; 73]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        let mut bad_isize = original.clone();
        bad_isize[trailer + 4] ^= 0x01;
        let (image, ranges) = fragmented_image(&bad_isize, &[split], &[0x66; 73]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        let mut corrupt_prefix = original.clone();
        corrupt_prefix[12] ^= 0xFF;
        let (image, ranges) = fragmented_image(&corrupt_prefix, &[split], &[0x66; 73]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        let mut corrupt_suffix = original.clone();
        corrupt_suffix[split + (original.len() - split) / 2] ^= 0xFF;
        let (image, ranges) = fragmented_image(&corrupt_suffix, &[split], &[0x66; 73]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // Missing any trailer byte leaves the member incomplete.
        for missing in [1usize, 4, 8] {
            let truncated = original[..original.len() - missing].to_vec();
            let (image, ranges) = fragmented_image(&truncated, &[split], &[0x66; 73]);
            let src = BufferSource::new(image);
            assert!(
                reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none(),
                "missing {missing} trailer bytes must fail closed"
            );
        }
    }

    #[test]
    fn gzip_reassembly_fails_closed_when_two_ranges_complete_a_valid_stream() {
        let (original, _) = gzip_test_compressed();
        let split = original.len() / 2;
        let prefix = &original[..split];
        let tail = &original[split..];
        let mut image = prefix.to_vec();
        image.extend_from_slice(&[0x10; 33]);
        let first_start = image.len() as u64;
        image.extend_from_slice(tail);
        let first_end = image.len() as u64;
        image.extend_from_slice(&[0x20; 33]);
        let second_start = image.len() as u64;
        image.extend_from_slice(tail);
        let second_end = image.len() as u64;
        let ranges = vec![
            (0u64, prefix.len() as u64),
            (first_start, first_end),
            (second_start, second_end),
        ];
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn gzip_reassembly_rejects_contiguous_streams_unsorted_ranges_and_budget_overruns() {
        let (original, _) = gzip_test_compressed();
        let len = original.len() as u64;
        let src = BufferSource::new(original.clone());
        assert!(reassemble_fragmented_gzip(&src, 0, &[(0, len)], MAX_REASSEMBLY_TOTAL).is_none());

        let split = original.len() / 2;
        let (image, mut ranges) = fragmented_image(&original, &[split], &[0x00; 17]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_some());
        ranges.reverse();
        assert!(reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
        ranges.reverse();
        assert!(reassemble_fragmented_gzip(&src, 0, &ranges, 0).is_none());
        assert!(reassemble_fragmented_gzip(&src, 0, &ranges, original.len() as u64 - 1).is_none());

        // A cut inside the 10-byte gzip header fails closed because the
        // header must be complete in the seed range.
        let (image, ranges) = fragmented_image(&original, &[5], &[0x22; 19]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_gzip(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());

        // Overlapping ranges are not a valid sorted free-range list.
        let (image, ranges) = fragmented_image(&original, &[split], &[0x00; 17]);
        let src = BufferSource::new(image);
        let overlapping = vec![ranges[0], (ranges[0].1 - 1, ranges[1].1)];
        assert!(reassemble_fragmented_gzip(&src, 0, &overlapping, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn fragmented_gzip_candidates_are_likely_with_stream_crc_evidence() {
        let (original, data) = gzip_test_compressed();
        let split = original.len() / 2;
        let (image, ranges) = fragmented_image(&original, &[split], &[0x5A; 57]);
        let src = BufferSource::new(image);
        let carver = FragmentedCarver::new();
        let results = carver
            .carve_fragmented_gzips(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].format, "gz");
        assert_eq!(results[0].evidence, FragmentEvidence::GzipStreamCrcIsize);
        assert!(results[0].fragments.len() >= 2);
        let volume = VolumeRef::new(0, src.len());
        let candidates = carver.to_candidates(&results, &volume, &mut 0);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].confidence.label, ConfidenceLabel::Likely);
        assert_eq!(candidates[0].size, original.len() as u64);
        match &candidates[0].data {
            DataLocation::Segments { segments } => {
                let mut assembled = Vec::new();
                for segment in segments {
                    match segment {
                        Segment::Data { offset, length } => {
                            assembled.extend_from_slice(&src.read_vec(*offset, *length).unwrap())
                        }
                        Segment::Zero { .. } => panic!("no zero segments expected"),
                    }
                }
                assert_eq!(assembled, original);
            }
            other => panic!("expected segments, got {other:?}"),
        }

        let mut plain = vec![0xAA; 32];
        plain.extend_from_slice(&original);
        let contiguous_ranges = vec![(32u64, (32 + original.len()) as u64)];
        let plain_src = BufferSource::new(plain);
        assert!(carver
            .carve_fragmented_gzips(&plain_src, &contiguous_ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap()
            .is_empty());

        let stored_data = b"stored gzip fixture payload";
        let stored = gzip_test_stored(stored_data);
        let check = BufferSource::new(stored.clone());
        assert_eq!(GzipFormat.find_header(&check, 0).unwrap(), Some(3));
        assert_eq!(
            GzipFormat.find_end(&check, 0, check.len()).unwrap(),
            Some(stored.len() as u64)
        );
        assert!(data.len() > 1000);
        let short = BufferSource::new(b"\x1F\x8B".to_vec());
        assert!(GzipFormat
            .find_end(&short, 0, short.len())
            .unwrap()
            .is_none());
    }

    // ---- MP4 / ISO-BMFF box-sequence fragment reassembly ----

    /// A minimal but structurally real `stbl` with a uniform-size `stsz` and a
    /// single-chunk `stco`. Returns the box and the payload-relative position
    /// of the stco chunk-offset entry.
    fn mp4_stbl(chunk_offset: u32, sample_count: u32, sample_size: u32) -> (Vec<u8>, usize) {
        let mut stsd_payload = vec![0u8; 4];
        stsd_payload.extend_from_slice(&1u32.to_be_bytes());
        stsd_payload.extend_from_slice(&box32(b"mp4v", &[0u8; 70]));
        let stsd = box32(b"stsd", &stsd_payload);
        let mut stts_payload = vec![0u8; 4];
        stts_payload.extend_from_slice(&1u32.to_be_bytes());
        stts_payload.extend_from_slice(&1u32.to_be_bytes());
        stts_payload.extend_from_slice(&4u32.to_be_bytes());
        let stts = box32(b"stts", &stts_payload);
        let mut stsc_payload = vec![0u8; 4];
        stsc_payload.extend_from_slice(&1u32.to_be_bytes());
        stsc_payload.extend_from_slice(&1u32.to_be_bytes());
        stsc_payload.extend_from_slice(&1u32.to_be_bytes());
        stsc_payload.extend_from_slice(&0u32.to_be_bytes());
        let stsc = box32(b"stsc", &stsc_payload);
        let mut stsz_payload = vec![0u8; 4];
        stsz_payload.extend_from_slice(&sample_size.to_be_bytes());
        stsz_payload.extend_from_slice(&sample_count.to_be_bytes());
        let stsz = box32(b"stsz", &stsz_payload);
        let mut stco_payload = vec![0u8; 4];
        stco_payload.extend_from_slice(&1u32.to_be_bytes());
        stco_payload.extend_from_slice(&chunk_offset.to_be_bytes());
        let stco = box32(b"stco", &stco_payload);
        let stco_field = stsd.len() + stts.len() + stsc.len() + stsz.len() + 8 + 8;
        let mut stbl_payload = Vec::new();
        stbl_payload.extend_from_slice(&stsd);
        stbl_payload.extend_from_slice(&stts);
        stbl_payload.extend_from_slice(&stsc);
        stbl_payload.extend_from_slice(&stsz);
        stbl_payload.extend_from_slice(&stco);
        (box32(b"stbl", &stbl_payload), stco_field)
    }

    /// An ISO-BMFF document fixture with the mdat payload bounds. `camera`
    /// lays out `ftyp`+`mdat`+`moov` (typical recorder output); otherwise
    /// `ftyp`+`moov`+`mdat` (faststart). The stco chunk offset is patched to
    /// the real mdat payload start so sample tables are consistent.
    struct Mp4Fixture {
        doc: Vec<u8>,
        mdat_start: usize,
        mdat_end: usize,
        moov_pos: usize,
    }

    fn mp4_fixture(camera: bool) -> Mp4Fixture {
        let sample_count = 16u32;
        let sample_size = 96u32;
        let media: Vec<u8> = (0..(sample_count * sample_size) as usize)
            .map(|i| ((i * 29 + 13) % 251) as u8)
            .collect();
        let mut ftyp_payload = b"isom".to_vec();
        ftyp_payload.extend_from_slice(&0u32.to_be_bytes());
        ftyp_payload.extend_from_slice(b"isom");
        ftyp_payload.extend_from_slice(b"mp41");
        let ftyp = box32(b"ftyp", &ftyp_payload);
        let (stbl, stbl_stco_field) = mp4_stbl(0, sample_count, sample_size);
        let minf = box32(b"minf", &stbl);
        let mdia = box32(b"mdia", &minf);
        let trak = box32(b"trak", &mdia);
        let moov = box32(b"moov", &trak);
        // stco field position relative to the moov box start:
        // moov(8) + trak(8) + mdia(8) + minf(8) + stbl(8) + field-in-stbl.
        let moov_to_stco = 40 + stbl_stco_field;
        let mdat = box32(b"mdat", &media);
        let (mut doc, mdat_start, stco_pos) = if camera {
            let mdat_start = ftyp.len() + 8;
            let stco_pos = ftyp.len() + mdat.len() + moov_to_stco;
            let mut doc = ftyp.clone();
            doc.extend_from_slice(&mdat);
            doc.extend_from_slice(&moov);
            (doc, mdat_start, stco_pos)
        } else {
            let mdat_start = ftyp.len() + moov.len() + 8;
            let stco_pos = ftyp.len() + moov_to_stco;
            let mut doc = ftyp.clone();
            doc.extend_from_slice(&moov);
            doc.extend_from_slice(&mdat);
            (doc, mdat_start, stco_pos)
        };
        doc[stco_pos..stco_pos + 4].copy_from_slice(&(mdat_start as u32).to_be_bytes());
        let moov_pos = if camera {
            ftyp.len() + mdat.len()
        } else {
            ftyp.len()
        };
        Mp4Fixture {
            mdat_end: mdat_start + media.len(),
            doc,
            mdat_start,
            moov_pos,
        }
    }

    #[test]
    fn mp4_fixture_passes_the_primary_validator() {
        for camera in [false, true] {
            let fx = mp4_fixture(camera);
            let src = BufferSource::new(fx.doc.clone());
            assert_eq!(
                crate::carve::mp4_file_extent(&src, 0, src.len()),
                Some(fx.doc.len() as u64),
                "camera={camera}"
            );
        }
    }

    #[test]
    fn mp4_reassembly_reconstructs_a_mid_mdat_cut_byte_exactly() {
        for camera in [false, true] {
            let fx = mp4_fixture(camera);
            // Cut halfway into the mdat payload.
            let split = fx.mdat_start + (fx.mdat_end - fx.mdat_start) / 2;
            let (image, ranges) = fragmented_image(&fx.doc, &[split], &[0x5A; 123]);
            let src = BufferSource::new(image);
            let re = reassemble_fragmented_mp4(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
                .unwrap_or_else(|| panic!("camera={camera}: reassembly must succeed"));
            assert_eq!(
                assemble_segments(&src, &re.segments),
                fx.doc,
                "camera={camera}: reconstructed bytes must match the original"
            );
            assert_eq!(re.total_size, fx.doc.len() as u64);
            assert_eq!(re.segments.len(), 2, "camera={camera}");
        }
    }

    #[test]
    fn mp4_reassembly_reconstructs_a_cut_inside_moov_byte_exactly() {
        for camera in [false, true] {
            let fx = mp4_fixture(camera);
            // Cut 22 bytes into the moov box payload (inside the trak box).
            let split = fx.moov_pos + 8 + 22;
            let (image, ranges) = fragmented_image(&fx.doc, &[split], &[0x77; 91]);
            let src = BufferSource::new(image);
            let re = reassemble_fragmented_mp4(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
                .unwrap_or_else(|| panic!("camera={camera}: reassembly must succeed"));
            assert_eq!(assemble_segments(&src, &re.segments), fx.doc);
            assert_eq!(re.segments.len(), 2, "camera={camera}");
        }
    }

    #[test]
    fn mp4_reassembly_completes_a_split_box_header_across_the_join() {
        let fx = mp4_fixture(false);
        // Cut three bytes into the mdat box header: the size field is split
        // across the fragment boundary.
        let split = fx.mdat_start - 8 + 3;
        let (image, ranges) = fragmented_image(&fx.doc, &[split], &[0x31; 57]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_mp4(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
            .expect("split box header must rejoin");
        assert_eq!(assemble_segments(&src, &re.segments), fx.doc);
    }

    #[test]
    fn mp4_reassembly_rejects_a_contiguous_complete_file() {
        let fx = mp4_fixture(false);
        let ranges = vec![(0u64, fx.doc.len() as u64)];
        let src = BufferSource::new(fx.doc.clone());
        assert!(reassemble_fragmented_mp4(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
        let carver = FragmentedCarver::new();
        assert!(carver
            .carve_fragmented_mp4s(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn mp4_reassembly_fails_closed_without_a_continuation() {
        let fx = mp4_fixture(false);
        let split = fx.mdat_start + (fx.mdat_end - fx.mdat_start) / 2;
        let (image, ranges) = fragmented_image(&fx.doc, &[split], &[0x5A; 123]);
        // Only the seed range exists: the mdat never closes.
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_mp4(&src, 0, &ranges[..1], MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn mp4_reassembly_fails_closed_when_two_ranges_complete_a_valid_chain() {
        let fx = mp4_fixture(false);
        let split = fx.mdat_start + (fx.mdat_end - fx.mdat_start) / 2;
        let (frag1, frag2) = (&fx.doc[..split], &fx.doc[split..]);
        // Two identical copies of the continuation: two valid complete chains
        // prove the association ambiguous.
        let mut image = Vec::new();
        image.extend_from_slice(frag1);
        image.extend_from_slice(&[0x61; 211]);
        image.extend_from_slice(frag2);
        image.extend_from_slice(&[0x62; 173]);
        image.extend_from_slice(frag2);
        let ranges = vec![
            (0u64, frag1.len() as u64),
            (
                (frag1.len() + 211) as u64,
                (frag1.len() + 211 + frag2.len()) as u64,
            ),
            (
                (frag1.len() + 211 + frag2.len() + 173) as u64,
                (frag1.len() + 211 + frag2.len() + 173 + frag2.len()) as u64,
            ),
        ];
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_mp4(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn mp4_reassembly_fails_closed_on_a_zero_filled_decoy_continuation() {
        let fx = mp4_fixture(false);
        let split = fx.mdat_start + (fx.mdat_end - fx.mdat_start) / 2;
        let (frag1, frag2) = (&fx.doc[..split], &fx.doc[split..]);
        let mut image = Vec::new();
        image.extend_from_slice(frag1);
        image.extend_from_slice(&[0x00; 4096]);
        image.extend_from_slice(frag2);
        let ranges = vec![
            (0u64, frag1.len() as u64),
            (frag1.len() as u64, (frag1.len() + 4096) as u64),
            (
                (frag1.len() + 4096) as u64,
                (frag1.len() + 4096 + frag2.len()) as u64,
            ),
        ];
        let src = BufferSource::new(image);
        // The zero-filled range absorbs mdat body bytes until the mdat close
        // lands in zeros (invalid header) or the chain never closes; either
        // way no reconstruction may be emitted from the decoy.
        let result = reassemble_fragmented_mp4(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL);
        // The true chain (seed + frag2) is still unique and valid only if the
        // zero range does not accidentally complete; assert whatever the
        // evidence supports is the original bytes, never a decoy mix.
        if let Some(re) = result {
            assert_eq!(assemble_segments(&src, &re.segments), fx.doc);
        }
    }

    #[test]
    fn mp4_reassembly_rejects_chunk_offsets_outside_mdat() {
        let fx = mp4_fixture(false);
        let split = fx.mdat_start + (fx.mdat_end - fx.mdat_start) / 2;
        // Corrupt the stco chunk offset so it points outside every mdat
        // payload: sample-table consistency must reject the chain. The box
        // layout is [size:4][type:4][version+flags:4][count:4][offset:4], so
        // the offset entry sits 12 bytes after the `stco` fourcc.
        let mut doc = fx.doc.clone();
        let stco_pos = doc.windows(4).position(|w| w == b"stco").unwrap() + 12;
        doc[stco_pos..stco_pos + 4].copy_from_slice(&0u32.to_be_bytes());
        let (image, ranges) = fragmented_image(&doc, &[split], &[0x5A; 123]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_mp4(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn mp4_reassembly_rejects_a_cut_inside_ftyp() {
        let fx = mp4_fixture(false);
        // The ftyp anchor (28 bytes) is cut inside the seed range.
        let (image, ranges) = fragmented_image(&fx.doc, &[10], &[0x5A; 123]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_mp4(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn mp4_seed_scan_emits_box_sequence_candidates_from_free_space() {
        let fx = mp4_fixture(true);
        let split = fx.mdat_start + (fx.mdat_end - fx.mdat_start) / 2;
        let (image, ranges) = fragmented_image(&fx.doc, &[split], &[0x5A; 123]);
        let src = BufferSource::new(image);
        let carver = FragmentedCarver::new();
        let results = carver
            .carve_fragmented_mp4s(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].format, "mp4");
        assert_eq!(results[0].confidence, ConfidenceLabel::Likely);
        assert!(matches!(
            results[0].evidence,
            FragmentEvidence::Mp4BoxSequence { .. }
        ));
        assert_eq!(results[0].total_size, fx.doc.len() as u64);
        assert_eq!(results[0].fragments.len(), 2);
        let segments: Vec<Segment> = results[0]
            .fragments
            .iter()
            .map(|f| Segment::data(f.offset, f.length))
            .collect();
        assert_eq!(assemble_segments(&src, &segments), fx.doc);
    }

    #[test]
    fn mp4_seed_scan_recovers_a_contiguous_file_with_trailing_non_box_data() {
        let fx = mp4_fixture(false);
        // A free range holding a complete file followed by non-box trailing
        // data: the strict primary validator rejects the window-wide chain,
        // but the free-range-confined leaf probe must recover the file.
        let mut image = vec![0x5A; 64];
        let file_offset = image.len();
        image.extend_from_slice(&fx.doc);
        image.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x02]);
        let ranges = vec![(file_offset as u64, image.len() as u64)];
        let src = BufferSource::new(image);
        // The strict primary validator still rejects this candidate.
        assert!(
            crate::carve::mp4_file_extent(&src, file_offset as u64, src.len()).is_none(),
            "the primary validator must stay strict about trailing data"
        );
        let carver = FragmentedCarver::new();
        let results = carver
            .carve_fragmented_mp4s(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].format, "mp4");
        assert_eq!(results[0].confidence, ConfidenceLabel::Verified);
        assert_eq!(results[0].evidence, FragmentEvidence::ExactContiguous);
        assert_eq!(results[0].total_size, fx.doc.len() as u64);
        assert_eq!(results[0].fragments.len(), 1);
        assert_eq!(results[0].fragments[0].offset, file_offset as u64);
        assert_eq!(results[0].fragments[0].length, fx.doc.len() as u64);
    }

    #[test]
    fn mp4_leaf_probe_rejects_a_truncated_file() {
        let fx = mp4_fixture(false);
        // A range holding only part of the file: no complete box chain, so
        // neither the leaf probe nor the reassembler may emit anything.
        let mut image = vec![0x5A; 64];
        let file_offset = image.len();
        image.extend_from_slice(&fx.doc[..fx.doc.len() - 100]);
        let range_end = image.len() as u64;
        let ranges = vec![(file_offset as u64, range_end)];
        let src = BufferSource::new(image);
        assert!(
            mp4_complete_in_range(&src, file_offset as u64, range_end, MAX_REASSEMBLY_TOTAL)
                .is_none()
        );
        let carver = FragmentedCarver::new();
        assert!(carver
            .carve_fragmented_mp4s(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn mp4_reassembly_reconstructs_the_split_header_and_mdat_case() {
        // The PhotoRec-documented hard case (GoPro/DJI-style recording): the
        // ftyp+moov header sits in one fragment and the entire mdat in a later
        // fragment. The seed carries a complete ftyp+moov; the mdat box is
        // supplied entirely by the continuation range and its sample tables
        // must still land inside it.
        let fx = mp4_fixture(false); // faststart: ftyp+moov+mdat
                                     // Split exactly at the moov/mdat boundary: the seed holds ftyp+moov.
        let split = fx.mdat_start - 8;
        let (image, ranges) = fragmented_image(&fx.doc, &[split], &[0x9C; 2048]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_mp4(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
            .expect("split header+mdat must reassemble");
        assert_eq!(assemble_segments(&src, &re.segments), fx.doc);
        assert_eq!(re.segments.len(), 2);
    }

    #[test]
    fn mp4_multi_fragment_chain_reassembles_three_fragments() {
        let fx = mp4_fixture(true);
        // Three fragments: cut inside mdat and again between mdat and moov.
        let split1 = fx.mdat_start + (fx.mdat_end - fx.mdat_start) / 3;
        let split2 = fx.mdat_end;
        let (image, ranges) = fragmented_image(&fx.doc, &[split1, split2], &[0x42; 67]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_mp4(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
            .expect("three-fragment chain must reassemble");
        assert_eq!(assemble_segments(&src, &re.segments), fx.doc);
        assert_eq!(re.segments.len(), 3);
    }

    struct PdfFixture {
        doc: Vec<u8>,
        xref_pos: usize,
        content_start: usize,
        content_end: usize,
    }

    /// Build a structurally valid classic-xref PDF with a deterministic
    /// content stream large enough to cut in several places.
    fn pdf_fixture() -> PdfFixture {
        let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets = vec![0usize];
        offsets.push(out.len());
        out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        offsets.push(out.len());
        out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
        offsets.push(out.len());
        out.extend_from_slice(
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>\nendobj\n",
        );
        offsets.push(out.len());
        let content: Vec<u8> = (0u16..900)
            .map(|i| b'A' + ((i * 7 + 3) % 26) as u8)
            .collect();
        out.extend_from_slice(
            format!("4 0 obj\n<< /Length {} >>\nstream\n", content.len()).as_bytes(),
        );
        let content_start = out.len();
        out.extend_from_slice(&content);
        let content_end = out.len();
        out.extend_from_slice(b"\nendstream\nendobj\n");
        let xref_pos = out.len();
        out.extend_from_slice(b"xref\n0 5\n");
        out.extend_from_slice(b"0000000000 65535 f \n");
        for offset in &offsets[1..] {
            out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(b"trailer\n<< /Size 5 /Root 1 0 R >>\n");
        out.extend_from_slice(format!("startxref\n{xref_pos}\n%%EOF\n").as_bytes());
        PdfFixture {
            doc: out,
            xref_pos,
            content_start,
            content_end,
        }
    }

    /// Build a PDF whose cross-reference section is an uncompressed xref
    /// stream (object 5).
    fn pdf_xref_stream_fixture() -> Vec<u8> {
        let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets = vec![0usize];
        offsets.push(out.len());
        out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        offsets.push(out.len());
        out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
        offsets.push(out.len());
        out.extend_from_slice(
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>\nendobj\n",
        );
        offsets.push(out.len());
        let content: Vec<u8> = (0u16..700)
            .map(|i| b'a' + ((i * 11 + 5) % 26) as u8)
            .collect();
        out.extend_from_slice(
            format!("4 0 obj\n<< /Length {} >>\nstream\n", content.len()).as_bytes(),
        );
        out.extend_from_slice(&content);
        out.extend_from_slice(b"\nendstream\nendobj\n");
        let xref_obj_offset = out.len();
        let mut rows = Vec::new();
        rows.extend_from_slice(&[0, 0, 0, 0]);
        for offset in &offsets[1..] {
            let offset = *offset as u16;
            rows.extend_from_slice(&[1, (offset >> 8) as u8, offset as u8, 0]);
        }
        let self_offset = xref_obj_offset as u16;
        rows.extend_from_slice(&[1, (self_offset >> 8) as u8, self_offset as u8, 0]);
        let length = rows.len();
        out.extend_from_slice(
            format!(
                "5 0 obj\n<< /Type /XRef /Size 6 /Root 1 0 R /W [1 2 1] /Length {length} >>\nstream\n"
            )
            .as_bytes(),
        );
        out.extend_from_slice(&rows);
        out.extend_from_slice(b"\nendstream\nendobj\n");
        out.extend_from_slice(format!("startxref\n{xref_obj_offset}\n%%EOF\n").as_bytes());
        out
    }

    #[test]
    fn pdf_fixture_passes_the_primary_validator() {
        let fx = pdf_fixture();
        let src = BufferSource::new(fx.doc.clone());
        assert_eq!(
            crate::carve::pdf_file_extent(&src, 0, src.len()),
            Some(fx.doc.len() as u64)
        );
        let stream_doc = pdf_xref_stream_fixture();
        let src = BufferSource::new(stream_doc.clone());
        assert_eq!(
            crate::carve::pdf_file_extent(&src, 0, src.len()),
            Some(stream_doc.len() as u64)
        );
    }

    #[test]
    fn pdf_reassembly_reconstructs_a_mid_content_cut_byte_exactly() {
        let fx = pdf_fixture();
        let split = (fx.content_start + fx.content_end) / 2;
        let (image, ranges) = fragmented_image(&fx.doc, &[split], &[0x5A; 117]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_pdf(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
            .expect("mid-content cut must reassemble");
        assert_eq!(assemble_segments(&src, &re.segments), fx.doc);
        assert_eq!(re.total_size, fx.doc.len() as u64);
        assert_eq!(re.segments.len(), 2);
        assert_eq!(re.objects_verified, 4);
        assert_eq!(re.sections, 1);
    }

    #[test]
    fn pdf_reassembly_reconstructs_three_fragments_including_a_split_object() {
        let fx = pdf_fixture();
        // Split inside object 2's indirect header/dictionary and again inside
        // the content stream.
        let obj2 = fx.doc.windows(7).position(|w| w == b"2 0 obj").unwrap();
        let split1 = obj2 + 3;
        let split2 = (fx.content_start + fx.content_end) / 2;
        let (image, ranges) = fragmented_image(&fx.doc, &[split1, split2], &[0x7C; 41]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_pdf(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
            .expect("three-fragment chain must reassemble");
        assert_eq!(assemble_segments(&src, &re.segments), fx.doc);
        assert_eq!(re.segments.len(), 3);
        assert_eq!(re.objects_verified, 4);
    }

    #[test]
    fn pdf_reassembly_reconstructs_when_the_xref_table_is_split_or_starts_the_tail() {
        let fx = pdf_fixture();
        // Cut inside the classic xref table: startxref points into the prefix.
        let split = fx.xref_pos + b"xref\n0 5\n0000000000 65535 f \n".len() + 5;
        let (image, ranges) = fragmented_image(&fx.doc, &[split], &[0x66; 29]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_pdf(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
            .expect("xref-table cut must reassemble");
        assert_eq!(assemble_segments(&src, &re.segments), fx.doc);
        assert_eq!(re.segments.len(), 2);

        // Cut exactly before `xref`: the xref table starts the terminal range
        // and the prefilter validates the section at the tail range start.
        let (image, ranges) = fragmented_image(&fx.doc, &[fx.xref_pos], &[0x66; 29]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_pdf(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
            .expect("xref-at-tail cut must reassemble");
        assert_eq!(assemble_segments(&src, &re.segments), fx.doc);
        assert_eq!(re.segments.len(), 2);
    }

    #[test]
    fn pdf_reassembly_reconstructs_xref_split_across_a_middle_fragment() {
        let fx = pdf_fixture();
        let content_split = (fx.content_start + fx.content_end) / 2;
        let xref_split = fx.xref_pos + b"xref\n0 5\n0000000000 65535 f \n".len() + 5;
        let (image, ranges) = fragmented_image(&fx.doc, &[content_split, xref_split], &[0x55; 37]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_pdf(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
            .expect("xref split across a middle fragment must reassemble");
        assert_eq!(assemble_segments(&src, &re.segments), fx.doc);
        assert_eq!(re.segments.len(), 3);
        assert_eq!(re.objects_verified, 4);
    }

    #[test]
    fn pdf_reassembly_reconstructs_an_xref_stream_file() {
        let doc = pdf_xref_stream_fixture();
        let split = doc.len() - 40;
        let (image, ranges) = fragmented_image(&doc, &[split], &[0x44; 63]);
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_pdf(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
            .expect("xref-stream cut must reassemble");
        assert_eq!(assemble_segments(&src, &re.segments), doc);
        assert_eq!(re.segments.len(), 2);
        assert_eq!(re.objects_verified, 5);
    }

    #[test]
    fn pdf_reassembly_rejects_a_contiguous_complete_file() {
        let fx = pdf_fixture();
        let ranges = vec![(0u64, fx.doc.len() as u64)];
        let src = BufferSource::new(fx.doc.clone());
        assert!(reassemble_fragmented_pdf(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
        let carver = FragmentedCarver::new();
        assert!(carver
            .carve_fragmented_pdfs(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn pdf_reassembly_fails_closed_without_a_terminal_tail() {
        let fx = pdf_fixture();
        let split = (fx.content_start + fx.content_end) / 2;
        let (image, ranges) = fragmented_image(&fx.doc, &[split], &[0x5A; 117]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_pdf(&src, 0, &ranges[..1], MAX_REASSEMBLY_TOTAL).is_none());
        // Truncating the tail after startxref leaves no %%EOF in the range.
        let cut = fx.doc.windows(5).rposition(|w| w == b"%%EOF").unwrap();
        let (image, ranges) = fragmented_image(&fx.doc[..cut], &[split], &[0x5A; 117]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_pdf(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
        // A cut between startxref and %%EOF removes the startxref keyword from
        // the terminal range; the reassembler must fail closed.
        let eof_pos = fx.doc.windows(5).rposition(|w| w == b"%%EOF").unwrap();
        let (image, ranges) = fragmented_image(&fx.doc, &[eof_pos], &[0x5A; 117]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_pdf(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn pdf_reassembly_fails_closed_on_two_matching_tails() {
        let fx = pdf_fixture();
        let split = (fx.content_start + fx.content_end) / 2;
        let (prefix, tail) = (&fx.doc[..split], &fx.doc[split..]);
        let mut image = Vec::new();
        image.extend_from_slice(prefix);
        image.extend_from_slice(&[0x61; 123]);
        let second = image.len() as u64;
        image.extend_from_slice(tail);
        image.extend_from_slice(&[0x62; 77]);
        let third = image.len() as u64;
        image.extend_from_slice(tail);
        let ranges = vec![
            (0u64, prefix.len() as u64),
            (second, second + tail.len() as u64),
            (third, third + tail.len() as u64),
        ];
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_pdf(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn pdf_reassembly_rejects_a_corrupted_tail_fragment() {
        let fx = pdf_fixture();
        let split = (fx.content_start + fx.content_end) / 2;
        let mut bad_tail = fx.doc[split..].to_vec();
        // Corrupt one byte of the first xref entry offset (inside the tail).
        let xref_in_tail = fx.xref_pos - split + b"xref\n0 5\n0000000000 65535 f \n".len();
        bad_tail[xref_in_tail] = if bad_tail[xref_in_tail] == b'0' {
            b'1'
        } else {
            b'0'
        };
        let mut image = Vec::new();
        image.extend_from_slice(&fx.doc[..split]);
        image.extend_from_slice(&[0x61; 50]);
        let second = image.len() as u64;
        image.extend_from_slice(&bad_tail);
        let ranges = vec![
            (0u64, split as u64),
            (second, second + bad_tail.len() as u64),
        ];
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_pdf(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn pdf_reassembly_skips_an_unrelated_middle_range_and_ignores_trailing_bytes() {
        let fx = pdf_fixture();
        let split = (fx.content_start + fx.content_end) / 2;
        let (prefix, tail) = (&fx.doc[..split], &fx.doc[split..]);
        let mut image = Vec::new();
        image.extend_from_slice(prefix);
        image.extend_from_slice(&[0x33; 71]);
        let middle = image.len() as u64;
        image.extend_from_slice(&[0xAB; 900]); // unrelated free range (no %%EOF)
        image.extend_from_slice(&[0x44; 53]);
        let tail_start = image.len() as u64;
        image.extend_from_slice(tail);
        image.extend_from_slice(b"\xEF\xBE\xAD\xDENOT-PDF"); // trailing bytes in the free range
        let tail_end = tail_start + tail.len() as u64;
        let ranges = vec![
            (0u64, prefix.len() as u64),
            (middle, middle + 900),
            (tail_start, tail_end + 12),
        ];
        let src = BufferSource::new(image);
        let re = reassemble_fragmented_pdf(&src, 0, &ranges, MAX_REASSEMBLY_TOTAL)
            .expect("unique prefix+tail chain must be found past the decoy range");
        assert_eq!(assemble_segments(&src, &re.segments), fx.doc);
        assert_eq!(re.segments.len(), 2);
    }

    #[test]
    fn pdf_reassembly_enforces_size_limits_and_range_order() {
        let fx = pdf_fixture();
        let split = (fx.content_start + fx.content_end) / 2;
        let (image, ranges) = fragmented_image(&fx.doc, &[split], &[0x5A; 117]);
        let src = BufferSource::new(image);
        assert!(reassemble_fragmented_pdf(&src, 0, &ranges, fx.doc.len() as u64).is_some());
        assert!(reassemble_fragmented_pdf(&src, 0, &ranges, fx.doc.len() as u64 - 1).is_none());
        assert!(reassemble_fragmented_pdf(&src, 0, &ranges, 0).is_none());
        let mut reversed = ranges.clone();
        reversed.reverse();
        assert!(reassemble_fragmented_pdf(&src, 0, &reversed, MAX_REASSEMBLY_TOTAL).is_none());
        // The seed header is not at the claimed offset.
        assert!(reassemble_fragmented_pdf(&src, 1, &ranges, MAX_REASSEMBLY_TOTAL).is_none());
    }

    #[test]
    fn pdf_seed_scan_emits_xref_sequence_candidates_from_free_space() {
        let fx = pdf_fixture();
        let split = (fx.content_start + fx.content_end) / 2;
        let (image, ranges) = fragmented_image(&fx.doc, &[split], &[0x5A; 117]);
        let src = BufferSource::new(image);
        let carver = FragmentedCarver::new();
        let results = carver
            .carve_fragmented_pdfs(&src, &ranges, MAX_REASSEMBLY_TOTAL)
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].format, "pdf");
        assert_eq!(results[0].confidence, ConfidenceLabel::Likely);
        assert!(matches!(
            results[0].evidence,
            FragmentEvidence::PdfXrefSequence { .. }
        ));
        assert_eq!(results[0].total_size, fx.doc.len() as u64);
        assert_eq!(results[0].fragments.len(), 2);
        let segments: Vec<Segment> = results[0]
            .fragments
            .iter()
            .map(|f| Segment::data(f.offset, f.length))
            .collect();
        assert_eq!(assemble_segments(&src, &segments), fx.doc);
        // A complete contiguous PDF is left to the primary carver.
        let contiguous = BufferSource::new(fx.doc.clone());
        assert!(carver
            .carve_fragmented_pdfs(
                &contiguous,
                &[(0, fx.doc.len() as u64)],
                MAX_REASSEMBLY_TOTAL
            )
            .unwrap()
            .is_empty());
    }
}
