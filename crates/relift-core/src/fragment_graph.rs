//! Fragment Graph Architecture for Evidence-Based File Reconstruction
//!
//! This module provides a unified framework for fragmented file recovery that:
//! - Models physical block coverage and candidate extents
//! - Enumerates alternative layouts with confidence scoring
//! - Guarantees non-overlapping fragment assignments
//! - Integrates with existing validator-gated carving
//! - Provides independent ground truth fixtures per format
//!
//! The search is a bounded, iterative DFS over free ranges. It wires the
//! carver's cancellation flag, caps header seeds per format, scans headers
//! with buffered reads + memchr, tracks cumulative physical size and
//! non-overlap incrementally (no per-branch state cloning), and fails closed
//! when zero or multiple complete valid chains exist. Multi-fragment
//! reconstructions are `Likely`, never `Verified`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use memchr::memmem;

use crate::candidate::{
    Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment,
};
use crate::error::Result;
use crate::source::ReadOnlySource;

/// Represents a physical block range on the source media
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockRange {
    pub start: u64,
    pub end: u64, // exclusive
}

impl BlockRange {
    pub fn new(start: u64, length: u64) -> Self {
        Self {
            start,
            end: start.saturating_add(length),
        }
    }

    pub fn length(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn contains(&self, offset: u64) -> bool {
        offset >= self.start && offset < self.end
    }

    pub fn overlaps(&self, other: &BlockRange) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// A fragment with provenance and validation evidence
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedFragment {
    /// Physical block range on source
    pub range: BlockRange,
    /// Logical offset within the reconstructed file
    pub logical_offset: u64,
    /// Validation evidence specific to format
    pub evidence: FragmentEvidence,
    /// Confidence this fragment belongs to this file (0-100)
    pub confidence: u8,
    /// Format-specific metadata
    pub metadata: FragmentMetadata,
}

impl ValidatedFragment {
    pub fn to_segment(&self) -> Segment {
        Segment::data(self.range.start, self.range.length())
    }
}

/// Format-specific validation evidence
#[derive(Debug, Clone, PartialEq)]
pub enum FragmentEvidence {
    /// Contiguous range validated by format validator
    ExactContiguous,
    /// JPEG: Continuous RST marker sequence ending at EOI
    JpegRestartSequence { restart_count: usize },
    /// PNG: Chunk CRC-32 chain ending at IEND
    PngChunkCrcSequence { verified_chunks: u64 },
    /// ZIP: Entry CRC-32 + central directory + EOCD
    ZipCrcSequence { verified_entries: u64 },
    /// OGG: Page CRC-32 + serial/sequence ending at EOS
    OggPageCrcSequence { verified_pages: u64 },
    /// GZIP: Deflate stream state + CRC-32/ISIZE
    GzipStreamCrcIsize,
    /// MP4: Box chain with mdat closure + sample table consistency
    Mp4BoxSequence { verified_boxes: u64 },
    /// PDF: xref chain + object header validation
    PdfXrefSequence { verified_objects: u64 },
    /// HEIC/AVIF: ISO-BMFF box chain with item location boxes
    HeicItemLocationSequence { verified_items: u64 },
    /// MKV/WebM: EBML element size chain with CRC-32 where present
    MkvElementSequence { verified_elements: u64 },
    /// RAW photo (TIFF-based CR2/NEF/ARW/DNG): IFD chain with entry count/type validation
    RawIfdSequence { verified_ifds: u64 },
    /// OOXML: ZIP entry CRC + XML structure validation
    OoxmlStructureSequence { verified_parts: u64 },
    /// 7z: LZMA2 block CRC + folder structure
    SevenZipSequence { verified_folders: u64 },
    /// RIFF container (AVI/WAV): declared-size chunk chain consumed exactly
    RiffChunkSequence { verified_chunks: u64 },
    /// QuickTime MOV: ISO-BMFF box chain with moov/mdat closure
    MovBoxSequence { verified_boxes: u64 },
}

/// Format-specific metadata for fragments
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FragmentMetadata {
    /// JPEG: restart interval, SOF type
    pub jpeg_dri: Option<u16>,
    pub jpeg_sof_marker: Option<u8>,
    /// PNG: chunk type, CRC
    pub png_chunk_type: Option<[u8; 4]>,
    pub png_chunk_crc: Option<u32>,
    /// ZIP: entry name, compression method
    pub zip_entry_name: Option<String>,
    pub zip_compression: Option<u16>,
    /// MP4: box type, size
    pub mp4_box_type: Option<[u8; 4]>,
    /// HEIC: item ID, item type
    pub heic_item_id: Option<u32>,
    pub heic_item_type: Option<[u8; 4]>,
    /// OOXML: part name, relationship
    pub ooxml_part_name: Option<String>,
    pub ooxml_relationship_type: Option<String>,
}

/// A reconstruction candidate with full provenance
#[derive(Debug, Clone)]
pub struct ReconstructionCandidate {
    /// Canonical format name (e.g., "heic", "docx", "7z")
    pub format: String,
    /// Source offset of file header
    pub header_offset: u64,
    /// Ordered fragments
    pub fragments: Vec<ValidatedFragment>,
    /// Total reconstructed size
    pub total_size: u64,
    /// Whether reconstruction is complete (reached terminal marker)
    pub complete: bool,
    /// Overall confidence label
    pub confidence: ConfidenceLabel,
    /// Human-readable reason
    pub reason: String,
    /// Evidence class
    pub evidence: FragmentEvidence,
    /// Alternative reconstructions (for ambiguity detection)
    pub alternatives: Vec<AlternativeReconstruction>,
    /// Physical blocks covered (for non-overlap verification)
    pub covered_blocks: HashSet<BlockRange>,
}

/// An alternative reconstruction for the same header
#[derive(Debug, Clone)]
pub struct AlternativeReconstruction {
    pub fragments: Vec<ValidatedFragment>,
    pub total_size: u64,
    pub confidence: ConfidenceLabel,
    pub evidence: FragmentEvidence,
}

/// Fragment graph for a single format
pub struct FragmentGraph<'a> {
    format: Box<dyn FragmentFormat>,
    source: &'a dyn ReadOnlySource,
    free_ranges: Vec<BlockRange>,
    max_file_size: u64,
    search_budget: SearchBudget,
    cancelled: Arc<AtomicBool>,
}

impl<'a> fmt::Debug for FragmentGraph<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FragmentGraph")
            .field("format", &self.format.name())
            .field("free_ranges", &self.free_ranges.len())
            .field("max_file_size", &self.max_file_size)
            .finish()
    }
}

/// Search budget to prevent runaway exploration
#[derive(Debug, Clone, Copy)]
pub struct SearchBudget {
    pub max_nodes: u32,
    pub max_leaves: u32,
    pub max_depth: u32,
    pub max_total_size: u64,
}

impl Default for SearchBudget {
    fn default() -> Self {
        Self {
            max_nodes: 4096,
            max_leaves: 8,
            max_depth: 1024,
            max_total_size: 64 * 1024 * 1024 * 1024, // 64 GB default
        }
    }
}

/// A cheap byte pattern used to locate possible format headers.
///
/// `anchor_offset` is the distance from the candidate file header to the start
/// of `pattern`; for example, ISO-BMFF stores `ftyp` four bytes after the
/// header start.
#[derive(Debug, Clone, Copy)]
pub struct HeaderSignature {
    pub pattern: &'static [u8],
    pub anchor_offset: u64,
}

/// Trait for formats that support fragment graph reconstruction
pub trait FragmentFormat: Send + Sync + fmt::Debug {
    /// Canonical registry format name
    fn name(&self) -> &'static str;

    /// Maximum file size to consider
    fn max_size(&self) -> u64;

    /// Cheap signature used by the buffered header scanner. Formats without a
    /// reliable signature retain the slower byte-by-byte fallback.
    fn header_signature(&self) -> Option<HeaderSignature> {
        None
    }

    /// Check if offset starts this format, return header length
    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>>;

    /// Find complete contiguous extent from header, or None if fragmented
    fn find_contiguous_end(
        &self,
        source: &dyn ReadOnlySource,
        header_offset: u64,
        max_len: u64,
    ) -> Result<Option<u64>>;

    /// Parse header and return initial fragment + continuation state
    fn parse_header(
        &self,
        source: &dyn ReadOnlySource,
        header_offset: u64,
        range_end: u64,
    ) -> Result<Option<HeaderParseResult>>;

    /// Try to attach a free range to a continuation state
    fn attach_range(
        &self,
        source: &dyn ReadOnlySource,
        range: BlockRange,
        state: &ContinuationState,
    ) -> Result<AttachResult>;

    /// Validate assembled bytes end-to-end
    fn validate_assembled(
        &self,
        source: &dyn ReadOnlySource,
        fragments: &[ValidatedFragment],
    ) -> Result<bool>;

    /// Default search budget for this format
    fn search_budget(&self) -> SearchBudget {
        SearchBudget::default()
    }

    /// Format-specific fragment evidence type
    fn evidence_type(&self) -> FragmentEvidence;

    /// Create validator source from assembled bytes
    fn make_validator_source(&self, bytes: Vec<u8>) -> Box<dyn ReadOnlySource>;
}

/// Result of parsing a header in its free range
#[derive(Debug, Clone)]
pub struct HeaderParseResult {
    /// End of validated prefix in this range
    pub prefix_end: u64,
    /// Continuation state after prefix
    pub state: ContinuationState,
    /// Fragments from the prefix
    pub fragments: Vec<ValidatedFragment>,
    /// Whether this is a complete contiguous file
    pub is_complete: bool,
}

/// Continuation state for fragment chaining
#[derive(Debug, Clone, PartialEq)]
pub enum ContinuationState {
    /// At a structural boundary, ready for next unit
    Boundary,
    /// Mid-structure, need to complete current unit
    MidStructure {
        /// Description of what needs completion
        description: String,
        /// Bytes already consumed in this unit
        consumed: u64,
        /// Total expected size of this unit
        expected: u64,
        /// Validation state for cross-boundary verification
        validation: ValidationState,
    },
    /// Terminal state reached
    Terminal,
}

/// Validation state for cross-boundary verification
#[derive(Debug, Clone, PartialEq)]
pub enum ValidationState {
    None,
    Jpeg {
        restart_interval: u16,
        expected_rst: u8,
        markers_seen: usize,
    },
    Png {
        pending_chunk: PngPendingChunk,
    },
    Zip {
        current_entry: ZipEntryState,
    },
    Mp4 {
        box_stack: Vec<Mp4BoxState>,
    },
    Heic {
        item_locations: Vec<HeicItemLocation>,
    },
    Ooxml {
        current_part: OoxmlPartState,
    },
    SevenZip {
        folder_stack: Vec<SevenZipFolderState>,
    },
    Pdf {
        xref_state: PdfXrefState,
    },
    Ogg {
        serial: u32,
        expected_sequence: u64,
    },
    Gzip {
        deflate_state: Vec<u8>,
    },
    /// Generic extent-guided continuation (TIFF RAW strips/tiles, MKV segment
    /// body): data extents still required to complete the file, in absolute
    /// source coordinates. Attachment only accepts ranges overlapping a
    /// pending extent and terminates at the last extent's end; final proof is
    /// always the format's `validate_assembled`.
    PendingExtents {
        pending_extents: Vec<BlockRange>,
    },
}

/// PNG pending chunk across boundary
#[derive(Debug, Clone, PartialEq)]
pub struct PngPendingChunk {
    pub typ: [u8; 4],
    pub data_len: u64,
    pub data_prefix_offset: u64,
    pub data_prefix_len: u64,
    pub crc_prefix_len: u8,
    pub crc_prefix: [u8; 4],
    pub remaining: u64,
}

/// ZIP entry state
#[derive(Debug, Clone, PartialEq)]
pub struct ZipEntryState {
    pub name: String,
    pub compression: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
}

/// MP4 box state
#[derive(Debug, Clone, PartialEq)]
pub struct Mp4BoxState {
    pub box_type: [u8; 4],
    pub size: u64,
    pub header_size: u8,
    pub content_offset: u64,
    pub content_consumed: u64,
    pub is_mdat: bool,
}

/// HEIC item location
#[derive(Debug, Clone, PartialEq)]
pub struct HeicItemLocation {
    pub item_id: u32,
    pub construction_method: u8,
    pub data_reference_index: u16,
    pub base_offset: u64,
    pub extents: Vec<BlockRange>,
    pub item_type: [u8; 4],
    pub complete: bool,
}

/// HEIC item property association
#[derive(Debug, Clone, PartialEq)]
pub struct HeicItemPropertyAssociation {
    pub item_id: u32,
    pub property_index: u32,
    pub essential: bool,
}

/// ISO-BMFF box header
#[derive(Debug, Clone, PartialEq)]
pub struct BoxHeader {
    pub boxtype: [u8; 4],
    pub size: u64,
    pub header_size: u8,
    pub extended: bool,
}

/// HEIC meta box parsed data
#[derive(Debug, Clone, Default)]
pub struct HeicMeta {
    pub pitm: Option<u32>,
    pub iloc: Option<Vec<HeicItemLocation>>,
    pub ipma: Option<Vec<HeicItemPropertyAssociation>>,
}

/// OOXML part state
#[derive(Debug, Clone, PartialEq)]
pub struct OoxmlPartState {
    pub part_name: String,
    pub relationship_type: Option<String>,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    pub local_header_offset: u64,
}

/// 7z folder state
#[derive(Debug, Clone, PartialEq)]
pub struct SevenZipFolderState {
    pub folder_index: u32,
    pub coders: Vec<SevenZipCoder>,
    pub bind_pairs: Vec<SevenZipBindPair>,
    pub packed_streams: Vec<u64>,
    pub unpack_sizes: Vec<u64>,
    pub crcs: Vec<u32>,
}

/// 7z coder
#[derive(Debug, Clone, PartialEq)]
pub struct SevenZipCoder {
    pub method: u64,
    pub num_in_streams: u32,
    pub num_out_streams: u32,
}

/// 7z bind pair
#[derive(Debug, Clone, PartialEq)]
pub struct SevenZipBindPair {
    pub in_index: u32,
    pub out_index: u32,
}

/// PDF xref state
#[derive(Debug, Clone, PartialEq)]
pub struct PdfXrefState {
    pub trailer_size: u32,
    pub prev_offset: Option<u64>,
    pub verified_objects: HashMap<u32, u64>, // obj_num -> offset
}

/// Result of attaching a range
#[derive(Debug, Clone, PartialEq)]
pub enum AttachResult {
    /// Range consumed, reached terminal state
    Complete {
        fragment: ValidatedFragment,
        chunks_added: u64,
    },
    /// Range consumed, continues to next range
    Continue {
        fragment: ValidatedFragment,
        new_state: ContinuationState,
        chunks_added: u64,
    },
    /// Range cannot continue this chain
    None,
}

impl<'a> FragmentGraph<'a> {
    pub fn new(
        format: Box<dyn FragmentFormat>,
        source: &'a dyn ReadOnlySource,
        free_ranges: Vec<BlockRange>,
        cancelled: Arc<AtomicBool>,
    ) -> Self {
        let max_file_size = format.max_size();
        let search_budget = format.search_budget();
        Self {
            format,
            source,
            free_ranges,
            max_file_size,
            search_budget,
            cancelled,
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    /// Find all headers in free ranges using buffered signature scanning.
    ///
    /// Formats that expose a [`HeaderSignature`] are located with substring
    /// search in 256 KiB chunks. The final `signature.len() - 1` bytes of each
    /// chunk overlap the next chunk so signatures crossing a boundary are
    /// found. [`FragmentFormat::find_header`] still validates every candidate;
    /// the signature is only a prefilter. Formats without a signature retain
    /// the slower byte-by-byte fallback. Seeds are capped per format to keep
    /// noisy media bounded.
    pub fn find_headers(&self) -> Result<Vec<(u64, BlockRange)>> {
        const MAX_HEADER_SEEDS: usize = 4096;
        const CHUNK: u64 = 256 * 1024;

        let mut headers = Vec::new();
        for range in &self.free_ranges {
            if headers.len() >= MAX_HEADER_SEEDS {
                break;
            }

            if let Some(signature) = self.format.header_signature() {
                let overlap = signature.pattern.len().saturating_sub(1) as u64;
                let mut chunk_start = range.start;

                while chunk_start < range.end && headers.len() < MAX_HEADER_SEEDS {
                    if self.is_cancelled() {
                        return Ok(headers);
                    }

                    let read_len = CHUNK
                        .saturating_add(overlap)
                        .min(range.end.saturating_sub(chunk_start))
                        as usize;
                    let data = self.source.read_vec(chunk_start, read_len as u64)?;

                    for relative in memmem::find_iter(&data, signature.pattern) {
                        if headers.len() >= MAX_HEADER_SEEDS {
                            break;
                        }
                        let signature_offset = chunk_start + relative as u64;
                        let header_offset =
                            signature_offset.saturating_sub(signature.anchor_offset);

                        // The anchor may lie before the current chunk when the
                        // signature is near its start, but it must remain in
                        // the free range being scanned.
                        if header_offset < range.start || header_offset >= range.end {
                            continue;
                        }

                        if let Some(header_len) =
                            self.format.find_header(self.source, header_offset)?
                        {
                            if header_len > 0 {
                                headers.push((header_offset, *range));
                            }
                        }
                    }

                    if chunk_start.saturating_add(CHUNK) >= range.end {
                        break;
                    }
                    chunk_start = chunk_start.saturating_add(CHUNK);
                }

                continue;
            }

            let mut offset = range.start;
            while offset < range.end && headers.len() < MAX_HEADER_SEEDS {
                if self.is_cancelled() {
                    return Ok(headers);
                }
                let remaining = range.end.saturating_sub(offset);
                let n = remaining.min(CHUNK) as usize;
                let data = self.source.read_vec(offset, n as u64)?;
                let len = data.len();

                let mut i = 0usize;
                while i < len {
                    if headers.len() >= MAX_HEADER_SEEDS {
                        break;
                    }
                    let abs = offset + i as u64;
                    if let Some(header_len) = self.format.find_header(self.source, abs)? {
                        if header_len > 0 {
                            headers.push((abs, *range));
                            i += header_len.max(1) as usize;
                        } else {
                            i += 1;
                        }
                    } else {
                        i += 1;
                    }
                }
                offset += len as u64;
            }
        }
        Ok(headers)
    }

    /// Reconstruct all fragmented files of this format.
    ///
    /// Returns at most one candidate per header: exactly one complete valid
    /// chain is required, zero or multiple produce `None` (fail closed).
    pub fn reconstruct_all(&self) -> Result<Vec<ReconstructionCandidate>> {
        let headers = self.find_headers()?;
        let mut candidates = Vec::new();

        for (header_offset, header_range) in headers {
            if self.is_cancelled() {
                break;
            }

            // Check if contiguous (primary carver owns complete files)
            let range_end = header_range.end.min(self.source.len());
            let max_len = self
                .max_file_size
                .min(range_end.saturating_sub(header_offset));

            if let Some(contiguous_len) =
                self.format
                    .find_contiguous_end(self.source, header_offset, max_len)?
            {
                if contiguous_len > 0 {
                    let end = header_offset.saturating_add(contiguous_len);
                    if end <= range_end {
                        continue; // Complete contiguous file - primary carver handles this
                    }
                }
            }

            // Attempt fragment graph reconstruction
            if let Some(reconstruction) =
                self.reconstruct_from_header(header_offset, header_range)?
            {
                candidates.push(reconstruction);
            }
        }

        Ok(candidates)
    }

    /// Reconstruct a single file from header using fragment graph.
    fn reconstruct_from_header(
        &self,
        header_offset: u64,
        header_range: BlockRange,
    ) -> Result<Option<ReconstructionCandidate>> {
        // Parse header in its range
        let parse_result =
            match self
                .format
                .parse_header(self.source, header_offset, header_range.end)?
            {
                Some(r) => r,
                None => return Ok(None),
            };

        if parse_result.is_complete {
            return Ok(None); // Contiguous - primary carver owns it
        }

        let continuation_start = self
            .free_ranges
            .iter()
            .position(|r| r.start >= header_range.end)
            .unwrap_or(self.free_ranges.len());

        let continuation_ranges = &self.free_ranges[continuation_start..];
        // Search for valid fragment chains (bounded iterative DFS)
        let search = FragmentSearch::new(
            self.format.as_ref(),
            self.source,
            header_offset,
            parse_result,
            continuation_ranges,
            self.search_budget,
            self.cancelled.clone(),
        );

        let results = search.search()?;

        // Filter: exactly one complete chain required
        let complete_chains: Vec<_> = results.into_iter().filter(|r| r.complete).collect();

        if complete_chains.len() != 1 {
            return Ok(None); // Zero or multiple valid chains = ambiguous
        }

        let chain = complete_chains.into_iter().next().unwrap();

        // Final validation of assembled bytes
        if !self
            .format
            .validate_assembled(self.source, &chain.fragments)?
        {
            return Ok(None);
        }

        // Build covered blocks set for non-overlap verification
        let mut covered_blocks = HashSet::new();
        for frag in &chain.fragments {
            covered_blocks.insert(frag.range);
        }

        // Check for alternative reconstructions (ambiguity)
        let alternatives = self.find_alternatives(&chain, continuation_ranges)?;

        let fragments = chain.fragments.clone();
        let fragments_len = chain.fragments.len();
        Ok(Some(ReconstructionCandidate {
            format: self.format.name().to_string(),
            header_offset,
            fragments,
            total_size: chain.total_size,
            complete: true,
            // Multi-fragment is Likely, never Verified; single-fragment keeps
            // the chain's own label (which is Likely unless the format proves
            // contiguity, in which case reconstruct_from_header already
            // returned None above).
            confidence: if fragments_len > 1 {
                ConfidenceLabel::Likely
            } else {
                chain.confidence
            },
            reason: chain.reason,
            evidence: chain.evidence,
            alternatives,
            covered_blocks,
        }))
    }

    /// Find alternative reconstructions for ambiguity detection.
    ///
    /// Re-runs the bounded fragment search with a larger leaf budget to
    /// discover near-miss alternative chains for the same header. Returns all
    /// complete chains except the primary one, so examiners can see when a
    /// reconstruction is not unique. Fail-closed: on search error or budget
    /// exhaustion, returns an empty (but successful) vec rather than failing
    /// the whole reconstruction.
    fn find_alternatives(
        &self,
        primary: &ReconstructionCandidate,
        _continuation_ranges: &[BlockRange],
    ) -> Result<Vec<AlternativeReconstruction>> {
        // Re-derive the header parse result so we can seed a fresh search.
        let parse_result =
            match self
                .format
                .parse_header(self.source, primary.header_offset, u64::MAX)
            {
                Ok(Some(r)) => r,
                Ok(None) | Err(_) => return Ok(Vec::new()),
            };

        // Find the continuation start offset (first free range at/after header end).
        let header_end = primary
            .fragments
            .first()
            .map(|f| f.range.end)
            .unwrap_or(primary.header_offset);
        let continuation_start = self
            .free_ranges
            .iter()
            .position(|r| r.start >= header_end)
            .unwrap_or(self.free_ranges.len());
        let ranges = &self.free_ranges[continuation_start..];

        // Search with a larger leaf budget to surface alternatives. The primary
        // chain already used the normal budget; here we allow more leaves to
        // capture near-miss alternatives without risking runaway exploration.
        let alt_budget = SearchBudget {
            max_nodes: self.search_budget.max_nodes.saturating_mul(2),
            max_leaves: 32,
            max_depth: self.search_budget.max_depth,
            max_total_size: self.search_budget.max_total_size,
        };

        let search = FragmentSearch::new(
            self.format.as_ref(),
            self.source,
            primary.header_offset,
            parse_result,
            ranges,
            alt_budget,
            self.cancelled.clone(),
        );

        let results = match search.search() {
            Ok(r) => r,
            Err(_) => return Ok(Vec::new()),
        };

        // Collect complete chains, excluding the primary fragment set.
        let mut alternatives = Vec::new();
        for chain in results {
            if !chain.complete {
                continue;
            }
            // Skip the primary chain (same fragment set).
            if chain.fragments.len() == primary.fragments.len()
                && chain
                    .fragments
                    .iter()
                    .zip(primary.fragments.iter())
                    .all(|(a, b)| a.range == b.range)
            {
                continue;
            }
            alternatives.push(AlternativeReconstruction {
                fragments: chain.fragments,
                total_size: chain.total_size,
                confidence: ConfidenceLabel::Likely,
                evidence: chain.evidence,
            });
            if alternatives.len() >= 8 {
                break;
            }
        }

        Ok(alternatives)
    }
}

/// Search state for fragment graph reconstruction.
///
/// Iterative DFS with an explicit stack. The working fragment vector is
/// reused via push/pop across branches, so no per-branch cloning occurs.
/// Cumulative physical size and non-overlap are tracked incrementally and
/// pruned at every node (not just leaves).
struct FragmentSearch<'a> {
    format: &'a dyn FragmentFormat,
    source: &'a dyn ReadOnlySource,
    header_offset: u64,
    initial_fragments: Vec<ValidatedFragment>,
    initial_state: ContinuationState,
    continuation_ranges: &'a [BlockRange],
    budget: SearchBudget,
    cancelled: Arc<AtomicBool>,
    nodes_explored: u32,
    leaves_found: u32,
    solutions: Vec<ReconstructionCandidate>,
    aborted: bool,
}

/// A stack frame for the iterative DFS. Each frame records where we are in
/// the continuation-range list for a given continuation state.
#[derive(Clone)]
struct DfsFrame {
    range_index: usize,
    state: ContinuationState,
    fragments_len: usize, // length of working fragments vec when this frame was pushed
    total_size: u64,
    depth: u32,
}

impl<'a> FragmentSearch<'a> {
    fn new(
        format: &'a dyn FragmentFormat,
        source: &'a dyn ReadOnlySource,
        header_offset: u64,
        parse_result: HeaderParseResult,
        continuation_ranges: &'a [BlockRange],
        budget: SearchBudget,
        cancelled: Arc<AtomicBool>,
    ) -> Self {
        Self {
            format,
            source,
            header_offset,
            initial_fragments: parse_result.fragments,
            initial_state: parse_result.state,
            continuation_ranges,
            budget,
            cancelled,
            nodes_explored: 0,
            leaves_found: 0,
            solutions: Vec::new(),
            aborted: false,
        }
    }

    fn search(mut self) -> Result<Vec<ReconstructionCandidate>> {
        // Working state reused across the entire search (no per-branch clone).
        let mut fragments: Vec<ValidatedFragment> = self.initial_fragments.clone();
        let mut total_size: u64 = fragments.iter().map(|f| f.range.length()).sum();
        let mut covered: Vec<BlockRange> = fragments.iter().map(|f| f.range).collect();

        // Explicit stack: each entry is the point to resume in range list.
        // We push frames for each candidate continuation range at the current
        // state, then pop and process depth-first.
        let mut stack: Vec<DfsFrame> = Vec::new();

        // Seed the stack with all continuation ranges at the initial state.
        for i in (0..self.continuation_ranges.len()).rev() {
            stack.push(DfsFrame {
                range_index: i,
                state: self.initial_state.clone(),
                fragments_len: fragments.len(),
                total_size,
                depth: 0,
            });
        }

        while let Some(frame) = stack.pop() {
            if self.aborted || self.is_cancelled() {
                break;
            }
            if frame.depth >= self.budget.max_depth {
                self.aborted = true;
                break;
            }
            if self.nodes_explored >= self.budget.max_nodes {
                self.aborted = true;
                break;
            }
            if self.leaves_found >= self.budget.max_leaves {
                self.aborted = true;
                break;
            }

            // Restore working state to this frame's snapshot.
            fragments.truncate(frame.fragments_len);
            total_size = frame.total_size;
            covered.truncate(frame.fragments_len);

            let state = frame.state;
            let mut range_index = frame.range_index;

            // Try each continuation range starting at range_index.
            'range_loop: while range_index < self.continuation_ranges.len() {
                if self.aborted || self.is_cancelled() {
                    break 'range_loop;
                }
                let range = self.continuation_ranges[range_index];
                range_index += 1;

                // Non-overlap check: this range must not overlap any already
                // selected fragment range.
                if covered.iter().any(|c| c.overlaps(&range)) {
                    continue;
                }

                // Cumulative physical size check.
                let new_total = total_size.saturating_add(range.length());
                if new_total > self.budget.max_total_size {
                    continue;
                }

                match self.format.attach_range(self.source, range, &state)? {
                    AttachResult::Complete { fragment, .. } => {
                        self.nodes_explored += 1;

                        // Tentatively apply.
                        fragments.push(fragment);
                        total_size = new_total;
                        covered.push(range);

                        if total_size > self.budget.max_total_size {
                            fragments.pop();
                            covered.pop();
                            total_size = total_size.saturating_sub(range.length());
                            continue;
                        }

                        // Terminal solution found.
                        self.leaves_found += 1;
                        let evidence = self.format.evidence_type();
                        let solution = ReconstructionCandidate {
                            format: self.format.name().to_string(),
                            header_offset: self.header_offset,
                            fragments: fragments.clone(),
                            total_size,
                            complete: true,
                            confidence: ConfidenceLabel::Likely,
                            reason: format!(
                                "{} fragments; evidence: {:?}",
                                fragments.len(),
                                evidence
                            ),
                            evidence,
                            alternatives: Vec::new(),
                            covered_blocks: covered.iter().copied().collect(),
                        };
                        self.solutions.push(solution);

                        // If we already have more than one solution we can
                        // stop early (fail closed anyway), but keep searching
                        // to respect the budget; the caller decides ambiguity.
                        if self.leaves_found > self.budget.max_leaves {
                            self.aborted = true;
                            break 'range_loop;
                        }

                        // Undo tentative application and continue searching.
                        fragments.pop();
                        covered.pop();
                        total_size = total_size.saturating_sub(range.length());
                    }
                    AttachResult::Continue {
                        fragment,
                        new_state,
                        ..
                    } => {
                        self.nodes_explored += 1;

                        // Tentatively apply and push a frame to resume after
                        // this range, then descend into the new state at the
                        // next range.
                        fragments.push(fragment);
                        total_size = new_total;
                        covered.push(range);

                        if total_size <= self.budget.max_total_size {
                            // Push resume frame: continue with remaining ranges
                            // at the *pre-attach* state.
                            stack.push(DfsFrame {
                                range_index,
                                state: state.clone(),
                                fragments_len: fragments.len() - 1,
                                total_size: total_size.saturating_sub(range.length()),
                                depth: frame.depth + 1,
                            });
                            // Descend: new state, next range (range_index was
                            // already incremented past the range we just
                            // attached).
                            stack.push(DfsFrame {
                                range_index,
                                state: new_state,
                                fragments_len: fragments.len(),
                                total_size,
                                depth: frame.depth + 1,
                            });
                        } else {
                            fragments.pop();
                            covered.pop();
                            total_size = total_size.saturating_sub(range.length());
                        }
                    }
                    AttachResult::None => {
                        // This range doesn't work, try next.
                    }
                }
            }
        }

        Ok(self.solutions)
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

/// Convert ReconstructionCandidate to Candidate for session integration
pub fn reconstruction_to_candidate(
    rec: ReconstructionCandidate,
    volume_offset: u64,
    next_id: &mut u64,
) -> crate::candidate::Candidate {
    *next_id += 1;
    let id = *next_id;

    let segments: Vec<Segment> = rec.fragments.iter().map(|f| f.to_segment()).collect();

    let (label, score) = if rec.fragments.len() > 1 {
        (ConfidenceLabel::Likely, 70)
    } else {
        (rec.confidence, 90)
    };

    let confidence = Confidence::new(label, score, vec![rec.reason.clone()]);

    let mut candidate = crate::candidate::Candidate::new(
        format!("fragmented_{}_{}", rec.format, id),
        rec.total_size,
        rec.format.clone(),
        DataLocation::Segments { segments },
        RecoveryMethod::Carved,
        confidence,
        "carved",
    );
    candidate.id = id;
    candidate.complete = rec.complete;
    candidate.state = EntryState::Carved;
    candidate.volume_offset = volume_offset;
    candidate.record_id = Some(format!("carve@{:#x}", rec.header_offset));
    candidate.validation = vec![format!(
        "{} fragments; evidence: {:?}; alternatives: {}",
        rec.fragments.len(),
        rec.evidence,
        rec.alternatives.len()
    )];
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_block_range() {
        let r = BlockRange::new(100, 50);
        assert_eq!(r.start, 100);
        assert_eq!(r.end, 150);
        assert_eq!(r.length(), 50);
        assert!(r.contains(120));
        assert!(!r.contains(150));
    }

    #[test]
    fn test_block_range_overlap() {
        let a = BlockRange::new(100, 50);
        let b = BlockRange::new(120, 50);
        let c = BlockRange::new(200, 50);
        assert!(a.overlaps(&b));
        assert!(!a.overlaps(&c));
    }
}
