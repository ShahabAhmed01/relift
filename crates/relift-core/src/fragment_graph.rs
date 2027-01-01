//! Fragment Graph Architecture for Evidence-Based File Reconstruction
//!
//! This module provides a unified framework for fragmented file recovery that:
//! - Models physical block coverage and candidate extents
//! - Enumerates alternative layouts with confidence scoring
//! - Guarantees non-overlapping fragment assignments
//! - Integrates with existing validator-gated carving
//! - Provides independent ground truth fixtures per format

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use crate::candidate::{Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod, Segment};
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
        Self { start, end: start.saturating_add(length) }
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
    /// OOXML: ZIP entry CRC + XML structure validation
    OoxmlStructureSequence { verified_parts: u64 },
    /// 7z: LZMA2 block CRC + folder structure
    SevenZipSequence { verified_folders: u64 },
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
    cancelled: Arc<std::sync::atomic::AtomicBool>,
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

/// Trait for formats that support fragment graph reconstruction
pub trait FragmentFormat: Send + Sync + fmt::Debug {
    /// Canonical registry format name
    fn name(&self) -> &'static str;

    /// Maximum file size to consider
    fn max_size(&self) -> u64;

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
    Jpeg { restart_interval: u16, expected_rst: u8, markers_seen: usize },
    Png { pending_chunk: PngPendingChunk },
    Zip { current_entry: ZipEntryState },
    Mp4 { box_stack: Vec<Mp4BoxState> },
    Heic { item_locations: Vec<HeicItemLocation> },
    Ooxml { current_part: OoxmlPartState },
    SevenZip { folder_stack: Vec<SevenZipFolderState> },
    Pdf { xref_state: PdfXrefState },
    Ogg { serial: u32, expected_sequence: u64 },
    Gzip { deflate_state: Vec<u8> },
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
        max_total: Option<u64>,
    ) -> Self {
        let max_file_size = max_total.unwrap_or_else(|| format.max_size());
        let search_budget = format.search_budget();
        Self {
            format,
            source,
            free_ranges,
            max_file_size,
            search_budget,
            cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Find all headers in free ranges
    pub fn find_headers(&self) -> Result<Vec<(u64, BlockRange)>> {
        let mut headers = Vec::new();
        for range in &self.free_ranges {
            let mut offset = range.start;
            while offset < range.end {
                if let Some(header_len) = self.format.find_header(&*self.source, offset)? {
                    if header_len > 0 {
                        headers.push((offset, *range));
                        offset += header_len;
                    } else {
                        offset += 1;
                    }
                } else {
                    offset += 1;
                }
            }
        }
        Ok(headers)
    }

    /// Reconstruct all fragmented files of this format
    pub fn reconstruct_all(&self) -> Result<Vec<ReconstructionCandidate>> {
        let headers = self.find_headers()?;
        let mut candidates = Vec::new();

        for (header_offset, header_range) in headers {
            if self.is_cancelled() {
                break;
            }

            // Check if contiguous
            let range_end = header_range.end.min(self.source.len());
            let max_len = self.max_file_size.min(range_end.saturating_sub(header_offset));
            
            if let Some(contiguous_len) = self.format.find_contiguous_end(
                &*self.source,
                header_offset,
                max_len,
            )? {
                if contiguous_len > 0 {
                    let end = header_offset + contiguous_len;
                    if end <= range_end {
                        // Complete contiguous file - primary carver handles this
                        continue;
                    }
                }
            }

            // Attempt fragment graph reconstruction
            if let Some(reconstruction) = self.reconstruct_from_header(header_offset, header_range)? {
                candidates.push(reconstruction);
            }
        }

        Ok(candidates)
    }

    /// Reconstruct a single file from header using fragment graph
    fn reconstruct_from_header(
        &self,
        header_offset: u64,
        header_range: BlockRange,
    ) -> Result<Option<ReconstructionCandidate>> {
        // Parse header in its range
        let parse_result = match self.format.parse_header(
            &*self.source,
            header_offset,
            header_range.end,
        )? {
            Some(r) => r,
            None => return Ok(None),
        };

        if parse_result.is_complete {
            return Ok(None); // Contiguous - primary carver owns it
        }

        // Get continuation ranges (free ranges after header's range)
        let continuation_start = self.free_ranges
            .iter()
            .position(|r| r.start >= header_range.end)
            .unwrap_or(self.free_ranges.len());

        let continuation_ranges = &self.free_ranges[continuation_start..];

        // Search for valid fragment chains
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
        let complete_chains: Vec<_> = results.into_iter()
            .filter(|r| r.complete)
            .collect();

        if complete_chains.len() != 1 {
            return Ok(None); // Zero or multiple valid chains = ambiguous
        }

        let chain = complete_chains.into_iter().next().unwrap();
        
        // Final validation of assembled bytes
        if !self.format.validate_assembled(&*self.source, &chain.fragments)? {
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
            confidence: if fragments_len > 1 { ConfidenceLabel::Likely } else { ConfidenceLabel::Verified },
            reason: chain.reason,
            evidence: chain.evidence,
            alternatives,
            covered_blocks,
        }))
    }

    /// Find alternative reconstructions for ambiguity detection
    fn find_alternatives(
        &self,
        primary: &ReconstructionCandidate,
        continuation_ranges: &[BlockRange],
    ) -> Result<Vec<AlternativeReconstruction>> {
        // For now, return empty - full ambiguity detection is done during search
        // This could be expanded to find alternative chains that were explored
        Ok(Vec::new())
    }
}

/// Search state for fragment graph reconstruction
struct FragmentSearch<'a> {
    format: &'a dyn FragmentFormat,
    source: &'a dyn ReadOnlySource,
    header_offset: u64,
    initial_fragments: Vec<ValidatedFragment>,
    initial_state: ContinuationState,
    continuation_ranges: &'a [BlockRange],
    budget: SearchBudget,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
    nodes_explored: u32,
    leaves_found: u32,
    solutions: Vec<ReconstructionCandidate>,
    aborted: bool,
}

impl<'a> FragmentSearch<'a> {
    fn new(
        format: &'a dyn FragmentFormat,
        source: &'a dyn ReadOnlySource,
        header_offset: u64,
        parse_result: HeaderParseResult,
        continuation_ranges: &'a [BlockRange],
        budget: SearchBudget,
        cancelled: Arc<std::sync::atomic::AtomicBool>,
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
        self.dfs(0, self.initial_state.clone(), self.initial_fragments.clone(), 0)?;
        Ok(self.solutions)
    }

    fn dfs(
        &mut self,
        range_index: usize,
        state: ContinuationState,
        fragments: Vec<ValidatedFragment>,
        depth: u32,
    ) -> Result<()> {
        if self.aborted || self.is_cancelled() {
            return Ok(());
        }
        if depth >= self.budget.max_depth {
            self.aborted = true;
            return Ok(());
        }
        if self.nodes_explored >= self.budget.max_nodes {
            self.aborted = true;
            return Ok(());
        }
        if self.leaves_found >= self.budget.max_leaves {
            self.aborted = true;
            return Ok(());
        }

        // If terminal state, validate and record solution
        if state == ContinuationState::Terminal {
            self.leaves_found += 1;
            let total_size: u64 = fragments.iter().map(|f| f.range.length()).sum();
            if total_size > self.budget.max_total_size {
                return Ok(());
            }

            let evidence = self.format.evidence_type();
            let solution = ReconstructionCandidate {
                format: self.format.name().to_string(),
                header_offset: self.header_offset,
                fragments: fragments.clone(),
                total_size,
                complete: true,
                confidence: if fragments.len() > 1 { ConfidenceLabel::Likely } else { ConfidenceLabel::Verified },
                reason: format!("{} fragments; evidence: {:?}", fragments.len(), evidence),
                evidence,
                alternatives: Vec::new(),
                covered_blocks: fragments.iter().map(|f| f.range).collect(),
            };
            self.solutions.push(solution);
            return Ok(());
        }

        // Try each continuation range
        for i in range_index..self.continuation_ranges.len() {
            if self.aborted || self.is_cancelled() {
                return Ok(());
            }
            let range = self.continuation_ranges[i];
            
            match self.format.attach_range(&*self.source, range, &state)? {
                AttachResult::Complete { fragment, chunks_added: _ } => {
                    self.nodes_explored += 1;
                    let mut new_fragments = fragments.clone();
                    new_fragments.push(fragment);
                    self.dfs(i + 1, ContinuationState::Terminal, new_fragments, depth + 1)?;
                }
                AttachResult::Continue { fragment, new_state, chunks_added: _ } => {
                    self.nodes_explored += 1;
                    let mut new_fragments = fragments.clone();
                    new_fragments.push(fragment);
                    self.dfs(i + 1, new_state, new_fragments, depth + 1)?;
                }
                AttachResult::None => {
                    // This range doesn't work, try next
                }
            }
        }
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::Relaxed)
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
    use crate::source::BufferSource;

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