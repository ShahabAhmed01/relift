use serde::{Deserialize, Serialize};

use crate::source::hex;

/// How a candidate was found. This is part of the user-facing provenance and is
/// never reduced to a single "recovered" boolean.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryMethod {
    /// Deleted record in the NTFS Master File Table, resident data.
    NtfsMftResident,
    /// Deleted record in the NTFS Master File Table, non-resident data runs.
    NtfsMftRuns,
    /// Deleted FAT directory entry.
    FatDirectory,
    /// Deleted exFAT directory entry set.
    ExfatDirectory,
    /// Deleted ext2/3/4 inode.
    ExtInode,
    /// Name recovered from filesystem directory slack / stale entries.
    DirectorySlack,
    /// Signature carving with structural validation.
    Carved,
    /// Metadata identified a file but its content location is not available.
    MetadataOnly,
    /// Full metadata recovery (original name, path, timestamps).
    Metadata,
}

/// Recovery likelihood assessment - how likely the recovered bytes represent
/// the original file content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryLikelihood {
    /// Strong evidence: original allocation intact, metadata consistent,
    /// structural validation passed, no known overwrites.
    Intact,
    /// Good evidence: original allocation likely intact but with some
    /// assumptions (e.g., contiguous allocation where chain was cleared).
    Likely,
    /// Partial evidence: known gaps, overwrites, or incomplete reconstruction.
    Partial,
    /// Conflicting evidence: clusters reused, multiple reconstructions possible.
    Overwritten,
    /// Unreadable: source read errors prevent recovery.
    Unreadable,
    /// Insufficient evidence to assess.
    #[default]
    Unknown,
}

impl RecoveryLikelihood {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Intact => "intact",
            Self::Likely => "likely",
            Self::Partial => "partial",
            Self::Overwritten => "overwritten",
            Self::Unreadable => "unreadable",
            Self::Unknown => "unknown",
        }
    }

    /// Returns true if the likelihood suggests recovery is worth attempting.
    pub fn is_recoverable(self) -> bool {
        matches!(self, Self::Intact | Self::Likely | Self::Partial)
    }

    /// Sort order for filtering (best to worst).
    pub fn rank(self) -> u8 {
        match self {
            Self::Intact => 5,
            Self::Likely => 4,
            Self::Partial => 3,
            Self::Overwritten => 2,
            Self::Unreadable => 1,
            Self::Unknown => 0,
        }
    }
}

/// Assessment confidence - how strong and complete the evidence is behind
/// the recovery likelihood judgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentConfidence {
    /// High: multiple independent evidence sources agree (e.g., allocation bitmap
    /// + metadata + structural validation all consistent).
    High,
    /// Medium: primary evidence is strong but some secondary checks unavailable.
    Medium,
    /// Low: single evidence source or significant gaps in evidence chain.
    Low,
    /// Very low: evidence is minimal or contradictory.
    #[default]
    VeryLow,
}

impl AssessmentConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::VeryLow => "very_low",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::High => 4,
            Self::Medium => 3,
            Self::Low => 2,
            Self::VeryLow => 1,
        }
    }
}

impl RecoveryMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NtfsMftResident => "ntfs-mft-resident",
            Self::NtfsMftRuns => "ntfs-mft-runs",
            Self::FatDirectory => "fat-directory",
            Self::ExfatDirectory => "exfat-directory",
            Self::ExtInode => "ext-inode",
            Self::DirectorySlack => "directory-slack",
            Self::Carved => "carved",
            Self::MetadataOnly => "metadata-only",
            Self::Metadata => "metadata",
        }
    }

    pub fn preserves_name(self) -> bool {
        !matches!(self, Self::Carved)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLabel {
    /// Structure validates end to end and the evidence is internally
    /// consistent. This is not a cryptographic guarantee for metadata recovery.
    Verified,
    /// Strong evidence, but at least one assumption (for example, a contiguous
    /// guess where the allocation chain was cleared) is involved.
    Likely,
    /// Partially recoverable or partially overwritten.
    Partial,
    /// Detected only; content is not locatable or could not be validated.
    #[default]
    Unverified,
}

impl ConfidenceLabel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Likely => "likely",
            Self::Partial => "partial",
            Self::Unverified => "unverified",
        }
    }

    /// Convert legacy label to the new two-dimensional model.
    pub fn to_likelihood(self) -> RecoveryLikelihood {
        match self {
            Self::Verified => RecoveryLikelihood::Intact,
            Self::Likely => RecoveryLikelihood::Likely,
            Self::Partial => RecoveryLikelihood::Partial,
            Self::Unverified => RecoveryLikelihood::Unknown,
        }
    }

    pub fn to_assessment(self) -> AssessmentConfidence {
        match self {
            Self::Verified => AssessmentConfidence::High,
            Self::Likely => AssessmentConfidence::Medium,
            Self::Partial => AssessmentConfidence::Low,
            Self::Unverified => AssessmentConfidence::VeryLow,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Confidence {
    /// Legacy single-label confidence (kept for backward compatibility).
    #[serde(default)]
    pub label: ConfidenceLabel,
    /// 0..=100. This is a heuristic based on named evidence, not a calibrated
    /// probability and never a fabricated success percentage.
    #[serde(default)]
    pub score: u8,
    pub reasons: Vec<String>,

    /// New two-dimensional evidence model.
    /// Recovery likelihood: how likely the recovered bytes represent the original.
    #[serde(default)]
    pub likelihood: RecoveryLikelihood,
    /// Assessment confidence: how strong the evidence behind the likelihood is.
    #[serde(default)]
    pub assessment: AssessmentConfidence,
    /// Specific evidence tags for machine-readable filtering.
    #[serde(default)]
    pub evidence: Vec<EvidenceTag>,
}

/// Machine-readable evidence tags for filtering and analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceTag {
    /// Filesystem metadata (MFT, inode, directory entry) was used.
    FilesystemMetadata,
    /// Allocation bitmap or FAT chain confirms original clusters free.
    AllocationBitmapFree,
    /// Allocation bitmap or FAT chain shows clusters reused.
    AllocationBitmapReused,
    /// Structural validator passed (checksums, magic, end markers).
    StructuralValidation,
    /// Internal checksum (CRC, MD5, SHA) inside file format verified.
    InternalChecksum,
    /// File content is resident in metadata (NTFS resident, inline data).
    ResidentData,
    /// Original filename from directory entry preserved.
    OriginalName,
    /// Original directory path reconstructed.
    OriginalPath,
    /// Original timestamps preserved.
    OriginalTimestamps,
    /// File is fragmented (multiple extents/runs).
    Fragmented,
    /// File has sparse holes or unwritten extents.
    Sparse,
    /// Source read errors encountered in this file's range.
    SourceReadErrors,
    /// Multiple reconstruction alternatives exist.
    MultipleReconstructions,
    /// Cluster chain / extent tree followed completely.
    ChainComplete,
    /// Cluster chain / extent tree incomplete (assumptions made).
    ChainIncomplete,
    /// Journal / log evidence supports deletion time.
    JournalEvidence,
    /// Encryption detected (content not decrypted).
    Encrypted,
    /// Compression detected (content not decompressed).
    Compressed,
}

impl Confidence {
    pub fn new(label: ConfidenceLabel, score: u8, reasons: Vec<String>) -> Self {
        Self {
            label,
            score: score.min(100),
            reasons,
            likelihood: label.to_likelihood(),
            assessment: label.to_assessment(),
            evidence: Vec::new(),
        }
    }

    pub fn verified(score: u8, reason: impl Into<String>) -> Self {
        Self::new(ConfidenceLabel::Verified, score, vec![reason.into()])
    }

    /// Update the legacy label and keep both evidence dimensions consistent
    /// with it. Scanners must use this instead of assigning `label` directly.
    pub fn set_label(&mut self, label: ConfidenceLabel) {
        self.label = label;
        self.likelihood = label.to_likelihood();
        self.assessment = label.to_assessment();
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reasons.push(reason.into());
        self
    }

    pub fn with_likelihood(mut self, likelihood: RecoveryLikelihood) -> Self {
        self.likelihood = likelihood;
        self
    }

    pub fn with_assessment(mut self, assessment: AssessmentConfidence) -> Self {
        self.assessment = assessment;
        self
    }

    pub fn with_evidence(mut self, evidence: EvidenceTag) -> Self {
        self.evidence.push(evidence);
        self
    }

    pub fn is_recoverable(&self) -> bool {
        self.likelihood.is_recoverable()
    }

    /// Legacy compatibility.
    pub fn legacy_recoverable(&self) -> bool {
        self.label != ConfidenceLabel::Unverified
    }
}

/// A physically contiguous range in the opened source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extent {
    pub offset: u64,
    pub length: u64,
}

impl Extent {
    pub fn new(offset: u64, length: u64) -> Self {
        Self { offset, length }
    }

    pub fn end(&self) -> Option<u64> {
        self.offset.checked_add(self.length)
    }
}

/// One logical piece of a file. Sparse files contain holes, and ext4 unwritten
/// extents read back as zeroes; both are represented explicitly so the output
/// file keeps its original byte offsets instead of being silently shortened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Segment {
    /// Bytes read from the source.
    Data { offset: u64, length: u64 },
    /// Bytes that are logically zero and are not present in the source.
    Zero { length: u64 },
}

impl Segment {
    pub fn data(offset: u64, length: u64) -> Self {
        Self::Data { offset, length }
    }

    pub fn zero(length: u64) -> Self {
        Self::Zero { length }
    }

    pub fn length(&self) -> u64 {
        match self {
            Self::Data { length, .. } => *length,
            Self::Zero { length } => *length,
        }
    }
}

/// One NTFS compression unit (normally 16 clusters).
///
/// The unit's bytes are stored as [`Segment`]s (the compressed bytes are
/// usually shorter than the unit, so the tail is sparse), and must be
/// LZNT1-decompressed before they can be written. `logical` is the
/// uncompressed length the unit represents; `stored` is the number of
/// compressed bytes physically present.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NtfsCompressedUnit {
    pub segments: Vec<Segment>,
    pub stored: u64,
    pub logical: u64,
}

/// Where the bytes of a candidate live.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DataLocation {
    /// Data runs / cluster chains. The last extent may include cluster slack;
    /// the writer truncates to `Candidate::size`.
    Extents { extents: Vec<Extent> },
    /// Data runs that include holes or unwritten regions. Segment lengths add
    /// up to the stored (not necessarily logical) length, and zero segments are
    /// emitted as zero bytes.
    Segments { segments: Vec<Segment> },
    /// Small file stored inside filesystem metadata (NTFS resident data).
    Resident { bytes: Vec<u8> },
    /// NTFS `$DATA` compressed with LZNT1, grouped by compression unit.
    NtfsCompressed { units: Vec<NtfsCompressedUnit> },
    /// A carved byte range.
    Raw { offset: u64, length: u64 },
    /// Bytes decompressed out of a container during recursive carving. `path`
    /// is relative to the session directory (under `embedded/`), so the
    /// candidate stream stays small even when a member is megabytes wide.
    Extracted { path: String, length: u64 },
    /// Metadata exists but content cannot be located.
    None,
}

impl DataLocation {
    pub fn extents(extents: Vec<Extent>) -> Self {
        Self::Extents { extents }
    }

    pub fn segments(segments: Vec<Segment>) -> Self {
        Self::Segments { segments }
    }

    pub fn resident(bytes: Vec<u8>) -> Self {
        Self::Resident { bytes }
    }

    pub fn ntfs_compressed(units: Vec<NtfsCompressedUnit>) -> Self {
        Self::NtfsCompressed { units }
    }

    pub fn raw(offset: u64, length: u64) -> Self {
        Self::Raw { offset, length }
    }

    pub fn none() -> Self {
        Self::None
    }

    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Image,
    Video,
    Audio,
    Document,
    Archive,
    Database,
    Executable,
    SourceCode,
    Other,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Video => "video",
            Self::Audio => "audio",
            Self::Document => "document",
            Self::Archive => "archive",
            Self::Database => "database",
            Self::Executable => "executable",
            Self::SourceCode => "source",
            Self::Other => "other",
        }
    }

    pub fn from_format(format: &str) -> Self {
        match format {
            "jpg" | "jpeg" | "png" | "gif" | "bmp" | "tif" | "tiff" | "webp" | "heic" | "heif"
            | "avif" | "cr2" | "nef" | "arw" | "dng" | "orf" | "rw2" | "raf" | "psd" => Self::Image,
            "mp4" | "mov" | "m4v" | "mkv" | "webm" | "avi" | "wmv" | "flv" | "mpg" | "mpeg"
            | "3gp" | "ts" => Self::Video,
            "mp3" | "wav" | "flac" | "ogg" | "oga" | "aac" | "m4a" | "wma" | "aiff" | "opus" => {
                Self::Audio
            }
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "rtf" | "odt" | "ods"
            | "odp" | "epub" | "txt" | "md" | "csv" | "html" | "htm" | "xml" | "json" | "eml"
            | "msg" => Self::Document,
            "zip" | "rar" | "7z" | "gz" | "gzip" | "bz2" | "xz" | "tar" | "zst" | "zstd"
            | "iso" => Self::Archive,
            "sqlite" | "db" | "sqlite3" | "mdb" | "accdb" | "dbf" => Self::Database,
            "exe" | "dll" | "elf" | "so" | "dylib" | "bin" | "msi" => Self::Executable,
            "rs" | "c" | "h" | "cpp" | "hpp" | "py" | "js" | "go" | "java" | "cs" | "rb"
            | "php" | "sh" | "ps1" => Self::SourceCode,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryState {
    Deleted,
    Live,
    /// Found by content carving; there is no filesystem entry behind it.
    Carved,
}

impl EntryState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deleted => "deleted",
            Self::Live => "live",
            Self::Carved => "carved",
        }
    }
}

/// One recoverable item.
///
/// `path` is the *original* path when the filesystem metadata preserved it. It
/// is not an output path; the recovery writer sanitizes it and confines output
/// to the chosen destination.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub id: u64,
    pub name: String,
    #[serde(default)]
    pub path: String,
    pub size: u64,
    pub format: String,
    pub category: Category,
    pub data: DataLocation,
    pub method: RecoveryMethod,
    pub confidence: Confidence,
    pub state: EntryState,
    pub complete: bool,
    pub filesystem: String,
    #[serde(default)]
    pub volume_offset: u64,
    #[serde(default)]
    pub record_id: Option<String>,
    #[serde(default)]
    pub created: Option<String>,
    #[serde(default)]
    pub modified: Option<String>,
    #[serde(default)]
    pub accessed: Option<String>,
    #[serde(default)]
    pub deleted: Option<String>,
    #[serde(default)]
    pub validation: Vec<String>,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub content_sha256: Option<String>,
    #[serde(default)]
    pub mode: Option<u16>,
    /// Shannon entropy (bits/byte, 0.0..=8.0) of a sampled prefix of the
    /// candidate's content. Set for carved candidates; a heuristic hint for
    /// spotting overwritten/random junk, never proof of anything.
    #[serde(default)]
    pub entropy: Option<f64>,
}

impl Candidate {
    pub fn new(
        name: impl Into<String>,
        size: u64,
        format: impl Into<String>,
        data: DataLocation,
        method: RecoveryMethod,
        confidence: Confidence,
        filesystem: impl Into<String>,
    ) -> Self {
        let format = format.into().to_ascii_lowercase();
        Self {
            id: 0,
            name: name.into(),
            path: String::new(),
            size,
            category: Category::from_format(&format),
            format,
            data,
            method,
            confidence,
            state: EntryState::Deleted,
            complete: false,
            filesystem: filesystem.into(),
            volume_offset: 0,
            record_id: None,
            created: None,
            modified: None,
            accessed: None,
            deleted: None,
            validation: Vec::new(),
            notes: Vec::new(),
            content_sha256: None,
            mode: None,
            entropy: None,
        }
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    pub fn with_record_id(mut self, id: impl Into<String>) -> Self {
        self.record_id = Some(id.into());
        self
    }

    pub fn with_complete(mut self, complete: bool) -> Self {
        self.complete = complete;
        self
    }

    pub fn with_state(mut self, state: EntryState) -> Self {
        self.state = state;
        self
    }

    pub fn with_volume_offset(mut self, offset: u64) -> Self {
        self.volume_offset = offset;
        self
    }

    /// The best display path: original path + name when a path was recovered,
    /// otherwise just the name.
    pub fn display_path(&self) -> String {
        let p = self.path.trim_matches('/');
        if p.is_empty() {
            self.name.clone()
        } else if self.name.is_empty() {
            p.to_string()
        } else {
            format!("{p}/{}", self.name)
        }
    }

    /// Total bytes described by the data location. For extent lists this can
    /// exceed `size` because the final cluster includes slack.
    pub fn stored_bytes(&self) -> u64 {
        match &self.data {
            DataLocation::Extents { extents } => extents
                .iter()
                .fold(0u64, |acc, e| acc.saturating_add(e.length)),
            DataLocation::Segments { segments } => segments
                .iter()
                .fold(0u64, |acc, s| acc.saturating_add(s.length())),
            DataLocation::Resident { bytes } => bytes.len() as u64,
            DataLocation::NtfsCompressed { units } => units
                .iter()
                .fold(0u64, |acc, unit| acc.saturating_add(unit.logical)),
            DataLocation::Raw { length, .. } => *length,
            DataLocation::Extracted { length, .. } => *length,
            DataLocation::None => 0,
        }
    }

    pub fn has_content(&self) -> bool {
        !self.data.is_none() && self.stored_bytes() > 0
    }

    pub fn is_jpeg(&self) -> bool {
        self.format == "jpg"
    }

    pub fn resident_hex(&self) -> Option<String> {
        match &self.data {
            DataLocation::Resident { bytes } => Some(hex(bytes)),
            _ => None,
        }
    }
}

/// Coalesce physically adjacent extents without changing their logical order.
///
/// FAT and exFAT chains describe file order, not ascending disk order. Sorting
/// by physical offset silently scrambles non-monotonic fragmented files.
pub fn coalesce_extents(extents: Vec<Extent>) -> Vec<Extent> {
    let mut out: Vec<Extent> = Vec::with_capacity(extents.len());
    for extent in extents.into_iter().filter(|extent| extent.length > 0) {
        if let Some(last) = out.last_mut() {
            if last.end() == Some(extent.offset) {
                last.length = last.length.saturating_add(extent.length);
                continue;
            }
        }
        out.push(extent);
    }
    out
}

/// Infer a format token from a filename. This is only a hint; carving validates
/// actual content instead of trusting extensions.
pub fn format_from_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    match base.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() && ext.len() <= 12 => {
            let e = ext.to_ascii_lowercase();
            match e.as_str() {
                "jpeg" => "jpg".to_string(),
                "tif" => "tiff".to_string(),
                "htm" => "html".to_string(),
                other => other.to_string(),
            }
        }
        _ => "unknown".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extents_coalesce_without_reordering_a_fragmented_chain() {
        let got = coalesce_extents(vec![
            Extent::new(100, 10),
            Extent::new(20, 10),
            Extent::new(30, 5),
            Extent::new(80, 0),
            Extent::new(80, 10),
        ]);
        assert_eq!(
            got,
            vec![
                Extent::new(100, 10),
                Extent::new(20, 15),
                Extent::new(80, 10),
            ]
        );
    }

    #[test]
    fn formats_are_classified_without_trusting_odd_extensions() {
        assert_eq!(format_from_name("a.JPEG"), "jpg");
        assert_eq!(format_from_name("noext"), "unknown");
        assert_eq!(Category::from_format("jpg"), Category::Image);
        assert_eq!(Category::from_format("docx"), Category::Document);
        assert_eq!(Category::from_format("sqlite"), Category::Database);
        assert_eq!(Category::from_format("weird"), Category::Other);
    }

    #[test]
    fn setting_a_label_synchronizes_likelihood_and_assessment() {
        let mut confidence = Confidence::new(ConfidenceLabel::Likely, 80, vec![]);
        assert_eq!(confidence.likelihood, RecoveryLikelihood::Likely);
        assert_eq!(confidence.assessment, AssessmentConfidence::Medium);
        assert!(confidence.is_recoverable());

        confidence.set_label(ConfidenceLabel::Unverified);
        assert_eq!(confidence.likelihood, RecoveryLikelihood::Unknown);
        assert_eq!(confidence.assessment, AssessmentConfidence::VeryLow);
        assert!(!confidence.is_recoverable());
        assert!(!confidence.legacy_recoverable());
        let serialized = serde_json::to_value(&confidence).unwrap();
        assert_eq!(serialized["label"], "unverified");
        assert_eq!(serialized["likelihood"], "unknown");
        assert_eq!(serialized["assessment"], "very_low");

        confidence.set_label(ConfidenceLabel::Partial);
        assert_eq!(confidence.likelihood, RecoveryLikelihood::Partial);
        assert_eq!(confidence.assessment, AssessmentConfidence::Low);
        assert!(confidence.is_recoverable());

        confidence.set_label(ConfidenceLabel::Verified);
        assert_eq!(confidence.likelihood, RecoveryLikelihood::Intact);
        assert_eq!(confidence.assessment, AssessmentConfidence::High);
        assert!(confidence.is_recoverable());

        confidence.set_label(ConfidenceLabel::Likely);
        assert_eq!(confidence.likelihood, RecoveryLikelihood::Likely);
        assert_eq!(confidence.assessment, AssessmentConfidence::Medium);
        assert!(confidence.is_recoverable());
    }

    #[test]
    fn display_path_uses_original_path_when_present() {
        let c = Candidate::new(
            "note.txt",
            10,
            "txt",
            DataLocation::none(),
            RecoveryMethod::MetadataOnly,
            Confidence::new(ConfidenceLabel::Unverified, 10, vec![]),
            "ntfs",
        )
        .with_path("/Docs");
        assert_eq!(c.display_path(), "Docs/note.txt");
        assert!(!c.has_content());
    }
}
