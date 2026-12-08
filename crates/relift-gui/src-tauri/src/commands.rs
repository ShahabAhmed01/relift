//! Tauri command handlers for Relift GUI.

use relift_core::{
    candidate::ConfidenceLabel,
    devices::list_devices,
    fs::VolumeRef,
    fscheck::check_volume,
    imaging::{create_image, ImageOptions},
    recover::{run_recovery, RecoverOptions},
    safety::validate_destination,
    scan::{run_scan, ScanProgress, ScanRequest},
    session::load_header,
    source::{looks_like_device, open_source, ReadOnlySource},
};

use crate::state::AppState;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State, Window};

// ===== Tauri Commands =====

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DeviceInfoDto {
    pub path: String,
    pub kind: String,
    pub label: Option<String>,
    pub filesystem: Option<String>,
    pub size: Option<u64>,
    pub size_human: String,
    pub accessible: bool,
    pub access_probed: bool,
    pub note: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ScanOptionsDto {
    pub source: String,
    pub session_dir: String,
    pub include_live: bool,
    pub carve: bool,
    pub volume_indices: Vec<u32>,
    pub max_candidates: usize,
    /// Restrict carving to these registered format names; null scans all.
    #[serde(default)]
    pub carve_formats: Option<Vec<String>>,
    /// Must be set by the user after confirming the device; raw-device scans
    /// are refused without it.
    #[serde(default)]
    pub allow_raw_device: bool,
    /// Continue an interrupted session from its durable volume checkpoint.
    #[serde(default)]
    pub resume: bool,
}

const fn default_recover_dry_run() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RecoverOptionsDto {
    pub session_dir: String,
    pub dest: String,
    pub min_confidence: Option<String>,
    pub ids: Option<Vec<u64>>,
    #[serde(default)]
    pub selection_rules: Vec<relift_core::session::CandidateSelectionRule>,
    #[serde(default)]
    pub excluded_ids: Vec<u64>,
    pub verify: bool,
    /// Validate and plan without creating outputs or changing the session.
    /// Defaults to true so an omitted flag can never cause a write.
    #[serde(default = "default_recover_dry_run")]
    pub dry_run: bool,
    /// Required in addition to `dry_run = false` before any files are written.
    #[serde(default)]
    pub confirm: bool,
    /// Must be set by the user after confirming the device; recovering from a
    /// raw-device session is refused without it.
    #[serde(default)]
    pub allow_raw_device: bool,
    /// Optional ddrescue-compatible mapfile. When set, every read is limited to
    /// rescued ranges and covered candidates may be skipped or zero-filled.
    #[serde(default)]
    pub mapfile: Option<String>,
    /// Opt in to zero-filled gaps for map-incomplete candidates. Output is
    /// always partial and unverified.
    #[serde(default)]
    pub allow_map_partial: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ImageOptionsDto {
    pub source: String,
    pub dest: String,
    pub verify: bool,
    /// Physical-device imaging requires the same explicit confirmation as
    /// scanning, previewing, and recovery.
    #[serde(default)]
    pub allow_raw_device: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct FsckCopyDto {
    pub offset: u64,
    pub label: String,
    pub intact: bool,
    pub failure: Option<String>,
    pub summary: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct FsCheckDto {
    pub kind: String,
    pub volume_offset: u64,
    pub volume_length: u64,
    pub copies: Vec<FsckCopyDto>,
    pub verdict: String,
    pub any_intact: bool,
}

#[derive(Debug, Deserialize)]
pub struct FsCheckRequestDto {
    pub source: String,
    #[serde(default)]
    pub offset: Option<String>,
    #[serde(default)]
    pub length: Option<String>,
    #[serde(default)]
    pub volume: Option<u32>,
    /// Must be set by the user after confirming a physical source device.
    #[serde(default)]
    pub allow_raw_device: bool,
}

#[derive(Debug, Deserialize)]
pub struct ReportRequestDto {
    pub session_dir: String,
    pub out: String,
    pub format: String,
    /// Maximum candidates in the report; zero exports the complete stream.
    #[serde(default)]
    pub limit: usize,
}

#[derive(Debug, Deserialize)]
pub struct SelectionExportRequestDto {
    pub session_dir: String,
    pub out: String,
    #[serde(default)]
    pub rules: Vec<relift_core::session::CandidateSelectionRule>,
    #[serde(default)]
    pub ids: Vec<u64>,
    #[serde(default)]
    pub excluded_ids: Vec<u64>,
}

#[derive(Debug, Serialize)]
pub struct SelectionExportDto {
    pub path: String,
    pub candidates: usize,
}

#[derive(Debug, Deserialize)]
pub struct SelectionImportRequestDto {
    pub session_dir: String,
    pub selection_file: String,
    #[serde(default)]
    pub allow_raw_device: bool,
}

#[derive(Debug, Serialize)]
pub struct SelectionImportDto {
    pub ids: Vec<u64>,
    pub summary: relift_core::session::CandidateSelectionSummary,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ScanProgressDto {
    pub phase: String,
    pub done: u64,
    pub total: u64,
    pub percent: u32,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RecoveryProgressDto {
    pub index: u64,
    pub total: u64,
    pub percent: u32,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SessionSummaryDto {
    pub session_dir: String,
    pub source_path: String,
    pub source_kind: String,
    pub source_size: u64,
    pub source_size_human: String,
    pub status: String,
    pub filesystems: Vec<FilesystemSummaryDto>,
    pub candidates: u64,
    pub deleted: u64,
    pub live: u64,
    pub with_content: u64,
    pub metadata_only: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct FilesystemSummaryDto {
    pub volume_index: u32,
    pub offset: u64,
    pub length: u64,
    pub label: Option<String>,
    pub kind: Option<String>,
    pub candidates: u64,
    pub deleted: u64,
    pub live: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RecoverySummaryDto {
    pub destination: String,
    pub dry_run: bool,
    pub considered: u64,
    pub attempted: u64,
    pub succeeded: u64,
    pub partial: u64,
    pub failed: u64,
    pub skipped: u64,
    pub bytes_written: u64,
    pub bytes_written_human: String,
    pub bytes_planned: u64,
    pub bytes_planned_human: String,
    pub mapfile: Option<String>,
    pub map_incomplete: u64,
    pub allow_map_partial: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CandidateDto {
    pub id: u64,
    pub name: String,
    pub path: String,
    pub size: u64,
    pub size_human: String,
    pub format: String,
    pub category: String,
    pub confidence: String,
    pub confidence_score: u8,
    pub confidence_reasons: Vec<String>,
    pub method: String,
    pub state: String,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub created: Option<String>,
    pub volume_offset: u64,
    pub record_id: Option<String>,
    pub complete: bool,
    pub validation: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CandidatePageDto {
    pub total_matching: u64,
    pub candidates: Vec<CandidateDto>,
    pub has_more: bool,
    pub before_cursor: Option<relift_core::session::CandidatePageCursor>,
    pub after_cursor: Option<relift_core::session::CandidatePageCursor>,
}

#[derive(Debug, Deserialize)]
pub struct CandidatePageRequestDto {
    pub session_dir: String,
    pub search: String,
    pub category: String,
    pub confidence: String,
    pub sort: String,
    pub descending: bool,
    pub cursor: Option<relift_core::session::CandidatePageCursor>,
    pub before: bool,
    pub limit: usize,
}

#[derive(Debug, Deserialize)]
pub struct CandidateSelectionSummaryRequestDto {
    pub session_dir: String,
    pub rules: Vec<relift_core::session::CandidateSelectionRule>,
    #[serde(default)]
    pub ids: Vec<u64>,
    #[serde(default)]
    pub excluded_ids: Vec<u64>,
}

#[derive(Debug, Deserialize)]
pub struct CandidatePreviewRequestDto {
    pub session_dir: String,
    pub candidate_id: u64,
    #[serde(default = "default_candidate_preview_bytes")]
    pub max_bytes: u64,
    /// Must be set by the user after confirming the device; previewing from a
    /// raw-device session is refused without it.
    #[serde(default)]
    pub allow_raw_device: bool,
}

const fn default_candidate_preview_bytes() -> u64 {
    1024 * 1024
}

fn candidate_dto(candidate: relift_core::candidate::Candidate) -> CandidateDto {
    CandidateDto {
        id: candidate.id,
        name: candidate.name,
        path: candidate.path,
        size: candidate.size,
        size_human: relift_core::util::human_bytes(candidate.size),
        format: candidate.format,
        category: candidate.category.as_str().to_string(),
        confidence: candidate.confidence.label.as_str().to_string(),
        confidence_score: candidate.confidence.score,
        confidence_reasons: candidate.confidence.reasons,
        method: candidate.method.as_str().to_string(),
        state: candidate.state.as_str().to_string(),
        modified: candidate.modified,
        accessed: candidate.accessed,
        created: candidate.created,
        volume_offset: candidate.volume_offset,
        record_id: candidate.record_id,
        complete: candidate.complete,
        validation: candidate.validation,
    }
}

fn validate_recovery_destination(
    src: &dyn ReadOnlySource,
    dest: &std::path::Path,
) -> relift_core::Result<std::path::PathBuf> {
    // An image may have moved since the session was created. Use the storage
    // identity from the currently opened read-only handle before creating the
    // destination; the session identity is only used to verify source content.
    validate_destination(&src.identity(), dest)
}

/// Validate every request field that can fail closed before reading a session
/// or opening its source. In particular, an omitted dry-run flag defaults to a
/// plan, and a real write always needs a separate explicit confirmation.
fn validate_recovery_request(
    options: &RecoverOptionsDto,
) -> Result<Option<ConfidenceLabel>, String> {
    if !options.dry_run && !options.confirm {
        return Err(
            "recovery with dry_run=false writes files; pass confirm=true only after reviewing \
             the dry-run destination and selection"
                .into(),
        );
    }
    if options.allow_map_partial
        && options
            .mapfile
            .as_deref()
            .is_none_or(|path| path.trim().is_empty())
    {
        return Err(
            "allow_map_partial requires a mapfile; partial map recovery zero-fills missing \
             ranges and is never marked verified"
                .into(),
        );
    }

    match options.min_confidence.as_deref() {
        None => Ok(None),
        Some(value) => {
            let label = match value.trim().to_ascii_lowercase().as_str() {
                "verified" => ConfidenceLabel::Verified,
                "likely" => ConfidenceLabel::Likely,
                "partial" => ConfidenceLabel::Partial,
                "unverified" => ConfidenceLabel::Unverified,
                _ => {
                    return Err(format!(
                    "unknown min_confidence {value:?}; use verified, likely, partial or unverified"
                ))
                }
            };
            Ok(Some(label))
        }
    }
}

/// Check consent before `open_source`: raw opening fingerprints the device and
/// therefore performs physical reads before an identity-based gate could run.
fn ensure_raw_path_confirmed(path: &std::path::Path, allow_raw_device: bool) -> Result<(), String> {
    if looks_like_device(path) && !allow_raw_device {
        return Err(format!(
            "{} is a raw device; confirm the exact source and destination before enabling raw-device access",
            path.display()
        ));
    }
    Ok(())
}

/// Raw devices are physical evidence: refuse to touch one unless the UI
/// passed the explicit per-operation confirmation flag.
fn ensure_raw_device_confirmed(
    identity: &relift_core::source::SourceIdentity,
    allow_raw_device: bool,
) -> Result<(), String> {
    if identity.kind == relift_core::source::SourceKind::RawDevice && !allow_raw_device {
        return Err(format!(
            "{} is a raw device. Relift only ever opens it read-only, but touching a physical \
             device requires explicit confirmation: confirm the source and destination first, \
             then retry with allow_raw_device set",
            identity.path
        ));
    }
    Ok(())
}

fn source_kind_str(kind: relift_core::source::SourceKind) -> &'static str {
    match kind {
        relift_core::source::SourceKind::Image => "image",
        relift_core::source::SourceKind::RawDevice => "raw_device",
    }
}

#[tauri::command]
pub async fn list_devices_cmd() -> Result<Vec<DeviceInfoDto>, String> {
    let list = list_devices();
    let mut devices = Vec::new();
    for device in list.devices {
        let size_human = device
            .size
            .map(relift_core::util::human_bytes)
            .unwrap_or_else(|| "unknown".to_string());
        devices.push(DeviceInfoDto {
            path: device.path,
            kind: format!("{:?}", device.kind).to_lowercase(),
            label: device.label,
            filesystem: device.filesystem,
            size: device.size,
            size_human,
            accessible: device.accessible,
            access_probed: device.access_probed,
            note: device.note,
        });
    }
    Ok(devices)
}

/// Claim the single-operation cancel slot, rejecting a concurrent operation of
/// the same type instead of silently replacing its cancel flag.
fn claim_cancel_slot(
    slot: &Arc<Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>>,
    what: &str,
) -> Result<Arc<std::sync::atomic::AtomicBool>, String> {
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut guard = slot.lock().unwrap();
    if guard.is_some() {
        return Err(format!("a {what} is already running"));
    }
    *guard = Some(flag.clone());
    Ok(flag)
}

/// Release the cancel slot on completion if it still belongs to `flag`.
fn release_cancel_slot(
    slot: &Arc<Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>>,
    flag: &Arc<std::sync::atomic::AtomicBool>,
) {
    let mut guard = slot.lock().unwrap();
    if guard
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, flag))
    {
        *guard = None;
    }
}

type CancelSlot = Arc<Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>>;

/// Releases the operation slot on every return path, including parser, source
/// open, join, and recovery errors. Cancellation itself does not release it:
/// the worker must finish before another operation can start.
struct CancelOperationGuard {
    slot: CancelSlot,
    flag: Arc<std::sync::atomic::AtomicBool>,
}

impl CancelOperationGuard {
    fn claim(slot: &CancelSlot, what: &str) -> Result<Self, String> {
        let flag = claim_cancel_slot(slot, what)?;
        Ok(Self {
            slot: slot.clone(),
            flag,
        })
    }

    fn flag(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.flag.clone()
    }
}

impl Drop for CancelOperationGuard {
    fn drop(&mut self) {
        release_cancel_slot(&self.slot, &self.flag);
    }
}

fn request_cancellation(slot: &CancelSlot) {
    if let Some(flag) = slot.lock().unwrap().as_ref() {
        flag.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[tauri::command]
pub async fn scan_cmd(
    app: AppHandle,
    options: ScanOptionsDto,
    state: State<'_, AppState>,
) -> Result<SessionSummaryDto, String> {
    let cancel_guard = CancelOperationGuard::claim(&state.scan_cancel, "scan")?;
    let cancel_flag = cancel_guard.flag();

    ensure_raw_path_confirmed(
        std::path::Path::new(&options.source),
        options.allow_raw_device,
    )?;
    let src = open_source(&options.source).map_err(|e| format!("could not open source: {}", e))?;

    let identity = src.identity();
    ensure_raw_device_confirmed(&identity, options.allow_raw_device)?;
    // Sessions are output too: prove the session directory is off the evidence
    // volume before any scanning starts, so a default location on the same
    // drive as the image fails immediately with a clear message instead of
    // after a long scan.
    relift_core::safety::validate_destination_path(
        &identity,
        std::path::Path::new(&options.session_dir),
    )
    .map_err(|e| format!("unsafe session directory: {e}"))?;

    let mut request = ScanRequest::new(&options.session_dir);
    request.resume = options.resume;
    request.include_live = options.include_live;
    request.carve = options.carve;
    request.volume_indices = options.volume_indices;
    request.max_candidates = options.max_candidates.max(1);
    request.cancelled = cancel_flag.clone();
    request.carve_formats = options
        .carve_formats
        .as_deref()
        .map(relift_core::carve::parse_format_selection)
        .transpose()
        .map_err(|e| format!("invalid carve format selection: {e}"))?
        .flatten();

    let session_dir = options.session_dir.clone();
    let app_handle = app.clone();
    // Scanning is blocking disk I/O; run it off the async executor so the UI
    // stays responsive and progress events keep flowing.
    let header = tokio::task::spawn_blocking(move || {
        let mut progress = move |p: ScanProgress| {
            let percent = if p.total == 0 {
                100
            } else {
                ((p.done.min(p.total) as u128 * 100) / p.total as u128) as u32
            };
            let _ = app_handle.emit(
                "scan-progress",
                ScanProgressDto {
                    phase: p.phase.to_string(),
                    done: p.done,
                    total: p.total,
                    percent,
                },
            );
        };
        run_scan(src.as_ref(), &request, &mut progress)
    })
    .await
    .map_err(|e| format!("scan task failed: {e}"))?
    .map_err(|e| format!("scan failed: {}", e))?;

    drop(cancel_guard);

    let summary = SessionSummaryDto {
        session_dir,
        source_path: header.source.path,
        source_kind: source_kind_str(header.source.kind).to_string(),
        source_size: header.source.size,
        source_size_human: relift_core::util::human_bytes(header.source.size),
        status: format!("{:?}", header.status).to_lowercase(),
        filesystems: header
            .filesystems
            .iter()
            .map(|fs| {
                let scan = fs.scan.as_ref();
                FilesystemSummaryDto {
                    volume_index: fs.volume_index,
                    offset: fs.offset,
                    length: fs.length,
                    label: fs.label.clone(),
                    kind: fs.kind.clone(),
                    candidates: scan.map(|s| s.emitted).unwrap_or(0),
                    deleted: scan.map(|s| s.deleted_entries).unwrap_or(0),
                    live: scan.map(|s| s.live_entries).unwrap_or(0),
                    warnings: fs
                        .scan
                        .as_ref()
                        .map(|s| s.warnings.clone())
                        .unwrap_or_default(),
                }
            })
            .collect(),
        candidates: header.summary.candidates,
        deleted: header.summary.deleted,
        live: header.summary.live,
        with_content: header.summary.with_content,
        metadata_only: header.summary.metadata_only,
        warnings: header.warnings,
    };

    Ok(summary)
}

#[tauri::command]
pub async fn cancel_scan_cmd(state: State<'_, AppState>) -> Result<(), String> {
    request_cancellation(&state.scan_cancel);
    Ok(())
}

#[tauri::command]
pub async fn list_candidates_page_cmd(
    request: CandidatePageRequestDto,
) -> Result<CandidatePageDto, String> {
    let path = std::path::PathBuf::from(request.session_dir);
    let query = relift_core::session::CandidatePageQuery {
        search: request.search,
        category: request.category,
        confidence: request.confidence,
        sort: request.sort,
        descending: request.descending,
        cursor: request.cursor,
        before: request.before,
        limit: request.limit,
    };
    let page =
        tokio::task::spawn_blocking(move || relift_core::session::query_candidates(path, &query))
            .await
            .map_err(|e| format!("candidate page task failed: {e}"))?
            .map_err(|e| format!("could not query candidates: {e}"))?;

    Ok(CandidatePageDto {
        total_matching: page.total_matching,
        candidates: page.candidates.into_iter().map(candidate_dto).collect(),
        has_more: page.has_more,
        before_cursor: page.before_cursor,
        after_cursor: page.after_cursor,
    })
}

#[tauri::command]
pub async fn candidate_selection_summary_cmd(
    request: CandidateSelectionSummaryRequestDto,
) -> Result<relift_core::session::CandidateSelectionSummary, String> {
    let path = std::path::PathBuf::from(request.session_dir);
    let rules = request.rules;
    let ids = request.ids.into_iter().collect();
    let excluded_ids = request.excluded_ids.into_iter().collect();
    tokio::task::spawn_blocking(move || {
        relift_core::session::candidate_selection_summary(path, &rules, &ids, &excluded_ids)
    })
    .await
    .map_err(|e| format!("candidate selection task failed: {e}"))?
    .map_err(|e| format!("could not summarize candidates: {e}"))
}

#[tauri::command]
pub async fn candidate_count_cmd(session_dir: String) -> Result<u64, String> {
    let header = load_header(std::path::PathBuf::from(session_dir))
        .map_err(|e| format!("could not read session summary: {e}"))?;
    Ok(header.summary.candidates)
}

fn candidate_preview_with_source(
    src: &dyn ReadOnlySource,
    session_dir: &std::path::Path,
    candidate_id: u64,
    max_bytes: u64,
) -> Result<relift_core::preview::Preview, String> {
    if max_bytes == 0 || max_bytes > relift_core::content::MAX_RANGE_READ {
        return Err(format!(
            "preview max_bytes must be between 1 and {}",
            relift_core::content::MAX_RANGE_READ
        ));
    }
    let mut reader = relift_core::session::CandidateReader::open(session_dir)
        .map_err(|e| format!("could not read candidates: {e}"))?;
    let mut found = None;
    while let Some(candidate) = reader.next_candidate() {
        let candidate = candidate.map_err(|e| format!("could not read candidate: {e}"))?;
        if candidate.id == candidate_id {
            found = Some(candidate);
            break;
        }
    }
    let candidate = found.ok_or_else(|| format!("candidate {candidate_id} was not found"))?;
    let length = candidate.size.min(max_bytes);
    let bytes = if length == 0 {
        Vec::new()
    } else {
        relift_core::content::read_candidate_range(src, session_dir, &candidate, 0, length)
            .map_err(|e| format!("could not read candidate content: {e}"))?
    };
    relift_core::preview::preview_bytes(&candidate.name, &bytes, candidate.size, max_bytes)
        .map_err(|e| format!("could not generate candidate preview: {e}"))
}

#[tauri::command]
pub async fn candidate_preview_cmd(
    request: CandidatePreviewRequestDto,
) -> Result<relift_core::preview::Preview, String> {
    tokio::task::spawn_blocking(move || {
        let session_dir = std::path::PathBuf::from(request.session_dir);
        let header =
            load_header(&session_dir).map_err(|e| format!("could not read session: {e}"))?;
        ensure_raw_path_confirmed(
            std::path::Path::new(&header.source.path),
            request.allow_raw_device,
        )?;
        let src =
            open_source(&header.source.path).map_err(|e| format!("could not open source: {e}"))?;
        let identity = src.identity();
        relift_core::source::ensure_same_source(&header.source, &identity)
            .map_err(|e| format!("source does not match the session: {e}"))?;
        ensure_raw_device_confirmed(&identity, request.allow_raw_device)?;
        candidate_preview_with_source(
            src.as_ref(),
            &session_dir,
            request.candidate_id,
            request.max_bytes,
        )
    })
    .await
    .map_err(|e| format!("candidate preview task failed: {e}"))?
}

#[tauri::command]
pub async fn recover_cmd(
    app: AppHandle,
    options: RecoverOptionsDto,
    state: State<'_, AppState>,
) -> Result<RecoverySummaryDto, String> {
    // Fail closed before reading the session or opening/fingerprinting its source.
    let min_confidence = validate_recovery_request(&options)?;

    let cancel_guard = CancelOperationGuard::claim(&state.recover_cancel, "recovery")?;
    let cancel_flag = cancel_guard.flag();

    let header = load_header(std::path::PathBuf::from(&options.session_dir))
        .map_err(|e| format!("could not read session: {}", e))?;

    let source_path = std::path::PathBuf::from(&header.source.path);
    ensure_raw_path_confirmed(&source_path, options.allow_raw_device)?;
    let recovery_map = match options
        .mapfile
        .as_deref()
        .filter(|path| !path.trim().is_empty())
    {
        Some(path) => Some(
            relift_core::map_recovery::RecoveryMap::load(path, header.source.size)
                .map_err(|e| format!("could not use recovery mapfile {path}: {e}"))?,
        ),
        None => None,
    };
    let src = match &recovery_map {
        Some(map) => relift_core::map_recovery::open_source_with_recovery_map(&source_path, map)
            .map_err(|e| format!("could not safely open source with its recovery map: {e}"))?,
        None => open_source(&source_path).map_err(|e| format!("could not open source: {}", e))?,
    };
    ensure_raw_device_confirmed(&src.identity(), options.allow_raw_device)?;

    let dest = std::path::PathBuf::from(&options.dest);
    // Validate destination separation BEFORE anything is created on disk. The
    // destination directory itself is created by relift-core's validated
    // destination handling inside run_recovery; creating it here would put a
    // directory on the evidence volume before the safety check ran.
    validate_recovery_destination(src.as_ref(), &dest)
        .map_err(|e| format!("unsafe destination: {e}"))?;

    let mut recover_options = RecoverOptions::new(dest);
    recover_options.verify = options.verify;
    recover_options.min_confidence = min_confidence;
    recover_options.ids = options.ids.map(|v| v.into_iter().collect());
    recover_options.selection_rules = options.selection_rules;
    recover_options.excluded_ids = options.excluded_ids.into_iter().collect();
    recover_options.dry_run = options.dry_run;
    recover_options.recovery_map = recovery_map;
    recover_options.allow_map_partial = options.allow_map_partial;
    // Wire the cancel flag the UI's Cancel button sets; recovery checks it
    // between candidates and mid-file while copying.
    recover_options.cancelled = cancel_flag.clone();

    let session_dir = std::path::PathBuf::from(&options.session_dir);
    let app_handle = app.clone();
    // Recovery is blocking disk I/O; run it off the async executor so the UI
    // stays responsive and progress events keep flowing.
    let summary = tokio::task::spawn_blocking(move || {
        let mut progress = move |p: relift_core::recover::RecoveryProgress| {
            let percent = if p.total == 0 {
                100
            } else {
                ((p.index.min(p.total) as u128 * 100) / p.total as u128) as u32
            };
            let _ = app_handle.emit(
                "recover-progress",
                RecoveryProgressDto {
                    index: p.index,
                    total: p.total,
                    percent,
                },
            );
        };
        run_recovery(&session_dir, src.as_ref(), &recover_options, &mut progress)
    })
    .await
    .map_err(|e| format!("recovery task failed: {e}"))?
    .map_err(|e| format!("recovery failed: {}", e))?;

    drop(cancel_guard);

    Ok(RecoverySummaryDto {
        destination: summary.destination,
        dry_run: summary.dry_run,
        considered: summary.considered,
        attempted: summary.attempted,
        succeeded: summary.succeeded,
        partial: summary.partial,
        failed: summary.failed,
        skipped: summary.skipped,
        bytes_written: summary.bytes_written,
        bytes_written_human: relift_core::util::human_bytes(summary.bytes_written),
        bytes_planned: summary.bytes_planned,
        bytes_planned_human: relift_core::util::human_bytes(summary.bytes_planned),
        mapfile: summary.mapfile,
        map_incomplete: summary.map_incomplete,
        allow_map_partial: summary.allow_map_partial,
        warnings: summary.warnings,
    })
}

#[tauri::command]
pub async fn cancel_recover_cmd(state: State<'_, AppState>) -> Result<(), String> {
    request_cancellation(&state.recover_cancel);
    Ok(())
}

#[tauri::command]
pub async fn create_image_cmd(
    app: AppHandle,
    options: ImageOptionsDto,
) -> Result<serde_json::Value, String> {
    ensure_raw_path_confirmed(
        std::path::Path::new(&options.source),
        options.allow_raw_device,
    )?;
    let src = open_source(&options.source).map_err(|e| format!("could not open source: {}", e))?;
    ensure_raw_device_confirmed(&src.identity(), options.allow_raw_device)?;
    let dest = std::path::PathBuf::from(&options.dest);

    let app_handle = app.clone();
    // Imaging is blocking disk I/O; run it off the async executor so the UI
    // stays responsive and progress events keep flowing.
    let result = tokio::task::spawn_blocking(move || {
        let mut progress = move |done: u64, total: u64| {
            let percent = if total == 0 {
                100
            } else {
                ((done.min(total) as u128 * 100) / total as u128) as u32
            };
            let _ = app_handle.emit(
                "image-progress",
                ScanProgressDto {
                    phase: "image".to_string(),
                    done,
                    total,
                    percent,
                },
            );
        };

        let image_options = ImageOptions {
            verify: options.verify,
            ..Default::default()
        };

        create_image(src.as_ref(), &dest, &image_options, &mut progress)
    })
    .await
    .map_err(|e| format!("imaging task failed: {e}"))?
    .map_err(|e| format!("imaging failed: {}", e))?;

    Ok(serde_json::json!({
        "path": result.path,
        "bytes": result.bytes,
        "bytes_human": relift_core::util::human_bytes(result.bytes),
        "sha256": result.sha256,
        "verified": result.verified,
        "resumed": result.resumed,
        "elapsed_seconds": result.elapsed_seconds,
    }))
}

fn parse_fs_check_number(value: &str, field: &str) -> Result<u64, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(format!("fs-check {field} cannot be empty"));
    }
    let parsed = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse::<u64>()
    };
    parsed.map_err(|_| {
        format!("invalid fs-check {field} {value:?}; expected a decimal or 0x-prefixed byte value")
    })
}

fn resolve_fs_check_volume(
    src: &dyn ReadOnlySource,
    options: &FsCheckRequestDto,
) -> Result<VolumeRef, String> {
    let has_offset = options.offset.is_some();
    let has_length = options.length.is_some();
    if options.volume.is_some() && (has_offset || has_length) {
        return Err("fs-check --volume cannot be combined with a manual offset or length".into());
    }
    if let Some(index) = options.volume {
        let table = relift_core::partitions::read_partition_table(src)
            .map_err(|e| format!("could not read partition table: {e}"))?;
        let volume = table
            .volumes
            .iter()
            .find(|volume| volume.index == index)
            .ok_or_else(|| format!("fs-check volume {index} does not exist"))?;
        return Ok(VolumeRef::new(volume.offset, volume.length));
    }
    if has_offset != has_length {
        return Err("fs-check manual offset and length must be supplied together".into());
    }
    if !has_offset {
        return Ok(VolumeRef::new(0, src.len()));
    }

    let offset = parse_fs_check_number(options.offset.as_deref().unwrap_or_default(), "offset")?;
    let length = parse_fs_check_number(options.length.as_deref().unwrap_or_default(), "length")?;
    let end = offset
        .checked_add(length)
        .ok_or_else(|| "fs-check volume range overflows the source offset space".to_string())?;
    if length < 512 {
        return Err("fs-check volume length must be at least 512 bytes".into());
    }
    if offset >= src.len() || end > src.len() {
        return Err(format!(
            "fs-check volume range {offset:#x}..{end:#x} lies outside the {}-byte source",
            src.len()
        ));
    }
    Ok(VolumeRef::new(offset, length))
}

#[tauri::command]
pub async fn fs_check_cmd(options: FsCheckRequestDto) -> Result<FsCheckDto, String> {
    ensure_raw_path_confirmed(
        std::path::Path::new(&options.source),
        options.allow_raw_device,
    )?;
    let src = open_source(&options.source).map_err(|e| format!("could not open source: {}", e))?;
    ensure_raw_device_confirmed(&src.identity(), options.allow_raw_device)?;
    let volume = resolve_fs_check_volume(src.as_ref(), &options)?;

    let report =
        check_volume(src.as_ref(), &volume).map_err(|e| format!("fs-check failed: {e}"))?;

    Ok(FsCheckDto {
        kind: report.kind,
        volume_offset: report.volume_offset,
        volume_length: report.volume_length,
        copies: report
            .copies
            .into_iter()
            .map(|c| FsckCopyDto {
                offset: c.offset,
                label: c.label,
                intact: c.intact,
                failure: c.failure,
                summary: c.summary,
            })
            .collect(),
        verdict: report.verdict,
        any_intact: report.any_intact,
    })
}

fn selected_candidates(
    session_dir: &std::path::Path,
    rules: &[relift_core::session::CandidateSelectionRule],
    ids: &std::collections::HashSet<u64>,
    excluded_ids: &std::collections::HashSet<u64>,
) -> Result<Vec<relift_core::candidate::Candidate>, String> {
    let compiled = relift_core::session::compile_selection_rules(rules)
        .map_err(|e| format!("invalid candidate selection: {e}"))?;
    let mut reader = relift_core::session::CandidateReader::open(session_dir)
        .map_err(|e| format!("could not read candidates: {e}"))?;
    let mut selected = Vec::new();
    while let Some(candidate) = reader.next_candidate() {
        let candidate = candidate.map_err(|e| format!("could not read candidate: {e}"))?;
        let included = if rules.is_empty() {
            ids.contains(&candidate.id)
        } else {
            !excluded_ids.contains(&candidate.id)
                && (ids.contains(&candidate.id)
                    || relift_core::session::candidate_matches_selection_rules(
                        &candidate, &compiled,
                    ))
        };
        if included {
            selected.push(candidate);
        }
    }
    Ok(selected)
}

fn export_selection_file(request: SelectionExportRequestDto) -> Result<SelectionExportDto, String> {
    let session_dir = std::path::PathBuf::from(request.session_dir);
    let header = load_header(&session_dir).map_err(|e| format!("could not read session: {e}"))?;
    let ids = request.ids.into_iter().collect();
    let excluded_ids = request.excluded_ids.into_iter().collect();
    let selected = selected_candidates(&session_dir, &request.rules, &ids, &excluded_ids)?;
    let selection = relift_core::recovery_list::RecoveryList::new(&header, selected.iter());
    let count = selection.candidates.len();
    let safety_source = relift_core::report::session_source_identity(&session_dir)
        .map_err(|e| format!("could not validate selection output safety: {e}"))?;
    let out = std::path::Path::new(&request.out);
    let mut output = relift_core::safety::create_auxiliary_file(&safety_source, out)
        .map_err(|e| format!("unsafe selection-list destination: {e}"))?;
    serde_json::to_writer_pretty(&mut output.file, &selection)
        .map_err(|e| format!("could not write selection list: {e}"))?;
    use std::io::Write;
    output
        .file
        .write_all(b"\n")
        .and_then(|_| output.file.sync_all())
        .map_err(|e| format!("could not finish selection list: {e}"))?;
    Ok(SelectionExportDto {
        path: output.path.to_string_lossy().into_owned(),
        candidates: count,
    })
}

#[tauri::command]
pub async fn export_selection_cmd(
    request: SelectionExportRequestDto,
) -> Result<SelectionExportDto, String> {
    tokio::task::spawn_blocking(move || export_selection_file(request))
        .await
        .map_err(|e| format!("selection export task failed: {e}"))?
}

fn import_selection_file(request: SelectionImportRequestDto) -> Result<SelectionImportDto, String> {
    let session_dir = std::path::PathBuf::from(request.session_dir);
    let header = load_header(&session_dir).map_err(|e| format!("could not read session: {e}"))?;
    ensure_raw_path_confirmed(
        std::path::Path::new(&header.source.path),
        request.allow_raw_device,
    )?;
    let src =
        open_source(&header.source.path).map_err(|e| format!("could not open source: {e}"))?;
    let identity = src.identity();
    ensure_raw_device_confirmed(&identity, request.allow_raw_device)?;
    relift_core::source::ensure_same_source(&header.source, &identity)
        .map_err(|e| format!("source does not match the session: {e}"))?;
    let candidates = relift_core::session::load_candidates(&session_dir)
        .map_err(|e| format!("could not load candidates: {e}"))?;
    let selected = relift_core::recovery_list::load_recovery_list(
        std::path::Path::new(&request.selection_file),
        &header,
        &identity,
        &candidates,
    )
    .map_err(|e| format!("could not validate selection list: {e}"))?;
    let summary = relift_core::session::candidate_selection_summary(
        &session_dir,
        &[],
        &selected,
        &std::collections::HashSet::new(),
    )
    .map_err(|e| format!("could not summarize selection: {e}"))?;
    let mut ids = selected.into_iter().collect::<Vec<_>>();
    ids.sort_unstable();
    Ok(SelectionImportDto { ids, summary })
}

#[tauri::command]
pub async fn import_selection_cmd(
    request: SelectionImportRequestDto,
) -> Result<SelectionImportDto, String> {
    tokio::task::spawn_blocking(move || import_selection_file(request))
        .await
        .map_err(|e| format!("selection import task failed: {e}"))?
}

#[tauri::command]
pub async fn export_report_cmd(
    request: ReportRequestDto,
) -> Result<relift_core::report::ReportInfo, String> {
    tokio::task::spawn_blocking(move || {
        let format =
            relift_core::report::ReportFormat::parse(&request.format).ok_or_else(|| {
                format!(
                    "unsupported report format {:?}; use json, csv, html, or dfxml",
                    request.format
                )
            })?;
        relift_core::report::write_report(
            std::path::Path::new(&request.session_dir),
            format,
            std::path::Path::new(&request.out),
            request.limit,
        )
        .map_err(|e| format!("could not export report: {e}"))
    })
    .await
    .map_err(|e| format!("report export task failed: {e}"))?
}

#[tauri::command]
pub async fn doctor_cmd() -> Result<serde_json::Value, String> {
    let report = relift_core::devices::doctor();
    serde_json::to_value(report).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn select_directory(window: Window) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;
    let (tx, rx) = tokio::sync::oneshot::channel();
    window.dialog().file().pick_folder(move |p| {
        let _ = tx.send(p.map(|p| p.to_string()));
    });
    let result = rx.await.map_err(|e| e.to_string())?;
    Ok(result)
}

#[tauri::command]
pub async fn get_sessions_dir() -> Result<String, String> {
    let base = std::env::temp_dir();
    Ok(base.to_string_lossy().to_string())
}

#[cfg(test)]
mod dto_contract_tests {
    use super::{
        candidate_preview_with_source, claim_cancel_slot, ensure_raw_device_confirmed,
        ensure_raw_path_confirmed, release_cancel_slot, request_cancellation,
        resolve_fs_check_volume, selected_candidates, source_kind_str,
        validate_recovery_destination, validate_recovery_request, CancelOperationGuard,
        CandidatePageRequestDto, CandidatePreviewRequestDto, CandidateSelectionSummaryRequestDto,
        DeviceInfoDto, FsCheckRequestDto, ImageOptionsDto, RecoverOptionsDto, ReportRequestDto,
        ScanOptionsDto, SelectionImportRequestDto,
    };
    use relift_core::candidate::ConfidenceLabel;
    use relift_core::source::{BufferSource, FileSource, SourceIdentity, SourceKind};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    #[test]
    fn cancel_slot_rejects_concurrent_op_and_releases_only_its_own_flag() {
        let slot: Arc<Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>> =
            Arc::new(Mutex::new(None));
        let first = claim_cancel_slot(&slot, "scan").unwrap();
        assert!(claim_cancel_slot(&slot, "scan").is_err());
        // Releasing a different flag must not clear the slot.
        let other = Arc::new(std::sync::atomic::AtomicBool::new(false));
        release_cancel_slot(&slot, &other);
        assert!(slot.lock().unwrap().is_some());
        release_cancel_slot(&slot, &first);
        assert!(slot.lock().unwrap().is_none());
        // After release, a new operation can be claimed again.
        assert!(claim_cancel_slot(&slot, "scan").is_ok());
    }

    #[test]
    fn recovery_preflight_refuses_the_current_image_volume() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "relift-gui-recovery-safety-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let image = dir.join("source.img");
        fs::write(&image, []).unwrap();
        let source = FileSource::open(&image).unwrap();

        assert!(validate_recovery_destination(&source, &dir).is_err());

        drop(source);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn scan_options_deserialize_snake_case_fields() {
        let options: ScanOptionsDto = serde_json::from_value(serde_json::json!({
            "source": "image.dd",
            "session_dir": "session",
            "include_live": false,
            "carve": true,
            "volume_indices": [0],
            "max_candidates": 10
        }))
        .unwrap();

        assert_eq!(options.session_dir, "session");
        assert!(options.carve);
    }

    #[test]
    fn candidate_page_request_deserializes_a_cursor_and_query() {
        let request: CandidatePageRequestDto = serde_json::from_value(serde_json::json!({
            "session_dir": "session",
            "search": "photo",
            "category": "image",
            "confidence": "all",
            "sort": "name",
            "descending": false,
            "cursor": {
                "id": 12,
                "value": { "text": "photo.jpg" },
                "query_signature": "signature"
            },
            "before": false,
            "limit": 100
        }))
        .unwrap();

        assert_eq!(request.session_dir, "session");
        assert_eq!(request.cursor.unwrap().id, 12);
    }

    #[test]
    fn selection_summary_request_deserializes_global_rules_and_exceptions() {
        let request: CandidateSelectionSummaryRequestDto =
            serde_json::from_value(serde_json::json!({
                "session_dir": "session",
                "rules": [{
                    "search": "photo",
                    "category": "image",
                    "confidence": "likely",
                    "high_confidence": false
                }],
                "ids": [12],
                "excluded_ids": [17]
            }))
            .unwrap();

        assert_eq!(request.rules[0].search, "photo");
        assert_eq!(request.ids, vec![12]);
        assert_eq!(request.excluded_ids, vec![17]);
    }

    #[test]
    fn device_info_serializes_only_supported_fields_in_snake_case() {
        let device = DeviceInfoDto {
            path: "image.dd".to_string(),
            kind: "file".to_string(),
            label: None,
            filesystem: None,
            size: Some(1024),
            size_human: "1 KiB".to_string(),
            accessible: true,
            access_probed: false,
            note: None,
        };
        let value = serde_json::to_value(device).unwrap();

        assert_eq!(value["size_human"], "1 KiB");
        assert!(value.get("sizeHuman").is_none());
        assert!(value.get("health").is_none());
        assert!(value.get("is_system_drive").is_none());
    }

    #[test]
    fn cancel_operation_guard_releases_slot_on_drop_but_cancellation_does_not() {
        let slot: Arc<Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>> =
            Arc::new(Mutex::new(None));
        let guard = CancelOperationGuard::claim(&slot, "scan").unwrap();
        // A second operation of the same type is rejected while one runs.
        assert!(CancelOperationGuard::claim(&slot, "scan").is_err());
        let flag = guard.flag();
        request_cancellation(&slot);
        assert!(flag.load(Ordering::Relaxed));
        // Cancelling must not free the slot: the worker is still running and
        // owns it until it returns.
        assert!(slot.lock().unwrap().is_some());
        assert!(CancelOperationGuard::claim(&slot, "scan").is_err());
        // Dropping the guard (any return path, including errors) frees it.
        drop(guard);
        assert!(slot.lock().unwrap().is_none());
        assert!(CancelOperationGuard::claim(&slot, "scan").is_ok());
    }

    #[test]
    fn raw_device_operations_require_explicit_confirmation() {
        let device = SourceIdentity {
            kind: SourceKind::RawDevice,
            path: r"\\.\PHYSICALDRIVE0".into(),
            device_id: Some("disk0".into()),
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 1024,
            fingerprint: "b".repeat(64),
        };
        assert!(ensure_raw_device_confirmed(&device, false).is_err());
        assert!(ensure_raw_device_confirmed(&device, true).is_ok());
        let image = SourceIdentity {
            kind: SourceKind::Image,
            ..device.clone()
        };
        assert!(ensure_raw_device_confirmed(&image, false).is_ok());
        #[cfg(windows)]
        {
            let raw_path = std::path::Path::new(r"\\.\PhysicalDrive0");
            assert!(ensure_raw_path_confirmed(raw_path, false).is_err());
            assert!(ensure_raw_path_confirmed(raw_path, true).is_ok());
        }
        #[cfg(not(windows))]
        {
            let raw_path = if cfg!(target_os = "macos") {
                std::path::Path::new("/dev/disk0")
            } else {
                std::path::Path::new("/dev/sda")
            };
            assert!(ensure_raw_path_confirmed(raw_path, false).is_err());
            assert!(ensure_raw_path_confirmed(raw_path, true).is_ok());
        }
        assert_eq!(source_kind_str(SourceKind::RawDevice), "raw_device");
        assert_eq!(source_kind_str(SourceKind::Image), "image");
    }

    #[test]
    fn scan_options_default_the_raw_device_confirmation_to_off() {
        let options: ScanOptionsDto = serde_json::from_value(serde_json::json!({
            "source": "image.dd",
            "session_dir": "session",
            "include_live": false,
            "carve": false,
            "volume_indices": [],
            "max_candidates": 10
        }))
        .unwrap();
        assert!(!options.allow_raw_device);
        assert!(!options.resume);
    }

    #[test]
    fn report_request_defaults_to_a_complete_export() {
        let request: ReportRequestDto = serde_json::from_value(serde_json::json!({
            "session_dir": "session",
            "out": "report.html",
            "format": "html"
        }))
        .unwrap();
        assert_eq!(request.limit, 0);
    }

    #[test]
    fn recover_options_default_to_dry_run_without_write_confirmation() {
        let options: RecoverOptionsDto = serde_json::from_value(serde_json::json!({
            "session_dir": "does-not-exist",
            "dest": "also-does-not-exist",
            "verify": true
        }))
        .unwrap();
        assert!(options.dry_run);
        assert!(!options.confirm);
        assert!(!options.allow_raw_device);
        assert!(options.mapfile.is_none());
        assert!(!options.allow_map_partial);
        assert_eq!(validate_recovery_request(&options).unwrap(), None);

        let options: RecoverOptionsDto = serde_json::from_value(serde_json::json!({
            "session_dir": "s",
            "dest": "d",
            "verify": true,
            "dry_run": false,
            "confirm": true,
            "allow_raw_device": true
        }))
        .unwrap();
        assert!(!options.dry_run);
        assert!(options.confirm);
        assert!(options.allow_raw_device);
        assert_eq!(validate_recovery_request(&options).unwrap(), None);
    }

    #[test]
    fn recover_request_fails_closed_when_write_confirmation_is_missing() {
        let options: RecoverOptionsDto = serde_json::from_value(serde_json::json!({
            "session_dir": "does-not-exist",
            "dest": "also-does-not-exist",
            "verify": true,
            "dry_run": false
        }))
        .unwrap();

        let error = validate_recovery_request(&options).unwrap_err();
        assert!(error.contains("confirm=true"), "unexpected error: {error}");
    }

    #[test]
    fn partial_map_recovery_requires_a_mapfile() {
        let options: RecoverOptionsDto = serde_json::from_value(serde_json::json!({
            "session_dir": "s",
            "dest": "d",
            "verify": true,
            "allow_map_partial": true
        }))
        .unwrap();
        let error = validate_recovery_request(&options).unwrap_err();
        assert!(
            error.contains("requires a mapfile"),
            "unexpected error: {error}"
        );

        let options: RecoverOptionsDto = serde_json::from_value(serde_json::json!({
            "session_dir": "s",
            "dest": "d",
            "verify": true,
            "mapfile": "rescue.map",
            "allow_map_partial": true
        }))
        .unwrap();
        assert_eq!(validate_recovery_request(&options).unwrap(), None);
    }

    #[test]
    fn recover_request_rejects_unknown_confidence_in_plan_and_write_modes() {
        for dry_run in [true, false] {
            let options = RecoverOptionsDto {
                session_dir: "does-not-exist".into(),
                dest: "also-does-not-exist".into(),
                min_confidence: Some("not-a-confidence".into()),
                ids: None,
                selection_rules: Vec::new(),
                excluded_ids: Vec::new(),
                verify: true,
                dry_run,
                confirm: !dry_run,
                allow_raw_device: false,
                mapfile: None,
                allow_map_partial: false,
            };

            let error = validate_recovery_request(&options).unwrap_err();
            assert!(
                error.contains("unknown min_confidence"),
                "unexpected error in dry_run={dry_run} mode: {error}"
            );
        }
    }

    #[test]
    fn recover_request_accepts_every_supported_confidence_label() {
        for (text, expected) in [
            ("verified", ConfidenceLabel::Verified),
            ("LIKELY", ConfidenceLabel::Likely),
            (" partial ", ConfidenceLabel::Partial),
            ("unverified", ConfidenceLabel::Unverified),
        ] {
            let options = RecoverOptionsDto {
                session_dir: "does-not-exist".into(),
                dest: "also-does-not-exist".into(),
                min_confidence: Some(text.into()),
                ids: None,
                selection_rules: Vec::new(),
                excluded_ids: Vec::new(),
                verify: true,
                dry_run: true,
                confirm: false,
                allow_raw_device: false,
                mapfile: None,
                allow_map_partial: false,
            };
            assert_eq!(validate_recovery_request(&options).unwrap(), Some(expected));
        }
    }

    #[test]
    fn candidate_preview_request_defaults_max_bytes_and_raw_confirmation() {
        let request: CandidatePreviewRequestDto = serde_json::from_value(serde_json::json!({
            "session_dir": "s",
            "candidate_id": 7
        }))
        .unwrap();
        assert_eq!(request.max_bytes, 1024 * 1024);
        assert!(!request.allow_raw_device);
    }

    #[test]
    fn candidate_preview_reads_bounded_content_from_the_source() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "relift-gui-preview-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();

        let candidate = relift_core::candidate::Candidate::new(
            "note.txt",
            11,
            "txt",
            relift_core::candidate::DataLocation::raw(4, 11),
            relift_core::candidate::RecoveryMethod::Carved,
            relift_core::candidate::Confidence::verified(90, "test"),
            "test",
        );
        fs::write(
            dir.join("candidates.jsonl"),
            serde_json::to_string(&candidate).unwrap(),
        )
        .unwrap();

        let src = BufferSource::new(b"XXXXhello worldYYYYY".to_vec());
        let preview = candidate_preview_with_source(&src, &dir, candidate.id, 1024).unwrap();
        assert_eq!(preview.kind, relift_core::preview::PreviewKind::Text);
        assert_eq!(preview.data["content"], "hello world");
        assert!(!preview.truncated);

        // Unknown candidate ids and over-limit byte caps are errors, not panics.
        assert!(candidate_preview_with_source(&src, &dir, 999, 1024).is_err());
        assert!(candidate_preview_with_source(&src, &dir, candidate.id, 0).is_err());
        assert!(candidate_preview_with_source(
            &src,
            &dir,
            candidate.id,
            relift_core::content::MAX_RANGE_READ + 1
        )
        .is_err());

        fs::remove_dir_all(dir).unwrap();
    }

    fn empty_fs_check_request() -> FsCheckRequestDto {
        FsCheckRequestDto {
            source: String::new(),
            offset: None,
            length: None,
            volume: None,
            allow_raw_device: false,
        }
    }

    #[test]
    fn fs_check_and_image_requests_default_raw_confirmation_to_off() {
        let check: FsCheckRequestDto = serde_json::from_value(serde_json::json!({
            "source": "image.dd"
        }))
        .unwrap();
        assert!(!check.allow_raw_device);

        let image: ImageOptionsDto = serde_json::from_value(serde_json::json!({
            "source": "image.dd",
            "dest": "copy.dd",
            "verify": true
        }))
        .unwrap();
        assert!(!image.allow_raw_device);
    }

    #[test]
    fn fs_check_volume_resolution_rejects_invalid_or_ambiguous_ranges() {
        let src = BufferSource::new(vec![0u8; 4096]);
        let mut request = empty_fs_check_request();
        assert_eq!(
            resolve_fs_check_volume(&src, &request).unwrap().length,
            4096
        );

        request.offset = Some("0x200".into());
        request.length = Some("512".into());
        let volume = resolve_fs_check_volume(&src, &request).unwrap();
        assert_eq!((volume.offset, volume.length), (512, 512));

        request.offset = Some("not-a-number".into());
        assert!(resolve_fs_check_volume(&src, &request).is_err());
        request.offset = Some("512".into());
        request.length = None;
        assert!(resolve_fs_check_volume(&src, &request).is_err());
        request.length = Some("0".into());
        assert!(resolve_fs_check_volume(&src, &request).is_err());
        request.length = Some(u64::MAX.to_string());
        assert!(resolve_fs_check_volume(&src, &request).is_err());
        request.length = Some("4096".into());
        assert!(resolve_fs_check_volume(&src, &request).is_err());
        request.volume = Some(0);
        assert!(resolve_fs_check_volume(&src, &request).is_err());
    }

    #[test]
    fn fs_check_volume_selector_uses_the_partition_table() {
        let mut bytes = vec![0u8; 4096];
        bytes[510] = 0x55;
        bytes[511] = 0xAA;
        bytes[446 + 4] = 0x0C;
        bytes[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        bytes[446 + 12..446 + 16].copy_from_slice(&1u32.to_le_bytes());
        let src = BufferSource::new(bytes);
        let mut request = empty_fs_check_request();
        request.volume = Some(0);
        let volume = resolve_fs_check_volume(&src, &request).unwrap();
        assert_eq!((volume.offset, volume.length), (512, 512));
        request.volume = Some(99);
        assert!(resolve_fs_check_volume(&src, &request).is_err());
    }

    #[test]
    fn selection_import_defaults_raw_confirmation_to_off() {
        let request: SelectionImportRequestDto = serde_json::from_value(serde_json::json!({
            "session_dir": "session",
            "selection_file": "selection.json"
        }))
        .unwrap();
        assert!(!request.allow_raw_device);
    }

    #[test]
    fn selection_export_preserves_global_rules_and_manual_exceptions() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "relift-gui-selection-export-{}-{serial}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let session_dir = base.join("session");
        fs::create_dir(&session_dir).unwrap();
        let mut candidates_jsonl = String::new();
        for (index, (name, label)) in [
            (
                "verified.txt",
                relift_core::candidate::ConfidenceLabel::Verified,
            ),
            (
                "likely.txt",
                relift_core::candidate::ConfidenceLabel::Likely,
            ),
            (
                "manual.txt",
                relift_core::candidate::ConfidenceLabel::Unverified,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let mut candidate = relift_core::candidate::Candidate::new(
                name,
                11,
                "txt",
                relift_core::candidate::DataLocation::resident(b"hello world".to_vec()),
                relift_core::candidate::RecoveryMethod::FatDirectory,
                relift_core::candidate::Confidence::new(label, 90, Vec::new()),
                "fat32",
            );
            candidate.id = index as u64 + 1;
            candidates_jsonl.push_str(&serde_json::to_string(&candidate).unwrap());
            candidates_jsonl.push('\n');
        }
        fs::write(session_dir.join("candidates.jsonl"), candidates_jsonl).unwrap();

        let selected = selected_candidates(
            &session_dir,
            &[relift_core::session::CandidateSelectionRule::high_confidence()],
            &[1, 3].into_iter().collect(),
            &[1].into_iter().collect(),
        )
        .unwrap();
        let mut selected = selected
            .into_iter()
            .map(|candidate| candidate.id)
            .collect::<Vec<_>>();
        selected.sort_unstable();
        assert_eq!(selected, vec![2, 3]);
        let _ = fs::remove_dir_all(&base);
    }
}
