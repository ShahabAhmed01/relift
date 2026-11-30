//! Tauri command handlers for Relift GUI.

use relift_core::{
    candidate::ConfidenceLabel,
    devices::list_devices,
    imaging::{create_image, ImageOptions},
    recover::{run_recovery, RecoverOptions},
    safety::validate_destination,
    scan::{run_scan, ScanProgress, ScanRequest},
    session::load_header,
    source::{open_source, ReadOnlySource},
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
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ImageOptionsDto {
    pub source: String,
    pub dest: String,
    pub verify: bool,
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
    pub considered: u64,
    pub attempted: u64,
    pub succeeded: u64,
    pub partial: u64,
    pub failed: u64,
    pub skipped: u64,
    pub bytes_written: u64,
    pub bytes_written_human: String,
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

#[tauri::command]
pub async fn scan_cmd(
    app: AppHandle,
    options: ScanOptionsDto,
    state: State<'_, AppState>,
) -> Result<SessionSummaryDto, String> {
    let cancel_flag = claim_cancel_slot(&state.scan_cancel, "scan")?;

    let src = open_source(&options.source).map_err(|e| format!("could not open source: {}", e))?;

    let identity = src.identity();
    if identity.kind == relift_core::source::SourceKind::RawDevice {
        // Warn but continue
    }

    let mut request = ScanRequest::new(&options.session_dir);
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

    release_cancel_slot(&state.scan_cancel, &cancel_flag);

    let summary = SessionSummaryDto {
        session_dir,
        source_path: header.source.path,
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
    if let Some(flag) = state.scan_cancel.lock().unwrap().take() {
        flag.store(true, std::sync::atomic::Ordering::Relaxed);
    }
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

#[tauri::command]
pub async fn recover_cmd(
    app: AppHandle,
    options: RecoverOptionsDto,
    state: State<'_, AppState>,
) -> Result<RecoverySummaryDto, String> {
    let cancel_flag = claim_cancel_slot(&state.recover_cancel, "recovery")?;

    let header = load_header(std::path::PathBuf::from(&options.session_dir))
        .map_err(|e| format!("could not read session: {}", e))?;

    let source_path = std::path::PathBuf::from(&header.source.path);
    let src = open_source(&source_path).map_err(|e| format!("could not open source: {}", e))?;

    let dest = std::path::PathBuf::from(&options.dest);
    // Validate destination separation BEFORE anything is created on disk. The
    // destination directory itself is created by relift-core's validated
    // destination handling inside run_recovery; creating it here would put a
    // directory on the evidence volume before the safety check ran.
    validate_recovery_destination(src.as_ref(), &dest)
        .map_err(|e| format!("unsafe destination: {e}"))?;

    let min_confidence =
        options
            .min_confidence
            .as_deref()
            .and_then(|v| match v.to_lowercase().as_str() {
                "verified" => Some(ConfidenceLabel::Verified),
                "likely" => Some(ConfidenceLabel::Likely),
                "partial" => Some(ConfidenceLabel::Partial),
                "unverified" => Some(ConfidenceLabel::Unverified),
                _ => None,
            });

    let mut recover_options = RecoverOptions::new(dest);
    recover_options.verify = options.verify;
    recover_options.min_confidence = min_confidence;
    recover_options.ids = options.ids.map(|v| v.into_iter().collect());
    recover_options.selection_rules = options.selection_rules;
    recover_options.excluded_ids = options.excluded_ids.into_iter().collect();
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

    release_cancel_slot(&state.recover_cancel, &cancel_flag);

    Ok(RecoverySummaryDto {
        destination: summary.destination,
        considered: summary.considered,
        attempted: summary.attempted,
        succeeded: summary.succeeded,
        partial: summary.partial,
        failed: summary.failed,
        skipped: summary.skipped,
        bytes_written: summary.bytes_written,
        bytes_written_human: relift_core::util::human_bytes(summary.bytes_written),
        warnings: summary.warnings,
    })
}

#[tauri::command]
pub async fn cancel_recover_cmd(state: State<'_, AppState>) -> Result<(), String> {
    if let Some(flag) = state.recover_cancel.lock().unwrap().take() {
        flag.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    Ok(())
}

#[tauri::command]
pub async fn create_image_cmd(
    app: AppHandle,
    options: ImageOptionsDto,
) -> Result<serde_json::Value, String> {
    let src = open_source(&options.source).map_err(|e| format!("could not open source: {}", e))?;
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
        claim_cancel_slot, release_cancel_slot, validate_recovery_destination,
        CandidatePageRequestDto, CandidateSelectionSummaryRequestDto, DeviceInfoDto,
        ScanOptionsDto,
    };
    use relift_core::source::FileSource;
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
            note: None,
        };
        let value = serde_json::to_value(device).unwrap();

        assert_eq!(value["size_human"], "1 KiB");
        assert!(value.get("sizeHuman").is_none());
        assert!(value.get("health").is_none());
        assert!(value.get("is_system_drive").is_none());
    }
}
