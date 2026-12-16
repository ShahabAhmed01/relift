//! Validated, bounded Tauri adapters for the session-local case journal.
//!
//! These commands never open the session's evidence source. Journal mutations
//! are delegated to `relift_core::case::CaseJournal`, which verifies the chain
//! and serializes writers with its append lock.

use relift_core::{
    case::{CaseEvent, CaseJournal, CaseReview, CASE_JOURNAL_FILE},
    session::load_header,
};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

const DEFAULT_CASE_EVENT_LIMIT: usize = 100;
const MAX_CASE_EVENT_LIMIT: usize = 200;
const MAX_CASE_TAGS_SHOWN: usize = 256;
const MAX_CASE_DECISIONS_SHOWN: usize = 500;
const MAX_CASE_PATH_CHARS: usize = 4096;
const MAX_CASE_ACTOR_CHARS: usize = 256;
const MAX_CASE_NOTE_CHARS: usize = 32 * 1024;
const MAX_CASE_TAG_CHARS: usize = 128;
const CASE_REVIEW_DECISIONS: &[&str] = &[
    "approved",
    "rejected",
    "needs_review",
    "recovered",
    "partial",
    "false_positive",
];
const CASE_INTEGRITY_NOTE: &str =
    "SHA-256-linked history is tamper-evident, not a digital signature or certified chain of custody.";

const fn default_case_event_limit() -> usize {
    DEFAULT_CASE_EVENT_LIMIT
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseStatusRequestDto {
    pub session_dir: String,
    #[serde(default = "default_case_event_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseInitRequestDto {
    pub session_dir: String,
    pub actor: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseNoteRequestDto {
    pub session_dir: String,
    pub actor: String,
    pub note: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseTagRequestDto {
    pub session_dir: String,
    pub actor: String,
    pub tag: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseReviewRequestDto {
    pub session_dir: String,
    pub actor: String,
    pub candidate_id: u64,
    pub decision: String,
    pub rationale: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseVerifyRequestDto {
    pub session_dir: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseExportRequestDto {
    pub session_dir: String,
    pub out: String,
    /// Export creates a new file. Omission always fails closed.
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Debug, Serialize)]
pub struct CaseJournalViewDto {
    pub schema: u32,
    pub session_id: String,
    pub integrity: &'static str,
    pub integrity_note: &'static str,
    pub event_count: usize,
    pub events_shown: usize,
    pub events_truncated: bool,
    pub events: Vec<CaseEvent>,
    pub head_hash: String,
    pub note_count: usize,
    pub tags: Vec<String>,
    pub total_tags: usize,
    pub tags_truncated: bool,
    pub decisions: Vec<CaseReview>,
    pub total_decisions: usize,
    pub decisions_truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct CaseStatusDto {
    pub session_dir: String,
    pub initialized: bool,
    pub journal: Option<CaseJournalViewDto>,
}

#[derive(Debug, Serialize)]
pub struct CaseVerificationDto {
    pub session_id: String,
    pub valid: bool,
    pub event_count: usize,
    pub head_hash: String,
    pub note: &'static str,
}

#[derive(Debug, Serialize)]
pub struct CaseExportDto {
    pub path: String,
    pub event_count: usize,
    pub head_hash: String,
}

fn validate_text(
    value: &str,
    field: &str,
    max_chars: usize,
    allow_multiline: bool,
) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("case {field} cannot be empty"));
    }
    if trimmed.chars().count() > max_chars {
        return Err(format!(
            "case {field} exceeds the {max_chars}-character limit"
        ));
    }
    if trimmed.chars().any(|character| {
        character.is_control() && !(allow_multiline && matches!(character, '\n' | '\r' | '\t'))
    }) {
        return Err(format!(
            "case {field} contains a disallowed control character"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_path(value: &str, field: &str) -> Result<PathBuf, String> {
    validate_text(value, field, MAX_CASE_PATH_CHARS, false).map(PathBuf::from)
}

fn validate_actor(value: &str) -> Result<String, String> {
    validate_text(value, "actor", MAX_CASE_ACTOR_CHARS, false)
}

fn validate_event_limit(limit: usize) -> Result<usize, String> {
    if !(1..=MAX_CASE_EVENT_LIMIT).contains(&limit) {
        return Err(format!(
            "case event limit must be between 1 and {MAX_CASE_EVENT_LIMIT}"
        ));
    }
    Ok(limit)
}

fn validate_decision(value: &str) -> Result<&str, String> {
    if CASE_REVIEW_DECISIONS.contains(&value) {
        Ok(value)
    } else {
        Err(format!(
            "unknown case review decision {value:?}; expected one of {}",
            CASE_REVIEW_DECISIONS.join(", ")
        ))
    }
}

fn journal_exists(session_dir: &Path) -> Result<bool, String> {
    session_dir
        .join(CASE_JOURNAL_FILE)
        .try_exists()
        .map_err(|error| format!("could not inspect case journal status: {error}"))
}

fn open_existing_journal(session_dir: &Path) -> Result<CaseJournal, String> {
    if !journal_exists(session_dir)? {
        return Err(
            "case journal is not initialized for this session; initialize it explicitly first"
                .into(),
        );
    }
    CaseJournal::open(session_dir)
        .map_err(|error| format!("could not open and verify the case journal: {error}"))
}

fn reopen_verified_journal(session_dir: &Path) -> Result<CaseJournal, String> {
    CaseJournal::open(session_dir)
        .map_err(|error| format!("could not verify the case journal after writing: {error}"))
}

fn journal_view_with_caps(
    journal: &CaseJournal,
    event_limit: usize,
    tag_cap: usize,
    decision_cap: usize,
) -> CaseJournalViewDto {
    let event_count = journal.events.len();
    let events = journal
        .events
        .iter()
        .skip(event_count.saturating_sub(event_limit))
        .cloned()
        .collect::<Vec<_>>();

    let all_tags = journal.tags();
    let total_tags = all_tags.len();
    let tags = all_tags.into_iter().take(tag_cap).collect::<Vec<_>>();

    let all_decisions = journal.decisions();
    let total_decisions = all_decisions.len();
    let decisions = all_decisions
        .into_values()
        .take(decision_cap)
        .collect::<Vec<_>>();

    CaseJournalViewDto {
        schema: journal.schema,
        session_id: journal.session_id.clone(),
        integrity: "verified",
        integrity_note: CASE_INTEGRITY_NOTE,
        event_count,
        events_shown: events.len(),
        events_truncated: event_count > events.len(),
        events,
        head_hash: journal.head_hash().to_string(),
        note_count: journal.notes().len(),
        tags_truncated: total_tags > tag_cap,
        tags,
        total_tags,
        decisions_truncated: total_decisions > decision_cap,
        decisions,
        total_decisions,
    }
}

fn journal_view(journal: &CaseJournal, event_limit: usize) -> CaseJournalViewDto {
    journal_view_with_caps(
        journal,
        event_limit,
        MAX_CASE_TAGS_SHOWN,
        MAX_CASE_DECISIONS_SHOWN,
    )
}

fn inspect_case_journal(request: CaseStatusRequestDto) -> Result<CaseStatusDto, String> {
    let session_dir = validate_path(&request.session_dir, "session directory")?;
    let limit = validate_event_limit(request.limit)?;
    // A status response is only meaningful for a real, readable session.
    load_header(&session_dir).map_err(|error| format!("could not read session: {error}"))?;

    if !journal_exists(&session_dir)? {
        return Ok(CaseStatusDto {
            session_dir: session_dir.to_string_lossy().into_owned(),
            initialized: false,
            journal: None,
        });
    }

    let journal = open_existing_journal(&session_dir)?;
    Ok(CaseStatusDto {
        session_dir: session_dir.to_string_lossy().into_owned(),
        initialized: true,
        journal: Some(journal_view(&journal, limit)),
    })
}

fn initialize_case_journal(request: CaseInitRequestDto) -> Result<CaseJournalViewDto, String> {
    let session_dir = validate_path(&request.session_dir, "session directory")?;
    let actor = validate_actor(&request.actor)?;
    CaseJournal::create(&session_dir, &actor)
        .map_err(|error| format!("could not initialize the case journal: {error}"))?;
    let journal = reopen_verified_journal(&session_dir)?;
    Ok(journal_view(&journal, DEFAULT_CASE_EVENT_LIMIT))
}

fn append_case_note(request: CaseNoteRequestDto) -> Result<CaseJournalViewDto, String> {
    let session_dir = validate_path(&request.session_dir, "session directory")?;
    let actor = validate_actor(&request.actor)?;
    let note = validate_text(&request.note, "note", MAX_CASE_NOTE_CHARS, true)?;
    let mut journal = open_existing_journal(&session_dir)?;
    journal
        .note(&session_dir, &actor, &note)
        .map_err(|error| format!("could not append case note: {error}"))?;
    let journal = reopen_verified_journal(&session_dir)?;
    Ok(journal_view(&journal, DEFAULT_CASE_EVENT_LIMIT))
}

fn append_case_tag(request: CaseTagRequestDto, remove: bool) -> Result<CaseJournalViewDto, String> {
    let session_dir = validate_path(&request.session_dir, "session directory")?;
    let actor = validate_actor(&request.actor)?;
    let tag = validate_text(&request.tag, "tag", MAX_CASE_TAG_CHARS, false)?;
    let mut journal = open_existing_journal(&session_dir)?;
    let result = if remove {
        journal.remove_tag(&session_dir, &actor, &tag)
    } else {
        journal.add_tag(&session_dir, &actor, &tag)
    };
    result.map_err(|error| format!("could not append case tag event: {error}"))?;
    let journal = reopen_verified_journal(&session_dir)?;
    Ok(journal_view(&journal, DEFAULT_CASE_EVENT_LIMIT))
}

fn append_case_review(request: CaseReviewRequestDto) -> Result<CaseJournalViewDto, String> {
    let session_dir = validate_path(&request.session_dir, "session directory")?;
    let actor = validate_actor(&request.actor)?;
    if request.candidate_id == 0 {
        return Err("case review candidate id must be greater than zero".into());
    }
    let decision = validate_decision(&request.decision)?;
    let rationale = validate_text(
        &request.rationale,
        "review rationale",
        MAX_CASE_NOTE_CHARS,
        true,
    )?;
    let mut journal = open_existing_journal(&session_dir)?;
    journal
        .review(
            &session_dir,
            &actor,
            request.candidate_id,
            decision,
            &rationale,
        )
        .map_err(|error| format!("could not append candidate review: {error}"))?;
    let journal = reopen_verified_journal(&session_dir)?;
    Ok(journal_view(&journal, DEFAULT_CASE_EVENT_LIMIT))
}

fn verify_case_journal(request: CaseVerifyRequestDto) -> Result<CaseVerificationDto, String> {
    let session_dir = validate_path(&request.session_dir, "session directory")?;
    let journal = open_existing_journal(&session_dir)?;
    Ok(CaseVerificationDto {
        session_id: journal.session_id.clone(),
        valid: true,
        event_count: journal.events.len(),
        head_hash: journal.head_hash().to_string(),
        note: CASE_INTEGRITY_NOTE,
    })
}

fn export_case_journal(request: CaseExportRequestDto) -> Result<CaseExportDto, String> {
    let session_dir = validate_path(&request.session_dir, "session directory")?;
    let out = validate_path(&request.out, "export destination")?;
    if !request.confirm {
        return Err(
            "case journal export creates a new file; pass confirm=true after reviewing the destination"
                .into(),
        );
    }

    // Opening performs complete sequence, link, and event-hash verification
    // before any destination is created.
    let journal = open_existing_journal(&session_dir)?;
    let header =
        load_header(&session_dir).map_err(|error| format!("could not read session: {error}"))?;
    let mut output = relift_core::safety::create_auxiliary_file(&header.source, &out)
        .map_err(|error| format!("unsafe case journal export destination: {error}"))?;
    serde_json::to_writer_pretty(&mut output.file, &journal)
        .map_err(|error| format!("could not write case journal export: {error}"))?;
    output
        .file
        .write_all(b"\n")
        .and_then(|_| output.file.sync_all())
        .map_err(|error| format!("could not finish case journal export: {error}"))?;

    Ok(CaseExportDto {
        path: output.path.to_string_lossy().into_owned(),
        event_count: journal.events.len(),
        head_hash: journal.head_hash().to_string(),
    })
}

#[tauri::command]
pub async fn case_status_cmd(request: CaseStatusRequestDto) -> Result<CaseStatusDto, String> {
    tokio::task::spawn_blocking(move || inspect_case_journal(request))
        .await
        .map_err(|error| format!("case journal status task failed: {error}"))?
}

#[tauri::command]
pub async fn case_init_cmd(request: CaseInitRequestDto) -> Result<CaseJournalViewDto, String> {
    tokio::task::spawn_blocking(move || initialize_case_journal(request))
        .await
        .map_err(|error| format!("case journal initialization task failed: {error}"))?
}

#[tauri::command]
pub async fn case_note_cmd(request: CaseNoteRequestDto) -> Result<CaseJournalViewDto, String> {
    tokio::task::spawn_blocking(move || append_case_note(request))
        .await
        .map_err(|error| format!("case note task failed: {error}"))?
}

#[tauri::command]
pub async fn case_tag_add_cmd(request: CaseTagRequestDto) -> Result<CaseJournalViewDto, String> {
    tokio::task::spawn_blocking(move || append_case_tag(request, false))
        .await
        .map_err(|error| format!("case tag task failed: {error}"))?
}

#[tauri::command]
pub async fn case_tag_remove_cmd(request: CaseTagRequestDto) -> Result<CaseJournalViewDto, String> {
    tokio::task::spawn_blocking(move || append_case_tag(request, true))
        .await
        .map_err(|error| format!("case tag task failed: {error}"))?
}

#[tauri::command]
pub async fn case_review_cmd(request: CaseReviewRequestDto) -> Result<CaseJournalViewDto, String> {
    tokio::task::spawn_blocking(move || append_case_review(request))
        .await
        .map_err(|error| format!("case review task failed: {error}"))?
}

#[tauri::command]
pub async fn case_verify_cmd(request: CaseVerifyRequestDto) -> Result<CaseVerificationDto, String> {
    tokio::task::spawn_blocking(move || verify_case_journal(request))
        .await
        .map_err(|error| format!("case verification task failed: {error}"))?
}

#[tauri::command]
pub async fn case_export_cmd(request: CaseExportRequestDto) -> Result<CaseExportDto, String> {
    tokio::task::spawn_blocking(move || export_case_journal(request))
        .await
        .map_err(|error| format!("case export task failed: {error}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use relift_core::{
        candidate::{Candidate, Confidence, DataLocation, RecoveryMethod},
        session::{SessionHeader, SessionOptions, SessionStatus, SessionSummary},
        source::{BufferSource, ReadOnlySource},
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    fn session_fixture(label: &str) -> PathBuf {
        let serial = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "relift-gui-case-{label}-{}-{serial}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let source = BufferSource::new(b"case fixture".to_vec());
        let mut identity = source.identity();
        // A real image identity always carries its storage volume. The fake
        // volume here lets the export test exercise destination separation
        // without requiring a second physical disk on the test machine.
        identity.storage_id = Some("relift-test-image-volume".into());
        let header = SessionHeader {
            schema: 1,
            tool: "relift".into(),
            tool_version: "test".into(),
            session_id: format!("gui-case-{label}-{serial}"),
            created: "2026-12-16T00:00:00Z".into(),
            finished: None,
            status: SessionStatus::Complete,
            source: identity,
            options: SessionOptions::default(),
            checkpoint: None,
            partition_table: None,
            filesystems: Vec::new(),
            summary: SessionSummary::default(),
            destination: None,
            recovery: None,
            warnings: Vec::new(),
            error: None,
        };
        relift_core::session::save_header_to(&directory, &header).unwrap();
        for id in [42, 43] {
            let mut candidate = Candidate::new(
                format!("photo-{id}.jpg"),
                12,
                "jpg",
                DataLocation::resident(b"fixture-data".to_vec()),
                RecoveryMethod::Metadata,
                Confidence::verified(100, "test"),
                "test",
            );
            candidate.id = id;
            relift_core::session::append_json_line(&directory, "candidates.jsonl", &candidate)
                .unwrap();
        }
        directory
    }

    fn status_request(directory: &Path, limit: usize) -> CaseStatusRequestDto {
        CaseStatusRequestDto {
            session_dir: directory.to_string_lossy().into_owned(),
            limit,
        }
    }

    fn init_request(directory: &Path, actor: &str) -> CaseInitRequestDto {
        CaseInitRequestDto {
            session_dir: directory.to_string_lossy().into_owned(),
            actor: actor.into(),
        }
    }

    #[test]
    fn status_defaults_are_bounded_and_unknown_fields_are_rejected() {
        let request: CaseStatusRequestDto = serde_json::from_value(serde_json::json!({
            "session_dir": "session"
        }))
        .unwrap();
        assert_eq!(request.limit, DEFAULT_CASE_EVENT_LIMIT);
        assert!(
            serde_json::from_value::<CaseStatusRequestDto>(serde_json::json!({
                "session_dir": "session",
                "create_if_missing": true
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<CaseInitRequestDto>(serde_json::json!({
                "session_dir": "session"
            }))
            .is_err()
        );
    }

    #[test]
    fn absent_journal_is_a_clean_status_and_is_never_created_implicitly() {
        let directory = session_fixture("absent");
        let status = inspect_case_journal(status_request(&directory, 100)).unwrap();
        assert!(!status.initialized);
        assert!(status.journal.is_none());
        assert!(!directory.join(CASE_JOURNAL_FILE).exists());

        let verification = verify_case_journal(CaseVerifyRequestDto {
            session_dir: directory.to_string_lossy().into_owned(),
        });
        assert!(verification.unwrap_err().contains("not initialized"));
        assert!(!directory.join(CASE_JOURNAL_FILE).exists());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn journal_workflow_verifies_and_returns_bounded_views() {
        let directory = session_fixture("workflow");
        let initialized =
            initialize_case_journal(init_request(&directory, "  Examiner  ")).unwrap();
        assert_eq!(initialized.event_count, 1);
        assert_eq!(initialized.events[0].actor, "Examiner");
        assert_eq!(initialized.integrity, "verified");
        assert!(initialized
            .integrity_note
            .contains("not a digital signature"));

        let noted = append_case_note(CaseNoteRequestDto {
            session_dir: directory.to_string_lossy().into_owned(),
            actor: "Examiner".into(),
            note: "  Preserve the original first.\nKeep output separate.  ".into(),
        })
        .unwrap();
        assert_eq!(noted.note_count, 1);
        assert_eq!(
            noted.events.last().unwrap().summary,
            "Preserve the original first.\nKeep output separate."
        );

        for (tag, remove) in [("photos", false), ("urgent", false), ("urgent", true)] {
            append_case_tag(
                CaseTagRequestDto {
                    session_dir: directory.to_string_lossy().into_owned(),
                    actor: "Examiner".into(),
                    tag: tag.into(),
                },
                remove,
            )
            .unwrap();
        }
        append_case_review(CaseReviewRequestDto {
            session_dir: directory.to_string_lossy().into_owned(),
            actor: "Reviewer".into(),
            candidate_id: 42,
            decision: "approved".into(),
            rationale: "Structure and bytes match.".into(),
        })
        .unwrap();
        append_case_review(CaseReviewRequestDto {
            session_dir: directory.to_string_lossy().into_owned(),
            actor: "Reviewer".into(),
            candidate_id: 43,
            decision: "needs_review".into(),
            rationale: "Fragmentation needs examination.".into(),
        })
        .unwrap();

        let journal = CaseJournal::open(&directory).unwrap();
        let bounded = journal_view_with_caps(&journal, 2, 1, 1);
        assert_eq!(bounded.events_shown, 2);
        assert!(bounded.events_truncated);
        assert_eq!(bounded.events[0].sequence, 5);
        assert_eq!(bounded.events[1].sequence, 6);
        assert_eq!(bounded.total_tags, 1);
        assert_eq!(bounded.tags, vec!["photos"]);
        assert_eq!(bounded.total_decisions, 2);
        assert_eq!(bounded.decisions.len(), 1);
        assert!(bounded.decisions_truncated);

        let verification = verify_case_journal(CaseVerifyRequestDto {
            session_dir: directory.to_string_lossy().into_owned(),
        })
        .unwrap();
        assert!(verification.valid);
        assert_eq!(verification.event_count, 7);
        assert_eq!(verification.head_hash, journal.head_hash());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn invalid_requests_fail_before_session_io_or_appending() {
        let missing = Path::new("definitely-not-a-relift-session");
        let error = append_case_note(CaseNoteRequestDto {
            session_dir: missing.to_string_lossy().into_owned(),
            actor: "   ".into(),
            note: "valid note".into(),
        })
        .unwrap_err();
        assert!(error.contains("actor"), "unexpected error: {error}");

        let error = append_case_review(CaseReviewRequestDto {
            session_dir: missing.to_string_lossy().into_owned(),
            actor: "Reviewer".into(),
            candidate_id: 42,
            decision: "maybe".into(),
            rationale: "Not an allowed decision.".into(),
        })
        .unwrap_err();
        assert!(error.contains("unknown case review decision"));
        assert!(validate_event_limit(0).is_err());
        assert!(validate_event_limit(MAX_CASE_EVENT_LIMIT + 1).is_err());
        assert!(validate_actor(&"a".repeat(MAX_CASE_ACTOR_CHARS + 1)).is_err());
        assert!(validate_text("bad\0tag", "tag", MAX_CASE_TAG_CHARS, false).is_err());
    }

    #[test]
    fn invalid_candidate_and_decision_do_not_append_events() {
        let directory = session_fixture("review-validation");
        initialize_case_journal(init_request(&directory, "Examiner")).unwrap();
        for (candidate_id, decision) in [(0, "approved"), (999, "approved"), (42, "maybe")] {
            assert!(append_case_review(CaseReviewRequestDto {
                session_dir: directory.to_string_lossy().into_owned(),
                actor: "Reviewer".into(),
                candidate_id,
                decision: decision.into(),
                rationale: "This must not be recorded.".into(),
            })
            .is_err());
        }
        assert_eq!(CaseJournal::open(&directory).unwrap().events.len(), 1);
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn export_defaults_to_unconfirmed_and_refuses_overwrite() {
        let request: CaseExportRequestDto = serde_json::from_value(serde_json::json!({
            "session_dir": "session",
            "out": "case.json"
        }))
        .unwrap();
        assert!(!request.confirm);
        let error = export_case_journal(request).unwrap_err();
        assert!(error.contains("confirm=true"));

        let directory = session_fixture("export");
        initialize_case_journal(init_request(&directory, "Examiner")).unwrap();
        let out = directory.join("verified-case.json");
        let export_request = || CaseExportRequestDto {
            session_dir: directory.to_string_lossy().into_owned(),
            out: out.to_string_lossy().into_owned(),
            confirm: true,
        };
        let exported = export_case_journal(export_request()).unwrap();
        assert_eq!(exported.event_count, 1);
        assert!(out.exists());
        assert!(export_case_journal(export_request()).is_err());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn tampering_is_an_error_not_a_valid_verification_result() {
        let directory = session_fixture("tamper");
        initialize_case_journal(init_request(&directory, "Examiner")).unwrap();
        append_case_note(CaseNoteRequestDto {
            session_dir: directory.to_string_lossy().into_owned(),
            actor: "Examiner".into(),
            note: "original note".into(),
        })
        .unwrap();
        let path = directory.join(CASE_JOURNAL_FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("original note", "rewritten note")).unwrap();

        assert!(inspect_case_journal(status_request(&directory, 100)).is_err());
        assert!(verify_case_journal(CaseVerifyRequestDto {
            session_dir: directory.to_string_lossy().into_owned(),
        })
        .is_err());
        let _ = std::fs::remove_dir_all(directory);
    }
}
