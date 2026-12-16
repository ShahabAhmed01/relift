//! Session-local case notes, tags, review decisions, and action history.
//!
//! Every mutation is appended as a SHA-256-linked event. The chain makes accidental
//! edits and out-of-order history visible; it is not a signature, secret-backed
//! attestation, or certified chain-of-custody system. Anyone able to rewrite the
//! whole journal can also recompute it. The source evidence is never modified.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::hash::hash_bytes;
use crate::session::{
    append_json_line_durable, create_session_lock_file, load_header, now_iso, read_json_lines,
    remove_session_lock_file, CandidateReader,
};

pub const CASE_JOURNAL_FILE: &str = "case-actions.jsonl";
pub const CASE_SCHEMA_VERSION: u32 = 1;
pub const GENESIS_PREVIOUS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
const CASE_LOCK_FILE: &str = "case-actions.lock";
const MAX_JOURNAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_JOURNAL_EVENTS: usize = 100_000;
const MAX_ACTOR_CHARS: usize = 256;
const MAX_SUMMARY_CHARS: usize = 32 * 1024;
const MAX_TAG_CHARS: usize = 128;
const MAX_DETAILS_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseEventKind {
    CaseCreated,
    Note,
    TagAdded,
    TagRemoved,
    ReviewDecision,
}

impl CaseEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CaseCreated => "case_created",
            Self::Note => "note",
            Self::TagAdded => "tag_added",
            Self::TagRemoved => "tag_removed",
            Self::ReviewDecision => "review_decision",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseEvent {
    pub schema: u32,
    pub sequence: u64,
    pub timestamp: String,
    pub kind: CaseEventKind,
    pub actor: String,
    pub summary: String,
    pub details: Value,
    pub previous_hash: String,
    pub hash: String,
}

#[derive(Debug, Serialize)]
struct EventHashPayload<'a> {
    schema: u32,
    sequence: u64,
    timestamp: &'a str,
    kind: &'a str,
    actor: &'a str,
    summary: &'a str,
    details: &'a Value,
    previous_hash: &'a str,
}

impl CaseEvent {
    fn new(
        sequence: u64,
        kind: CaseEventKind,
        actor: &str,
        summary: &str,
        details: Value,
        previous_hash: &str,
    ) -> Result<Self> {
        validate_text("actor", actor, MAX_ACTOR_CHARS)?;
        validate_text("summary", summary, MAX_SUMMARY_CHARS)?;
        if details.as_object().is_some_and(|object| object.len() > 256) {
            return Err(Error::invalid("case-event details have too many fields"));
        }
        let details_size = serde_json::to_vec(&details)
            .map_err(|error| Error::Session(format!("serialize case-event details: {error}")))?
            .len();
        if details_size > MAX_DETAILS_BYTES {
            return Err(Error::invalid(format!(
                "case-event details exceed the {MAX_DETAILS_BYTES}-byte limit"
            )));
        }
        let timestamp = now_iso();
        let payload = EventHashPayload {
            schema: CASE_SCHEMA_VERSION,
            sequence,
            timestamp: &timestamp,
            kind: kind.as_str(),
            actor,
            summary,
            details: &details,
            previous_hash,
        };
        let canonical = serde_json::to_vec(&payload)
            .map_err(|error| Error::Session(format!("hash case event: {error}")))?;
        Ok(Self {
            schema: CASE_SCHEMA_VERSION,
            sequence,
            timestamp,
            kind,
            actor: actor.to_string(),
            summary: summary.to_string(),
            details,
            previous_hash: previous_hash.to_string(),
            hash: hash_bytes(&canonical),
        })
    }

    fn computed_hash(&self) -> Result<String> {
        let payload = EventHashPayload {
            schema: self.schema,
            sequence: self.sequence,
            timestamp: &self.timestamp,
            kind: self.kind.as_str(),
            actor: &self.actor,
            summary: &self.summary,
            details: &self.details,
            previous_hash: &self.previous_hash,
        };
        let canonical = serde_json::to_vec(&payload)
            .map_err(|error| Error::Session(format!("hash case event: {error}")))?;
        Ok(hash_bytes(&canonical))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseReview {
    pub candidate_id: u64,
    pub decision: String,
    pub rationale: String,
    pub timestamp: String,
}

/// A bounded, verified view of a session's append-only case journal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseJournal {
    pub schema: u32,
    pub session_id: String,
    pub events: Vec<CaseEvent>,
}

impl CaseJournal {
    /// Create a journal with one durable genesis event. Existing journals are
    /// never replaced or silently reinitialized.
    pub fn create(session_dir: &Path, actor: &str) -> Result<Self> {
        let header = load_header(session_dir)?;
        let _lock = CaseLock::acquire(session_dir)?;
        if session_dir.join(CASE_JOURNAL_FILE).exists() {
            return Err(Error::Session(
                "case journal already exists; open it instead of reinitializing it".into(),
            ));
        }
        let event = CaseEvent::new(
            0,
            CaseEventKind::CaseCreated,
            actor,
            "Case created",
            json!({
                "session_id": header.session_id,
                "source_fingerprint": header.source.fingerprint,
                "source_size": header.source.size,
                "tool_version": crate::VERSION,
            }),
            GENESIS_PREVIOUS_HASH,
        )?;
        append_json_line_durable(session_dir, CASE_JOURNAL_FILE, &event)?;
        Ok(Self {
            schema: CASE_SCHEMA_VERSION,
            session_id: header.session_id,
            events: vec![event],
        })
    }

    /// Open and completely verify a journal before using or extending it.
    pub fn open(session_dir: &Path) -> Result<Self> {
        let header = load_header(session_dir)?;
        let events: Vec<CaseEvent> = read_json_lines(
            session_dir,
            CASE_JOURNAL_FILE,
            MAX_JOURNAL_BYTES,
            MAX_JOURNAL_EVENTS,
        )?;
        Self::verify(&header.session_id, events)
    }

    fn verify(session_id: &str, events: Vec<CaseEvent>) -> Result<Self> {
        if events.is_empty() {
            return Err(Error::Corrupt("case journal has no genesis event".into()));
        }
        let genesis = &events[0];
        if genesis.details.get("session_id").and_then(Value::as_str) != Some(session_id) {
            return Err(Error::SourceMismatch(
                "case journal belongs to a different session".into(),
            ));
        }
        let mut previous = GENESIS_PREVIOUS_HASH.to_string();
        for (index, event) in events.iter().enumerate() {
            if event.schema != CASE_SCHEMA_VERSION {
                return Err(Error::Corrupt(format!(
                    "case event {index} uses unsupported schema {}",
                    event.schema
                )));
            }
            if event.sequence != index as u64 {
                return Err(Error::Corrupt(format!(
                    "case event sequence at index {index} is {}, expected {index}",
                    event.sequence
                )));
            }
            if event.previous_hash != previous {
                return Err(Error::Corrupt(format!(
                    "case event {index} has a broken previous-hash link"
                )));
            }
            if event.computed_hash()? != event.hash {
                return Err(Error::Corrupt(format!(
                    "case event {index} failed its SHA-256 integrity check"
                )));
            }
            previous = event.hash.clone();
        }
        Ok(Self {
            schema: CASE_SCHEMA_VERSION,
            session_id: session_id.to_string(),
            events,
        })
    }

    pub fn head_hash(&self) -> &str {
        self.events
            .last()
            .map(|event| event.hash.as_str())
            .unwrap_or(GENESIS_PREVIOUS_HASH)
    }

    pub fn tags(&self) -> BTreeSet<String> {
        let mut tags = BTreeSet::new();
        for event in &self.events {
            let Some(tag) = event.details.get("tag").and_then(Value::as_str) else {
                continue;
            };
            match event.kind {
                CaseEventKind::TagAdded => {
                    tags.insert(tag.to_string());
                }
                CaseEventKind::TagRemoved => {
                    tags.remove(tag);
                }
                _ => {}
            }
        }
        tags
    }

    pub fn notes(&self) -> Vec<&CaseEvent> {
        self.events
            .iter()
            .filter(|event| event.kind == CaseEventKind::Note)
            .collect()
    }

    pub fn decisions(&self) -> BTreeMap<u64, CaseReview> {
        let mut decisions = BTreeMap::new();
        for event in &self.events {
            if event.kind != CaseEventKind::ReviewDecision {
                continue;
            }
            let Some(candidate_id) = event.details.get("candidate_id").and_then(Value::as_u64)
            else {
                continue;
            };
            let decision = event
                .details
                .get("decision")
                .and_then(Value::as_str)
                .unwrap_or("needs_review")
                .to_string();
            let rationale = event
                .details
                .get("rationale")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            decisions.insert(
                candidate_id,
                CaseReview {
                    candidate_id,
                    decision,
                    rationale,
                    timestamp: event.timestamp.clone(),
                },
            );
        }
        decisions
    }

    pub fn note(&mut self, session_dir: &Path, actor: &str, note: &str) -> Result<CaseEvent> {
        self.append(session_dir, CaseEventKind::Note, actor, note, Value::Null)
    }

    pub fn add_tag(&mut self, session_dir: &Path, actor: &str, tag: &str) -> Result<CaseEvent> {
        self.tag_event(session_dir, actor, tag, CaseEventKind::TagAdded)
    }

    pub fn remove_tag(&mut self, session_dir: &Path, actor: &str, tag: &str) -> Result<CaseEvent> {
        self.tag_event(session_dir, actor, tag, CaseEventKind::TagRemoved)
    }

    fn tag_event(
        &mut self,
        session_dir: &Path,
        actor: &str,
        tag: &str,
        kind: CaseEventKind,
    ) -> Result<CaseEvent> {
        validate_text("tag", tag, MAX_TAG_CHARS)?;
        let action = if kind == CaseEventKind::TagAdded {
            "Tag added"
        } else {
            "Tag removed"
        };
        self.append(
            session_dir,
            kind,
            actor,
            &format!("{action}: {tag}"),
            json!({ "tag": tag }),
        )
    }

    pub fn review(
        &mut self,
        session_dir: &Path,
        actor: &str,
        candidate_id: u64,
        decision: &str,
        rationale: &str,
    ) -> Result<CaseEvent> {
        if candidate_id == 0 {
            return Err(Error::invalid("candidate id must be greater than zero"));
        }
        let mut candidates = CandidateReader::open(session_dir)?;
        let mut candidate_exists = false;
        while let Some(candidate) = candidates.next_candidate() {
            if candidate?.id == candidate_id {
                candidate_exists = true;
                break;
            }
        }
        if !candidate_exists {
            return Err(Error::invalid(format!(
                "candidate {candidate_id} does not exist in this session"
            )));
        }
        const DECISIONS: &[&str] = &[
            "approved",
            "rejected",
            "needs_review",
            "recovered",
            "partial",
            "false_positive",
        ];
        if !DECISIONS.contains(&decision) {
            return Err(Error::invalid(format!(
                "unknown review decision {decision:?}; expected one of {}",
                DECISIONS.join(", ")
            )));
        }
        validate_text("rationale", rationale, MAX_SUMMARY_CHARS)?;
        self.append(
            session_dir,
            CaseEventKind::ReviewDecision,
            actor,
            &format!("Candidate {candidate_id}: {decision}"),
            json!({
                "candidate_id": candidate_id,
                "decision": decision,
                "rationale": rationale,
            }),
        )
    }

    fn append(
        &mut self,
        session_dir: &Path,
        kind: CaseEventKind,
        actor: &str,
        summary: &str,
        details: Value,
    ) -> Result<CaseEvent> {
        let _lock = CaseLock::acquire(session_dir)?;
        // Re-read under the lock so a second process cannot fork the chain
        // between our last read and this append.
        let current = Self::open(session_dir)?;
        if current.head_hash() != self.head_hash() {
            return Err(Error::Session(
                "case journal changed since it was loaded; reopen before appending".into(),
            ));
        }
        let event = CaseEvent::new(
            current.events.len() as u64,
            kind,
            actor,
            summary,
            details,
            current.head_hash(),
        )?;
        append_json_line_durable(session_dir, CASE_JOURNAL_FILE, &event)?;
        self.events.push(event.clone());
        Ok(event)
    }
}

#[derive(Debug)]
struct CaseLock {
    directory: PathBuf,
    _file: std::fs::File,
}

impl CaseLock {
    fn acquire(directory: &Path) -> Result<Self> {
        let file = create_session_lock_file(directory, CASE_LOCK_FILE).map_err(|error| {
            Error::Session(format!(
                "could not acquire the case-journal lock; another writer may be active: {error}"
            ))
        })?;
        Ok(Self {
            directory: directory.to_path_buf(),
            _file: file,
        })
    }
}

impl Drop for CaseLock {
    fn drop(&mut self) {
        let _ = remove_session_lock_file(&self.directory, CASE_LOCK_FILE);
    }
}

fn validate_text(field: &str, value: &str, max_chars: usize) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(Error::invalid(format!("{field} cannot be empty")));
    }
    if trimmed.chars().count() > max_chars {
        return Err(Error::invalid(format!(
            "{field} exceeds the {max_chars}-character limit"
        )));
    }
    if value.contains('\0') {
        return Err(Error::invalid(format!("{field} contains a NUL byte")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{SessionHeader, SessionOptions, SessionStatus, SessionSummary};
    use crate::source::{BufferSource, ReadOnlySource};

    fn session_dir(tag: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "relift-case-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let source = BufferSource::new(b"case fixture".to_vec());
        let header = SessionHeader {
            schema: 1,
            tool: "relift".into(),
            tool_version: "test".into(),
            session_id: "session-case-fixture".into(),
            created: "2026-12-16T00:00:00Z".into(),
            finished: None,
            status: SessionStatus::Complete,
            source: source.identity(),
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
        crate::session::save_header_to(&directory, &header).unwrap();
        let mut candidate = crate::candidate::Candidate::new(
            "photo.jpg",
            12,
            "jpg",
            crate::candidate::DataLocation::resident(b"fixture-data".to_vec()),
            crate::candidate::RecoveryMethod::Metadata,
            crate::candidate::Confidence::new(
                crate::candidate::ConfidenceLabel::Verified,
                100,
                Vec::new(),
            ),
            "test",
        );
        candidate.id = 42;
        crate::session::append_json_line(&directory, "candidates.jsonl", &candidate).unwrap();
        directory
    }

    #[test]
    fn journal_notes_tags_and_reviews_form_a_verified_chain() {
        let directory = session_dir("roundtrip");
        let mut journal = CaseJournal::create(&directory, "examiner").unwrap();
        journal
            .note(&directory, "examiner", "Preserve the original first")
            .unwrap();
        journal.add_tag(&directory, "examiner", "photos").unwrap();
        journal.add_tag(&directory, "examiner", "urgent").unwrap();
        journal
            .remove_tag(&directory, "examiner", "urgent")
            .unwrap();
        journal
            .review(
                &directory,
                "reviewer",
                42,
                "approved",
                "Structure and bytes match",
            )
            .unwrap();

        let reopened = CaseJournal::open(&directory).unwrap();
        assert_eq!(reopened.events.len(), 6);
        assert_eq!(reopened.notes().len(), 1);
        assert_eq!(reopened.tags(), BTreeSet::from(["photos".to_string()]));
        assert_eq!(reopened.decisions()[&42].decision, "approved");
        assert_eq!(reopened.head_hash(), reopened.events.last().unwrap().hash);
        assert_ne!(reopened.events[0].hash, GENESIS_PREVIOUS_HASH);
        assert!(!directory.join(CASE_LOCK_FILE).exists());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn editing_history_is_detected_on_open() {
        let directory = session_dir("tamper");
        let mut journal = CaseJournal::create(&directory, "examiner").unwrap();
        journal
            .note(&directory, "examiner", "original note")
            .unwrap();
        let path = directory.join(CASE_JOURNAL_FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("original note", "rewritten note")).unwrap();
        let error = CaseJournal::open(&directory).unwrap_err();
        assert!(
            matches!(&error, Error::Corrupt(message) if message.contains("integrity check")),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn create_never_reinitializes_an_existing_case() {
        let directory = session_dir("no-reinit");
        let journal = CaseJournal::create(&directory, "examiner").unwrap();
        let before = std::fs::read(directory.join(CASE_JOURNAL_FILE)).unwrap();
        assert!(CaseJournal::create(&directory, "other").is_err());
        assert_eq!(
            std::fs::read(directory.join(CASE_JOURNAL_FILE)).unwrap(),
            before
        );
        assert_eq!(
            CaseJournal::open(&directory).unwrap().events.len(),
            journal.events.len()
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn invalid_decisions_and_empty_fields_are_rejected_without_appending() {
        let directory = session_dir("validation");
        let mut journal = CaseJournal::create(&directory, "examiner").unwrap();
        assert!(journal
            .review(&directory, "reviewer", 0, "approved", "bad id")
            .is_err());
        assert!(journal
            .review(&directory, "reviewer", 42, "maybe", "unknown decision")
            .is_err());
        assert!(journal
            .review(&directory, "reviewer", 999, "approved", "not in session")
            .is_err());
        assert!(journal.note(&directory, "examiner", "   ").is_err());
        assert!(journal.add_tag(&directory, "examiner", "bad\0tag").is_err());
        assert_eq!(CaseJournal::open(&directory).unwrap().events.len(), 1);
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn an_active_writer_lock_prevents_forks() {
        let directory = session_dir("locked");
        let mut journal = CaseJournal::create(&directory, "examiner").unwrap();
        let _lock = CaseLock::acquire(&directory).unwrap();
        assert!(journal
            .note(&directory, "other", "must not append")
            .is_err());
        drop(_lock);
        assert_eq!(CaseJournal::open(&directory).unwrap().events.len(), 1);
        journal
            .note(&directory, "other", "after lock release")
            .unwrap();
        assert_eq!(CaseJournal::open(&directory).unwrap().events.len(), 2);
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn wrong_session_identity_fails_closed() {
        let directory = session_dir("wrong-session");
        let journal = CaseJournal::create(&directory, "examiner").unwrap();
        let path = directory.join(CASE_JOURNAL_FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        let changed = text.replace("session-case-fixture", "different-session");
        std::fs::write(&path, changed).unwrap();
        assert!(matches!(
            CaseJournal::open(&directory),
            Err(Error::SourceMismatch(_))
        ));
        assert_eq!(journal.events.len(), 1);
        let _ = std::fs::remove_dir_all(directory);
    }
}
