//! Portable, revalidating recovery-selection lists.
//!
//! A list is useful for reviewing or editing a recovery selection outside the
//! app. It is not a capability or a source of truth: importing always checks
//! the session ID, source identity, and every selected candidate's metadata
//! against the currently opened session and source.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::candidate::Candidate;
use crate::error::{Error, Result};
use crate::session::{now_iso, SessionHeader};
use crate::source::{ensure_same_source, SourceIdentity};

pub const RECOVERY_LIST_KIND: &str = "relift-recovery-selection";
pub const RECOVERY_LIST_SCHEMA: u32 = 1;
pub const MAX_RECOVERY_LIST_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_RECOVERY_LIST_ENTRIES: usize = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryListEntry {
    pub id: u64,
    pub name: String,
    pub path: String,
    pub size: u64,
    pub format: String,
    #[serde(default)]
    pub content_sha256: Option<String>,
}

impl From<&Candidate> for RecoveryListEntry {
    fn from(candidate: &Candidate) -> Self {
        Self {
            id: candidate.id,
            name: candidate.name.clone(),
            path: candidate.path.clone(),
            size: candidate.size,
            format: candidate.format.clone(),
            content_sha256: candidate.content_sha256.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryList {
    pub schema: u32,
    pub kind: String,
    pub session_id: String,
    pub source: SourceIdentity,
    pub created: String,
    pub candidates: Vec<RecoveryListEntry>,
}

impl RecoveryList {
    pub fn new<'a>(
        header: &SessionHeader,
        candidates: impl IntoIterator<Item = &'a Candidate>,
    ) -> Self {
        Self {
            schema: RECOVERY_LIST_SCHEMA,
            kind: RECOVERY_LIST_KIND.into(),
            session_id: header.session_id.clone(),
            source: header.source.clone(),
            created: now_iso(),
            candidates: candidates
                .into_iter()
                .map(RecoveryListEntry::from)
                .collect(),
        }
    }

    /// Validate the complete selection and return IDs accepted for recovery.
    /// Duplicate IDs, unknown candidates, changed metadata, and source/session
    /// mismatches are errors rather than silently ignored entries.
    pub fn validate(
        &self,
        header: &SessionHeader,
        current_source: &SourceIdentity,
        candidates: &[Candidate],
    ) -> Result<HashSet<u64>> {
        if self.schema == 0 || self.schema > RECOVERY_LIST_SCHEMA {
            return Err(Error::Session(format!(
                "recovery-list schema {} is unsupported (this build supports {RECOVERY_LIST_SCHEMA})",
                self.schema
            )));
        }
        if self.kind != RECOVERY_LIST_KIND {
            return Err(Error::Session(format!(
                "expected {RECOVERY_LIST_KIND}, found {:?}",
                self.kind
            )));
        }
        if self.session_id != header.session_id {
            return Err(Error::SourceMismatch(
                "recovery list belongs to a different session".into(),
            ));
        }
        ensure_same_source(&self.source, current_source)?;
        if self.candidates.len() > MAX_RECOVERY_LIST_ENTRIES {
            return Err(Error::Session(format!(
                "recovery list exceeds the {MAX_RECOVERY_LIST_ENTRIES}-entry limit"
            )));
        }

        let current: HashMap<u64, &Candidate> = candidates
            .iter()
            .map(|candidate| (candidate.id, candidate))
            .collect();
        let mut selected = HashSet::with_capacity(self.candidates.len());
        for entry in &self.candidates {
            if entry.id == 0 {
                return Err(Error::Session(
                    "recovery-list candidate ID 0 is invalid".into(),
                ));
            }
            if !selected.insert(entry.id) {
                return Err(Error::Session(format!(
                    "recovery-list candidate {} is duplicated",
                    entry.id
                )));
            }
            let candidate = current.get(&entry.id).ok_or_else(|| {
                Error::SourceMismatch(format!(
                    "recovery-list candidate {} no longer exists in this session",
                    entry.id
                ))
            })?;
            let actual = RecoveryListEntry::from(*candidate);
            if actual != *entry {
                return Err(Error::SourceMismatch(format!(
                    "recovery-list candidate {} has different metadata; export a new list instead of recovering a stale selection",
                    entry.id
                )));
            }
        }
        Ok(selected)
    }
}

/// Read and fully validate a recovery list. Input size is capped before reading
/// so an untrusted JSON file cannot cause an unbounded allocation.
pub fn load_recovery_list(
    path: &Path,
    header: &SessionHeader,
    current_source: &SourceIdentity,
    candidates: &[Candidate],
) -> Result<HashSet<u64>> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        Error::Session(format!("inspect recovery list {}: {error}", path.display()))
    })?;
    if !metadata.is_file() {
        return Err(Error::Session(format!(
            "recovery list {} is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > MAX_RECOVERY_LIST_BYTES {
        return Err(Error::Session(format!(
            "recovery list {} exceeds the {MAX_RECOVERY_LIST_BYTES}-byte limit",
            path.display()
        )));
    }
    let bytes = std::fs::read(path).map_err(|error| {
        Error::Session(format!("read recovery list {}: {error}", path.display()))
    })?;
    let list: RecoveryList = serde_json::from_slice(&bytes).map_err(|error| {
        Error::Session(format!("parse recovery list {}: {error}", path.display()))
    })?;
    list.validate(header, current_source, candidates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidate::{Confidence, DataLocation, RecoveryMethod};
    use crate::partitions::PartitionTable;
    use crate::session::{SessionOptions, SessionStatus, SessionSummary};
    use crate::source::SourceKind;

    fn source() -> SourceIdentity {
        SourceIdentity {
            kind: SourceKind::Image,
            path: "evidence.img".into(),
            device_id: None,
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 4096,
            fingerprint: "a".repeat(64),
        }
    }

    fn header() -> SessionHeader {
        SessionHeader {
            schema: 1,
            tool: "relift".into(),
            tool_version: "test".into(),
            session_id: "session-test".into(),
            created: "2026-01-01T00:00:00Z".into(),
            finished: None,
            status: SessionStatus::Complete,
            source: source(),
            options: SessionOptions::default(),
            checkpoint: None,
            partition_table: Some(PartitionTable::none()),
            filesystems: Vec::new(),
            summary: SessionSummary::default(),
            destination: None,
            recovery: None,
            warnings: Vec::new(),
            error: None,
        }
    }

    fn candidate(id: u64) -> Candidate {
        let mut candidate = Candidate::new(
            format!("file-{id}.txt"),
            11,
            "txt",
            DataLocation::resident(b"hello world".to_vec()),
            RecoveryMethod::FatDirectory,
            Confidence::verified(95, "test"),
            "fat32",
        )
        .with_path("docs");
        candidate.id = id;
        candidate
    }

    #[test]
    fn valid_list_roundtrips_and_selects_exact_ids() {
        let header = header();
        let candidates = vec![candidate(1), candidate(2)];
        let list = RecoveryList::new(&header, candidates[..1].iter());
        let json = serde_json::to_vec_pretty(&list).unwrap();
        let decoded: RecoveryList = serde_json::from_slice(&json).unwrap();
        let selected = decoded.validate(&header, &source(), &candidates).unwrap();
        assert_eq!(selected.into_iter().collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn stale_source_session_and_candidate_metadata_are_rejected() {
        let header = header();
        let candidates = vec![candidate(1)];
        let list = RecoveryList::new(&header, candidates.iter());

        let mut wrong_header = header.clone();
        wrong_header.session_id = "other-session".into();
        assert!(list
            .validate(&wrong_header, &source(), &candidates)
            .is_err());

        let mut wrong_source = source();
        wrong_source.fingerprint = "b".repeat(64);
        assert!(list.validate(&header, &wrong_source, &candidates).is_err());

        let mut changed = candidates.clone();
        changed[0].size += 1;
        assert!(list.validate(&header, &source(), &changed).is_err());
        assert!(list.validate(&header, &source(), &[]).is_err());
    }

    #[test]
    fn duplicate_and_zero_ids_are_rejected() {
        let header = header();
        let candidates = vec![candidate(1)];
        let mut list = RecoveryList::new(&header, candidates.iter());
        list.candidates.push(list.candidates[0].clone());
        assert!(list.validate(&header, &source(), &candidates).is_err());

        let mut list = RecoveryList::new(&header, candidates.iter());
        list.candidates[0].id = 0;
        assert!(list.validate(&header, &source(), &candidates).is_err());
    }

    #[test]
    fn file_loader_revalidates_content() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("selection.json");
        let header = header();
        let candidates = vec![candidate(7)];
        std::fs::write(
            &path,
            serde_json::to_vec(&RecoveryList::new(&header, candidates.iter())).unwrap(),
        )
        .unwrap();
        let selected = load_recovery_list(&path, &header, &source(), &candidates).unwrap();
        assert!(selected.contains(&7));

        std::fs::write(&path, b"not json").unwrap();
        assert!(load_recovery_list(&path, &header, &source(), &candidates).is_err());
    }
}
