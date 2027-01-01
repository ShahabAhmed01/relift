//! Post-recovery read-back manifest — the read-back half of chain of custody.
//!
//! After a recovery run writes files to the destination, this module re-reads
//! every written output from disk in a fresh pass, hashes each one, and compares
//! it against the hash recorded at write time. The resulting JSON manifest is an
//! independent, on-disk record that the recovered bytes are present and unchanged
//! since the recovery run completed.
//!
//! This is evidence support, not a certification: like the case journal it is
//! tamper-evident but not a digital signature, and a matching hash proves only
//! that the destination copy equals the bytes Relift wrote — never that those
//! bytes equal an unknown original file. Partial and zero-filled outputs are
//! reported honestly and are never counted as matched.
//!
//! The module never touches the evidence source. The manifest is written through
//! [`crate::safety::create_auxiliary_file`], which enforces the same destination
//! separation and create-new rules as every other Relift output.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::hash::hash_file;
use crate::recover::{RecoveredFile, RecoveryStatus, RecoverySummary};
use crate::safety::create_auxiliary_file;
use crate::session::now_iso;
use crate::source::SourceIdentity;
use crate::VERSION;

/// Schema version of the read-back manifest.
pub const READBACK_SCHEMA_VERSION: u32 = 2;

/// One re-read output file and its comparison against the recovery record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadbackEntry {
    pub id: u64,
    pub name: String,
    pub output_path: String,
    /// Recovery status at write time (`recovered`, `partial`, ...).
    pub status: String,
    /// Size the filesystem metadata / carve record claimed for the original file.
    pub expected_size: u64,
    /// Bytes the recovery run reported writing.
    pub bytes_written: u64,
    /// True when recovery reported a complete output and wrote the expected
    /// number of bytes. A partial recovery can still pass the disk read-back
    /// hash check, but it is never a fully matched recovery.
    pub recovery_complete: bool,
    /// Size observed by a fresh `stat` of the output at read-back time.
    pub bytes_on_disk: Option<u64>,
    /// SHA-256 recorded by the recovery run over the bytes it wrote.
    pub sha256_recorded: Option<String>,
    /// SHA-256 computed by a fresh read of the output from disk.
    pub sha256_readback: Option<String>,
    /// `bytes_on_disk == bytes_written`.
    pub size_match: bool,
    /// `sha256_readback == sha256_recorded`.
    pub hash_match: bool,
}

impl ReadbackEntry {
    /// Whether the on-disk file still equals the bytes recovery recorded.
    pub fn copy_matches_recorded(&self) -> bool {
        self.bytes_on_disk.is_some() && self.size_match && self.hash_match
    }

    /// A full match requires a complete recovery and an exact disk read-back.
    pub fn matched(&self) -> bool {
        self.recovery_complete && self.copy_matches_recorded()
    }
}

/// A complete read-back manifest for one recovery run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadbackManifest {
    pub schema: u32,
    pub tool: String,
    pub tool_version: String,
    pub created: String,
    /// Session directory the recovery read from.
    pub session: String,
    /// Identity of the evidence source at recovery time.
    pub source: SourceIdentity,
    pub destination: String,
    pub recovery_started: String,
    pub recovery_finished: String,
    pub entries: Vec<ReadbackEntry>,
    pub total: usize,
    /// Complete outputs whose disk read-back matched the recorded size and hash.
    pub matched: usize,
    /// Outputs whose written bytes still match on disk, but whose recovery was
    /// partial or shorter than the expected source size.
    pub incomplete: usize,
    pub mismatched: usize,
    /// Outputs that could not be re-read (deleted, moved, or I/O error).
    pub unreadable: usize,
    /// True only when every entry was re-read and matched exactly.
    pub all_matched: bool,
    pub note: String,
}

/// Build a read-back manifest for a completed recovery run.
///
/// Every `Recovered`/`Partial` result with an output path is re-read from disk,
/// hashed, and compared against the recorded size and hash. `Failed`, `Skipped`,
/// and dry-run `Planned` results have no written output and are excluded.
pub fn build_readback_manifest(
    session_dir: &Path,
    source: &SourceIdentity,
    summary: &RecoverySummary,
) -> Result<ReadbackManifest> {
    let mut entries = Vec::new();
    let mut matched = 0usize;
    let mut incomplete = 0usize;
    let mut mismatched = 0usize;
    let mut unreadable = 0usize;

    for result in &summary.results {
        // Only real, written outputs are read back. A dry run selects files but
        // writes nothing, and failed/skipped candidates have no committed output.
        if !matches!(
            result.status,
            RecoveryStatus::Recovered | RecoveryStatus::Partial
        ) {
            continue;
        }
        let Some(output_path) = result.output_path.as_deref() else {
            continue;
        };
        let entry = readback_entry(result, output_path);
        if entry.sha256_readback.is_none() {
            unreadable += 1;
        } else if entry.matched() {
            matched += 1;
        } else if entry.copy_matches_recorded() {
            incomplete += 1;
        } else {
            mismatched += 1;
        }
        entries.push(entry);
    }

    let total = entries.len();
    let all_matched = total > 0 && matched == total;
    let note = if total == 0 {
        "no written outputs to read back (dry run, nothing recovered, or all results failed/skipped)".to_string()
    } else if all_matched {
        format!(
            "all {total} complete outputs re-read from disk matched their expected size and recorded SHA-256"
        )
    } else {
        format!(
            "{matched} of {total} outputs were complete and matched; {incomplete} were incomplete but their written bytes matched; {mismatched} mismatched; {unreadable} unreadable"
        )
    };

    Ok(ReadbackManifest {
        schema: READBACK_SCHEMA_VERSION,
        tool: "relift".to_string(),
        tool_version: VERSION.to_string(),
        created: now_iso(),
        session: session_dir.to_string_lossy().to_string(),
        source: source.clone(),
        destination: summary.destination.clone(),
        recovery_started: summary.started.clone(),
        recovery_finished: summary.finished.clone(),
        entries,
        total,
        matched,
        incomplete,
        mismatched,
        unreadable,
        all_matched,
        note,
    })
}

/// Re-read one output file from disk and compare it against its recovery record.
fn readback_entry(result: &RecoveredFile, output_path: &str) -> ReadbackEntry {
    let path = Path::new(output_path);

    let mut bytes_on_disk = None;
    if let Ok(metadata) = std::fs::metadata(path) {
        bytes_on_disk = Some(metadata.len());
    }

    // A fresh read from disk: this is the read-back, independent of the write.
    let sha256_readback = hash_file(path).ok();

    let size_match = bytes_on_disk == Some(result.bytes_written);
    let hash_match = match (&sha256_readback, &result.sha256) {
        (Some(actual), Some(recorded)) => actual == recorded,
        _ => false,
    };

    ReadbackEntry {
        id: result.id,
        name: result.name.clone(),
        output_path: output_path.to_string(),
        status: status_str(result.status),
        expected_size: result.expected_size,
        bytes_written: result.bytes_written,
        recovery_complete: result.status == RecoveryStatus::Recovered
            && result.expected_size == result.bytes_written,
        bytes_on_disk,
        sha256_recorded: result.sha256.clone(),
        sha256_readback,
        size_match,
        hash_match,
    }
}

/// Write a read-back manifest to `path` with evidence-safety checks.
///
/// The file is created new (never overwritten) on a volume separate from the
/// evidence source, matching every other Relift output.
pub fn write_readback_manifest(
    source: &SourceIdentity,
    path: &Path,
    manifest: &ReadbackManifest,
) -> Result<PathBuf> {
    let mut output = create_auxiliary_file(source, path)?;
    let json = serde_json::to_vec_pretty(manifest)
        .map_err(|e| Error::Other(format!("serialize read-back manifest: {e}")))?;
    output.file.write_all(&json)?;
    output.file.write_all(b"\n")?;
    output.file.sync_all()?;
    Ok(output.path)
}

fn status_str(status: RecoveryStatus) -> String {
    match status {
        RecoveryStatus::Recovered => "recovered",
        RecoveryStatus::Partial => "partial",
        RecoveryStatus::Failed => "failed",
        RecoveryStatus::Skipped => "skipped",
        RecoveryStatus::Planned => "planned",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{BufferSource, ReadOnlySource, SourceKind};
    use std::io::Write;

    fn source_identity() -> SourceIdentity {
        BufferSource::new(vec![0u8; 16]).identity()
    }

    /// Model a separately mounted evidence volume (test builds only), matching
    /// the safety-test pattern: the `test-volume://` URI skips the volume
    /// separation check so an auxiliary write can be exercised on one volume.
    fn test_volume_identity() -> SourceIdentity {
        SourceIdentity {
            kind: SourceKind::Image,
            path: "test-volume://readback-evidence.img".into(),
            device_id: None,
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 1,
            fingerprint: "f".repeat(64),
        }
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        let mut f = std::fs::File::create(path).unwrap();
        f.write_all(bytes).unwrap();
        f.flush().unwrap();
    }

    fn recovered(
        id: u64,
        name: &str,
        output_path: &str,
        expected_size: u64,
        bytes_written: u64,
        sha256: Option<String>,
        status: RecoveryStatus,
    ) -> RecoveredFile {
        RecoveredFile {
            id,
            name: name.to_string(),
            original_path: format!("/orig/{name}"),
            output_path: Some(output_path.to_string()),
            expected_size,
            bytes_written,
            sha256,
            verified: status == RecoveryStatus::Recovered,
            status,
            confidence: "likely".to_string(),
            method: "carved".to_string(),
            note: None,
            source_coverage: None,
        }
    }

    fn summary(results: Vec<RecoveredFile>) -> RecoverySummary {
        RecoverySummary {
            dry_run: false,
            considered: results.len() as u64,
            attempted: results.len() as u64,
            succeeded: results
                .iter()
                .filter(|r| r.status == RecoveryStatus::Recovered)
                .count() as u64,
            partial: results
                .iter()
                .filter(|r| r.status == RecoveryStatus::Partial)
                .count() as u64,
            failed: 0,
            skipped: 0,
            bytes_written: results.iter().map(|r| r.bytes_written).sum(),
            bytes_planned: 0,
            destination: "<dest>".to_string(),
            results,
            results_truncated: false,
            warnings: Vec::new(),
            started: "2026-12-29T00:00:00Z".to_string(),
            finished: "2026-12-29T00:00:01Z".to_string(),
            mapfile: None,
            map_incomplete: 0,
            allow_map_partial: false,
            readback_manifest: None,
        }
    }

    #[test]
    fn matched_outputs_are_counted_and_verified() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.bin");
        let b = dir.path().join("b.bin");
        let content_a = b"hello recovery world".to_vec();
        let content_b = vec![7u8; 1024];
        write_file(&a, &content_a);
        write_file(&b, &content_b);

        let hash_a = crate::hash::hash_bytes(&content_a);
        let hash_b = crate::hash::hash_bytes(&content_b);

        let results = vec![
            recovered(
                1,
                "a.bin",
                a.to_str().unwrap(),
                content_a.len() as u64,
                content_a.len() as u64,
                Some(hash_a),
                RecoveryStatus::Recovered,
            ),
            recovered(
                2,
                "b.bin",
                b.to_str().unwrap(),
                content_b.len() as u64,
                content_b.len() as u64,
                Some(hash_b),
                RecoveryStatus::Recovered,
            ),
        ];

        let manifest =
            build_readback_manifest(dir.path(), &source_identity(), &summary(results)).unwrap();
        assert_eq!(manifest.total, 2);
        assert_eq!(manifest.matched, 2);
        assert_eq!(manifest.mismatched, 0);
        assert_eq!(manifest.unreadable, 0);
        assert!(manifest.all_matched);
        assert!(manifest.entries.iter().all(|e| e.matched()));
        assert_eq!(manifest.schema, READBACK_SCHEMA_VERSION);
        assert_eq!(manifest.tool, "relift");
    }

    #[test]
    fn tampered_output_is_reported_as_mismatched() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.bin");
        let content = b"original bytes".to_vec();
        write_file(&a, &content);
        let recorded = crate::hash::hash_bytes(&content);

        // Simulate post-recovery tampering: flip a byte on disk.
        let mut tampered = content.clone();
        tampered[0] ^= 0xFF;
        write_file(&a, &tampered);

        let results = vec![recovered(
            1,
            "a.bin",
            a.to_str().unwrap(),
            content.len() as u64,
            content.len() as u64,
            Some(recorded),
            RecoveryStatus::Recovered,
        )];

        let manifest =
            build_readback_manifest(dir.path(), &source_identity(), &summary(results)).unwrap();
        assert_eq!(manifest.total, 1);
        assert_eq!(manifest.matched, 0);
        assert_eq!(manifest.mismatched, 1);
        assert!(!manifest.all_matched);
        assert!(!manifest.entries[0].hash_match);
    }

    #[test]
    fn truncated_output_fails_the_size_check() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.bin");
        let content = b"the full original content".to_vec();
        write_file(&a, &content);
        let recorded = crate::hash::hash_bytes(&content);

        // Truncate the file on disk after recovery.
        let f = std::fs::OpenOptions::new().write(true).open(&a).unwrap();
        f.set_len(5).unwrap();
        drop(f);

        let results = vec![recovered(
            1,
            "a.bin",
            a.to_str().unwrap(),
            content.len() as u64,
            content.len() as u64,
            Some(recorded),
            RecoveryStatus::Recovered,
        )];

        let manifest =
            build_readback_manifest(dir.path(), &source_identity(), &summary(results)).unwrap();
        assert_eq!(manifest.mismatched, 1);
        assert!(!manifest.entries[0].size_match);
        assert!(!manifest.all_matched);
    }

    #[test]
    fn deleted_output_is_unreadable_not_matched() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.bin");
        let content = b"will be deleted".to_vec();
        write_file(&a, &content);
        let recorded = crate::hash::hash_bytes(&content);
        std::fs::remove_file(&a).unwrap();

        let results = vec![recovered(
            1,
            "a.bin",
            a.to_str().unwrap(),
            content.len() as u64,
            content.len() as u64,
            Some(recorded),
            RecoveryStatus::Recovered,
        )];

        let manifest =
            build_readback_manifest(dir.path(), &source_identity(), &summary(results)).unwrap();
        assert_eq!(manifest.total, 1);
        assert_eq!(manifest.unreadable, 1);
        assert_eq!(manifest.matched, 0);
        assert!(!manifest.all_matched);
        assert!(manifest.entries[0].sha256_readback.is_none());
        assert!(manifest.entries[0].bytes_on_disk.is_none());
    }

    #[test]
    fn partial_output_can_match_written_bytes_but_is_not_a_full_match() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.bin");
        // Recovery wrote only 4 of the 10 expected bytes.
        let written = b"abcd".to_vec();
        write_file(&a, &written);
        let hash = crate::hash::hash_bytes(&written);

        let results = vec![recovered(
            1,
            "a.bin",
            a.to_str().unwrap(),
            10, // expected_size (original)
            4,  // bytes_written (partial)
            Some(hash),
            RecoveryStatus::Partial,
        )];

        let manifest =
            build_readback_manifest(dir.path(), &source_identity(), &summary(results)).unwrap();
        assert_eq!(manifest.total, 1);
        // The read-back of the partial copy matches what was written, but the
        // entry is honest about expected vs written size.
        assert_eq!(manifest.matched, 0);
        assert_eq!(manifest.incomplete, 1);
        assert!(!manifest.all_matched);
        assert!(manifest.entries[0].size_match);
        assert!(manifest.entries[0].copy_matches_recorded());
        assert!(!manifest.entries[0].matched());
        assert!(!manifest.entries[0].recovery_complete);
        assert_eq!(manifest.entries[0].expected_size, 10);
        assert_eq!(manifest.entries[0].bytes_written, 4);
        assert_eq!(manifest.entries[0].bytes_on_disk, Some(4));
    }

    #[test]
    fn zero_filled_partial_is_not_a_complete_match_when_sizes_are_equal() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("zero-filled.bin");
        let bytes = vec![0; 8];
        write_file(&output, &bytes);

        let results = vec![recovered(
            1,
            "zero-filled.bin",
            output.to_str().unwrap(),
            bytes.len() as u64,
            bytes.len() as u64,
            Some(crate::hash::hash_bytes(&bytes)),
            RecoveryStatus::Partial,
        )];

        let manifest =
            build_readback_manifest(dir.path(), &source_identity(), &summary(results)).unwrap();
        assert_eq!(manifest.matched, 0);
        assert_eq!(manifest.incomplete, 1);
        assert!(!manifest.all_matched);
        assert!(manifest.entries[0].size_match);
        assert!(manifest.entries[0].hash_match);
        assert!(manifest.entries[0].copy_matches_recorded());
        assert!(!manifest.entries[0].recovery_complete);
    }

    #[test]
    fn failed_and_planned_results_are_excluded() {
        let dir = tempfile::tempdir().unwrap();
        let results = vec![
            recovered(
                1,
                "failed.bin",
                dir.path().join("failed.bin").to_str().unwrap(),
                10,
                0,
                None,
                RecoveryStatus::Failed,
            ),
            recovered(
                2,
                "planned.bin",
                dir.path().join("planned.bin").to_str().unwrap(),
                10,
                0,
                None,
                RecoveryStatus::Planned,
            ),
            recovered(
                3,
                "skipped.bin",
                dir.path().join("skipped.bin").to_str().unwrap(),
                10,
                0,
                None,
                RecoveryStatus::Skipped,
            ),
        ];

        let manifest =
            build_readback_manifest(dir.path(), &source_identity(), &summary(results)).unwrap();
        assert_eq!(manifest.total, 0);
        assert!(!manifest.all_matched);
        assert!(manifest.note.contains("no written outputs"));
    }

    #[test]
    fn write_manifest_is_valid_json_and_create_new() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("manifest.json");
        let manifest = ReadbackManifest {
            schema: READBACK_SCHEMA_VERSION,
            tool: "relift".to_string(),
            tool_version: VERSION.to_string(),
            created: now_iso(),
            session: "/session".to_string(),
            source: source_identity(),
            destination: "/dest".to_string(),
            recovery_started: "a".to_string(),
            recovery_finished: "b".to_string(),
            entries: Vec::new(),
            total: 0,
            matched: 0,
            incomplete: 0,
            mismatched: 0,
            unreadable: 0,
            all_matched: false,
            note: "empty".to_string(),
        };

        // A separately mounted evidence volume (test-only URI) lets the
        // auxiliary write proceed exactly as it does for reports.
        let identity = test_volume_identity();
        let path = write_readback_manifest(&identity, &out, &manifest).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["tool"], "relift");
        assert_eq!(parsed["schema"], READBACK_SCHEMA_VERSION);
        assert_eq!(parsed["destination"], "/dest");
        // Create-new: a second write to the same path must fail and must not
        // truncate or replace the existing manifest.
        let second = write_readback_manifest(&identity, &path, &manifest);
        assert!(
            second.is_err(),
            "manifest must not overwrite an existing file"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    #[test]
    fn manifest_serializes_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.bin");
        let content = b"round trip".to_vec();
        write_file(&a, &content);
        let results = vec![recovered(
            1,
            "a.bin",
            a.to_str().unwrap(),
            content.len() as u64,
            content.len() as u64,
            Some(crate::hash::hash_bytes(&content)),
            RecoveryStatus::Recovered,
        )];
        let manifest =
            build_readback_manifest(dir.path(), &source_identity(), &summary(results)).unwrap();
        let json = serde_json::to_string(&manifest).unwrap();
        let back: ReadbackManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.total, manifest.total);
        assert_eq!(back.matched, manifest.matched);
        assert_eq!(back.incomplete, manifest.incomplete);
        assert_eq!(back.entries.len(), manifest.entries.len());
    }
}
