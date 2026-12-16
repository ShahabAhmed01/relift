use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use relift_core::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, RecoveryMethod,
};
use relift_core::session::{SessionHeader, SessionOptions, SessionStatus, SessionSummary};
use relift_core::source::{FileSource, ReadOnlySource};
use serde_json::Value;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("relift-case-cli-{}-{serial}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_relift"))
        .args(args)
        .output()
        .expect("launch case command")
}

fn session_fixture(root: &std::path::Path) -> PathBuf {
    let source_path = root.join("source.img");
    fs::write(&source_path, b"case CLI source").unwrap();
    let mut identity = FileSource::open(&source_path).unwrap().identity();
    // The source is a regular file, so auxiliary-output validation compares
    // volume IDs without opening the evidence. Keep it distinct from the host.
    identity.storage_id = Some("case-cli-source-volume".into());
    let session = root.join("session");
    fs::create_dir(&session).unwrap();
    let header = SessionHeader {
        schema: 1,
        tool: "relift".into(),
        tool_version: "test".into(),
        session_id: "case-cli-session".into(),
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
    fs::write(
        session.join("session.json"),
        serde_json::to_vec(&header).unwrap(),
    )
    .unwrap();
    let mut candidate = Candidate::new(
        "photo.jpg",
        12,
        "jpg",
        DataLocation::resident(b"fixture-data".to_vec()),
        RecoveryMethod::Metadata,
        Confidence::new(ConfidenceLabel::Verified, 100, Vec::new()),
        "test",
    );
    candidate.id = 42;
    fs::write(
        session.join("candidates.jsonl"),
        format!("{}\n", serde_json::to_string(&candidate).unwrap()),
    )
    .unwrap();
    session
}

#[test]
fn case_workflow_is_durable_and_exportable() {
    let temp = TestDirectory::new();
    let session = session_fixture(temp.path());
    let session_text = session.to_string_lossy().into_owned();

    let output = run(&[
        "case",
        "init",
        &session_text,
        "--actor",
        "examiner",
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let init: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(init["event_count"], 1);

    for args in [
        vec![
            "case",
            "note",
            &session_text,
            "Preserve original",
            "--actor",
            "examiner",
        ],
        vec!["case", "tag", &session_text, "photos"],
        vec![
            "case",
            "review",
            &session_text,
            "--id",
            "42",
            "--decision",
            "approved",
            "--rationale",
            "Bytes and structure match",
        ],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
    }

    let output = run(&["case", "verify", &session_text, "--json"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let verified: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["event_count"], 4);

    let output = run(&["case", "show", &session_text, "--limit", "2", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let shown: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(shown["events_shown"], 2);
    assert_eq!(shown["tags"], serde_json::json!(["photos"]));
    assert_eq!(shown["decisions"][0]["candidate_id"], 42);

    let export = temp.path().join("case-export.json");
    let output = run(&[
        "case",
        "export",
        &session_text,
        "--out",
        export.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let exported: Value = serde_json::from_slice(&fs::read(export).unwrap()).unwrap();
    assert_eq!(exported["events"].as_array().unwrap().len(), 4);
    assert_eq!(exported["session_id"], "case-cli-session");
}

#[test]
fn case_rejects_bad_candidates_and_tampering_without_success() {
    let temp = TestDirectory::new();
    let session = session_fixture(temp.path());
    let session_text = session.to_string_lossy().into_owned();
    assert_eq!(run(&["case", "init", &session_text]).status.code(), Some(0));

    let output = run(&[
        "case",
        "review",
        &session_text,
        "--id",
        "999",
        "--decision",
        "approved",
        "--rationale",
        "not present",
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        run(&["case", "verify", &session_text]).status.code(),
        Some(0)
    );

    let journal = session.join("case-actions.jsonl");
    let text = fs::read_to_string(&journal).unwrap();
    fs::write(&journal, text.replace("Case created", "Changed history")).unwrap();
    let output = run(&["case", "verify", &session_text]);
    assert_eq!(output.status.code(), Some(1));
}
