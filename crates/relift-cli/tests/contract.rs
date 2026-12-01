use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

use relift_core::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, RecoveryMethod,
};

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "relift-cli-contract-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create unique CLI contract test directory");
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

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_relift"))
        .args(args)
        .output()
        .expect("launch relift CLI")
}

#[test]
fn version_json_has_stable_contract_fields() {
    let output = run_cli(&["--json", "version"]);

    assert_eq!(output.status.code(), Some(0));
    let value: Value = serde_json::from_slice(&output.stdout).expect("version JSON");
    assert_eq!(value["tool"], "relift");
    assert!(value["version"].as_str().is_some());
    assert_eq!(value["schema"], 1);
    assert!(value["platform"].as_str().is_some());
    assert!(value["profile"].as_str().is_some());
}

#[test]
fn image_help_exposes_checkpoint_resume() {
    let output = run_cli(&["image", "--help"]);

    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("--resume"), "image help was:\n{help}");
}

#[test]
fn usage_and_runtime_failures_have_documented_exit_codes() {
    let usage = run_cli(&["not-a-command"]);
    assert_eq!(usage.status.code(), Some(2));

    let temp = TestDirectory::new();
    let missing_source = temp.path().join("missing.img");
    let session = temp.path().join("session");
    let runtime = Command::new(env!("CARGO_BIN_EXE_relift"))
        .arg("scan")
        .arg(missing_source)
        .arg("--session")
        .arg(session)
        .output()
        .expect("launch relift CLI");
    assert_eq!(runtime.status.code(), Some(1));
}

#[test]
fn scan_refuses_same_volume_session_before_creating_output() {
    let temp = TestDirectory::new();
    let image = temp.path().join("source.img");
    let session = temp.path().join("session");
    fs::write(&image, vec![0u8; 1024 * 1024]).unwrap();

    let scan = Command::new(env!("CARGO_BIN_EXE_relift"))
        .arg("scan")
        .arg(&image)
        .arg("--session")
        .arg(&session)
        .output()
        .expect("launch relift CLI");
    assert_eq!(scan.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&scan.stderr).contains("same storage volume"),
        "stderr: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    assert!(!session.exists(), "unsafe scan created a session directory");
}

#[test]
fn json_scan_cannot_bypass_same_volume_protection() {
    let temp = TestDirectory::new();
    let image = temp.path().join("source.img");
    let session = temp.path().join("session");
    fs::write(&image, vec![0u8; 1024 * 1024]).unwrap();

    let scan = Command::new(env!("CARGO_BIN_EXE_relift"))
        .arg("--json")
        .arg("scan")
        .arg(&image)
        .arg("--session")
        .arg(&session)
        .output()
        .expect("launch relift CLI");

    assert_eq!(scan.status.code(), Some(3));
    assert!(scan.stdout.is_empty());
    assert!(String::from_utf8_lossy(&scan.stderr).contains("same storage volume"));
    assert!(!session.exists(), "unsafe JSON scan created output");
}

#[test]
fn strings_artifacts_hex_and_exif_json_contracts() {
    let temp = TestDirectory::new();
    let image = temp.path().join("triage.bin");
    let text = b"reach alice@example.com or https://example.com/x\n\
                 card 4111 1111 1111 1111\n";
    let mut data = vec![0u8; 64];
    data.extend_from_slice(text);
    fs::write(&image, &data).unwrap();

    let strings = run_cli(&[
        "--json",
        "strings",
        image.to_str().unwrap(),
        "--min-length",
        "8",
    ]);
    assert_eq!(strings.status.code(), Some(0));
    let strings: Value = serde_json::from_slice(&strings.stdout).expect("strings JSON");
    assert!(strings["summary"]["hits"].as_u64().unwrap() >= 1);
    assert!(strings["hits"][0]["offset"].as_u64().unwrap() >= 64);

    let artifacts = run_cli(&["--json", "artifacts", image.to_str().unwrap()]);
    assert_eq!(artifacts.status.code(), Some(0));
    let artifacts: Value = serde_json::from_slice(&artifacts.stdout).expect("artifacts JSON");
    let kinds: Vec<&str> = artifacts["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|artifact| artifact["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"email"), "{kinds:?}");
    assert!(kinds.contains(&"credit_card"), "{kinds:?}");

    let hex = run_cli(&["--json", "hex", image.to_str().unwrap(), "--length", "4K"]);
    assert_eq!(hex.status.code(), Some(0));
    let hex: Value = serde_json::from_slice(&hex.stdout).expect("hex JSON");
    assert_eq!(
        hex["length"].as_u64().unwrap(),
        (data.len() as u64).min(4 * 1024)
    );

    let tiff = minimal_tiff();
    let tiff_path = temp.path().join("camera.tif");
    fs::write(&tiff_path, &tiff).unwrap();
    let exif = run_cli(&["--json", "exif", tiff_path.to_str().unwrap()]);
    assert_eq!(exif.status.code(), Some(0));
    let exif: Value = serde_json::from_slice(&exif.stdout).expect("exif JSON");
    assert_eq!(exif["make"], "Canon");
}

fn minimal_tiff() -> Vec<u8> {
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"II*\0");
    tiff.extend_from_slice(&8u32.to_le_bytes());
    tiff.extend_from_slice(&1u16.to_le_bytes());
    tiff.extend_from_slice(&0x010Fu16.to_le_bytes());
    tiff.extend_from_slice(&2u16.to_le_bytes());
    tiff.extend_from_slice(&6u32.to_le_bytes());
    tiff.extend_from_slice(&26u32.to_le_bytes());
    tiff.extend_from_slice(&0u32.to_le_bytes());
    tiff.extend_from_slice(b"Canon\0");
    tiff
}

#[test]
fn hash_matches_plain_known_good_list() {
    let temp = TestDirectory::new();
    let sample = temp.path().join("abc.bin");
    fs::write(&sample, b"abc").unwrap();
    let known = temp.path().join("known.txt");
    fs::write(&known, "900150983cd24fb0d6963f7d28e17f72  abc.bin\n").unwrap();

    let output = run_cli(&[
        "--json",
        "hash",
        sample.to_str().unwrap(),
        "--nsrl",
        known.to_str().unwrap(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("hash JSON");
    assert_eq!(value["files"][0]["known_good"], true);
    assert_eq!(value["files"][0]["md5"], "900150983cd24fb0d6963f7d28e17f72");
    assert!(value["files"][0]["sha256"].as_str().is_some());
}

#[test]
fn timeline_csv_is_chronological() {
    let temp = TestDirectory::new();
    let session = temp.path().join("session");
    fs::create_dir(&session).unwrap();
    let mut candidates = Vec::new();
    for (id, name, created) in [
        (2u64, "later.jpg", "2024-05-02T10:00:00Z"),
        (1, "earlier.jpg", "2024-05-01T10:00:00Z"),
    ] {
        let mut candidate = Candidate::new(
            name,
            10,
            "jpg",
            DataLocation::raw(0, 10),
            RecoveryMethod::Carved,
            Confidence::new(ConfidenceLabel::Verified, 90, Vec::new()),
            "carved",
        );
        candidate.id = id;
        candidate.created = Some(created.to_string());
        candidates.push(candidate);
    }
    let mut file = fs::File::create(session.join("candidates.jsonl")).unwrap();
    for candidate in &candidates {
        serde_json::to_writer(&mut file, candidate).unwrap();
        use std::io::Write;
        writeln!(file).unwrap();
    }
    drop(file);

    let output = run_cli(&["timeline", session.to_str().unwrap()]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert!(lines[1].starts_with("2024-05-01T10:00:00Z,created,"));
    assert!(lines[2].starts_with("2024-05-02T10:00:00Z,created,"));
}
