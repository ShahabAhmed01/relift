use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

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
