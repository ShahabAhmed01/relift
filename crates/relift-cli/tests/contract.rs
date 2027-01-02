use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

use relift_core::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, RecoveryMethod,
};
use relift_core::session::{
    FilesystemReport, SessionHeader, SessionOptions, SessionStatus, SessionSummary,
};
use relift_core::source::{FileSource, ReadOnlySource};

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
fn device_and_doctor_raw_access_is_opt_in() {
    // The flag alone is harmless: enumeration and the default doctor remain
    // Safety: metadata-only. Supplying an exact path without consent is an error.
    let output = run_cli(&["devices", "--allow-raw-device"]);
    assert_eq!(output.status.code(), Some(0));
    #[cfg(windows)]
    let raw_source = r"\\.\PhysicalDrive2147483647";
    #[cfg(not(windows))]
    let raw_source = "/dev/relift-contract-device-that-does-not-exist";
    let output = run_cli(&["devices", "--source", raw_source]);
    assert_eq!(output.status.code(), Some(2));
    let output = run_cli(&["doctor", "--raw-device", raw_source]);
    assert_eq!(output.status.code(), Some(2));

    let output = run_cli(&["--json", "doctor"]);
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let raw = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "raw device access")
        .unwrap();
    assert_eq!(raw["status"], "warn");
    assert!(raw["detail"]
        .as_str()
        .unwrap()
        .contains("no physical device was opened"));
}

#[test]
fn raw_device_scan_requires_explicit_confirmation_before_opening() {
    let temp = TestDirectory::new();
    let session = temp.path().join("session");
    #[cfg(windows)]
    let raw_source = r"\\.\PhysicalDrive2147483647";
    #[cfg(not(windows))]
    let raw_source = "/dev/relift-contract-device-that-does-not-exist";

    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .arg("scan")
        .arg(raw_source)
        .arg("--session")
        .arg(&session)
        .output()
        .expect("launch relift CLI");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--allow-raw-device"), "stderr: {stderr}");
    assert!(
        stderr.contains("confirm this exact source"),
        "stderr: {stderr}"
    );
    assert!(
        !session.exists(),
        "refused raw scan created a session directory"
    );
}

#[test]
fn rescue_resume_is_accepted_but_foreign_map_import_is_rejected() {
    let temp = TestDirectory::new();
    let missing = temp.path().join("missing-source.img");
    let dest = temp.path().join("rescue.img");
    let imported = temp.path().join("imported.map");

    // The combination must reach normal source opening, not fail as a Clap
    // conflict. A missing source exits 1 and never creates the destination.
    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .arg("image")
        .arg(&missing)
        .arg("--dest")
        .arg(&dest)
        .args(["--rescue", "--resume"])
        .output()
        .expect("launch native rescue resume");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("could not open source"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dest.exists());

    // Imported acquisition maps are create-new only; combining one with
    // resume must be rejected by argument validation before opening a source.
    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .arg("image")
        .arg(&missing)
        .arg("--dest")
        .arg(&dest)
        .args(["--rescue", "--resume"])
        .arg("--rescue-mapfile")
        .arg(&imported)
        .output()
        .expect("launch invalid rescue resume import");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("cannot be used with"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dest.exists());
}

#[test]
fn every_raw_source_command_requires_consent_before_opening() {
    let temp = TestDirectory::new();
    #[cfg(windows)]
    let raw_source = r"\\.\PhysicalDrive2147483647";
    #[cfg(not(windows))]
    let raw_source = "/dev/relift-contract-device-that-does-not-exist";

    let image = temp.path().join("must-not-exist.img");
    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .arg("image")
        .arg(raw_source)
        .arg("--dest")
        .arg(&image)
        .output()
        .expect("launch raw image command");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--allow-raw-device"));
    assert!(!image.exists());

    let engine_dest = temp.path().join("engine-output");
    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .args(["engines", "run", "ddrescue", "--source", raw_source])
        .arg("--dest")
        .arg(&engine_dest)
        .output()
        .expect("launch external engine command");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--allow-raw-device"));
    assert!(!engine_dest.exists());
}

#[test]
fn auxiliary_raw_paths_require_consent_before_opening() {
    #[cfg(windows)]
    let raw_path = r"\\.\PhysicalDrive2147483647";
    #[cfg(not(windows))]
    let raw_path = "/dev/relift-contract-device-that-does-not-exist";

    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .args(["preview", raw_path, "--max-bytes", "1K"])
        .output()
        .expect("launch raw preview command");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--allow-raw-device"));

    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .args(["mapfile", raw_path])
        .output()
        .expect("launch raw mapfile command");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--allow-raw-device"));
}

#[test]
fn tui_refuses_non_interactive_piped_stdio() {
    let output = run_cli(&["tui"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("interactive TUI requires a real terminal"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn raid_assembly_and_lvm_scan_report_missing_inputs() {
    let temp = TestDirectory::new();
    let missing = temp.path().join("missing-member.img");
    let raid_dest = temp.path().join("raid-output.img");
    // RAID assembly is implemented: a missing member is a normal open failure
    // (exit 1), not a policy refusal.
    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .arg("raid")
        .arg("image")
        .arg(&missing)
        .arg("--dest")
        .arg(&raid_dest)
        .output()
        .expect("launch RAID image action");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot open member"), "stderr: {stderr}");
    assert!(!raid_dest.exists());

    // LVM2 detection/assembly is implemented: an unreadable member image
    // yields no volume group, fails before creating a session, and exits 1.
    let session = temp.path().join("lvm-session");
    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .arg("lvm")
        .arg("scan")
        .arg(&missing)
        .args(["--vg", "vg0", "--lv", "lv0", "--session"])
        .arg(&session)
        .output()
        .expect("launch LVM scan action");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("lvm:"), "stderr: {stderr}");
    assert!(!session.exists());

    // Detection must also work on Windows without overflowing the main stack.
    let member = temp.path().join("member.img");
    fs::write(&member, vec![0u8; 4096]).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .arg("raid")
        .arg("detect")
        .arg(&member)
        .output()
        .expect("launch RAID detection");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[test]
fn image_help_exposes_checkpoint_resume() {
    let output = run_cli(&["image", "--help"]);

    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("--resume"), "image help was:\n{help}");
    assert!(help.contains("--domain-mapfile"), "image help was:\n{help}");
    for flag in ["--reverse", "--read-timeout", "--max-bad-blocks"] {
        assert!(help.contains(flag), "image help missing {flag}:\n{help}");
    }

    let output = run_cli(&[
        "image",
        "source.img",
        "--dest",
        "out.img",
        "--domain-mapfile",
        "priority.map",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--rescue"));

    for flag in [
        vec!["--reverse"],
        vec!["--read-timeout", "5"],
        vec!["--max-bad-blocks", "4"],
    ] {
        let mut args = vec!["image", "source.img", "--dest", "out.img"];
        args.extend(flag);
        let output = run_cli(&args);
        assert_eq!(output.status.code(), Some(2), "args: {args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("--rescue"),
            "args {args:?} stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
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
fn signature_export_cannot_truncate_the_evidence_source() {
    let temp = TestDirectory::new();
    let image = temp.path().join("source.img");
    let session = temp.path().join("session");
    let original = b"evidence bytes must survive signature export";
    fs::write(&image, original).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .arg("scan")
        .arg(&image)
        .arg("--session")
        .arg(&session)
        .arg("--signature-db-export")
        .arg(&image)
        .output()
        .expect("launch relift CLI");

    assert_eq!(output.status.code(), Some(3));
    assert_eq!(fs::read(&image).unwrap(), original);
    assert!(!session.exists(), "unsafe export created a session");
}

#[test]
fn rescue_domain_help_and_source_overwrite_guard() {
    let help = run_cli(&["rescue-domain", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--filter"));
    assert!(text.contains("--file-data-only"));

    let temp = TestDirectory::new();
    let image = temp.path().join("source.img");
    let original: Vec<u8> = (0..8192).map(|index| (index % 251) as u8).collect();
    fs::write(&image, &original).unwrap();
    let source = FileSource::open(&image).unwrap();
    let session = temp.path().join("session");
    fs::create_dir(&session).unwrap();
    let header = SessionHeader {
        schema: 1,
        tool: "relift".into(),
        tool_version: "test".into(),
        session_id: "rescue-domain-contract".into(),
        created: "2026-12-07T00:00:00Z".into(),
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
    fs::write(
        session.join("session.json"),
        serde_json::to_vec(&header).unwrap(),
    )
    .unwrap();
    let mut candidate = Candidate::new(
        "important.bin",
        512,
        "bin",
        DataLocation::raw(1024, 512),
        RecoveryMethod::Metadata,
        Confidence::new(ConfidenceLabel::Likely, 50, Vec::new()),
        "test",
    );
    candidate.id = 1;
    fs::write(
        session.join("candidates.jsonl"),
        format!("{}\n", serde_json::to_string(&candidate).unwrap()),
    )
    .unwrap();

    let output = run_cli(&[
        "rescue-domain",
        session.to_str().unwrap(),
        "--out",
        image.to_str().unwrap(),
        "--file-data-only",
    ]);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(fs::read(&image).unwrap(), original);
}

#[test]
fn rescue_plan_rejects_unsupported_filesystems_without_creating_output() {
    let help = run_cli(&["rescue-plan", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("--out-dir"));
    assert!(help_text.contains("--filter"));

    let temp = TestDirectory::new();
    let image = temp.path().join("fat-source.img");
    let original = vec![0x5Au8; 8192];
    fs::write(&image, &original).unwrap();
    let source = FileSource::open(&image).unwrap();
    let session = temp.path().join("session");
    fs::create_dir(&session).unwrap();
    let header = SessionHeader {
        schema: 1,
        tool: "relift".into(),
        tool_version: "test".into(),
        session_id: "rescue-plan-unsupported".into(),
        created: "2026-12-16T00:00:00Z".into(),
        finished: None,
        status: SessionStatus::Complete,
        source: source.identity(),
        options: SessionOptions::default(),
        checkpoint: None,
        partition_table: None,
        filesystems: vec![FilesystemReport {
            volume_index: 0,
            offset: 0,
            length: original.len() as u64,
            label: None,
            kind: Some("fat32".into()),
            wrapper: None,
            info: None,
            scan: None,
            carving: None,
        }],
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
    let out_dir = temp.path().join("plan");
    let output = run_cli(&[
        "rescue-plan",
        session.to_str().unwrap(),
        "--out-dir",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unsupported"), "stderr: {stderr}");
    assert!(stderr.contains("fat32"), "stderr: {stderr}");
    assert!(!out_dir.exists(), "unsupported plan created output");
    assert_eq!(fs::read(&image).unwrap(), original);
}

#[test]
fn rescue_plan_validates_override_source_before_planning_or_output() {
    let temp = TestDirectory::new();
    let original = temp.path().join("original.img");
    let replacement = temp.path().join("replacement.img");
    fs::write(&original, b"source A").unwrap();
    fs::write(&replacement, b"source B").unwrap();
    let source = FileSource::open(&original).unwrap();
    let session = temp.path().join("session");
    fs::create_dir(&session).unwrap();
    let header = SessionHeader {
        schema: 1,
        tool: "relift".into(),
        tool_version: "test".into(),
        session_id: "rescue-plan-source-mismatch".into(),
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
    fs::write(
        session.join("session.json"),
        serde_json::to_vec(&header).unwrap(),
    )
    .unwrap();
    let out_dir = temp.path().join("plan");
    let output = run_cli(&[
        "rescue-plan",
        session.to_str().unwrap(),
        "--source",
        replacement.to_str().unwrap(),
        "--out-dir",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&output.stderr).contains("fingerprint"));
    assert!(!out_dir.exists(), "source mismatch created output");
}

#[test]
fn session_merge_rejects_different_sources_before_creating_output() {
    let temp = TestDirectory::new();
    let image_a = temp.path().join("a.img");
    let image_b = temp.path().join("b.img");
    fs::write(&image_a, b"source A").unwrap();
    fs::write(&image_b, b"source B").unwrap();

    let write_session = |session: &std::path::Path, image: &std::path::Path, id: &str| {
        fs::create_dir(session).unwrap();
        let source = FileSource::open(image).unwrap();
        let header = SessionHeader {
            schema: 1,
            tool: "relift".into(),
            tool_version: "test".into(),
            session_id: id.into(),
            created: "2026-12-07T00:00:00Z".into(),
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
        fs::write(
            session.join("session.json"),
            serde_json::to_vec(&header).unwrap(),
        )
        .unwrap();
    };
    let session_a = temp.path().join("session-a");
    let session_b = temp.path().join("session-b");
    write_session(&session_a, &image_a, "a");
    write_session(&session_b, &image_b, "b");
    let output_dir = temp.path().join("merged");

    let output = run_cli(&[
        "session-merge",
        session_a.to_str().unwrap(),
        session_b.to_str().unwrap(),
        "--out",
        output_dir.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(4));
    assert!(!output_dir.exists());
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

#[test]
fn fuzzy_command_contract() {
    let temp = TestDirectory::new();
    let sample = temp.path().join("sample.txt");
    fs::write(&sample, b"hello world").unwrap();

    let output = run_cli(&["--json", "fuzzy", sample.to_str().unwrap()]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("fuzzy JSON");
    assert_eq!(value["algorithm"], "ssdeep");
    assert!(value["digest"].as_str().is_some(), "{value}");
}

#[test]
fn fuzzy_compare_contract() {
    let temp = TestDirectory::new();
    let sample = temp.path().join("sample.txt");
    fs::write(&sample, b"hello world").unwrap();

    let output = run_cli(&["--json", "fuzzy", sample.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(0));
    let value: Value = serde_json::from_slice(&output.stdout).expect("fuzzy JSON");
    let digest = value["digest"].as_str().unwrap();

    let digest_file = temp.path().join("digests.txt");
    fs::write(&digest_file, format!("{digest}\nother:digest\n")).unwrap();

    let compare = run_cli(&[
        "--json",
        "fuzzy",
        sample.to_str().unwrap(),
        "--against",
        digest_file.to_str().unwrap(),
    ]);
    assert_eq!(compare.status.code(), Some(0));
    let compare: Value = serde_json::from_slice(&compare.stdout).expect("fuzzy compare JSON");
    assert_eq!(compare["algorithm"], "ssdeep");
    assert!(compare["against"].as_str().is_some(), "{compare}");
}

fn wal_checksum(bytes: &[u8], s0: &mut u32, s1: &mut u32) {
    for pair in bytes.chunks_exact(8) {
        let x0 = u32::from_be_bytes([pair[0], pair[1], pair[2], pair[3]]);
        let x1 = u32::from_be_bytes([pair[4], pair[5], pair[6], pair[7]]);
        *s0 = s0.wrapping_add(x0).wrapping_add(*s1);
        *s1 = s1.wrapping_add(x1).wrapping_add(*s0);
    }
}

fn build_wal(page_size: usize, page_no: u32, page: &[u8]) -> Vec<u8> {
    let salt1 = 0x0bad_c0deu32;
    let salt2 = 0x0ddb_a11eu32;
    let mut header = vec![0u8; 32];
    header[0..4].copy_from_slice(&0x377f_0683u32.to_be_bytes());
    header[4..8].copy_from_slice(&3_007_000u32.to_be_bytes());
    header[8..12].copy_from_slice(&(page_size as u32).to_be_bytes());
    header[12..16].copy_from_slice(&1u32.to_be_bytes());
    header[16..20].copy_from_slice(&salt1.to_be_bytes());
    header[20..24].copy_from_slice(&salt2.to_be_bytes());
    let (mut s0, mut s1) = (0u32, 0u32);
    wal_checksum(&header[..24], &mut s0, &mut s1);
    header[24..28].copy_from_slice(&s0.to_be_bytes());
    header[28..32].copy_from_slice(&s1.to_be_bytes());

    let mut frame_header = vec![0u8; 24];
    frame_header[0..4].copy_from_slice(&page_no.to_be_bytes());
    frame_header[4..8].copy_from_slice(&3u32.to_be_bytes()); // commit marker
    frame_header[8..12].copy_from_slice(&salt1.to_be_bytes());
    frame_header[12..16].copy_from_slice(&salt2.to_be_bytes());
    let (mut c0, mut c1) = (s0, s1);
    wal_checksum(&frame_header[..8], &mut c0, &mut c1);
    wal_checksum(page, &mut c0, &mut c1);
    frame_header[16..20].copy_from_slice(&c0.to_be_bytes());
    frame_header[20..24].copy_from_slice(&c1.to_be_bytes());

    let mut out = header;
    out.extend_from_slice(&frame_header);
    out.extend_from_slice(page);
    out
}

#[test]
fn sqlite_command_contract() {
    let temp = TestDirectory::new();
    let db = temp.path().join("test.db");

    // Build a minimal SQLite file with a schema page and a freelist page
    // containing a deleted record.
    let page_size: u16 = 1024;
    let mut data = vec![0u8; page_size as usize * 3];
    // Page 1: database header
    data[0..16].copy_from_slice(b"SQLite format 3\0");
    data[16..18].copy_from_slice(&page_size.to_be_bytes());
    data[28..32].copy_from_slice(&3u32.to_be_bytes()); // page count
    data[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
    data[48..52].copy_from_slice(&3u32.to_be_bytes()); // freelist trunk = page 3
    data[52..56].copy_from_slice(&1u32.to_be_bytes()); // freelist count = 1
                                                       // Page 2: table leaf with schema
    data[page_size as usize] = 0x0D; // table leaf
    data[page_size as usize + 3..page_size as usize + 5].copy_from_slice(&1u16.to_be_bytes()); // 1 cell
    data[page_size as usize + 8..page_size as usize + 10].copy_from_slice(&0u16.to_be_bytes()); // cell pointer
    let schema_sql = "CREATE TABLE t(x)";
    let mut cell = Vec::new();
    let serial = 2 * schema_sql.len() + 13;
    cell.push(serial as u8);
    cell.push(1u8);
    cell.extend_from_slice(schema_sql.as_bytes());
    let cell_start = page_size as usize + 100;
    data[cell_start..cell_start + cell.len()].copy_from_slice(&cell);
    // Page 3: freelist page with a deleted record
    data[page_size as usize * 2] = 0x0D; // table leaf
    data[page_size as usize * 2 + 3..page_size as usize * 2 + 5]
        .copy_from_slice(&1u16.to_be_bytes()); // 1 cell
    data[page_size as usize * 2 + 8..page_size as usize * 2 + 10]
        .copy_from_slice(&0u16.to_be_bytes()); // cell pointer
    let deleted = b"deleted-row-content-here";
    let mut cell2 = Vec::new();
    let serial2 = 2 * deleted.len() + 13;
    cell2.push(serial2 as u8);
    cell2.push(2u8);
    cell2.extend_from_slice(deleted);
    let cell_start2 = page_size as usize * 2 + 100;
    data[cell_start2..cell_start2 + cell2.len()].copy_from_slice(&cell2);

    fs::write(&db, &data).unwrap();

    let output = run_cli(&["--json", "sqlite", db.to_str().unwrap(), "--limit", "5"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("sqlite JSON");
    assert!(value["databases"].as_array().is_some(), "{value}");
    assert!(value["databases"][0]["tables"].as_array().is_some());

    // Companion flags are accepted even when no -wal/-journal file exists.
    let output = run_cli(&[
        "--json",
        "sqlite",
        db.to_str().unwrap(),
        "--include-wal",
        "--include-journal",
    ]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("sqlite JSON");
    assert!(value["companions"].as_array().is_some(), "{value}");

    // Build a valid one-frame WAL whose page 3 image holds a distinct deleted
    // row, then confirm the CLI carves it through the companion path.
    let wal_text = "wal-companion-row";
    let mut wal_page = vec![0u8; page_size as usize];
    wal_page[0] = 0x0D; // table leaf
    wal_page[3..5].copy_from_slice(&1u16.to_be_bytes());
    let mut wal_record = Vec::new();
    wal_record.push(2u8); // record header size
    wal_record.push((2 * wal_text.len() + 13) as u8); // text serial type
    wal_record.extend_from_slice(wal_text.as_bytes());
    let mut wal_cell = Vec::new();
    wal_cell.push(wal_record.len() as u8); // payload length
    wal_cell.push(9u8); // rowid
    wal_cell.extend_from_slice(&wal_record);
    wal_page[100..100 + wal_cell.len()].copy_from_slice(&wal_cell);
    let wal = build_wal(page_size as usize, 3, &wal_page);
    fs::write(format!("{}-wal", db.display()), &wal).unwrap();

    let output = run_cli(&["--json", "sqlite", db.to_str().unwrap(), "--include-wal"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("sqlite WAL JSON");
    assert_eq!(value["companions"][0]["kind"], "wal", "{value}");
    assert_eq!(value["companions"][0]["pages_scanned"], 1, "{value}");
    assert!(
        value["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|record| record["source"] == "wal" && record["values"][0] == "wal-companion-row"),
        "{value}"
    );
}

#[test]
fn salvage_command_contract() {
    let temp = TestDirectory::new();
    let zip_path = temp.path().join("test.zip");

    // Build a minimal stored-entry ZIP
    let name = b"hello.txt";
    let content = b"hello archive";
    let content_crc = 0x5dffe464u32;
    let mut zip = Vec::new();
    // local header
    zip.extend_from_slice(b"PK\x03\x04"); // sig
    zip.extend_from_slice(&20u16.to_le_bytes()); // version
    zip.extend_from_slice(&0u16.to_le_bytes()); // flags
    zip.extend_from_slice(&0u16.to_le_bytes()); // method = stored
    zip.extend_from_slice(&0u16.to_le_bytes()); // mod time
    zip.extend_from_slice(&0u16.to_le_bytes()); // mod date
    zip.extend_from_slice(&content_crc.to_le_bytes()); // crc-32
    zip.extend_from_slice(&(content.len() as u32).to_le_bytes()); // compressed size
    zip.extend_from_slice(&(content.len() as u32).to_le_bytes()); // uncompressed size
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes()); // name length
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra length
    zip.extend_from_slice(name);
    zip.extend_from_slice(content);
    // end of central directory
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&0u16.to_le_bytes()); // disk
    zip.extend_from_slice(&0u16.to_le_bytes()); // start disk
    zip.extend_from_slice(&0u16.to_le_bytes()); // entries this disk
    zip.extend_from_slice(&0u16.to_le_bytes()); // total entries
    zip.extend_from_slice(&0u32.to_le_bytes()); // cd size
    zip.extend_from_slice(&0u32.to_le_bytes()); // cd offset
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment length

    fs::write(&zip_path, &zip).unwrap();

    let output = run_cli(&[
        "--json",
        "salvage",
        zip_path.to_str().unwrap(),
        "--allow-bad-crc",
    ]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("salvage JSON");
    let entries = value["entries"].as_array().expect("salvage entries array");
    assert!(!entries.is_empty(), "salvage found no entries: {value}");
    assert_eq!(entries[0]["name"], "hello.txt");
    assert_eq!(entries[0]["method"], "stored");
}

#[test]
fn repair_command_contract() {
    let temp = TestDirectory::new();
    let src = temp.path().join("photo.png");

    // Build a valid 1x1 PNG, then strip the IEND chunk to simulate damage.
    let img = image::RgbaImage::from_pixel(1, 1, image::Rgba([255, 0, 0, 255]));
    let mut png = Vec::new();
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    // Remove the trailing IEND chunk (12 bytes) to damage the file.
    png.truncate(png.len() - 12);
    fs::write(&src, &png).unwrap();

    // Dry run (no --out-dir): reports what would change without writing.
    let output = run_cli(&["--json", "repair", src.to_str().unwrap()]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("repair JSON");
    assert_eq!(value["format"], "png");
    assert!(value["changed"].as_bool().unwrap_or(false));
    assert!(value["output"].is_null());
    assert!(value["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| { n["kind"] == "append" && n["detail"].as_str().unwrap_or("").contains("IEND") }));

    // Same-volume destination is rejected (write safety).
    let out_dir = temp.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let output = run_cli(&[
        "repair",
        src.to_str().unwrap(),
        "--out-dir",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("same storage volume"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    // Nothing was written.
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);

    // --format flag is validated.
    let output = run_cli(&["repair", src.to_str().unwrap(), "--format", "nope"]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unknown format"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn entropy_command_contract() {
    let temp = TestDirectory::new();
    let sample = temp.path().join("entropy.bin");
    let data: Vec<u8> = (0..4096).map(|i| (i % 256) as u8).collect();
    fs::write(&sample, &data).unwrap();

    let output = run_cli(&["--json", "entropy", sample.to_str().unwrap(), "--summary"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("entropy JSON");
    assert!(value["blocks"].as_array().is_some(), "{value}");
    assert!(value["mean_entropy"].as_f64().is_some(), "{value}");
}

#[test]
fn winartifacts_command_contract() {
    let temp = TestDirectory::new();
    let sample = temp.path().join("sample.bin");
    fs::write(&sample, b"not a recycle bin info file").unwrap();

    let output = run_cli(&["--json", "win-artifacts", sample.to_str().unwrap()]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("winartifacts JSON");
    assert!(value["recyclebin"].is_array(), "{value}");
    assert!(value["usn"].is_array(), "{value}");
    assert!(value["warnings"].is_array(), "{value}");
}

#[test]
fn partitions_scan_deep_requires_session_and_exposes_flags() {
    let output = run_cli(&["partitions-scan", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("--deep"), "partitions-scan help was:\n{help}");
    assert!(
        help.contains("--carve"),
        "partitions-scan help was:\n{help}"
    );

    // --deep without --session is a usage error (exit code 2).
    let temp = TestDirectory::new();
    let src = temp.path().join("disk.img");
    fs::write(&src, vec![0u8; 4096]).unwrap();
    let output = run_cli(&["partitions-scan", src.to_str().unwrap(), "--deep"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn partitions_repair_plan_out_dir_requires_plan_and_enforces_destination_separation() {
    let help = run_cli(&["partitions", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--repair-plan"), "help was:\n{text}");
    assert!(text.contains("--out-dir"), "help was:\n{text}");

    let temp = TestDirectory::new();
    let image = temp.path().join("disk.img");
    fs::write(&image, vec![0u8; 8192]).unwrap();
    let out_dir = temp.path().join("bundle");

    // --out-dir without --repair-plan is rejected as a usage error.
    let output = run_cli(&[
        "partitions",
        image.to_str().unwrap(),
        "--out-dir",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!out_dir.exists());

    fs::create_dir(&out_dir).unwrap();
    let output = run_cli(&[
        "--json",
        "partitions",
        image.to_str().unwrap(),
        "--repair-plan",
        "--out-dir",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("same storage volume"),
        "stderr was:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(&image).unwrap(), vec![0u8; 8192]);
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);
}

#[test]
fn fs_check_help_and_unknown_volume() {
    let output = run_cli(&["fs-check", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("--volume"), "fs-check help was:\n{help}");

    // Unknown volume index is a runtime error before any scanning.
    let temp = TestDirectory::new();
    let src = temp.path().join("disk.img");
    fs::write(&src, vec![0u8; 4096]).unwrap();
    let output = run_cli(&["fs-check", src.to_str().unwrap(), "--volume", "99"]);
    assert_eq!(output.status.code(), Some(1));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("does not exist"), "stderr was:\n{err}");
}

#[test]
fn fs_check_reports_ntfs_backup_boot_and_repair_plan() {
    let output = run_cli(&["fs-check", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(
        help.contains("NTFS last sector"),
        "fs-check help was:\n{help}"
    );

    let temp = TestDirectory::new();
    let source = temp.path().join("ntfs.img");
    let original = relift_testkit::ntfs_image();
    fs::write(&source, original.image()).unwrap();

    let output = run_cli(&["--json", "fs-check", source.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).expect("fs-check JSON");
    assert_eq!(report["kind"], "ntfs");
    let last_sector = report["volume_length"].as_u64().unwrap() - 512;
    let backup = report["copies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|copy| {
            copy["label"]
                .as_str()
                .is_some_and(|label| label.starts_with("NTFS backup boot sector"))
        })
        .expect("NTFS last-sector backup copy");
    assert_eq!(backup["intact"], true, "{backup}");
    assert_eq!(backup["offset"].as_u64().unwrap(), last_sector);

    let mut damaged = original.image().to_vec();
    for byte in damaged.iter_mut().take(512) {
        *byte = 0;
    }
    fs::write(&source, &damaged).unwrap();
    let output = run_cli(&[
        "--json",
        "fs-check",
        source.to_str().unwrap(),
        "--repair-plan",
    ]);
    assert_eq!(output.status.code(), Some(0));
    let value: Value = serde_json::from_slice(&output.stdout).expect("repair-plan JSON");
    assert_eq!(value["check"]["kind"], "unknown");
    assert_eq!(value["repair_plan"]["kind"], "ntfs");
    let action = &value["repair_plan"]["actions"][0];
    assert_eq!(action["target_offset"], 0);
    assert_eq!(action["source_offset"], last_sector);
    assert_eq!(action["bytes_len"], 512);
    assert!(action["proposed_sha256"].as_str().is_some());
}

#[test]
fn vss_lists_shadow_copies_and_reconstructs_selected_store() {
    let output = run_cli(&["vss", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("--store"), "vss help was:\n{help}");
    assert!(help.contains("--out"), "vss help was:\n{help}");
    assert!(help.contains("--volume"), "vss help was:\n{help}");

    let temp = TestDirectory::new();
    let source = temp.path().join("vss-volume.img");
    let fixture = relift_testkit::vss_image();
    fs::write(&source, &fixture.bytes).unwrap();

    // Listing is read-only and reports snapshots oldest first.
    let output = run_cli(&["--json", "vss", source.to_str().unwrap()]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("vss JSON");
    assert_eq!(value["present"], true);
    assert_eq!(value["volume_offset"], 0);
    assert_eq!(
        value["volume_length"].as_u64(),
        Some(fixture.bytes.len() as u64)
    );
    assert_eq!(value["header"]["version"], 2);
    let snapshots = value["snapshots"].as_array().unwrap();
    assert_eq!(snapshots.len(), 2);
    assert_eq!(snapshots[0]["index"], 0);
    assert_eq!(snapshots[0]["creation_time"], "2024-01-01T00:00:00Z");
    assert_eq!(snapshots[1]["index"], 1);
    assert_eq!(snapshots[1]["creation_time"], "2024-01-01T01:00:00Z");
    assert_eq!(snapshots[0]["info"]["operating_machine"], "host-a");
    assert_eq!(
        snapshots[0]["info"]["copy_id"],
        "{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}"
    );
    assert_eq!(value["problems"].as_array().unwrap().len(), 0);

    // Reconstructing a store without --out reports metadata and completeness
    // without writing anything.
    let output = run_cli(&["--json", "vss", source.to_str().unwrap(), "--store", "0"]);
    assert_eq!(output.status.code(), Some(0));
    let value: Value = serde_json::from_slice(&output.stdout).expect("vss store JSON");
    assert_eq!(value["store"], 0);
    assert_eq!(value["complete"], true);
    assert_eq!(value["block_descriptors"], 3);
    assert_eq!(
        value["volume_size"].as_u64(),
        Some(fixture.bytes.len() as u64)
    );
    assert!(value["output"].is_null());
    assert_eq!(value["problems"].as_array().unwrap().len(), 0);

    // Unknown store index is a runtime error.
    let output = run_cli(&["vss", source.to_str().unwrap(), "--store", "9"]);
    assert_eq!(output.status.code(), Some(1));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("does not exist"), "stderr was:\n{err}");

    // A volume without a VSS header is reported as absent, not an error.
    let plain = temp.path().join("plain.img");
    fs::write(&plain, vec![0u8; 64 * 1024]).unwrap();
    let output = run_cli(&["--json", "vss", plain.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(0));
    let value: Value = serde_json::from_slice(&output.stdout).expect("vss absent JSON");
    assert_eq!(value["present"], false);
    assert_eq!(value["snapshots"].as_array().unwrap().len(), 0);
}

#[test]
fn vss_export_needs_a_separate_volume_and_never_overwrites() {
    let temp = TestDirectory::new();
    let source = temp.path().join("vss-volume.img");
    fs::write(&source, relift_testkit::vss_image().image()).unwrap();

    // --out requires --store at the argument parser.
    let output = run_cli(&[
        "vss",
        source.to_str().unwrap(),
        "--out",
        temp.path().join("out.img").to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2));

    // The test directory is on the same storage volume as the source, so the
    // export is refused before a file is created.
    let out = temp.path().join("exported.img");
    let output = run_cli(&[
        "vss",
        source.to_str().unwrap(),
        "--store",
        "1",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(3),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!out.exists(), "refused export created an output file");
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("separate storage volume"),
        "stderr was:\n{err}"
    );
}

#[test]
fn artifacts_help_exposes_histogram_and_wordlist() {
    let output = run_cli(&["artifacts", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("--histogram"), "artifacts help was:\n{help}");
    assert!(help.contains("--wordlist"), "artifacts help was:\n{help}");
    assert!(help.contains("--out-dir"), "artifacts help was:\n{help}");

    // Unknown kinds are rejected with a usage-style error before scanning.
    let temp = TestDirectory::new();
    let src = temp.path().join("blob.bin");
    fs::write(&src, b"nothing here").unwrap();
    let output = run_cli(&["artifacts", src.to_str().unwrap(), "--type", "not-a-kind"]);
    assert_eq!(output.status.code(), Some(1));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("unknown artifact kind"), "stderr was:\n{err}");
}

#[test]
fn recovery_selection_list_flags_are_exposed_and_conflicts_are_rejected() {
    let output = run_cli(&["list", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("--selection-out"), "list help was:\n{help}");

    let output = run_cli(&["recover", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(
        help.contains("--selection-file"),
        "recover help was:\n{help}"
    );
    assert!(help.contains("--mapfile"), "recover help was:\n{help}");
    assert!(
        help.contains("--allow-map-partial"),
        "recover help was:\n{help}"
    );

    let output = run_cli(&["recover", "session", "--dest", "out", "--allow-map-partial"]);
    assert_eq!(output.status.code(), Some(2));

    let output = run_cli(&[
        "recover",
        "session",
        "--dest",
        "out",
        "--id",
        "1",
        "--selection-file",
        "selection.json",
    ]);
    assert_eq!(output.status.code(), Some(2));
}

fn write_rescue_run_plan(plan: &std::path::Path, image: &std::path::Path, size: u64) {
    fs::create_dir(plan).unwrap();
    let source = FileSource::open(image).unwrap().identity();
    let phase_maps = [
        (
            "01-boot.map",
            "0x0 0x1000 ?\n0x1000 0x1000 +\n0x2000 0x3000 ?\n",
        ),
        (
            "02-metadata.map",
            "0x0 0x2000 ?\n0x2000 0x1000 +\n0x3000 0x2000 ?\n",
        ),
        (
            "03-candidate-data.map",
            "0x0 0x3000 ?\n0x3000 0x1000 +\n0x4000 0x1000 ?\n",
        ),
        ("04-remainder.map", "0x0 0x4000 ?\n0x4000 0x1000 +\n"),
    ];
    for (name, text) in phase_maps {
        fs::write(plan.join(name), text).unwrap();
    }
    let manifest = serde_json::json!({
        "schema": 1,
        "kind": "relift-ntfs-metadata-first-rescue-plan",
        "planning_only": true,
        "source": source,
        "source_size": size,
        "sector_size": 512,
        "phases": [
            {"ordinal": 1, "id": "boot", "mapfile": "01-boot.map"},
            {"ordinal": 2, "id": "metadata", "mapfile": "02-metadata.map"},
            {"ordinal": 3, "id": "candidate-data", "mapfile": "03-candidate-data.map"},
            {"ordinal": 4, "id": "remainder", "mapfile": "04-remainder.map"}
        ]
    });
    fs::write(
        plan.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

#[test]
fn rescue_run_contract_validates_plans_sources_and_phase_loading() {
    let help = run_cli(&["rescue-run", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help.stdout);
    for flag in [
        "--dest",
        "--mapfile",
        "--source",
        "--resume",
        "--include-remainder",
        "--reverse",
        "--read-timeout",
        "--max-bad-blocks",
    ] {
        assert!(
            help_text.contains(flag),
            "rescue-run help missing {flag}:\n{help_text}"
        );
    }

    let temp = TestDirectory::new();
    let image = temp.path().join("source.img");
    let original: Vec<u8> = (0..0x5000u32).map(|i| (i % 251) as u8).collect();
    fs::write(&image, &original).unwrap();
    let plan = temp.path().join("plan");
    write_rescue_run_plan(&plan, &image, original.len() as u64);

    let dest = temp.path().join("priority.img");
    let map = temp.path().join("priority.map");
    let run_cli_owned = |extra: &[&str]| {
        let mut args = vec![
            "rescue-run",
            plan.to_str().unwrap(),
            "--dest",
            dest.to_str().unwrap(),
            "--mapfile",
            map.to_str().unwrap(),
            "--source",
            image.to_str().unwrap(),
            "--retry-passes",
            "0",
        ];
        args.extend_from_slice(extra);
        run_cli(&args)
    };

    // The loader, manifest validation, and source identity checks must complete
    // before the safety layer refuses a same-volume destination. The output
    // must remain untouched.
    let output = run_cli_owned(&[]);
    assert_eq!(
        output.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("same storage volume"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dest.exists());
    assert!(!map.exists());

    // Output image and mapfile are required to be different files.
    let output = run_cli(&[
        "rescue-run",
        plan.to_str().unwrap(),
        "--dest",
        dest.to_str().unwrap(),
        "--mapfile",
        dest.to_str().unwrap(),
        "--source",
        image.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("must be different files"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dest.exists());

    // A different source file is rejected before any rescue work.
    let replacement = temp.path().join("replacement.img");
    fs::write(&replacement, vec![0x11u8; original.len()]).unwrap();
    let output = run_cli(&[
        "rescue-run",
        plan.to_str().unwrap(),
        "--dest",
        dest.to_str().unwrap(),
        "--mapfile",
        map.to_str().unwrap(),
        "--source",
        replacement.to_str().unwrap(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(4),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("does not match"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dest.exists());

    // Without --include-remainder, phase 4 is hashed but not parsed; with the
    // flag, an invalid remainder map is rejected before any source or output work.
    fs::write(plan.join("04-remainder.map"), "not a mapfile\n").unwrap();
    let output = run_cli_owned(&[]);
    assert_eq!(
        output.status.code(),
        Some(3),
        "phase 4 must be skipped without --include-remainder; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("same storage volume"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = run_cli_owned(&["--include-remainder"]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("04-remainder.map"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Non-planning manifests and wrong phase counts are rejected before output.
    let manifest_path = plan.join("manifest.json");
    let manifest: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    let mut mutated = manifest.clone();
    mutated["planning_only"] = Value::Bool(false);
    fs::write(&manifest_path, serde_json::to_vec(&mutated).unwrap()).unwrap();
    let output = run_cli_owned(&[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("immutable planning manifest"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut mutated = manifest.clone();
    mutated["phases"].as_array_mut().unwrap().pop();
    fs::write(&manifest_path, serde_json::to_vec(&mutated).unwrap()).unwrap();
    let output = run_cli_owned(&[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("exactly four"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dest.exists());
    assert!(!map.exists());
}

fn tiny_jpeg_bytes() -> Vec<u8> {
    let image = image::RgbImage::from_fn(32, 32, |x, y| {
        image::Rgb([(x * 8) as u8, (y * 8) as u8, ((x + y) * 4) as u8])
    });
    let mut out = Vec::new();
    let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 85);
    encoder
        .encode_image(&image::DynamicImage::ImageRgb8(image))
        .unwrap();
    out
}

fn tiny_png_bytes() -> Vec<u8> {
    let image = image::RgbImage::from_pixel(8, 8, image::Rgb([10, 20, 30]));
    let mut out = Vec::new();
    image
        .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
        .unwrap();
    out
}

#[test]
fn photo_forensics_cli_reports_jpeg_heuristics_and_trailing_data() {
    let temp = TestDirectory::new();
    let photo = temp.path().join("photo.jpg");
    let mut bytes = tiny_jpeg_bytes();
    bytes.extend_from_slice(b"PK\x03\x04appended");
    fs::write(&photo, bytes).unwrap();

    let output = run_cli(&["--json", "photo-forensics", photo.to_str().unwrap()]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("photo JSON");
    assert_eq!(value["report"]["format"], "jpeg");
    assert_eq!(value["report"]["width"], 32);
    assert_eq!(value["report"]["trailing_data"]["length"], 12);
    assert_eq!(
        value["report"]["trailing_data"]["recognized_signature"],
        "zip"
    );
    assert!(value["report"]["findings"].as_array().unwrap().len() >= 2);
    assert!(value["report"]["lsb"]["p_value"].as_f64().is_some());

    // A non-image file is rejected with a runtime error.
    let text = temp.path().join("note.txt");
    fs::write(&text, b"plain text").unwrap();
    let output = run_cli(&["photo-forensics", text.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn dedup_cli_reports_duplicates_and_can_move_extra_copies() {
    let temp = TestDirectory::new();
    let root = temp.path().join("recovered");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("a.bin"), b"duplicate payload").unwrap();
    fs::write(root.join("b.bin"), b"duplicate payload").unwrap();
    fs::write(root.join("sub").join("c.bin"), b"duplicate payload").unwrap();
    fs::write(root.join("unique.bin"), b"unique payload").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .args(["--json", "dedup"])
        .arg(&root)
        .arg("--recursive")
        .output()
        .expect("launch dedup");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("dedup JSON");
    assert_eq!(value["report"]["duplicate_files"], 2);
    assert_eq!(
        value["report"]["duplicate_groups"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(value["report"]["reclaimable_bytes"], 34);
    assert!(value["moved"].is_null());

    let duplicates_dir = temp.path().join("duplicates");
    let output = Command::new(env!("CARGO_BIN_EXE_relift"))
        .args(["--json", "dedup"])
        .arg(&root)
        .args(["--recursive", "--move-duplicates"])
        .arg(&duplicates_dir)
        .output()
        .expect("launch dedup move");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("dedup move JSON");
    assert_eq!(value["moved"]["moved_count"], 2);
    assert!(root.join("a.bin").exists());
    assert!(!root.join("b.bin").exists());
    assert!(!root.join("sub").join("c.bin").exists());
    assert!(root.join("unique.bin").exists());
    assert!(duplicates_dir.join("b.bin").exists());
}

#[test]
fn find_format_cli_returns_validator_approved_offsets() {
    let temp = TestDirectory::new();
    let png = tiny_png_bytes();
    let mut container = vec![0u8; 128];
    container.extend_from_slice(&png);
    container.extend_from_slice(&[0xAAu8; 32]);
    let source = temp.path().join("source.dd");
    fs::write(&source, &container).unwrap();

    let output = run_cli(&[
        "--json",
        "find",
        source.to_str().unwrap(),
        "--format",
        "png",
        "--limit",
        "10",
    ]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("find format JSON");
    assert_eq!(value["method"], "validated-signature");
    assert_eq!(value["match_count"], 1);
    assert_eq!(value["matches"][0]["offset"], 128);
    assert_eq!(value["matches"][0]["format"], "png");
    assert_eq!(value["matches"][0]["size"], png.len() as u64);

    // Supplying both a reference file and --format is rejected.
    let reference = temp.path().join("ref.bin");
    fs::write(&reference, b"reference bytes").unwrap();
    let output = run_cli(&[
        "find",
        source.to_str().unwrap(),
        reference.to_str().unwrap(),
        "--format",
        "png",
    ]);
    assert_eq!(output.status.code(), Some(1));
}
