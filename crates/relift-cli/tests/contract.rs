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
    assert!(help.contains("--carve"), "partitions-scan help was:\n{help}");

    // --deep without --session is a usage error (exit code 2).
    let temp = TestDirectory::new();
    let src = temp.path().join("disk.img");
    fs::write(&src, vec![0u8; 4096]).unwrap();
    let output = run_cli(&["partitions-scan", src.to_str().unwrap(), "--deep"]);
    assert_eq!(output.status.code(), Some(2));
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
    let output = run_cli(&[
        "artifacts",
        src.to_str().unwrap(),
        "--type",
        "not-a-kind",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("unknown artifact kind"), "stderr was:\n{err}");
}
