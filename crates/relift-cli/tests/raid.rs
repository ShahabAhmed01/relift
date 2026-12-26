//! Contract tests for the `relift raid` command surface.
//!
//! These exercise the CLI end to end against testkit-generated md RAID
//! fixtures: detection, assembly geometry, destination separation, and the
//! create-new imaging contract.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use relift_testkit::raid::{raid_fixture, RaidFixtureSpec};

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("relift-cli-raid-{}-{serial}", std::process::id()));
        std::fs::create_dir(&path).expect("create unique RAID contract test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_relift"))
        .args(args)
        .output()
        .expect("launch relift CLI")
}

fn write_fixture_members(temp: &TestDirectory, tag: &str) -> Vec<PathBuf> {
    let chunk = 4096u64;
    let f1: Vec<u8> = (0..5 * chunk as usize + 100)
        .map(|i| (i % 251) as u8)
        .collect();
    let f2: Vec<u8> = (0..chunk as usize)
        .map(|i| (i % 199) as u8 ^ 0x80)
        .collect();
    let spec = RaidFixtureSpec {
        level: 5,
        layout: 2,
        disks: 4,
        chunk_bytes: chunk,
        data_offset_sectors: 8,
    };
    let fx = raid_fixture(&spec, &[("f1.bin", &f1), ("f2.bin", &f2)]);
    fx.members
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let p = temp.path().join(format!("{tag}_{i}.img"));
            std::fs::write(&p, m).unwrap();
            p
        })
        .collect()
}

fn member_args(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect()
}

#[test]
fn raid_detect_reports_every_superblock() {
    let temp = TestDirectory::new();
    let paths = write_fixture_members(&temp, "det");
    let mut args: Vec<String> = vec!["--json".into(), "raid".into(), "detect".into()];
    args.extend(member_args(&paths));
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let output = run_cli(&refs);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("detect JSON");
    assert_eq!(value["superblock_count"], 4);
    assert_eq!(value["superblocks"][0]["level"], "Raid5");
    assert_eq!(value["superblocks"][0]["raid_disks"], 4);
    assert_eq!(value["superblocks"][0]["chunk_bytes"], 4096);
}

#[test]
fn raid_assemble_reports_geometry_and_slot_mapping() {
    let temp = TestDirectory::new();
    let paths = write_fixture_members(&temp, "asm");
    let mut args: Vec<String> = vec!["--json".into(), "raid".into(), "assemble".into()];
    args.extend(member_args(&paths));
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let output = run_cli(&refs);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("assemble JSON");
    assert_eq!(value["action"], "Assemble");
    assert_eq!(value["level"], "Raid5");
    assert_eq!(value["layout"], 2);
    assert_eq!(value["raid_disks"], 4);
    assert_eq!(value["chunk_bytes"], 4096);
    // f1 (20580 B) + f2 (4096 B) = 24676 B -> 7 chunks over 3 data disks
    // -> 3 stripes -> 3*4096*3 bytes of array geometry.
    assert_eq!(value["array_len"], 3 * 4096 * 3);
    assert!(value["members"].as_array().unwrap().len() == 4);
    assert_eq!(value["rebuilt_chunks"], 0);
    assert_eq!(value["rebuild_failures"], 0);
    assert!(value["failures"].as_array().unwrap().is_empty());
}

#[test]
fn raid_image_refuses_same_volume_destination_and_creates_nothing() {
    let temp = TestDirectory::new();
    let paths = write_fixture_members(&temp, "img");
    let dest = temp.path().join("raid-array.img");
    let mut args: Vec<String> = vec!["raid".into(), "image".into()];
    args.extend(member_args(&paths));
    args.push("--dest".to_string());
    args.push(dest.to_string_lossy().to_string());
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let output = run_cli(&refs);
    // Members and destination share one volume in the test environment, so
    // destination separation must refuse (exit 3 = UNSAFE) and leave no
    // output behind.
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not separated") || stderr.to_lowercase().contains("volume"),
        "stderr: {stderr}"
    );
    assert!(!dest.exists());
}

#[test]
fn raid_image_refuses_to_overwrite_existing_destination() {
    let temp = TestDirectory::new();
    let paths = write_fixture_members(&temp, "owr");
    let dest = temp.path().join("raid-array.img");
    std::fs::write(&dest, b"existing").unwrap();
    let mut args: Vec<String> = vec!["raid".into(), "image".into()];
    args.extend(member_args(&paths));
    args.push("--dest".to_string());
    args.push(dest.to_string_lossy().to_string());
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let output = run_cli(&refs);
    // Either the destination-separation check or the create-new refusal
    // fires; both are safe outcomes and neither may touch the existing file.
    assert!(
        output.status.code() == Some(3) || output.status.code() == Some(1),
        "{output:?}"
    );
    assert_eq!(std::fs::read(&dest).unwrap(), b"existing");
}

#[test]
fn raid_blind_assemble_needs_layout_for_raid10() {
    let temp = TestDirectory::new();
    let m0 = temp.path().join("blind0.img");
    let m1 = temp.path().join("blind1.img");
    std::fs::write(&m0, vec![0u8; 64 * 1024]).unwrap();
    std::fs::write(&m1, vec![0u8; 64 * 1024]).unwrap();
    // Blind RAID10 without a layout: near_copies would be 0 -> fail closed.
    let output = run_cli(&[
        "raid",
        "assemble",
        "--blind",
        "--level",
        "10",
        &m0.to_string_lossy(),
        &m1.to_string_lossy(),
    ]);
    assert_ne!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("near_copies") || stderr.contains("RAID10"),
        "stderr: {stderr}"
    );
}

#[test]
fn raid_raw_members_are_refused_with_guidance() {
    #[cfg(windows)]
    let raw = r"\\.\PhysicalDrive2147483647";
    #[cfg(not(windows))]
    let raw = "/dev/relift-contract-device-that-does-not-exist";
    let output = run_cli(&["raid", "assemble", raw]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("raw RAID members"), "stderr: {stderr}");
}
