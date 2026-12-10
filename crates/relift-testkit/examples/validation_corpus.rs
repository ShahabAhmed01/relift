//! Real-media-style validation corpus runner.
//!
//! Builds deterministic disk images for FAT32, exFAT, NTFS, and ext4 with known
//! deleted files (ground truth), runs Relift's scan + recover against each
//! image, and measures precision / recall / F1 per filesystem and scenario.
//!
//! This directly addresses the S-tier audit's dominant risk: no representative
//! real-media corpus or published precision/recall evidence.
//!
//! Usage:
//!   cargo run -p relift-testkit --example validation_corpus -- /path/to/relift [output-dir]
//!
//! The relift binary must be built first (cargo build --release -p relift-cli).
//!
//! Relift's destination-safety check requires session and recovery output to
//! be on a different storage volume than the source image. On multi-volume
//! hosts, pass a second argument pointing to a directory on a separate
//! volume (e.g. a different mount point or drive letter). On single-volume
//! hosts, all scenarios will be skipped with a clear message.
//!
//! Example (Linux, separate volume):
//!   cargo run -p relift-testkit --example validation_corpus -- \
//!     ../target/release/relift /mnt/other-volume/relift-validation-output
//!
//! NOTE: Relift enforces destination safety — session and recovery output must
//! be on a different storage volume than the source image. On a single-volume
//! dev machine this check will refuse (exit code 3). That is the safety feature
//! working as designed; run this runner on a machine with separate source and
//! destination volumes for full results.

use relift_testkit::validation::{measure, CandidateInfo, GroundTruthFile, ValidationResult};
use relift_testkit::FixtureFile;
use relift_testkit::{exfat_image, ext4_image, fat32_image, ntfs_image};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// One filesystem scenario result.
#[derive(Debug, Clone)]
struct ScenarioResult {
    filesystem: String,
    scenario: String,
    result: Option<ValidationResult>,
    skip_reason: Option<String>,
}

/// Extract ground truth deleted files from a fixture.
fn ground_truth_from_fixture(files: &[FixtureFile]) -> Vec<GroundTruthFile> {
    let mut out = Vec::new();
    for f in files {
        if f.deleted {
            out.push(GroundTruthFile {
                path: f.path.clone(),
                expected_bytes: f.data.clone(),
                expected_sha256: f.sha256.clone(),
                fully_recoverable: f.chain_retained,
            });
        }
    }
    out
}

/// Write fixture bytes to a temp file and return the path.
fn write_image(fixture: &[u8], dir: &Path, name: &str) -> anyhow::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let path = dir.join(name);
    fs::write(&path, fixture)?;
    Ok(path)
}

/// Run `relift scan` and create the session directory.
/// Returns `Ok(Some(()))` on success, `Ok(None)` if Relift refused (e.g.
/// destination-safety on same volume), `Err` on other failures.
fn run_scan(relift: &Path, image: &Path, session: &Path) -> anyhow::Result<Option<()>> {
    let status = Command::new(relift)
        .args([
            "scan",
            image.to_str().unwrap(),
            "--session",
            session.to_str().unwrap(),
            "--mode",
            "deep",
            "--carve",
            "--fragmented",
            "--json",
        ])
        .status()?;
    match status.code() {
        Some(3) => Ok(None), // UNSAFE destination — expected on single-volume hosts
        Some(code) if !status.success() => {
            Err(anyhow::anyhow!("relift scan failed with exit code {code}"))
        }
        _ => Ok(Some(())),
    }
}

/// Parse candidates from a session's candidates.jsonl.
fn load_candidates(session: &Path) -> anyhow::Result<Vec<CandidateInfo>> {
    let path = session.join("candidates.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(line)?;
        let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
        let path = v
            .get("path")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let state = match v.get("state").and_then(|x| x.as_str()).unwrap_or("deleted") {
            "deleted" => relift_testkit::validation::EntryState::Deleted,
            "live" => relift_testkit::validation::EntryState::Live,
            _ => relift_testkit::validation::EntryState::Deleted,
        };
        out.push(CandidateInfo { id, path, state });
    }
    Ok(out)
}

/// Run `relift recover` and return recovered files keyed by candidate id -> bytes.
/// Returns `Ok(None)` if Relift refused (e.g. destination-safety).
fn run_recover(
    relift: &Path,
    session: &Path,
    dest: &Path,
) -> anyhow::Result<Option<HashMap<u64, Vec<u8>>>> {
    let status = Command::new(relift)
        .args([
            "recover",
            session.to_str().unwrap(),
            "--dest",
            dest.to_str().unwrap(),
            "--json",
        ])
        .status()?;
    match status.code() {
        Some(3) => return Ok(None),
        Some(code) if !status.success() => {
            return Err(anyhow::anyhow!(
                "relift recover failed with exit code {code}"
            ));
        }
        _ => {}
    }
    let output = Command::new(relift)
        .args([
            "recover",
            session.to_str().unwrap(),
            "--dest",
            dest.to_str().unwrap(),
            "--json",
            "--dry-run",
        ])
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let summary: serde_json::Value = serde_json::from_str(&text)?;
    let mut recovered = HashMap::new();
    if let Some(results) = summary.get("results").and_then(|x| x.as_array()) {
        for r in results {
            let id = r.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
            let output_path = r.get("output_path").and_then(|x| x.as_str());
            let status = r.get("status").and_then(|x| x.as_str()).unwrap_or("");
            if status == "Recovered" || status == "Partial" {
                if let Some(op) = output_path {
                    if let Ok(bytes) = fs::read(op) {
                        recovered.insert(id, bytes);
                    }
                }
            }
        }
    }
    Ok(Some(recovered))
}

fn run_scenario(
    relift: &Path,
    image_dir: &Path,
    output_dir: &Path,
    name: &str,
    filesystem: &str,
    scenario: &str,
    image_bytes: &[u8],
    files: &[FixtureFile],
) -> anyhow::Result<ScenarioResult> {
    let img = write_image(image_bytes, image_dir, &format!("{name}.img"))?;
    let session = output_dir.join(format!("{name}-session"));
    let dest = output_dir.join(format!("{name}-recovered"));

    let scan_ok = run_scan(relift, &img, &session)?;
    if scan_ok.is_none() {
        return Ok(ScenarioResult {
            filesystem: filesystem.to_string(),
            scenario: scenario.to_string(),
            result: None,
            skip_reason: Some(
                "destination-safety refused (image and session on same volume; use separate volumes)".into(),
            ),
        });
    }
    let candidates = load_candidates(&session)?;
    let recovered = run_recover(relift, &session, &dest)?;
    let recovered = match recovered {
        Some(r) => r,
        None => {
            return Ok(ScenarioResult {
                filesystem: filesystem.to_string(),
                scenario: scenario.to_string(),
                result: None,
                skip_reason: Some(
                    "destination-safety refused (image and dest on same volume; use separate volumes)"
                        .into(),
                ),
            });
        }
    };
    let gt = ground_truth_from_fixture(files);
    let result = measure(scenario, &gt, &candidates, &recovered);
    Ok(ScenarioResult {
        filesystem: filesystem.to_string(),
        scenario: scenario.to_string(),
        result: Some(result),
        skip_reason: None,
    })
}

fn main() -> anyhow::Result<()> {
    let relift = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("../target/release/relift"));
    if !relift.exists() {
        anyhow::bail!(
            "relift binary not found at {}. Build it first: cargo build --release -p relift-cli",
            relift.display()
        );
    }

    let tmp = env::temp_dir().join("relift-validation");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;

    let mut scenarios: Vec<ScenarioResult> = Vec::new();

    let image_dir = env::temp_dir().join("relift-validation-images");
    let _ = fs::remove_dir_all(&image_dir);
    fs::create_dir_all(&image_dir)?;

    // Output directory: separate from images when possible (Relift's
    // destination-safety requires session+dest on a different volume from
    // the source image). Accept --output-dir to override.
    let output_dir = env::args()
        .nth(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| image_dir.join("output"));
    fs::create_dir_all(&output_dir)?;

    // FAT32
    scenarios.push(run_scenario(
        &relift,
        &image_dir,
        &output_dir,
        "fat32",
        "FAT32",
        "deleted-files",
        fat32_image().image(),
        &fat32_image().files,
    )?);

    // exFAT
    scenarios.push(run_scenario(
        &relift,
        &image_dir,
        &output_dir,
        "exfat",
        "exFAT",
        "deleted-files",
        exfat_image().image(),
        &exfat_image().files,
    )?);

    // NTFS
    scenarios.push(run_scenario(
        &relift,
        &image_dir,
        &output_dir,
        "ntfs",
        "NTFS",
        "deleted-files",
        ntfs_image().image(),
        &ntfs_image().files,
    )?);

    // ext4
    scenarios.push(run_scenario(
        &relift,
        &image_dir,
        &output_dir,
        "ext4",
        "ext4",
        "deleted-files",
        ext4_image().image(),
        &ext4_image().files,
    )?);

    // Print report
    println!("# Relift Validation Corpus Results\n");
    println!("Generated from deterministic synthetic disk images with known ground truth.");
    println!("Precision = byte-exact recoveries / candidates emitted");
    println!("Recall = ground-truth files recovered / total ground-truth files\n");
    println!(
        "| Filesystem | Scenario | Ground Truth | Recovered | Exact | False Positives | Precision | Recall | F1 | Status |"
    );
    println!("|------------|----------|--------------|-----------|-------|-----------------|-----------|--------|----|--------|");
    for s in &scenarios {
        match &s.result {
            Some(r) => {
                let f1 = if r.precision + r.recall > 0.0 {
                    2.0 * r.precision * r.recall / (r.precision + r.recall)
                } else {
                    0.0
                };
                println!(
                    "| {} | {} | {} | {} | {} | {} | {}% | {}% | {:.1}% | ok |",
                    s.filesystem,
                    s.scenario,
                    r.total_ground_truth,
                    r.recovered_count,
                    r.exact_count,
                    r.false_positive_count,
                    r.precision_pct(),
                    r.recall_pct(),
                    f1 * 100.0
                );
            }
            None => {
                println!(
                    "| {} | {} | - | - | - | - | - | - | - | skipped ({}) |",
                    s.filesystem,
                    s.scenario,
                    s.skip_reason.as_deref().unwrap_or("unknown")
                );
            }
        }
    }

    // Overall (only count non-skipped)
    let measured: Vec<&ValidationResult> =
        scenarios.iter().filter_map(|s| s.result.as_ref()).collect();
    let total_gt: usize = measured.iter().map(|r| r.total_ground_truth).sum();
    let total_rec: usize = measured.iter().map(|r| r.recovered_count).sum();
    let total_exact: usize = measured.iter().map(|r| r.exact_count).sum();
    let total_fp: usize = measured.iter().map(|r| r.false_positive_count).sum();
    let total_cand: usize = measured.iter().map(|r| r.candidates_emitted).sum();
    let overall_precision = if total_cand > 0 {
        total_exact as f64 / total_cand as f64
    } else {
        0.0
    };
    let overall_recall = if total_gt > 0 {
        total_rec as f64 / total_gt as f64
    } else {
        0.0
    };
    let overall_f1 = if overall_precision + overall_recall > 0.0 {
        2.0 * overall_precision * overall_recall / (overall_precision + overall_recall)
    } else {
        0.0
    };

    let skipped = scenarios.iter().filter(|s| s.result.is_none()).count();

    println!("\n## Overall");
    println!("| Metric | Value |");
    println!("|--------|-------|");
    println!("| Scenarios measured | {} |", measured.len());
    println!("| Scenarios skipped | {} |", skipped);
    println!("| Ground-truth files | {} |", total_gt);
    println!("| Recovered | {} |", total_rec);
    println!("| Byte-exact | {} |", total_exact);
    println!("| False positives | {} |", total_fp);
    println!("| Candidates emitted | {} |", total_cand);
    println!("| Precision | {:.1}% |", overall_precision * 100.0);
    println!("| Recall | {:.1}% |", overall_recall * 100.0);
    println!("| F1 | {:.1}% |", overall_f1 * 100.0);

    if skipped > 0 {
        println!("\nNote: {skipped} scenario(s) were skipped because Relift's destination-safety");
        println!("check refuses session/recovery output on the same volume as the image. Run on");
        println!("a machine with separate source and destination volumes for full results.");
    }

    // Write report to file
    let mut report = String::new();
    report.push_str("# Relift Validation Corpus Report\n\n");
    report.push_str(&format!(
        "Generated at unix timestamp {}\n\n",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    ));
    report.push_str("Precision = byte-exact recoveries / candidates emitted\n");
    report.push_str("Recall = ground-truth files recovered / total ground-truth files\n\n");
    report.push_str(
        "| Filesystem | Scenario | Ground Truth | Recovered | Exact | False Positives | Precision | Recall | F1 | Status |\n",
    );
    report.push_str(
        "|------------|----------|--------------|-----------|-------|-----------------|-----------|--------|----|--------|\n",
    );
    for s in &scenarios {
        match &s.result {
            Some(r) => {
                let f1 = if r.precision + r.recall > 0.0 {
                    2.0 * r.precision * r.recall / (r.precision + r.recall)
                } else {
                    0.0
                };
                report.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} | {}% | {}% | {:.1}% | ok |\n",
                    s.filesystem,
                    s.scenario,
                    r.total_ground_truth,
                    r.recovered_count,
                    r.exact_count,
                    r.false_positive_count,
                    r.precision_pct(),
                    r.recall_pct(),
                    f1 * 100.0
                ));
            }
            None => {
                report.push_str(&format!(
                    "| {} | {} | - | - | - | - | - | - | - | skipped ({}) |\n",
                    s.filesystem,
                    s.scenario,
                    s.skip_reason.as_deref().unwrap_or("unknown")
                ));
            }
        }
    }
    report.push_str("\n## Overall\n");
    report.push_str("| Metric | Value |\n|--------|-------|\n");
    report.push_str(&format!("| Scenarios measured | {} |\n", measured.len()));
    report.push_str(&format!("| Scenarios skipped | {} |\n", skipped));
    report.push_str(&format!("| Ground-truth files | {} |\n", total_gt));
    report.push_str(&format!("| Recovered | {} |\n", total_rec));
    report.push_str(&format!("| Byte-exact | {} |\n", total_exact));
    report.push_str(&format!("| False positives | {} |\n", total_fp));
    report.push_str(&format!("| Candidates emitted | {} |\n", total_cand));
    report.push_str(&format!(
        "| Precision | {:.1}% |\n",
        overall_precision * 100.0
    ));
    report.push_str(&format!("| Recall | {:.1}% |\n", overall_recall * 100.0));
    report.push_str(&format!("| F1 | {:.1}% |\n", overall_f1 * 100.0));

    let report_path = tmp.join("validation_report.md");
    fs::write(&report_path, &report)?;
    println!("\nReport written to {}", report_path.display());

    Ok(())
}
