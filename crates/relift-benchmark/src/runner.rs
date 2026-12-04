//! Benchmark Runner: Executes recovery tools on corpus images

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use anyhow::{Context, Result};
use relift_core::candidate::{Candidate, EntryState};
use relift_core::recover::{run_recovery, RecoverOptions};
use relift_core::scan::{run_scan, ScanRequest, ScanProgress};
use relift_core::session::{load_candidates, load_header};
use relift_core::source::FileSource;

use crate::corpus::{CorpusImage, GroundTruthFile, RecoveryState};

/// Configuration for a recovery tool
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ToolConfig {
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub timeout_seconds: u64,
}

impl ToolConfig {
    pub fn relift_cli(relift_path: PathBuf) -> Self {
        Self {
            name: "relift".to_string(),
            command: relift_path.to_string_lossy().to_string(),
            args: vec![],
            env: HashMap::new(),
            timeout_seconds: 3600,
        }
    }

    pub fn photorec(photorec_path: PathBuf) -> Self {
        Self {
            name: "photorec".to_string(),
            command: photorec_path.to_string_lossy().to_string(),
            args: vec![],
            env: HashMap::new(),
            timeout_seconds: 3600,
        }
    }

    pub fn tsk_recover(tsk_path: PathBuf) -> Self {
        Self {
            name: "tsk_recover".to_string(),
            command: tsk_path.to_string_lossy().to_string(),
            args: vec![],
            env: HashMap::new(),
            timeout_seconds: 3600,
        }
    }
}

/// Result of running a tool on a corpus image
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ToolResult {
    pub tool_name: String,
    pub corpus_image_id: String,
    pub success: bool,
    pub duration_ms: u64,
    pub candidates_found: usize,
    pub candidates_recovered: usize,
    pub exact_matches: usize,
    pub partial_matches: usize,
    pub false_positives: usize,
    pub missed_files: usize,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
    /// Per-file recovery details
    pub file_results: Vec<FileRecoveryResult>,
}

/// Per-file recovery result
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FileRecoveryResult {
    pub ground_truth_path: String,
    pub ground_truth_sha256: String,
    pub expected_state: RecoveryState,
    pub recovered: bool,
    pub recovered_sha256: Option<String>,
    pub match_type: MatchType,
    pub output_path: Option<String>,
    pub recovery_size: u64,
    pub notes: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum MatchType {
    Exact,
    Partial,
    FalsePositive,
    Missed,
    MetadataOnly,
}

/// Benchmark runner that executes tools on corpus images
pub struct BenchmarkRunner {
    relift_path: Option<PathBuf>,
    photorec_path: Option<PathBuf>,
    tsk_path: Option<PathBuf>,
    output_dir: PathBuf,
    work_base_dir: PathBuf,
}

impl BenchmarkRunner {
    pub fn new(
        relift_path: Option<PathBuf>,
        photorec_path: Option<PathBuf>,
        tsk_path: Option<PathBuf>,
        output_dir: impl AsRef<Path>,
    ) -> Result<Self> {
        let output_dir = output_dir.as_ref().to_path_buf();
        // Use system temp dir for work directories to avoid same-volume safety checks
        // The temp dir is typically on the system drive (C:), while corpus may be on a different drive
        let work_base_dir = std::env::temp_dir().join("relift-benchmark-work");
        std::fs::create_dir_all(&output_dir).context("create output dir")?;
        std::fs::create_dir_all(&work_base_dir).context("create work base dir")?;

        Ok(Self {
            relift_path,
            photorec_path,
            tsk_path,
            output_dir,
            work_base_dir,
        })
    }

    /// Run Relift on a corpus image using the Rust API directly
    pub fn run_relift_api(&self, corpus: &CorpusImage) -> Result<ToolResult> {
        let start = Instant::now();
        let work_dir = self.work_base_dir.join(&corpus.id);
        // Clean any previous run
        if work_dir.exists() {
            std::fs::remove_dir_all(&work_dir)?;
        }
        std::fs::create_dir_all(&work_dir)?;

        let session_dir = work_dir.join("session");
        let recovery_dir = work_dir.join("recovery");

        // Open source image
        let src = FileSource::open(&corpus.image_path)
            .context("open source image")?;

        // Run scan
        let mut request = ScanRequest::new(&session_dir);
        request.skip_session_safety_check = true; // Benchmark: session on same volume as corpus
        let mut scan_progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut scan_progress)
            .context("run scan")?;

        // Load candidates
        let candidates = load_candidates(&session_dir).context("load candidates")?;
        let deleted_candidates: Vec<&Candidate> = candidates
            .iter()
            .filter(|c| c.state == EntryState::Deleted)
            .collect();

        // Run recovery
        std::fs::create_dir_all(&recovery_dir)?;
        let mut options = RecoverOptions::new(&recovery_dir);
        options.skip_destination_safety_check = true; // Benchmark: destination on same volume as corpus
        let mut recovery_progress = |_p| {};
        let summary = run_recovery(&session_dir, &src, &options, &mut recovery_progress)
            .context("run recovery")?;

        let duration_ms = start.elapsed().as_millis() as u64;

        // Match results against ground truth
        let file_results = self.match_recovery_results(&corpus, &candidates, &summary.results, &recovery_dir);

        let exact_matches = file_results.iter().filter(|r| r.match_type == MatchType::Exact).count();
        let partial_matches = file_results.iter().filter(|r| r.match_type == MatchType::Partial).count();
        let false_positives = file_results.iter().filter(|r| r.match_type == MatchType::FalsePositive).count();
        let missed_files = file_results.iter().filter(|r| r.match_type == MatchType::Missed).count();
        let candidates_recovered = summary.succeeded as usize;

        Ok(ToolResult {
            tool_name: "relift".to_string(),
            corpus_image_id: corpus.id.clone(),
            success: true,
            duration_ms,
            candidates_found: deleted_candidates.len(),
            candidates_recovered,
            exact_matches,
            partial_matches,
            false_positives,
            missed_files,
            stdout: format!("Scan: {} candidates, Recovery: {} succeeded", deleted_candidates.len(), summary.succeeded),
            stderr: summary.warnings.join("\n"),
            error: None,
            file_results,
        })
    }

    /// Run Relift via CLI (for testing CLI parity)
    pub fn run_relift_cli(&self, corpus: &CorpusImage) -> Result<ToolResult> {
        let relift_path = self.relift_path.as_ref()
            .context("Relift CLI path not configured")?;

        let start = Instant::now();
        let work_dir = self.work_base_dir.join(&corpus.id);
        std::fs::create_dir_all(&work_dir)?;

        let session_dir = work_dir.join("session");
        let recovery_dir = work_dir.join("recovery");

        // Scan
        let scan_output = Command::new(relift_path)
            .args([
                "scan",
                corpus.image_path.to_str().unwrap(),
                "--session",
                session_dir.to_str().unwrap(),
                "--mode",
                "deep",
                "--json",
            ])
            .output()
            .context("run relift scan")?;

        if !scan_output.status.success() {
            return Ok(ToolResult {
                tool_name: "relift-cli".to_string(),
                corpus_image_id: corpus.id.clone(),
                success: false,
                duration_ms: start.elapsed().as_millis() as u64,
                candidates_found: 0,
                candidates_recovered: 0,
                exact_matches: 0,
                partial_matches: 0,
                false_positives: 0,
                missed_files: corpus.ground_truth.len(),
                stdout: String::from_utf8_lossy(&scan_output.stdout).to_string(),
                stderr: String::from_utf8_lossy(&scan_output.stderr).to_string(),
                error: Some("scan failed".to_string()),
                file_results: vec![],
            });
        }

        // Recover
        let recover_output = Command::new(relift_path)
            .args([
                "recover",
                session_dir.to_str().unwrap(),
                "--dest",
                recovery_dir.to_str().unwrap(),
                "--json",
            ])
            .output()
            .context("run relift recover")?;

        let duration_ms = start.elapsed().as_millis() as u64;

        // Parse JSON output and match results
        // (simplified - in practice would parse the JSON)
        let file_results = vec![];

        Ok(ToolResult {
            tool_name: "relift-cli".to_string(),
            corpus_image_id: corpus.id.clone(),
            success: recover_output.status.success(),
            duration_ms,
            candidates_found: 0, // Would parse from scan JSON
            candidates_recovered: 0, // Would parse from recover JSON
            exact_matches: 0,
            partial_matches: 0,
            false_positives: 0,
            missed_files: corpus.ground_truth.len(),
            stdout: String::from_utf8_lossy(&recover_output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&recover_output.stderr).to_string(),
            error: if recover_output.status.success() { None } else { Some("recover failed".to_string()) },
            file_results,
        })
    }

    /// Run PhotoRec on a corpus image (requires PhotoRec installed)
    pub fn run_photorec(&self, corpus: &CorpusImage) -> Result<ToolResult> {
        let photorec_path = self.photorec_path.as_ref()
            .context("PhotoRec path not configured")?;

        let start = Instant::now();
        let work_dir = self.work_base_dir.join(&corpus.id).join("photorec");
        std::fs::create_dir_all(&work_dir)?;

        // PhotoRec doesn't have a simple CLI for automation
        // This is a placeholder - real implementation would use photorec's batch mode
        let output = Command::new(photorec_path)
            .args([
                "/log",
                "/cmd",
                corpus.image_path.to_str().unwrap(),
                "options,paranoid,keep_corrupted_file_no",
                "fileopt,everything,disable",
                "fileopt,jpg,enable",
                "fileopt,png,enable",
                "fileopt,pdf,enable",
                "search",
            ])
            .current_dir(&work_dir)
            .output()
            .context("run photorec")?;

        let duration_ms = start.elapsed().as_millis() as u64;

        Ok(ToolResult {
            tool_name: "photorec".to_string(),
            corpus_image_id: corpus.id.clone(),
            success: output.status.success(),
            duration_ms,
            candidates_found: 0,
            candidates_recovered: 0,
            exact_matches: 0,
            partial_matches: 0,
            false_positives: 0,
            missed_files: corpus.ground_truth.len(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            error: if output.status.success() { None } else { Some("photorec failed".to_string()) },
            file_results: vec![],
        })
    }

    /// Run TSK recover (The Sleuth Kit)
    pub fn run_tsk_recover(&self, corpus: &CorpusImage) -> Result<ToolResult> {
        let tsk_path = self.tsk_path.as_ref()
            .context("tsk_recover path not configured")?;

        let start = Instant::now();
        let work_dir = self.work_base_dir.join(&corpus.id).join("tsk");
        std::fs::create_dir_all(&work_dir)?;

        let output = Command::new(tsk_path)
            .args([
                "-a", // recover all
                "-e", // extract
                corpus.image_path.to_str().unwrap(),
                work_dir.to_str().unwrap(),
            ])
            .output()
            .context("run tsk_recover")?;

        let duration_ms = start.elapsed().as_millis() as u64;

        Ok(ToolResult {
            tool_name: "tsk_recover".to_string(),
            corpus_image_id: corpus.id.clone(),
            success: output.status.success(),
            duration_ms,
            candidates_found: 0,
            candidates_recovered: 0,
            exact_matches: 0,
            partial_matches: 0,
            false_positives: 0,
            missed_files: corpus.ground_truth.len(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            error: if output.status.success() { None } else { Some("tsk_recover failed".to_string()) },
            file_results: vec![],
        })
    }

    /// Run all configured tools on a corpus image
    pub fn run_all_tools(&self, corpus: &CorpusImage) -> Result<Vec<ToolResult>> {
        let mut results = Vec::new();

        // Always run Relift via API (most accurate)
        results.push(self.run_relift_api(corpus)?);

        // Run CLI version if configured
        if self.relift_path.is_some() {
            results.push(self.run_relift_cli(corpus)?);
        }

        // Run PhotoRec if configured
        if self.photorec_path.is_some() {
            results.push(self.run_photorec(corpus)?);
        }

        // Run TSK if configured
        if self.tsk_path.is_some() {
            results.push(self.run_tsk_recover(corpus)?);
        }

        Ok(results)
    }

    /// Match recovery results against ground truth
    fn match_recovery_results(
        &self,
        corpus: &CorpusImage,
        candidates: &[Candidate],
        recovery_results: &[relift_core::recover::RecoveredFile],
        recovery_dir: &Path,
    ) -> Vec<FileRecoveryResult> {
        let mut file_results = Vec::new();
        let mut matched_gt = std::collections::HashSet::new();

        // Normalize path for matching (strip leading slashes)
        fn normalize_path(path: &str) -> String {
            path.trim_start_matches('/').to_string()
        }

        // Index ground truth by normalized path
        let gt_by_path: HashMap<_, _> = corpus.ground_truth
            .iter()
            .map(|g| (normalize_path(&g.path), g))
            .collect();

        // Index recovery results by normalized path
        let recovery_by_path: HashMap<_, _> = recovery_results
            .iter()
            .map(|r| (normalize_path(&r.original_path), r))
            .collect();

        // Check each ground truth file
        for gt in &corpus.ground_truth {
            let gt_norm = normalize_path(&gt.path);
            let recovered_file = recovery_by_path.get(&gt_norm);

            if let Some(rf) = recovered_file {
                matched_gt.insert(gt.path.as_str());

                let (match_type, recovered_sha256, notes) = if rf.status == relift_core::recover::RecoveryStatus::Recovered {
                    if let Some(output_path) = &rf.output_path {
                        let path = recovery_dir.join(output_path);
                        if path.exists() {
                            let bytes = std::fs::read(&path).unwrap_or_default();
                            let sha256 = relift_core::hash::hash_bytes_with(relift_core::hash::HashAlgorithm::Sha256, &bytes);
                            if sha256 == gt.expected_sha256 {
                                (MatchType::Exact, Some(sha256), "Byte-exact match".to_string())
                            } else {
                                (MatchType::Partial, Some(sha256), "Content differs from ground truth".to_string())
                            }
                        } else {
                            (MatchType::Missed, None, "Output file not found".to_string())
                        }
                    } else {
                        (MatchType::Missed, None, "No output path recorded".to_string())
                    }
                } else if rf.status == relift_core::recover::RecoveryStatus::Partial {
                    if let Some(output_path) = &rf.output_path {
                        let path = recovery_dir.join(output_path);
                        if path.exists() {
                            let bytes = std::fs::read(&path).unwrap_or_default();
                            let sha256 = relift_core::hash::hash_bytes_with(relift_core::hash::HashAlgorithm::Sha256, &bytes);
                            (MatchType::Partial, Some(sha256), "Partial recovery".to_string())
                        } else {
                            (MatchType::Partial, None, "Partial status but no output".to_string())
                        }
                    } else {
                        (MatchType::Partial, None, "Partial status".to_string())
                    }
                } else {
                    (MatchType::Missed, None, format!("Recovery status: {:?}", rf.status))
                };

                file_results.push(FileRecoveryResult {
                    ground_truth_path: gt.path.clone(),
                    ground_truth_sha256: gt.expected_sha256.clone(),
                    expected_state: gt.recovery_state,
                    recovered: matches!(match_type, MatchType::Exact | MatchType::Partial),
                    recovered_sha256,
                    match_type,
                    output_path: rf.output_path.clone(),
                    recovery_size: rf.bytes_written,
                    notes,
                });
            } else {
                // Not recovered at all
                file_results.push(FileRecoveryResult {
                    ground_truth_path: gt.path.clone(),
                    ground_truth_sha256: gt.expected_sha256.clone(),
                    expected_state: gt.recovery_state,
                    recovered: false,
                    recovered_sha256: None,
                    match_type: MatchType::Missed,
                    output_path: None,
                    recovery_size: 0,
                    notes: "No candidate found or not recovered".to_string(),
                });
            }
        }

        // Check for false positives (recovered files not in ground truth)
        for rf in recovery_results {
            let rf_norm = normalize_path(&rf.original_path);
            if !gt_by_path.contains_key(&rf_norm) {
                let (match_type, recovered_sha256, notes) = if rf.status == relift_core::recover::RecoveryStatus::Recovered {
                    if let Some(output_path) = &rf.output_path {
                        let path = recovery_dir.join(output_path);
                        if path.exists() {
                            let bytes = std::fs::read(&path).unwrap_or_default();
                            let sha256 = relift_core::hash::hash_bytes_with(relift_core::hash::HashAlgorithm::Sha256, &bytes);
                            (MatchType::FalsePositive, Some(sha256), "Recovered file not in ground truth".to_string())
                        } else {
                            (MatchType::FalsePositive, None, "No output path".to_string())
                        }
                    } else {
                        (MatchType::FalsePositive, None, "No output path".to_string())
                    }
                } else {
                    (MatchType::FalsePositive, None, format!("Status: {:?}", rf.status))
                };

                file_results.push(FileRecoveryResult {
                    ground_truth_path: rf.original_path.clone(),
                    ground_truth_sha256: String::new(),
                    expected_state: RecoveryState::Unknown,
                    recovered: true,
                    recovered_sha256,
                    match_type,
                    output_path: rf.output_path.clone(),
                    recovery_size: rf.bytes_written,
                    notes,
                });
            }
        }

        file_results
    }
}