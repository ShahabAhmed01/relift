//! Recovery-tool execution and byte-exact ground-truth matching.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use anyhow::{bail, Context, Result};
use relift_core::candidate::EntryState;
use relift_core::content::{read_candidate_range, MAX_RANGE_READ};
use relift_core::fs::{probe, scan_metadata, FsScanOptions, FsSummary, VecSink, VolumeRef};
use relift_core::hash::{hash_bytes, hash_file};
use relift_core::session::load_candidates;
use relift_core::source::{BufferSource, ReadOnlySource};
use walkdir::WalkDir;

use crate::corpus::{CorpusImage, GroundTruthFile, RecoveryState};
use crate::process::{run_bounded, BoundedOutput};

const MAX_OUTPUT_FILES: usize = 100_000;
const MAX_TOTAL_OUTPUT_BYTES: u64 = 1024 * 1024 * 1024;

fn photorec_command(executable: &Path, image: &Path, output_dir: &Path) -> Command {
    let mut command = Command::new(executable);
    command
        .arg("/log")
        .arg("/d")
        .arg(output_dir)
        .arg("/cmd")
        .arg(image)
        // PhotoRec parses everything after the source as one comma-separated
        // command sequence; separate arguments are treated as device paths.
        .arg("partition_none,options,paranoid,keep_corrupted_file_no,fileopt,everything,enable,search");
    command
}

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
            name: "relift".into(),
            command: relift_path.to_string_lossy().into_owned(),
            args: Vec::new(),
            env: HashMap::new(),
            timeout_seconds: 3600,
        }
    }

    pub fn photorec(photorec_path: PathBuf) -> Self {
        Self {
            name: "photorec".into(),
            command: photorec_path.to_string_lossy().into_owned(),
            args: Vec::new(),
            env: HashMap::new(),
            timeout_seconds: 3600,
        }
    }

    pub fn tsk_recover(tsk_path: PathBuf) -> Self {
        Self {
            name: "tsk_recover".into(),
            command: tsk_path.to_string_lossy().into_owned(),
            args: Vec::new(),
            env: HashMap::new(),
            timeout_seconds: 3600,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ToolResult {
    pub tool_name: String,
    pub corpus_image_id: String,
    /// Whether the tool completed its workflow. This is not a recovery-rate
    /// claim; per-file outcomes are recorded separately.
    pub success: bool,
    /// Whether the configured per-process wall-clock deadline expired. Old
    /// result files deserialize as `false` because they predate timeouts.
    #[serde(default)]
    pub timed_out: bool,
    pub duration_ms: u64,
    pub candidates_found: usize,
    pub candidates_recovered: usize,
    pub exact_matches: usize,
    pub partial_matches: usize,
    pub unusable_matches: usize,
    pub false_positives: usize,
    pub missed_files: usize,
    pub duplicate_matches: usize,
    pub correctly_unrecovered: usize,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
    pub file_results: Vec<FileRecoveryResult>,
}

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
    /// Complete SHA-256 match against an original file.
    Exact,
    /// A non-empty strict prefix of the original file.
    Partial,
    /// Same file identity was emitted, but the content contains no usable
    /// original bytes (for example, a zero-filled output for trimmed media).
    Unusable,
    /// Output does not establish any unmatched original file.
    FalsePositive,
    /// No output was associated with recoverable ground truth.
    Missed,
    /// A name/metadata record had no locatable content.
    MetadataOnly,
    /// Another copy of an already matched original; not a false positive.
    Duplicate,
    /// No original bytes were recovered for a deliberately unrecoverable file.
    CorrectlyUnrecovered,
}

pub struct BenchmarkRunner {
    relift_path: Option<PathBuf>,
    photorec_path: Option<PathBuf>,
    tsk_path: Option<PathBuf>,
    work_base_dir: PathBuf,
}

#[derive(Debug)]
struct OutputFile {
    path: String,
    bytes: Vec<u8>,
    sha256: String,
    locatable: bool,
}

impl OutputFile {
    fn new(path: String, bytes: Vec<u8>, locatable: bool) -> Self {
        let sha256 = hash_bytes(&bytes);
        Self {
            path,
            bytes,
            sha256,
            locatable,
        }
    }
}

impl BenchmarkRunner {
    pub fn new(
        relift_path: Option<PathBuf>,
        photorec_path: Option<PathBuf>,
        tsk_path: Option<PathBuf>,
        output_dir: impl AsRef<Path>,
    ) -> Result<Self> {
        fs::create_dir_all(output_dir.as_ref()).context("create output dir")?;
        let work_base_dir = std::env::var_os("RELIFT_BENCHMARK_WORK_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("relift-benchmark-work"));
        fs::create_dir_all(&work_base_dir).context("create work base dir")?;
        Ok(Self {
            relift_path,
            photorec_path,
            tsk_path,
            work_base_dir,
        })
    }

    /// Scan a read-only memory source and compare bounded candidate content.
    /// No session, recovery output, or safety-check bypass is needed.
    ///
    /// This is the fast in-process path, not a substitute for
    /// [`Self::run_relift_cli`]. It must still mirror the production metadata
    /// gate: parsers quarantined by `FsKind::metadata_supported` must not
    /// contribute candidates to a result labeled `relift`.
    pub fn run_relift_api(&self, corpus: &CorpusImage) -> Result<ToolResult> {
        let start = Instant::now();
        let image = fs::read(&corpus.image_path).context("read source image")?;
        if hash_bytes(&image) != corpus.image_sha256 {
            bail!("source image hash differs from its corpus manifest");
        }
        let source = BufferSource::new(image);
        let volume = VolumeRef::new(0, source.len());
        let mut sink = VecSink::default();
        let summary = match probe(&source, &volume) {
            Some(info) if info.kind.metadata_supported() => {
                scan_metadata(&source, &volume, &FsScanOptions::default(), &mut sink)
                    .context("scan synthetic image")?
            }
            Some(info) => FsSummary {
                kind: Some(info.kind),
                label: info.label,
                warnings: vec![format!(
                    "{} is identified, but its experimental metadata parser is disabled pending real-format conformance validation",
                    info.kind.as_str()
                )],
                ..Default::default()
            },
            None => FsSummary {
                warnings: vec![
                    "no known filesystem signature at offset 0x0; metadata recovery skipped"
                        .into(),
                ],
                ..Default::default()
            },
        };

        let deleted: Vec<_> = sink
            .items
            .iter()
            .filter(|candidate| candidate.state == EntryState::Deleted)
            .collect();
        let mut outputs = Vec::new();
        for candidate in &deleted {
            if candidate.size > MAX_RANGE_READ {
                bail!(
                    "candidate {} exceeds the benchmark's {}-byte comparison cap",
                    candidate.display_path(),
                    MAX_RANGE_READ
                );
            }
            match read_candidate_range(&source, Path::new(""), candidate, 0, candidate.size) {
                Ok(bytes) => outputs.push(OutputFile::new(
                    candidate.display_path(),
                    bytes,
                    !matches!(&candidate.data, relift_core::candidate::DataLocation::None),
                )),
                Err(_) if matches!(&candidate.data, relift_core::candidate::DataLocation::None) => {
                    outputs.push(OutputFile::new(candidate.display_path(), Vec::new(), false));
                }
                Err(error) => {
                    bail!(
                        "read candidate {} for comparison: {error}",
                        candidate.display_path()
                    )
                }
            }
        }

        let file_results = match_recovery_results(corpus, outputs)?;
        Ok(make_tool_result(
            "relift",
            corpus,
            true,
            start.elapsed().as_millis() as u64,
            deleted.len(),
            file_results,
            format!("metadata scan emitted {} deleted candidates", deleted.len()).into_bytes(),
            summary.warnings.join("\n").into_bytes(),
            None,
        ))
    }

    /// Exercise the production CLI with every source/destination check enabled.
    /// Set RELIFT_BENCHMARK_WORK_DIR to a suitable separate volume when the
    /// selected image and the default temporary directory share storage.
    pub fn run_relift_cli(&self, corpus: &CorpusImage) -> Result<ToolResult> {
        let relift_path = self
            .relift_path
            .as_ref()
            .context("Relift CLI path not configured")?;
        let config = ToolConfig::relift_cli(relift_path.clone());
        let start = Instant::now();
        let work_dir = self.prepare_work_dir(corpus, "relift-cli")?;
        let session_dir = work_dir.join("session");
        let recovery_dir = work_dir.join("recovery");
        let before_hash = hash_file(&corpus.image_path)?;

        let mut scan_command = Command::new(relift_path);
        scan_command
            .arg("scan")
            .arg(&corpus.image_path)
            .arg("--session")
            .arg(&session_dir)
            .arg("--mode")
            .arg("quick")
            .arg("--json");
        let scan = match run_bounded(&config, scan_command) {
            Ok(output) => output,
            Err(error) => {
                verify_source_unchanged("relift-cli", corpus, &before_hash)?;
                return Ok(self.failed_external_result(
                    "relift-cli",
                    corpus,
                    start,
                    Vec::new(),
                    Vec::new(),
                    format!("could not execute relift scan: {error}"),
                    false,
                ));
            }
        };
        if !scan.succeeded() {
            verify_source_unchanged("relift-cli", corpus, &before_hash)?;
            let error = external_failure("relift scan", &config, &scan);
            return Ok(self.failed_external_result(
                "relift-cli",
                corpus,
                start,
                scan.stdout,
                scan.stderr,
                error,
                scan.timed_out,
            ));
        }

        let mut recover_command = Command::new(relift_path);
        recover_command
            .arg("recover")
            .arg(&session_dir)
            .arg("--dest")
            .arg(&recovery_dir)
            .arg("--json");
        let recover = match run_bounded(&config, recover_command) {
            Ok(output) => output,
            Err(error) => {
                verify_source_unchanged("relift-cli", corpus, &before_hash)?;
                return Ok(self.failed_external_result(
                    "relift-cli",
                    corpus,
                    start,
                    scan.stdout,
                    [
                        scan.stderr.as_slice(),
                        format!("could not execute relift recover: {error}\n").as_bytes(),
                    ]
                    .concat(),
                    format!("could not execute relift recover: {error}"),
                    false,
                ));
            }
        };
        verify_source_unchanged("relift-cli", corpus, &before_hash)?;

        let candidates = load_candidates(&session_dir).context("load CLI candidates")?;
        let deleted = candidates
            .iter()
            .filter(|candidate| candidate.state == EntryState::Deleted)
            .count();
        // A failed or timed-out recovery can still leave useful partial files.
        // Keep and score them, while marking the workflow itself unsuccessful.
        let outputs = harvest_outputs_if_present(&recovery_dir)?;
        let file_results = match_recovery_results(corpus, outputs)?;
        // Exit 5 is Relift's documented partial-recovery result; partial files
        // must still be harvested and scored instead of discarded.
        let recover_completed = !recover.timed_out
            && recover.kill_error.is_none()
            && (recover.status.success() || recover.status.code() == Some(5));
        let error = if recover_completed {
            None
        } else {
            Some(external_failure("relift recover", &config, &recover))
        };
        let timed_out = recover.timed_out;
        let mut result = make_tool_result(
            "relift-cli",
            corpus,
            recover_completed,
            start.elapsed().as_millis() as u64,
            deleted,
            file_results,
            [scan.stdout.as_slice(), recover.stdout.as_slice()].concat(),
            [scan.stderr.as_slice(), recover.stderr.as_slice()].concat(),
            error,
        );
        result.timed_out = timed_out;
        Ok(result)
    }

    pub fn run_photorec(&self, corpus: &CorpusImage) -> Result<ToolResult> {
        let executable = self
            .photorec_path
            .as_ref()
            .context("PhotoRec path not configured")?;
        let config = ToolConfig::photorec(executable.clone());
        let start = Instant::now();
        let work_dir = self.prepare_work_dir(corpus, "photorec")?;
        let output_dir = work_dir.join("output");
        fs::create_dir_all(&output_dir)?;
        let before_hash = hash_file(&corpus.image_path)?;
        let mut command = photorec_command(executable, &corpus.image_path, &output_dir);
        command.current_dir(&work_dir);
        let output = match run_bounded(&config, command) {
            Ok(output) => output,
            Err(error) => {
                verify_source_unchanged("photorec", corpus, &before_hash)?;
                return Ok(self.failed_external_result(
                    "photorec",
                    corpus,
                    start,
                    Vec::new(),
                    Vec::new(),
                    format!("could not execute photorec: {error}"),
                    false,
                ));
            }
        };
        self.finish_external_result(
            "photorec",
            corpus,
            start,
            &output_dir,
            &before_hash,
            &config,
            "photorec",
            output,
        )
    }

    pub fn run_tsk_recover(&self, corpus: &CorpusImage) -> Result<ToolResult> {
        let executable = self
            .tsk_path
            .as_ref()
            .context("tsk_recover path not configured")?;
        let config = ToolConfig::tsk_recover(executable.clone());
        let start = Instant::now();
        let work_dir = self.prepare_work_dir(corpus, "tsk")?;
        let output_dir = work_dir.join("output");
        fs::create_dir_all(&output_dir)?;
        let before_hash = hash_file(&corpus.image_path)?;
        let mut command = Command::new(executable);
        command
            .arg("-e")
            .arg(&corpus.image_path)
            .arg(&output_dir)
            .current_dir(&work_dir);
        let output = match run_bounded(&config, command) {
            Ok(output) => output,
            Err(error) => {
                verify_source_unchanged("tsk_recover", corpus, &before_hash)?;
                return Ok(self.failed_external_result(
                    "tsk_recover",
                    corpus,
                    start,
                    Vec::new(),
                    Vec::new(),
                    format!("could not execute tsk_recover: {error}"),
                    false,
                ));
            }
        };
        self.finish_external_result(
            "tsk_recover",
            corpus,
            start,
            &output_dir,
            &before_hash,
            &config,
            "tsk_recover",
            output,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_external_result(
        &self,
        tool_name: &str,
        corpus: &CorpusImage,
        start: Instant,
        output_dir: &Path,
        before_hash: &str,
        config: &ToolConfig,
        action: &str,
        output: BoundedOutput,
    ) -> Result<ToolResult> {
        verify_source_unchanged(tool_name, corpus, before_hash)?;
        let command_succeeded = output.succeeded();
        let error = if command_succeeded {
            None
        } else {
            Some(external_failure(action, config, &output))
        };
        let timed_out = output.timed_out;

        // Nonzero and timed-out tools may have emitted valid files before the
        // failure. Harvest them instead of discarding that evidence, but never
        // mark the overall workflow as successful.
        let outputs = if tool_name == "photorec" {
            harvest_photorec_outputs(output_dir)?
        } else {
            harvest_outputs_if_present(output_dir)?
        };
        let candidates_found = outputs.len();
        let file_results = match_recovery_results(corpus, outputs)?;
        let mut result = make_tool_result(
            tool_name,
            corpus,
            command_succeeded,
            start.elapsed().as_millis() as u64,
            candidates_found,
            file_results,
            output.stdout,
            output.stderr,
            error,
        );
        result.timed_out = timed_out;
        Ok(result)
    }

    fn failed_external_result(
        &self,
        tool_name: &str,
        corpus: &CorpusImage,
        start: Instant,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        error: String,
        timed_out: bool,
    ) -> ToolResult {
        let file_results = match_recovery_results(corpus, Vec::new())
            .unwrap_or_else(|match_error| panic!("failed to score empty output: {match_error}"));
        let mut result = make_tool_result(
            tool_name,
            corpus,
            false,
            start.elapsed().as_millis() as u64,
            0,
            file_results,
            stdout,
            stderr,
            Some(error),
        );
        result.timed_out = timed_out;
        result
    }

    fn prepare_work_dir(&self, corpus: &CorpusImage, tool: &str) -> Result<PathBuf> {
        if !corpus
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            bail!("corpus image id contains unsafe path characters");
        }
        let work_dir = self.work_base_dir.join(format!("{}-{tool}", corpus.id));
        if work_dir.exists() {
            fs::remove_dir_all(&work_dir).context("clean previous benchmark work dir")?;
        }
        fs::create_dir_all(&work_dir)?;
        Ok(work_dir)
    }

    pub fn run_all_tools(&self, corpus: &CorpusImage) -> Result<Vec<ToolResult>> {
        let mut results = vec![self.run_relift_api(corpus)?];
        if self.relift_path.is_some() {
            results.push(self.run_relift_cli(corpus)?);
        }
        if self.photorec_path.is_some() {
            results.push(self.run_photorec(corpus)?);
        }
        if self.tsk_path.is_some() {
            results.push(self.run_tsk_recover(corpus)?);
        }
        Ok(results)
    }
}

fn verify_source_unchanged(tool_name: &str, corpus: &CorpusImage, before_hash: &str) -> Result<()> {
    let after_hash = hash_file(&corpus.image_path)?;
    if before_hash != after_hash {
        bail!("{tool_name} changed the source image during the benchmark");
    }
    Ok(())
}

fn external_failure(action: &str, config: &ToolConfig, output: &BoundedOutput) -> String {
    let mut error = if output.timed_out {
        let termination = if output.kill_error.is_some() {
            "reaped after a kill attempt"
        } else {
            "killed and reaped"
        };
        format!(
            "{action} timed out after {} seconds; the direct child was {termination} (status {})",
            config.timeout_seconds, output.status
        )
    } else {
        format!("{action} exited with {}", output.status)
    };
    if let Some(kill_error) = &output.kill_error {
        error.push_str(&format!("; kill reported: {kill_error}"));
    }
    error
}

#[allow(clippy::too_many_arguments)]
fn make_tool_result(
    tool_name: &str,
    corpus: &CorpusImage,
    success: bool,
    duration_ms: u64,
    candidates_found: usize,
    file_results: Vec<FileRecoveryResult>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    error: Option<String>,
) -> ToolResult {
    let count = |kind| {
        file_results
            .iter()
            .filter(|result| result.match_type == kind)
            .count()
    };
    let exact_matches = count(MatchType::Exact);
    let partial_matches = count(MatchType::Partial);
    ToolResult {
        tool_name: tool_name.into(),
        corpus_image_id: corpus.id.clone(),
        success,
        timed_out: false,
        duration_ms,
        candidates_found,
        candidates_recovered: exact_matches + partial_matches,
        exact_matches,
        partial_matches,
        unusable_matches: count(MatchType::Unusable),
        false_positives: count(MatchType::FalsePositive),
        missed_files: count(MatchType::Missed),
        duplicate_matches: count(MatchType::Duplicate),
        correctly_unrecovered: count(MatchType::CorrectlyUnrecovered),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        error,
        file_results,
    }
}

fn harvest_outputs_if_present(root: &Path) -> Result<Vec<OutputFile>> {
    if root.exists() {
        harvest_outputs(root)
    } else {
        Ok(Vec::new())
    }
}

fn harvest_outputs(root: &Path) -> Result<Vec<OutputFile>> {
    harvest_outputs_with_budget(root, "", &mut 0, &mut 0)
}

fn harvest_outputs_with_budget(
    root: &Path,
    prefix: &str,
    total_files: &mut usize,
    total_bytes: &mut u64,
) -> Result<Vec<OutputFile>> {
    let mut outputs = Vec::new();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        if *total_files >= MAX_OUTPUT_FILES {
            bail!("recovery output exceeds the {MAX_OUTPUT_FILES}-file scoring cap");
        }
        *total_files += 1;
        let metadata = entry.metadata()?;
        if metadata.len() > MAX_RANGE_READ {
            bail!(
                "output {} exceeds the {}-byte scoring cap",
                entry.path().display(),
                MAX_RANGE_READ
            );
        }
        *total_bytes = total_bytes.saturating_add(metadata.len());
        if *total_bytes > MAX_TOTAL_OUTPUT_BYTES {
            bail!("recovery output exceeds the aggregate scoring cap");
        }
        let bytes = fs::read(entry.path())?;
        let relative = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        let relative = if prefix.is_empty() {
            relative
        } else {
            format!("{prefix}/{relative}")
        };
        outputs.push(OutputFile::new(relative, bytes, metadata.len() > 0));
    }
    Ok(outputs)
}

fn harvest_photorec_outputs(root: &Path) -> Result<Vec<OutputFile>> {
    let base_name = root
        .file_name()
        .and_then(|name| name.to_str())
        .context("PhotoRec output directory has no UTF-8 name")?;
    let prefix = format!("{base_name}.");
    let parent = root.parent().unwrap_or_else(|| Path::new("."));
    let mut siblings = Vec::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(suffix) = name.strip_prefix(&prefix) else {
            continue;
        };
        if !suffix.is_empty()
            && suffix.bytes().all(|byte| byte.is_ascii_digit())
            && entry.file_type()?.is_dir()
        {
            siblings.push(entry.path());
        }
    }
    siblings.sort();
    let mut roots = vec![root.to_path_buf()];
    roots.extend(siblings);

    let mut outputs = Vec::new();
    let mut total_files = 0;
    let mut total_bytes = 0;
    for directory in roots {
        if !directory.exists() {
            continue;
        }
        let prefix = directory
            .file_name()
            .and_then(|name| name.to_str())
            .context("PhotoRec output directory has no UTF-8 name")?;
        outputs.extend(harvest_outputs_with_budget(
            &directory,
            prefix,
            &mut total_files,
            &mut total_bytes,
        )?);
    }
    Ok(outputs)
}

fn match_recovery_results(
    corpus: &CorpusImage,
    outputs: Vec<OutputFile>,
) -> Result<Vec<FileRecoveryResult>> {
    let mut results = Vec::new();
    let mut used_outputs = vec![false; outputs.len()];
    let expected_hashes: HashSet<_> = corpus
        .ground_truth
        .iter()
        .map(|file| file.expected_sha256.as_str())
        .collect();

    for ground_truth in &corpus.ground_truth {
        let original = if ground_truth.recovery_state == RecoveryState::MetadataOnly {
            Vec::new()
        } else {
            ground_truth_bytes(corpus, ground_truth)?
        };
        let exact = outputs.iter().enumerate().position(|(index, output)| {
            !used_outputs[index]
                && !ground_truth.expected_sha256.is_empty()
                && output.sha256 == ground_truth.expected_sha256
        });
        if let Some(index) = exact {
            used_outputs[index] = true;
            let output = &outputs[index];
            let unexpected = ground_truth.recovery_state == RecoveryState::Unrecoverable;
            results.push(file_result(
                ground_truth,
                output,
                if unexpected {
                    MatchType::FalsePositive
                } else {
                    MatchType::Exact
                },
                if unexpected {
                    "Original bytes were recovered although the fixture labels them unrecoverable; review the fixture"
                        .into()
                } else {
                    "Byte-exact SHA-256 match".into()
                },
            ));
            continue;
        }

        let same_path = outputs.iter().enumerate().find(|(index, output)| {
            !used_outputs[*index]
                && normalize_path(&output.path) == normalize_path(&ground_truth.path)
        });
        if let Some((index, output)) = same_path {
            used_outputs[index] = true;
            let empty_output = !output.locatable || output.bytes.is_empty();
            let (kind, note) = if ground_truth.recovery_state == RecoveryState::MetadataOnly {
                if empty_output {
                    (
                        MatchType::MetadataOnly,
                        "Metadata/name found; the fixture has no locatable content".to_string(),
                    )
                } else {
                    (
                        MatchType::FalsePositive,
                        "Content was emitted for a metadata-only fixture".to_string(),
                    )
                }
            } else if empty_output {
                (
                    MatchType::MetadataOnly,
                    "Metadata/name found without locatable content".to_string(),
                )
            } else if ground_truth.recovery_state == RecoveryState::Unrecoverable {
                (
                    MatchType::Unusable,
                    "Output was emitted for deliberately destroyed content; no usable original bytes remain"
                        .to_string(),
                )
            } else if let Some(note) =
                partial_match_note(&output.bytes, &original, &ground_truth.overwritten_ranges)
            {
                (MatchType::Partial, note)
            } else {
                (
                    MatchType::FalsePositive,
                    "Same-name output differs from the original and is not a valid prefix"
                        .to_string(),
                )
            };
            results.push(file_result(ground_truth, output, kind, note));
        } else if ground_truth.recovery_state == RecoveryState::Unrecoverable {
            results.push(FileRecoveryResult {
                ground_truth_path: ground_truth.path.clone(),
                ground_truth_sha256: ground_truth.expected_sha256.clone(),
                expected_state: ground_truth.recovery_state,
                recovered: false,
                recovered_sha256: None,
                match_type: MatchType::CorrectlyUnrecovered,
                output_path: None,
                recovery_size: 0,
                notes: "No original bytes recovered, as expected for this damage model".into(),
            });
        } else {
            results.push(FileRecoveryResult {
                ground_truth_path: ground_truth.path.clone(),
                ground_truth_sha256: ground_truth.expected_sha256.clone(),
                expected_state: ground_truth.recovery_state,
                recovered: false,
                recovered_sha256: None,
                match_type: MatchType::Missed,
                output_path: None,
                recovery_size: 0,
                notes: "No exact, prefix, metadata-only, or same-path output found".into(),
            });
        }
    }

    for (index, output) in outputs.iter().enumerate() {
        if used_outputs[index] {
            continue;
        }
        if !output.locatable || output.bytes.is_empty() {
            results.push(FileRecoveryResult {
                ground_truth_path: output.path.clone(),
                ground_truth_sha256: String::new(),
                expected_state: RecoveryState::Unknown,
                recovered: false,
                recovered_sha256: Some(output.sha256.clone()),
                match_type: MatchType::MetadataOnly,
                output_path: Some(output.path.clone()),
                recovery_size: 0,
                notes: "Output had no locatable content and matched no metadata ground truth"
                    .into(),
            });
            continue;
        }
        let duplicate = expected_hashes.contains(output.sha256.as_str());
        results.push(FileRecoveryResult {
            ground_truth_path: output.path.clone(),
            ground_truth_sha256: if duplicate {
                output.sha256.clone()
            } else {
                String::new()
            },
            expected_state: RecoveryState::Unknown,
            recovered: true,
            recovered_sha256: Some(output.sha256.clone()),
            match_type: if duplicate {
                MatchType::Duplicate
            } else {
                MatchType::FalsePositive
            },
            output_path: Some(output.path.clone()),
            recovery_size: output.bytes.len() as u64,
            notes: if duplicate {
                "Duplicate content of an already matched original".into()
            } else {
                "Output did not match any ground-truth original".into()
            },
        });
    }
    Ok(results)
}

fn partial_match_note(
    output: &[u8],
    original: &[u8],
    overwritten_ranges: &[(u64, u64)],
) -> Option<String> {
    if output.is_empty() {
        return None;
    }
    if output.len() < original.len() && original.starts_with(output) {
        return Some(
            "Recovered bytes are a strict original prefix; this is not exact recovery".to_string(),
        );
    }
    if output.len() > original.len() && output.starts_with(original) {
        return Some(
            "Output contains all original bytes plus trailing data; this is not exact recovery"
                .to_string(),
        );
    }
    if matches_outside_damage(output, original, overwritten_ranges) {
        return Some(
            "Output matches the original outside the modeled damaged ranges; this is partial recovery"
                .to_string(),
        );
    }
    None
}

fn matches_outside_damage(
    output: &[u8],
    original: &[u8],
    overwritten_ranges: &[(u64, u64)],
) -> bool {
    if overwritten_ranges.is_empty() || output.len() < original.len() {
        return false;
    }
    let mut compared = 0usize;
    for (offset, expected) in original.iter().enumerate() {
        if overwritten_ranges.iter().any(|&(start, length)| {
            let end = start.saturating_add(length);
            (offset as u64) >= start && (offset as u64) < end
        }) {
            continue;
        }
        compared += 1;
        if output[offset] != *expected {
            return false;
        }
    }
    compared > 0
}

fn file_result(
    ground_truth: &GroundTruthFile,
    output: &OutputFile,
    match_type: MatchType,
    notes: String,
) -> FileRecoveryResult {
    FileRecoveryResult {
        ground_truth_path: ground_truth.path.clone(),
        ground_truth_sha256: ground_truth.expected_sha256.clone(),
        expected_state: ground_truth.recovery_state,
        recovered: matches!(
            match_type,
            MatchType::Exact | MatchType::Partial | MatchType::Duplicate
        ),
        recovered_sha256: Some(output.sha256.clone()),
        match_type,
        output_path: Some(output.path.clone()),
        recovery_size: output.bytes.len() as u64,
        notes,
    }
}

fn ground_truth_bytes(corpus: &CorpusImage, ground_truth: &GroundTruthFile) -> Result<Vec<u8>> {
    if !ground_truth.expected_bytes.is_empty() || ground_truth.size == 0 {
        return Ok(ground_truth.expected_bytes.clone());
    }
    if ground_truth.content_path.as_os_str().is_empty() {
        bail!("ground truth {} has no original content", ground_truth.path);
    }
    let base = corpus.image_path.parent().unwrap_or_else(|| Path::new("."));
    let path = if ground_truth.content_path.is_absolute() {
        ground_truth.content_path.clone()
    } else {
        base.join(&ground_truth.content_path)
    };
    let bytes = fs::read(&path)
        .with_context(|| format!("read original ground truth {}", path.display()))?;
    if bytes.len() as u64 != ground_truth.size || hash_bytes(&bytes) != ground_truth.expected_sha256
    {
        bail!(
            "ground-truth content failed its size/hash check: {}",
            path.display()
        );
    }
    Ok(bytes)
}

fn normalize_path(path: &str) -> String {
    path.replace('\\', "/").trim_start_matches('/').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corpus::{DeletionScenario, FilesystemType};

    fn corpus_with(states: &[RecoveryState]) -> CorpusImage {
        let ground_truth = states
            .iter()
            .enumerate()
            .map(|(index, state)| {
                let bytes = format!("original-content-{index}").into_bytes();
                GroundTruthFile {
                    path: format!("/deleted-{index}.bin"),
                    expected_sha256: hash_bytes(&bytes),
                    expected_bytes: bytes.clone(),
                    content_path: PathBuf::new(),
                    recovery_state: *state,
                    scenario: DeletionScenario::SimpleDelete,
                    filesystem: FilesystemType::Fat32,
                    size: bytes.len() as u64,
                    fragmented: false,
                    extent_count: 0,
                    overwritten_ranges: Vec::new(),
                    created: None,
                    modified: None,
                    accessed: None,
                    deleted: None,
                }
            })
            .collect();
        CorpusImage {
            id: "test".into(),
            filesystem: FilesystemType::Fat32,
            scenario: DeletionScenario::SimpleDelete,
            image_path: PathBuf::new(),
            image_size: 0,
            image_sha256: String::new(),
            ground_truth,
            created_at: jiff::Timestamp::from_second(0).unwrap(),
            relift_version: "test".into(),
            generator_params: HashMap::new(),
        }
    }

    #[test]
    fn photorec_uses_one_canonical_scripted_command_sequence() {
        let command = photorec_command(
            Path::new("photorec"),
            Path::new("case.img"),
            Path::new("recovered"),
        );
        let args = command
            .get_args()
            .map(|arg| arg.to_string_lossy())
            .collect::<Vec<_>>();
        assert_eq!(command.get_program(), "photorec");
        assert_eq!(
            args,
            [
                "/log",
                "/d",
                "recovered",
                "/cmd",
                "case.img",
                "partition_none,options,paranoid,keep_corrupted_file_no,fileopt,everything,enable,search",
            ]
        );
    }

    #[test]
    fn timeout_result_preserves_logs_and_partial_recovery_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let mut corpus = corpus_with(&[RecoveryState::Exact]);
        corpus.image_path = temp.path().join("source.img");
        fs::write(&corpus.image_path, b"source image").unwrap();
        let before_hash = hash_file(&corpus.image_path).unwrap();
        let output_dir = temp.path().join("output");
        fs::create_dir(&output_dir).unwrap();
        let recovered = output_dir.join("deleted-0.bin");
        fs::write(&recovered, b"original-content-0").unwrap();

        let executable = std::env::current_exe().unwrap();
        let config = ToolConfig {
            name: "test-tool".into(),
            command: executable.to_string_lossy().into_owned(),
            args: vec!["--version".into()],
            env: HashMap::new(),
            timeout_seconds: 1,
        };
        let mut execution = run_bounded(&config, Command::new(&config.command)).unwrap();
        // The actual deadline/kill path is tested in `process`; this runner
        // conversion test supplies the resulting timeout marker directly.
        execution.timed_out = true;
        execution.stdout = b"partial stdout".to_vec();
        execution.stderr = b"partial stderr".to_vec();
        let runner = BenchmarkRunner::new(None, None, None, temp.path().join("bench")).unwrap();
        let result = runner
            .finish_external_result(
                "test-tool",
                &corpus,
                Instant::now(),
                &output_dir,
                &before_hash,
                &config,
                "test-tool",
                execution,
            )
            .unwrap();

        assert!(!result.success);
        assert!(result.timed_out);
        assert_eq!(result.candidates_found, 1);
        assert_eq!(result.exact_matches, 1);
        assert_eq!(result.stdout, "partial stdout");
        assert_eq!(result.stderr, "partial stderr");
        assert!(result
            .error
            .as_deref()
            .unwrap()
            .contains("timed out after 1 seconds"));
        assert_eq!(fs::read(recovered).unwrap(), b"original-content-0");
    }

    #[test]
    fn photorec_numeric_output_siblings_are_harvested() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("recovered");
        fs::create_dir(&root).unwrap();
        let first = temp.path().join("recovered.1");
        let second = temp.path().join("recovered.2");
        let unrelated = temp.path().join("recovered-old");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        fs::create_dir(&unrelated).unwrap();
        fs::write(first.join("a.bin"), b"original-content-0").unwrap();
        fs::write(second.join("noise.bin"), b"noise").unwrap();
        fs::write(unrelated.join("ignored.bin"), b"ignored").unwrap();

        let outputs = harvest_photorec_outputs(&root).unwrap();
        assert_eq!(outputs.len(), 2);
        assert!(outputs
            .iter()
            .any(|output| output.path == "recovered.1/a.bin"));
        assert!(outputs
            .iter()
            .any(|output| output.path == "recovered.2/noise.bin"));
        assert!(!outputs.iter().any(|output| output.path.contains("ignored")));
        let corpus = corpus_with(&[RecoveryState::Exact]);
        let results = match_recovery_results(&corpus, outputs).unwrap();
        assert_eq!(results[0].match_type, MatchType::Exact);
    }

    #[test]
    fn exact_content_matches_even_when_a_carver_loses_the_name() {
        let corpus = corpus_with(&[RecoveryState::Exact]);
        let output = OutputFile::new(
            "recup_dir.1/f0001.bin".into(),
            b"original-content-0".to_vec(),
            true,
        );
        let results = match_recovery_results(&corpus, vec![output]).unwrap();
        assert_eq!(results[0].match_type, MatchType::Exact);
    }

    #[test]
    fn duplicates_are_not_counted_as_false_positives() {
        let corpus = corpus_with(&[RecoveryState::Exact]);
        let a = OutputFile::new("a.bin".into(), b"original-content-0".to_vec(), true);
        let b = OutputFile::new("b.bin".into(), b"original-content-0".to_vec(), true);
        let results = match_recovery_results(&corpus, vec![a, b]).unwrap();
        assert_eq!(results[0].match_type, MatchType::Exact);
        assert_eq!(results[1].match_type, MatchType::Duplicate);
    }

    #[test]
    fn arbitrary_same_name_bytes_are_not_called_partial() {
        let corpus = corpus_with(&[RecoveryState::Partial]);
        let output = OutputFile::new("deleted-0.bin".into(), b"unrelated".to_vec(), true);
        let results = match_recovery_results(&corpus, vec![output]).unwrap();
        assert_eq!(results[0].match_type, MatchType::FalsePositive);
    }

    #[test]
    fn strict_original_prefix_is_partial() {
        let corpus = corpus_with(&[RecoveryState::Partial]);
        let output = OutputFile::new("deleted-0.bin".into(), b"original".to_vec(), true);
        let results = match_recovery_results(&corpus, vec![output]).unwrap();
        assert_eq!(results[0].match_type, MatchType::Partial);
    }

    #[test]
    fn middle_overwrite_is_partial_not_a_false_positive() {
        let mut corpus = corpus_with(&[RecoveryState::Partial]);
        corpus.ground_truth[0].overwritten_ranges = vec![(8, 8)];
        let mut damaged = corpus.ground_truth[0].expected_bytes.clone();
        damaged[8..16].fill(0xA5);
        let output = OutputFile::new("deleted-0.bin".into(), damaged, true);
        let results = match_recovery_results(&corpus, vec![output]).unwrap();
        assert_eq!(results[0].match_type, MatchType::Partial);
        assert!(results[0].recovered);
    }

    #[test]
    fn destroyed_output_with_correct_name_is_unusable_not_a_false_positive() {
        let corpus = corpus_with(&[RecoveryState::Unrecoverable]);
        let output = OutputFile::new(
            "deleted-0.bin".into(),
            vec![0; corpus.ground_truth[0].expected_bytes.len()],
            true,
        );
        let results = match_recovery_results(&corpus, vec![output]).unwrap();
        assert_eq!(results[0].match_type, MatchType::Unusable);
        assert!(!results[0].recovered);
    }

    #[test]
    fn metadata_only_fixture_matches_an_empty_output() {
        let mut corpus = corpus_with(&[RecoveryState::MetadataOnly]);
        corpus.ground_truth[0].expected_bytes.clear();
        corpus.ground_truth[0].expected_sha256.clear();
        corpus.ground_truth[0].size = 4096;
        let output = OutputFile::new("deleted-0.bin".into(), Vec::new(), false);
        let results = match_recovery_results(&corpus, vec![output]).unwrap();
        assert_eq!(results[0].match_type, MatchType::MetadataOnly);
        assert!(!results[0].recovered);
    }

    #[test]
    fn empty_output_without_ground_truth_is_not_a_false_positive() {
        let corpus = corpus_with(&[]);
        let output = OutputFile::new("unnamed.bin".into(), Vec::new(), false);
        let results = match_recovery_results(&corpus, vec![output]).unwrap();
        assert_eq!(results[0].match_type, MatchType::MetadataOnly);
        assert!(!results[0].recovered);
    }

    #[test]
    fn unrecoverable_file_without_original_bytes_is_not_a_false_negative() {
        let corpus = corpus_with(&[RecoveryState::Unrecoverable]);
        let results = match_recovery_results(&corpus, Vec::new()).unwrap();
        assert_eq!(results[0].match_type, MatchType::CorrectlyUnrecovered);
    }

    #[test]
    fn api_results_exclude_quarantined_metadata_parsers() {
        let temp = tempfile::tempdir().unwrap();
        let builder = crate::CorpusBuilder::new(temp.path()).unwrap();
        let corpus = builder
            .generate_image(
                crate::corpus::FilesystemType::Btrfs,
                crate::corpus::DeletionScenario::SimpleDelete,
                1,
            )
            .unwrap();
        let runner = BenchmarkRunner::new(None, None, None, temp.path().join("bench")).unwrap();
        let result = runner.run_relift_api(&corpus).unwrap();
        assert_eq!(result.tool_name, "relift");
        assert_eq!(
            result.candidates_found, 0,
            "quarantined parser contributed candidates"
        );
        assert!(
            result
                .stderr
                .contains("experimental metadata parser is disabled"));
        if !corpus.ground_truth.is_empty() {
            assert!(
                result.missed_files > 0,
                "ground truth must still be scored as missed"
            );
        }
    }
}
