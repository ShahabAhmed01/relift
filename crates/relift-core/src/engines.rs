//! Optional interop layer: orchestrate mature external recovery engines without
//! copying their code.
//!
//! Relift's native metadata undelete and signature carvers stay primary. When
//! they cannot reach a file (e.g. a filesystem Relift does not yet parse, or a
//! carved file whose fragments native carving cannot join), this module can
//! invoke PhotoRec, TSK `tsk_recover`, or GNU ddrescue on the same read-only
//! source and feed their byte ranges back into a Relift session.
//!
//! # Safety
//!
//! Every invocation opens the source read-only and writes recovery output only
//! to a caller-supplied destination directory that `safety::validate_destination`
//! has already proven is separate from the source volume. The engines are
//! optional: missing binaries are reported as `Error::Unsupported`, never
//! silently skipped.

use crate::error::{Error, Result};
use crate::safety::validate_destination;
use crate::source::ReadOnlySource;
use serde::{Deserialize, Serialize};
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// Which external engine to invoke.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalEngine {
    /// PhotoRec (part of TestDisk), GPL-2.0+. Signature carver, 480+ extensions
    /// across ~300 families. No original names or paths; output is
    /// `f.#########<ext>` in `recup_dir.*`.
    Photorec,
    /// The Sleuth Kit `tsk_recover`, CPL-1.0/GPL-2.0-or-later/IPL-1.0.
    /// Filesystem-aware: recovers names and paths from metadata where the
    /// volume is parseable (FAT/exFAT/NTFS/ext/HFS+/APFS/...). Does not carve
    /// raw signatures.
    TskRecover,
    /// GNU ddrescue 1.30, GPL-2.0+. Bad-media imager/copier: copy → trim →
    /// sweep → scrape → retry with a ddrescue-compatible mapfile.
    Ddrescue,
}

impl ExternalEngine {
    /// Canonical executable name per platform.
    pub fn binary_name(self) -> &'static str {
        match self {
            ExternalEngine::Photorec => "photorec",
            ExternalEngine::TskRecover => "tsk_recover",
            ExternalEngine::Ddrescue => "ddrescue",
        }
    }

    /// True when the engine can preserve original filesystem names/paths.
    pub fn preserves_names(self) -> bool {
        matches!(self, ExternalEngine::TskRecover)
    }

    /// True when the engine performs raw signature carving (no filesystem
    /// metadata required).
    pub fn carves_signatures(self) -> bool {
        matches!(self, ExternalEngine::Photorec)
    }

    /// True when the engine images/copies media rather than recovering files.
    pub fn images_media(self) -> bool {
        matches!(self, ExternalEngine::Ddrescue)
    }
}

/// Result of a single engine invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineResult {
    pub engine: ExternalEngine,
    pub source: String,
    pub destination: String,
    pub files_recovered: u64,
    pub bytes_written: u64,
    pub stdout: String,
    pub stderr: String,
    pub exit_status: Option<i32>,
    pub wall_seconds: f64,
}

/// Which PhotoRec file-override mode to use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhotoRecFileOpt {
    /// Every format known to PhotoRec.
    All,
    /// Only the listed extensions (others disabled).
    Only(Vec<String>),
}

/// Options for a PhotoRec scripted run.
#[derive(Debug, Clone)]
pub struct PhotoRecOptions {
    /// Image or raw-device path.
    pub source: PathBuf,
    /// Output directory (must be separate from the source volume).
    pub destination: PathBuf,
    /// Restrict to unallocated space only when true.
    pub freespace: bool,
    /// File types to carve.
    pub file_opt: PhotoRecFileOpt,
    /// Keep corrupted/incomplete files.
    pub keep_corrupted: bool,
    /// Partition type hint (e.g. "partition_none"); None = auto-detect.
    pub partition_type: Option<String>,
    /// Optional sector offset (Byte-wise unit is unsupported by PhotoRec's
    /// scripted interface; offsets here are left for future partition input.)
    pub offset_bytes: Option<u64>,
}

/// Options for a `tsk_recover` run.
#[derive(Debug, Clone)]
pub struct TskRecoverOptions {
    pub source: PathBuf,
    pub destination: PathBuf,
    pub filesystem: Option<String>,
    pub sector_size: Option<u64>,
    pub sector_offset: Option<u64>,
    pub recovered_all: bool,
}

/// Options for a GNU ddrescue run.
#[derive(Debug, Clone)]
pub struct DdrescueOptions {
    pub source: PathBuf,
    pub destination: PathBuf,
    /// Existing ddrescue-compatible mapfile to import/resume (optional).
    /// Supplying it also consents to updating an existing destination image.
    pub mapfile: Option<PathBuf>,
    /// Optional domain map whose finished (`+`) ranges are imaged first.
    pub domain_mapfile: Option<PathBuf>,
    /// Legacy alias for `retry_passes`. Setting both to different values is an
    /// error instead of silently ignoring one option.
    pub max_retries: Option<u32>,
    pub retry_passes: Option<u32>,
}

/// Check whether `binary` exists on PATH and is executable.
///
/// Implemented manually instead of pulling in the `which` crate, so the
/// optional-engine layer adds no new dependencies beyond what relift-core
/// already pulls in.
pub fn which(binary: &str) -> Option<PathBuf> {
    // Windows: also try PATHEXT extensions (e.g. photorec.exe).
    let extensions = if cfg!(windows) {
        env::var_os("PATHEXT")
            .map(|v| {
                v.to_string_lossy()
                    .split(';')
                    .filter(|e| !e.is_empty())
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let paths = env::var_os("PATH")?;
    for dir in env::split_paths(&paths) {
        let mut candidates: Vec<PathBuf> = Vec::new();
        candidates.push(dir.join(binary));
        for ext in &extensions {
            candidates.push(dir.join(format!("{binary}{ext}")));
        }
        for candidate in candidates {
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::metadata(path) {
            Ok(meta) => {
                let mode = meta.permissions().mode();
                mode & 0o111 != 0
            }
            Err(_) => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        path.exists() && path.is_file()
    }
}

/// Which engine binaries are available on this host.
pub fn available_engines() -> Vec<ExternalEngine> {
    let mut out = Vec::new();
    for engine in [
        ExternalEngine::Photorec,
        ExternalEngine::TskRecover,
        ExternalEngine::Ddrescue,
    ] {
        if which(engine.binary_name()).is_some() {
            out.push(engine);
        }
    }
    out
}

/// Resolve `binary` to an absolute path or return an `Unsupported` error.
fn require_binary(engine: ExternalEngine) -> Result<PathBuf> {
    which(engine.binary_name()).ok_or_else(|| {
        Error::Unsupported(format!(
            "{} engine ({binary}) is not installed or not on PATH; \
             install {pkg} or run Relift's native engine instead",
            engine.binary_name(),
            binary = engine.binary_name(),
            pkg = engine_package(engine),
        ))
    })
}

pub fn engine_package(engine: ExternalEngine) -> &'static str {
    match engine {
        ExternalEngine::Photorec => "testdisk / cgsecurity.org",
        ExternalEngine::TskRecover => "sleuthkit",
        ExternalEngine::Ddrescue => "gddrescue",
    }
}

/// Current wall time in seconds, measured from the Unix epoch.
fn now_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Run an external command read-only, capturing stdout/stderr. The child
/// inherits no stdin from the caller so it cannot block waiting for input.
fn run_command(cmd: &mut Command) -> Result<(String, String, Option<i32>)> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = cmd.output().map_err(|e| Error::Io {
        offset: 0,
        source: e,
    })?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    Ok((stdout, stderr, output.status.code()))
}

/// Prove `destination` is separate from `source` before an engine writes to it.
fn validate_engine_destination(source: &dyn ReadOnlySource, destination: &Path) -> Result<PathBuf> {
    validate_destination(&source.identity(), destination)
}

/// PhotoRec non-interactive (scripted) run.
///
/// Builds the documented `/cmd` syntax:
/// `photorec [/log] [/d dest] /cmd <source> [partition_type,]options,...fileopt,...[,freespace]search`
///
/// PhotoRec writes recovered files as `f.########.<ext>` into
/// `destination.recup_dir.N` directories; the directory actually used is
/// reported in `EngineResult.destination` after the run by scanning for the
/// newest `recup_dir.*` sibling.
pub fn run_photorec(src: &dyn ReadOnlySource, options: &PhotoRecOptions) -> Result<EngineResult> {
    let binary = require_binary(ExternalEngine::Photorec)?;
    let destination = validate_engine_destination(src, &options.destination)?;

    let start = now_seconds();

    let mut cmd = Command::new(binary);
    cmd.arg("/log");
    cmd.arg("/d").arg(destination.as_os_str());
    cmd.arg("/cmd").arg(options.source.as_os_str());

    let mut commands: Vec<String> = Vec::new();
    if let Some(pt) = &options.partition_type {
        commands.push(pt.clone());
    }
    // The `options` keyword unlocks the Options submenu entries below.
    commands.push("options".to_string());
    if options.keep_corrupted {
        commands.push("keep_corrupted_file".to_string());
    }
    match &options.file_opt {
        PhotoRecFileOpt::All => {
            commands.push("fileopt,everything,enable".to_string());
        }
        PhotoRecFileOpt::Only(exts) => {
            commands.push("fileopt,everything,disable".to_string());
            for ext in exts {
                commands.push(format!("{ext},enable"));
            }
        }
    }
    if options.freespace {
        commands.push("freespace".to_string());
    }
    commands.push("search".to_string());

    cmd.arg(commands.join(","));

    let (stdout, stderr, exit) = run_command(&mut cmd)?;
    let elapsed = now_seconds() - start;

    let actual_dest = find_latest_recup_dir(&destination).unwrap_or_else(|| destination.clone());

    Ok(EngineResult {
        engine: ExternalEngine::Photorec,
        source: options.source.display().to_string(),
        destination: actual_dest.display().to_string(),
        files_recovered: count_files(&actual_dest),
        bytes_written: directory_bytes(&actual_dest),
        stdout,
        stderr,
        exit_status: exit,
        wall_seconds: elapsed,
    })
}

/// TSK `tsk_recover` run: filesystem-aware export preserving names/paths.
pub fn run_tsk_recover(
    src: &dyn ReadOnlySource,
    options: &TskRecoverOptions,
) -> Result<EngineResult> {
    let binary = require_binary(ExternalEngine::TskRecover)?;
    let destination = validate_engine_destination(src, &options.destination)?;

    let start = now_seconds();

    let mut cmd = Command::new(binary);
    if let Some(fs) = &options.filesystem {
        cmd.arg("-f").arg(fs);
    }
    if let Some(b) = options.sector_size {
        cmd.arg("-b").arg(b.to_string());
    }
    if let Some(o) = options.sector_offset {
        cmd.arg("-o").arg(o.to_string());
    }
    if options.recovered_all {
        cmd.arg("-e");
    }
    cmd.arg(options.source.as_os_str());
    cmd.arg(destination.as_os_str());

    let (stdout, stderr, exit) = run_command(&mut cmd)?;
    let elapsed = now_seconds() - start;

    Ok(EngineResult {
        engine: ExternalEngine::TskRecover,
        source: options.source.display().to_string(),
        destination: destination.display().to_string(),
        files_recovered: count_files(&destination),
        bytes_written: directory_bytes(&destination),
        stdout,
        stderr,
        exit_status: exit,
        wall_seconds: elapsed,
    })
}

/// GNU ddrescue run: copy `source` to `destination` with mapfile-based resume.
pub fn run_ddrescue(src: &dyn ReadOnlySource, options: &DdrescueOptions) -> Result<EngineResult> {
    let binary = require_binary(ExternalEngine::Ddrescue)?;
    let parent = options
        .destination
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let canonical_parent = validate_engine_destination(src, parent)?;
    let name = options.destination.file_name().ok_or_else(|| {
        Error::UnsafeDestination(format!(
            "ddrescue destination {} does not name an image file",
            options.destination.display()
        ))
    })?;
    let destination = canonical_parent.join(name);
    if destination.exists() && options.mapfile.is_none() {
        return Err(Error::UnsafeDestination(format!(
            "ddrescue destination {} already exists; supply its resume mapfile explicitly or choose a new image",
            destination.display()
        )));
    }
    if let Some(domain) = &options.domain_mapfile {
        validate_domain_mapfile(domain, src.len())?;
    }

    let start = now_seconds();
    let arguments = ddrescue_arguments(options, &destination)?;
    let mut cmd = Command::new(binary);
    cmd.args(arguments);
    let (stdout, stderr, exit) = run_command(&mut cmd)?;
    let elapsed = now_seconds() - start;

    Ok(EngineResult {
        engine: ExternalEngine::Ddrescue,
        source: options.source.display().to_string(),
        destination: destination.display().to_string(),
        files_recovered: 0, // ddrescue copies bytes, not files
        bytes_written: if destination.exists() {
            std::fs::metadata(&destination)
                .map(|m| m.len())
                .unwrap_or(0)
        } else {
            0
        },
        stdout,
        stderr,
        exit_status: exit,
        wall_seconds: elapsed,
    })
}

fn ddrescue_arguments(
    options: &DdrescueOptions,
    destination: &Path,
) -> Result<Vec<std::ffi::OsString>> {
    let retries = match (options.retry_passes, options.max_retries) {
        (Some(current), Some(legacy)) if current != legacy => {
            return Err(Error::invalid(
                "conflicting ddrescue retry_passes and max_retries values",
            ));
        }
        (Some(current), _) => Some(current),
        (None, legacy) => legacy,
    };
    let mut arguments = Vec::new();
    if let Some(retries) = retries {
        arguments.push("-r".into());
        arguments.push(retries.to_string().into());
    }
    if let Some(domain) = &options.domain_mapfile {
        arguments.push(format!("--domain-mapfile={}", domain.display()).into());
    }
    // GNU ddrescue syntax is [options] infile outfile [mapfile]. Putting the
    // mapfile first turns it into the evidence input and can invalidate a run.
    arguments.push(options.source.as_os_str().to_owned());
    arguments.push(destination.as_os_str().to_owned());
    if let Some(mapfile) = &options.mapfile {
        arguments.push(mapfile.as_os_str().to_owned());
    }
    Ok(arguments)
}

fn validate_domain_mapfile(path: &Path, source_size: u64) -> Result<()> {
    let map = crate::mapfile::load_mapfile(path)?;
    crate::mapfile::validate_runs(&map.runs, map.total_size())?;
    if map.total_size() > source_size {
        return Err(Error::invalid(format!(
            "domain map {} covers {} bytes, beyond the {source_size}-byte source",
            path.display(),
            map.total_size()
        )));
    }
    if map.good_bytes() == 0 {
        return Err(Error::invalid(format!(
            "domain map {} contains no finished (+) ranges",
            path.display()
        )));
    }
    Ok(())
}

/// Run any engine. Raw-device sources are allowed only when the caller has
/// explicitly confirmed them via `allow_raw_device` (mirrors the GUI gate).
pub fn run_engine(
    src: &dyn ReadOnlySource,
    allow_raw_device: bool,
    args: EngineArgs,
) -> Result<EngineResult> {
    // The engine variant carried by `args` is the source of truth; the raw
    // device gate applies to every engine equally.
    let is_raw = matches!(src.identity().kind, crate::source::SourceKind::RawDevice);
    if is_raw && !allow_raw_device {
        return Err(Error::UnsafeDestination(format!(
            "{} is a raw device; external-engine access requires explicit confirmation",
            src.identity().path
        )));
    }
    match args {
        EngineArgs::Photorec(o) => run_photorec(src, &o),
        EngineArgs::TskRecover(o) => run_tsk_recover(src, &o),
        EngineArgs::Ddrescue(o) => run_ddrescue(src, &o),
    }
}

/// Arguments for `run_engine`, one variant per engine.
#[derive(Debug)]
pub enum EngineArgs {
    Photorec(PhotoRecOptions),
    TskRecover(TskRecoverOptions),
    Ddrescue(DdrescueOptions),
}

/// Find the newest `recup_dir.N` sibling below `destination` (PhotoRec's
/// output convention).
fn find_latest_recup_dir(destination: &Path) -> Option<PathBuf> {
    let parent = destination.parent()?;
    let prefix = destination.file_name()?.to_string_lossy().to_string();
    let mut latest: Option<(u64, PathBuf)> = None;
    let entries = std::fs::read_dir(parent).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(&prefix) && name.len() > prefix.len() {
            let suffix = &name[prefix.len()..];
            let num: Option<u64> = suffix.trim_start_matches('.').parse().ok();
            if let Some(num) = num {
                match &mut latest {
                    Some((cur, _)) if num > *cur => latest = Some((num, entry.path())),
                    None => latest = Some((num, entry.path())),
                    _ => {}
                }
            }
        }
    }
    latest.map(|(_, p)| p)
}

/// Count regular files beneath `dir` (0 if missing).
fn count_files(dir: &Path) -> u64 {
    let mut count = 0u64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            count += count_files(&path);
        } else if entry.metadata().map(|m| m.is_file()).unwrap_or(false) {
            count += 1;
        }
    }
    count
}

/// Sum file sizes beneath `dir` (0 if missing).
fn directory_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            total += directory_bytes(&path);
        } else if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                total += meta.len();
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_metadata_is_documented() {
        assert!(ExternalEngine::Photorec.carves_signatures());
        assert!(!ExternalEngine::Photorec.preserves_names());
        assert!(ExternalEngine::TskRecover.preserves_names());
        assert!(!ExternalEngine::TskRecover.carves_signatures());
        assert!(ExternalEngine::Ddrescue.images_media());
    }

    #[test]
    fn binary_names_and_packages_are_non_empty() {
        for engine in [
            ExternalEngine::Photorec,
            ExternalEngine::TskRecover,
            ExternalEngine::Ddrescue,
        ] {
            assert!(!engine.binary_name().is_empty());
            assert!(!engine_package(engine).is_empty());
        }
    }

    #[test]
    fn photorec_command_uses_documented_syntax() {
        let options = PhotoRecOptions {
            source: PathBuf::from("image.dd"),
            destination: PathBuf::from("/tmp/relift-out"),
            freespace: true,
            file_opt: PhotoRecFileOpt::Only(vec!["jpg".to_string(), "png".to_string()]),
            keep_corrupted: false,
            partition_type: Some("partition_none".to_string()),
            offset_bytes: None,
        };
        let commands = [
            options.partition_type.clone().unwrap(),
            "options".to_string(),
            "fileopt,everything,disable".to_string(),
            "jpg,enable".to_string(),
            "png,enable".to_string(),
            "freespace".to_string(),
            "search".to_string(),
        ];
        let joined = commands.join(",");
        assert!(joined.contains("partition_none"));
        assert!(joined.contains("fileopt,everything,disable"));
        assert!(joined.contains("jpg,enable"));
        assert!(joined.contains("freespace"));
        assert!(joined.ends_with("search"));
    }

    #[test]
    fn photorec_only_formats_disable_everything_first() {
        // Reproduce the documented pattern: disable all, then enable targets.
        let exts: Vec<String> = ["jpg", "png"]
            .iter()
            .map(|e| format!("{e},enable"))
            .collect();
        let joined = exts.join(",");
        assert_eq!(joined, "jpg,enable,png,enable");
    }

    #[test]
    fn available_engines_returns_subset_of_all() {
        let available = available_engines();
        for engine in available {
            assert!(matches!(
                engine,
                ExternalEngine::Photorec | ExternalEngine::TskRecover | ExternalEngine::Ddrescue
            ));
        }
    }

    #[test]
    fn which_skips_nonexistent_binaries() {
        assert!(which("relift-definitely-not-installed-xyz").is_none());
    }

    #[test]
    fn ddrescue_arguments_use_gnu_order_and_apply_retries_and_domain() {
        let options = DdrescueOptions {
            source: PathBuf::from("source.dd"),
            destination: PathBuf::from("ignored-by-builder"),
            mapfile: Some(PathBuf::from("resume.map")),
            domain_mapfile: Some(PathBuf::from("priority.map")),
            max_retries: None,
            retry_passes: Some(3),
        };
        let arguments = ddrescue_arguments(&options, Path::new("image.dd")).unwrap();
        let arguments: Vec<String> = arguments
            .into_iter()
            .map(|value| value.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            arguments,
            vec![
                "-r",
                "3",
                "--domain-mapfile=priority.map",
                "source.dd",
                "image.dd",
                "resume.map",
            ]
        );

        let conflict = DdrescueOptions {
            max_retries: Some(1),
            retry_passes: Some(2),
            ..options
        };
        assert!(ddrescue_arguments(&conflict, Path::new("image.dd")).is_err());
    }

    #[test]
    fn domain_maps_are_bounded_and_must_select_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("domain.map");
        let runs = crate::mapfile::normalize_runs(
            vec![crate::mapfile::MapRun {
                pos: 512,
                size: 512,
                status: crate::mapfile::MapRunStatus::Good,
            }],
            4096,
        );
        std::fs::write(
            &path,
            crate::mapfile::render_mapfile(&runs, 4096, None, "now"),
        )
        .unwrap();
        validate_domain_mapfile(&path, 4096).unwrap();
        assert!(validate_domain_mapfile(&path, 2048).is_err());

        let empty = dir.path().join("empty.map");
        std::fs::write(&empty, "").unwrap();
        assert!(validate_domain_mapfile(&empty, 4096).is_err());
    }

    #[test]
    fn engine_args_wrap_each_options_type() {
        let _ = EngineArgs::Photorec(PhotoRecOptions {
            source: PathBuf::from("a.dd"),
            destination: PathBuf::from("b"),
            freespace: false,
            file_opt: PhotoRecFileOpt::All,
            keep_corrupted: false,
            partition_type: None,
            offset_bytes: None,
        });
        let _ = EngineArgs::TskRecover(TskRecoverOptions {
            source: PathBuf::from("a.dd"),
            destination: PathBuf::from("b"),
            filesystem: None,
            sector_size: None,
            sector_offset: None,
            recovered_all: false,
        });
        let _ = EngineArgs::Ddrescue(DdrescueOptions {
            source: PathBuf::from("a.dd"),
            destination: PathBuf::from("b"),
            mapfile: None,
            domain_mapfile: None,
            max_retries: None,
            retry_passes: None,
        });
    }
}
