//! Damaged-media acquisition with a persistent ddrescue-style map.
//!
//! The five phases are copy → trim → sweep → scrape → bounded retry. Every
//! source read is read-only. New acquisitions create the image and map below
//! validated destination directories using the same anchored, no-follow writer
//! as normal imaging; existing files are never truncated or replaced. The
//! explicit, operator-consented resume API alone opens an existing Relift image
//! and its identity-bearing map in place.
//!
//! Unreadable bytes are zero-filled in a newly allocated output image. Their
//! map entries remain distinguishable from known-good bytes. This is a rescue
//! workflow, not a forensic acquisition substitute: verify the map and hash the
//! resulting image before relying on it.

use crate::error::{Error, Result};
use crate::safety::{self, DestinationDirectory, DestinationFile};
use crate::source::{files_are_same, ReadOnlySource, SourceIdentity};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_RUNS: usize = 10_000_000;
const MAX_BLOCK_ALLOCATION: u64 = 64 * 1024 * 1024;
/// Internal status for ranges excluded by a domain map. It is never emitted to
/// a ddrescue mapfile or public result; excluded ranges are reported as `?`.
const DOMAIN_EXCLUDED: char = 'D';
/// An imported good range in a create-new run is not good in the new image
/// until its bytes have been copied and synced. It is serialized as `?`.
const IMPORTED_GOOD: char = 'I';
const GOOD_DIGEST_BLOCK: u64 = 4096;
const RESCUE_MAP_SCHEMA: u32 = 1;
const RESCUE_MAP_METADATA_PREFIX: &str = "Relift rescue metadata: ";

/// Selected `+` runs from the acquisition domain. `None` in the enclosing
/// metadata means the full source; `Some` is a sorted, non-overlapping subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RescueDomainRun {
    pos: u64,
    size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RescueImageIdentity {
    volume: u64,
    index: u64,
}

/// Resume metadata stored as a mapfile comment. Maps without this record are
/// not native Relift rescue checkpoints and are never modified by resume.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RescueMapMetadata {
    schema: u32,
    source: SourceIdentity,
    /// Stable OS file identity binds this map to one rescued image, preventing
    /// a valid map from being paired with a different same-length output.
    /// Unsupported platforms write `None` and consequently cannot resume.
    image: Option<RescueImageIdentity>,
    /// XOR aggregate of position/mask/data hashes for blocks containing `+`
    /// bytes. Unfinished output bytes are deliberately outside the digest.
    good_digest: [u8; 32],
    domain: Option<Vec<RescueDomainRun>>,
    /// Exact manifest/phase-map digest for ordered metadata-first execution.
    /// Ordinary domain rescues leave this absent. Older schema-1 maps decode as
    /// `None`; phased checkpoints cannot be resumed through the generic API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operation_id: Option<String>,
}

/// The current rescue phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RescuePhase {
    Copy,
    Trim,
    Sweep,
    Scrape,
    Retry,
    Done,
}

impl RescuePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Trim => "trim",
            Self::Sweep => "sweep",
            Self::Scrape => "scrape",
            Self::Retry => "retry",
            Self::Done => "done",
        }
    }
}

/// Configuration for a rescue acquisition.
#[derive(Debug, Clone)]
pub struct RescueOptions {
    /// Bytes copied per block in the copy phase (default 128 KiB).
    pub block_size: u64,
    /// Sector size used for trim/scrape recovery reads (default 512).
    pub sector_size: u64,
    /// Slow-block threshold in the copy phase. Slow areas are left for sweep;
    /// synchronous operating-system reads cannot be interrupted by this timer.
    pub read_timeout: Duration,
    /// Maximum number of unfinished bad runs before aborting (0 = unlimited).
    pub max_bad_blocks: u64,
    /// Number of retry passes over still-bad ranges (default 2).
    pub retry_passes: u32,
    /// When true, process each phase from the end of the source backwards.
    pub reverse: bool,
    /// Size of sub-blocks tried during trim and retry (default 4 KiB).
    pub sub_block_size: u64,
    /// Cancel flag checked between blocks.
    pub cancelled: Arc<AtomicBool>,
}

impl Default for RescueOptions {
    fn default() -> Self {
        Self {
            block_size: 128 * 1024,
            sector_size: 512,
            read_timeout: Duration::from_secs(30),
            max_bad_blocks: 0,
            retry_passes: 2,
            reverse: false,
            sub_block_size: 4 * 1024,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// A run of sectors recorded during rescue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RescueRun {
    pub pos: u64,
    pub size: u64,
    /// '+' good, '-' bad, '*' non-trimmed, '/' non-scraped, '?' non-tried/slow.
    pub status: char,
}

/// Result of a rescue run.
#[derive(Debug, Clone)]
pub struct RescueResult {
    pub total: u64,
    pub good_bytes: u64,
    pub bad_bytes: u64,
    pub unknown_bytes: u64,
    /// Bytes selected by the optional domain map. `None` means the full source
    /// was eligible for acquisition.
    pub domain_bytes: Option<u64>,
    /// Bytes excluded by the domain map. Their output bytes remain zero-filled
    /// and their map status remains unknown; they are not rescued evidence.
    pub excluded_bytes: u64,
    pub phases: Vec<RescuePhaseSummary>,
    pub runs: Vec<RescueRun>,
    pub mapfile_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct RescuePhaseSummary {
    pub phase: RescuePhase,
    pub pass: u32,
    pub bytes: u64,
    pub elapsed_seconds: f64,
}

struct OutputTarget {
    root: DestinationDirectory,
    name: PathBuf,
    path: PathBuf,
}

impl OutputTarget {
    fn prepare(src: &dyn ReadOnlySource, path: &Path, label: &str) -> Result<Self> {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let parent = safety::validate_destination(&src.identity(), parent)?;
        let name = PathBuf::from(path.file_name().ok_or_else(|| {
            Error::UnsafeDestination(format!("{label} {} does not name a file", path.display()))
        })?);
        let root = DestinationDirectory::open(&parent)?;
        if root.entry_exists(&name)? {
            return Err(Error::UnsafeDestination(format!(
                "{label} {} already exists; refusing to overwrite it",
                path.display()
            )));
        }
        let path = parent.join(&name);
        Ok(Self { root, name, path })
    }

    fn create(&self) -> Result<DestinationFile> {
        self.root.create_new_file(&self.name)
    }

    fn prepare_resume(src: &dyn ReadOnlySource, path: &Path, label: &str) -> Result<Self> {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let parent = safety::validate_destination(&src.identity(), parent)?;
        let name = PathBuf::from(path.file_name().ok_or_else(|| {
            Error::UnsafeDestination(format!("{label} {} does not name a file", path.display()))
        })?);
        let root = DestinationDirectory::open(&parent)?;
        if !root.entry_exists(&name)? {
            return Err(Error::UnsafeDestination(format!(
                "resume {label} {} does not exist; refusing to create it",
                path.display()
            )));
        }
        let path = parent.join(&name);
        Ok(Self { root, name, path })
    }

    fn open_resume(&self) -> Result<DestinationFile> {
        self.root.open_existing_file(&self.name)
    }
}

/// Run a full rescue acquisition from `src` into a new `dest`.
///
/// An imported map seeds phase statuses. Since `dest` is always new, ranges
/// marked good by the imported map are copied as well; otherwise the new image
/// would contain holes where its map claimed valid data. No existing output is
/// resumed in place.
pub fn rescue_acquire(
    src: &dyn ReadOnlySource,
    dest: &Path,
    options: &RescueOptions,
    progress: &mut dyn FnMut(RescuePhaseSummary),
    existing_map: Option<&crate::mapfile::Mapfile>,
    mapfile_out: Option<&Path>,
) -> Result<RescueResult> {
    rescue_acquire_with_domain(
        src,
        dest,
        options,
        progress,
        existing_map,
        None,
        mapfile_out,
    )
}

/// Run rescue acquisition while restricting every source read to `+` runs in
/// a ddrescue domain map. The domain must cover the exact source size so no
/// unspecified range can be mistaken for selected evidence. Excluded bytes are
/// left zero-filled in the new image and remain `?` in its output map.
///
/// `existing_map` describes acquisition state; `domain_map` only selects which
/// ranges are eligible. The two inputs have deliberately separate semantics.
#[allow(clippy::too_many_arguments)]
pub fn rescue_acquire_with_domain(
    src: &dyn ReadOnlySource,
    dest: &Path,
    options: &RescueOptions,
    progress: &mut dyn FnMut(RescuePhaseSummary),
    existing_map: Option<&crate::mapfile::Mapfile>,
    domain_map: Option<&crate::mapfile::Mapfile>,
    mapfile_out: Option<&Path>,
) -> Result<RescueResult> {
    rescue_acquire_with_operation(
        src,
        dest,
        options,
        progress,
        existing_map,
        domain_map,
        mapfile_out,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn rescue_acquire_with_operation(
    src: &dyn ReadOnlySource,
    dest: &Path,
    options: &RescueOptions,
    progress: &mut dyn FnMut(RescuePhaseSummary),
    existing_map: Option<&crate::mapfile::Mapfile>,
    domain_map: Option<&crate::mapfile::Mapfile>,
    mapfile_out: Option<&Path>,
    operation_id: Option<&str>,
) -> Result<RescueResult> {
    validate_options(options)?;
    let total = src.len();
    if existing_map.is_some_and(|map| map.total_size() > total) {
        return Err(Error::SourceMismatch(format!(
            "rescue map covers {:#x} bytes but the source is only {total:#x} bytes",
            existing_map.map_or(0, |map| map.total_size())
        )));
    }
    let encoded_domain = encode_domain(domain_map, total)?;

    // Validate every output before creating any of them. In particular, an
    // existing source/map/destination path can never reach File::create.
    let image_target = OutputTarget::prepare(src, dest, "rescue image")?;
    let map_target = mapfile_out
        .map(|path| OutputTarget::prepare(src, path, "rescue mapfile"))
        .transpose()?;
    if map_target
        .as_ref()
        .is_some_and(|target| target.path == image_target.path)
    {
        return Err(Error::UnsafeDestination(
            "rescue image and mapfile must be different files".into(),
        ));
    }

    let mut image = image_target.create()?;
    let mut map = match map_target
        .as_ref()
        .map(|target| target.create())
        .transpose()
    {
        Ok(map) => map,
        Err(error) => {
            image.remove();
            return Err(error);
        }
    };
    {
        let file = image_file(&mut image)?;
        file.set_len(total)
            .map_err(|source| Error::Io { offset: 0, source })?;
        file.sync_all()
            .map_err(|source| Error::Io { offset: 0, source })?;
    }

    let mut runs = match existing_map {
        Some(map) => map
            .runs
            .iter()
            .map(|run| RescueRun {
                pos: run.pos,
                size: run.size,
                status: match run.status {
                    crate::mapfile::MapRunStatus::Good => IMPORTED_GOOD,
                    crate::mapfile::MapRunStatus::Bad => '-',
                    crate::mapfile::MapRunStatus::Unknown => '?',
                },
            })
            .collect(),
        None => vec![RescueRun {
            pos: 0,
            size: total,
            status: '?',
        }],
    };
    runs = normalize_rescue_runs(runs, total)?;
    if let Some(domain) = domain_map {
        runs = apply_domain(runs, domain, total)?;
    }
    let image_identity = if map.is_some() {
        rescue_image_identity(image_file(&mut image)?)?
    } else {
        None
    };
    let good_digest = rescue_good_digest(&mut image, &runs, total)?;
    let mut metadata = RescueMapMetadata {
        schema: RESCUE_MAP_SCHEMA,
        source: src.identity(),
        image: image_identity,
        good_digest,
        domain: encoded_domain,
        operation_id: operation_id.map(str::to_owned),
    };
    execute_rescue(
        src,
        &mut image,
        map.as_mut(),
        runs,
        domain_map,
        options,
        progress,
        map_target.map(|target| target.path),
        &mut metadata,
        true,
    )
}

/// Continue an existing native Relift rescue image and map in place.
///
/// `confirm_resume` is the operator's explicit consent to modify both existing
/// files. Without it, neither destination is opened. The map must have been
/// written by this module and contain the exact source identity, complete
/// coverage of the source, and a domain compatible with `domain_map`.
///
/// `domain_map == None` selects the full source. A restricted domain may be
/// resumed with the same or a broader domain, including the full source, but a
/// narrower or disjoint replacement is rejected. Existing `+` ranges are never
/// read again; excluded ranges stay unknown and are not read. Only a map created
/// with `mapfile_out` can be resumed. Foreign and legacy maps fail closed.
#[allow(clippy::too_many_arguments)]
pub fn rescue_resume(
    src: &dyn ReadOnlySource,
    dest: &Path,
    mapfile: &Path,
    options: &RescueOptions,
    progress: &mut dyn FnMut(RescuePhaseSummary),
    domain_map: Option<&crate::mapfile::Mapfile>,
    confirm_resume: bool,
) -> Result<RescueResult> {
    rescue_resume_with_operation(
        src,
        dest,
        mapfile,
        options,
        progress,
        domain_map,
        confirm_resume,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn rescue_resume_with_operation(
    src: &dyn ReadOnlySource,
    dest: &Path,
    mapfile: &Path,
    options: &RescueOptions,
    progress: &mut dyn FnMut(RescuePhaseSummary),
    domain_map: Option<&crate::mapfile::Mapfile>,
    confirm_resume: bool,
    operation_id: Option<&str>,
) -> Result<RescueResult> {
    if !confirm_resume {
        return Err(Error::UnsafeDestination(
            "rescue resume requires explicit operator consent; existing outputs were not opened"
                .into(),
        ));
    }
    validate_options(options)?;
    let total = src.len();
    let requested_domain = encode_domain(domain_map, total)?;
    let image_target = OutputTarget::prepare_resume(src, dest, "image")?;
    let map_target = OutputTarget::prepare_resume(src, mapfile, "mapfile")?;
    if map_target.path == image_target.path {
        return Err(Error::UnsafeDestination(
            "rescue image and mapfile must be different files".into(),
        ));
    }

    // Open both leaves through their validated directory handles. No file is
    // truncated or resized during resume preflight.
    let mut image = image_target.open_resume()?;
    let mut map = map_target.open_resume()?;
    let image_identity = {
        let image_handle = image_file(&mut image)?;
        let map_handle = map
            .file
            .as_ref()
            .ok_or_else(|| Error::Other("rescue mapfile did not contain a file handle".into()))?;
        if src.is_same_file(image_handle)? {
            return Err(Error::UnsafeDestination(
                "rescue image is the same underlying file as the read-only source; refusing to resume"
                    .into(),
            ));
        }
        if src.is_same_file(map_handle)? {
            return Err(Error::UnsafeDestination(
                "rescue mapfile is the same underlying file as the read-only source; refusing to resume"
                    .into(),
            ));
        }
        if files_are_same(image_handle, map_handle)? {
            return Err(Error::UnsafeDestination(
                "rescue image and mapfile are the same underlying file; refusing to resume".into(),
            ));
        }
        let output_len = image_handle
            .metadata()
            .map_err(|source| Error::Io { offset: 0, source })?
            .len();
        if output_len != total {
            return Err(Error::Session(format!(
                "rescue image is {output_len} bytes, expected exactly {total}; refusing to resume"
            )));
        }
        rescue_image_identity(image_handle)?
    };

    let (parsed_map, metadata) = read_native_resume_map(&mut map)?;
    if metadata.operation_id.as_deref() != operation_id {
        return Err(Error::Session(match (metadata.operation_id.as_deref(), operation_id) {
            (Some(_), None) => "this map belongs to an ordered rescue plan; resume it with rescue-run instead of the generic domain-resume command".into(),
            (None, Some(_)) => "this map was not created by the requested ordered rescue plan; refusing to modify it".into(),
            _ => "rescue plan identity does not match the output map; refusing to resume a different or modified plan".into(),
        }));
    }
    let current_image = image_identity.ok_or_else(|| {
        Error::UnsafeDestination(
            "this platform cannot prove the rescued image's file identity; refusing resume".into(),
        )
    })?;
    if metadata.image != Some(current_image) {
        return Err(Error::Session(
            "rescue map belongs to a different or replaced image file; refusing to resume".into(),
        ));
    }
    crate::source::ensure_same_source(&metadata.source, &src.identity())?;
    if metadata.source.size != total {
        return Err(Error::SourceMismatch(format!(
            "rescue map source size is {} bytes, expected {total}",
            metadata.source.size
        )));
    }
    crate::mapfile::validate_runs(&parsed_map.runs, total).map_err(|error| {
        Error::SourceMismatch(format!(
            "resume map must completely cover the exact {total}-byte source: {error}"
        ))
    })?;
    validate_stored_domain(metadata.domain.as_deref(), total)?;
    validate_domain_expansion(metadata.domain.as_deref(), requested_domain.as_deref())?;

    let mut runs: Vec<RescueRun> = parsed_map
        .runs
        .iter()
        .map(|run| RescueRun {
            pos: run.pos,
            size: run.size,
            status: match run.status {
                crate::mapfile::MapRunStatus::Good => '+',
                crate::mapfile::MapRunStatus::Bad => '-',
                crate::mapfile::MapRunStatus::Unknown => '?',
            },
        })
        .collect();
    validate_runs_against_domain(&runs, metadata.domain.as_deref())?;
    runs = normalize_rescue_runs(runs, total)?;
    // Verify committed output without touching source `+` ranges. Bytes still
    // unfinished in the map are masked out, so an image write that preceded a
    // lost map commit is safely retried instead of causing a false mismatch.
    let good_digest = rescue_good_digest(&mut image, &runs, total)?;
    if metadata.good_digest != good_digest {
        return Err(Error::Session(
            "rescued image content differs from the durable good-range checkpoint; refusing to resume"
                .into(),
        ));
    }
    if let Some(domain) = domain_map {
        runs = apply_domain(runs, domain, total)?;
    }
    let mut metadata = RescueMapMetadata {
        schema: RESCUE_MAP_SCHEMA,
        source: src.identity(),
        image: Some(current_image),
        good_digest,
        domain: requested_domain,
        operation_id: operation_id.map(str::to_owned),
    };
    execute_rescue(
        src,
        &mut image,
        Some(&mut map),
        runs,
        domain_map,
        options,
        progress,
        Some(map_target.path),
        &mut metadata,
        false,
    )
}

/// One logical domain in an ordered rescue plan. The executor forms cumulative
/// unions internally, so independent maps may overlap without causing acquired-
/// good ranges to be read again.
#[derive(Debug, Clone)]
pub struct RescuePhaseMap {
    pub id: String,
    pub map: crate::mapfile::Mapfile,
}

/// Final accounting for an ordered, optionally resumed phase execution.
#[derive(Debug, Clone)]
pub struct RescuePlanRunResult {
    pub operation_id: String,
    pub resumed: bool,
    /// Includes phases whose complete domain was already covered by an earlier
    /// cumulative selection. Every listed phase is represented by the final map.
    pub completed_phases: Vec<String>,
    pub result: RescueResult,
}

/// Execute ordered phase maps into one image and one native resumable map.
///
/// `operation_id` must be a lowercase SHA-256 digest of the exact manifest and
/// phase-map bytes. It is persisted in the native map and checked on every
/// resume. With `resume = true`, the saved domain must exactly match a phase in
/// this plan; arbitrary or foreign checkpoints are never modified. The current
/// interrupted phase is rerun only for unfinished/bad ranges. Existing `+`
/// ranges are skipped by the same durable image/map commit protocol used by
/// generic native rescue.
pub fn rescue_execute_plan(
    src: &dyn ReadOnlySource,
    dest: &Path,
    mapfile: &Path,
    phases: &[RescuePhaseMap],
    operation_id: &str,
    options: &RescueOptions,
    progress: &mut dyn FnMut(&str, RescuePhaseSummary),
    resume: bool,
) -> Result<RescuePlanRunResult> {
    validate_options(options)?;
    if operation_id.len() != 64
        || !operation_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::invalid(
            "ordered rescue operation id must be one lowercase SHA-256 hex digest",
        ));
    }
    if phases.is_empty() {
        return Err(Error::invalid(
            "ordered rescue requires at least one phase map",
        ));
    }

    struct CumulativePhase {
        id: String,
        map: crate::mapfile::Mapfile,
        encoded: Option<Vec<RescueDomainRun>>,
    }

    let total = src.len();
    let mut selected = Vec::new();
    let mut cumulative = Vec::with_capacity(phases.len());
    let mut phase_ids = std::collections::BTreeSet::new();
    for phase in phases {
        if phase.id.trim().is_empty() || !phase_ids.insert(phase.id.clone()) {
            return Err(Error::invalid(
                "ordered rescue phase ids must be non-empty and unique",
            ));
        }
        crate::mapfile::validate_runs(&phase.map.runs, total).map_err(|error| {
            Error::SourceMismatch(format!(
                "phase {} must describe the exact {total}-byte source: {error}",
                phase.id
            ))
        })?;
        selected.extend(
            phase
                .map
                .runs
                .iter()
                .filter(|run| run.status == crate::mapfile::MapRunStatus::Good)
                .copied(),
        );
        let map = crate::mapfile::Mapfile {
            runs: crate::mapfile::normalize_runs(selected.clone(), total),
            ..Default::default()
        };
        let encoded = encode_domain(Some(&map), total).map_err(|error| {
            Error::invalid(format!(
                "cumulative domain through phase {} is empty or invalid: {error}",
                phase.id
            ))
        })?;
        cumulative.push(CumulativePhase {
            id: phase.id.clone(),
            map,
            encoded,
        });
    }

    let start = if resume {
        // This bounded, read-only inspection chooses the phase to continue. The
        // anchored resume path below repeats every identity and plan check
        // immediately before modifying the image or map.
        let checkpoint = crate::mapfile::load_mapfile(mapfile).map_err(|error| {
            Error::Session(format!(
                "could not inspect ordered rescue checkpoint: {error}"
            ))
        })?;
        let metadata = decode_rescue_map_metadata(&checkpoint)?;
        if metadata.operation_id.as_deref() != Some(operation_id) {
            return Err(Error::Session(
                "ordered rescue checkpoint belongs to a different or modified plan".into(),
            ));
        }
        crate::source::ensure_same_source(&metadata.source, &src.identity())?;
        cumulative
            .iter()
            .position(|phase| phase.encoded == metadata.domain)
            .ok_or_else(|| {
                Error::SourceMismatch(
                    "ordered rescue checkpoint domain does not match any phase boundary in this plan"
                        .into(),
                )
            })?
    } else {
        0
    };

    let mut completed_phases = Vec::with_capacity(phases.len() - start);
    let mut last_result = None;
    for index in start..cumulative.len() {
        let phase = &cumulative[index];
        // Independent phase maps can be strict subsets of earlier coverage. Do
        // not start another retry cycle when their cumulative domain is equal.
        if index > start && cumulative[index - 1].encoded == phase.encoded {
            completed_phases.push(phase.id.clone());
            continue;
        }
        let result = if index == 0 && !resume {
            let mut phase_progress = |summary| progress(&phase.id, summary);
            rescue_acquire_with_operation(
                src,
                dest,
                options,
                &mut phase_progress,
                None,
                Some(&phase.map),
                Some(mapfile),
                Some(operation_id),
            )?
        } else {
            let mut phase_progress = |summary| progress(&phase.id, summary);
            rescue_resume_with_operation(
                src,
                dest,
                mapfile,
                options,
                &mut phase_progress,
                Some(&phase.map),
                true,
                Some(operation_id),
            )?
        };
        completed_phases.push(phase.id.clone());
        last_result = Some(result);
    }

    let result = last_result
        .ok_or_else(|| Error::Other("ordered rescue produced no acquisition result".into()))?;
    Ok(RescuePlanRunResult {
        operation_id: operation_id.to_string(),
        resumed: resume,
        completed_phases,
        result,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_rescue(
    src: &dyn ReadOnlySource,
    image: &mut DestinationFile,
    mut map: Option<&mut DestinationFile>,
    mut runs: Vec<RescueRun>,
    domain_map: Option<&crate::mapfile::Mapfile>,
    options: &RescueOptions,
    progress: &mut dyn FnMut(RescuePhaseSummary),
    mapfile_path: Option<PathBuf>,
    metadata: &mut RescueMapMetadata,
    copy_imported_good: bool,
) -> Result<RescueResult> {
    let total = src.len();
    if let Some(map) = map.as_deref_mut() {
        write_rescue_map(map, &runs, total, metadata)?;
    }

    let mut phases = Vec::new();
    let copy_statuses = if copy_imported_good {
        vec!['?', IMPORTED_GOOD]
    } else {
        // A resumed `+` run describes bytes already synced before its map
        // commit. Unlike create-new with an imported map, it must not be read.
        vec!['?']
    };
    for (phase, pass, statuses, width) in [
        (RescuePhase::Copy, 1, copy_statuses, options.block_size),
        (RescuePhase::Trim, 1, vec!['*'], options.sub_block_size),
        (RescuePhase::Sweep, 1, vec!['?'], options.block_size),
        (RescuePhase::Scrape, 1, vec!['*', '/'], options.sector_size),
    ] {
        let summary = rescue_phase(
            src,
            image,
            map.as_deref_mut(),
            &mut runs,
            phase,
            pass,
            &statuses,
            width,
            options,
            progress,
            metadata,
        )?;
        phases.push(summary);
    }
    for pass in 1..=options.retry_passes {
        let summary = rescue_phase(
            src,
            image,
            map.as_deref_mut(),
            &mut runs,
            RescuePhase::Retry,
            pass,
            &['-'],
            options.sub_block_size,
            options,
            progress,
            metadata,
        )?;
        phases.push(summary);
    }

    image_file(image)?
        .sync_all()
        .map_err(|source| Error::Io { offset: 0, source })?;
    if let Some(map) = map {
        write_rescue_map(map, &runs, total, metadata)?;
    }

    let (good_bytes, bad_bytes, unknown_bytes) = status_totals(&runs);
    let domain_bytes = domain_map.map(|map| map.good_bytes());
    let excluded_bytes = runs
        .iter()
        .filter(|run| run.status == DOMAIN_EXCLUDED)
        .fold(0u64, |total, run| total.saturating_add(run.size));
    let runs = runs
        .into_iter()
        .map(|mut run| {
            if matches!(run.status, DOMAIN_EXCLUDED | IMPORTED_GOOD) {
                run.status = '?';
            }
            run
        })
        .collect();
    Ok(RescueResult {
        total,
        good_bytes,
        bad_bytes,
        unknown_bytes,
        domain_bytes,
        excluded_bytes,
        phases,
        runs,
        mapfile_path,
    })
}

fn encode_domain(
    domain: Option<&crate::mapfile::Mapfile>,
    total: u64,
) -> Result<Option<Vec<RescueDomainRun>>> {
    let Some(domain) = domain else {
        return Ok(None);
    };
    crate::mapfile::validate_runs(&domain.runs, total).map_err(|error| {
        Error::SourceMismatch(format!(
            "domain map must describe the exact {total}-byte source: {error}"
        ))
    })?;
    if domain.good_bytes() == 0 {
        return Err(Error::invalid(
            "domain map selects no source bytes; refusing an empty rescue domain",
        ));
    }
    if domain.good_bytes() == total {
        return Ok(None);
    }
    let mut selected: Vec<RescueDomainRun> = Vec::new();
    for run in domain
        .runs
        .iter()
        .filter(|run| run.status == crate::mapfile::MapRunStatus::Good)
    {
        if let Some(last) = selected.last_mut() {
            if last.pos.saturating_add(last.size) == run.pos {
                last.size = last.size.saturating_add(run.size);
                continue;
            }
        }
        selected.push(RescueDomainRun {
            pos: run.pos,
            size: run.size,
        });
    }
    Ok(Some(selected))
}

fn read_native_resume_map(
    output: &mut DestinationFile,
) -> Result<(crate::mapfile::Mapfile, RescueMapMetadata)> {
    let file = output
        .file
        .as_mut()
        .ok_or_else(|| Error::Other("rescue mapfile did not contain a file handle".into()))?;
    let length = file
        .metadata()
        .map_err(|source| Error::Io { offset: 0, source })?
        .len();
    if length > crate::mapfile::MAX_MAPFILE_BYTES {
        return Err(Error::Session(format!(
            "resume mapfile is {length} bytes (limit {})",
            crate::mapfile::MAX_MAPFILE_BYTES
        )));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|source| Error::Io { offset: 0, source })?;
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(crate::mapfile::MAX_MAPFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| Error::Io { offset: 0, source })?;
    if bytes.len() as u64 > crate::mapfile::MAX_MAPFILE_BYTES {
        return Err(Error::Session(
            "resume mapfile exceeds its size limit".into(),
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| Error::Session("resume mapfile is not valid UTF-8".into()))?;
    let parsed = crate::mapfile::parse_mapfile(&text)
        .map_err(|error| Error::Session(format!("could not parse resume mapfile: {error}")))?;
    let metadata = decode_rescue_map_metadata(&parsed)?;
    Ok((parsed, metadata))
}

fn decode_rescue_map_metadata(parsed: &crate::mapfile::Mapfile) -> Result<RescueMapMetadata> {
    let mut records = parsed
        .comments
        .iter()
        .filter_map(|comment| comment.strip_prefix(RESCUE_MAP_METADATA_PREFIX));
    let record = records.next().ok_or_else(|| {
        Error::Session(
            "resume mapfile lacks Relift source/domain metadata; foreign and legacy maps are not resumable"
                .into(),
        )
    })?;
    if records.next().is_some() {
        return Err(Error::Session(
            "resume mapfile contains multiple Relift metadata records".into(),
        ));
    }
    let metadata: RescueMapMetadata = serde_json::from_str(record)
        .map_err(|error| Error::Session(format!("invalid Relift rescue metadata: {error}")))?;
    if metadata.schema != RESCUE_MAP_SCHEMA {
        return Err(Error::Session(format!(
            "unsupported rescue map schema {}; expected {RESCUE_MAP_SCHEMA}",
            metadata.schema
        )));
    }
    Ok(metadata)
}

fn validate_stored_domain(domain: Option<&[RescueDomainRun]>, total: u64) -> Result<()> {
    let Some(runs) = domain else {
        return Ok(());
    };
    if runs.is_empty() {
        return Err(Error::Session(
            "resume metadata contains an empty rescue domain".into(),
        ));
    }
    let mut previous_end = 0u64;
    for run in runs {
        let end = run
            .pos
            .checked_add(run.size)
            .ok_or_else(|| Error::Session("resume domain range overflows".into()))?;
        if run.size == 0 || run.pos < previous_end || end > total {
            return Err(Error::Session(
                "resume metadata contains an invalid or out-of-source domain".into(),
            ));
        }
        previous_end = end;
    }
    Ok(())
}

fn validate_domain_expansion(
    previous: Option<&[RescueDomainRun]>,
    requested: Option<&[RescueDomainRun]>,
) -> Result<()> {
    match (previous, requested) {
        (None, None) | (Some(_), None) => Ok(()),
        (None, Some(_)) => Err(Error::SourceMismatch(
            "resume cannot narrow a full-source rescue to a restricted domain".into(),
        )),
        (Some(previous), Some(requested)) => {
            for old in previous {
                let old_end = old.pos.saturating_add(old.size);
                let contained = requested
                    .iter()
                    .any(|new| new.pos <= old.pos && new.pos.saturating_add(new.size) >= old_end);
                if !contained {
                    return Err(Error::SourceMismatch(format!(
                        "resume domain does not contain the previous selected range {:#x}+{:#x}",
                        old.pos, old.size
                    )));
                }
            }
            Ok(())
        }
    }
}

fn validate_runs_against_domain(
    runs: &[RescueRun],
    domain: Option<&[RescueDomainRun]>,
) -> Result<()> {
    let Some(domain) = domain else {
        return Ok(());
    };
    for run in runs.iter().filter(|run| run.status != '?') {
        let end = run.pos.saturating_add(run.size);
        let contained = domain.iter().any(|selected| {
            selected.pos <= run.pos && selected.pos.saturating_add(selected.size) >= end
        });
        if !contained {
            return Err(Error::Session(format!(
                "resume map records acquired data outside its saved domain at {:#x}+{:#x}",
                run.pos, run.size
            )));
        }
    }
    Ok(())
}

/// Intersect acquisition statuses with the domain's good runs. This is a
/// linear walk over both already validated, contiguous maps. Keeping a private
/// excluded status lets every existing phase skip non-domain ranges without
/// ever presenting them as acquired bytes.
fn apply_domain(
    runs: Vec<RescueRun>,
    domain: &crate::mapfile::Mapfile,
    total: u64,
) -> Result<Vec<RescueRun>> {
    let mut output = Vec::new();
    let mut domain_index = 0usize;
    for run in runs {
        let run_end = run.pos.saturating_add(run.size).min(total);
        let mut cursor = run.pos;
        while cursor < run_end {
            while domain
                .runs
                .get(domain_index)
                .is_some_and(|range| range.pos.saturating_add(range.size) <= cursor)
            {
                domain_index += 1;
            }
            let range = domain.runs.get(domain_index).ok_or_else(|| {
                Error::Corrupt("domain map ended before the acquisition map".into())
            })?;
            if range.pos > cursor {
                let end = range.pos.min(run_end);
                output.push(RescueRun {
                    pos: cursor,
                    size: end - cursor,
                    status: DOMAIN_EXCLUDED,
                });
                cursor = end;
                continue;
            }
            let end = range.pos.saturating_add(range.size).min(run_end);
            if end <= cursor {
                return Err(Error::Corrupt(
                    "domain map made no forward progress during intersection".into(),
                ));
            }
            output.push(RescueRun {
                pos: cursor,
                size: end - cursor,
                status: if range.status == crate::mapfile::MapRunStatus::Good {
                    run.status
                } else {
                    DOMAIN_EXCLUDED
                },
            });
            cursor = end;
        }
    }

    let mut expected = 0u64;
    for run in &output {
        if run.pos != expected || run.size == 0 {
            return Err(Error::Corrupt(
                "domain intersection did not preserve contiguous source coverage".into(),
            ));
        }
        expected = expected
            .checked_add(run.size)
            .ok_or_else(|| Error::Corrupt("domain intersection overflow".into()))?;
    }
    if expected != total {
        return Err(Error::Corrupt(format!(
            "domain intersection covers {expected} bytes, expected {total}"
        )));
    }
    normalize_rescue_runs(output, total)
}

fn validate_options(options: &RescueOptions) -> Result<()> {
    for (name, value) in [
        ("block size", options.block_size),
        ("sector size", options.sector_size),
        ("sub-block size", options.sub_block_size),
    ] {
        if value == 0 || value > MAX_BLOCK_ALLOCATION {
            return Err(Error::invalid(format!(
                "rescue {name} must be between 1 and {MAX_BLOCK_ALLOCATION} bytes"
            )));
        }
    }
    if options.sector_size > options.sub_block_size || options.sub_block_size > options.block_size {
        return Err(Error::invalid(
            "rescue sector size must not exceed sub-block size, and sub-block size must not exceed block size",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn rescue_phase(
    src: &dyn ReadOnlySource,
    image: &mut DestinationFile,
    mut map: Option<&mut DestinationFile>,
    runs: &mut Vec<RescueRun>,
    phase: RescuePhase,
    pass: u32,
    statuses: &[char],
    width: u64,
    options: &RescueOptions,
    progress: &mut dyn FnMut(RescuePhaseSummary),
    metadata: &mut RescueMapMetadata,
) -> Result<RescuePhaseSummary> {
    let started = Instant::now();
    let mut bytes = 0u64;
    let mut cursor = None;
    while let Some((pos, len)) = next_chunk(runs, statuses, width, options.reverse, &mut cursor) {
        if options.cancelled.load(Ordering::Relaxed) {
            if let Some(map) = map.as_deref_mut() {
                write_rescue_map(map, runs, src.len(), metadata)?;
            }
            return Err(Error::Cancelled);
        }
        let outcome = read_chunk(src, pos, len as usize, options, phase)?;
        if outcome.slow {
            set_run_status(runs, pos, len, '?')?;
        } else {
            // Without a map there is no resume checkpoint to integrity-check;
            // do not add output readback overhead to a create-only acquisition.
            let track_digest = map.is_some();
            let previous_digests = if track_digest {
                good_digests_for_range(image, runs, pos, len, src.len())?
            } else {
                Vec::new()
            };
            let file = image_file(image)?;
            file.seek(SeekFrom::Start(pos))
                .map_err(|source| Error::Io {
                    offset: pos,
                    source,
                })?;
            file.write_all(&outcome.buf).map_err(|source| Error::Io {
                offset: pos,
                source,
            })?;
            file.sync_all().map_err(|source| Error::Io {
                offset: pos,
                source,
            })?;
            let unfinished = match phase {
                RescuePhase::Copy | RescuePhase::Sweep => '*',
                RescuePhase::Trim => '/',
                RescuePhase::Scrape | RescuePhase::Retry => '-',
                RescuePhase::Done => '-',
            };
            for (start, length) in outcome.good {
                set_run_status(runs, start, length, '+')?;
            }
            for (start, length) in outcome.bad {
                set_run_status(runs, start, length, unfinished)?;
            }
            if track_digest {
                update_good_digest(
                    image,
                    runs,
                    src.len(),
                    previous_digests,
                    &mut metadata.good_digest,
                )?;
            }
        }
        if let Some(map) = map.as_deref_mut() {
            write_rescue_map(map, runs, src.len(), metadata)?;
        }
        bytes = bytes.saturating_add(len);
        if options.max_bad_blocks > 0 {
            let bad_blocks = runs
                .iter()
                .filter(|run| matches!(run.status, '*' | '/' | '-'))
                .count() as u64;
            if bad_blocks > options.max_bad_blocks {
                return Err(Error::Other(format!(
                    "rescue stopped after exceeding the {} bad-block limit",
                    options.max_bad_blocks
                )));
            }
        }
        progress(RescuePhaseSummary {
            phase,
            pass,
            bytes,
            elapsed_seconds: started.elapsed().as_secs_f64(),
        });
    }
    Ok(RescuePhaseSummary {
        phase,
        pass,
        bytes,
        elapsed_seconds: started.elapsed().as_secs_f64(),
    })
}

struct ChunkOutcome {
    buf: Vec<u8>,
    good: Vec<(u64, u64)>,
    bad: Vec<(u64, u64)>,
    slow: bool,
}

fn read_chunk(
    src: &dyn ReadOnlySource,
    pos: u64,
    len: usize,
    options: &RescueOptions,
    phase: RescuePhase,
) -> Result<ChunkOutcome> {
    let mut buf = vec![0u8; len];
    let started = Instant::now();
    match src.read_at(pos, &mut buf) {
        Ok(n) => {
            let n = n.min(len);
            if phase == RescuePhase::Copy
                && !options.read_timeout.is_zero()
                && started.elapsed() > options.read_timeout
            {
                return Ok(ChunkOutcome {
                    buf,
                    good: Vec::new(),
                    bad: Vec::new(),
                    slow: true,
                });
            }
            let mut good = Vec::new();
            let mut bad = Vec::new();
            if n > 0 {
                good.push((pos, n as u64));
            }
            if n < len {
                bad.push((pos + n as u64, (len - n) as u64));
            }
            return Ok(ChunkOutcome {
                buf,
                good,
                bad,
                slow: false,
            });
        }
        Err(_) => {}
    }

    // A failed large read is retried sector by sector. Good and bad bytes keep
    // their original offsets; buffers are never compacted toward `pos`.
    let mut good = Vec::new();
    let mut bad = Vec::new();
    let sector_size = options.sector_size as usize;
    let mut relative = 0usize;
    while relative < len {
        let want = (len - relative).min(sector_size);
        let at = pos + relative as u64;
        match src.read_at(at, &mut buf[relative..relative + want]) {
            Ok(n) => {
                let n = n.min(want);
                if n > 0 {
                    good.push((at, n as u64));
                }
                if n < want {
                    bad.push((at + n as u64, (want - n) as u64));
                }
            }
            Err(_) => bad.push((at, want as u64)),
        }
        relative += want;
    }
    Ok(ChunkOutcome {
        buf,
        good: merge_ranges(good),
        bad: merge_ranges(bad),
        slow: false,
    })
}

fn merge_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable_by_key(|(start, _)| *start);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, length) in ranges.into_iter().filter(|(_, length)| *length > 0) {
        if let Some((last_start, last_length)) = merged.last_mut() {
            if last_start.saturating_add(*last_length) == start {
                *last_length = last_length.saturating_add(length);
                continue;
            }
        }
        merged.push((start, length));
    }
    merged
}

/// Select the next chunk without allocating a work item for every source block.
fn next_chunk(
    runs: &[RescueRun],
    statuses: &[char],
    width: u64,
    reverse: bool,
    cursor: &mut Option<u64>,
) -> Option<(u64, u64)> {
    if reverse {
        let limit = cursor.unwrap_or_else(|| {
            runs.iter()
                .map(|run| run.pos.saturating_add(run.size))
                .max()
                .unwrap_or(0)
        });
        let run = runs.iter().rev().find(|run| {
            statuses.contains(&run.status)
                && run.pos < limit
                && run.pos.saturating_add(run.size) > 0
        })?;
        let end = run.pos.saturating_add(run.size).min(limit);
        if end <= run.pos {
            *cursor = Some(run.pos);
            return None;
        }
        let len = (end - run.pos).min(width);
        let pos = end - len;
        *cursor = Some(pos);
        Some((pos, len))
    } else {
        let start = cursor.unwrap_or(0);
        let run = runs.iter().find(|run| {
            statuses.contains(&run.status) && run.pos.saturating_add(run.size) > start
        })?;
        let pos = run.pos.max(start);
        let len = run
            .pos
            .saturating_add(run.size)
            .saturating_sub(pos)
            .min(width);
        if len == 0 {
            *cursor = Some(pos.saturating_add(1));
            return None;
        }
        *cursor = Some(pos.saturating_add(len));
        Some((pos, len))
    }
}

/// Change one absolute range, splitting only intersecting run boundaries.
fn set_run_status(runs: &mut Vec<RescueRun>, pos: u64, len: u64, status: char) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    let end = pos
        .checked_add(len)
        .ok_or_else(|| Error::Corrupt("rescue range overflow".into()))?;
    let mut updated = Vec::with_capacity(runs.len().saturating_add(2));
    let mut covered = 0u64;
    for run in runs.iter().copied() {
        let run_end = run.pos.saturating_add(run.size);
        let start = pos.max(run.pos);
        let stop = end.min(run_end);
        if start >= stop {
            updated.push(run);
            continue;
        }
        if run.pos < start {
            updated.push(RescueRun {
                pos: run.pos,
                size: start - run.pos,
                status: run.status,
            });
        }
        updated.push(RescueRun {
            pos: start,
            size: stop - start,
            status,
        });
        covered = covered.saturating_add(stop - start);
        if stop < run_end {
            updated.push(RescueRun {
                pos: stop,
                size: run_end - stop,
                status: run.status,
            });
        }
    }
    if covered != len {
        return Err(Error::Corrupt(format!(
            "rescue status update at {pos:#x}+{len:#x} exceeds the source map"
        )));
    }
    *runs = normalize_rescue_runs(
        updated,
        runs.iter()
            .map(|run| run.pos.saturating_add(run.size))
            .max()
            .unwrap_or(0),
    )?;
    Ok(())
}

/// Ensure runs cover `[0, total)` contiguously and merge adjacent statuses.
fn normalize_rescue_runs(mut runs: Vec<RescueRun>, total: u64) -> Result<Vec<RescueRun>> {
    runs.sort_by_key(|run| run.pos);
    let mut out: Vec<RescueRun> = Vec::new();
    let mut pos = 0u64;
    for run in runs {
        if run.size == 0 || run.pos >= total {
            continue;
        }
        let run_end = run.pos.saturating_add(run.size).min(total);
        if run.pos > pos {
            out.push(RescueRun {
                pos,
                size: run.pos - pos,
                status: '?',
            });
        }
        let start = run.pos.max(pos);
        if start < run_end {
            out.push(RescueRun {
                pos: start,
                size: run_end - start,
                status: run.status,
            });
            pos = run_end;
        }
        if out.len() > MAX_RUNS {
            return Err(Error::Corrupt("rescue map contains too many runs".into()));
        }
    }
    if pos < total {
        out.push(RescueRun {
            pos,
            size: total - pos,
            status: '?',
        });
    }
    let mut merged: Vec<RescueRun> = Vec::with_capacity(out.len());
    for run in out {
        if let Some(last) = merged.last_mut() {
            if last.status == run.status && last.pos.saturating_add(last.size) == run.pos {
                last.size = last.size.saturating_add(run.size);
                continue;
            }
        }
        merged.push(run);
    }
    Ok(merged)
}

fn status_totals(runs: &[RescueRun]) -> (u64, u64, u64) {
    let mut good = 0u64;
    let mut bad = 0u64;
    let mut unknown = 0u64;
    for run in runs {
        match run.status {
            '+' => good = good.saturating_add(run.size),
            '-' => bad = bad.saturating_add(run.size),
            _ => unknown = unknown.saturating_add(run.size),
        }
    }
    (good, bad, unknown)
}

fn rescue_good_digest(
    image: &mut DestinationFile,
    runs: &[RescueRun],
    total: u64,
) -> Result<[u8; 32]> {
    let mut aggregate = [0u8; 32];
    let mut run_index = 0usize;
    let mut cursor = 0u64;
    while run_index < runs.len() {
        while runs
            .get(run_index)
            .is_some_and(|run| run.status != '+' || run.pos.saturating_add(run.size) <= cursor)
        {
            run_index += 1;
        }
        let Some(run) = runs.get(run_index) else {
            break;
        };
        let block_start = (run.pos.max(cursor) / GOOD_DIGEST_BLOCK) * GOOD_DIGEST_BLOCK;
        if block_start >= total {
            break;
        }
        if let Some(digest) = good_block_digest(image, runs, total, block_start)? {
            xor_digest(&mut aggregate, &digest);
        }
        cursor = block_start.saturating_add(GOOD_DIGEST_BLOCK).min(total);
        while runs
            .get(run_index)
            .is_some_and(|run| run.pos.saturating_add(run.size) <= cursor)
        {
            run_index += 1;
        }
    }
    Ok(aggregate)
}

fn good_digests_for_range(
    image: &mut DestinationFile,
    runs: &[RescueRun],
    pos: u64,
    len: u64,
    total: u64,
) -> Result<Vec<(u64, Option<[u8; 32]>)>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let end = pos
        .checked_add(len)
        .ok_or_else(|| Error::Corrupt("rescue digest range overflow".into()))?;
    let mut block = (pos / GOOD_DIGEST_BLOCK) * GOOD_DIGEST_BLOCK;
    let mut output = Vec::new();
    while block < end {
        output.push((block, good_block_digest(image, runs, total, block)?));
        block = block.saturating_add(GOOD_DIGEST_BLOCK);
    }
    Ok(output)
}

fn update_good_digest(
    image: &mut DestinationFile,
    runs: &[RescueRun],
    total: u64,
    previous: Vec<(u64, Option<[u8; 32]>)>,
    aggregate: &mut [u8; 32],
) -> Result<()> {
    for (block, old) in previous {
        if let Some(old) = old {
            xor_digest(aggregate, &old);
        }
        if let Some(new) = good_block_digest(image, runs, total, block)? {
            xor_digest(aggregate, &new);
        }
    }
    Ok(())
}

/// Hash only map-committed bytes in one fixed block. The position and good-bit
/// mask preserve offsets and prevent unfinished bytes from affecting resume
/// validation. Blocks with no good bytes have no aggregate contribution.
fn good_block_digest(
    image: &mut DestinationFile,
    runs: &[RescueRun],
    total: u64,
    block_start: u64,
) -> Result<Option<[u8; 32]>> {
    if block_start >= total {
        return Ok(None);
    }
    let block_end = block_start.saturating_add(GOOD_DIGEST_BLOCK).min(total);
    let block_len = (block_end - block_start) as usize;
    let mut mask = [0u8; (GOOD_DIGEST_BLOCK / 8) as usize];
    let first = runs.partition_point(|run| run.pos.saturating_add(run.size) <= block_start);
    let mut has_good = false;
    for run in &runs[first..] {
        if run.pos >= block_end {
            break;
        }
        if run.status != '+' {
            continue;
        }
        let start = run.pos.max(block_start);
        let end = run.pos.saturating_add(run.size).min(block_end);
        for at in start..end {
            let relative = (at - block_start) as usize;
            mask[relative / 8] |= 1u8 << (relative % 8);
        }
        has_good = has_good || start < end;
    }
    if !has_good {
        return Ok(None);
    }

    let mut data = vec![0u8; block_len];
    let file = image_file(image)?;
    file.seek(SeekFrom::Start(block_start))
        .map_err(|source| Error::Io {
            offset: block_start,
            source,
        })?;
    file.read_exact(&mut data).map_err(|source| Error::Io {
        offset: block_start,
        source,
    })?;
    for (relative, byte) in data.iter_mut().enumerate() {
        if mask[relative / 8] & (1u8 << (relative % 8)) == 0 {
            *byte = 0;
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(b"relift-rescue-good-block-v1");
    hasher.update(block_start.to_le_bytes());
    hasher.update((block_len as u64).to_le_bytes());
    hasher.update(mask);
    hasher.update(&data);
    Ok(Some(hasher.finalize().into()))
}

fn xor_digest(aggregate: &mut [u8; 32], contribution: &[u8; 32]) {
    for (aggregate, contribution) in aggregate.iter_mut().zip(contribution) {
        *aggregate ^= contribution;
    }
}

fn image_file(image: &mut DestinationFile) -> Result<&mut std::fs::File> {
    image
        .file
        .as_mut()
        .ok_or_else(|| Error::Other("rescue image did not contain a file handle".into()))
}

#[cfg(unix)]
fn rescue_image_identity(file: &std::fs::File) -> Result<Option<RescueImageIdentity>> {
    use std::os::unix::fs::MetadataExt;

    let metadata = file
        .metadata()
        .map_err(|source| Error::Io { offset: 0, source })?;
    Ok(Some(RescueImageIdentity {
        volume: metadata.dev(),
        index: metadata.ino(),
    }))
}

#[cfg(windows)]
fn rescue_image_identity(file: &std::fs::File) -> Result<Option<RescueImageIdentity>> {
    use std::os::windows::io::AsRawHandle;

    let mut info = windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` is a live handle and `info` is a writable output structure
    // of the exact type required by GetFileInformationByHandle.
    let succeeded = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle(
            file.as_raw_handle(),
            &mut info,
        )
    };
    if succeeded == 0 {
        return Err(Error::Io {
            offset: 0,
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(Some(RescueImageIdentity {
        volume: u64::from(info.dwVolumeSerialNumber),
        index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    }))
}

#[cfg(not(any(unix, windows)))]
fn rescue_image_identity(_file: &std::fs::File) -> Result<Option<RescueImageIdentity>> {
    Ok(None)
}

/// Persist complete map coverage after each processed chunk.
fn write_rescue_map(
    output: &mut DestinationFile,
    runs: &[RescueRun],
    total: u64,
    metadata: &RescueMapMetadata,
) -> Result<()> {
    // Encode before touching the durable checkpoint. Serialization failure must
    // not destroy an otherwise resumable map.
    let metadata = serde_json::to_string(metadata)
        .map_err(|error| Error::Other(format!("could not encode rescue metadata: {error}")))?;
    let file = output
        .file
        .as_mut()
        .ok_or_else(|| Error::Other("rescue mapfile did not contain a file handle".into()))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|source| Error::Io { offset: 0, source })?;
    file.set_len(0)
        .map_err(|source| Error::Io { offset: 0, source })?;
    writeln!(file, "# Mapfile. Created by Relift rescue")
        .map_err(|source| Error::Io { offset: 0, source })?;
    writeln!(file, "# Rescue domain: {total} bytes")
        .map_err(|source| Error::Io { offset: 0, source })?;
    writeln!(file, "# {RESCUE_MAP_METADATA_PREFIX}{metadata}")
        .map_err(|source| Error::Io { offset: 0, source })?;
    for run in runs {
        let status = if matches!(run.status, DOMAIN_EXCLUDED | IMPORTED_GOOD) {
            '?'
        } else {
            run.status
        };
        writeln!(file, "0x{:08x} 0x{:08x} {}", run.pos, run.size, status)
            .map_err(|source| Error::Io { offset: 0, source })?;
    }
    file.sync_all()
        .map_err(|source| Error::Io { offset: 0, source })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{FileSource, SyntheticVolumeSource};
    use std::fs;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "relift-rescue-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct FaultSource {
        inner: SyntheticVolumeSource<FileSource>,
        bad: Vec<(u64, u64)>,
    }

    impl ReadOnlySource for FaultSource {
        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            let end = offset.saturating_add(buf.len() as u64);
            if self
                .bad
                .iter()
                .any(|(start, length)| offset < start.saturating_add(*length) && end > *start)
            {
                return Err(Error::Io {
                    offset,
                    source: std::io::Error::new(std::io::ErrorKind::Other, "injected bad sector"),
                });
            }
            self.inner.read_at(offset, buf)
        }

        fn identity(&self) -> crate::source::SourceIdentity {
            self.inner.identity()
        }

        fn is_same_file(&self, file: &std::fs::File) -> Result<bool> {
            self.inner.is_same_file(file)
        }
    }

    fn fault_source(path: &Path, bad: Vec<(u64, u64)>) -> FaultSource {
        FaultSource {
            inner: SyntheticVolumeSource::new(FileSource::open(path).unwrap()),
            bad,
        }
    }

    struct RecordingSource {
        inner: FaultSource,
        reads: std::sync::Mutex<Vec<(u64, u64)>>,
    }

    impl ReadOnlySource for RecordingSource {
        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            self.reads.lock().unwrap().push((offset, buf.len() as u64));
            self.inner.read_at(offset, buf)
        }

        fn identity(&self) -> crate::source::SourceIdentity {
            self.inner.identity()
        }

        fn is_same_file(&self, file: &std::fs::File) -> Result<bool> {
            self.inner.is_same_file(file)
        }
    }

    #[test]
    fn domain_rescue_never_reads_or_claims_excluded_ranges() {
        let dir = temp_dir("domain");
        let source_path = dir.join("source.img");
        let original: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
        fs::write(&source_path, &original).unwrap();
        let source = RecordingSource {
            // A failure outside the selected domain must never be touched.
            inner: fault_source(&source_path, vec![(4096, 512)]),
            reads: std::sync::Mutex::new(Vec::new()),
        };
        let domain = crate::mapfile::parse_mapfile(
            "0x0 0x400 ?\n\
             0x400 0x800 +\n\
             0xc00 0x1400 ?\n\
             0x2000 0x1000 +\n\
             0x3000 0x1000 ?\n",
        )
        .unwrap();
        crate::mapfile::validate_runs(&domain.runs, 16 * 1024).unwrap();
        let dest = dir.join("priority.img");
        let map = dir.join("priority.map");
        let options = RescueOptions {
            block_size: 4096,
            sub_block_size: 1024,
            sector_size: 512,
            retry_passes: 1,
            ..Default::default()
        };
        let result = rescue_acquire_with_domain(
            &source,
            &dest,
            &options,
            &mut |_| {},
            None,
            Some(&domain),
            Some(&map),
        )
        .unwrap();

        let selected = [(0x400, 0x800), (0x2000, 0x1000)];
        let reads = source.reads.lock().unwrap();
        assert!(!reads.is_empty());
        for &(offset, length) in reads.iter() {
            let end = offset + length;
            assert!(
                selected
                    .iter()
                    .any(|&(start, size)| offset >= start && end <= start + size),
                "read outside domain: {offset:#x}+{length:#x}"
            );
        }
        drop(reads);

        let mut expected = vec![0u8; original.len()];
        for (start, length) in selected {
            let start = start as usize;
            let length = length as usize;
            expected[start..start + length].copy_from_slice(&original[start..start + length]);
        }
        assert_eq!(fs::read(&dest).unwrap(), expected);
        assert_eq!(fs::read(&source_path).unwrap(), original);
        assert_eq!(result.good_bytes, 0x1800);
        assert_eq!(result.bad_bytes, 0);
        assert_eq!(result.unknown_bytes, 16 * 1024 - 0x1800);
        assert_eq!(result.domain_bytes, Some(0x1800));
        assert_eq!(result.excluded_bytes, 16 * 1024 - 0x1800);
        assert!(result.runs.iter().all(|run| run.status != 'D'));

        let output_map = crate::mapfile::parse_mapfile(&fs::read_to_string(&map).unwrap()).unwrap();
        crate::mapfile::validate_runs(&output_map.runs, 16 * 1024).unwrap();
        assert_eq!(output_map.good_bytes(), 0x1800);
        assert_eq!(output_map.unknown_bytes(), 16 * 1024 - 0x1800);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn domain_must_match_source_and_select_data_before_output_is_created() {
        let dir = temp_dir("domain-validation");
        let source_path = dir.join("source.img");
        fs::write(&source_path, vec![1u8; 8192]).unwrap();
        let source = fault_source(&source_path, Vec::new());
        let wrong_size = crate::mapfile::parse_mapfile("0x0 0x1000 +\n").unwrap();
        let dest = dir.join("wrong-size.img");
        let error = rescue_acquire_with_domain(
            &source,
            &dest,
            &RescueOptions::default(),
            &mut |_| {},
            None,
            Some(&wrong_size),
            None,
        )
        .unwrap_err();
        assert!(matches!(error, Error::SourceMismatch(_)), "{error}");
        assert!(!dest.exists());

        let empty = crate::mapfile::parse_mapfile("0x0 0x2000 ?\n").unwrap();
        let dest = dir.join("empty.img");
        let error = rescue_acquire_with_domain(
            &source,
            &dest,
            &RescueOptions::default(),
            &mut |_| {},
            None,
            Some(&empty),
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("selects no source bytes"));
        assert!(!dest.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn resume_expands_priority_domain_without_rereading_good_data() {
        let dir = temp_dir("resume-domain-full");
        let source_path = dir.join("source.img");
        let original: Vec<u8> = (0..0x5000).map(|i| (i % 251) as u8).collect();
        fs::write(&source_path, &original).unwrap();
        let source = RecordingSource {
            inner: fault_source(&source_path, Vec::new()),
            reads: std::sync::Mutex::new(Vec::new()),
        };
        let domain = crate::mapfile::parse_mapfile(
            "0x0 0x1000 ?\n\
             0x1000 0x1000 +\n\
             0x2000 0x1000 ?\n\
             0x3000 0x1000 +\n\
             0x4000 0x1000 ?\n",
        )
        .unwrap();
        let dest = dir.join("priority.img");
        let map = dir.join("priority.map");
        let options = RescueOptions {
            block_size: 0x1000,
            sub_block_size: 0x400,
            sector_size: 0x200,
            retry_passes: 0,
            ..Default::default()
        };
        rescue_acquire_with_domain(
            &source,
            &dest,
            &options,
            &mut |_| {},
            None,
            Some(&domain),
            Some(&map),
        )
        .unwrap();
        source.reads.lock().unwrap().clear();

        let result =
            rescue_resume(&source, &dest, &map, &options, &mut |_| {}, None, true).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), original);
        assert_eq!(result.good_bytes, 0x5000);
        assert_eq!(result.unknown_bytes, 0);
        assert_eq!(result.excluded_bytes, 0);
        assert_eq!(result.domain_bytes, None);
        let reads = source.reads.lock().unwrap();
        assert_eq!(
            *reads,
            vec![(0, 0x1000), (0x2000, 0x1000), (0x4000, 0x1000)]
        );
        drop(reads);

        let output_map = crate::mapfile::parse_mapfile(&fs::read_to_string(&map).unwrap()).unwrap();
        crate::mapfile::validate_runs(&output_map.runs, 0x5000).unwrap();
        assert_eq!(output_map.good_bytes(), 0x5000);
        assert!(output_map.comments.iter().any(|comment| {
            comment.starts_with(RESCUE_MAP_METADATA_PREFIX) && comment.contains("\"domain\":null")
        }));

        // A complete native checkpoint is idempotently resumable. Destination
        // digest validation does not generate source reads, and no run is work.
        source.reads.lock().unwrap().clear();
        let complete =
            rescue_resume(&source, &dest, &map, &options, &mut |_| {}, None, true).unwrap();
        assert_eq!(complete.good_bytes, 0x5000);
        assert_eq!(complete.unknown_bytes, 0);
        assert!(source.reads.lock().unwrap().is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn resume_commits_each_chunk_before_cancellation_and_recovers_conservatively() {
        let dir = temp_dir("resume-crash-accounting");
        let source_path = dir.join("source.img");
        let original: Vec<u8> = (0..0x4000).map(|i| (i % 239) as u8).collect();
        fs::write(&source_path, &original).unwrap();
        let source = RecordingSource {
            inner: fault_source(&source_path, Vec::new()),
            reads: std::sync::Mutex::new(Vec::new()),
        };
        let dest = dir.join("partial.img");
        let map = dir.join("partial.map");
        let cancelled = Arc::new(AtomicBool::new(false));
        let options = RescueOptions {
            block_size: 0x1000,
            sub_block_size: 0x400,
            sector_size: 0x200,
            retry_passes: 0,
            cancelled: Arc::clone(&cancelled),
            ..Default::default()
        };
        let cancel_after_copy = Arc::clone(&cancelled);
        let error = rescue_acquire(
            &source,
            &dest,
            &options,
            &mut |summary| {
                if summary.phase == RescuePhase::Copy && summary.bytes == 0x1000 {
                    cancel_after_copy.store(true, Ordering::Relaxed);
                }
            },
            None,
            Some(&map),
        )
        .unwrap_err();
        assert!(matches!(error, Error::Cancelled));

        // The progress callback runs only after image.sync_all and the durable
        // map commit. Exactly the first chunk may consequently be marked good.
        let checkpoint_map = fs::read_to_string(&map).unwrap();
        let parsed = crate::mapfile::parse_mapfile(&checkpoint_map).unwrap();
        crate::mapfile::validate_runs(&parsed.runs, 0x4000).unwrap();
        assert_eq!(parsed.good_bytes(), 0x1000);
        assert_eq!(parsed.unknown_bytes(), 0x3000);
        let partial = fs::read(&dest).unwrap();
        assert_eq!(&partial[..0x1000], &original[..0x1000]);
        assert!(partial[0x1000..].iter().all(|byte| *byte == 0));

        // Model a crash after a later image chunk became durable but before its
        // map commit: those bytes remain unknown and must be read again. Already
        // committed good bytes still must not be touched.
        {
            use std::io::Write as _;
            let mut output = fs::OpenOptions::new().write(true).open(&dest).unwrap();
            output.seek(SeekFrom::Start(0x1000)).unwrap();
            output.write_all(&original[0x1000..0x2000]).unwrap();
            output.sync_all().unwrap();
        }
        assert_eq!(fs::read_to_string(&map).unwrap(), checkpoint_map);
        source.reads.lock().unwrap().clear();
        cancelled.store(false, Ordering::Relaxed);
        rescue_resume(&source, &dest, &map, &options, &mut |_| {}, None, true).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), original);
        let reads = source.reads.lock().unwrap();
        assert_eq!(
            *reads,
            vec![(0x1000, 0x1000), (0x2000, 0x1000), (0x3000, 0x1000)]
        );
        assert!(reads.iter().all(|(offset, _)| *offset >= 0x1000));
        drop(reads);
        let final_map = crate::mapfile::parse_mapfile(&fs::read_to_string(&map).unwrap()).unwrap();
        assert_eq!(final_map.good_bytes(), 0x4000);
        assert_eq!(final_map.unknown_bytes(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn resume_refuses_source_mismatch_bad_coverage_length_and_aliases() {
        let dir = temp_dir("resume-refusal");
        let source_path = dir.join("source.img");
        let original: Vec<u8> = (0..0x2000).map(|i| (i % 241) as u8).collect();
        fs::write(&source_path, &original).unwrap();
        let source = RecordingSource {
            inner: fault_source(&source_path, Vec::new()),
            reads: std::sync::Mutex::new(Vec::new()),
        };
        let dest = dir.join("partial.img");
        let map = dir.join("partial.map");
        let options = RescueOptions {
            block_size: 0x1000,
            sub_block_size: 0x400,
            sector_size: 0x200,
            retry_passes: 0,
            ..Default::default()
        };
        let domain = crate::mapfile::parse_mapfile(
            "0x0 0x1000 +\n\
             0x1000 0x1000 ?\n",
        )
        .unwrap();
        rescue_acquire_with_domain(
            &source,
            &dest,
            &options,
            &mut |_| {},
            None,
            Some(&domain),
            Some(&map),
        )
        .unwrap();
        let original_dest = fs::read(&dest).unwrap();
        let original_map = fs::read(&map).unwrap();
        source.reads.lock().unwrap().clear();

        let error =
            rescue_resume(&source, &dest, &map, &options, &mut |_| {}, None, false).unwrap_err();
        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert_eq!(fs::read(&dest).unwrap(), original_dest);
        assert_eq!(fs::read(&map).unwrap(), original_map);

        let other_path = dir.join("other.img");
        fs::write(&other_path, vec![0xa5; 0x2000]).unwrap();
        let other = fault_source(&other_path, Vec::new());
        let error =
            rescue_resume(&other, &dest, &map, &options, &mut |_| {}, None, true).unwrap_err();
        assert!(matches!(error, Error::SourceMismatch(_)), "{error}");
        assert_eq!(fs::read(&dest).unwrap(), original_dest);
        assert_eq!(fs::read(&map).unwrap(), original_map);

        // Source identity and length alone are insufficient: a native map is
        // also bound to the OS identity of the image created with it.
        let mismatched_image = dir.join("mismatched.img");
        fs::write(&mismatched_image, vec![0u8; 0x2000]).unwrap();
        let error = rescue_resume(
            &source,
            &mismatched_image,
            &map,
            &options,
            &mut |_| {},
            None,
            true,
        )
        .unwrap_err();
        assert!(matches!(error, Error::Session(_)), "{error}");
        assert_eq!(fs::read(&mismatched_image).unwrap(), vec![0u8; 0x2000]);
        assert_eq!(fs::read(&map).unwrap(), original_map);

        // Replacing the inode is not the only detectable mismatch. Changing a
        // committed good byte in place also invalidates the masked digest.
        {
            use std::io::Write as _;
            let mut output = fs::OpenOptions::new().write(true).open(&dest).unwrap();
            output.seek(SeekFrom::Start(0)).unwrap();
            output.write_all(&[!original_dest[0]]).unwrap();
            output.sync_all().unwrap();
        }
        let error =
            rescue_resume(&source, &dest, &map, &options, &mut |_| {}, None, true).unwrap_err();
        assert!(matches!(error, Error::Session(_)), "{error}");
        assert_eq!(fs::read(&map).unwrap(), original_map);
        fs::write(&dest, &original_dest).unwrap();

        fs::write(&dest, vec![0u8; 0x1000]).unwrap();
        let error =
            rescue_resume(&source, &dest, &map, &options, &mut |_| {}, None, true).unwrap_err();
        assert!(matches!(error, Error::Session(_)), "{error}");
        assert_eq!(fs::metadata(&dest).unwrap().len(), 0x1000);
        assert_eq!(fs::read(&map).unwrap(), original_map);
        fs::write(&dest, &original_dest).unwrap();

        let map_text = String::from_utf8(original_map.clone()).unwrap();
        let metadata_line = map_text
            .lines()
            .find(|line| line.contains(RESCUE_MAP_METADATA_PREFIX))
            .unwrap();
        let incomplete =
            format!("# Mapfile. Created by Relift rescue\n{metadata_line}\n0x0 0x1000 +\n");
        fs::write(&map, incomplete).unwrap();
        let error =
            rescue_resume(&source, &dest, &map, &options, &mut |_| {}, None, true).unwrap_err();
        assert!(matches!(error, Error::SourceMismatch(_)), "{error}");
        assert_eq!(fs::read(&dest).unwrap(), original_dest);
        fs::write(&map, &original_map).unwrap();

        let error = rescue_resume(
            &source,
            &source_path,
            &map,
            &options,
            &mut |_| {},
            None,
            true,
        )
        .unwrap_err();
        assert!(matches!(error, Error::UnsafeDestination(_)), "{error}");
        assert_eq!(fs::read(&source_path).unwrap(), original);
        assert_eq!(fs::read(&map).unwrap(), original_map);

        let alias_map = dir.join("alias.map");
        fs::hard_link(&dest, &alias_map).unwrap();
        let error = rescue_resume(
            &source,
            &dest,
            &alias_map,
            &options,
            &mut |_| {},
            None,
            true,
        )
        .unwrap_err();
        assert!(matches!(error, Error::UnsafeDestination(_)), "{error}");
        assert_eq!(fs::read(&dest).unwrap(), original_dest);
        assert_eq!(fs::read(&map).unwrap(), original_map);
        assert!(source.reads.lock().unwrap().is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn resume_rejects_domain_narrowing_before_reading_or_writing() {
        let dir = temp_dir("resume-domain-mismatch");
        let source_path = dir.join("source.img");
        fs::write(&source_path, vec![0x5a; 0x3000]).unwrap();
        let source = RecordingSource {
            inner: fault_source(&source_path, Vec::new()),
            reads: std::sync::Mutex::new(Vec::new()),
        };
        let dest = dir.join("partial.img");
        let map = dir.join("partial.map");
        let options = RescueOptions {
            block_size: 0x1000,
            sub_block_size: 0x400,
            sector_size: 0x200,
            retry_passes: 0,
            ..Default::default()
        };
        let initial = crate::mapfile::parse_mapfile(
            "0x0 0x2000 +\n\
             0x2000 0x1000 ?\n",
        )
        .unwrap();
        rescue_acquire_with_domain(
            &source,
            &dest,
            &options,
            &mut |_| {},
            None,
            Some(&initial),
            Some(&map),
        )
        .unwrap();
        let original_dest = fs::read(&dest).unwrap();
        let original_map = fs::read(&map).unwrap();
        source.reads.lock().unwrap().clear();
        let narrowed = crate::mapfile::parse_mapfile(
            "0x0 0x1000 +\n\
             0x1000 0x2000 ?\n",
        )
        .unwrap();
        let error = rescue_resume(
            &source,
            &dest,
            &map,
            &options,
            &mut |_| {},
            Some(&narrowed),
            true,
        )
        .unwrap_err();
        assert!(matches!(error, Error::SourceMismatch(_)), "{error}");
        assert!(source.reads.lock().unwrap().is_empty());
        assert_eq!(fs::read(&dest).unwrap(), original_dest);
        assert_eq!(fs::read(&map).unwrap(), original_map);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn normalize_fills_gaps_and_merges() {
        let runs = vec![
            RescueRun {
                pos: 0x1000,
                size: 0x1000,
                status: '+',
            },
            RescueRun {
                pos: 0x2000,
                size: 0x1000,
                status: '+',
            },
        ];
        let merged = normalize_rescue_runs(runs, 0x4000).unwrap();
        assert_eq!(merged[0].status, '?');
        assert_eq!(merged[1].pos, 0x1000);
        assert_eq!(merged[1].size, 0x2000);
        assert_eq!(merged[2].pos, 0x3000);
        assert_eq!(merged.len(), 3);
    }

    #[test]
    fn rescue_preserves_offsets_and_never_overwrites_the_source() {
        let dir = temp_dir("offsets");
        let source_path = dir.join("source.img");
        let original: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
        fs::write(&source_path, &original).unwrap();
        let source = fault_source(&source_path, vec![(4096, 512), (8192, 1024)]);
        let dest = dir.join("rescued.img");
        let map = dir.join("rescued.map");
        let options = RescueOptions {
            block_size: 4096,
            sub_block_size: 1024,
            sector_size: 512,
            retry_passes: 0,
            ..Default::default()
        };
        let result =
            rescue_acquire(&source, &dest, &options, &mut |_| {}, None, Some(&map)).unwrap();
        let mut expected = original.clone();
        expected[4096..4608].fill(0);
        expected[8192..9216].fill(0);
        assert_eq!(fs::read(&dest).unwrap(), expected);
        assert_eq!(fs::read(&source_path).unwrap(), original);
        assert_eq!(result.bad_bytes, 1536);
        assert_eq!(result.unknown_bytes, 0);
        assert_eq!(result.good_bytes, 16 * 1024 - 1536);
        assert!(result
            .phases
            .iter()
            .any(|phase| phase.phase == RescuePhase::Trim));
        assert!(result
            .phases
            .iter()
            .any(|phase| phase.phase == RescuePhase::Scrape));
        let map_text = fs::read_to_string(&map).unwrap();
        assert!(map_text.contains('-'));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn imported_good_ranges_are_copied_into_the_new_image() {
        let dir = temp_dir("import");
        let source_path = dir.join("source.img");
        let original = vec![0x5au8; 4096];
        fs::write(&source_path, &original).unwrap();
        let source = fault_source(&source_path, Vec::new());
        let imported = crate::mapfile::parse_mapfile("0x0 0x1000 +\n").unwrap();
        let dest = dir.join("new.img");
        let options = RescueOptions {
            block_size: 1024,
            sub_block_size: 512,
            sector_size: 512,
            retry_passes: 0,
            ..Default::default()
        };
        rescue_acquire(&source, &dest, &options, &mut |_| {}, Some(&imported), None).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), original);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn imported_good_is_unknown_until_the_new_image_is_durable() {
        let dir = temp_dir("resume-imported-good");
        let source_path = dir.join("source.img");
        let original: Vec<u8> = (0..0x2000).map(|i| (i % 233) as u8).collect();
        fs::write(&source_path, &original).unwrap();
        let source = RecordingSource {
            inner: fault_source(&source_path, Vec::new()),
            reads: std::sync::Mutex::new(Vec::new()),
        };
        let imported = crate::mapfile::parse_mapfile("0x0 0x2000 +\n").unwrap();
        let dest = dir.join("new.img");
        let map = dir.join("new.map");
        let cancelled = Arc::new(AtomicBool::new(true));
        let options = RescueOptions {
            block_size: 0x1000,
            sub_block_size: 0x400,
            sector_size: 0x200,
            retry_passes: 0,
            cancelled: Arc::clone(&cancelled),
            ..Default::default()
        };
        let error = rescue_acquire(
            &source,
            &dest,
            &options,
            &mut |_| {},
            Some(&imported),
            Some(&map),
        )
        .unwrap_err();
        assert!(matches!(error, Error::Cancelled));
        assert!(source.reads.lock().unwrap().is_empty());
        assert_eq!(fs::read(&dest).unwrap(), vec![0u8; 0x2000]);
        let checkpoint = crate::mapfile::parse_mapfile(&fs::read_to_string(&map).unwrap()).unwrap();
        assert_eq!(checkpoint.good_bytes(), 0);
        assert_eq!(checkpoint.unknown_bytes(), 0x2000);

        cancelled.store(false, Ordering::Relaxed);
        rescue_resume(&source, &dest, &map, &options, &mut |_| {}, None, true).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), original);
        assert_eq!(
            *source.reads.lock().unwrap(),
            vec![(0, 0x1000), (0x1000, 0x1000)]
        );
        let _ = fs::remove_dir_all(dir);
    }

    fn ordered_test_phases(total: u64) -> Vec<RescuePhaseMap> {
        assert_eq!(total, 0x5000);
        let parse = |text: &str| crate::mapfile::parse_mapfile(text).unwrap();
        vec![
            RescuePhaseMap {
                id: "boot".into(),
                map: parse(
                    "0x0 0x1000 ?\n0x1000 0x1000 +\n0x2000 0x1000 ?\n0x3000 0x1000 +\n0x4000 0x1000 ?\n",
                ),
            },
            RescuePhaseMap {
                id: "metadata".into(),
                // Deliberately overlaps boot and fills the gap between its runs.
                map: parse(
                    "0x0 0x1000 ?\n0x1000 0x2000 +\n0x3000 0x2000 ?\n",
                ),
            },
            RescuePhaseMap {
                id: "remainder".into(),
                map: parse("0x0 0x5000 +\n"),
            },
        ]
    }

    #[test]
    fn ordered_plan_never_rereads_acquired_good_ranges() {
        let dir = temp_dir("ordered-read-once");
        let source_path = dir.join("source.img");
        let original: Vec<u8> = (0..0x5000).map(|i| (i % 251) as u8).collect();
        fs::write(&source_path, &original).unwrap();
        let source = RecordingSource {
            inner: fault_source(&source_path, Vec::new()),
            reads: std::sync::Mutex::new(Vec::new()),
        };
        let dest = dir.join("ordered.img");
        let map = dir.join("ordered.map");
        let options = RescueOptions {
            block_size: 0x1000,
            sub_block_size: 0x400,
            sector_size: 0x200,
            retry_passes: 0,
            ..Default::default()
        };
        let operation_id = "11".repeat(32);
        let phases = ordered_test_phases(0x5000);
        let result = rescue_execute_plan(
            &source,
            &dest,
            &map,
            &phases,
            &operation_id,
            &options,
            &mut |_, _| {},
            false,
        )
        .unwrap();
        assert_eq!(result.completed_phases, ["boot", "metadata", "remainder"]);
        assert_eq!(result.result.good_bytes, 0x5000);
        assert_eq!(fs::read(&dest).unwrap(), original);
        assert_eq!(
            *source.reads.lock().unwrap(),
            vec![
                (0x1000, 0x1000),
                (0x3000, 0x1000),
                (0x2000, 0x1000),
                (0, 0x1000),
                (0x4000, 0x1000),
            ]
        );
        let checkpoint = crate::mapfile::load_mapfile(&map).unwrap();
        assert_eq!(
            decode_rescue_map_metadata(&checkpoint)
                .unwrap()
                .operation_id
                .as_deref(),
            Some(operation_id.as_str())
        );

        source.reads.lock().unwrap().clear();
        let resumed = rescue_execute_plan(
            &source,
            &dest,
            &map,
            &phases,
            &operation_id,
            &options,
            &mut |_, _| {},
            true,
        )
        .unwrap();
        assert!(resumed.resumed);
        assert_eq!(resumed.result.good_bytes, 0x5000);
        assert!(source.reads.lock().unwrap().is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn ordered_plan_resume_preserves_the_last_durable_chunk() {
        let dir = temp_dir("ordered-crash-resume");
        let source_path = dir.join("source.img");
        let original: Vec<u8> = (0..0x5000).map(|i| (i % 239) as u8).collect();
        fs::write(&source_path, &original).unwrap();
        let source = RecordingSource {
            inner: fault_source(&source_path, Vec::new()),
            reads: std::sync::Mutex::new(Vec::new()),
        };
        let dest = dir.join("ordered.img");
        let map = dir.join("ordered.map");
        let cancelled = Arc::new(AtomicBool::new(false));
        let options = RescueOptions {
            block_size: 0x1000,
            sub_block_size: 0x400,
            sector_size: 0x200,
            retry_passes: 0,
            cancelled: Arc::clone(&cancelled),
            ..Default::default()
        };
        let operation_id = "33".repeat(32);
        let phases = ordered_test_phases(0x5000);
        let cancel_after_copy = Arc::clone(&cancelled);
        let error = rescue_execute_plan(
            &source,
            &dest,
            &map,
            &phases,
            &operation_id,
            &options,
            &mut |id, summary| {
                if id == "boot" && summary.phase == RescuePhase::Copy && summary.bytes == 0x1000 {
                    cancel_after_copy.store(true, Ordering::Relaxed);
                }
            },
            false,
        )
        .unwrap_err();
        assert!(matches!(error, Error::Cancelled));
        let checkpoint = crate::mapfile::load_mapfile(&map).unwrap();
        assert_eq!(checkpoint.good_bytes(), 0x1000);

        cancelled.store(false, Ordering::Relaxed);
        source.reads.lock().unwrap().clear();
        let resumed = rescue_execute_plan(
            &source,
            &dest,
            &map,
            &phases,
            &operation_id,
            &options,
            &mut |_, _| {},
            true,
        )
        .unwrap();
        assert_eq!(resumed.result.good_bytes, 0x5000);
        assert_eq!(fs::read(&dest).unwrap(), original);
        let reads = source.reads.lock().unwrap();
        assert!(reads.iter().all(|(offset, _)| *offset != 0x1000));
        assert_eq!(
            *reads,
            vec![
                (0x3000, 0x1000),
                (0x2000, 0x1000),
                (0, 0x1000),
                (0x4000, 0x1000),
            ]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn ordered_plan_rejects_changed_plan_and_generic_resume() {
        let dir = temp_dir("ordered-plan-identity");
        let source_path = dir.join("source.img");
        fs::write(&source_path, vec![0x5a; 0x5000]).unwrap();
        let source = RecordingSource {
            inner: fault_source(&source_path, Vec::new()),
            reads: std::sync::Mutex::new(Vec::new()),
        };
        let dest = dir.join("ordered.img");
        let map = dir.join("ordered.map");
        let options = RescueOptions {
            block_size: 0x1000,
            sub_block_size: 0x400,
            sector_size: 0x200,
            retry_passes: 0,
            ..Default::default()
        };
        let phases = ordered_test_phases(0x5000);
        rescue_execute_plan(
            &source,
            &dest,
            &map,
            &phases,
            &"44".repeat(32),
            &options,
            &mut |_, _| {},
            false,
        )
        .unwrap();
        let before = fs::read_to_string(&map).unwrap();
        source.reads.lock().unwrap().clear();
        let error = rescue_execute_plan(
            &source,
            &dest,
            &map,
            &phases,
            &"55".repeat(32),
            &options,
            &mut |_, _| {},
            true,
        )
        .unwrap_err();
        assert!(error.to_string().contains("different or modified plan"));
        assert!(source.reads.lock().unwrap().is_empty());
        assert_eq!(fs::read_to_string(&map).unwrap(), before);

        let error =
            rescue_resume(&source, &dest, &map, &options, &mut |_| {}, None, true).unwrap_err();
        assert!(error.to_string().contains("rescue-run"));
        assert!(source.reads.lock().unwrap().is_empty());
        assert_eq!(fs::read_to_string(&map).unwrap(), before);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reverse_phase_reads_from_end_without_losing_bytes() {
        let dir = temp_dir("reverse-order");
        let source_path = dir.join("source.img");
        let original: Vec<u8> = (0..0x4000).map(|i| (i % 251) as u8).collect();
        fs::write(&source_path, &original).unwrap();
        let source = RecordingSource {
            inner: fault_source(&source_path, Vec::new()),
            reads: std::sync::Mutex::new(Vec::new()),
        };
        let dest = dir.join("reverse.img");
        let map = dir.join("reverse.map");
        let options = RescueOptions {
            block_size: 0x1000,
            sub_block_size: 0x400,
            sector_size: 0x200,
            retry_passes: 0,
            reverse: true,
            ..Default::default()
        };
        let result =
            rescue_acquire(&source, &dest, &options, &mut |_| {}, None, Some(&map)).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), original);
        assert_eq!(result.good_bytes, 0x4000);
        assert_eq!(result.bad_bytes, 0);
        let reads = source.reads.lock().unwrap();
        assert_eq!(
            *reads,
            vec![
                (0x3000, 0x1000),
                (0x2000, 0x1000),
                (0x1000, 0x1000),
                (0, 0x1000),
            ]
        );
        drop(reads);
        let output_map = crate::mapfile::parse_mapfile(&fs::read_to_string(&map).unwrap()).unwrap();
        crate::mapfile::validate_runs(&output_map.runs, 0x4000).unwrap();
        assert_eq!(output_map.good_bytes(), 0x4000);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reverse_rescue_with_domain_skips_excluded_ranges() {
        let dir = temp_dir("reverse-domain");
        let source_path = dir.join("source.img");
        let original: Vec<u8> = (0..0x4000).map(|i| (i % 233) as u8).collect();
        fs::write(&source_path, &original).unwrap();
        let source = RecordingSource {
            inner: fault_source(&source_path, Vec::new()),
            reads: std::sync::Mutex::new(Vec::new()),
        };
        let domain = crate::mapfile::parse_mapfile(
            "0x0 0x1000 ?\n\
             0x1000 0x1000 +\n\
             0x2000 0x1000 -\n\
             0x3000 0x1000 +\n",
        )
        .unwrap();
        let dest = dir.join("reverse-domain.img");
        let map = dir.join("reverse-domain.map");
        let options = RescueOptions {
            block_size: 0x1000,
            sub_block_size: 0x400,
            sector_size: 0x200,
            retry_passes: 0,
            reverse: true,
            ..Default::default()
        };
        let result = rescue_acquire_with_domain(
            &source,
            &dest,
            &options,
            &mut |_| {},
            None,
            Some(&domain),
            Some(&map),
        )
        .unwrap();
        let reads = source.reads.lock().unwrap();
        assert_eq!(*reads, vec![(0x3000, 0x1000), (0x1000, 0x1000)]);
        drop(reads);
        let mut expected = vec![0u8; 0x4000];
        expected[0x1000..0x2000].copy_from_slice(&original[0x1000..0x2000]);
        expected[0x3000..0x4000].copy_from_slice(&original[0x3000..0x4000]);
        assert_eq!(fs::read(&dest).unwrap(), expected);
        assert_eq!(result.good_bytes, 0x2000);
        assert_eq!(result.domain_bytes, Some(0x2000));
        assert_eq!(result.excluded_bytes, 0x2000);
        let output_map = crate::mapfile::parse_mapfile(&fs::read_to_string(&map).unwrap()).unwrap();
        crate::mapfile::validate_runs(&output_map.runs, 0x4000).unwrap();
        assert_eq!(output_map.good_bytes(), 0x2000);
        assert_eq!(output_map.unknown_bytes(), 0x2000);
        let _ = fs::remove_dir_all(dir);
    }

    struct SlowOnceSource {
        inner: FaultSource,
        slow_offset: u64,
        delayed: AtomicBool,
        reads: std::sync::Mutex<Vec<(u64, u64)>>,
    }

    impl ReadOnlySource for SlowOnceSource {
        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            self.reads.lock().unwrap().push((offset, buf.len() as u64));
            if offset == self.slow_offset && !self.delayed.swap(true, Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(25));
            }
            self.inner.read_at(offset, buf)
        }

        fn identity(&self) -> crate::source::SourceIdentity {
            self.inner.identity()
        }

        fn is_same_file(&self, file: &std::fs::File) -> Result<bool> {
            self.inner.is_same_file(file)
        }
    }

    #[test]
    fn slow_copy_reads_are_deferred_to_sweep() {
        let dir = temp_dir("slow-zone");
        let source_path = dir.join("source.img");
        let original: Vec<u8> = (0..0x4000).map(|i| (i % 239) as u8).collect();
        fs::write(&source_path, &original).unwrap();
        let source = SlowOnceSource {
            inner: fault_source(&source_path, Vec::new()),
            slow_offset: 0x2000,
            delayed: AtomicBool::new(false),
            reads: std::sync::Mutex::new(Vec::new()),
        };
        let dest = dir.join("slow.img");
        let map = dir.join("slow.map");
        let options = RescueOptions {
            block_size: 0x1000,
            sub_block_size: 0x400,
            sector_size: 0x200,
            retry_passes: 0,
            read_timeout: Duration::from_millis(1),
            ..Default::default()
        };
        let result =
            rescue_acquire(&source, &dest, &options, &mut |_| {}, None, Some(&map)).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), original);
        assert_eq!(result.good_bytes, 0x4000);
        assert_eq!(result.bad_bytes, 0);
        let sweep = result
            .phases
            .iter()
            .find(|phase| phase.phase == RescuePhase::Sweep)
            .unwrap();
        assert_eq!(sweep.bytes, 0x1000);
        let reads = source.reads.lock().unwrap();
        assert_eq!(
            reads
                .iter()
                .filter(|&&(offset, len)| offset == 0x2000 && len == 0x1000)
                .count(),
            2,
            "slow copy read should be deferred and re-read during sweep"
        );
        drop(reads);
        let output_map = crate::mapfile::parse_mapfile(&fs::read_to_string(&map).unwrap()).unwrap();
        crate::mapfile::validate_runs(&output_map.runs, 0x4000).unwrap();
        assert_eq!(output_map.good_bytes(), 0x4000);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn bad_range_limit_checkpoints_and_resume_completes() {
        let dir = temp_dir("max-bad-blocks");
        let source_path = dir.join("source.img");
        let original: Vec<u8> = (0..0x4000).map(|i| (i % 241) as u8).collect();
        fs::write(&source_path, &original).unwrap();
        let source = fault_source(&source_path, vec![(0x1000, 0x400), (0x3000, 0x400)]);
        let dest = dir.join("limited.img");
        let map = dir.join("limited.map");
        let options = RescueOptions {
            block_size: 0x1000,
            sub_block_size: 0x400,
            sector_size: 0x200,
            retry_passes: 0,
            max_bad_blocks: 1,
            ..Default::default()
        };
        let error =
            rescue_acquire(&source, &dest, &options, &mut |_| {}, None, Some(&map)).unwrap_err();
        assert!(
            error.to_string().contains("bad-block limit"),
            "unexpected error: {error}"
        );
        let checkpoint = crate::mapfile::parse_mapfile(&fs::read_to_string(&map).unwrap()).unwrap();
        crate::mapfile::validate_runs(&checkpoint.runs, 0x4000).unwrap();
        assert_eq!(
            checkpoint
                .runs
                .iter()
                .filter(|run| run.status == crate::mapfile::MapRunStatus::Unknown)
                .count(),
            2
        );

        let healthy = fault_source(&source_path, Vec::new());
        let mut resume_options = options.clone();
        resume_options.max_bad_blocks = 0;
        let result = rescue_resume(
            &healthy,
            &dest,
            &map,
            &resume_options,
            &mut |_| {},
            None,
            true,
        )
        .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), original);
        assert_eq!(result.good_bytes, 0x4000);
        assert_eq!(result.bad_bytes, 0);
        assert_eq!(result.unknown_bytes, 0);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn existing_map_or_image_is_never_truncated() {
        let dir = temp_dir("safety");
        let source_path = dir.join("source.img");
        fs::write(&source_path, b"evidence").unwrap();
        let source = fault_source(&source_path, Vec::new());
        let dest = dir.join("new.img");
        let error = rescue_acquire(
            &source,
            &dest,
            &RescueOptions::default(),
            &mut |_| {},
            None,
            Some(&source_path),
        )
        .unwrap_err();
        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert_eq!(fs::read(&source_path).unwrap(), b"evidence");
        assert!(!dest.exists());

        fs::write(&dest, b"existing").unwrap();
        let error = rescue_acquire(
            &source,
            &dest,
            &RescueOptions::default(),
            &mut |_| {},
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert_eq!(fs::read(&dest).unwrap(), b"existing");
        let _ = fs::remove_dir_all(dir);
    }
}
