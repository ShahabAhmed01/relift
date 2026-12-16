//! Read-only imaging of a source to a new file.
//!
//! The destination is opened with `create_new`; an existing file is never
//! overwritten. The image is written to `<dest>.partial` and renamed only after
//! a successful flush. With verification enabled (the default in the CLI) the
//! finished image is re-read and hashed, and a sidecar manifest records both the
//! source identity and the image digest.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::Serialize;

use crate::error::{Error, Result};
use crate::hash::{hash_reader, Hasher};
use crate::safety::{self, DestinationDirectory, DestinationFile};
use crate::session::now_iso;
use crate::source::{files_are_same, ReadOnlySource, SourceKind};
use crate::VERSION;

const COPY_BLOCK: usize = 8 * 1024 * 1024;
const DEFAULT_CHECKPOINT_INTERVAL: u64 = 256 * 1024 * 1024;
const IMAGE_MAP_SCHEMA: u32 = 2;
const MAX_IMAGE_MAP_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_RETRIES: u32 = 3;
const DEFAULT_RETRY_PASSES: u32 = 2;

/// Status of a block in a ddrescue-compatible mapfile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MapStatus {
    /// Known good: successfully read.
    Good,
    /// Known bad: unreadable after all retries.
    Bad,
}

impl MapStatus {
    fn as_char(self) -> char {
        match self {
            MapStatus::Good => '+',
            MapStatus::Bad => '-',
        }
    }
}

/// A run of sectors with a single status in the mapfile.
#[derive(Debug, Clone)]
struct MapRun {
    start: u64,
    length: u64,
    status: MapStatus,
}

#[derive(Debug, Clone)]
pub struct ImageOptions {
    pub verify: bool,
    /// Continue an interrupted copy from its last durable checkpoint.
    pub resume: bool,
    /// Bytes copied between durable checkpoints. Smaller values reduce the
    /// amount recopied after interruption at the cost of more sync operations.
    pub checkpoint_interval_bytes: u64,
    /// Number of retries for a read that fails before marking a sector bad.
    pub retries: u32,
    /// Extra passes over bad ranges after the copy finishes. Each pass re-reads
    /// only the ranges that are still unreadable and patches any bytes that
    /// become readable. Zero disables the retry passes.
    pub retry_passes: u32,
    /// Optional path to a ddrescue-compatible mapfile recording good/bad sectors.
    pub mapfile: Option<PathBuf>,
    pub cancelled: Arc<AtomicBool>,
}

impl Default for ImageOptions {
    fn default() -> Self {
        Self {
            verify: true,
            resume: false,
            checkpoint_interval_bytes: DEFAULT_CHECKPOINT_INTERVAL,
            retries: DEFAULT_RETRIES,
            retry_passes: DEFAULT_RETRY_PASSES,
            mapfile: None,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ImageManifest {
    pub schema: u32,
    pub tool: String,
    pub tool_version: String,
    pub created: String,
    pub source: crate::source::SourceIdentity,
    pub image_path: String,
    pub bytes: u64,
    pub sha256: String,
    pub verified: bool,
    pub resumed: bool,
    pub retry_passes: u32,
    /// Bytes that became readable during the post-copy retry passes.
    pub recovered_bytes: u64,
    pub verification: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImageResult {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
    pub verified: bool,
    pub resumed: bool,
    pub manifest_path: Option<PathBuf>,
    pub elapsed_seconds: f64,
    /// Number of bytes that could not be read after all retries.
    pub bad_bytes: u64,
    /// Bytes that became readable during the post-copy retry passes.
    pub recovered_bytes: u64,
    /// Number of distinct bad-sector runs recorded.
    pub bad_runs: usize,
    /// Path to the written mapfile, if `--mapfile` was requested.
    pub mapfile_path: Option<PathBuf>,
}

#[derive(Debug, Serialize, serde::Deserialize)]
#[serde(tag = "record", rename_all = "snake_case")]
enum ImageMapRecord {
    Header {
        schema: u32,
        source: crate::source::SourceIdentity,
    },
    /// A range state change committed by the following checkpoint.
    Range {
        start: u64,
        length: u64,
        bad: bool,
    },
    Checkpoint {
        offset: u64,
        sha256: String,
    },
}

#[derive(Debug)]
struct ImageCheckpoint {
    offset: u64,
    sha256: String,
    bad_ranges: Vec<MapRun>,
    schema: u32,
}

/// An external ddrescue map output anchored to its validated parent directory.
/// An existing map is opened only for an explicitly requested resume. Its bytes
/// are retained after checkpoint validation so publication can detect a changed
/// or replaced directory entry instead of overwriting it.
struct MapfileOutput {
    destination: DestinationDirectory,
    name: PathBuf,
    path: PathBuf,
    existing: Option<DestinationFile>,
    validated_bytes: Option<Vec<u8>>,
}

/// Copy `src` to a new image file. The caller must have chosen a destination
/// directory; this function proves it is safe relative to the source identity.
pub fn create_image(
    src: &dyn ReadOnlySource,
    dest: &Path,
    options: &ImageOptions,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<ImageResult> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let canonical_parent = safety::validate_destination(&src.identity(), parent)?;
    let destination_root = DestinationDirectory::open(&canonical_parent)?;
    let image_name = PathBuf::from(dest.file_name().ok_or_else(|| {
        Error::UnsafeDestination(format!(
            "image destination {} does not name a file",
            dest.display()
        ))
    })?);
    let partial_name = suffixed_name(&image_name, ".partial");
    let map_name = suffixed_name(&image_name, ".relift-map.jsonl");
    let manifest_name = suffixed_name(&image_name, ".relift.json");
    let source_identity = src.identity();
    let image_exists = destination_root.entry_exists(&image_name)?;
    let manifest_exists = destination_root.entry_exists(&manifest_name)?;
    if manifest_exists {
        return Err(Error::UnsafeDestination(format!(
            "{} already exists; refusing to overwrite it",
            canonical_parent.join(&manifest_name).display()
        )));
    }
    let resume_finalized = if image_exists {
        let partial_exists = destination_root.entry_exists(&partial_name)?;
        let map_exists = destination_root.entry_exists(&map_name)?;
        if options.resume && !partial_exists && map_exists {
            true
        } else {
            return Err(Error::UnsafeDestination(format!(
                "{} already exists; refusing to overwrite it",
                canonical_parent.join(&image_name).display()
            )));
        }
    } else {
        false
    };
    let image_path = canonical_parent.join(&image_name);
    let partial = canonical_parent.join(&partial_name);

    // Preflight auxiliary output before reading or writing anything. A new map
    // uses create-new/no-follow semantics. Resume may open an existing map, but
    // only a map exactly matching a durable checkpoint can later be replaced.
    let mut mapfile_output = if let Some(map_path) = &options.mapfile {
        let parent = map_path.parent().unwrap_or_else(|| Path::new("."));
        let map_parent = safety::validate_destination(&source_identity, parent)?;
        let ddrescue_name = PathBuf::from(map_path.file_name().ok_or_else(|| {
            Error::UnsafeDestination(format!(
                "mapfile destination {} does not name a file",
                map_path.display()
            ))
        })?);
        let map_root = DestinationDirectory::open(&map_parent)?;
        let full_path = map_parent.join(&ddrescue_name);
        for reserved in [
            &image_path,
            &partial,
            &canonical_parent.join(&map_name),
            &canonical_parent.join(&manifest_name),
        ] {
            if &full_path == reserved {
                return Err(Error::UnsafeDestination(format!(
                    "mapfile {} conflicts with an imaging output",
                    full_path.display()
                )));
            }
        }
        let existing = if map_root.entry_exists(&ddrescue_name)? {
            if !options.resume {
                return Err(Error::UnsafeDestination(format!(
                    "{} already exists; refusing to overwrite it",
                    full_path.display()
                )));
            }
            let existing = map_root.open_existing_file(&ddrescue_name)?;
            let file = existing.file.as_ref().ok_or_else(|| {
                Error::Other("opened ddrescue mapfile did not contain a file handle".into())
            })?;
            if src.is_same_file(file)? {
                return Err(Error::UnsafeDestination(
                    "ddrescue mapfile is the same underlying file as the read-only source; refusing to resume"
                        .into(),
                ));
            }
            Some(existing)
        } else {
            None
        };
        Some(MapfileOutput {
            destination: map_root,
            name: ddrescue_name,
            path: full_path,
            existing,
            validated_bytes: None,
        })
    } else {
        None
    };
    if resume_finalized {
        return resume_finalized_image(
            &destination_root,
            &image_name,
            &map_name,
            &manifest_name,
            src,
            src.len(),
            mapfile_output,
        );
    }
    let started = std::time::Instant::now();
    let total = src.len();

    let (
        mut partial_output,
        mut map_output,
        mut at,
        mut hasher,
        resumed,
        mut checkpoint_at,
        mut bad_runs,
        mut checkpoint_bad_runs,
    ) = if options.resume {
        if !destination_root.entry_exists(&partial_name)?
            || !destination_root.entry_exists(&map_name)?
        {
            return Err(Error::UnsafeDestination(format!(
                "resume requires both {} and {}; start a new image without --resume",
                partial.display(),
                canonical_parent.join(&map_name).display()
            )));
        }
        let mut map = destination_root.open_existing_file(&map_name)?;
        let map_file = map
            .file
            .as_mut()
            .ok_or_else(|| Error::Other("opened image map did not contain a file handle".into()))?;
        if src.is_same_file(map_file)? {
            return Err(Error::UnsafeDestination(
                    "image checkpoint map is the same underlying file as the read-only source; refusing to resume"
                        .into(),
                ));
        }
        let mut partial_output = destination_root.open_existing_file(&partial_name)?;
        let partial_file = partial_output.file.as_mut().ok_or_else(|| {
            Error::Other("opened partial image did not contain a file handle".into())
        })?;
        if src.is_same_file(partial_file)? {
            return Err(Error::UnsafeDestination(
                    "partial image is the same underlying file as the read-only source; refusing to resume"
                        .into(),
                ));
        }
        if files_are_same(map_file, partial_file)? {
            return Err(Error::UnsafeDestination(
                    "image checkpoint map and partial image are the same underlying file; refusing to resume"
                        .into(),
                ));
        }
        if let Some(output) = &mapfile_output {
            output.reject_aliases(map_file, partial_file)?;
        }
        let mut checkpoint = load_map(map_file, &source_identity, total)?;
        let partial_len = partial_file
            .metadata()
            .map_err(|source| Error::Io { offset: 0, source })?
            .len();
        if partial_len < checkpoint.offset {
            return Err(Error::Session(format!(
                    "partial image is {partial_len} bytes, shorter than the last durable checkpoint at {} bytes",
                    checkpoint.offset
                )));
        }
        let mut hasher = hash_prefix(partial_file, checkpoint.offset)?;
        let partial_matches_checkpoint = hasher.snapshot_hex() == checkpoint.sha256;
        if !partial_matches_checkpoint
            && hash_prefix_masked(partial_file, checkpoint.offset, &checkpoint.bad_ranges)?
                .snapshot_hex()
                != checkpoint.sha256
        {
            return Err(Error::Session(
                "partial image differs from its last durable checkpoint outside recorded bad ranges; refusing to resume".into(),
            ));
        }
        if hash_source_prefix(src, checkpoint.offset, &checkpoint.bad_ranges)?.snapshot_hex()
            != checkpoint.sha256
        {
            return Err(Error::SourceMismatch(
                    "source bytes before the last durable image checkpoint changed or became unreadable outside recorded bad ranges; refusing to resume"
                        .into(),
                ));
        }
        if !partial_matches_checkpoint {
            // A process can stop while a retry pass is patching a previously
            // bad range. Restore those bytes to the checkpoint's zero-filled
            // state so resume never trusts a partially applied retry.
            zero_file_ranges(partial_file, checkpoint.offset, &checkpoint.bad_ranges)?;
            partial_file.sync_all().map_err(|source| Error::Io {
                offset: checkpoint.offset,
                source,
            })?;
            hasher = hash_prefix(partial_file, checkpoint.offset)?;
            if hasher.snapshot_hex() != checkpoint.sha256 {
                return Err(Error::Session(
                    "partial image could not be restored to its durable checkpoint; refusing to resume"
                        .into(),
                ));
            }
        }
        if let Some(output) = &mut mapfile_output {
            output.validate_resume(&checkpoint, total)?;
        }
        if checkpoint.schema == 1 {
            // Schema 1 did not record unreadable ranges. It is safe to
            // continue only when its exact source-prefix check above
            // succeeded; append a schema marker before writing schema 2
            // range events so an interrupted upgrade retains the old map.
            upgrade_map(map_file, &source_identity, &mut checkpoint)?;
        }
        partial_file
            .set_len(checkpoint.offset)
            .map_err(|source| Error::Io {
                offset: checkpoint.offset,
                source,
            })?;
        partial_file
            .seek(SeekFrom::Start(checkpoint.offset))
            .map_err(|source| Error::Io {
                offset: checkpoint.offset,
                source,
            })?;
        (
            partial_output,
            map,
            checkpoint.offset,
            hasher,
            true,
            checkpoint.offset,
            checkpoint.bad_ranges.clone(),
            checkpoint.bad_ranges,
        )
    } else {
        if destination_root.entry_exists(&partial_name)?
            || destination_root.entry_exists(&map_name)?
        {
            return Err(Error::UnsafeDestination(format!(
                "{} or {} already exists; use --resume to continue a Relift image",
                canonical_parent.join(&partial_name).display(),
                canonical_parent.join(&map_name).display()
            )));
        }
        let partial_output = destination_root.create_new_file(&partial_name)?;
        let mut map = match destination_root.create_new_file(&map_name) {
            Ok(map) => map,
            Err(error) => {
                partial_output.remove();
                return Err(error);
            }
        };
        let map_file = map.file.as_mut().ok_or_else(|| {
            Error::Other("new image map did not contain an open file handle".into())
        })?;
        write_map_header(map_file, &source_identity)?;
        (
            partial_output,
            map,
            0,
            Hasher::new(),
            false,
            0,
            Vec::new(),
            Vec::new(),
        )
    };

    let mut out = partial_output.file.take().ok_or_else(|| {
        Error::Other("new partial image did not contain an open file handle".into())
    })?;
    let map_file = map_output
        .file
        .as_mut()
        .ok_or_else(|| Error::Other("image map did not contain an open file handle".into()))?;
    progress(at, total);
    let mut buf = vec![0u8; COPY_BLOCK];
    let mut warnings = Vec::new();
    // `bad_runs` includes bad ranges from a previous durable checkpoint when
    // resuming. Range changes are persisted atomically with each new checkpoint.
    while at < total {
        if options.cancelled.load(Ordering::Relaxed) {
            out.flush()
                .map_err(|source| Error::Io { offset: at, source })?;
            out.sync_all()
                .map_err(|source| Error::Io { offset: at, source })?;
            save_checkpoint(
                map_file,
                at,
                &hasher.snapshot_hex(),
                &mut checkpoint_at,
                &bad_runs,
                &mut checkpoint_bad_runs,
            )?;
            return Err(Error::Cancelled);
        }
        let want = ((total - at) as usize).min(buf.len());

        // Fast path: try reading the whole block at once, with retries.
        let mut n = 0usize;
        let mut unreadable: Vec<(u64, u64)> = Vec::new();
        let mut fast_ok = false;
        for _ in 0..=options.retries {
            if let Ok(m) = src.read_at(at, &mut buf[..want]) {
                n = m;
                fast_ok = true;
                break;
            }
        }

        if !fast_ok {
            // Slow path: per-sector tolerant read to isolate bad sectors.
            match src.read_at_tolerant(at, &mut buf[..want]) {
                Ok((done, bad)) => {
                    n = done;
                    unreadable = bad;
                }
                Err(e) => {
                    return Err(Error::Io {
                        offset: at,
                        source: std::io::Error::other(e.to_string()),
                    });
                }
            }
        }

        if n == 0 {
            return Err(Error::Other(format!(
                "source ended early at {at:#x} while copying {total} bytes; partial image left at {}",
                partial.display()
            )));
        }

        // Zero-fill any unreadable sub-ranges before hashing/writing.
        for (start, len) in &unreadable {
            let rel_start = start.saturating_sub(at) as usize;
            let rel_end = (rel_start + (*len as usize)).min(n);
            buf[rel_start..rel_end].fill(0);
            bad_runs.push(MapRun {
                start: *start,
                length: *len,
                status: MapStatus::Bad,
            });
        }

        out.write_all(&buf[..n]).map_err(|e| Error::Io {
            offset: at,
            source: e,
        })?;
        hasher.update(&buf[..n]);
        at += n as u64;
        progress(at, total);
        if at.saturating_sub(checkpoint_at) >= options.checkpoint_interval_bytes.max(1) {
            out.flush()
                .map_err(|source| Error::Io { offset: at, source })?;
            out.sync_all()
                .map_err(|source| Error::Io { offset: at, source })?;
            save_checkpoint(
                map_file,
                at,
                &hasher.snapshot_hex(),
                &mut checkpoint_at,
                &bad_runs,
                &mut checkpoint_bad_runs,
            )?;
        }
        if at % (256 * 1024 * 1024) < COPY_BLOCK as u64 {
            out.flush().map_err(|e| Error::Io {
                offset: at,
                source: e,
            })?;
        }
    }
    out.flush().map_err(|e| Error::Io {
        offset: at,
        source: e,
    })?;
    // Multi-pass retry: re-read only the ranges that are still unreadable and
    // patch any bytes that have become readable. This mirrors ddrescue's
    // trimming/retrying phase without rewriting good data.
    let recovered_bytes =
        retry_bad_runs(src, &mut out, &mut bad_runs, options.retry_passes, &mut buf)?;
    out.flush().map_err(|e| Error::Io {
        offset: at,
        source: e,
    })?;
    out.sync_all().map_err(|e| Error::Io {
        offset: at,
        source: e,
    })?;
    if recovered_bytes > 0 {
        warnings.push(format!(
            "{recovered_bytes} bytes became readable during {} retry pass(es)",
            options.retry_passes
        ));
    }
    let digest = if recovered_bytes > 0 {
        // The copy-stream hasher is stale after patching. Recompute the digest
        // from the finished file and publish a fresh checkpoint so a resume
        // cannot accept the pre-retry prefix.
        hash_reader(&mut out)?
    } else {
        hasher.finish_hex()
    };
    save_checkpoint(
        map_file,
        at,
        &digest,
        &mut checkpoint_at,
        &bad_runs,
        &mut checkpoint_bad_runs,
    )?;

    // Write the ddrescue-compatible bad-sector mapfile if requested.
    let mut bad_bytes: u64 = 0;
    let merged: Vec<MapRun> = merge_runs(std::mem::take(&mut bad_runs));
    for run in &merged {
        bad_bytes = bad_bytes.saturating_add(run.length);
    }
    if bad_bytes > 0 {
        warnings.push(format!(
            "{bad_bytes} bytes remained unreadable after imaging retries; see the bad-sector map"
        ));
    }
    let mapfile_path = if let Some(output) = &mut mapfile_output {
        write_mapfile(output, &merged, total)?;
        Some(output.path.clone())
    } else {
        None
    };

    let mut verified = false;
    let mut verification = "not requested".to_string();
    if options.verify {
        let check = hash_reader(&mut out)?;
        if check != digest {
            warnings.push(
                "destination hash does not match the hash computed while copying; the image may \
                 be unreliable"
                    .to_string(),
            );
            verification = format!("FAILED: copy {digest}, re-read {check}");
        } else {
            verified = true;
            verification = "SHA-256 of the finished image matches the copy stream".to_string();
        }
    } else {
        warnings.push(
            "image verification disabled; the digest was computed while copying but was not \
             re-read from disk"
                .to_string(),
        );
    }
    drop(out);
    if options.verify && !verified {
        return Err(Error::Other(format!(
            "image verification failed; the unverified partial image remains at {}",
            partial.display()
        )));
    }
    if destination_root.entry_exists(&image_name)? {
        return Err(Error::UnsafeDestination(format!(
            "{} appeared while imaging; the partial image remains at {}",
            image_path.display(),
            partial.display()
        )));
    }
    destination_root
        .rename_file(&partial_name, &image_name)
        .map_err(|error| {
            Error::Other(format!(
                "image copied but could not be finalized at {}: {error}; partial image remains at {}",
                image_path.display(),
                partial.display()
            ))
        })?;

    let manifest = ImageManifest {
        schema: crate::SCHEMA_VERSION,
        tool: "relift".to_string(),
        tool_version: VERSION.to_string(),
        created: now_iso(),
        source: source_identity,
        image_path: image_path.to_string_lossy().to_string(),
        bytes: at,
        sha256: digest.clone(),
        verified,
        resumed,
        retry_passes: options.retry_passes,
        recovered_bytes,
        verification,
        warnings: warnings.clone(),
    };
    let manifest_path = write_manifest(&destination_root, &manifest_name, &image_path, &manifest)?;

    // The finished image and manifest are durable now, so the transient map
    // can be removed without losing the ability to resume an interrupted copy.
    drop(map_output.file.take());
    map_output.remove();

    Ok(ImageResult {
        path: image_path,
        bytes: at,
        sha256: digest,
        verified,
        resumed,
        manifest_path: Some(manifest_path),
        elapsed_seconds: started.elapsed().as_secs_f64(),
        bad_bytes,
        recovered_bytes,
        bad_runs: merged.len(),
        mapfile_path,
    })
}

/// Finish publishing an image if the process stopped after the `.partial`
/// file was renamed but before its manifest was written.
fn resume_finalized_image(
    destination_root: &DestinationDirectory,
    image_name: &Path,
    map_name: &Path,
    manifest_name: &Path,
    source: &dyn ReadOnlySource,
    total: u64,
    mut mapfile_output: Option<MapfileOutput>,
) -> Result<ImageResult> {
    let started = std::time::Instant::now();
    let mut map_output = destination_root.open_existing_file(map_name)?;
    let map_file = map_output
        .file
        .as_mut()
        .ok_or_else(|| Error::Other("opened image map did not contain a file handle".into()))?;
    if source.is_same_file(map_file)? {
        return Err(Error::UnsafeDestination(
            "image checkpoint map is the same underlying file as the read-only source; refusing to resume"
                .into(),
        ));
    }
    let mut image_output = destination_root.open_existing_file(image_name)?;
    let image_file = image_output
        .file
        .as_mut()
        .ok_or_else(|| Error::Other("opened final image did not contain a file handle".into()))?;
    if files_are_same(map_file, image_file)? {
        return Err(Error::UnsafeDestination(
            "image checkpoint map and finalized image are the same underlying file; refusing to resume"
                .into(),
        ));
    }
    if let Some(output) = &mapfile_output {
        output.reject_aliases(map_file, image_file)?;
    }
    let source_identity = source.identity();
    let checkpoint = load_map(map_file, &source_identity, total)?;
    if checkpoint.offset != total {
        return Err(Error::Session(format!(
            "final image exists but its map reaches only {} of {total} bytes",
            checkpoint.offset
        )));
    }

    let image_len = image_file
        .metadata()
        .map_err(|source| Error::Io { offset: 0, source })?
        .len();
    if image_len != total {
        return Err(Error::Session(format!(
            "final image is {image_len} bytes, expected {total}; refusing to publish its manifest"
        )));
    }
    let digest = hash_reader(image_file)?;
    if digest != checkpoint.sha256 {
        return Err(Error::Session(
            "final image does not match its durable checkpoint; refusing to publish its manifest"
                .into(),
        ));
    }
    if let Some(output) = &mut mapfile_output {
        output.validate_resume(&checkpoint, total)?;
    }
    drop(image_output.file.take());

    let image_path = image_output.path.clone();
    let merged = merge_runs(checkpoint.bad_ranges.clone());
    let bad_bytes = merged
        .iter()
        .fold(0u64, |total, run| total.saturating_add(run.length));
    let mapfile_path = if let Some(output) = &mut mapfile_output {
        write_mapfile(output, &merged, total)?;
        Some(output.path.clone())
    } else {
        None
    };
    let mut warnings = Vec::new();
    if bad_bytes > 0 {
        warnings.push(format!(
            "{bad_bytes} bytes remained unreadable when the image checkpoint was committed"
        ));
    }
    let manifest = ImageManifest {
        schema: crate::SCHEMA_VERSION,
        tool: "relift".to_string(),
        tool_version: VERSION.to_string(),
        created: now_iso(),
        source: source_identity,
        image_path: image_path.to_string_lossy().to_string(),
        bytes: total,
        sha256: digest.clone(),
        verified: true,
        resumed: true,
        retry_passes: 0,
        recovered_bytes: 0,
        verification: "SHA-256 of the finished image matches the durable checkpoint".to_string(),
        warnings,
    };
    let manifest_path = write_manifest(destination_root, manifest_name, &image_path, &manifest)?;
    drop(map_output.file.take());
    map_output.remove();

    Ok(ImageResult {
        path: image_path,
        bytes: total,
        sha256: digest,
        verified: true,
        resumed: true,
        manifest_path: Some(manifest_path),
        elapsed_seconds: started.elapsed().as_secs_f64(),
        bad_bytes,
        recovered_bytes: 0,
        bad_runs: merged.len(),
        mapfile_path,
    })
}

fn write_manifest(
    destination_root: &DestinationDirectory,
    manifest_name: &Path,
    image_path: &Path,
    manifest: &ImageManifest,
) -> Result<PathBuf> {
    let manifest_path = manifest_path(image_path);
    let json = serde_json::to_vec_pretty(manifest)?;
    let mut manifest_output = destination_root.create_new_file(manifest_name)?;
    let mut manifest_file = manifest_output.file.take().ok_or_else(|| {
        Error::Other("new image manifest did not contain an open file handle".into())
    })?;
    let manifest_write = manifest_file
        .write_all(&json)
        .and_then(|()| manifest_file.flush())
        .and_then(|()| manifest_file.sync_all());
    drop(manifest_file);
    if let Err(source) = manifest_write {
        let _ = manifest_output.remove();
        return Err(Error::Io { offset: 0, source });
    }
    Ok(manifest_path)
}

fn manifest_path(dest: &Path) -> PathBuf {
    let name = dest.file_name().unwrap_or_default();
    dest.with_file_name(suffixed_name(Path::new(name), ".relift.json"))
}

fn write_map_header(file: &mut File, source: &crate::source::SourceIdentity) -> Result<()> {
    let record = ImageMapRecord::Header {
        schema: IMAGE_MAP_SCHEMA,
        source: source.clone(),
    };
    serde_json::to_writer(&mut *file, &record)?;
    file.write_all(b"\n")
        .map_err(|source| Error::Io { offset: 0, source })?;
    file.sync_all()
        .map_err(|source| Error::Io { offset: 0, source })
}

/// Read the append-only checkpoint log. A torn or malformed tail is discarded;
/// all earlier complete checkpoints remain usable.
fn load_map(
    file: &mut File,
    source: &crate::source::SourceIdentity,
    total: u64,
) -> Result<ImageCheckpoint> {
    let map_len = file
        .metadata()
        .map_err(|source| Error::Io { offset: 0, source })?
        .len();
    if map_len > MAX_IMAGE_MAP_BYTES {
        return Err(Error::Session(format!(
            "image checkpoint map is {map_len} bytes (limit {MAX_IMAGE_MAP_BYTES})"
        )));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|source| Error::Io { offset: 0, source })?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let read = reader
        .read_until(b'\n', &mut line)
        .map_err(|source| Error::Io { offset: 0, source })?;
    if read == 0 || line.last() != Some(&b'\n') {
        return Err(Error::Session(
            "image checkpoint map has no complete header".into(),
        ));
    }
    let header: ImageMapRecord = serde_json::from_slice(&line[..line.len() - 1])
        .map_err(|error| Error::Session(format!("invalid image checkpoint header: {error}")))?;
    let mut schema = match header {
        ImageMapRecord::Header {
            schema,
            source: recorded,
        } if (schema == 1 || schema == IMAGE_MAP_SCHEMA) && recorded == *source => schema,
        ImageMapRecord::Header { schema, .. }
            if schema != 1 && schema != IMAGE_MAP_SCHEMA =>
        {
            return Err(Error::Session(format!(
                "image checkpoint schema {schema} is not supported (expected 1 or {IMAGE_MAP_SCHEMA})"
            )))
        }
        ImageMapRecord::Header { .. } => {
            return Err(Error::SourceMismatch(
                "image checkpoint source identity does not match the selected source".into(),
            ))
        }
        ImageMapRecord::Checkpoint { .. } => {
            return Err(Error::Session(
                "image checkpoint map does not begin with a header".into(),
            ))
        }
        ImageMapRecord::Range { .. } => {
            return Err(Error::Session(
                "image checkpoint map does not begin with a header".into(),
            ))
        }
    };

    let mut valid_len = read as u64;
    let mut checkpoint = ImageCheckpoint {
        offset: 0,
        sha256: Hasher::new().snapshot_hex(),
        bad_ranges: Vec::new(),
        schema,
    };
    let mut pending_ranges = Vec::new();
    let mut scanned_len = valid_len;
    let mut has_checkpoint = false;
    loop {
        let record_start = scanned_len;
        line.clear();
        let read = reader
            .read_until(b'\n', &mut line)
            .map_err(|source| Error::Io {
                offset: valid_len,
                source,
            })?;
        if read == 0 || line.last() != Some(&b'\n') {
            break;
        }
        let Ok(record) = serde_json::from_slice::<ImageMapRecord>(&line[..line.len() - 1]) else {
            break;
        };
        scanned_len = scanned_len.saturating_add(read as u64);
        match record {
            ImageMapRecord::Range { start, length, bad }
                if schema >= 2 && length > 0 && start.checked_add(length).is_some() =>
            {
                pending_ranges.push((start, length, bad));
            }
            ImageMapRecord::Range { .. } => break,
            ImageMapRecord::Checkpoint { offset, sha256 }
                if offset >= checkpoint.offset && offset <= total && valid_sha256(&sha256) =>
            {
                let mut bad_ranges = checkpoint.bad_ranges.clone();
                for (start, length, bad) in pending_ranges.drain(..) {
                    apply_bad_range_change(&mut bad_ranges, start, length, bad, offset)?;
                }
                checkpoint = ImageCheckpoint {
                    offset,
                    sha256,
                    bad_ranges,
                    schema,
                };
                valid_len = scanned_len;
                has_checkpoint = true;
            }
            ImageMapRecord::Checkpoint { .. } => break,
            ImageMapRecord::Header {
                schema: next_schema,
                source: recorded,
            } if schema == 1
                && next_schema == IMAGE_MAP_SCHEMA
                && recorded == *source
                && pending_ranges.is_empty()
                && record_start == valid_len
                && (has_checkpoint || checkpoint.offset == 0) =>
            {
                schema = next_schema;
                checkpoint.schema = schema;
                valid_len = scanned_len;
            }
            ImageMapRecord::Header { .. } => break,
        }
    }

    let file = reader.into_inner();
    file.set_len(valid_len).map_err(|source| Error::Io {
        offset: valid_len,
        source,
    })?;
    file.seek(SeekFrom::End(0)).map_err(|source| Error::Io {
        offset: valid_len,
        source,
    })?;
    Ok(checkpoint)
}

fn save_checkpoint(
    file: &mut File,
    offset: u64,
    sha256: &str,
    previous_offset: &mut u64,
    bad_ranges: &[MapRun],
    previous_bad_ranges: &mut Vec<MapRun>,
) -> Result<()> {
    let bad_ranges = merge_runs(bad_ranges.to_vec());
    let changes = diff_bad_ranges(previous_bad_ranges, &bad_ranges);
    if offset == *previous_offset && changes.is_empty() {
        return Ok(());
    }
    for (start, length, bad) in &changes {
        write_bounded_map_record(
            file,
            &ImageMapRecord::Range {
                start: *start,
                length: *length,
                bad: *bad,
            },
            offset,
        )?;
    }
    let record = ImageMapRecord::Checkpoint {
        offset,
        sha256: sha256.to_string(),
    };
    write_bounded_map_record(file, &record, offset)?;
    file.sync_all()
        .map_err(|source| Error::Io { offset, source })?;
    *previous_offset = offset;
    *previous_bad_ranges = bad_ranges;
    Ok(())
}

fn write_bounded_map_record(file: &mut File, record: &ImageMapRecord, offset: u64) -> Result<()> {
    let mut bytes = serde_json::to_vec(record)?;
    bytes.push(b'\n');
    let current_len = file
        .metadata()
        .map_err(|source| Error::Io { offset, source })?
        .len();
    if current_len.saturating_add(bytes.len() as u64) > MAX_IMAGE_MAP_BYTES {
        return Err(Error::Session(format!(
            "image checkpoint map would exceed the {MAX_IMAGE_MAP_BYTES}-byte limit"
        )));
    }
    file.write_all(&bytes)
        .map_err(|source| Error::Io { offset, source })
}

fn upgrade_map(
    file: &mut File,
    source: &crate::source::SourceIdentity,
    checkpoint: &mut ImageCheckpoint,
) -> Result<()> {
    let record = ImageMapRecord::Header {
        schema: IMAGE_MAP_SCHEMA,
        source: source.clone(),
    };
    write_bounded_map_record(file, &record, checkpoint.offset)?;
    file.sync_all().map_err(|source| Error::Io {
        offset: checkpoint.offset,
        source,
    })?;
    file.seek(SeekFrom::End(0)).map_err(|source| Error::Io {
        offset: checkpoint.offset,
        source,
    })?;
    checkpoint.schema = IMAGE_MAP_SCHEMA;
    Ok(())
}

fn hash_prefix(file: &mut File, len: u64) -> Result<Hasher> {
    file.seek(SeekFrom::Start(0))
        .map_err(|source| Error::Io { offset: 0, source })?;
    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut at = 0u64;
    while at < len {
        let want = (len - at).min(buf.len() as u64) as usize;
        let n = file
            .read(&mut buf[..want])
            .map_err(|source| Error::Io { offset: at, source })?;
        if n == 0 {
            return Err(Error::UnexpectedEof {
                offset: at,
                wanted: want,
                got: 0,
            });
        }
        hasher.update(&buf[..n]);
        at += n as u64;
    }
    file.seek(SeekFrom::Start(len))
        .map_err(|source| Error::Io {
            offset: len,
            source,
        })?;
    Ok(hasher)
}

fn hash_prefix_masked(file: &mut File, len: u64, bad_ranges: &[MapRun]) -> Result<Hasher> {
    file.seek(SeekFrom::Start(0))
        .map_err(|source| Error::Io { offset: 0, source })?;
    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut at = 0u64;
    while at < len {
        let want = (len - at).min(buf.len() as u64) as usize;
        let n = file
            .read(&mut buf[..want])
            .map_err(|source| Error::Io { offset: at, source })?;
        if n == 0 {
            return Err(Error::UnexpectedEof {
                offset: at,
                wanted: want,
                got: 0,
            });
        }
        zero_bad_ranges(&mut buf[..n], at, bad_ranges);
        hasher.update(&buf[..n]);
        at += n as u64;
    }
    Ok(hasher)
}

fn zero_file_ranges(file: &mut File, len: u64, ranges: &[MapRun]) -> Result<()> {
    let zeros = vec![0u8; 1024 * 1024];
    for run in ranges {
        let mut at = run.start.min(len);
        let end = run.start.saturating_add(run.length).min(len);
        while at < end {
            file.seek(SeekFrom::Start(at))
                .map_err(|source| Error::Io { offset: at, source })?;
            let count = (end - at).min(zeros.len() as u64) as usize;
            file.write_all(&zeros[..count])
                .map_err(|source| Error::Io { offset: at, source })?;
            at += count as u64;
        }
    }
    Ok(())
}

fn hash_source_prefix(
    source: &dyn ReadOnlySource,
    len: u64,
    bad_ranges: &[MapRun],
) -> Result<Hasher> {
    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut at = 0u64;
    while at < len {
        let want = (len - at).min(buf.len() as u64) as usize;
        let (done, unreadable) = source.read_at_tolerant(at, &mut buf[..want])?;
        if done != want {
            return Err(Error::SourceMismatch(format!(
                "source ended while validating the checkpointed prefix at {:#x}",
                at + done as u64
            )));
        }
        for (start, length) in unreadable {
            if !range_is_covered(bad_ranges, start, length) {
                return Err(Error::SourceMismatch(format!(
                    "source range {start:#x}+{length:#x} became unreadable outside the durable bad-range map"
                )));
            }
        }
        zero_bad_ranges(&mut buf[..want], at, bad_ranges);
        hasher.update(&buf[..want]);
        at += want as u64;
    }
    Ok(hasher)
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn diff_bad_ranges(previous: &[MapRun], current: &[MapRun]) -> Vec<(u64, u64, bool)> {
    let mut changes: Vec<_> = subtract_ranges(current, previous)
        .into_iter()
        .map(|(start, length)| (start, length, true))
        .chain(
            subtract_ranges(previous, current)
                .into_iter()
                .map(|(start, length)| (start, length, false)),
        )
        .collect();
    changes.sort_unstable_by_key(|(start, _, bad)| (*start, !*bad));
    changes
}

fn subtract_ranges(base: &[MapRun], subtract: &[MapRun]) -> Vec<(u64, u64)> {
    let mut output = Vec::new();
    for run in base {
        let end = run.start.saturating_add(run.length);
        let mut cursor = run.start;
        for blocker in subtract {
            let blocker_end = blocker.start.saturating_add(blocker.length);
            if blocker_end <= cursor {
                continue;
            }
            if blocker.start >= end {
                break;
            }
            if blocker.start > cursor {
                output.push((cursor, blocker.start.min(end) - cursor));
            }
            cursor = cursor.max(blocker_end.min(end));
            if cursor >= end {
                break;
            }
        }
        if cursor < end {
            output.push((cursor, end - cursor));
        }
    }
    output
}

fn apply_bad_range_change(
    bad_ranges: &mut Vec<MapRun>,
    start: u64,
    length: u64,
    bad: bool,
    checkpoint_offset: u64,
) -> Result<()> {
    let end = start
        .checked_add(length)
        .ok_or_else(|| Error::Session("image checkpoint bad range overflows".into()))?
        .min(checkpoint_offset);
    let start = start.min(checkpoint_offset);
    if start >= end {
        return Ok(());
    }
    if bad {
        bad_ranges.push(MapRun {
            start,
            length: end - start,
            status: MapStatus::Bad,
        });
        *bad_ranges = merge_runs(std::mem::take(bad_ranges));
        return Ok(());
    }

    let mut remaining = Vec::with_capacity(bad_ranges.len().saturating_add(1));
    for run in bad_ranges.drain(..) {
        let run_end = run.start.saturating_add(run.length);
        if run_end <= start || run.start >= end {
            remaining.push(run);
            continue;
        }
        if run.start < start {
            remaining.push(MapRun {
                start: run.start,
                length: start - run.start,
                status: MapStatus::Bad,
            });
        }
        if run_end > end {
            remaining.push(MapRun {
                start: end,
                length: run_end - end,
                status: MapStatus::Bad,
            });
        }
    }
    *bad_ranges = remaining;
    Ok(())
}

fn range_is_covered(ranges: &[MapRun], start: u64, length: u64) -> bool {
    let Some(end) = start.checked_add(length) else {
        return false;
    };
    let mut cursor = start;
    for run in ranges {
        let run_end = run.start.saturating_add(run.length);
        if run_end <= cursor {
            continue;
        }
        if run.start > cursor {
            return false;
        }
        cursor = cursor.max(run_end.min(end));
        if cursor >= end {
            return true;
        }
    }
    cursor >= end
}

fn zero_bad_ranges(buf: &mut [u8], offset: u64, bad_ranges: &[MapRun]) {
    let end = offset.saturating_add(buf.len() as u64);
    for run in bad_ranges {
        let run_end = run.start.saturating_add(run.length);
        let start = run.start.max(offset);
        let stop = run_end.min(end);
        if start < stop {
            let first = (start - offset) as usize;
            let last = (stop - offset) as usize;
            buf[first..last].fill(0);
        }
    }
}

fn suffixed_name(name: &Path, suffix: &str) -> PathBuf {
    let mut result = name.as_os_str().to_os_string();
    result.push(suffix);
    PathBuf::from(result)
}

/// Sort and merge overlapping or adjacent bad ranges.
fn merge_runs(mut runs: Vec<MapRun>) -> Vec<MapRun> {
    runs.retain(|run| run.length > 0);
    runs.sort_by_key(|run| run.start);
    let mut merged: Vec<MapRun> = Vec::with_capacity(runs.len());
    for run in runs {
        if let Some(last) = merged.last_mut() {
            let last_end = last.start.saturating_add(last.length);
            if run.start <= last_end {
                let run_end = run.start.saturating_add(run.length);
                last.length = last_end.max(run_end).saturating_sub(last.start);
                continue;
            }
        }
        merged.push(run);
    }
    merged
}

/// Re-read the still-bad ranges for up to `passes` passes and patch any bytes
/// that become readable. Returns the number of newly readable bytes.
fn retry_bad_runs(
    src: &dyn ReadOnlySource,
    out: &mut File,
    bad_runs: &mut Vec<MapRun>,
    passes: u32,
    buf: &mut [u8],
) -> Result<u64> {
    if passes == 0 || bad_runs.is_empty() {
        return Ok(0);
    }
    let mut recovered = 0u64;
    let mut current = merge_runs(std::mem::take(bad_runs));
    for _ in 0..passes {
        if current.is_empty() {
            break;
        }
        let mut remaining = Vec::new();
        for run in current {
            let end = run.start.saturating_add(run.length);
            let mut offset = run.start;
            while offset < end {
                let want = ((end - offset) as usize).min(buf.len());
                let (done, unreadable) = src.read_at_tolerant(offset, &mut buf[..want])?;
                if done == 0 {
                    remaining.push(MapRun {
                        start: offset,
                        length: end - offset,
                        status: MapStatus::Bad,
                    });
                    break;
                }
                out.seek(SeekFrom::Start(offset))
                    .map_err(|source| Error::Io { offset, source })?;
                out.write_all(&buf[..done])
                    .map_err(|source| Error::Io { offset, source })?;
                let bad_in_chunk: u64 = unreadable.iter().map(|(_, length)| *length).sum();
                recovered = recovered.saturating_add((done as u64).saturating_sub(bad_in_chunk));
                for (start, length) in unreadable {
                    remaining.push(MapRun {
                        start,
                        length,
                        status: MapStatus::Bad,
                    });
                }
                offset = offset.saturating_add(done as u64);
            }
        }
        current = merge_runs(remaining);
    }
    *bad_runs = current;
    Ok(recovered)
}

impl MapfileOutput {
    fn reject_aliases(&self, checkpoint_map: &File, image: &File) -> Result<()> {
        let Some(existing) = &self.existing else {
            return Ok(());
        };
        let file = existing.file.as_ref().ok_or_else(|| {
            Error::Other("opened ddrescue mapfile did not contain a file handle".into())
        })?;
        if files_are_same(file, checkpoint_map)? || files_are_same(file, image)? {
            return Err(Error::UnsafeDestination(format!(
                "ddrescue mapfile {} is a hard link to an imaging output; refusing to resume",
                self.path.display()
            )));
        }
        Ok(())
    }

    /// Accept an existing external map only when its complete run coverage is
    /// exactly the state described by the selected source's durable checkpoint.
    /// Comments and ddrescue's status line do not affect that comparison.
    fn validate_resume(&mut self, checkpoint: &ImageCheckpoint, total: u64) -> Result<()> {
        let Some(existing) = &mut self.existing else {
            return Ok(());
        };
        let file = existing.file.as_mut().ok_or_else(|| {
            Error::Other("opened ddrescue mapfile did not contain a file handle".into())
        })?;
        let bytes = read_mapfile_bytes(file).map_err(|error| self.mismatch(error))?;
        let text =
            std::str::from_utf8(&bytes).map_err(|_| self.mismatch("mapfile is not valid UTF-8"))?;
        let parsed = crate::mapfile::parse_mapfile(text).map_err(|error| self.mismatch(error))?;
        crate::mapfile::validate_runs(&parsed.runs, total).map_err(|error| self.mismatch(error))?;
        let actual = crate::mapfile::normalize_runs(parsed.runs, total);
        let expected = checkpoint_mapfile_runs(checkpoint, total);
        if actual != expected {
            return Err(
                self.mismatch("good, bad, and untried ranges differ from the internal checkpoint")
            );
        }
        self.validated_bytes = Some(bytes);
        Ok(())
    }

    fn mismatch(&self, reason: impl std::fmt::Display) -> Error {
        Error::Session(format!(
            "resume mapfile {} does not match this image's durable checkpoint: {reason}; \
             it was left unchanged. Choose a different --mapfile path, or restore a map matching \
             the current checkpoint before resuming",
            self.path.display()
        ))
    }
}

/// Convert the internal checkpoint into the external map state that must have
/// been persisted with it. The copied prefix is good except for recorded bad
/// ranges; the remainder has not been tried.
fn checkpoint_mapfile_runs(
    checkpoint: &ImageCheckpoint,
    total: u64,
) -> Vec<crate::mapfile::MapRun> {
    use crate::mapfile::{MapRun as ExternalRun, MapRunStatus};

    let copied = checkpoint.offset.min(total);
    let mut runs = Vec::new();
    let mut pos = 0u64;
    for run in merge_runs(checkpoint.bad_ranges.clone()) {
        let start = run.start.min(copied);
        let end = run.start.saturating_add(run.length).min(copied);
        if start >= end {
            continue;
        }
        if start > pos {
            runs.push(ExternalRun {
                pos,
                size: start - pos,
                status: MapRunStatus::Good,
            });
        }
        runs.push(ExternalRun {
            pos: start,
            size: end - start,
            status: MapRunStatus::Bad,
        });
        pos = end;
    }
    if pos < copied {
        runs.push(ExternalRun {
            pos,
            size: copied - pos,
            status: MapRunStatus::Good,
        });
    }
    if copied < total {
        runs.push(ExternalRun {
            pos: copied,
            size: total - copied,
            status: MapRunStatus::Unknown,
        });
    }
    crate::mapfile::normalize_runs(runs, total)
}

fn read_mapfile_bytes(file: &mut File) -> Result<Vec<u8>> {
    let length = file
        .metadata()
        .map_err(|source| Error::Io { offset: 0, source })?
        .len();
    if length > crate::mapfile::MAX_MAPFILE_BYTES {
        return Err(Error::Corrupt(format!(
            "mapfile is {length} bytes (limit {})",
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
        return Err(Error::Corrupt(
            "mapfile exceeds the byte limit while reading".into(),
        ));
    }
    Ok(bytes)
}

/// Write a ddrescue-compatible mapfile. New outputs use the anchored create-new
/// writer. A validated resume output is published by syncing a new temporary
/// file and atomically replacing only the directory entry that was revalidated.
fn write_mapfile(output: &mut MapfileOutput, bad_runs: &[MapRun], total: u64) -> Result<()> {
    if output.existing.is_some() {
        return replace_resume_mapfile(output, bad_runs, total);
    }
    let mut created = output.destination.create_new_file(&output.name)?;
    let result = write_mapfile_contents(&mut created, bad_runs, total);
    if result.is_err() {
        created.remove();
    }
    result
}

/// Each line covers a contiguous run of the image with a status character:
/// `+` for known-good and `-` for known-bad. Positions and lengths are
/// hexadecimal with a `0x` prefix.
fn write_mapfile_contents(
    output: &mut DestinationFile,
    bad_runs: &[MapRun],
    total: u64,
) -> Result<()> {
    let file = output
        .file
        .as_mut()
        .ok_or_else(|| Error::Other("new ddrescue mapfile did not contain a file handle".into()))?;

    // Build complete coverage of [0, total) without collecting an additional
    // line per run in memory. The anchored create-new handle refuses symlinks,
    // hard-linked evidence, existing outputs, and last-second replacement.
    let mut pos = 0u64;
    for run in bad_runs {
        if run.start > pos {
            writeln!(
                file,
                "0x{:08x} 0x{:08x} {}",
                pos,
                run.start - pos,
                MapStatus::Good.as_char()
            )
            .map_err(|source| Error::Io { offset: 0, source })?;
        }
        writeln!(
            file,
            "0x{:08x} 0x{:08x} {}",
            run.start,
            run.length,
            run.status.as_char()
        )
        .map_err(|source| Error::Io { offset: 0, source })?;
        pos = run.start.saturating_add(run.length);
    }
    if pos < total {
        writeln!(file, "0x{:08x} 0x{:08x} +", pos, total - pos)
            .map_err(|source| Error::Io { offset: 0, source })?;
    }
    file.sync_all()
        .map_err(|source| Error::Io { offset: 0, source })?;
    Ok(())
}

fn replace_resume_mapfile(
    output: &mut MapfileOutput,
    bad_runs: &[MapRun],
    total: u64,
) -> Result<()> {
    let (mut temporary, temporary_name) = create_mapfile_temporary(output)?;
    if let Err(error) = write_mapfile_contents(&mut temporary, bad_runs, total) {
        temporary.remove();
        return Err(error);
    }
    // Windows replacement requires the source handle to be closed. The
    // DestinationFile retains its anchored parent for cleanup on failure.
    drop(temporary.file.take());
    let result = publish_resume_mapfile(output, &temporary_name);
    if result.is_err() {
        temporary.remove();
    }
    result
}

fn create_mapfile_temporary(output: &MapfileOutput) -> Result<(DestinationFile, PathBuf)> {
    for attempt in 0..1000u32 {
        let name = suffixed_name(
            &output.name,
            &format!(".relift-tmp.{}.{attempt}", std::process::id()),
        );
        match output.destination.create_new_file(&name) {
            Ok(file) => return Ok((file, name)),
            Err(error)
                if matches!(
                    &error,
                    Error::Io { source, .. }
                        if source.kind() == std::io::ErrorKind::AlreadyExists
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Err(Error::Other(format!(
        "could not allocate a temporary mapfile beside {}",
        output.path.display()
    )))
}

fn publish_resume_mapfile(output: &mut MapfileOutput, temporary_name: &Path) -> Result<()> {
    let expected = output.validated_bytes.as_deref().ok_or_else(|| {
        Error::Other("existing ddrescue mapfile was not checkpoint-validated".into())
    })?;
    let mut current = output.destination.open_existing_file(&output.name)?;
    {
        let validated = output
            .existing
            .as_ref()
            .and_then(|existing| existing.file.as_ref())
            .ok_or_else(|| {
                Error::Other("validated ddrescue mapfile handle is unavailable".into())
            })?;
        let opened = current.file.as_ref().ok_or_else(|| {
            Error::Other("current ddrescue mapfile did not contain a file handle".into())
        })?;
        if !files_are_same(validated, opened)? {
            return Err(output.mismatch(
                "the directory entry was replaced after validation; refusing to overwrite it",
            ));
        }
    }
    let current_file = current.file.as_mut().ok_or_else(|| {
        Error::Other("current ddrescue mapfile did not contain a file handle".into())
    })?;
    let current_bytes = read_mapfile_bytes(current_file)?;
    if current_bytes != expected {
        return Err(output.mismatch("the file changed after validation; refusing to overwrite it"));
    }
    drop(current);
    drop(output.existing.take());

    let parent = output.path.parent().ok_or_else(|| {
        Error::UnsafeDestination("ddrescue mapfile has no parent directory".into())
    })?;
    replace_mapfile_atomically(parent, temporary_name, &output.name)
}

/// Atomically replace the validated map entry and sync its directory. There is
/// deliberately no remove-then-rename fallback: a failed rename leaves the old map.
#[cfg(not(windows))]
fn replace_mapfile_atomically(directory: &Path, temporary: &Path, target: &Path) -> Result<()> {
    let (directory_handle, _ancestors) = safety::open_canonical_directory(directory)?;
    directory_handle
        .rename(temporary, &directory_handle, target)
        .map_err(|source| Error::Io { offset: 0, source })?;
    sync_mapfile_directory(&directory_handle).map_err(|source| Error::Io { offset: 0, source })
}

#[cfg(target_os = "linux")]
fn sync_mapfile_directory(directory: &cap_std::fs::Dir) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;

    // cap-std opens Linux directories with O_PATH. Reopening procfs refers to
    // the same pinned directory but yields a descriptor that accepts fsync.
    std::fs::File::open(format!("/proc/self/fd/{}", directory.as_raw_fd()))?.sync_all()
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn sync_mapfile_directory(directory: &cap_std::fs::Dir) -> std::io::Result<()> {
    directory.try_clone()?.into_std_file().sync_all()
}

/// Keep the anchored directory and all its ancestors open while using the same
/// write-through atomic replacement mechanism as session header publication.
#[cfg(windows)]
fn replace_mapfile_atomically(directory: &Path, temporary: &Path, target: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let (_directory_handle, _ancestors) = safety::open_canonical_directory(directory)?;
    let from = directory.join(temporary);
    let to = directory.join(target);
    let from_wide = from
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let to_wide = to
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // SAFETY: both strings are NUL-terminated UTF-16 buffers that remain alive
    // for the duration of the call, and both paths name leaves in the pinned
    // canonical directory. Replacement never follows a final symlink.
    let succeeded = unsafe {
        MoveFileExW(
            from_wide.as_ptr(),
            to_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if succeeded == 0 {
        Err(Error::Io {
            offset: 0,
            source: std::io::Error::last_os_error(),
        })
    } else {
        Ok(())
    }
}

/// Refuse to image a raw device onto a filesystem that might be on that same
/// disk. This is a separate helper so the CLI can present a focused message.
pub fn check_raw_image_destination(
    source: &crate::source::SourceIdentity,
    dest: &Path,
) -> Result<()> {
    if source.kind == SourceKind::RawDevice {
        let parent = dest.parent().unwrap_or_else(|| Path::new("."));
        safety::validate_destination(source, parent)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{FileSource, SourceIdentity, SyntheticVolumeSource};
    use std::fs;
    use std::io;

    fn open_test_source(path: impl AsRef<Path>) -> SyntheticVolumeSource<FileSource> {
        SyntheticVolumeSource::new(FileSource::open(path).unwrap())
    }

    #[test]
    fn image_roundtrip_and_manifest() {
        let dir = std::env::temp_dir().join(format!("relift-image-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("src.img");
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&src_path, &data).unwrap();
        let src = open_test_source(&src_path);
        let dest = dir.join("copy.img");
        let mut progress = |_a: u64, _b: u64| {};
        let result = create_image(&src, &dest, &ImageOptions::default(), &mut progress).unwrap();
        assert_eq!(result.bytes, data.len() as u64);
        assert!(result.verified);
        assert_eq!(fs::read(&dest).unwrap(), data);
        let manifest = fs::read_to_string(manifest_path(&dest)).unwrap();
        assert!(manifest.contains("sha256"));
        assert!(create_image(&src, &dest, &ImageOptions::default(), &mut progress).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_copy_refuses_output_on_the_source_volume_before_creating_files() {
        let dir =
            std::env::temp_dir().join(format!("relift-image-same-volume-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let source_path = dir.join("source.img");
        fs::write(&source_path, b"source bytes").unwrap();
        let source = FileSource::open(&source_path).unwrap();
        let destination = dir.join("copy.img");
        let mut progress = |_done: u64, _total: u64| {};

        let error = create_image(
            &source,
            &destination,
            &ImageOptions::default(),
            &mut progress,
        )
        .unwrap_err();

        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert!(!destination.exists());
        assert!(!dir.join("copy.img.partial").exists());
        assert!(!dir.join("copy.img.relift-map.jsonl").exists());
        assert_eq!(fs::read(&source_path).unwrap(), b"source bytes");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_manifest_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-manifest-collision-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("source.img");
        fs::write(&src_path, b"source bytes").unwrap();
        let source = open_test_source(&src_path);
        let destination = dir.join("copy.img");
        let manifest = manifest_path(&destination);
        fs::write(&manifest, b"keep this file").unwrap();
        let mut progress = |_current: u64, _total: u64| {};

        let result = create_image(
            &source,
            &destination,
            &ImageOptions::default(),
            &mut progress,
        );

        assert!(result.is_err());
        assert!(!destination.exists());
        assert_eq!(fs::read(&manifest).unwrap(), b"keep this file");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn final_image_name_collision_does_not_replace_existing_file() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-final-collision-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("source.img");
        fs::write(&src_path, b"source bytes").unwrap();
        let source = open_test_source(&src_path);
        let root = DestinationDirectory::open(&dir.canonicalize().unwrap()).unwrap();
        let partial_name = PathBuf::from("copy.img.partial");
        let final_name = PathBuf::from("copy.img");
        let mut partial = root.create_new_file(&partial_name).unwrap();
        partial
            .file
            .as_mut()
            .unwrap()
            .write_all(b"new image")
            .unwrap();
        drop(partial);
        fs::write(dir.join(&final_name), b"existing image").unwrap();
        let mut progress = |_current: u64, _total: u64| {};

        let result = create_image(
            &source,
            &dir.join(&final_name),
            &ImageOptions::default(),
            &mut progress,
        );

        assert!(result.is_err());
        assert_eq!(fs::read(dir.join(&final_name)).unwrap(), b"existing image");
        let _ = fs::remove_dir_all(&dir);
    }

    fn interrupted_image(dir: &Path, source_path: &Path) -> (Vec<u8>, ImageOptions) {
        fs::create_dir_all(dir).unwrap();
        let data: Vec<u8> = (0..10 * 1024 * 1024)
            .map(|index| (index % 251) as u8)
            .collect();
        fs::write(source_path, &data).unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let options = ImageOptions {
            checkpoint_interval_bytes: 4 * 1024 * 1024,
            cancelled,
            ..ImageOptions::default()
        };
        let source = open_test_source(source_path);
        let mut progress = |done: u64, _total: u64| {
            if done >= COPY_BLOCK as u64 {
                options.cancelled.store(true, Ordering::Relaxed);
            }
        };
        let error =
            create_image(&source, &dir.join("copy.img"), &options, &mut progress).unwrap_err();
        assert!(matches!(error, Error::Cancelled));
        (data, options)
    }

    /// Create a cancelled image requested with an external map, then persist
    /// the map state belonging to its durable checkpoint. This models an
    /// interruption after the external and internal checkpoints were saved.
    fn interrupted_image_with_mapfile(dir: &Path) -> (PathBuf, Vec<u8>, ImageOptions) {
        fs::create_dir_all(dir).unwrap();
        let source_path = dir.join("source.img");
        let data: Vec<u8> = (0..10 * 1024 * 1024)
            .map(|index| (index % 251) as u8)
            .collect();
        fs::write(&source_path, &data).unwrap();
        let mapfile = dir.join("copy.map");
        let cancelled = Arc::new(AtomicBool::new(false));
        let options = ImageOptions {
            checkpoint_interval_bytes: 4 * 1024 * 1024,
            mapfile: Some(mapfile.clone()),
            cancelled: cancelled.clone(),
            ..ImageOptions::default()
        };
        let source = open_test_source(&source_path);
        let mut progress = |done: u64, _total: u64| {
            if done >= COPY_BLOCK as u64 {
                cancelled.store(true, Ordering::Relaxed);
            }
        };
        let error =
            create_image(&source, &dir.join("copy.img"), &options, &mut progress).unwrap_err();
        assert!(matches!(error, Error::Cancelled));

        let internal_path = dir.join("copy.img.relift-map.jsonl");
        let mut internal = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(internal_path)
            .unwrap();
        let checkpoint = load_map(&mut internal, &source.identity(), data.len() as u64).unwrap();
        assert!(checkpoint.offset > 0 && checkpoint.offset < data.len() as u64);
        drop(internal);
        let runs = checkpoint_mapfile_runs(&checkpoint, data.len() as u64);
        let external = crate::mapfile::render_mapfile(
            &runs,
            data.len() as u64,
            Some("relift image --resume-test"),
            "checkpoint",
        );
        fs::write(&mapfile, external).unwrap();
        (source_path, data, options)
    }

    #[test]
    fn interrupted_image_resumes_with_the_same_mapfile() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-resume-external-map-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let (source_path, data, options) = interrupted_image_with_mapfile(&dir);
        let mapfile = dir.join("copy.map");
        let interrupted = crate::mapfile::load_mapfile(&mapfile).unwrap();
        assert!(interrupted.unknown_bytes() > 0);

        let source = open_test_source(&source_path);
        let options = ImageOptions {
            resume: true,
            cancelled: Arc::new(AtomicBool::new(false)),
            ..options
        };
        let mut progress = |_done: u64, _total: u64| {};
        let result = create_image(&source, &dir.join("copy.img"), &options, &mut progress).unwrap();

        assert!(result.resumed);
        assert!(result.verified);
        let canonical_mapfile = mapfile.canonicalize().unwrap();
        assert_eq!(
            result.mapfile_path.as_deref(),
            Some(canonical_mapfile.as_path())
        );
        assert_eq!(fs::read(&result.path).unwrap(), data);
        let finished = crate::mapfile::load_mapfile(&mapfile).unwrap();
        crate::mapfile::validate_runs(&finished.runs, data.len() as u64).unwrap();
        assert_eq!(finished.good_bytes(), data.len() as u64);
        assert_eq!(finished.bad_bytes(), 0);
        assert_eq!(finished.unknown_bytes(), 0);
        assert!(!fs::read_dir(&dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".relift-tmp.")
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_resume_refuses_a_mismatched_external_mapfile() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-resume-external-map-mismatch-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let (source_path, data, options) = interrupted_image_with_mapfile(&dir);
        let mapfile = dir.join("copy.map");
        let mismatched = format!("0x00000000 0x{:08x} -\n", data.len());
        fs::write(&mapfile, &mismatched).unwrap();
        let partial_before = fs::read(dir.join("copy.img.partial")).unwrap();

        let source = open_test_source(&source_path);
        let options = ImageOptions {
            resume: true,
            cancelled: Arc::new(AtomicBool::new(false)),
            ..options
        };
        let mut progress = |_done: u64, _total: u64| {};
        let error =
            create_image(&source, &dir.join("copy.img"), &options, &mut progress).unwrap_err();

        assert!(matches!(error, Error::Session(_)));
        assert!(error.to_string().contains("does not match"));
        assert_eq!(fs::read_to_string(&mapfile).unwrap(), mismatched);
        assert_eq!(
            fs::read(dir.join("copy.img.partial")).unwrap(),
            partial_before
        );
        assert!(!dir.join("copy.img").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupted_image_resumes_after_a_torn_map_tail() {
        let dir = std::env::temp_dir().join(format!("relift-image-resume-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let source_path = dir.join("source.img");
        let (data, options) = interrupted_image(&dir, &source_path);
        let map = dir.join("copy.img.relift-map.jsonl");
        use std::io::Write as _;
        fs::OpenOptions::new()
            .append(true)
            .open(&map)
            .unwrap()
            .write_all(b"{\"record\":\"checkpoint\"")
            .unwrap();

        let source = open_test_source(&source_path);
        let options = ImageOptions {
            resume: true,
            cancelled: Arc::new(AtomicBool::new(false)),
            ..options
        };
        let mut progress = |_done: u64, _total: u64| {};
        let result = create_image(&source, &dir.join("copy.img"), &options, &mut progress).unwrap();

        assert!(result.resumed);
        assert!(result.verified);
        assert_eq!(result.bytes, data.len() as u64);
        assert_eq!(fs::read(&result.path).unwrap(), data);
        assert!(!dir.join("copy.img.partial").exists());
        assert!(!map.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn schema_one_image_map_upgrades_without_rewriting_its_checkpoint() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-schema-upgrade-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let source_path = dir.join("source.img");
        let data: Vec<u8> = (0..2 * COPY_BLOCK)
            .map(|index| (index % 251) as u8)
            .collect();
        fs::write(&source_path, &data).unwrap();
        let source = open_test_source(&source_path);
        let image_path = dir.join("copy.img");
        let partial_path = dir.join("copy.img.partial");
        let map_path = dir.join("copy.img.relift-map.jsonl");
        let checkpoint_offset = 512 * 1024;
        fs::write(&partial_path, &data[..checkpoint_offset as usize]).unwrap();
        let mut hasher = Hasher::new();
        hasher.update(&data[..checkpoint_offset as usize]);

        let root = DestinationDirectory::open(&dir.canonicalize().unwrap()).unwrap();
        let mut map = root
            .create_new_file(Path::new("copy.img.relift-map.jsonl"))
            .unwrap();
        let map_file = map.file.as_mut().unwrap();
        write_bounded_map_record(
            map_file,
            &ImageMapRecord::Header {
                schema: 1,
                source: source.identity(),
            },
            0,
        )
        .unwrap();
        write_bounded_map_record(
            map_file,
            &ImageMapRecord::Checkpoint {
                offset: checkpoint_offset,
                sha256: hasher.snapshot_hex(),
            },
            checkpoint_offset,
        )
        .unwrap();
        map_file.sync_all().unwrap();
        drop(map);

        let cancelled = Arc::new(AtomicBool::new(false));
        let options = ImageOptions {
            resume: true,
            cancelled: cancelled.clone(),
            ..ImageOptions::default()
        };
        let mut progress = |done: u64, _total: u64| {
            if done >= checkpoint_offset {
                cancelled.store(true, Ordering::Relaxed);
            }
        };
        let error = create_image(&source, &image_path, &options, &mut progress).unwrap_err();
        assert!(matches!(error, Error::Cancelled));

        let map_text = fs::read_to_string(&map_path).unwrap();
        assert_eq!(map_text.matches("\"record\":\"header\"").count(), 2);
        assert!(map_text.contains("\"schema\":2"));
        let mut map = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&map_path)
            .unwrap();
        let checkpoint = load_map(&mut map, &source.identity(), data.len() as u64).unwrap();
        assert_eq!(checkpoint.offset, checkpoint_offset);
        assert_eq!(checkpoint.schema, IMAGE_MAP_SCHEMA);
        drop(map);

        let options = ImageOptions {
            resume: true,
            cancelled: Arc::new(AtomicBool::new(false)),
            ..ImageOptions::default()
        };
        let mut progress = |_done: u64, _total: u64| {};
        let result = create_image(&source, &image_path, &options, &mut progress).unwrap();
        assert!(result.verified);
        assert_eq!(fs::read(result.path).unwrap(), data);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_resume_refuses_a_changed_source() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-source-mismatch-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let source_path = dir.join("source.img");
        let (_data, options) = interrupted_image(&dir, &source_path);
        let mut changed = fs::read(&source_path).unwrap();
        changed[0] ^= 0xff;
        fs::write(&source_path, changed).unwrap();

        let source = open_test_source(&source_path);
        let options = ImageOptions {
            resume: true,
            cancelled: Arc::new(AtomicBool::new(false)),
            ..options
        };
        let mut progress = |_done: u64, _total: u64| {};
        let result = create_image(&source, &dir.join("copy.img"), &options, &mut progress);
        assert!(matches!(result, Err(Error::SourceMismatch(_))));
        assert!(dir.join("copy.img.partial").exists());
        assert!(dir.join("copy.img.relift-map.jsonl").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_resume_detects_changes_in_unsampled_source_regions() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-unsampled-source-change-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let source_path = dir.join("source.img");
        let partial_path = dir.join("copy.img.partial");
        let map_path = dir.join("copy.img.relift-map.jsonl");
        let source_len = 512 * 1024 * 1024;
        let checkpoint_offset = 128 * 1024 * 1024;
        // Block 999 is skipped by the quadratic identity-sampling schedule for
        // this 512 MiB source, but it lies inside the saved image prefix.
        let changed_block = 999u64;
        let changed_offset = changed_block * 64 * 1024 + 7;

        let source_file = fs::File::create(&source_path).unwrap();
        source_file.set_len(source_len).unwrap();
        drop(source_file);
        let source = open_test_source(&source_path);
        let mut source_file = fs::OpenOptions::new()
            .write(true)
            .open(&source_path)
            .unwrap();
        source_file.seek(SeekFrom::Start(changed_offset)).unwrap();
        source_file.write_all(&[0xA5]).unwrap();
        drop(source_file);

        let mut partial_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&partial_path)
            .unwrap();
        partial_file.set_len(checkpoint_offset).unwrap();
        let hasher = hash_prefix(&mut partial_file, checkpoint_offset).unwrap();
        drop(partial_file);

        let root = DestinationDirectory::open(&dir.canonicalize().unwrap()).unwrap();
        let mut map = root
            .create_new_file(Path::new("copy.img.relift-map.jsonl"))
            .unwrap();
        let map_file = map.file.as_mut().unwrap();
        write_map_header(map_file, &source.identity()).unwrap();
        let mut checkpoint_at = 0;
        let mut checkpoint_bad_ranges = Vec::new();
        save_checkpoint(
            map_file,
            checkpoint_offset,
            &hasher.snapshot_hex(),
            &mut checkpoint_at,
            &[],
            &mut checkpoint_bad_ranges,
        )
        .unwrap();
        drop(map);

        let options = ImageOptions {
            resume: true,
            ..ImageOptions::default()
        };
        let mut progress = |_done: u64, _total: u64| {};
        let result = create_image(&source, &dir.join("copy.img"), &options, &mut progress);

        assert!(matches!(result, Err(Error::SourceMismatch(_))));
        assert_eq!(
            fs::metadata(&partial_path).unwrap().len(),
            checkpoint_offset
        );
        assert!(map_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_resume_refuses_a_modified_partial_prefix() {
        let dir =
            std::env::temp_dir().join(format!("relift-image-map-mismatch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let source_path = dir.join("source.img");
        let (_data, options) = interrupted_image(&dir, &source_path);
        let partial = dir.join("copy.img.partial");
        let mut partial_bytes = fs::read(&partial).unwrap();
        partial_bytes[0] ^= 0xff;
        fs::write(&partial, partial_bytes).unwrap();

        let source = open_test_source(&source_path);
        let options = ImageOptions {
            resume: true,
            cancelled: Arc::new(AtomicBool::new(false)),
            ..options
        };
        let mut progress = |_done: u64, _total: u64| {};
        let result = create_image(&source, &dir.join("copy.img"), &options, &mut progress);
        assert!(matches!(result, Err(Error::Session(_))));
        assert!(partial.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_resume_refuses_a_partial_hard_link_to_the_source() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-source-hardlink-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let source_path = dir.join("source.img");
        let partial_path = dir.join("copy.img.partial");
        let map_path = dir.join("copy.img.relift-map.jsonl");
        fs::write(&source_path, b"read-only source bytes").unwrap();
        fs::hard_link(&source_path, &partial_path).unwrap();
        let source = open_test_source(&source_path);
        let root = DestinationDirectory::open(&dir.canonicalize().unwrap()).unwrap();
        let mut map = root
            .create_new_file(Path::new("copy.img.relift-map.jsonl"))
            .unwrap();
        write_map_header(map.file.as_mut().unwrap(), &source.identity()).unwrap();
        drop(map);
        let original = fs::read(&source_path).unwrap();

        let options = ImageOptions {
            resume: true,
            ..ImageOptions::default()
        };
        let mut progress = |_done: u64, _total: u64| {};
        let result = create_image(&source, &dir.join("copy.img"), &options, &mut progress);

        assert!(matches!(result, Err(Error::UnsafeDestination(_))));
        assert_eq!(fs::read(&source_path).unwrap(), original);
        assert_eq!(fs::read(&partial_path).unwrap(), original);
        assert!(map_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_resume_refuses_a_checkpoint_map_hard_link_to_the_source() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-map-source-hardlink-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let source_path = dir.join("source.img");
        let partial_path = dir.join("copy.img.partial");
        let map_path = dir.join("copy.img.relift-map.jsonl");
        let source_bytes = b"read-only source bytes";
        fs::write(&source_path, source_bytes).unwrap();
        fs::write(&partial_path, b"partial image").unwrap();
        fs::hard_link(&source_path, &map_path).unwrap();
        let source = open_test_source(&source_path);

        let options = ImageOptions {
            resume: true,
            ..ImageOptions::default()
        };
        let mut progress = |_done: u64, _total: u64| {};
        let result = create_image(&source, &dir.join("copy.img"), &options, &mut progress);

        assert!(matches!(result, Err(Error::UnsafeDestination(_))));
        assert_eq!(fs::read(&source_path).unwrap(), source_bytes);
        assert_eq!(fs::read(&map_path).unwrap(), source_bytes);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_resume_refuses_a_checkpoint_map_hard_link_to_the_partial() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-map-partial-hardlink-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let source_path = dir.join("source.img");
        let partial_path = dir.join("copy.img.partial");
        let map_path = dir.join("copy.img.relift-map.jsonl");
        fs::write(&source_path, b"read-only source bytes").unwrap();
        let source = open_test_source(&source_path);
        let root = DestinationDirectory::open(&dir.canonicalize().unwrap()).unwrap();
        let mut map = root
            .create_new_file(Path::new("copy.img.relift-map.jsonl"))
            .unwrap();
        write_map_header(map.file.as_mut().unwrap(), &source.identity()).unwrap();
        drop(map);
        fs::hard_link(&map_path, &partial_path).unwrap();
        let original_map = fs::read(&map_path).unwrap();

        let options = ImageOptions {
            resume: true,
            ..ImageOptions::default()
        };
        let mut progress = |_done: u64, _total: u64| {};
        let result = create_image(&source, &dir.join("copy.img"), &options, &mut progress);

        assert!(matches!(result, Err(Error::UnsafeDestination(_))));
        assert_eq!(fs::read(&map_path).unwrap(), original_map);
        assert_eq!(fs::read(&partial_path).unwrap(), original_map);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_resume_publishes_manifest_after_final_rename_interruption() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-finalize-resume-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let source_path = dir.join("source.img");
        let image_path = dir.join("copy.img");
        let data: Vec<u8> = (0..2 * 1024 * 1024)
            .map(|index| (index % 239) as u8)
            .collect();
        fs::write(&source_path, &data).unwrap();
        let source = open_test_source(&source_path);
        let root = DestinationDirectory::open(&dir.canonicalize().unwrap()).unwrap();
        let partial_name = PathBuf::from("copy.img.partial");
        let map_name = PathBuf::from("copy.img.relift-map.jsonl");
        let mut partial = root.create_new_file(&partial_name).unwrap();
        partial.file.as_mut().unwrap().write_all(&data).unwrap();
        partial.file.as_mut().unwrap().sync_all().unwrap();
        drop(partial);
        let mut map = root.create_new_file(&map_name).unwrap();
        let map_file = map.file.as_mut().unwrap();
        write_map_header(map_file, &source.identity()).unwrap();
        let mut hasher = Hasher::new();
        hasher.update(&data);
        let mut checkpoint_at = 0;
        let mut checkpoint_bad_ranges = Vec::new();
        save_checkpoint(
            map_file,
            data.len() as u64,
            &hasher.snapshot_hex(),
            &mut checkpoint_at,
            &[],
            &mut checkpoint_bad_ranges,
        )
        .unwrap();
        drop(map);

        // Model a process stopping after publication of the image but before
        // creation of the manifest.
        fs::rename(dir.join(partial_name), &image_path).unwrap();
        let mapfile = dir.join("copy.map");
        let options = ImageOptions {
            resume: true,
            mapfile: Some(mapfile.clone()),
            ..ImageOptions::default()
        };
        let mut progress = |_done: u64, _total: u64| {};
        let result = create_image(&source, &image_path, &options, &mut progress).unwrap();

        assert!(result.resumed);
        assert!(result.verified);
        assert_eq!(fs::read(&result.path).unwrap(), data);
        assert!(result.manifest_path.unwrap().exists());
        assert!(result.mapfile_path.is_some());
        let finished = crate::mapfile::load_mapfile(&mapfile).unwrap();
        assert_eq!(finished.good_bytes(), data.len() as u64);
        assert!(!dir.join(map_name).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------------------------
    // Bad-sector-aware imaging tests
    // ------------------------------------------------------------------

    /// A test source that returns I/O errors for configured bad ranges.
    struct BadSectorSource {
        inner: FileSource,
        bad_runs: Vec<(u64, u64)>, // (start, length) inclusive-exclusive
    }

    impl BadSectorSource {
        fn new(path: &Path, bad_runs: Vec<(u64, u64)>) -> Result<Self> {
            Ok(Self {
                inner: FileSource::open(path)?,
                bad_runs,
            })
        }

        fn is_bad(&self, offset: u64, len: u64) -> bool {
            self.bad_runs.iter().any(|(start, run_len)| {
                offset < start.saturating_add(*run_len) && offset.saturating_add(len) > *start
            })
        }
    }

    impl ReadOnlySource for BadSectorSource {
        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn sector_size(&self) -> u32 {
            self.inner.sector_size()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            if self.is_bad(offset, buf.len() as u64) {
                return Err(io::Error::other("simulated bad sector").into());
            }
            self.inner.read_at(offset, buf)
        }

        fn identity(&self) -> SourceIdentity {
            let mut identity = self.inner.identity();
            identity.path = format!("test-volume://{}", identity.path);
            identity
        }
    }

    struct SwitchableBadSectorSource {
        inner: FileSource,
        unreadable: Arc<AtomicBool>,
        start: u64,
        end: u64,
    }

    impl ReadOnlySource for SwitchableBadSectorSource {
        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn sector_size(&self) -> u32 {
            self.inner.sector_size()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            let overlaps =
                offset < self.end && offset.saturating_add(buf.len() as u64) > self.start;
            if self.unreadable.load(Ordering::Relaxed) && overlaps {
                return Err(io::Error::other("simulated transient bad sector").into());
            }
            self.inner.read_at(offset, buf)
        }

        fn identity(&self) -> SourceIdentity {
            let mut identity = self.inner.identity();
            identity.path = format!("test-volume://{}", identity.path);
            identity
        }
    }

    fn cancel_after_first_copy_block(
        source: &dyn ReadOnlySource,
        dir: &Path,
        cancelled: Arc<AtomicBool>,
    ) -> Result<()> {
        let options = ImageOptions {
            checkpoint_interval_bytes: 64 * 1024 * 1024,
            retries: 0,
            retry_passes: 0,
            cancelled: cancelled.clone(),
            ..ImageOptions::default()
        };
        let mut progress = |done: u64, _total: u64| {
            if done >= COPY_BLOCK as u64 {
                cancelled.store(true, Ordering::Relaxed);
            }
        };
        let result = create_image(source, &dir.join("copy.img"), &options, &mut progress);
        assert!(matches!(result, Err(Error::Cancelled)));
        Ok(())
    }

    #[test]
    fn interrupted_image_resumes_with_a_durable_bad_sector_map() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-resume-bad-range-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let source_path = dir.join("source.img");
        let data: Vec<u8> = (0..10 * 1024 * 1024)
            .map(|index| (index % 251) as u8)
            .collect();
        fs::write(&source_path, &data).unwrap();
        let source = BadSectorSource::new(&source_path, vec![(64 * 1024, 512)]).unwrap();
        cancel_after_first_copy_block(&source, &dir, Arc::new(AtomicBool::new(false))).unwrap();

        let map = fs::read_to_string(dir.join("copy.img.relift-map.jsonl")).unwrap();
        assert!(map.contains("\"record\":\"range\""));
        assert!(map.contains("\"bad\":true"));

        let options = ImageOptions {
            resume: true,
            checkpoint_interval_bytes: 64 * 1024 * 1024,
            retries: 0,
            retry_passes: 0,
            cancelled: Arc::new(AtomicBool::new(false)),
            ..ImageOptions::default()
        };
        let mut progress = |_done: u64, _total: u64| {};
        let result = create_image(&source, &dir.join("copy.img"), &options, &mut progress).unwrap();

        assert!(result.resumed);
        assert!(result.verified);
        assert_eq!(result.bad_bytes, 512);
        assert_eq!(result.bad_runs, 1);
        let recovered = fs::read(&result.path).unwrap();
        assert_eq!(&recovered[..64 * 1024], &data[..64 * 1024]);
        assert!(recovered[64 * 1024..64 * 1024 + 512]
            .iter()
            .all(|byte| *byte == 0));
        assert_eq!(&recovered[64 * 1024 + 512..], &data[64 * 1024 + 512..]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resumed_image_retries_previously_unreadable_ranges() {
        let dir = std::env::temp_dir().join(format!(
            "relift-image-resume-retry-bad-range-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let source_path = dir.join("source.img");
        let data: Vec<u8> = (0..10 * 1024 * 1024)
            .map(|index| (index % 251) as u8)
            .collect();
        fs::write(&source_path, &data).unwrap();
        let unreadable = Arc::new(AtomicBool::new(true));
        let source = SwitchableBadSectorSource {
            inner: FileSource::open(&source_path).unwrap(),
            unreadable: unreadable.clone(),
            start: 64 * 1024,
            end: 64 * 1024 + 512,
        };
        cancel_after_first_copy_block(&source, &dir, Arc::new(AtomicBool::new(false))).unwrap();
        // Model a process stopping partway through an in-place retry patch.
        let mut partial = fs::OpenOptions::new()
            .write(true)
            .open(dir.join("copy.img.partial"))
            .unwrap();
        partial.seek(SeekFrom::Start(source.start)).unwrap();
        partial
            .write_all(&data[source.start as usize..source.start as usize + 128])
            .unwrap();
        partial.sync_all().unwrap();
        unreadable.store(false, Ordering::Relaxed);

        let options = ImageOptions {
            resume: true,
            checkpoint_interval_bytes: 64 * 1024 * 1024,
            retries: 0,
            retry_passes: 2,
            cancelled: Arc::new(AtomicBool::new(false)),
            ..ImageOptions::default()
        };
        let mut progress = |_done: u64, _total: u64| {};
        let result = create_image(&source, &dir.join("copy.img"), &options, &mut progress).unwrap();

        assert!(result.resumed);
        assert!(result.verified);
        assert_eq!(result.bad_bytes, 0);
        assert_eq!(result.bad_runs, 0);
        assert_eq!(result.recovered_bytes, 512);
        assert_eq!(fs::read(&result.path).unwrap(), data);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_tolerant_read_zero_fills_bad_sectors() {
        let dir =
            std::env::temp_dir().join(format!("relift-image-bad-sector-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("src.img");
        let data: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        fs::write(&src_path, &data).unwrap();

        // Make sectors at offset 64KiB (length 8KiB) unreadable
        let source = BadSectorSource::new(&src_path, vec![(64 * 1024, 8 * 1024)]).unwrap();
        let dest = dir.join("copy.img");
        let mapfile = dir.join("copy.map");
        let mut progress = |_a: u64, _b: u64| {};
        let options = ImageOptions {
            retries: 0,
            mapfile: Some(mapfile.clone()),
            ..ImageOptions::default()
        };
        let result = create_image(&source, &dest, &options, &mut progress).unwrap();

        assert!(result.verified);
        assert_eq!(result.bytes, data.len() as u64);
        assert!(result.bad_runs > 0);
        assert!(result.bad_bytes > 0);
        assert!(mapfile.exists());

        // The image should contain zeroes where the source had bad sectors.
        let imaged = fs::read(&dest).unwrap();
        for (i, byte) in imaged.iter().enumerate().skip(64 * 1024).take(8 * 1024) {
            assert_eq!(*byte, 0, "byte {i} should be zero-filled");
        }
        // And correct data elsewhere.
        assert_eq!(&imaged[0..64], &data[0..64]);
        assert_eq!(
            &imaged[(64 * 1024 + 8 * 1024)..(64 * 1024 + 8 * 1024 + 64)],
            &data[(64 * 1024 + 8 * 1024)..(64 * 1024 + 8 * 1024 + 64)]
        );

        // Verify mapfile content
        let map_content = fs::read_to_string(&mapfile).unwrap();
        assert!(
            map_content.contains("0x00010000"),
            "mapfile should cover 64KiB"
        );
        assert!(
            map_content.contains("-\n"),
            "mapfile should mark bad sectors"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_retries_before_marking_bad() {
        use std::io;
        use std::sync::atomic::{AtomicU32, Ordering};

        let dir = std::env::temp_dir().join(format!("relift-image-retry-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("src.img");
        let data: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        fs::write(&src_path, &data).unwrap();

        struct FailingSource {
            inner: FileSource,
            fail_count: AtomicU32,
            fail_first_n: u32,
        }
        impl ReadOnlySource for FailingSource {
            fn len(&self) -> u64 {
                self.inner.len()
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
                let n = self.fail_count.fetch_add(1, Ordering::SeqCst);
                if n < self.fail_first_n {
                    return Err(io::Error::other("transient read error").into());
                }
                self.inner.read_at(offset, buf)
            }
            fn identity(&self) -> SourceIdentity {
                let mut identity = self.inner.identity();
                identity.path = format!("test-volume://{}", identity.path);
                identity
            }
        }
        let source = FailingSource {
            inner: FileSource::open(&src_path).unwrap(),
            fail_count: AtomicU32::new(0),
            fail_first_n: 2, // fail twice, then succeed on the 3rd attempt
        };
        let dest = dir.join("copy.img");
        let mut progress = |_a: u64, _b: u64| {};
        let options = ImageOptions {
            retries: 3,
            ..ImageOptions::default()
        };
        let result = create_image(&source, &dest, &options, &mut progress).unwrap();

        assert!(result.verified);
        assert_eq!(result.bad_runs, 0); // retries succeeded, no bad sectors
        assert_eq!(fs::read(&dest).unwrap(), data);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_retry_passes_recover_transient_bad_sectors() {
        use std::io;
        use std::sync::atomic::{AtomicI32, Ordering};

        let dir =
            std::env::temp_dir().join(format!("relift-image-retry-pass-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("src.img");
        let data: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        fs::write(&src_path, &data).unwrap();

        let bad_start = 64 * 1024;
        let bad_len = 512u64;

        struct TransientSource {
            inner: FileSource,
            failures_left: AtomicI32,
            bad_start: u64,
            bad_end: u64,
        }
        impl ReadOnlySource for TransientSource {
            fn len(&self) -> u64 {
                self.inner.len()
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
                let overlaps = offset < self.bad_end
                    && offset.saturating_add(buf.len() as u64) > self.bad_start;
                let failed = overlaps && self.failures_left.fetch_sub(1, Ordering::SeqCst) > 0;
                if failed {
                    return Err(io::Error::other("transient sector error").into());
                }
                self.inner.read_at(offset, buf)
            }
            fn identity(&self) -> SourceIdentity {
                let mut identity = self.inner.identity();
                identity.path = format!("test-volume://{}", identity.path);
                identity
            }
        }
        let source = TransientSource {
            inner: FileSource::open(&src_path).unwrap(),
            failures_left: AtomicI32::new(2),
            bad_start,
            bad_end: bad_start + bad_len,
        };
        let dest = dir.join("copy.img");
        let mut progress = |_a: u64, _b: u64| {};
        let options = ImageOptions {
            retries: 0,
            retry_passes: 2,
            ..ImageOptions::default()
        };
        let result = create_image(&source, &dest, &options, &mut progress).unwrap();

        assert!(result.verified);
        assert_eq!(result.bad_runs, 0, "retry passes should clear the bad run");
        assert_eq!(result.bad_bytes, 0);
        assert_eq!(result.recovered_bytes, bad_len);
        let imaged = fs::read(&dest).unwrap();
        assert_eq!(
            &imaged[bad_start as usize..(bad_start + bad_len) as usize],
            &data[bad_start as usize..(bad_start + bad_len) as usize]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_mapfile_records_bad_runs() {
        let dir = std::env::temp_dir().join(format!("relift-image-mapfile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("src.img");
        let data: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        fs::write(&src_path, &data).unwrap();

        // Two separate bad regions
        let source = BadSectorSource::new(
            &src_path,
            vec![(16 * 1024, 4 * 1024), (128 * 1024, 4 * 1024)],
        )
        .unwrap();
        let dest = dir.join("copy.img");
        let mapfile = dir.join("copy.map");
        let mut progress = |_a: u64, _b: u64| {};
        let options = ImageOptions {
            retries: 0,
            mapfile: Some(mapfile.clone()),
            ..ImageOptions::default()
        };
        let result = create_image(&source, &dest, &options, &mut progress).unwrap();

        assert!(result.bad_runs >= 2);
        assert!(mapfile.exists());

        let map_content = fs::read_to_string(&mapfile).unwrap();
        // Each bad region should appear with `-` status
        let bad_count = map_content.matches("-\n").count();
        assert!(
            bad_count >= 2,
            "expected at least 2 bad runs in mapfile, got {bad_count}"
        );
        // Good regions should appear with `+` status
        assert!(
            map_content.contains("+\n"),
            "mapfile should mark good sectors"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
