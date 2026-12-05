//! Damaged-media acquisition with a persistent ddrescue-style map.
//!
//! The five phases are copy → trim → sweep → scrape → bounded retry. Every
//! source read is read-only. The image and map are newly created below validated
//! destination directories using the same anchored, no-follow writer as normal
//! imaging; existing files are never truncated or replaced.
//!
//! Unreadable bytes are zero-filled in a newly allocated output image. Their
//! map entries remain distinguishable from known-good bytes. This is a rescue
//! workflow, not a forensic acquisition substitute: verify the map and hash the
//! resulting image before relying on it.

use crate::error::{Error, Result};
use crate::safety::{self, DestinationDirectory, DestinationFile};
use crate::source::ReadOnlySource;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_RUNS: usize = 10_000_000;
const MAX_BLOCK_ALLOCATION: u64 = 64 * 1024 * 1024;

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
    validate_options(options)?;
    let total = src.len();
    if existing_map.is_some_and(|map| map.total_size() > total) {
        return Err(Error::SourceMismatch(format!(
            "rescue map covers {:#x} bytes but the source is only {total:#x} bytes",
            existing_map.map_or(0, |map| map.total_size())
        )));
    }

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
                    crate::mapfile::MapRunStatus::Good => '+',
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
    if let Some(map) = &mut map {
        write_rescue_map(map, &runs, total)?;
    }

    let mut phases = Vec::new();
    for (phase, pass, statuses, width) in [
        (RescuePhase::Copy, 1, vec!['?', '+'], options.block_size),
        (RescuePhase::Trim, 1, vec!['*'], options.sub_block_size),
        (RescuePhase::Sweep, 1, vec!['?'], options.block_size),
        (RescuePhase::Scrape, 1, vec!['*', '/'], options.sector_size),
    ] {
        let summary = rescue_phase(
            src,
            &mut image,
            map.as_mut(),
            &mut runs,
            phase,
            pass,
            &statuses,
            width,
            options,
            progress,
        )?;
        phases.push(summary);
    }
    for pass in 1..=options.retry_passes {
        let summary = rescue_phase(
            src,
            &mut image,
            map.as_mut(),
            &mut runs,
            RescuePhase::Retry,
            pass,
            &['-'],
            options.sub_block_size,
            options,
            progress,
        )?;
        phases.push(summary);
    }

    image_file(&mut image)?
        .sync_all()
        .map_err(|source| Error::Io { offset: 0, source })?;
    if let Some(map) = &mut map {
        write_rescue_map(map, &runs, total)?;
    }

    let (good_bytes, bad_bytes, unknown_bytes) = status_totals(&runs);
    Ok(RescueResult {
        total,
        good_bytes,
        bad_bytes,
        unknown_bytes,
        phases,
        runs,
        mapfile_path: map_target.map(|target| target.path),
    })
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
) -> Result<RescuePhaseSummary> {
    let started = Instant::now();
    let mut bytes = 0u64;
    let mut cursor = None;
    while let Some((pos, len)) = next_chunk(runs, statuses, width, options.reverse, &mut cursor) {
        if options.cancelled.load(Ordering::Relaxed) {
            if let Some(map) = map.as_deref_mut() {
                write_rescue_map(map, runs, src.len())?;
            }
            return Err(Error::Cancelled);
        }
        let outcome = read_chunk(src, pos, len as usize, options, phase)?;
        if outcome.slow {
            set_run_status(runs, pos, len, '?')?;
        } else {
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
        }
        if let Some(map) = map.as_deref_mut() {
            write_rescue_map(map, runs, src.len())?;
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

fn image_file(image: &mut DestinationFile) -> Result<&mut std::fs::File> {
    image
        .file
        .as_mut()
        .ok_or_else(|| Error::Other("rescue image did not contain a file handle".into()))
}

/// Persist complete map coverage after each processed chunk.
fn write_rescue_map(output: &mut DestinationFile, runs: &[RescueRun], total: u64) -> Result<()> {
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
    for run in runs {
        writeln!(file, "0x{:08x} 0x{:08x} {}", run.pos, run.size, run.status)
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
