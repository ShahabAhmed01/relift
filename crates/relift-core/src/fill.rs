//! ddrescue-style fill marking for acquired images.
//!
//! GNU ddrescue's fill mode selectively overwrites parts of an output image
//! using a supplied mapfile (for example writing `BAD-SECTOR_` over every
//! bad/non-tried range so downstream tools and humans can see exactly which
//! bytes were never rescued). This module provides the same capability with
//! Relift's safety rules:
//!
//! * The input image is opened through [`FileSource`] and is never modified.
//!   Raw devices are refused outright — a device is never a fill target.
//! * The output is a brand-new file created through
//!   [`crate::safety::create_auxiliary_file`]: create-new, never overwrites,
//!   destination separated from the evidence source, symlinks not followed.
//! * The mapfile must cover the image exactly (`validate_runs`); a partial or
//!   foreign map is refused instead of guessed.
//! * The pattern restarts at the beginning of each selected run, so every
//!   marked range is independently recognizable.
//!
//! Status selection accepts ddrescue status characters. `*`, `/`, `F`, and
//! `G` normalize to non-tried (`?`) exactly like the mapfile importer.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use serde::Serialize;

use crate::error::{Error, Result};
use crate::mapfile::{self, MapRun, MapRunStatus};
use crate::safety::create_auxiliary_file;
#[cfg(test)]
use crate::safety::create_auxiliary_file_for_test;
use crate::source::{looks_like_device, FileSource, ReadOnlySource};

/// Streaming copy / pattern-write chunk size.
const CHUNK: usize = 1024 * 1024;

/// Options for one fill run.
#[derive(Debug, Clone)]
pub struct FillOptions {
    /// Which map statuses get filled (non-empty, deduplicated).
    pub statuses: Vec<MapRunStatus>,
    /// Non-empty byte pattern, repeated cyclically inside each selected run.
    pub pattern: Vec<u8>,
    /// Plan only: report what would be filled without creating any file.
    pub dry_run: bool,
    /// Test mode: bypass destination volume separation check.
    #[cfg(test)]
    pub test_mode: bool,
}

/// One run that was (or would be) filled.
#[derive(Debug, Clone, Serialize)]
pub struct FilledRun {
    pub pos: u64,
    pub size: u64,
    pub status: char,
}

/// Result of a fill run.
#[derive(Debug, Clone, Serialize)]
pub struct FillSummary {
    pub image: String,
    pub mapfile: String,
    /// Created output path; `None` for a dry run.
    pub output: Option<String>,
    pub image_size: u64,
    pub runs_total: usize,
    pub runs_filled: usize,
    pub bytes_filled: u64,
    pub dry_run: bool,
    pub filled: Vec<FilledRun>,
}

/// Parse a ddrescue-style status selection such as `"?-"` or `"+-?"`.
/// `*`, `/`, `F`, `G` are accepted as aliases of `?` (non-tried), matching
/// the mapfile importer's normalization. Order is preserved; duplicates drop.
pub fn parse_status_selection(text: &str) -> Result<Vec<MapRunStatus>> {
    let mut out: Vec<MapRunStatus> = Vec::new();
    for ch in text.chars() {
        let status = match ch {
            '+' => MapRunStatus::Good,
            '-' => MapRunStatus::Bad,
            '?' | '*' | '/' | 'F' | 'G' => MapRunStatus::Unknown,
            other => {
                return Err(Error::Unsupported(format!(
                    "unknown fill status {other:?}; use any of + - ? (aliases * / F G)"
                )))
            }
        };
        if !out.contains(&status) {
            out.push(status);
        }
    }
    if out.is_empty() {
        return Err(Error::Unsupported(
            "fill status selection is empty; choose at least one of + - ?".into(),
        ));
    }
    Ok(out)
}

fn select_runs<'a>(runs: &'a [MapRun], statuses: &[MapRunStatus]) -> Vec<&'a MapRun> {
    runs.iter()
        .filter(|run| statuses.contains(&run.status))
        .collect()
}

/// Write `size` bytes of the cyclic pattern, restarting at phase 0.
fn write_pattern(file: &mut File, size: u64, pattern: &[u8]) -> Result<()> {
    let mut buffer = vec![0u8; CHUNK];
    let mut written = 0u64;
    while written < size {
        let n = (size - written).min(CHUNK as u64) as usize;
        let phase = (written % pattern.len() as u64) as usize;
        for i in 0..n {
            buffer[i] = pattern[(phase + i) % pattern.len()];
        }
        file.write_all(&buffer[..n])?;
        written += n as u64;
    }
    Ok(())
}

/// Copy `image` to a new file and fill the selected mapfile runs with the
/// pattern. The input image is only ever read. With `dry_run`, nothing is
/// created and `output` is `None`.
pub fn fill_image(
    image: &Path,
    mapfile_path: &Path,
    output: Option<&Path>,
    options: &FillOptions,
) -> Result<FillSummary> {
    if looks_like_device(image) {
        return Err(Error::Unsupported(format!(
            "{} looks like a raw device; fill reads regular image files only and never touches devices",
            image.display()
        )));
    }
    if options.pattern.is_empty() {
        return Err(Error::Unsupported("fill pattern is empty".into()));
    }
    if options.statuses.is_empty() {
        return Err(Error::Unsupported(
            "fill status selection is empty; choose at least one of + - ?".into(),
        ));
    }
    let src = FileSource::open(image)?;
    let identity = src.identity();
    let total = src.len();
    let map = mapfile::load_mapfile(mapfile_path)?;
    mapfile::validate_runs(&map.runs, total)?;
    let selected = select_runs(&map.runs, &options.statuses);
    let bytes_filled: u64 = selected.iter().map(|r| r.size).sum();
    let filled: Vec<FilledRun> = selected
        .iter()
        .map(|r| FilledRun {
            pos: r.pos,
            size: r.size,
            status: r.status.as_char(),
        })
        .collect();
    let mut summary = FillSummary {
        image: image.display().to_string(),
        mapfile: mapfile_path.display().to_string(),
        output: None,
        image_size: total,
        runs_total: map.runs.len(),
        runs_filled: selected.len(),
        bytes_filled,
        dry_run: options.dry_run,
        filled,
    };
    if options.dry_run {
        return Ok(summary);
    }
    let out_path = output.ok_or_else(|| {
        Error::Unsupported("fill needs an output path; the source image is never modified".into())
    })?;
    #[cfg(test)]
    let mut aux = if options.test_mode {
        create_auxiliary_file_for_test(out_path)?
    } else {
        create_auxiliary_file(&identity, out_path)?
    };
    #[cfg(not(test))]
    let mut aux = create_auxiliary_file(&identity, out_path)?;
    // Stream-copy the whole image first.
    let mut buffer = vec![0u8; CHUNK];
    let mut offset = 0u64;
    while offset < total {
        let n = (total - offset).min(CHUNK as u64) as usize;
        let mut got = 0usize;
        while got < n {
            let read = src.read_at(offset + got as u64, &mut buffer[got..n])?;
            if read == 0 {
                return Err(Error::UnexpectedEof {
                    offset: offset + got as u64,
                    wanted: n - got,
                    got: 0,
                });
            }
            got += read;
        }
        aux.file.write_all(&buffer[..n])?;
        offset += n as u64;
    }
    // Then mark each selected run; the pattern restarts at every run.
    for run in &selected {
        aux.file.seek(SeekFrom::Start(run.pos))?;
        write_pattern(&mut aux.file, run.size, &options.pattern)?;
    }
    aux.file.sync_all()?;
    summary.output = Some(aux.path.display().to_string());
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapfile::render_mapfile;

    fn fixture(
        dir: &Path,
        image: &[u8],
        runs: &[MapRun],
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let image_path = dir.join("image.dd");
        let map_path = dir.join("image.map");
        std::fs::write(&image_path, image).unwrap();
        let total = image.len() as u64;
        std::fs::write(&map_path, render_mapfile(runs, total, None, "2026-01-01")).unwrap();
        (image_path, map_path)
    }

    fn opts(statuses: &str, pattern: &[u8]) -> FillOptions {
        FillOptions {
            statuses: parse_status_selection(statuses).unwrap(),
            pattern: pattern.to_vec(),
            dry_run: false,
            #[cfg(test)]
            test_mode: true,
        }
    }

    #[test]
    fn status_selection_parses_and_dedups() {
        let s = parse_status_selection("?-?").unwrap();
        assert_eq!(s, vec![MapRunStatus::Unknown, MapRunStatus::Bad]);
        let s = parse_status_selection("*/FG?").unwrap();
        assert_eq!(s, vec![MapRunStatus::Unknown]);
        assert!(parse_status_selection("").is_err());
        assert!(parse_status_selection("x").is_err());
    }

    #[test]
    fn fills_only_selected_statuses_and_never_touches_source() {
        let src_dir = tempfile::tempdir().unwrap();
        let out_dir = tempfile::tempdir().unwrap();
        let runs = vec![
            MapRun {
                pos: 0,
                size: 4,
                status: MapRunStatus::Good,
            },
            MapRun {
                pos: 4,
                size: 4,
                status: MapRunStatus::Bad,
            },
            MapRun {
                pos: 8,
                size: 8,
                status: MapRunStatus::Unknown,
            },
        ];
        let (image, map) = fixture(src_dir.path(), b"ABCDEFGHIJKLMNOP", &runs);
        let out = out_dir.path().join("marked.dd");
        let summary = fill_image(&image, &map, Some(&out), &opts("-?", b"xy")).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"ABCDxyxyxyxyxyxy");
        assert_eq!(std::fs::read(&image).unwrap(), b"ABCDEFGHIJKLMNOP");
        assert_eq!(summary.runs_filled, 2);
        assert_eq!(summary.bytes_filled, 12);
        assert_eq!(summary.runs_total, 3);
        assert!(summary.output.is_some());
    }

    #[test]
    fn pattern_restarts_at_each_run_and_truncates_cleanly() {
        let src_dir = tempfile::tempdir().unwrap();
        let out_dir = tempfile::tempdir().unwrap();
        let runs = vec![
            MapRun {
                pos: 0,
                size: 8,
                status: MapRunStatus::Good,
            },
            MapRun {
                pos: 8,
                size: 3,
                status: MapRunStatus::Unknown,
            },
            MapRun {
                pos: 11,
                size: 5,
                status: MapRunStatus::Good,
            },
        ];
        let (image, map) = fixture(src_dir.path(), b"ABCDEFGHIJKLMNOP", &runs);
        let out = out_dir.path().join("marked.dd");
        fill_image(&image, &map, Some(&out), &opts("?", b"BAD-SECTOR_")).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"ABCDEFGHBADLMNOP");
    }

    #[test]
    fn dry_run_creates_nothing() {
        let src_dir = tempfile::tempdir().unwrap();
        let out_dir = tempfile::tempdir().unwrap();
        let runs = vec![MapRun {
            pos: 0,
            size: 16,
            status: MapRunStatus::Unknown,
        }];
        let (image, map) = fixture(src_dir.path(), b"ABCDEFGHIJKLMNOP", &runs);
        let out = out_dir.path().join("marked.dd");
        let mut options = opts("?", b"xy");
        options.dry_run = true;
        let summary = fill_image(&image, &map, Some(&out), &options).unwrap();
        assert!(summary.output.is_none());
        assert_eq!(summary.bytes_filled, 16);
        assert!(!out.exists());
    }

    #[test]
    fn refuses_existing_output() {
        let dir = tempfile::tempdir().unwrap();
        let runs = vec![MapRun {
            pos: 0,
            size: 16,
            status: MapRunStatus::Unknown,
        }];
        let (image, map) = fixture(dir.path(), b"ABCDEFGHIJKLMNOP", &runs);
        let out = dir.path().join("marked.dd");
        std::fs::write(&out, b"existing").unwrap();
        let error = fill_image(&image, &map, Some(&out), &opts("?", b"xy")).unwrap_err();
        // The test mode uses create_new(true) which fails with AlreadyExists
        assert!(
            matches!(error, Error::Io { source: e, .. } if e.kind() == std::io::ErrorKind::AlreadyExists)
        );
        assert_eq!(std::fs::read(&out).unwrap(), b"existing");
    }

    #[test]
    fn refuses_map_that_does_not_cover_the_image() {
        let dir = tempfile::tempdir().unwrap();
        let runs = vec![MapRun {
            pos: 0,
            size: 8,
            status: MapRunStatus::Good,
        }];
        let (image, map) = fixture(dir.path(), b"ABCDEFGHIJKLMNOP", &runs);
        std::fs::write(&map, render_mapfile(&runs, 8, None, "2026-01-01")).unwrap();
        let out = dir.path().join("marked.dd");
        assert!(fill_image(&image, &map, Some(&out), &opts("?", b"xy")).is_err());
        assert!(!out.exists());
    }

    #[test]
    fn refuses_empty_pattern_and_missing_output() {
        let dir = tempfile::tempdir().unwrap();
        let runs = vec![MapRun {
            pos: 0,
            size: 16,
            status: MapRunStatus::Unknown,
        }];
        let (image, map) = fixture(dir.path(), b"ABCDEFGHIJKLMNOP", &runs);
        let mut options = opts("?", b"xy");
        options.pattern.clear();
        assert!(fill_image(&image, &map, None, &options).is_err());
        assert!(fill_image(&image, &map, None, &opts("?", b"xy")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_raw_device_input() {
        let dir = tempfile::tempdir().unwrap();
        let map = dir.path().join("x.map");
        std::fs::write(&map, "0x0 0x10 ?\n").unwrap();
        let error = fill_image(
            Path::new("/dev/null"),
            &map,
            Some(&dir.path().join("out.dd")),
            &opts("?", b"xy"),
        )
        .unwrap_err();
        assert!(matches!(error, Error::Unsupported(_)));
    }
}
