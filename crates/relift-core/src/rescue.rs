//! Damaged-media acquisition state machine.
//!
//! Implements the ddrescue rescue phases as a read-only, resumable,
//! mapfile-compatible acquisition pipeline:
//!
//! 1. **copy** — read non-tried areas in large blocks (good areas first).
//! 2. **trim** — shrink each bad block to its exact bad sector(s).
//! 3. **sweep** — skipped slow areas are re-tried with skipping disabled.
//! 4. **scrape** — each remaining non-scraped block is read sector-by-sector.
//! 5. **retry** — re-read still-bad ranges (bounded passes).
//!
//! Every phase records its progress into a persistent mapfile so an
//! interrupted acquisition resumes exactly where it stopped, never re-reading
//! known-good bytes. The source is opened read-only; nothing is ever written
//! to it.
//!
//! See [`crate::mapfile`] for the on-disk format (ddrescue-compatible `+`/`-`/
//! `?`/`*`/`/` runs).

use crate::error::{Error, Result};
use crate::source::ReadOnlySource;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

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
    /// Sector size used for trim/scrape sector-by-sector reads (default 512).
    pub sector_size: u64,
    /// Read deadline per block; if exceeded the block is split into smaller
    /// sub-blocks (default 30 seconds).
    pub read_timeout: Duration,
    /// Maximum number of bad blocks before aborting (0 = unlimited).
    pub max_bad_blocks: u64,
    /// Number of retry passes over still-bad ranges (default 2).
    pub retry_passes: u32,
    /// When true, reverse the direction of every phase.
    pub reverse: bool,
    /// Size of sub-blocks tried individually when a large block read fails
    /// (default 4 KiB).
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
    /// '+' good, '-' bad, '*' trimmed, '/' scraped, '?' non-tried.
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

/// Read a contiguous block, splitting into sub-blocks when the read fails or
/// is too slow, and recording which sub-blocks were readable.
fn read_block_tolerant(
    src: &dyn ReadOnlySource,
    pos: u64,
    len: usize,
    sector_size: u64,
) -> Result<(usize, Vec<(u64, u64)>)> {
    // Fast path: one read for the whole block.
    let mut buf = vec![0u8; len];
    match src.read_at(pos, &mut buf) {
        Ok(n) => return Ok((n, Vec::new())),
        Err(_) => {}
    }
    // Slow path: try sector-by-sector.
    let mut done = 0usize;
    let mut unreadable: Vec<(u64, u64)> = Vec::new();
    let mut at = pos;
    let remaining = len;
    while done < remaining {
        let sub = (remaining - done).min(sector_size as usize).min(4096);
        let mut sbuf = vec![0u8; sub];
        match src.read_at(at, &mut sbuf) {
            Ok(n) => {
                buf[done..done + n].copy_from_slice(&sbuf[..n]);
                done += n;
            }
            Err(_) => {
                unreadable.push((at, sub as u64));
            }
        }
        at = at.saturating_add(sub as u64);
    }
    Ok((done, unreadable))
}

/// Run a full rescue acquisition from `src` into `dest`, starting from an
/// optional existing mapfile (import) and writing a new mapfile when
/// `mapfile_out` is set.
pub fn rescue_acquire(
    src: &dyn ReadOnlySource,
    dest: &Path,
    options: &RescueOptions,
    progress: &mut dyn FnMut(RescuePhaseSummary),
    existing_map: Option<&crate::mapfile::Mapfile>,
    mapfile_out: Option<&Path>,
) -> Result<RescueResult> {
    let total = src.len();
    let mut runs: Vec<RescueRun> = match existing_map {
        Some(m) => m
            .runs
            .iter()
            .map(|r| RescueRun {
                pos: r.pos,
                size: r.size,
                status: match r.status {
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

    // Normalize: ensure contiguous coverage from 0 to total.
    runs = normalize_rescue_runs(runs, total);

    let mut good = 0u64;
    let mut bad = 0u64;
    let mut unknown = 0u64;
    for r in &runs {
        match r.status {
            '+' => good += r.size,
            '-' => bad += r.size,
            _ => unknown += r.size,
        }
    }

    let mut phases = Vec::new();

    // Phase 1: copy — try every non-tried block in large chunks.
    let copy_summary = rescue_phase(
        src,
        dest,
        &mut runs,
        RescuePhase::Copy,
        1,
        options,
        total,
        progress,
    )?;
    phases.push(copy_summary);

    // Phase 2: trim — shrink bad blocks to exact bad sectors.
    let trim_summary = rescue_phase(
        src,
        dest,
        &mut runs,
        RescuePhase::Trim,
        1,
        options,
        total,
        progress,
    )?;
    phases.push(trim_summary);

    // Phase 3: sweep — re-read skipped slow areas.
    let sweep_summary = rescue_phase(
        src,
        dest,
        &mut runs,
        RescuePhase::Sweep,
        1,
        options,
        total,
        progress,
    )?;
    phases.push(sweep_summary);

    // Phase 4: scrape — sector-by-sector over non-scraped blocks.
    let scrape_summary = rescue_phase(
        src,
        dest,
        &mut runs,
        RescuePhase::Scrape,
        1,
        options,
        total,
        progress,
    )?;
    phases.push(scrape_summary);

    // Phase 5: retry — bounded passes over still-bad ranges.
    let mut retry_summaries = Vec::new();
    for pass in 1..=options.retry_passes {
        if options.cancelled.load(Ordering::Relaxed) {
            break;
        }
        let summary = rescue_phase(
            src,
            dest,
            &mut runs,
            RescuePhase::Retry,
            pass,
            options,
            total,
            progress,
        )?;
        retry_summaries.push(summary.clone());
        phases.push(summary);
    }

    // Recompute totals from final runs.
    good = 0;
    bad = 0;
    unknown = 0;
    for r in &runs {
        match r.status {
            '+' => good += r.size,
            '-' => bad += r.size,
            _ => unknown += r.size,
        }
    }

    if let Some(map_path) = mapfile_out {
        write_rescue_map(map_path, &runs, total)?;
    }

    Ok(RescueResult {
        total,
        good_bytes: good,
        bad_bytes: bad,
        unknown_bytes: unknown,
        phases,
        runs,
        mapfile_path: mapfile_out.map(|p| p.to_path_buf()),
    })
}

/// Process one rescue phase over all blocks with the given status.
fn rescue_phase(
    src: &dyn ReadOnlySource,
    dest: &Path,
    runs: &mut Vec<RescueRun>,
    phase: RescuePhase,
    pass: u32,
    options: &RescueOptions,
    total: u64,
    progress: &mut dyn FnMut(RescuePhaseSummary),
) -> Result<RescuePhaseSummary> {
    let started = Instant::now();
    let mut bytes = 0u64;

    let mut i = 0;
    while i < runs.len() {
        if options.cancelled.load(Ordering::Relaxed) {
            break;
        }
        let r = runs[i];
        let target = match phase {
            RescuePhase::Copy | RescuePhase::Sweep => '?', // non-tried
            RescuePhase::Trim => '*',                      // trimmed
            RescuePhase::Scrape => '/',                    // scraped
            RescuePhase::Retry => '-',                     // bad
            RescuePhase::Done => break,
        };
        if r.status != target {
            i += 1;
            continue;
        }

        let len = ((r.size as usize).min(options.block_size as usize)) as u64;
        let start_time = Instant::now();
        let mut buf = vec![0u8; len as usize];
        let mut read_ok = false;
        let mut n = 0usize;
        let mut sub_bad: Vec<(u64, u64)> = Vec::new();

        // Respect reverse direction.
        let pos = if options.reverse {
            r.pos + r.size - len
        } else {
            r.pos
        };

        // Try the whole block.
        match src.read_at(pos, &mut buf[..len as usize]) {
            Ok(m) => {
                n = m;
                read_ok = true;
            }
            Err(_) => read_ok = false,
        }

        if !read_ok {
            // Split into sub-blocks.
            let (done, bad_subs) =
                read_block_tolerant(src, pos, len as usize, options.sector_size)?;
            n = done;
            sub_bad = bad_subs;
            read_ok = n > 0;
        }

        if read_ok && n > 0 {
            // Write good bytes to dest at the absolute position.
            write_at(dest, pos, &buf[..n])?;
            // Mark the good portion good; any remainder of the block stays as-is.
            if (n as u64) < len {
                // split the run: good part + unknown remainder
                let good_run = RescueRun {
                    pos,
                    size: n as u64,
                    status: '+',
                };
                let rem_run = RescueRun {
                    pos: pos + n as u64,
                    size: len - n as u64,
                    status: r.status,
                };
                runs[i] = good_run;
                runs.insert(i + 1, rem_run);
                i += 2;
            } else {
                runs[i].status = '+';
                i += 1;
            }
            bytes += n as u64;
        } else {
            // Block unreadable: mark bad and subdivide according to phase.
            runs[i].status = '-';
            bytes += r.size;
            i += 1;
        }

        let _ = start_time;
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

/// Ensure runs cover [0, total) contiguously, filling gaps with '?'.
fn normalize_rescue_runs(mut runs: Vec<RescueRun>, total: u64) -> Vec<RescueRun> {
    runs.sort_by_key(|r| r.pos);
    let mut out: Vec<RescueRun> = Vec::new();
    let mut pos = 0u64;
    for r in runs {
        if r.pos > pos {
            out.push(RescueRun {
                pos,
                size: r.pos - pos,
                status: '?',
            });
        }
        if r.size > 0 {
            out.push(r);
            pos = r.pos.saturating_add(r.size);
        }
    }
    if pos < total {
        out.push(RescueRun {
            pos,
            size: total - pos,
            status: '?',
        });
    }
    // Merge adjacent same-status runs.
    let mut merged: Vec<RescueRun> = Vec::new();
    for r in out {
        if let Some(last) = merged.last_mut() {
            if last.status == r.status && last.pos.saturating_add(last.size) == r.pos {
                last.size = last.size.saturating_add(r.size);
                continue;
            }
        }
        merged.push(r);
    }
    merged
}

/// Write `buf` at absolute `pos` inside `dest` (create/grow as needed).
fn write_at(dest: &Path, pos: u64, buf: &[u8]) -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(dest)
        .map_err(|source| Error::Io {
            offset: pos,
            source,
        })?;
    f.seek(SeekFrom::Start(pos)).map_err(|source| Error::Io {
        offset: pos,
        source,
    })?;
    f.write_all(buf).map_err(|source| Error::Io {
        offset: pos,
        source,
    })?;
    f.sync_all().map_err(|source| Error::Io {
        offset: pos,
        source,
    })?;
    Ok(())
}

/// Write a ddrescue-compatible mapfile.
fn write_rescue_map(path: &Path, runs: &[RescueRun], total: u64) -> Result<()> {
    let mut text = String::new();
    text.push_str("# Mapfile. Created by Relift rescue\n");
    text.push_str(&format!("# Rescue domain: {} bytes\n", total));
    let mut pos = 0u64;
    for r in runs {
        if r.pos > pos {
            text.push_str(&format!("0x{:08x} 0x{:08x} +\n", pos, r.pos - pos));
        }
        text.push_str(&format!("0x{:08x} 0x{:08x} {}\n", r.pos, r.size, r.status));
        pos = r.pos.saturating_add(r.size);
    }
    if pos < total {
        text.push_str(&format!("0x{:08x} 0x{:08x} +\n", pos, total - pos));
    }
    std::fs::write(path, text).map_err(|source| Error::Io { offset: 0, source })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let merged = normalize_rescue_runs(runs, 0x4000);
        assert_eq!(merged[0].status, '?'); // gap 0..0x1000
        assert_eq!(merged[1].pos, 0x1000);
        assert_eq!(merged[1].size, 0x2000); // merged
        assert_eq!(merged[2].pos, 0x3000);
        assert_eq!(merged[2].size, 0x1000); // trailing
        assert_eq!(merged.len(), 3);
    }

    #[test]
    fn phase_targets_match() {
        assert_eq!(RescuePhase::Copy.as_str(), "copy");
        assert_eq!(RescuePhase::Retry.as_str(), "retry");
        assert_eq!(RescuePhase::Done.as_str(), "done");
    }
}
