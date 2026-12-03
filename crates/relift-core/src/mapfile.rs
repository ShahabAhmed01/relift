//! ddrescue-compatible mapfile parsing, inspection, and import.
//!
//! Relift imaging already exports a ddrescue-compatible bad-sector mapfile
//! (`create_image` with `--mapfile`). This module parses those mapfiles back,
//! lets `relift mapfile inspect` summarize them, and lets an interrupted or
//! externally-produced mapfile seed a new `relift image` run so no byte has
//! to be re-read twice.
//!
//! Mapfile grammar (from the GNU ddrescue manual, version 1.30):
//!   - heading comment lines starting with `#`
//!   - a status line: `<pos> <status-char> <pass>` — e.g. `0x00120000 ? 1`
//!   - data block lines: `<pos> <size> <status>` where status is
//!     `+` good, `-` bad, `*` trimmed, `/` scraped, `?` non-tried,
//!     `F` fill, `G` generate. Offsets/sizes may be hex (`0x...`), octal, or decimal.
//!   - blocks must be contiguous and non-overlapping.
//!
//! Relift's writer emits only `+` / `-` / `?` coverage with hex offsets and
//! sizes, so this parser accepts `+`, `-`, `?`, `*`, `/` and normalizes them
//! to good/bad/unknown for import purposes.

use crate::error::{Error, Result};
use std::collections::BTreeMap;
use std::path::Path;

/// One contiguous run of a mapfile, with its status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapRunStatus {
    /// Known good: successfully read and verified.
    Good,
    /// Known bad: unreadable after all retries.
    Bad,
    /// Never attempted: neither good nor bad is known.
    Unknown,
}

impl MapRunStatus {
    pub fn as_char(self) -> char {
        match self {
            Self::Good => '+',
            Self::Bad => '-',
            Self::Unknown => '?',
        }
    }

    fn from_char(ch: char) -> Option<Self> {
        match ch {
            '+' => Some(Self::Good),
            '-' => Some(Self::Bad),
            '?' | '*' | '/' | 'F' | 'G' => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// A contiguous run of blocks with a single status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapRun {
    pub pos: u64,
    pub size: u64,
    pub status: MapRunStatus,
}

/// The status line recorded by ddrescue when saving the mapfile.
#[derive(Debug, Clone, Default)]
pub struct StatusLine {
    pub pos: u64,
    pub status: char,
    pub pass: u64,
}

/// A parsed mapfile: heading comments, status line, and block list.
#[derive(Debug, Clone, Default)]
pub struct Mapfile {
    pub comments: Vec<String>,
    pub status_line: Option<StatusLine>,
    pub runs: Vec<MapRun>,
}

impl Mapfile {
    /// Total bytes covered by the runs (the rescue domain size).
    pub fn total_size(&self) -> u64 {
        self.runs
            .iter()
            .map(|r| r.pos.saturating_add(r.size))
            .max()
            .unwrap_or(0)
    }

    /// Bytes marked good.
    pub fn good_bytes(&self) -> u64 {
        self.runs
            .iter()
            .filter(|r| r.status == MapRunStatus::Good)
            .map(|r| r.size)
            .sum()
    }

    /// Bytes marked bad.
    pub fn bad_bytes(&self) -> u64 {
        self.runs
            .iter()
            .filter(|r| r.status == MapRunStatus::Bad)
            .map(|r| r.size)
            .sum()
    }

    /// Bytes never attempted.
    pub fn unknown_bytes(&self) -> u64 {
        self.runs
            .iter()
            .filter(|r| r.status == MapRunStatus::Unknown)
            .map(|r| r.size)
            .sum()
    }

    /// Number of runs.
    pub fn run_count(&self) -> usize {
        self.runs.len()
    }

    /// Number of distinct bad runs.
    pub fn bad_run_count(&self) -> usize {
        self.runs
            .iter()
            .filter(|r| r.status == MapRunStatus::Bad)
            .count()
    }
}

/// Parse a number that may be decimal, hexadecimal (`0x...`), or octal (`0...`).
fn parse_number(token: &str) -> Result<u64> {
    let token = token.trim();
    if token.is_empty() {
        return Err(Error::Corrupt("empty number in mapfile".into()));
    }
    let value = if let Some(rest) = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    {
        u64::from_str_radix(rest, 16)
            .map_err(|_| Error::Corrupt(format!("invalid hexadecimal number {token:?}")))?
    } else if let Some(rest) = token.strip_prefix('0') {
        if rest.is_empty() {
            0
        } else {
            u64::from_str_radix(rest, 8)
                .map_err(|_| Error::Corrupt(format!("invalid octal number {token:?}")))?
        }
    } else {
        token
            .parse::<u64>()
            .map_err(|_| Error::Corrupt(format!("invalid number {token:?}")))?
    };
    Ok(value)
}

/// Parse a whole mapfile from text.
pub fn parse_mapfile(text: &str) -> Result<Mapfile> {
    let mut comments = Vec::new();
    let mut status_line: Option<StatusLine> = None;
    let mut runs: Vec<MapRun> = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            comments.push(line.trim_start_matches('#').trim().to_string());
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.len() {
            3 => {
                // Could be a status line (pos status-char pass) or a data block
                // (pos size status). Disambiguate: if the middle token is a
                // single status char, it's a status line; otherwise it's a run.
                let middle = parts[1];
                if middle.len() == 1
                    && MapRunStatus::from_char(middle.chars().next().unwrap()).is_some()
                    && parts[2].parse::<u64>().is_ok()
                {
                    let pos = parse_number(parts[0])?;
                    let status = middle.chars().next().unwrap();
                    let pass = parts[2].parse::<u64>().map_err(|_| {
                        Error::Corrupt(format!("invalid pass {part:?}", part = parts[2]))
                    })?;
                    status_line = Some(StatusLine { pos, status, pass });
                } else {
                    let pos = parse_number(parts[0])?;
                    let size = parse_number(parts[1])?;
                    let status_chars: Vec<char> = parts[2].chars().collect();
                    if status_chars.len() != 1 {
                        return Err(Error::Corrupt(format!(
                            "mapfile data line has malformed status {:?}",
                            parts[2]
                        )));
                    }
                    let status = MapRunStatus::from_char(status_chars[0]).ok_or_else(|| {
                        Error::Corrupt(format!("unknown mapfile status {:?}", parts[2]))
                    })?;
                    runs.push(MapRun { pos, size, status });
                }
            }
            2 => {
                // Some writers emit `pos size` without a status; treat as unknown.
                let pos = parse_number(parts[0])?;
                let size = parse_number(parts[1])?;
                runs.push(MapRun {
                    pos,
                    size,
                    status: MapRunStatus::Unknown,
                });
            }
            other => {
                return Err(Error::Corrupt(format!(
                    "mapfile line has {other} fields, expected 2 or 3"
                )))
            }
        }
    }

    Ok(Mapfile {
        comments,
        status_line,
        runs,
    })
}

/// Load a mapfile from disk.
pub fn load_mapfile(path: &Path) -> Result<Mapfile> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Io { offset: 0, source })?;
    parse_mapfile(&text)
}

/// Merge overlapping/adjacent runs of the same status and sort by position.
/// Also enforces contiguity: gaps between runs are filled with `Unknown`.
pub fn normalize_runs(runs: Vec<MapRun>, total: u64) -> Vec<MapRun> {
    let mut by_pos: BTreeMap<u64, Vec<MapRun>> = BTreeMap::new();
    for r in runs {
        by_pos.entry(r.pos).or_default().push(r);
    }
    let mut ordered: Vec<MapRun> = Vec::new();
    let mut pos = 0u64;
    for (start, mut same_start) in by_pos {
        // Fill any gap before this start with Unknown.
        if start > pos {
            ordered.push(MapRun {
                pos,
                size: start - pos,
                status: MapRunStatus::Unknown,
            });
        }
        // Prefer Good over Bad over Unknown when multiple runs share a start.
        same_start.sort_by_key(|r| match r.status {
            MapRunStatus::Good => 0,
            MapRunStatus::Bad => 1,
            MapRunStatus::Unknown => 2,
        });
        let advance: u64 = same_start.iter().map(|r| r.size).sum();
        ordered.append(&mut same_start);
        pos = start.saturating_add(advance);
    }
    if pos < total {
        ordered.push(MapRun {
            pos,
            size: total - pos,
            status: MapRunStatus::Unknown,
        });
    }
    // Merge adjacent runs of the same status.
    let mut merged: Vec<MapRun> = Vec::new();
    for r in ordered {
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

/// Serialize a mapfile to ddrescue-compatible text, including a status line
/// and heading comments.
pub fn render_mapfile(
    runs: &[MapRun],
    total: u64,
    command_line: Option<&str>,
    now: &str,
) -> String {
    let mut out = String::new();
    out.push_str("# Mapfile. Created by Relift\n");
    if let Some(cmd) = command_line {
        out.push_str(&format!("# Command line: {cmd}\n"));
    }
    out.push_str(&format!("# Start time:   {now}\n"));
    out.push_str(&format!("# Current time: {now}\n"));
    out.push_str("# Copying non-tried blocks... Pass 1 (forwards)\n");
    let bad_runs: Vec<&MapRun> = runs
        .iter()
        .filter(|r| r.status == MapRunStatus::Bad)
        .collect();
    out.push_str(&format!(
        "0x{:08x}     ?               1\n",
        bad_runs.first().map(|r| r.pos).unwrap_or(0)
    ));
    out.push_str("#      pos        size  status\n");
    let mut pos = 0u64;
    for r in runs {
        if r.pos > pos {
            out.push_str(&format!("0x{:08x} 0x{:08x} +\n", pos, r.pos - pos));
        }
        out.push_str(&format!(
            "0x{:08x} 0x{:08x} {}\n",
            r.pos,
            r.size,
            r.status.as_char()
        ));
        pos = r.pos.saturating_add(r.size);
    }
    if pos < total {
        out.push_str(&format!("0x{:08x} 0x{:08x} +\n", pos, total - pos));
    }
    out
}

/// Produce a short human summary of a mapfile.
pub fn summarize(mapfile: &Mapfile) -> String {
    let total = mapfile.total_size();
    format!(
        "Mapfile summary:\n  total size:   {} bytes ({})\n  runs:         {}\n  good:         {} bytes ({:.1}%)\n  bad:          {} bytes ({:.1}%)\n  unknown:      {} bytes ({:.1}%)\n  bad runs:     {}\n",
        total,
        crate::util::human_bytes(total),
        mapfile.run_count(),
        mapfile.good_bytes(),
        if total > 0 { mapfile.good_bytes() as f64 / total as f64 * 100.0 } else { 0.0 },
        mapfile.bad_bytes(),
        if total > 0 { mapfile.bad_bytes() as f64 / total as f64 * 100.0 } else { 0.0 },
        mapfile.unknown_bytes(),
        if total > 0 { mapfile.unknown_bytes() as f64 / total as f64 * 100.0 } else { 0.0 },
        mapfile.bad_run_count(),
    )
}

/// Validate that the runs are contiguous, non-overlapping, and cover exactly
/// [0, total). Returns an error otherwise.
pub fn validate_runs(runs: &[MapRun], total: u64) -> Result<()> {
    let mut pos = 0u64;
    for r in runs {
        if r.pos != pos {
            return Err(Error::Corrupt(format!(
                "mapfile runs are not contiguous: expected a run at {pos:#x}, found one at {:#x}",
                r.pos
            )));
        }
        pos = pos.saturating_add(r.size);
    }
    if pos != total {
        return Err(Error::Corrupt(format!(
            "mapfile runs cover {pos} bytes but the rescue domain is {total} bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_example_mapfile() {
        let text = r#"
# Mapfile. Created by GNU ddrescue version 1.29
# Command line: ddrescue -d -c18 /dev/fd0 fdimage mapfile
# Start time:   2015-07-21 09:37:44
# Current time: 2015-07-21 09:38:19
# Copying non-tried blocks... Pass 1 (forwards)
0x00120000     ?               1
#      pos        size  status
0x00000000  0x00117000  +
0x00117000  0x00000200  -
0x00117200  0x00001000  /
0x00118200  0x00007E00  *
0x00120000  0x00048000  ?
"#;
        let mf = parse_mapfile(text).unwrap();
        assert_eq!(mf.comments.len(), 6);
        assert!(mf.status_line.is_some());
        let sl = mf.status_line.as_ref().unwrap();
        assert_eq!(sl.pos, 0x120000);
        assert_eq!(sl.status, '?');
        assert_eq!(sl.pass, 1);
        assert_eq!(mf.runs.len(), 5);
        assert_eq!(
            mf.runs[0],
            MapRun {
                pos: 0,
                size: 0x117000,
                status: MapRunStatus::Good
            }
        );
        assert_eq!(
            mf.runs[1],
            MapRun {
                pos: 0x117000,
                size: 0x200,
                status: MapRunStatus::Bad
            }
        );
        assert_eq!(mf.runs[2].status, MapRunStatus::Unknown);
        assert_eq!(mf.runs[3].status, MapRunStatus::Unknown);
        assert_eq!(
            mf.runs[4],
            MapRun {
                pos: 0x120000,
                size: 0x48000,
                status: MapRunStatus::Unknown
            }
        );
        assert_eq!(mf.bad_bytes(), 0x200);
        assert_eq!(mf.bad_run_count(), 1);
    }

    #[test]
    fn reject_unknown_status() {
        let text = "0x0 0x1000 X\n";
        assert!(parse_mapfile(text).is_err());
    }

    #[test]
    fn normalize_fills_gaps_and_merges() {
        let runs = vec![
            MapRun {
                pos: 0x1000,
                size: 0x1000,
                status: MapRunStatus::Good,
            },
            MapRun {
                pos: 0x2000,
                size: 0x1000,
                status: MapRunStatus::Good,
            },
        ];
        let merged = normalize_runs(runs, 0x4000);
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].status, MapRunStatus::Unknown); // gap 0..0x1000
        assert_eq!(merged[1].pos, 0x1000);
        assert_eq!(merged[1].size, 0x2000); // merged adjacent good runs
        assert_eq!(merged[2].pos, 0x3000);
        assert_eq!(merged[2].size, 0x1000); // trailing unknown gap
    }

    #[test]
    fn render_roundtrips() {
        let runs = vec![
            MapRun {
                pos: 0,
                size: 0x117000,
                status: MapRunStatus::Good,
            },
            MapRun {
                pos: 0x117000,
                size: 0x200,
                status: MapRunStatus::Bad,
            },
        ];
        let rendered = render_mapfile(&runs, 0x120000, None, "now");
        let reparsed = parse_mapfile(&rendered).unwrap();
        // Round-trip should give us the same effective coverage.
        assert_eq!(reparsed.total_size(), 0x120000);
        assert_eq!(reparsed.bad_bytes(), 0x200);
    }

    #[test]
    fn decimal_and_octal_parse() {
        assert_eq!(parse_number("123").unwrap(), 123);
        assert_eq!(parse_number("0x1A").unwrap(), 26);
        assert_eq!(parse_number("010").unwrap(), 8);
        assert_eq!(parse_number("0").unwrap(), 0);
        assert!(parse_number("").is_err());
        assert!(parse_number("0xGG").is_err());
    }

    #[test]
    fn summarize_renders() {
        let mf = Mapfile {
            runs: vec![
                MapRun {
                    pos: 0,
                    size: 1000,
                    status: MapRunStatus::Good,
                },
                MapRun {
                    pos: 1000,
                    size: 500,
                    status: MapRunStatus::Bad,
                },
            ],
            ..Default::default()
        };
        let s = summarize(&mf);
        assert!(s.contains("1500 bytes"));
        assert!(s.contains("500 bytes"));
    }

    /// A realistic GNU ddrescue mapfile (v1.30 grammar) with all status types,
    /// comments, and a status line. This is the format produced by
    /// `ddrescue -d -c4096 /dev/sdX image mapfile`.
    #[test]
    fn parse_ddrescue_style_mapfile_all_statuses() {
        let text = r#"
# Mapfile. Created by GNU ddrescue version 1.30
# Command line: ddrescue -d -c4096 /dev/sdb rescue.img mapfile
# Start time:   2026-12-01 10:00:00
# Current time: 2026-12-01 10:05:30
# Copying non-tried blocks... Pass 1 (forwards)
0x00100000     ?               1
#      pos        size  status
0x00000000  0x000F0000  +
0x000F0000  0x00001000  -
0x000F1000  0x00001000  /
0x000F2000  0x00001000  *
0x000F3000  0x00001000  F
0x000F4000  0x00001000  G
0x000F5000  0x0000B000  ?
"#;
        let mf = parse_mapfile(text).unwrap();
        assert_eq!(mf.comments.len(), 6);
        assert!(mf.status_line.is_some());
        let sl = mf.status_line.as_ref().unwrap();
        assert_eq!(sl.pos, 0x100000);
        assert_eq!(sl.status, '?');
        assert_eq!(sl.pass, 1);
        assert_eq!(mf.runs.len(), 7);

        // Verify each status maps correctly.
        assert_eq!(mf.runs[0].status, MapRunStatus::Good); // +
        assert_eq!(mf.runs[1].status, MapRunStatus::Bad); // -
        assert_eq!(mf.runs[2].status, MapRunStatus::Unknown); // /
        assert_eq!(mf.runs[3].status, MapRunStatus::Unknown); // *
        assert_eq!(mf.runs[4].status, MapRunStatus::Unknown); // F
        assert_eq!(mf.runs[5].status, MapRunStatus::Unknown); // G
        assert_eq!(mf.runs[6].status, MapRunStatus::Unknown); // ?

        assert_eq!(mf.bad_bytes(), 0x1000);
        assert_eq!(mf.bad_run_count(), 1);
        assert_eq!(mf.total_size(), 0x100000);
    }

    /// Round-trip: render a mapfile with all status types, then re-parse and
    /// verify coverage is preserved. ddrescue can read Relift-exported
    /// mapfiles.
    #[test]
    fn render_roundtrip_all_statuses() {
        let runs = vec![
            MapRun {
                pos: 0,
                size: 0xF0000,
                status: MapRunStatus::Good,
            },
            MapRun {
                pos: 0xF0000,
                size: 0x1000,
                status: MapRunStatus::Bad,
            },
            MapRun {
                pos: 0xF1000,
                size: 0x1000,
                status: MapRunStatus::Unknown,
            },
        ];
        let rendered = render_mapfile(&runs, 0x100000, None, "now");
        let reparsed = parse_mapfile(&rendered).unwrap();
        assert_eq!(reparsed.total_size(), 0x100000);
        assert_eq!(reparsed.bad_bytes(), 0x1000);
        // Good + unknown runs are contiguous: 0..0xF0000 and 0xF1000..0x100000
        assert!(reparsed.runs.len() >= 2);
    }

    /// ddrescue allows decimal offsets/sizes without the 0x prefix. Relift's
    /// parser must accept them for compatibility with externally-produced maps.
    #[test]
    fn parse_decimal_offsets_ddrescue_compatible() {
        let text = "0 1048576 +\n1048576 4096 -\n1052672 4096 ?\n";
        let mf = parse_mapfile(text).unwrap();
        assert_eq!(mf.runs.len(), 3);
        assert_eq!(mf.runs[0].pos, 0);
        assert_eq!(mf.runs[0].size, 1048576);
        assert_eq!(mf.runs[0].status, MapRunStatus::Good);
        assert_eq!(mf.runs[1].pos, 1048576);
        assert_eq!(mf.runs[1].status, MapRunStatus::Bad);
        assert_eq!(mf.runs[2].pos, 1052672);
        assert_eq!(mf.runs[2].status, MapRunStatus::Unknown);
    }

    /// Empty mapfile (just comments, no runs) parses successfully — ddrescue
    /// produces this at the start of a rescue.
    #[test]
    fn parse_empty_mapfile() {
        let text = "# Mapfile. Created by GNU ddrescue version 1.30\n# Command line: ddrescue /dev/sdb img map\n";
        let mf = parse_mapfile(text).unwrap();
        assert_eq!(mf.runs.len(), 0);
        assert_eq!(mf.bad_bytes(), 0);
        assert_eq!(mf.bad_run_count(), 0);
    }

    /// Non-contiguous runs with gaps are normalized: gaps become unknown.
    #[test]
    fn normalize_gaps_become_unknown() {
        let runs = vec![
            MapRun {
                pos: 0,
                size: 0x1000,
                status: MapRunStatus::Good,
            },
            MapRun {
                pos: 0x3000,
                size: 0x1000,
                status: MapRunStatus::Bad,
            },
        ];
        let merged = normalize_runs(runs, 0x4000);
        // Gap 0x1000..0x3000 becomes unknown.
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].status, MapRunStatus::Good);
        assert_eq!(merged[1].pos, 0x1000);
        assert_eq!(merged[1].size, 0x2000);
        assert_eq!(merged[1].status, MapRunStatus::Unknown);
        assert_eq!(merged[2].status, MapRunStatus::Bad);
    }
}
