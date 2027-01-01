//! Timeline export for a saved session.
//!
//! Forensic timelines list one row per timestamp per file (created, modified,
//! accessed, deleted), sorted chronologically. Relift records original
//! filesystem timestamps on every candidate, so the same data can be exported
//! here without rescanning the evidence.

use std::io::Write;
use std::path::Path;

use crate::candidate::Candidate;
use crate::error::{Error, Result};
use crate::session::CandidateReader;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelineFormat {
    Csv,
    Jsonl,
    /// Sleuth Kit bodyfile (`MD5|name|inode|mode|uid|gid|size|atime|mtime|ctime|crtime`).
    Bodyfile,
    /// Simplified mactime-style CSV (`Date,Size,Type,Mode,UID,GID,Meta,File Name`).
    Mactime,
}

impl TimelineFormat {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "csv" => Some(Self::Csv),
            "jsonl" | "json" => Some(Self::Jsonl),
            "bodyfile" | "body" | "tsk" => Some(Self::Bodyfile),
            "mactime" => Some(Self::Mactime),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Jsonl => "jsonl",
            Self::Bodyfile => "bodyfile",
            Self::Mactime => "mactime",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Jsonl => "jsonl",
            Self::Bodyfile => "body",
            Self::Mactime => "mactime",
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TimelineRow {
    pub timestamp: String,
    pub event: &'static str,
    pub path: String,
    pub name: String,
    pub size: u64,
    pub format: String,
    pub method: String,
    pub confidence: String,
    pub state: String,
    pub id: u64,
    pub filesystem: String,
    pub volume_offset: u64,
}

#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct TimelineSummary {
    pub candidates: u64,
    pub rows: u64,
    pub undated_candidates: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TimelineOptions {
    pub include_undated: bool,
}

/// Write a timeline for `session` to `out`.
pub fn write_timeline(
    session: impl AsRef<Path>,
    out: &mut dyn Write,
    format: TimelineFormat,
    options: TimelineOptions,
) -> Result<TimelineSummary> {
    let (summary, rows) = build_timeline(session, options)?;
    write_rows(out, &rows, format)?;
    Ok(summary)
}

/// Build the sorted timeline rows for a session.
pub fn build_timeline(
    session: impl AsRef<Path>,
    options: TimelineOptions,
) -> Result<(TimelineSummary, Vec<TimelineRow>)> {
    let mut reader = CandidateReader::open(session.as_ref())?;
    let mut rows = Vec::new();
    let mut summary = TimelineSummary::default();
    while let Some(candidate) = reader.next_candidate() {
        let candidate = candidate?;
        summary.candidates += 1;
        let before = rows.len();
        push_rows(&mut rows, &candidate);
        if rows.len() == before {
            summary.undated_candidates += 1;
            if options.include_undated {
                rows.push(TimelineRow {
                    timestamp: String::new(),
                    event: "undated",
                    path: candidate.display_path(),
                    name: candidate.name.clone(),
                    size: candidate.size,
                    format: candidate.format.clone(),
                    method: candidate.method.as_str().to_string(),
                    confidence: candidate.confidence.label.as_str().to_string(),
                    state: candidate.state.as_str().to_string(),
                    id: candidate.id,
                    filesystem: candidate.filesystem.clone(),
                    volume_offset: candidate.volume_offset,
                });
            }
        }
    }
    rows.sort_by(|a, b| {
        a.timestamp
            .cmp(&b.timestamp)
            .then(a.id.cmp(&b.id))
            .then(a.event.cmp(b.event))
    });
    summary.rows = rows.len() as u64;
    Ok((summary, rows))
}

/// Write already-built timeline rows.
pub fn write_rows(out: &mut dyn Write, rows: &[TimelineRow], format: TimelineFormat) -> Result<()> {
    match format {
        TimelineFormat::Csv => {
            writeln!(
                out,
                "timestamp,event,path,name,size,format,method,confidence,state,id,filesystem,volume_offset"
            )
            .map_err(write_error)?;
            for row in rows {
                writeln!(
                    out,
                    "{},{},{},{},{},{},{},{},{},{},{},{}",
                    csv_field(&row.timestamp),
                    row.event,
                    csv_field(&row.path),
                    csv_field(&row.name),
                    row.size,
                    csv_field(&row.format),
                    row.method,
                    row.confidence,
                    row.state,
                    row.id,
                    csv_field(&row.filesystem),
                    row.volume_offset
                )
                .map_err(write_error)?;
            }
        }
        TimelineFormat::Jsonl => {
            for row in rows {
                serde_json::to_writer(&mut *out, row)
                    .map_err(|error| Error::invalid(format!("serialize timeline row: {error}")))?;
                out.write_all(b"\n").map_err(write_error)?;
            }
        }
        TimelineFormat::Bodyfile => write_bodyfile(out, rows)?,
        TimelineFormat::Mactime => write_mactime(out, rows)?,
    }
    Ok(())
}

/// Format a string for a pipe-delimited TSK bodyfile field. TSK bodyfile has
/// no standard escaping, so `|`, CR, and LF are percent-encoded to keep one
/// record per line with the expected 11 fields.
fn bodyfile_field(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '|' => out.push_str("%7C"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            other => out.push(other),
        }
    }
    out
}

/// Write a Sleuth Kit bodyfile.
///
/// Relift does not know MD5, inode, mode, UID, GID, or ctime for a recovered
/// candidate, so those fields are written as `0` rather than invented. The
/// created timestamp is written in the crtime slot (`created`), access time in
/// atime, modification time in mtime; the deleted event has no bodyfile slot.
/// Zone-less timestamps (FAT local time) are interpreted as UTC.
fn write_bodyfile(out: &mut dyn Write, rows: &[TimelineRow]) -> Result<()> {
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct BodyRecord {
        path: String,
        size: u64,
        atime: u64,
        mtime: u64,
        crtime: u64,
    }

    let mut records: BTreeMap<u64, BodyRecord> = BTreeMap::new();
    for row in rows {
        if row.timestamp.trim().is_empty() {
            continue;
        }
        let Some(epoch) = crate::util::rfc3339_to_unix(&row.timestamp) else {
            continue;
        };
        let epoch = u64::try_from(epoch).unwrap_or(0);
        let record = records.entry(row.id).or_default();
        if record.path.is_empty() {
            record.path = row.path.clone();
            record.size = row.size;
        }
        match row.event {
            "accessed" => record.atime = epoch,
            "modified" => record.mtime = epoch,
            "created" => record.crtime = epoch,
            _ => {}
        }
    }
    for record in records.values() {
        writeln!(
            out,
            "0|{}|0|0|0|0|{}|{}|{}|0|{}",
            bodyfile_field(&record.path),
            record.size,
            record.atime,
            record.mtime,
            record.crtime
        )
        .map_err(write_error)?;
    }
    Ok(())
}

/// Write a simplified mactime-style CSV. `Type` uses the TSK `macb` flag
/// positions (`m...` modified, `.a..` accessed, `..c.` changed, `...b`
/// created); Relift's `deleted` event uses `..d.`. Mode, UID, GID and Meta are
/// written as `0` because the session does not record them.
fn write_mactime(out: &mut dyn Write, rows: &[TimelineRow]) -> Result<()> {
    writeln!(out, "Date,Size,Type,Mode,UID,GID,Meta,File Name").map_err(write_error)?;
    for row in rows {
        if row.timestamp.trim().is_empty() {
            continue;
        }
        let event_type = match row.event {
            "modified" => "m...",
            "accessed" => ".a..",
            "created" => "...b",
            "deleted" => "..d.",
            _ => "....",
        };
        writeln!(
            out,
            "{},{},{},0,0,0,0,{}",
            csv_field(&row.timestamp),
            row.size,
            event_type,
            csv_field(&row.path)
        )
        .map_err(write_error)?;
    }
    Ok(())
}

fn push_rows(rows: &mut Vec<TimelineRow>, candidate: &Candidate) {
    for (event, timestamp) in [
        ("created", candidate.created.as_deref()),
        ("modified", candidate.modified.as_deref()),
        ("accessed", candidate.accessed.as_deref()),
        ("deleted", candidate.deleted.as_deref()),
    ] {
        let Some(timestamp) = timestamp else { continue };
        if timestamp.trim().is_empty() {
            continue;
        }
        rows.push(TimelineRow {
            timestamp: timestamp.to_string(),
            event,
            path: candidate.display_path(),
            name: candidate.name.clone(),
            size: candidate.size,
            format: candidate.format.clone(),
            method: candidate.method.as_str().to_string(),
            confidence: candidate.confidence.label.as_str().to_string(),
            state: candidate.state.as_str().to_string(),
            id: candidate.id,
            filesystem: candidate.filesystem.clone(),
            volume_offset: candidate.volume_offset,
        });
    }
}

fn csv_field(value: &str) -> String {
    let value = crate::report::csv_safe_cell(value);
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value
    }
}

fn write_error(error: std::io::Error) -> Error {
    Error::invalid(format!("write timeline: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidate::{Candidate, DataLocation, EntryState, RecoveryMethod};
    use crate::candidate::{Confidence, ConfidenceLabel};
    use crate::session::CANDIDATES_FILE;

    fn candidate(id: u64, name: &str, created: Option<&str>) -> Candidate {
        let mut candidate = Candidate::new(
            name,
            10,
            "jpg",
            DataLocation::Extents {
                extents: Vec::new(),
            },
            RecoveryMethod::NtfsMftRuns,
            Confidence::new(ConfidenceLabel::Verified, 90, Vec::new()),
            "ntfs",
        );
        candidate.id = id;
        candidate.path = "/photos".into();
        candidate.state = EntryState::Deleted;
        candidate.created = created.map(str::to_string);
        candidate
    }

    #[test]
    fn csv_is_sorted_and_quoted() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = std::fs::File::create(dir.path().join(CANDIDATES_FILE)).unwrap();
        for candidate in [
            candidate(2, "b, image.jpg", Some("2024-01-02T00:00:00Z")),
            candidate(1, "a.jpg", Some("2024-01-01T00:00:00Z")),
        ] {
            serde_json::to_writer(&mut file, &candidate).unwrap();
            writeln!(file).unwrap();
        }
        drop(file);

        let mut out = Vec::new();
        let summary = write_timeline(
            dir.path(),
            &mut out,
            TimelineFormat::Csv,
            TimelineOptions::default(),
        )
        .unwrap();
        assert_eq!(summary.candidates, 2);
        assert_eq!(summary.rows, 2);
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[1].starts_with("2024-01-01T00:00:00Z,created,photos/a.jpg"));
        assert!(lines[2].contains("\"b, image.jpg\""));
    }

    #[test]
    fn bodyfile_and_mactime_export_events() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = std::fs::File::create(dir.path().join(CANDIDATES_FILE)).unwrap();
        let mut item = candidate(1, "a|b.jpg", Some("2024-01-03T00:00:00Z"));
        item.modified = Some("2024-01-02T00:00:00Z".to_string());
        item.accessed = Some("2024-01-01T00:00:00Z".to_string());
        serde_json::to_writer(&mut file, &item).unwrap();
        writeln!(file).unwrap();
        drop(file);

        let mut body = Vec::new();
        let summary = write_timeline(
            dir.path(),
            &mut body,
            TimelineFormat::Bodyfile,
            TimelineOptions::default(),
        )
        .unwrap();
        assert_eq!(summary.rows, 3);
        let text = String::from_utf8(body).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("|photos/a%7Cb.jpg|0|0|0|0|10|"));
        // atime, mtime, ctime, crtime
        assert!(lines[0].ends_with("|1704067200|1704153600|0|1704240000"));

        let mut mactime = Vec::new();
        write_timeline(
            dir.path(),
            &mut mactime,
            TimelineFormat::Mactime,
            TimelineOptions::default(),
        )
        .unwrap();
        let text = String::from_utf8(mactime).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], "Date,Size,Type,Mode,UID,GID,Meta,File Name");
        assert!(lines[1].contains(",accessed,") || lines[1].contains(",.a..,"));
        assert!(lines.iter().any(|line| line.contains(",...b,")));
        assert_eq!(
            TimelineFormat::parse("bodyfile"),
            Some(TimelineFormat::Bodyfile)
        );
        assert_eq!(
            TimelineFormat::parse("mactime"),
            Some(TimelineFormat::Mactime)
        );
        assert_eq!(TimelineFormat::Bodyfile.extension(), "body");
    }

    #[test]
    fn undated_candidates_are_optional() {
        let dir = tempfile::tempdir().unwrap();
        let mut file = std::fs::File::create(dir.path().join(CANDIDATES_FILE)).unwrap();
        serde_json::to_writer(&mut file, &candidate(1, "a.jpg", None)).unwrap();
        writeln!(file).unwrap();
        drop(file);

        let mut out = Vec::new();
        let summary = write_timeline(
            dir.path(),
            &mut out,
            TimelineFormat::Jsonl,
            TimelineOptions::default(),
        )
        .unwrap();
        assert_eq!(summary.rows, 0);
        assert_eq!(summary.undated_candidates, 1);

        let mut out = Vec::new();
        let options = TimelineOptions {
            include_undated: true,
        };
        let summary = write_timeline(dir.path(), &mut out, TimelineFormat::Jsonl, options).unwrap();
        assert_eq!(summary.rows, 1);
        let line = String::from_utf8(out).unwrap();
        assert!(line.contains("\"event\":\"undated\""));
    }
}
