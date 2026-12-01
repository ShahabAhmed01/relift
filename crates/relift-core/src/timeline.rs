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
}

impl TimelineFormat {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "csv" => Some(Self::Csv),
            "jsonl" | "json" => Some(Self::Jsonl),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Jsonl => "jsonl",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Jsonl => "jsonl",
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
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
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
