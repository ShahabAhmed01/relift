//! Session reports: JSON, self-contained HTML, CSV, DFXML, and PDF.
//!
//! Reports are generated from the session files, not from a live scan. The
//! candidate stream is read line by line, so a large session does not have to
//! fit in memory. Every value that came from a filesystem is escaped for the
//! target format. The PDF format (see the `report_pdf` module) is a print-ready
//! evidence description using base-14 fonts; non-WinAnsi text is replaced
//! with `?` there, so JSON/HTML/CSV remain the authoritative Unicode records.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use serde::Serialize;

use crate::candidate::DataLocation;
use crate::case::{CaseJournal, CASE_JOURNAL_FILE};
use crate::error::{Error, Result};
use crate::safety::{ensure_destination_directory, DestinationDirectory};
use crate::session::{load_header, now_iso, CandidateReader, SessionHeader};
use crate::source::{ensure_same_source, open_source, SourceIdentity, SourceKind};
use crate::util::human_bytes;
use crate::VERSION;

/// Read-only case-journal view for human-readable reports.
///
/// A report never fails because a case journal is missing; it also never
/// silently drops a journal that exists but failed verification, because a
/// tampered journal is exactly the kind of evidence an examiner must see.
#[derive(Debug)]
pub(crate) enum CaseJournalView {
    /// No case journal exists for this session.
    Absent,
    /// A verified, append-only SHA-256-linked journal.
    Present(CaseJournal),
    /// A journal file exists but failed verification; the error must be shown.
    Failed(String),
}

fn load_case_journal_view(session_dir: &Path) -> CaseJournalView {
    if !session_dir.join(CASE_JOURNAL_FILE).exists() {
        return CaseJournalView::Absent;
    }
    match CaseJournal::open(session_dir) {
        Ok(journal) => CaseJournalView::Present(journal),
        Err(error) => CaseJournalView::Failed(error.to_string()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Json,
    Html,
    Csv,
    /// Digital Forensics XML (DFXML) — byte-run provenance export for
    /// forensic toolchains (Autopsy, Sleuth Kit, bulk_extractor, etc.).
    Dfxml,
    /// Print-ready PDF evidence description (paginated candidate table,
    /// repeating headers, page footers). Base-14 fonts, no embedding.
    Pdf,
}

impl ReportFormat {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "html" => Some(Self::Html),
            "csv" => Some(Self::Csv),
            "dfxml" => Some(Self::Dfxml),
            "pdf" => Some(Self::Pdf),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Html => "html",
            Self::Csv => "csv",
            Self::Dfxml => "dfxml",
            Self::Pdf => "pdf",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportInfo {
    pub path: String,
    pub format: String,
    pub candidates_listed: u64,
    pub candidates_total: u64,
    pub truncated: bool,
}

/// Resolve the source identity recorded by a session for output-safety
/// checks. Image sources are reopened read-only so a fresh storage-volume ID
/// is available and the current file is checked against the recorded identity;
/// raw-device identities are used as recorded.
pub fn session_source_identity(session_dir: &Path) -> Result<SourceIdentity> {
    resolve_safety_source(&load_header(session_dir)?)
}

fn resolve_safety_source(header: &SessionHeader) -> Result<SourceIdentity> {
    if header.source.kind != SourceKind::Image {
        return Ok(header.source.clone());
    }
    // Test-only sources use this URI to model a separately mounted evidence
    // volume; it is not accepted by the source opener in release builds.
    #[cfg(test)]
    if header.source.path.starts_with("test-volume://") {
        return Ok(header.source.clone());
    }
    let opened = open_source(&header.source.path).map_err(|error| {
        Error::UnsafeDestination(format!(
            "could not reopen the recorded image source {} to check output storage: {error}",
            header.source.path
        ))
    })?;
    let current = opened.identity();
    ensure_same_source(&header.source, &current)?;
    Ok(current)
}

pub fn write_report(
    session_dir: &Path,
    format: ReportFormat,
    out: &Path,
    limit: usize,
) -> Result<ReportInfo> {
    let header = load_header(session_dir)?;
    let safety_source = resolve_safety_source(&header)?;
    let parent = out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canonical_parent = ensure_destination_directory(&safety_source, parent)?;
    let name = out.file_name().ok_or_else(|| {
        Error::UnsafeDestination(format!(
            "report path {} does not name a file",
            out.display()
        ))
    })?;
    let output_root = DestinationDirectory::open(&canonical_parent)?;
    let mut output = output_root.create_new_file(Path::new(name))?;
    let file = output.file.take().ok_or_else(|| {
        Error::Other("new report file did not contain an open file handle".into())
    })?;
    let output_path = canonical_parent.join(name);
    let mut writer = BufWriter::new(file);
    let generated = now_iso();
    let mut listed = 0u64;
    let mut truncated = false;
    let mut reader = CandidateReader::open(session_dir)?;
    let case_view = load_case_journal_view(session_dir);
    match format {
        ReportFormat::Json => {
            write_json(
                &mut writer,
                &header,
                &mut reader,
                limit,
                &generated,
                &mut listed,
                &mut truncated,
            )?;
        }
        ReportFormat::Html => {
            write_html(
                &mut writer,
                &header,
                &mut reader,
                limit,
                &generated,
                &mut listed,
                &mut truncated,
                &case_view,
            )?;
        }
        ReportFormat::Csv => {
            write_csv(
                &mut writer,
                &header,
                &mut reader,
                limit,
                &mut listed,
                &mut truncated,
            )?;
        }
        ReportFormat::Dfxml => {
            write_dfxml(
                &mut writer,
                &header,
                &mut reader,
                limit,
                &generated,
                &mut listed,
                &mut truncated,
            )?;
        }
        ReportFormat::Pdf => {
            crate::report_pdf::write_pdf_report(
                &mut writer,
                &header,
                &mut reader,
                limit,
                &generated,
                &mut listed,
                &mut truncated,
                &case_view,
            )?;
        }
    }
    writer.flush().map_err(|e| Error::Io {
        offset: 0,
        source: e,
    })?;
    drop(writer);
    // Keep the output's parent directory handle alive until writing completes.
    let _output_guard = output;
    Ok(ReportInfo {
        path: output_path.to_string_lossy().to_string(),
        format: format.as_str().to_string(),
        candidates_listed: listed,
        candidates_total: header.summary.candidates,
        truncated,
    })
}

fn write_json(
    w: &mut BufWriter<File>,
    header: &SessionHeader,
    reader: &mut CandidateReader,
    limit: usize,
    generated: &str,
    listed: &mut u64,
    truncated: &mut bool,
) -> Result<()> {
    w.write_all(b"{\n  \"schema\": ")?;
    w.write_all(crate::SCHEMA_VERSION.to_string().as_bytes())?;
    w.write_all(b",\n  \"generated\": ")?;
    serde_json::to_writer(&mut *w, generated)?;
    w.write_all(b",\n  \"tool_version\": ")?;
    serde_json::to_writer(&mut *w, VERSION)?;
    w.write_all(b",\n  \"session\": ")?;
    serde_json::to_writer(&mut *w, header)?;
    w.write_all(b",\n  \"candidates\": [")?;
    let mut first = true;
    while let Some(c) = reader.next_candidate() {
        let c = c?;
        if limit > 0 && *listed >= limit as u64 {
            *truncated = true;
            break;
        }
        if !first {
            w.write_all(b",")?;
        }
        first = false;
        w.write_all(b"\n    ")?;
        // Re-serialize a parsed value so a tampered line cannot break the JSON
        // document or inject arbitrary markup into the report.
        let value: serde_json::Value = serde_json::to_value(&c)?;
        serde_json::to_writer(&mut *w, &value)?;
        *listed += 1;
    }
    w.write_all(b"\n  ],\n  \"candidates_listed\": ")?;
    w.write_all(listed.to_string().as_bytes())?;
    w.write_all(b",\n  \"truncated\": ")?;
    w.write_all(if *truncated { b"true" } else { b"false" })?;
    w.write_all(b"\n}\n")?;
    Ok(())
}

fn write_html(
    w: &mut BufWriter<File>,
    header: &SessionHeader,
    reader: &mut CandidateReader,
    limit: usize,
    generated: &str,
    listed: &mut u64,
    truncated: &mut bool,
    case_view: &CaseJournalView,
) -> Result<()> {
    let title = format!("Relift recovery report — {}", header.session_id);
    write!(
        w,
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{}</title><style>{}</style></head><body>",
        esc(&title),
        CSS
    )?;
    write!(
        w,
        "<header><h1>Relift recovery report</h1>\
         <p class=\"muted\">Session {} · generated {} · Relift {} · no telemetry</p></header>",
        esc(&header.session_id),
        esc(generated),
        esc(VERSION)
    )?;
    write!(
        w,
        "<section class=\"cards\">\
         <div><span>candidates</span><strong>{}</strong></div>\
         <div><span>deleted entries</span><strong>{}</strong></div>\
         <div><span>with content</span><strong>{}</strong></div>\
         <div><span>metadata only</span><strong>{}</strong></div>\
         <div><span>status</span><strong>{}</strong></div></section>",
        header.summary.candidates,
        header.summary.deleted,
        header.summary.with_content,
        header.summary.metadata_only,
        esc(&format!("{:?}", header.status).to_ascii_lowercase())
    )?;
    write!(
        w,
        "<section><h2>Source</h2><table class=\"kv\">\
         <tr><th>Path</th><td>{}</td></tr>\
         <tr><th>Kind</th><td>{:?}</td></tr>\
         <tr><th>Size</th><td>{} ({} bytes)</td></tr>\
         <tr><th>Source fingerprint</th><td><code>{}</code></td></tr>\
         <tr><th>Created</th><td>{}</td></tr>\
         <tr><th>Finished</th><td>{}</td></tr></table></section>",
        esc(&header.source.path),
        header.source.kind,
        human_bytes(header.source.size),
        header.source.size,
        esc(&header.source.fingerprint),
        esc(&header.created),
        esc(header.finished.as_deref().unwrap_or("—"))
    )?;
    if let Some(table) = &header.partition_table {
        write!(
            w,
            "<section><h2>Partitions</h2><p>Scheme: {:?}</p><table><thead><tr>\
             <th>#</th><th>Offset</th><th>Length</th><th>Type</th><th>Label</th></tr></thead><tbody>",
            table.scheme
        )?;
        for v in &table.volumes {
            write!(
                w,
                "<tr><td>{}</td><td>{:#x}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                v.index,
                v.offset,
                human_bytes(v.length),
                esc(&v.type_hint),
                esc(v.label.as_deref().unwrap_or(""))
            )?;
        }
        write!(w, "</tbody></table></section>")?;
    }
    write!(
        w,
        "<section><h2>Filesystems</h2><table><thead><tr>\
         <th>Volume</th><th>Offset</th><th>Filesystem</th><th>Label</th>\
         <th>Deleted</th><th>Live</th><th>Emitted</th><th>Carved</th><th>Notes</th>\
         </tr></thead><tbody>"
    )?;
    for fs in &header.filesystems {
        let scan = fs.scan.as_ref();
        write!(
            w,
            "<tr><td>{}</td><td>{:#x}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
             <td>{}</td><td>{}</td><td>{}</td></tr>",
            fs.volume_index,
            fs.offset,
            esc(fs.kind.as_deref().unwrap_or("unknown")),
            esc(fs.label.as_deref().unwrap_or("")),
            scan.map(|s| s.deleted_entries).unwrap_or(0),
            scan.map(|s| s.live_entries).unwrap_or(0),
            scan.map(|s| s.emitted).unwrap_or(0),
            fs.carving.as_ref().map(|c| c.emitted).unwrap_or(0),
            esc(&scan.map(|s| s.warnings.join("; ")).unwrap_or_default())
        )?;
    }
    write!(w, "</tbody></table></section>")?;

    if !header.warnings.is_empty() {
        write!(w, "<section><h2>Warnings</h2><ul>")?;
        for warning in &header.warnings {
            write!(w, "<li>{}</li>", esc(warning))?;
        }
        write!(w, "</ul></section>")?;
    }

    write_html_case_journal(w, case_view)?;

    write!(
        w,
        "<section><h2>Candidates</h2>\
         <p class=\"muted\">Confidence is a named evidence score, not a calibrated probability. \
         A carved item is structurally validated content, not a filesystem entry.</p>\
         <table><thead><tr><th>ID</th><th>Name</th><th>Original path</th><th>Size</th>\
         <th>Format</th><th>Method</th><th>Confidence</th><th>State</th><th>Complete</th>\
         <th>Location</th></tr></thead><tbody>"
    )?;
    while let Some(c) = reader.next_candidate() {
        let c = c?;
        if limit > 0 && *listed >= limit as u64 {
            *truncated = true;
            break;
        }
        write!(
            w,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
             <td title=\"{}\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            c.id,
            esc(&c.name),
            esc(&c.display_path()),
            human_bytes(c.size),
            esc(&c.format),
            esc(c.method.as_str()),
            esc(&c.confidence.reasons.join("; ")),
            esc(c.confidence.label.as_str()),
            esc(c.state.as_str()),
            if c.complete { "yes" } else { "no" },
            esc(&location_desc(&c.data))
        )?;
        *listed += 1;
    }
    write!(w, "</tbody></table>")?;
    if *truncated {
        write!(
            w,
            "<p class=\"warn\">List truncated at {} candidates. Generate JSON/CSV or raise the \
             limit for the full list.</p>",
            listed
        )?;
    }
    writeln!(
        w,
        "</section><footer>Generated offline by Relift {}. This report describes recovered \
         evidence; it does not claim that every deleted file was recoverable.</footer>\
         </body></html>",
        esc(VERSION)
    )?;
    Ok(())
}

/// Render the case-journal section of the HTML report. A missing journal is
/// omitted; a journal that exists but failed verification is surfaced as a
/// warning rather than dropped.
fn write_html_case_journal(w: &mut BufWriter<File>, case_view: &CaseJournalView) -> Result<()> {
    match case_view {
        CaseJournalView::Absent => Ok(()),
        CaseJournalView::Failed(error) => {
            write!(
                w,
                "<section><h2>Case journal</h2>\
                 <p class=\"warn\">A case journal exists but failed verification and was not \
                 included: {}</p></section>",
                esc(error)
            )?;
            Ok(())
        }
        CaseJournalView::Present(journal) => {
            write!(
                w,
                "<section><h2>Case journal</h2>\
                 <p class=\"muted\">Append-only SHA-256-linked journal; tamper-evident, not a \
                 certified chain of custody. Head <code>{}</code>. {} event(s).</p>",
                esc(journal.head_hash()),
                journal.events.len()
            )?;
            let tags: Vec<String> = journal.tags().into_iter().collect();
            if !tags.is_empty() {
                write!(w, "<p><strong>Tags:</strong> {}</p>", esc(&tags.join(", ")))?;
            }
            let notes = journal.notes();
            if !notes.is_empty() {
                write!(w, "<h3>Examiner notes</h3><ul>")?;
                for note in notes {
                    write!(
                        w,
                        "<li><strong>{}</strong> <span class=\"muted\">{}</span>: {}</li>",
                        esc(&note.actor),
                        esc(&note.timestamp),
                        esc(&note.summary)
                    )?;
                }
                write!(w, "</ul>")?;
            }
            let decisions = journal.decisions();
            if !decisions.is_empty() {
                write!(
                    w,
                    "<h3>Review decisions</h3><table><thead><tr><th>Candidate</th>\
                     <th>Decision</th><th>When</th><th>Rationale</th></tr></thead><tbody>"
                )?;
                for (id, review) in decisions {
                    write!(
                        w,
                        "<tr><td>{id}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        esc(&review.decision),
                        esc(&review.timestamp),
                        esc(&review.rationale)
                    )?;
                }
                write!(w, "</tbody></table>")?;
            }
            write!(w, "</section>")?;
            Ok(())
        }
    }
}

fn write_csv(
    w: &mut BufWriter<File>,
    _header: &SessionHeader,
    reader: &mut CandidateReader,
    limit: usize,
    listed: &mut u64,
    truncated: &mut bool,
) -> Result<()> {
    w.write_all(
        b"id,name,path,size,format,category,method,confidence,score,state,complete,filesystem,\
volume_offset,record_id,created,modified,accessed,deleted,content_sha256,location\n",
    )?;
    while let Some(c) = reader.next_candidate() {
        let c = c?;
        if limit > 0 && *listed >= limit as u64 {
            *truncated = true;
            break;
        }
        let fields = [
            c.id.to_string(),
            c.name.clone(),
            c.display_path(),
            c.size.to_string(),
            c.format.clone(),
            c.category.as_str().to_string(),
            c.method.as_str().to_string(),
            c.confidence.label.as_str().to_string(),
            c.confidence.score.to_string(),
            c.state.as_str().to_string(),
            if c.complete { "yes" } else { "no" }.to_string(),
            c.filesystem.clone(),
            c.volume_offset.to_string(),
            c.record_id.clone().unwrap_or_default(),
            c.created.clone().unwrap_or_default(),
            c.modified.clone().unwrap_or_default(),
            c.accessed.clone().unwrap_or_default(),
            c.deleted.clone().unwrap_or_default(),
            c.content_sha256.clone().unwrap_or_default(),
            location_desc(&c.data),
        ];
        for (i, f) in fields.iter().enumerate() {
            if i > 0 {
                w.write_all(b",")?;
            }
            write_csv_field(w, f)?;
        }
        w.write_all(b"\n")?;
        *listed += 1;
    }
    Ok(())
}

/// Neutralize spreadsheet formula introducers in evidence-controlled strings.
///
/// CSV cells beginning with `=`, `+`, `-`, `@`, tab, or carriage return can be
/// interpreted as formulas by spreadsheet software. Prefixing an apostrophe
/// forces the cell to be treated as text. Generated numeric fields do not use
/// leading signs, while untrusted names, paths, record IDs, and timestamps are
/// all passed through this helper.
pub(crate) fn csv_safe_cell(value: &str) -> String {
    if value
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'))
    {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

fn write_csv_field(w: &mut BufWriter<File>, value: &str) -> Result<()> {
    let value = csv_safe_cell(value);
    if value.chars().any(|c| matches!(c, ',' | '"' | '\n' | '\r')) {
        w.write_all(b"\"")?;
        w.write_all(value.replace('"', "\"\"").as_bytes())?;
        w.write_all(b"\"")?;
    } else {
        w.write_all(value.as_bytes())?;
    }
    Ok(())
}

fn location_desc(data: &DataLocation) -> String {
    match data {
        DataLocation::Extents { extents } => format!("extents:{}", extents.len()),
        DataLocation::Segments { segments } => format!("segments:{}", segments.len()),
        DataLocation::Resident { bytes } => format!("resident:{}", bytes.len()),
        DataLocation::NtfsCompressed { units } => format!("ntfs-compressed:{}", units.len()),
        DataLocation::Raw { offset, length } => format!("raw:{offset:#x}+{length:#x}"),
        DataLocation::Extracted { path, length } => format!("extracted:{path}+{length:#x}"),
        DataLocation::None => "none".into(),
    }
}

/// Write one DFXML `fileobject` element for a candidate.
fn write_dfxml_fileobject<W: Write>(
    w: &mut W,
    c: &crate::candidate::Candidate,
    source_path: &str,
) -> Result<()> {
    w.write_all(b"    <fileobject>\n")?;
    writeln!(w, "      <filename>{}</filename>", esc(&c.name))?;
    if !c.path.is_empty() {
        writeln!(w, "      <filepath>{}</filepath>", esc(&c.path))?;
    }
    writeln!(w, "      <filesize>{}</filesize>", c.size)?;
    writeln!(w, "      <type>{}</type>", esc(&c.format))?;
    writeln!(w, "      <category>{}</category>", esc(c.category.as_str()))?;
    writeln!(w, "      <method>{}</method>", esc(c.method.as_str()))?;
    writeln!(
        w,
        "      <confidence>{}</confidence>",
        esc(c.confidence.label.as_str())
    )?;
    writeln!(w, "      <score>{}</score>", c.confidence.score)?;
    writeln!(w, "      <state>{}</state>", esc(c.state.as_str()))?;
    if c.complete {
        w.write_all(b"      <complete>true</complete>\n")?;
    }
    if let Some(ts) = &c.created {
        writeln!(w, "      <crtime>{}</crtime>", esc(ts))?;
    }
    if let Some(ts) = &c.modified {
        writeln!(w, "      <mtime>{}</mtime>", esc(ts))?;
    }
    if let Some(ts) = &c.accessed {
        writeln!(w, "      <atime>{}</atime>", esc(ts))?;
    }
    if let Some(ts) = &c.deleted {
        writeln!(w, "      <dtime>{}</dtime>", esc(ts))?;
    }
    if let Some(sha) = &c.content_sha256 {
        writeln!(w, "      <sha256>{}</sha256>", esc(sha))?;
    }
    // Byte-run provenance: where the bytes live in the source image. Direct
    // data runs describe logical file bytes, so cluster slack and any segments
    // beyond the candidate's logical size must not appear in the report.
    w.write_all(b"      <byte_runs>\n")?;
    match &c.data {
        DataLocation::Extents { extents } => {
            let mut file_off = 0u64;
            for e in extents {
                if file_off >= c.size {
                    break;
                }
                let length = e.length.min(c.size - file_off);
                if length == 0 {
                    continue;
                }
                writeln!(
                    w,
                    "        <byte_run imgoffset=\"{:#x}\" len=\"{}\" fileoffset=\"{}\"/>",
                    e.offset, length, file_off
                )?;
                file_off += length;
            }
        }
        DataLocation::Segments { segments } => {
            let mut file_off = 0u64;
            for seg in segments {
                if file_off >= c.size {
                    break;
                }
                let length = seg.length().min(c.size - file_off);
                if length == 0 {
                    continue;
                }
                match seg {
                    crate::candidate::Segment::Data { offset, .. } => {
                        writeln!(
                            w,
                            "        <byte_run imgoffset=\"{:#x}\" len=\"{}\" fileoffset=\"{}\"/>",
                            offset, length, file_off
                        )?;
                    }
                    crate::candidate::Segment::Zero { .. } => {
                        // A hole advances the logical offset but has no physical
                        // image range from which bytes could be invented.
                        writeln!(
                            w,
                            "        <byte_run len=\"{}\" fileoffset=\"{}\" sparse=\"true\"/>",
                            length, file_off
                        )?;
                    }
                }
                file_off += length;
            }
        }
        DataLocation::Raw { offset, length } => {
            let length = (*length).min(c.size);
            if length > 0 {
                writeln!(
                    w,
                    "        <byte_run imgoffset=\"{:#x}\" len=\"{}\" fileoffset=\"0\"/>",
                    offset, length
                )?;
            }
        }
        DataLocation::Resident { bytes } => {
            let length = (bytes.len() as u64).min(c.size);
            if length > 0 {
                writeln!(
                    w,
                    "        <byte_run len=\"{}\" fileoffset=\"0\" resident=\"true\"/>",
                    length
                )?;
            }
        }
        DataLocation::Extracted { path, length } => {
            let length = (*length).min(c.size);
            if length > 0 {
                writeln!(
                    w,
                    "        <byte_run len=\"{length}\" fileoffset=\"0\" extracted=\"{}\"/>",
                    esc(path)
                )?;
            }
        }
        DataLocation::NtfsCompressed { units } => {
            let mut file_off = 0u64;
            for unit in units {
                if file_off >= c.size {
                    break;
                }
                if unit.logical == 0 {
                    continue;
                }
                // Segments within a unit are pieces of its stored LZNT1
                // stream. Keep their stored-stream positions distinct rather
                // than assigning every fragment the unit's starting offset.
                let mut stored_off = 0u64;
                for seg in &unit.segments {
                    if let crate::candidate::Segment::Data { offset, length } = seg {
                        if *length > 0 {
                            writeln!(
                                w,
                                "        <byte_run imgoffset=\"{:#x}\" len=\"{}\" fileoffset=\"{}\" compressed=\"lznt1\"/>",
                                offset,
                                length,
                                file_off.saturating_add(stored_off)
                            )?;
                        }
                    }
                    stored_off = stored_off.saturating_add(seg.length());
                }
                // Even a final partial logical unit needs every stored segment
                // for decompression, so compressed physical lengths are not
                // clipped to the remaining logical file size.
                file_off = file_off.saturating_add(unit.logical.min(c.size - file_off));
            }
        }
        DataLocation::None => {}
    }
    w.write_all(b"      </byte_runs>\n")?;
    for note in &c.notes {
        writeln!(w, "      <note>{}</note>", esc(note))?;
    }
    for reason in &c.confidence.reasons {
        writeln!(
            w,
            "      <confidence_reason>{}</confidence_reason>",
            esc(reason)
        )?;
    }
    writeln!(w, "      <source>{}</source>", esc(source_path))?;
    w.write_all(b"    </fileobject>\n")?;
    Ok(())
}

fn write_dfxml(
    w: &mut BufWriter<File>,
    header: &SessionHeader,
    reader: &mut CandidateReader,
    limit: usize,
    _generated: &str,
    listed: &mut u64,
    truncated: &mut bool,
) -> Result<()> {
    w.write_all(
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <dfxml xmlns=\"http://www.forensicswiki.org/wiki/Schema/XML_Extensions-20090727\"\n\
         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n\
         xsi:schemaLocation=\"http://www.forensicswiki.org/wiki/Schema/XML_Extensions-20090727 https://github.com/dfxml-working-group/dfxml_schema/raw/master/dfxml.xsd\">\n\
         <metadata>\n",
    )?;
    writeln!(w, "  <tool>relift</tool>")?;
    writeln!(w, "  <tool_version>{}</tool_version>", esc(VERSION))?;
    writeln!(w, "  <source>{}</source>", esc(&header.source.path))?;
    writeln!(w, "  <session_id>{}</session_id>", esc(&header.session_id))?;
    writeln!(w, "  <status>{:?}</status>", header.status)?;
    w.write_all(b"  </metadata>\n")?;

    let mut count = 0u64;
    while let Some(c) = reader.next_candidate() {
        let c = c?;
        if limit > 0 && *listed >= limit as u64 {
            *truncated = true;
            break;
        }
        write_dfxml_fileobject(w, &c, &header.source.path)?;
        *listed += 1;
        count += 1;
    }
    writeln!(w, "  <report><files>{}</files></report>\n</dfxml>", count)?;
    Ok(())
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

const CSS: &str = "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;\
margin:2rem auto;max-width:1200px;padding:0 1rem;color:#1d232b;background:#fff}\
h1{margin-bottom:.2rem}h2{margin-top:2rem;border-bottom:1px solid #d9dee5;padding-bottom:.3rem}\
table{border-collapse:collapse;width:100%;font-size:.9rem}\
th,td{border:1px solid #d9dee5;padding:.35rem .5rem;text-align:left;vertical-align:top}\
th{background:#f4f6f8}code{font-size:.85rem;word-break:break-all}\
.cards{display:flex;gap:1rem;flex-wrap:wrap;margin:1.5rem 0}\
.cards div{border:1px solid #d9dee5;border-radius:6px;padding:.7rem 1rem;min-width:9rem}\
.cards span{display:block;color:#5d6875;font-size:.8rem;text-transform:uppercase}\
.cards strong{font-size:1.4rem}.muted{color:#5d6875}.warn{color:#8a4b00}\
footer{margin-top:3rem;color:#5d6875;font-size:.85rem}";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidate::{
        Candidate, Confidence, Extent, NtfsCompressedUnit, RecoveryMethod, Segment,
    };
    use crate::fs::CandidateSink;
    use crate::session::{Session, SessionOptions, SessionStatus};
    use crate::source::{FileSource, ReadOnlySource, SourceIdentity, SourceKind};

    fn dfxml_for_data(size: u64, data: DataLocation) -> String {
        let candidate = Candidate::new(
            "test.bin",
            size,
            "bin",
            data,
            RecoveryMethod::FatDirectory,
            Confidence::verified(90, "test"),
            "test",
        );
        let mut bytes = Vec::new();
        write_dfxml_fileobject(&mut bytes, &candidate, "test.img").unwrap();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn csv_cells_starting_with_formula_sigils_are_neutralized() {
        assert_eq!(csv_safe_cell("normal.txt"), "normal.txt");
        assert_eq!(csv_safe_cell("=1+1"), "'=1+1");
        assert_eq!(csv_safe_cell("@cmd|calc"), "'@cmd|calc");
        assert_eq!(
            csv_safe_cell("-2+cmd|' /C calc'!A0"),
            "'-2+cmd|' /C calc'!A0"
        );
        assert_eq!(csv_safe_cell("\t=1"), "'\t=1");
    }

    #[test]
    fn dfxml_fragmented_extents_have_logical_offsets_and_no_cluster_slack() {
        let xml = dfxml_for_data(
            6000,
            DataLocation::extents(vec![Extent::new(4096, 4096), Extent::new(8192, 4096)]),
        );

        assert!(
            xml.contains(r#"<byte_run imgoffset="0x1000" len="4096" fileoffset="0"/>"#),
            "{xml}"
        );
        assert!(
            xml.contains(r#"<byte_run imgoffset="0x2000" len="1904" fileoffset="4096"/>"#),
            "{xml}"
        );
        assert_eq!(xml.matches("<byte_run ").count(), 2, "{xml}");
    }

    #[test]
    fn dfxml_segmented_and_raw_runs_are_clipped_without_filling_holes() {
        let xml = dfxml_for_data(
            5000,
            DataLocation::segments(vec![
                Segment::data(0x3000, 2048),
                Segment::zero(1024),
                Segment::data(0x4000, 4096),
                Segment::data(0x5000, 1),
            ]),
        );

        assert!(
            xml.contains(r#"<byte_run imgoffset="0x3000" len="2048" fileoffset="0"/>"#),
            "{xml}"
        );
        assert!(
            xml.contains(r#"<byte_run len="1024" fileoffset="2048" sparse="true"/>"#),
            "{xml}"
        );
        assert!(
            xml.contains(r#"<byte_run imgoffset="0x4000" len="1928" fileoffset="3072"/>"#),
            "{xml}"
        );
        assert!(!xml.contains("imgoffset=\"0x5000\""), "{xml}");
        assert_eq!(xml.matches("<byte_run ").count(), 3, "{xml}");

        let raw = dfxml_for_data(100, DataLocation::raw(0x5000, 4096));
        assert!(
            raw.contains(r#"<byte_run imgoffset="0x5000" len="100" fileoffset="0"/>"#),
            "{raw}"
        );
        assert_eq!(raw.matches("<byte_run ").count(), 1, "{raw}");
    }

    #[test]
    fn dfxml_compressed_segments_advance_within_each_logical_unit() {
        let xml = dfxml_for_data(
            5000,
            DataLocation::ntfs_compressed(vec![
                NtfsCompressedUnit {
                    segments: vec![
                        Segment::data(0x6000, 128),
                        Segment::zero(16),
                        Segment::data(0x7000, 48),
                    ],
                    stored: 192,
                    logical: 4096,
                },
                NtfsCompressedUnit {
                    segments: vec![Segment::data(0x8000, 32), Segment::data(0x9000, 64)],
                    stored: 96,
                    logical: 4096,
                },
                NtfsCompressedUnit {
                    segments: vec![Segment::data(0xa000, 8)],
                    stored: 8,
                    logical: 4096,
                },
            ]),
        );

        assert!(
            xml.contains(
                r#"<byte_run imgoffset="0x6000" len="128" fileoffset="0" compressed="lznt1"/>"#
            ),
            "{xml}"
        );
        assert!(
            xml.contains(
                r#"<byte_run imgoffset="0x7000" len="48" fileoffset="144" compressed="lznt1"/>"#
            ),
            "{xml}"
        );
        assert!(
            xml.contains(
                r#"<byte_run imgoffset="0x8000" len="32" fileoffset="4096" compressed="lznt1"/>"#
            ),
            "{xml}"
        );
        // The final unit is logically partial, but all of its stored segments
        // remain necessary inputs to LZNT1 decompression.
        assert!(
            xml.contains(
                r#"<byte_run imgoffset="0x9000" len="64" fileoffset="4128" compressed="lznt1"/>"#
            ),
            "{xml}"
        );
        assert!(!xml.contains("imgoffset=\"0xa000\""), "{xml}");
        assert_eq!(xml.matches("<byte_run ").count(), 4, "{xml}");
    }

    #[test]
    fn html_escapes_names_and_all_formats_are_written() {
        let base = std::env::temp_dir().join(format!("relift-report-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let session = base.join("session");
        let identity = SourceIdentity {
            kind: SourceKind::Image,
            path: "test-volume://report-test.img".into(),
            device_id: None,
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 1,
            fingerprint: "c".repeat(64),
        };
        let mut s = Session::create(
            &session,
            identity,
            SessionOptions {
                include_live: false,
                carve: false,
                max_candidates: 10,
                volume_indices: vec![],
                manual_volume: None,
                carve_formats: None,
                dedup: false,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        let c = Candidate::new(
            "<script>alert(1)</script>.txt",
            3,
            "txt",
            DataLocation::resident(b"abc".to_vec()),
            RecoveryMethod::FatDirectory,
            Confidence::verified(90, "test"),
            "fat32",
        );
        CandidateSink::emit(&mut s, c).unwrap();
        s.finish(SessionStatus::Complete).unwrap();
        for fmt in [
            ReportFormat::Json,
            ReportFormat::Html,
            ReportFormat::Csv,
            ReportFormat::Dfxml,
            ReportFormat::Pdf,
        ] {
            let out = base.join(format!("report.{}", fmt.as_str()));
            write_report(&session, fmt, &out, 0).unwrap();
            if fmt == ReportFormat::Pdf {
                // PDF is binary; structural checks live in the dedicated test.
                // The EOF marker must be exactly "%%EOF" on its own line —
                // the "\n" prefix catches doubled-percentage corruption.
                let bytes = std::fs::read(&out).unwrap();
                assert!(bytes.starts_with(b"%PDF-1.4"));
                assert!(bytes.ends_with(b"\n%%EOF\n"));
                continue;
            }
            let text = std::fs::read_to_string(&out).unwrap();
            assert!(!text.is_empty());
            if fmt == ReportFormat::Html {
                assert!(!text.contains("<script>alert(1)</script>"));
                assert!(text.contains("&lt;script&gt;"));
            }
            if fmt == ReportFormat::Dfxml {
                assert!(text.contains("<dfxml"));
                assert!(text.contains("<fileobject>"));
                assert!(text.contains("<byte_runs>"));
                assert!(text.contains("&lt;script&gt;"));
                assert!(!text.contains("<script>alert(1)</script>"));
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    /// Decompress every FlateDecode stream in a PDF and return their contents.
    fn pdf_stream_contents(bytes: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while let Some(rel) = find_bytes(&bytes[pos..], b">>\nstream\n") {
            let data_start = pos + rel + b">>\nstream\n".len();
            let Some(rel_end) = find_bytes(&bytes[data_start..], b"\nendstream") else {
                break;
            };
            let mut decoder =
                flate2::read::ZlibDecoder::new(&bytes[data_start..data_start + rel_end]);
            let mut plain = Vec::new();
            std::io::Read::read_to_end(&mut decoder, &mut plain).unwrap();
            out.push(String::from_utf8_lossy(&plain).to_string());
            pos = data_start + rel_end;
        }
        out
    }

    #[test]
    fn pdf_report_structure_offsets_pagination_and_truncation() {
        let base = std::env::temp_dir().join(format!("relift-report-pdf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let session = base.join("session");
        let identity = SourceIdentity {
            kind: SourceKind::Image,
            path: "test-volume://report-pdf-test.img".into(),
            device_id: None,
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 1,
            fingerprint: "d".repeat(64),
        };
        let mut s = Session::create(&session, identity, SessionOptions::default()).unwrap();
        for i in 0..150u32 {
            let c = Candidate::new(
                format!("file_{i:03}.txt"),
                100 + u64::from(i),
                "txt",
                DataLocation::resident(vec![b'x'; 4]),
                RecoveryMethod::FatDirectory,
                Confidence::verified(90, "test"),
                "fat32",
            );
            CandidateSink::emit(&mut s, c).unwrap();
        }
        s.finish(SessionStatus::Complete).unwrap();

        let out = base.join("report.pdf");
        let info = write_report(&session, ReportFormat::Pdf, &out, 0).unwrap();
        assert_eq!(info.format, "pdf");
        assert_eq!(info.candidates_listed, 150);
        assert!(!info.truncated);

        let bytes = std::fs::read(&out).unwrap();
        assert!(bytes.starts_with(b"%PDF-1.4"));
        assert!(bytes.ends_with(b"\n%%EOF\n"));

        // Every xref offset must point at its object header. The trailer is
        // at the end of the file, so search backwards for the marker.
        let pos = bytes
            .windows(b"startxref".len())
            .rposition(|w| w == b"startxref")
            .unwrap();
        let after = std::str::from_utf8(&bytes[pos + b"startxref".len()..])
            .unwrap()
            .trim();
        let startxref: usize = after.split('\n').next().unwrap().trim().parse().unwrap();
        assert_eq!(&bytes[startxref..startxref + 4], b"xref");
        let mut p = startxref + 4;
        while bytes[p] == b'\n' || bytes[p] == b'\r' {
            p += 1;
        }
        let mut q = p;
        while bytes[q].is_ascii_digit() || bytes[q] == b' ' {
            q += 1;
        }
        let header = std::str::from_utf8(&bytes[p..q]).unwrap();
        let mut fields = header.split_whitespace();
        let first_obj: usize = fields.next().unwrap().parse().unwrap();
        let obj_count: usize = fields.next().unwrap().parse().unwrap();
        assert_eq!(first_obj, 0);
        for i in 0..obj_count {
            let entry = std::str::from_utf8(&bytes[q + i * 20..q + (i + 1) * 20]).unwrap();
            let mut parts = entry.split_whitespace();
            let offset: u64 = parts.next().unwrap().parse().unwrap();
            let generation: u64 = parts.next().unwrap().parse().unwrap();
            let kind = parts.next().unwrap();
            if i == 0 {
                assert_eq!(kind, "f");
                assert_eq!(generation, 65535);
            } else {
                assert_eq!(kind, "n");
                let expected = format!("{i} 0 obj");
                let actual =
                    std::str::from_utf8(&bytes[offset as usize..offset as usize + expected.len()])
                        .unwrap();
                assert_eq!(actual, expected, "xref offset for object {i}");
            }
        }

        // Pagination: 150 rows cannot fit on one page, and every page footer
        // must agree on the total.
        let lossy = String::from_utf8_lossy(&bytes);
        let page_count = lossy.matches("/Type /Page /Parent").count();
        assert!(page_count >= 2, "expected multiple pages, got {page_count}");
        let contents = pdf_stream_contents(&bytes);
        assert_eq!(contents.len(), page_count);
        for (index, content) in contents.iter().enumerate() {
            assert!(
                content.contains(&format!("Page {} of {}", index + 1, page_count)),
                "page {} footer missing",
                index + 1
            );
        }
        let header = load_header(&session).unwrap();
        assert!(contents[0].contains("Relift Recovery Report"));
        assert!(contents[0].contains(&header.session_id));
        assert!(contents.iter().any(|c| c.contains("file_000.txt")));
        assert!(contents.iter().any(|c| c.contains("file_149.txt")));

        // Truncation: a limit records the cut and prints the notice.
        let limited = base.join("report-limited.pdf");
        let info2 = write_report(&session, ReportFormat::Pdf, &limited, 5).unwrap();
        assert_eq!(info2.candidates_listed, 5);
        assert!(info2.truncated);
        let bytes2 = std::fs::read(&limited).unwrap();
        let contents2 = pdf_stream_contents(&bytes2);
        assert!(
            contents2
                .iter()
                .any(|c| c.contains("List truncated at 5 candidates")),
            "truncation notice missing"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn reports_include_case_journal_and_flag_verification_failure() {
        let base = std::env::temp_dir().join(format!("relift-report-case-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let session = base.join("session");
        let identity = SourceIdentity {
            kind: SourceKind::Image,
            path: "test-volume://report-case-test.img".into(),
            device_id: None,
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 1,
            fingerprint: "f".repeat(64),
        };
        let mut s = Session::create(&session, identity, SessionOptions::default()).unwrap();
        let c = Candidate::new(
            "evidence.txt",
            10,
            "txt",
            DataLocation::resident(b"hi".to_vec()),
            RecoveryMethod::FatDirectory,
            Confidence::verified(90, "test"),
            "fat32",
        );
        CandidateSink::emit(&mut s, c).unwrap();
        s.finish(SessionStatus::Complete).unwrap();

        // Build a verified case journal with a note, a tag, and a decision.
        let candidate_id = crate::session::load_candidates(&session).unwrap()[0].id;
        let mut journal = CaseJournal::create(&session, "Examiner").unwrap();
        journal
            .note(
                &session,
                "Examiner",
                "Preserved the original before analysis",
            )
            .unwrap();
        journal.add_tag(&session, "Examiner", "photos").unwrap();
        journal
            .review(
                &session,
                "Examiner",
                candidate_id,
                "approved",
                "Structure and recovered bytes match the original",
            )
            .unwrap();

        // HTML report includes the journal content.
        let html = base.join("report.html");
        write_report(&session, ReportFormat::Html, &html, 0).unwrap();
        let html_text = std::fs::read_to_string(&html).unwrap();
        assert!(html_text.contains("Preserved the original before analysis"));
        assert!(html_text.contains("Examiner notes"));
        assert!(html_text.contains("photos"));
        assert!(html_text.contains("Structure and recovered bytes match"));

        // PDF report includes the journal content.
        let pdf = base.join("report.pdf");
        write_report(&session, ReportFormat::Pdf, &pdf, 0).unwrap();
        let pdf_bytes = std::fs::read(&pdf).unwrap();
        let contents = pdf_stream_contents(&pdf_bytes);
        assert!(
            contents
                .iter()
                .any(|c| c.contains("Preserved the original before analysis")),
            "PDF case journal note missing"
        );

        // A journal that exists but fails verification must be surfaced, not
        // silently dropped. Overwrite it with a malformed line.
        std::fs::write(session.join(CASE_JOURNAL_FILE), b"not-json\n").unwrap();
        let html2 = base.join("report-bad.html");
        write_report(&session, ReportFormat::Html, &html2, 0).unwrap();
        let html2_text = std::fs::read_to_string(&html2).unwrap();
        assert!(html2_text.contains("failed verification"));
        assert!(
            !html2_text.contains("Preserved the original before analysis"),
            "tampered journal content must not be presented as evidence"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn report_refuses_output_on_image_source_volume_before_creating_file() {
        let base =
            std::env::temp_dir().join(format!("relift-report-same-volume-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let image = base.join("source.img");
        std::fs::write(&image, b"evidence image").unwrap();
        let session = base.join("session");
        let mut s = Session::create(
            &session,
            SourceIdentity {
                kind: SourceKind::Image,
                path: "test-volume://report-test.img".into(),
                device_id: None,
                storage_id: None,
                backing_storage_ids: Vec::new(),
                size: 14,
                fingerprint: "c".repeat(64),
            },
            SessionOptions::default(),
        )
        .unwrap();
        s.finish(SessionStatus::Complete).unwrap();

        let mut header = load_header(&session).unwrap();
        header.source = FileSource::open(&image).unwrap().identity();
        crate::session::save_header_to(&session, &header).unwrap();
        let output = base.join("report.html");
        let error = write_report(&session, ReportFormat::Html, &output, 0).unwrap_err();

        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert!(error.to_string().contains("same storage volume"));
        assert!(!output.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn session_source_identity_uses_decoded_virtual_disk_media() {
        let base =
            std::env::temp_dir().join(format!("relift-report-vhd-identity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // A fixed VHD contains the decoded FAT32 bytes followed by a 512-byte
        // footer. Its container fingerprint differs from the media fingerprint
        // recorded during a scan, so reopening it as a raw file would mismatch.
        let mut bytes = relift_testkit::fat32_image().image().to_vec();
        let virtual_size = bytes.len() as u64;
        let mut footer = [0u8; 512];
        footer[0..8].copy_from_slice(b"conectix");
        footer[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        footer[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
        footer[28..32].copy_from_slice(b"test");
        footer[36..40].copy_from_slice(b"Wi2k");
        footer[40..48].copy_from_slice(&virtual_size.to_be_bytes());
        footer[48..56].copy_from_slice(&virtual_size.to_be_bytes());
        footer[60..64].copy_from_slice(&2u32.to_be_bytes());
        for (index, byte) in (1u8..=16).enumerate() {
            footer[68 + index] = byte;
        }
        let checksum = footer
            .iter()
            .enumerate()
            .filter(|(index, _)| !(64..68).contains(index))
            .fold(0u32, |sum, (_, byte)| sum.wrapping_add(*byte as u32));
        footer[64..68].copy_from_slice(&(!checksum).to_be_bytes());
        bytes.extend_from_slice(&footer);
        let image = base.join("evidence.vhd");
        std::fs::write(&image, bytes).unwrap();

        let expected = open_source(&image).unwrap().identity();
        let session = base.join("session");
        let mut session_writer = Session::create(
            &session,
            SourceIdentity {
                kind: SourceKind::Image,
                path: "test-volume://report-vhd.img".into(),
                device_id: None,
                storage_id: None,
                backing_storage_ids: Vec::new(),
                size: expected.size,
                fingerprint: "c".repeat(64),
            },
            SessionOptions::default(),
        )
        .unwrap();
        session_writer.finish(SessionStatus::Complete).unwrap();
        let mut header = load_header(&session).unwrap();
        header.source = expected.clone();
        crate::session::save_header_to(&session, &header).unwrap();

        let resolved = session_source_identity(&session).unwrap();
        assert_eq!(resolved.fingerprint, expected.fingerprint);
        assert_eq!(resolved.size, virtual_size);
        let _ = std::fs::remove_dir_all(&base);
    }
}
