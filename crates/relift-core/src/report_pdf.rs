//! Minimal PDF 1.4 writer for recovery reports.
//!
//! The report is a print-ready, self-contained evidence description: title,
//! session metadata, source identity, filesystem summary, warnings, and a
//! paginated candidate table with repeating headers and page footers. It uses
//! the base-14 Helvetica/Helvetica-Bold fonts with WinAnsiEncoding, so no font
//! embedding is required and every PDF viewer can render it.
//!
//! Text beyond WinAnsi (for example CJK file names) is replaced with `?` —
//! the JSON/HTML/CSV reports remain the authoritative Unicode records. Page
//! content streams are zlib-compressed (`/FlateDecode`).
//!
//! The document is assembled in memory (compressed page streams) because the
//! cross-reference table needs final object offsets; report sizes are bounded
//! by the candidate limit and typical row counts.

use std::fs::File;
use std::io::{BufWriter, Write};

use crate::error::{Error, Result};
use crate::report::CaseJournalView;
use crate::session::{CandidateReader, SessionHeader};
use crate::util::human_bytes;
use crate::VERSION;

/// A4 page size in PostScript points.
const PAGE_W: f64 = 595.28;
const PAGE_H: f64 = 841.89;
const MARGIN: f64 = 42.0;
const TOP: f64 = 48.0;
/// Lowest y (from top) a body line may occupy; below this a new page starts.
const BOTTOM_LIMIT: f64 = PAGE_H - 56.0;
/// Footer baseline (from top).
const FOOTER_Y: f64 = PAGE_H - 30.0;

/// Candidate-table column layout: (label, width). Widths sum to the A4 text
/// column (595.28 - 2 * 42 = 511.28 pt).
const CANDIDATE_COLS: [(&str, f64); 8] = [
    ("ID", 34.0),
    ("Name", 118.0),
    ("Original path", 122.0),
    ("Size", 48.0),
    ("Format", 42.0),
    ("Method", 58.0),
    ("Confidence", 55.0),
    ("State", 34.0),
];
const ROW_H: f64 = 10.0;
const ROW_FONT: f64 = 7.5;

/// One buffered page of content-stream operators. All y coordinates are
/// measured from the top of the page and converted on output.
#[derive(Debug, Default)]
struct Page {
    ops: Vec<u8>,
}

impl Page {
    fn text(&mut self, x: f64, y_from_top: f64, size: f64, bold: bool, s: &str) {
        let font = if bold { "/F2" } else { "/F1" };
        let pdf_y = PAGE_H - y_from_top;
        let line = format!(
            "BT {font} {size:.2} Tf 1 0 0 1 {x:.2} {pdf_y:.2} Tm ({}) Tj ET\n",
            pdf_string(s)
        );
        self.ops.extend_from_slice(line.as_bytes());
    }

    /// Horizontal rule: a thin filled rectangle. The graphics state is saved
    /// so the grey fill does not leak into later text.
    fn rule(&mut self, x1: f64, x2: f64, y_from_top: f64, gray: f64) {
        let y = PAGE_H - y_from_top - 0.5;
        let line = format!(
            "q {gray:.3} {gray:.3} {gray:.3} rg {:.2} {:.2} {:.2} 0.5 re f Q\n",
            x1,
            y,
            x2 - x1
        );
        self.ops.extend_from_slice(line.as_bytes());
    }
}

/// Buffered multi-page document under construction.
#[derive(Debug, Default)]
struct PdfDoc {
    pages: Vec<Page>,
}

impl PdfDoc {
    fn new() -> Self {
        Self {
            pages: vec![Page::default()],
        }
    }

    fn page(&mut self) -> &mut Page {
        self.pages.last_mut().expect("a page always exists")
    }

    fn new_page(&mut self) {
        self.pages.push(Page::default());
    }
}

/// Escape and encode `text` as a PDF literal string body (WinAnsiEncoding).
/// Control characters become spaces; characters outside WinAnsi become `?`.
/// Backslash, parentheses, and bytes >= 0x80 use PDF escapes.
fn pdf_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => out.push(' '),
            c if (c as u32) < 0x80 => out.push(c),
            // WinAnsiEncoding print characters in the 0x80-0x9F range.
            '\u{20AC}' => out.push_str("\\200"), // €
            '\u{201A}' => out.push_str("\\202"), // ‚
            '\u{0192}' => out.push_str("\\203"), // ƒ
            '\u{201E}' => out.push_str("\\204"), // „
            '\u{2026}' => out.push_str("\\205"), // …
            '\u{2020}' => out.push_str("\\206"), // †
            '\u{2021}' => out.push_str("\\207"), // ‡
            '\u{02C6}' => out.push_str("\\210"), // ˆ
            '\u{2030}' => out.push_str("\\211"), // ‰
            '\u{0160}' => out.push_str("\\212"), // Š
            '\u{2039}' => out.push_str("\\213"), // ‹
            '\u{0152}' => out.push_str("\\214"), // Œ
            '\u{017D}' => out.push_str("\\216"), // Ž
            '\u{2018}' => out.push_str("\\221"), // '
            '\u{2019}' => out.push_str("\\222"), // '
            '\u{201C}' => out.push_str("\\223"), // "
            '\u{201D}' => out.push_str("\\224"), // "
            '\u{2022}' => out.push_str("\\225"), // •
            '\u{2013}' => out.push_str("\\226"), // –
            '\u{2014}' => out.push_str("\\227"), // —
            '\u{02DC}' => out.push_str("\\230"), // ˜
            '\u{2122}' => out.push_str("\\231"), // ™
            '\u{0161}' => out.push_str("\\232"), // š
            '\u{203A}' => out.push_str("\\233"), // ›
            '\u{0153}' => out.push_str("\\234"), // œ
            '\u{017E}' => out.push_str("\\236"), // ž
            '\u{0178}' => out.push_str("\\237"), // Ÿ
            // Latin-1 Supplement: byte values identical to WinAnsiEncoding.
            c if (c as u32) >= 0xA0 && (c as u32) <= 0xFF => {
                out.push('\\');
                out.push_str(&format!("{:03o}", c as u32));
            }
            _ => out.push('?'),
        }
    }
    out
}

/// Truncate `text` to at most `max_chars` characters, marking the cut with
/// `~`. Widths are approximate (Helvetica averages ~0.5 em per character),
/// which is sufficient to keep table columns inside the page.
fn truncate_to_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('~');
    out
}

/// Approximate characters that fit in a column at the given font size.
fn col_chars(width: f64, font_size: f64) -> usize {
    (((width - 2.0) / (0.5 * font_size)).floor() as usize).max(1)
}

/// Convert an ISO-8601 timestamp to a PDF date string (`D:YYYYMMDDHHmmSSZ`).
/// Returns `None` when the input does not carry at least 14 timestamp digits.
/// A trailing `Z` is kept; numeric offsets and fractional seconds are dropped.
fn pdf_creation_date(iso: &str) -> Option<String> {
    let mut out = String::from("D:");
    let mut digits = 0usize;
    for c in iso.trim().chars() {
        if c.is_ascii_digit() {
            if digits < 14 {
                out.push(c);
                digits += 1;
            }
        } else if digits == 14 {
            if c == 'Z' {
                out.push('Z');
            }
            return Some(out);
        }
        // Separators before the 14th digit are skipped.
    }
    if digits == 14 {
        return Some(out);
    }
    None
}

fn zlib_compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data)?;
    encoder.finish().map_err(Error::PlainIo)
}

/// Writer wrapper that tracks the current byte position for xref offsets.
struct Counted<W: Write> {
    inner: W,
    pos: u64,
}

impl<W: Write> Write for Counted<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.pos += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Assemble buffered pages into a complete PDF document on `w`. Footers carry
/// the final page count, so they are appended here.
fn assemble_pdf(
    pages: Vec<Page>,
    w: &mut Counted<&mut BufWriter<File>>,
    title: &str,
    creation_date: Option<&str>,
    generated: &str,
) -> Result<()> {
    let mut pages = pages;
    if pages.is_empty() {
        pages.push(Page::default());
    }
    let page_count = pages.len();

    for (index, page) in pages.iter_mut().enumerate() {
        page.text(
            MARGIN,
            FOOTER_Y,
            7.0,
            false,
            &format!("Page {} of {}", index + 1, page_count),
        );
        page.text(
            170.0,
            FOOTER_Y,
            7.0,
            false,
            &format!(
                "Relift {VERSION} - generated {generated} - evidence description; not a certified chain of custody"
            ),
        );
    }

    let total_objects = 5 + page_count * 2;
    writeln!(w, "%PDF-1.4")?;
    // Binary comment marking the file as 8-bit clean.
    w.write_all(&[0x25, 0xE2, 0xE3, 0xCF, 0xD3, 0x0A])?;

    let mut offsets: Vec<u64> = Vec::with_capacity(total_objects);

    // Object 1: catalog.
    offsets.push(w.pos);
    write!(w, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")?;

    // Object 2: page tree.
    offsets.push(w.pos);
    let kids: Vec<String> = (0..page_count)
        .map(|i| format!("{} 0 R", 6 + 2 * i))
        .collect();
    write!(
        w,
        "2 0 obj\n<< /Type /Pages /Kids [{}] /Count {} >>\nendobj\n",
        kids.join(" "),
        page_count
    )?;

    // Objects 3-4: base-14 fonts.
    offsets.push(w.pos);
    write!(
        w,
        "3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n"
    )?;
    offsets.push(w.pos);
    write!(
        w,
        "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n"
    )?;

    // Object 5: document information.
    offsets.push(w.pos);
    match creation_date {
        Some(date) => write!(
            w,
            "5 0 obj\n<< /Title ({}) /Producer (Relift {}) /CreationDate ({}) >>\nendobj\n",
            pdf_string(title),
            pdf_string(VERSION),
            pdf_string(date)
        )?,
        None => write!(
            w,
            "5 0 obj\n<< /Title ({}) /Producer (Relift {}) >>\nendobj\n",
            pdf_string(title),
            pdf_string(VERSION)
        )?,
    }

    // Page and content-stream objects.
    for (index, page) in pages.iter().enumerate() {
        let compressed = zlib_compress(&page.ops)?;
        let page_obj = 6 + 2 * index;
        let content_obj = page_obj + 1;
        offsets.push(w.pos);
        write!(
            w,
            "{page_obj} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] \
             /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_obj} 0 R >>\nendobj\n"
        )?;
        offsets.push(w.pos);
        write!(
            w,
            "{content_obj} 0 obj\n<< /Length {} /Filter /FlateDecode >>\nstream\n",
            compressed.len()
        )?;
        w.write_all(&compressed)?;
        write!(w, "\nendstream\nendobj\n")?;
    }

    // Cross-reference table. Each entry is exactly 20 bytes.
    let startxref = w.pos;
    write!(w, "xref\n0 {}\n", total_objects + 1)?;
    writeln!(w, "{:010} 65535 f ", 0u64)?;
    for offset in &offsets {
        writeln!(w, "{:010} 00000 n ", offset)?;
    }
    write!(
        w,
        "trailer\n<< /Size {} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{}\n%%EOF\n",
        total_objects + 1,
        startxref
    )?;
    Ok(())
}

/// Section heading with a rule underneath; advances `y`.
fn heading(doc: &mut PdfDoc, y: &mut f64, title: &str) {
    doc.page().text(MARGIN, *y, 11.0, true, title);
    *y += 5.0;
    doc.page().rule(MARGIN, PAGE_W - MARGIN, *y, 0.55);
    *y += 13.0;
}

/// Key/value line; advances `y`.
fn kv(doc: &mut PdfDoc, y: &mut f64, key: &str, value: &str) {
    doc.page().text(MARGIN + 4.0, *y, 8.5, false, key);
    doc.page().text(MARGIN + 130.0, *y, 8.5, false, value);
    *y += 11.0;
}

/// Render the candidates-table header row at the current `y`; advances `y`.
fn candidate_table_header(doc: &mut PdfDoc, y: &mut f64) {
    let mut x = MARGIN;
    for (label, width) in CANDIDATE_COLS {
        doc.page().text(x, *y, ROW_FONT, true, label);
        x += width;
    }
    *y += 3.0;
    doc.page().rule(MARGIN, PAGE_W - MARGIN, *y, 0.55);
    *y += ROW_H - 2.0;
}

/// Render one candidate row at the current `y`; advances `y`.
fn candidate_row(doc: &mut PdfDoc, y: &mut f64, row: &[String]) {
    let mut x = MARGIN;
    for ((_, width), value) in CANDIDATE_COLS.iter().zip(row) {
        let chars = col_chars(*width, ROW_FONT);
        doc.page()
            .text(x, *y, ROW_FONT, false, &truncate_to_chars(value, chars));
        x += width;
    }
    *y += ROW_H;
}

/// Build the report text for one candidate row.
fn candidate_row_fields(c: &crate::candidate::Candidate) -> Vec<String> {
    vec![
        c.id.to_string(),
        c.name.clone(),
        c.display_path(),
        human_bytes(c.size),
        c.format.clone(),
        c.method.as_str().to_string(),
        format!("{} ({})", c.confidence.label.as_str(), c.confidence.score),
        c.state.as_str().to_string(),
    ]
}

/// Render the case-journal section of the PDF report. A missing journal is
/// omitted; a journal that exists but failed verification is surfaced as a
/// warning line rather than dropped. Page breaks are handled per line.
fn pdf_case_journal_section(doc: &mut PdfDoc, y: &mut f64, case_view: &CaseJournalView) {
    let lines: Vec<String> = match case_view {
        CaseJournalView::Absent => return,
        CaseJournalView::Failed(error) => {
            vec![format!(
                "WARNING: a case journal exists but failed verification: {error}"
            )]
        }
        CaseJournalView::Present(journal) => {
            let mut lines = vec![format!(
                "Append-only SHA-256-linked journal; tamper-evident, not a certified chain \
                 of custody. Head {} ({} events).",
                journal.head_hash(),
                journal.events.len()
            )];
            let tags: Vec<String> = journal.tags().into_iter().collect();
            if !tags.is_empty() {
                lines.push(format!("Tags: {}", tags.join(", ")));
            }
            for note in journal.notes() {
                lines.push(format!(
                    "Note [{}] {}: {}",
                    note.timestamp, note.actor, note.summary
                ));
            }
            for (id, review) in journal.decisions() {
                lines.push(format!(
                    "Review candidate {id}: {} [{}] {}",
                    review.decision, review.timestamp, review.rationale
                ));
            }
            lines
        }
    };

    heading(doc, y, "Case journal");
    for line in lines {
        if *y + 11.0 > BOTTOM_LIMIT {
            doc.new_page();
            *y = TOP;
            heading(doc, y, "Case journal (cont.)");
        }
        doc.page()
            .text(MARGIN + 4.0, *y, 8.0, false, &truncate_to_chars(&line, 120));
        *y += 10.0;
    }
    *y += 6.0;
}

/// Write the PDF report. Streams candidates from `reader`, honouring `limit`,
/// and records how many were listed in `listed` / whether `truncated`.
pub(crate) fn write_pdf_report(
    w: &mut BufWriter<File>,
    header: &SessionHeader,
    reader: &mut CandidateReader,
    limit: usize,
    generated: &str,
    listed: &mut u64,
    truncated: &mut bool,
    case_view: &CaseJournalView,
) -> Result<()> {
    let mut doc = PdfDoc::new();
    let mut y = TOP;

    // ---- Title block ----
    doc.page()
        .text(MARGIN, y, 16.0, true, "Relift Recovery Report");
    y += 18.0;
    doc.page().text(
        MARGIN,
        y,
        9.0,
        false,
        &format!("Session {}", header.session_id),
    );
    y += 12.0;
    doc.page().text(
        MARGIN,
        y,
        9.0,
        false,
        &format!("Generated {generated}  |  Relift {VERSION}  |  offline, no telemetry"),
    );
    y += 8.0;
    doc.page().rule(MARGIN, PAGE_W - MARGIN, y, 0.55);
    y += 18.0;

    // ---- Summary ----
    heading(&mut doc, &mut y, "Summary");
    kv(
        &mut doc,
        &mut y,
        "Candidates",
        &header.summary.candidates.to_string(),
    );
    kv(
        &mut doc,
        &mut y,
        "Deleted entries",
        &header.summary.deleted.to_string(),
    );
    kv(
        &mut doc,
        &mut y,
        "With content",
        &header.summary.with_content.to_string(),
    );
    kv(
        &mut doc,
        &mut y,
        "Metadata only",
        &header.summary.metadata_only.to_string(),
    );
    kv(
        &mut doc,
        &mut y,
        "Status",
        &format!("{:?}", header.status).to_ascii_lowercase(),
    );
    y += 6.0;

    // ---- Source ----
    heading(&mut doc, &mut y, "Source");
    kv(
        &mut doc,
        &mut y,
        "Path",
        &truncate_to_chars(&header.source.path, 90),
    );
    kv(
        &mut doc,
        &mut y,
        "Kind",
        &format!("{:?}", header.source.kind),
    );
    kv(
        &mut doc,
        &mut y,
        "Size",
        &format!(
            "{} ({} bytes)",
            human_bytes(header.source.size),
            header.source.size
        ),
    );
    kv(
        &mut doc,
        &mut y,
        "Fingerprint",
        &truncate_to_chars(&header.source.fingerprint, 80),
    );
    kv(&mut doc, &mut y, "Created", &header.created);
    kv(
        &mut doc,
        &mut y,
        "Finished",
        header.finished.as_deref().unwrap_or("-"),
    );
    y += 6.0;

    // ---- Filesystems ----
    if !header.filesystems.is_empty() {
        heading(&mut doc, &mut y, "Filesystems");
        for fs in &header.filesystems {
            if y + 22.0 > BOTTOM_LIMIT {
                doc.new_page();
                y = TOP;
            }
            let scan = fs.scan.as_ref();
            let line = format!(
                "vol {} @ {:#x}: {} {}  deleted {}  live {}  emitted {}  carved {}",
                fs.volume_index,
                fs.offset,
                fs.kind.as_deref().unwrap_or("unknown"),
                fs.label.as_deref().unwrap_or(""),
                scan.map(|s| s.deleted_entries).unwrap_or(0),
                scan.map(|s| s.live_entries).unwrap_or(0),
                scan.map(|s| s.emitted).unwrap_or(0),
                fs.carving.as_ref().map(|c| c.emitted).unwrap_or(0),
            );
            doc.page()
                .text(MARGIN + 4.0, y, 8.5, false, &truncate_to_chars(&line, 118));
            y += 11.0;
        }
        y += 6.0;
    }

    // ---- Warnings ----
    if !header.warnings.is_empty() {
        heading(&mut doc, &mut y, "Warnings");
        for warning in &header.warnings {
            if y + 11.0 > BOTTOM_LIMIT {
                doc.new_page();
                y = TOP;
            }
            doc.page().text(
                MARGIN + 4.0,
                y,
                8.0,
                false,
                &truncate_to_chars(warning, 120),
            );
            y += 10.0;
        }
        y += 6.0;
    }

    // ---- Case journal ----
    pdf_case_journal_section(&mut doc, &mut y, case_view);

    // ---- Candidates ----
    if y + 40.0 > BOTTOM_LIMIT {
        doc.new_page();
        y = TOP;
    }
    heading(&mut doc, &mut y, "Candidates");
    doc.page().text(
        MARGIN + 4.0,
        y,
        7.5,
        false,
        "Confidence is a named evidence score, not a calibrated probability. A carved item is structurally validated content, not a filesystem entry.",
    );
    y += 12.0;
    candidate_table_header(&mut doc, &mut y);

    while let Some(c) = reader.next_candidate() {
        let c = c?;
        if limit > 0 && *listed >= limit as u64 {
            *truncated = true;
            break;
        }
        if y + ROW_H > BOTTOM_LIMIT {
            doc.new_page();
            y = TOP;
            candidate_table_header(&mut doc, &mut y);
        }
        let row = candidate_row_fields(&c);
        candidate_row(&mut doc, &mut y, &row);
        *listed += 1;
    }

    if *truncated {
        doc.page().text(
            MARGIN + 4.0,
            y + 4.0,
            8.0,
            false,
            &format!(
                "List truncated at {listed} candidates. Generate JSON/CSV or raise the limit for the full list."
            ),
        );
    }

    let title = format!("Relift recovery report - {}", header.session_id);
    let mut counted = Counted { inner: w, pos: 0 };
    assemble_pdf(
        doc.pages,
        &mut counted,
        &title,
        pdf_creation_date(generated).as_deref(),
        generated,
    )?;
    counted.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdf_string_escapes_and_encodes() {
        assert_eq!(pdf_string("plain"), "plain");
        assert_eq!(pdf_string("a(b)c\\d"), "a\\(b\\)c\\\\d");
        assert_eq!(pdf_string("tab\there"), "tab here");
        // Latin-1 range uses octal escapes.
        assert_eq!(pdf_string("\u{e9}"), "\\351"); // é
                                                   // WinAnsi print characters.
        assert_eq!(pdf_string("\u{20AC}"), "\\200"); // €
        assert_eq!(pdf_string("\u{2026}"), "\\205"); // …
                                                     // Non-WinAnsi characters become '?'.
        assert_eq!(pdf_string("\u{4F60}"), "?"); // 你
    }

    #[test]
    fn truncate_marks_cut() {
        assert_eq!(truncate_to_chars("abc", 5), "abc");
        assert_eq!(truncate_to_chars("abcdef", 4), "abc~");
        assert_eq!(col_chars(118.0, ROW_FONT), 30);
    }

    #[test]
    fn pdf_creation_date_formats_iso() {
        assert_eq!(
            pdf_creation_date("2026-12-26T14:32:00Z"),
            Some("D:20261226143200Z".to_string())
        );
        assert_eq!(
            pdf_creation_date("2026-12-26T14:32:00+02:00"),
            Some("D:20261226143200".to_string())
        );
        assert_eq!(pdf_creation_date("not-a-date"), None);
    }

    #[test]
    fn zlib_round_trips() {
        let data = b"relift report content ".repeat(100);
        let compressed = zlib_compress(&data).unwrap();
        use std::io::Read;
        let mut decoder = flate2::read::ZlibDecoder::new(compressed.as_slice());
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).unwrap();
        assert_eq!(out, data);
    }
}
