//! Conservative PDF (ISO 32000) structural validation.
//!
//! Signature carving must not accept a `%PDF-` header followed by unrelated
//! bytes that merely contain the words `xref` or `startxref`. This module
//! verifies the file the way a reader does: parse the trailing `startxref`
//! offset, decode the referenced classic cross-reference table or
//! cross-reference stream, follow `/Prev` incremental-revision links, require
//! a valid trailer `/Size`, and check that every in-use object offset points
//! at a matching `N G obj` header inside the file. Cross-reference streams are
//! decoded for the common FlateDecode + predictor cases; unsupported filters
//! or structurally inconsistent tables fail closed.
//!
//! The parser is read-only and bounded. Every allocation and scan is capped so
//! corrupt lengths cannot exhaust memory or loop forever.

use std::collections::HashSet;
use std::io::Read as _;

use crate::source::ReadOnlySource;

/// Maximum logical PDF size accepted by the validator.
pub(crate) const MAX_PDF_SIZE: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum number of `%%EOF` markers examined while looking for the last
/// structurally valid incremental revision.
const MAX_EOF_PROBES: usize = 32;
/// Maximum number of cross-reference sections followed through `/Prev` and
/// `/XRefStm` links.
const MAX_XREF_SECTIONS: usize = 64;
/// Maximum total cross-reference entries across one validation.
const MAX_XREF_ENTRIES: u64 = 1_000_000;
/// Maximum accepted trailer `/Size` value (guards arithmetic, not allocation).
const MAX_XREF_OBJECTS: u64 = 10_000_000;
/// Window used to parse a dictionary (trailer or cross-reference stream).
const MAX_DICT_WINDOW: u64 = 256 * 1024;
/// Maximum compressed cross-reference stream bytes read into memory.
const MAX_XREF_COMPRESSED: u64 = 16 * 1024 * 1024;
/// Maximum decoded cross-reference stream size.
const MAX_XREF_DECODED: u64 = 32 * 1024 * 1024;
/// Maximum dictionary/array nesting depth.
const MAX_DICT_DEPTH: usize = 32;
/// Maximum values parsed from one dictionary window.
const MAX_DICT_ITEMS: usize = 8192;
/// Maximum length of a PDF name we retain.
const MAX_NAME_LEN: usize = 512;
/// Window scanned backwards from `%%EOF` for the `startxref` keyword.
const STARTXREF_LOOKBACK: u64 = 1024;

/// Result of a successful structural validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PdfStructureInfo {
    /// Exact file length from the header through the final validated
    /// `%%EOF` and its trailing CR/LF bytes.
    pub(crate) length: u64,
    /// Number of in-use object offsets verified across the xref chain.
    pub(crate) objects_verified: u64,
    /// Number of incremental/xref sections validated.
    pub(crate) sections: u32,
}

/// Validate the PDF starting at `start` inside `[start, limit)`.
///
/// Returns the last structurally valid revision's exact extent and simple
/// structural counts. Anything malformed, truncated, shifted, or unsupported
/// fails closed (`None`).
pub(crate) fn validate_pdf_file(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
) -> Option<PdfStructureInfo> {
    if limit.saturating_sub(start) < 64 {
        return None;
    }
    let head = read_bounded(src, start, 8, limit)?;
    if head.len() != 8
        || !head.starts_with(b"%PDF-")
        || !head[5].is_ascii_digit()
        || head[6] != b'.'
        || !head[7].is_ascii_digit()
    {
        return None;
    }
    let max_end = limit.min(start.saturating_add(MAX_PDF_SIZE));
    if max_end.saturating_sub(start) < 64 {
        return None;
    }
    let mut search_from = start.saturating_add(8);
    let mut probes = 0usize;
    let mut best: Option<(u64, u64, u32)> = None;
    while probes < MAX_EOF_PROBES && search_from.saturating_add(5) <= max_end {
        let Some(eof_pos) = find_bytes_from(src, search_from, max_end, b"%%EOF") else {
            break;
        };
        probes += 1;
        search_from = eof_pos.saturating_add(5);
        // An appended revision's cross-reference section must live in the
        // appended region, after the previous valid revision. Without this
        // lower bound a later `%%EOF` could pair with the earlier revision's
        // xref (for example a duplicated tail) and swallow unrelated bytes.
        let previous_end = best.map(|(end, _, _)| end);
        if let Some((end, objects, sections)) =
            validate_eof_candidate(src, start, eof_pos, max_end, previous_end)
        {
            best = Some((end, objects, sections));
        }
    }
    let (end, objects_verified, sections) = best?;
    Some(PdfStructureInfo {
        length: end.checked_sub(start)?,
        objects_verified,
        sections,
    })
}

fn validate_eof_candidate(
    src: &dyn ReadOnlySource,
    start: u64,
    eof_pos: u64,
    limit: u64,
    previous_end: Option<u64>,
) -> Option<(u64, u64, u32)> {
    let file_end = eof_pos.checked_add(5)?;
    if file_end > limit {
        return None;
    }
    let xref_rel = parse_startxref_offset(src, start, eof_pos, file_end)?;
    if xref_rel >= file_end.checked_sub(start)? {
        return None;
    }
    let xref_abs = start.checked_add(xref_rel)?;
    if previous_end.is_some_and(|previous| xref_abs < previous) {
        return None;
    }
    let (objects_verified, sections) = validate_xref_chain(src, start, xref_rel, file_end)?;
    let end = trailing_eol_end(src, file_end, limit)?;
    Some((end, objects_verified, sections))
}

/// Extract the byte offset following the `startxref` keyword that immediately
/// precedes `%%EOF`.
fn parse_startxref_offset(
    src: &dyn ReadOnlySource,
    start: u64,
    eof_pos: u64,
    file_end: u64,
) -> Option<u64> {
    let window_start = eof_pos
        .saturating_sub(STARTXREF_LOOKBACK)
        .max(start)
        .min(eof_pos);
    let window = read_bounded(src, window_start, eof_pos - window_start, file_end)?;
    let idx = window
        .windows(b"startxref".len())
        .rposition(|w| w == b"startxref")?;
    if idx > 0 && window[idx - 1].is_ascii_alphanumeric() {
        return None;
    }
    let mut pos = idx + b"startxref".len();
    if pos >= window.len() || !is_pdf_ws(window[pos]) {
        return None;
    }
    while pos < window.len() && is_pdf_ws(window[pos]) {
        pos += 1;
    }
    if pos >= window.len() || !window[pos].is_ascii_digit() {
        return None;
    }
    let digit_start = pos;
    let mut value = 0u64;
    while pos < window.len() && window[pos].is_ascii_digit() {
        if pos - digit_start >= 20 {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(u64::from(window[pos] - b'0'))?;
        pos += 1;
    }
    if pos >= window.len() || !is_pdf_ws(window[pos]) {
        return None;
    }
    while pos < window.len() && is_pdf_ws(window[pos]) {
        pos += 1;
    }
    if pos != window.len() {
        return None;
    }
    Some(value)
}

/// In-use object reference decoded from one cross-reference section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PdfXrefInUse {
    pub(crate) number: u64,
    pub(crate) generation: u64,
    pub(crate) offset: u64,
}

/// Summary of one syntactically valid cross-reference section at an absolute
/// source offset (classic table or cross-reference stream).
#[derive(Debug, Clone)]
pub(crate) struct PdfXrefSection {
    pub(crate) in_use: Vec<PdfXrefInUse>,
}

/// Parse one cross-reference section at `abs` for the fragmented-carving
/// search. `abs` is an absolute source offset and `limit` is the absolute end
/// of the bytes available to the section. Relative offsets inside the section
/// are returned unchanged for the caller to match against assembled bytes.
pub(crate) fn parse_xref_section_at(
    src: &dyn ReadOnlySource,
    abs: u64,
    limit: u64,
) -> Option<PdfXrefSection> {
    let parsed = parse_xref_section_auto(src, 0, abs, limit)?;
    let in_use = parsed
        .entries
        .iter()
        .filter_map(|entry| match entry {
            XrefEntry::InUse {
                num,
                offset,
                generation,
            } => Some(PdfXrefInUse {
                number: *num,
                generation: *generation,
                offset: *offset,
            }),
            _ => None,
        })
        .collect();
    Some(PdfXrefSection { in_use })
}

/// Extract the `startxref` target preceding a `%%EOF` at `eof_pos`, confining
/// the backwards look to `[range_start, eof_pos)`.
pub(crate) fn tail_startxref_offset(
    src: &dyn ReadOnlySource,
    range_start: u64,
    eof_pos: u64,
) -> Option<u64> {
    if range_start >= eof_pos {
        return None;
    }
    parse_startxref_offset(src, range_start, eof_pos, eof_pos)
}

/// End of a `%%EOF`-terminated file including conventional trailing CR/LF.
pub(crate) fn trailing_eol_end(src: &dyn ReadOnlySource, mut pos: u64, limit: u64) -> Option<u64> {
    let mut buf = [0u8; 256];
    while pos < limit {
        let want = ((limit - pos) as usize).min(buf.len());
        let n = src.read_at(pos, &mut buf[..want]).ok()?;
        if n == 0 {
            break;
        }
        let mut i = 0usize;
        while i < n && (buf[i] == b'\r' || buf[i] == b'\n') {
            i += 1;
        }
        pos += i as u64;
        if i < n {
            break;
        }
    }
    Some(pos)
}

/// One entry decoded from a classic xref table or xref stream.
enum XrefEntry {
    InUse {
        num: u64,
        offset: u64,
        generation: u64,
    },
    Compressed {
        num: u64,
        object_stream: u64,
    },
    Free {
        num: u64,
    },
}

impl XrefEntry {
    fn object_number(&self) -> u64 {
        match self {
            Self::InUse { num, .. } | Self::Compressed { num, .. } | Self::Free { num } => *num,
        }
    }
}

struct ParsedXref {
    entries: Vec<XrefEntry>,
    size: u64,
    prev: Option<u64>,
    xref_stm: Option<u64>,
}

struct SectionRequest {
    rel: u64,
    must_be_stream: bool,
    follow_prev: bool,
}

fn validate_xref_chain(
    src: &dyn ReadOnlySource,
    start: u64,
    initial_rel: u64,
    file_end: u64,
) -> Option<(u64, u32)> {
    let file_len = file_end.checked_sub(start)?;
    let mut pending = vec![SectionRequest {
        rel: initial_rel,
        must_be_stream: false,
        follow_prev: true,
    }];
    let mut seen = HashSet::new();
    let mut sections = 0u32;
    let mut total_entries = 0u64;
    let mut objects_verified = 0u64;
    let mut in_use_numbers = HashSet::new();
    let mut compressed = Vec::new();

    while let Some(request) = pending.pop() {
        if request.rel >= file_len {
            return None;
        }
        if !seen.insert(request.rel) {
            return None;
        }
        if seen.len() > MAX_XREF_SECTIONS {
            return None;
        }
        sections = sections.checked_add(1)?;
        let section = if request.must_be_stream {
            parse_xref_stream_at(src, start, request.rel, file_end)?
        } else {
            parse_xref_section_auto(src, start, request.rel, file_end)?
        };
        total_entries = total_entries.checked_add(section.entries.len() as u64)?;
        if total_entries > MAX_XREF_ENTRIES {
            return None;
        }
        for entry in &section.entries {
            if entry.object_number() >= section.size {
                return None;
            }
            match entry {
                XrefEntry::InUse {
                    num,
                    offset,
                    generation,
                } => {
                    if *offset >= file_len
                        || !verify_object_header(src, start, *offset, *num, *generation, file_end)
                    {
                        return None;
                    }
                    in_use_numbers.insert(*num);
                    objects_verified = objects_verified.checked_add(1)?;
                }
                XrefEntry::Compressed { num, object_stream } => {
                    if *object_stream >= section.size {
                        return None;
                    }
                    compressed.push((*num, *object_stream));
                }
                XrefEntry::Free { .. } => {}
            }
        }
        // Entries in an incremental update supersede older definitions, but
        // every referenced object offset is still checked above; both copies
        // physically exist in an append-only file.
        if request.follow_prev {
            if let Some(prev) = section.prev {
                if prev >= request.rel || prev >= file_len {
                    return None;
                }
                pending.push(SectionRequest {
                    rel: prev,
                    must_be_stream: false,
                    follow_prev: true,
                });
            }
            if let Some(stm) = section.xref_stm {
                if stm >= file_len {
                    return None;
                }
                pending.push(SectionRequest {
                    rel: stm,
                    must_be_stream: true,
                    follow_prev: false,
                });
            }
        }
    }
    if objects_verified == 0 {
        return None;
    }
    for (_, object_stream) in compressed {
        if !in_use_numbers.contains(&object_stream) {
            return None;
        }
    }
    Some((objects_verified, sections))
}

fn parse_xref_section_auto(
    src: &dyn ReadOnlySource,
    start: u64,
    rel: u64,
    file_end: u64,
) -> Option<ParsedXref> {
    let abs = start.checked_add(rel)?;
    if abs >= file_end {
        return None;
    }
    let peek = read_bounded(src, abs, 4.min(file_end - abs), file_end)?;
    if peek.starts_with(b"xref") {
        parse_classic_xref(src, abs, file_end)
    } else {
        parse_xref_stream_at(src, start, rel, file_end)
    }
}

/// Small buffered reader over source bytes used by the xref table parser.
struct SrcCursor<'a> {
    src: &'a dyn ReadOnlySource,
    pos: u64,
    limit: u64,
    buf: Vec<u8>,
    buf_start: u64,
    buf_len: usize,
}

impl<'a> SrcCursor<'a> {
    fn new(src: &'a dyn ReadOnlySource, pos: u64, limit: u64) -> Self {
        Self {
            src,
            pos,
            limit,
            buf: vec![0u8; 16 * 1024],
            buf_start: 0,
            buf_len: 0,
        }
    }

    fn fill(&mut self) -> bool {
        if self.pos < self.buf_start.saturating_add(self.buf_len as u64) {
            return true;
        }
        if self.pos >= self.limit || self.buf.is_empty() {
            return false;
        }
        let want = ((self.limit - self.pos) as usize).min(self.buf.len());
        match self.src.read_at(self.pos, &mut self.buf[..want]) {
            Ok(n) if n > 0 => {
                self.buf_start = self.pos;
                self.buf_len = n;
                true
            }
            _ => false,
        }
    }

    fn peek(&mut self) -> Option<u8> {
        if !self.fill() {
            return None;
        }
        let index = (self.pos - self.buf_start) as usize;
        self.buf.get(index).copied()
    }

    fn bump(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn read_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.bump();
        Some(b)
    }

    fn skip_ws(&mut self) -> usize {
        let mut count = 0usize;
        while let Some(b) = self.peek() {
            if is_pdf_ws(b) {
                self.bump();
                count += 1;
            } else {
                break;
            }
        }
        count
    }

    fn consume_keyword(&mut self, keyword: &[u8]) -> bool {
        let saved = self.pos;
        for &expect in keyword {
            match self.peek() {
                Some(b) if b == expect => self.bump(),
                _ => {
                    self.pos = saved;
                    return false;
                }
            }
        }
        true
    }

    fn read_uint(&mut self, max_digits: usize) -> Option<u64> {
        let mut value = 0u64;
        let mut digits = 0usize;
        while let Some(b) = self.peek() {
            if !b.is_ascii_digit() {
                break;
            }
            if digits >= max_digits {
                return None;
            }
            value = value.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
            self.bump();
            digits += 1;
        }
        (digits > 0).then_some(value)
    }
}

fn parse_classic_xref(src: &dyn ReadOnlySource, abs: u64, file_end: u64) -> Option<ParsedXref> {
    let mut cur = SrcCursor::new(src, abs, file_end);
    if !cur.consume_keyword(b"xref") {
        return None;
    }
    if cur.skip_ws() == 0 {
        return None;
    }
    let mut entries = Vec::new();
    let mut max_subsection_end = 0u64;
    loop {
        match cur.peek()? {
            b't' => {
                if !cur.consume_keyword(b"trailer") {
                    return None;
                }
                if cur.skip_ws() == 0 {
                    return None;
                }
                break;
            }
            b if b.is_ascii_digit() => {
                let first = cur.read_uint(20)?;
                if cur.skip_ws() == 0 {
                    return None;
                }
                let count = cur.read_uint(20)?;
                if cur.skip_ws() == 0 {
                    return None;
                }
                if count > MAX_XREF_ENTRIES {
                    return None;
                }
                let end = first.checked_add(count)?;
                if end > MAX_XREF_OBJECTS {
                    return None;
                }
                max_subsection_end = max_subsection_end.max(end);
                if entries.len() as u64 + count > MAX_XREF_ENTRIES {
                    return None;
                }
                for index in 0..count {
                    let offset = cur.read_uint(20)?;
                    if cur.skip_ws() == 0 {
                        return None;
                    }
                    let generation = cur.read_uint(10)?;
                    if cur.skip_ws() == 0 {
                        return None;
                    }
                    let flag = cur.read_byte()?;
                    if flag != b'n' && flag != b'f' {
                        return None;
                    }
                    if cur.skip_ws() == 0 {
                        return None;
                    }
                    let num = first.checked_add(index)?;
                    if flag == b'n' {
                        if generation > 65535 {
                            return None;
                        }
                        entries.push(XrefEntry::InUse {
                            num,
                            offset,
                            generation,
                        });
                    } else {
                        entries.push(XrefEntry::Free { num });
                    }
                }
            }
            _ => return None,
        }
    }
    let dict_start = cur.pos;
    let window_len = file_end.checked_sub(dict_start)?.min(MAX_DICT_WINDOW);
    let window = read_bounded(src, dict_start, window_len, file_end)?;
    let (dict, _) = parse_dict_window(&window)?;
    let size = required_size(&dict)?;
    if max_subsection_end > size {
        return None;
    }
    for entry in &entries {
        if entry.object_number() >= size {
            return None;
        }
    }
    let prev = optional_nonneg_int(&dict, "Prev")?;
    let xref_stm = optional_nonneg_int(&dict, "XRefStm")?;
    Some(ParsedXref {
        entries,
        size,
        prev,
        xref_stm,
    })
}

fn parse_xref_stream_at(
    src: &dyn ReadOnlySource,
    start: u64,
    rel: u64,
    file_end: u64,
) -> Option<ParsedXref> {
    let abs = start.checked_add(rel)?;
    if abs >= file_end {
        return None;
    }
    let mut cur = SrcCursor::new(src, abs, file_end);
    // The xref stream is an indirect object; object headers start with a
    // decimal object number, so a classic table never gets here.
    let _object_number = cur.read_uint(20)?;
    if cur.skip_ws() == 0 {
        return None;
    }
    let _generation = cur.read_uint(10)?;
    if cur.skip_ws() == 0 {
        return None;
    }
    if !cur.consume_keyword(b"obj") {
        return None;
    }
    match cur.peek() {
        Some(b) if is_pdf_ws(b) || is_pdf_delim(b) => {}
        _ => return None,
    }
    if cur.skip_ws() == 0 {
        return None;
    }
    let dict_start = cur.pos;
    let window_len = file_end.checked_sub(dict_start)?.min(MAX_DICT_WINDOW);
    let window = read_bounded(src, dict_start, window_len, file_end)?;
    let (dict, consumed) = parse_dict_window(&window)?;
    let after_dict = dict_start.checked_add(consumed as u64)?;
    if after_dict > file_end {
        return None;
    }
    match dict_get(&dict, "Type") {
        Some(PdfValue::Name(name)) if name == "XRef" => {}
        _ => return None,
    }
    let size = required_size(&dict)?;
    let prev = optional_nonneg_int(&dict, "Prev")?;
    let xref_stm = optional_nonneg_int(&dict, "XRefStm")?;
    let widths = parse_w(&dict)?;
    let index = parse_index(&dict, size)?;
    let length = match dict_get(&dict, "Length") {
        Some(PdfValue::Integer(value)) if *value >= 0 => *value as u64,
        _ => return None,
    };
    let filter = parse_stream_filter(&dict)?;
    let predictor = parse_decode_parms(&dict, filter)?;

    let mut stream_cur = SrcCursor::new(src, after_dict, file_end);
    if stream_cur.skip_ws() == 0 {
        return None;
    }
    if !stream_cur.consume_keyword(b"stream") {
        return None;
    }
    let eol = stream_cur.read_byte()?;
    let data_start = match eol {
        b'\n' => stream_cur.pos,
        b'\r' => {
            if stream_cur.peek() == Some(b'\n') {
                stream_cur.bump();
            }
            stream_cur.pos
        }
        _ => return None,
    };
    let data_end = data_start.checked_add(length)?;
    if data_end > file_end {
        return None;
    }
    let mut tail = SrcCursor::new(src, data_end, file_end);
    if tail.peek() == Some(b'\r') {
        tail.bump();
        if tail.peek() == Some(b'\n') {
            tail.bump();
        }
    } else if tail.peek() == Some(b'\n') {
        tail.bump();
    }
    if !tail.consume_keyword(b"endstream") {
        return None;
    }
    if tail.skip_ws() == 0 {
        return None;
    }
    if !tail.consume_keyword(b"endobj") {
        return None;
    }
    match tail.peek() {
        None => {}
        Some(b) if is_pdf_ws(b) || is_pdf_delim(b) => {}
        _ => return None,
    }

    let decoded = match filter {
        StreamFilter::None => {
            if length > MAX_XREF_DECODED {
                return None;
            }
            read_bounded(src, data_start, length, file_end)?
        }
        StreamFilter::Flate => {
            if length > MAX_XREF_COMPRESSED {
                return None;
            }
            let compressed = read_bounded(src, data_start, length, file_end)?;
            let mut decoder = flate2::read::ZlibDecoder::new(compressed.as_slice());
            let mut out = Vec::new();
            decoder
                .by_ref()
                .take(MAX_XREF_DECODED + 1)
                .read_to_end(&mut out)
                .ok()?;
            if out.len() as u64 > MAX_XREF_DECODED {
                return None;
            }
            out
        }
    };

    let rows: u64 = index
        .iter()
        .try_fold(0u64, |sum, &(_, count)| sum.checked_add(count))?;
    if rows > MAX_XREF_ENTRIES {
        return None;
    }
    let row_bytes: usize = widths
        .iter()
        .try_fold(0usize, |sum, &w| sum.checked_add(w))?;
    if row_bytes == 0 || row_bytes > 24 {
        return None;
    }
    let decoded = apply_predictor(decoded, predictor, rows, row_bytes)?;
    let expected_len = rows.checked_mul(row_bytes as u64)?;
    if decoded.len() as u64 != expected_len {
        return None;
    }

    let mut entries = Vec::new();
    let mut pos = 0usize;
    for (first, count) in index {
        for index_in_subsection in 0..count {
            let row = decoded.get(pos..pos + row_bytes)?;
            pos += row_bytes;
            let field = |start: usize, width: usize| -> u64 {
                let mut value = 0u64;
                for &b in &row[start..start + width] {
                    value = (value << 8) | u64::from(b);
                }
                value
            };
            let w1 = widths[0];
            let w2 = widths[1];
            let w3 = widths[2];
            let f1 = field(0, w1);
            let f2 = field(w1, w2);
            let f3 = field(w1 + w2, w3);
            let kind = if w1 == 0 { 1 } else { f1 };
            let num = first.checked_add(index_in_subsection)?;
            if num >= size {
                return None;
            }
            match kind {
                0 => entries.push(XrefEntry::Free { num }),
                1 => {
                    if f3 > 65535 {
                        return None;
                    }
                    entries.push(XrefEntry::InUse {
                        num,
                        offset: f2,
                        generation: f3,
                    });
                }
                2 => entries.push(XrefEntry::Compressed {
                    num,
                    object_stream: f2,
                }),
                _ => return None,
            }
        }
    }
    Some(ParsedXref {
        entries,
        size,
        prev,
        xref_stm,
    })
}

fn apply_predictor(
    data: Vec<u8>,
    predictor: Predictor,
    rows: u64,
    row_bytes: usize,
) -> Option<Vec<u8>> {
    match predictor {
        Predictor::None => Some(data),
        Predictor::Tiff2 { columns } => {
            if columns != row_bytes {
                return None;
            }
            let expected = rows.checked_mul(row_bytes as u64)?;
            if data.len() as u64 != expected {
                return None;
            }
            let mut out = data;
            for row in 0..rows as usize {
                let base = row * row_bytes;
                for i in 1..row_bytes {
                    out[base + i] = out[base + i].wrapping_add(out[base + i - 1]);
                }
            }
            Some(out)
        }
        Predictor::Png { columns } => {
            if columns != row_bytes {
                return None;
            }
            let stride = row_bytes.checked_add(1)?;
            let expected = rows.checked_mul(stride as u64)?;
            if data.len() as u64 != expected {
                return None;
            }
            let mut out = Vec::with_capacity(rows as usize * row_bytes);
            let mut previous = vec![0u8; row_bytes];
            let mut row = vec![0u8; row_bytes];
            for row_index in 0..rows as usize {
                let base = row_index * stride;
                let filter = data[base];
                let source = &data[base + 1..base + stride];
                match filter {
                    0 => row.copy_from_slice(source),
                    1 => {
                        for i in 0..row_bytes {
                            let left = if i == 0 { 0 } else { row[i - 1] };
                            row[i] = source[i].wrapping_add(left);
                        }
                    }
                    2 => {
                        for i in 0..row_bytes {
                            row[i] = source[i].wrapping_add(previous[i]);
                        }
                    }
                    3 => {
                        for i in 0..row_bytes {
                            let left = if i == 0 { 0 } else { row[i - 1] };
                            let up = previous[i];
                            let average = ((u16::from(left) + u16::from(up)) / 2) as u8;
                            row[i] = source[i].wrapping_add(average);
                        }
                    }
                    4 => {
                        for i in 0..row_bytes {
                            let a = if i == 0 { 0 } else { row[i - 1] };
                            let b = previous[i];
                            let c = if i == 0 { 0 } else { previous[i - 1] };
                            row[i] = source[i].wrapping_add(paeth(a, b, c));
                        }
                    }
                    _ => return None,
                }
                out.extend_from_slice(&row);
                previous.copy_from_slice(&row);
            }
            Some(out)
        }
    }
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = i16::from(a) + i16::from(b) - i16::from(c);
    let pa = (p - i16::from(a)).abs();
    let pb = (p - i16::from(b)).abs();
    let pc = (p - i16::from(c)).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Whether `abs` starts the indirect object header `num generation obj`.
pub(crate) fn object_header_matches(
    src: &dyn ReadOnlySource,
    abs: u64,
    expected_num: u64,
    expected_generation: u64,
    limit: u64,
) -> bool {
    verify_object_header(src, 0, abs, expected_num, expected_generation, limit)
}

fn verify_object_header(
    src: &dyn ReadOnlySource,
    start: u64,
    rel_offset: u64,
    expected_num: u64,
    expected_generation: u64,
    file_end: u64,
) -> bool {
    let Some(abs) = start.checked_add(rel_offset) else {
        return false;
    };
    if abs >= file_end {
        return false;
    }
    let mut cur = SrcCursor::new(src, abs, file_end);
    let Some(num) = cur.read_uint(20) else {
        return false;
    };
    if num != expected_num || cur.skip_ws() == 0 {
        return false;
    }
    let Some(generation) = cur.read_uint(10) else {
        return false;
    };
    if generation != expected_generation || cur.skip_ws() == 0 {
        return false;
    }
    if !cur.consume_keyword(b"obj") {
        return false;
    }
    cur.peek().is_some_and(|b| is_pdf_ws(b) || is_pdf_delim(b))
}

// ---- dictionary/value parser ----

enum PdfValue {
    Integer(i64),
    Name(String),
    Array(Vec<PdfValue>),
    Dict(Vec<(String, PdfValue)>),
    Null,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamFilter {
    None,
    Flate,
}

enum Predictor {
    None,
    Tiff2 { columns: usize },
    Png { columns: usize },
}

fn required_size(dict: &[(String, PdfValue)]) -> Option<u64> {
    match dict_get(dict, "Size") {
        Some(PdfValue::Integer(value)) if *value > 0 && *value as u64 <= MAX_XREF_OBJECTS => {
            Some(*value as u64)
        }
        _ => None,
    }
}

fn optional_nonneg_int(dict: &[(String, PdfValue)], key: &str) -> Option<Option<u64>> {
    match dict_get(dict, key) {
        None => Some(None),
        Some(PdfValue::Integer(value)) if *value >= 0 => Some(Some(*value as u64)),
        _ => None,
    }
}

fn parse_w(dict: &[(String, PdfValue)]) -> Option<[usize; 3]> {
    let Some(PdfValue::Array(values)) = dict_get(dict, "W") else {
        return None;
    };
    if values.len() != 3 {
        return None;
    }
    let mut widths = [0usize; 3];
    for (slot, value) in widths.iter_mut().zip(values.iter()) {
        let PdfValue::Integer(width) = value else {
            return None;
        };
        if !(0..=8).contains(width) {
            return None;
        }
        *slot = *width as usize;
    }
    let total = widths[0] + widths[1] + widths[2];
    if total == 0 {
        return None;
    }
    Some(widths)
}

fn parse_index(dict: &[(String, PdfValue)], size: u64) -> Option<Vec<(u64, u64)>> {
    let Some(value) = dict_get(dict, "Index") else {
        return Some(vec![(0, size)]);
    };
    let PdfValue::Array(values) = value else {
        return None;
    };
    if values.len() % 2 != 0 || values.len() > 8192 {
        return None;
    }
    let mut index = Vec::with_capacity(values.len() / 2);
    let mut total = 0u64;
    for pair in values.chunks_exact(2) {
        let (PdfValue::Integer(first), PdfValue::Integer(count)) = (&pair[0], &pair[1]) else {
            return None;
        };
        if *first < 0 || *count < 0 {
            return None;
        }
        let first = *first as u64;
        let count = *count as u64;
        if first.checked_add(count)? > size {
            return None;
        }
        total = total.checked_add(count)?;
        if total > MAX_XREF_ENTRIES {
            return None;
        }
        index.push((first, count));
    }
    if total == 0 {
        return None;
    }
    Some(index)
}

fn parse_stream_filter(dict: &[(String, PdfValue)]) -> Option<StreamFilter> {
    let Some(value) = dict_get(dict, "Filter") else {
        return Some(StreamFilter::None);
    };
    match value {
        PdfValue::Null => Some(StreamFilter::None),
        PdfValue::Name(name) => single_filter(name),
        PdfValue::Array(values) if values.len() == 1 => match &values[0] {
            PdfValue::Name(name) => single_filter(name),
            _ => None,
        },
        _ => None,
    }
}

fn single_filter(name: &str) -> Option<StreamFilter> {
    if name == "FlateDecode" || name == "Fl" {
        Some(StreamFilter::Flate)
    } else {
        None
    }
}

fn parse_decode_parms(dict: &[(String, PdfValue)], filter: StreamFilter) -> Option<Predictor> {
    let Some(value) = dict_get(dict, "DecodeParms") else {
        return Some(Predictor::None);
    };
    let parms = match value {
        PdfValue::Null => return Some(Predictor::None),
        PdfValue::Dict(entries) => entries,
        PdfValue::Array(values) if values.len() == 1 => match &values[0] {
            PdfValue::Null => return Some(Predictor::None),
            PdfValue::Dict(entries) => entries,
            _ => return None,
        },
        _ => return None,
    };
    if !matches!(filter, StreamFilter::Flate) {
        return None;
    }
    let predictor = match dict_get(parms, "Predictor") {
        None => 1i64,
        Some(PdfValue::Integer(value)) => *value,
        _ => return None,
    };
    let columns = match dict_get(parms, "Columns") {
        None => 1i64,
        Some(PdfValue::Integer(value)) => *value,
        _ => return None,
    };
    let colors = match dict_get(parms, "Colors") {
        None => 1i64,
        Some(PdfValue::Integer(value)) => *value,
        _ => return None,
    };
    let bits = match dict_get(parms, "BitsPerComponent") {
        None => 8i64,
        Some(PdfValue::Integer(value)) => *value,
        _ => return None,
    };
    if columns <= 0 || columns > 1_000_000 || colors != 1 || bits != 8 {
        return None;
    }
    let columns = columns as usize;
    match predictor {
        1 => Some(Predictor::None),
        2 => Some(Predictor::Tiff2 { columns }),
        10..=15 => Some(Predictor::Png { columns }),
        _ => None,
    }
}

fn dict_get<'a>(dict: &'a [(String, PdfValue)], key: &str) -> Option<&'a PdfValue> {
    dict.iter()
        .rev()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn parse_dict_window(window: &[u8]) -> Option<(Vec<(String, PdfValue)>, usize)> {
    let mut parser = DictParser::new(window);
    parser.skip_ws_comments();
    match parser.parse_value(0)? {
        PdfValue::Dict(entries) => Some((entries, parser.pos)),
        _ => None,
    }
}

struct DictParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    items: usize,
}

impl<'a> DictParser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            items: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn skip_ws_comments(&mut self) {
        loop {
            while self.pos < self.bytes.len() && is_pdf_ws(self.bytes[self.pos]) {
                self.pos += 1;
            }
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b'%' {
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] != b'\n'
                    && self.bytes[self.pos] != b'\r'
                {
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
    }

    fn starts_with(&self, pattern: &[u8]) -> bool {
        self.bytes
            .get(self.pos..self.pos.saturating_add(pattern.len()))
            .is_some_and(|slice| slice == pattern)
    }

    fn consume_literal(&mut self, literal: &[u8]) -> bool {
        if self.starts_with(literal) {
            self.pos += literal.len();
            true
        } else {
            false
        }
    }

    fn bump_item(&mut self) -> Option<()> {
        self.items = self.items.checked_add(1)?;
        (self.items <= MAX_DICT_ITEMS).then_some(())
    }

    fn parse_value(&mut self, depth: usize) -> Option<PdfValue> {
        if depth > MAX_DICT_DEPTH {
            return None;
        }
        self.bump_item()?;
        self.skip_ws_comments();
        let b = self.peek()?;
        if b == b'/' {
            return self.parse_name().map(PdfValue::Name);
        }
        if b == b'(' {
            self.skip_literal_string()?;
            return Some(PdfValue::Other);
        }
        if b == b'<' {
            if self.starts_with(b"<<") {
                return self.parse_dict(depth);
            }
            self.skip_hex_string()?;
            return Some(PdfValue::Other);
        }
        if b == b'[' {
            return self.parse_array(depth);
        }
        if b == b't' && self.consume_literal(b"true") {
            return Some(PdfValue::Other);
        }
        if b == b'f' && self.consume_literal(b"false") {
            return Some(PdfValue::Other);
        }
        if b == b'n' && self.consume_literal(b"null") {
            return Some(PdfValue::Null);
        }
        if b == b'+' || b == b'-' || b == b'.' || b.is_ascii_digit() {
            return self.parse_number_or_ref();
        }
        None
    }

    fn parse_dict(&mut self, depth: usize) -> Option<PdfValue> {
        if !self.consume_literal(b"<<") {
            return None;
        }
        let mut entries = Vec::new();
        loop {
            self.skip_ws_comments();
            if self.starts_with(b">>") {
                self.pos += 2;
                return Some(PdfValue::Dict(entries));
            }
            if self.peek() != Some(b'/') {
                return None;
            }
            let key = self.parse_name()?;
            self.skip_ws_comments();
            let value = self.parse_value(depth + 1)?;
            entries.push((key, value));
            if entries.len() > MAX_DICT_ITEMS {
                return None;
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Option<PdfValue> {
        if !self.consume_literal(b"[") {
            return None;
        }
        let mut values = Vec::new();
        loop {
            self.skip_ws_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Some(PdfValue::Array(values));
            }
            if self.pos >= self.bytes.len() {
                return None;
            }
            values.push(self.parse_value(depth + 1)?);
            if values.len() > MAX_DICT_ITEMS {
                return None;
            }
        }
    }

    fn parse_name(&mut self) -> Option<String> {
        if self.peek() != Some(b'/') {
            return None;
        }
        self.bump();
        let mut out = Vec::new();
        while let Some(b) = self.peek() {
            if b == b'#' {
                let hi = self.bytes.get(self.pos + 1).copied()?;
                let lo = self.bytes.get(self.pos + 2).copied()?;
                let hi = hex_digit(hi)?;
                let lo = hex_digit(lo)?;
                if out.len() >= MAX_NAME_LEN {
                    return None;
                }
                out.push((hi << 4) | lo);
                self.pos += 3;
                continue;
            }
            if is_pdf_regular(b) {
                if out.len() >= MAX_NAME_LEN {
                    return None;
                }
                out.push(b);
                self.bump();
            } else {
                break;
            }
        }
        Some(String::from_utf8_lossy(&out).into_owned())
    }

    fn skip_literal_string(&mut self) -> Option<()> {
        if self.peek() != Some(b'(') {
            return None;
        }
        self.bump();
        let mut depth = 1usize;
        while let Some(b) = self.peek() {
            self.bump();
            if b == b'\\' {
                if self.peek().is_some() {
                    self.bump();
                }
            } else if b == b'(' {
                depth += 1;
                if depth > 1024 {
                    return None;
                }
            } else if b == b')' {
                depth -= 1;
                if depth == 0 {
                    return Some(());
                }
            }
        }
        None
    }

    fn skip_hex_string(&mut self) -> Option<()> {
        if self.peek() != Some(b'<') {
            return None;
        }
        self.bump();
        while let Some(b) = self.peek() {
            self.bump();
            if b == b'>' {
                return Some(());
            }
        }
        None
    }

    fn parse_number_or_ref(&mut self) -> Option<PdfValue> {
        let token_start = self.pos;
        let mut is_integer = true;
        let mut digits = 0usize;
        if matches!(self.peek(), Some(b'+') | Some(b'-')) {
            self.bump();
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                digits += 1;
                self.bump();
            } else {
                break;
            }
        }
        if self.peek() == Some(b'.') {
            is_integer = false;
            self.bump();
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    digits += 1;
                    self.bump();
                } else {
                    break;
                }
            }
        }
        if digits == 0 {
            return None;
        }
        if let Some(b) = self.peek() {
            if is_pdf_regular(b) {
                return None;
            }
        }
        let token = std::str::from_utf8(self.bytes.get(token_start..self.pos)?).ok()?;
        if !is_integer {
            return Some(PdfValue::Other);
        }
        let value = token.parse::<i64>().ok()?;
        let after_number = self.pos;
        if value >= 0 {
            // Look ahead for `generation R` to consume an indirect reference
            // as one value. Restore on failure so array/dictionary numbers are
            // parsed independently.
            self.skip_ws_comments();
            if let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    let gen_saved = self.pos;
                    let mut gen = 0u64;
                    let mut gen_digits = 0usize;
                    let mut ok = true;
                    while let Some(d) = self.peek() {
                        if d.is_ascii_digit() {
                            if gen_digits >= 20 {
                                ok = false;
                                break;
                            }
                            gen = gen
                                .checked_mul(10)
                                .and_then(|v| v.checked_add(u64::from(d - b'0')))
                                .unwrap_or(u64::MAX);
                            self.bump();
                            gen_digits += 1;
                        } else {
                            break;
                        }
                    }
                    if ok && gen_digits > 0 {
                        self.skip_ws_comments();
                        if self.peek() == Some(b'R') {
                            self.bump();
                            let boundary =
                                self.peek().is_none_or(|c| is_pdf_ws(c) || is_pdf_delim(c));
                            if boundary {
                                return Some(PdfValue::Other);
                            }
                        }
                    }
                    self.pos = gen_saved;
                }
            }
            self.pos = after_number;
        }
        Some(PdfValue::Integer(value))
    }
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_pdf_ws(b: u8) -> bool {
    matches!(b, 0x00 | 0x09 | 0x0A | 0x0C | 0x0D | 0x20)
}

fn is_pdf_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn is_pdf_regular(b: u8) -> bool {
    !is_pdf_ws(b) && !is_pdf_delim(b)
}

fn read_bounded(src: &dyn ReadOnlySource, off: u64, len: u64, limit: u64) -> Option<Vec<u8>> {
    if len > crate::source::MAX_BUFFERED_READ {
        return None;
    }
    if off.checked_add(len)? > limit {
        return None;
    }
    src.read_vec(off, len).ok()
}

fn find_bytes_from(src: &dyn ReadOnlySource, mut from: u64, to: u64, needle: &[u8]) -> Option<u64> {
    if from >= to || needle.is_empty() {
        return None;
    }
    let mut buf = vec![0u8; 256 * 1024];
    let mut carry = 0usize;
    while from < to {
        let want = ((to - from) as usize).min(buf.len() - carry);
        if want == 0 {
            break;
        }
        let n = src.read_at(from, &mut buf[carry..carry + want]).ok()?;
        if n == 0 {
            break;
        }
        let window_len = carry + n;
        if let Some(i) = memchr::memmem::find(&buf[..window_len], needle) {
            return Some(from - carry as u64 + i as u64);
        }
        carry = needle.len().saturating_sub(1).min(window_len);
        buf.copy_within(window_len - carry.., 0);
        from += n as u64;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;
    use std::io::Write as _;

    fn classic_body() -> (Vec<u8>, Vec<usize>, usize) {
        let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets = vec![0usize];
        offsets.push(out.len());
        out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        offsets.push(out.len());
        out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
        offsets.push(out.len());
        out.extend_from_slice(
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>\nendobj\n",
        );
        let content: Vec<u8> = (0..300).map(|i| b'A' + (i % 26) as u8).collect();
        offsets.push(out.len());
        out.extend_from_slice(
            format!("4 0 obj\n<< /Length {} >>\nstream\n", content.len()).as_bytes(),
        );
        out.extend_from_slice(&content);
        out.extend_from_slice(b"\nendstream\nendobj\n");
        let xref_offset = out.len();
        (out, offsets, xref_offset)
    }

    fn classic_pdf() -> Vec<u8> {
        let (mut out, offsets, xref_offset) = classic_body();
        out.extend_from_slice(b"xref\n0 5\n");
        out.extend_from_slice(b"0000000000 65535 f \n");
        for offset in &offsets[1..] {
            out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(b"trailer\n<< /Size 5 /Root 1 0 R >>\n");
        out.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
        out
    }

    /// Classic PDF with a second incremental revision appended.
    fn incremental_pdf() -> Vec<u8> {
        let (mut out, offsets, xref_offset) = classic_body();
        out.extend_from_slice(b"xref\n0 5\n");
        out.extend_from_slice(b"0000000000 65535 f \n");
        for offset in &offsets[1..] {
            out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(b"trailer\n<< /Size 5 /Root 1 0 R >>\n");
        out.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
        let obj5 = out.len();
        out.extend_from_slice(b"5 0 obj\n<< /Type /Annot >>\nendobj\n");
        let xref2 = out.len();
        out.extend_from_slice(b"xref\n0 1\n0000000000 65535 f \n5 1\n");
        out.extend_from_slice(format!("{obj5:010} 00000 n \n").as_bytes());
        out.extend_from_slice(
            format!("trailer\n<< /Size 6 /Root 1 0 R /Prev {xref_offset} >>\n").as_bytes(),
        );
        out.extend_from_slice(format!("startxref\n{xref2}\n%%EOF\n").as_bytes());
        out
    }

    /// Build a PDF whose cross-reference section is an xref stream.
    /// `mode`: 0 = raw, 1 = FlateDecode, 2 = FlateDecode + PNG predictor
    /// (Columns 4), 3 = FlateDecode + PNG predictor with mismatched Columns.
    fn xref_stream_pdf(mode: u8) -> Vec<u8> {
        let (mut out, offsets, _) = classic_body();
        let xref_obj_offset = out.len();
        let mut rows = Vec::new();
        // Object 0: free. Remaining objects 1..=5: in use (the xref stream
        // itself is object 5).
        rows.extend_from_slice(&[0, 0, 0, 0]);
        for index in 1..=4usize {
            let offset = offsets[index] as u16;
            rows.extend_from_slice(&[1, (offset >> 8) as u8, offset as u8, 0]);
        }
        let self_offset = xref_obj_offset as u16;
        rows.extend_from_slice(&[1, (self_offset >> 8) as u8, self_offset as u8, 0]);
        let flate = |bytes: &[u8]| -> Vec<u8> {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(bytes).unwrap();
            encoder.finish().unwrap()
        };
        let (payload, filter) = match mode {
            0 => (rows.clone(), String::new()),
            1 => (flate(&rows), " /Filter /FlateDecode".to_string()),
            2 | 3 => {
                let mut predicted = Vec::new();
                for row in rows.chunks_exact(4) {
                    predicted.push(0u8); // PNG filter: None
                    predicted.extend_from_slice(row);
                }
                let columns = if mode == 2 { 4 } else { 5 };
                (
                    flate(&predicted),
                    format!(
                        " /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns {columns} >>"
                    ),
                )
            }
            _ => unreachable!(),
        };
        let length = payload.len();
        out.extend_from_slice(
            format!(
                "5 0 obj\n<< /Type /XRef /Size 6 /Root 1 0 R /W [1 2 1] /Length {length}{filter} >>\nstream\n"
            )
            .as_bytes(),
        );
        out.extend_from_slice(&payload);
        out.extend_from_slice(b"\nendstream\nendobj\n");
        out.extend_from_slice(format!("startxref\n{xref_obj_offset}\n%%EOF\n").as_bytes());
        out
    }

    fn validate(data: &[u8]) -> Option<PdfStructureInfo> {
        let src = BufferSource::new(data.to_vec());
        validate_pdf_file(&src, 0, data.len() as u64)
    }

    fn startxref_value(pdf: &[u8]) -> usize {
        let sx = pdf.windows(9).rposition(|w| w == b"startxref").unwrap();
        let mut pos = sx + 9;
        while pos < pdf.len() && is_pdf_ws(pdf[pos]) {
            pos += 1;
        }
        let start = pos;
        while pos < pdf.len() && pdf[pos].is_ascii_digit() {
            pos += 1;
        }
        std::str::from_utf8(&pdf[start..pos])
            .unwrap()
            .parse()
            .unwrap()
    }

    #[test]
    fn valid_classic_pdf_validates_with_exact_extent() {
        let pdf = classic_pdf();
        let info = validate(&pdf).expect("valid classic PDF must validate");
        assert_eq!(info.length, pdf.len() as u64);
        assert_eq!(info.objects_verified, 4);
        assert_eq!(info.sections, 1);
        let xref_offset = startxref_value(&pdf);
        let src = BufferSource::new(pdf.clone());
        assert!(parse_xref_section_at(&src, 0, src.len()).is_none());
        let section = parse_xref_section_at(&src, xref_offset as u64, src.len())
            .expect("xref section at absolute offset must parse");
        assert_eq!(section.in_use.len(), 4);
        assert_eq!(section.in_use[0].number, 1);
    }

    #[test]
    fn valid_incremental_pdf_follows_prev_chain() {
        let pdf = incremental_pdf();
        let info = validate(&pdf).expect("incremental PDF must validate");
        assert_eq!(info.length, pdf.len() as u64);
        assert_eq!(info.objects_verified, 5);
        assert_eq!(info.sections, 2);
        // If the incremental trailer /Prev is corrupted, the update revision
        // fails closed and the validator falls back to the earlier valid one.
        let mut bad = pdf.clone();
        let pos = bad.windows(6).rposition(|w| w == b"/Prev ").unwrap();
        for byte in &mut bad[pos + 6..pos + 6 + 6] {
            if byte.is_ascii_digit() {
                *byte = b'9';
            }
        }
        let base_eof = pdf.windows(5).position(|w| w == b"%%EOF").unwrap();
        let base_end = (base_eof + 5 + 1) as u64; // %%EOF plus its newline
        let info = validate(&bad).expect("earlier valid revision remains valid");
        assert_eq!(info.length, base_end);
        assert_eq!(info.sections, 1);
    }

    #[test]
    fn appended_duplicate_copy_does_not_extend_the_first_revision() {
        let pdf = classic_pdf();
        let first_len = pdf.len() as u64;
        let mut image = pdf.clone();
        image.extend_from_slice(&[0x66; 211]);
        image.extend_from_slice(&pdf);
        let info = validate(&image).expect("first copy must still validate");
        assert_eq!(info.length, first_len);
        assert_eq!(info.sections, 1);
    }

    #[test]
    fn trailing_crlf_after_eof_is_extent_but_trailing_junk_is_not() {
        let mut pdf = classic_pdf();
        pdf.extend_from_slice(b"\r\n");
        let info = validate(&pdf).expect("CRLF after EOF is conventional");
        assert_eq!(info.length, pdf.len() as u64);
        pdf.extend_from_slice(b"JUNK");
        let info2 = validate(&pdf).expect("trailing junk is ignored after the validated EOF");
        assert_eq!(info2.length, pdf.len() as u64 - 4);
    }

    #[test]
    fn valid_xref_stream_pdf_validates_uncompressed_flate_and_predictor() {
        for mode in [0u8, 1, 2] {
            let pdf = xref_stream_pdf(mode);
            let info = validate(&pdf)
                .unwrap_or_else(|| panic!("xref stream PDF must validate (mode={mode})"));
            assert_eq!(info.length, pdf.len() as u64, "mode={mode}");
            assert_eq!(info.objects_verified, 5, "mode={mode}");
            assert_eq!(info.sections, 1, "mode={mode}");
            // The same xref stream must parse standalone at its absolute offset
            // for the fragmented reassembler's prefilter.
            let startxref = startxref_value(&pdf) as u64;
            let src = BufferSource::new(pdf.clone());
            let section = parse_xref_section_at(&src, startxref, pdf.len() as u64)
                .unwrap_or_else(|| panic!("xref stream section must parse (mode={mode})"));
            assert_eq!(section.in_use.len(), 5, "mode={mode}");
        }
        // A predictor whose declared Columns do not match the /W row sum must
        // fail closed instead of decoding with the wrong stride.
        let bad = xref_stream_pdf(3);
        assert!(validate(&bad).is_none());
    }

    #[test]
    fn shifted_xref_offsets_fail_closed() {
        // Inserting one byte before the objects shifts every xref offset by one
        // while startxref still points at the old position.
        let pdf = classic_pdf();
        let mut shifted = Vec::new();
        shifted.extend_from_slice(&pdf[..16]);
        shifted.push(b' ');
        shifted.extend_from_slice(&pdf[16..]);
        assert!(validate(&shifted).is_none());
        // Corrupt one in-use object offset.
        let mut bad = classic_pdf();
        let xref_at = bad.windows(4).position(|w| w == b"xref").unwrap();
        let first_in_use = xref_at + b"xref\n0 5\n0000000000 65535 f \n".len();
        bad[first_in_use] = if bad[first_in_use] == b'0' {
            b'1'
        } else {
            b'0'
        };
        assert!(validate(&bad).is_none());
    }

    #[test]
    fn loose_header_and_garbage_are_not_accepted() {
        let mut junk = vec![0u8; 300];
        junk[..8].copy_from_slice(b"%PDF-1.7");
        assert!(validate(&junk).is_none());
        let mut fake = b"%PDF-1.7\n".to_vec();
        fake.extend_from_slice(&vec![b' '; 400]);
        fake.extend_from_slice(
            b"\nxref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 1 >>\nstartxref\n0\n%%EOF\n",
        );
        assert!(validate(&fake).is_none());
        // Truncated valid PDF fails.
        let pdf = classic_pdf();
        assert!(validate(&pdf[..pdf.len() - 10]).is_none());
        // Missing %%EOF terminator fails.
        let pos = pdf.windows(5).rposition(|w| w == b"%%EOF").unwrap();
        let mut no_eof = pdf.clone();
        no_eof[pos..pos + 5].fill(b' ');
        assert!(validate(&no_eof).is_none());
        // A corrupted boom style bogus startxref fails.
        let mut bad_start = pdf.clone();
        let sx = bad_start
            .windows(9)
            .rposition(|w| w == b"startxref")
            .unwrap();
        let digit = sx + 9 + 1;
        bad_start[digit] = if bad_start[digit] == b'9' { b'1' } else { b'9' };
        assert!(validate(&bad_start).is_none());
    }

    #[test]
    fn unsupported_xref_stream_filter_or_indirect_length_fails_closed() {
        let pdf = xref_stream_pdf(0);
        let pos = pdf.windows(8).position(|w| w == b"/Length ").unwrap();
        // Indirect /Length is not supported by the conservative parser.
        let mut indirect = pdf.clone();
        let digits_end = indirect[pos + 8..]
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap()
            + pos
            + 8;
        indirect.splice(pos + 8..digits_end, b"6 0 R".iter().copied());
        assert!(validate(&indirect).is_none());
        // Unsupported filter name must fail closed (the declared length stays
        // the same, only the filter name changes).
        let mut bad_filter = pdf.clone();
        let filter_end = bad_filter[pos..].iter().position(|&b| b == b'>').unwrap() + pos;
        bad_filter.splice(
            filter_end..filter_end,
            b" /Filter /ASCIIHexDecode".iter().copied(),
        );
        assert!(validate(&bad_filter).is_none());
    }

    #[test]
    fn parse_startxref_requires_keyword_and_clean_tail() {
        let pdf = classic_pdf();
        let src = BufferSource::new(pdf.clone());
        let eof = pdf.windows(5).rposition(|w| w == b"%%EOF").unwrap() as u64;
        let target = tail_startxref_offset(&src, 0, eof).expect("startxref parses");
        assert!(target > 0);
        let mut bad = pdf.clone();
        let sx = bad.windows(9).rposition(|w| w == b"startxref").unwrap();
        bad[sx] = b'X';
        let src2 = BufferSource::new(bad);
        assert!(tail_startxref_offset(&src2, 0, eof).is_none());
    }

    #[test]
    fn object_header_matches_exact_number_and_generation() {
        let pdf = classic_pdf();
        let src = BufferSource::new(pdf.clone());
        let offset = pdf.windows(8).position(|w| w == b"1 0 obj\n").unwrap();
        assert!(object_header_matches(&src, offset as u64, 1, 0, src.len()));
        assert!(!object_header_matches(&src, offset as u64, 2, 0, src.len()));
        assert!(!object_header_matches(&src, offset as u64, 1, 1, src.len()));
        assert!(!object_header_matches(
            &src,
            offset as u64 + 1,
            1,
            0,
            src.len()
        ));
    }
}
