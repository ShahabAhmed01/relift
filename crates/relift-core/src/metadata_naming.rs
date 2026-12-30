//! Derive user-facing filenames for recovered files from their embedded
//! metadata.
//!
//! Carved files are named `carved_<offset>.<ext>` because the filesystem
//! metadata that carried the real name is gone. But many formats still embed a
//! human title inside the file bytes: Office documents store `dc:title` in
//! `docProps/core.xml`, PDFs an Info-dictionary `/Title`, MP3s an ID3v2 `TIT2`
//! frame, FLAC and Ogg-Vorbis a Vorbis Comments `TITLE`, and PNG a `tEXt`/`iTXt`/
//! `zTXt` `Title`/`Description` keyword. JPEG photos carry no title, but their
//! EXIF capture timestamp makes a far more useful, sortable name. When the
//! operator opts in (`relift recover --name-from-metadata`), Relift can rename a
//! carved output to that title instead of the opaque offset name.
//!
//! This is strictly a best-effort naming hint:
//!
//! - Only *carved* outputs are renamed; metadata-recovered files keep their real
//!   filesystem name (which is better than any embedded title).
//! - A title is only used when it sanitizes to a safe, non-empty filename stem.
//! - The rename never overwrites: a collision gets a `-1`, `-2`, ... suffix, and
//!   if even that fails the original name is kept.
//! - Files larger than [`MAX_NAMING_BYTES`] are left untouched (bounds memory and
//!   time).
//! - The evidence source is never touched; this only renames files inside the
//!   already-validated recovery destination.
//!
//! PDF `/Title` is read conservatively: the trailer `/Info N G R` reference is
//! resolved and `/Title` is taken only from within that object, so bookmark
//! titles are never mistaken for the document title. PDFs whose Info dictionary
//! lives in a compressed object stream, or whose title is only in an XMP
//! metadata stream, yield no name rather than a guess.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{Error, Result};

/// Largest output file Relift will read in full to derive a name. Larger files
/// are left with their carved name.
pub const MAX_NAMING_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum length of a sanitized stem (filesystem-friendly bound).
const MAX_STEM_CHARS: usize = 100;

/// OLE compound-file magic (legacy Office). Duplicated from `docmeta` (private)
/// so sniffing does not depend on that module's internals.
const OLE_MAGIC: &[u8; 8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";

/// PNG file signature (8 bytes).
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1A\n";

/// A metadata-derived name candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SuggestedName {
    /// The raw title text (not yet sanitized; callers must sanitize before use).
    pub title: String,
    /// Where the title came from: `id3_title` or `office_title`.
    pub source: &'static str,
}

/// Sniff a file buffer and return a metadata-derived title, if one is present.
///
/// Recognizes ID3v2-tagged MP3s, PDF Info `/Title`, JPEG EXIF capture
/// timestamps, FLAC and Ogg-Vorbis Vorbis Comments `TITLE`, PNG `tEXt`/`iTXt`/
/// `zTXt` title keywords, and OOXML/ODF/legacy-Office `dc:title`. Returns `None`
/// for anything else, and never guesses: a missing, empty, or unsafe title
/// yields no name.
pub fn suggest_name(bytes: &[u8]) -> Option<SuggestedName> {
    if bytes.starts_with(b"ID3") {
        if let Some(title) = id3_title(bytes) {
            return Some(SuggestedName {
                title,
                source: "id3_title",
            });
        }
    }
    if bytes.starts_with(b"%PDF") {
        if let Some(title) = pdf_title(bytes) {
            return Some(SuggestedName {
                title,
                source: "pdf_title",
            });
        }
    }
    if bytes.starts_with(&[0xFF, 0xD8]) {
        // JPEG/EXIF carries no title, but the capture timestamp makes a far more
        // useful, sortable name than the carved offset.
        if let Some(exif) = crate::exif::parse(bytes) {
            if let Some(stem) = exif.captured_at().and_then(exif_datetime_to_stem) {
                return Some(SuggestedName {
                    title: stem,
                    source: "exif_datetime",
                });
            }
        }
    }
    if bytes.starts_with(b"fLaC") {
        if let Some(title) = flac_title(bytes) {
            return Some(SuggestedName {
                title,
                source: "flac_title",
            });
        }
    }
    if bytes.starts_with(b"OggS") {
        if let Some(title) = ogg_title(bytes) {
            return Some(SuggestedName {
                title,
                source: "ogg_title",
            });
        }
    }
    if bytes.starts_with(&PNG_SIGNATURE[..]) {
        if let Some(title) = png_title(bytes) {
            return Some(SuggestedName {
                title,
                source: "png_text",
            });
        }
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(OLE_MAGIC) {
        let meta = crate::docmeta::inspect_bytes(bytes, "memory", 0);
        if let Some(title) = meta.title.as_deref() {
            let title = title.trim();
            if !title.is_empty() {
                return Some(SuggestedName {
                    title: title.to_string(),
                    source: "office_title",
                });
            }
        }
    }
    None
}

/// Sanitize a raw title into a safe filename stem.
///
/// Replaces filesystem-hostile characters (`< > : " / \ | ? *` and control
/// characters) with spaces, collapses whitespace, trims leading/trailing spaces
/// and dots, caps the length, and rejects empty stems and Windows reserved
/// device names. Returns `None` when nothing safe remains.
pub fn sanitize_stem(raw: &str) -> Option<String> {
    let mut replaced = String::with_capacity(raw.len().min(256));
    for ch in raw.chars() {
        match ch {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => replaced.push(' '),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {}
            c => replaced.push(c),
        }
    }

    // Collapse runs of whitespace into a single space.
    let mut collapsed = String::with_capacity(replaced.len());
    let mut pending_space = false;
    for ch in replaced.chars() {
        if ch.is_whitespace() {
            pending_space = true;
        } else {
            if pending_space && !collapsed.is_empty() {
                collapsed.push(' ');
            }
            pending_space = false;
            collapsed.push(ch);
        }
    }

    // Trim spaces and dots from both ends (dots are invalid at the end on
    // Windows and confusing at the start).
    let trimmed = collapsed.trim_matches(|c: char| c == ' ' || c == '.');
    if trimmed.is_empty() {
        return None;
    }

    let limited: String = trimmed.chars().take(MAX_STEM_CHARS).collect();
    let limited = limited.trim_matches(|c: char| c == ' ' || c == '.');
    if limited.is_empty() {
        return None;
    }

    if is_reserved_name(limited) {
        return None;
    }
    Some(limited.to_string())
}

fn is_reserved_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    // Windows strips trailing extensions before comparing, so "CON.txt" is also
    // reserved; callers pass a stem (no extension), so compare the bare name.
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    RESERVED.contains(&upper.as_str())
}

/// Outcome of a metadata rename attempt.
#[derive(Debug, Clone)]
pub struct RenameOutcome {
    /// True when the file was renamed.
    pub renamed: bool,
    /// The final path (the original when `renamed` is false).
    pub path: PathBuf,
    /// The metadata source when renamed (`id3_title` / `office_title`).
    pub source: Option<&'static str>,
}

/// Rename one recovered output file using its embedded metadata title.
///
/// Reads the file (bounded by [`MAX_NAMING_BYTES`]), derives a title, sanitizes
/// it, and — when it differs from the current stem and does not collide — renames
/// the file in place, preserving its extension. Never overwrites an existing
/// entry. Returns the original path unchanged whenever no safe rename applies.
pub fn rename_output_by_metadata(output_path: &Path) -> Result<RenameOutcome> {
    let unchanged = |path: &Path| RenameOutcome {
        renamed: false,
        path: path.to_path_buf(),
        source: None,
    };

    let metadata = std::fs::metadata(output_path).map_err(|e| Error::Io {
        offset: 0,
        source: e,
    })?;
    let size = metadata.len();
    if size == 0 || size > MAX_NAMING_BYTES {
        return Ok(unchanged(output_path));
    }

    let bytes = std::fs::read(output_path).map_err(|e| Error::Io {
        offset: 0,
        source: e,
    })?;
    let Some(suggested) = suggest_name(&bytes) else {
        return Ok(unchanged(output_path));
    };
    let Some(stem) = sanitize_stem(&suggested.title) else {
        return Ok(unchanged(output_path));
    };

    let current_stem = output_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if stem == current_stem {
        return Ok(unchanged(output_path));
    }

    let dir = output_path.parent().unwrap_or_else(|| Path::new("."));
    let ext = output_path.extension().and_then(|e| e.to_str());
    let target = unique_target(dir, &stem, ext);
    let Some(target) = target else {
        // Every suffixed candidate is taken; keep the carved name.
        return Ok(unchanged(output_path));
    };

    std::fs::rename(output_path, &target).map_err(|e| Error::Io {
        offset: 0,
        source: e,
    })?;
    Ok(RenameOutcome {
        renamed: true,
        path: target,
        source: Some(suggested.source),
    })
}

/// Build a non-colliding target path for `stem.ext` in `dir`, suffixing `-1`,
/// `-2`, ... up to 99 when needed. `None` when even those are taken.
fn unique_target(dir: &Path, stem: &str, ext: Option<&str>) -> Option<PathBuf> {
    let join = |name: String| dir.join(name);
    let with_ext = |name: &str| match ext {
        Some(e) => join(format!("{name}.{e}")),
        None => join(name.to_string()),
    };
    let first = with_ext(stem);
    if !first.exists() {
        return Some(first);
    }
    for i in 1..=99 {
        let candidate = with_ext(&format!("{stem}-{i}"));
        if !candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// ID3v2 title (TIT2) extraction
// ---------------------------------------------------------------------------

/// Extract the ID3v2 `TIT2` (title) frame text, best effort.
///
/// Supports ID3v2.2 (`TT2`), ID3v2.3, and ID3v2.4 frame headers and the four
/// text encodings (ISO-8859-1, UTF-16 with BOM, UTF-16BE, UTF-8). Returns `None`
/// when there is no tag, no title frame, or the title is empty/malformed.
fn id3_title(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 10 || !bytes.starts_with(b"ID3") {
        return None;
    }
    let version = bytes[3];
    if version > 4 {
        return None;
    }
    let flags = bytes[5];
    // An extended header changes the frame layout; skip it conservatively.
    if flags & 0x40 != 0 {
        return None;
    }
    let header_size = synchsafe_u32(&bytes[6..10]) as usize;
    let tag_end = (10usize + header_size).min(bytes.len());

    let id_len = if version <= 2 { 3 } else { 4 };
    let size_len = if version <= 2 { 3 } else { 4 };
    // ID3v2.3/2.4 frames carry a 2-byte flags field after the size; v2.2 does not.
    let header_len = id_len + size_len + if version <= 2 { 0 } else { 2 };
    let title_id: &[u8] = if version <= 2 { b"TT2" } else { b"TIT2" };

    let mut pos = 10usize;
    while pos + header_len <= tag_end {
        // A zero first ID byte is padding: stop.
        if bytes[pos] == 0 {
            break;
        }
        let id = &bytes[pos..pos + id_len];
        let size_bytes = &bytes[pos + id_len..pos + id_len + size_len];
        let frame_size = if version == 4 {
            synchsafe_u32(size_bytes) as usize
        } else {
            big_endian_uint(size_bytes)
        };
        let data_start = pos + header_len;
        if frame_size == 0 || frame_size > bytes.len() - data_start {
            break;
        }
        if id == title_id {
            let data = &bytes[data_start..data_start + frame_size];
            let text = decode_id3_text(data)?;
            let trimmed = text.trim();
            return if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        pos = data_start + frame_size;
    }
    None
}

fn synchsafe_u32(bytes: &[u8]) -> u32 {
    ((bytes[0] as u32 & 0x7f) << 21)
        | ((bytes[1] as u32 & 0x7f) << 14)
        | ((bytes[2] as u32 & 0x7f) << 7)
        | (bytes[3] as u32 & 0x7f)
}

fn big_endian_uint(bytes: &[u8]) -> usize {
    let mut value = 0usize;
    for &byte in bytes {
        value = (value << 8) | byte as usize;
    }
    value
}

fn decode_id3_text(data: &[u8]) -> Option<String> {
    if data.is_empty() {
        return None;
    }
    let encoding = data[0];
    let body = &data[1..];
    let text = match encoding {
        0 => body
            .iter()
            .map(|&b| char::from_u32(b as u32).unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect::<String>(),
        1 => {
            // UTF-16 with a byte-order mark.
            if body.len() < 2 {
                return None;
            }
            let bom = u16::from_be_bytes([body[0], body[1]]);
            let rest = &body[2..];
            match bom {
                0xFEFF => utf16_be(rest),
                0xFFFE => utf16_le(rest),
                _ => utf16_be(rest),
            }
        }
        2 => utf16_be(body),
        3 => String::from_utf8_lossy(body).into_owned(),
        _ => return None,
    };
    Some(text.trim_end_matches('\0').to_string())
}

fn utf16_be(bytes: &[u8]) -> String {
    bytes
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect::<Vec<u16>>()
        .iter()
        .map(|&u| char::from_u32(u as u32).unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

fn utf16_le(bytes: &[u8]) -> String {
    bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect::<Vec<u16>>()
        .iter()
        .map(|&u| char::from_u32(u as u32).unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Convert an EXIF capture timestamp to a filesystem-friendly, sortable stem.
///
/// `"2024-06-15T14:30:22"` (the normalized form) or the raw
/// `"2024:06:15 14:30:22"` both become `"2024-06-15_14-30-22"`. Returns `None`
/// when the value does not begin with a four-digit year, so malformed EXIF never
/// yields a name. The caller still runs the result through [`sanitize_stem`].
fn exif_datetime_to_stem(captured: &str) -> Option<String> {
    let mut out = String::with_capacity(captured.len() + 2);
    for ch in captured.chars() {
        match ch {
            'T' | ' ' => out.push('_'),
            ':' => out.push('-'),
            c => out.push(c),
        }
    }
    let mut chars = out.chars();
    let year_ok = (0..4).all(|_| chars.next().is_some_and(|c| c.is_ascii_digit()));
    if !year_ok {
        return None;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// PDF /Title extraction (best effort, conservative)
// ---------------------------------------------------------------------------

/// Extract a PDF document's `/Title` from its Info dictionary.
///
/// Conservative by design: it locates the trailer's `/Info N G R` reference
/// (the last `/Info` in the file), resolves that indirect object, and reads
/// `/Title` from *within that object only*, so bookmark/outline titles — which
/// also use `/Title` — are never mistaken for the document title. Literal
/// `(...)` strings are decoded (with `\(`, `\)`, `\\`, and `\ddd` octal
/// escapes); hex `<...>` strings and UTF-16 are decoded too. Anything
/// ambiguous (no reference, an object stored in a compressed object stream, an
/// unreadable string) yields `None` rather than a guess.
fn pdf_title(bytes: &[u8]) -> Option<String> {
    let info_at = rfind_bytes(bytes, b"/Info")?;
    let obj_num = parse_leading_u32(&bytes[info_at + b"/Info".len()..])?;
    let info_obj = find_indirect_object(bytes, obj_num)?;
    let title = pdf_string_value(info_obj, b"/Title")?;
    Some(title)
}

/// Resolve a PDF literal/hex string that follows `key` within `obj`.
fn pdf_string_value(obj: &[u8], key: &[u8]) -> Option<String> {
    let at = find_bytes(obj, key)?;
    let mut i = at + key.len();
    while i < obj.len() && obj[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= obj.len() {
        return None;
    }
    match obj[i] {
        b'(' => {
            // Literal string: scan to the matching ')' honoring escapes/nesting.
            let start = i + 1;
            let mut depth = 1usize;
            let mut j = start;
            let mut end = None;
            while j < obj.len() {
                match obj[j] {
                    b'\\' => {
                        j += 2;
                        continue;
                    }
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(j);
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            let end = end?;
            let decoded = decode_pdf_literal(&obj[start..end]);
            Some(decoded)
        }
        b'<' => {
            let start = i + 1;
            let rel = find_bytes(&obj[start..], b">")?;
            let hex = &obj[start..start + rel];
            Some(decode_pdf_hex(hex))
        }
        _ => None,
    }
}

/// Decode a PDF literal string body: `\ddd` octal escapes and `\c` simple
/// escapes, then interpret the bytes as UTF-16 when a BOM is present, else
/// PDFDocEncoding (approximated as Latin-1).
fn decode_pdf_literal(raw: &[u8]) -> String {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'\\' if i + 1 < raw.len() => {
                let next = raw[i + 1];
                match next {
                    b'n' => {
                        bytes.push(b'\n');
                        i += 2;
                    }
                    b'r' => {
                        bytes.push(b'\r');
                        i += 2;
                    }
                    b't' => {
                        bytes.push(b'\t');
                        i += 2;
                    }
                    b'b' => {
                        bytes.push(0x08);
                        i += 2;
                    }
                    b'f' => {
                        bytes.push(0x0c);
                        i += 2;
                    }
                    b'(' => {
                        bytes.push(b'(');
                        i += 2;
                    }
                    b')' => {
                        bytes.push(b')');
                        i += 2;
                    }
                    b'\\' => {
                        bytes.push(b'\\');
                        i += 2;
                    }
                    b'0'..=b'7' => {
                        let mut value = 0u32;
                        let mut count = 0;
                        let mut k = i + 1;
                        while k < raw.len() && count < 3 && (b'0'..=b'7').contains(&raw[k]) {
                            value = value * 8 + (raw[k] - b'0') as u32;
                            count += 1;
                            k += 1;
                        }
                        bytes.push((value & 0xff) as u8);
                        i = k;
                    }
                    // Line continuation: backslash-newline is ignored.
                    b'\n' => i += 2,
                    _ => {
                        bytes.push(next);
                        i += 2;
                    }
                }
            }
            b => {
                bytes.push(b);
                i += 1;
            }
        }
    }
    decode_pdf_bytes(&bytes)
}

/// Decode a PDF hex string body.
fn decode_pdf_hex(hex: &[u8]) -> String {
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let mut i = 0;
    while i + 1 < hex.len() {
        let hi = (hex[i] as char).to_digit(16);
        let lo = (hex[i + 1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => {
                bytes.push((h * 16 + l) as u8);
                i += 2;
            }
            _ => i += 1,
        }
    }
    decode_pdf_bytes(&bytes)
}

/// Interpret decoded PDF string bytes: UTF-16 when a BOM is present, else
/// Latin-1/PDFDocEncoding.
fn decode_pdf_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff {
        return utf16_be(&bytes[2..]);
    }
    if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe {
        return utf16_le(&bytes[2..]);
    }
    bytes
        .iter()
        .map(|&b| char::from_u32(b as u32).unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Index of the last occurrence of `needle` in `hay`.
fn rfind_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (0..=(hay.len() - needle.len()))
        .rev()
        .find(|&i| &hay[i..i + needle.len()] == needle)
}

/// Index of the first occurrence of `needle` in `hay`.
fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (0..=(hay.len() - needle.len())).find(|&i| &hay[i..i + needle.len()] == needle)
}

/// Parse the first non-negative integer in `s`, skipping leading whitespace.
fn parse_leading_u32(s: &[u8]) -> Option<u32> {
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < s.len() && s[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    std::str::from_utf8(&s[start..i]).ok()?.parse().ok()
}

/// Find the body of the indirect object `<obj_num> <gen> obj ... endobj`,
/// tolerating any generation number and requiring a token boundary before the
/// object number.
fn find_indirect_object(bytes: &[u8], obj_num: u32) -> Option<&[u8]> {
    let prefix = format!("{obj_num} ");
    let prefix = prefix.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = find_bytes(&bytes[pos..], prefix) {
        let abs = pos + rel;
        let boundary_ok = abs == 0 || bytes[abs - 1].is_ascii_whitespace();
        if boundary_ok {
            // parse_gen_then_obj returns an offset relative to the slice that
            // starts just after "<obj_num> "; convert it back to absolute.
            if let Some(rel_body) = parse_gen_then_obj(&bytes[abs + prefix.len()..]) {
                let body_start = abs + prefix.len() + rel_body;
                let body = &bytes[body_start..];
                let end = find_bytes(body, b"endobj")?;
                return Some(&bytes[body_start..body_start + end]);
            }
        }
        pos = abs + 1;
    }
    None
}

/// After an object number, expect `<gen><space>obj`; return the offset just
/// after the `obj` keyword.
fn parse_gen_then_obj(s: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    let gen_start = i;
    while i < s.len() && s[i].is_ascii_digit() {
        i += 1;
    }
    if i == gen_start {
        return None;
    }
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    if i + 3 <= s.len() && &s[i..i + 3] == b"obj" {
        let after = i + 3;
        if after >= s.len() || s[after].is_ascii_whitespace() {
            return Some(after);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Vorbis Comments (FLAC and Ogg-Vorbis) title extraction
// ---------------------------------------------------------------------------

/// Read a little-endian u32 at `*pos`, advancing `pos` by 4. `None` when the
/// input is too short.
fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    if *pos + 4 > bytes.len() {
        return None;
    }
    let value = u32::from_le_bytes([
        bytes[*pos],
        bytes[*pos + 1],
        bytes[*pos + 2],
        bytes[*pos + 3],
    ]);
    *pos += 4;
    Some(value)
}

/// Parse a Vorbis Comments block payload and return its `TITLE` value.
///
/// Layout: `vendor_length` (u32 LE), vendor string, `comment_count` (u32 LE),
/// then `comment_count` entries each `length` (u32 LE) + `FIELD=value` (UTF-8).
/// Field names are matched case-insensitively per the Vorbis spec. The first
/// non-empty `TITLE` wins; a missing or empty title yields `None`. Every length
/// is bounds-checked so a corrupt or truncated block fails closed instead of
/// allocating or reading out of bounds.
fn vorbis_comments_title(payload: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let vendor_len = read_u32_le(payload, &mut pos)? as usize;
    if vendor_len > 4096 || pos + vendor_len > payload.len() {
        return None;
    }
    pos += vendor_len;
    let count = read_u32_le(payload, &mut pos)? as usize;
    // A corrupt count must not drive an unbounded loop.
    if count > 100_000 {
        return None;
    }
    for _ in 0..count {
        let len = read_u32_le(payload, &mut pos)? as usize;
        if len > 256 * 1024 || pos + len > payload.len() {
            return None;
        }
        let comment = &payload[pos..pos + len];
        pos += len;
        if let Some(eq) = comment.iter().position(|&b| b == b'=') {
            let field = &comment[..eq];
            let value = &comment[eq + 1..];
            if field.eq_ignore_ascii_case(b"TITLE") {
                let text = String::from_utf8_lossy(value);
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

/// Extract the title from a FLAC file's VORBIS_COMMENT metadata block (type 4).
///
/// FLAC layout: `fLaC` magic, then a sequence of metadata blocks, each a
/// 1-byte header (bit 7 = last-block flag, bits 0-6 = type), a 3-byte
/// big-endian length, and the payload. Only the single VORBIS_COMMENT block is
/// read; the stream is otherwise ignored.
fn flac_title(bytes: &[u8]) -> Option<String> {
    if !bytes.starts_with(b"fLaC") {
        return None;
    }
    let mut pos = 4usize;
    let mut blocks = 0u32;
    loop {
        if pos + 4 > bytes.len() {
            return None;
        }
        let header = bytes[pos];
        let last = header & 0x80 != 0;
        let block_type = header & 0x7F;
        let len = ((bytes[pos + 1] as usize) << 16)
            | ((bytes[pos + 2] as usize) << 8)
            | (bytes[pos + 3] as usize);
        let payload_start = pos + 4;
        let payload_end = payload_start.checked_add(len)?;
        if payload_end > bytes.len() {
            return None;
        }
        if block_type == 4 {
            // VORBIS_COMMENT: this is the only comment block; its result (even
            // `None` when there is no title) is final.
            return vorbis_comments_title(&bytes[payload_start..payload_end]);
        }
        pos = payload_end;
        blocks += 1;
        if blocks > 10_000 {
            return None;
        }
        if last {
            return None;
        }
    }
}

/// Bound on a single reassembled Ogg packet while hunting for the comment
/// header. Comfortably above any real Vorbis comment packet.
const MAX_OGG_PACKET: usize = 16 * 1024 * 1024;

/// Return the title when `packet` is an Ogg-Vorbis comment header
/// (`0x03 "vorbis"` followed by a Vorbis Comments structure), else `None`.
fn maybe_vorbis_comment_title(packet: &[u8]) -> Option<String> {
    if packet.len() > 7 && packet[0] == 0x03 && &packet[1..7] == b"vorbis" {
        return vorbis_comments_title(&packet[7..]);
    }
    None
}

/// Extract the title from an Ogg-Vorbis stream by reassembling packets from the
/// Ogg page stream and parsing the comment header packet.
///
/// Ogg pages are walked with a bounded segment-table decode; packets are
/// reassembled across pages (a lacing value < 255 ends a packet). CRC checksums
/// are not verified — this is a naming hint, and any structural anomaly yields
/// `None` rather than a guess.
fn ogg_title(bytes: &[u8]) -> Option<String> {
    if !bytes.starts_with(b"OggS") {
        return None;
    }
    let mut pos = 0usize;
    let mut current: Vec<u8> = Vec::new();
    let mut pages = 0u32;
    while pos + 27 <= bytes.len() {
        if pages >= 10_000 {
            return None;
        }
        if &bytes[pos..pos + 4] != b"OggS" {
            return None;
        }
        let seg_count = bytes[pos + 26] as usize;
        let header_end = pos + 27 + seg_count;
        if header_end > bytes.len() {
            return None;
        }
        let segment_table = &bytes[pos + 27..header_end];
        let body_start = header_end;
        // segment_table is at most 255 entries of at most 255 bytes, so this
        // sum cannot overflow.
        let body_len: usize = segment_table.iter().map(|&l| l as usize).sum();
        if body_start + body_len > bytes.len() {
            return None;
        }
        let body = &bytes[body_start..body_start + body_len];
        let mut off = 0usize;
        for &lacing in segment_table {
            let n = lacing as usize;
            if off + n > body.len() {
                return None;
            }
            current.extend_from_slice(&body[off..off + n]);
            off += n;
            if current.len() > MAX_OGG_PACKET {
                return None;
            }
            if n < 255 {
                // A complete packet: check it for the Vorbis comment header.
                if let Some(title) = maybe_vorbis_comment_title(&current) {
                    return Some(title);
                }
                current.clear();
            }
        }
        pos = body_start + body_len;
        pages += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// PNG text-chunk title extraction
// ---------------------------------------------------------------------------

/// Bound on decompressed text-chunk output (deflate-bomb guard).
const MAX_INFLATED_BYTES: u64 = 4 * 1024 * 1024;

/// Decompress a zlib stream, bounded by [`MAX_INFLATED_BYTES`].
fn inflate_limited(compressed: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    let decoder = flate2::read::ZlibDecoder::new(compressed);
    if decoder
        .take(MAX_INFLATED_BYTES)
        .read_to_end(&mut out)
        .is_err()
    {
        return None;
    }
    Some(out)
}

/// Decode one PNG text chunk (`tEXt`, `iTXt`, or `zTXt`) into its keyword and
/// text. Returns `None` for a malformed chunk.
fn png_text_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Option<(String, String)> {
    let nul = data.iter().position(|&b| b == 0)?;
    let keyword = String::from_utf8_lossy(&data[..nul]).into_owned();
    let rest = &data[nul + 1..];
    let text = if chunk_type == b"tEXt" {
        // tEXt text is ISO 8859-1: each byte is one code point.
        rest.iter()
            .map(|&b| char::from_u32(b as u32).unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect::<String>()
    } else if chunk_type == b"iTXt" {
        // iTXt: compression_flag(1) compression_method(1) language\0
        //       translated_keyword\0 text(UTF-8). Compressed text is not named.
        if rest.len() < 2 || rest[0] != 0 {
            return None;
        }
        let mut p = 2usize;
        let lang_end = rest[p..].iter().position(|&b| b == 0)? + p;
        p = lang_end + 1;
        let tr_end = rest[p..].iter().position(|&b| b == 0)? + p;
        p = tr_end + 1;
        String::from_utf8_lossy(&rest[p..]).into_owned()
    } else {
        // zTXt: compression_method(1) then a zlib-deflate stream.
        if rest.len() < 2 {
            return None;
        }
        let inflated = inflate_limited(&rest[1..])?;
        String::from_utf8_lossy(&inflated).into_owned()
    };
    Some((keyword, text))
}

/// Extract a title from a PNG's text chunks.
///
/// Scans the chunk chain for `tEXt`/`iTXt`/`zTXt` chunks whose keyword is
/// `Title` (preferred) or `Description` (fallback), matched case-insensitively.
/// Chunk lengths are bounds-checked and the walk stops at the first `Title`;
/// a truncated or malformed chain yields `None`. CRC fields are not verified.
fn png_title(bytes: &[u8]) -> Option<String> {
    if !bytes.starts_with(&PNG_SIGNATURE[..]) {
        return None;
    }
    let mut pos = 8usize;
    let mut chunks = 0u32;
    let mut description: Option<String> = None;
    while pos + 8 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let chunk_type = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len)?;
        // A chunk is length(4) + type(4) + data + CRC(4).
        if data_end + 4 > bytes.len() {
            return None;
        }
        let data = &bytes[data_start..data_end];
        if let Ok(chunk_type) = <&[u8; 4]>::try_from(chunk_type) {
            if chunk_type == b"tEXt" || chunk_type == b"iTXt" || chunk_type == b"zTXt" {
                if let Some((keyword, text)) = png_text_chunk(chunk_type, data) {
                    let keyword = keyword.trim();
                    let text = text.trim();
                    if text.is_empty() {
                        // Ignore; keep scanning for a non-empty title.
                    } else if keyword.eq_ignore_ascii_case("title") {
                        return Some(text.to_string());
                    } else if keyword.eq_ignore_ascii_case("description") && description.is_none() {
                        description = Some(text.to_string());
                    }
                }
            }
        }
        pos = data_end + 4;
        chunks += 1;
        if chunks > 1_000_000 {
            return None;
        }
    }
    description
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- sanitize_stem ------------------------------------------------------

    #[test]
    fn sanitize_keeps_plain_titles() {
        assert_eq!(
            sanitize_stem("Quarterly Report").as_deref(),
            Some("Quarterly Report")
        );
        assert_eq!(
            sanitize_stem("  Hello   World  ").as_deref(),
            Some("Hello World")
        );
    }

    #[test]
    fn sanitize_replaces_hostile_characters() {
        assert_eq!(
            sanitize_stem(r#"A<B>:C|"D?\E*F/G\H"#).as_deref(),
            Some("A B C D E F G H")
        );
    }

    #[test]
    fn sanitize_drops_control_characters() {
        assert_eq!(
            sanitize_stem("Ti\u{0007}tle\u{0000}").as_deref(),
            Some("Title")
        );
    }

    #[test]
    fn sanitize_trims_dots_and_spaces() {
        assert_eq!(sanitize_stem("...Hello...").as_deref(), Some("Hello"));
        assert_eq!(sanitize_stem("  spaced  ").as_deref(), Some("spaced"));
    }

    #[test]
    fn sanitize_rejects_empty_and_reserved() {
        assert_eq!(sanitize_stem("   "), None);
        assert_eq!(sanitize_stem("..."), None);
        assert_eq!(sanitize_stem("CON"), None);
        assert_eq!(sanitize_stem("nul"), None);
        assert_eq!(sanitize_stem("COM1"), None);
        // A reserved prefix that is not itself reserved is fine.
        assert_eq!(sanitize_stem("CONanor"), Some("CONanor".to_string()));
    }

    #[test]
    fn sanitize_caps_length() {
        let long = "x".repeat(300);
        let out = sanitize_stem(&long).unwrap();
        assert_eq!(out.chars().count(), MAX_STEM_CHARS);
    }

    // -- id3_title ----------------------------------------------------------

    /// Build an ID3v2.3 tag with a single text frame.
    fn id3v23_frame(frame_id: &[u8; 4], encoding: u8, text: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(encoding);
        body.extend_from_slice(text);
        let size = body.len() as u32;
        let mut frame = frame_id.to_vec();
        // ID3v2.3 frame size is plain big-endian (not synchsafe).
        frame.extend_from_slice(&size.to_be_bytes());
        frame.extend_from_slice(&[0, 0]); // flags
        frame.extend_from_slice(&body);
        let mut tag = b"ID3".to_vec();
        tag.extend_from_slice(&[3, 0]); // version 2.3
        tag.push(0); // flags
                     // Synchsafe tag size.
        let s = frame.len() as u32;
        tag.extend_from_slice(&[
            ((s >> 21) & 0x7f) as u8,
            ((s >> 14) & 0x7f) as u8,
            ((s >> 7) & 0x7f) as u8,
            (s & 0x7f) as u8,
        ]);
        tag.extend_from_slice(&frame);
        tag
    }

    #[test]
    fn id3_reads_utf8_title() {
        let tag = id3v23_frame(b"TIT2", 3, "Sunset Boulevard".as_bytes());
        assert_eq!(id3_title(&tag).as_deref(), Some("Sunset Boulevard"));
    }

    #[test]
    fn id3_reads_utf16_title_with_bom() {
        let mut text = vec![0xFF, 0xFE]; // UTF-16LE BOM
        for u in "Café Night".encode_utf16() {
            text.extend_from_slice(&u16::to_le_bytes(u));
        }
        let tag = id3v23_frame(b"TIT2", 1, &text);
        assert_eq!(id3_title(&tag).as_deref(), Some("Café Night"));
    }

    #[test]
    fn id3_reads_latin1_title() {
        // ISO-8859-1: "É" is the single byte 0xC9 (not UTF-8's two bytes).
        let latin1: &[u8] = &[0xC9, b't', b'o', b'i', b'l', b'e'];
        let tag = id3v23_frame(b"TIT2", 0, latin1);
        assert_eq!(id3_title(&tag).as_deref(), Some("Étoile"));
    }

    #[test]
    fn id3_finds_title_after_other_frames() {
        // Build an ID3v2.3 tag with a TALB frame followed by a TIT2 frame.
        let mut body = Vec::new();
        for (id, text) in [
            (b"TALB".as_slice(), b"An Album".as_slice()),
            (b"TIT2".as_slice(), b"Track Name".as_slice()),
        ] {
            let mut frame_body = vec![3u8]; // UTF-8
            frame_body.extend_from_slice(text);
            body.extend_from_slice(id);
            body.extend_from_slice(&(frame_body.len() as u32).to_be_bytes());
            body.extend_from_slice(&[0, 0]); // flags
            body.extend_from_slice(&frame_body);
        }
        let mut tag = b"ID3".to_vec();
        tag.extend_from_slice(&[3, 0, 0]);
        let s = body.len() as u32;
        tag.extend_from_slice(&[
            ((s >> 21) & 0x7f) as u8,
            ((s >> 14) & 0x7f) as u8,
            ((s >> 7) & 0x7f) as u8,
            (s & 0x7f) as u8,
        ]);
        tag.extend_from_slice(&body);
        assert_eq!(id3_title(&tag).as_deref(), Some("Track Name"));
    }

    #[test]
    fn id3_returns_none_without_title() {
        let tag = id3v23_frame(b"TALB", 3, b"Only Album");
        assert_eq!(id3_title(&tag), None);
    }

    #[test]
    fn id3_rejects_non_id3_and_garbage() {
        assert_eq!(id3_title(b"not an mp3 at all......."), None);
        assert_eq!(id3_title(b"ID3"), None); // too short
                                             // Truncated frame: header says more data than present.
        let mut tag = b"ID3".to_vec();
        tag.extend_from_slice(&[3, 0, 0]);
        tag.extend_from_slice(&[0, 0, 0, 200]); // synchsafe size 200 (absent)
        tag.extend_from_slice(b"TIT2");
        tag.extend_from_slice(&[0, 0, 0, 50]);
        tag.extend_from_slice(&[3]);
        assert_eq!(id3_title(&tag), None);
    }

    // -- suggest_name -------------------------------------------------------

    #[test]
    fn suggest_recognizes_id3() {
        let tag = id3v23_frame(b"TIT2", 3, b"Detected Track");
        let s = suggest_name(&tag).unwrap();
        assert_eq!(s.title, "Detected Track");
        assert_eq!(s.source, "id3_title");
    }

    #[test]
    fn suggest_returns_none_for_pdf_without_info_and_random() {
        // A PDF with no /Info dictionary yields no name (not a guess).
        assert_eq!(suggest_name(b"%PDF-1.4 ...."), None);
        assert_eq!(suggest_name(b"random bytes here"), None);
        assert_eq!(suggest_name(b""), None);
    }

    #[test]
    fn suggest_recognizes_minimal_docx_title() {
        let docx = minimal_docx_with_title("Annual Report");
        let s = suggest_name(&docx).unwrap();
        assert_eq!(s.title, "Annual Report");
        assert_eq!(s.source, "office_title");
    }

    // -- pdf_title ----------------------------------------------------------

    #[test]
    fn pdf_reads_literal_title() {
        let pdf = b"%PDF-1.4\n4 0 obj\n<< /Title (My Document) >>\nendobj\ntrailer\n<< /Info 4 0 R /Root 1 0 R >>\nstartxref\n0\n%%EOF\n";
        assert_eq!(pdf_title(pdf).as_deref(), Some("My Document"));
    }

    #[test]
    fn pdf_reads_hex_title() {
        // <48656C6C6F> is "Hello" in hex.
        let pdf = b"%PDF-1.4\n4 0 obj\n<< /Title <48656C6C6F> >>\nendobj\ntrailer\n<< /Info 4 0 R >>\nstartxref\n0\n%%EOF\n";
        assert_eq!(pdf_title(pdf).as_deref(), Some("Hello"));
    }

    #[test]
    fn pdf_reads_utf16be_title() {
        // FEFF BOM + "Hi" in UTF-16BE.
        let pdf = b"%PDF-1.4\n4 0 obj\n<< /Title <FEFF00480069> >>\nendobj\ntrailer\n<< /Info 4 0 R >>\nstartxref\n0\n%%EOF\n";
        assert_eq!(pdf_title(pdf).as_deref(), Some("Hi"));
    }

    #[test]
    fn pdf_handles_octal_escapes() {
        // \110\145\154\154\157 is "Hello" in octal.
        let pdf = b"%PDF-1.4\n4 0 obj\n<< /Title (\\110\\145\\154\\154\\157) >>\nendobj\ntrailer\n<< /Info 4 0 R >>\nstartxref\n0\n%%EOF\n";
        assert_eq!(pdf_title(pdf).as_deref(), Some("Hello"));
    }

    #[test]
    fn pdf_prefers_info_over_bookmark_title() {
        // A bookmark /Title (object 5) and an Info /Title (object 4); the Info
        // one must win because the trailer references /Info 4 0 R.
        let pdf = b"%PDF-1.4\n5 0 obj\n<< /Title (Bookmark Title) >>\nendobj\n4 0 obj\n<< /Title (Info Title) >>\nendobj\ntrailer\n<< /Info 4 0 R >>\nstartxref\n0\n%%EOF\n";
        assert_eq!(pdf_title(pdf).as_deref(), Some("Info Title"));
    }

    #[test]
    fn pdf_ignores_bookmark_title_without_info() {
        // A /Title exists but there is no /Info reference: no document title.
        let pdf = b"%PDF-1.4\n5 0 obj\n<< /Title (Bookmark Title) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n";
        assert_eq!(pdf_title(pdf), None);
    }

    #[test]
    fn pdf_no_info_returns_none() {
        let pdf = b"%PDF-1.4\ntrailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n";
        assert_eq!(pdf_title(pdf), None);
    }

    #[test]
    fn pdf_title_flows_through_suggest_name() {
        let pdf = b"%PDF-1.4\n4 0 obj\n<< /Title (Quarterly Report) >>\nendobj\ntrailer\n<< /Info 4 0 R >>\nstartxref\n0\n%%EOF\n";
        let s = suggest_name(pdf).unwrap();
        assert_eq!(s.title, "Quarterly Report");
        assert_eq!(s.source, "pdf_title");
    }

    #[test]
    fn rename_uses_pdf_title() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("carved_000000000abc.pdf");
        let pdf = b"%PDF-1.4\n4 0 obj\n<< /Title (Recovered Paper) >>\nendobj\ntrailer\n<< /Info 4 0 R >>\nstartxref\n0\n%%EOF\n";
        std::fs::write(&path, pdf).unwrap();
        let outcome = rename_output_by_metadata(&path).unwrap();
        assert!(outcome.renamed);
        assert_eq!(outcome.path, dir.path().join("Recovered Paper.pdf"));
        assert_eq!(outcome.source, Some("pdf_title"));
    }

    // -- JPEG EXIF datetime -------------------------------------------------

    #[test]
    fn suggest_recognizes_jpeg_exif_datetime() {
        let jpeg = jpeg_with_exif_datetime("2024:06:15 14:30:22");
        let s = suggest_name(&jpeg).unwrap();
        assert_eq!(s.title, "2024-06-15_14-30-22");
        assert_eq!(s.source, "exif_datetime");
    }

    #[test]
    fn exif_datetime_to_stem_handles_raw_and_normalized() {
        assert_eq!(
            exif_datetime_to_stem("2024:06:15 14:30:22").as_deref(),
            Some("2024-06-15_14-30-22")
        );
        assert_eq!(
            exif_datetime_to_stem("2024-06-15T14:30:22").as_deref(),
            Some("2024-06-15_14-30-22")
        );
        // Date-only is fine.
        assert_eq!(
            exif_datetime_to_stem("2024-06-15").as_deref(),
            Some("2024-06-15")
        );
        // No leading four-digit year: rejected.
        assert_eq!(exif_datetime_to_stem("not-a-date-at-all!"), None);
    }

    #[test]
    fn jpeg_without_exif_yields_no_name() {
        // SOI + EOI only: a valid JPEG marker frame with no APP1 EXIF segment.
        let jpeg = vec![0xFF, 0xD8, 0xFF, 0xD9];
        assert_eq!(suggest_name(&jpeg), None);
    }

    #[test]
    fn malformed_exif_datetime_is_rejected() {
        // A DateTime tag whose value is not a timestamp yields no name.
        let jpeg = jpeg_with_exif_datetime("xxxxxxxxxxxxxxxxxxx");
        assert_eq!(suggest_name(&jpeg), None);
    }

    #[test]
    fn rename_uses_jpeg_exif_datetime() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("carved_000000000abc.jpg");
        let jpeg = jpeg_with_exif_datetime("2024:06:15 14:30:22");
        std::fs::write(&path, &jpeg).unwrap();
        let outcome = rename_output_by_metadata(&path).unwrap();
        assert!(outcome.renamed);
        assert_eq!(outcome.path, dir.path().join("2024-06-15_14-30-22.jpg"));
        assert_eq!(outcome.source, Some("exif_datetime"));
    }

    // -- rename_output_by_metadata -----------------------------------------

    #[test]
    fn rename_uses_id3_title_and_preserves_extension() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("carved_000000000123.mp3");
        let tag = id3v23_frame(b"TIT2", 3, b"Final Name");
        std::fs::write(&path, &tag).unwrap();

        let outcome = rename_output_by_metadata(&path).unwrap();
        assert!(outcome.renamed);
        assert_eq!(outcome.path, dir.path().join("Final Name.mp3"));
        assert_eq!(outcome.source, Some("id3_title"));
        assert!(!path.exists());
        assert!(outcome.path.exists());
    }

    #[test]
    fn rename_never_overwrites_and_suffixes() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("carved_a.mp3");
        let b = dir.path().join("carved_b.mp3");
        let existing = dir.path().join("Same Title.mp3");
        std::fs::write(&existing, b"occupied").unwrap();
        let tag = id3v23_frame(b"TIT2", 3, b"Same Title");
        std::fs::write(&a, &tag).unwrap();
        std::fs::write(&b, &tag).unwrap();

        let first = rename_output_by_metadata(&a).unwrap();
        assert!(first.renamed);
        assert_eq!(first.path, dir.path().join("Same Title-1.mp3"));

        let second = rename_output_by_metadata(&b).unwrap();
        assert!(second.renamed);
        assert_eq!(second.path, dir.path().join("Same Title-2.mp3"));
        // The pre-existing file was untouched.
        assert_eq!(std::fs::read(&existing).unwrap(), b"occupied");
    }

    #[test]
    fn rename_leaves_non_media_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("carved_000000000000.bin");
        std::fs::write(&path, b"just some random bytes").unwrap();
        let outcome = rename_output_by_metadata(&path).unwrap();
        assert!(!outcome.renamed);
        assert_eq!(outcome.path, path);
    }

    #[test]
    fn rename_skips_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("carved_big.mp3");
        // A file larger than MAX_NAMING_BYTES must not be read for naming.
        let mut bytes = Vec::with_capacity((MAX_NAMING_BYTES + 16) as usize);
        bytes.extend_from_slice(b"ID3");
        bytes.resize(MAX_NAMING_BYTES as usize + 16, 0);
        std::fs::write(&path, bytes).unwrap();
        let outcome = rename_output_by_metadata(&path).unwrap();
        assert!(!outcome.renamed);
        assert_eq!(outcome.path, path);
    }

    #[test]
    fn rename_keeps_name_when_already_matching() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Already Good.mp3");
        let tag = id3v23_frame(b"TIT2", 3, b"Already Good");
        std::fs::write(&path, &tag).unwrap();
        let outcome = rename_output_by_metadata(&path).unwrap();
        assert!(!outcome.renamed);
        assert_eq!(outcome.path, path);
    }

    // -- helpers ------------------------------------------------------------

    /// Build a minimal JPEG carrying an APP1 EXIF segment whose IFD0 has a
    /// single DateTime (0x0132) tag with the given value. Enough for
    /// `exif::parse` to extract a capture timestamp.
    fn jpeg_with_exif_datetime(datetime: &str) -> Vec<u8> {
        // Little-endian TIFF: header, IFD0 with one entry, then the string.
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II*\0"); // 0..4
        tiff.extend_from_slice(&8u32.to_le_bytes()); // 4..8 IFD0 offset
        tiff.extend_from_slice(&1u16.to_le_bytes()); // 8..10 one entry
        tiff.extend_from_slice(&0x0132u16.to_le_bytes()); // tag: DateTime
        tiff.extend_from_slice(&2u16.to_le_bytes()); // type: ASCII
        tiff.extend_from_slice(&(datetime.len() as u32 + 1).to_le_bytes()); // count (+NUL)
        tiff.extend_from_slice(&26u32.to_le_bytes()); // value offset (after IFD)
        tiff.extend_from_slice(&0u32.to_le_bytes()); // next IFD = 0
        tiff.extend_from_slice(datetime.as_bytes()); // 26.. string
        tiff.push(0); // NUL terminator

        // Wrap the TIFF in an APP1 "Exif\0\0" segment after the SOI marker.
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend_from_slice(&[0xFF, 0xE1]); // APP1
        let app1_len = (2 + 6 + tiff.len()) as u16; // length covers itself + "Exif\0\0" + TIFF
        jpeg.extend_from_slice(&app1_len.to_be_bytes());
        jpeg.extend_from_slice(b"Exif\0\0");
        jpeg.extend_from_slice(&tiff);
        jpeg
    }

    /// Build a minimal stored (uncompressed) OOXML docx ZIP whose
    /// `docProps/core.xml` carries `dc:title`. Enough for docmeta's manual ZIP
    /// parser to identify the package and read the title.
    fn minimal_docx_with_title(title: &str) -> Vec<u8> {
        let core = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
             <cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><dc:title>{title}</dc:title></cp:coreProperties>"
        );
        let document = b"<?xml version=\"1.0\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"></w:document>".to_vec();
        let entries: [(&[u8], &[u8]); 2] = [
            (b"word/document.xml".as_slice(), document.as_slice()),
            (b"docProps/core.xml".as_slice(), core.as_bytes()),
        ];

        let mut zip = Vec::new();
        let mut central = Vec::new();
        let mut offset = 0u32;
        for (name, data) in entries {
            let crc = crc32(data);
            // Local file header.
            zip.extend_from_slice(b"PK\x03\x04");
            zip.extend_from_slice(&[20, 0]); // version needed
            zip.extend_from_slice(&[0, 0]); // flags
            zip.extend_from_slice(&[0, 0]); // method: stored
            zip.extend_from_slice(&[0, 0, 0, 0]); // mod time/date
            zip.extend_from_slice(&crc.to_le_bytes());
            zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
            zip.extend_from_slice(name);
            let data_start = zip.len() as u32;
            zip.extend_from_slice(data);

            // Central directory record.
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&[20, 0]); // version made by
            central.extend_from_slice(&[20, 0]); // version needed
            central.extend_from_slice(&[0, 0]); // flags
            central.extend_from_slice(&[0, 0]); // method
            central.extend_from_slice(&[0, 0, 0, 0]); // time/date
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&[0, 0, 0, 0]); // disk number start + internal attrs
            central.extend_from_slice(&0u32.to_le_bytes()); // external file attrs (4 bytes)
            central.extend_from_slice(&offset.to_le_bytes()); // relative offset of local header
            central.extend_from_slice(name);
            offset = data_start + data.len() as u32;
        }
        let cd_offset = zip.len() as u32;
        zip.extend_from_slice(&central);
        // End of central directory record.
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0, 0, 0, 0]); // disk numbers
        zip.extend_from_slice(&(entries.len() as u16).to_le_bytes()); // records on this disk
        zip.extend_from_slice(&(entries.len() as u16).to_le_bytes()); // total records
        zip.extend_from_slice(&(central.len() as u32).to_le_bytes()); // central directory size
        zip.extend_from_slice(&cd_offset.to_le_bytes()); // central directory offset
        zip.extend_from_slice(&[0, 0]); // comment length
        zip
    }

    fn crc32(data: &[u8]) -> u32 {
        // CRC-32 (IEEE) used by ZIP.
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= byte as u32;
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xEDB8_8320 * (crc & 1));
            }
        }
        !crc
    }

    // -- FLAC / Ogg Vorbis Comments -----------------------------------------

    /// Build a minimal FLAC file: `fLaC` magic, a STREAMINFO block, then a
    /// VORBIS_COMMENT block carrying (or omitting) a `TITLE` field.
    fn flac_test_file(comment_title: Option<&str>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"fLaC");
        // STREAMINFO (type 0), 34-byte payload, not the last block.
        out.push(0x00);
        out.extend_from_slice(&[0x00, 0x00, 34]);
        out.extend_from_slice(&[0u8; 34]);
        // VORBIS_COMMENT (type 4), marked as the last block.
        let mut vc = Vec::new();
        let vendor = b"relift";
        vc.extend_from_slice(&(vendor.len() as u32).to_le_bytes()); // vendor length
        vc.extend_from_slice(vendor);
        vc.extend_from_slice(&1u32.to_le_bytes()); // comment count
        let comment = match comment_title {
            Some(title) => format!("TITLE={title}"),
            None => "ARTIST=Someone".to_string(),
        };
        vc.extend_from_slice(&(comment.len() as u32).to_le_bytes());
        vc.extend_from_slice(comment.as_bytes());
        vc.push(0x01); // framing bit
        vc.push(0x00); // padding
        out.push(0x84); // header: last=1 (0x80), type=4 (0x04)
        let len = vc.len();
        out.extend_from_slice(&[
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]);
        out.extend_from_slice(&vc);
        out
    }

    #[test]
    fn flac_reads_vorbis_comment_title() {
        assert_eq!(
            flac_title(&flac_test_file(Some("My Song"))).as_deref(),
            Some("My Song")
        );
    }

    #[test]
    fn flac_without_title_returns_none() {
        assert_eq!(flac_title(&flac_test_file(None)), None);
    }

    #[test]
    fn flac_rejects_non_flac_and_truncated() {
        assert_eq!(flac_title(b"not a flac file at all!!"), None);
        assert_eq!(flac_title(b"fLaC"), None); // magic only, no blocks
                                               // A block header claiming more payload than present.
        let mut truncated = b"fLaC".to_vec();
        truncated.push(0x00); // type 0, not last
        truncated.extend_from_slice(&[0x00, 0x01, 0x00]); // length 256
        truncated.extend_from_slice(&[0u8; 10]); // far less than 256
        assert_eq!(flac_title(&truncated), None);
    }

    /// Build one single-packet Ogg page (CRC not verified by the parser).
    fn ogg_test_page(payload: &[u8], seq: u32) -> Vec<u8> {
        let mut page = Vec::new();
        page.extend_from_slice(b"OggS");
        page.push(0); // version
        page.push(0x00); // header type
        page.extend_from_slice(&[0u8; 8]); // granule position
        page.extend_from_slice(&1u32.to_le_bytes()); // bitstream serial
        page.extend_from_slice(&seq.to_le_bytes()); // page sequence
        page.extend_from_slice(&[0u8; 4]); // CRC checksum
        assert!(payload.len() < 255, "test packets must be single-segment");
        page.push(1); // segment count
        page.push(payload.len() as u8); // lacing value
        page.extend_from_slice(payload);
        page
    }

    /// Build a two-page Ogg-Vorbis stream: an identification packet, then a
    /// comment-header packet carrying `TITLE=Ogg Song`.
    fn ogg_test_file() -> Vec<u8> {
        let mut ident = vec![0x01u8];
        ident.extend_from_slice(b"vorbis");
        ident.extend_from_slice(&[0u8; 22]);
        let mut comment = vec![0x03u8];
        comment.extend_from_slice(b"vorbis");
        let vendor = b"relift";
        comment.extend_from_slice(&(vendor.len() as u32).to_le_bytes()); // vendor length
        comment.extend_from_slice(vendor);
        comment.extend_from_slice(&1u32.to_le_bytes()); // comment count
        let c = b"TITLE=Ogg Song";
        comment.extend_from_slice(&(c.len() as u32).to_le_bytes());
        comment.extend_from_slice(c);
        comment.push(0x01); // framing bit
        comment.push(0x00); // padding
        let mut ogg = ogg_test_page(&ident, 0);
        ogg.extend_from_slice(&ogg_test_page(&comment, 1));
        ogg
    }

    #[test]
    fn ogg_reads_vorbis_comment_title() {
        assert_eq!(ogg_title(&ogg_test_file()).as_deref(), Some("Ogg Song"));
    }

    #[test]
    fn ogg_rejects_non_ogg_and_truncated() {
        assert_eq!(ogg_title(b"RIFF....WAVEfmt "), None);
        assert_eq!(ogg_title(b"OggS"), None); // truncated page header
    }

    // -- PNG text chunks ------------------------------------------------------

    /// Build a PNG text chunk with the given type, keyword, and raw text bytes.
    fn png_text_chunk_bytes(chunk_type: &[u8; 4], keyword: &str, text: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(keyword.as_bytes());
        data.push(0);
        data.extend_from_slice(text);
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&(data.len() as u32).to_be_bytes());
        chunk.extend_from_slice(chunk_type);
        chunk.extend_from_slice(&data);
        chunk.extend_from_slice(&[0u8; 4]); // CRC (not verified by the parser)
        chunk
    }

    /// Assemble a PNG file from the signature plus the given chunks.
    fn png_test_file(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&PNG_SIGNATURE[..]);
        for chunk in chunks {
            out.extend_from_slice(chunk);
        }
        out
    }

    #[test]
    fn png_reads_text_title() {
        let png = png_test_file(&[png_text_chunk_bytes(b"tEXt", "Title", b"My Picture")]);
        assert_eq!(png_title(&png).as_deref(), Some("My Picture"));
    }

    #[test]
    fn png_reads_itxt_title() {
        // iTXt data = keyword\0 compression_flag compression_method lang\0
        //            translated_keyword\0 text(UTF-8).
        let mut data = Vec::new();
        data.extend_from_slice(b"Title");
        data.push(0);
        data.push(0); // compression flag (uncompressed)
        data.push(0); // compression method
        data.extend_from_slice(b"en\0"); // language tag
        data.extend_from_slice(b"\0"); // translated keyword (empty)
        data.extend_from_slice(b"iTXt Title");
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&(data.len() as u32).to_be_bytes());
        chunk.extend_from_slice(b"iTXt");
        chunk.extend_from_slice(&data);
        chunk.extend_from_slice(&[0u8; 4]);
        let png = png_test_file(&[chunk]);
        assert_eq!(png_title(&png).as_deref(), Some("iTXt Title"));
    }

    #[test]
    fn png_reads_ztxt_title() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"Compressed Title").unwrap();
        let compressed = encoder.finish().unwrap();
        let mut data = Vec::new();
        data.extend_from_slice(b"Title");
        data.push(0);
        data.push(0); // compression method
        data.extend_from_slice(&compressed);
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&(data.len() as u32).to_be_bytes());
        chunk.extend_from_slice(b"zTXt");
        chunk.extend_from_slice(&data);
        chunk.extend_from_slice(&[0u8; 4]);
        let png = png_test_file(&[chunk]);
        assert_eq!(png_title(&png).as_deref(), Some("Compressed Title"));
    }

    #[test]
    fn png_prefers_title_over_description() {
        let png = png_test_file(&[
            png_text_chunk_bytes(b"tEXt", "Description", b"A description"),
            png_text_chunk_bytes(b"tEXt", "Title", b"The Title"),
        ]);
        assert_eq!(png_title(&png).as_deref(), Some("The Title"));
    }

    #[test]
    fn png_falls_back_to_description() {
        let png = png_test_file(&[png_text_chunk_bytes(
            b"tEXt",
            "Description",
            b"Just a description",
        )]);
        assert_eq!(png_title(&png).as_deref(), Some("Just a description"));
    }

    #[test]
    fn png_without_title_returns_none() {
        let png = png_test_file(&[png_text_chunk_bytes(b"tEXt", "Author", b"Someone")]);
        assert_eq!(png_title(&png), None);
        // Truncated chunk chain: signature present, then garbage.
        assert_eq!(png_title(b"\x89PNG\r\n\x1A\ntruncated"), None);
    }

    #[test]
    fn suggest_recognizes_flac_ogg_and_png() {
        let flac = suggest_name(&flac_test_file(Some("FLAC Song"))).unwrap();
        assert_eq!(flac.title, "FLAC Song");
        assert_eq!(flac.source, "flac_title");

        let ogg = suggest_name(&ogg_test_file()).unwrap();
        assert_eq!(ogg.title, "Ogg Song");
        assert_eq!(ogg.source, "ogg_title");

        let png = suggest_name(&png_test_file(&[png_text_chunk_bytes(
            b"tEXt",
            "Title",
            b"PNG Shot",
        )]))
        .unwrap();
        assert_eq!(png.title, "PNG Shot");
        assert_eq!(png.source, "png_text");
    }

    #[test]
    fn rename_uses_flac_title() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("carved_000000000abc.flac");
        std::fs::write(&path, flac_test_file(Some("Recovered Track"))).unwrap();
        let outcome = rename_output_by_metadata(&path).unwrap();
        assert!(outcome.renamed);
        assert_eq!(outcome.path, dir.path().join("Recovered Track.flac"));
        assert_eq!(outcome.source, Some("flac_title"));
    }
}
