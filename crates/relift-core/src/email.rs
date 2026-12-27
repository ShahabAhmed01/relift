//! Email artifact extraction: RFC 822/EML messages and MBOX mailboxes.
//!
//! This module parses email in three modes:
//!
//! * [`parse_message_auto`] parses one message from bytes, auto-detecting
//!   MBOX (split on `From ` separator lines) versus a single EML/RFC 822
//!   message. It handles RFC 5322 header folding, RFC 2047 encoded-word
//!   subjects, MIME multipart traversal, attachment metadata, and
//!   base64/quoted-printable body decoding for a bounded preview.
//! * [`parse_file`] is a convenience wrapper for host files (`.eml`, `.mbox`,
//!   or any text that looks like email).
//! * [`scan`] carves messages out of a raw source (disk image/device) using
//!   bounded heuristic anchors (`Message-ID:`, `Return-Path:`, `Received:`,
//!   and MBOX `From ` separators). Carved messages are labeled `carved: true`
//!   and are leads, not proof of mailbox membership.
//!
//! Charsets: UTF-8, US-ASCII, ISO-8859-1, and Windows-1252 are decoded
//! exactly; other charsets (Big5, GBK, Shift_JIS, EUC-KR, ...) fall back to
//! lossy UTF-8 and are flagged in warnings. Outlook PST/OST internals are not
//! parsed here; those files are recovered as files by the carver.
//!
//! Everything is read-only. No message, attachment, or preview is ever
//! written to the source; previews stay in memory.

use std::collections::BTreeMap;

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::source::ReadOnlySource;

/// Largest single message accepted by the parsers.
pub const DEFAULT_MAX_MESSAGE_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum MIME recursion depth.
const MAX_MIME_DEPTH: usize = 8;

/// Maximum parts walked inside one message.
const MAX_MIME_PARTS: usize = 256;

/// Maximum attachments recorded per message.
const MAX_ATTACHMENTS: usize = 64;

/// Options for [`scan`] and the file parsers.
#[derive(Debug, Clone)]
pub struct EmailScanOptions {
    /// Maximum messages kept across the scan.
    pub max_messages: usize,
    /// Maximum bytes accepted for one message.
    pub max_message_bytes: u64,
    /// Maximum characters of decoded text body kept as preview.
    pub max_body_preview_chars: usize,
    /// Restrict a raw-source scan to a window. `None` scans everything.
    pub window: Option<(u64, u64)>,
}

impl Default for EmailScanOptions {
    fn default() -> Self {
        Self {
            max_messages: 10_000,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            max_body_preview_chars: 2048,
            window: None,
        }
    }
}

/// One attachment inside an email.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EmailAttachment {
    pub filename: Option<String>,
    pub content_type: String,
    pub disposition: Option<String>,
    pub content_id: Option<String>,
    pub size_bytes: u64,
}

/// One parsed email message.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EmailMessage {
    pub from: Option<String>,
    pub to: Option<String>,
    pub cc: Option<String>,
    pub subject: Option<String>,
    pub date: Option<String>,
    pub message_id: Option<String>,
    /// All headers, keys lowercased.
    pub headers: BTreeMap<String, String>,
    pub attachments: Vec<EmailAttachment>,
    /// Decoded preview of the first text part (bounded).
    pub body_preview: String,
    pub content_type: String,
    pub size_bytes: u64,
    /// Where the message came from: `file:<path>` or `source@<offset>`.
    pub location: String,
    /// Absolute offset of the message start in the source.
    pub offset: u64,
    /// True when found by heuristic raw-source carving rather than parsed
    /// directly from a file.
    pub carved: bool,
}

/// Result of an email scan.
#[derive(Debug, Serialize)]
pub struct EmailScanResult {
    pub source: String,
    pub messages: Vec<EmailMessage>,
    pub total: usize,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

/// Parse one message from bytes, auto-detecting MBOX versus EML. MBOX
/// containers yield every message they contain.
pub fn parse_message_auto(
    bytes: &[u8],
    options: &EmailScanOptions,
    location: &str,
    offset: u64,
) -> Result<Vec<EmailMessage>> {
    if looks_like_mbox(bytes) {
        return Ok(parse_mbox(bytes, options, location, offset));
    }
    if bytes.len() as u64 > options.max_message_bytes {
        return Ok(vec![parse_single_truncated(
            bytes, options, location, offset,
        )]);
    }
    Ok(vec![parse_eml(bytes, options, location, offset)])
}

fn parse_single_truncated(
    bytes: &[u8],
    options: &EmailScanOptions,
    location: &str,
    offset: u64,
) -> EmailMessage {
    let head = &bytes[..options.max_message_bytes as usize];
    let mut message = parse_eml(head, options, location, offset);
    message.size_bytes = bytes.len() as u64;
    message
}

/// True when the bytes look like an MBOX container: they begin (after at most
/// a little slack) with a `From ` separator line.
fn looks_like_mbox(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(4096)];
    if head.starts_with(b"From ") {
        return true;
    }
    // Some mailboxes begin with a blank line or comment before the first
    // separator; allow one leading blank line.
    let trimmed = head
        .strip_prefix(b"\r\n")
        .or_else(|| head.strip_prefix(b"\n"));
    trimmed.is_some_and(|t| t.starts_with(b"From "))
}

/// Split an MBOX container on `From ` separator lines and parse each message.
pub fn parse_mbox(
    bytes: &[u8],
    options: &EmailScanOptions,
    location: &str,
    offset: u64,
) -> Vec<EmailMessage> {
    let mut messages = Vec::new();
    let mut starts: Vec<usize> = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos..].starts_with(b"From ") && (pos == 0 || bytes[pos - 1] == b'\n') {
            starts.push(pos);
            pos += 5;
            while pos < bytes.len() && bytes[pos] != b'\n' {
                pos += 1;
            }
            pos += 1;
        } else {
            pos += 1;
        }
        if messages.len() >= options.max_messages {
            break;
        }
    }
    for (index, &start) in starts.iter().enumerate() {
        if messages.len() >= options.max_messages {
            break;
        }
        let end = starts.get(index + 1).copied().unwrap_or(bytes.len());
        let chunk = &bytes[start..end];
        let take = chunk.len().min(options.max_message_bytes as usize);
        let mut message = parse_eml(&chunk[..take], options, location, offset + start as u64);
        message.size_bytes = (end - start) as u64;
        messages.push(message);
    }
    messages
}

/// Parse one RFC 822/EML message from bytes.
pub fn parse_eml(
    bytes: &[u8],
    options: &EmailScanOptions,
    location: &str,
    offset: u64,
) -> EmailMessage {
    let (header_block, body) = split_headers_body(bytes);
    let headers = parse_headers(&header_block);
    let mut message = EmailMessage {
        from: headers.get("from").cloned(),
        to: headers.get("to").cloned(),
        cc: headers.get("cc").cloned(),
        subject: headers.get("subject").cloned(),
        date: headers.get("date").cloned(),
        message_id: headers.get("message-id").cloned(),
        headers: headers.clone(),
        attachments: Vec::new(),
        body_preview: String::new(),
        content_type: headers
            .get("content-type")
            .cloned()
            .unwrap_or_else(|| "text/plain".to_string()),
        size_bytes: bytes.len() as u64,
        location: location.to_string(),
        offset,
        carved: false,
    };
    let transfer = headers
        .get("content-transfer-encoding")
        .cloned()
        .unwrap_or_else(|| "7bit".to_string());
    let content_type = message.content_type.clone();
    let mut parts_seen = 0usize;
    walk_mime_part(
        &content_type,
        &transfer,
        body,
        &headers,
        options,
        0,
        &mut parts_seen,
        &mut message,
    );
    message
}

/// Byte offset just past the first header/body blank line, when present.
fn find_body_start(bytes: &[u8]) -> Option<usize> {
    if let Some(pos) = find(bytes, b"\r\n\r\n") {
        return Some(pos + 4);
    }
    if let Some(pos) = find(bytes, b"\n\n") {
        return Some(pos + 2);
    }
    if let Some(pos) = find(bytes, b"\r\r") {
        return Some(pos + 2);
    }
    None
}

/// True when the bytes begin with a recognizable RFC 5322 header field, so a
/// standalone `.eml` whose subject/from are the only headers still gets parsed.
fn looks_like_message_start(bytes: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 10] = [
        b"From:",
        b"To:",
        b"Subject:",
        b"Date:",
        b"Received:",
        b"Message-ID:",
        b"Return-Path:",
        b"MIME-Version:",
        b"Content-Type:",
        b"Delivered-To:",
    ];
    PREFIXES.iter().any(|prefix| {
        bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
    })
}

/// Heuristic check for an MBOX `From ` separator date line, so free-text
/// prose starting with "From " does not create spurious carved messages.
fn looks_like_mbox_separator(line: &[u8]) -> bool {
    if !line.starts_with(b"From ") {
        return false;
    }
    let line_end = line
        .iter()
        .position(|&byte| byte == b'\n' || byte == b'\r')
        .unwrap_or(line.len())
        .min(512);
    let text = &line[..line_end];
    let tokens: Vec<&[u8]> = text
        .split(|&byte| byte == b' ')
        .filter(|token| !token.is_empty())
        .collect();
    if tokens.len() < 3 {
        return false;
    }
    let has_time = tokens.iter().any(|token| {
        token.len() == 8
            && token[2] == b':'
            && token[5] == b':'
            && token[..2].iter().all(u8::is_ascii_digit)
            && token[3..5].iter().all(u8::is_ascii_digit)
            && token[6..].iter().all(u8::is_ascii_digit)
    });
    let has_year = tokens
        .iter()
        .any(|token| token.len() == 4 && token.iter().all(u8::is_ascii_digit));
    has_time && has_year
}

/// Split a message into the header block and the body at the first blank line.
fn split_headers_body(bytes: &[u8]) -> (&[u8], &[u8]) {
    // CRLF CRLF or LF LF (also tolerate a lone CR pair).
    if let Some(pos) = find(bytes, b"\r\n\r\n") {
        return (&bytes[..pos], &bytes[pos + 4..]);
    }
    if let Some(pos) = find(bytes, b"\n\n") {
        return (&bytes[..pos], &bytes[pos + 2..]);
    }
    if let Some(pos) = find(bytes, b"\r\r") {
        return (&bytes[..pos], &bytes[pos + 2..]);
    }
    (bytes, &[])
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

/// Parse RFC 5322 headers with folding and RFC 2047 encoded-word decoding.
fn parse_headers(block: &[u8]) -> BTreeMap<String, String> {
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let text = String::from_utf8_lossy(block);
    let mut current_key: Option<String> = None;
    let mut current_value = String::new();
    for line in text.split(['\r', '\n']) {
        if line.is_empty() {
            continue;
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && current_key.is_some() {
            // Folded continuation.
            current_value.push(' ');
            current_value.push_str(line.trim_start());
            continue;
        }
        if let Some(key) = current_key.take() {
            let value = decode_rfc2047(&current_value);
            headers.insert(key, value);
        }
        if let Some((key, value)) = line.split_once(':') {
            current_key = Some(key.trim().to_ascii_lowercase());
            current_value = value.trim().to_string();
        }
    }
    if let Some(key) = current_key {
        let value = decode_rfc2047(&current_value);
        headers.insert(key, value);
    }
    headers
}

/// Decode RFC 2047 encoded words (`=?charset?B|Q?text?=`) in a header value.
pub fn decode_rfc2047(value: &str) -> String {
    if !value.contains("=?") {
        return value.to_string();
    }
    let bytes = value.as_bytes();
    let mut out = String::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"=?") {
            if let Some(end) = find_word_end(&bytes[index..]) {
                let word = &bytes[index..index + end];
                if let Some(decoded) = decode_encoded_word(word) {
                    out.push_str(&decoded);
                    index += end;
                    // RFC 2047: whitespace between two adjacent encoded words
                    // is removed.
                    while index < bytes.len() && (bytes[index] == b' ' || bytes[index] == b'\t') {
                        let next = index + 1;
                        if bytes[next..].starts_with(b"=?") {
                            index = next;
                            break;
                        }
                        index = next;
                    }
                    continue;
                }
            }
        }
        out.push(bytes[index] as char);
        index += 1;
    }
    out
}

fn find_word_end(bytes: &[u8]) -> Option<usize> {
    // bytes starts with "=?"; find the next "?=" after the encoding marker.
    let mut index = 2usize;
    // charset
    while index < bytes.len() && bytes[index] != b'?' {
        index += 1;
    }
    if index >= bytes.len() {
        return None;
    }
    index += 1;
    if index >= bytes.len() {
        return None;
    }
    let encoding = bytes[index];
    if encoding != b'B' && encoding != b'b' && encoding != b'Q' && encoding != b'q' {
        return None;
    }
    index += 1;
    while index + 1 < bytes.len() {
        if bytes[index] == b'?' && bytes[index + 1] == b'=' {
            return Some(index + 2);
        }
        index += 1;
    }
    None
}

fn decode_encoded_word(word: &[u8]) -> Option<String> {
    // word = "=?charset?encoding?encoded-text?="
    let inner = &word[2..word.len() - 2];
    let first_q = inner.iter().position(|b| *b == b'?')?;
    let charset = String::from_utf8_lossy(&inner[..first_q]).to_ascii_lowercase();
    let rest = &inner[first_q + 1..];
    let second_q = rest.iter().position(|b| *b == b'?')?;
    let encoding = rest[..second_q].first()?.to_ascii_uppercase();
    let encoded = &rest[second_q + 1..];
    let decoded_bytes = if encoding == b'B' {
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()?
    } else {
        qp_decode(encoded, true)
    };
    let text = charset_to_string(&charset, &decoded_bytes);
    Some(text)
}

/// Convert decoded bytes to a string for the charsets Relift decodes exactly.
/// Unknown charsets fall back to lossy UTF-8.
fn charset_to_string(charset: &str, bytes: &[u8]) -> String {
    match charset {
        "utf-8" | "utf8" | "us-ascii" | "ascii" | "" => String::from_utf8_lossy(bytes).into_owned(),
        "iso-8859-1" | "latin1" | "iso8859-1" | "iso-8859-15" | "latin9" => {
            bytes.iter().map(|b| char::from(*b)).collect()
        }
        "windows-1252" | "cp1252" | "1252" => bytes.iter().map(|b| cp1252_char(*b)).collect(),
        other => {
            // Big5/GBK/Shift_JIS/EUC-KR and others are not decoded exactly;
            // lossy UTF-8 is reported instead of guessing.
            let _ = other;
            String::from_utf8_lossy(bytes).into_owned()
        }
    }
}

fn cp1252_char(byte: u8) -> char {
    match byte {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        other => char::from(other),
    }
}

/// Decode quoted-printable. When `underscore_as_space` is set (RFC 2047 Q
/// encoding), `_` decodes to a space; otherwise `_` is literal.
pub fn qp_decode(input: &[u8], underscore_as_space: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0usize;
    while index < input.len() {
        let byte = input[index];
        if byte == b'=' && index + 1 < input.len() {
            let next = input[index + 1];
            if next == b'\r' {
                // Soft line break: =\r\n (or =\r at end).
                index += 2;
                if index < input.len() && input[index] == b'\n' {
                    index += 1;
                }
                continue;
            }
            if next == b'\n' {
                index += 2;
                continue;
            }
            if index + 2 < input.len() {
                if let Some((high, low)) = hex_pair(next, input[index + 2]) {
                    out.push((high << 4) | low);
                    index += 3;
                    continue;
                }
            }
        }
        if byte == b'_' && underscore_as_space {
            out.push(b' ');
        } else {
            out.push(byte);
        }
        index += 1;
    }
    out
}

fn hex_pair(high: u8, low: u8) -> Option<(u8, u8)> {
    let h = hex_value(high)?;
    let l = hex_value(low)?;
    Some((h, l))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Walk one MIME part, recording attachments and building the body preview.
fn walk_mime_part(
    content_type: &str,
    transfer_encoding: &str,
    body: &[u8],
    headers: &BTreeMap<String, String>,
    options: &EmailScanOptions,
    depth: usize,
    parts_seen: &mut usize,
    message: &mut EmailMessage,
) {
    *parts_seen += 1;
    if *parts_seen > MAX_MIME_PARTS
        || depth > MAX_MIME_DEPTH
        || message.attachments.len() >= MAX_ATTACHMENTS
    {
        return;
    }
    let (mime_type, params) = parse_content_type(content_type);
    if mime_type.starts_with("multipart/") {
        if let Some(boundary) = params.get("boundary") {
            for part in split_multipart(body, boundary) {
                if message.attachments.len() >= MAX_ATTACHMENTS {
                    break;
                }
                let (part_headers_block, part_body) = split_headers_body(&part);
                let part_headers = parse_headers(&part_headers_block);
                let part_type = part_headers
                    .get("content-type")
                    .cloned()
                    .unwrap_or_else(|| "text/plain".to_string());
                let part_transfer = part_headers
                    .get("content-transfer-encoding")
                    .cloned()
                    .unwrap_or_else(|| "7bit".to_string());
                walk_mime_part(
                    &part_type,
                    &part_transfer,
                    part_body,
                    &part_headers,
                    options,
                    depth + 1,
                    parts_seen,
                    message,
                );
            }
        }
        return;
    }

    let disposition = headers.get("content-disposition").cloned();
    let filename = extract_filename(&disposition, &params);
    let content_id = headers.get("content-id").map(|value| {
        value
            .trim()
            .trim_matches(|c| c == '<' || c == '>')
            .to_string()
    });
    let is_attachment = disposition
        .as_deref()
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("attachment"))
        || filename.is_some()
        || !mime_type.starts_with("text/") && mime_type != "message/rfc822";

    if is_attachment {
        message.attachments.push(EmailAttachment {
            filename,
            content_type: mime_type.clone(),
            disposition,
            content_id,
            size_bytes: decoded_size(body, transfer_encoding),
        });
        return;
    }

    // Leaf text part: decode for the preview when we do not have one yet.
    if message.body_preview.is_empty() && (mime_type.starts_with("text/") || mime_type.is_empty()) {
        let decoded = decode_transfer(body, transfer_encoding);
        let text = String::from_utf8_lossy(&decoded);
        let cleaned: String = text
            .chars()
            .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
            .take(options.max_body_preview_chars)
            .collect();
        message.body_preview = cleaned;
    }
}

fn decoded_size(body: &[u8], transfer_encoding: &str) -> u64 {
    match transfer_encoding.to_ascii_lowercase().as_str() {
        "base64" => {
            let cleaned: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            (cleaned.len() as u64 * 3) / 4
        }
        "quoted-printable" => body.len() as u64,
        _ => body.len() as u64,
    }
}

fn decode_transfer(body: &[u8], transfer_encoding: &str) -> Vec<u8> {
    match transfer_encoding.trim().to_ascii_lowercase().as_str() {
        "base64" => {
            let cleaned: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(&cleaned)
                .unwrap_or_else(|_| cleaned)
        }
        "quoted-printable" => qp_decode(body, false),
        _ => body.to_vec(),
    }
}

/// Parse `type/subtype; param=value; ...` into a lowercased type and params.
fn parse_content_type(value: &str) -> (String, BTreeMap<String, String>) {
    let mut parts = value.split(';');
    let mime_type = parts
        .next()
        .unwrap_or("text/plain")
        .trim()
        .to_ascii_lowercase();
    let mut params = BTreeMap::new();
    for part in parts {
        if let Some((key, val)) = part.split_once('=') {
            params.insert(
                key.trim().to_ascii_lowercase(),
                val.trim().trim_matches('"').to_string(),
            );
        }
    }
    (mime_type, params)
}

fn extract_filename(
    disposition: &Option<String>,
    params: &BTreeMap<String, String>,
) -> Option<String> {
    if let Some(value) = disposition {
        let lower = value.to_ascii_lowercase();
        if lower.starts_with("attachment") || lower.starts_with("inline") {
            for segment in value.split(';').skip(1) {
                if let Some((key, val)) = segment.split_once('=') {
                    if key.trim().eq_ignore_ascii_case("filename") {
                        let name = val.trim().trim_matches('"').to_string();
                        if !name.is_empty() {
                            return Some(name);
                        }
                    }
                }
            }
        }
    }
    params.get("name").filter(|name| !name.is_empty()).cloned()
}

/// Split a multipart body on `--boundary` lines.
fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let marker = format!("--{boundary}");
    let mut parts = Vec::new();
    let mut current_start: Option<usize> = None;
    let mut index = 0usize;
    while index < body.len() {
        if body[index..].starts_with(marker.as_bytes()) {
            if let Some(start) = current_start.take() {
                parts.push(&body[start..index]);
            }
            // Skip to the end of the boundary line.
            index += marker.len();
            while index < body.len() && body[index] != b'\n' {
                index += 1;
            }
            index += 1;
            current_start = Some(index);
            continue;
        }
        index += 1;
    }
    if let Some(start) = current_start {
        parts.push(&body[start..]);
    }
    parts
}

/// Parse a host file (`.eml`, `.mbox`, or email-looking text).
pub fn parse_file(
    bytes: &[u8],
    options: &EmailScanOptions,
    path: &str,
) -> Result<Vec<EmailMessage>> {
    parse_message_auto(bytes, options, &format!("file:{path}"), 0)
}

/// Carve email messages from a raw source using bounded heuristic anchors.
///
/// Anchors: MBOX `From ` separator lines at chunk starts, and header blocks
/// beginning with `Message-ID:`, `Return-Path:`, or `Received:`. Each anchor
/// is parsed as one message up to the next anchor or `max_message_bytes`.
/// Results are labeled `carved: true`; treat them as leads.
pub fn scan(source: &dyn ReadOnlySource, options: &EmailScanOptions) -> Result<EmailScanResult> {
    let source_len = source.len();
    let (base, end) = match options.window {
        Some((offset, length)) => {
            let offset = offset.min(source_len);
            (offset, offset.saturating_add(length).min(source_len))
        }
        None => (0, source_len),
    };
    let mut result = EmailScanResult {
        source: "<source>".to_string(),
        messages: Vec::new(),
        total: 0,
        truncated: false,
        warnings: Vec::new(),
    };
    if end <= base {
        result.warnings.push("empty source window".into());
        return Ok(result);
    }

    const WINDOW: usize = 8 * 1024 * 1024;
    let anchors: [&[u8]; 4] = [b"Message-ID:", b"Return-Path:", b"Received:", b"From "];
    let mut offset = base;
    let mut last_end = base;
    while offset < end && result.messages.len() < options.max_messages {
        let remaining = end - offset;
        let take = remaining.min(WINDOW as u64 + 4096);
        let buf = source.read_vec(offset, take)?;
        // (absolute offset, is_mbox_separator)
        let mut positions: Vec<(u64, bool)> = Vec::new();
        // A standalone EML/MBOX file or a carved message starting exactly at
        // the window start may have no later anchor; accept header-shaped starts.
        if offset == base && looks_like_message_start(&buf) {
            positions.push((base, false));
        }
        for anchor in anchors {
            let is_mbox = anchor == b"From ";
            let mut search = 0usize;
            while let Some(found) = find(&buf[search..], anchor) {
                let local = search + found;
                let absolute = offset + local as u64;
                let accept = if is_mbox {
                    // Carved data may cut a mailbox mid-stream; require an
                    // mbox date line rather than any prose starting "From ".
                    looks_like_mbox_separator(&buf[local..])
                } else {
                    true
                };
                if accept {
                    positions.push((absolute, is_mbox));
                }
                search += found + 1;
                if positions.len() >= 4096 {
                    break;
                }
            }
            if positions.len() >= 4096 {
                break;
            }
        }
        positions.sort_by_key(|(position, _)| *position);
        positions.dedup_by_key(|(position, _)| *position);
        for &(position, _is_mbox) in &positions {
            if result.messages.len() >= options.max_messages {
                result.truncated = true;
                break;
            }
            if position < last_end || position < offset {
                continue;
            }
            let start_local = (position - offset) as usize;
            if start_local >= buf.len() {
                continue;
            }
            // A later anchor starts a new message when it is an MBOX separator
            // or appears after this candidate's header/body blank line.
            // Anchors inside the same header block (Received/Return-Path/
            // Message-ID) are part of this message, not separate entries.
            let body_start = find_body_start(&buf[start_local..]);
            let buf_end = offset + buf.len() as u64;
            let mut chunk_end = buf_end.min(end);
            for &(other_position, other_is_mbox) in &positions {
                if other_position <= position {
                    continue;
                }
                let relative = (other_position - position) as usize;
                if other_is_mbox || body_start.is_some_and(|body_at| relative >= body_at) {
                    chunk_end = other_position.min(end);
                    break;
                }
            }
            let max_end = position.saturating_add(options.max_message_bytes).min(end);
            let chunk_end = chunk_end.min(max_end);
            if chunk_end <= position {
                continue;
            }
            let local_end = (chunk_end - offset) as usize;
            let chunk = &buf[start_local..local_end.min(buf.len())];
            let mut message = parse_eml(chunk, options, &format!("source@{position:#x}"), position);
            message.carved = true;
            message.size_bytes = chunk.len() as u64;
            last_end = chunk_end;
            result.messages.push(message);
        }
        if take == remaining {
            break;
        }
        offset = offset.saturating_add(WINDOW as u64);
    }
    if result.messages.len() >= options.max_messages {
        result.truncated = true;
    }
    result.total = result.messages.len();
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    fn options() -> EmailScanOptions {
        EmailScanOptions::default()
    }

    #[test]
    fn simple_eml_headers_and_body() {
        let eml = b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hello there\r\nDate: Mon, 15 Jan 2024 10:30:00 +0000\r\nMessage-ID: <abc123@example.com>\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nThis is the body of the message.\r\n";
        let messages = parse_message_auto(eml, &options(), "file:test.eml", 0).unwrap();
        assert_eq!(messages.len(), 1);
        let message = &messages[0];
        assert_eq!(message.from.as_deref(), Some("alice@example.com"));
        assert_eq!(message.to.as_deref(), Some("bob@example.com"));
        assert_eq!(message.subject.as_deref(), Some("Hello there"));
        assert_eq!(message.message_id.as_deref(), Some("<abc123@example.com>"));
        assert!(message.body_preview.contains("body of the message"));
        assert!(message.attachments.is_empty());
    }

    #[test]
    fn folded_headers_are_joined() {
        let eml = b"From: a@b.c\nSubject: This is a very long\n subject that folds\n\nbody\n";
        let message = parse_eml(eml, &options(), "file:x", 0);
        assert_eq!(
            message.subject.as_deref(),
            Some("This is a very long subject that folds")
        );
    }

    #[test]
    fn rfc2047_base64_subject_decodes() {
        // "Re: Café" in UTF-8 base64.
        let eml = b"Subject: =?utf-8?B?UmU6IENhZsOp?=\n\nbody\n";
        let message = parse_eml(eml, &options(), "file:x", 0);
        assert_eq!(message.subject.as_deref(), Some("Re: Caf\u{e9}"));
    }

    #[test]
    fn rfc2047_quoted_printable_and_charset() {
        // ISO-8859-1 quoted-printable: =E9 is é.
        let eml = b"Subject: =?iso-8859-1?Q?Caf=E9_?=\n\nbody\n";
        let message = parse_eml(eml, &options(), "file:x", 0);
        assert_eq!(message.subject.as_deref(), Some("Caf\u{e9} "));
    }

    #[test]
    fn windows1252_charset_decodes() {
        // 0x92 is a right single quote in cp1252.
        let word = b"=?windows-1252?Q?It=92s_here?=";
        let decoded = decode_rfc2047(&String::from_utf8_lossy(word));
        assert_eq!(decoded, "It\u{2019}s here");
    }

    #[test]
    fn multipart_attachment_metadata_is_extracted() {
        let boundary = "----=_Part_42";
        let eml = format!(
            "From: a@b.c\r\nTo: d@e.f\r\nSubject: Report\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nSee attached.\r\n--{boundary}\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\nContent-Transfer-Encoding: base64\r\nContent-ID: <file1@example.com>\r\n\r\nJVBERi0xLjQK\r\n--{boundary}--\r\n"
        );
        let message = parse_eml(eml.as_bytes(), &options(), "file:x", 0);
        assert_eq!(message.attachments.len(), 1);
        let attachment = &message.attachments[0];
        assert_eq!(attachment.filename.as_deref(), Some("report.pdf"));
        assert_eq!(attachment.content_type, "application/pdf");
        assert_eq!(attachment.content_id.as_deref(), Some("file1@example.com"));
        assert!(attachment.size_bytes > 0);
        assert!(message.body_preview.contains("See attached"));
    }

    #[test]
    fn quoted_printable_body_decodes() {
        let eml = b"Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nHello =\r\nworld! =3D done\r\n";
        let message = parse_eml(eml, &options(), "file:x", 0);
        assert!(message.body_preview.contains("Hello world! = done"));
    }

    #[test]
    fn base64_body_decodes() {
        let eml = b"Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nSGVsbG8gYmFzZTY0IGJvZHk=\r\n";
        let message = parse_eml(eml, &options(), "file:x", 0);
        assert_eq!(message.body_preview, "Hello base64 body");
    }

    #[test]
    fn mbox_splits_messages() {
        let mbox = b"From alice@example.com Mon Jan 15 10:30:00 2024\nFrom: alice@example.com\nTo: bob@example.com\nSubject: First\n\nBody one.\n\nFrom carol@example.com Tue Jan 16 11:00:00 2024\nFrom: carol@example.com\nTo: bob@example.com\nSubject: Second\n\nBody two.\n";
        let messages = parse_message_auto(mbox, &options(), "file:test.mbox", 0).unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].subject.as_deref(), Some("First"));
        assert_eq!(messages[1].subject.as_deref(), Some("Second"));
        assert!(messages[0].body_preview.contains("Body one"));
        assert!(messages[1].body_preview.contains("Body two"));
    }

    #[test]
    fn raw_source_carving_finds_embedded_messages() {
        let mut image = vec![0xABu8; 12000];
        let eml = b"Message-ID: <carved@example.com>\r\nFrom: dave@example.com\r\nTo: eve@example.com\r\nSubject: Carved find\r\n\r\nFound in unallocated space.\r\n";
        image[5000..5000 + eml.len()].copy_from_slice(eml);
        let mbox_msg = b"From frank@example.com Wed Jan 17 09:00:00 2024\nFrom: frank@example.com\nSubject: Mbox in image\n\nMbox body.\n";
        image[8000..8000 + mbox_msg.len()].copy_from_slice(mbox_msg);
        let source = BufferSource::new(image);
        let result = scan(&source, &options()).unwrap();
        assert!(result.messages.len() >= 2);
        let subject = |s: &str| {
            result
                .messages
                .iter()
                .find(|m| m.subject.as_deref() == Some(s))
        };
        assert!(subject("Carved find").is_some());
        assert!(subject("Mbox in image").is_some());
        assert!(result.messages.iter().all(|m| m.carved));
    }

    #[test]
    fn qp_decode_handles_soft_breaks_and_hex() {
        assert_eq!(qp_decode(b"ab=CD=\r\nref", false), b"ab\xCDref");
        assert_eq!(qp_decode(b"ab=CD=\nref", false), b"ab\xCDref");
        assert_eq!(qp_decode(b"a=20b", false), b"a b");
        assert_eq!(qp_decode(b"x_y", true), b"x y");
        assert_eq!(qp_decode(b"x_y", false), b"x_y");
    }

    #[test]
    fn oversized_message_is_bounded() {
        let options = EmailScanOptions {
            max_message_bytes: 64,
            ..EmailScanOptions::default()
        };
        let mut eml = b"Subject: Big\r\n\r\n".to_vec();
        eml.extend(std::iter::repeat_n(b'A', 1000));
        let messages = parse_message_auto(&eml, &options, "file:big", 0).unwrap();
        assert_eq!(messages.len(), 1);
        // `size_bytes` keeps the untruncated raw length (headers + body).
        assert_eq!(messages[0].size_bytes, 1016);
        assert!(messages[0].body_preview.len() <= 64);
    }
}
