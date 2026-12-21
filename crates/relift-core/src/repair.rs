//! Structural file repair for damaged, truncated, or carved files.
//!
//! A file recovered from unallocated space is often byte-accurate in the
//! middle and broken at the edges: the tail was overwritten, the container
//! size fields still describe the original length, or the closing marker was
//! never written. This module rebuilds only the *structure* around the bytes
//! that are present:
//!
//! - **JPEG** — locate the start-of-image marker, walk the marker stream,
//!   cut at the first damaged segment, and append the missing end-of-image
//!   marker.
//! - **PNG** — verify and recompute every chunk CRC-32, drop a truncated
//!   trailing chunk, and append the missing `IEND` chunk.
//! - **GIF** — walk image/extension blocks and sub-block streams, close a
//!   truncated sub-block, and append the missing trailer byte.
//! - **RIFF (WAV/AVI)** — walk chunks, correct a `data` chunk that claims
//!   more bytes than exist, and rewrite the RIFF size field.
//! - **ISO-BMFF (MP4/MOV)** — walk top-level boxes and cut at the first
//!   incomplete one.
//! - **PDF** — strip leading garbage, cut after the last `%%EOF`, or append
//!   an end marker when the file was truncated mid-object.
//! - **ZIP** — rebuild the lost central directory from the local file
//!   headers (CRC-verified) via the salvage engine.
//!
//! Repairs never re-encode payload bytes: decoded pixel/sample data passes
//! through untouched, so a repair cannot introduce new compression loss.
//! Output is written only through the destination-safety layer, to a
//! location proven separate from the evidence source. The source itself is
//! opened read-only and never modified.
//!
//! Verification is honest about scope: image formats are re-decoded after the
//! repair when the `image` crate supports them, and the report says so. A
//! structural repair does not prove semantic validity (for example, a PDF
//! cross-reference table is not rebuilt here).

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{Error, Result};
use crate::safety;
use crate::source::ReadOnlySource;

/// Hard cap on how much input a single repair will buffer. Larger files are
/// rejected instead of being truncated into a misleading partial repair.
pub const MAX_REPAIR_INPUT: u64 = 256 * 1024 * 1024;

/// How far into a damaged file format detection looks for a marker when the
/// file does not start with one.
const DETECT_WINDOW: usize = 8 * 1024;

const PNG_SIGNATURE: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// File formats this module can repair structurally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairFormat {
    Jpeg,
    Png,
    Gif,
    Riff,
    IsoBmff,
    Pdf,
    Zip,
}

impl RepairFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            RepairFormat::Jpeg => "jpeg",
            RepairFormat::Png => "png",
            RepairFormat::Gif => "gif",
            RepairFormat::Riff => "riff",
            RepairFormat::IsoBmff => "isobmff",
            RepairFormat::Pdf => "pdf",
            RepairFormat::Zip => "zip",
        }
    }

    /// Parse a user-supplied format name. Common aliases are accepted.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "jpg" | "jpeg" => Some(RepairFormat::Jpeg),
            "png" => Some(RepairFormat::Png),
            "gif" => Some(RepairFormat::Gif),
            "wav" | "avi" | "riff" => Some(RepairFormat::Riff),
            "mp4" | "mov" | "m4v" | "isobmff" | "bmff" => Some(RepairFormat::IsoBmff),
            "pdf" => Some(RepairFormat::Pdf),
            "zip" => Some(RepairFormat::Zip),
            _ => None,
        }
    }

    /// Default extension used for the repaired copy.
    pub fn extension(self) -> &'static str {
        match self {
            RepairFormat::Jpeg => "jpg",
            RepairFormat::Png => "png",
            RepairFormat::Gif => "gif",
            RepairFormat::Riff => "wav",
            RepairFormat::IsoBmff => "mp4",
            RepairFormat::Pdf => "pdf",
            RepairFormat::Zip => "zip",
        }
    }

    /// Whether the repaired bytes can be re-decoded for verification.
    fn decodable(self) -> bool {
        matches!(
            self,
            RepairFormat::Jpeg | RepairFormat::Png | RepairFormat::Gif
        )
    }
}

/// One structural change made while repairing a file.
#[derive(Debug, Clone, Serialize)]
pub struct RepairNote {
    /// Machine-readable change kind: `strip_prefix`, `reconstruct`,
    /// `truncate`, `append`, `fix_crc`, `fix_size`, `rebuild`.
    pub kind: String,
    /// Human-readable description of the change.
    pub detail: String,
    /// Byte offset in the output where the change applies, when meaningful.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
}

impl RepairNote {
    fn new(kind: &str, detail: impl Into<String>) -> Self {
        Self {
            kind: kind.to_string(),
            detail: detail.into(),
            offset: None,
        }
    }

    fn at(kind: &str, detail: impl Into<String>, offset: u64) -> Self {
        Self {
            kind: kind.to_string(),
            detail: detail.into(),
            offset: Some(offset),
        }
    }
}

/// Result of one repair pass over an in-memory buffer.
#[derive(Debug, Clone)]
pub struct RepairOutcome {
    /// The repaired bytes.
    pub bytes: Vec<u8>,
    /// Structural changes that were applied.
    pub notes: Vec<RepairNote>,
    /// Honest scope/quality warnings (for example, an unrepaired PDF xref).
    pub warnings: Vec<String>,
}

/// Options for a repair run.
#[derive(Debug, Clone)]
pub struct RepairOptions {
    /// Reject inputs larger than this instead of truncating them.
    pub max_input_bytes: u64,
    /// Force a format instead of detecting one from the content.
    pub format: Option<RepairFormat>,
    /// Explicit output file name inside the output directory.
    pub out_name: Option<String>,
}

impl Default for RepairOptions {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_REPAIR_INPUT,
            format: None,
            out_name: None,
        }
    }
}

/// JSON-serializable report of a repair run.
#[derive(Debug, Clone, Serialize)]
pub struct RepairReport {
    pub schema: u32,
    /// Path of the damaged input exactly as opened.
    pub source: String,
    /// Detected or forced format.
    pub format: String,
    pub input_size: u64,
    pub output_size: u64,
    /// Whether the repair changed any bytes.
    pub changed: bool,
    /// Absolute path of the written copy, when one was written.
    pub output: Option<String>,
    /// Whether the *input* decodes, for formats the decoder supports.
    pub input_decodes: Option<bool>,
    /// Whether the *repaired output* decodes, for formats the decoder
    /// supports. `None` means "not checked", never "valid".
    pub output_decodes: Option<bool>,
    pub notes: Vec<RepairNote>,
    pub warnings: Vec<String>,
}

/// Detect the format of a damaged file from its leading bytes.
///
/// Exact prefixes are checked first; when a file starts with garbage the
/// first [`DETECT_WINDOW`] bytes are scanned for a marker instead.
pub fn detect_format(head: &[u8]) -> Option<RepairFormat> {
    if head.len() >= 2 && head[0] == 0xFF && head[1] == 0xD8 {
        return Some(RepairFormat::Jpeg);
    }
    if head.len() >= 8 && &head[..8] == PNG_SIGNATURE {
        return Some(RepairFormat::Png);
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return Some(RepairFormat::Gif);
    }
    if head.len() >= 12 && &head[..4] == b"RIFF" {
        return Some(RepairFormat::Riff);
    }
    if head.len() >= 8 && &head[4..8] == b"ftyp" {
        return Some(RepairFormat::IsoBmff);
    }
    if head.starts_with(b"%PDF-") {
        return Some(RepairFormat::Pdf);
    }
    if head.starts_with(b"PK\x03\x04") {
        return Some(RepairFormat::Zip);
    }

    let window = &head[..head.len().min(DETECT_WINDOW)];
    if find_sub(window, PNG_SIGNATURE).is_some() {
        return Some(RepairFormat::Png);
    }
    if find_sub(window, b"GIF87a").is_some() || find_sub(window, b"GIF89a").is_some() {
        return Some(RepairFormat::Gif);
    }
    if find_sub(window, b"%PDF-").is_some() {
        return Some(RepairFormat::Pdf);
    }
    if let Some(i) = find_sub(window, b"RIFF") {
        if window.len() >= i + 12 {
            return Some(RepairFormat::Riff);
        }
    }
    if let Some(i) = find_sub(window, b"ftyp") {
        if i >= 4 {
            return Some(RepairFormat::IsoBmff);
        }
    }
    if let Some(i) = find_sub(window, b"IHDR") {
        // IHDR is the first PNG chunk; at minimum a 4-byte length field
        // precedes it (8-byte signature + 4-byte length in a full PNG).
        if i >= 4 {
            return Some(RepairFormat::Png);
        }
    }
    if find_sub(window, b"PK\x03\x04").is_some() {
        return Some(RepairFormat::Zip);
    }
    if find_sub(window, &[0xFF, 0xD8]).is_some() {
        return Some(RepairFormat::Jpeg);
    }
    None
}

/// Repair a buffer of the given format.
///
/// Returns an error when no recognizable structure exists to rebuild, so a
/// hopeless input is reported instead of silently copied.
pub fn repair_bytes(format: RepairFormat, input: &[u8]) -> Result<RepairOutcome> {
    if input.is_empty() {
        return Err(Error::invalid("the input is empty"));
    }
    let outcome = match format {
        RepairFormat::Jpeg => repair_jpeg(input),
        RepairFormat::Png => repair_png(input),
        RepairFormat::Gif => repair_gif(input),
        RepairFormat::Riff => repair_riff(input),
        RepairFormat::IsoBmff => repair_isobmff(input),
        RepairFormat::Pdf => repair_pdf(input),
        RepairFormat::Zip => repair_zip(input),
    };
    outcome.ok_or_else(|| {
        Error::Corrupt(format!(
            "no repairable {} structure was found in the input",
            format.as_str()
        ))
    })
}

/// Repair the file behind `source`, optionally writing the repaired copy
/// into `out_dir`.
///
/// Destination safety is checked before any work when `out_dir` is given, and
/// again by the write itself. Without `out_dir` this is a read-only dry run:
/// it reports what a repair would change without writing anything.
pub fn repair_source(
    source: &dyn ReadOnlySource,
    out_dir: Option<&Path>,
    options: &RepairOptions,
) -> Result<RepairReport> {
    let identity = source.identity();
    // Fail fast (and without creating anything) when the destination cannot
    // be proven separate from the evidence.
    let planned_dir: Option<PathBuf> = match out_dir {
        Some(dir) => Some(safety::validate_destination_path(&identity, dir)?),
        None => None,
    };

    let total = source.len();
    if total > options.max_input_bytes {
        return Err(Error::invalid(format!(
            "input is {total} bytes which exceeds the {} byte buffer limit; raise --max-input to repair files this large",
            options.max_input_bytes
        )));
    }
    let input = read_bounded(source, total)?;

    let format = match options.format {
        Some(format) => format,
        None => detect_format(&input).ok_or_else(|| {
            Error::invalid(
                "unrecognized file format; pass --format to force jpeg, png, gif, riff, isobmff, pdf, or zip",
            )
        })?,
    };

    let outcome = repair_bytes(format, &input)?;
    let changed = outcome.bytes != input;
    let input_decodes = decode_check(format, &input);
    let output_decodes = decode_check(format, &outcome.bytes);

    let notes = outcome.notes;
    let mut warnings = outcome.warnings;
    let mut output_path: Option<String> = None;

    let dir = match (&planned_dir, changed) {
        (Some(dir), true) => Some(dir),
        (Some(_), false) => {
            warnings
                .push("the input is already structurally valid; nothing was written".to_string());
            None
        }
        (None, _) => None,
    };

    if let Some(dir) = dir {
        let name = output_name(&identity.path, format, options.out_name.as_deref());
        let mut file = safety::create_auxiliary_file(&identity, &dir.join(&name))?;
        file.file.write_all(&outcome.bytes)?;
        file.file.sync_all()?;
        output_path = Some(file.path.display().to_string());
    }

    Ok(RepairReport {
        schema: 1,
        source: identity.path,
        format: format.as_str().to_string(),
        input_size: input.len() as u64,
        output_size: outcome.bytes.len() as u64,
        changed,
        output: output_path,
        input_decodes,
        output_decodes,
        notes,
        warnings,
    })
}

/// Default output file name: `<stem>.repaired.<format extension>`.
fn output_name(source_path: &str, format: RepairFormat, explicit: Option<&str>) -> String {
    if let Some(name) = explicit {
        return safety::sanitize_filename(name, "repaired");
    }
    let stem = Path::new(source_path)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "repaired".to_string());
    let stem = safety::sanitize_component(&stem).unwrap_or_else(|| "repaired".to_string());
    format!("{stem}.repaired.{}", format.extension())
}

/// Read at most `total` bytes from the source in bounded chunks.
fn read_bounded(source: &dyn ReadOnlySource, total: u64) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(total.min(16 * 1024 * 1024) as usize);
    let chunk = 8 * 1024 * 1024u64;
    let mut offset = 0u64;
    while offset < total {
        let want = (total - offset).min(chunk) as usize;
        let before = buf.len();
        buf.resize(before + want, 0);
        let mut filled = 0usize;
        while filled < want {
            let n = source.read_at(offset + filled as u64, &mut buf[before + filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        buf.truncate(before + filled);
        if filled == 0 {
            break;
        }
        offset += filled as u64;
    }
    Ok(buf)
}

/// Re-decode repaired image bytes when the decoder supports the format.
fn decode_check(format: RepairFormat, bytes: &[u8]) -> Option<bool> {
    if !format.decodable() {
        return None;
    }
    Some(crate::preview::decode_image_bytes(bytes).is_ok())
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn rfind_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len())
        .rev()
        .find(|&i| haystack[i..i + needle.len()] == *needle)
}

fn ascii(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
}

// ---------------------------------------------------------------------------
// JPEG
// ---------------------------------------------------------------------------

fn repair_jpeg(input: &[u8]) -> Option<RepairOutcome> {
    let mut notes = Vec::new();
    let warnings = Vec::new();

    let start = if input.len() >= 2 && input[0] == 0xFF && input[1] == 0xD8 {
        0
    } else {
        let i = find_sub(&input[..input.len().min(DETECT_WINDOW)], &[0xFF, 0xD8])?;
        notes.push(RepairNote::at(
            "strip_prefix",
            format!("removed {i} leading byte(s) before the start-of-image marker"),
            0,
        ));
        i
    };
    let mut out = input[start..].to_vec();
    if out.len() < 2 {
        return None;
    }

    let mut pos = 2usize;
    let mut truncate_at: Option<usize> = None;
    let mut eoi_end: Option<usize> = None;

    while pos < out.len() {
        if out[pos] != 0xFF {
            // A bare byte in the marker stream means the structure is lost
            // here; everything from this point on is cut.
            truncate_at = Some(pos);
            break;
        }
        let mut mpos = pos;
        while mpos < out.len() && out[mpos] == 0xFF {
            mpos += 1;
        }
        if mpos >= out.len() {
            truncate_at = Some(out.len());
            break;
        }
        let marker = out[mpos];
        match marker {
            0xD9 => {
                eoi_end = Some(mpos + 1);
                break;
            }
            0xD8 => {
                // A second start-of-image inside the stream is corruption.
                truncate_at = Some(mpos);
                break;
            }
            0x00 => {
                // A stuffed byte outside scan data.
                truncate_at = Some(mpos);
                break;
            }
            0x01 | 0xD0..=0xD7 => {
                pos = mpos + 1;
            }
            0xDA => {
                // Entropy-coded data: find the next real marker, skipping
                // restart markers and byte stuffing.
                let mut i = mpos + 1;
                let mut next = None;
                while i + 1 < out.len() {
                    if out[i] == 0xFF {
                        let m = out[i + 1];
                        if m == 0xFF {
                            i += 1;
                            continue;
                        }
                        if m == 0x00 || (0xD0..=0xD7).contains(&m) {
                            i += 2;
                            continue;
                        }
                        next = Some(i);
                        break;
                    }
                    i += 1;
                }
                match next {
                    Some(i) => pos = i,
                    None => {
                        truncate_at = Some(out.len());
                        break;
                    }
                }
            }
            _ => {
                // Segment: marker code byte, then a 2-byte big-endian length
                // that counts itself.
                if mpos + 3 > out.len() {
                    // Cannot even read the length field; cut the marker too.
                    truncate_at = Some(mpos);
                    break;
                }
                let len = u16::from_be_bytes([out[mpos + 1], out[mpos + 2]]) as usize;
                if len < 2 {
                    // Marker is valid but its length field is corrupt.
                    truncate_at = Some(mpos + 1);
                    break;
                }
                let end = mpos + 1 + len;
                if end > out.len() {
                    // Marker is valid but its data extends beyond the input.
                    truncate_at = Some(mpos + 1);
                    break;
                }
                pos = end;
            }
        }
    }

    if let Some(t) = truncate_at {
        if t < out.len() {
            let removed = out.len() - t;
            out.truncate(t);
            notes.push(RepairNote::at(
                "truncate",
                format!(
                    "cut {removed} unreadable or corrupt byte(s) at the damaged marker boundary"
                ),
                t as u64,
            ));
        }
    }

    match eoi_end {
        Some(end) => {
            if end < out.len() {
                let removed = out.len() - end;
                out.truncate(end);
                notes.push(RepairNote::at(
                    "truncate",
                    format!("removed {removed} trailing byte(s) after the end-of-image marker"),
                    end as u64,
                ));
            }
        }
        None => {
            out.extend_from_slice(&[0xFF, 0xD9]);
            notes.push(RepairNote::new(
                "append",
                "appended the missing end-of-image marker",
            ));
        }
    }

    Some(RepairOutcome {
        bytes: out,
        notes,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// PNG
// ---------------------------------------------------------------------------

fn repair_png(input: &[u8]) -> Option<RepairOutcome> {
    let mut notes = Vec::new();
    let mut warnings = Vec::new();

    let mut out: Vec<u8>;
    if input.len() >= 8 && &input[..8] == PNG_SIGNATURE {
        out = input.to_vec();
    } else if let Some(i) = find_sub(&input[..input.len().min(DETECT_WINDOW)], PNG_SIGNATURE) {
        notes.push(RepairNote::at(
            "strip_prefix",
            format!("removed {i} leading byte(s) before the PNG signature"),
            0,
        ));
        out = input[i..].to_vec();
    } else if let Some(i) = find_sub(&input[..input.len().min(DETECT_WINDOW)], b"IHDR") {
        // Need at least the 4-byte IHDR length field before the chunk type.
        // From there we prepend the 8-byte PNG signature.
        if i < 4 {
            return None;
        }
        let length_start = i - 4;
        notes.push(RepairNote::at(
            "reconstruct",
            "reconstructed the missing 8-byte PNG signature before the IHDR chunk",
            length_start as u64,
        ));
        out = Vec::with_capacity(input.len().saturating_sub(length_start) + 8);
        out.extend_from_slice(PNG_SIGNATURE);
        out.extend_from_slice(&input[length_start..]);
    } else {
        return None;
    }
    if out.len() < 8 {
        return None;
    }

    let mut pos = 8usize;
    let mut truncate_at: Option<usize> = None;
    let mut iend_end: Option<usize> = None;
    let mut first_chunk = true;

    while pos < out.len() {
        let remaining = out.len() - pos;
        if remaining < 12 {
            truncate_at = Some(pos);
            break;
        }
        let clen = u32::from_be_bytes([out[pos], out[pos + 1], out[pos + 2], out[pos + 3]]) as u64;
        let ctype = [out[pos + 4], out[pos + 5], out[pos + 6], out[pos + 7]];
        if !ctype.iter().all(|b| b.is_ascii_alphabetic()) {
            truncate_at = Some(pos);
            break;
        }
        if clen > (remaining - 12) as u64 {
            truncate_at = Some(pos);
            break;
        }
        let clen = clen as usize;
        if first_chunk && &ctype != b"IHDR" {
            // Not fatal: decoders vary, but strict viewers may refuse.
            // The warning is surfaced so nobody assumes full validity.
            warnings.push(
                "the first chunk is not IHDR; strict viewers may reject the file".to_string(),
            );
        }
        first_chunk = false;

        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&ctype);
        hasher.update(&out[pos + 8..pos + 8 + clen]);
        let expected = hasher.finalize();
        let stored_at = pos + 8 + clen;
        let stored = u32::from_be_bytes([
            out[stored_at],
            out[stored_at + 1],
            out[stored_at + 2],
            out[stored_at + 3],
        ]);
        if stored != expected {
            out[stored_at..stored_at + 4].copy_from_slice(&expected.to_be_bytes());
            notes.push(RepairNote::at(
                "fix_crc",
                format!(
                    "recomputed the CRC-32 of the {} chunk",
                    String::from_utf8_lossy(&ctype)
                ),
                pos as u64,
            ));
        }

        let end = pos + 12 + clen;
        if &ctype == b"IEND" {
            iend_end = Some(end);
            break;
        }
        pos = end;
    }

    if let Some(t) = truncate_at {
        if t < out.len() {
            let removed = out.len() - t;
            out.truncate(t);
            notes.push(RepairNote::at(
                "truncate",
                format!("cut {removed} byte(s) of an incomplete trailing chunk"),
                t as u64,
            ));
        }
    }

    match iend_end {
        Some(end) => {
            if end < out.len() {
                let removed = out.len() - end;
                out.truncate(end);
                notes.push(RepairNote::at(
                    "truncate",
                    format!("removed {removed} trailing byte(s) after the IEND chunk"),
                    end as u64,
                ));
            }
        }
        None => {
            let mut chunk = Vec::with_capacity(12);
            chunk.extend_from_slice(&0u32.to_be_bytes());
            chunk.extend_from_slice(b"IEND");
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(b"IEND");
            chunk.extend_from_slice(&hasher.finalize().to_be_bytes());
            out.extend_from_slice(&chunk);
            notes.push(RepairNote::new("append", "appended the missing IEND chunk"));
        }
    }

    Some(RepairOutcome {
        bytes: out,
        notes,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// GIF
// ---------------------------------------------------------------------------

/// Walk a GIF sub-block stream. Returns the offset after the terminating
/// zero byte, or the offset of the length byte of the incomplete sub-block.
fn skip_subblocks(data: &[u8], mut pos: usize) -> std::result::Result<usize, usize> {
    loop {
        if pos >= data.len() {
            return Err(pos);
        }
        let len = data[pos] as usize;
        if len == 0 {
            return Ok(pos + 1);
        }
        if pos + 1 + len > data.len() {
            return Err(pos);
        }
        pos += 1 + len;
    }
}

fn repair_gif(input: &[u8]) -> Option<RepairOutcome> {
    let mut notes = Vec::new();
    let warnings = Vec::new();

    let start = if input.starts_with(b"GIF87a") || input.starts_with(b"GIF89a") {
        0
    } else {
        let window = &input[..input.len().min(DETECT_WINDOW)];
        let a = find_sub(window, b"GIF87a");
        let b = find_sub(window, b"GIF89a");
        let i = match (a, b) {
            (Some(x), Some(y)) => x.min(y),
            (Some(x), None) => x,
            (None, Some(y)) => y,
            (None, None) => return None,
        };
        notes.push(RepairNote::at(
            "strip_prefix",
            format!("removed {i} leading byte(s) before the GIF header"),
            0,
        ));
        i
    };
    let mut out = input[start..].to_vec();
    // Header (6) + logical screen descriptor (7).
    if out.len() < 13 {
        return None;
    }

    let mut pos = 13usize;
    let packed = out[10];
    if packed & 0x80 != 0 {
        let n = 3usize * (1usize << ((packed & 0x07) + 1));
        if pos + n > out.len() {
            // GCT is truncated: drop it but keep the header.
            out.truncate(pos);
            notes.push(RepairNote::at(
                "truncate",
                "dropped the incomplete global color table",
                pos as u64,
            ));
        } else {
            pos += n;
        }
    }

    let mut truncate_at: Option<usize> = None;
    let mut needs_terminator = false;
    let mut trailer_end: Option<usize> = None;

    while pos < out.len() {
        match out[pos] {
            0x3B => {
                trailer_end = Some(pos + 1);
                break;
            }
            0x2C => {
                let desc_start = pos;
                if pos + 10 > out.len() {
                    truncate_at = Some(pos);
                    break;
                }
                let ipacked = out[pos + 9];
                pos += 10;
                if ipacked & 0x80 != 0 {
                    let n = 3usize * (1usize << ((ipacked & 0x07) + 1));
                    if pos + n > out.len() {
                        // LCT is truncated: drop the incomplete color table
                        // but keep the image descriptor.
                        out.truncate(pos);
                        notes.push(RepairNote::at(
                            "truncate",
                            "dropped the incomplete local color table",
                            pos as u64,
                        ));
                        break;
                    }
                    pos += n;
                }
                if pos >= out.len() {
                    truncate_at = Some(desc_start);
                    break;
                }
                // LZW minimum code size, then the image data sub-blocks.
                pos += 1;
                match skip_subblocks(&out, pos) {
                    Ok(next) => pos = next,
                    Err(partial) => {
                        truncate_at = Some(partial);
                        needs_terminator = true;
                        break;
                    }
                }
            }
            0x21 => {
                if pos + 2 > out.len() {
                    truncate_at = Some(pos);
                    break;
                }
                pos += 2; // block introducer + extension label
                match skip_subblocks(&out, pos) {
                    Ok(next) => pos = next,
                    Err(partial) => {
                        truncate_at = Some(partial);
                        needs_terminator = true;
                        break;
                    }
                }
            }
            _ => {
                truncate_at = Some(pos);
                break;
            }
        }
    }

    if let Some(t) = truncate_at {
        if t < out.len() {
            let removed = out.len() - t;
            out.truncate(t);
            notes.push(RepairNote::at(
                "truncate",
                format!("cut {removed} byte(s) of an incomplete block"),
                t as u64,
            ));
        }
        if needs_terminator {
            out.push(0x00);
            notes.push(RepairNote::new(
                "append",
                "closed the truncated data sub-block stream",
            ));
        }
    }

    match trailer_end {
        Some(end) => {
            if end < out.len() {
                let removed = out.len() - end;
                out.truncate(end);
                notes.push(RepairNote::at(
                    "truncate",
                    format!("removed {removed} trailing byte(s) after the GIF trailer"),
                    end as u64,
                ));
            }
        }
        None => {
            out.push(0x3B);
            notes.push(RepairNote::new(
                "append",
                "appended the missing GIF trailer byte",
            ));
        }
    }

    Some(RepairOutcome {
        bytes: out,
        notes,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// RIFF (WAV / AVI)
// ---------------------------------------------------------------------------

fn repair_riff(input: &[u8]) -> Option<RepairOutcome> {
    let mut notes = Vec::new();
    let mut warnings = Vec::new();

    let start = if input.len() >= 12 && &input[..4] == b"RIFF" {
        0
    } else {
        let i = find_sub(&input[..input.len().min(DETECT_WINDOW)], b"RIFF")?;
        if i + 12 > input.len() {
            return None;
        }
        notes.push(RepairNote::at(
            "strip_prefix",
            format!("removed {i} leading byte(s) before the RIFF header"),
            0,
        ));
        i
    };
    let mut out = input[start..].to_vec();
    if out.len() < 12 {
        return None;
    }
    if !ascii(&out[8..12]) {
        warnings.push("the RIFF form type is not printable; the container may be corrupt".into());
    }

    let mut pos = 12usize;
    let mut truncate_at: Option<usize> = None;

    while pos < out.len() {
        let remaining = out.len() - pos;
        if remaining < 8 {
            truncate_at = Some(pos);
            break;
        }
        let id = [out[pos], out[pos + 1], out[pos + 2], out[pos + 3]];
        if !ascii(&id) {
            truncate_at = Some(pos);
            break;
        }
        let size =
            u32::from_le_bytes([out[pos + 4], out[pos + 5], out[pos + 6], out[pos + 7]]) as u64;
        let available = (remaining - 8) as u64;
        if &id == b"data" && size > available {
            // Truncated WAV/AVI: the data chunk still claims the original
            // length. Rewrite it to the bytes that actually exist.
            out[pos + 4..pos + 8].copy_from_slice(&(available as u32).to_le_bytes());
            notes.push(RepairNote::at(
                "fix_size",
                "corrected the data chunk length to the bytes actually present",
                pos as u64,
            ));
            break;
        }
        if size > available {
            truncate_at = Some(pos);
            break;
        }
        let mut end = pos + 8 + size as usize;
        if size % 2 == 1 && end < out.len() {
            end += 1; // chunks are padded to an even offset
        }
        pos = end;
    }

    if let Some(t) = truncate_at {
        if t < out.len() {
            let removed = out.len() - t;
            out.truncate(t);
            notes.push(RepairNote::at(
                "truncate",
                format!("cut {removed} byte(s) of an incomplete chunk"),
                t as u64,
            ));
        }
    }

    // The RIFF size field must describe the bytes after it.
    let expected = (out.len() - 8) as u32;
    let stored = u32::from_be_bytes([out[4], out[5], out[6], out[7]]);
    if stored != expected {
        out[4..8].copy_from_slice(&expected.to_le_bytes());
        notes.push(RepairNote::at(
            "fix_size",
            "corrected the RIFF container size field",
            4,
        ));
    }

    Some(RepairOutcome {
        bytes: out,
        notes,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// ISO-BMFF (MP4 / MOV)
// ---------------------------------------------------------------------------

fn repair_isobmff(input: &[u8]) -> Option<RepairOutcome> {
    let mut notes = Vec::new();
    let mut warnings = Vec::new();

    let first_box_valid = |data: &[u8]| -> bool {
        if data.len() < 8 {
            return false;
        }
        let size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let kind = [data[4], data[5], data[6], data[7]];
        ascii(&kind) && (size == 0 || size == 1 || size >= 8)
    };

    let start = if first_box_valid(input) {
        0
    } else {
        let i = find_sub(&input[..input.len().min(DETECT_WINDOW)], b"ftyp")?;
        if i < 4 {
            return None;
        }
        let s = i - 4;
        if !first_box_valid(&input[s..]) {
            return None;
        }
        notes.push(RepairNote::at(
            "strip_prefix",
            format!("removed {s} leading byte(s) before the first box"),
            0,
        ));
        s
    };
    let mut out = input[start..].to_vec();
    if out.len() < 8 {
        return None;
    }

    let mut pos = 0usize;
    let mut last_end = 0usize;
    let mut saw_ftyp = false;
    let mut cut = out.len();

    while pos + 8 <= out.len() {
        let size = u32::from_be_bytes([out[pos], out[pos + 1], out[pos + 2], out[pos + 3]]);
        let kind = [out[pos + 4], out[pos + 5], out[pos + 6], out[pos + 7]];
        if !ascii(&kind) {
            cut = pos;
            break;
        }
        let total: u64 = if size == 0 {
            (out.len() - pos) as u64
        } else if size == 1 {
            if pos + 16 > out.len() {
                cut = pos;
                break;
            }
            let large = u64::from_be_bytes([
                out[pos + 8],
                out[pos + 9],
                out[pos + 10],
                out[pos + 11],
                out[pos + 12],
                out[pos + 13],
                out[pos + 14],
                out[pos + 15],
            ]);
            if large < 16 {
                cut = pos;
                break;
            }
            large
        } else {
            if size < 8 {
                cut = pos;
                break;
            }
            size as u64
        };
        if pos as u64 + total > out.len() as u64 {
            cut = pos;
            break;
        }
        if &kind == b"ftyp" {
            saw_ftyp = true;
        }
        last_end = pos + total as usize;
        pos = last_end;
        cut = pos;
    }

    if cut < out.len() {
        let removed = out.len() - cut;
        out.truncate(cut);
        notes.push(RepairNote::at(
            "truncate",
            format!("cut {removed} byte(s) of an incomplete trailing box"),
            cut as u64,
        ));
    }
    if out.is_empty() || last_end == 0 {
        return None;
    }
    if !saw_ftyp {
        warnings.push("no ftyp box was found; the container brand cannot be verified".to_string());
    }

    Some(RepairOutcome {
        bytes: out,
        notes,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// PDF
// ---------------------------------------------------------------------------

fn repair_pdf(input: &[u8]) -> Option<RepairOutcome> {
    let mut notes = Vec::new();
    let mut warnings = Vec::new();

    let mut out: Vec<u8> = if input.starts_with(b"%PDF-") {
        input.to_vec()
    } else if let Some(i) = find_sub(&input[..input.len().min(DETECT_WINDOW)], b"%PDF-") {
        notes.push(RepairNote::at(
            "strip_prefix",
            format!("removed {i} leading byte(s) before the PDF header"),
            0,
        ));
        input[i..].to_vec()
    } else {
        notes.push(RepairNote::new(
            "reconstruct",
            "prepended a missing %PDF- header",
        ));
        let mut rebuilt = b"%PDF-1.4\n".to_vec();
        rebuilt.extend_from_slice(input);
        rebuilt
    };

    if let Some(i) = rfind_sub(&out, b"%%EOF") {
        let end = i + 5;
        if end < out.len() {
            let removed = out.len() - end;
            out.truncate(end);
            notes.push(RepairNote::at(
                "truncate",
                format!("removed {removed} trailing byte(s) after the last %%EOF marker"),
                end as u64,
            ));
        }
    } else {
        if let Some(j) = rfind_sub(&out, b"endobj") {
            let end = j + 6;
            if end < out.len() {
                let removed = out.len() - end;
                out.truncate(end);
                notes.push(RepairNote::at(
                    "truncate",
                    format!("cut {removed} byte(s) after the last complete object"),
                    end as u64,
                ));
            }
        }
        out.extend_from_slice(b"\n%%EOF\n");
        notes.push(RepairNote::new(
            "append",
            "appended the missing %%EOF marker",
        ));
        warnings.push(
            "the cross-reference table was not rebuilt; open the result in a PDF viewer or use a dedicated PDF repair tool for xref reconstruction".to_string(),
        );
    }

    Some(RepairOutcome {
        bytes: out,
        notes,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// ZIP
// ---------------------------------------------------------------------------

fn repair_zip(input: &[u8]) -> Option<RepairOutcome> {
    let mut notes = Vec::new();
    let mut warnings = Vec::new();

    let start = if input.starts_with(b"PK\x03\x04") {
        0
    } else {
        let i = find_sub(&input[..input.len().min(DETECT_WINDOW)], b"PK\x03\x04")?;
        notes.push(RepairNote::at(
            "strip_prefix",
            format!("removed {i} leading byte(s) before the first local file header"),
            0,
        ));
        i
    };

    let source = crate::source::BufferSource::new(input[start..].to_vec());
    let options = crate::salvage::SalvageOptions::default();
    let report = crate::salvage::salvage_zip(&source, 0, source.len(), &options).ok()?;
    if report.entries.is_empty() {
        return None;
    }

    let mut out = Vec::new();
    crate::salvage::write_repaired_zip(&report.entries, &mut out).ok()?;
    notes.push(RepairNote::new(
        "rebuild",
        format!(
            "rebuilt the central directory for {} entr{} from the local file headers (CRC-verified)",
            report.entries.len(),
            if report.entries.len() == 1 { "y" } else { "ies" }
        ),
    ));
    notes.push(RepairNote::new(
        "rebuild",
        "entries are stored uncompressed in the rebuilt archive so no payload bytes are re-encoded",
    ));
    warnings.extend(report.warnings.into_iter().map(|w| format!("salvage: {w}")));

    Some(RepairOutcome {
        bytes: out,
        notes,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    /// Build a tiny but decodable 1x1 red PNG.
    fn tiny_png() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(PNG_SIGNATURE);
        // IHDR: 1x1, 8-bit RGB
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        push_chunk(&mut bytes, b"IHDR", &ihdr);
        // IDAT: one filter byte + RGB, zlib-wrapped, CRC-verified by decoders.
        let raw = [0u8, 255, 0, 0];
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&raw).unwrap();
        let compressed = encoder.finish().unwrap();
        push_chunk(&mut bytes, b"IDAT", &compressed);
        push_chunk(&mut bytes, b"IEND", &[]);
        bytes
    }

    fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(kind);
        hasher.update(data);
        out.extend_from_slice(&hasher.finalize().to_be_bytes());
    }

    /// Build a minimal but structurally complete JPEG: SOI, APP0, SOS with
    /// a few entropy bytes, EOI.
    fn tiny_jpeg() -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xD8];
        // APP0 segment with a valid length field.
        bytes.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00]);
        // SOS marker + length + scan header bytes, then entropy data.
        bytes.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        bytes.extend_from_slice(&[0x12, 0x34, 0x56]);
        bytes.extend_from_slice(&[0xFF, 0xD9]);
        bytes
    }

    #[test]
    fn detects_formats_by_prefix_and_by_marker_scan() {
        assert_eq!(detect_format(&[0xFF, 0xD8, 0xFF]), Some(RepairFormat::Jpeg));
        assert_eq!(detect_format(PNG_SIGNATURE), Some(RepairFormat::Png));
        assert_eq!(detect_format(b"GIF89a..."), Some(RepairFormat::Gif));
        assert_eq!(
            detect_format(b"RIFF\0\0\0\0WAVEfmt "),
            Some(RepairFormat::Riff)
        );
        assert_eq!(
            detect_format(b"\0\0\0\x20ftypisom\0\0\0\0"),
            Some(RepairFormat::IsoBmff)
        );
        assert_eq!(detect_format(b"%PDF-1.7\n"), Some(RepairFormat::Pdf));
        assert_eq!(detect_format(b"PK\x03\x04...."), Some(RepairFormat::Zip));

        // Garbage prefix, marker found inside the detection window.
        let mut damaged = vec![0x00; 64];
        damaged.extend_from_slice(PNG_SIGNATURE);
        assert_eq!(detect_format(&damaged), Some(RepairFormat::Png));

        assert_eq!(detect_format(b"hello world"), None);
    }

    #[test]
    fn repair_format_names_roundtrip() {
        for name in ["jpeg", "png", "gif", "wav", "mp4", "pdf", "zip"] {
            let format = RepairFormat::parse(name).expect(name);
            assert_eq!(RepairFormat::parse(format.as_str()), Some(format));
        }
        assert_eq!(RepairFormat::parse("nope"), None);
    }

    #[test]
    fn jpeg_repair_appends_missing_eoi_and_cuts_after_eoi() {
        let mut jpeg = tiny_jpeg();
        // Trailing garbage after EOI must be removed.
        jpeg.extend_from_slice(b"GARBAGE");
        let outcome = repair_bytes(RepairFormat::Jpeg, &jpeg).unwrap();
        assert_eq!(outcome.bytes, tiny_jpeg());
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.kind == "truncate" && n.detail.contains("after the end-of-image")));

        // Missing EOI must be appended.
        let mut truncated = tiny_jpeg();
        truncated.truncate(truncated.len() - 2);
        let outcome = repair_bytes(RepairFormat::Jpeg, &truncated).unwrap();
        assert_eq!(outcome.bytes, tiny_jpeg());
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.kind == "append" && n.detail.contains("end-of-image")));
    }

    #[test]
    fn jpeg_repair_cuts_at_a_damaged_segment_length() {
        let mut jpeg = tiny_jpeg();
        // Corrupt the APP0 length so it claims far more bytes than exist.
        jpeg[4] = 0xFF;
        jpeg[5] = 0xFF;
        let outcome = repair_bytes(RepairFormat::Jpeg, &jpeg).unwrap();
        // Everything from the damaged segment on is cut, then EOI is added.
        assert_eq!(&outcome.bytes[..2], &[0xFF, 0xD8]);
        assert_eq!(&outcome.bytes[2..4], &[0xFF, 0xE0]);
        assert_eq!(&outcome.bytes[outcome.bytes.len() - 2..], &[0xFF, 0xD9]);
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.kind == "truncate" && n.detail.contains("damaged marker boundary")));
    }

    #[test]
    fn jpeg_repair_strips_leading_garbage() {
        let mut jpeg = vec![0x00, 0x11, 0x22];
        jpeg.extend_from_slice(&tiny_jpeg());
        let outcome = repair_bytes(RepairFormat::Jpeg, &jpeg).unwrap();
        assert_eq!(outcome.bytes, tiny_jpeg());
        assert!(outcome.notes.iter().any(|n| n.kind == "strip_prefix"));
    }

    #[test]
    fn png_repair_fixes_crc_and_appends_iend() {
        let mut png = tiny_png();
        // Corrupt the stored CRC of the IHDR chunk so it no longer matches
        // the chunk type + data. The IHDR chunk ends at signature(8) +
        // len(4) + type(4) + data(13) + crc(4); the CRC lives at bytes 29-32.
        let crc_at = 8 + 4 + 4 + 13;
        png[crc_at] ^= 0xFF;
        // Also chop off the IEND chunk.
        png.truncate(png.len() - 12);
        let outcome = repair_bytes(RepairFormat::Png, &png).unwrap();
        assert_eq!(outcome.bytes, tiny_png());
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.kind == "fix_crc" && n.detail.contains("IHDR")));
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.kind == "append" && n.detail.contains("IEND")));
        assert_eq!(outcome.bytes, tiny_png());
    }

    #[test]
    fn png_repair_reconstructs_missing_signature() {
        let png = tiny_png();
        let damaged = png[8..].to_vec(); // drop the signature entirely
        let outcome = repair_bytes(RepairFormat::Png, &damaged).unwrap();
        assert_eq!(outcome.bytes, png);
        assert!(outcome.notes.iter().any(|n| n.kind == "reconstruct"));
    }

    #[test]
    fn png_repair_cuts_trailing_partial_chunk() {
        let mut png = tiny_png();
        png.extend_from_slice(&[0x00, 0x00, 0x00]); // trailing bytes after IEND
        let outcome = repair_bytes(RepairFormat::Png, &png).unwrap();
        assert_eq!(outcome.bytes, tiny_png());
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.kind == "truncate" && n.detail.contains("after the IEND chunk")));
    }

    #[test]
    fn gif_repair_appends_trailer_and_closes_truncated_subblocks() {
        // Build a valid 1x1 GIF, then remove just the trailer byte. Repair
        // must append it back so the file decodes identically.
        let valid = tiny_gif();
        assert!(crate::preview::decode_image_bytes(&valid).is_ok());

        let mut damaged = valid.clone();
        damaged.truncate(damaged.len() - 1); // remove the trailer byte

        let outcome = repair_bytes(RepairFormat::Gif, &damaged).unwrap();
        assert_eq!(outcome.bytes.last(), Some(&0x3B));
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.kind == "append" && n.detail.contains("GIF trailer")));

        // The repaired GIF must decode back to a valid image.
        assert!(crate::preview::decode_image_bytes(&outcome.bytes).is_ok());

        // Separately: a truncated sub-block stream must be closed structurally
        // even if the pixel data is lost (decode may then fail, which is
        // honest about the damage).
        let mut truncated = valid.clone();
        truncated.truncate(truncated.len() - 4); // cut into sub-block stream + trailer
        let outcome = repair_bytes(RepairFormat::Gif, &truncated).unwrap();
        assert_eq!(outcome.bytes.last(), Some(&0x3B));
        let text: String = outcome
            .notes
            .iter()
            .map(|n| format!("{}:{}", n.kind, n.detail))
            .collect::<Vec<_>>()
            .join("|");
        assert!(text.contains("incomplete block"), "{text}");
        assert!(text.contains("sub-block stream"), "{text}");
        assert!(text.contains("GIF trailer"), "{text}");
    }

    /// Encode a minimal 1x1 red GIF using the image crate so the decode
    /// check in the tests exercises a real decoder.
    fn tiny_gif() -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(1, 1, image::Rgba([255, 0, 0, 255]));
        let mut buf = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut std::io::Cursor::new(&mut buf), image::ImageFormat::Gif)
            .unwrap();
        buf
    }

    #[test]
    fn gif_repair_removes_bytes_after_the_trailer() {
        let valid = tiny_gif();
        let mut gif = valid.clone();
        gif.extend_from_slice(b"trailing junk");
        let outcome = repair_bytes(RepairFormat::Gif, &gif).unwrap();
        assert_eq!(outcome.bytes, valid);
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.kind == "truncate" && n.detail.contains("after the GIF trailer")));
    }

    #[test]
    fn riff_repair_corrects_truncated_data_chunk_and_container_size() {
        // RIFF/WAVE with a data chunk that claims 4096 bytes but only 6 are
        // present, plus a container size that describes the original file.
        let mut wav = b"RIFF".to_vec();
        wav.extend_from_slice(&8000u32.to_le_bytes()); // wrong container size
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"fmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&[0u8; 16]);
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&4096u32.to_le_bytes()); // wrong data size
        wav.extend_from_slice(&[1, 2, 3, 4, 5, 6]);

        let outcome = repair_bytes(RepairFormat::Riff, &wav).unwrap();
        // data chunk: ID at offset 36, size field at offset 40.
        let data_id_at = 36;
        let data_size = u32::from_le_bytes([
            outcome.bytes[data_id_at + 4],
            outcome.bytes[data_id_at + 5],
            outcome.bytes[data_id_at + 6],
            outcome.bytes[data_id_at + 7],
        ]);
        assert_eq!(data_size, 6);
        // Container size = total length - 8.
        let container = u32::from_le_bytes([
            outcome.bytes[4],
            outcome.bytes[5],
            outcome.bytes[6],
            outcome.bytes[7],
        ]);
        assert_eq!(container as usize, outcome.bytes.len() - 8);
        assert!(outcome.notes.iter().any(|n| n.kind == "fix_size"));
    }

    #[test]
    fn riff_repair_cuts_incomplete_chunk() {
        // A non-data chunk (JUNK) that claims more bytes than exist must be
        // cut, not size-fixed (the data chunk gets special treatment).
        let mut wav = b"RIFF".to_vec();
        wav.extend_from_slice(&0u32.to_le_bytes());
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"JUNK");
        wav.extend_from_slice(&100u32.to_le_bytes()); // claims 100, has 4
        wav.extend_from_slice(&[9, 9, 9, 9]);

        let outcome = repair_bytes(RepairFormat::Riff, &wav).unwrap();
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.kind == "truncate" && n.detail.contains("incomplete chunk")));
        // The cut happened before the bad JUNK chunk.
        assert_eq!(outcome.bytes.len(), 12);
    }

    #[test]
    fn isobmff_repair_cuts_incomplete_trailing_box() {
        let mut mp4 = Vec::new();
        // ftyp box
        mp4.extend_from_slice(&24u32.to_be_bytes());
        mp4.extend_from_slice(b"ftyp");
        mp4.extend_from_slice(b"isom\0\0\0\0isomiso2");
        // moov box that claims 4096 bytes but only 6 exist.
        mp4.extend_from_slice(&4096u32.to_be_bytes());
        mp4.extend_from_slice(b"moov");
        mp4.extend_from_slice(&[1, 2, 3, 4, 5, 6]);

        let outcome = repair_bytes(RepairFormat::IsoBmff, &mp4).unwrap();
        assert_eq!(outcome.bytes.len(), 24);
        assert!(outcome
            .notes
            .iter()
            .any(|n| n.kind == "truncate" && n.detail.contains("incomplete trailing box")));
        // ftyp is present, so there is no "missing ftyp" warning.
        assert!(!outcome.warnings.iter().any(|w| w.contains("ftyp")));
    }

    #[test]
    fn isobmff_repair_warns_when_ftyp_is_missing() {
        let mut mp4 = Vec::new();
        // No ftyp; just a moov box that is complete.
        mp4.extend_from_slice(&16u32.to_be_bytes());
        mp4.extend_from_slice(b"moov");
        mp4.extend_from_slice(&[0u8; 8]);

        let outcome = repair_bytes(RepairFormat::IsoBmff, &mp4).unwrap();
        assert!(outcome.warnings.iter().any(|w| w.contains("ftyp")));
    }

    #[test]
    fn isobmff_repair_strips_garbage_before_ftyp() {
        let mut mp4 = vec![0xAA; 16];
        mp4.extend_from_slice(&24u32.to_be_bytes());
        mp4.extend_from_slice(b"ftyp");
        mp4.extend_from_slice(b"isom\0\0\0\0isomiso2");
        let outcome = repair_bytes(RepairFormat::IsoBmff, &mp4).unwrap();
        assert_eq!(outcome.bytes.len(), 24);
        assert_eq!(&outcome.bytes[4..8], b"ftyp");
        assert!(outcome.notes.iter().any(|n| n.kind == "strip_prefix"));
    }

    #[test]
    fn pdf_repair_truncates_after_last_eof_and_prepends_header() {
        let mut pdf = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n%%EOF\n".to_vec();
        pdf.extend_from_slice(b"junk appended by an attacker");
        let outcome = repair_bytes(RepairFormat::Pdf, &pdf).unwrap();
        assert!(outcome.bytes.ends_with(b"%%EOF"));
        assert!(!String::from_utf8_lossy(&outcome.bytes).contains("attacker"));
        assert!(outcome.notes.iter().any(|n| n.kind == "truncate"));

        // No header at all: it is prepended, and a missing EOF is appended.
        let body = b"1 0 obj\n<<>>\nendobj\n";
        let outcome = repair_bytes(RepairFormat::Pdf, body).unwrap();
        assert!(outcome.bytes.starts_with(b"%PDF-"));
        assert!(outcome.bytes.ends_with(b"%%EOF\n"));
        assert!(outcome
            .warnings
            .iter()
            .any(|w| w.contains("cross-reference")));
    }

    #[test]
    fn zip_repair_rebuilds_the_central_directory() {
        // One stored entry with a deliberately missing central directory.
        let content = b"hello archive";
        let crc = crc32fast::hash(content);
        let mut zip = Vec::new();
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&(content.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(content.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(b"hello.txt".len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(b"hello.txt");
        zip.extend_from_slice(content);

        let outcome = repair_bytes(RepairFormat::Zip, &zip).unwrap();
        let len = outcome.bytes.len();
        // EOCD record: signature at len-22, comment length (00 00) at the end.
        assert_eq!(&outcome.bytes[len - 22..len - 18], b"PK\x05\x06");
        assert_eq!(&outcome.bytes[len - 2..], &[0x00, 0x00]);
        assert!(outcome.notes.iter().any(|n| n.kind == "rebuild"));
        // The rebuilt archive must re-salvage to the same entry.
        let source = BufferSource::new(outcome.bytes.clone());
        let report =
            crate::salvage::salvage_zip(&source, 0, source.len(), &Default::default()).unwrap();
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].name, "hello.txt");
        assert_eq!(report.entries[0].data, content);
    }

    #[test]
    fn hopeless_inputs_report_an_error_instead_of_copying() {
        assert!(repair_bytes(RepairFormat::Jpeg, b"not a jpeg at all").is_err());
        assert!(repair_bytes(RepairFormat::Png, b"not a png at all").is_err());
        assert!(repair_bytes(RepairFormat::Jpeg, b"").is_err());
    }

    #[test]
    fn repair_source_dry_run_reports_without_writing() {
        let temp = std::env::temp_dir().join(format!("relift-repair-dry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let file = temp.join("photo.jpg");
        let mut jpeg = tiny_jpeg();
        jpeg.truncate(jpeg.len() - 2); // missing EOI
        std::fs::write(&file, &jpeg).unwrap();

        // No --out-dir means a read-only dry run: nothing is validated and
        // nothing is written.
        let source = crate::source::FileSource::open(&file).unwrap();
        let report = repair_source(&source, None, &RepairOptions::default()).unwrap();
        assert_eq!(report.format, "jpeg");
        assert!(report.changed);
        assert!(report.output.is_none());
        // Decodability was checked for the JPEG format; the synthetic JPEG
        // may not fully decode, but the check ran.
        assert!(report.output_decodes.is_some());

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn repair_source_rejects_inputs_over_the_buffer_limit() {
        let source = BufferSource::new(vec![0xFF, 0xD8, 0xFF, 0xD9]);
        let options = RepairOptions {
            max_input_bytes: 2,
            ..RepairOptions::default()
        };
        let err = repair_source(&source, None, &options).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
    }

    #[test]
    fn repair_source_writes_only_to_a_separate_destination() {
        let temp = std::env::temp_dir().join(format!("relift-repair-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let file = temp.join("photo.png");
        let mut png = tiny_png();
        png.truncate(png.len() - 12); // no IEND
        std::fs::write(&file, &png).unwrap();
        let source = crate::source::FileSource::open(&file).unwrap();

        // Same volume as the evidence file: refused before any write.
        let err = repair_source(&source, Some(&temp), &RepairOptions::default()).unwrap_err();
        assert!(
            err.to_string().contains("same storage volume"),
            "unexpected error: {err}"
        );
        assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 1);

        let _ = std::fs::remove_dir_all(&temp);
    }
}
