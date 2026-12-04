//! File preview engine.
//!
//! Generates bounded, read-only previews of recovered or carved files so an
//! investigator can confirm a file is intact before committing to recovery.
//! All output is deterministic and size-capped: thumbnails are downscaled,
//! text is truncated, and binary files fall back to a capped hex dump. Nothing
//! writes to the source.

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;
use std::path::Path;

use crate::error::{Error, Result};
use crate::util::u32_be;

/// A preview of a file, generated read-only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Preview {
    pub kind: PreviewKind,
    pub data: Value,
    pub size_hint: Option<u64>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewKind {
    Image,
    Video,
    Audio,
    Text,
    Hex,
    Pdf,
    Unknown,
}

/// Generate a preview for a file at `path`. Reads only as many bytes as needed
/// for the requested kind, capped by `max_bytes`.
pub fn preview_file(path: &Path, max_bytes: u64) -> Result<Preview> {
    let metadata = std::fs::metadata(path).map_err(|e| Error::Io {
        offset: 0,
        source: e,
    })?;
    let size = metadata.len();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let kind = match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "tiff" | "webp" | "ico" | "qoi" | "tga"
        | "hdr" => PreviewKind::Image,
        "mp4" | "mov" | "m4v" | "3gp" | "mkv" | "webm" | "avi" | "flv" | "wmv" => {
            PreviewKind::Video
        }
        "mp3" | "wav" | "flac" | "ogg" | "aac" | "m4a" | "wma" | "amr" | "mid" | "opus" => {
            PreviewKind::Audio
        }
        "txt" | "csv" | "json" | "log" | "xml" | "html" | "htm" | "md" | "rtf" | "ini" => {
            PreviewKind::Text
        }
        "pdf" => PreviewKind::Pdf,
        _ => PreviewKind::Unknown,
    };

    let data = match kind {
        PreviewKind::Image => preview_image(path, max_bytes)?,
        PreviewKind::Video => preview_video(path, max_bytes)?,
        PreviewKind::Audio => preview_audio(path, max_bytes)?,
        PreviewKind::Text => preview_text(path, max_bytes)?,
        PreviewKind::Pdf => preview_pdf(path, max_bytes)?,
        PreviewKind::Hex | PreviewKind::Unknown => preview_hex(path, max_bytes)?,
    };

    Ok(Preview {
        kind,
        data,
        size_hint: Some(size),
        truncated: size > max_bytes,
    })
}

/// Image preview: decode and downscale to a bounded thumbnail, emit as PNG.
fn preview_image(path: &Path, max_bytes: u64) -> Result<Value> {
    let img = image::ImageReader::open(path)
        .map_err(|e| Error::Io {
            offset: 0,
            source: e,
        })?
        .decode()
        .map_err(|e| Error::Other(format!("image decode failed: {e}")))?;
    let thumb = img.thumbnail(256, 256);
    let mut out = Vec::new();
    let mut cursor = std::io::Cursor::new(&mut out);
    thumb
        .write_to(&mut cursor, image::ImageFormat::Png)
        .map_err(|e| Error::Other(format!("thumbnail encode failed: {e}")))?;
    if out.len() as u64 > max_bytes {
        return Err(Error::Other("thumbnail exceeds max_bytes".into()));
    }
    Ok(serde_json::json!({
        "format": "png",
        "width": thumb.width(),
        "height": thumb.height(),
        "bytes": out.len(),
        "data_base64": base64::engine::general_purpose::STANDARD.encode(&out),
    }))
}

/// Video preview: probe container for duration, emit capped head.
fn preview_video(path: &Path, max_bytes: u64) -> Result<Value> {
    let head = read_head(path, 4096.min(max_bytes))?;
    let duration = probe_mp4_duration(&head);
    Ok(serde_json::json!({
        "format": "video",
        "head_bytes": head.len(),
        "duration_seconds": duration,
        "preview": "hex_head",
        "data_base64": base64::engine::general_purpose::STANDARD.encode(&head),
    }))
}

/// Audio preview: report capped head.
fn preview_audio(path: &Path, max_bytes: u64) -> Result<Value> {
    let head = read_head(path, 4096.min(max_bytes))?;
    Ok(serde_json::json!({
        "format": "audio",
        "head_bytes": head.len(),
        "preview": "hex_head",
        "data_base64": base64::engine::general_purpose::STANDARD.encode(&head),
    }))
}

/// Text preview: read up to `max_bytes` bytes as UTF-8 (lossy), truncated.
fn preview_text(path: &Path, max_bytes: u64) -> Result<Value> {
    let bytes = read_head(path, max_bytes)?;
    let text = String::from_utf8_lossy(&bytes).to_string();
    Ok(serde_json::json!({
        "format": "text",
        "bytes": bytes.len(),
        "truncated": bytes.len() as u64 == max_bytes,
        "content": text,
    }))
}

/// PDF preview: report PDF header version and object count hints.
fn preview_pdf(path: &Path, max_bytes: u64) -> Result<Value> {
    let head = read_head(path, 4096.min(max_bytes))?;
    let version = extract_pdf_version(&head);
    let obj_count = count_pdf_objects(&head);
    Ok(serde_json::json!({
        "format": "pdf",
        "version": version,
        "object_hint": obj_count,
        "head_bytes": head.len(),
        "preview": "hex_head",
        "data_base64": base64::engine::general_purpose::STANDARD.encode(&head),
    }))
}

/// Generic binary preview: capped hex dump with ASCII sidecar.
fn preview_hex(path: &Path, max_bytes: u64) -> Result<Value> {
    let bytes = read_head(path, max_bytes)?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let ascii: String = bytes
        .iter()
        .map(|b| {
            if (0x20..=0x7E).contains(b) {
                *b as char
            } else {
                '.'
            }
        })
        .collect();
    Ok(serde_json::json!({
        "format": "hex",
        "bytes": bytes.len(),
        "hex": hex,
        "ascii": ascii,
    }))
}

fn read_head(path: &Path, max: u64) -> Result<Vec<u8>> {
    let f = std::fs::File::open(path).map_err(|e| Error::Io {
        offset: 0,
        source: e,
    })?;
    let mut buf = Vec::with_capacity(max.min(64 * 1024) as usize);
    f.take(max).read_to_end(&mut buf)?;
    Ok(buf)
}

fn probe_mp4_duration(head: &[u8]) -> Option<f64> {
    let mut i = 0usize;
    while i + 8 <= head.len() {
        let sz = u32_be(head, i)? as usize;
        if sz < 8 || i + sz > head.len() {
            break;
        }
        let typ = &head[i + 4..i + 8];
        if typ == b"mvhd" {
            let version = head.get(i + 8).copied().unwrap_or(0);
            let timescale_off = if version == 1 { i + 20 } else { i + 12 };
            let dur_off = if version == 1 { i + 28 } else { i + 16 };
            let timescale = u32_be(head, timescale_off)? as f64;
            let duration = u32_be(head, dur_off)? as f64;
            if timescale > 0.0 {
                return Some(duration / timescale);
            }
            return None;
        }
        if sz == 0 {
            break;
        }
        i += sz;
    }
    None
}

fn extract_pdf_version(head: &[u8]) -> Option<String> {
    let marker = b"%PDF-";
    let pos = memchr::memmem::find(head, marker)?;
    let end = pos + marker.len();
    let slice = head.get(end..end + 3)?;
    std::str::from_utf8(slice)
        .ok()
        .map(|s| s.trim().to_string())
}

fn count_pdf_objects(head: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(head).ok()?;
    let mut count = 0usize;
    for line in text.lines() {
        if line.contains("endobj") {
            count += 1;
        }
    }
    if count == 0 {
        None
    } else {
        Some(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdf_version_detected() {
        let head = b"%PDF-1.4\nsome content endobj endobj";
        assert_eq!(extract_pdf_version(head).as_deref(), Some("1.4"));
        // counts lines containing "endobj", not occurrences
        assert_eq!(count_pdf_objects(head), Some(1));
    }

    #[test]
    fn pdf_version_absent() {
        assert_eq!(extract_pdf_version(b"not a pdf"), None);
    }
}
