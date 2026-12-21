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
use std::io::{BufRead, Read, Seek};
use std::path::Path;

use crate::error::{Error, Result};
use crate::util::{u32_be, u64_be};

/// Hard cap for every preview input, including caller-provided buffers.
pub const MAX_PREVIEW_BYTES: u64 = 16 * 1024 * 1024;

fn validate_limit(max_bytes: u64) -> Result<()> {
    if max_bytes == 0 || max_bytes > MAX_PREVIEW_BYTES {
        return Err(Error::invalid(format!(
            "preview max_bytes must be between 1 and {MAX_PREVIEW_BYTES}"
        )));
    }
    Ok(())
}

/// A preview of a file, generated read-only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Preview {
    pub kind: PreviewKind,
    pub data: Value,
    pub size_hint: Option<u64>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

/// Generate a preview for a file at `path`. Text and binary previews are capped
/// by `max_bytes`; image decoders additionally enforce strict dimensions and a
/// bounded allocation budget.
pub fn preview_file(path: &Path, max_bytes: u64) -> Result<Preview> {
    validate_limit(max_bytes)?;
    let metadata = std::fs::metadata(path).map_err(|e| Error::Io {
        offset: 0,
        source: e,
    })?;
    let size = metadata.len();
    let kind = preview_kind_for_name(&path.to_string_lossy());

    let data = match kind {
        PreviewKind::Image => {
            // Use the same bounded-input policy as candidate-buffer previews:
            // never let an image decoder open and read the host path directly.
            let bytes = read_head(path, max_bytes)?;
            return preview_bytes(&path.to_string_lossy(), &bytes, size, max_bytes);
        }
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

/// Generate a preview from a bounded candidate-byte read.
///
/// Unlike [`preview_file`], this function never opens a host path. It is used
/// for files that still exist only as extents in a read-only evidence source.
/// A truncated image is deliberately shown as hex rather than passed to a
/// decoder as though it were a complete file.
pub fn preview_bytes(name: &str, bytes: &[u8], size_hint: u64, max_bytes: u64) -> Result<Preview> {
    validate_limit(max_bytes)?;
    let capped = bytes.len().min(max_bytes as usize);
    let bytes = &bytes[..capped];
    let truncated = size_hint > bytes.len() as u64 || bytes.len() as u64 > max_bytes;
    let detected = preview_kind_for_name(name);
    let kind = if truncated && detected == PreviewKind::Image {
        PreviewKind::Hex
    } else {
        detected
    };
    let data = match kind {
        PreviewKind::Image => preview_image_bytes(bytes, max_bytes)?,
        PreviewKind::Video => video_data(bytes),
        PreviewKind::Audio => audio_data(bytes),
        PreviewKind::Text => text_data(bytes, truncated),
        PreviewKind::Pdf => pdf_data(bytes),
        PreviewKind::Hex | PreviewKind::Unknown => {
            let note = (detected == PreviewKind::Image && truncated)
                .then_some("image is truncated by the preview byte cap; showing hex instead");
            hex_data(bytes, note)
        }
    };
    Ok(Preview {
        kind,
        data,
        size_hint: Some(size_hint),
        truncated,
    })
}

fn preview_kind_for_name(name: &str) -> PreviewKind {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "tif" | "tiff" | "webp" | "ico" | "qoi"
        | "tga" | "hdr" => PreviewKind::Image,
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
    }
}

const MAX_PREVIEW_IMAGE_DIMENSION: u32 = 16_384;
const MAX_PREVIEW_IMAGE_ALLOC: u64 = 256 * 1024 * 1024;

/// Image preview: decode with resource limits and downscale to a bounded PNG.
fn preview_image_bytes(bytes: &[u8], max_bytes: u64) -> Result<Value> {
    let img = decode_image_bytes(bytes)?;
    thumbnail_data(&img, max_bytes)
}

/// Decode complete image bytes with the standard preview resource limits.
///
/// Used by the preview engine and by structural repair to verify that a
/// repaired image actually decodes. Malformed data or a limit violation is
/// an error; callers treat that as "did not decode".
pub(crate) fn decode_image_bytes(bytes: &[u8]) -> Result<image::DynamicImage> {
    let reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| Error::Io {
            offset: 0,
            source: e,
        })?;
    decode_image(reader)
}

fn decode_image<R>(mut reader: image::ImageReader<R>) -> Result<image::DynamicImage>
where
    R: BufRead + Seek,
{
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_PREVIEW_IMAGE_DIMENSION);
    limits.max_image_height = Some(MAX_PREVIEW_IMAGE_DIMENSION);
    limits.max_alloc = Some(MAX_PREVIEW_IMAGE_ALLOC);
    reader.limits(limits);
    reader.decode().map_err(|e| {
        Error::Other(format!(
            "image decode failed or exceeded preview limits: {e}"
        ))
    })
}

fn thumbnail_data(img: &image::DynamicImage, max_bytes: u64) -> Result<Value> {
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
        "source_width": img.width(),
        "source_height": img.height(),
        "bytes": out.len(),
        "data_base64": base64::engine::general_purpose::STANDARD.encode(&out),
    }))
}

/// Video preview: probe container for duration, emit capped head.
fn preview_video(path: &Path, max_bytes: u64) -> Result<Value> {
    let head = read_head(path, 4096.min(max_bytes))?;
    Ok(video_data(&head))
}

fn video_data(head: &[u8]) -> Value {
    let duration = probe_mp4_duration(head);
    serde_json::json!({
        "format": "video",
        "head_bytes": head.len(),
        "duration_seconds": duration,
        "preview": "hex_head",
        "data_base64": base64::engine::general_purpose::STANDARD.encode(head),
    })
}

/// Audio preview: report capped head.
fn preview_audio(path: &Path, max_bytes: u64) -> Result<Value> {
    let head = read_head(path, 4096.min(max_bytes))?;
    Ok(audio_data(&head))
}

fn audio_data(head: &[u8]) -> Value {
    serde_json::json!({
        "format": "audio",
        "head_bytes": head.len(),
        "preview": "hex_head",
        "data_base64": base64::engine::general_purpose::STANDARD.encode(head),
    })
}

/// Text preview: read up to `max_bytes` bytes as UTF-8 (lossy), truncated.
fn preview_text(path: &Path, max_bytes: u64) -> Result<Value> {
    let size = std::fs::metadata(path)
        .map_err(|source| Error::Io { offset: 0, source })?
        .len();
    let bytes = read_head(path, max_bytes)?;
    Ok(text_data(&bytes, size > max_bytes))
}

fn text_data(bytes: &[u8], truncated: bool) -> Value {
    let text = String::from_utf8_lossy(bytes).to_string();
    serde_json::json!({
        "format": "text",
        "bytes": bytes.len(),
        "truncated": truncated,
        "content": text,
    })
}

/// PDF preview: report PDF header version and object count hints.
fn preview_pdf(path: &Path, max_bytes: u64) -> Result<Value> {
    let head = read_head(path, 4096.min(max_bytes))?;
    Ok(pdf_data(&head))
}

fn pdf_data(head: &[u8]) -> Value {
    let version = extract_pdf_version(head);
    let obj_count = count_pdf_objects(head);
    serde_json::json!({
        "format": "pdf",
        "version": version,
        "object_hint": obj_count,
        "head_bytes": head.len(),
        "preview": "hex_head",
        "data_base64": base64::engine::general_purpose::STANDARD.encode(head),
    })
}

/// Generic binary preview: capped hex dump with ASCII sidecar.
fn preview_hex(path: &Path, max_bytes: u64) -> Result<Value> {
    let bytes = read_head(path, max_bytes)?;
    Ok(hex_data(&bytes, None))
}

fn hex_data(bytes: &[u8], note: Option<&str>) -> Value {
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
    serde_json::json!({
        "format": "hex",
        "bytes": bytes.len(),
        "hex": hex,
        "ascii": ascii,
        "note": note,
    })
}

fn read_head(path: &Path, max: u64) -> Result<Vec<u8>> {
    validate_limit(max)?;
    let f = std::fs::File::open(path).map_err(|e| Error::Io {
        offset: 0,
        source: e,
    })?;
    let mut buf = Vec::with_capacity(max.min(64 * 1024) as usize);
    f.take(max).read_to_end(&mut buf)?;
    Ok(buf)
}

fn probe_mp4_duration(head: &[u8]) -> Option<f64> {
    probe_mp4_boxes(head, 0)
}

fn probe_mp4_boxes(bytes: &[u8], depth: u8) -> Option<f64> {
    if depth > 4 {
        return None;
    }
    let mut offset = 0usize;
    while offset.checked_add(8)? <= bytes.len() {
        let size32 = u32_be(bytes, offset)? as u64;
        let (size, header) = if size32 == 1 {
            (u64_be(bytes, offset + 8)?, 16usize)
        } else {
            (size32, 8usize)
        };
        if size < header as u64 {
            break;
        }
        let end = offset.checked_add(usize::try_from(size).ok()?)?;
        if end > bytes.len() {
            break;
        }
        let kind = bytes.get(offset + 4..offset + 8)?;
        let payload = bytes.get(offset + header..end)?;
        if kind == b"moov" {
            if let Some(duration) = probe_mp4_boxes(payload, depth + 1) {
                return Some(duration);
            }
        } else if kind == b"mvhd" {
            return mvhd_duration(payload);
        }
        offset = end;
    }
    None
}

fn mvhd_duration(payload: &[u8]) -> Option<f64> {
    let version = *payload.first()?;
    // FullBox offsets: version/flags are the first four bytes.
    // v0: creation 4, modification 4, timescale 4, duration 4.
    // v1: creation 8, modification 8, timescale 4, duration 8.
    let (timescale_offset, duration_offset, wide) = match version {
        0 => (12usize, 16usize, false),
        1 => (20usize, 24usize, true),
        _ => return None,
    };
    let timescale = u32_be(payload, timescale_offset)? as f64;
    if timescale <= 0.0 {
        return None;
    }
    let duration = if wide {
        u64_be(payload, duration_offset)? as f64
    } else {
        u32_be(payload, duration_offset)? as f64
    };
    Some(duration / timescale)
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

    #[test]
    fn candidate_bytes_preview_text_and_truncated_images() {
        let text = preview_bytes("note.txt", b"hello", 12, 5).unwrap();
        assert_eq!(text.kind, PreviewKind::Text);
        assert!(text.truncated);
        assert_eq!(text.data["content"], "hello");

        let image = preview_bytes("broken.png", b"\x89PNG\r\n\x1a\n", 4096, 8).unwrap();
        assert_eq!(image.kind, PreviewKind::Hex);
        assert!(image.data["note"].as_str().unwrap().contains("truncated"));
    }

    #[test]
    fn candidate_bytes_decode_a_complete_image_with_limits() {
        let image = image::RgbaImage::from_pixel(2, 1, image::Rgba([1, 2, 3, 255]));
        let mut png = Vec::new();
        image::DynamicImage::ImageRgba8(image)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let preview = preview_bytes("tiny.png", &png, png.len() as u64, 1024 * 1024).unwrap();
        assert_eq!(preview.kind, PreviewKind::Image);
        assert!(!preview.truncated);
        assert_eq!(preview.data["source_width"], 2);
        assert_eq!(preview.data["source_height"], 1);
        assert!(!preview.data["data_base64"].as_str().unwrap().is_empty());
    }

    #[test]
    fn file_image_preview_enforces_input_byte_cap() {
        let image = image::RgbaImage::from_pixel(2, 1, image::Rgba([1, 2, 3, 255]));
        let mut png = Vec::new();
        image::DynamicImage::ImageRgba8(image)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        assert!(png.len() > 16);

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("tiny.png");
        std::fs::write(&path, &png).unwrap();

        let complete = preview_file(&path, 1024 * 1024).unwrap();
        assert_eq!(complete.kind, PreviewKind::Image);
        assert!(!complete.truncated);

        let capped = preview_file(&path, 16).unwrap();
        assert_eq!(capped.kind, PreviewKind::Hex);
        assert!(capped.truncated);
        assert_eq!(capped.data["bytes"], 16);
        assert_eq!(capped.data["hex"].as_str().unwrap().len(), 32);
        assert!(capped.data["note"].as_str().unwrap().contains("truncated"));
    }

    #[test]
    fn previews_are_hard_capped_and_exact_sizes_are_not_truncated() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("note.txt");
        std::fs::write(&path, b"12345").unwrap();
        let exact = preview_file(&path, 5).unwrap();
        assert!(!exact.truncated);
        assert_eq!(exact.data["truncated"], false);
        let short = preview_file(&path, 4).unwrap();
        assert!(short.truncated);
        assert_eq!(short.data["content"], "1234");

        let large = preview_bytes("movie.mp4", &[0xAA; 100], 100, 16).unwrap();
        assert_eq!(large.data["head_bytes"], 16);
        assert!(large.truncated);
        assert!(preview_bytes("note.txt", b"x", 1, 0).is_err());
        assert!(preview_bytes("note.txt", b"x", 1, MAX_PREVIEW_BYTES + 1).is_err());
    }

    #[test]
    fn mp4_duration_reads_nested_version_zero_and_one_mvhd() {
        fn container(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(payload);
            out
        }
        for (version, timescale, duration, expected) in [
            (0u8, 1000u32, 5000u64, 5.0),
            (1u8, 90_000u32, 180_000u64, 2.0),
        ] {
            let mut payload = vec![0u8; 40];
            payload[0] = version;
            if version == 0 {
                payload[12..16].copy_from_slice(&timescale.to_be_bytes());
                payload[16..20].copy_from_slice(&(duration as u32).to_be_bytes());
            } else {
                payload[20..24].copy_from_slice(&timescale.to_be_bytes());
                payload[24..32].copy_from_slice(&duration.to_be_bytes());
            }
            let mvhd = container(b"mvhd", &payload);
            let mut bytes = container(b"ftyp", b"isom");
            bytes.extend(container(b"moov", &mvhd));
            bytes.extend(container(b"free", b"tail"));
            assert_eq!(probe_mp4_duration(&bytes), Some(expected));
        }
    }

    #[test]
    fn oversized_image_dimensions_are_rejected_before_allocation() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut payload = Vec::new();
        payload.extend_from_slice(&20_000u32.to_be_bytes());
        payload.extend_from_slice(&20_000u32.to_be_bytes());
        payload.extend_from_slice(&[8, 2, 0, 0, 0]);
        png.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&payload);
        let mut crc = crc32fast::Hasher::new();
        crc.update(b"IHDR");
        crc.update(&payload);
        png.extend_from_slice(&crc.finalize().to_be_bytes());

        let error = preview_bytes("huge.png", &png, png.len() as u64, 1024 * 1024).unwrap_err();
        assert!(error.to_string().contains("preview limits"), "{error}");
    }
}
