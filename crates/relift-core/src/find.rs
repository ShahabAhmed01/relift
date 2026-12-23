//! Exact known-content search over read-only sources.
//!
//! This finds literal byte sequences such as a known file or a distinctive
//! fragment inside an image. It does not infer partial similarity, file
//! structure, or recoverability.

use std::sync::atomic::{AtomicBool, Ordering};

use memchr::memmem::Finder;
use serde::Serialize;

use crate::error::{Error, Result};
use crate::source::ReadOnlySource;

/// Maximum bytes accepted for one reference pattern.
pub const MAX_FIND_PATTERN_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum exact-match offsets retained in one search.
pub const MAX_FIND_MATCHES: usize = 10_000;
const FIND_CHUNK_BYTES: usize = 1024 * 1024;

/// Exact-match search result. Offsets are absolute byte offsets in the source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindReport {
    pub source_size: u64,
    pub offset: u64,
    pub length: u64,
    pub pattern_length: u64,
    pub bytes_scanned: u64,
    pub matches: Vec<u64>,
    /// True when another occurrence was found after `matches` reached its cap.
    pub truncated: bool,
}

/// Search a source window for every exact occurrence of `pattern`.
///
/// The source is read in bounded chunks and match state is carried across chunk
/// boundaries. Overlapping occurrences are included. On a raw device, an
/// unreadable range returns an error; it is never substituted with zeroes.
pub fn find_exact(
    source: &dyn ReadOnlySource,
    pattern: &[u8],
    offset: u64,
    length: Option<u64>,
    max_matches: usize,
    cancelled: &AtomicBool,
) -> Result<FindReport> {
    if pattern.is_empty() {
        return Err(Error::invalid("known-content pattern cannot be empty"));
    }
    if pattern.len() as u64 > MAX_FIND_PATTERN_BYTES {
        return Err(Error::invalid(format!(
            "known-content pattern is {} bytes; limit is {MAX_FIND_PATTERN_BYTES}",
            pattern.len()
        )));
    }
    if max_matches == 0 || max_matches > MAX_FIND_MATCHES {
        return Err(Error::invalid(format!(
            "match limit must be between 1 and {MAX_FIND_MATCHES}"
        )));
    }
    if offset > source.len() {
        return Err(Error::invalid(format!(
            "search offset {offset} is beyond the {}-byte source",
            source.len()
        )));
    }
    let length = length
        .unwrap_or(source.len() - offset)
        .min(source.len() - offset);
    let mut report = FindReport {
        source_size: source.len(),
        offset,
        length,
        pattern_length: pattern.len() as u64,
        bytes_scanned: 0,
        matches: Vec::new(),
        truncated: false,
    };
    if pattern.len() as u64 > length {
        return Ok(report);
    }

    let finder = Finder::new(pattern);
    let overlap_limit = pattern.len().saturating_sub(1);
    let chunk_size = FIND_CHUNK_BYTES.max(pattern.len());
    let mut carry = Vec::new();
    let mut next_start = offset;

    while report.bytes_scanned < length {
        if cancelled.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }

        let current = offset + report.bytes_scanned;
        let new_length = (length - report.bytes_scanned).min(chunk_size as u64) as usize;
        let mut fresh = vec![0u8; new_length];
        source.read_exact_at(current, &mut fresh)?;

        let combined_base = current - carry.len() as u64;
        let mut combined = Vec::with_capacity(carry.len().saturating_add(fresh.len()));
        combined.extend_from_slice(&carry);
        combined.extend_from_slice(&fresh);
        let new_end = current + new_length as u64;
        let mut search_at = next_start.saturating_sub(combined_base) as usize;

        while search_at <= combined.len().saturating_sub(pattern.len()) {
            if cancelled.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            let Some(relative) = finder.find(&combined[search_at..]) else {
                break;
            };
            let match_at = search_at + relative;
            let absolute = combined_base + match_at as u64;
            if report.matches.len() == max_matches {
                report.bytes_scanned = new_end - offset;
                report.truncated = true;
                return Ok(report);
            }
            report.matches.push(absolute);
            // Advance one byte so overlapping exact occurrences are retained.
            search_at = match_at + 1;
        }

        report.bytes_scanned = new_end - offset;
        next_start = new_end.saturating_sub(overlap_limit as u64).max(offset);
        let keep = overlap_limit.min(combined.len());
        carry.clear();
        carry.extend_from_slice(&combined[combined.len() - keep..]);
    }

    Ok(report)
}

/// One validator-approved format candidate found by [`find_formats`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FormatMatch {
    /// Absolute byte offset in the source.
    pub offset: u64,
    pub size: u64,
    pub format: String,
    /// True when the validator established the complete extent.
    pub complete: bool,
    /// `verified` or `partial`.
    pub confidence: String,
}

/// Format-aware search result over a source window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FormatFindReport {
    pub source_size: u64,
    pub offset: u64,
    pub length: u64,
    pub bytes_scanned: u64,
    pub formats: Vec<String>,
    pub matches: Vec<FormatMatch>,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

/// Search a source window for validator-approved files of the selected formats.
///
/// This uses the same signature registry and structural validators as the
/// carving engine, so a candidate is returned only when its structure passes
/// validation. It is equivalent to a carving scan restricted to a format list
/// and window, without writing a session.
pub fn find_formats(
    source: &dyn ReadOnlySource,
    formats: &[String],
    offset: u64,
    length: Option<u64>,
    max_matches: usize,
    cancelled: std::sync::Arc<AtomicBool>,
) -> Result<FormatFindReport> {
    if max_matches == 0 || max_matches > MAX_FIND_MATCHES {
        return Err(Error::invalid(format!(
            "match limit must be between 1 and {MAX_FIND_MATCHES}"
        )));
    }
    let selected = crate::carve::parse_format_selection(formats)?;
    let Some(selected) = selected else {
        return Err(Error::invalid(
            "at least one --format name is required for format-aware search",
        ));
    };
    if offset > source.len() {
        return Err(Error::invalid(format!(
            "search offset {offset} is beyond the {}-byte source",
            source.len()
        )));
    }
    let length = length
        .unwrap_or(source.len() - offset)
        .min(source.len() - offset);
    let normalized: Vec<String> = formats
        .iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    if length == 0 {
        return Ok(FormatFindReport {
            source_size: source.len(),
            offset,
            length,
            bytes_scanned: 0,
            formats: normalized,
            matches: Vec::new(),
            truncated: false,
            warnings: Vec::new(),
        });
    }
    let volume = crate::fs::VolumeRef::new(offset, length);
    let options = crate::carve::CarveOptions {
        max_candidates: max_matches,
        min_size: 1,
        cancelled,
        formats: Some(selected),
        ..crate::carve::CarveOptions::default()
    };
    let mut sink = crate::fs::VecSink::default();
    let summary = crate::carve::scan_volume(source, &volume, &options, &mut sink, &mut |_, _| {})?;
    let mut matches: Vec<FormatMatch> = sink
        .items
        .into_iter()
        .filter_map(|candidate| {
            let (at, size) = match candidate.data {
                crate::candidate::DataLocation::Raw { offset, length } => (offset, length),
                _ => return None,
            };
            Some(FormatMatch {
                offset: at,
                size,
                format: candidate.format,
                complete: candidate.complete,
                confidence: candidate.confidence.label.as_str().to_string(),
            })
        })
        .collect();
    matches.sort_by(|left, right| {
        left.offset
            .cmp(&right.offset)
            .then_with(|| left.format.cmp(&right.format))
    });
    Ok(FormatFindReport {
        source_size: source.len(),
        offset,
        length,
        bytes_scanned: summary.bytes_scanned.min(length),
        formats: normalized,
        matches,
        truncated: summary.truncated,
        warnings: summary.warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    fn tiny_png() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        let mut push = |kind: &[u8; 4], data: &[u8]| {
            bytes.extend_from_slice(&(data.len() as u32).to_be_bytes());
            bytes.extend_from_slice(kind);
            bytes.extend_from_slice(data);
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(kind);
            hasher.update(data);
            bytes.extend_from_slice(&hasher.finalize().to_be_bytes());
        };
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        push(b"IHDR", &ihdr);
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, &[0u8, 255, 0, 0]).unwrap();
        let compressed = encoder.finish().unwrap();
        push(b"IDAT", &compressed);
        push(b"IEND", &[]);
        bytes
    }

    #[test]
    fn exact_search_finds_overlapping_matches() {
        let source = BufferSource::new(b"abcabcabc".to_vec());
        let cancelled = AtomicBool::new(false);
        let report = find_exact(&source, b"abc", 0, None, 100, &cancelled).unwrap();
        assert_eq!(report.matches, vec![0, 3, 6]);
    }

    #[test]
    fn format_search_returns_only_validated_candidates_in_window() {
        let png = tiny_png();
        let mut data = vec![0u8; 128];
        let start = data.len() as u64;
        data.extend_from_slice(&png);
        data.extend_from_slice(b"trailing junk");
        let source = BufferSource::new(data);
        let report = find_formats(
            &source,
            &["png".to_string()],
            start,
            Some(png.len() as u64 + 16),
            10,
            std::sync::Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(report.matches.len(), 1);
        let found = &report.matches[0];
        assert_eq!(found.offset, start);
        assert_eq!(found.size, png.len() as u64);
        assert_eq!(found.format, "png");
        assert!(found.complete);

        // A JPEG-only search must not emit the PNG.
        let no_match = find_formats(
            &source,
            &["pdf".to_string()],
            start,
            Some(png.len() as u64 + 16),
            10,
            std::sync::Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert!(no_match.matches.is_empty());
    }

    #[test]
    fn format_search_rejects_unknown_formats_and_bad_limits() {
        let source = BufferSource::new(vec![0u8; 64]);
        let unknown = find_formats(
            &source,
            &["not-a-format".to_string()],
            0,
            None,
            10,
            std::sync::Arc::new(AtomicBool::new(false)),
        );
        assert!(unknown.is_err());
        let empty = find_formats(
            &source,
            &[],
            0,
            None,
            10,
            std::sync::Arc::new(AtomicBool::new(false)),
        );
        assert!(empty.is_err());
        let zero_limit = find_formats(
            &source,
            &["png".to_string()],
            0,
            None,
            0,
            std::sync::Arc::new(AtomicBool::new(false)),
        );
        assert!(zero_limit.is_err());
    }
}
