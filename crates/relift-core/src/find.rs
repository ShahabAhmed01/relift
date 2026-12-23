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
