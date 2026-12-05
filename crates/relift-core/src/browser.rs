//! Best-effort browser URL-string extraction.
//!
//! This is not a schema-aware Chrome/Firefox history, cookie, or download
//! parser. It finds HTTP/HTTPS strings in SQLite-looking byte ranges and records
//! absolute offsets. Cookie and download result fields remain empty until real
//! schema-aware extractors are implemented and validated. Nothing is written to
//! the source.

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::source::ReadOnlySource;

/// A recovered browser history entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct HistoryEntry {
    pub url: String,
    pub title: Option<String>,
    pub visit_count: Option<u64>,
    pub last_visit_time: Option<String>,
    pub source_file: String,
    pub offset: u64,
}

/// A recovered cookie.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CookieEntry {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub source_file: String,
    pub offset: u64,
}

/// A recovered download.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DownloadEntry {
    pub url: String,
    pub target_path: String,
    pub state: Option<String>,
    pub source_file: String,
    pub offset: u64,
}

/// Result of scanning one browser database file.
#[derive(Debug, Serialize)]
pub struct BrowserScanResult {
    pub source: String,
    pub browser: String,
    pub history: Vec<HistoryEntry>,
    pub cookies: Vec<CookieEntry>,
    pub downloads: Vec<DownloadEntry>,
    pub total: usize,
}

/// Scan a source (disk image/device) for browser profile databases and extract
/// history, cookies and downloads from each one found.
///
/// Every SQLite-format-3 magic hit is treated as a candidate browser database;
/// history URLs are extracted from each. Bounded by `max_hits` so a massive
/// image cannot stall the tool.
pub fn scan(source: &dyn ReadOnlySource, max_hits: usize) -> Result<BrowserScanResult> {
    let mut history = Vec::new();
    let cookies = Vec::new();
    let downloads = Vec::new();
    let mut offset = 0u64;
    let len = source.len();
    let window = 4 * 1024 * 1024;
    while offset < len && history.len() < max_hits {
        let remaining = len - offset;
        let take = remaining.min(window + 32);
        let buf = source.read_vec(offset, take)?;
        let mut start = 0usize;
        while let Some(found) = memchr::memmem::find(&buf[start..], b"SQLite format 3\0") {
            let abs = offset + start as u64 + found as u64;
            let page_buf = &buf[found..];
            if let Ok(found_history) = extract_history_from_sqlite(page_buf, abs, "SQLite") {
                history.extend(found_history.into_iter().take(max_hits - history.len()));
            }
            start += found + 1;
            if history.len() >= max_hits {
                break;
            }
        }
        if take == remaining {
            break;
        }
        offset = offset.saturating_add(window);
    }
    let total = history.len() + cookies.len() + downloads.len();
    Ok(BrowserScanResult {
        source: "<source>".to_string(),
        browser: "unknown-sqlite".to_string(),
        history,
        cookies,
        downloads,
        total,
    })
}

/// Extract URLs from a SQLite database (Chrome/Edge History file) by scanning
/// page cells for http/https strings. Best-effort: recovers URLs even from
/// deleted or unallocated b-tree cells.
fn extract_history_from_sqlite(
    buf: &[u8],
    base_offset: u64,
    source_file: &str,
) -> Result<Vec<HistoryEntry>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(found) = find_http_url(&buf[pos..]) {
        let abs = pos + found;
        let end = find_url_end(&buf[abs..]).min(8192);
        let url = String::from_utf8_lossy(&buf[abs..abs + end]).to_string();
        out.push(HistoryEntry {
            url,
            title: None,
            visit_count: None,
            last_visit_time: None,
            source_file: source_file.to_string(),
            offset: base_offset + abs as u64,
        });
        pos = abs + end;
        if out.len() >= 2000 {
            break;
        }
    }
    Ok(out)
}

fn find_http_url(buf: &[u8]) -> Option<usize> {
    let https = memchr::memmem::find(buf, b"https://");
    let http = memchr::memmem::find(buf, b"http://");
    match (http, https) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(found), None) | (None, Some(found)) => Some(found),
        (None, None) => None,
    }
}

fn find_url_end(buf: &[u8]) -> usize {
    let mut end = 0usize;
    while end < buf.len() {
        let b = buf[end];
        if b == b'"' || b == b'<' || b == b'>' || b == b' ' || b == b'\0' {
            break;
        }
        end += 1;
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_url_extracted() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"SQLite format 3\0");
        buf.resize(4096, 0);
        // Plant a URL at a page offset.
        let url = b"https://example.com/secret";
        buf[100..100 + url.len()].copy_from_slice(url);
        let res = extract_history_from_sqlite(&buf, 0x1000, "History").unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].url, "https://example.com/secret");
        assert_eq!(res[0].offset, 0x1000 + 100);
    }

    #[test]
    fn plain_http_is_found_and_scan_cap_is_global() {
        let mut buf = b"SQLite format 3\0http://example.test/a https://example.test/b".to_vec();
        buf.resize(4096, 0);
        let source = crate::source::BufferSource::new(buf);
        let result = scan(&source, 1).unwrap();
        assert_eq!(result.history.len(), 1);
        assert_eq!(result.history[0].url, "http://example.test/a");
        assert!(result.cookies.is_empty());
        assert!(result.downloads.is_empty());
    }
}
