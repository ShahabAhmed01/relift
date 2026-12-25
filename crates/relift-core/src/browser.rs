//! Browser artifact forensics: schema-aware history, visit, download, cookie,
//! bookmark, and form-history recovery plus a legacy URL-string fallback.
//!
//! Two extraction paths exist:
//!
//! * [`scan_deep`] identifies Chromium-family and Firefox databases by their
//!   `sqlite_schema` tables (`urls`/`visits`/`downloads`/`cookies` for Chrome,
//!   Edge, Brave, Opera, and Vivaldi; `moz_places`/`moz_historyvisits`/
//!   `moz_bookmarks` for Firefox) and maps decoded rows onto structured
//!   entries. It reuses the full on-disk SQLite reader in [`crate::sqlite`],
//!   so rows recovered from freeblocks, unallocated page gaps, and freelist
//!   pages (deleted history) are attributed like live rows. Chrome's
//!   `Bookmarks` JSON file is parsed separately. Browser timestamps are
//!   converted to RFC 3339 (Chromium stores microseconds since 1601-01-01;
//!   Firefox stores microseconds since 1970-01-01).
//! * [`scan`] is the original best-effort fallback: it finds HTTP/HTTPS
//!   strings inside SQLite-format regions and records absolute offsets. It
//!   still recovers URLs from databases too damaged to parse structurally.
//!
//! Both paths are read-only and never write to the source. Cookie values are
//! reported exactly as stored: Chromium encrypts cookie values at rest on
//! Windows/macOS (DPAPI/keychain), so a blob value there is ciphertext and is
//! flagged `encrypted: true`. Relift never decrypts credentials.

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::source::{BufferSource, ReadOnlySource, SourceIdentity};
use crate::sqlite::{self, SqliteOptions, SqliteRecord, SqliteValue};

/// Chromium/WebKit epoch: microseconds since 1601-01-01T00:00:00Z.
const CHROMIUM_EPOCH_OFFSET_MICROS: i64 = 11_644_473_600_000_000;

/// Upper bound accepted for a converted timestamp (year ~2200), so corrupt
/// counters cannot produce misleading dates.
const MAX_TIMESTAMP_MICROS: i64 = 7_300_000_000_000_000_i64;

/// Largest Chrome `Bookmarks` JSON document parsed from a raw source.
const MAX_BOOKMARKS_JSON_BYTES: usize = 32 * 1024 * 1024;

/// Options for [`scan_deep`].
#[derive(Debug, Clone)]
pub struct BrowserScanOptions {
    /// Maximum entries kept per family (history, visits, downloads, cookies,
    /// bookmarks, form history).
    pub max_entries_per_family: usize,
    /// Include rows still reachable from live cells (default: true). Deleted
    /// rows are always included.
    pub include_live: bool,
    /// Cap on bytes scanned per database.
    pub max_db_bytes: u64,
    /// Cap on decoded rows across the whole scan.
    pub max_records: usize,
    /// Maximum recursion depth for the Chrome `Bookmarks` tree.
    pub max_bookmark_depth: usize,
    /// Restrict the scan to a window of the source. `None` scans everything.
    pub window: Option<(u64, u64)>,
}

impl Default for BrowserScanOptions {
    fn default() -> Self {
        Self {
            max_entries_per_family: 50_000,
            include_live: true,
            max_db_bytes: 256 * 1024 * 1024,
            max_records: 200_000,
            max_bookmark_depth: 32,
            window: None,
        }
    }
}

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
    /// Identified browser family: `chromium`, `firefox`, or `unknown`.
    #[serde(default)]
    pub browser: String,
    /// Database role within the family: `history`, `cookies`, `places`, ...
    #[serde(default)]
    pub database: String,
    /// True when the row came from free space (deleted), not a live cell.
    #[serde(default)]
    pub deleted: bool,
    /// SQLite recovery method: `live`, `freeblock`, `unallocated`, `freelist`.
    #[serde(default)]
    pub method: String,
}

/// A recovered browser visit event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct VisitEntry {
    pub url: String,
    pub title: Option<String>,
    pub visit_time: Option<String>,
    /// Browser-specific visit/transition type code.
    #[serde(default)]
    pub visit_type: Option<i64>,
    pub source_file: String,
    pub offset: u64,
    #[serde(default)]
    pub browser: String,
    #[serde(default)]
    pub database: String,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub method: String,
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
    /// Expiration as RFC 3339, when the database stored one.
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default)]
    pub secure: Option<bool>,
    #[serde(default)]
    pub httponly: Option<bool>,
    #[serde(default)]
    pub persistent: Option<bool>,
    /// True when the value is stored as a blob. Chromium encrypts cookie
    /// values at rest on Windows/macOS; such blobs are ciphertext, not
    /// cleartext. Relift never decrypts them.
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub browser: String,
    #[serde(default)]
    pub database: String,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub method: String,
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
    #[serde(default)]
    pub start_time: Option<String>,
    #[serde(default)]
    pub end_time: Option<String>,
    #[serde(default)]
    pub received_bytes: Option<u64>,
    #[serde(default)]
    pub total_bytes: Option<u64>,
    #[serde(default)]
    pub browser: String,
    #[serde(default)]
    pub database: String,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub method: String,
}

/// A recovered bookmark (Chromium JSON tree or Firefox `moz_bookmarks`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct BookmarkEntry {
    pub name: String,
    pub url: Option<String>,
    pub folder: String,
    pub date_added: Option<String>,
    pub last_modified: Option<String>,
    pub source_file: String,
    pub offset: u64,
    #[serde(default)]
    pub browser: String,
    #[serde(default)]
    pub database: String,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub method: String,
}

/// A recovered form-fill history entry (Firefox `moz_formhistories`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct FormHistoryEntry {
    pub fieldname: String,
    pub value: String,
    pub last_used: Option<String>,
    pub times_filled: Option<u64>,
    pub source_file: String,
    pub offset: u64,
    #[serde(default)]
    pub browser: String,
    #[serde(default)]
    pub database: String,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub method: String,
}

/// One SQLite database found and classified during a deep scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DatabaseFinding {
    /// Absolute offset of the database header in the source.
    pub offset: u64,
    /// `chromium`, `firefox`, or `unknown`.
    pub browser: String,
    /// Primary role: `history`, `cookies`, `places`, `form-history`, `unknown`.
    pub role: String,
    pub page_size: u32,
    pub tables: Vec<String>,
    pub records: usize,
    pub deleted_records: usize,
    pub warnings: Vec<String>,
}

/// Result of scanning a source for browser artifacts.
#[derive(Debug, Serialize)]
pub struct BrowserScanResult {
    pub source: String,
    /// Comma-separated list of identified browser families.
    pub browser: String,
    pub history: Vec<HistoryEntry>,
    pub cookies: Vec<CookieEntry>,
    pub downloads: Vec<DownloadEntry>,
    pub total: usize,
    /// Visit events (deep mode only).
    #[serde(default)]
    pub visits: Vec<VisitEntry>,
    /// Bookmarks (deep mode only).
    #[serde(default)]
    pub bookmarks: Vec<BookmarkEntry>,
    /// Firefox form-fill history (deep mode only).
    #[serde(default)]
    pub form_history: Vec<FormHistoryEntry>,
    /// Every SQLite database found and classified (deep mode only).
    #[serde(default)]
    pub databases: Vec<DatabaseFinding>,
    /// True when a per-family cap was hit and more entries exist.
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl BrowserScanResult {
    fn finish(mut self) -> BrowserScanResult {
        self.total = self.history.len()
            + self.cookies.len()
            + self.downloads.len()
            + self.visits.len()
            + self.bookmarks.len()
            + self.form_history.len();
        let mut families: Vec<String> = Vec::new();
        let mut add_family = |family: &str| {
            if !family.is_empty() && !families.iter().any(|existing| existing == family) {
                families.push(family.to_string());
            }
        };
        for entry in &self.history {
            add_family(&entry.browser);
        }
        for entry in &self.cookies {
            add_family(&entry.browser);
        }
        for entry in &self.downloads {
            add_family(&entry.browser);
        }
        for entry in &self.visits {
            add_family(&entry.browser);
        }
        for entry in &self.bookmarks {
            add_family(&entry.browser);
        }
        for entry in &self.form_history {
            add_family(&entry.browser);
        }
        self.browser = families.join(",");
        self
    }
}

/// Convert a Chromium/WebKit timestamp (microseconds since 1601-01-01) to
/// RFC 3339. Returns `None` for values outside the plausible range.
pub fn chromium_time_to_rfc3339(micros: i64) -> Option<String> {
    if micros < CHROMIUM_EPOCH_OFFSET_MICROS
        || micros > CHROMIUM_EPOCH_OFFSET_MICROS + MAX_TIMESTAMP_MICROS
    {
        return None;
    }
    unix_micros_to_rfc3339(micros - CHROMIUM_EPOCH_OFFSET_MICROS)
}

/// Convert a Unix timestamp in microseconds (since 1970-01-01) to RFC 3339.
pub fn unix_micros_to_rfc3339(micros: i64) -> Option<String> {
    if !(0..=MAX_TIMESTAMP_MICROS).contains(&micros) {
        return None;
    }
    let secs = micros.div_euclid(1_000_000);
    let frac = micros.rem_euclid(1_000_000);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = tod / 3600;
    let minute = (tod % 3600) / 60;
    let second = tod % 60;
    let mut out = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    if frac > 0 {
        let digits = format!("{frac:06}").trim_end_matches('0').to_string();
        out.push('.');
        out.push_str(&digits);
    }
    out.push('Z');
    Some(out)
}

/// Days since 1970-01-01 to a proleptic Gregorian (year, month, day).
/// Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m, d)
}

/// Scan `source` deeply for browser artifacts using the SQLite schema.
pub fn scan_deep(
    source: &dyn ReadOnlySource,
    options: &BrowserScanOptions,
) -> Result<BrowserScanResult> {
    let source_len = source.len();
    let (base, end) = match options.window {
        Some((offset, length)) => {
            let offset = offset.min(source_len);
            (offset, offset.saturating_add(length).min(source_len))
        }
        None => (0, source_len),
    };

    let mut result = BrowserScanResult {
        source: "<source>".to_string(),
        browser: String::new(),
        history: Vec::new(),
        cookies: Vec::new(),
        downloads: Vec::new(),
        total: 0,
        visits: Vec::new(),
        bookmarks: Vec::new(),
        form_history: Vec::new(),
        databases: Vec::new(),
        truncated: false,
        warnings: Vec::new(),
    };

    if end <= base {
        result.warnings.push("empty source window".into());
        return Ok(result.finish());
    }

    let sqlite_options = SqliteOptions {
        include_live: options.include_live,
        include_schema: false,
        max_pages: u64::from(u32::MAX),
        max_db_bytes: options.max_db_bytes,
        max_records: options.max_records,
        ..SqliteOptions::default()
    };
    let scan = sqlite::carve(source, base, end - base, &sqlite_options)?;
    result.warnings.extend(scan.warnings.iter().cloned());

    // Resolve Chromium url ids to URL text so `visits.url` foreign keys can be
    // rendered, and Firefox place ids likewise.
    let mut chromium_urls: std::collections::BTreeMap<i64, (String, Option<String>)> =
        std::collections::BTreeMap::new();
    let mut firefox_places: std::collections::BTreeMap<i64, (String, Option<String>)> =
        std::collections::BTreeMap::new();
    for record in &scan.records {
        let Some(table) = record.table.as_deref() else {
            continue;
        };
        match table {
            "urls" => {
                if let (Some(id), Some(url)) = (row_id(record, "id"), col_text(record, "url")) {
                    chromium_urls.insert(
                        id,
                        (
                            url.to_string(),
                            col_text(record, "title").map(str::to_string),
                        ),
                    );
                }
            }
            "moz_places" => {
                if let (Some(id), Some(url)) = (row_id(record, "id"), col_text(record, "url")) {
                    firefox_places.insert(
                        id,
                        (
                            url.to_string(),
                            col_text(record, "title").map(str::to_string),
                        ),
                    );
                }
            }
            _ => {}
        }
    }

    for database in &scan.databases {
        let table_names: Vec<String> = database
            .tables
            .iter()
            .map(|t| t.name.to_lowercase())
            .collect();
        let (browser, role) = classify_database(&table_names);
        let mut records = 0usize;
        let mut deleted_records = 0usize;

        for record in scan
            .records
            .iter()
            .filter(|r| r.database_offset == database.offset)
        {
            let deleted = record.method != sqlite::SqliteMethod::Live;
            if !options.include_live && !deleted {
                continue;
            }
            records += 1;
            if deleted {
                deleted_records += 1;
            }
            let table = record.table.clone().unwrap_or_default();
            match table.as_str() {
                "urls" => push_history(&mut result, record, browser, role, options),
                "visits" => push_visit(&mut result, record, browser, role, options, &chromium_urls),
                "downloads" => push_download(&mut result, record, browser, role, options),
                "cookies" => push_cookie_chromium(&mut result, record, browser, role, options),
                "moz_places" => push_history(&mut result, record, browser, role, options),
                "moz_historyvisits" => {
                    push_visit(&mut result, record, browser, role, options, &firefox_places)
                }
                "moz_bookmarks" => push_bookmark_firefox(
                    &mut result,
                    record,
                    browser,
                    role,
                    options,
                    &firefox_places,
                ),
                "moz_cookies" => push_cookie_firefox(&mut result, record, browser, role, options),
                "moz_formhistories" => {
                    push_form_history(&mut result, record, browser, role, options)
                }
                _ => {}
            }
        }

        result.databases.push(DatabaseFinding {
            offset: database.offset,
            browser: browser.to_string(),
            role: role.to_string(),
            page_size: database.page_size,
            tables: database.tables.iter().map(|t| t.name.clone()).collect(),
            records,
            deleted_records,
            warnings: database.warnings.clone(),
        });
    }

    // Chromium Bookmarks is a JSON file, not SQLite; scan for it separately.
    let bookmark_offset_base = base;
    scan_chromium_bookmarks_json(source, bookmark_offset_base, end, options, &mut result);

    Ok(result.finish())
}

/// Scan a source with the schema-aware deep scanner, falling back to the
/// legacy URL-string scanner when the deep scan finds no browser rows. This is
/// the recommended default for both carved images and intact browser profiles.
pub fn scan_auto(
    source: &dyn ReadOnlySource,
    options: &BrowserScanOptions,
    legacy_max_hits: usize,
) -> Result<BrowserScanResult> {
    let mut result = scan_deep(source, options)?;
    if result.history.is_empty()
        && result.cookies.is_empty()
        && result.downloads.is_empty()
        && result.visits.is_empty()
        && result.bookmarks.is_empty()
        && result.form_history.is_empty()
    {
        let legacy = scan_url_strings(source, options.window, legacy_max_hits)?;
        result.history.extend(legacy.history);
        result.cookies.extend(legacy.cookies);
        result.downloads.extend(legacy.downloads);
        result.truncated |= legacy.truncated;
        for warning in legacy.warnings {
            if !result.warnings.contains(&warning) {
                result.warnings.push(warning);
            }
        }
        result = result.finish();
    }
    Ok(result)
}

/// Run the legacy SQLite-region URL string scan inside an optional window.
/// Offsets are reported relative to the whole source.
pub fn scan_url_strings(
    source: &dyn ReadOnlySource,
    window: Option<(u64, u64)>,
    max_hits: usize,
) -> Result<BrowserScanResult> {
    match window {
        None => scan(source, max_hits),
        Some((offset, length)) => {
            let offset = offset.min(source.len());
            let len = length.min(source.len() - offset);
            if len == 0 {
                return scan(&BufferSource::new(Vec::new()), max_hits);
            }
            let window_source = SubwindowSource {
                inner: source,
                offset,
                len,
            };
            let mut result = scan(&window_source, max_hits)?;
            for entry in &mut result.history {
                entry.offset = entry.offset.saturating_add(offset);
            }
            for entry in &mut result.cookies {
                entry.offset = entry.offset.saturating_add(offset);
            }
            for entry in &mut result.downloads {
                entry.offset = entry.offset.saturating_add(offset);
            }
            Ok(result)
        }
    }
}

/// Read-only view of a byte range of a source, preserving source-relative
/// bounds so legacy scanners cannot escape the requested window.
struct SubwindowSource<'a> {
    inner: &'a dyn ReadOnlySource,
    offset: u64,
    len: u64,
}

impl ReadOnlySource for SubwindowSource<'_> {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let available = (self.len - offset).min(buf.len() as u64) as usize;
        self.inner
            .read_at(self.offset + offset, &mut buf[..available])
    }

    fn identity(&self) -> SourceIdentity {
        let mut identity = self.inner.identity();
        identity.size = self.len;
        identity
    }
}

/// Classify a SQLite database by its (lowercased) table names.
fn classify_database(table_names: &[String]) -> (&'static str, &'static str) {
    let has = |name: &str| table_names.iter().any(|t| t == name);
    if has("urls") {
        ("chromium", "history")
    } else if has("cookies") {
        ("chromium", "cookies")
    } else if has("moz_places") {
        ("firefox", "places")
    } else if has("moz_cookies") {
        ("firefox", "cookies")
    } else if has("moz_formhistories") {
        ("firefox", "form-history")
    } else if has("downloads") {
        ("chromium", "downloads")
    } else {
        ("unknown", "unknown")
    }
}

fn push_capped<T>(vec: &mut Vec<T>, item: T, cap: usize, truncated: &mut bool) {
    if vec.len() >= cap {
        *truncated = true;
        return;
    }
    vec.push(item);
}

fn row_id(record: &SqliteRecord, column: &str) -> Option<i64> {
    match col_value(record, column) {
        Some(SqliteValue::Integer(value)) => Some(*value),
        Some(SqliteValue::Null) | None => Some(record.rowid),
        _ => None,
    }
}

fn col_value<'a>(record: &'a SqliteRecord, column: &str) -> Option<&'a SqliteValue> {
    record
        .columns
        .iter()
        .position(|name| name.eq_ignore_ascii_case(column))
        .and_then(|index| record.values.get(index))
}

fn col_text<'a>(record: &'a SqliteRecord, column: &str) -> Option<&'a str> {
    match col_value(record, column) {
        Some(SqliteValue::Text(text)) => Some(text.as_str()),
        _ => None,
    }
}

fn col_i64(record: &SqliteRecord, column: &str) -> Option<i64> {
    match col_value(record, column) {
        Some(SqliteValue::Integer(value)) => Some(*value),
        Some(SqliteValue::Real(value)) if value.is_finite() => Some(*value as i64),
        _ => None,
    }
}

fn col_u64(record: &SqliteRecord, column: &str) -> Option<u64> {
    col_i64(record, column).and_then(|value| u64::try_from(value).ok())
}

fn col_bool(record: &SqliteRecord, column: &str) -> Option<bool> {
    col_i64(record, column).map(|value| value != 0)
}

fn entry_meta(record: &SqliteRecord) -> (bool, String, u64) {
    let deleted = record.method != sqlite::SqliteMethod::Live;
    (
        deleted,
        record.method.as_str().to_string(),
        record.database_offset.saturating_add(record.cell_offset),
    )
}

fn source_label(record: &SqliteRecord) -> String {
    format!("sqlite@{:#x}", record.database_offset)
}

fn push_history(
    result: &mut BrowserScanResult,
    record: &SqliteRecord,
    browser: &str,
    role: &str,
    options: &BrowserScanOptions,
) {
    let Some(url) = col_text(record, "url") else {
        return;
    };
    let last_visit = if browser == "firefox" {
        col_i64(record, "last_visit_date").and_then(unix_micros_to_rfc3339)
    } else {
        col_i64(record, "last_visit_time").and_then(chromium_time_to_rfc3339)
    };
    let (deleted, method, offset) = entry_meta(record);
    push_capped(
        &mut result.history,
        HistoryEntry {
            url: url.to_string(),
            title: col_text(record, "title").map(str::to_string),
            visit_count: col_u64(record, "visit_count"),
            last_visit_time: last_visit,
            source_file: source_label(record),
            offset,
            browser: browser.to_string(),
            database: role.to_string(),
            deleted,
            method,
        },
        options.max_entries_per_family,
        &mut result.truncated,
    );
}

fn push_visit(
    result: &mut BrowserScanResult,
    record: &SqliteRecord,
    browser: &str,
    role: &str,
    options: &BrowserScanOptions,
    places: &std::collections::BTreeMap<i64, (String, Option<String>)>,
) {
    // Chromium visits store an integer foreign key to urls.id; Firefox
    // historyvisits store place_id. Some carved rows may already carry the
    // URL text (schema drift), so accept either.
    let (url, title) = match col_text(record, "url") {
        Some(text) => (
            text.to_string(),
            col_text(record, "title").map(str::to_string),
        ),
        None => {
            let fk = col_i64(record, "url").or_else(|| col_i64(record, "place_id"));
            match fk.and_then(|id| places.get(&id)) {
                Some((url, title)) => (url.clone(), title.clone()),
                None => (format!("<unresolved-id:{}>", fk.unwrap_or_default()), None),
            }
        }
    };
    let visit_time = if browser == "firefox" {
        col_i64(record, "visit_date").and_then(unix_micros_to_rfc3339)
    } else {
        col_i64(record, "visit_time").and_then(chromium_time_to_rfc3339)
    };
    let (deleted, method, offset) = entry_meta(record);
    push_capped(
        &mut result.visits,
        VisitEntry {
            url,
            title,
            visit_time,
            visit_type: col_i64(record, "visit_type").or_else(|| col_i64(record, "transition")),
            source_file: source_label(record),
            offset,
            browser: browser.to_string(),
            database: role.to_string(),
            deleted,
            method,
        },
        options.max_entries_per_family,
        &mut result.truncated,
    );
}

fn download_state_name(state: i64) -> String {
    match state {
        0 => "in_progress".to_string(),
        1 => "complete".to_string(),
        2 => "cancelled".to_string(),
        3 => "interrupted".to_string(),
        other => format!("state-{other}"),
    }
}

fn push_download(
    result: &mut BrowserScanResult,
    record: &SqliteRecord,
    browser: &str,
    role: &str,
    options: &BrowserScanOptions,
) {
    // Chrome download rows carry several URL-like columns; prefer the most
    // specific one that survived.
    let url = col_text(record, "original_url")
        .or_else(|| col_text(record, "tab_url"))
        .or_else(|| col_text(record, "current_path"))
        .unwrap_or_default();
    let target_path = col_text(record, "target_path")
        .or_else(|| col_text(record, "current_path"))
        .unwrap_or_default()
        .to_string();
    let state = col_i64(record, "state").map(download_state_name);
    let (deleted, method, offset) = entry_meta(record);
    push_capped(
        &mut result.downloads,
        DownloadEntry {
            url: url.to_string(),
            target_path,
            state,
            source_file: source_label(record),
            offset,
            start_time: col_i64(record, "start_time").and_then(chromium_time_to_rfc3339),
            end_time: col_i64(record, "end_time").and_then(chromium_time_to_rfc3339),
            received_bytes: col_u64(record, "received_bytes"),
            total_bytes: col_u64(record, "total_bytes"),
            browser: browser.to_string(),
            database: role.to_string(),
            deleted,
            method,
        },
        options.max_entries_per_family,
        &mut result.truncated,
    );
}

fn cookie_value_text(value: Option<&SqliteValue>) -> (String, bool) {
    match value {
        Some(SqliteValue::Text(text)) => (text.clone(), false),
        Some(SqliteValue::Blob { bytes, full_len }) => {
            let shown = bytes.len().min(4096);
            (
                format!(
                    "encrypted-blob ({} bytes, {} shown): {}",
                    full_len,
                    shown,
                    hex(&bytes[..shown])
                ),
                true,
            )
        }
        _ => (String::new(), false),
    }
}

fn push_cookie_chromium(
    result: &mut BrowserScanResult,
    record: &SqliteRecord,
    browser: &str,
    role: &str,
    options: &BrowserScanOptions,
) {
    let name = col_text(record, "name").unwrap_or_default().to_string();
    let (value, encrypted) = cookie_value_text(col_value(record, "value"));
    let (deleted, method, offset) = entry_meta(record);
    push_capped(
        &mut result.cookies,
        CookieEntry {
            name,
            value,
            domain: col_text(record, "host_key").unwrap_or_default().to_string(),
            path: col_text(record, "path").unwrap_or_default().to_string(),
            source_file: source_label(record),
            offset,
            expires: col_i64(record, "expires_utc").and_then(chromium_time_to_rfc3339),
            secure: col_bool(record, "is_secure"),
            httponly: col_bool(record, "is_httponly"),
            persistent: col_bool(record, "is_persistent"),
            encrypted,
            browser: browser.to_string(),
            database: role.to_string(),
            deleted,
            method,
        },
        options.max_entries_per_family,
        &mut result.truncated,
    );
}

fn push_cookie_firefox(
    result: &mut BrowserScanResult,
    record: &SqliteRecord,
    browser: &str,
    role: &str,
    options: &BrowserScanOptions,
) {
    let name = col_text(record, "name").unwrap_or_default().to_string();
    let (value, encrypted) = cookie_value_text(col_value(record, "value"));
    let (deleted, method, offset) = entry_meta(record);
    push_capped(
        &mut result.cookies,
        CookieEntry {
            name,
            value,
            domain: col_text(record, "host")
                .or_else(|| col_text(record, "base_domain"))
                .unwrap_or_default()
                .to_string(),
            path: col_text(record, "path").unwrap_or_default().to_string(),
            source_file: source_label(record),
            offset,
            expires: col_i64(record, "expiry").and_then(unix_micros_to_rfc3339),
            secure: col_bool(record, "isSecure"),
            httponly: col_bool(record, "isHttpOnly"),
            persistent: None,
            encrypted,
            browser: browser.to_string(),
            database: role.to_string(),
            deleted,
            method,
        },
        options.max_entries_per_family,
        &mut result.truncated,
    );
}

fn push_bookmark_firefox(
    result: &mut BrowserScanResult,
    record: &SqliteRecord,
    browser: &str,
    role: &str,
    options: &BrowserScanOptions,
    places: &std::collections::BTreeMap<i64, (String, Option<String>)>,
) {
    // moz_bookmarks.type: 1 = bookmark, 2 = folder, 3 = separator (varies by
    // version); anything that is not a folder and has no place id is skipped.
    let node_type = col_i64(record, "type").unwrap_or(0);
    let name = col_text(record, "title").unwrap_or_default().to_string();
    let (deleted, method, offset) = entry_meta(record);
    if node_type == 2 {
        push_capped(
            &mut result.bookmarks,
            BookmarkEntry {
                name,
                url: None,
                folder: "folder".to_string(),
                date_added: col_i64(record, "dateAdded").and_then(unix_micros_to_rfc3339),
                last_modified: col_i64(record, "lastModified").and_then(unix_micros_to_rfc3339),
                source_file: source_label(record),
                offset,
                browser: browser.to_string(),
                database: role.to_string(),
                deleted,
                method,
            },
            options.max_entries_per_family,
            &mut result.truncated,
        );
        return;
    }
    let place_id = col_i64(record, "place_id");
    let url = place_id
        .and_then(|id| places.get(&id))
        .map(|(url, _)| url.clone());
    if url.is_none() && node_type != 1 {
        return;
    }
    push_capped(
        &mut result.bookmarks,
        BookmarkEntry {
            name,
            url,
            folder: "bookmark".to_string(),
            date_added: col_i64(record, "dateAdded").and_then(unix_micros_to_rfc3339),
            last_modified: col_i64(record, "lastModified").and_then(unix_micros_to_rfc3339),
            source_file: source_label(record),
            offset,
            browser: browser.to_string(),
            database: role.to_string(),
            deleted,
            method,
        },
        options.max_entries_per_family,
        &mut result.truncated,
    );
}

fn push_form_history(
    result: &mut BrowserScanResult,
    record: &SqliteRecord,
    browser: &str,
    role: &str,
    options: &BrowserScanOptions,
) {
    let fieldname = col_text(record, "fieldname")
        .unwrap_or_default()
        .to_string();
    let value = col_text(record, "value").unwrap_or_default().to_string();
    // Column naming drifts across Firefox versions; accept the known variants.
    let last_used = ["last_submitted", "lastsubmitted", "time_last_submitted"]
        .iter()
        .find_map(|column| col_i64(record, column))
        .and_then(unix_micros_to_rfc3339);
    let times_filled = col_u64(record, "times_filled").or_else(|| col_u64(record, "count"));
    let (deleted, method, offset) = entry_meta(record);
    push_capped(
        &mut result.form_history,
        FormHistoryEntry {
            fieldname,
            value,
            last_used,
            times_filled,
            source_file: source_label(record),
            offset,
            browser: browser.to_string(),
            database: role.to_string(),
            deleted,
            method,
        },
        options.max_entries_per_family,
        &mut result.truncated,
    );
}

/// Scan a window for Chromium `Bookmarks` JSON documents and parse their
/// bookmark trees. The file has no magic, so anchor on `"roots"` and recover
/// the enclosing object by walking back to the nearest `{` after `"checksum"`.
fn scan_chromium_bookmarks_json(
    source: &dyn ReadOnlySource,
    base: u64,
    end: u64,
    options: &BrowserScanOptions,
    result: &mut BrowserScanResult,
) {
    const WINDOW: usize = 4 * 1024 * 1024;
    let mut offset = base;
    let mut anchors = 0usize;
    while offset < end && anchors < 64 {
        let remaining = end - offset;
        let take = remaining.min(WINDOW as u64 + 64);
        let buf = match source.read_vec(offset, take) {
            Ok(buf) => buf,
            Err(err) => {
                result
                    .warnings
                    .push(format!("bookmarks JSON window at {offset:#x}: {err}"));
                return;
            }
        };
        let mut start = 0usize;
        while let Some(found) = memchr::memmem::find(&buf[start..], b"\"roots\"") {
            let anchor = offset + start as u64 + found as u64;
            start += found + 1;
            anchors += 1;
            if anchors > 64 || result.bookmarks.len() >= options.max_entries_per_family {
                result.truncated = true;
                return;
            }
            if let Some(entries) = parse_bookmarks_at(source, anchor, options) {
                for entry in entries {
                    push_capped(
                        &mut result.bookmarks,
                        entry,
                        options.max_entries_per_family,
                        &mut result.truncated,
                    );
                }
            }
        }
        if take == remaining {
            break;
        }
        offset = offset.saturating_add(WINDOW as u64);
    }
}

/// Try to parse a Chromium Bookmarks JSON document whose `"roots"` key sits at
/// `anchor`. Returns parsed bookmark entries on success.
fn parse_bookmarks_at(
    source: &dyn ReadOnlySource,
    anchor: u64,
    options: &BrowserScanOptions,
) -> Option<Vec<BookmarkEntry>> {
    // Walk back from the anchor to find the object's opening brace. Chromium
    // writes {"checksum": "...", "roots": {...}}; scan back over the checksum
    // value, then to the nearest '{'.
    let back_start = anchor.saturating_sub(8192);
    let prefix = source.read_vec(back_start, anchor - back_start).ok()?;
    let checksum = memchr::memmem::rfind(&prefix, b"\"checksum\"")?;
    let mut brace = None;
    for index in (0..checksum).rev() {
        if prefix[index] == b'{' {
            brace = Some(index);
            break;
        }
    }
    let brace = brace?;
    let json_start = back_start + brace as u64;
    let available = source.len().saturating_sub(json_start);
    if available == 0 {
        return None;
    }
    let slice = source
        .read_vec(json_start, available.min(MAX_BOOKMARKS_JSON_BYTES as u64))
        .ok()?;
    let value: serde_json::Value = match serde_json::Deserializer::from_slice(&slice)
        .into_iter::<serde_json::Value>()
        .next()
    {
        Some(Ok(value)) => value,
        _ => return None,
    };
    let roots = value.get("roots")?;
    let mut entries = Vec::new();
    // The roots object maps root keys (bookmark_bar, other, synced, ...) to
    // folder nodes; recurse into each with the root key as the folder name.
    if let Some(roots_object) = roots.as_object() {
        for (root_key, root_node) in roots_object {
            // Empty volume roots ("Other bookmarks" with no entries) are
            // structural, not evidence; skip them to avoid root-name noise.
            let empty_root_folder = root_node.as_object().is_some_and(|object| {
                object.get("type").and_then(|v| v.as_str()) == Some("folder")
                    && object
                        .get("children")
                        .and_then(|v| v.as_array())
                        .is_none_or(Vec::is_empty)
            });
            if empty_root_folder {
                continue;
            }
            walk_bookmark_node(
                root_node,
                root_key.clone(),
                json_start,
                0,
                options.max_bookmark_depth,
                &mut entries,
            );
        }
    } else {
        walk_bookmark_node(
            roots,
            "roots".to_string(),
            json_start,
            0,
            options.max_bookmark_depth,
            &mut entries,
        );
    }
    if entries.is_empty() {
        return None;
    }
    Some(entries)
}

fn walk_bookmark_node(
    node: &serde_json::Value,
    folder: String,
    json_start: u64,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<BookmarkEntry>,
) {
    if depth > max_depth || out.len() >= 4096 {
        return;
    }
    let Some(object) = node.as_object() else {
        return;
    };
    let node_type = object
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let name = object
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let url = object
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let date_added = object
        .get("date_added")
        .and_then(|v| v.as_i64())
        .and_then(chromium_time_to_rfc3339);
    let last_modified = object
        .get("date_modified")
        .and_then(|v| v.as_i64())
        .and_then(chromium_time_to_rfc3339);
    if node_type == "url" || node_type == "folder" {
        out.push(BookmarkEntry {
            name: name.clone(),
            url: url.clone(),
            folder: folder.clone(),
            date_added,
            last_modified,
            source_file: format!("bookmarks-json@{json_start:#x}"),
            offset: json_start,
            browser: "chromium".to_string(),
            database: "bookmarks".to_string(),
            deleted: false,
            method: "json".to_string(),
        });
    }
    if let Some(children) = object.get("children").and_then(|v| v.as_array()) {
        let child_folder = if name.is_empty() { folder } else { name };
        for child in children {
            walk_bookmark_node(
                child,
                child_folder.clone(),
                json_start,
                depth + 1,
                max_depth,
                out,
            );
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Scan a source (disk image/device) for browser profile databases and extract
/// history URLs by string search. Legacy best-effort path: every SQLite-format
/// magic hit is treated as a candidate database. Bounded by `max_hits` so a
/// massive image cannot stall the tool. Prefer [`scan_deep`] for structured,
/// schema-aware results.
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
    let mut result = BrowserScanResult {
        source: "<source>".to_string(),
        browser: "unknown-sqlite".to_string(),
        history,
        cookies,
        downloads,
        total: 0,
        visits: Vec::new(),
        bookmarks: Vec::new(),
        form_history: Vec::new(),
        databases: Vec::new(),
        truncated: false,
        warnings: Vec::new(),
    };
    result.total = result.history.len();
    result.truncated = result.history.len() >= max_hits;
    Ok(result)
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
            browser: "unknown".to_string(),
            database: "strings".to_string(),
            deleted: false,
            method: "string".to_string(),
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
    use crate::source::BufferSource;
    use crate::sqlite::{SqliteMethod, SqliteSource};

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
        let source = BufferSource::new(buf);
        let result = scan(&source, 1).unwrap();
        assert_eq!(result.history.len(), 1);
        assert_eq!(result.history[0].url, "http://example.test/a");
        assert!(result.cookies.is_empty());
        assert!(result.downloads.is_empty());
    }

    #[test]
    fn chromium_epoch_converts_to_unix_epoch() {
        assert_eq!(
            chromium_time_to_rfc3339(CHROMIUM_EPOCH_OFFSET_MICROS).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        assert_eq!(
            chromium_time_to_rfc3339(CHROMIUM_EPOCH_OFFSET_MICROS + 1_000_000).as_deref(),
            Some("1970-01-01T00:00:01Z")
        );
    }

    #[test]
    fn unix_micros_convert_to_known_rfc3339() {
        // 1700000000 = 2023-11-14T22:13:20Z (known constant).
        assert_eq!(
            unix_micros_to_rfc3339(1_700_000_000_000_000).as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
        // 2024-01-15T10:30:00Z
        assert_eq!(
            unix_micros_to_rfc3339(1_705_314_600_000_000).as_deref(),
            Some("2024-01-15T10:30:00Z")
        );
        // Fractional seconds are preserved but trailing zeros trimmed.
        assert_eq!(
            unix_micros_to_rfc3339(1_700_000_000_500_000).as_deref(),
            Some("2023-11-14T22:13:20.5Z")
        );
    }

    #[test]
    fn implausible_timestamps_are_rejected() {
        assert!(chromium_time_to_rfc3339(0).is_none());
        assert!(chromium_time_to_rfc3339(-5).is_none());
        assert!(chromium_time_to_rfc3339(i64::MAX).is_none());
        assert!(unix_micros_to_rfc3339(-1).is_none());
        assert!(unix_micros_to_rfc3339(i64::MAX).is_none());
    }

    #[test]
    fn leap_year_boundary_converts_correctly() {
        // 2024-02-29T12:00:00Z = 1709208000
        assert_eq!(
            unix_micros_to_rfc3339(1_709_208_000_000_000).as_deref(),
            Some("2024-02-29T12:00:00Z")
        );
        // 2000-02-29T00:00:00Z = 951782400
        assert_eq!(
            unix_micros_to_rfc3339(951_782_400_000_000).as_deref(),
            Some("2000-02-29T00:00:00Z")
        );
    }

    #[test]
    fn classify_database_uses_schema_tables() {
        let chromium = ["urls", "visits", "downloads", "cookies", "meta"];
        assert_eq!(
            classify_database(&chromium.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
            ("chromium", "history")
        );
        let firefox = ["moz_places", "moz_historyvisits", "moz_bookmarks"];
        assert_eq!(
            classify_database(&firefox.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
            ("firefox", "places")
        );
        let cookies = ["moz_cookies"];
        assert_eq!(
            classify_database(&cookies.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
            ("firefox", "cookies")
        );
        let unknown = ["some_table"];
        assert_eq!(
            classify_database(&unknown.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
            ("unknown", "unknown")
        );
    }

    #[test]
    fn cookie_blob_is_flagged_encrypted_and_hex_encoded() {
        let record = SqliteRecord {
            database_offset: 0x1000,
            page: 2,
            cell_offset: 64,
            rowid: 1,
            method: SqliteMethod::Live,
            source: SqliteSource::Database,
            table: Some("cookies".to_string()),
            columns: vec![
                "name".to_string(),
                "value".to_string(),
                "host_key".to_string(),
            ],
            values: vec![
                SqliteValue::Text("session".to_string()),
                SqliteValue::Blob {
                    bytes: vec![0xde, 0xad, 0xbe, 0xef],
                    full_len: 4,
                },
                SqliteValue::Text("example.com".to_string()),
            ],
        };
        let (value, encrypted) = cookie_value_text(Some(&record.values[1]));
        assert!(encrypted);
        assert!(value.contains("deadbeef"));
        assert!(value.contains("4 bytes"));
        let (plain, plain_encrypted) =
            cookie_value_text(Some(&SqliteValue::Text("abc".to_string())));
        assert!(!plain_encrypted);
        assert_eq!(plain, "abc");
    }

    #[test]
    fn bookmark_json_tree_is_parsed() {
        // A realistic Chromium Bookmarks document (abridged).
        let webkit_2024 = CHROMIUM_EPOCH_OFFSET_MICROS + 1_705_314_600_000_000;
        let json = format!(
            r#"{{"checksum":"4f25ce6d938b5e2f4e18b7c67ba93a52","roots":{{"bookmark_bar":{{"type":"folder","name":"Bookmarks bar","children":[{{"type":"folder","name":"Dev","children":[{{"type":"url","name":"Docs","url":"https://docs.example.com/app","date_added":{webkit_2024},"date_modified":{webkit_2024}}}]}}]}},"other":{{"type":"folder","name":"Other bookmarks","children":[]}}}},"version":1}}"#
        );
        let anchor = json.find("\"roots\"").unwrap() as u64;
        let source = BufferSource::new(json.into_bytes());
        let options = BrowserScanOptions::default();
        let entries = parse_bookmarks_at(&source, anchor, &options).unwrap();
        // Bookmarks bar (folder), Dev (folder), Docs (url).
        assert_eq!(entries.len(), 3);
        let docs = entries.iter().find(|e| e.name == "Docs").unwrap();
        assert_eq!(docs.url.as_deref(), Some("https://docs.example.com/app"));
        assert_eq!(docs.folder, "Dev");
        assert_eq!(docs.date_added.as_deref(), Some("2024-01-15T10:30:00Z"));
        assert_eq!(docs.browser, "chromium");
        assert_eq!(docs.method, "json");
        let bar = entries.iter().find(|e| e.name == "Bookmarks bar").unwrap();
        assert_eq!(bar.folder, "bookmark_bar");
        assert!(bar.url.is_none());
    }

    #[test]
    fn malformed_bookmarks_json_is_skipped_silently() {
        let json = b"{\"checksum\":\"abc\",\"roots\":{ not json";
        let source = BufferSource::new(json.to_vec());
        let options = BrowserScanOptions::default();
        let anchor = 16u64;
        assert!(parse_bookmarks_at(&source, anchor, &options).is_none());
    }

    // ---- Synthetic SQLite database builder -------------------------------
    //
    // Builds minimal but structurally valid SQLite files so the deep scanner
    // can be tested end-to-end without real browser profile files.

    fn varint(mut value: u64) -> Vec<u8> {
        let mut groups = [0u8; 9];
        let mut count = 0;
        groups[count] = (value & 0x7f) as u8;
        count += 1;
        value >>= 7;
        while value > 0 {
            groups[count] = (value & 0x7f) as u8;
            count += 1;
            value >>= 7;
        }
        groups[..count].reverse();
        for byte in groups[..count - 1].iter_mut() {
            *byte |= 0x80;
        }
        groups[..count].to_vec()
    }

    enum Column {
        Null,
        Int(i64),
        Text(String),
    }

    fn serial_for_int(value: i64) -> u64 {
        if (-128..=127).contains(&value) {
            1
        } else if (-32768..=32767).contains(&value) {
            2
        } else if (i32::MIN as i64..=i32::MAX as i64).contains(&value) {
            4
        } else {
            6
        }
    }

    fn record(columns: &[Column]) -> Vec<u8> {
        let mut serials = Vec::new();
        let mut body = Vec::new();
        for column in columns {
            match column {
                Column::Null => serials.push(0u8),
                Column::Int(value) => {
                    let serial = serial_for_int(*value);
                    serials.extend(varint(serial));
                    match serial {
                        1 => body.push(*value as u8),
                        2 => body.extend_from_slice(&(*value as i16).to_be_bytes()),
                        4 => body.extend_from_slice(&(*value as i32).to_be_bytes()),
                        _ => body.extend_from_slice(&value.to_be_bytes()),
                    }
                }
                Column::Text(text) => {
                    // Odd serial types >= 13 are TEXT: type = 13 + 2*length.
                    serials.extend(varint(13 + 2 * text.len() as u64));
                    body.extend_from_slice(text.as_bytes());
                }
            }
        }
        // The record header starts with its own size as a varint. Assume the
        // 1-byte form; widen if the serial area pushes the header past 127.
        let mut header_size = serials.len() + 1;
        if header_size >= 128 {
            header_size = serials.len() + 2;
        }
        let mut out = varint(header_size as u64);
        out.extend_from_slice(&serials);
        out.extend_from_slice(&body);
        out
    }

    fn be16(value: u16) -> [u8; 2] {
        value.to_be_bytes()
    }

    /// Build one table b-tree leaf page (non-first pages only in these tests).
    fn table_leaf_page(cells: &[(i64, Vec<u8>)], page_size: usize) -> Vec<u8> {
        let mut page = vec![0u8; page_size];
        // Cells are stored back-to-front from the end of the page.
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        for (rowid, payload) in cells {
            let mut cell = varint(payload.len() as u64);
            cell.extend(varint(*rowid as u64));
            cell.extend_from_slice(payload);
            payloads.push(cell);
        }
        let total: usize = payloads.iter().map(|p| p.len()).sum();
        let header_size = 8usize;
        let pointer_area = header_size + 2 * payloads.len();
        assert!(page_size >= pointer_area + total, "test page overflow");
        let content_start = page_size - total;
        // B-tree leaf header.
        page[0] = 0x0d;
        page[1..3].copy_from_slice(&be16(0)); // first freeblock
        page[3..5].copy_from_slice(&be16(payloads.len() as u16));
        page[5..7].copy_from_slice(&be16(content_start as u16));
        page[7] = 0; // fragmented free bytes
        let mut cursor = content_start;
        for (index, cell) in payloads.iter().enumerate() {
            page[header_size + 2 * index..header_size + 2 * index + 2]
                .copy_from_slice(&be16(cursor as u16));
            page[cursor..cursor + cell.len()].copy_from_slice(cell);
            cursor += cell.len();
        }
        page
    }

    /// Build a complete multi-page SQLite database: page 1 holds the schema
    /// (`sqlite_master`), following pages are the supplied table leaves.
    fn build_database(
        page_size: usize,
        schema: &[(&str, u32, &str)],
        leaves: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut page1 = vec![0u8; page_size];
        page1[0..16].copy_from_slice(b"SQLite format 3\0");
        page1[16..18].copy_from_slice(&be16(page_size as u16));
        page1[18] = 1; // write version
        page1[19] = 1; // read version
        page1[20] = 0; // reserved
        page1[21] = 64;
        page1[22] = 32;
        page1[23] = 32;
        page1[28..32].copy_from_slice(&be32((1 + leaves.len()) as u32));
        page1[44..48].copy_from_slice(&be32(1)); // schema cookie
        page1[56..60].copy_from_slice(&be32(1)); // UTF-8 encoding
        page1[96..100].copy_from_slice(&be32(3045000));

        // Schema cells on page 1.
        let usable = page_size - 100;
        let mut cells: Vec<(i64, Vec<u8>)> = Vec::new();
        for (index, (name, root, sql)) in schema.iter().enumerate() {
            let payload = record(&[
                Column::Text("table".to_string()),
                Column::Text(name.to_string()),
                Column::Text(name.to_string()),
                Column::Int(*root as i64),
                Column::Text(sql.to_string()),
            ]);
            cells.push((index as i64 + 1, payload));
        }
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        for (rowid, payload) in &cells {
            let mut cell = varint(payload.len() as u64);
            cell.extend(varint(*rowid as u64));
            cell.extend_from_slice(payload);
            payloads.push(cell);
        }
        let total: usize = payloads.iter().map(|p| p.len()).sum();
        let header_size = 108usize; // 100-byte DB header + 8-byte b-tree header
        let content_start = page_size - total;
        assert!(
            content_start >= header_size + 2 * payloads.len(),
            "test schema page overflow"
        );
        page1[100] = 0x0d;
        page1[101..103].copy_from_slice(&be16(0));
        page1[103..105].copy_from_slice(&be16(payloads.len() as u16));
        page1[105..107].copy_from_slice(&be16(content_start as u16));
        page1[107] = 0;
        let mut cursor = content_start;
        for (index, cell) in payloads.iter().enumerate() {
            page1[header_size + 2 * index..header_size + 2 * index + 2]
                .copy_from_slice(&be16(cursor as u16));
            page1[cursor..cursor + cell.len()].copy_from_slice(cell);
            cursor += cell.len();
        }
        let _ = usable;

        let mut out = page1;
        for leaf in leaves {
            out.extend_from_slice(leaf);
        }
        out
    }

    fn be32(value: u32) -> [u8; 4] {
        value.to_be_bytes()
    }

    fn chromium_history_database() -> Vec<u8> {
        // urls: id INTEGER PRIMARY KEY (rowid), url, title, visit_count,
        // last_visit_time (Chromium micros), typed_count.
        let time_2024 = CHROMIUM_EPOCH_OFFSET_MICROS + 1_705_314_600_000_000;
        let urls_rows = vec![
            (
                7i64,
                record(&[
                    Column::Null,
                    Column::Text("https://example.com/first".to_string()),
                    Column::Text("First Page".to_string()),
                    Column::Int(3),
                    Column::Int(time_2024),
                    Column::Int(1),
                ]),
            ),
            (
                9i64,
                record(&[
                    Column::Null,
                    Column::Text("https://secret.example/path?token=abc".to_string()),
                    Column::Text("Secret".to_string()),
                    Column::Int(1),
                    Column::Int(time_2024 + 86_400_000_000),
                    Column::Int(0),
                ]),
            ),
        ];
        // visits: id INTEGER PRIMARY KEY, url (FK to urls.id), visit_time,
        // visit_type.
        let visits_rows = vec![
            (
                1i64,
                record(&[
                    Column::Null,
                    Column::Int(7),
                    Column::Int(time_2024),
                    Column::Int(0),
                ]),
            ),
            (
                2i64,
                record(&[
                    Column::Null,
                    Column::Int(9),
                    Column::Int(time_2024 + 86_400_000_000),
                    Column::Int(1),
                ]),
            ),
        ];
        build_database(
            512,
            &[
                (
                    "urls",
                    2,
                    "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER, typed_count INTEGER)",
                ),
                (
                    "visits",
                    3,
                    "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, visit_type INTEGER)",
                ),
            ],
            &[
                table_leaf_page(&urls_rows, 512),
                table_leaf_page(&visits_rows, 512),
            ],
        )
    }

    #[test]
    fn deep_scan_extracts_chromium_history_and_visits() {
        let database = chromium_history_database();
        let source = BufferSource::new(database);
        let options = BrowserScanOptions::default();
        let result = scan_deep(&source, &options).unwrap();

        assert_eq!(result.browser, "chromium");
        assert_eq!(result.history.len(), 2);
        let first = result
            .history
            .iter()
            .find(|h| h.url == "https://example.com/first")
            .expect("first url");
        assert_eq!(first.title.as_deref(), Some("First Page"));
        assert_eq!(first.visit_count, Some(3));
        assert_eq!(
            first.last_visit_time.as_deref(),
            Some("2024-01-15T10:30:00Z")
        );
        assert_eq!(first.browser, "chromium");
        assert_eq!(first.database, "history");
        assert!(!first.deleted);
        assert_eq!(first.method, "live");

        assert_eq!(result.visits.len(), 2);
        let visit = result
            .visits
            .iter()
            .find(|v| v.url == "https://secret.example/path?token=abc")
            .expect("resolved visit");
        assert_eq!(visit.visit_time.as_deref(), Some("2024-01-16T10:30:00Z"));
        assert_eq!(visit.title.as_deref(), Some("Secret"));
        assert_eq!(visit.visit_type, Some(1));

        assert_eq!(result.databases.len(), 1);
        assert_eq!(result.databases[0].browser, "chromium");
        assert_eq!(result.databases[0].role, "history");
        assert_eq!(result.databases[0].records, 4);
        assert_eq!(result.databases[0].deleted_records, 0);
        assert!(!result.truncated);
    }

    #[test]
    fn deep_scan_reports_deleted_rows_from_freelist_method() {
        // Simulate a deleted history row: same schema, but the record carries
        // the freelist recovery method. The mapping layer must flag it.
        let time_2024 = CHROMIUM_EPOCH_OFFSET_MICROS + 1_705_314_600_000_000;
        let record = SqliteRecord {
            database_offset: 0x2000,
            page: 2,
            cell_offset: 128,
            rowid: 42,
            method: SqliteMethod::Freelist,
            source: SqliteSource::Database,
            table: Some("urls".to_string()),
            columns: vec![
                "id".to_string(),
                "url".to_string(),
                "title".to_string(),
                "visit_count".to_string(),
                "last_visit_time".to_string(),
            ],
            values: vec![
                SqliteValue::Null,
                SqliteValue::Text("https://deleted.example/private".to_string()),
                SqliteValue::Text("Deleted".to_string()),
                SqliteValue::Integer(1),
                SqliteValue::Integer(time_2024),
            ],
        };
        let mut result = BrowserScanResult {
            source: "test".to_string(),
            browser: String::new(),
            history: Vec::new(),
            cookies: Vec::new(),
            downloads: Vec::new(),
            total: 0,
            visits: Vec::new(),
            bookmarks: Vec::new(),
            form_history: Vec::new(),
            databases: Vec::new(),
            truncated: false,
            warnings: Vec::new(),
        };
        push_history(
            &mut result,
            &record,
            "chromium",
            "history",
            &BrowserScanOptions::default(),
        );
        assert_eq!(result.history.len(), 1);
        assert!(result.history[0].deleted);
        assert_eq!(result.history[0].method, "freelist");
        assert_eq!(result.history[0].offset, 0x2000 + 128);
    }

    #[test]
    fn deep_scan_on_non_browser_sqlite_reports_unknown_database() {
        let database = build_database(
            512,
            &[(
                "notes",
                2,
                "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)",
            )],
            &[table_leaf_page(
                &[(
                    1i64,
                    record(&[Column::Null, Column::Text("hello".to_string())]),
                )],
                512,
            )],
        );
        let source = BufferSource::new(database);
        let result = scan_deep(&source, &BrowserScanOptions::default()).unwrap();
        assert_eq!(result.databases.len(), 1);
        assert_eq!(result.databases[0].browser, "unknown");
        assert!(result.history.is_empty());
        assert_eq!(result.total, 0);
    }
}
