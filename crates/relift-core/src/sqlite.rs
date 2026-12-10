//! SQLite deleted-record carving.
//!
//! SQLite never overwrites a deleted row immediately. `DELETE` removes the cell
//! from the page's cell-pointer array, but the cell bytes usually remain in the
//! page's unallocated region or on its freeblock list until the page is
//! reorganised. Dropped tables additionally leave whole pages on the database
//! freelist. This module walks those areas and reconstructs records from the
//! on-disk format described by <https://www.sqlite.org/fileformat2.html>:
//!
//! * the 100-byte database header (page size, freelist trunk, text encoding);
//! * b-tree page headers and cell-pointer arrays;
//! * freeblocks and the unallocated gap between the pointer array and the cell
//!   content area;
//! * freelist trunk and leaf pages;
//! * the record format (varint header, serial types, values), including
//!   overflow-page accounting and UTF-8/UTF-16 text.
//!
//! The carver is read-only: it receives a [`ReadOnlySource`] and returns
//! records in memory. It never repairs a database and never writes to the
//! source. Column names come from the live `sqlite_schema` table when it is
//! intact; records from pages that no longer belong to a live table are still
//! reported, with `table` set to `null`.
//!
//! Deleted-record carving is heuristic. A structurally valid record found in
//! free space is strong evidence, but not proof, that the row was deleted
//! rather than left over from an older page image. Treat results as leads and
//! verify them against application context.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::error::Result;
use crate::source::{FileSource, ReadOnlySource};

/// The 16-byte header at the start of every SQLite database.
pub const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Largest record payload the carver will attempt to reconstruct.
pub const DEFAULT_MAX_PAYLOAD: u64 = 16 * 1024 * 1024;

/// Options controlling a SQLite carve.
#[derive(Debug, Clone)]
pub struct SqliteOptions {
    /// Also emit rows that are still reachable from a live cell-pointer array.
    pub include_live: bool,
    /// Emit the rows of `sqlite_schema` themselves (normally metadata).
    pub include_schema: bool,
    /// Stop after this many database pages per database.
    pub max_pages: u64,
    /// Stop after this many bytes per database.
    pub max_db_bytes: u64,
    /// Stop after this many records across the whole scan.
    pub max_records: usize,
    /// Reject payload lengths above this value.
    pub max_payload: u64,
    /// Truncate text values to this many characters in JSON output.
    pub max_text_chars: usize,
    /// Truncate blob values to this many bytes in JSON output.
    pub max_blob_bytes: usize,
}

impl Default for SqliteOptions {
    fn default() -> Self {
        Self {
            include_live: false,
            include_schema: false,
            max_pages: 1_000_000,
            max_db_bytes: 256 * 1024 * 1024,
            max_records: 100_000,
            max_payload: DEFAULT_MAX_PAYLOAD,
            max_text_chars: 8192,
            max_blob_bytes: 4096,
        }
    }
}

/// Text encoding declared by the database header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

impl TextEncoding {
    fn from_header(value: u32) -> Self {
        match value {
            2 => Self::Utf16Le,
            3 => Self::Utf16Be,
            _ => Self::Utf8,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf16Le => "utf-16le",
            Self::Utf16Be => "utf-16be",
        }
    }
}

/// Where a carved record was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqliteMethod {
    /// Reachable from the live cell-pointer array.
    Live,
    /// Inside a freeblock on an allocated page.
    Freeblock,
    /// Inside the unallocated gap of an allocated page.
    Unallocated,
    /// On a page listed in the database freelist.
    Freelist,
}

impl SqliteMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Freeblock => "freeblock",
            Self::Unallocated => "unallocated",
            Self::Freelist => "freelist",
        }
    }
}

/// Which file a carved record came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SqliteSource {
    /// The main database file.
    Database,
    /// The write-ahead log (`<db>-wal`).
    Wal,
    /// The rollback journal (`<db>-journal`).
    Journal,
}

impl SqliteSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::Wal => "wal",
            Self::Journal => "journal",
        }
    }
}

/// Companion file kind accepted by [`carve_companion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompanionKind {
    Wal,
    Journal,
}

impl CompanionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wal => "wal",
            Self::Journal => "journal",
        }
    }

    fn source(self) -> SqliteSource {
        match self {
            Self::Wal => SqliteSource::Wal,
            Self::Journal => SqliteSource::Journal,
        }
    }

    fn suffix(self) -> &'static str {
        match self {
            Self::Wal => "-wal",
            Self::Journal => "-journal",
        }
    }
}

/// A decoded SQLite value.
#[derive(Debug, Clone, PartialEq)]
pub enum SqliteValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob { bytes: Vec<u8>, full_len: usize },
}

impl SqliteValue {
    /// Render a value for JSON output, applying the configured truncation.
    pub fn to_json(&self, options: &SqliteOptions) -> serde_json::Value {
        match self {
            Self::Null => serde_json::Value::Null,
            Self::Integer(value) => json!(value),
            Self::Real(value) => {
                if value.is_finite() {
                    json!(value)
                } else {
                    json!(value.to_string())
                }
            }
            Self::Text(text) => {
                let mut out: String = text.chars().take(options.max_text_chars).collect();
                if text.chars().count() > options.max_text_chars {
                    out.push('…');
                }
                json!(out)
            }
            Self::Blob { bytes, full_len } => {
                let shown = bytes.len().min(options.max_blob_bytes);
                json!({
                    "hex": hex(&bytes[..shown]),
                    "length": full_len,
                    "truncated": shown < *full_len,
                })
            }
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

/// A table described by `sqlite_schema`.
#[derive(Debug, Clone)]
pub struct SqliteTable {
    pub name: String,
    pub root_page: u32,
    pub columns: Vec<String>,
    pub sql: String,
}

impl SqliteTable {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "name": self.name,
            "root_page": self.root_page,
            "columns": self.columns,
        })
    }
}

/// A database located inside the source window.
#[derive(Debug, Clone)]
pub struct SqliteDatabase {
    /// Absolute offset of the database header in the source.
    pub offset: u64,
    pub page_size: u32,
    /// Page count declared by the header (0 when the header is stale).
    pub declared_pages: u32,
    /// Page count actually scanned.
    pub scanned_pages: u32,
    pub encoding: TextEncoding,
    /// One-based page numbers on the freelist.
    pub freelist_pages: Vec<u32>,
    pub tables: Vec<SqliteTable>,
    /// Page bytes available to b-tree content (page size minus reserved bytes).
    pub usable: usize,
    /// Zero-based page number to table name/columns, for attributing records
    /// recovered from WAL frames and journal page images.
    pub page_tables: BTreeMap<u32, (String, Vec<String>)>,
    pub warnings: Vec<String>,
}

impl SqliteDatabase {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "offset": self.offset,
            "page_size": self.page_size,
            "declared_pages": self.declared_pages,
            "scanned_pages": self.scanned_pages,
            "encoding": self.encoding.as_str(),
            "freelist_pages": self.freelist_pages.len(),
            "tables": self.tables.iter().map(SqliteTable::to_json).collect::<Vec<_>>(),
            "warnings": self.warnings,
        })
    }
}

/// A carved row.
#[derive(Debug, Clone)]
pub struct SqliteRecord {
    pub database_offset: u64,
    /// One-based page number.
    pub page: u32,
    /// Absolute offset of the cell within the database page image.
    pub cell_offset: u64,
    pub rowid: i64,
    pub method: SqliteMethod,
    /// Which file (database, WAL, or rollback journal) supplied the page.
    pub source: SqliteSource,
    pub table: Option<String>,
    pub columns: Vec<String>,
    pub values: Vec<SqliteValue>,
}

impl SqliteRecord {
    pub fn to_json(&self, options: &SqliteOptions) -> serde_json::Value {
        json!({
            "database_offset": self.database_offset,
            "page": self.page,
            "cell_offset": self.cell_offset,
            "rowid": self.rowid,
            "method": self.method.as_str(),
            "source": self.source.as_str(),
            "table": self.table,
            "columns": self.columns,
            "values": self.values.iter().map(|v| v.to_json(options)).collect::<Vec<_>>(),
        })
    }
}

/// Records recovered from a WAL or rollback journal companion file.
#[derive(Debug, Clone)]
pub struct CompanionScan {
    pub kind: CompanionKind,
    /// Page images scanned (committed WAL frames or journal page records).
    pub pages_scanned: u32,
    pub records: Vec<SqliteRecord>,
    pub warnings: Vec<String>,
}

impl CompanionScan {
    pub fn to_json(&self, options: &SqliteOptions) -> serde_json::Value {
        json!({
            "kind": self.kind.as_str(),
            "pages_scanned": self.pages_scanned,
            "records": self.records.iter().map(|r| r.to_json(options)).collect::<Vec<_>>(),
            "warnings": self.warnings,
        })
    }
}

/// Result of a SQLite carve.
#[derive(Debug, Clone, Default)]
pub struct SqliteScan {
    pub databases: Vec<SqliteDatabase>,
    pub records: Vec<SqliteRecord>,
    pub companions: Vec<CompanionScan>,
    pub warnings: Vec<String>,
}

impl SqliteScan {
    pub fn to_json(&self, options: &SqliteOptions) -> serde_json::Value {
        json!({
            "databases": self.databases.iter().map(SqliteDatabase::to_json).collect::<Vec<_>>(),
            "records": self.records.iter().map(|r| r.to_json(options)).collect::<Vec<_>>(),
            "companions": self.companions.iter().map(|c| c.to_json(options)).collect::<Vec<_>>(),
            "warnings": self.warnings,
        })
    }
}

/// Scan `length` bytes starting at `base` for SQLite databases and carve
/// deleted rows from them.
pub fn carve(
    source: &dyn ReadOnlySource,
    base: u64,
    length: u64,
    options: &SqliteOptions,
) -> Result<SqliteScan> {
    let source_len = source.len();
    let base = base.min(source_len);
    let end = base.saturating_add(length).min(source_len);
    let mut scan = SqliteScan::default();
    if end <= base {
        scan.warnings.push("empty source window".into());
        return Ok(scan);
    }

    // Include the database offset: identical page/offset pairs in two
    // different databases are distinct records and must not deduplicate.
    // Bound offset discovery before allocating: a crafted window can place the
    // 16-byte magic back-to-back, and the old code collected every hit first.
    let max_offsets = options.max_records.saturating_mul(2).clamp(1_024, 65_536);
    let (offsets, discovery_truncated) = find_magic_offsets(source, base, end, max_offsets)?;
    if discovery_truncated {
        scan.warnings.push(format!(
            "SQLite database signature limit ({max_offsets}) reached; later offsets were not examined"
        ));
    }
    let mut seen_records: HashSet<(u64, u32, u64)> = HashSet::new();
    for offset in offsets {
        if scan.records.len() >= options.max_records {
            scan.warnings
                .push(format!("record limit {} reached", options.max_records));
            break;
        }
        match scan_database(source, offset, end, options, &mut seen_records) {
            Ok(Some((database, mut records))) => {
                scan.databases.push(database);
                let room = options.max_records.saturating_sub(scan.records.len());
                if records.len() > room {
                    records.truncate(room);
                    scan.warnings
                        .push(format!("record limit {} reached", options.max_records));
                }
                scan.records.append(&mut records);
            }
            Ok(None) => {}
            Err(err) => scan
                .warnings
                .push(format!("database at {offset:#x}: {err}")),
        }
    }

    scan.records
        .sort_by_key(|r| (r.database_offset, r.page, r.cell_offset));
    Ok(scan)
}

/// Carve deleted rows from a SQLite WAL or rollback journal.
///
/// `database` supplies the page size, encoding, schema/table map, and freelist
/// discovered by [`carve`], so records recovered from companion page images
/// keep their real column names. Only committed WAL frames and
/// checksum-valid journal page records are scanned. Read-only.
pub fn carve_companion(
    source: &dyn ReadOnlySource,
    base: u64,
    length: u64,
    database: &SqliteDatabase,
    kind: CompanionKind,
    options: &SqliteOptions,
) -> Result<CompanionScan> {
    let end = base.saturating_add(length).min(source.len());
    let mut scan = CompanionScan {
        kind,
        pages_scanned: 0,
        records: Vec::new(),
        warnings: Vec::new(),
    };
    if end <= base {
        scan.warnings.push("empty companion window".into());
        return Ok(scan);
    }
    match kind {
        CompanionKind::Wal => scan_wal(source, base, end, database, options, &mut scan)?,
        CompanionKind::Journal => scan_journal(source, base, end, database, options, &mut scan)?,
    }
    Ok(scan)
}

/// Open `<path>-wal` or `<path>-journal` when it exists and carve it.
///
/// Returns `Ok(None)` when the companion file is absent.
pub fn carve_companion_file(
    path: &Path,
    kind: CompanionKind,
    database: &SqliteDatabase,
    options: &SqliteOptions,
) -> Result<Option<CompanionScan>> {
    let companion = PathBuf::from(format!("{}{}", path.display(), kind.suffix()));
    if !companion.is_file() {
        return Ok(None);
    }
    let source = FileSource::open(&companion)?;
    let length = source.len();
    carve_companion(&source, 0, length, database, kind, options).map(Some)
}

const WAL_HEADER_LEN: u64 = 32;
const WAL_FRAME_HEADER_LEN: u64 = 24;
/// WAL magic for little-endian checksums.
const WAL_MAGIC_LE: u32 = 0x377f_0682;
/// WAL magic for big-endian checksums.
const WAL_MAGIC_BE: u32 = 0x377f_0683;
const JOURNAL_MAGIC: &[u8; 8] = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7";
const JOURNAL_HEADER_LEN: u64 = 28;

struct WalFrame {
    page_no: u32,
    data_offset: u64,
    commit_size: u32,
}

fn scan_wal(
    source: &dyn ReadOnlySource,
    base: u64,
    end: u64,
    database: &SqliteDatabase,
    options: &SqliteOptions,
    scan: &mut CompanionScan,
) -> Result<()> {
    if end - base < WAL_HEADER_LEN {
        scan.warnings.push("WAL is shorter than its header".into());
        return Ok(());
    }
    let header = source.read_vec(base, WAL_HEADER_LEN)?;
    let magic = be32(&header, 0);
    let big_endian = match magic {
        WAL_MAGIC_BE => true,
        WAL_MAGIC_LE => false,
        _ => {
            scan.warnings
                .push("not a SQLite WAL (bad magic number)".into());
            return Ok(());
        }
    };
    let page_size = be32(&header, 8) as usize;
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        scan.warnings
            .push(format!("WAL declares an invalid page size {page_size}"));
        return Ok(());
    }
    if page_size != database.page_size as usize {
        scan.warnings.push(format!(
            "WAL page size {page_size} does not match database page size {}",
            database.page_size
        ));
        return Ok(());
    }
    let salt1 = be32(&header, 16);
    let salt2 = be32(&header, 20);
    let (mut s0, mut s1) = (0u32, 0u32);
    wal_checksum(&header[..24], big_endian, &mut s0, &mut s1);
    if s0 != be32(&header, 24) || s1 != be32(&header, 28) {
        scan.warnings.push("WAL header checksum mismatch".into());
        return Ok(());
    }

    let mut frames = Vec::new();
    let mut pos = base + WAL_HEADER_LEN;
    while pos + WAL_FRAME_HEADER_LEN + page_size as u64 <= end {
        let frame_header = source.read_vec(pos, WAL_FRAME_HEADER_LEN)?;
        if be32(&frame_header, 8) != salt1 || be32(&frame_header, 12) != salt2 {
            break;
        }
        let page_no = be32(&frame_header, 0);
        if page_no == 0 {
            break;
        }
        let data_offset = pos + WAL_FRAME_HEADER_LEN;
        let page = source.read_vec(data_offset, page_size as u64)?;
        if page.len() < page_size {
            break;
        }
        let (mut c0, mut c1) = (s0, s1);
        wal_checksum(&frame_header[..8], big_endian, &mut c0, &mut c1);
        wal_checksum(&page, big_endian, &mut c0, &mut c1);
        if c0 != be32(&frame_header, 16) || c1 != be32(&frame_header, 20) {
            scan.warnings.push(format!(
                "WAL frame at {data_offset:#x} has a bad checksum; stopping"
            ));
            break;
        }
        s0 = c0;
        s1 = c1;
        frames.push(WalFrame {
            page_no,
            data_offset,
            commit_size: be32(&frame_header, 4),
        });
        if frames.len() as u64 >= options.max_pages {
            scan.warnings
                .push(format!("WAL frame limit {} reached", options.max_pages));
            break;
        }
        pos = data_offset + page_size as u64;
    }

    let Some(last_commit) = frames.iter().rposition(|frame| frame.commit_size != 0) else {
        scan.warnings.push("WAL has no committed frames".into());
        return Ok(());
    };
    let source_kind = CompanionKind::Wal.source();
    for frame in &frames[..=last_commit] {
        if scan.records.len() >= options.max_records {
            scan.warnings
                .push(format!("record limit {} reached", options.max_records));
            break;
        }
        let page = source.read_vec(frame.data_offset, page_size as u64)?;
        if page.len() < page_size {
            break;
        }
        let page_no = frame.page_no - 1;
        let table = database.page_tables.get(&page_no);
        let is_freelist =
            database.freelist_pages.contains(&frame.page_no) || page.first() == Some(&0);
        let mut seen = HashSet::new();
        scan_page(
            page_no,
            &page,
            page_size,
            database.usable,
            database.encoding,
            table,
            is_freelist,
            options,
            frame.data_offset,
            source_kind,
            &mut scan.records,
            &mut seen,
        );
        scan.pages_scanned += 1;
    }
    Ok(())
}

fn scan_journal(
    source: &dyn ReadOnlySource,
    base: u64,
    end: u64,
    database: &SqliteDatabase,
    options: &SqliteOptions,
    scan: &mut CompanionScan,
) -> Result<()> {
    let source_kind = CompanionKind::Journal.source();
    let mut pos = base;
    let mut first_header = true;
    while pos + JOURNAL_HEADER_LEN <= end {
        let header = source.read_vec(pos, JOURNAL_HEADER_LEN)?;
        if &header[..8] != JOURNAL_MAGIC {
            if first_header {
                scan.warnings
                    .push("not a SQLite rollback journal (bad magic number)".into());
            }
            break;
        }
        first_header = false;
        let nrec = be32(&header, 8);
        let cksum_init = be32(&header, 12);
        let mut sector_size = be32(&header, 20) as usize;
        let mut page_size = be32(&header, 24) as usize;
        if page_size == 0 {
            page_size = database.page_size as usize;
        }
        if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            scan.warnings
                .push(format!("journal declares an invalid page size {page_size}"));
            break;
        }
        if page_size != database.page_size as usize {
            scan.warnings.push(format!(
                "journal page size {page_size} does not match database page size {}",
                database.page_size
            ));
            break;
        }
        if !sector_size.is_power_of_two() || !(512..=65536).contains(&sector_size) {
            sector_size = 512;
        }
        let records_start = pos + sector_size as u64;
        if records_start >= end {
            break;
        }
        let available = end - records_start;
        let max_records = (available / (page_size as u64 + 4)) as u32;
        let count = if nrec == u32::MAX {
            max_records
        } else {
            nrec.min(max_records)
        };
        if count == 0 {
            break;
        }

        let mut rec_pos = records_start;
        let mut stop = false;
        for _ in 0..count {
            if rec_pos + 4 + page_size as u64 + 4 > end {
                scan.warnings.push("journal ends mid-record".into());
                stop = true;
                break;
            }
            let page_header = source.read_vec(rec_pos, 4)?;
            let page_no = be32(&page_header, 0);
            if page_no == 0 {
                stop = true;
                break;
            }
            let data_offset = rec_pos + 4;
            let page = source.read_vec(data_offset, page_size as u64)?;
            let checksum = source.read_vec(data_offset + page_size as u64, 4)?;
            let stored = be32(&checksum, 0);
            let computed = journal_checksum(&page, cksum_init);
            // A zero stored checksum is not a wildcard: treating it as one lets
            // a damaged or crafted journal inject arbitrary pages past the
            // integrity check. Every committed journal page carries its sum.
            if stored != computed {
                scan.warnings.push(format!(
                    "journal page at {data_offset:#x} has a bad checksum; stopping"
                ));
                stop = true;
                break;
            }
            let page_no = page_no - 1;
            let table = database.page_tables.get(&page_no);
            let is_freelist =
                database.freelist_pages.contains(&(page_no + 1)) || page.first() == Some(&0);
            let mut seen = HashSet::new();
            scan_page(
                page_no,
                &page,
                page_size,
                database.usable,
                database.encoding,
                table,
                is_freelist,
                options,
                data_offset,
                source_kind,
                &mut scan.records,
                &mut seen,
            );
            scan.pages_scanned += 1;
            if scan.records.len() >= options.max_records {
                scan.warnings
                    .push(format!("record limit {} reached", options.max_records));
                stop = true;
                break;
            }
            rec_pos = data_offset + page_size as u64 + 4;
        }
        if stop {
            break;
        }
        let next = align_up(rec_pos, sector_size as u64);
        if next <= pos {
            break;
        }
        pos = next;
    }
    Ok(())
}

/// SQLite rollback-journal page checksum: a sparse sum over every 200th byte,
/// seeded with the `cksumInit` value from the journal header.
fn journal_checksum(page: &[u8], init: u32) -> u32 {
    let mut sum = init;
    let mut i = page.len().saturating_sub(200);
    while i > 0 {
        sum = sum.wrapping_add(u32::from(page[i]));
        i = i.saturating_sub(200);
    }
    sum
}

fn wal_checksum(bytes: &[u8], big_endian: bool, s0: &mut u32, s1: &mut u32) {
    for pair in bytes.chunks_exact(8) {
        let (x0, x1) = if big_endian {
            (
                u32::from_be_bytes([pair[0], pair[1], pair[2], pair[3]]),
                u32::from_be_bytes([pair[4], pair[5], pair[6], pair[7]]),
            )
        } else {
            (
                u32::from_le_bytes([pair[0], pair[1], pair[2], pair[3]]),
                u32::from_le_bytes([pair[4], pair[5], pair[6], pair[7]]),
            )
        };
        *s0 = s0.wrapping_add(x0).wrapping_add(*s1);
        *s1 = s1.wrapping_add(x1).wrapping_add(*s0);
    }
}

fn align_up(value: u64, align: u64) -> u64 {
    if align == 0 {
        value
    } else {
        value.div_ceil(align) * align
    }
}

const FIND_CHUNK: u64 = 1024 * 1024;
const READ_BATCH: u64 = 1024 * 1024;

fn find_magic_offsets(
    source: &dyn ReadOnlySource,
    base: u64,
    end: u64,
    max_offsets: usize,
) -> Result<(Vec<u64>, bool)> {
    let mut offsets = BTreeSet::new();
    let mut truncated = false;
    let mut pos = base;
    while pos < end {
        let take = (end - pos).min(FIND_CHUNK);
        let chunk = source.read_vec(pos, take)?;
        for hit in memchr::memmem::find_iter(&chunk, SQLITE_MAGIC) {
            if offsets.len() >= max_offsets {
                truncated = true;
                break;
            }
            offsets.insert(pos + hit as u64);
        }
        if truncated || take <= SQLITE_MAGIC.len() as u64 {
            break;
        }
        pos += take - (SQLITE_MAGIC.len() as u64 - 1);
    }
    Ok((offsets.into_iter().collect(), truncated))
}

fn scan_database(
    source: &dyn ReadOnlySource,
    offset: u64,
    window_end: u64,
    options: &SqliteOptions,
    seen: &mut HashSet<(u64, u32, u64)>,
) -> Result<Option<(SqliteDatabase, Vec<SqliteRecord>)>> {
    let available = window_end.saturating_sub(offset);
    if available < 100 {
        return Ok(None);
    }
    let header = source.read_vec(offset, 100)?;
    if &header[..16] != SQLITE_MAGIC {
        return Ok(None);
    }
    let raw_page_size = be16(&header, 16);
    let page_size = if raw_page_size == 1 {
        65536usize
    } else {
        raw_page_size as usize
    };
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return Ok(None);
    }
    let reserved = header[20] as usize;
    if reserved >= page_size || page_size - reserved < 480 {
        return Ok(None);
    }
    let usable = page_size - reserved;
    let declared_pages = be32(&header, 28);
    let encoding = TextEncoding::from_header(be32(&header, 56));
    let mut warnings = Vec::new();

    let declared_len = if declared_pages > 0 {
        (declared_pages as u64).saturating_mul(page_size as u64)
    } else {
        available
    };
    let db_len = declared_len
        .min(available)
        .min(options.max_db_bytes)
        .min(options.max_pages.saturating_mul(page_size as u64));
    let pages = (db_len / page_size as u64) as u32;
    if pages == 0 {
        return Ok(None);
    }
    if declared_pages > 0 && u64::from(declared_pages) > u64::from(pages) {
        warnings.push(format!(
            "header declares {declared_pages} pages but only {pages} are available or allowed"
        ));
    }

    let (tables, freelist_pages) = {
        let mut schema_records = Vec::new();
        collect_schema_records(
            source,
            offset,
            page_size,
            usable,
            encoding,
            &mut schema_records,
        )?;
        let tables = parse_schema(&schema_records);
        let freelist = read_freelist(source, offset, &header, page_size, pages)?;
        (tables, freelist)
    };

    let schema: BTreeMap<u32, (String, Vec<String>)> = tables
        .iter()
        .map(|t| (t.root_page, (t.name.clone(), t.columns.clone())))
        .collect();
    // Walk each table's b-tree so every leaf page (not just the root) is
    // attributed to its table. Carved rows then carry real column names.
    let mut page_tables: BTreeMap<u32, (String, Vec<String>)> = BTreeMap::new();
    for table in &tables {
        for page_no in collect_table_pages(source, offset, page_size, pages, table.root_page) {
            page_tables
                .entry(page_no)
                .or_insert_with(|| (table.name.clone(), table.columns.clone()));
        }
    }
    let freelist_set: BTreeSet<u32> = freelist_pages
        .iter()
        .filter(|p| **p > 0 && **p <= pages)
        .map(|p| p - 1)
        .collect();

    let mut records = Vec::new();
    let pages_per_batch = ((READ_BATCH / page_size as u64).max(1) as u32).min(256);
    let mut start_page = 0u32;
    'pages: while start_page < pages {
        if records.len() >= options.max_records {
            break;
        }
        let count = pages_per_batch.min(pages - start_page);
        let batch_len = count as u64 * page_size as u64;
        let batch = match source.read_vec(offset + start_page as u64 * page_size as u64, batch_len)
        {
            Ok(batch) => batch,
            Err(err) => {
                warnings.push(format!("page batch at {start_page}: {err}"));
                break;
            }
        };
        for i in 0..count as usize {
            let page_no = start_page + i as u32;
            let page = &batch[i * page_size..(i + 1) * page_size];
            scan_page(
                page_no,
                page,
                page_size,
                usable,
                encoding,
                schema
                    .get(&(page_no + 1))
                    .or_else(|| page_tables.get(&page_no)),
                freelist_set.contains(&page_no),
                options,
                offset,
                SqliteSource::Database,
                &mut records,
                seen,
            );
            if records.len() >= options.max_records {
                warnings.push(format!("record limit {} reached", options.max_records));
                break 'pages;
            }
        }
        start_page += count;
    }

    let database = SqliteDatabase {
        offset,
        page_size: page_size as u32,
        declared_pages,
        scanned_pages: pages,
        encoding,
        freelist_pages,
        tables,
        usable,
        page_tables,
        warnings,
    };
    Ok(Some((database, records)))
}

/// Collect the zero-based leaf pages reachable from a table's root page.
///
/// Only table b-trees are followed (`0x05` interior, `0x0d` leaf); index pages
/// use a different cell layout and are ignored. The walk is cycle-safe because
/// a corrupt database can point a child back at an ancestor.
fn collect_table_pages(
    source: &dyn ReadOnlySource,
    offset: u64,
    page_size: usize,
    pages: u32,
    root: u32,
) -> BTreeSet<u32> {
    let mut leaves = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(page_no) = stack.pop() {
        if page_no == 0 || page_no > pages || !seen.insert(page_no) {
            continue;
        }
        let at = offset + u64::from(page_no - 1) * page_size as u64;
        let Ok(page) = source.read_vec(at, page_size as u64) else {
            continue;
        };
        let header_at = if page_no == 1 { 100 } else { 0 };
        if header_at + 8 > page.len() {
            continue;
        }
        let page_type = page[header_at];
        let cell_count = be16(&page, header_at + 3) as usize;
        let header_len = match page_type {
            0x05 => 12,
            0x0d => 8,
            _ => continue,
        };
        let pointer_start = header_at + header_len;
        if pointer_start + cell_count.saturating_mul(2) > page.len() {
            continue;
        }
        if page_type == 0x05 {
            for i in 0..cell_count {
                let cell = be16(&page, pointer_start + i * 2) as usize;
                if cell + 4 <= page.len() {
                    let child = be32(&page, cell);
                    if child > 0 {
                        stack.push(child);
                    }
                }
            }
            let right = be32(&page, header_at + 8);
            if right > 0 {
                stack.push(right);
            }
        } else {
            leaves.insert(page_no - 1);
        }
    }
    leaves
}

#[allow(clippy::too_many_arguments)]
fn scan_page(
    page_no: u32,
    page: &[u8],
    page_size: usize,
    usable: usize,
    encoding: TextEncoding,
    table: Option<&(String, Vec<String>)>,
    is_freelist: bool,
    options: &SqliteOptions,
    db_offset: u64,
    source: SqliteSource,
    records: &mut Vec<SqliteRecord>,
    seen: &mut HashSet<(u64, u32, u64)>,
) {
    if page.len() < page_size {
        return;
    }
    let header_at = if page_no == 0 { 100 } else { 0 };
    if header_at + 8 > page_size {
        return;
    }
    let page_type = page[header_at];
    let is_btree = matches!(page_type, 0x02 | 0x05 | 0x0a | 0x0d);
    let page1 = page_no == 0;

    if is_freelist || !is_btree {
        // A freelist page can retain an old b-tree image, but it is no longer
        // referenced. Scan the whole page rather than trusting its header.
        if is_freelist {
            scan_region(
                page_no,
                page,
                0,
                page_size,
                page_size,
                usable,
                encoding,
                table,
                options,
                SqliteMethod::Freelist,
                db_offset,
                source,
                records,
                seen,
            );
        }
        return;
    }

    let first_freeblock = be16(page, header_at + 1) as usize;
    let cell_count = be16(page, header_at + 3) as usize;
    let content_start = {
        let value = be16(page, header_at + 5) as usize;
        if value == 0 {
            page_size
        } else {
            value
        }
    };
    let header_len = if matches!(page_type, 0x02 | 0x05) {
        12
    } else {
        8
    };
    let pointer_start = header_at + header_len;
    let pointer_end = pointer_start.saturating_add(cell_count.saturating_mul(2));
    if pointer_end > page_size || content_start > page_size {
        return;
    }

    // Live cells. Only table leaves carry rowids and user records.
    if page_type == 0x0d && (options.include_live || options.include_schema) {
        let emit = !page1 || options.include_schema;
        if emit {
            for i in 0..cell_count {
                let cell_off = be16(page, pointer_start + i * 2) as usize;
                if cell_off < content_start || cell_off >= page_size {
                    continue;
                }
                let Some(cell) = parse_table_leaf_cell(page, cell_off, page_size, usable, options)
                else {
                    continue;
                };
                if !cell.complete {
                    continue;
                }
                let Some(values) = decode_record(&cell.payload, encoding, options) else {
                    continue;
                };
                push_record(
                    page_no,
                    page_no as u64 * page_size as u64 + cell_off as u64,
                    cell.rowid,
                    values,
                    SqliteMethod::Live,
                    source,
                    table,
                    db_offset,
                    records,
                );
            }
        }
    }

    // Only table-leaf pages use the cell format the carver understands.
    // Interior/index pages have different cell headers; scanning their free
    // space as if it held table rows would produce false positives.
    if page_type != 0x0d {
        return;
    }

    // Freeblocks: each is a linked list node holding a fragment of old cells.
    let mut freeblock = first_freeblock;
    let mut guard = 0usize;
    while freeblock != 0 && freeblock + 4 <= page_size && guard < 4096 {
        let next = be16(page, freeblock) as usize;
        let size = be16(page, freeblock + 2) as usize;
        if size < 4 || freeblock + size > page_size || next >= page_size {
            break;
        }
        scan_region(
            page_no,
            page,
            freeblock + 4,
            freeblock + size,
            page_size,
            usable,
            encoding,
            table,
            options,
            SqliteMethod::Freeblock,
            db_offset,
            source,
            records,
            seen,
        );
        freeblock = next;
        guard += 1;
    }

    // Unallocated gap between the pointer array and the cell content area.
    if pointer_end < content_start {
        scan_region(
            page_no,
            page,
            pointer_end,
            content_start,
            page_size,
            usable,
            encoding,
            table,
            options,
            SqliteMethod::Unallocated,
            db_offset,
            source,
            records,
            seen,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_region(
    page_no: u32,
    page: &[u8],
    start: usize,
    end: usize,
    page_size: usize,
    usable: usize,
    encoding: TextEncoding,
    table: Option<&(String, Vec<String>)>,
    options: &SqliteOptions,
    method: SqliteMethod,
    db_offset: u64,
    source: SqliteSource,
    records: &mut Vec<SqliteRecord>,
    seen: &mut HashSet<(u64, u32, u64)>,
) {
    let mut at = start;
    while at < end {
        if records.len() >= options.max_records {
            return;
        }
        if page[at] == 0 {
            at += 1;
            continue;
        }
        let Some(cell) = parse_table_leaf_cell(page, at, page_size, usable, options) else {
            at += 1;
            continue;
        };
        if cell.end > end || !cell.complete {
            at += 1;
            continue;
        }
        let Some(values) = decode_record(&cell.payload, encoding, options) else {
            at += 1;
            continue;
        };
        // A deleted row must carry at least one real value. All-NULL records
        // are far too easy to synthesise from arbitrary bytes.
        if values.is_empty() || values.iter().all(SqliteValue::is_null) {
            at += 1;
            continue;
        }
        let absolute = page_no as u64 * page_size as u64 + at as u64;
        if seen.insert((db_offset, page_no, absolute)) {
            push_record(
                page_no, absolute, cell.rowid, values, method, source, table, db_offset, records,
            );
        }
        at = cell.end.max(at + 1);
    }
}

#[allow(clippy::too_many_arguments)]
fn push_record(
    page_no: u32,
    cell_offset: u64,
    rowid: i64,
    values: Vec<SqliteValue>,
    method: SqliteMethod,
    source: SqliteSource,
    table: Option<&(String, Vec<String>)>,
    db_offset: u64,
    records: &mut Vec<SqliteRecord>,
) {
    let (table_name, columns) = match table {
        Some((name, columns)) => (Some(name.clone()), columns.clone()),
        None => (None, Vec::new()),
    };
    records.push(SqliteRecord {
        database_offset: db_offset,
        page: page_no + 1,
        cell_offset,
        rowid,
        method,
        source,
        table: table_name,
        columns,
        values,
    });
}

struct LeafCell {
    rowid: i64,
    payload: Vec<u8>,
    end: usize,
    complete: bool,
}

fn parse_table_leaf_cell(
    page: &[u8],
    at: usize,
    page_size: usize,
    usable: usize,
    options: &SqliteOptions,
) -> Option<LeafCell> {
    let (payload_len, n1) = read_varint(page.get(at..)?)?;
    if payload_len == 0 || payload_len > options.max_payload {
        return None;
    }
    let (rowid_raw, n2) = read_varint(page.get(at + n1..)?)?;
    let rowid = rowid_raw as i64;
    let local = local_payload_len(payload_len, usable);
    let overflow = if payload_len > local { 4 } else { 0 };
    let payload_off = at + n1 + n2;
    let end = payload_off
        .checked_add(local as usize)?
        .checked_add(overflow)?;
    if end > page_size {
        return None;
    }
    let payload = page
        .get(payload_off..payload_off + local as usize)?
        .to_vec();
    Some(LeafCell {
        rowid,
        payload,
        end,
        complete: payload_len == local,
    })
}

/// Local payload size for a table-leaf cell (SQLite file format §2.2).
fn local_payload_len(payload: u64, usable: usize) -> u64 {
    let usable = usable as u64;
    let max_local = usable.saturating_sub(35);
    if payload <= max_local {
        return payload;
    }
    let min_local = ((usable.saturating_sub(12)) * 32 / 255).saturating_sub(23);
    if usable <= 4 {
        return max_local;
    }
    let k = min_local + (payload - min_local) % (usable - 4);
    if k <= max_local {
        k
    } else {
        min_local
    }
}

fn decode_record(
    payload: &[u8],
    encoding: TextEncoding,
    options: &SqliteOptions,
) -> Option<Vec<SqliteValue>> {
    let (header_size, n) = read_varint(payload)?;
    let header_size = usize::try_from(header_size).ok()?;
    if header_size < n || header_size > payload.len() {
        return None;
    }
    let mut serials = Vec::new();
    let mut pos = n;
    while pos < header_size {
        let (serial, used) = read_varint(payload.get(pos..)?)?;
        pos += used;
        if pos > header_size {
            return None;
        }
        serials.push(serial);
    }
    if pos != header_size || serials.is_empty() {
        return None;
    }
    let mut values = Vec::with_capacity(serials.len());
    let mut data = header_size;
    for serial in serials {
        let size = serial_size(serial)?;
        if data.checked_add(size)? > payload.len() {
            return None;
        }
        let bytes = &payload[data..data + size];
        let value = match serial {
            0 | 10 | 11 => SqliteValue::Null,
            1..=6 => SqliteValue::Integer(signed_be(bytes)),
            7 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(bytes);
                SqliteValue::Real(f64::from_be_bytes(raw))
            }
            8 => SqliteValue::Integer(0),
            9 => SqliteValue::Integer(1),
            s if s >= 12 && s % 2 == 0 => {
                let full_len = (s - 12) / 2;
                let shown = (full_len as usize).min(options.max_blob_bytes);
                SqliteValue::Blob {
                    bytes: bytes[..shown].to_vec(),
                    full_len: full_len as usize,
                }
            }
            _ => SqliteValue::Text(decode_text(bytes, encoding)),
        };
        values.push(value);
        data += size;
    }
    Some(values)
}

fn serial_size(serial: u64) -> Option<usize> {
    Some(match serial {
        0 | 8 | 9 | 10 | 11 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        5 => 6,
        6 | 7 => 8,
        s if s >= 12 => ((s - 12) / 2) as usize,
        _ => return None,
    })
}

fn signed_be(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let negative = bytes[0] & 0x80 != 0;
    let mut value: i64 = if negative { -1 } else { 0 };
    for &b in bytes {
        value = (value << 8) | i64::from(b);
    }
    value
}

fn decode_text(bytes: &[u8], encoding: TextEncoding) -> String {
    match encoding {
        TextEncoding::Utf8 => String::from_utf8_lossy(bytes).into_owned(),
        TextEncoding::Utf16Le => decode_utf16(bytes, true),
        TextEncoding::Utf16Be => decode_utf16(bytes, false),
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    String::from_utf16_lossy(&units)
}

/// Read the varint used throughout the SQLite file format (big-endian base
/// 128, at most nine bytes; the ninth byte contributes eight bits).
pub fn read_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for i in 0..9 {
        let byte = *bytes.get(i)?;
        if i == 8 {
            value = (value << 8) | u64::from(byte);
            return Some((value, 9));
        }
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn read_freelist(
    source: &dyn ReadOnlySource,
    db_offset: u64,
    header: &[u8],
    page_size: usize,
    pages: u32,
) -> Result<Vec<u32>> {
    let mut out = BTreeSet::new();
    let mut trunk = be32(header, 32);
    let mut guard = 0u32;
    while trunk != 0 && guard < pages.max(1) {
        if trunk > pages {
            break;
        }
        if !out.insert(trunk) {
            break;
        }
        let page = source.read_vec(
            db_offset + (trunk as u64 - 1) * page_size as u64,
            page_size as u64,
        )?;
        let next = be32(&page, 0);
        let count = be32(&page, 4) as usize;
        let max = (page_size.saturating_sub(8)) / 4;
        for i in 0..count.min(max) {
            let leaf = be32(&page, 8 + i * 4);
            if leaf > 0 && leaf <= pages {
                out.insert(leaf);
            }
        }
        trunk = next;
        guard += 1;
    }
    Ok(out.into_iter().collect())
}

fn collect_schema_records(
    source: &dyn ReadOnlySource,
    db_offset: u64,
    page_size: usize,
    usable: usize,
    encoding: TextEncoding,
    out: &mut Vec<Vec<SqliteValue>>,
) -> Result<()> {
    let mut visited = HashSet::new();
    let mut stack = vec![1u32];
    while let Some(page_no) = stack.pop() {
        if !visited.insert(page_no) || visited.len() > 10_000 {
            continue;
        }
        let page = source.read_vec(
            db_offset + (page_no as u64 - 1) * page_size as u64,
            page_size as u64,
        )?;
        let header_at = if page_no == 1 { 100 } else { 0 };
        if header_at + 8 > page.len() {
            continue;
        }
        let page_type = page[header_at];
        let cell_count = be16(&page, header_at + 3) as usize;
        let header_len = if matches!(page_type, 0x02 | 0x05) {
            12
        } else {
            8
        };
        let pointer_start = header_at + header_len;
        if pointer_start + cell_count * 2 > page.len() {
            continue;
        }
        if page_type == 0x05 {
            for i in 0..cell_count {
                let cell = be16(&page, pointer_start + i * 2) as usize;
                if cell + 4 <= page.len() {
                    stack.push(be32(&page, cell));
                }
            }
            let right = be32(&page, header_at + 8);
            if right != 0 {
                stack.push(right);
            }
        } else if page_type == 0x0d {
            for i in 0..cell_count {
                let cell_off = be16(&page, pointer_start + i * 2) as usize;
                let Some(cell) = parse_table_leaf_cell(
                    &page,
                    cell_off,
                    page_size,
                    usable,
                    &SqliteOptions::default(),
                ) else {
                    continue;
                };
                if !cell.complete {
                    continue;
                }
                if let Some(values) =
                    decode_record(&cell.payload, encoding, &SqliteOptions::default())
                {
                    out.push(values);
                }
            }
        }
    }
    Ok(())
}

fn parse_schema(records: &[Vec<SqliteValue>]) -> Vec<SqliteTable> {
    let mut tables = Vec::new();
    for values in records {
        if values.len() < 5 {
            continue;
        }
        let kind = match &values[0] {
            SqliteValue::Text(text) => text.as_str(),
            _ => continue,
        };
        if !kind.eq_ignore_ascii_case("table") {
            continue;
        }
        let name = match &values[1] {
            SqliteValue::Text(text) => text.clone(),
            _ => continue,
        };
        let root_page = match &values[3] {
            SqliteValue::Integer(value) if *value > 0 && *value <= u32::MAX as i64 => *value as u32,
            _ => continue,
        };
        let sql = match &values[4] {
            SqliteValue::Text(text) => text.clone(),
            _ => String::new(),
        };
        let columns = parse_create_table_columns(&sql);
        tables.push(SqliteTable {
            name,
            root_page,
            columns,
            sql,
        });
    }
    tables.sort_by_key(|t| t.root_page);
    tables
}

/// Best-effort column-name extraction from a `CREATE TABLE` statement.
///
/// SQLite does not store a separate column dictionary: the schema SQL is the
/// only description of a table. This parser handles quoted identifiers,
/// nested parentheses in defaults/checks, and table-level constraints. It
/// deliberately returns an empty vector rather than guessing when the syntax
/// is not recognised.
pub fn parse_create_table_columns(sql: &str) -> Vec<String> {
    let Some(open) = sql.find('(') else {
        return Vec::new();
    };
    let Some(close) = sql.rfind(')') else {
        return Vec::new();
    };
    if close <= open {
        return Vec::new();
    }
    let body = &sql[open + 1..close];
    let mut columns = Vec::new();
    for part in split_top_level(body) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let upper = part.to_ascii_uppercase();
        if ["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"]
            .iter()
            .any(|kw| upper.starts_with(kw))
        {
            continue;
        }
        if let Some(name) = parse_identifier(part) {
            columns.push(name);
        }
    }
    columns
}

fn split_top_level(body: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut chars = body.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                if chars.peek().map(|(_, next)| *next == q).unwrap_or(false) {
                    chars.next();
                } else {
                    quote = None;
                }
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => quote = Some(c),
            '[' => quote = Some(']'),
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&body[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&body[start..]);
    parts
}

fn parse_identifier(part: &str) -> Option<String> {
    let first = part.chars().next()?;
    match first {
        '"' | '`' | '\'' | '[' => {
            let close = match first {
                '[' => ']',
                other => other,
            };
            let rest = &part[1..];
            let mut out = String::new();
            let mut chars = rest.chars().peekable();
            while let Some(c) = chars.next() {
                if c == close {
                    if chars.peek() == Some(&close) {
                        out.push(c);
                        chars.next();
                        continue;
                    }
                    break;
                }
                out.push(c);
            }
            if out.is_empty() {
                None
            } else {
                Some(out)
            }
        }
        _ => {
            let end = part
                .find(|c: char| c.is_whitespace() || c == '(' || c == ')')
                .unwrap_or(part.len());
            let name = part[..end].trim();
            if name.is_empty() {
                None
            } else {
                Some(name.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    fn varint_len(mut value: u64) -> usize {
        let mut len = 1;
        while value >= 0x80 {
            value >>= 7;
            len += 1;
        }
        len
    }

    fn write_varint(value: u64, out: &mut Vec<u8>) {
        if value >= (1 << 56) {
            // Nine-byte form: eight 7-bit groups then the low eight bits.
            for i in 0..8 {
                let shift = 57 - 7 * i;
                out.push((((value >> shift) & 0x7f) as u8) | 0x80);
            }
            out.push((value & 0xff) as u8);
            return;
        }
        let mut len = 1usize;
        let mut v = value;
        while v >= 0x80 {
            v >>= 7;
            len += 1;
        }
        for i in (0..len).rev() {
            let mut byte = ((value >> (7 * i)) & 0x7f) as u8;
            if i != 0 {
                byte |= 0x80;
            }
            out.push(byte);
        }
    }

    #[derive(Clone)]
    enum TestValue<'a> {
        Null,
        Int(i64),
        Text(&'a str),
        Real(f64),
        Blob(&'a [u8]),
    }

    fn encode_record(values: &[TestValue<'_>]) -> Vec<u8> {
        let serials: Vec<u64> = values
            .iter()
            .map(|v| match v {
                TestValue::Null => 0,
                TestValue::Int(i) => {
                    if (0..=127).contains(i) {
                        1
                    } else if (0..=32767).contains(i) {
                        2
                    } else if (0..=8_388_607).contains(i) {
                        3
                    } else if (0..=i32::MAX as i64).contains(i) {
                        4
                    } else {
                        6
                    }
                }
                TestValue::Text(s) => 13 + 2 * s.len() as u64,
                TestValue::Real(_) => 7,
                TestValue::Blob(b) => 12 + 2 * b.len() as u64,
            })
            .collect();
        let body_len: usize = values
            .iter()
            .map(|v| match v {
                TestValue::Null => 0,
                TestValue::Int(i) => {
                    if (0..=127).contains(i) {
                        1
                    } else if (0..=32767).contains(i) {
                        2
                    } else if (0..=8_388_607).contains(i) {
                        3
                    } else if (0..=i32::MAX as i64).contains(i) {
                        4
                    } else {
                        8
                    }
                }
                TestValue::Text(s) => s.len(),
                TestValue::Real(_) => 8,
                TestValue::Blob(b) => b.len(),
            })
            .sum();
        let mut header_size = 1 + serials.iter().map(|s| varint_len(*s)).sum::<usize>();
        loop {
            let new = varint_len(header_size as u64)
                + serials.iter().map(|s| varint_len(*s)).sum::<usize>();
            if new == header_size {
                break;
            }
            header_size = new;
        }
        let mut out = Vec::new();
        write_varint(header_size as u64, &mut out);
        for serial in &serials {
            write_varint(*serial, &mut out);
        }
        debug_assert_eq!(out.len(), header_size);
        for v in values {
            match v {
                TestValue::Null => {}
                TestValue::Int(i) => {
                    let size = if (0..=127).contains(i) {
                        1
                    } else if (0..=32767).contains(i) {
                        2
                    } else if (0..=8_388_607).contains(i) {
                        3
                    } else if (0..=i32::MAX as i64).contains(i) {
                        4
                    } else {
                        8
                    };
                    out.extend_from_slice(&i.to_be_bytes()[8 - size..]);
                }
                TestValue::Text(s) => out.extend_from_slice(s.as_bytes()),
                TestValue::Real(f) => out.extend_from_slice(&f.to_be_bytes()),
                TestValue::Blob(b) => out.extend_from_slice(b),
            }
        }
        debug_assert_eq!(out.len(), header_size + body_len);
        out
    }

    fn table_leaf_cell(rowid: u64, record: &[u8]) -> Vec<u8> {
        let mut cell = Vec::new();
        write_varint(record.len() as u64, &mut cell);
        write_varint(rowid, &mut cell);
        cell.extend_from_slice(record);
        cell
    }

    fn test_database() -> Vec<u8> {
        let page_size = 512usize;
        let mut db = vec![0u8; page_size * 4];
        db[..16].copy_from_slice(SQLITE_MAGIC);
        db[16..18].copy_from_slice(&(page_size as u16).to_be_bytes());
        db[21] = 64;
        db[22] = 32;
        db[23] = 32;
        db[28..32].copy_from_slice(&4u32.to_be_bytes());
        db[32..36].copy_from_slice(&3u32.to_be_bytes());
        db[44..48].copy_from_slice(&4u32.to_be_bytes());
        db[56..60].copy_from_slice(&1u32.to_be_bytes());
        db[92..96].copy_from_slice(&4u32.to_be_bytes());
        db[96..100].copy_from_slice(&3_045_000u32.to_be_bytes());

        // Page 1: sqlite_schema leaf with one table definition.
        let p1 = 100;
        db[p1] = 0x0d;
        db[p1 + 3..p1 + 5].copy_from_slice(&1u16.to_be_bytes());
        db[p1 + 5..p1 + 7].copy_from_slice(&400u16.to_be_bytes());
        db[p1 + 8..p1 + 10].copy_from_slice(&400u16.to_be_bytes());
        let schema_record = encode_record(&[
            TestValue::Text("table"),
            TestValue::Text("t"),
            TestValue::Text("t"),
            TestValue::Int(2),
            TestValue::Text("CREATE TABLE t(a INTEGER, b TEXT)"),
        ]);
        let schema_cell = table_leaf_cell(1, &schema_record);
        db[400..400 + schema_cell.len()].copy_from_slice(&schema_cell);

        // Page 2: one live row and a freeblock holding a deleted row.
        let p2 = page_size;
        db[p2] = 0x0d;
        db[p2 + 1..p2 + 3].copy_from_slice(&450u16.to_be_bytes());
        db[p2 + 3..p2 + 5].copy_from_slice(&1u16.to_be_bytes());
        db[p2 + 5..p2 + 7].copy_from_slice(&300u16.to_be_bytes());
        db[p2 + 8..p2 + 10].copy_from_slice(&300u16.to_be_bytes());
        let live = table_leaf_cell(
            1,
            &encode_record(&[TestValue::Int(1), TestValue::Text("live")]),
        );
        db[p2 + 300..p2 + 300 + live.len()].copy_from_slice(&live);
        db[p2 + 450..p2 + 452].copy_from_slice(&0u16.to_be_bytes());
        db[p2 + 452..p2 + 454].copy_from_slice(&60u16.to_be_bytes());
        let deleted = table_leaf_cell(
            2,
            &encode_record(&[TestValue::Int(2), TestValue::Text("deleted")]),
        );
        db[p2 + 454..p2 + 454 + deleted.len()].copy_from_slice(&deleted);

        // Page 3: freelist trunk with page 4 as a leaf. Page 4 retains a row.
        let p3 = page_size * 2;
        db[p3..p3 + 4].copy_from_slice(&0u32.to_be_bytes());
        db[p3 + 4..p3 + 8].copy_from_slice(&1u32.to_be_bytes());
        db[p3 + 8..p3 + 12].copy_from_slice(&4u32.to_be_bytes());
        let p4 = page_size * 3;
        let free_cell = table_leaf_cell(
            7,
            &encode_record(&[TestValue::Int(7), TestValue::Text("freed-page-row")]),
        );
        db[p4..p4 + free_cell.len()].copy_from_slice(&free_cell);
        db
    }

    fn page_two_with_deleted(text: &str) -> Vec<u8> {
        let db = test_database();
        let mut page = db[512..1024].to_vec();
        let cell = table_leaf_cell(
            2,
            &encode_record(&[TestValue::Int(2), TestValue::Text(text)]),
        );
        assert!(cell.len() <= 56, "test cell does not fit the freeblock");
        page[454..510].fill(0);
        page[454..454 + cell.len()].copy_from_slice(&cell);
        page
    }

    fn build_wal(page_size: usize, frames: &[(u32, u32, Vec<u8>)], big_endian: bool) -> Vec<u8> {
        let mut header = vec![0u8; 32];
        let magic = if big_endian {
            WAL_MAGIC_BE
        } else {
            WAL_MAGIC_LE
        };
        header[0..4].copy_from_slice(&magic.to_be_bytes());
        header[4..8].copy_from_slice(&3_007_000u32.to_be_bytes());
        header[8..12].copy_from_slice(&(page_size as u32).to_be_bytes());
        header[12..16].copy_from_slice(&1u32.to_be_bytes());
        header[16..20].copy_from_slice(&0x1111_1111u32.to_be_bytes());
        header[20..24].copy_from_slice(&0x2222_2222u32.to_be_bytes());
        let (mut s0, mut s1) = (0u32, 0u32);
        wal_checksum(&header[..24], big_endian, &mut s0, &mut s1);
        header[24..28].copy_from_slice(&s0.to_be_bytes());
        header[28..32].copy_from_slice(&s1.to_be_bytes());
        let mut out = header;
        for (page_no, commit_size, page) in frames {
            assert_eq!(page.len(), page_size);
            let mut frame_header = vec![0u8; 24];
            frame_header[0..4].copy_from_slice(&page_no.to_be_bytes());
            frame_header[4..8].copy_from_slice(&commit_size.to_be_bytes());
            frame_header[8..12].copy_from_slice(&0x1111_1111u32.to_be_bytes());
            frame_header[12..16].copy_from_slice(&0x2222_2222u32.to_be_bytes());
            let (mut c0, mut c1) = (s0, s1);
            wal_checksum(&frame_header[..8], big_endian, &mut c0, &mut c1);
            wal_checksum(page, big_endian, &mut c0, &mut c1);
            frame_header[16..20].copy_from_slice(&c0.to_be_bytes());
            frame_header[20..24].copy_from_slice(&c1.to_be_bytes());
            s0 = c0;
            s1 = c1;
            out.extend_from_slice(&frame_header);
            out.extend_from_slice(page);
        }
        out
    }

    fn build_journal(page_size: usize, pages: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let sector_size = 512usize;
        let mut out = vec![0u8; sector_size];
        out[..8].copy_from_slice(JOURNAL_MAGIC);
        out[8..12].copy_from_slice(&(pages.len() as u32).to_be_bytes());
        out[12..16].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        out[16..20].copy_from_slice(&4u32.to_be_bytes());
        out[20..24].copy_from_slice(&(sector_size as u32).to_be_bytes());
        out[24..28].copy_from_slice(&(page_size as u32).to_be_bytes());
        for (page_no, page) in pages {
            assert_eq!(page.len(), page_size);
            out.extend_from_slice(&page_no.to_be_bytes());
            out.extend_from_slice(page);
            let sum = journal_checksum(page, 0x1234_5678);
            out.extend_from_slice(&sum.to_be_bytes());
        }
        out
    }

    fn database_context() -> SqliteDatabase {
        let db = test_database();
        let source = BufferSource::new(db);
        let scan = carve(&source, 0, source.len(), &SqliteOptions::default()).unwrap();
        scan.databases.into_iter().next().unwrap()
    }

    #[test]
    fn magic_discovery_is_bounded_before_allocation() {
        let mut bytes = Vec::new();
        for _ in 0..100 {
            bytes.extend_from_slice(SQLITE_MAGIC);
        }
        let source = BufferSource::new(bytes);
        let (offsets, truncated) = find_magic_offsets(&source, 0, source.len(), 8).unwrap();
        assert_eq!(offsets.len(), 8);
        assert!(truncated, "the discovery limit must be reported");
    }

    #[test]
    fn identical_records_in_two_databases_are_not_deduplicated() {
        let db = test_database();
        let second_offset = db.len() as u64;
        let mut bytes = db.clone();
        bytes.extend_from_slice(&db);
        let source = BufferSource::new(bytes);
        let scan = carve(&source, 0, source.len(), &SqliteOptions::default()).unwrap();

        assert_eq!(scan.databases.len(), 2);
        assert!(
            scan.records.iter().any(|r| r.database_offset == 0),
            "first database lost its records"
        );
        assert!(
            scan.records
                .iter()
                .any(|r| r.database_offset == second_offset),
            "second database's identical page/offset records were deduplicated"
        );
    }

    #[test]
    fn carves_deleted_rows_from_wal() {
        let database = database_context();
        let wal = build_wal(512, &[(2, 4, page_two_with_deleted("wal-row"))], true);
        let source = BufferSource::new(wal);
        let companion = carve_companion(
            &source,
            0,
            source.len(),
            &database,
            CompanionKind::Wal,
            &SqliteOptions::default(),
        )
        .unwrap();
        assert_eq!(companion.kind, CompanionKind::Wal);
        assert_eq!(companion.pages_scanned, 1);
        let record = companion
            .records
            .iter()
            .find(|record| record.rowid == 2)
            .expect("WAL row missing");
        assert_eq!(record.source, SqliteSource::Wal);
        assert_eq!(
            record.values,
            vec![SqliteValue::Integer(2), SqliteValue::Text("wal-row".into())]
        );
        assert_eq!(record.table.as_deref(), Some("t"));
        assert_eq!(record.columns, vec!["a", "b"]);
    }

    #[test]
    fn carves_deleted_rows_from_little_endian_wal() {
        // SQLite on x86 writes magic 0x377f0682 and little-endian checksums.
        // Real-world WALs use this variant, so keep it covered.
        let database = database_context();
        let wal = build_wal(512, &[(2, 4, page_two_with_deleted("wal-le"))], false);
        let source = BufferSource::new(wal);
        let companion = carve_companion(
            &source,
            0,
            source.len(),
            &database,
            CompanionKind::Wal,
            &SqliteOptions::default(),
        )
        .unwrap();
        assert!(companion.warnings.is_empty(), "{:?}", companion.warnings);
        assert_eq!(companion.pages_scanned, 1);
        assert!(companion.records.iter().any(|record| {
            record.source == SqliteSource::Wal
                && record.values
                    == vec![SqliteValue::Integer(2), SqliteValue::Text("wal-le".into())]
        }));
    }

    #[test]
    fn wal_ignores_frames_after_last_commit() {
        let database = database_context();
        let wal = build_wal(
            512,
            &[
                (2, 4, page_two_with_deleted("committed")),
                (2, 0, page_two_with_deleted("uncommitted")),
            ],
            true,
        );
        let source = BufferSource::new(wal);
        let companion = carve_companion(
            &source,
            0,
            source.len(),
            &database,
            CompanionKind::Wal,
            &SqliteOptions::default(),
        )
        .unwrap();
        assert!(companion.records.iter().any(|record| record.values
            == vec![
                SqliteValue::Integer(2),
                SqliteValue::Text("committed".into())
            ]));
        assert!(!companion.records.iter().any(|record| record.values
            == vec![
                SqliteValue::Integer(2),
                SqliteValue::Text("uncommitted".into())
            ]));
    }

    #[test]
    fn carves_deleted_rows_from_rollback_journal() {
        let database = database_context();
        let journal = build_journal(512, &[(2, page_two_with_deleted("journal-row"))]);
        let source = BufferSource::new(journal);
        let companion = carve_companion(
            &source,
            0,
            source.len(),
            &database,
            CompanionKind::Journal,
            &SqliteOptions::default(),
        )
        .unwrap();
        assert_eq!(companion.kind, CompanionKind::Journal);
        assert_eq!(companion.pages_scanned, 1);
        let record = companion
            .records
            .iter()
            .find(|record| record.rowid == 2)
            .expect("journal row missing");
        assert_eq!(record.source, SqliteSource::Journal);
        assert_eq!(
            record.values,
            vec![
                SqliteValue::Integer(2),
                SqliteValue::Text("journal-row".into())
            ]
        );
        assert_eq!(record.table.as_deref(), Some("t"));
    }

    #[test]
    fn journal_rejects_bad_checksum() {
        let database = database_context();
        let mut journal = build_journal(512, &[(2, page_two_with_deleted("journal-row"))]);
        let last = journal.len() - 1;
        journal[last] ^= 0xff;
        let source = BufferSource::new(journal);
        let companion = carve_companion(
            &source,
            0,
            source.len(),
            &database,
            CompanionKind::Journal,
            &SqliteOptions::default(),
        )
        .unwrap();
        assert!(companion.records.is_empty());
        assert!(companion
            .warnings
            .iter()
            .any(|warning| warning.contains("checksum")));
    }

    #[test]
    fn journal_rejects_zero_checksum_instead_of_treating_it_as_a_wildcard() {
        let database = database_context();
        let mut journal = build_journal(512, &[(2, page_two_with_deleted("journal-row"))]);
        let sum_at = journal.len() - 4;
        journal[sum_at..].copy_from_slice(&0u32.to_be_bytes());
        let source = BufferSource::new(journal);
        let companion = carve_companion(
            &source,
            0,
            source.len(),
            &database,
            CompanionKind::Journal,
            &SqliteOptions::default(),
        )
        .unwrap();
        assert!(companion.records.is_empty());
        assert!(companion
            .warnings
            .iter()
            .any(|warning| warning.contains("checksum")));
    }

    #[test]
    fn varint_roundtrip() {
        for value in [
            0,
            1,
            127,
            128,
            16_383,
            16_384,
            u32::MAX as u64,
            1 << 56,
            u64::MAX,
        ] {
            let mut bytes = Vec::new();
            write_varint(value, &mut bytes);
            assert_eq!(read_varint(&bytes), Some((value, bytes.len())), "{value}");
        }
    }

    #[test]
    fn record_decoder_handles_serial_types() {
        let record = encode_record(&[
            TestValue::Null,
            TestValue::Int(42),
            TestValue::Text("hello"),
            TestValue::Real(1.5),
            TestValue::Blob(&[1, 2, 3]),
        ]);
        let values = decode_record(&record, TextEncoding::Utf8, &SqliteOptions::default()).unwrap();
        assert_eq!(values[0], SqliteValue::Null);
        assert_eq!(values[1], SqliteValue::Integer(42));
        assert_eq!(values[2], SqliteValue::Text("hello".into()));
        assert_eq!(values[3], SqliteValue::Real(1.5));
        assert_eq!(
            values[4],
            SqliteValue::Blob {
                bytes: vec![1, 2, 3],
                full_len: 3
            }
        );
    }

    #[test]
    fn parses_column_names_from_create_table() {
        assert_eq!(
            parse_create_table_columns("CREATE TABLE t(a INTEGER, b TEXT)"),
            vec!["a", "b"]
        );
        assert_eq!(
            parse_create_table_columns(
                "CREATE TABLE \"odd name\" (\"a b\" TEXT, [c] INTEGER, `d` BLOB, PRIMARY KEY(\"a b\"))"
            ),
            vec!["a b", "c", "d"]
        );
        assert_eq!(
            parse_create_table_columns("CREATE TABLE t (x INTEGER DEFAULT (1 + 2), CHECK (x > 0))"),
            vec!["x"]
        );
    }

    #[test]
    fn carves_deleted_rows_from_freeblock_and_freelist() {
        let db = test_database();
        let source = BufferSource::new(db);
        let scan = carve(&source, 0, source.len(), &SqliteOptions::default()).unwrap();
        assert_eq!(scan.databases.len(), 1);
        let database = &scan.databases[0];
        assert_eq!(database.page_size, 512);
        assert_eq!(database.tables.len(), 1);
        assert_eq!(database.tables[0].name, "t");
        assert_eq!(database.tables[0].columns, vec!["a", "b"]);
        assert!(database.freelist_pages.contains(&3));
        assert!(database.freelist_pages.contains(&4));

        let deleted: Vec<_> = scan
            .records
            .iter()
            .filter(|r| r.method != SqliteMethod::Live)
            .collect();
        assert!(
            deleted.iter().any(|r| r.rowid == 2
                && r.method == SqliteMethod::Freeblock
                && r.values == vec![SqliteValue::Integer(2), SqliteValue::Text("deleted".into())]),
            "freeblock row missing: {deleted:#?}"
        );
        assert!(
            deleted.iter().any(|r| r.rowid == 7
                && r.method == SqliteMethod::Freelist
                && r.values
                    == vec![
                        SqliteValue::Integer(7),
                        SqliteValue::Text("freed-page-row".into())
                    ]),
            "freelist row missing: {deleted:#?}"
        );
        // Page 2 is still the live root of table `t`, so the freeblock row is
        // attributed to it. Page 4 is a freelist leaf that no longer belongs
        // to any live schema entry, so it is reported without a table name.
        let freeblock = deleted
            .iter()
            .find(|r| r.method == SqliteMethod::Freeblock)
            .unwrap();
        assert_eq!(freeblock.table.as_deref(), Some("t"));
        assert_eq!(freeblock.columns, vec!["a", "b"]);
        let freelist = deleted
            .iter()
            .find(|r| r.method == SqliteMethod::Freelist)
            .unwrap();
        assert_eq!(freelist.table, None);
    }

    #[test]
    fn live_rows_are_optional() {
        let db = test_database();
        let source = BufferSource::new(db);
        let without = carve(&source, 0, source.len(), &SqliteOptions::default()).unwrap();
        assert!(!without
            .records
            .iter()
            .any(|r| r.method == SqliteMethod::Live));
        let options = SqliteOptions {
            include_live: true,
            ..SqliteOptions::default()
        };
        let with = carve(&source, 0, source.len(), &options).unwrap();
        assert!(with.records.iter().any(|r| r.method == SqliteMethod::Live));
    }

    #[test]
    fn random_bytes_are_not_reported_as_databases() {
        let mut bytes = vec![0u8; 8192];
        let mut x = 0x1234_5678u32;
        for b in &mut bytes {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = (x & 0xff) as u8;
        }
        let source = BufferSource::new(bytes);
        let scan = carve(&source, 0, source.len(), &SqliteOptions::default()).unwrap();
        assert!(scan.databases.is_empty());
        assert!(scan.records.is_empty());
    }
}
