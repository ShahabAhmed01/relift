//! Mobile backup inspection and export for iPhone/iPad and Android media.
//!
//! Two host-directory layouts are understood, both read-only:
//!
//! * **iPhone/iPad backups** (iTunes/Finder, iOS 10+ `<xx>/<fileID>` layout and
//!   older root-level `<fileID>` layout). `Manifest.db` is a SQLite database
//!   whose `Files` table maps the SHA-1 `fileID` hash to the original
//!   `domain` and `relativePath`. Relift reads live rows plus carved rows from
//!   SQLite freeblocks/freelist and committed WAL/journal companions using
//!   [`crate::sqlite`]. Rows whose backing blob is missing from the backup are
//!   reported as deleted name-only entries; blobs without a manifest row are
//!   reported with an unresolved name.
//! * **Android MediaStore trash**: files renamed to
//!   `.trashed-<expiration-timestamp-ms>-<original-name>` in their original
//!   directory. The original name and path are reconstructed from the trash
//!   name and the containing folder.
//!
//! Nothing in this module opens a phone, writes to the source backup, or
//! bypasses filesystem permissions. [`export`] copies existing backing files
//! to a separate destination directory (never nested in the source), refuses
//! to overwrite existing files, and supports a dry run.

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::safety::DestinationDirectory;
use crate::source::{FileSource, ReadOnlySource};
use crate::sqlite::{
    self, CompanionKind, SqliteMethod, SqliteOptions, SqliteRecord, SqliteSource, SqliteValue,
};

/// Maximum directory recursion depth while scanning a mobile backup tree.
const MAX_WALK_DEPTH: usize = 64;

/// Platform family a candidate came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobilePlatform {
    Ios,
    Android,
}

impl MobilePlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ios => "ios",
            Self::Android => "android",
        }
    }
}

/// One recoverable (or name-only) mobile-backup entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileCandidate {
    pub platform: MobilePlatform,
    /// Original path. iOS: `<domain>/<relativePath>` (or `unresolved/<fileID>`
    /// when no manifest row maps the blob). Android: the original path relative
    /// to the scanned directory with the `.trashed-...` prefix removed.
    pub original_path: String,
    /// iOS backup domain (for example `CameraRollDomain`); empty for Android.
    pub domain: String,
    /// Name of the backing file in the scanned directory. iOS: the manifest
    /// `fileID`; Android: the `.trashed-...` file name on disk.
    pub source_name: String,
    /// Backing file path relative to the scanned root using `/` separators,
    /// when the backing file exists.
    pub source_relative: Option<String>,
    /// Size of the backing file in bytes, when it exists.
    pub size: Option<u64>,
    /// Whether the backing file is present in the scanned directory.
    pub exists: bool,
    /// True when the entry is known or likely deleted: Android trash, an iOS
    /// manifest row whose blob is missing, or an iOS manifest row recovered
    /// from SQLite free space rather than a live cell.
    pub deleted: bool,
    /// iOS manifest flags (1 = file, 2 = directory, 4 = symlink), when known.
    pub ios_flags: Option<i64>,
    /// Where the iOS manifest row came from: `live`, a carved SQLite method
    /// (`freeblock`, `unallocated`, `freelist`), optionally suffixed with
    /// `@wal` or `@journal`, or `None` for an unresolved blob.
    pub manifest_method: Option<String>,
    /// Unix timestamp in milliseconds parsed from an Android
    /// `.trashed-<timestamp>-` name, when present.
    pub trashed_at_unix_ms: Option<i64>,
}

/// Result of scanning a mobile backup or Android storage directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileScanReport {
    pub root: String,
    pub candidates: Vec<MobileCandidate>,
    pub warnings: Vec<String>,
    /// Non-directory iOS `Files` manifest rows resolved to candidate paths.
    pub manifest_entries: usize,
    /// SQLite records inspected in `Manifest.db` (live and carved).
    pub manifest_rows_scanned: usize,
    /// iOS manifest rows whose backing blob is absent from the backup.
    pub missing_backing_files: usize,
    /// Android `.trashed-*` files found.
    pub android_trashed_files: usize,
}

#[derive(Debug, Clone)]
struct BlobInfo {
    rel: String,
    size: u64,
}

/// Scan a host directory for iPhone backup blobs with `Manifest.db` name
/// resolution and Android `.trashed-*` files.
///
/// The directory itself is only read. Symbolic links are not followed.
pub fn scan(dir: &Path) -> Result<MobileScanReport> {
    let metadata = std::fs::metadata(dir).map_err(|error| {
        Error::invalid(format!(
            "cannot read mobile backup directory {}: {error}",
            dir.display()
        ))
    })?;
    if !metadata.is_dir() {
        return Err(Error::invalid(format!(
            "mobile backup source {} is not a directory",
            dir.display()
        )));
    }

    let mut report = MobileScanReport {
        root: dir.display().to_string(),
        ..MobileScanReport::default()
    };
    let mut ios_blobs: BTreeMap<String, BlobInfo> = BTreeMap::new();
    walk_tree(dir, dir, 0, &mut ios_blobs, &mut report);

    let manifest_path = dir.join("Manifest.db");
    let mut manifest_parsed = false;
    let manifest_is_file = std::fs::symlink_metadata(&manifest_path)
        .map(|metadata| metadata.file_type().is_file())
        .unwrap_or(false);
    if manifest_is_file {
        match scan_manifest(&manifest_path, &ios_blobs, &mut report) {
            Ok(referenced) => {
                manifest_parsed = true;
                emit_unreferenced_blobs(&ios_blobs, &referenced, &mut report);
            }
            Err(error) => {
                report.warnings.push(format!(
                    "Manifest.db could not be read ({error}); iOS backup names could not be resolved"
                ));
            }
        }
    } else if !ios_blobs.is_empty() {
        report.warnings.push(
            "Manifest.db not found: iOS backup names and domains could not be resolved".into(),
        );
    }

    if !manifest_parsed {
        emit_unreferenced_blobs(&ios_blobs, &HashSet::new(), &mut report);
    }

    if report.candidates.is_empty() && report.warnings.is_empty() {
        report.warnings.push(
            "no iOS backup blobs or Android .trashed-* files were found in this directory".into(),
        );
    }

    report.candidates.sort_by(|a, b| {
        (
            a.platform.as_str(),
            a.original_path.as_str(),
            a.source_name.as_str(),
        )
            .cmp(&(
                b.platform.as_str(),
                b.original_path.as_str(),
                b.source_name.as_str(),
            ))
    });
    Ok(report)
}

fn walk_tree(
    root: &Path,
    dir: &Path,
    depth: usize,
    blobs: &mut BTreeMap<String, BlobInfo>,
    report: &mut MobileScanReport,
) {
    if depth > MAX_WALK_DEPTH {
        report.warnings.push(format!(
            "directory depth limit reached at {}",
            dir.display()
        ));
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => {
            report
                .warnings
                .push(format!("could not read {}: {error}", dir.display()));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                report.warnings.push(format!(
                    "could not read a directory entry in {}: {error}",
                    dir.display()
                ));
                continue;
            }
        };
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(_) => continue,
        };
        let path = entry.path();
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            walk_tree(root, &path, depth + 1, blobs, report);
            continue;
        }
        if !file_type.is_file() {
            continue;
        }

        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = relative_slash_path(root, &path);
        let size = entry.metadata().ok().map(|metadata| metadata.len());

        if name.starts_with(".trashed-") {
            if let Some((original_name, trashed_at)) = parse_android_trashed_name(&name) {
                let original_path = match rel.rsplit_once('/') {
                    Some((parent, _)) => format!("{parent}/{original_name}"),
                    None => original_name,
                };
                report.android_trashed_files += 1;
                report.candidates.push(MobileCandidate {
                    platform: MobilePlatform::Android,
                    original_path,
                    domain: String::new(),
                    source_name: name,
                    source_relative: Some(rel),
                    size,
                    exists: true,
                    deleted: true,
                    ios_flags: None,
                    manifest_method: None,
                    trashed_at_unix_ms: trashed_at,
                });
            } else {
                report.warnings.push(format!(
                    "Android trash file {name} has no recoverable original name after the .trashed- prefix"
                ));
            }
            continue;
        }

        if let Some(file_id) = ios_blob_id(&rel) {
            match blobs.get(&file_id) {
                Some(existing) if existing.rel != rel => {
                    report.warnings.push(format!(
                        "duplicate iOS blob for fileID {file_id}: keeping {}, ignoring {rel}",
                        existing.rel
                    ));
                }
                Some(_) => {}
                None => {
                    blobs.insert(
                        file_id,
                        BlobInfo {
                            rel,
                            size: size.unwrap_or(0),
                        },
                    );
                }
            }
        }
    }
}

fn relative_slash_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Recognise an iOS backup blob path: `<40-hex>` at the root or
/// `<2-hex>/<40-hex>` one directory below it. Returns the lowercased fileID.
fn ios_blob_id(rel: &str) -> Option<String> {
    let mut parts = rel.split('/');
    let first = parts.next()?;
    let second = parts.next();
    if parts.next().is_some() {
        return None;
    }
    match second {
        None => {
            if is_hex_len(first, 40) {
                Some(first.to_ascii_lowercase())
            } else {
                None
            }
        }
        Some(name) => {
            if is_hex_len(first, 2) && is_hex_len(name, 40) {
                Some(name.to_ascii_lowercase())
            } else {
                None
            }
        }
    }
}

fn is_hex_len(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_hex_id(text: &str) -> bool {
    is_hex_len(text, 40)
}

/// Parse an Android MediaStore trash file name of the form
/// `.trashed-<timestamp-ms>-<original-name>`.
///
/// Newer Android releases prepend a numeric expiry/trash timestamp (typically
/// 13 digits). Older or third-party trash may omit it; in that case the whole
/// remainder is treated as the original name and the timestamp is `None`.
/// Returns `None` when the `.trashed-` prefix has nothing after it.
pub fn parse_android_trashed_name(name: &str) -> Option<(String, Option<i64>)> {
    let rest = name.strip_prefix(".trashed-")?;
    if rest.is_empty() {
        return None;
    }
    if let Some((prefix, tail)) = rest.split_once('-') {
        if !tail.is_empty()
            && (10..=16).contains(&prefix.len())
            && prefix.bytes().all(|byte| byte.is_ascii_digit())
        {
            if let Ok(timestamp) = prefix.parse::<i64>() {
                return Some((tail.to_string(), Some(timestamp)));
            }
        }
    }
    Some((rest.to_string(), None))
}

struct ManifestRow {
    file_id: String,
    domain: String,
    relative_path: String,
    flags: Option<i64>,
    method: String,
}

fn scan_manifest(
    manifest: &Path,
    blobs: &BTreeMap<String, BlobInfo>,
    report: &mut MobileScanReport,
) -> Result<HashSet<String>> {
    let source = FileSource::open(manifest)?;
    let len = source.len();
    if len < 100 {
        return Err(Error::invalid(
            "Manifest.db is smaller than a SQLite database header",
        ));
    }
    let options = SqliteOptions {
        include_live: true,
        include_schema: false,
        max_pages: 2_000_000,
        max_db_bytes: 1024 * 1024 * 1024,
        max_records: 2_000_000,
        max_payload: 8 * 1024 * 1024,
        max_text_chars: 4096,
        max_blob_bytes: 32,
    };
    let mut scan = sqlite::carve(&source, 0, len, &options)?;

    // Committed frames in a companion WAL and valid pages in a rollback
    // journal can hold manifest rows newer than the main database image.
    if let Some(database) = scan.databases.first().cloned() {
        for kind in [CompanionKind::Wal, CompanionKind::Journal] {
            match sqlite::carve_companion_file(manifest, kind, &database, &options) {
                Ok(Some(mut companion)) => {
                    report.warnings.extend(
                        companion
                            .warnings
                            .drain(..)
                            .map(|warning| format!("Manifest.db-{}: {warning}", kind.as_str())),
                    );
                    scan.records.append(&mut companion.records);
                }
                Ok(None) => {}
                Err(error) => report.warnings.push(format!(
                    "Manifest.db-{} could not be read: {error}",
                    kind.as_str()
                )),
            }
        }
    }
    for warning in scan.warnings {
        report.warnings.push(format!("Manifest.db: {warning}"));
    }

    report.manifest_rows_scanned = scan.records.len();
    let mut rows: BTreeMap<String, (u8, ManifestRow)> = BTreeMap::new();
    for record in &scan.records {
        let Some(row) = parse_manifest_record(record) else {
            continue;
        };
        let rank = if record.method == SqliteMethod::Live {
            2u8
        } else {
            1u8
        };
        let replace = match rows.get(&row.file_id) {
            None => true,
            Some((existing_rank, existing)) => {
                rank > *existing_rank
                    || (rank == *existing_rank
                        && existing.relative_path.is_empty()
                        && !row.relative_path.is_empty())
            }
        };
        if replace {
            rows.insert(row.file_id.clone(), (rank, row));
        }
    }

    report.manifest_entries = rows.len();
    let mut referenced = HashSet::with_capacity(rows.len());
    for (file_id, (_, row)) in &rows {
        referenced.insert(file_id.clone());
        let blob = blobs.get(file_id);
        let exists = blob.is_some();
        if !exists {
            report.missing_backing_files += 1;
        }
        let relative = row.relative_path.trim_start_matches('/');
        let original_path = if relative.is_empty() {
            row.domain.clone()
        } else {
            format!("{}/{}", row.domain, relative)
        };
        report.candidates.push(MobileCandidate {
            platform: MobilePlatform::Ios,
            original_path,
            domain: row.domain.clone(),
            source_name: file_id.clone(),
            source_relative: blob.map(|blob| blob.rel.clone()),
            size: blob.map(|blob| blob.size),
            exists,
            deleted: !exists || row.method != "live",
            ios_flags: row.flags,
            manifest_method: Some(row.method.clone()),
            trashed_at_unix_ms: None,
        });
    }
    Ok(referenced)
}

fn parse_manifest_record(record: &SqliteRecord) -> Option<ManifestRow> {
    if let Some(table) = record.table.as_deref() {
        if !table.eq_ignore_ascii_case("Files") {
            return None;
        }
    }
    let lookup = |names: &[&str], fallback: usize| -> Option<&SqliteValue> {
        if record.columns.is_empty() {
            record.values.get(fallback)
        } else {
            let index = record
                .columns
                .iter()
                .position(|column| names.iter().any(|name| column.eq_ignore_ascii_case(name)))?;
            record.values.get(index)
        }
    };

    let file_id_value = lookup(&["fileID"], 0)?;
    let domain_value = lookup(&["domain"], 1)?;
    let relative_value = lookup(&["relativePath"], 2)?;
    let flags_value = lookup(&["flags"], 3);

    let file_id = match file_id_value {
        SqliteValue::Text(text) => text.to_ascii_lowercase(),
        _ => return None,
    };
    if !is_hex_id(&file_id) {
        return None;
    }
    let domain = match domain_value {
        SqliteValue::Text(text) if !text.trim().is_empty() => text.trim().to_string(),
        _ => return None,
    };
    let relative_path = match relative_value {
        SqliteValue::Text(text) => text.clone(),
        _ => return None,
    };
    let flags = match flags_value {
        Some(SqliteValue::Integer(value)) => Some(*value),
        Some(SqliteValue::Text(text)) => text.trim().parse::<i64>().ok(),
        _ => None,
    };
    if let Some(flags) = flags {
        // Manifest flag bits: 1 = regular file, 2 = directory, 4 = symlink.
        if flags & 2 != 0 || flags & 4 != 0 || (flags != 0 && flags & 1 == 0) {
            return None;
        }
    }

    let mut method = record.method.as_str().to_string();
    if record.source != SqliteSource::Database {
        method.push('@');
        method.push_str(record.source.as_str());
    }
    Some(ManifestRow {
        file_id,
        domain,
        relative_path,
        flags,
        method,
    })
}

fn emit_unreferenced_blobs(
    blobs: &BTreeMap<String, BlobInfo>,
    referenced: &HashSet<String>,
    report: &mut MobileScanReport,
) {
    let mut unlisted = 0usize;
    for (file_id, blob) in blobs {
        if referenced.contains(file_id) {
            continue;
        }
        unlisted += 1;
        report.candidates.push(MobileCandidate {
            platform: MobilePlatform::Ios,
            original_path: format!("unresolved/{file_id}"),
            domain: String::new(),
            source_name: file_id.clone(),
            source_relative: Some(blob.rel.clone()),
            size: Some(blob.size),
            exists: true,
            deleted: false,
            ios_flags: None,
            manifest_method: None,
            trashed_at_unix_ms: None,
        });
    }
    if unlisted > 0 {
        report.warnings.push(format!(
            "{unlisted} iOS backup blob(s) could not be mapped to a Manifest.db path; emitted with unresolved names"
        ));
    }
}

/// One candidate's export outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileExportRecord {
    pub original_path: String,
    pub source_relative: Option<String>,
    pub output_path: Option<String>,
    /// One of `planned`, `exported`, `skipped-missing`, `skipped-existing`,
    /// or `failed`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Result of [`export`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileExportSummary {
    pub destination: String,
    pub dry_run: bool,
    pub considered: usize,
    pub exported: usize,
    pub bytes_written: u64,
    pub skipped_missing: usize,
    pub skipped_existing: usize,
    pub failed: usize,
    pub records: Vec<MobileExportRecord>,
}

/// Copy existing backing files from `report` into `dest`.
///
/// * `dest` must not be the source directory, inside the source directory, or
///   an ancestor of the source directory (checked after resolving the nearest
///   existing ancestor, so symlinks/junctions cannot redirect output into the
///   source).
/// * Existing destination files are never overwritten; collisions from
///   sanitized paths get a numeric suffix.
/// * Missing blobs (name-only entries) are recorded as `skipped-missing` and
///   cannot be exported.
/// * When `dry_run` is true nothing is created or written; planned outputs and
///   existing-file collisions are still reported.
///
/// Destination files are created through an anchored destination directory
/// the destination root without following symlinks and creates each parent
/// directory and output file through an open directory handle. This prevents a
/// replaced directory symlink/junction in `dest` from redirecting writes into
/// the source tree.
pub fn export(
    report: &MobileScanReport,
    source_root: &Path,
    dest: &Path,
    dry_run: bool,
) -> Result<MobileExportSummary> {
    let source_canon = std::fs::canonicalize(source_root).map_err(|error| {
        Error::invalid(format!(
            "cannot resolve source directory {}: {error}",
            source_root.display()
        ))
    })?;
    let dest_check = resolve_for_check(dest)?;
    if dest_check == source_canon || dest_check.starts_with(&source_canon) {
        return Err(Error::UnsafeDestination(format!(
            "export destination {} is inside the source directory {}; choose a separate directory",
            dest.display(),
            source_root.display()
        )));
    }
    if source_canon.starts_with(&dest_check) {
        return Err(Error::UnsafeDestination(format!(
            "source directory {} is inside the export destination {}; choose a separate directory",
            source_root.display(),
            dest.display()
        )));
    }

    // Open the destination as an anchored, no-follow directory so a replaced
    // symlink/junction cannot redirect output into the source tree. Dry-run
    // does not create or open the destination directory, since no files are
    // written.
    let dest_dir = if dry_run {
        None
    } else {
        // create_dir_all is safe here: resolve_for_check already proved dest is
        // not inside the source, and canonicalize resolved any symlinks in the
        // ancestor path.
        if !dest_check.exists() {
            std::fs::create_dir_all(&dest_check).map_err(|error| {
                Error::invalid(format!(
                    "cannot create destination directory {}: {error}",
                    dest_check.display()
                ))
            })?;
        }
        Some(DestinationDirectory::open(&dest_check)?)
    };

    let mut summary = MobileExportSummary {
        destination: dest.display().to_string(),
        dry_run,
        considered: report.candidates.len(),
        ..MobileExportSummary::default()
    };
    let mut used_paths: HashSet<String> = HashSet::new();

    for candidate in &report.candidates {
        let source_relative = candidate.source_relative.as_deref();
        let source_path = if candidate.exists {
            source_relative
                .and_then(safe_source_relative)
                .map(|relative| source_root.join(relative))
        } else {
            None
        };
        // Use symlink_metadata so a symlink in the source tree isn't followed
        // when checking whether the backing file exists and is a regular file.
        let source_metadata = source_path
            .as_deref()
            .and_then(|path| std::fs::symlink_metadata(path).ok())
            .filter(|metadata| metadata.is_file());
        let Some((source_path, metadata)) = source_path.zip(source_metadata) else {
            summary.skipped_missing += 1;
            summary.records.push(MobileExportRecord {
                original_path: candidate.original_path.clone(),
                source_relative: candidate.source_relative.clone(),
                output_path: None,
                status: "skipped-missing".into(),
                bytes: None,
                error: None,
            });
            continue;
        };

        let relative_out = unique_destination_relative(&candidate.original_path, &mut used_paths);
        let output_display = dest_dir
            .as_ref()
            .map(|d| d.path.join(&relative_out).display().to_string())
            .unwrap_or_else(|| dest_check.join(&relative_out).display().to_string());

        if dry_run {
            summary.records.push(MobileExportRecord {
                original_path: candidate.original_path.clone(),
                source_relative: candidate.source_relative.clone(),
                output_path: Some(output_display),
                status: "planned".into(),
                bytes: Some(metadata.len()),
                error: None,
            });
            continue;
        }

        let dest_dir = dest_dir.as_ref().unwrap();
        match write_new_file(&source_path, dest_dir, &relative_out) {
            WriteOutcome::Written(bytes) => {
                summary.exported += 1;
                summary.bytes_written += bytes;
                summary.records.push(MobileExportRecord {
                    original_path: candidate.original_path.clone(),
                    source_relative: candidate.source_relative.clone(),
                    output_path: Some(output_display),
                    status: "exported".into(),
                    bytes: Some(bytes),
                    error: None,
                });
            }
            WriteOutcome::AlreadyExists => {
                summary.skipped_existing += 1;
                summary.records.push(MobileExportRecord {
                    original_path: candidate.original_path.clone(),
                    source_relative: candidate.source_relative.clone(),
                    output_path: Some(output_display),
                    status: "skipped-existing".into(),
                    bytes: None,
                    error: None,
                });
            }
            WriteOutcome::Failed(message) => {
                summary.failed += 1;
                summary.records.push(MobileExportRecord {
                    original_path: candidate.original_path.clone(),
                    source_relative: candidate.source_relative.clone(),
                    output_path: Some(output_display),
                    status: "failed".into(),
                    bytes: None,
                    error: Some(message),
                });
            }
        }
    }

    Ok(summary)
}

enum WriteOutcome {
    Written(u64),
    AlreadyExists,
    Failed(String),
}

/// Copy `source` into a new file at `relative` under `dest_dir`.
///
/// Parent directories are created without following symlinks, and the output
/// file is created with `O_CREAT|O_EXCL` semantics through an open directory
/// handle so a concurrent symlink replacement cannot redirect the write.
fn write_new_file(source: &Path, dest_dir: &DestinationDirectory, relative: &Path) -> WriteOutcome {
    // Open the source file read-only; symlink_metadata already confirmed it is
    // a regular file, but opening without following symlinks keeps the check
    // meaningful on platforms that support it.
    let mut input = match std::fs::File::open(source) {
        Ok(file) => file,
        Err(error) => return WriteOutcome::Failed(format!("open source: {error}")),
    };
    let mut output = match dest_dir.create_new_file(relative) {
        Ok(file) => file,
        Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::AlreadyExists => {
            return WriteOutcome::AlreadyExists;
        }
        Err(error) => return WriteOutcome::Failed(format!("create destination file: {error}")),
    };
    let result = std::io::copy(&mut input, output.file.as_mut().unwrap())
        .and_then(|bytes| output.file.as_mut().unwrap().flush().map(|()| bytes));
    match result {
        Ok(bytes) => WriteOutcome::Written(bytes),
        Err(error) => {
            drop(output.file);
            let _ = output.parent.remove_file(&output.name);
            WriteOutcome::Failed(format!("copy: {error}"))
        }
    }
}

/// Accept only relative source paths made of normal components.
fn safe_source_relative(relative: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    let mut any = false;
    for part in relative.replace('\\', "/").split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.contains(':') {
            return None;
        }
        out.push(part);
        any = true;
    }
    any.then_some(out)
}

fn is_reserved_windows_name(part: &str) -> bool {
    let stem = part
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0')
}

/// Turn an original path into a safe relative output path.
fn safe_output_relative(original_path: &str) -> PathBuf {
    let mut parts: Vec<String> = Vec::new();
    for raw in original_path.split(['/', '\\']) {
        let mut part: String = raw
            .chars()
            .map(|character| {
                if character.is_control()
                    || matches!(character, '<' | '>' | ':' | '"' | '|' | '?' | '*')
                {
                    '_'
                } else {
                    character
                }
            })
            .collect();
        while part.ends_with(' ') || part.ends_with('.') {
            part.pop();
        }
        part = part.trim_start_matches(' ').to_string();
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        if is_reserved_windows_name(&part) {
            part.insert(0, '_');
        }
        if part.chars().count() > 200 {
            part = part.chars().take(200).collect();
        }
        parts.push(part);
    }
    if parts.is_empty() {
        parts.push("recovered.bin".into());
    }
    let mut out = PathBuf::new();
    for part in parts {
        out.push(part);
    }
    out
}

fn unique_destination_relative(original_path: &str, used: &mut HashSet<String>) -> PathBuf {
    let base = safe_output_relative(original_path);
    if used.insert(base.to_string_lossy().to_ascii_lowercase()) {
        return base;
    }
    let parent = base.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
    let file_name = base
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "recovered.bin".into());
    let (stem, extension) = match file_name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => (stem.to_string(), format!(".{extension}")),
        _ => (file_name, String::new()),
    };
    let mut counter = 1u32;
    loop {
        counter += 1;
        let candidate = parent.join(format!("{stem} ({counter}){extension}"));
        if used.insert(candidate.to_string_lossy().to_ascii_lowercase()) {
            return candidate;
        }
        if counter >= 100_000 {
            return parent.join(format!("{stem} (overflow){extension}"));
        }
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve a not-yet-existing destination by canonicalizing its nearest
/// existing ancestor, so symlinks/junctions cannot hide nesting in the source.
fn resolve_for_check(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_err(Error::from)?.join(path)
    };
    let normalized = lexical_normalize(&absolute);
    let mut ancestor = normalized.as_path();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    while !ancestor.exists() {
        let Some(name) = ancestor.file_name() else {
            return Ok(normalized);
        };
        suffix.push(name.to_os_string());
        let Some(parent) = ancestor.parent() else {
            return Ok(normalized);
        };
        ancestor = parent;
    }
    let mut resolved = std::fs::canonicalize(ancestor).map_err(|error| {
        Error::invalid(format!(
            "cannot resolve destination {}: {error}",
            path.display()
        ))
    })?;
    for part in suffix.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
    const PAGE_SIZE: usize = 1024;
    const CREATE_FILES: &str =
        "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)";

    enum TestValue<'a> {
        Null,
        Int(i64),
        Text(&'a str),
    }

    fn write_varint(value: u64, out: &mut Vec<u8>) {
        if value <= 0x7f {
            out.push(value as u8);
            return;
        }
        if value <= 0x3fff {
            out.push(((value >> 7) as u8) | 0x80);
            out.push((value & 0x7f) as u8);
            return;
        }
        let mut bytes = [0u8; 9];
        bytes[8] = (value & 0x7f) as u8;
        let mut remaining = value >> 7;
        let mut index = 8usize;
        while remaining > 0 {
            index -= 1;
            bytes[index] = ((remaining & 0x7f) as u8) | 0x80;
            remaining >>= 7;
        }
        out.extend_from_slice(&bytes[index..]);
    }

    fn varint_len(mut value: u64) -> usize {
        let mut len = 1;
        while value > 0x7f {
            value >>= 7;
            len += 1;
        }
        len
    }

    fn encode_record(values: &[TestValue<'_>]) -> Vec<u8> {
        let int_serial = |value: i64| -> u64 {
            if (0..=127).contains(&value) {
                1
            } else if (0..=32767).contains(&value) {
                2
            } else if (0..=8_388_607).contains(&value) {
                3
            } else if (0..=i32::MAX as i64).contains(&value) {
                4
            } else {
                6
            }
        };
        let int_size = |value: i64| -> usize {
            if (0..=127).contains(&value) {
                1
            } else if (0..=32767).contains(&value) {
                2
            } else if (0..=8_388_607).contains(&value) {
                3
            } else if (0..=i32::MAX as i64).contains(&value) {
                4
            } else {
                8
            }
        };
        let serials: Vec<u64> = values
            .iter()
            .map(|value| match value {
                TestValue::Null => 0,
                TestValue::Int(value) => int_serial(*value),
                TestValue::Text(text) => 13 + 2 * text.len() as u64,
            })
            .collect();
        let body_len: usize = values
            .iter()
            .map(|value| match value {
                TestValue::Null => 0,
                TestValue::Int(value) => int_size(*value),
                TestValue::Text(text) => text.len(),
            })
            .sum();
        let mut header_size = 1 + serials.iter().map(|s| varint_len(*s)).sum::<usize>();
        loop {
            let new_size = varint_len(header_size as u64)
                + serials.iter().map(|s| varint_len(*s)).sum::<usize>();
            if new_size == header_size {
                break;
            }
            header_size = new_size;
        }
        let mut out = Vec::new();
        write_varint(header_size as u64, &mut out);
        for serial in &serials {
            write_varint(*serial, &mut out);
        }
        debug_assert_eq!(out.len(), header_size);
        for value in values {
            match value {
                TestValue::Null => {}
                TestValue::Int(value) => {
                    let size = int_size(*value);
                    out.extend_from_slice(&value.to_be_bytes()[8 - size..]);
                }
                TestValue::Text(text) => out.extend_from_slice(text.as_bytes()),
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

    fn files_record(file_id: &str, domain: &str, relative: &str, flags: i64) -> Vec<u8> {
        encode_record(&[
            TestValue::Text(file_id),
            TestValue::Text(domain),
            TestValue::Text(relative),
            TestValue::Int(flags),
            TestValue::Null,
        ])
    }

    /// Build a two-page SQLite database with a `Files` table: `live` rows in the
    /// cell-pointer array and `deleted` rows left in freeblocks.
    fn manifest_db(
        live: &[(&str, &str, &str, i64)],
        deleted: &[(&str, &str, &str, i64)],
    ) -> Vec<u8> {
        let mut db = vec![0u8; PAGE_SIZE * 2];
        db[..16].copy_from_slice(SQLITE_MAGIC);
        db[16..18].copy_from_slice(&(PAGE_SIZE as u16).to_be_bytes());
        db[18] = 1;
        db[19] = 1;
        db[21] = 64;
        db[22] = 32;
        db[23] = 32;
        db[24..28].copy_from_slice(&1u32.to_be_bytes());
        db[28..32].copy_from_slice(&2u32.to_be_bytes());
        db[40..44].copy_from_slice(&1u32.to_be_bytes());
        db[44..48].copy_from_slice(&4u32.to_be_bytes());
        db[52..56].copy_from_slice(&2u32.to_be_bytes());
        db[56..60].copy_from_slice(&1u32.to_be_bytes());
        db[76..80].copy_from_slice(&1u32.to_be_bytes());
        db[80..84].copy_from_slice(&3_045_000u32.to_be_bytes());

        // Page 1 (offset 100 = leaf header): sqlite_schema with the Files table.
        let schema_record = encode_record(&[
            TestValue::Text("table"),
            TestValue::Text("Files"),
            TestValue::Text("Files"),
            TestValue::Int(2),
            TestValue::Text(CREATE_FILES),
        ]);
        let schema_cell = table_leaf_cell(1, &schema_record);
        let schema_content = PAGE_SIZE - schema_cell.len();
        db[100] = 0x0d;
        db[103..105].copy_from_slice(&1u16.to_be_bytes());
        db[105..107].copy_from_slice(&(schema_content as u16).to_be_bytes());
        db[108..110].copy_from_slice(&(schema_content as u16).to_be_bytes());
        db[schema_content..schema_content + schema_cell.len()].copy_from_slice(&schema_cell);

        // Page 2: live Files rows in cells and deleted Files rows in freeblocks.
        let page = &mut db[PAGE_SIZE..PAGE_SIZE * 2];
        let live_cells: Vec<Vec<u8>> = live
            .iter()
            .enumerate()
            .map(|(index, (file_id, domain, relative, flags))| {
                table_leaf_cell(
                    index as u64 + 1,
                    &files_record(file_id, domain, relative, *flags),
                )
            })
            .collect();
        let deleted_cells: Vec<Vec<u8>> = deleted
            .iter()
            .enumerate()
            .map(|(index, (file_id, domain, relative, flags))| {
                table_leaf_cell(
                    live.len() as u64 + index as u64 + 1,
                    &files_record(file_id, domain, relative, *flags),
                )
            })
            .collect();
        let live_total: usize = live_cells.iter().map(Vec::len).sum();
        let content_start = PAGE_SIZE - live_total;
        let mut cursor = content_start;
        for cell in &live_cells {
            page[cursor..cursor + cell.len()].copy_from_slice(cell);
            cursor += cell.len();
        }
        assert_eq!(cursor, PAGE_SIZE);

        let mut freeblock = content_start
            .checked_sub(
                deleted_cells
                    .iter()
                    .map(|cell| cell.len() + 4)
                    .sum::<usize>(),
            )
            .expect("fixture freeblocks must fit");
        let pointer_end = 8 + live_cells.len() * 2;
        assert!(freeblock >= pointer_end, "fixture page is too full");
        page[0] = 0x0d;
        page[3..5].copy_from_slice(&(live_cells.len() as u16).to_be_bytes());
        page[5..7].copy_from_slice(&(content_start as u16).to_be_bytes());
        page[7] = 0;
        let mut cell_offset = content_start;
        for (index, cell) in live_cells.iter().enumerate() {
            page[8 + index * 2..10 + index * 2]
                .copy_from_slice(&(cell_offset as u16).to_be_bytes());
            cell_offset += cell.len();
        }
        let first_freeblock = freeblock;
        for (index, cell) in deleted_cells.iter().enumerate() {
            let size = cell.len() + 4;
            let next = if index + 1 < deleted_cells.len() {
                freeblock + size
            } else {
                0
            };
            page[freeblock..freeblock + 2].copy_from_slice(&(next as u16).to_be_bytes());
            page[freeblock + 2..freeblock + 4].copy_from_slice(&(size as u16).to_be_bytes());
            page[freeblock + 4..freeblock + 4 + cell.len()].copy_from_slice(cell);
            freeblock += size;
        }
        page[1..3].copy_from_slice(&(first_freeblock as u16).to_be_bytes());
        db
    }

    struct ManifestFixture {
        dir: tempfile::TempDir,
        root: PathBuf,
        live_id: String,
        missing_id: String,
        deleted_id: String,
        unlisted_id: String,
        live_content: Vec<u8>,
        deleted_content: Vec<u8>,
        unlisted_content: Vec<u8>,
    }

    fn manifest_fixture() -> ManifestFixture {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("backup");
        fs::create_dir_all(&root).unwrap();
        let live_id = "aa".repeat(20);
        let missing_id = "bb".repeat(20);
        let deleted_id = "cc".repeat(20);
        let dir_id = "dd".repeat(20);
        let unlisted_id = "ee".repeat(20);

        let db = manifest_db(
            &[
                (
                    &live_id,
                    "CameraRollDomain",
                    "Media/DCIM/100APPLE/IMG_0001.JPG",
                    1,
                ),
                (&missing_id, "HomeDomain", "Library/Notes/notes.sqlite", 1),
                (&dir_id, "AppDomain-com.example.app", "Documents", 2),
            ],
            &[(
                &deleted_id,
                "AppDomain-com.example.app",
                "Documents/deleted.txt",
                1,
            )],
        );
        fs::write(root.join("Manifest.db"), db).unwrap();

        let live_content = b"\xff\xd8\xff\xe0relift-live-jpeg".to_vec();
        fs::create_dir_all(root.join("aa")).unwrap();
        fs::write(root.join("aa").join(&live_id), &live_content).unwrap();

        let deleted_content = b"deleted manifest row with a surviving blob".to_vec();
        fs::create_dir_all(root.join("cc")).unwrap();
        fs::write(root.join("cc").join(&deleted_id), &deleted_content).unwrap();

        let unlisted_content = b"blob without a manifest row".to_vec();
        fs::create_dir_all(root.join("ee")).unwrap();
        fs::write(root.join("ee").join(&unlisted_id), &unlisted_content).unwrap();

        ManifestFixture {
            dir,
            root,
            live_id,
            missing_id,
            deleted_id,
            unlisted_id,
            live_content,
            deleted_content,
            unlisted_content,
        }
    }

    #[test]
    fn parses_android_trashed_names() {
        assert_eq!(
            parse_android_trashed_name(".trashed-1700000000000-IMG_0002.JPG"),
            Some(("IMG_0002.JPG".into(), Some(1_700_000_000_000)))
        );
        assert_eq!(
            parse_android_trashed_name(".trashed-1700000000000-my-photo-01.png"),
            Some(("my-photo-01.png".into(), Some(1_700_000_000_000)))
        );
        assert_eq!(
            parse_android_trashed_name(".trashed-legacy-name.jpg"),
            Some(("legacy-name.jpg".into(), None))
        );
        // A short leading number is part of the name, not a timestamp.
        assert_eq!(
            parse_android_trashed_name(".trashed-2024-name.jpg"),
            Some(("2024-name.jpg".into(), None))
        );
        assert_eq!(parse_android_trashed_name(".trashed-"), None);
        assert_eq!(parse_android_trashed_name("IMG_0001.JPG"), None);
    }

    #[test]
    fn scans_manifest_db_with_live_carved_missing_and_unresolved_entries() {
        let fixture = manifest_fixture();
        let report = scan(&fixture.root).expect("scan succeeds");

        assert_eq!(report.manifest_entries, 3);
        assert_eq!(report.missing_backing_files, 1);
        assert_eq!(report.android_trashed_files, 0);
        assert!(report.manifest_rows_scanned >= 4);

        let find = |path: &str| {
            report
                .candidates
                .iter()
                .find(|candidate| candidate.original_path == path)
                .unwrap_or_else(|| panic!("missing candidate {path}: {:?}", report.candidates))
        };

        let live = find("CameraRollDomain/Media/DCIM/100APPLE/IMG_0001.JPG");
        assert_eq!(live.platform, MobilePlatform::Ios);
        assert_eq!(live.source_name, fixture.live_id);
        assert_eq!(live.domain, "CameraRollDomain");
        assert_eq!(
            live.source_relative.as_deref(),
            Some(format!("aa/{}", fixture.live_id).as_str())
        );
        assert_eq!(live.size, Some(fixture.live_content.len() as u64));
        assert!(live.exists);
        assert!(!live.deleted);
        assert_eq!(live.manifest_method.as_deref(), Some("live"));
        assert_eq!(live.ios_flags, Some(1));

        let missing = find("HomeDomain/Library/Notes/notes.sqlite");
        assert!(!missing.exists);
        assert!(missing.deleted);
        assert!(missing.source_relative.is_none());
        assert_eq!(missing.manifest_method.as_deref(), Some("live"));

        let carved = find("AppDomain-com.example.app/Documents/deleted.txt");
        assert!(carved.exists);
        assert!(
            carved.deleted,
            "carved manifest rows are deleted candidates"
        );
        assert_eq!(
            carved.manifest_method.as_deref(),
            Some("freeblock"),
            "deleted manifest row should be recovered from a SQLite freeblock"
        );
        assert_eq!(carved.size, Some(fixture.deleted_content.len() as u64));

        let unlisted = find(&format!("unresolved/{}", fixture.unlisted_id));
        assert!(unlisted.exists);
        assert!(!unlisted.deleted);
        assert!(unlisted.manifest_method.is_none());

        // The directory row (flags=2) must not be emitted.
        assert_eq!(report.candidates.len(), 4);
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.contains("could not be mapped")));
    }

    #[test]
    fn falls_back_to_unresolved_blobs_without_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("backup");
        let file_id = "ab".repeat(20);
        fs::create_dir_all(root.join("ab")).unwrap();
        fs::write(root.join("ab").join(&file_id), b"blob-bytes").unwrap();

        let report = scan(&root).expect("scan succeeds");
        assert_eq!(report.candidates.len(), 1);
        let candidate = &report.candidates[0];
        assert_eq!(candidate.platform, MobilePlatform::Ios);
        assert_eq!(candidate.original_path, format!("unresolved/{file_id}"));
        assert_eq!(
            candidate.source_relative.as_deref(),
            Some(format!("ab/{file_id}").as_str())
        );
        assert!(candidate.exists);
        assert_eq!(candidate.size, Some(10));
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.contains("Manifest.db not found")));
    }

    #[test]
    fn scans_android_trash_and_reconstructs_original_paths() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("sdcard");
        fs::create_dir_all(root.join("DCIM").join("Camera")).unwrap();
        fs::write(
            root.join("DCIM").join("Camera").join("IMG_0002.JPG"),
            b"live",
        )
        .unwrap();
        fs::write(
            root.join("DCIM")
                .join("Camera")
                .join(".trashed-1700000000000-IMG_0002.JPG"),
            b"trashed-jpeg",
        )
        .unwrap();
        fs::write(root.join(".trashed-legacy-name.jpg"), b"legacy").unwrap();

        let report = scan(&root).expect("scan succeeds");
        assert_eq!(report.android_trashed_files, 2);
        assert_eq!(report.candidates.len(), 2);

        let nested = report
            .candidates
            .iter()
            .find(|candidate| candidate.original_path == "DCIM/Camera/IMG_0002.JPG")
            .expect("nested trash candidate");
        assert_eq!(nested.platform, MobilePlatform::Android);
        assert_eq!(nested.source_name, ".trashed-1700000000000-IMG_0002.JPG");
        assert_eq!(
            nested.source_relative.as_deref(),
            Some("DCIM/Camera/.trashed-1700000000000-IMG_0002.JPG")
        );
        assert_eq!(nested.trashed_at_unix_ms, Some(1_700_000_000_000));
        assert!(nested.deleted);
        assert!(nested.exists);
        assert_eq!(nested.size, Some(12));

        let root_level = report
            .candidates
            .iter()
            .find(|candidate| candidate.original_path == "legacy-name.jpg")
            .expect("root-level trash candidate");
        assert_eq!(root_level.trashed_at_unix_ms, None);
        assert_eq!(
            root_level.source_relative.as_deref(),
            Some(".trashed-legacy-name.jpg")
        );
    }

    #[test]
    fn export_dry_run_writes_nothing_and_real_export_copies_existing_blobs() {
        let fixture = manifest_fixture();
        let report = scan(&fixture.root).expect("scan succeeds");
        let dest = fixture.dir.path().join("out");
        assert_ne!(dest, fixture.root);

        let planned = export(&report, &fixture.root, &dest, true).expect("dry-run plan");
        assert!(planned.dry_run);
        assert_eq!(planned.considered, 4);
        assert_eq!(planned.exported, 0);
        assert_eq!(planned.bytes_written, 0);
        assert_eq!(planned.skipped_missing, 1);
        assert_eq!(planned.skipped_existing, 0);
        assert_eq!(
            planned
                .records
                .iter()
                .filter(|record| record.status == "planned")
                .count(),
            3
        );
        assert!(
            !dest.exists(),
            "dry-run must not create the destination or files"
        );

        let exported = export(&report, &fixture.root, &dest, false).expect("export");
        assert_eq!(exported.exported, 3);
        assert_eq!(exported.failed, 0);
        assert_eq!(exported.skipped_missing, 1);
        let expected_bytes = (fixture.live_content.len()
            + fixture.deleted_content.len()
            + fixture.unlisted_content.len()) as u64;
        assert_eq!(exported.bytes_written, expected_bytes);

        let live_out = dest
            .join("CameraRollDomain")
            .join("Media")
            .join("DCIM")
            .join("100APPLE")
            .join("IMG_0001.JPG");
        assert_eq!(fs::read(&live_out).unwrap(), fixture.live_content);
        let carved_out = dest
            .join("AppDomain-com.example.app")
            .join("Documents")
            .join("deleted.txt");
        assert_eq!(fs::read(&carved_out).unwrap(), fixture.deleted_content);
        let unlisted_out = dest.join("unresolved").join(&fixture.unlisted_id);
        assert_eq!(fs::read(&unlisted_out).unwrap(), fixture.unlisted_content);
        assert!(!dest
            .join("HomeDomain")
            .join("Library")
            .join("Notes")
            .join("notes.sqlite")
            .exists());

        // A second export must not overwrite existing files.
        let again = export(&report, &fixture.root, &dest, false).expect("second export");
        assert_eq!(again.exported, 0);
        assert_eq!(again.skipped_existing, 3);
        assert_eq!(again.skipped_missing, 1);

        // Missing IDs remain represented in the report even when nothing is written.
        assert!(report
            .candidates
            .iter()
            .any(|candidate| candidate.source_name == fixture.missing_id && !candidate.exists));
        assert!(report
            .candidates
            .iter()
            .any(|candidate| candidate.source_name == fixture.deleted_id && candidate.exists));
    }

    #[test]
    fn export_refuses_destinations_nested_in_or_containing_the_source() {
        let fixture = manifest_fixture();
        let report = scan(&fixture.root).expect("scan succeeds");

        let inside = fixture.root.join("exports");
        let error = export(&report, &fixture.root, &inside, false)
            .expect_err("destination inside source must be refused");
        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert!(!inside.exists(), "refused destination must not be created");

        let parent = fixture.dir.path();
        let error = export(&report, &fixture.root, parent, true)
            .expect_err("destination containing source must be refused");
        assert!(matches!(error, Error::UnsafeDestination(_)));

        let same = export(&report, &fixture.root, &fixture.root, false)
            .expect_err("source itself must be refused");
        assert!(matches!(same, Error::UnsafeDestination(_)));
    }

    #[test]
    fn output_paths_are_sanitized_and_collisions_get_suffixes() {
        assert_eq!(
            safe_output_relative("../../etc/passwd"),
            PathBuf::from("etc").join("passwd")
        );
        assert_eq!(
            safe_output_relative("C:\\Windows\\con.txt"),
            PathBuf::from("C_").join("Windows").join("_con.txt")
        );
        assert_eq!(safe_output_relative("..."), PathBuf::from("recovered.bin"));
        assert_eq!(safe_output_relative("a/b/"), PathBuf::from("a").join("b"));

        let mut used = HashSet::new();
        let first = unique_destination_relative("DCIM/IMG_0002.JPG", &mut used);
        let second = unique_destination_relative("DCIM/IMG_0002.JPG", &mut used);
        assert_eq!(first, PathBuf::from("DCIM").join("IMG_0002.JPG"));
        assert_eq!(second, PathBuf::from("DCIM").join("IMG_0002 (2).JPG"));
    }
}
