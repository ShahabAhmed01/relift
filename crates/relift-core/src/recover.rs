//! Recovery writer.
//!
//! Reads only from the `ReadOnlySource`, writes only below a destination that
//! was proven separate from the evidence, uses `create_new` for every output,
//! sanitizes every path component, and records a SHA-256 for each file it
//! writes. A file with an I/O error is renamed to `.partial` so a complete
//! filename always means the byte copy finished (though the source metadata may
//! still say the file was incomplete).

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::Serialize;

use crate::candidate::{Candidate, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod};
use crate::content::open_extracted_file;
use crate::error::{Error, Result};
use crate::filter::CandidateFilter;
use crate::hash::{hash_reader, Hasher};
use crate::map_recovery::{MapAwareSource, RecoveryMap, SourceCoverage};
use crate::safety::{
    ensure_destination_directory, sanitize_filename, sanitize_relative, validate_destination,
    validate_destination_path, DestinationDirectory,
};
use crate::session::{
    append_json_line, load_header, now_iso, save_header_to, CandidateReader, RecoveryTotals,
    SessionStatus, RECOVERED_FILE,
};
use crate::source::ReadOnlySource;

const COPY_CHUNK: usize = 256 * 1024;
const MAX_DISPLAYED_RESULTS: usize = 200;

#[derive(Debug, Clone)]
pub struct RecoverOptions {
    pub dest: PathBuf,
    pub verify: bool,
    pub min_confidence: Option<ConfidenceLabel>,
    pub ids: Option<HashSet<u64>>,
    /// Global GUI selection rules. When present, recovery includes the union
    /// of these rules and `ids`, less any excluded IDs.
    pub selection_rules: Vec<crate::session::CandidateSelectionRule>,
    /// Remove IDs from global selection rules without materializing every
    /// candidate matched by those rules.
    pub excluded_ids: HashSet<u64>,
    pub filter: Option<CandidateFilter>,
    /// Plan only: validate the source and destination, list what would be
    /// written, and leave both the session and destination untouched.
    pub dry_run: bool,
    /// Optional ddrescue coverage for the exact opened source. Non-rescued
    /// ranges are never read. By default candidates needing them are skipped.
    pub recovery_map: Option<RecoveryMap>,
    /// Explicitly permit partial outputs whose bad/untried ranges are zeroed.
    /// Such outputs are always Partial and `verified` remains false.
    pub allow_map_partial: bool,
    pub cancelled: Arc<AtomicBool>,
}

impl RecoverOptions {
    pub fn new(dest: impl Into<PathBuf>) -> Self {
        Self {
            dest: dest.into(),
            verify: true,
            min_confidence: None,
            ids: None,
            selection_rules: Vec::new(),
            excluded_ids: HashSet::new(),
            filter: None,
            dry_run: false,
            recovery_map: None,
            allow_map_partial: false,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryStatus {
    /// A real run completed this file and the bytes were verified when
    /// verification was enabled.
    Recovered,
    Partial,
    Failed,
    Skipped,
    /// A dry run selected this file but wrote nothing.
    Planned,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoveredFile {
    pub id: u64,
    pub name: String,
    pub original_path: String,
    pub output_path: Option<String>,
    pub expected_size: u64,
    pub bytes_written: u64,
    pub sha256: Option<String>,
    pub verified: bool,
    pub status: RecoveryStatus,
    pub confidence: String,
    pub method: String,
    pub note: Option<String>,
    /// Present only when a recovery map was supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_coverage: Option<SourceCoverage>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoverySummary {
    pub dry_run: bool,
    pub considered: u64,
    pub attempted: u64,
    pub succeeded: u64,
    pub partial: u64,
    pub failed: u64,
    pub skipped: u64,
    pub bytes_written: u64,
    /// Sum of the recorded sizes of candidates a dry run selected. Zero for a
    /// real run, where `bytes_written` is authoritative.
    pub bytes_planned: u64,
    pub destination: String,
    pub results: Vec<RecoveredFile>,
    pub results_truncated: bool,
    pub warnings: Vec<String>,
    pub started: String,
    pub finished: String,
    /// Mapfile path when map-aware recovery was requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapfile: Option<String>,
    /// Selected candidates whose required source ranges include bad/unfinished bytes.
    pub map_incomplete: u64,
    /// Whether non-rescued ranges may be replaced with zeroes in partial output.
    pub allow_map_partial: bool,
    /// Path to a read-back manifest written after this run when one was
    /// requested. `None` unless the operator asked for post-recovery read-back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readback_manifest: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RecoveryProgress {
    pub index: u64,
    pub total: u64,
    pub bytes_written: u64,
    pub current: String,
}

/// Recover a session into `options.dest`. The session's recorded source
/// identity must still match the opened source; a changed image is refused.
/// When `recovery_map` is used with a raw device, open it through
/// [`crate::map_recovery::open_source_with_recovery_map`] so identity samples
/// are covered by the same no-non-rescued-reads guarantee as candidate data.
pub fn run_recovery(
    session_dir: &Path,
    src: &dyn ReadOnlySource,
    options: &RecoverOptions,
    progress: &mut dyn FnMut(RecoveryProgress),
) -> Result<RecoverySummary> {
    let mut header = load_header(session_dir)?;
    let selection_rules = crate::session::compile_selection_rules(&options.selection_rules)?;
    let current_source = src.identity();
    let check_source = |header: &crate::session::SessionHeader| -> Result<()> {
        crate::source::ensure_same_source(&header.source, &current_source).map_err(|error| {
            let reason = match error {
                Error::SourceMismatch(reason) => reason,
                other => other.to_string(),
            };
            Error::SourceMismatch(format!(
                "source does not match the session: {reason}. Re-scan the current source instead of recovering stale results."
            ))
        })
    };
    check_source(&header)?;
    // A non-dry-run recovery also updates the session header and recovery log.
    // Check that existing session storage remains separate from the currently
    // opened evidence source before the first such write, then take the
    // exclusive session writer lock and reload the header so the update cannot
    // race an active scan/resume or another recovery writer.
    let _write_lock = if options.dry_run {
        None
    } else {
        validate_destination(&current_source, session_dir)?;
        let lock = crate::session::SessionLock::acquire(session_dir)?;
        header = load_header(session_dir)?;
        check_source(&header)?;
        Some(lock)
    };
    let dest = if options.dry_run {
        validate_destination_path(&current_source, &options.dest)?
    } else {
        ensure_destination_directory(&current_source, &options.dest)?
    };
    let destination_root = if options.dry_run {
        None
    } else {
        Some(DestinationDirectory::open(&dest)?)
    };
    // Construct this before any session/output write. Besides enforcing the map
    // on every later read, this proves that the map and opened source sizes agree.
    let map_source = options
        .recovery_map
        .as_ref()
        .map(|map| MapAwareSource::new(src, map, options.allow_map_partial))
        .transpose()?;
    let started = now_iso();
    if !options.dry_run {
        header.status = SessionStatus::Recovering;
        header.destination = Some(dest.to_string_lossy().to_string());
        header.recovery = Some(RecoveryTotals {
            attempted: 0,
            succeeded: 0,
            partial: 0,
            failed: 0,
            skipped: 0,
            bytes_written: 0,
            started: started.clone(),
            finished: None,
        });
        save_header_to(session_dir, &header)?;
    }

    let total = header.summary.candidates;
    let mut reader = CandidateReader::open(session_dir)?;
    let mut summary = RecoverySummary {
        dry_run: options.dry_run,
        considered: 0,
        attempted: 0,
        succeeded: 0,
        partial: 0,
        failed: 0,
        skipped: 0,
        bytes_written: 0,
        bytes_planned: 0,
        destination: dest.to_string_lossy().to_string(),
        results: Vec::new(),
        results_truncated: false,
        warnings: Vec::new(),
        started,
        finished: String::new(),
        mapfile: options.recovery_map.as_ref().map(|map| {
            map.origin()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "<provided map>".into())
        }),
        map_incomplete: 0,
        allow_map_partial: options.allow_map_partial,
        readback_manifest: None,
    };
    let mut index = 0u64;

    while let Some(candidate) = reader.next_candidate() {
        let candidate = candidate?;
        index += 1;
        summary.considered += 1;
        if options.is_cancelled() {
            summary.warnings.push(
                "recovery cancelled by user; processed output is valid but incomplete".into(),
            );
            break;
        }
        if !matches_selection(options, &selection_rules, &candidate) {
            summary.skipped += 1;
            continue;
        }
        if let Some(min) = options.min_confidence {
            if confidence_rank(candidate.confidence.label) < confidence_rank(min) {
                summary.skipped += 1;
                continue;
            }
        }
        if let Some(filter) = &options.filter {
            if !filter.matches(&candidate) {
                summary.skipped += 1;
                continue;
            }
        }
        // A zero-length resident value is authoritative for filesystems whose
        // metadata proves an empty file. It is not authoritative for a deleted
        // ext inode: Linux may clear both i_size and the extent tree, and older
        // sessions represented that ambiguous state as Resident([]). Never turn
        // such metadata-only records into apparently verified empty recoveries.
        let ambiguous_deleted_ext_empty = candidate.size == 0
            && candidate.state == EntryState::Deleted
            && candidate.method == RecoveryMethod::ExtInode;
        if !candidate.has_content()
            && (candidate.size > 0
                || candidate.data.is_none()
                || !candidate.complete
                || ambiguous_deleted_ext_empty)
        {
            summary.skipped += 1;
            let record = RecoveredFile {
                id: candidate.id,
                name: candidate.name.clone(),
                original_path: candidate.display_path(),
                output_path: None,
                expected_size: candidate.size,
                bytes_written: 0,
                sha256: None,
                verified: false,
                status: RecoveryStatus::Skipped,
                confidence: candidate.confidence.label.as_str().into(),
                method: candidate.method.as_str().into(),
                note: Some("no content location was recoverable from metadata".into()),
                source_coverage: None,
            };
            if !options.dry_run {
                append_json_line(session_dir, RECOVERED_FILE, &record)?;
            }
            push_result(&mut summary, record);
            continue;
        }
        let source_coverage = options
            .recovery_map
            .as_ref()
            .map(|map| map.coverage_for(&candidate))
            .transpose()?;
        if let Some(coverage) = source_coverage {
            if coverage.has_missing() {
                summary.map_incomplete = summary.map_incomplete.saturating_add(1);
                if !options.allow_map_partial {
                    summary.skipped += 1;
                    let action = if coverage.good_bytes == 0 {
                        "no rescued source bytes are available"
                    } else {
                        "only part of the required source data was rescued"
                    };
                    let record = RecoveredFile {
                        id: candidate.id,
                        name: candidate.name.clone(),
                        original_path: candidate.display_path(),
                        output_path: None,
                        expected_size: candidate.size,
                        bytes_written: 0,
                        sha256: None,
                        verified: false,
                        status: RecoveryStatus::Skipped,
                        confidence: candidate.confidence.label.as_str().into(),
                        method: candidate.method.as_str().into(),
                        note: Some(format!(
                            "{}; {action}; the candidate was not read. Rescue the missing ranges or explicitly enable zero-filled partial recovery",
                            coverage.description()
                        )),
                        source_coverage: Some(coverage),
                    };
                    if !options.dry_run {
                        append_json_line(session_dir, RECOVERED_FILE, &record)?;
                    }
                    push_result(&mut summary, record);
                    continue;
                }
            }
        }
        summary.attempted += 1;
        if options.dry_run {
            summary.bytes_planned = summary.bytes_planned.saturating_add(candidate.size);
            let relative = output_relative_path(&candidate);
            let record = RecoveredFile {
                id: candidate.id,
                name: candidate.name.clone(),
                original_path: candidate.display_path(),
                output_path: Some(dest.join(relative).to_string_lossy().to_string()),
                expected_size: candidate.size,
                bytes_written: 0,
                sha256: None,
                verified: false,
                status: RecoveryStatus::Planned,
                confidence: candidate.confidence.label.as_str().into(),
                method: candidate.method.as_str().into(),
                note: Some(match source_coverage.filter(|coverage| coverage.has_missing()) {
                    Some(coverage) => format!(
                        "dry run: nothing was written; {} bad/untried bytes would be zero-filled, producing a partial, unverified file",
                        coverage.missing_bytes()
                    ),
                    None => "dry run: nothing was written".into(),
                }),
                source_coverage,
            };
            push_result(&mut summary, record);
        } else {
            let destination_root = destination_root.as_ref().ok_or_else(|| {
                Error::Other("recovery destination was not opened for a write run".into())
            })?;
            let read_source = map_source
                .as_ref()
                .map(|source| source as &dyn ReadOnlySource)
                .unwrap_or(src);
            let outcome = recover_one(
                read_source,
                session_dir,
                &dest,
                destination_root,
                &candidate,
                options.verify,
                &options.cancelled,
                source_coverage,
            );
            match outcome {
                Ok(record) => {
                    summary.bytes_written += record.bytes_written;
                    match record.status {
                        RecoveryStatus::Recovered => summary.succeeded += 1,
                        RecoveryStatus::Partial => summary.partial += 1,
                        RecoveryStatus::Failed => summary.failed += 1,
                        RecoveryStatus::Skipped => summary.skipped += 1,
                        RecoveryStatus::Planned => {}
                    }
                    append_json_line(session_dir, RECOVERED_FILE, &record)?;
                    push_result(&mut summary, record);
                }
                Err(e) => {
                    summary.failed += 1;
                    let record = RecoveredFile {
                        id: candidate.id,
                        name: candidate.name.clone(),
                        original_path: candidate.display_path(),
                        output_path: None,
                        expected_size: candidate.size,
                        bytes_written: 0,
                        sha256: None,
                        verified: false,
                        status: RecoveryStatus::Failed,
                        confidence: candidate.confidence.label.as_str().into(),
                        method: candidate.method.as_str().into(),
                        note: Some(e.to_string()),
                        source_coverage,
                    };
                    append_json_line(session_dir, RECOVERED_FILE, &record)?;
                    push_result(&mut summary, record.clone());
                    summary
                        .warnings
                        .push(format!("candidate {} failed: {e}", candidate.id));
                }
            }
        }
        progress(RecoveryProgress {
            index,
            total,
            bytes_written: summary.bytes_written,
            current: candidate.name.clone(),
        });
    }

    if options.dry_run {
        summary.warnings.push(
            "dry run: destination and source were validated, but no files were written and the \
             session was not modified"
                .into(),
        );
    }
    if summary.map_incomplete > 0 {
        summary.warnings.push(format!(
            "mapfile: {} selected candidate(s) require bad or untried/unfinished source bytes; {}",
            summary.map_incomplete,
            if options.allow_map_partial {
                "partial outputs contain zero-filled gaps and are not verified against the original data"
            } else {
                "those candidates were skipped without reading the non-rescued ranges"
            }
        ));
    }
    summary.finished = now_iso();
    if options.is_cancelled() {
        summary.warnings.push("recovery was cancelled".into());
    }
    if !options.dry_run {
        header.recovery = Some(RecoveryTotals {
            attempted: summary.attempted,
            succeeded: summary.succeeded,
            partial: summary.partial,
            failed: summary.failed,
            skipped: summary.skipped,
            bytes_written: summary.bytes_written,
            started: summary.started.clone(),
            finished: Some(summary.finished.clone()),
        });
        header.status = if summary.failed > 0
            || summary.partial > 0
            || summary.map_incomplete > 0
            || options.is_cancelled()
        {
            SessionStatus::RecoveryPartial
        } else {
            SessionStatus::Recovered
        };
        header.finished = Some(summary.finished.clone());
        for w in &summary.warnings {
            if !header.warnings.contains(w) {
                header.warnings.push(w.clone());
            }
        }
        save_header_to(session_dir, &header)?;
    }
    Ok(summary)
}

fn matches_selection(
    options: &RecoverOptions,
    selection_rules: &[crate::session::CompiledCandidateSelectionRule],
    candidate: &Candidate,
) -> bool {
    if !options.selection_rules.is_empty() {
        if options.excluded_ids.contains(&candidate.id) {
            return false;
        }
        let explicitly_selected = options
            .ids
            .as_ref()
            .is_some_and(|ids| ids.contains(&candidate.id));
        explicitly_selected
            || crate::session::candidate_matches_selection_rules(candidate, selection_rules)
    } else {
        options
            .ids
            .as_ref()
            .is_none_or(|ids| ids.contains(&candidate.id))
    }
}

fn push_result(summary: &mut RecoverySummary, record: RecoveredFile) {
    if summary.results.len() < MAX_DISPLAYED_RESULTS {
        summary.results.push(record);
    } else {
        summary.results_truncated = true;
    }
}

pub fn confidence_rank(label: ConfidenceLabel) -> u8 {
    match label {
        ConfidenceLabel::Unverified => 0,
        ConfidenceLabel::Partial => 1,
        ConfidenceLabel::Likely => 2,
        ConfidenceLabel::Verified => 3,
    }
}

fn recover_one(
    src: &dyn ReadOnlySource,
    session_dir: &Path,
    root_path: &Path,
    root: &DestinationDirectory,
    candidate: &Candidate,
    verify: bool,
    cancelled: &AtomicBool,
    source_coverage: Option<SourceCoverage>,
) -> Result<RecoveredFile> {
    let rel = output_relative_path(candidate);
    let mut output = create_output(root_path, root, &rel)?;
    let path = output.path.clone();
    let mut file = output.file.take().ok_or_else(|| {
        Error::Other("new recovery output did not contain an open file handle".into())
    })?;
    let mut hasher = Hasher::new();
    let mut written = 0u64;
    let mut zero_bytes = 0u64;
    let map_incomplete = source_coverage.is_some_and(SourceCoverage::has_missing);
    let mut complete = candidate.complete && !map_incomplete;
    let write_result = {
        let mut ctx = CopyCtx {
            out: &mut file,
            written: &mut written,
            zero_bytes: &mut zero_bytes,
            hasher: &mut hasher,
            cancelled,
            size: candidate.size,
        };
        write_data(src, session_dir, &mut ctx, &candidate.data)
    };

    let mut note = None;
    let mut status = RecoveryStatus::Recovered;
    let mut io_failed = false;
    match write_result {
        Ok(()) => {
            if cancelled.load(Ordering::Relaxed) {
                // Stop promptly mid-file; the partial output is kept and
                // reported as partial, not failed.
                complete = false;
                note = Some("recovery cancelled while writing this file".into());
            } else if written < candidate.size {
                complete = false;
                note = Some(format!(
                    "only {written} of {} recorded bytes were locatable",
                    candidate.size
                ));
            }
            if !candidate.complete {
                complete = false;
                if note.is_none() {
                    note = Some("filesystem metadata already indicated an incomplete file".into());
                }
            }
        }
        Err(e) => {
            io_failed = true;
            complete = false;
            note = Some(e.to_string());
        }
    }
    let hash = hasher.finish_hex();
    let flush = file.flush().and_then(|_| file.sync_all());
    if let Err(e) = flush {
        io_failed = true;
        complete = false;
        note = Some(format!("flush failed: {e}"));
    }

    let mut verified = false;
    let mut read_back_matched = false;
    let mut output_path = Some(path.to_string_lossy().to_string());
    if !io_failed && verify {
        match hash_reader(&mut file) {
            Ok(actual) if actual == hash => {
                read_back_matched = true;
                // Read-back equality proves destination-copy integrity. Keep
                // the public `verified` flag false for every partial output;
                // it never proves identity with an unknown original file.
                verified = complete && !map_incomplete;
            }
            Ok(actual) => {
                io_failed = true;
                note = Some(format!(
                    "written file hash {actual} does not match copy hash {hash}"
                ));
            }
            Err(e) => {
                io_failed = true;
                note = Some(format!("could not re-read written file: {e}"));
            }
        }
    }
    drop(file);
    if io_failed {
        status = RecoveryStatus::Failed;
        match output.quarantine() {
            Some(partial) => {
                output_path = Some(partial.to_string_lossy().to_string());
                note = Some(format!(
                    "{}; partial data left at {}",
                    note.unwrap_or_else(|| "write failed".into()),
                    partial.display()
                ));
            }
            None => {
                let removed = output.remove();
                output_path = None;
                note = Some(if removed {
                    format!(
                        "{}; incomplete output was removed",
                        note.unwrap_or_else(|| "write failed".into())
                    )
                } else {
                    format!(
                        "{}; incomplete output could not be quarantined or removed at {}",
                        note.unwrap_or_else(|| "write failed".into()),
                        path.display()
                    )
                });
            }
        }
    } else if !complete {
        status = RecoveryStatus::Partial;
    }

    if !io_failed && complete && written > 0 && zero_bytes >= written {
        let msg = "all recovered bytes are zero; the source data may have been \
                   trimmed (TRIM) by the storage device or overwritten";
        note = Some(match note {
            Some(existing) => format!("{existing}; {msg}"),
            None => msg.into(),
        });
    }

    if let Some(coverage) = source_coverage.filter(|coverage| coverage.has_missing()) {
        let mut map_note = format!(
            "{}; non-rescued ranges were zero-filled; the output is partial and unverified against the original data",
            coverage.description()
        );
        if read_back_matched {
            map_note
                .push_str("; destination read-back matched only the hash of this zero-filled copy");
        }
        note = Some(match note {
            Some(existing) => format!("{existing}; {map_note}"),
            None => map_note,
        });
    }

    Ok(RecoveredFile {
        id: candidate.id,
        name: candidate.name.clone(),
        original_path: candidate.display_path(),
        output_path,
        expected_size: candidate.size,
        bytes_written: written,
        sha256: Some(hash),
        verified,
        status,
        confidence: candidate.confidence.label.as_str().into(),
        method: candidate.method.as_str().into(),
        note,
        source_coverage,
    })
}

/// Mutable state threaded through the copy helpers so cancellation can be
/// checked between chunks without growing the argument list.
struct CopyCtx<'a> {
    out: &'a mut File,
    written: &'a mut u64,
    zero_bytes: &'a mut u64,
    hasher: &'a mut Hasher,
    cancelled: &'a AtomicBool,
    size: u64,
}

impl CopyCtx<'_> {
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    fn done(&self) -> bool {
        *self.written >= self.size || self.is_cancelled()
    }
}

fn count_zeros(buf: &[u8]) -> u64 {
    buf.iter().filter(|&&b| b == 0).count() as u64
}

fn write_data(
    src: &dyn ReadOnlySource,
    session_dir: &Path,
    ctx: &mut CopyCtx,
    data: &DataLocation,
) -> Result<()> {
    match data {
        DataLocation::Extents { extents } => {
            for extent in extents {
                if ctx.done() {
                    break;
                }
                copy_extent(src, ctx, extent.offset, extent.length)?;
            }
        }
        DataLocation::Segments { segments } => {
            for segment in segments {
                if ctx.done() {
                    break;
                }
                match segment {
                    crate::candidate::Segment::Data { offset, length } => {
                        copy_extent(src, ctx, *offset, *length)?;
                    }
                    crate::candidate::Segment::Zero { length } => {
                        write_zeros(ctx, *length)?;
                    }
                }
            }
        }
        DataLocation::Resident { bytes } => {
            let take = (bytes.len() as u64).min(ctx.size) as usize;
            ctx.out.write_all(&bytes[..take]).map_err(|e| Error::Io {
                offset: 0,
                source: e,
            })?;
            ctx.hasher.update(&bytes[..take]);
            *ctx.zero_bytes += count_zeros(&bytes[..take]);
            *ctx.written += take as u64;
        }
        DataLocation::NtfsCompressed { units } => {
            for (index, unit) in units.iter().enumerate() {
                if ctx.done() {
                    break;
                }
                if unit.logical == 0 {
                    continue;
                }
                // Preview and recovery share the same cumulative segment-total
                // and allocation checks. A session is untrusted input: its
                // declared `stored` size must bound every segment before any
                // decompression buffer is grown.
                let decoded = crate::content::decode_unit(src, unit).map_err(|error| {
                    Error::Corrupt(format!(
                        "NTFS compression unit {index} could not be decoded: {error}"
                    ))
                })?;
                let take = decoded.len().min((ctx.size - *ctx.written) as usize);
                ctx.out.write_all(&decoded[..take]).map_err(|e| Error::Io {
                    offset: 0,
                    source: e,
                })?;
                ctx.hasher.update(&decoded[..take]);
                *ctx.zero_bytes += count_zeros(&decoded[..take]);
                *ctx.written += take as u64;
            }
        }
        DataLocation::Raw { offset, length } => {
            copy_extent(src, ctx, *offset, *length)?;
        }
        DataLocation::Extracted { path, length } => {
            let (mut file, _) = open_extracted_file(session_dir, path)?;
            let want = (*length).min(ctx.size);
            let mut buf = vec![0u8; COPY_CHUNK];
            let mut left = want;
            while left > 0 && *ctx.written < ctx.size {
                if ctx.is_cancelled() {
                    break;
                }
                let take = left.min(buf.len() as u64).min(ctx.size - *ctx.written) as usize;
                let n = file.read(&mut buf[..take]).map_err(|e| Error::Io {
                    offset: 0,
                    source: e,
                })?;
                if n == 0 {
                    return Err(Error::UnexpectedEof {
                        offset: *ctx.written,
                        wanted: take,
                        got: 0,
                    });
                }
                ctx.out.write_all(&buf[..n]).map_err(|e| Error::Io {
                    offset: 0,
                    source: e,
                })?;
                ctx.hasher.update(&buf[..n]);
                *ctx.zero_bytes += count_zeros(&buf[..n]);
                *ctx.written += n as u64;
                left -= n as u64;
            }
        }
        DataLocation::None => {}
    }
    Ok(())
}

fn copy_extent(
    src: &dyn ReadOnlySource,
    ctx: &mut CopyCtx,
    offset: u64,
    length: u64,
) -> Result<()> {
    let source_len = src.len();
    let end = offset
        .checked_add(length)
        .ok_or_else(|| Error::Corrupt("extent offset overflow".into()))?;
    if end > source_len {
        return Err(Error::Corrupt(format!(
            "extent {offset:#x}..{end:#x} lies beyond the source length {source_len:#x}"
        )));
    }
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut at = offset;
    let mut left = length;
    while left > 0 && *ctx.written < ctx.size {
        if ctx.is_cancelled() {
            break; // partial write; recover_one reports it as partial
        }
        let want = left.min(buf.len() as u64).min(ctx.size - *ctx.written) as usize;
        let n = src.read_at(at, &mut buf[..want])?;
        if n == 0 {
            return Err(Error::UnexpectedEof {
                offset: at,
                wanted: want,
                got: 0,
            });
        }
        ctx.out.write_all(&buf[..n]).map_err(|e| Error::Io {
            offset: 0,
            source: e,
        })?;
        ctx.hasher.update(&buf[..n]);
        *ctx.zero_bytes += count_zeros(&buf[..n]);
        *ctx.written += n as u64;
        at += n as u64;
        left -= n as u64;
    }
    Ok(())
}

fn write_zeros(ctx: &mut CopyCtx, length: u64) -> Result<()> {
    let mut left = length.min(ctx.size.saturating_sub(*ctx.written));
    let zeros = vec![0u8; COPY_CHUNK];
    while left > 0 {
        if ctx.is_cancelled() {
            break;
        }
        let n = left.min(zeros.len() as u64) as usize;
        ctx.out.write_all(&zeros[..n]).map_err(|e| Error::Io {
            offset: 0,
            source: e,
        })?;
        ctx.hasher.update(&zeros[..n]);
        *ctx.zero_bytes += n as u64;
        *ctx.written += n as u64;
        left -= n as u64;
    }
    Ok(())
}

fn output_relative_path(candidate: &Candidate) -> PathBuf {
    let mut rel = sanitize_relative(&candidate.path).unwrap_or_default();
    let fallback = format!("recovered_{:06}", candidate.id);
    let mut name = sanitize_filename(&candidate.name, &fallback);
    if name == "unnamed" {
        name = fallback;
    }
    if Path::new(&name).extension().is_none()
        && !candidate.format.is_empty()
        && candidate.format != "unknown"
    {
        if let Some(ext) = sanitize_filename(&candidate.format, "bin")
            .split('.')
            .next()
        {
            name.push('.');
            name.push_str(ext);
        }
    }
    rel.push(name);
    rel
}

fn create_output(
    root_path: &Path,
    root: &DestinationDirectory,
    relative: &Path,
) -> Result<crate::safety::DestinationFile> {
    let relative = if root_path.as_os_str().len() + relative.as_os_str().len() > 230 {
        relative
            .file_name()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("recovered.bin"))
    } else {
        relative.to_path_buf()
    };
    for suffix in 0..1000u32 {
        let candidate = if suffix == 0 {
            relative.clone()
        } else {
            numbered(&relative, suffix)
        };
        match root.create_new_file(&candidate) {
            Ok(output) => return Ok(output),
            Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::AlreadyExists => {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Err(Error::Other(format!(
        "could not find a free output name for {}",
        relative.display()
    )))
}

fn numbered(rel: &Path, n: u32) -> PathBuf {
    let name = rel
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let (stem, ext) = match name.split_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), Some(e.to_string())),
        _ => (name, None),
    };
    let new_name = match ext {
        Some(e) => format!("{stem} ({n}).{e}"),
        None => format!("{stem} ({n})"),
    };
    rel.with_file_name(new_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidate::{Confidence, RecoveryMethod};
    use crate::fs::CandidateSink;
    use crate::session::{load_candidates, Session, SessionOptions, SESSION_FILE};
    use crate::source::{FileSource, SourceIdentity, SourceKind, SyntheticVolumeSource};
    use std::fs;

    fn open_test_source(path: impl AsRef<Path>) -> SyntheticVolumeSource<FileSource> {
        SyntheticVolumeSource::new(FileSource::open(path).unwrap())
    }

    struct IdentityOnlySource(SourceIdentity);

    impl ReadOnlySource for IdentityOnlySource {
        fn len(&self) -> u64 {
            self.0.size
        }

        fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize> {
            Ok(0)
        }

        fn identity(&self) -> SourceIdentity {
            self.0.clone()
        }
    }

    fn setup_with_candidate(candidate: Candidate) -> (PathBuf, PathBuf) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("relift-recover-{}-{serial}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let image = base.join("src.img");
        fs::write(&image, b"hello world").unwrap();
        let session = base.join("session");
        let identity = SourceIdentity {
            kind: SourceKind::Image,
            path: format!("test-volume://{}", image.to_string_lossy()),
            device_id: None,
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 11,
            fingerprint: "b".repeat(64),
        };
        let mut s = Session::create(
            &session,
            identity,
            SessionOptions {
                include_live: false,
                carve: false,
                max_candidates: 10,
                volume_indices: vec![],
                manual_volume: None,
                carve_formats: None,
                dedup: false,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        CandidateSink::emit(&mut s, candidate).unwrap();
        s.finish(SessionStatus::Complete).unwrap();
        (base, session)
    }

    fn setup() -> (PathBuf, PathBuf) {
        let mut candidate = Candidate::new(
            "greeting.txt",
            11,
            "txt",
            DataLocation::resident(b"hello world".to_vec()),
            RecoveryMethod::FatDirectory,
            Confidence::verified(98, "test"),
            "fat32",
        );
        candidate.complete = true;
        setup_with_candidate(candidate)
    }

    fn setup_raw() -> (PathBuf, PathBuf) {
        let mut candidate = Candidate::new(
            "greeting.txt",
            11,
            "txt",
            DataLocation::raw(0, 11),
            RecoveryMethod::FatDirectory,
            Confidence::verified(98, "test"),
            "fat32",
        );
        candidate.complete = true;
        setup_with_candidate(candidate)
    }

    fn mixed_recovery_map() -> RecoveryMap {
        let mapfile = crate::mapfile::parse_mapfile("0 5 +\n5 2 -\n7 4 ?\n").unwrap();
        RecoveryMap::from_mapfile(&mapfile, 11).unwrap()
    }

    fn use_current_test_identity(session: &Path, src: &impl ReadOnlySource) {
        let mut header = load_header(session).unwrap();
        header.source = src.identity();
        save_header_to(session, &header).unwrap();
    }

    #[test]
    fn recovers_and_verifies_resident_file() {
        let (base, session) = setup();
        let image = base.join("src.img");
        let src = open_test_source(&image);
        // The test session's identity is synthetic, so recovery must verify
        // against it. Replace the header identity with the real one.
        let mut header = load_header(&session).unwrap();
        header.source = src.identity();
        save_header_to(&session, &header).unwrap();
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();
        let options = RecoverOptions::new(&dest);
        let mut progress = |_p: RecoveryProgress| {};
        let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();
        assert_eq!(summary.succeeded, 1);
        assert_eq!(fs::read(dest.join("greeting.txt")).unwrap(), b"hello world");
        assert_eq!(load_candidates(&session).unwrap().len(), 1);
        let log = fs::read_to_string(session.join(RECOVERED_FILE)).unwrap();
        assert!(log.contains("greeting.txt"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recovery_write_refuses_an_active_session_writer_before_output() {
        let (base, session) = setup();
        let image = base.join("src.img");
        let src = open_test_source(&image);
        use_current_test_identity(&session, &src);
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();
        let options = RecoverOptions::new(&dest);
        let mut progress = |_p: RecoveryProgress| {};

        let lock = crate::session::SessionLock::acquire(&session).unwrap();
        let error = run_recovery(&session, &src, &options, &mut progress).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("in use by another Relift writer"),
            "{error}"
        );
        assert!(!dest.join("greeting.txt").exists());
        assert_eq!(
            load_header(&session).unwrap().status,
            SessionStatus::Complete
        );
        drop(lock);

        let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();
        assert_eq!(summary.succeeded, 1);
        assert_eq!(fs::read(dest.join("greeting.txt")).unwrap(), b"hello world");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn all_zero_recovered_content_is_flagged_as_possibly_trimmed() {
        let mut candidate = Candidate::new(
            "zeros.bin",
            4096,
            "bin",
            DataLocation::resident(vec![0u8; 4096]),
            RecoveryMethod::FatDirectory,
            Confidence::verified(98, "test"),
            "fat32",
        );
        candidate.complete = true;
        let (base, session) = setup_with_candidate(candidate);
        let image = base.join("src.img");
        let src = open_test_source(&image);
        use_current_test_identity(&session, &src);
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();
        let options = RecoverOptions::new(&dest);
        let mut progress = |_p: RecoveryProgress| {};
        let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();
        assert_eq!(summary.succeeded, 1);
        let record = &summary.results[0];
        assert!(record.verified);
        assert_eq!(record.bytes_written, 4096);
        let note = record.note.as_deref().unwrap_or_default();
        assert!(
            note.contains("trimmed") && note.contains("zero"),
            "all-zero content must be flagged honestly: {note}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn zero_size_deleted_ext_metadata_is_skipped_without_output() {
        let mut candidate = Candidate::new(
            "inode_14",
            0,
            "unknown",
            // This is the legacy session representation emitted for OS-created
            // ext4 deletions before the scanner distinguished cleared metadata.
            DataLocation::resident(Vec::new()),
            RecoveryMethod::ExtInode,
            Confidence::new(ConfidenceLabel::Partial, 55, vec!["test".into()]),
            "ext4",
        );
        candidate.state = EntryState::Deleted;
        candidate.complete = true;
        let (base, session) = setup_with_candidate(candidate);
        let image = base.join("src.img");
        let src = open_test_source(&image);
        let mut header = load_header(&session).unwrap();
        header.source = src.identity();
        save_header_to(&session, &header).unwrap();

        for dry_run in [true, false] {
            let dest = base.join(if dry_run { "dry-out" } else { "out" });
            let header_before = fs::read(session.join(SESSION_FILE)).unwrap();
            if dry_run {
                assert!(!dest.exists());
            } else {
                fs::create_dir_all(&dest).unwrap();
            }
            let mut options = RecoverOptions::new(&dest);
            options.dry_run = dry_run;
            let mut progress = |_p: RecoveryProgress| {};
            let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();
            assert_eq!(summary.considered, 1);
            assert_eq!(summary.attempted, 0);
            assert_eq!(summary.succeeded, 0);
            assert_eq!(summary.failed, 0);
            assert_eq!(summary.skipped, 1);
            assert_eq!(summary.bytes_written, 0);
            assert_eq!(summary.bytes_planned, 0);
            assert_eq!(summary.results.len(), 1);
            let record = &summary.results[0];
            assert_eq!(record.status, RecoveryStatus::Skipped);
            assert!(record.output_path.is_none());
            assert!(record.sha256.is_none());
            assert!(!record.verified);
            if dry_run {
                assert!(!dest.exists());
                assert!(!session.join(RECOVERED_FILE).exists());
                assert_eq!(fs::read(session.join(SESSION_FILE)).unwrap(), header_before);
            } else {
                assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
            }
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn authoritative_zero_length_files_are_planned_and_recovered() {
        for (method, state, filesystem) in [
            (RecoveryMethod::FatDirectory, EntryState::Deleted, "fat32"),
            (RecoveryMethod::ExtInode, EntryState::Live, "ext4"),
        ] {
            let mut candidate = Candidate::new(
                "empty.txt",
                0,
                "txt",
                DataLocation::resident(Vec::new()),
                method,
                Confidence::verified(98, "authoritative zero-length metadata"),
                filesystem,
            );
            candidate.state = state;
            candidate.complete = true;
            let (base, session) = setup_with_candidate(candidate);
            let image = base.join("src.img");
            let src = open_test_source(&image);
            let mut header = load_header(&session).unwrap();
            header.source = src.identity();
            save_header_to(&session, &header).unwrap();

            for dry_run in [true, false] {
                let dest = base.join(if dry_run { "dry-out" } else { "out" });
                if !dry_run {
                    fs::create_dir_all(&dest).unwrap();
                }
                let mut options = RecoverOptions::new(&dest);
                options.dry_run = dry_run;
                let mut progress = |_p: RecoveryProgress| {};
                let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();
                assert_eq!(summary.attempted, 1);
                assert_eq!(summary.skipped, 0);
                assert_eq!(summary.bytes_planned, 0);
                let record = &summary.results[0];
                if dry_run {
                    assert_eq!(summary.succeeded, 0);
                    assert_eq!(record.status, RecoveryStatus::Planned);
                    assert!(!record.verified);
                    assert!(!dest.exists());
                    assert!(!session.join(RECOVERED_FILE).exists());
                } else {
                    assert_eq!(summary.succeeded, 1);
                    assert_eq!(record.status, RecoveryStatus::Recovered);
                    assert!(record.verified);
                    assert_eq!(fs::read(record.output_path.as_ref().unwrap()).unwrap(), b"");
                }
            }
            let _ = fs::remove_dir_all(&base);
        }
    }

    /// A source that flips a shared cancel flag once reads pass a threshold,
    /// simulating the user pressing Cancel while a large file is being copied.
    struct CancellingSource {
        inner: SyntheticVolumeSource<FileSource>,
        flag: Arc<AtomicBool>,
        trigger_at: u64,
    }

    impl ReadOnlySource for CancellingSource {
        fn len(&self) -> u64 {
            self.inner.len()
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            if offset >= self.trigger_at {
                self.flag.store(true, Ordering::Relaxed);
            }
            self.inner.read_at(offset, buf)
        }
        fn identity(&self) -> SourceIdentity {
            self.inner.identity()
        }
    }

    #[test]
    fn cancel_mid_file_leaves_partial_not_failed() {
        use std::sync::atomic::AtomicU64;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "relift-recover-cancel-{}-{serial}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let image = base.join("src.img");
        fs::write(&image, vec![0xABu8; 1024 * 1024]).unwrap();
        let flag = Arc::new(AtomicBool::new(false));
        let src = CancellingSource {
            inner: open_test_source(&image),
            flag: flag.clone(),
            trigger_at: 512 * 1024,
        };
        let session = base.join("session");
        let mut s = Session::create(
            &session,
            src.identity(),
            SessionOptions {
                include_live: false,
                carve: false,
                max_candidates: 10,
                volume_indices: vec![],
                manual_volume: None,
                carve_formats: None,
                dedup: false,
                ..SessionOptions::default()
            },
        )
        .unwrap();
        let mut c = Candidate::new(
            "big.bin",
            1024 * 1024,
            "bin",
            DataLocation::raw(0, 1024 * 1024),
            RecoveryMethod::Carved,
            Confidence::verified(90, "test"),
            "carved",
        );
        c.complete = true;
        CandidateSink::emit(&mut s, c).unwrap();
        s.finish(SessionStatus::Complete).unwrap();

        let dest = base.join("out");
        let mut options = RecoverOptions::new(&dest);
        options.cancelled = flag.clone();
        let mut progress = |_p: RecoveryProgress| {};
        let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();
        assert_eq!(summary.attempted, 1);
        assert_eq!(
            summary.partial, 1,
            "cancelled mid-file must be partial: {summary:?}"
        );
        assert_eq!(summary.failed, 0, "cancelled mid-file must not be failed");
        assert!(
            summary.warnings.iter().any(|w| w.contains("cancelled")),
            "cancel warning expected: {:?}",
            summary.warnings
        );
        let written = fs::metadata(dest.join("big.bin")).unwrap().len();
        assert!(
            written < 1024 * 1024,
            "copy must stop early, wrote {written}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn refuses_mismatched_source() {
        let (base, session) = setup();
        let image = base.join("src.img");
        fs::write(&image, b"different!").unwrap();
        let src = open_test_source(&image);
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();
        let options = RecoverOptions::new(&dest);
        let mut progress = |_p: RecoveryProgress| {};
        let err = run_recovery(&session, &src, &options, &mut progress).unwrap_err();
        assert!(err.to_string().contains("does not match"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn high_confidence_selection_supports_manual_additions_and_exclusions() {
        let (base, session) = setup();
        let mut candidates = load_candidates(&session).unwrap();
        let verified = candidates.remove(0);
        let mut partial = verified.clone();
        partial.id = verified.id + 1;
        partial.confidence = Confidence::new(
            ConfidenceLabel::Partial,
            40,
            vec!["manual selection fixture".into()],
        );

        let mut options = RecoverOptions::new(base.join("out"));
        options.selection_rules = vec![crate::session::CandidateSelectionRule::high_confidence()];
        let compiled = crate::session::compile_selection_rules(&options.selection_rules).unwrap();
        assert!(matches_selection(&options, &compiled, &verified));
        assert!(!matches_selection(&options, &compiled, &partial));

        options.ids = Some(HashSet::from([partial.id]));
        assert!(matches_selection(&options, &compiled, &partial));
        options.excluded_ids.insert(verified.id);
        assert!(!matches_selection(&options, &compiled, &verified));
        assert!(matches_selection(&options, &compiled, &partial));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recovery_applies_global_selection_exclusions_without_materializing_ids() {
        let (base, session) = setup();
        let image = base.join("src.img");
        let src = open_test_source(&image);
        let mut header = load_header(&session).unwrap();
        header.source = src.identity();
        save_header_to(&session, &header).unwrap();

        let dest = base.join("out");
        let mut options = RecoverOptions::new(&dest);
        options.dry_run = true;
        options.selection_rules = vec![crate::session::CandidateSelectionRule::high_confidence()];
        options.excluded_ids.insert(1);
        let mut progress = |_p: RecoveryProgress| {};
        let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();

        assert_eq!(summary.attempted, 0);
        assert_eq!(summary.skipped, 1);
        assert!(!dest.exists());
        assert!(!session.join(RECOVERED_FILE).exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn refuses_recovery_from_a_different_raw_device_with_same_fingerprint() {
        let (base, session) = setup();
        let mut header = load_header(&session).unwrap();
        header.source = SourceIdentity {
            kind: SourceKind::RawDevice,
            path: r"\\.\PhysicalDrive1".into(),
            device_id: Some("disk:1:part:0:type:7".into()),
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 11,
            fingerprint: "same-sampled-content".into(),
        };
        save_header_to(&session, &header).unwrap();

        let other_device = IdentityOnlySource(SourceIdentity {
            kind: SourceKind::RawDevice,
            path: r"\\.\PhysicalDrive2".into(),
            device_id: Some("disk:2:part:0:type:7".into()),
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 11,
            fingerprint: "same-sampled-content".into(),
        });
        let destination = base.join("out");
        let options = RecoverOptions::new(&destination);
        let mut progress = |_p: RecoveryProgress| {};

        let error = run_recovery(&session, &other_device, &options, &mut progress).unwrap_err();

        assert!(matches!(&error, Error::SourceMismatch(_)));
        assert!(error.to_string().contains("device identifier"));
        assert!(!destination.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dry_run_plans_without_writing_or_mutating_the_session() {
        let (base, session) = setup();
        let image = base.join("src.img");
        let src = open_test_source(&image);
        let mut header = load_header(&session).unwrap();
        header.source = src.identity();
        save_header_to(&session, &header).unwrap();
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();

        let mut options = RecoverOptions::new(&dest);
        options.dry_run = true;
        let mut progress = |_p: RecoveryProgress| {};
        let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();

        assert!(summary.dry_run);
        assert_eq!(summary.attempted, 1);
        assert_eq!(summary.succeeded, 0);
        assert_eq!(summary.bytes_written, 0);
        assert_eq!(summary.bytes_planned, 11);
        assert_eq!(summary.results[0].status, RecoveryStatus::Planned);
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
        assert!(!session.join(RECOVERED_FILE).exists());
        assert_eq!(
            load_header(&session).unwrap().status,
            SessionStatus::Complete
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dry_run_refuses_recovery_destination_on_image_source_volume() {
        let (base, session) = setup();
        let image = base.join("src.img");
        let src = FileSource::open(&image).unwrap();
        let mut header = load_header(&session).unwrap();
        header.source = src.identity();
        save_header_to(&session, &header).unwrap();
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();

        let mut options = RecoverOptions::new(&dest);
        options.dry_run = true;
        let mut progress = |_p: RecoveryProgress| {};
        let error = run_recovery(&session, &src, &options, &mut progress).unwrap_err();

        assert!(matches!(error, Error::UnsafeDestination(_)));
        assert!(error.to_string().contains("same storage volume"));
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
        assert!(!session.join(RECOVERED_FILE).exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn map_incomplete_candidates_are_skipped_in_plan_and_write_modes() {
        let (base, session) = setup_raw();
        let src = open_test_source(base.join("src.img"));
        use_current_test_identity(&session, &src);

        for dry_run in [true, false] {
            let dest = base.join(if dry_run { "map-dry-out" } else { "map-out" });
            if !dry_run {
                fs::create_dir_all(&dest).unwrap();
            }
            let mut options = RecoverOptions::new(&dest);
            options.dry_run = dry_run;
            options.recovery_map = Some(mixed_recovery_map());
            let mut progress = |_p: RecoveryProgress| {};
            let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();

            assert_eq!(summary.attempted, 0);
            assert_eq!(summary.skipped, 1);
            assert_eq!(summary.map_incomplete, 1);
            assert_eq!(summary.bytes_planned, 0);
            assert_eq!(summary.results.len(), 1);
            let record = &summary.results[0];
            assert_eq!(record.status, RecoveryStatus::Skipped);
            assert!(!record.verified);
            assert_eq!(record.source_coverage.unwrap().good_bytes, 5);
            assert_eq!(record.source_coverage.unwrap().bad_bytes, 2);
            assert_eq!(record.source_coverage.unwrap().untried_bytes, 4);
            assert!(record.note.as_ref().unwrap().contains("not read"));
            if dry_run {
                assert!(!dest.exists());
                assert!(!session.join(RECOVERED_FILE).exists());
            } else {
                assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
                assert!(session.join(RECOVERED_FILE).exists());
                assert_eq!(
                    load_header(&session).unwrap().status,
                    SessionStatus::RecoveryPartial
                );
            }
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn map_partial_mode_zero_fills_gaps_without_claiming_verification() {
        let (base, session) = setup_raw();
        let src = open_test_source(base.join("src.img"));
        use_current_test_identity(&session, &src);

        let plan_dest = base.join("map-partial-plan");
        let mut plan = RecoverOptions::new(&plan_dest);
        plan.dry_run = true;
        plan.recovery_map = Some(mixed_recovery_map());
        plan.allow_map_partial = true;
        let mut progress = |_p: RecoveryProgress| {};
        let planned = run_recovery(&session, &src, &plan, &mut progress).unwrap();
        assert_eq!(planned.attempted, 1);
        assert_eq!(planned.map_incomplete, 1);
        assert_eq!(planned.bytes_planned, 11);
        assert_eq!(planned.results[0].status, RecoveryStatus::Planned);
        assert!(planned.results[0]
            .note
            .as_ref()
            .unwrap()
            .contains("zero-filled"));
        assert!(!plan_dest.exists());

        let dest = base.join("map-partial-out");
        let mut options = RecoverOptions::new(&dest);
        options.recovery_map = Some(mixed_recovery_map());
        options.allow_map_partial = true;
        let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();
        assert_eq!(summary.attempted, 1);
        assert_eq!(summary.succeeded, 0);
        assert_eq!(summary.partial, 1);
        assert_eq!(summary.map_incomplete, 1);
        assert_eq!(summary.bytes_written, 11);
        let record = &summary.results[0];
        assert_eq!(record.status, RecoveryStatus::Partial);
        assert!(!record.verified);
        assert_eq!(
            fs::read(dest.join("greeting.txt")).unwrap(),
            b"hello\0\0\0\0\0\0"
        );
        assert!(record.note.as_ref().unwrap().contains("zero-filled"));
        assert!(record
            .note
            .as_ref()
            .unwrap()
            .contains("read-back matched only"));
        let log = fs::read_to_string(session.join(RECOVERED_FILE)).unwrap();
        assert!(log.contains("source_coverage"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fully_rescued_map_preserves_normal_verified_recovery() {
        let (base, session) = setup_raw();
        let src = open_test_source(base.join("src.img"));
        use_current_test_identity(&session, &src);
        let mapfile = crate::mapfile::parse_mapfile("0 11 +\n").unwrap();
        let mut options = RecoverOptions::new(base.join("map-good-out"));
        options.recovery_map = Some(RecoveryMap::from_mapfile(&mapfile, 11).unwrap());
        let mut progress = |_p: RecoveryProgress| {};
        let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();

        assert_eq!(summary.succeeded, 1);
        assert_eq!(summary.map_incomplete, 0);
        assert!(summary.results[0].verified);
        assert_eq!(summary.results[0].status, RecoveryStatus::Recovered);
        assert_eq!(
            fs::read(base.join("map-good-out/greeting.txt")).unwrap(),
            b"hello world"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn filter_selects_candidates_for_recovery() {
        let (base, session) = setup();
        let image = base.join("src.img");
        let src = open_test_source(&image);
        let mut header = load_header(&session).unwrap();
        header.source = src.identity();
        save_header_to(&session, &header).unwrap();
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();

        let mut options = RecoverOptions::new(&dest);
        options.dry_run = true;
        options.filter = CandidateFilter::parse("ext:jpg").unwrap().into();
        let mut progress = |_p: RecoveryProgress| {};
        let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();
        assert_eq!(summary.attempted, 0);
        assert_eq!(summary.skipped, 1);
        assert_eq!(summary.bytes_planned, 0);

        let mut options = RecoverOptions::new(&dest);
        options.dry_run = true;
        options.filter = CandidateFilter::parse("ext:txt").unwrap().into();
        let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();
        assert_eq!(summary.attempted, 1);
        assert_eq!(summary.bytes_planned, 11);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn partial_output_is_not_marked_verified_even_when_readback_matches() {
        let mut candidate = Candidate::new(
            "partial.bin",
            11,
            "bin",
            DataLocation::raw(0, 11),
            RecoveryMethod::Carved,
            Confidence::new(
                ConfidenceLabel::Partial,
                40,
                vec!["incomplete extent".into()],
            ),
            "carved",
        );
        candidate.complete = false;
        let (base, session) = setup_with_candidate(candidate);
        let src = open_test_source(base.join("src.img"));
        use_current_test_identity(&session, &src);
        let options = RecoverOptions::new(base.join("out"));
        let mut progress = |_p: RecoveryProgress| {};
        let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();

        assert_eq!(summary.partial, 1);
        assert_eq!(summary.results[0].status, RecoveryStatus::Partial);
        assert!(!summary.results[0].verified);
        assert_eq!(
            fs::read(base.join("out/partial.bin")).unwrap(),
            b"hello world"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn malicious_ntfs_segment_lengths_fail_before_allocation() {
        let unit = crate::candidate::NtfsCompressedUnit {
            segments: vec![crate::candidate::Segment::zero(u64::MAX)],
            stored: 1,
            logical: 128,
        };
        let mut candidate = Candidate::new(
            "hostile-compressed.bin",
            128,
            "bin",
            DataLocation::ntfs_compressed(vec![unit]),
            RecoveryMethod::NtfsMftRuns,
            Confidence::verified(90, "hostile session regression"),
            "ntfs",
        );
        candidate.complete = true;
        let (base, session) = setup_with_candidate(candidate);
        let src = open_test_source(base.join("src.img"));
        use_current_test_identity(&session, &src);
        let options = RecoverOptions::new(base.join("out"));
        let mut progress = |_p: RecoveryProgress| {};
        let summary = run_recovery(&session, &src, &options, &mut progress).unwrap();

        assert_eq!(summary.failed, 1);
        assert!(summary.results[0]
            .note
            .as_deref()
            .unwrap_or_default()
            .contains("declared stored size"));
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn recovery_refuses_an_extracted_member_symlink() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let session = temp.path().join("session");
        let dest = temp.path().join("out");
        let secret = temp.path().join("secret.bin");
        fs::create_dir_all(session.join("embedded")).unwrap();
        fs::create_dir(&dest).unwrap();
        fs::write(&secret, b"secret").unwrap();
        symlink(&secret, session.join("embedded/member.bin")).unwrap();
        let dest = fs::canonicalize(&dest).unwrap();
        let destination_root = DestinationDirectory::open(&dest).unwrap();
        let src = crate::source::BufferSource::new(Vec::new());
        let mut extracted = Candidate::new(
            "extracted.bin",
            6,
            "bin",
            DataLocation::Extracted {
                path: "embedded/member.bin".into(),
                length: 6,
            },
            RecoveryMethod::Carved,
            Confidence::verified(90, "symlink regression"),
            "test",
        );
        extracted.complete = true;

        let record = recover_one(
            &src,
            &session,
            &dest,
            &destination_root,
            &extracted,
            false,
            &AtomicBool::new(false),
            None,
        )
        .unwrap();

        assert_eq!(record.status, RecoveryStatus::Failed);
        assert_eq!(fs::read(&secret).unwrap(), b"secret");
        assert!(!dest.join("extracted.bin").exists());
    }
}
