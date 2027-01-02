//! Scan orchestration: partition table, filesystem probe, metadata recovery and
//! optional validating carving, all streamed into a [`Session`].

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::sleep;
use std::time::Duration;

use crate::candidate::{DataLocation, RecoveryMethod, Segment};
use crate::carve::{scan_volume, CarveOptions, CarveSummary, CustomCarver};
use crate::error::{Error, Result};
use crate::fragmented_carve::FragmentedCarver;
use crate::fs::{probe, scan_metadata, CandidateSink, FsInfo, FsScanOptions, FsSummary, VolumeRef};
use crate::ole_cfs;
use crate::partitions::{read_partition_table, PartitionTable, Volume};
use crate::session::{
    load_candidates, load_header, now_iso, FilesystemReport, ManualVolume, Session, SessionHeader,
    SessionOptions, SessionStatus,
};
use crate::source::{ensure_raw_device_identified, ensure_same_source, ReadOnlySource};

#[derive(Debug, Clone)]
pub struct ScanRequest {
    pub session_dir: PathBuf,
    pub include_live: bool,
    pub carve: bool,
    pub volume_indices: Vec<u32>,
    pub manual_volume: Option<ManualVolume>,
    pub max_candidates: usize,
    pub cancelled: Arc<AtomicBool>,
    /// When true, the scan pauses at the next check point and blocks until
    /// cleared. Set externally (e.g. by the MCP server or a separate process)
    /// to pause a running scan without losing progress.
    pub paused: Arc<AtomicBool>,
    /// Restrict carving to these registered format names; `None` scans all.
    pub carve_formats: Option<Vec<String>>,
    /// User-defined custom carvers compiled from declarative JSON specs.
    pub custom_carvers: Option<Vec<CustomCarver>>,
    /// Continue an interrupted session instead of creating a new one. The
    /// session's recorded options are used; `session_dir` must exist.
    pub resume: bool,
    /// Only carve unallocated (free) space, skipping blocks that the
    /// filesystem's allocation metadata marks as live. Only supported for
    /// FAT/exFAT/NTFS/ext; other filesystems are refused with a clear error.
    pub unallocated: bool,
    /// Skip carved candidates whose content SHA-256 was already emitted.
    pub dedup: bool,
    /// Also emit carved candidates whose structural validator rejected them
    /// but whose magic-byte signature matched (keep-corrupted mode).
    pub keep_corrupted: bool,
    /// Also run brute-force JPEG fragment reassembly: tries every RST
    /// starting number and falls back to a default restart interval when DRI
    /// is absent. Returns Partial-confidence reconstructions.
    pub brute_force: bool,
    /// Use smaller read buffers and tighter reassembly budgets to reduce
    /// memory usage on constrained systems.
    pub low_memory: bool,
    /// Also run the conservative fragmented-carving pass for JPEG, PNG, ZIP,
    /// Ogg, GZIP, MP4, and PDF after signature carving. Opt-in; only
    /// reconstructions with independent structural evidence (complete
    /// contiguous extent, a continuous JPEG restart-marker sequence, PNG
    /// chunk CRC-32s, ZIP entry CRC-32s and central-directory structure, Ogg
    /// page CRC-32s with one serial and consecutive page sequence numbers, a
    /// gzip raw-deflate stream continued to a matching CRC-32/ISIZE trailer,
    /// an ISO-BMFF box chain from a complete ftyp anchor that closes mdat
    /// exactly and passes moov sample-table consistency, or a PDF
    /// startxref/xref chain whose in-use object offsets all resolve inside the
    /// reconstructed bytes) are emitted.
    pub fragmented: bool,
    /// Worker threads used for the signature scan; `0` and `1` are sequential.
    pub jobs: usize,
    /// Container nesting levels descended during carving; `0` disables.
    pub recursive_depth: u32,
    /// Maximum decompressed bytes read from one container when recursing.
    pub embed_max_bytes: u64,
    /// For ext3/ext4, use the jbd2 journal to recover inodes whose extent tree
    /// was zeroed on deletion. Enabled by default; disable with --no-journal.
    pub journal: bool,
    /// ext4magic-style time window for jbd2 journal inode-copy selection, as
    /// Unix epoch seconds. Opt-in; `None` preserves the historical behaviour.
    pub journal_after: Option<u64>,
    pub journal_before: Option<u64>,
    /// For NTFS, also run the "extra found" pass: scan the volume for FILE
    /// records that survive outside the live $MFT extent. Opt-in.
    pub ntfs_extra_found: bool,
    /// Which FAT copy chain recovery may use (FAT12/16/32). Default `Both`.
    pub fat_table: crate::fs::FatTableChoice,
}

impl ScanRequest {
    pub fn new(session_dir: impl Into<PathBuf>) -> Self {
        Self {
            session_dir: session_dir.into(),
            include_live: false,
            carve: false,
            volume_indices: Vec::new(),
            manual_volume: None,
            max_candidates: 1_000_000,
            cancelled: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(AtomicBool::new(false)),
            carve_formats: None,
            custom_carvers: None,
            resume: false,
            unallocated: false,
            dedup: false,
            keep_corrupted: false,
            brute_force: false,
            low_memory: false,
            fragmented: false,
            jobs: 1,
            recursive_depth: 0,
            embed_max_bytes: crate::session::default_embed_max_bytes(),
            journal: true,
            journal_after: None,
            journal_before: None,
            ntfs_extra_found: false,
            fat_table: crate::fs::FatTableChoice::default(),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    /// True when the scan has been paused externally. The scan blocks at
    /// check points until paused is cleared or cancelled is set.
    fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    /// Returns true when either cancelled or paused. When paused, the caller
    /// should sleep briefly and re-check rather than busy-spinning.
    fn is_paused_or_cancelled(&self) -> bool {
        self.is_paused() || self.is_cancelled()
    }
}

#[derive(Debug, Clone)]
pub struct ScanProgress {
    pub phase: &'static str,
    pub done: u64,
    pub total: u64,
}

/// Run a scan and persist it. On error the session header is marked failed when
/// possible, so a partial scan is never mistaken for a complete one.
///
/// With [`ScanRequest::resume`] set, an existing session is revalidated against
/// the source and continued from its last committed volume.
pub fn run_scan(
    src: &dyn ReadOnlySource,
    request: &ScanRequest,
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<SessionHeader> {
    if request.resume {
        resume_scan(src, request, progress)
    } else {
        create_scan(src, request, progress)
    }
}

fn create_scan(
    src: &dyn ReadOnlySource,
    request: &ScanRequest,
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<SessionHeader> {
    let options = SessionOptions {
        include_live: request.include_live,
        carve: request.carve,
        max_candidates: request.max_candidates.max(1),
        volume_indices: request.volume_indices.clone(),
        manual_volume: request.manual_volume,
        carve_formats: request.carve_formats.clone(),
        dedup: request.dedup,
        jobs: request.jobs,
        recursive_depth: request.recursive_depth,
        embed_max_bytes: request.embed_max_bytes,
        unallocated: request.unallocated,
        journal: request.journal,
        journal_after: request.journal_after,
        journal_before: request.journal_before,
        ntfs_extra_found: request.ntfs_extra_found,
        fat_table: request.fat_table,
        fragmented: request.fragmented,
        keep_corrupted: request.keep_corrupted,
        brute_force: request.brute_force,
        low_memory: request.low_memory,
        custom_carvers: request.custom_carvers.clone(),
    };
    let identity = src.identity();
    ensure_raw_device_identified(&identity)?;
    let mut session = Session::create(&request.session_dir, identity, options)?;
    let desc = src.description();
    for w in &desc.warnings {
        session.header_mut().warnings.push(w.clone());
    }
    if !desc.read_only {
        let _ = session.fail("source description reported a writable handle; refusing to scan");
        return Err(Error::invalid("source is not read-only; refusing to scan"));
    }

    finish_scan(src, request, &mut session, progress)
}

fn resume_scan(
    src: &dyn ReadOnlySource,
    request: &ScanRequest,
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<SessionHeader> {
    let header = load_header(&request.session_dir)?;
    ensure_resumable(&header, src)?;
    let current = src.identity();
    let stored = header.options.clone();
    let mut session = Session::resume(&request.session_dir, header, &current)?;

    let recorded_path = session.header().source.path.clone();
    if current.path != recorded_path {
        let message = format!(
            "source path changed from {recorded_path} to {}; pass --source when recovering",
            current.path
        );
        push_warning(&mut session.header_mut().warnings, &message);
    }

    let desc = src.description();
    for w in &desc.warnings {
        push_warning(&mut session.header_mut().warnings, w);
    }
    if !desc.read_only {
        let _ = session.fail("source description reported a writable handle; refusing to resume");
        return Err(Error::invalid(
            "source is not read-only; refusing to resume",
        ));
    }
    session.header_mut().status = SessionStatus::Scanning;
    session.header_mut().finished = None;
    session.header_mut().error = None;
    push_warning(
        &mut session.header_mut().warnings,
        &format!("scan resumed at {}", now_iso()),
    );
    session.save_header()?;

    // Options are taken from the session: the checkpoint describes work that
    // was planned under those options, so silently changing them would make the
    // completed-volume boundaries meaningless.
    let effective = ScanRequest {
        session_dir: request.session_dir.clone(),
        include_live: stored.include_live,
        carve: stored.carve,
        volume_indices: stored.volume_indices.clone(),
        manual_volume: stored.manual_volume,
        max_candidates: stored.max_candidates.max(1),
        cancelled: request.cancelled.clone(),
        carve_formats: stored.carve_formats.clone(),
        custom_carvers: stored.custom_carvers.clone(),
        resume: true,
        unallocated: stored.unallocated,
        dedup: stored.dedup,
        jobs: request.jobs.max(stored.jobs),
        recursive_depth: stored.recursive_depth,
        embed_max_bytes: stored.embed_max_bytes,
        journal: stored.journal,
        journal_after: stored.journal_after,
        journal_before: stored.journal_before,
        ntfs_extra_found: stored.ntfs_extra_found,
        fat_table: stored.fat_table,
        fragmented: stored.fragmented,
        keep_corrupted: stored.keep_corrupted,
        brute_force: stored.brute_force,
        low_memory: stored.low_memory,
        paused: request.paused.clone(),
    };
    finish_scan(src, &effective, &mut session, progress)
}

fn finish_scan(
    src: &dyn ReadOnlySource,
    request: &ScanRequest,
    session: &mut Session,
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<SessionHeader> {
    let outcome = scan_inner(src, request, session, progress);
    match outcome {
        Ok(()) => {
            let status = if request.is_cancelled() {
                SessionStatus::Cancelled
            } else {
                SessionStatus::Complete
            };
            session.finish(status)?;
            Ok(session.header().clone())
        }
        Err(e) => {
            let _ = session.fail(e.to_string());
            Err(e)
        }
    }
}

fn ensure_resumable(header: &SessionHeader, src: &dyn ReadOnlySource) -> Result<()> {
    match header.status {
        SessionStatus::Scanning | SessionStatus::Cancelled | SessionStatus::Failed => {}
        SessionStatus::Complete => {
            return Err(Error::Session(
                "session is already complete; nothing to resume".into(),
            ))
        }
        SessionStatus::Recovering | SessionStatus::Recovered | SessionStatus::RecoveryPartial => {
            return Err(Error::Session(
                "session has entered recovery; scan resume is no longer possible".into(),
            ))
        }
    }
    if header.checkpoint.is_none() {
        return Err(Error::Session(
            "session has no scan checkpoint; start a new scan".into(),
        ));
    }

    ensure_same_source(&header.source, &src.identity())
}

fn scan_inner(
    src: &dyn ReadOnlySource,
    request: &ScanRequest,
    session: &mut Session,
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<()> {
    let total_source = src.len();
    progress(ScanProgress {
        phase: "probe",
        done: 0,
        total: total_source,
    });

    let (table, volumes) = resolve_volumes(src, request)?;
    let completed = validate_checkpoint(session.header(), &volumes)?;
    session.header_mut().partition_table = Some(table);
    let mut volume_reports: Vec<FilesystemReport> = session.header().filesystems.clone();

    for volume in &volumes {
        // Block while paused, unless cancelled. This lets an external caller
        // (e.g. the MCP server) pause a running scan without losing progress.
        while request.is_paused() && !request.is_cancelled() {
            sleep(Duration::from_millis(100));
        }
        if request.is_cancelled() {
            break;
        }
        if completed.contains(&volume.index) {
            continue;
        }
        progress(ScanProgress {
            phase: "metadata",
            done: volume.offset,
            total: total_source,
        });
        let vol_ref = VolumeRef {
            offset: volume.offset,
            length: volume.length,
            label: volume.label.clone(),
        };
        let wrapper = crate::fs::probe_wrapper(src, &vol_ref);
        let mut report = FilesystemReport {
            volume_index: volume.index,
            offset: volume.offset,
            length: volume.length,
            label: volume.label.clone(),
            kind: None,
            wrapper: wrapper.clone(),
            info: None,
            scan: None,
            carving: None,
        };
        let info = if wrapper.is_some() {
            None
        } else {
            probe(src, &vol_ref)
        };
        let mut scan_summary = FsSummary::default();
        if let Some(wrapper) = &wrapper {
            // Encrypted volumes have no plaintext filesystem. Never run metadata
            // recovery or signature carving against ciphertext; report the
            // wrapper and guidance instead.
            let warning = format!(
                "volume {} at offset {:#x} is {}. {}. Metadata recovery and carving were skipped.",
                volume.index, volume.offset, wrapper.detail, wrapper.guidance
            );
            push_warning(&mut session.header_mut().warnings, &warning);
            scan_summary.warnings.push(warning);
        } else if let Some(info) = &info {
            report.kind = Some(info.kind.as_str().to_string());
            report.label = info.label.clone().or(report.label);
            report.info = Some(info.clone());
            for w in &info.warnings {
                push_warning(&mut session.header_mut().warnings, w);
            }
            if info.kind.metadata_supported() {
                let remaining = remaining_candidates(request, session);
                if remaining == 0 {
                    session
                        .header_mut()
                        .warnings
                        .push("candidate limit reached before metadata scan".into());
                    scan_summary.warnings.push("candidate limit reached".into());
                } else {
                    let fs_options = FsScanOptions {
                        include_live: request.include_live,
                        max_candidates: remaining,
                        fat_table: request.fat_table,
                        journal: request.journal,
                        journal_after: request.journal_after,
                        journal_before: request.journal_before,
                        ntfs_extra_found: request.ntfs_extra_found,
                        cancelled: request.cancelled.clone(),
                    };
                    scan_summary = scan_metadata(src, &vol_ref, &fs_options, session)?;
                }
            } else {
                scan_summary.warnings.push(format!(
                    "{} is identified, but its experimental metadata parser is disabled pending real-format conformance validation",
                    info.kind.as_str()
                ));
            }
        } else {
            scan_summary.warnings.push(format!(
                "no known filesystem signature at offset {:#x}; metadata recovery skipped",
                volume.offset
            ));
        }
        for w in &scan_summary.warnings {
            push_warning(&mut session.header_mut().warnings, w);
        }
        report.scan = Some(scan_summary);
        progress(ScanProgress {
            phase: "metadata",
            done: volume.offset.saturating_add(volume.length),
            total: total_source,
        });

        if wrapper.is_none() && request.carve && !request.is_paused_or_cancelled() {
            let remaining = remaining_candidates(request, session);
            if remaining == 0 {
                report.carving = Some(CarveSummary {
                    truncated: true,
                    warnings: vec!["candidate limit reached before carving".into()],
                    ..Default::default()
                });
            } else {
                let mut carve_options = CarveOptions {
                    max_candidates: remaining,
                    min_size: 512,
                    cancelled: request.cancelled.clone(),
                    formats: request.carve_formats.clone(),
                    custom_carvers: request.custom_carvers.clone(),
                    allocation_map: None,
                    block_size: 512,
                    block_offset: volume.offset,
                    dedup: request.dedup,
                    keep_corrupted: request.keep_corrupted,
                    low_memory: request.low_memory,
                    jobs: request.jobs,
                    recursive_depth: request.recursive_depth,
                    embed_max_bytes: request.embed_max_bytes,
                    extract_dir: Some(session.dir().join("embedded")),
                };
                if request.unallocated {
                    let kind = info
                        .as_ref()
                        .map(|i| i.kind)
                        .unwrap_or(crate::fs::FsKind::Unknown);
                    match crate::fs::allocation_bitmap(src, &vol_ref, kind)? {
                        Some((map, block_size, block_offset)) => {
                            carve_options.allocation_map = Some(map);
                            carve_options.block_size = block_size;
                            carve_options.block_offset = block_offset;
                        }
                        None => {
                            return Err(crate::error::Error::Unsupported(format!(
                                "unallocated-space carving is not supported for {kind:?}; use deep carving instead"
                            )));
                        }
                    }
                }
                let mut carve_progress = |done: u64, total: u64| {
                    progress(ScanProgress {
                        phase: "carve",
                        done: volume.offset.saturating_add(done),
                        total: total_source.max(total),
                    });
                };
                let carving =
                    scan_volume(src, &vol_ref, &carve_options, session, &mut carve_progress)?;
                for w in &carving.warnings {
                    push_warning(&mut session.header_mut().warnings, w);
                }
                report.carving = Some(carving);
            }
        }

        if wrapper.is_none() && request.fragmented && !request.is_paused_or_cancelled() {
            if let Err(e) =
                run_fragmented_carving(src, &vol_ref, volume, info.as_ref(), session, request)
            {
                push_warning(
                    &mut session.header_mut().warnings,
                    &format!("fragmented carving skipped: {e}"),
                );
            }
        }

        while request.is_paused() && !request.is_cancelled() {
            sleep(Duration::from_millis(100));
        }
        if request.is_cancelled() {
            // The volume is incomplete: do not publish its report and do not
            // advance the checkpoint. Its candidates remain in the file for a
            // cancelled session, but resume truncates them and scans it again.
            break;
        }
        volume_reports.push(report);
        session.header_mut().filesystems = volume_reports.clone();
        session.record_volume_complete(volume.index)?;
    }

    progress(ScanProgress {
        phase: "done",
        done: total_source,
        total: total_source,
    });
    if request.is_cancelled() {
        push_warning(
            &mut session.header_mut().warnings,
            "scan cancelled by user; results are partial and the interrupted volume will be rescanned on resume",
        );
    }
    Ok(())
}

/// Validate the persisted checkpoint against the freshly resolved volumes.
/// A checkpoint that no longer describes this source is refused rather than
/// silently skipped.
fn validate_checkpoint(header: &SessionHeader, volumes: &[Volume]) -> Result<BTreeSet<u32>> {
    let checkpoint = header.checkpoint.clone().unwrap_or_default();
    let completed: BTreeSet<u32> = checkpoint.completed_volumes.iter().copied().collect();
    for index in &completed {
        let volume = volumes.iter().find(|v| v.index == *index).ok_or_else(|| {
            Error::SourceMismatch(format!(
                "checkpoint records completed volume {index}, but the source has no such volume"
            ))
        })?;
        let report = header
            .filesystems
            .iter()
            .find(|r| r.volume_index == *index)
            .ok_or_else(|| {
                Error::Session(format!(
                    "checkpoint marks volume {index} complete but its report is missing"
                ))
            })?;
        if report.offset != volume.offset || report.length != volume.length {
            return Err(Error::SourceMismatch(format!(
                "volume {index} moved from {:#x}+{:#x} to {:#x}+{:#x}",
                report.offset, report.length, volume.offset, volume.length
            )));
        }
    }
    for report in &header.filesystems {
        if !completed.contains(&report.volume_index) {
            return Err(Error::Session(format!(
                "volume {} has a report but no completed checkpoint",
                report.volume_index
            )));
        }
    }
    Ok(completed)
}

fn remaining_candidates(request: &ScanRequest, session: &Session) -> usize {
    request
        .max_candidates
        .max(1)
        .saturating_sub(session.header().summary.candidates as usize)
}

fn push_warning(warnings: &mut Vec<String>, message: &str) {
    if warnings.len() >= 128 || warnings.iter().any(|w| w == message) {
        return;
    }
    warnings.push(message.to_string());
}

fn resolve_volumes(
    src: &dyn ReadOnlySource,
    request: &ScanRequest,
) -> Result<(PartitionTable, Vec<Volume>)> {
    if let Some(manual) = request.manual_volume {
        if manual.length == 0 {
            return Err(Error::invalid(
                "manual volume length must be greater than zero",
            ));
        }
        if manual
            .offset
            .checked_add(manual.length)
            .map(|end| end > src.len())
            .unwrap_or(true)
        {
            return Err(Error::invalid(format!(
                "manual volume {:#x}..+{:#x} lies outside the source length {:#x}",
                manual.offset,
                manual.length,
                src.len()
            )));
        }
        let volume = Volume {
            index: 0,
            offset: manual.offset,
            length: manual.length,
            scheme: crate::partitions::PartitionScheme::None,
            type_hint: "manual range".into(),
            label: None,
            filesystem: None,
            bootable: false,
            partition_type: None,
            partition_guid: None,
        };
        return Ok((PartitionTable::none(), vec![volume]));
    }

    let table = read_partition_table(src)?;
    let mut volumes = table.volumes.clone();
    if volumes.is_empty() {
        volumes.push(Volume {
            index: 0,
            offset: 0,
            length: src.len(),
            scheme: crate::partitions::PartitionScheme::None,
            type_hint: "whole source".into(),
            label: None,
            filesystem: None,
            bootable: false,
            partition_type: None,
            partition_guid: None,
        });
    }
    if !request.volume_indices.is_empty() {
        let mut selected = Vec::new();
        for idx in &request.volume_indices {
            let found = volumes
                .iter()
                .find(|v| v.index == *idx)
                .ok_or_else(|| Error::invalid(format!("volume {idx} does not exist")))?;
            selected.push(found.clone());
        }
        volumes = selected;
    }
    Ok((table, volumes))
}

/// Run the conservative fragmented-carving pass for one volume.
///
/// Collects the JPEG/MP4 headers carved during signature carving, derives the
/// unallocated (free) byte ranges from the filesystem allocation bitmap, and
/// asks the fragmented carver for evidence-based reconstructions. JPEG, PNG,
/// ZIP, Ogg, GZIP, MP4, and PDF fragments are also seeded directly from free
/// space so restart-marker, chunk-CRC, entry-CRC/central-directory,
/// page-CRC/serial, streaming-deflate/CRC-32/ISIZE, ISO-BMFF box-chain, and
/// startxref/xref-chain reconstructions that never produce a contiguous
/// candidate are found. Work is bounded and fails closed: it never stitches
/// unrelated free-space markers into a file. New candidates are emitted
/// directly into the session.
fn run_fragmented_carving(
    src: &dyn ReadOnlySource,
    vol_ref: &VolumeRef,
    volume: &Volume,
    info: Option<&FsInfo>,
    session: &mut Session,
    request: &ScanRequest,
) -> Result<()> {
    // Flush so candidates carved this volume are durable before we read them
    // back as fragment seeds.
    session.flush()?;
    let candidates = load_candidates(&request.session_dir)?;

    let vol_start = volume.offset;
    let vol_end = volume.offset.saturating_add(volume.length);

    // Collect carved JPEG/MP4 headers within this volume as fragment seeds.
    let mut headers: Vec<(u64, String)> = Vec::new();
    for cand in &candidates {
        if cand.method != RecoveryMethod::Carved {
            continue;
        }
        // The registry emits `jpg`; accept the legacy `jpeg` alias too so an
        // older session or external producer is not silently ignored.
        if cand.format != "jpg" && cand.format != "jpeg" && cand.format != "mp4" {
            continue;
        }
        let offset = match &cand.data {
            DataLocation::Raw { offset, .. } => *offset,
            _ => continue,
        };
        if offset < vol_start || offset >= vol_end {
            continue;
        }
        headers.push((offset, cand.format.clone()));
    }
    headers.sort_unstable();
    headers.dedup();

    // Derive unallocated search ranges from the allocation bitmap where the
    // filesystem supports it; otherwise search the whole volume range.
    let unallocated_ranges: Vec<(u64, u64)> = match info {
        Some(info) => match crate::fs::allocation_bitmap(src, vol_ref, info.kind)? {
            Some((bitmap, block_size, block_offset)) => {
                bitmap_free_ranges(&bitmap, block_size, block_offset, vol_start, vol_end)
            }
            None => vec![(vol_start, vol_end)],
        },
        None => vec![(vol_start, vol_end)],
    };

    let carver = FragmentedCarver::new();
    let mut results = carver.carve_fragmented(src, &headers, &unallocated_ranges)?;
    // JPEG headers without a contiguous EOI never become primary candidates,
    // so seed the restart-marker reassembler directly from free space. Only
    // EOI-terminated, RST-proven reconstructions come back.
    results.extend(carver.carve_fragmented_jpegs(
        src,
        &unallocated_ranges,
        crate::fragmented_carve::MAX_REASSEMBLY_TOTAL,
        request.brute_force,
    )?);
    // PNG headers are cut mid-chunk by fragmentation and fail the contiguous
    // validator, so seed the chunk-CRC reassembler directly from free space.
    results.extend(carver.carve_fragmented_pngs(
        src,
        &unallocated_ranges,
        crate::fragmented_carve::MAX_REASSEMBLY_TOTAL,
    )?);
    // ZIP entries fragmented across free ranges cannot pass the contiguous
    // validator, so seed the entry-CRC/central-directory reassembler directly.
    results.extend(carver.carve_fragmented_zips(
        src,
        &unallocated_ranges,
        crate::fragmented_carve::MAX_REASSEMBLY_TOTAL,
    )?);
    // Ogg streams split across free ranges fail the contiguous validator, so
    // seed the page-CRC/serial/sequence reassembler directly from free space.
    results.extend(carver.carve_fragmented_oggs(
        src,
        &unallocated_ranges,
        crate::fragmented_carve::MAX_REASSEMBLY_TOTAL,
    )?);
    // Gzip members split across free ranges fail the contiguous validator, so
    // seed the streaming-deflate/CRC-32/ISIZE reassembler directly from free
    // space.
    results.extend(carver.carve_fragmented_gzips(
        src,
        &unallocated_ranges,
        crate::fragmented_carve::MAX_REASSEMBLY_TOTAL,
    )?);
    // MP4/ISO-BMFF files split across free ranges fail the contiguous
    // validator, so seed the box-sequence reassembler directly from free
    // space. Only ftyp-anchored chains that close mdat exactly, end at a
    // top-level box boundary, and pass moov sample-table consistency come
    // back.
    results.extend(carver.carve_fragmented_mp4s(
        src,
        &unallocated_ranges,
        crate::fragmented_carve::MAX_REASSEMBLY_TOTAL,
    )?);
    // PDF files split across free ranges fail the contiguous validator, so
    // seed the startxref/xref-chain reassembler directly from free space. Only
    // reconstructions whose assembled bytes re-validate as a complete PDF with
    // every in-use object header matching its xref offset come back.
    results.extend(carver.carve_fragmented_pdfs(
        src,
        &unallocated_ranges,
        crate::fragmented_carve::MAX_REASSEMBLY_TOTAL,
    )?);

    // Fragment graph based carving for HEIC/AVIF, OOXML (DOCX/XLSX/PPTX), and 7z.
    // These formats use structural evidence (iloc extents, ZIP CRC-32s, 7z folder
    // CRCs) to chain fragments across free ranges with validator-gated evidence.
    results.extend(carver.carve_fragmented_graph(
        src,
        &unallocated_ranges,
        crate::fragmented_carve::MAX_REASSEMBLY_TOTAL,
    )?);

    let mut emitted = 0u64;
    let budget = remaining_candidates(request, session) as u64;
    let mut next_id = 0;
    let converted = carver.to_candidates(&results, vol_ref, &mut next_id);
    for candidate in converted {
        if emitted >= budget {
            break;
        }
        // A complete contiguous result was already emitted by the primary
        // carver. Do not create a second candidate with a different name.
        let duplicate = candidates.iter().any(|existing| {
            if existing.format != candidate.format {
                return false;
            }
            match (&existing.data, &candidate.data) {
                (DataLocation::Raw { offset, length }, DataLocation::Segments { segments })
                    if segments.len() == 1 =>
                {
                    match segments[0] {
                        Segment::Data {
                            offset: fragment_offset,
                            length: fragment_length,
                        } => fragment_offset == *offset && fragment_length == *length,
                        Segment::Zero { .. } => false,
                    }
                }
                _ => false,
            }
        });
        if duplicate {
            continue;
        }
        session.emit(candidate)?;
        emitted += 1;
    }

    // OLE compound-file stream-level extraction: look inside OLE/doc/xls/ppt
    // containers carved during signature carving and extract each named stream
    // (WordDocument, Workbook, PowerPoint Document, …) as its own candidate,
    // with the container's offset as provenance. Fail closed: a malformed or
    // inconsistent CFBF falls back to the generic container candidate already
    // emitted by the primary carver.
    if request.carve {
        let mut ole_offsets: Vec<(u64, String)> = Vec::new();
        for cand in &candidates {
            if cand.method != RecoveryMethod::Carved {
                continue;
            }
            if !matches!(cand.format.as_str(), "doc" | "xls" | "ppt" | "ole") {
                continue;
            }
            let offset = match &cand.data {
                DataLocation::Raw { offset, .. } => *offset,
                _ => continue,
            };
            if offset < vol_start || offset >= vol_end {
                continue;
            }
            ole_offsets.push((offset, cand.format.clone()));
        }
        ole_offsets.sort_unstable();
        ole_offsets.dedup();

        let mut next_id = 0u64;
        for (offset, format) in &ole_offsets {
            match ole_cfs::extract_ole_streams(src, volume.offset, *offset) {
                Ok(streams) if !streams.is_empty() => {
                    let stream_candidates = ole_cfs::streams_to_candidates(
                        &streams,
                        format,
                        vol_ref,
                        &mut next_id,
                        *offset,
                    );
                    for candidate in stream_candidates {
                        if emitted >= budget {
                            break;
                        }
                        session.emit(candidate)?;
                        emitted += 1;
                    }
                }
                _ => continue,
            }
            if emitted >= budget {
                break;
            }
        }
    }

    Ok(())
}

/// Convert an allocation bitmap into a list of free (unallocated) byte ranges
/// clipped to `[volume_start, volume_end)`. Bit `i` of the bitmap is block
/// `i` (LSB-first within each byte, matching `allocation_bitmap` and
/// `range_is_unallocated`); each block covers `block_size` bytes starting at
/// `block_offset`. A clear bit means free.
fn bitmap_free_ranges(
    bitmap: &[u8],
    block_size: u64,
    block_offset: u64,
    volume_start: u64,
    volume_end: u64,
) -> Vec<(u64, u64)> {
    let block_size = block_size.max(1);
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut in_free = false;
    let mut free_start = 0u64;
    let block_count = bitmap.len() as u64 * 8;
    for block in 0..block_count {
        let allocated = (bitmap[(block / 8) as usize] >> (block % 8)) & 1 == 1;
        let block_start = block_offset.saturating_add(block * block_size);
        if block_start >= volume_end {
            break;
        }
        if !allocated && !in_free {
            in_free = true;
            free_start = block_start.max(volume_start);
        } else if allocated && in_free {
            in_free = false;
            // The free run ends where the allocated block begins.
            let range_end = block_start.min(volume_end);
            if range_end > free_start {
                ranges.push((free_start, range_end));
            }
        }
    }
    if in_free {
        let range_end = volume_end;
        if range_end > free_start {
            ranges.push((free_start, range_end));
        }
    }
    ranges
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{load_header, SessionStatus};
    use crate::source::{FileSource, SyntheticVolumeSource};
    use relift_testkit::{exfat_image, ext4_image, fat32_image, ntfs_image};
    use std::path::Path;

    fn open_test_source(path: impl AsRef<Path>) -> SyntheticVolumeSource<FileSource> {
        SyntheticVolumeSource::new(FileSource::open(path).unwrap())
    }

    #[test]
    fn scans_fat32_fixture_into_a_session() {
        let dir = std::env::temp_dir().join(format!("relift-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let image_path = dir.join("fat32.img");
        let fixture = fat32_image();
        std::fs::write(&image_path, fixture.image()).unwrap();
        let src = open_test_source(&image_path);
        let session_dir = dir.join("session");
        let request = ScanRequest::new(&session_dir);
        let mut progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut progress).unwrap();
        assert_eq!(header.status, SessionStatus::Complete);
        assert_eq!(header.filesystems.len(), 1);
        assert!(header.summary.deleted >= 1);
        let loaded = load_header(&session_dir).unwrap();
        assert_eq!(loaded.summary.candidates, header.summary.candidates);
        let candidates = crate::session::load_candidates(&session_dir).unwrap();
        assert!(
            candidates.iter().any(|c| c.name == fixture.deleted_name),
            "wanted {:?}, got {:?}",
            fixture.deleted_name,
            candidates
                .iter()
                .map(|c| (&c.name, &c.method, &c.data))
                .collect::<Vec<_>>()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scans_exfat_fixture_into_a_session() {
        let dir = std::env::temp_dir().join(format!("relift-scan-exfat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let image_path = dir.join("exfat.img");
        let fixture = exfat_image();
        std::fs::write(&image_path, fixture.image()).unwrap();
        let src = open_test_source(&image_path);
        let session_dir = dir.join("session");
        let request = ScanRequest::new(&session_dir);
        let mut progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut progress).unwrap();
        assert_eq!(header.status, SessionStatus::Complete);
        assert_eq!(header.filesystems.len(), 1);
        assert_eq!(
            header.filesystems[0].scan.as_ref().unwrap().kind,
            Some(crate::fs::FsKind::ExFat)
        );
        let candidates = crate::session::load_candidates(&session_dir).unwrap();
        assert!(
            header.summary.deleted >= 3,
            "deleted {}, candidates {:?}, warnings {:?}",
            header.summary.deleted,
            candidates.iter().map(|c| &c.name).collect::<Vec<_>>(),
            header
                .filesystems
                .first()
                .and_then(|f| f.scan.as_ref())
                .map(|s| &s.warnings)
        );
        assert!(
            candidates.iter().any(|c| c.name == fixture.deleted_name),
            "wanted {:?}, got {:?}",
            fixture.deleted_name,
            candidates.iter().map(|c| &c.name).collect::<Vec<_>>()
        );
        assert!(candidates
            .iter()
            .any(|c| c.name == "holiday photo 2024.jpg"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scans_ntfs_fixture_into_a_session() {
        let dir = std::env::temp_dir().join(format!("relift-scan-ntfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let image_path = dir.join("ntfs.img");
        let fixture = ntfs_image();
        std::fs::write(&image_path, fixture.image()).unwrap();
        let src = open_test_source(&image_path);
        let session_dir = dir.join("session");
        let request = ScanRequest::new(&session_dir);
        let mut progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut progress).unwrap();
        assert_eq!(header.status, SessionStatus::Complete);
        let candidates = crate::session::load_candidates(&session_dir).unwrap();
        assert!(
            candidates.iter().any(|c| c.name == fixture.deleted_name),
            "wanted {:?}, got {:?}, warnings {:?}",
            fixture.deleted_name,
            candidates
                .iter()
                .map(|c| (&c.name, &c.path))
                .collect::<Vec<_>>(),
            header
                .filesystems
                .first()
                .and_then(|f| f.scan.as_ref())
                .map(|s| &s.warnings)
        );
        assert!(candidates
            .iter()
            .any(|c| c.name == "photo.jpg" && c.path == "docs"));
        assert!(candidates
            .iter()
            .any(|c| c.name == "hidden.txt" && c.path == "old dir"));
        assert!(candidates.iter().any(|c| c.name == "sparse.bin"));
        assert!(candidates.iter().any(|c| c.name == "no-content.bin"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scans_ext4_fixture_into_a_session() {
        let dir = std::env::temp_dir().join(format!("relift-scan-ext4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let image_path = dir.join("ext4.img");
        let fixture = ext4_image();
        std::fs::write(&image_path, fixture.image()).unwrap();
        let src = open_test_source(&image_path);
        let session_dir = dir.join("session");
        let request = ScanRequest::new(&session_dir);
        let mut progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut progress).unwrap();
        assert_eq!(header.status, SessionStatus::Complete);
        assert_eq!(
            header.filesystems[0].scan.as_ref().unwrap().kind,
            Some(crate::fs::FsKind::Ext4)
        );
        let candidates = crate::session::load_candidates(&session_dir).unwrap();
        let names: Vec<(&str, &str)> = candidates
            .iter()
            .map(|c| (c.name.as_str(), c.path.as_str()))
            .collect();
        assert!(
            candidates.iter().any(|c| c.name == fixture.deleted_name),
            "wanted {:?}, got {:?}, warnings {:?}",
            fixture.deleted_name,
            names,
            header
                .filesystems
                .first()
                .and_then(|f| f.scan.as_ref())
                .map(|s| &s.warnings)
        );
        assert!(candidates
            .iter()
            .any(|c| c.name == "holiday photo 2024.jpg"));
        assert!(candidates
            .iter()
            .any(|c| c.name == "deleted_notes.txt" && c.path == "docs"));
        assert!(candidates
            .iter()
            .any(|c| c.name == "old.txt" && c.path == "old dir"));
        assert!(candidates.iter().any(|c| c.name == "inode_20"));
        assert!(candidates
            .iter()
            .any(|c| c.name == "indirect.bin" && c.has_content()));
        assert!(!candidates.iter().any(|c| c.name == fixture.live_name));

        let sparse = candidates
            .iter()
            .find(|c| c.name == "sparse.bin")
            .expect("sparse.bin");
        let crate::candidate::DataLocation::Segments { segments } = &sparse.data else {
            panic!("sparse.bin should use segments: {:?}", sparse.data);
        };
        assert_eq!(segments.len(), 3, "{segments:?}");
        assert!(matches!(
            segments[1],
            crate::candidate::Segment::Zero { length: 1024 }
        ));

        let unwritten = candidates
            .iter()
            .find(|c| c.name == "unwritten.bin")
            .expect("unwritten.bin");
        let crate::candidate::DataLocation::Segments { segments } = &unwritten.data else {
            panic!("unwritten.bin should use segments: {:?}", unwritten.data);
        };
        assert_eq!(segments.len(), 1);
        assert!(matches!(
            segments[0],
            crate::candidate::Segment::Zero { length: 1024 }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("relift-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_image(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn signature(candidate: &crate::candidate::Candidate) -> String {
        let mut value = serde_json::to_value(candidate).unwrap();
        if let Some(object) = value.as_object_mut() {
            object.remove("id");
        }
        value.to_string()
    }

    fn assert_same_candidates(
        fresh: &[crate::candidate::Candidate],
        resumed: &[crate::candidate::Candidate],
    ) {
        assert_eq!(resumed.len(), fresh.len());
        let mut a: Vec<String> = fresh.iter().map(signature).collect();
        let mut b: Vec<String> = resumed.iter().map(signature).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b);
        let ids: Vec<u64> = resumed.iter().map(|c| c.id).collect();
        assert_eq!(
            ids,
            (1..=resumed.len() as u64).collect::<Vec<_>>(),
            "candidate IDs must be dense after truncation and re-emission"
        );
    }

    #[test]
    fn resume_after_cancelled_carve_matches_uninterrupted_scan() {
        let dir = temp_dir("resume-carve");
        let fixture = fat32_image();
        let image = write_image(&dir, "fat32.img", fixture.image());
        let src = open_test_source(&image);

        let fresh_dir = dir.join("fresh");
        let mut fresh_req = ScanRequest::new(&fresh_dir);
        fresh_req.carve = true;
        let mut noop = |_p: ScanProgress| {};
        let fresh = run_scan(&src, &fresh_req, &mut noop).unwrap();
        assert_eq!(fresh.status, SessionStatus::Complete);
        let fresh_candidates = crate::session::load_candidates(&fresh_dir).unwrap();

        let interrupted_dir = dir.join("interrupted");
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut req = ScanRequest::new(&interrupted_dir);
        req.carve = true;
        req.cancelled = cancelled.clone();
        let mut saw_carve = false;
        let mut progress = |p: ScanProgress| {
            if p.phase == "carve" {
                saw_carve = true;
                if p.done >= 8 * 1024 * 1024 {
                    cancelled.store(true, Ordering::Relaxed);
                }
            }
        };
        let interrupted = run_scan(&src, &req, &mut progress).unwrap();
        assert!(saw_carve, "the test must interrupt during carving");
        assert_eq!(interrupted.status, SessionStatus::Cancelled);
        let checkpoint = interrupted.checkpoint.as_ref().unwrap();
        assert!(
            checkpoint.completed_volumes.is_empty(),
            "a partially carved volume must not be committed: {checkpoint:?}"
        );
        let partial = crate::session::load_candidates(&interrupted_dir).unwrap();
        assert!(
            !partial.is_empty(),
            "metadata candidates were streamed before the interruption"
        );

        let mut resume_req = ScanRequest::new(&interrupted_dir);
        resume_req.resume = true;
        let mut phases = Vec::new();
        let mut progress = |p: ScanProgress| phases.push(p.phase);
        let resumed = run_scan(&src, &resume_req, &mut progress).unwrap();
        assert_eq!(resumed.status, SessionStatus::Complete);
        assert!(
            phases.contains(&"carve"),
            "the uncommitted volume must be rescanned including carving: {phases:?}"
        );

        let resumed_candidates = crate::session::load_candidates(&interrupted_dir).unwrap();
        assert_same_candidates(&fresh_candidates, &resumed_candidates);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two independent exFAT volumes in an MBR. Returns the image and the byte
    /// offset of the second volume.
    fn two_volume_exfat_image() -> (Vec<u8>, u64) {
        let first = exfat_image();
        let second = exfat_image();
        let sectors = (first.image().len() / 512) as u32;
        let start_lbas = [2048u32, 8192u32];
        let total = (start_lbas[1] as u64 + sectors as u64) * 512;
        let mut disk = vec![0u8; total as usize];
        disk[510] = 0x55;
        disk[511] = 0xAA;
        for (i, start) in start_lbas.iter().enumerate() {
            let entry = 446 + i * 16;
            disk[entry + 4] = 0x07;
            disk[entry + 8..entry + 12].copy_from_slice(&start.to_le_bytes());
            disk[entry + 12..entry + 16].copy_from_slice(&sectors.to_le_bytes());
        }
        for (start, fixture) in start_lbas.iter().zip([&first, &second]) {
            let offset = *start as usize * 512;
            disk[offset..offset + fixture.image().len()].copy_from_slice(fixture.image());
        }
        (disk, start_lbas[1] as u64 * 512)
    }

    #[test]
    fn resume_skips_volumes_already_committed() {
        let dir = temp_dir("resume-volumes");
        let (disk, second_start) = two_volume_exfat_image();
        let image = write_image(&dir, "disk.img", &disk);
        let src = open_test_source(&image);

        let fresh_dir = dir.join("fresh");
        let mut noop = |_p: ScanProgress| {};
        let fresh = run_scan(&src, &ScanRequest::new(&fresh_dir), &mut noop).unwrap();
        assert_eq!(fresh.status, SessionStatus::Complete);
        assert_eq!(fresh.filesystems.len(), 2);
        let fresh_candidates = crate::session::load_candidates(&fresh_dir).unwrap();
        assert!(fresh_candidates.len() > 1);

        let interrupted_dir = dir.join("interrupted");
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut req = ScanRequest::new(&interrupted_dir);
        req.cancelled = cancelled.clone();
        let mut progress = |p: ScanProgress| {
            if p.phase == "metadata" && p.done == second_start {
                cancelled.store(true, Ordering::Relaxed);
            }
        };
        let interrupted = run_scan(&src, &req, &mut progress).unwrap();
        assert_eq!(interrupted.status, SessionStatus::Cancelled);
        assert_eq!(
            interrupted.checkpoint.as_ref().unwrap().completed_volumes,
            vec![0]
        );
        assert_eq!(interrupted.filesystems.len(), 1);
        assert_eq!(interrupted.filesystems[0].volume_index, 0);

        let mut resume_req = ScanRequest::new(&interrupted_dir);
        resume_req.resume = true;
        let mut noop = |_p: ScanProgress| {};
        let resumed = run_scan(&src, &resume_req, &mut noop).unwrap();
        assert_eq!(resumed.status, SessionStatus::Complete);
        assert_eq!(
            resumed.filesystems.len(),
            2,
            "resume must not append a duplicate report for volume 0"
        );

        let resumed_candidates = crate::session::load_candidates(&interrupted_dir).unwrap();
        // Duplicating volume 0 would show up as extra candidates.
        assert_same_candidates(&fresh_candidates, &resumed_candidates);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resume_refuses_a_different_source() {
        let dir = temp_dir("resume-mismatch");
        let fixture = exfat_image();
        let image = write_image(&dir, "original.img", fixture.image());
        let src = open_test_source(&image);

        let session_dir = dir.join("session");
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut req = ScanRequest::new(&session_dir);
        req.cancelled = cancelled.clone();
        let mut progress = |p: ScanProgress| {
            if p.phase == "metadata" {
                cancelled.store(true, Ordering::Relaxed);
            }
        };
        let interrupted = run_scan(&src, &req, &mut progress).unwrap();
        assert_eq!(interrupted.status, SessionStatus::Cancelled);

        let mut other = fixture.image().to_vec();
        other[0x100] ^= 0xFF;
        let other_path = write_image(&dir, "other.img", &other);
        let other_src = open_test_source(&other_path);

        let mut resume_req = ScanRequest::new(&session_dir);
        resume_req.resume = true;
        let mut noop = |_p: ScanProgress| {};
        let error = run_scan(&other_src, &resume_req, &mut noop).unwrap_err();
        assert!(
            matches!(error, Error::SourceMismatch(_)),
            "expected a source mismatch, got {error}"
        );

        let header = load_header(&session_dir).unwrap();
        assert_eq!(header.status, SessionStatus::Cancelled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resume_refuses_a_completed_session() {
        let dir = temp_dir("resume-complete");
        let fixture = exfat_image();
        let image = write_image(&dir, "exfat.img", fixture.image());
        let src = open_test_source(&image);
        let session_dir = dir.join("session");
        let mut noop = |_p: ScanProgress| {};
        let header = run_scan(&src, &ScanRequest::new(&session_dir), &mut noop).unwrap();
        assert_eq!(header.status, SessionStatus::Complete);

        let mut req = ScanRequest::new(&session_dir);
        req.resume = true;
        let error = run_scan(&src, &req, &mut noop).unwrap_err();
        assert!(error.to_string().contains("already complete"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resume_refuses_a_session_without_a_checkpoint() {
        let dir = temp_dir("resume-no-checkpoint");
        let fixture = exfat_image();
        let image = write_image(&dir, "exfat.img", fixture.image());
        let src = open_test_source(&image);
        let session_dir = dir.join("session");
        let mut noop = |_p: ScanProgress| {};
        run_scan(&src, &ScanRequest::new(&session_dir), &mut noop).unwrap();

        let mut header = load_header(&session_dir).unwrap();
        header.status = SessionStatus::Cancelled;
        header.finished = None;
        header.checkpoint = None;
        crate::session::save_header_to(&session_dir, &header).unwrap();

        let mut req = ScanRequest::new(&session_dir);
        req.resume = true;
        let error = run_scan(&src, &req, &mut noop).unwrap_err();
        assert!(error.to_string().contains("no scan checkpoint"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Build a small restart-marker JPEG (DRI present) split into two
    /// fragments at an RST boundary, returned with its logical bytes.
    fn rst_jpeg_two_fragments() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        fn seg(m: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![0xFF, m];
            out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend_from_slice(&seg(0xDD, &1u16.to_be_bytes())); // DRI = 1
        let mut sof = vec![8u8];
        sof.extend_from_slice(&16u16.to_be_bytes());
        sof.extend_from_slice(&16u16.to_be_bytes());
        sof.extend_from_slice(&[1, 1, 0x11, 0]);
        jpeg.extend_from_slice(&seg(0xC0, &sof)); // SOF0
        jpeg.extend_from_slice(&seg(0xC4, &[0u8; 25])); // DHT
        jpeg.extend_from_slice(&seg(0xDA, &[1, 1, 0, 0, 63, 0])); // SOS
        jpeg.extend_from_slice(&[0xFF, 0xD0]); // RST0
        jpeg.extend_from_slice(&[0x10u8; 600]);
        jpeg.extend_from_slice(&[0xFF, 0xD1]); // RST1
        let split = jpeg.len(); // fragment boundary right after RST1
        jpeg.extend_from_slice(&[0x11u8; 600]);
        jpeg.extend_from_slice(&[0xFF, 0xD2]); // RST2
        jpeg.extend_from_slice(&[0x12u8; 600]);
        jpeg.extend_from_slice(&[0xFF, 0xD9]); // EOI
        let frag1 = jpeg[..split].to_vec();
        let frag2 = jpeg[split..].to_vec();
        (jpeg, frag1, frag2)
    }

    #[test]
    fn fragmented_pass_emits_rst_proven_jpeg_in_free_ranges() {
        let dir = std::env::temp_dir().join(format!("relift-scan-frag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = fat32_image();
        let mut image = fixture.image().to_vec();
        let len = image.len() as u64;
        let image_path = dir.join("fat32.img");
        std::fs::write(&image_path, &image).unwrap();
        let src = open_test_source(&image_path);
        let vol = VolumeRef::new(0, len);
        let (bitmap, block_size, block_offset) =
            crate::fs::allocation_bitmap(&src, &vol, crate::fs::FsKind::Fat32)
                .unwrap()
                .expect("fat32 fixture must expose an allocation bitmap");
        let ranges = bitmap_free_ranges(&bitmap, block_size, block_offset, 0, len);
        let usable: Vec<(u64, u64)> = ranges.into_iter().filter(|&(s, e)| e - s >= 1400).collect();
        assert!(
            usable.len() >= 2,
            "fixture needs two free ranges of >=1400 bytes for this test"
        );
        let (_jpeg, frag1, frag2) = rst_jpeg_two_fragments();
        // place each fragment at the start of its own free range
        let (a_start, a_end) = usable[0];
        let (b_start, b_end) = usable[1];
        assert!(a_end - a_start >= frag1.len() as u64);
        assert!(b_end - b_start >= frag2.len() as u64);
        image[a_start as usize..a_start as usize + frag1.len()].copy_from_slice(&frag1);
        image[b_start as usize..b_start as usize + frag2.len()].copy_from_slice(&frag2);
        std::fs::write(&image_path, &image).unwrap();

        let src = open_test_source(&image_path);
        let session_dir = dir.join("session");
        let mut request = ScanRequest::new(&session_dir);
        request.carve = true;
        request.fragmented = true;
        let mut progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut progress).unwrap();
        assert_eq!(header.status, SessionStatus::Complete);
        let candidates = crate::session::load_candidates(&session_dir).unwrap();
        let frag = candidates
            .iter()
            .find(|c| c.name.starts_with("fragmented_jpg_"))
            .unwrap_or_else(|| {
                panic!(
                    "expected a fragmented_jpg_* candidate; got {:?}",
                    candidates
                        .iter()
                        .map(|c| (&c.name, &c.format))
                        .collect::<Vec<_>>()
                )
            });
        assert_eq!(frag.format, "jpg");
        assert_eq!(
            frag.confidence.label,
            crate::candidate::ConfidenceLabel::Likely
        );
        match &frag.data {
            DataLocation::Segments { segments } => {
                assert!(
                    segments.len() >= 2,
                    "expected multiple segments: {segments:?}"
                );
            }
            other => panic!("expected segments, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Build a structurally valid PNG and split it mid-IDAT payload into two
    /// fragments, returned with the original bytes.
    fn png_two_fragments() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        fn chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = (payload.len() as u32).to_be_bytes().to_vec();
            out.extend_from_slice(kind);
            out.extend_from_slice(payload);
            let mut checked = kind.to_vec();
            checked.extend_from_slice(payload);
            out.extend_from_slice(&crc32fast::hash(&checked).to_be_bytes());
            out
        }
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        let idat: Vec<u8> = (0..600).map(|i| (i % 251) as u8).collect();
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&chunk(b"IHDR", &ihdr));
        png.extend_from_slice(&chunk(b"IDAT", &idat));
        png.extend_from_slice(&chunk(b"IEND", &[]));
        let split = 8 + 25 + 8 + 200;
        let frag1 = png[..split].to_vec();
        let frag2 = png[split..].to_vec();
        (png, frag1, frag2)
    }

    #[test]
    fn fragmented_pass_emits_png_chunk_crc_candidate_in_free_ranges() {
        let dir = std::env::temp_dir().join(format!("relift-scan-frag-png-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = fat32_image();
        let mut image = fixture.image().to_vec();
        let len = image.len() as u64;
        let image_path = dir.join("fat32.img");
        std::fs::write(&image_path, &image).unwrap();
        let src = open_test_source(&image_path);
        let vol = VolumeRef::new(0, len);
        let (bitmap, block_size, block_offset) =
            crate::fs::allocation_bitmap(&src, &vol, crate::fs::FsKind::Fat32)
                .unwrap()
                .expect("fat32 fixture must expose an allocation bitmap");
        let ranges = bitmap_free_ranges(&bitmap, block_size, block_offset, 0, len);
        let usable: Vec<(u64, u64)> = ranges.into_iter().filter(|&(s, e)| e - s >= 1400).collect();
        assert!(
            usable.len() >= 2,
            "fixture needs two free ranges of >=1400 bytes for this test"
        );
        let (png, frag1, frag2) = png_two_fragments();
        // The reassembler treats the prefix fragment as running to the end of
        // its free range, so place fragment 1 flush with the range end and
        // fragment 2 at the start of the next range.
        let (a_start, a_end) = usable[0];
        let (b_start, b_end) = usable[1];
        assert!(a_end - a_start >= frag1.len() as u64);
        assert!(b_end - b_start >= frag2.len() as u64);
        image[a_start as usize..a_end as usize].fill(0);
        image[b_start as usize..b_end as usize].fill(0);
        let frag1_start = (a_end - frag1.len() as u64) as usize;
        image[frag1_start..a_end as usize].copy_from_slice(&frag1);
        image[b_start as usize..b_start as usize + frag2.len()].copy_from_slice(&frag2);
        std::fs::write(&image_path, &image).unwrap();

        let src = open_test_source(&image_path);
        let session_dir = dir.join("session");
        let mut request = ScanRequest::new(&session_dir);
        request.carve = true;
        request.fragmented = true;
        let mut progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut progress).unwrap();
        assert_eq!(header.status, SessionStatus::Complete);
        let candidates = crate::session::load_candidates(&session_dir).unwrap();
        let frag = candidates
            .iter()
            .find(|c| c.name.starts_with("fragmented_png_"))
            .unwrap_or_else(|| {
                panic!(
                    "expected a fragmented_png_* candidate; got {:?}",
                    candidates
                        .iter()
                        .map(|c| (&c.name, &c.format))
                        .collect::<Vec<_>>()
                )
            });
        assert_eq!(frag.format, "png");
        assert_eq!(
            frag.confidence.label,
            crate::candidate::ConfidenceLabel::Likely
        );
        let DataLocation::Segments { segments } = &frag.data else {
            panic!("expected segments, got {:?}", frag.data);
        };
        assert!(
            segments.len() >= 2,
            "expected multiple segments: {segments:?}"
        );
        let mut recovered = Vec::new();
        for segment in segments {
            match segment {
                crate::candidate::Segment::Data { offset, length } => {
                    recovered.extend_from_slice(&src.read_vec(*offset, *length).unwrap());
                }
                crate::candidate::Segment::Zero { .. } => panic!("no zero segments expected"),
            }
        }
        assert_eq!(recovered, png, "reconstructed PNG must match the original");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Build a structurally valid stored ZIP and split it mid-data into two
    /// fragments, returned with the original bytes.
    fn zip_two_fragments() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let name = b"notes.txt";
        let data: Vec<u8> = (0..1500).map(|i| ((i * 13 + 7) % 251) as u8).collect();
        let crc = crc32fast::hash(&data);
        let mut zip = b"PK\x03\x04".to_vec();
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(name);
        zip.extend_from_slice(&data);
        let cd_start = zip.len() as u32;
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(name);
        let cd_size = (zip.len() as u32) - cd_start;
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_start.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        let split = zip.len() / 2;
        let frag1 = zip[..split].to_vec();
        let frag2 = zip[split..].to_vec();
        (zip, frag1, frag2)
    }

    #[test]
    fn fragmented_pass_emits_zip_entry_crc_candidate_in_free_ranges() {
        let dir = std::env::temp_dir().join(format!("relift-scan-frag-zip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = fat32_image();
        let mut image = fixture.image().to_vec();
        let len = image.len() as u64;
        let image_path = dir.join("fat32.img");
        std::fs::write(&image_path, &image).unwrap();
        let src = open_test_source(&image_path);
        let vol = VolumeRef::new(0, len);
        let (bitmap, block_size, block_offset) =
            crate::fs::allocation_bitmap(&src, &vol, crate::fs::FsKind::Fat32)
                .unwrap()
                .expect("fat32 fixture must expose an allocation bitmap");
        let ranges = bitmap_free_ranges(&bitmap, block_size, block_offset, 0, len);
        let usable: Vec<(u64, u64)> = ranges.into_iter().filter(|&(s, e)| e - s >= 1000).collect();
        assert!(
            usable.len() >= 2,
            "fixture needs two free ranges of >=1000 bytes for this test"
        );
        let (zip, frag1, frag2) = zip_two_fragments();
        let (a_start, a_end) = usable[0];
        let (b_start, b_end) = usable[1];
        assert!(a_end - a_start >= frag1.len() as u64);
        assert!(b_end - b_start >= frag2.len() as u64);
        image[a_start as usize..a_end as usize].fill(0);
        image[b_start as usize..b_end as usize].fill(0);
        let frag1_start = (a_end - frag1.len() as u64) as usize;
        image[frag1_start..a_end as usize].copy_from_slice(&frag1);
        image[b_start as usize..b_start as usize + frag2.len()].copy_from_slice(&frag2);
        std::fs::write(&image_path, &image).unwrap();

        let src = open_test_source(&image_path);
        let session_dir = dir.join("session");
        let mut request = ScanRequest::new(&session_dir);
        request.carve = true;
        request.fragmented = true;
        let mut progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut progress).unwrap();
        assert_eq!(header.status, SessionStatus::Complete);
        let candidates = crate::session::load_candidates(&session_dir).unwrap();
        let frag = candidates
            .iter()
            .find(|c| c.name.starts_with("fragmented_zip_"))
            .unwrap_or_else(|| {
                panic!(
                    "expected a fragmented_zip_* candidate; got {:?}",
                    candidates
                        .iter()
                        .map(|c| (&c.name, &c.format))
                        .collect::<Vec<_>>()
                )
            });
        assert_eq!(frag.format, "zip");
        assert_eq!(
            frag.confidence.label,
            crate::candidate::ConfidenceLabel::Likely
        );
        let DataLocation::Segments { segments } = &frag.data else {
            panic!("expected segments, got {:?}", frag.data);
        };
        assert!(
            segments.len() >= 2,
            "expected multiple segments: {segments:?}"
        );
        let mut recovered = Vec::new();
        for segment in segments {
            match segment {
                crate::candidate::Segment::Data { offset, length } => {
                    recovered.extend_from_slice(&src.read_vec(*offset, *length).unwrap());
                }
                crate::candidate::Segment::Zero { .. } => panic!("no zero segments expected"),
            }
        }
        assert_eq!(recovered, zip, "reconstructed ZIP must match the original");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Build a CRC-valid Ogg stream and split it mid-page into two fragments,
    /// returned with the original bytes.
    fn ogg_two_fragments() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        fn page(serial: u32, seq: u32, htype: u8, body: &[u8]) -> Vec<u8> {
            let mut lacing = Vec::new();
            let mut remaining = body.len();
            loop {
                if remaining >= 255 {
                    lacing.push(255u8);
                    remaining -= 255;
                } else {
                    lacing.push(remaining as u8);
                    break;
                }
            }
            let mut out = b"OggS".to_vec();
            out.push(0);
            out.push(htype);
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&serial.to_le_bytes());
            out.extend_from_slice(&seq.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.push(lacing.len() as u8);
            out.extend_from_slice(&lacing);
            out.extend_from_slice(body);
            let crc = crate::carve::ogg_crc(&out);
            out[22..26].copy_from_slice(&crc.to_le_bytes());
            out
        }
        let serial = 0x51A7_0001;
        let bodies = [vec![0x11u8; 380], vec![0x22u8; 420], vec![0x33u8; 300]];
        let mut ogg = Vec::new();
        for (index, body) in bodies.iter().enumerate() {
            let mut htype = 0u8;
            if index == 0 {
                htype |= 0x02;
            }
            if index + 1 == bodies.len() {
                htype |= 0x04;
            }
            ogg.extend_from_slice(&page(serial, index as u32, htype, body));
        }
        let page1_len = page(serial, 0, 0x02, &bodies[0]).len();
        let split = page1_len + 150; // inside page 2's body
        let frag1 = ogg[..split].to_vec();
        let frag2 = ogg[split..].to_vec();
        (ogg, frag1, frag2)
    }

    #[test]
    fn fragmented_pass_emits_ogg_page_crc_candidate_in_free_ranges() {
        let dir = std::env::temp_dir().join(format!("relift-scan-frag-ogg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = fat32_image();
        let mut image = fixture.image().to_vec();
        let len = image.len() as u64;
        let image_path = dir.join("fat32.img");
        std::fs::write(&image_path, &image).unwrap();
        let src = open_test_source(&image_path);
        let vol = VolumeRef::new(0, len);
        let (bitmap, block_size, block_offset) =
            crate::fs::allocation_bitmap(&src, &vol, crate::fs::FsKind::Fat32)
                .unwrap()
                .expect("fat32 fixture must expose an allocation bitmap");
        let ranges = bitmap_free_ranges(&bitmap, block_size, block_offset, 0, len);
        let usable: Vec<(u64, u64)> = ranges.into_iter().filter(|&(s, e)| e - s >= 1000).collect();
        assert!(
            usable.len() >= 2,
            "fixture needs two free ranges of >=1000 bytes for this test"
        );
        let (ogg, frag1, frag2) = ogg_two_fragments();
        let (a_start, a_end) = usable[0];
        let (b_start, b_end) = usable[1];
        assert!(a_end - a_start >= frag1.len() as u64);
        assert!(b_end - b_start >= frag2.len() as u64);
        image[a_start as usize..a_end as usize].fill(0);
        image[b_start as usize..b_end as usize].fill(0);
        let frag1_start = (a_end - frag1.len() as u64) as usize;
        image[frag1_start..a_end as usize].copy_from_slice(&frag1);
        image[b_start as usize..b_start as usize + frag2.len()].copy_from_slice(&frag2);
        std::fs::write(&image_path, &image).unwrap();

        let src = open_test_source(&image_path);
        let session_dir = dir.join("session");
        let mut request = ScanRequest::new(&session_dir);
        request.carve = true;
        request.fragmented = true;
        let mut progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut progress).unwrap();
        assert_eq!(header.status, SessionStatus::Complete);
        let candidates = crate::session::load_candidates(&session_dir).unwrap();
        let frag = candidates
            .iter()
            .find(|c| c.name.starts_with("fragmented_ogg_"))
            .unwrap_or_else(|| {
                panic!(
                    "expected a fragmented_ogg_* candidate; got {:?}",
                    candidates
                        .iter()
                        .map(|c| (&c.name, &c.format))
                        .collect::<Vec<_>>()
                )
            });
        assert_eq!(frag.format, "ogg");
        assert_eq!(
            frag.confidence.label,
            crate::candidate::ConfidenceLabel::Likely
        );
        let DataLocation::Segments { segments } = &frag.data else {
            panic!("expected segments, got {:?}", frag.data);
        };
        assert!(
            segments.len() >= 2,
            "expected multiple segments: {segments:?}"
        );
        let mut recovered = Vec::new();
        for segment in segments {
            match segment {
                crate::candidate::Segment::Data { offset, length } => {
                    recovered.extend_from_slice(&src.read_vec(*offset, *length).unwrap());
                }
                crate::candidate::Segment::Zero { .. } => panic!("no zero segments expected"),
            }
        }
        assert_eq!(recovered, ogg, "reconstructed Ogg must match the original");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Build a stored-deflate gzip member and split it mid-stream into two
    /// fragments, returned with the original bytes.
    fn gzip_two_fragments() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let data: Vec<u8> = (0..1800u32)
            .map(|index| ((index.wrapping_mul(37) + 11) % 251) as u8)
            .collect();
        let mut gzip = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF];
        gzip.push(0x01); // BFINAL=1, BTYPE=00 (stored)
        gzip.extend_from_slice(&(data.len() as u16).to_le_bytes());
        gzip.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
        gzip.extend_from_slice(&data);
        gzip.extend_from_slice(&crc32fast::hash(&data).to_le_bytes());
        gzip.extend_from_slice(&(data.len() as u32).to_le_bytes());
        let split = gzip.len() / 2;
        let frag1 = gzip[..split].to_vec();
        let frag2 = gzip[split..].to_vec();
        (gzip, frag1, frag2)
    }

    #[test]
    fn fragmented_pass_emits_gzip_stream_crc_candidate_in_free_ranges() {
        let dir = std::env::temp_dir().join(format!("relift-scan-frag-gz-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = fat32_image();
        let mut image = fixture.image().to_vec();
        let len = image.len() as u64;
        let image_path = dir.join("fat32.img");
        std::fs::write(&image_path, &image).unwrap();
        let src = open_test_source(&image_path);
        let vol = VolumeRef::new(0, len);
        let (bitmap, block_size, block_offset) =
            crate::fs::allocation_bitmap(&src, &vol, crate::fs::FsKind::Fat32)
                .unwrap()
                .expect("fat32 fixture must expose an allocation bitmap");
        let ranges = bitmap_free_ranges(&bitmap, block_size, block_offset, 0, len);
        let usable: Vec<(u64, u64)> = ranges.into_iter().filter(|&(s, e)| e - s >= 1000).collect();
        assert!(
            usable.len() >= 2,
            "fixture needs two free ranges of >=1000 bytes for this test"
        );
        let (gzip, frag1, frag2) = gzip_two_fragments();
        let (a_start, a_end) = usable[0];
        let (b_start, b_end) = usable[1];
        assert!(a_end - a_start >= frag1.len() as u64);
        assert!(b_end - b_start >= frag2.len() as u64);
        image[a_start as usize..a_end as usize].fill(0);
        image[b_start as usize..b_end as usize].fill(0);
        let frag1_start = (a_end - frag1.len() as u64) as usize;
        image[frag1_start..a_end as usize].copy_from_slice(&frag1);
        image[b_start as usize..b_start as usize + frag2.len()].copy_from_slice(&frag2);
        std::fs::write(&image_path, &image).unwrap();

        let src = open_test_source(&image_path);
        let session_dir = dir.join("session");
        let mut request = ScanRequest::new(&session_dir);
        request.carve = true;
        request.fragmented = true;
        let mut progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut progress).unwrap();
        assert_eq!(header.status, SessionStatus::Complete);
        let candidates = crate::session::load_candidates(&session_dir).unwrap();
        let frag = candidates
            .iter()
            .find(|c| c.name.starts_with("fragmented_gz_"))
            .unwrap_or_else(|| {
                panic!(
                    "expected a fragmented_gz_* candidate; got {:?}",
                    candidates
                        .iter()
                        .map(|c| (&c.name, &c.format))
                        .collect::<Vec<_>>()
                )
            });
        assert_eq!(frag.format, "gz");
        assert_eq!(
            frag.confidence.label,
            crate::candidate::ConfidenceLabel::Likely
        );
        let DataLocation::Segments { segments } = &frag.data else {
            panic!("expected segments, got {:?}", frag.data);
        };
        assert!(
            segments.len() >= 2,
            "expected multiple segments: {segments:?}"
        );
        let mut recovered = Vec::new();
        for segment in segments {
            match segment {
                crate::candidate::Segment::Data { offset, length } => {
                    recovered.extend_from_slice(&src.read_vec(*offset, *length).unwrap());
                }
                crate::candidate::Segment::Zero { .. } => panic!("no zero segments expected"),
            }
        }
        assert_eq!(
            recovered, gzip,
            "reconstructed gzip must match the original"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Build a structurally valid MP4/ISO-BMFF document (`ftyp` + `moov` with
    /// a real sample table + `mdat`) and split it mid-mdat into two
    /// fragments, returned with the original bytes.
    fn mp4_two_fragments() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        fn box32(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
            out.extend_from_slice(kind);
            out.extend_from_slice(payload);
            out
        }
        let sample_count = 16u32;
        let sample_size = 96u32;
        let media: Vec<u8> = (0..(sample_count * sample_size) as usize)
            .map(|i| ((i * 29 + 13) % 251) as u8)
            .collect();
        let mut ftyp_payload = b"isom".to_vec();
        ftyp_payload.extend_from_slice(&0u32.to_be_bytes());
        ftyp_payload.extend_from_slice(b"isom");
        ftyp_payload.extend_from_slice(b"mp41");
        let ftyp = box32(b"ftyp", &ftyp_payload);

        let mut stsd_payload = vec![0u8; 8];
        stsd_payload.extend_from_slice(&box32(b"mp4v", &[0u8; 70]));
        let stsd = box32(b"stsd", &stsd_payload);
        let mut stts_payload = vec![0u8; 4];
        stts_payload.extend_from_slice(&1u32.to_be_bytes());
        stts_payload.extend_from_slice(&1u32.to_be_bytes());
        stts_payload.extend_from_slice(&4u32.to_be_bytes());
        let stts = box32(b"stts", &stts_payload);
        let mut stsc_payload = vec![0u8; 4];
        stsc_payload.extend_from_slice(&1u32.to_be_bytes());
        stsc_payload.extend_from_slice(&1u32.to_be_bytes());
        stsc_payload.extend_from_slice(&1u32.to_be_bytes());
        stsc_payload.extend_from_slice(&0u32.to_be_bytes());
        let stsc = box32(b"stsc", &stsc_payload);
        let mut stsz_payload = vec![0u8; 4];
        stsz_payload.extend_from_slice(&sample_size.to_be_bytes());
        stsz_payload.extend_from_slice(&sample_count.to_be_bytes());
        let stsz = box32(b"stsz", &stsz_payload);
        let stco_field = stsd.len() + stts.len() + stsc.len() + stsz.len();
        let mut stco_payload = vec![0u8; 4];
        stco_payload.extend_from_slice(&1u32.to_be_bytes());
        stco_payload.extend_from_slice(&0u32.to_be_bytes());
        let stco = box32(b"stco", &stco_payload);
        let mut stbl_payload = Vec::new();
        stbl_payload.extend_from_slice(&stsd);
        stbl_payload.extend_from_slice(&stts);
        stbl_payload.extend_from_slice(&stsc);
        stbl_payload.extend_from_slice(&stsz);
        stbl_payload.extend_from_slice(&stco);
        let stbl = box32(b"stbl", &stbl_payload);
        let minf = box32(b"minf", &stbl);
        let mdia = box32(b"mdia", &minf);
        let trak = box32(b"trak", &mdia);
        let moov = box32(b"moov", &trak);

        let mdat_start = ftyp.len() + moov.len() + 8;
        // stco box start = ftyp + moov/trak/mdia/minf/stbl headers (5x8) +
        // child sizes; its offset entry is 8 (header) + 8 (version/count)
        // further in.
        let stco_pos = ftyp.len() + 40 + stco_field + 16;
        let mdat = box32(b"mdat", &media);
        let mut doc = ftyp.clone();
        doc.extend_from_slice(&moov);
        doc.extend_from_slice(&mdat);
        doc[stco_pos..stco_pos + 4].copy_from_slice(&(mdat_start as u32).to_be_bytes());

        let split = mdat_start + media.len() / 2;
        let frag1 = doc[..split].to_vec();
        let frag2 = doc[split..].to_vec();
        (doc, frag1, frag2)
    }

    #[test]
    fn fragmented_pass_emits_mp4_box_sequence_candidate_in_free_ranges() {
        let dir = std::env::temp_dir().join(format!("relift-scan-frag-mp4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = fat32_image();
        let mut image = fixture.image().to_vec();
        let len = image.len() as u64;
        let image_path = dir.join("fat32.img");
        std::fs::write(&image_path, &image).unwrap();
        let src = open_test_source(&image_path);
        let vol = VolumeRef::new(0, len);
        let (bitmap, block_size, block_offset) =
            crate::fs::allocation_bitmap(&src, &vol, crate::fs::FsKind::Fat32)
                .unwrap()
                .expect("fat32 fixture must expose an allocation bitmap");
        let ranges = bitmap_free_ranges(&bitmap, block_size, block_offset, 0, len);
        let usable: Vec<(u64, u64)> = ranges.into_iter().filter(|&(s, e)| e - s >= 1400).collect();
        assert!(
            usable.len() >= 2,
            "fixture needs two free ranges of >=1400 bytes for this test"
        );
        let (mp4, frag1, frag2) = mp4_two_fragments();
        let (a_start, a_end) = usable[0];
        let (b_start, b_end) = usable[1];
        assert!(a_end - a_start >= frag1.len() as u64);
        assert!(b_end - b_start >= frag2.len() as u64);
        image[a_start as usize..a_end as usize].fill(0);
        image[b_start as usize..b_end as usize].fill(0);
        let frag1_start = (a_end - frag1.len() as u64) as usize;
        image[frag1_start..a_end as usize].copy_from_slice(&frag1);
        image[b_start as usize..b_start as usize + frag2.len()].copy_from_slice(&frag2);
        std::fs::write(&image_path, &image).unwrap();

        let src = open_test_source(&image_path);
        let session_dir = dir.join("session");
        let mut request = ScanRequest::new(&session_dir);
        request.carve = true;
        request.fragmented = true;
        let mut progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut progress).unwrap();
        assert_eq!(header.status, SessionStatus::Complete);
        let candidates = crate::session::load_candidates(&session_dir).unwrap();
        let frag = candidates
            .iter()
            .find(|c| c.name.starts_with("fragmented_mp4_"))
            .unwrap_or_else(|| {
                panic!(
                    "expected a fragmented_mp4_* candidate; got {:?}",
                    candidates
                        .iter()
                        .map(|c| (&c.name, &c.format))
                        .collect::<Vec<_>>()
                )
            });
        assert_eq!(frag.format, "mp4");
        assert_eq!(
            frag.confidence.label,
            crate::candidate::ConfidenceLabel::Likely
        );
        let DataLocation::Segments { segments } = &frag.data else {
            panic!("expected segments, got {:?}", frag.data);
        };
        assert!(
            segments.len() >= 2,
            "expected multiple segments: {segments:?}"
        );
        let mut recovered = Vec::new();
        for segment in segments {
            match segment {
                crate::candidate::Segment::Data { offset, length } => {
                    recovered.extend_from_slice(&src.read_vec(*offset, *length).unwrap());
                }
                crate::candidate::Segment::Zero { .. } => panic!("no zero segments expected"),
            }
        }
        assert_eq!(recovered, mp4, "reconstructed MP4 must match the original");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Build a structurally valid classic-xref PDF with a deterministic content
    /// stream and split it mid-content into two fragments.
    fn pdf_two_fragments() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut doc = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets = vec![0usize];
        offsets.push(doc.len());
        doc.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        offsets.push(doc.len());
        doc.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
        offsets.push(doc.len());
        doc.extend_from_slice(
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>\nendobj\n",
        );
        offsets.push(doc.len());
        let content: Vec<u8> = (0u16..800)
            .map(|i| b'A' + ((i * 13 + 7) % 26) as u8)
            .collect();
        doc.extend_from_slice(
            format!("4 0 obj\n<< /Length {} >>\nstream\n", content.len()).as_bytes(),
        );
        let content_start = doc.len();
        doc.extend_from_slice(&content);
        let content_end = doc.len();
        doc.extend_from_slice(b"\nendstream\nendobj\n");
        let xref_pos = doc.len();
        doc.extend_from_slice(b"xref\n0 5\n0000000000 65535 f \n");
        for offset in &offsets[1..] {
            doc.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        doc.extend_from_slice(b"trailer\n<< /Size 5 /Root 1 0 R >>\n");
        doc.extend_from_slice(format!("startxref\n{xref_pos}\n%%EOF\n").as_bytes());
        let split = (content_start + content_end) / 2;
        let frag1 = doc[..split].to_vec();
        let frag2 = doc[split..].to_vec();
        (doc, frag1, frag2)
    }

    #[test]
    fn fragmented_pass_emits_pdf_xref_sequence_candidate_in_free_ranges() {
        let dir = std::env::temp_dir().join(format!("relift-scan-frag-pdf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = fat32_image();
        let mut image = fixture.image().to_vec();
        let len = image.len() as u64;
        let image_path = dir.join("fat32.img");
        std::fs::write(&image_path, &image).unwrap();
        let src = open_test_source(&image_path);
        let vol = VolumeRef::new(0, len);
        let (bitmap, block_size, block_offset) =
            crate::fs::allocation_bitmap(&src, &vol, crate::fs::FsKind::Fat32)
                .unwrap()
                .expect("fat32 fixture must expose an allocation bitmap");
        let ranges = bitmap_free_ranges(&bitmap, block_size, block_offset, 0, len);
        let usable: Vec<(u64, u64)> = ranges.into_iter().filter(|&(s, e)| e - s >= 1400).collect();
        assert!(
            usable.len() >= 2,
            "fixture needs two free ranges of >=1400 bytes for this test"
        );
        let (pdf, frag1, frag2) = pdf_two_fragments();
        let (a_start, a_end) = usable[0];
        let (b_start, b_end) = usable[1];
        assert!(a_end - a_start >= frag1.len() as u64);
        assert!(b_end - b_start >= frag2.len() as u64);
        image[a_start as usize..a_end as usize].fill(0);
        image[b_start as usize..b_end as usize].fill(0);
        let frag1_start = (a_end - frag1.len() as u64) as usize;
        image[frag1_start..a_end as usize].copy_from_slice(&frag1);
        image[b_start as usize..b_start as usize + frag2.len()].copy_from_slice(&frag2);
        std::fs::write(&image_path, &image).unwrap();

        let src = open_test_source(&image_path);
        let session_dir = dir.join("session");
        let mut request = ScanRequest::new(&session_dir);
        request.carve = true;
        request.fragmented = true;
        let mut progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut progress).unwrap();
        assert_eq!(header.status, SessionStatus::Complete);
        let candidates = crate::session::load_candidates(&session_dir).unwrap();
        let frag = candidates
            .iter()
            .find(|c| c.name.starts_with("fragmented_pdf_"))
            .unwrap_or_else(|| {
                panic!(
                    "expected a fragmented_pdf_* candidate; got {:?}",
                    candidates
                        .iter()
                        .map(|c| (&c.name, &c.format))
                        .collect::<Vec<_>>()
                )
            });
        assert_eq!(frag.format, "pdf");
        assert_eq!(
            frag.confidence.label,
            crate::candidate::ConfidenceLabel::Likely
        );
        let DataLocation::Segments { segments } = &frag.data else {
            panic!("expected segments, got {:?}", frag.data);
        };
        assert!(
            segments.len() >= 2,
            "expected multiple segments: {segments:?}"
        );
        let mut recovered = Vec::new();
        for segment in segments {
            match segment {
                crate::candidate::Segment::Data { offset, length } => {
                    recovered.extend_from_slice(&src.read_vec(*offset, *length).unwrap());
                }
                crate::candidate::Segment::Zero { .. } => panic!("no zero segments expected"),
            }
        }
        assert_eq!(recovered, pdf, "reconstructed PDF must match the original");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bitmap_free_ranges_reads_bit_packed_blocks_lsb_first() {
        // Block size 10, block offset 100. Bitmap byte 0b0000_0101: blocks 0
        // and 2 allocated, blocks 1, 3..=7 free. Byte 1 all allocated.
        let bitmap = [0b0000_0101u8, 0xFF];
        let ranges = bitmap_free_ranges(&bitmap, 10, 100, 100, 200);
        // Free blocks 1 (110..120), 3..7 (130..180), clipped to volume end.
        assert_eq!(ranges, vec![(110, 120), (130, 180)]);

        // Volume clipping on both sides: start inside block 1, end inside
        // block 5.
        let ranges = bitmap_free_ranges(&bitmap, 10, 100, 115, 155);
        assert_eq!(ranges, vec![(115, 120), (130, 155)]);

        // All allocated: no free ranges.
        assert!(bitmap_free_ranges(&[0xFF], 10, 0, 0, 100).is_empty());
        // All free, including the trailing partial byte's unused bits.
        assert_eq!(bitmap_free_ranges(&[0x00], 10, 0, 0, 80), vec![(0, 80)]);
    }

    #[test]
    fn encrypted_volume_wrapper_is_reported_and_skipped_without_candidates() {
        let dir = std::env::temp_dir().join(format!("relift-scan-luks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let image_path = dir.join("luks.img");
        let mut image = vec![0u8; 64 * 1024];
        image[..6].copy_from_slice(b"LUKS\xba\xbe");
        image[6..8].copy_from_slice(&2u16.to_be_bytes());
        // Ciphertext can contain arbitrary marker-like bytes; they must never be
        // carved from an encrypted volume.
        image[4096..4100].copy_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0]);
        std::fs::write(&image_path, &image).unwrap();

        let src = open_test_source(&image_path);
        let session_dir = dir.join("session");
        let mut request = ScanRequest::new(&session_dir);
        request.manual_volume = Some(crate::session::ManualVolume {
            offset: 0,
            length: image.len() as u64,
        });
        request.carve = true;
        let mut progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut progress).unwrap();

        let report = &header.filesystems[0];
        let wrapper = report.wrapper.as_ref().expect("LUKS wrapper detected");
        assert_eq!(wrapper.kind, "luks");
        assert!(wrapper.detail.contains("LUKS2"));
        assert!(
            report.info.is_none(),
            "ciphertext must not be probed as a filesystem"
        );
        assert!(header
            .warnings
            .iter()
            .any(|warning| warning.contains("LUKS2 encrypted volume")));
        assert!(
            crate::session::load_candidates(&session_dir)
                .unwrap()
                .is_empty(),
            "metadata and carving must both be skipped for encrypted volumes"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
