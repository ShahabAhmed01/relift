//! Priority-rescue domain planning.
//!
//! A failing drive may have only a limited number of reads left. This module
//! turns the physical extents already recorded in a Relift session into a GNU
//! ddrescue `--domain-mapfile`, allowing important file data to be imaged before
//! a full-device pass. It only plans ranges; it never reads or writes evidence.
//!
//! The planner is deliberately conservative: malformed or out-of-source ranges
//! abort the whole plan, while candidates without recorded physical extents are
//! counted and disclosed as uncovered. No range is invented from a file size.

use crate::candidate::{Candidate, DataLocation, Extent, Segment};
use crate::error::{Error, Result};
use crate::fs::ntfs::NtfsVolumeRescuePlan;
use crate::fs::VolumeRef;
use crate::mapfile::{normalize_runs, render_mapfile, validate_runs, MapRun, MapRunStatus};
use crate::session::now_iso;
use crate::source::{ReadOnlySource, SourceIdentity};

/// A source-backed priority domain and its selection accounting.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RescueDomainPlan {
    pub source_size: u64,
    pub sector_size: u32,
    pub candidates_seen: u64,
    pub candidates_with_ranges: u64,
    pub candidates_uncovered: u64,
    pub domain_ranges: usize,
    pub domain_bytes: u64,
    pub coverage_percent: f64,
    pub warnings: Vec<String>,
    /// Complete, contiguous mapfile coverage. Good runs are the rescue domain;
    /// unknown runs are excluded by ddrescue's `--domain-mapfile` option.
    #[serde(skip)]
    pub runs: Vec<MapRun>,
}

impl RescueDomainPlan {
    /// Serialize a ddrescue-compatible domain map. The map is already complete,
    /// so the generic renderer cannot introduce any implicit good gap.
    pub fn mapfile_text(&self) -> String {
        render_mapfile(
            &self.runs,
            self.source_size,
            Some("relift rescue-domain; verify the source identity before use"),
            &now_iso(),
        )
    }
}

/// Incremental builder used by streaming session readers.
#[derive(Debug)]
pub struct RescueDomainBuilder {
    source_size: u64,
    sector_size: u32,
    ranges: Vec<Extent>,
    candidates_seen: u64,
    candidates_with_ranges: u64,
    candidates_uncovered: u64,
}

impl RescueDomainBuilder {
    pub fn new(source_size: u64, sector_size: u32) -> Result<Self> {
        if source_size == 0 {
            return Err(Error::invalid(
                "cannot build a rescue domain for an empty source",
            ));
        }
        if !(512..=65_536).contains(&sector_size) || !sector_size.is_power_of_two() {
            return Err(Error::invalid(format!(
                "unsupported sector size {sector_size}; expected a power of two from 512 through 65536"
            )));
        }
        Ok(Self {
            source_size,
            sector_size,
            ranges: Vec::new(),
            candidates_seen: 0,
            candidates_with_ranges: 0,
            candidates_uncovered: 0,
        })
    }

    /// Add a small structural region such as a partition boot record. This is
    /// explicit so callers never mistake it for complete filesystem metadata.
    pub fn add_boot_region(&mut self, offset: u64, length: u64) -> Result<()> {
        if length == 0 {
            return Ok(());
        }
        let range = checked_range(offset, length, self.source_size).ok_or_else(|| {
            Error::invalid(format!(
                "boot region {offset:#x}+{length:#x} lies outside the {}-byte source",
                self.source_size
            ))
        })?;
        self.ranges.push(range);
        Ok(())
    }

    /// Add every directly recorded physical extent of one selected candidate.
    pub fn add_candidate(&mut self, candidate: &Candidate) -> Result<()> {
        self.candidates_seen = self.candidates_seen.saturating_add(1);
        let before = self.ranges.len();
        match &candidate.data {
            DataLocation::Extents { extents } => {
                for extent in extents {
                    self.add_candidate_extent(candidate.id, *extent)?;
                }
            }
            DataLocation::Segments { segments } => {
                for segment in segments {
                    self.add_candidate_segment(candidate.id, *segment)?;
                }
            }
            DataLocation::NtfsCompressed { units } => {
                for unit in units {
                    for segment in &unit.segments {
                        self.add_candidate_segment(candidate.id, *segment)?;
                    }
                }
            }
            DataLocation::Raw { offset, length } => {
                self.add_candidate_extent(candidate.id, Extent::new(*offset, *length))?;
            }
            DataLocation::Resident { .. } | DataLocation::Extracted { .. } | DataLocation::None => {
            }
        }

        if self.ranges.len() == before {
            self.candidates_uncovered = self.candidates_uncovered.saturating_add(1);
        } else {
            self.candidates_with_ranges = self.candidates_with_ranges.saturating_add(1);
        }
        Ok(())
    }

    fn add_candidate_segment(&mut self, candidate_id: u64, segment: Segment) -> Result<()> {
        if let Segment::Data { offset, length } = segment {
            self.add_candidate_extent(candidate_id, Extent::new(offset, length))?;
        }
        Ok(())
    }

    fn add_candidate_extent(&mut self, candidate_id: u64, extent: Extent) -> Result<()> {
        if extent.length == 0 {
            return Ok(());
        }
        let range = checked_range(extent.offset, extent.length, self.source_size).ok_or_else(|| {
            Error::Session(format!(
                "candidate {candidate_id} extent {:#x}+{:#x} lies outside the {}-byte source; refusing to build a partial priority map",
                extent.offset, extent.length, self.source_size
            ))
        })?;
        self.ranges.push(range);
        Ok(())
    }

    /// Align ranges outward to whole sectors, merge overlap, and validate full
    /// mapfile coverage. At least one source-backed range is required.
    pub fn finish(mut self) -> Result<RescueDomainPlan> {
        let sector = self.sector_size as u64;
        let mut selected = Vec::with_capacity(self.ranges.len());
        for range in self.ranges.drain(..) {
            let start = range.offset / sector * sector;
            let end = range.end().ok_or_else(|| {
                Error::Corrupt("candidate extent end overflow during alignment".into())
            })?;
            let aligned_end = end
                .checked_add(sector - 1)
                .map(|value| value / sector * sector)
                .unwrap_or(self.source_size)
                .min(self.source_size);
            if aligned_end > start {
                selected.push(MapRun {
                    pos: start,
                    size: aligned_end - start,
                    status: MapRunStatus::Good,
                });
            }
        }
        let runs = normalize_runs(selected, self.source_size);
        validate_runs(&runs, self.source_size)?;
        let domain_ranges = runs
            .iter()
            .filter(|run| run.status == MapRunStatus::Good)
            .count();
        if domain_ranges == 0 {
            return Err(Error::invalid(
                "the selection contains no source-backed extents; no priority domain was written",
            ));
        }
        let domain_bytes = runs
            .iter()
            .filter(|run| run.status == MapRunStatus::Good)
            .fold(0u64, |total, run| total.saturating_add(run.size));
        let mut warnings = Vec::new();
        if self.candidates_uncovered > 0 {
            warnings.push(format!(
                "{} selected candidate(s) have no directly recorded physical extents and are not covered (resident, metadata-only, zero-length, or extracted entries)",
                self.candidates_uncovered
            ));
        }
        Ok(RescueDomainPlan {
            source_size: self.source_size,
            sector_size: self.sector_size,
            candidates_seen: self.candidates_seen,
            candidates_with_ranges: self.candidates_with_ranges,
            candidates_uncovered: self.candidates_uncovered,
            domain_ranges,
            domain_bytes,
            coverage_percent: domain_bytes as f64 * 100.0 / self.source_size as f64,
            warnings,
            runs,
        })
    }
}

/// A complete ddrescue domain map for one metadata-first rescue phase. `+`
/// ranges are selected for a future acquisition pass; they do not mean that
/// acquisition has already happened. Every map also contains explicit `?`
/// coverage for the rest of the exact source.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RescuePhase {
    pub ordinal: u8,
    pub id: String,
    pub description: String,
    pub mapfile: String,
    pub selected_ranges: usize,
    pub selected_bytes: u64,
    pub selected_coverage_percent: f64,
    pub unknown_ranges: usize,
    pub unknown_bytes: u64,
    /// Bytes not selected by any earlier phase. Independent phase maps can
    /// overlap; an ordered executor should skip already-acquired good ranges.
    pub new_bytes: u64,
    pub overlap_with_previous_bytes: u64,
    pub cumulative_selected_bytes: u64,
    #[serde(skip)]
    pub runs: Vec<MapRun>,
}

impl RescuePhase {
    pub fn mapfile_text(&self) -> String {
        render_mapfile(
            &self.runs,
            self.runs.iter().map(|run| run.pos + run.size).max().unwrap_or(0),
            Some(&format!(
                "relift rescue-plan phase {:02} ({}); planning only, + ranges are selected not acquired",
                self.ordinal, self.id
            )),
            &now_iso(),
        )
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RescuePhaseOverlap {
    pub earlier_phase: String,
    pub later_phase: String,
    pub overlap_bytes: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RescueOverlapAccounting {
    /// Union of phases 1-3, with no double counting.
    pub unique_priority_bytes: u64,
    /// Sum of phase selections minus their union. This counts repeat coverage,
    /// not additional source bytes.
    pub duplicate_priority_bytes: u64,
    pub remainder_bytes: u64,
    pub pairwise: Vec<RescuePhaseOverlap>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RescueExecutionDescription {
    pub status: String,
    pub native_phase_execution: String,
    pub native_phase_resume: String,
    pub ordered_phases: Vec<String>,
    pub overlap_policy: String,
    pub remainder_policy: String,
    pub remainder_instructions: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RescueUncoveredCandidate {
    pub id: u64,
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RescueNtfsVolume {
    pub volume_index: u32,
    #[serde(flatten)]
    pub metadata: NtfsVolumeRescuePlan,
}

/// Serializable manifest written as `manifest.json` by `relift rescue-plan`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RescuePlan {
    pub schema: u32,
    pub kind: String,
    pub created: String,
    pub planning_only: bool,
    pub session_id: String,
    pub source: SourceIdentity,
    pub source_size: u64,
    pub sector_size: u32,
    pub volumes: Vec<RescueNtfsVolume>,
    pub candidates_seen: u64,
    pub candidates_with_ranges: u64,
    pub candidates_uncovered: u64,
    pub uncovered_candidates: Vec<RescueUncoveredCandidate>,
    pub phases: Vec<RescuePhase>,
    pub overlap_accounting: RescueOverlapAccounting,
    pub unknown_coverage: String,
    pub execution: RescueExecutionDescription,
    pub warnings: Vec<String>,
}

impl RescuePlan {
    pub fn remainder_instructions(&self) -> String {
        let remainder = self
            .phases
            .iter()
            .find(|phase| phase.ordinal == 4)
            .map(|phase| phase.selected_bytes)
            .unwrap_or(0);
        format!(
            "Relift metadata-first rescue plan — PLANNING ONLY\n\
             \n\
             No acquisition has been performed and this plan is not a resume state.\n\
             Verify the source identity in manifest.json before every acquisition attempt.\n\
             Phases 01, 02 and 03 are independent logical domain maps. Execute them in\n\
             that order with a validated acquisition tool, carrying forward known-good\n\
             ranges so overlapping bytes are not read again. Relift's native ordered\n\
             phase execution/resume API is not implemented by this planner.\n\
             \n\
             04-remainder.map selects {remainder} bytes outside the union of phases 01-03.\n\
             It is an optional final full-source completion pass, not evidence that the\n\
             earlier phases succeeded. Its '?' runs are the already-prioritized ranges;\n\
             its '+' runs are the remainder. Do not describe a partial image as complete\n\
             until every required range has actually been acquired and verified.\n\
             Never write an image, map, manifest, or recovered output to the evidence device.\n"
        )
    }
}

/// Streaming builder for an ordered NTFS metadata-first rescue plan. Source
/// reads are limited to filesystem parsing; this type has no evidence writer.
#[derive(Debug)]
pub struct RescuePlanBuilder {
    source: SourceIdentity,
    source_size: u64,
    sector_size: u32,
    boot_ranges: Vec<Extent>,
    metadata_ranges: Vec<Extent>,
    candidate_ranges: Vec<Extent>,
    volumes: Vec<RescueNtfsVolume>,
    candidates_seen: u64,
    candidates_with_ranges: u64,
    uncovered_candidates: Vec<RescueUncoveredCandidate>,
    warnings: Vec<String>,
}

impl RescuePlanBuilder {
    pub fn new(src: &dyn ReadOnlySource) -> Result<Self> {
        let source_size = src.len();
        let sector_size = src.sector_size();
        // Reuse the established geometry checks without retaining a builder.
        let _ = RescueDomainBuilder::new(source_size, sector_size)?;
        Ok(Self {
            source: src.identity(),
            source_size,
            sector_size,
            boot_ranges: Vec::new(),
            metadata_ranges: Vec::new(),
            candidate_ranges: Vec::new(),
            volumes: Vec::new(),
            candidates_seen: 0,
            candidates_with_ranges: 0,
            uncovered_candidates: Vec::new(),
            warnings: Vec::new(),
        })
    }

    /// Add a small, explicitly identified partition/volume boot range.
    pub fn add_boot_region(&mut self, offset: u64, length: u64) -> Result<()> {
        if length == 0 {
            return Ok(());
        }
        let range = checked_range(offset, length, self.source_size).ok_or_else(|| {
            Error::invalid(format!(
                "boot region {offset:#x}+{length:#x} lies outside the {}-byte source",
                self.source_size
            ))
        })?;
        self.boot_ranges.push(range);
        Ok(())
    }

    /// Parse and add one NTFS volume. Other filesystems deliberately have no
    /// corresponding method: callers must return Unsupported instead of
    /// degrading to a boot-only map described as metadata.
    pub fn add_ntfs_volume(
        &mut self,
        src: &dyn ReadOnlySource,
        volume_index: u32,
        volume: &VolumeRef,
    ) -> Result<()> {
        if src.len() != self.source_size {
            return Err(Error::SourceMismatch(
                "source size changed while building the rescue plan".into(),
            ));
        }
        let metadata = crate::fs::ntfs::rescue_metadata(src, volume)?;
        self.add_boot_region(metadata.primary_boot.offset, metadata.primary_boot.length)?;
        self.add_boot_region(metadata.backup_boot.offset, metadata.backup_boot.length)?;
        for region in &metadata.regions {
            for extent in &region.extents {
                let range = checked_range(extent.offset, extent.length, self.source_size)
                    .ok_or_else(|| {
                        Error::Corrupt(format!(
                            "NTFS metadata {} extent {:#x}+{:#x} lies outside the source",
                            region.name, extent.offset, extent.length
                        ))
                    })?;
                self.metadata_ranges.push(range);
            }
        }
        self.warnings.extend(
            metadata
                .warnings
                .iter()
                .map(|warning| format!("NTFS volume {volume_index}: {warning}")),
        );
        self.volumes.push(RescueNtfsVolume {
            volume_index,
            metadata,
        });
        Ok(())
    }

    pub fn add_candidate(&mut self, candidate: &Candidate) -> Result<()> {
        self.candidates_seen = self.candidates_seen.saturating_add(1);
        let before = self.candidate_ranges.len();
        match &candidate.data {
            DataLocation::Extents { extents } => {
                for extent in extents {
                    self.add_candidate_extent(candidate.id, *extent)?;
                }
            }
            DataLocation::Segments { segments } => {
                for segment in segments {
                    self.add_candidate_segment(candidate.id, *segment)?;
                }
            }
            DataLocation::NtfsCompressed { units } => {
                for unit in units {
                    for segment in &unit.segments {
                        self.add_candidate_segment(candidate.id, *segment)?;
                    }
                }
            }
            DataLocation::Raw { offset, length } => {
                self.add_candidate_extent(candidate.id, Extent::new(*offset, *length))?;
            }
            DataLocation::Resident { .. } | DataLocation::Extracted { .. } | DataLocation::None => {
            }
        }
        if self.candidate_ranges.len() == before {
            let reason = match &candidate.data {
                DataLocation::Resident { .. } => {
                    "resident data has no separate candidate extent; its raw MFT record is selected in phase 2"
                }
                DataLocation::Extracted { .. } => {
                    "extracted container data is session-relative and has no direct source extent"
                }
                DataLocation::None => "the candidate has no recorded content location",
                DataLocation::Segments { .. } | DataLocation::NtfsCompressed { .. } => {
                    "the candidate has no nonzero physical data segments (sparse/zero data is not read)"
                }
                _ => "the candidate has no nonzero source-backed extents",
            };
            self.uncovered_candidates.push(RescueUncoveredCandidate {
                id: candidate.id,
                name: candidate.name.clone(),
                reason: reason.into(),
            });
        } else {
            self.candidates_with_ranges = self.candidates_with_ranges.saturating_add(1);
        }
        Ok(())
    }

    fn add_candidate_segment(&mut self, candidate_id: u64, segment: Segment) -> Result<()> {
        if let Segment::Data { offset, length } = segment {
            self.add_candidate_extent(candidate_id, Extent::new(offset, length))?;
        }
        Ok(())
    }

    fn add_candidate_extent(&mut self, candidate_id: u64, extent: Extent) -> Result<()> {
        if extent.length == 0 {
            return Ok(());
        }
        let range = checked_range(extent.offset, extent.length, self.source_size).ok_or_else(|| {
            Error::Session(format!(
                "candidate {candidate_id} extent {:#x}+{:#x} lies outside the {}-byte source; refusing to build a partial rescue plan",
                extent.offset, extent.length, self.source_size
            ))
        })?;
        self.candidate_ranges.push(range);
        Ok(())
    }

    pub fn finish(mut self, session_id: impl Into<String>) -> Result<RescuePlan> {
        if self.volumes.is_empty() {
            return Err(Error::unsupported(
                "metadata-first rescue planning currently requires at least one parsed NTFS volume",
            ));
        }
        let sector = self.sector_size as u64;
        let first = self.source_size.min(sector);
        self.boot_ranges.push(Extent::new(0, first));
        self.boot_ranges
            .push(Extent::new(self.source_size.saturating_sub(first), first));
        if self.source.kind == crate::source::SourceKind::RawDevice {
            // Normal raw-source verification happens before acquisition. Every
            // identity sample must therefore be eligible in phase 1; otherwise
            // opening the device would read ahead of the reviewed plan. These
            // samples are content-verification reads, not acquired-good claims.
            let samples = crate::source::identity_sample_ranges(self.source_size);
            for (offset, length) in &samples {
                self.add_boot_region(*offset, *length)?;
            }
            self.warnings.push(format!(
                "phase 1 includes {} raw-device identity sample range(s) so source revalidation never reads outside the reviewed boot domain",
                samples.len()
            ));
        }
        if self.candidates_seen == 0 {
            self.warnings.push(
                "no candidates matched; phase 3 is an explicit all-unknown empty selection".into(),
            );
        }
        if !self.uncovered_candidates.is_empty() {
            self.warnings.push(format!(
                "{} selected candidate(s) have no direct source data extent; see uncovered_candidates",
                self.uncovered_candidates.len()
            ));
        }

        let selections = [
            (
                1u8,
                "boot",
                "partition and NTFS volume primary/backup boot sectors",
                "01-boot.map",
                self.boot_ranges,
            ),
            (
                2u8,
                "ntfs-metadata",
                "complete MFT, MFTMirr, LogFile, Bitmap, attribute lists, and directory indexes",
                "02-ntfs-metadata.map",
                self.metadata_ranges,
            ),
            (
                3u8,
                "candidate-data",
                "directly recorded extents of selected candidates",
                "03-candidate-data.map",
                self.candidate_ranges,
            ),
        ];
        let mut phases = Vec::with_capacity(4);
        let mut previous_union: Option<Vec<MapRun>> = None;
        for (ordinal, id, description, mapfile, ranges) in selections {
            let runs = aligned_domain_runs(ranges, self.source_size, self.sector_size)?;
            let selected = bytes_with_status(&runs, MapRunStatus::Good);
            let overlap = previous_union
                .as_ref()
                .map(|previous| intersection_bytes(&runs, previous))
                .unwrap_or(0);
            let union = union_with_previous(&runs, previous_union.as_deref(), self.source_size);
            let cumulative = bytes_with_status(&union, MapRunStatus::Good);
            phases.push(make_phase(
                ordinal,
                id,
                description,
                mapfile,
                runs,
                self.source_size,
                selected - overlap,
                overlap,
                cumulative,
            ));
            previous_union = Some(union);
        }

        let priority_union = previous_union.ok_or_else(|| {
            Error::Other("internal rescue-plan error: missing priority coverage".into())
        })?;
        let priority_bytes = bytes_with_status(&priority_union, MapRunStatus::Good);
        let remainder_runs: Vec<MapRun> = priority_union
            .iter()
            .map(|run| MapRun {
                pos: run.pos,
                size: run.size,
                status: match run.status {
                    MapRunStatus::Good => MapRunStatus::Unknown,
                    MapRunStatus::Unknown | MapRunStatus::Bad => MapRunStatus::Good,
                },
            })
            .collect();
        validate_runs(&remainder_runs, self.source_size)?;
        let remainder_bytes = bytes_with_status(&remainder_runs, MapRunStatus::Good);
        phases.push(make_phase(
            4,
            "remainder",
            "optional completion pass over bytes outside the priority union",
            "04-remainder.map",
            remainder_runs,
            self.source_size,
            remainder_bytes,
            0,
            self.source_size,
        ));

        let mut pairwise = Vec::new();
        for later in 0..phases.len() {
            for earlier in 0..later {
                let bytes = intersection_bytes(&phases[earlier].runs, &phases[later].runs);
                if bytes > 0 {
                    pairwise.push(RescuePhaseOverlap {
                        earlier_phase: phases[earlier].id.clone(),
                        later_phase: phases[later].id.clone(),
                        overlap_bytes: bytes,
                    });
                }
            }
        }
        let selected_sum = phases[..3].iter().fold(0u64, |total, phase| {
            total.saturating_add(phase.selected_bytes)
        });
        let duplicate_priority_bytes = selected_sum.saturating_sub(priority_bytes);
        let uncovered = self.uncovered_candidates.len() as u64;
        let plan = RescuePlan {
            schema: 1,
            kind: "relift-ntfs-metadata-first-rescue-plan".into(),
            created: now_iso(),
            planning_only: true,
            session_id: session_id.into(),
            source: self.source,
            source_size: self.source_size,
            sector_size: self.sector_size,
            volumes: self.volumes,
            candidates_seen: self.candidates_seen,
            candidates_with_ranges: self.candidates_with_ranges,
            candidates_uncovered: uncovered,
            uncovered_candidates: self.uncovered_candidates,
            phases,
            overlap_accounting: RescueOverlapAccounting {
                unique_priority_bytes: priority_bytes,
                duplicate_priority_bytes,
                remainder_bytes,
                pairwise,
            },
            unknown_coverage: "Every phase map covers exactly [0, source_size); + bytes are selected and ? bytes are explicitly not selected by that phase.".into(),
            execution: RescueExecutionDescription {
                status: "planned_not_acquired".into(),
                native_phase_execution: "not_implemented".into(),
                native_phase_resume: "not_implemented".into(),
                ordered_phases: vec![
                    "01-boot.map".into(),
                    "02-ntfs-metadata.map".into(),
                    "03-candidate-data.map".into(),
                    "04-remainder.map (optional completion)".into(),
                ],
                overlap_policy: "Phase maps are independent logical selections. An ordered executor must carry forward acquired-good ranges and use new_bytes/overlap accounting to avoid duplicate reads.".into(),
                remainder_policy: "Phase 4 is optional full-source completion after phases 1-3; it is not started by planning and is not a native resume claim.".into(),
                remainder_instructions: "04-remainder.txt".into(),
            },
            warnings: self.warnings,
        };
        // Ensure serialization cannot accidentally hide incomplete map coverage.
        for phase in &plan.phases {
            validate_runs(&phase.runs, plan.source_size)?;
        }
        Ok(plan)
    }
}

fn aligned_domain_runs(
    ranges: Vec<Extent>,
    source_size: u64,
    sector_size: u32,
) -> Result<Vec<MapRun>> {
    let sector = sector_size as u64;
    let mut selected = Vec::with_capacity(ranges.len());
    for range in ranges {
        if range.length == 0 {
            continue;
        }
        let end = checked_range(range.offset, range.length, source_size)
            .and_then(|range| range.end())
            .ok_or_else(|| Error::Corrupt("rescue-plan range lies outside the source".into()))?;
        let start = range.offset / sector * sector;
        let aligned_end = end
            .checked_add(sector - 1)
            .map(|value| value / sector * sector)
            .unwrap_or(source_size)
            .min(source_size);
        if aligned_end > start {
            selected.push(MapRun {
                pos: start,
                size: aligned_end - start,
                status: MapRunStatus::Good,
            });
        }
    }
    let runs = normalize_runs(selected, source_size);
    validate_runs(&runs, source_size)?;
    Ok(runs)
}

#[allow(clippy::too_many_arguments)]
fn make_phase(
    ordinal: u8,
    id: &str,
    description: &str,
    mapfile: &str,
    runs: Vec<MapRun>,
    source_size: u64,
    new_bytes: u64,
    overlap: u64,
    cumulative: u64,
) -> RescuePhase {
    let selected_bytes = bytes_with_status(&runs, MapRunStatus::Good);
    RescuePhase {
        ordinal,
        id: id.into(),
        description: description.into(),
        mapfile: mapfile.into(),
        selected_ranges: runs
            .iter()
            .filter(|run| run.status == MapRunStatus::Good)
            .count(),
        selected_bytes,
        selected_coverage_percent: selected_bytes as f64 * 100.0 / source_size as f64,
        unknown_ranges: runs
            .iter()
            .filter(|run| run.status == MapRunStatus::Unknown)
            .count(),
        unknown_bytes: bytes_with_status(&runs, MapRunStatus::Unknown),
        new_bytes,
        overlap_with_previous_bytes: overlap,
        cumulative_selected_bytes: cumulative,
        runs,
    }
}

fn bytes_with_status(runs: &[MapRun], status: MapRunStatus) -> u64 {
    runs.iter()
        .filter(|run| run.status == status)
        .fold(0u64, |total, run| total.saturating_add(run.size))
}

fn union_with_previous(
    current: &[MapRun],
    previous: Option<&[MapRun]>,
    source_size: u64,
) -> Vec<MapRun> {
    let selected: Vec<MapRun> = current
        .iter()
        .chain(previous.into_iter().flatten())
        .filter(|run| run.status == MapRunStatus::Good)
        .copied()
        .collect();
    // normalize_runs takes ownership and also supplies all unknown gaps.
    normalize_runs(selected, source_size)
}

fn intersection_bytes(left: &[MapRun], right: &[MapRun]) -> u64 {
    let mut left_index = 0usize;
    let mut right_index = 0usize;
    let mut total = 0u64;
    while left_index < left.len() && right_index < right.len() {
        let a = left[left_index];
        let b = right[right_index];
        let a_end = a.pos.saturating_add(a.size);
        let b_end = b.pos.saturating_add(b.size);
        if a.status == MapRunStatus::Good && b.status == MapRunStatus::Good {
            let start = a.pos.max(b.pos);
            let end = a_end.min(b_end);
            total = total.saturating_add(end.saturating_sub(start));
        }
        if a_end <= b_end {
            left_index += 1;
        }
        if b_end <= a_end {
            right_index += 1;
        }
    }
    total
}

fn checked_range(offset: u64, length: u64, source_size: u64) -> Option<Extent> {
    let end = offset.checked_add(length)?;
    if offset > source_size || end > source_size {
        return None;
    }
    Some(Extent::new(offset, length))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidate::{Confidence, ConfidenceLabel, RecoveryMethod};
    use crate::mapfile::parse_mapfile;

    fn candidate(id: u64, data: DataLocation) -> Candidate {
        let mut candidate = Candidate::new(
            format!("candidate-{id}.bin"),
            4096,
            "bin",
            data,
            RecoveryMethod::Metadata,
            Confidence::new(ConfidenceLabel::Likely, 50, Vec::new()),
            "test",
        );
        candidate.id = id;
        candidate
    }

    #[test]
    fn plan_aligns_merges_and_discloses_uncovered_candidates() {
        let mut builder = RescueDomainBuilder::new(16 * 1024, 512).unwrap();
        builder.add_boot_region(0, 512).unwrap();
        builder
            .add_candidate(&candidate(
                1,
                DataLocation::extents(vec![Extent::new(1000, 100), Extent::new(600, 100)]),
            ))
            .unwrap();
        builder
            .add_candidate(&candidate(2, DataLocation::raw(4096, 512)))
            .unwrap();
        builder
            .add_candidate(&candidate(3, DataLocation::resident(b"small".to_vec())))
            .unwrap();
        let plan = builder.finish().unwrap();

        assert_eq!(plan.candidates_seen, 3);
        assert_eq!(plan.candidates_with_ranges, 2);
        assert_eq!(plan.candidates_uncovered, 1);
        // The boot sector is adjacent to the first file extent, so they form
        // one continuous physical range rather than two separate runs.
        assert_eq!(plan.domain_ranges, 2);
        assert_eq!(plan.domain_bytes, 512 + 1024 + 512);
        validate_runs(&plan.runs, 16 * 1024).unwrap();
        assert_eq!(plan.warnings.len(), 1);

        let parsed = parse_mapfile(&plan.mapfile_text()).unwrap();
        validate_runs(&parsed.runs, 16 * 1024).unwrap();
        assert_eq!(parsed.good_bytes(), plan.domain_bytes);
        assert!(parsed
            .runs
            .iter()
            .any(|run| { run.pos == 0 && run.size == 1536 && run.status == MapRunStatus::Good }));
        assert!(parsed
            .runs
            .iter()
            .any(|run| { run.pos == 4096 && run.size == 512 && run.status == MapRunStatus::Good }));
    }

    #[test]
    fn compressed_segments_and_sparse_holes_are_handled_separately() {
        let mut builder = RescueDomainBuilder::new(32 * 1024, 4096).unwrap();
        let data = DataLocation::segments(vec![
            Segment::data(5000, 10),
            Segment::zero(9999),
            Segment::data(7000, 10),
        ]);
        builder.add_candidate(&candidate(1, data)).unwrap();
        let plan = builder.finish().unwrap();
        // Both data pieces fall in the same 4 KiB sector; the logical hole does
        // not create a source read and does not split the physical domain.
        assert_eq!(plan.domain_bytes, 4096);
        assert_eq!(plan.domain_ranges, 1);
    }

    #[test]
    fn malformed_extents_fail_the_whole_plan() {
        let mut builder = RescueDomainBuilder::new(4096, 512).unwrap();
        let error = builder
            .add_candidate(&candidate(7, DataLocation::raw(4000, 97)))
            .unwrap_err();
        assert!(error.to_string().contains("candidate 7"), "{error}");
        assert!(error.to_string().contains("refusing"), "{error}");

        let mut overflow = RescueDomainBuilder::new(u64::MAX, 512).unwrap();
        assert!(overflow
            .add_candidate(&candidate(8, DataLocation::raw(u64::MAX - 1, 4)))
            .is_err());
    }

    #[test]
    fn empty_or_unmappable_selection_is_not_written() {
        let builder = RescueDomainBuilder::new(4096, 512).unwrap();
        assert!(builder.finish().is_err());
        let mut builder = RescueDomainBuilder::new(4096, 512).unwrap();
        builder
            .add_candidate(&candidate(1, DataLocation::none()))
            .unwrap();
        let error = builder.finish().unwrap_err();
        assert!(error.to_string().contains("no source-backed extents"));
    }

    #[test]
    fn sector_geometry_is_validated() {
        assert!(RescueDomainBuilder::new(4096, 0).is_err());
        assert!(RescueDomainBuilder::new(4096, 1000).is_err());
        assert!(RescueDomainBuilder::new(0, 512).is_err());
    }
}
