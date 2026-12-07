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
use crate::mapfile::{normalize_runs, render_mapfile, validate_runs, MapRun, MapRunStatus};
use crate::session::now_iso;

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
