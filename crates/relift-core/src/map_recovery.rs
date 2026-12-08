//! Mapfile-aware recovery planning and read enforcement.
//!
//! A ddrescue mapfile is evidence about which source bytes were actually
//! rescued. It is not a hint that recovery code may ignore: known-bad and
//! unfinished ranges must not be read again from a failing device, and bytes
//! substituted for those ranges must never be called verified original data.
//! Raw frontends also preflight actual-geometry identity samples before any
//! fingerprint content is read, so the guarantee is not limited to file payloads.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::candidate::{Candidate, DataLocation, Extent, Segment};
use crate::error::{Error, Result};
use crate::mapfile::{load_mapfile, validate_runs, MapRun, MapRunStatus, Mapfile};
use crate::source::ReadOnlySource;

/// Recoverability of the source reads required by one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceCoverageState {
    /// No physical source read is needed (resident, extracted, or empty data).
    NotApplicable,
    /// Every required source byte is marked rescued.
    Rescued,
    /// At least one required byte is bad or unfinished, but some are rescued.
    Partial,
    /// No required source byte is marked rescued.
    Unreadable,
}

/// Unique physical source-byte coverage for a candidate.
///
/// Overlapping extents are counted once. Logical sparse holes and bytes already
/// stored in the session are excluded because recovery does not read them from
/// the evidence source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceCoverage {
    pub state: SourceCoverageState,
    pub required_bytes: u64,
    pub good_bytes: u64,
    pub bad_bytes: u64,
    /// Non-tried, non-trimmed, non-scraped, fill, or generate ranges. These are
    /// unfinished, not known-good and not necessarily permanently unreadable.
    pub untried_bytes: u64,
}

impl SourceCoverage {
    pub fn has_missing(self) -> bool {
        self.bad_bytes > 0 || self.untried_bytes > 0
    }

    pub fn missing_bytes(self) -> u64 {
        self.bad_bytes.saturating_add(self.untried_bytes)
    }

    pub fn description(self) -> String {
        if self.required_bytes == 0 {
            return "candidate requires no physical source reads".into();
        }
        format!(
            "mapfile coverage: {} of {} required source bytes rescued; {} bad, {} untried/unfinished",
            self.good_bytes, self.required_bytes, self.bad_bytes, self.untried_bytes
        )
    }
}

/// A validated map covering exactly one opened source.
#[derive(Debug, Clone)]
pub struct RecoveryMap {
    runs: Box<[MapRun]>,
    source_size: u64,
    origin: Option<PathBuf>,
}

impl RecoveryMap {
    /// Load a strict ddrescue/Relift map. Gaps, overlap, and a size mismatch are
    /// rejected instead of guessing which source the map describes.
    pub fn load(path: impl AsRef<Path>, source_size: u64) -> Result<Self> {
        let path = path.as_ref();
        let mapfile = load_mapfile(path)?;
        let mut map = Self::from_mapfile(&mapfile, source_size)?;
        map.origin = Some(path.to_path_buf());
        Ok(map)
    }

    pub fn from_mapfile(mapfile: &Mapfile, source_size: u64) -> Result<Self> {
        if source_size == 0 {
            return Err(Error::invalid(
                "a recovery map cannot describe an empty evidence source",
            ));
        }
        validate_runs(&mapfile.runs, source_size).map_err(|error| {
            Error::Corrupt(format!(
                "recovery map must contain contiguous, non-overlapping runs covering exactly {source_size} source bytes: {error}"
            ))
        })?;
        Ok(Self {
            runs: mapfile.runs.clone().into_boxed_slice(),
            source_size,
            origin: None,
        })
    }

    pub fn origin(&self) -> Option<&Path> {
        self.origin.as_deref()
    }

    pub fn source_size(&self) -> u64 {
        self.source_size
    }

    pub fn ensure_source_size(&self, actual_size: u64) -> Result<()> {
        if actual_size != self.source_size {
            return Err(Error::SourceMismatch(format!(
                "recovery map describes {} bytes but the opened source has {actual_size}",
                self.source_size
            )));
        }
        Ok(())
    }

    /// Calculate map coverage for precisely the source ranges that recovery may
    /// read. Cluster slack beyond `Candidate::size` is not counted.
    pub fn coverage_for(&self, candidate: &Candidate) -> Result<SourceCoverage> {
        let ranges = self.candidate_ranges(candidate)?;
        self.coverage_of_ranges(&ranges)
    }

    /// Validate actual raw geometry and every identity sample before fingerprint
    /// content is read. This is the exact guard used by the map-aware opener.
    pub fn preflight_raw_identity(&self, actual_size: u64) -> Result<()> {
        self.ensure_source_size(actual_size)?;
        self.ensure_identity_samples_rescued()
    }

    /// Refuse a raw open when the existing identity algorithm would read any
    /// bad or unfinished range. This must run before fingerprint sampling.
    /// Operators should use the rescued image when this check fails; fingerprint
    /// verification is never bypassed to force a raw recovery through.
    pub fn ensure_identity_samples_rescued(&self) -> Result<()> {
        let ranges: Vec<Extent> = crate::source::identity_sample_ranges(self.source_size)
            .into_iter()
            .map(|(offset, length)| Extent::new(offset, length))
            .collect();
        let coverage = self.coverage_of_ranges(&ranges)?;
        if coverage.has_missing() {
            return Err(Error::invalid(format!(
                "refusing raw-device identity sampling: mapfile marks {} sampled bytes bad and {} untried/unfinished. Open the rescued image instead so no non-rescued physical range is read",
                coverage.bad_bytes, coverage.untried_bytes
            )));
        }
        Ok(())
    }

    fn coverage_of_ranges(&self, ranges: &[Extent]) -> Result<SourceCoverage> {
        let mut coverage = SourceCoverage {
            state: SourceCoverageState::NotApplicable,
            required_bytes: 0,
            good_bytes: 0,
            bad_bytes: 0,
            untried_bytes: 0,
        };
        for range in ranges {
            self.add_range_coverage(*range, &mut coverage)?;
        }
        coverage.state = if coverage.required_bytes == 0 {
            SourceCoverageState::NotApplicable
        } else if coverage.good_bytes == coverage.required_bytes {
            SourceCoverageState::Rescued
        } else if coverage.good_bytes == 0 {
            SourceCoverageState::Unreadable
        } else {
            SourceCoverageState::Partial
        };
        Ok(coverage)
    }

    fn add_range_coverage(&self, range: Extent, coverage: &mut SourceCoverage) -> Result<()> {
        let end = range
            .end()
            .filter(|end| *end <= self.source_size)
            .ok_or_else(|| {
                Error::Corrupt(format!(
                    "candidate source range {:#x}+{:#x} exceeds the mapped source size {:#x}",
                    range.offset, range.length, self.source_size
                ))
            })?;
        let mut at = range.offset;
        while at < end {
            let (status, run_end) = self.status_and_run_end(at)?;
            let take = (end - at).min(run_end - at);
            coverage.required_bytes = coverage.required_bytes.saturating_add(take);
            match status {
                MapRunStatus::Good => {
                    coverage.good_bytes = coverage.good_bytes.saturating_add(take)
                }
                MapRunStatus::Bad => coverage.bad_bytes = coverage.bad_bytes.saturating_add(take),
                MapRunStatus::Unknown => {
                    coverage.untried_bytes = coverage.untried_bytes.saturating_add(take)
                }
            }
            at += take;
        }
        Ok(())
    }

    fn status_and_run_end(&self, offset: u64) -> Result<(MapRunStatus, u64)> {
        if offset >= self.source_size {
            return Err(Error::Corrupt(format!(
                "source offset {offset:#x} is outside the mapped source"
            )));
        }
        let index = self
            .runs
            .partition_point(|run| run.pos.saturating_add(run.size) <= offset);
        let run = self.runs.get(index).ok_or_else(|| {
            Error::Corrupt(format!("mapfile has no run containing offset {offset:#x}"))
        })?;
        let end = run
            .pos
            .checked_add(run.size)
            .ok_or_else(|| Error::Corrupt("mapfile run end overflow during recovery".into()))?;
        if offset < run.pos || offset >= end {
            return Err(Error::Corrupt(format!(
                "mapfile does not cover source offset {offset:#x}"
            )));
        }
        Ok((run.status, end))
    }

    fn candidate_ranges(&self, candidate: &Candidate) -> Result<Vec<Extent>> {
        let mut ranges = Vec::new();
        let mut remaining = candidate.size;
        match &candidate.data {
            DataLocation::Extents { extents } => {
                for extent in extents {
                    push_limited(&mut ranges, extent.offset, extent.length, &mut remaining);
                }
            }
            DataLocation::Raw { offset, length } => {
                push_limited(&mut ranges, *offset, *length, &mut remaining);
            }
            DataLocation::Segments { segments } => {
                for segment in segments {
                    match segment {
                        Segment::Data { offset, length } => {
                            push_limited(&mut ranges, *offset, *length, &mut remaining);
                        }
                        Segment::Zero { length } => {
                            remaining = remaining.saturating_sub((*length).min(remaining));
                        }
                    }
                }
            }
            DataLocation::NtfsCompressed { units } => {
                let mut logical_written = 0u64;
                for unit in units {
                    if logical_written >= candidate.size {
                        break;
                    }
                    if unit.logical == 0 {
                        continue;
                    }
                    if unit.stored > 0 {
                        // The recovery reader buffers every stored segment before
                        // decoding a unit, even when this is the final logical unit.
                        for segment in &unit.segments {
                            if let Segment::Data { offset, length } = segment {
                                ranges.push(Extent::new(*offset, *length));
                            }
                        }
                    }
                    logical_written = logical_written
                        .saturating_add(unit.logical.min(candidate.size - logical_written));
                }
            }
            DataLocation::Resident { .. } | DataLocation::Extracted { .. } | DataLocation::None => {
            }
        }

        ranges.retain(|range| range.length > 0);
        for range in &ranges {
            let end = range.end().ok_or_else(|| {
                Error::Corrupt("candidate source range overflows the offset space".into())
            })?;
            if end > self.source_size {
                return Err(Error::Corrupt(format!(
                    "candidate source range {:#x}..{end:#x} exceeds the mapped source size {:#x}",
                    range.offset, self.source_size
                )));
            }
        }
        ranges.sort_by_key(|range| range.offset);
        let mut unique: Vec<Extent> = Vec::with_capacity(ranges.len());
        for range in ranges {
            if let Some(last) = unique.last_mut() {
                let last_end = last.end().ok_or_else(|| {
                    Error::Corrupt("merged source range overflows the offset space".into())
                })?;
                if range.offset <= last_end {
                    let end = range.end().ok_or_else(|| {
                        Error::Corrupt("candidate source range end overflow".into())
                    })?;
                    last.length = last_end.max(end) - last.offset;
                    continue;
                }
            }
            unique.push(range);
        }
        Ok(unique)
    }
}

/// Open a source while enforcing map coverage even during raw identity sampling.
///
/// Raw handles are first opened only for actual geometry. A size mismatch or a
/// non-rescued identity sample closes that handle and aborts before fingerprint
/// content is read. Image sources retain their normal identity validation.
pub fn open_source_with_recovery_map(
    path: impl AsRef<Path>,
    map: &RecoveryMap,
) -> Result<Box<dyn ReadOnlySource>> {
    let path = path.as_ref();
    if crate::source::looks_like_device(path) {
        let source =
            crate::source::RawDeviceSource::open_with_identity_preflight(path, |actual_size| {
                map.preflight_raw_identity(actual_size)
            })?;
        return Ok(Box::new(source));
    }
    let source = crate::source::open_source(path)?;
    map.ensure_source_size(source.len())?;
    Ok(source)
}

fn push_limited(ranges: &mut Vec<Extent>, offset: u64, length: u64, remaining: &mut u64) {
    if *remaining == 0 {
        return;
    }
    let take = length.min(*remaining);
    if take > 0 {
        ranges.push(Extent::new(offset, take));
        *remaining -= take;
    }
}

/// Read-only adapter that enforces map state on every recovery read.
///
/// With `zero_fill_missing=false`, any read touching a non-rescued byte fails.
/// With it enabled, only those sub-ranges are replaced by zeroes; adjacent good
/// bytes still come from the original source. The caller separately marks the
/// resulting file partial and unverified.
pub(crate) struct MapAwareSource<'a> {
    inner: &'a dyn ReadOnlySource,
    map: &'a RecoveryMap,
    zero_fill_missing: bool,
}

impl<'a> MapAwareSource<'a> {
    pub(crate) fn new(
        inner: &'a dyn ReadOnlySource,
        map: &'a RecoveryMap,
        zero_fill_missing: bool,
    ) -> Result<Self> {
        if inner.len() != map.source_size {
            return Err(Error::SourceMismatch(format!(
                "mapfile describes {} bytes but the opened source has {}",
                map.source_size,
                inner.len()
            )));
        }
        Ok(Self {
            inner,
            map,
            zero_fill_missing,
        })
    }
}

impl fmt::Debug for MapAwareSource<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MapAwareSource")
            .field("source_size", &self.map.source_size)
            .field("zero_fill_missing", &self.zero_fill_missing)
            .finish_non_exhaustive()
    }
}

impl ReadOnlySource for MapAwareSource<'_> {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.len() {
            return Ok(0);
        }
        let wanted = buf
            .len()
            .min(usize::try_from(self.len() - offset).unwrap_or(usize::MAX));
        let mut done = 0usize;
        while done < wanted {
            let at = offset + done as u64;
            let (status, run_end) = self.map.status_and_run_end(at)?;
            let take = (wanted - done).min(usize::try_from(run_end - at).unwrap_or(usize::MAX));
            match status {
                MapRunStatus::Good => {
                    let read = self.inner.read_at(at, &mut buf[done..done + take])?;
                    if read == 0 {
                        break;
                    }
                    done += read;
                }
                MapRunStatus::Bad | MapRunStatus::Unknown => {
                    if !self.zero_fill_missing {
                        return Err(Error::Other(format!(
                            "refusing to read {} source bytes at {at:#x}: mapfile marks them {}",
                            take,
                            if status == MapRunStatus::Bad {
                                "bad"
                            } else {
                                "untried/unfinished"
                            }
                        )));
                    }
                    buf[done..done + take].fill(0);
                    done += take;
                }
            }
        }
        Ok(done)
    }

    fn identity(&self) -> crate::source::SourceIdentity {
        self.inner.identity()
    }

    fn is_same_file(&self, file: &std::fs::File) -> Result<bool> {
        self.inner.is_same_file(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidate::{Confidence, ConfidenceLabel, NtfsCompressedUnit, RecoveryMethod};
    use crate::mapfile::parse_mapfile;
    use crate::source::{BufferSource, SourceIdentity};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn map(text: &str, size: u64) -> RecoveryMap {
        RecoveryMap::from_mapfile(&parse_mapfile(text).unwrap(), size).unwrap()
    }

    fn candidate(data: DataLocation, size: u64) -> Candidate {
        Candidate::new(
            "item.bin",
            size,
            "bin",
            data,
            RecoveryMethod::Metadata,
            Confidence::new(ConfidenceLabel::Likely, 50, Vec::new()),
            "test",
        )
    }

    #[test]
    fn coverage_distinguishes_good_bad_and_unfinished_ranges() {
        let map = map("0 4 +\n4 3 -\n7 3 ?\n10 6 +\n", 16);
        let mixed = map
            .coverage_for(&candidate(DataLocation::raw(2, 10), 10))
            .unwrap();
        assert_eq!(mixed.state, SourceCoverageState::Partial);
        assert_eq!(mixed.required_bytes, 10);
        assert_eq!(mixed.good_bytes, 4);
        assert_eq!(mixed.bad_bytes, 3);
        assert_eq!(mixed.untried_bytes, 3);

        let unreadable = map
            .coverage_for(&candidate(DataLocation::raw(4, 6), 6))
            .unwrap();
        assert_eq!(unreadable.state, SourceCoverageState::Unreadable);
        assert_eq!(unreadable.good_bytes, 0);

        let rescued = map
            .coverage_for(&candidate(DataLocation::raw(0, 4), 4))
            .unwrap();
        assert_eq!(rescued.state, SourceCoverageState::Rescued);
        assert!(!rescued.has_missing());
    }

    #[test]
    fn coverage_excludes_holes_resident_data_slack_and_duplicate_extents() {
        let map = map("0 4096 +\n4096 4096 ?\n", 8192);
        let sparse = candidate(
            DataLocation::segments(vec![
                Segment::data(100, 10),
                Segment::zero(5000),
                Segment::data(200, 10),
            ]),
            5020,
        );
        let coverage = map.coverage_for(&sparse).unwrap();
        assert_eq!(coverage.state, SourceCoverageState::Rescued);
        assert_eq!(coverage.required_bytes, 20);

        let resident = map
            .coverage_for(&candidate(DataLocation::resident(vec![1; 100]), 100))
            .unwrap();
        assert_eq!(resident.state, SourceCoverageState::NotApplicable);
        assert_eq!(resident.required_bytes, 0);

        let slack = map
            .coverage_for(&candidate(DataLocation::raw(0, 4096), 100))
            .unwrap();
        assert_eq!(slack.required_bytes, 100);
        assert_eq!(slack.state, SourceCoverageState::Rescued);

        let duplicate = map
            .coverage_for(&candidate(
                DataLocation::extents(vec![Extent::new(0, 100), Extent::new(50, 100)]),
                150,
            ))
            .unwrap();
        assert_eq!(duplicate.required_bytes, 100);
    }

    #[test]
    fn compressed_coverage_includes_stored_segments_but_not_logical_holes() {
        let map = map("0 100 +\n100 100 ?\n", 200);
        let compressed = candidate(
            DataLocation::ntfs_compressed(vec![NtfsCompressedUnit {
                segments: vec![
                    Segment::data(0, 20),
                    Segment::zero(30),
                    Segment::data(50, 20),
                ],
                stored: 70,
                logical: 200,
            }]),
            200,
        );
        let coverage = map.coverage_for(&compressed).unwrap();
        assert_eq!(coverage.required_bytes, 40);
        assert_eq!(coverage.good_bytes, 40);
        assert_eq!(coverage.state, SourceCoverageState::Rescued);
    }

    #[test]
    fn invalid_or_wrong_sized_maps_fail_closed() {
        let wrong_size = parse_mapfile("0 100 +\n").unwrap();
        assert!(RecoveryMap::from_mapfile(&wrong_size, 101).is_err());
        let overlap = parse_mapfile("0 60 +\n50 50 ?\n").unwrap();
        assert!(RecoveryMap::from_mapfile(&overlap, 100).is_err());
        let gap = parse_mapfile("0 50 +\n60 40 ?\n").unwrap();
        assert!(RecoveryMap::from_mapfile(&gap, 100).is_err());
    }

    #[test]
    fn raw_identity_preflight_rejects_non_rescued_samples_before_open() {
        let size = 2 * 64 * 1024 + 17;
        let incomplete = map("0 65536 +\n65536 65553 ?\n", size);
        let error = incomplete.preflight_raw_identity(size).unwrap_err();
        assert!(error.to_string().contains("identity sampling"));
        assert!(error.to_string().contains("rescued image"));

        let complete = map(&format!("0 {size} +\n"), size);
        complete.preflight_raw_identity(size).unwrap();
        let mismatch = complete.preflight_raw_identity(size + 1).unwrap_err();
        assert!(mismatch.to_string().contains("describes"));
    }

    #[derive(Debug)]
    struct CountingSource {
        inner: BufferSource,
        bad_reads: AtomicUsize,
        bad_start: u64,
        bad_end: u64,
    }

    impl ReadOnlySource for CountingSource {
        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            if offset < self.bad_end && offset + buf.len() as u64 > self.bad_start {
                self.bad_reads.fetch_add(1, Ordering::SeqCst);
                return Err(Error::Other("forbidden bad-range read".into()));
            }
            self.inner.read_at(offset, buf)
        }

        fn identity(&self) -> SourceIdentity {
            self.inner.identity()
        }
    }

    #[test]
    fn read_adapter_never_touches_bad_ranges_and_zero_fills_only_missing_bytes() {
        let inner = BufferSource::new((0u8..16).collect::<Vec<_>>());
        let source = CountingSource {
            inner,
            bad_reads: AtomicUsize::new(0),
            bad_start: 4,
            bad_end: 10,
        };
        let map = map("0 4 +\n4 3 -\n7 3 ?\n10 6 +\n", 16);
        let mapped = MapAwareSource::new(&source, &map, true).unwrap();
        let mut output = [0xAA; 16];
        mapped.read_exact_at(0, &mut output).unwrap();
        assert_eq!(&output[..4], &[0, 1, 2, 3]);
        assert_eq!(&output[4..10], &[0; 6]);
        assert_eq!(&output[10..], &[10, 11, 12, 13, 14, 15]);
        assert_eq!(source.bad_reads.load(Ordering::SeqCst), 0);

        let strict = MapAwareSource::new(&source, &map, false).unwrap();
        assert!(strict.read_at(0, &mut [0; 16]).is_err());
        assert_eq!(source.bad_reads.load(Ordering::SeqCst), 0);
    }
}
