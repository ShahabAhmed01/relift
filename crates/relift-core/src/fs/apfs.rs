//! APFS (Apple File System) identification boundary.
//!
//! Relift currently identifies APFS containers in [`super::probe`]. It does not
//! implement APFS metadata undelete. In particular, object-map resolution,
//! checkpoint selection, B-tree records, snapshots, clones, space sharing and
//! extent references must all be decoded and validated before a candidate can
//! be emitted safely.

use crate::error::Result;
use crate::fs::{CandidateSink, FsKind, FsScanOptions, FsSummary, VolumeRef};
use crate::source::ReadOnlySource;

/// Report APFS as identified without inventing metadata candidates.
///
/// The previous experimental scanner used fixed volume/B-tree offsets and could
/// label candidates `Verified` without establishing their extents. Failing
/// closed is safer than returning files whose provenance cannot be established.
/// Deep signature carving remains available through the normal scan pipeline.
pub fn scan(
    _src: &dyn ReadOnlySource,
    _volume: &VolumeRef,
    _options: &FsScanOptions,
    _sink: &mut dyn CandidateSink,
) -> Result<FsSummary> {
    let mut summary = FsSummary::new(FsKind::Apfs, None);
    summary.warnings.push(
        "APFS is identified, but metadata-based deleted-file recovery is not implemented; no files were enumerated"
            .into(),
    );
    Ok(summary)
}
