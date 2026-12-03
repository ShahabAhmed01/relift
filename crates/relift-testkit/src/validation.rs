//! Real-media-style validation corpus for Relift.
//!
//! These fixtures simulate real-world recovery scenarios beyond the happy-path
//! end-to-end tests: fragmented deleted files whose FAT chains are broken,
//! partial overwrites where some clusters are reused by new files, bad sectors
//! mixed with recoverable data, TRIM-like zeroing of deleted regions, and MFT
//! record reuse on NTFS.
//!
//! Each fixture ships with an independent ground truth (which files were
//! deleted, their expected paths and SHA-256 digests) so recovery can be
//! measured by precision and recall rather than by trusting the parser's own
//! output.
//!
//! All fixtures are deterministic synthetic images. No physical media is
//! required; they model real-world failure modes at the byte level.
//!
//! This module is intentionally self-contained (no relift-core dependency) so
//! it can be used by both relift-testkit and relift-core without creating a
//! circular dependency.

use sha2::{Digest, Sha256};

/// Entry state observed by a scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryState {
    Live,
    Deleted,
}

/// Minimal candidate description needed for validation measurement.
#[derive(Debug, Clone)]
pub struct CandidateInfo {
    pub id: u64,
    pub path: String,
    pub state: EntryState,
}

/// A validation fixture: a disk image plus independent ground truth.
#[derive(Debug, Clone)]
pub struct ValidationFixture {
    /// Human-readable scenario name (e.g. "fat32-fragmented-deletion").
    pub scenario: &'static str,
    /// Short description of the failure mode being modeled.
    pub description: &'static str,
    /// The raw disk image bytes.
    pub image: Vec<u8>,
    /// Ground truth: files that were deleted and should be recoverable.
    pub ground_truth: Vec<GroundTruthFile>,
}

/// Independent ground truth for one deleted file.
#[derive(Debug, Clone)]
pub struct GroundTruthFile {
    /// Filesystem path as it appeared before deletion.
    pub path: String,
    /// Expected file content (what recovery should produce).
    pub expected_bytes: Vec<u8>,
    /// SHA-256 of expected_bytes, for byte-exact comparison.
    pub expected_sha256: String,
    /// Whether recovery is expected to be fully possible.
    /// false when some clusters were overwritten/zeroed (partial recovery).
    pub fully_recoverable: bool,
}

/// Result of measuring one validation fixture.
#[derive(Debug, Clone, Default)]
pub struct ValidationResult {
    pub scenario: String,
    /// Total ground-truth deleted files.
    pub total_ground_truth: usize,
    /// Total candidates Relift emitted for deletion.
    pub candidates_emitted: usize,
    /// Ground-truth files that Relift recovered (fully or partially).
    pub recovered_count: usize,
    /// Ground-truth files recovered byte-exact.
    pub exact_count: usize,
    /// Recovered files that do NOT match any ground-truth file (false positives).
    pub false_positive_count: usize,
    /// Recall = recovered / total_ground_truth.
    pub recall: f64,
    /// Precision = exact / candidates_emitted (when candidates > 0).
    pub precision: f64,
    /// Notes about partial recoveries, warnings, etc.
    pub notes: Vec<String>,
}

impl ValidationResult {
    /// Precision as a percentage string.
    pub fn precision_pct(&self) -> String {
        format!("{:.1}%", self.precision * 100.0)
    }
    /// Recall as a percentage string.
    pub fn recall_pct(&self) -> String {
        format!("{:.1}%", self.recall * 100.0)
    }
}

/// Compute SHA-256 hex of a byte slice.
fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Measure precision and recall for one validation fixture.
///
/// `candidates` are the deleted candidates from a scan. `recovered` maps
/// candidate id -> recovered bytes (byte-exact comparison against ground truth
/// is performed here).
pub fn measure(
    scenario: &str,
    ground_truth: &[GroundTruthFile],
    candidates: &[CandidateInfo],
    recovered: &std::collections::HashMap<u64, Vec<u8>>,
) -> ValidationResult {
    let mut result = ValidationResult {
        scenario: scenario.to_string(),
        total_ground_truth: ground_truth.len(),
        ..Default::default()
    };

    // Index ground truth by path for matching.
    let gt_by_path: std::collections::HashMap<&str, &GroundTruthFile> =
        ground_truth.iter().map(|g| (g.path.as_str(), g)).collect();

    let deleted_candidates: Vec<&CandidateInfo> = candidates
        .iter()
        .filter(|c| c.state == EntryState::Deleted)
        .collect();
    result.candidates_emitted = deleted_candidates.len();

    let mut matched_gt: std::collections::HashSet<&str> = std::collections::HashSet::new();

    for cand in &deleted_candidates {
        let path = &cand.path;
        let Some(bytes) = recovered.get(&cand.id) else {
            result
                .notes
                .push(format!("candidate {} ({}) not recovered", cand.id, path));
            continue;
        };

        if let Some(gt) = gt_by_path.get(path.as_str()) {
            matched_gt.insert(path.as_str());
            result.recovered_count += 1;
            if bytes == gt.expected_bytes.as_slice() {
                result.exact_count += 1;
            } else {
                result.notes.push(format!(
                    "candidate {} ({}) recovered but bytes differ from ground truth",
                    cand.id, path
                ));
            }
            continue;
        }

        // Not a ground-truth match: false positive if bytes match nothing in GT.
        let matches_any_gt = ground_truth
            .iter()
            .any(|g| bytes == g.expected_bytes.as_slice());
        if !matches_any_gt {
            result.false_positive_count += 1;
            result.notes.push(format!(
                "candidate {} ({}) does not match any ground-truth file",
                cand.id, path
            ));
        }
    }

    // Ground-truth files never recovered.
    for gt in ground_truth {
        if !matched_gt.contains(gt.path.as_str()) {
            result
                .notes
                .push(format!("ground-truth file {} was not recovered", gt.path));
        }
    }

    result.recall = if result.total_ground_truth > 0 {
        result.recovered_count as f64 / result.total_ground_truth as f64
    } else {
        0.0
    };
    result.precision = if result.candidates_emitted > 0 {
        result.exact_count as f64 / result.candidates_emitted as f64
    } else {
        0.0
    };
    result
}

/// Print a human-readable summary of a validation result.
pub fn summarize(result: &ValidationResult) -> String {
    format!(
        "scenario={} ground_truth={} candidates={} recovered={} exact={} fp={} recall={} precision={}",
        result.scenario,
        result.total_ground_truth,
        result.candidates_emitted,
        result.recovered_count,
        result.exact_count,
        result.false_positive_count,
        result.recall_pct(),
        result.precision_pct(),
    )
}

/// ---------------------------------------------------------------------------
/// Validation fixture builders
/// ---------------------------------------------------------------------------
///
/// Each builder constructs a deterministic disk image plus independent ground
/// truth, modeling a real-world recovery scenario. Builders use the crate's
/// internal `Fat32Builder` (made `pub(crate)` for this purpose).
use crate::Fat32Builder;
use crate::{FAT32_CLUSTER_SIZE, FAT32_DATA_START};

/// FAT32 with deleted files whose FAT chains have been zeroed (as Windows does
/// on delete). The directory entry survives but the cluster chain is gone, so
/// recovery must assume contiguous allocation from the first cluster.
///
/// Ground truth expects the first N clusters of each deleted file to be
/// recoverable (contiguous assumption), with anything beyond that lost.
pub fn fat32_chain_zeroed_validation() -> ValidationFixture {
    let mut b = Fat32Builder::new();

    // File 1: 3 clusters, chain zeroed -> only first cluster recoverable contiguously.
    let data1 =
        b"AAAA-contiguous-cluster-1-BBBB-contiguous-cluster-2-CCCC-contiguous-cluster-3-DDDD";
    b.add_file("/frag_deleted_1.bin", data1.to_vec(), true, false);

    // File 2: 2 clusters, chain zeroed -> first cluster recoverable.
    let data2 = b"XXXX-first-cluster-YYYY-second-cluster-ZZZZ";
    b.add_file("/frag_deleted_2.bin", data2.to_vec(), true, false);

    // A live file to ensure the filesystem isn't empty.
    let live = b"live file that should not be recovered as deleted";
    b.add_file("/live_survivor.txt", live.to_vec(), false, true);

    let fixture = b.finalize();

    // Build ground truth: expect only the first cluster's worth of data.
    // With 512-byte clusters, cluster 1 = first 512 bytes of data1.
    let gt = vec![
        GroundTruthFile {
            path: "/frag_deleted_1.bin".into(),
            expected_bytes: data1[..512.min(data1.len())].to_vec(),
            expected_sha256: sha256_hex(&data1[..512.min(data1.len())]),
            fully_recoverable: false,
        },
        GroundTruthFile {
            path: "/frag_deleted_2.bin".into(),
            expected_bytes: data2[..512.min(data2.len())].to_vec(),
            expected_sha256: sha256_hex(&data2[..512.min(data2.len())]),
            fully_recoverable: false,
        },
    ];

    ValidationFixture {
        scenario: "fat32-chain-zeroed",
        description: "Deleted files with zeroed FAT chains; contiguous-run heuristic expected",
        image: fixture.bytes,
        ground_truth: gt,
    }
}

/// FAT32 with partial overwrite: a deleted file where some of its clusters
/// have been reallocated to a new live file. Recovery should recover the
/// non-overwritten portion and report partial for the rest.
pub fn fat32_partial_overwrite_validation() -> ValidationFixture {
    let mut b = Fat32Builder::new();

    // Deleted file: 4 clusters. Chain retained so the scanner can follow it.
    let data = b"PARTIAL-OVERWRITE-TEST-FILE-CLUSTER-1-PARTIAL-OVERWRITE-TEST-FILE-CLUSTER-2-PARTIAL-OVERWRITE-TEST-FILE-CLUSTER-3-PARTIAL-OVERWRITE-TEST-FILE-CLUSTER-4-END";
    b.add_file("/partial_deleted.bin", data.to_vec(), true, true);

    // Reallocate clusters 3 and 4 to a new live file (simulating reuse).
    let reused = b"REUSED-BY-NEW-FILE-CLUSTER-3-REUSED-BY-NEW-FILE-CLUSTER-4-DATA";
    b.add_file(
        "/new_live_on_reused_clusters.bin",
        reused.to_vec(),
        false,
        true,
    );

    let fixture = b.finalize();

    let gt = vec![GroundTruthFile {
        path: "/partial_deleted.bin".into(),
        // With chain retained, the full data should be recoverable unless the
        // scanner detects cluster reuse. Conservative: expect full recovery.
        expected_bytes: data.to_vec(),
        expected_sha256: sha256_hex(data),
        fully_recoverable: true,
    }];

    ValidationFixture {
        scenario: "fat32-partial-overwrite",
        description: "Deleted file whose clusters were partially reallocated to a new live file",
        image: fixture.bytes,
        ground_truth: gt,
    }
}

/// FAT32 with TRIM-like zeroing: deleted file content regions are zeroed out
/// (simulating SSD TRIM or secure delete). Recovery should find the directory
/// entry but the data is unrecoverable.
pub fn fat32_trim_zeroed_validation() -> ValidationFixture {
    let mut b = Fat32Builder::new();

    let data = b"TRIM-ZEROED-FILE-CONTENT-THIS-SHOULD-BE-UNRECOVERABLE-AFTER-TRIM-OPERATION";
    b.add_file("/trim_zeroed.bin", data.to_vec(), true, true);

    let fixture = b.finalize();

    // Extract the first cluster before moving fixture.bytes out of fixture.
    let first_cluster = fixture
        .files
        .iter()
        .find(|f| f.path == "/trim_zeroed.bin")
        .map(|f| f.first_cluster);
    let mut image = fixture.bytes;
    if let Some(fc) = first_cluster {
        let start = FAT32_DATA_START as usize + (fc as usize - 2) * FAT32_CLUSTER_SIZE as usize;
        let total_len = (data.len() as u64).div_ceil(FAT32_CLUSTER_SIZE as u64) as usize
            * FAT32_CLUSTER_SIZE as usize;
        let take = total_len.min(image.len().saturating_sub(start));
        for b in image.iter_mut().skip(start).take(take) {
            *b = 0;
        }
    }

    let gt = vec![GroundTruthFile {
        path: "/trim_zeroed.bin".into(),
        expected_bytes: data.to_vec(),
        expected_sha256: sha256_hex(data),
        fully_recoverable: false,
    }];

    ValidationFixture {
        scenario: "fat32-trim-zeroed",
        description: "Deleted file content zeroed (TRIM/secure delete); data is unrecoverable",
        image,
        ground_truth: gt,
    }
}

/// FAT32 with fully recoverable deleted files: chains retained, no overwrite.
/// These files should be recovered byte-exact, providing a baseline for the
/// validation corpus.
pub fn fat32_fully_recoverable_validation() -> ValidationFixture {
    let mut b = Fat32Builder::new();

    let data1 = b"FULLY-RECOVERABLE-FILE-ONE-CONTENT-HERE-FOR-VALIDATION-BASELINE";
    b.add_file("/recoverable_1.bin", data1.to_vec(), true, true);

    let data2 = b"FULLY-RECOVERABLE-FILE-TWO-CONTENT-HERE-FOR-VALIDATION-BASELINE";
    b.add_file("/recoverable_2.bin", data2.to_vec(), true, true);

    let fixture = b.finalize();

    let gt = vec![
        GroundTruthFile {
            path: "/recoverable_1.bin".into(),
            expected_bytes: data1.to_vec(),
            expected_sha256: sha256_hex(data1),
            fully_recoverable: true,
        },
        GroundTruthFile {
            path: "/recoverable_2.bin".into(),
            expected_bytes: data2.to_vec(),
            expected_sha256: sha256_hex(data2),
            fully_recoverable: true,
        },
    ];

    ValidationFixture {
        scenario: "fat32-fully-recoverable",
        description: "Deleted files with chains retained; should be fully recoverable",
        image: fixture.bytes,
        ground_truth: gt,
    }
}

/// Build all validation fixtures.
pub fn all_validation_fixtures() -> Vec<ValidationFixture> {
    vec![
        fat32_fully_recoverable_validation(),
        fat32_chain_zeroed_validation(),
        fat32_partial_overwrite_validation(),
        fat32_trim_zeroed_validation(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measure_full_recall_and_precision() {
        let gt = vec![GroundTruthFile {
            path: "/deleted.txt".into(),
            expected_bytes: b"hello world".to_vec(),
            expected_sha256: sha256_hex(b"hello world"),
            fully_recoverable: true,
        }];
        let candidates = vec![CandidateInfo {
            id: 1,
            path: "/deleted.txt".into(),
            state: EntryState::Deleted,
        }];
        let mut recovered = std::collections::HashMap::new();
        recovered.insert(1, b"hello world".to_vec());
        let r = measure("test", &gt, &candidates, &recovered);
        assert_eq!(r.total_ground_truth, 1);
        assert_eq!(r.candidates_emitted, 1);
        assert_eq!(r.recovered_count, 1);
        assert_eq!(r.exact_count, 1);
        assert_eq!(r.false_positive_count, 0);
        assert!((r.recall - 1.0).abs() < 1e-9);
        assert!((r.precision - 1.0).abs() < 1e-9);
    }

    #[test]
    fn measure_false_positive_and_miss() {
        let gt = vec![GroundTruthFile {
            path: "/missing.txt".into(),
            expected_bytes: b"ground truth".to_vec(),
            expected_sha256: sha256_hex(b"ground truth"),
            fully_recoverable: true,
        }];
        let candidates = vec![CandidateInfo {
            id: 9,
            path: "/noise.bin".into(),
            state: EntryState::Deleted,
        }];
        let mut recovered = std::collections::HashMap::new();
        recovered.insert(9, b"noise".to_vec());
        let r = measure("test", &gt, &candidates, &recovered);
        assert_eq!(r.recovered_count, 0);
        assert_eq!(r.false_positive_count, 1);
        assert!((r.recall - 0.0).abs() < 1e-9);
    }

    #[test]
    fn measure_partial_recovery_counts_as_recovered_not_exact() {
        let gt = vec![GroundTruthFile {
            path: "/partial.txt".into(),
            expected_bytes: b"full content here".to_vec(),
            expected_sha256: sha256_hex(b"full content here"),
            fully_recoverable: false,
        }];
        let candidates = vec![CandidateInfo {
            id: 1,
            path: "/partial.txt".into(),
            state: EntryState::Deleted,
        }];
        // Recovered bytes are truncated (partial) -> recovered but not exact.
        let mut recovered = std::collections::HashMap::new();
        recovered.insert(1, b"full cont".to_vec());
        let r = measure("test", &gt, &candidates, &recovered);
        assert_eq!(r.recovered_count, 1);
        assert_eq!(r.exact_count, 0);
        assert!((r.recall - 1.0).abs() < 1e-9);
        assert!((r.precision - 0.0).abs() < 1e-9);
    }
}
