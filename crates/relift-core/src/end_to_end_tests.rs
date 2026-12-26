//! End-to-end recovery verification against every synthetic fixture.
//!
//! Each case scans a real image, recovers the resulting session, reads the
//! output bytes back, and compares both the bytes and the SHA-256 digest with
//! the fixture's independent expectation.

use std::fs;
use std::path::{Path, PathBuf};

use crate::candidate::EntryState;
use crate::recover::{run_recovery, RecoverOptions, RecoveryStatus};
use crate::scan::{run_scan, ScanProgress, ScanRequest};
use crate::source::{FileSource, ReadOnlySource, SyntheticVolumeSource};
use relift_testkit::{
    apfs_image, btrfs_image, exfat_image, ext2_image, ext3_image, ext4_image, ext4_inline_image,
    fat12_image, fat16_image, fat32_image, hfsplus_full_image, hfsplus_image, ntfs_image,
    sha256_hex,
    validation::{
        all_validation_fixtures, measure, summarize, CandidateInfo,
        EntryState as ValidationEntryState,
    },
    xfs_image, FixtureFile,
};

fn case_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("relift-e2e-{}-{label}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn recover_fixture(label: &str, image: &[u8], files: &[FixtureFile]) {
    recover_fixture_with_scanner(label, image, files, false);
}

fn recover_fixture_with_scanner(
    label: &str,
    image: &[u8],
    files: &[FixtureFile],
    direct_experimental_hfs: bool,
) {
    let base = case_dir(label);
    let image_path = base.join("source.img");
    fs::write(&image_path, image).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());

    let session = base.join("session");
    let header = if direct_experimental_hfs {
        // Exercise the quarantined parser explicitly against its byte-built
        // fixture. The normal scan path stays disabled pending real HFS+ media.
        let mut session = crate::session::Session::create(
            &session,
            src.identity(),
            crate::session::SessionOptions::default(),
        )
        .unwrap();
        let volume = crate::fs::VolumeRef::new(0, src.len());
        let options = crate::fs::FsScanOptions::default();
        crate::fs::hfs::scan(&src, &volume, &options, &mut session).unwrap();
        session
            .finish(crate::session::SessionStatus::Complete)
            .unwrap();
        session.header().clone()
    } else {
        let request = ScanRequest::new(&session);
        let mut scan_progress = |_p: ScanProgress| {};
        run_scan(&src, &request, &mut scan_progress).unwrap()
    };
    assert_eq!(header.status, crate::session::SessionStatus::Complete);

    let candidates = crate::session::load_candidates(&session).unwrap();
    let deleted: Vec<_> = candidates
        .iter()
        .filter(|c| c.state == EntryState::Deleted)
        .collect();
    assert!(
        !deleted.is_empty(),
        "{label}: scan produced no deleted candidates; candidates {candidates:?}"
    );

    let dest = base.join("out");
    fs::create_dir_all(&dest).unwrap();
    let options = RecoverOptions::new(&dest);
    let mut recovery_progress = |_p| {};
    let summary = run_recovery(&session, &src, &options, &mut recovery_progress).unwrap();
    assert_eq!(
        summary.failed, 0,
        "{label}: recovery failures: {:?}",
        summary.warnings
    );
    assert_eq!(
        summary.partial, 0,
        "{label}: fixture files should be fully recoverable: {:?}",
        summary.results
    );

    let expected: Vec<&FixtureFile> = files.iter().filter(|f| f.deleted).collect();
    for file in expected {
        let wanted = file.path.trim_start_matches('/');
        let candidate = candidates
            .iter()
            .find(|c| c.display_path() == wanted)
            .unwrap_or_else(|| {
                panic!(
                    "{label}: no candidate for {wanted}; candidates: {:?}",
                    candidates
                        .iter()
                        .map(|c| (c.display_path(), c.state))
                        .collect::<Vec<_>>()
                )
            });
        let record = summary
            .results
            .iter()
            .find(|r| r.id == candidate.id)
            .unwrap_or_else(|| {
                panic!(
                    "{label}: no recovery record for {wanted}; records: {:?}",
                    summary
                        .results
                        .iter()
                        .map(|r| (&r.original_path, r.status))
                        .collect::<Vec<_>>()
                )
            });
        if label == "ext4" && file.data.is_empty() {
            // A deleted ext4 i_size of zero is ambiguous: deletion may have
            // cleared a formerly non-empty inode. Without a journal copy, an
            // empty output must not be presented as verified original content.
            assert_eq!(
                record.status,
                RecoveryStatus::Skipped,
                "{label}: ambiguous zero-size inode must be metadata-only: {record:?}"
            );
            assert!(record.output_path.is_none());
            assert!(!record.verified);
            continue;
        }
        assert_eq!(
            record.status,
            RecoveryStatus::Recovered,
            "{label}: {wanted} was not fully recovered: {record:?}"
        );
        assert!(
            record.verified,
            "{label}: {wanted} was not re-read verified"
        );
        let output = record
            .output_path
            .as_deref()
            .unwrap_or_else(|| panic!("{label}: {wanted} has no output path"));
        let bytes = fs::read(output).unwrap();
        assert_eq!(
            sha256_hex(&bytes),
            file.sha256,
            "{label}: recovered bytes for {wanted} do not match the fixture; expected {} got {} bytes at {output}",
            file.data.len(),
            bytes.len()
        );
        assert_eq!(bytes, file.data, "{label}: byte mismatch for {wanted}");
    }

    let _ = fs::remove_dir_all(&base);
}

fn path_exists(root: &Path, rel: &str) -> bool {
    root.join(rel).exists()
}

#[test]
fn recovers_fat32_fixture_bytes() {
    let fixture = fat32_image();
    recover_fixture("fat32", fixture.image(), &fixture.files);
}

#[test]
fn recovers_fat12_fixture_bytes() {
    let fixture = fat12_image();
    recover_fixture("fat12", fixture.image(), &fixture.files);
}

#[test]
fn recovers_fat16_fixture_bytes() {
    let fixture = fat16_image();
    recover_fixture("fat16", fixture.image(), &fixture.files);
}

#[test]
fn recovers_exfat_fixture_bytes() {
    let fixture = exfat_image();
    recover_fixture("exfat", fixture.image(), &fixture.files);
}

#[test]
fn recovers_ntfs_fixture_bytes() {
    let fixture = ntfs_image();
    recover_fixture("ntfs", fixture.image(), &fixture.files);
}

/// An NTFS LZNT1-compressed deleted file must be decompressed back to its
/// original bytes during recovery. The fixture stores 8192 zero bytes in two
/// 4096-byte LZNT1 chunks inside one 16-cluster compression unit (one cluster
/// of stored data + 15 clusters sparse).
#[test]
fn recovers_ntfs_compressed_bytes() {
    use relift_testkit::ntfs_image;

    let fixture = ntfs_image();
    let base = case_dir("ntfs-compressed");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());

    let session = base.join("session");
    let request = ScanRequest::new(&session);
    let mut scan_progress = |_p: ScanProgress| {};
    let header = run_scan(&src, &request, &mut scan_progress).unwrap();
    assert_eq!(header.status, crate::session::SessionStatus::Complete);

    let candidates = crate::session::load_candidates(&session).unwrap();
    let candidate = candidates
        .iter()
        .find(|c| c.display_path() == "compressed.bin")
        .unwrap_or_else(|| {
            panic!(
                "no compressed.bin candidate; candidates: {:?}",
                candidates
                    .iter()
                    .map(|c| (c.display_path(), c.state, c.validation.clone()))
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(candidate.state, EntryState::Deleted);

    let expected = fixture
        .files
        .iter()
        .find(|f| f.path == "/compressed.bin")
        .expect("compressed.bin fixture entry");

    let dest = base.join("out");
    fs::create_dir_all(&dest).unwrap();
    let options = RecoverOptions::new(&dest);
    let mut recovery_progress = |_p| {};
    let summary = run_recovery(&session, &src, &options, &mut recovery_progress).unwrap();
    assert_eq!(
        summary.failed, 0,
        "recovery failures: {:?}",
        summary.results
    );

    let record = summary
        .results
        .iter()
        .find(|r| r.id == candidate.id)
        .expect("recovery record for compressed.bin");
    assert_eq!(record.status, RecoveryStatus::Recovered);
    let bytes = fs::read(record.output_path.as_ref().unwrap()).unwrap();
    assert_eq!(bytes, expected.data, "compressed bytes mismatch");
    assert_eq!(sha256_hex(&bytes), expected.sha256);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn recovers_ext4_fixture_bytes() {
    let fixture = ext4_image();
    recover_fixture("ext4", fixture.image(), &fixture.files);
}

#[test]
fn recovers_ext2_fixture_bytes() {
    let fixture = ext2_image();
    recover_fixture("ext2", fixture.image(), &fixture.files);
}

#[test]
fn recovers_ext3_fixture_bytes() {
    let fixture = ext3_image();
    recover_fixture("ext3", fixture.image(), &fixture.files);
}

#[test]
fn recovers_ext4_inline_data_fixture_bytes() {
    let fixture = ext4_inline_image();
    recover_fixture("ext4-inline", fixture.image(), &fixture.files);
}

/// A deleted ext4 file whose live size and extent tree were zeroed on deletion
/// must be rebuilt from the jbd2 journal: scan, recover, and byte-compare.
#[test]
fn recovers_ext4_zeroed_size_and_extents_from_jbd2_journal() {
    use relift_testkit::ext4_journal_image;

    let fixture = ext4_journal_image();
    let base = case_dir("ext4-journal");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());

    let session = base.join("session");
    let request = ScanRequest::new(&session);
    let mut scan_progress = |_p: ScanProgress| {};
    let header = run_scan(&src, &request, &mut scan_progress).unwrap();
    assert_eq!(header.status, crate::session::SessionStatus::Complete);

    let candidates = crate::session::load_candidates(&session).unwrap();
    let candidate = candidates
        .iter()
        .find(|c| c.display_path() == "journal.txt")
        .unwrap_or_else(|| {
            panic!(
                "no journal.txt candidate; candidates: {:?}",
                candidates
                    .iter()
                    .map(|c| (c.display_path(), c.state, c.validation.clone()))
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(candidate.state, EntryState::Deleted);
    assert_eq!(candidate.size, fixture.files[0].data.len() as u64);
    assert!(candidate.has_content());
    assert!(candidate.complete);
    assert!(
        candidate
            .validation
            .iter()
            .chain(candidate.notes.iter())
            .any(|n| n.contains("jbd2 journal")),
        "candidate should record journal provenance: {:?}",
        candidate.validation
    );

    let dest = base.join("out");
    fs::create_dir_all(&dest).unwrap();
    let options = RecoverOptions::new(&dest);
    let mut recovery_progress = |_p| {};
    let summary = run_recovery(&session, &src, &options, &mut recovery_progress).unwrap();
    assert_eq!(
        summary.failed, 0,
        "recovery failures: {:?}",
        summary.results
    );
    let record = summary
        .results
        .iter()
        .find(|r| r.id == candidate.id)
        .expect("recovery record for journal.txt");
    assert_eq!(record.status, RecoveryStatus::Recovered);
    let bytes = fs::read(record.output_path.as_ref().unwrap()).unwrap();
    assert_eq!(
        bytes, fixture.files[0].data,
        "journal-recovered bytes mismatch"
    );
    assert_eq!(sha256_hex(&bytes), fixture.files[0].sha256);

    let _ = fs::remove_dir_all(&base);
}

/// With journal scanning disabled, the same fixture must NOT recover the
/// zeroed-size/extent file's content or claim an authoritative empty file.
#[test]
fn ext4_journal_disabled_reports_unmapped_data() {
    use relift_testkit::ext4_journal_image;

    let fixture = ext4_journal_image();
    let base = case_dir("ext4-nojournal");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());

    let session = base.join("session");
    let mut request = ScanRequest::new(&session);
    request.journal = false;
    let mut scan_progress = |_p: ScanProgress| {};
    run_scan(&src, &request, &mut scan_progress).unwrap();
    let candidates = crate::session::load_candidates(&session).unwrap();
    let candidate = candidates
        .iter()
        .find(|c| c.display_path() == "journal.txt")
        .expect("journal.txt candidate exists");
    assert!(
        !candidate
            .validation
            .iter()
            .any(|n| n.contains("jbd2 journal")),
        "journal recovery must be off: {:?}",
        candidate.validation
    );
    assert_eq!(candidate.size, 0);
    assert!(!candidate.has_content());
    assert!(!candidate.complete);

    let dest = base.join("out");
    fs::create_dir_all(&dest).unwrap();
    let options = RecoverOptions::new(&dest);
    let mut recovery_progress = |_p| {};
    let summary = run_recovery(&session, &src, &options, &mut recovery_progress).unwrap();
    let record = summary
        .results
        .iter()
        .find(|r| r.id == candidate.id)
        .expect("recovery record for metadata-only journal.txt");
    assert_eq!(record.status, RecoveryStatus::Skipped);
    assert!(record.output_path.is_none());
    assert!(record.sha256.is_none());
    assert!(!record.verified);
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&base);
}

/// A deleted ext4 file whose directory entry was cleared on deletion must get
/// its original name and parent path back from a journaled copy of the
/// containing directory block, and its content from the journaled inode-table
/// block: scan, recover, and byte-compare.
#[test]
fn recovers_ext4_name_and_content_from_jbd2_journal() {
    use relift_testkit::ext4_journal_dir_image;

    let fixture = ext4_journal_dir_image();
    let base = case_dir("ext4-journal-dir");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());

    let session = base.join("session");
    let request = ScanRequest::new(&session);
    let mut scan_progress = |_p: ScanProgress| {};
    let header = run_scan(&src, &request, &mut scan_progress).unwrap();
    assert_eq!(header.status, crate::session::SessionStatus::Complete);

    let candidates = crate::session::load_candidates(&session).unwrap();
    let candidate = candidates
        .iter()
        .find(|c| c.display_path() == "docs/secret.txt")
        .unwrap_or_else(|| {
            panic!(
                "no docs/secret.txt candidate; candidates: {:?}",
                candidates
                    .iter()
                    .map(|c| (c.display_path(), c.state, c.validation.clone()))
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(candidate.state, EntryState::Deleted);
    assert_eq!(candidate.name, "secret.txt");
    assert_eq!(candidate.path, "docs");
    assert_eq!(candidate.size, fixture.files[0].data.len() as u64);
    assert!(candidate.has_content());
    assert!(candidate.complete);
    assert!(
        candidate
            .confidence
            .reasons
            .iter()
            .any(|r| r.contains("jbd2 journaled directory block")),
        "candidate should record journal name provenance: {:?}",
        candidate.confidence.reasons
    );
    assert!(
        candidate
            .validation
            .iter()
            .any(|n| n.contains("directory name recovered from journaled directory block")),
        "candidate should record journaled name in validation: {:?}",
        candidate.validation
    );

    let dest = base.join("out");
    fs::create_dir_all(&dest).unwrap();
    let options = RecoverOptions::new(&dest);
    let mut recovery_progress = |_p| {};
    let summary = run_recovery(&session, &src, &options, &mut recovery_progress).unwrap();
    assert_eq!(
        summary.failed, 0,
        "recovery failures: {:?}",
        summary.results
    );
    let record = summary
        .results
        .iter()
        .find(|r| r.id == candidate.id)
        .expect("recovery record for docs/secret.txt");
    assert_eq!(record.status, RecoveryStatus::Recovered);
    let bytes = fs::read(record.output_path.as_ref().unwrap()).unwrap();
    assert_eq!(
        bytes, fixture.files[0].data,
        "journal-recovered bytes mismatch"
    );
    assert_eq!(sha256_hex(&bytes), fixture.files[0].sha256);

    let _ = fs::remove_dir_all(&base);
}

/// An ext3 image whose journal inode 8 is indirect-block mapped (the real
/// mkfs.ext3 shape) must still recover the deleted file's name from the
/// journaled directory block and its content from the journaled inode-table
/// block with direct pointers: scan, recover, and byte-compare.
#[test]
fn recovers_ext3_journal_name_and_content_indirect_journal() {
    use relift_testkit::ext3_journal_image;

    let fixture = ext3_journal_image();
    let base = case_dir("ext3-journal");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());

    let session = base.join("session");
    let request = ScanRequest::new(&session);
    let mut scan_progress = |_p: ScanProgress| {};
    let header = run_scan(&src, &request, &mut scan_progress).unwrap();
    assert_eq!(header.status, crate::session::SessionStatus::Complete);

    let candidates = crate::session::load_candidates(&session).unwrap();
    let candidate = candidates
        .iter()
        .find(|c| c.display_path() == "docs/secret3.txt")
        .unwrap_or_else(|| {
            panic!(
                "no docs/secret3.txt candidate; candidates: {:?}",
                candidates
                    .iter()
                    .map(|c| (c.display_path(), c.state, c.validation.clone()))
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(candidate.state, EntryState::Deleted);
    assert_eq!(candidate.name, "secret3.txt");
    assert_eq!(candidate.path, "docs");
    assert_eq!(candidate.size, fixture.files[0].data.len() as u64);
    assert!(candidate.has_content());

    let dest = base.join("out");
    fs::create_dir_all(&dest).unwrap();
    let options = RecoverOptions::new(&dest);
    let mut recovery_progress = |_p| {};
    let summary = run_recovery(&session, &src, &options, &mut recovery_progress).unwrap();
    assert_eq!(
        summary.failed, 0,
        "recovery failures: {:?}",
        summary.results
    );
    let record = summary
        .results
        .iter()
        .find(|r| r.id == candidate.id)
        .expect("recovery record for docs/secret3.txt");
    assert_eq!(record.status, RecoveryStatus::Recovered);
    let bytes = fs::read(record.output_path.as_ref().unwrap()).unwrap();
    assert_eq!(
        bytes, fixture.files[0].data,
        "ext3 journal-recovered bytes mismatch"
    );
    assert_eq!(sha256_hex(&bytes), fixture.files[0].sha256);

    let _ = fs::remove_dir_all(&base);
}

/// With journal scanning disabled, the journaled directory name must NOT be
/// used: the deleted file keeps its synthetic inode name.
#[test]
fn ext4_journal_dir_disabled_keeps_synthetic_name() {
    use relift_testkit::ext4_journal_dir_image;

    let fixture = ext4_journal_dir_image();
    let base = case_dir("ext4-journal-dir-off");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());

    let session = base.join("session");
    let mut request = ScanRequest::new(&session);
    request.journal = false;
    let mut scan_progress = |_p: ScanProgress| {};
    run_scan(&src, &request, &mut scan_progress).unwrap();
    let candidates = crate::session::load_candidates(&session).unwrap();
    let candidate = candidates
        .iter()
        .find(|c| c.record_id.as_deref() == Some("inode:13"))
        .expect("inode 13 candidate exists");
    assert_eq!(candidate.name, "inode_13");
    assert_eq!(candidate.path, "");
    assert!(
        !candidate
            .validation
            .iter()
            .any(|n| n.contains("journaled directory block")),
        "journal name recovery must be off: {:?}",
        candidate.validation
    );

    let _ = fs::remove_dir_all(&base);
}

/// HFS+ catalog-slack recovery: a deleted file whose catalog record survives
/// only in the leaf node's slack space (not referenced by the offset array)
/// must still be recovered, and a linked deleted file must recover too.
#[test]
fn recovers_hfsplus_catalog_slack_files() {
    let fixture = hfsplus_full_image();
    recover_fixture_with_scanner(
        "hfsplus-catalog-slack",
        fixture.image(),
        &fixture.files,
        true,
    );
}

/// HFS+ probe still identifies the full image.
#[test]
fn probe_identifies_hfsplus_full() {
    let fixture = hfsplus_full_image();
    let base = case_dir("probe-hfsplus-full");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());
    let volume = crate::fs::VolumeRef::new(0, src.len());
    let info = crate::fs::probe(&src, &volume).expect("HFS+ volume should be probed");
    assert_eq!(info.kind, crate::fs::FsKind::HfsPlus);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn destination_separation_is_still_enforced_end_to_end() {
    let fixture = fat32_image();
    let base = case_dir("dest-safety");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());
    let request = ScanRequest::new(base.join("session"));
    let mut progress = |_p: ScanProgress| {};
    run_scan(&src, &request, &mut progress).unwrap();

    // Recovery into the source image's own path must be refused.
    let mut options = RecoverOptions::new(&image_path);
    options.min_confidence = None;
    let mut recovery_progress = |_p| {};
    let err = run_recovery(
        &base.join("session"),
        &src,
        &options,
        &mut recovery_progress,
    )
    .unwrap_err();
    assert!(err.to_string().contains("not a directory"));
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn no_unexpected_files_are_written_outside_the_destination() {
    let fixture = ext4_image();
    let base = case_dir("confinement");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let source_before = fs::read(&image_path).unwrap();
    let source_hash_before = sha256_hex(&source_before);
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());
    let session = base.join("session");
    let request = ScanRequest::new(&session);
    let mut progress = |_p: ScanProgress| {};
    run_scan(&src, &request, &mut progress).unwrap();
    let dest = base.join("out");
    fs::create_dir_all(&dest).unwrap();
    let options = RecoverOptions::new(&dest);
    let mut recovery_progress = |_p| {};
    run_recovery(&session, &src, &options, &mut recovery_progress).unwrap();
    assert!(path_exists(&dest, "deleted.txt"));
    // Existence alone does not prove read-only handling: compare both a
    // cryptographic digest and every source byte from before and after recovery.
    let source_after = fs::read(&image_path).unwrap();
    let source_hash_after = sha256_hex(&source_after);
    assert_eq!(
        source_hash_after, source_hash_before,
        "source image hash changed during scan/recovery"
    );
    assert!(
        source_after == source_before,
        "source image bytes changed during scan/recovery (before {source_hash_before}, after {source_hash_after})"
    );
    let _ = fs::remove_dir_all(&base);
}

/// Probe identifies an XFS volume from its sector-0 magic.
#[test]
fn probe_identifies_xfs() {
    let fixture = xfs_image();
    let base = case_dir("probe-xfs");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());
    let vol_ref = crate::fs::VolumeRef::new(0, src.len());
    let info = crate::fs::probe(&src, &vol_ref).unwrap();
    assert_eq!(info.kind, crate::fs::FsKind::Xfs);
    let _ = fs::remove_dir_all(&base);
}

/// Probe identifies a Btrfs volume from its superblock magic.
#[test]
fn probe_identifies_btrfs() {
    let fixture = btrfs_image();
    let base = case_dir("probe-btrfs");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());
    let vol_ref = crate::fs::VolumeRef::new(0, src.len());
    let info = crate::fs::probe(&src, &vol_ref).unwrap();
    assert_eq!(info.kind, crate::fs::FsKind::Btrfs);
    let _ = fs::remove_dir_all(&base);
}

/// Probe identifies an HFS+ volume from its volume-header magic.
#[test]
fn probe_identifies_hfsplus() {
    let fixture = hfsplus_image();
    let base = case_dir("probe-hfsplus");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());
    let vol_ref = crate::fs::VolumeRef::new(0, src.len());
    let info = crate::fs::probe(&src, &vol_ref).unwrap();
    assert_eq!(info.kind, crate::fs::FsKind::HfsPlus);
    let _ = fs::remove_dir_all(&base);
}

/// Probe identifies an APFS volume from its container magic.
#[test]
fn probe_identifies_apfs() {
    let fixture = apfs_image();
    let base = case_dir("probe-apfs");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());
    let vol_ref = crate::fs::VolumeRef::new(0, src.len());
    let info = crate::fs::probe(&src, &vol_ref).unwrap();
    assert_eq!(info.kind, crate::fs::FsKind::Apfs);
    let _ = fs::remove_dir_all(&base);
}

/// Normal metadata recovery is limited to the reviewed parser variants.
#[test]
fn metadata_support_is_limited_to_reviewed_parsers() {
    use crate::fs::FsKind;

    for kind in [
        FsKind::Fat12,
        FsKind::Fat16,
        FsKind::Fat32,
        FsKind::ExFat,
        FsKind::Ntfs,
        FsKind::Ext2,
        FsKind::Ext3,
        FsKind::Ext4,
    ] {
        assert!(
            kind.metadata_supported(),
            "{kind:?} must remain enabled for normal metadata recovery"
        );
    }
    for kind in [
        FsKind::HfsPlus,
        FsKind::Apfs,
        FsKind::Btrfs,
        FsKind::Xfs,
        FsKind::Zfs,
        FsKind::F2fs,
        FsKind::Refs,
        FsKind::ReiserFs,
        FsKind::Iso9660,
        FsKind::Udf,
    ] {
        assert!(
            !kind.metadata_supported(),
            "{kind:?} must remain quarantined from normal metadata recovery"
        );
    }
}

/// The normal scan gate must suppress a parser even when its research entry
/// point can recover candidates from the same image.
#[test]
fn normal_scan_quarantines_experimental_parser_with_recoverable_fixture() {
    let fixture = hfsplus_full_image();
    let base = case_dir("quarantine-hfsplus");
    let image_path = base.join("source.img");
    fs::write(&image_path, fixture.image()).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());
    let vol_ref = crate::fs::VolumeRef::new(0, src.len());

    // Positive control: unlike a signature-only probe image, this fixture is
    // known to produce deleted candidates when the research parser is called.
    let mut research_sink = crate::fs::VecSink::default();
    crate::fs::hfs::scan(
        &src,
        &vol_ref,
        &crate::fs::FsScanOptions::default(),
        &mut research_sink,
    )
    .unwrap();
    assert!(
        research_sink
            .items
            .iter()
            .any(|candidate| candidate.state == EntryState::Deleted),
        "HFS+ positive-control fixture produced no deleted candidates"
    );

    // The public normal metadata API must enforce the same gate as run_scan;
    // only the explicitly named research parser above may emit this fixture.
    let mut gated_sink = crate::fs::VecSink::default();
    let gated = crate::fs::scan_metadata(
        &src,
        &vol_ref,
        &crate::fs::FsScanOptions::default(),
        &mut gated_sink,
    )
    .unwrap();
    assert!(gated_sink.items.is_empty());
    assert!(gated
        .warnings
        .iter()
        .any(|warning| warning.contains("disabled")));

    let session = base.join("session");
    let request = ScanRequest::new(&session);
    let mut scan_progress = |_p: ScanProgress| {};
    let header = run_scan(&src, &request, &mut scan_progress).unwrap();
    assert_eq!(header.status, crate::session::SessionStatus::Complete);
    let candidates = crate::session::load_candidates(&session).unwrap();
    assert!(
        candidates.is_empty(),
        "quarantined HFS+ parser emitted candidates in a normal scan: {candidates:?}"
    );
    assert!(
        header
            .warnings
            .iter()
            .any(|warning| warning.contains("hfs+") && warning.contains("disabled")),
        "normal scan did not report the HFS+ quarantine: {:?}",
        header.warnings
    );
    let _ = fs::remove_dir_all(&base);
}

/// A filesystem embedded at a nonzero offset without a partition table is
/// found by the lost-partition signature scan, and scanning the found range as
/// a manual volume recovers its deleted files (the `partitions-scan --deep`
/// machinery).
#[test]
fn lost_partition_signature_scan_then_range_scan_recovers_files() {
    use crate::partitions::scan_lost_partitions;
    use crate::session::ManualVolume;

    let fixture = fat32_image();
    let offset = 1u64 << 20; // 1 MiB of unpartitioned space before the volume
    let mut image = vec![0u8; offset as usize];
    image.extend_from_slice(fixture.image());

    let base = case_dir("lost-partition");
    let image_path = base.join("disk.img");
    fs::write(&image_path, &image).unwrap();
    let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());

    let found = {
        let mut progress = |_done: u64, _total: u64| {};
        scan_lost_partitions(&src, None, &mut progress).unwrap()
    };
    let vol = found
        .iter()
        .find(|v| v.offset == offset)
        .unwrap_or_else(|| panic!("lost-partition scan found no volume at {offset:#x}: {found:?}"));
    assert_eq!(
        vol.filesystem.as_ref().map(|f| f.kind),
        Some(crate::fs::FsKind::Fat32)
    );

    let session = base.join("session-lost");
    let mut request = ScanRequest::new(&session);
    request.manual_volume = Some(ManualVolume {
        offset: vol.offset,
        length: vol.length,
    });
    let mut scan_progress = |_p: ScanProgress| {};
    let header = run_scan(&src, &request, &mut scan_progress).unwrap();
    assert_eq!(header.status, crate::session::SessionStatus::Complete);
    assert!(
        header.summary.candidates > 0,
        "range scan of the lost partition found no candidates"
    );

    // The recovered bytes must still match the fixture ground truth.
    let candidates = crate::session::load_candidates(&session).unwrap();
    let deleted: Vec<_> = candidates
        .iter()
        .filter(|c| c.state == EntryState::Deleted)
        .collect();
    assert!(!deleted.is_empty(), "no deleted candidates in range scan");

    let dest = base.join("out");
    fs::create_dir_all(&dest).unwrap();
    let options = RecoverOptions::new(&dest);
    let mut recovery_progress = |_p| {};
    let summary = run_recovery(&session, &src, &options, &mut recovery_progress).unwrap();
    assert_eq!(
        summary.failed, 0,
        "recovery failures: {:?}",
        summary.results
    );
    fn find_output(dir: &Path, name: &str) -> Option<PathBuf> {
        for entry in fs::read_dir(dir).ok()?.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(found) = find_output(&path, name) {
                    return Some(found);
                }
            } else if entry.file_name().to_string_lossy().contains(name) {
                return Some(path);
            }
        }
        None
    }
    for file in &fixture.files {
        if !file.deleted {
            continue;
        }
        let name = file.path.rsplit('/').next().unwrap_or(&file.path);
        let output =
            find_output(&dest, name).unwrap_or_else(|| panic!("no output for {}", file.path));
        let bytes = fs::read(output).unwrap();
        assert_eq!(bytes, file.data, "byte mismatch for {}", file.path);
    }
    let _ = fs::remove_dir_all(&base);
}

/// Recovery-chance scoring: an exFAT deleted file whose clusters were
/// reallocated (nonzero FAT entries) must be downgraded to Partial with an
/// explicit reason, while the same file with a cleared chain stays Likely.
#[test]
fn exfat_reallocated_clusters_downgrade_confidence() {
    use relift_testkit::{exfat_image, EXFAT_BYTES_PER_SECTOR, EXFAT_FAT_OFFSET};

    let fixture = exfat_image();
    let deleted = fixture
        .files
        .iter()
        .find(|f| f.deleted)
        .expect("fixture has a deleted file");
    let first = deleted.first_cluster;

    let scan = |bytes: &[u8]| -> Vec<crate::candidate::Candidate> {
        let base = case_dir("exfat-reuse");
        let image_path = base.join("source.img");
        fs::write(&image_path, bytes).unwrap();
        let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());
        let vol_ref = crate::fs::VolumeRef::new(0, src.len());
        let mut sink = crate::fs::VecSink::default();
        crate::fs::scan_metadata(
            &src,
            &vol_ref,
            &crate::fs::FsScanOptions::default(),
            &mut sink,
        )
        .unwrap();
        let _ = fs::remove_dir_all(&base);
        sink.items
    };

    // Baseline: deleted with a cleared FAT chain -> free, still Likely.
    let items = scan(fixture.image());
    let base = items
        .iter()
        .find(|c| {
            c.state == EntryState::Deleted && c.name == deleted.path.rsplit('/').next().unwrap()
        })
        .unwrap_or_else(|| panic!("deleted file {} not found", deleted.path));
    assert_eq!(
        base.confidence.label,
        crate::candidate::ConfidenceLabel::Likely,
        "cleared-chain deleted file should stay Likely: {:?}",
        base.confidence.reasons
    );

    // Simulate reallocation: point the first cluster's FAT entry at another
    // cluster (nonzero, not EOC) so the allocation table marks it in use.
    let mut patched = fixture.image().to_vec();
    let fat_off = EXFAT_FAT_OFFSET as usize * EXFAT_BYTES_PER_SECTOR as usize;
    let at = fat_off + first as usize * 4;
    patched[at..at + 4].copy_from_slice(&5u32.to_le_bytes());
    let items = scan(&patched);
    let reused = items
        .iter()
        .find(|c| {
            c.state == EntryState::Deleted && c.name == deleted.path.rsplit('/').next().unwrap()
        })
        .expect("deleted file present after patching");
    assert_eq!(
        reused.confidence.label,
        crate::candidate::ConfidenceLabel::Partial,
        "reallocated deleted file must be Partial: {:?}",
        reused.confidence.reasons
    );
    assert!(
        reused
            .confidence
            .reasons
            .iter()
            .any(|r| r.contains("reallocated")),
        "missing reallocation reason: {:?}",
        reused.confidence.reasons
    );
}

/// Recovery-chance scoring on ext4: marking a deleted file's data blocks as
/// allocated in the block bitmap downgrades the candidate to Partial.
#[test]
fn ext4_reallocated_blocks_downgrade_confidence() {
    use relift_testkit::{ext4_image, EXT4_BLOCK_BITMAP, EXT4_BLOCK_SIZE, EXT4_GROUP_FIRST_BLOCK};

    let fixture = ext4_image();
    let deleted = fixture
        .files
        .iter()
        .find(|f| f.deleted)
        .expect("fixture has a deleted file");
    let first_block = deleted.first_cluster; // ext4 fixture stores the first data block here

    let scan = |bytes: &[u8]| -> Vec<crate::candidate::Candidate> {
        let base = case_dir("ext4-reuse");
        let image_path = base.join("source.img");
        fs::write(&image_path, bytes).unwrap();
        let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());
        let vol_ref = crate::fs::VolumeRef::new(0, src.len());
        let mut sink = crate::fs::VecSink::default();
        crate::fs::scan_metadata(
            &src,
            &vol_ref,
            &crate::fs::FsScanOptions::default(),
            &mut sink,
        )
        .unwrap();
        let _ = fs::remove_dir_all(&base);
        sink.items
    };

    // Baseline: the fixture already marks the deleted block allocated in the
    // bitmap, so the deleted candidate must already carry the reuse warning.
    let items = scan(fixture.image());
    let name = deleted.path.rsplit('/').next().unwrap_or(&deleted.path);
    let cand = items
        .iter()
        .find(|c| c.state == EntryState::Deleted && c.name == name)
        .unwrap_or_else(|| {
            panic!(
                "deleted ext4 file {name} not found; have {:?}",
                items.iter().map(|c| (&c.name, c.state)).collect::<Vec<_>>()
            )
        });
    assert_eq!(
        cand.confidence.label,
        crate::candidate::ConfidenceLabel::Partial,
        "allocated-bitmap reuse must downgrade to Partial: {:?}",
        cand.confidence.reasons
    );
    assert!(
        cand.confidence
            .reasons
            .iter()
            .any(|r| r.contains("reallocated")),
        "missing reallocation reason: {:?}",
        cand.confidence.reasons
    );

    // Clearing the bit simulates a clean delete: the candidate should no
    // longer be downgraded for reuse.
    let mut patched = fixture.image().to_vec();
    let bitmap_off = EXT4_BLOCK_BITMAP as usize * EXT4_BLOCK_SIZE as usize;
    let group_block = first_block - EXT4_GROUP_FIRST_BLOCK;
    patched[bitmap_off + group_block as usize / 8] &= !(1u8 << (group_block % 8));
    let items = scan(&patched);
    let cand = items
        .iter()
        .find(|c| c.state == EntryState::Deleted && c.name == name)
        .expect("deleted ext4 file present after clearing bitmap bit");
    assert_ne!(
        cand.confidence.label,
        crate::candidate::ConfidenceLabel::Partial,
        "freed block bitmap must not mark the file as reused: {:?}",
        cand.confidence.reasons
    );
}

/// Real-media validation: measure precision and recall against fixtures that
/// simulate real-world failure modes (zeroed FAT chains, partial cluster
/// overwrite, TRIM-like zeroing). Results are printed as notes; thresholds are
/// deliberately conservative because these are synthetic models, not physical
/// media.
#[test]
fn validation_corpus_precision_and_recall() {
    use std::collections::HashMap;

    for fixture in all_validation_fixtures() {
        let base = case_dir(&format!("validation-{}", fixture.scenario));
        let image_path = base.join("source.img");
        fs::write(&image_path, &fixture.image).unwrap();
        let src = SyntheticVolumeSource::new(FileSource::open(&image_path).unwrap());

        let session = base.join("session");
        let request = ScanRequest::new(&session);
        let mut scan_progress = |_p: ScanProgress| {};
        let header = run_scan(&src, &request, &mut scan_progress).unwrap();
        assert_eq!(
            header.status,
            crate::session::SessionStatus::Complete,
            "{} scan did not complete",
            fixture.scenario
        );

        let candidates = crate::session::load_candidates(&session).unwrap();
        let deleted_candidates: Vec<&crate::candidate::Candidate> = candidates
            .iter()
            .filter(|c| c.state == crate::candidate::EntryState::Deleted)
            .collect();

        // Convert relift-core candidates to validation CandidateInfo.
        let candidates_info: Vec<CandidateInfo> = deleted_candidates
            .iter()
            .map(|c| CandidateInfo {
                id: c.id,
                path: c.display_path(),
                state: match c.state {
                    crate::candidate::EntryState::Deleted => ValidationEntryState::Deleted,
                    crate::candidate::EntryState::Live | crate::candidate::EntryState::Carved => {
                        ValidationEntryState::Live
                    }
                },
            })
            .collect();

        // Recover all deleted candidates and capture output bytes.
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();
        let options = RecoverOptions::new(&dest);
        let mut recovery_progress = |_p| {};
        let summary = run_recovery(&session, &src, &options, &mut recovery_progress).unwrap();

        let mut recovered: HashMap<u64, Vec<u8>> = HashMap::new();
        for cand in &deleted_candidates {
            let record = summary.results.iter().find(|r| r.id == cand.id);
            if let Some(r) = record {
                if let Some(path) = &r.output_path {
                    if let Ok(bytes) = fs::read(path) {
                        recovered.insert(cand.id, bytes);
                    }
                }
            }
        }

        let result = measure(
            fixture.scenario,
            &fixture.ground_truth,
            &candidates_info,
            &recovered,
        );
        eprintln!("VALIDATION: {}", summarize(&result));

        // Consistency check: any file marked Fully Recovered must have
        // byte-exact output matching ground truth. Partial/Failed/Skipped are
        // acceptable for edge-case scenarios (zeroed chains, TRIM, overwrite).
        for cand in &deleted_candidates {
            let record = summary.results.iter().find(|r| r.id == cand.id);
            if let Some(r) = record {
                if r.status == RecoveryStatus::Recovered {
                    let path = r.output_path.as_ref().unwrap();
                    let bytes = fs::read(path).unwrap();
                    // Only verify against ground truth when we registered the
                    // path. Extra recovered files (not in GT) are informational.
                    let Some(gt) = fixture.ground_truth.iter().find(|g| g.path == cand.path) else {
                        continue;
                    };
                    assert_eq!(
                        bytes, gt.expected_bytes,
                        "{} marked Recovered for {} but bytes differ from ground truth",
                        fixture.scenario, cand.path
                    );
                }
            }
        }

        // Precision/recall are informational on synthetic models; no physical
        // media has been validated (see docs/GAP_REPORT.md G8).
        let _ = fs::remove_dir_all(&base);
    }
}
