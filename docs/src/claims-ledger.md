# Relift Claims Ledger

This ledger maps every public claim about Relift to its source-code evidence and
validation status. It exists to keep documentation honest: a claim must be
retracted or corrected when the code or tests no longer support it.

## Evidence levels

| Level | Meaning |
|---|---|
| `fixture-validated` | Exercised by deterministic synthetic fixtures with SHA-256 byte comparison. |
| `probe-validated` | Detection/probe has a deterministic fixture; metadata recovery is not validated. |
| `unit-tested` | Covered by unit tests but not end-to-end with ground-truth bytes. |
| `implemented` | Code exists; not yet covered by tests or fixtures. |
| `not-implemented` | No code; claimed only in documentation (must be corrected). |
| `synthetic-only` | Validated on synthetic fixtures only; no physical media tested. |

## Safety claims

| ID | Claim | Evidence | Level | Location | Verified |
|---|---|---|---|---|---|
| S1 | `ReadOnlySource` exposes no write method | Trait has only `len`, `sector_size`, `read_at`, `identity`, `description`, `read_exact_at`, `read_vec` | fixture-validated | `crates/relift-core/src/source.rs` | Yes |
| S2 | Source is opened read-only on all platforms | `GENERIC_READ` only (Windows), `O_RDONLY` (Linux/macOS) | implemented | `crates/relift-core/src/source.rs` | Yes |
| S3 | Raw-device output on the same physical disk and image-file output on the same storage volume are refused | `validate_destination` resolves raw-device ancestry or image/destination volume identity; image workflows fail closed when identity is unknown. GUI recovery preflight uses the currently opened source identity. | unit-tested, plus CLI scan refusal and GUI recovery preflight | `crates/relift-core/src/safety.rs`, `session.rs`, `recover.rs`, `report.rs`, `imaging.rs`, `crates/relift-gui/src-tauri/src/commands.rs` | Yes |
| S4 | Output files created with `create_new` (no overwrite) | `CapabilityOpenOptions::create_new(true)` | unit-tested | `crates/relift-core/src/safety.rs` | Yes |
| S5 | Traversal components rejected in output paths | `sanitize_relative` rejects `..`, `.`, absolute, prefix | unit-tested | `crates/relift-core/src/safety.rs` | Yes |
| S6 | Recovery refuses a source whose kind, size, fingerprint, or raw-device ID differs from session | `run_recovery` and `ensure_same_source` share the comparison; unknown raw ID is refused | unit-tested | `crates/relift-core/src/recover.rs`, `source.rs` | Yes |
| S7 | Scan creation/resume refuses an unverifiable raw source | New scans require a raw-device ID; resume compares kind, size, fingerprint, and raw ID | unit-tested | `crates/relift-core/src/scan.rs`, `source.rs` | Yes |
| S8 | No telemetry or network calls | No network dependencies in Cargo workspace | implemented | `Cargo.toml`, `Cargo.lock` | Yes |

## Recovery correctness claims

| ID | Claim | Evidence | Level | Location | Verified |
|---|---|---|---|---|---|
| R1 | FAT32 deleted files recovered byte-exact | End-to-end test: scan → recover → SHA-256 vs fixture | fixture-validated | `crates/relift-core/src/end_to_end_tests.rs` | Yes |
| R2 | exFAT deleted files recovered byte-exact | End-to-end test: scan → recover → SHA-256 vs fixture | fixture-validated | `crates/relift-core/src/end_to_end_tests.rs` | Yes |
| R3 | NTFS deleted files recovered byte-exact | End-to-end test: scan → recover → SHA-256 vs fixture | fixture-validated | `crates/relift-core/src/end_to_end_tests.rs` | Yes |
| R4 | ext4 deleted files recovered byte-exact | End-to-end test: scan → recover → SHA-256 vs fixture | fixture-validated | `crates/relift-core/src/end_to_end_tests.rs` | Yes |
| R5 | NTFS deleted non-resident file with reallocated clusters is downgraded to `Partial` | Unit test: `cluster_reuse_downgrades_to_partial` | unit-tested | `crates/relift-core/src/fs/ntfs.rs` | Yes |
| R6 | NTFS deleted non-resident file with free clusters stays `Likely` | Unit test: `cluster_free_keeps_likely` | unit-tested | `crates/relift-core/src/fs/ntfs.rs` | Yes |
| R7 | NTFS `$I30` directory-index slack recovery | Deleted directory entries surviving in index block slack space are recovered via `$FILE_NAME` attributes | unit-tested | `crates/relift-core/src/fs/ntfs.rs` (tests `i30_slack_recovers_deleted_directory_entries`, `i30_slack_records_deleted_entry_without_name`, `i30_slack_recover_from_raw_bytes`) | Yes |
| R8 | NTFS unavailable bitmap reports `unknown` | Unit test: `bitmap_unavailable_reports_unknown` | unit-tested | `crates/relift-core/src/fs/ntfs.rs` | Yes |
| R9 | Sparse file holes and unwritten extents keep byte offsets | End-to-end test: `recovers_ext4_fixture_bytes` checks `sparse.bin` | fixture-validated | `crates/relift-core/src/end_to_end_tests.rs` | Yes |
| R10 | NTFS LZNT1-compressed deleted files are decompressed to original bytes | End-to-end test: `recovers_ntfs_compressed_bytes` recovers an 8 KiB zero file stored in two LZNT1 chunks | fixture-validated | `crates/relift-core/src/end_to_end_tests.rs`, `crates/relift-core/src/lznt1.rs` | Yes |
| R11 | FAT deleted 8.3 first character is reconstructed from LFN checksum | Unit test: `first_short_byte_is_reconstructed_from_checksum`, `deleted_lfn_and_first_character_are_recovered_together` | unit-tested | `crates/relift-core/src/fs/fat.rs` | Yes |
| R12 | FAT chain reconstruction falls back to FAT2 when FAT1 clusters are zeroed | Unit test: `deleted_chain_is_recovered_from_the_secondary_fat` | unit-tested | `crates/relift-core/src/fs/fat.rs` | Yes |
| R13 | BitLocker signature detection uses `-FVE-FS-` at offset 3 | Detection unit test; credential unlock is not implemented | unit-tested | `crates/relift-core/src/encryption.rs` | Yes |
| R14 | LUKS1/LUKS2 signature detection reads a big-endian version | Detection unit test; keyslot/master-key unlock is not implemented | unit-tested | `crates/relift-core/src/encryption.rs` | Yes |
| R15 | Encrypted-volume public unlock fails closed as unsupported | `public_unlock_fails_closed`; no OS-produced encrypted-media interoperability has been validated | unit-tested | `crates/relift-core/src/encryption.rs` | Yes |

## Carving claims

| ID | Claim | Evidence | Level | Location | Verified |
|---|---|---|---|---|---|
| C1 | 329 unique format identifiers are registered; some entries are marker-only and cannot emit candidates | `registered_format_count_is_stable` asserts the registry count; the dispatch path emits only when a validator returns a result | unit-tested | `crates/relift-core/src/carve.rs` | Yes |
| C2 | Fixed noise patterns produce no candidates in the tested fixtures | Unit tests: `random_bytes_rejects_new_carvers`, `random_mz_is_rejected`; this is not a general false-positive rate | unit-tested | `crates/relift-core/src/carve.rs` | Yes |
| C3 | MPEG-TS requires >=8 consecutive valid 188-byte packets with at least two PIDs; dense isolated sync bytes fail a cheap precheck | Unit tests: `mpegts_rejects_random_sync_bytes`, `mpegts_dense_sync_noise_fails_precheck` | unit-tested | `crates/relift-core/src/carve.rs` | Yes |
| C4 | Valid MPEG-TS is still carved | Unit test: `valid_mpegts_is_carved` | unit-tested | `crates/relift-core/src/carve.rs` | Yes |
| C5 | Chunk overlap >= max signature length - 1 | Unit test: `overlap_covers_longest_signature` | unit-tested | `crates/relift-core/src/carve.rs` | Yes |
| C6 | Signatures spanning chunk boundaries are found | Unit test: `signatures_at_chunk_boundaries_are_found` | unit-tested | `crates/relift-core/src/carve.rs` | Yes |
| C7 | ZIP64 has a dedicated validator and is not masked by the ZIP validator | Unit test: `zip64_validator_accepts_zip64_and_rejects_regular_zip` | unit-tested | `crates/relift-core/src/carve.rs` | Yes |
| C8 | Unvalidated carves are never emitted | `validate()` returns `Option`; only `Some` candidates are emitted | implemented | `crates/relift-core/src/carve.rs` | Yes |
| C9 | CR3, RAF, MRW and DDS require format-specific structure before emission | Validator tests include accepted synthetic samples and malformed headers/bounds | unit-tested | `crates/relift-core/src/carve.rs` | Yes |

## Filesystem detection claims

| ID | Claim | Evidence | Level | Location | Verified |
|---|---|---|---|---|---|
| F1 | HFS+ probe identifies 'H+' at offset 1024 | Unit test: `probe_identifies_hfsplus` | fixture-validated | `crates/relift-core/src/end_to_end_tests.rs` | Yes |
| F2 | APFS probe identifies 'NXSB' at offset 0 | Unit test: `probe_identifies_apfs` | fixture-validated | `crates/relift-core/src/end_to_end_tests.rs` | Yes |
| F3 | Btrfs probe identifies `_BHRfS_M` | Unit test: `probe_identifies_btrfs` | fixture-validated | `crates/relift-core/src/end_to_end_tests.rs` | Yes |
| F4 | XFS probe identifies 'XFSB' | Unit test: `probe_identifies_xfs` | fixture-validated | `crates/relift-core/src/end_to_end_tests.rs` | Yes |
| F5 | HFS+ metadata recovery implemented (catalog B-tree + slack); Btrfs has tree-layout parser fixtures but no extent/chunk mapping; APFS/XFS have experimental partial deleted-file metadata recovery | HFS+: end-to-end fixture test `recovers_hfsplus_catalog_slack_files`; Btrfs: `parses_leaf_item_and_directory_layout` and `follows_internal_key_pointer_stride`; APFS/XFS: deterministic parser and path/extent tests | fixture-validated (HFS+) / parser-tested and experimental (Btrfs, APFS, XFS) | `crates/relift-core/src/fs/hfs.rs`, `crates/relift-core/src/fs/btrfs.rs`, `crates/relift-core/src/fs/apfs.rs`, `crates/relift-core/src/fs/xfs.rs` | Yes |

## CLI claims

| ID | Claim | Evidence | Level | Location | Verified |
|---|---|---|---|---|---|
| L1 | Exit codes: 0 OK, 1 RUNTIME, 2 USAGE, 3 UNSAFE, 4 MISMATCH, 5 PARTIAL | Unit tests: `error_exit_codes_are_stable`, `partial_recovery_exit_code_is_stable` | unit-tested | `crates/relift-cli/src/main.rs` | Yes |
| L2 | `--json` produces machine-readable output | Contract test: `scan_json_is_valid_and_recovery_rejects_a_changed_source` | unit-tested | `crates/relift-cli/tests/contract.rs` | Yes |
| L3 | `--resume` continues a cancelled session | Contract test: `scan_resume_continues_a_cancelled_session_and_rejects_a_changed_source` | unit-tested | `crates/relift-cli/tests/contract.rs` | Yes |
| L4 | `--dry-run` validates without writing | Unit test: `dry_run_plans_without_writing_or_mutating_the_session` | unit-tested | `crates/relift-core/src/recover.rs` | Yes |
| L5 | `partitions-scan` checks signatures from a buffered chunk and bounds estimated volume sizes | Synthetic NTFS signature scan fixture | unit-tested | `crates/relift-core/src/partitions.rs` | Yes |
| L6 | Config scan/list/recover settings are applied and unknown fields are rejected | Config parser tests plus CLI filter precedence tests | unit-tested | `crates/relift-cli/src/config.rs`, `crates/relift-cli/src/main.rs` | Yes |
| L7 | `relift verify` streams hashes and rejects output paths outside the saved destination | Streaming `hash_file`, canonical path confinement helper, and confinement test | unit-tested | `crates/relift-cli/src/main.rs` | Yes |

## Imaging claims

| ID | Claim | Evidence | Level | Location | Verified |
|---|---|---|---|---|---|
| I1 | Image is opened with `create_new` (existing file never overwritten) | Unit tests: `existing_manifest_is_never_overwritten`, `final_image_name_collision_does_not_replace_existing_file` | unit-tested | `crates/relift-core/src/imaging.rs` | Yes |
| I2 | Image SHA-256 verified by re-read | Unit test: `image_roundtrip_and_manifest` | unit-tested | `crates/relift-core/src/imaging.rs` | Yes |
| I3 | Interrupted imaging resumes from a durable prefix checkpoint | Synthetic tests cover cancellation, torn map tail, changed source bytes, partial-image tampering, source/output hard-link refusal, and manifest finalization after rename | unit-tested | `crates/relift-core/src/imaging.rs` | Yes |

## Interface claims

| ID | Claim | Evidence | Level | Location | Verified |
|----|-------|----------|-------|----------|----------|
| I4 | `relift serve` embedded web UI at `GET /` is a single-file HTML page with no network assets | `include_str!("webui.html")` served on `/`; unit tests check content types | unit-tested | `crates/relift-cli/src/main.rs`, `crates/relift-cli/src/webui.html` | Yes |
| I5 | `relift serve` supports HTTP `Range` requests on `candidates/:id/content` and `raw?path=` | `resolve_byte_range` parses `bytes=start-end`, `bytes=start-`, `bytes=-N`; unit-tested | unit-tested | `crates/relift-cli/src/main.rs` | Yes |
| I6 | Recovered HTML/JS is served as `text/plain` in the local API origin | `content_type_for_format("html")` returns `text/plain`; unit-tested | unit-tested | `crates/relift-cli/src/main.rs` | Yes |

## Partition repair claims

| ID | Claim | Evidence | Level | Location | Verified |
|----|-------|----------|-------|----------|----------|
| P1 | `plan_partition_repair` is read-only: never opens the source for writing | `read_only: true` always set; all reads via `ReadOnlySource` | unit-tested | `crates/relift-core/src/partitions.rs` | Yes |
| P2 | `plan_partition_repair` proposes GPT backup header restoration from valid primary | Unit test: `plan_partition_repair_is_read_only_and_covers_gpt_backup` | unit-tested | `crates/relift-core/src/partitions.rs` | Yes |
| P3 | `plan_partition_repair` reports overlapping MBR partitions | Unit test: `plan_partition_repair_reports_overlapping_mbr_partitions` | unit-tested | `crates/relift-core/src/partitions.rs` | Yes |
| P4 | Every proposed repair byte range carries a SHA-256 hash | `proposed_action` computes `hash_bytes_with(HashAlgorithm::Sha256, proposed)` | unit-tested | `crates/relift-core/src/partitions.rs` | Yes |

## Not yet implemented (documented as gaps)


| ID | Claim | Status | Location |
|---|---|---|---|
| G1 | AFF4/Ex01/L01/DMG/Parallels container support | Fully implemented: AFF4, DMG/UDIF, and Parallels HDD/HDS are supported via `relift scan` through the virtual-disk source; Ex01 (EWF2) and L01 remain not implemented; convert to raw first. E01/S01 (EWF1), VHD/VHDX, VMDK, QCOW/QCOW2, and VDI are supported | `docs/src/GAP_REPORT.md` |
| G2 | ddrescue mapfile import and full trim/scrape passes | Implemented: `relift image --rescue` and `--rescue-mapfile`; retries, retry passes, and mapfile export also implemented | `docs/src/GAP_REPORT.md` |
| G3 | TUI (ratatui) | Not implemented | `docs/src/GAP_REPORT.md` |
| G4 | RAID assembly | Implemented for Linux MD RAID linear/0/1/4/5/6/10 read-only, including single-member parity reconstruction; other layouts and encrypted members are not supported | `docs/src/GAP_REPORT.md` |
| G5 | Encryption unlock (BitLocker/LUKS1/LUKS2/APFS FileVault) | Not implemented; public unlock fails closed as unsupported. Detection-only signatures are tested; OS-produced known-answer media is required before enabling unlock | `crates/relift-core/src/encryption.rs`, `docs/src/support-matrix.md` |
| G6 | Signed releases / notarization | Not implemented; releases are unsigned | `docs/src/GAP_REPORT.md` |
| G7 | Package-manager submissions (Homebrew/winget/Scoop/AUR/Flathub/Snap) | None accepted; three PRs closed unmerged, winget open/unmerged, AUR and Snap not submitted | `../RELEASE_READINESS.md`, `../../SUBMISSION_GUIDE.md` |
| G8 | Real-media validation | Not performed on physical media; synthetic validation corpus added (see V1-V3) | `docs/src/GAP_REPORT.md` |

## Validation corpus claims

| ID | Claim | Evidence | Level | Location | Verified |
|----|-------|----------|-------|----------|----------|
| V1 | Validation corpus measures precision/recall on synthetic real-world scenarios | `validation_corpus_precision_and_recall` scans + recovers 3 fixtures (chain-zeroed, partial-overwrite, trim-zeroed) and measures precision/recall | unit-tested | `crates/relift-core/src/end_to_end_tests.rs`, `crates/relift-testkit/src/validation.rs` | Yes |
| V2 | Any file marked `Recovered` has byte-exact output matching ground truth | Integration test asserts `RecoveryStatus::Recovered` implies byte equality with GT | unit-tested | `crates/relift-core/src/end_to_end_tests.rs` | Yes |
| V3 | No recovery is claimed for zeroed/overwritten data | Chain-zeroed and trim-zeroed fixtures yield 0 exact recoveries | unit-tested | `crates/relift-core/src/end_to_end_tests.rs` | Yes |

## Claims that must be corrected if code changes

If any of the following change, the corresponding documentation must be updated at the same time:

- The number of registered carve identifiers (329): `registered_format_count_is_stable` test, `docs/src/formats.md`, `docs/src/support-matrix.md`, README, `llms.txt`, `llms-full.txt`.
- The test count: README badge and text, `docs/TEST_RESULTS.md`, `docs/src/VERIFICATION.md`.
- Filesystem support levels: `docs/src/support-matrix.md`, `docs/src/limitations.md`, README.
- Exit codes: `docs/src/CLI.md`, README, `crates/relift-cli/src/main.rs`.
- The source read-only invariant: `crates/relift-core/src/source.rs`, `docs/decisions/ADR-0002-read-only-invariant.md`.

## Validation boundary

All validation evidence above is against deterministic synthetic fixtures. No
physical drive, deleted volume, or representative real-media recovery corpus has
been validated. Claims about real-world recovery accuracy (precision, recall,
F1) are **not made** and must not be made until a labelled ground-truth corpus
is established (see `docs/GAP_REPORT.md`).
