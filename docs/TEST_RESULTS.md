# Test Results — Relift

## Full-workspace run (2027-01-02)

Command: `cargo test --workspace --all-targets --locked --no-fail-fast`
(Windows 11 x86_64, debug, with `RUSTFLAGS=-D warnings`). The run passed
**1300 tests** with no failures or ignored tests: 1084 core lib, 66 CLI unit,
39 CLI contract, 2 CLI case, 7 MCP stdio, 6 RAID integration, 38 GUI backend,
11 testkit, 46 benchmark library, and 1 benchmark CLI test. Configured Criterion
smoke cases also completed. `cargo fmt --all -- --check`, workspace Clippy with
warnings denied, and workspace Rustdoc with warnings denied passed. The GUI
passed `npm ci` (0 vulnerabilities reported), Svelte diagnostics with 0 errors
and 0 warnings, the production Vite build, and 24 frontend tests.

This run includes the v1.1.0 release-gate fixes: fragmented JPEG reassembly
re-validation and brute-force fixture repairs, benchmark fixture argument
fixes, removal of the non-functional APFS FileVault credential-unlock stub in
favor of an explicit fail-closed path, and `scan --unlock veracrypt` credential
routing with a CLI unit regression test. The slow
`veracrypt::tests::unlock_veracrypt_rejects_wrong_password` case now completes
inside the normal workspace suite instead of being skipped. The historical
2026-12-26 run is retained below.

## Full-workspace run (2026-12-26)

Command: `cargo test --workspace --tests -- --skip veracrypt` (Windows 11
x86_64, debug). The run passed **958 tests** with no failures: 773 core lib
(18 slow Veracrypt KDF tests skipped in this run — see below), 51 CLI unit,
35 CLI contract, 2 CLI case, 7 MCP stdio, 6 RAID integration, 38 GUI backend,
6 testkit, and the remaining benchmark/auxiliary targets. The same tree passed
`cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D
warnings` (after boxing `veracrypt::CipherImpl` payloads to clear a
pre-existing `large_enum_variant` lint on rustc/clippy 1.100 stable). Rustdoc
was not re-run locally for this change set; the added doc comments contain no
intra-doc links or HTML.

New regressions in this run cover ext3/ext4 jbd2 journal directory-name
recovery (name + parent path + content from two journaled transactions,
extent- and indirect-mapped journal inodes, file-type mismatch guard, strict
directory-block validator, `--no-journal` opt-out) and streaming
Windows-artifact scans (boundary-straddling `$I` and `$J` records found
exactly once with absolute offsets). See
[`research/COMPETITOR_UPDATE_2026-12-26.md`](research/COMPETITOR_UPDATE_2026-12-26.md).

**Veracrypt suite note:** 17 of 18 `veracrypt::tests` passed in a separate
run, including every cipher test vector (AES/Serpent/Twofish/Camellia/
Kuznyechik), XTS, Argon2 parameter, header-parse, and wrong/empty-password
fail-closed tests. The eighteenth,
`unlock_veracrypt_rejects_wrong_password`, runs 24 full PBKDF2/Argon2
derivations (6 PRFs × 4 header positions) against a zero buffer and had not
completed after ~60 minutes of CPU in a debug build when this run was cut
short. It is a pre-existing test-speed issue unrelated to the 2026-12-26
change set (which only boxes the cipher enum payloads); the memoized
header-key derivation follow-up is tracked in the research doc. No failure
was observed for that test in this session.

## Previous full-workspace run (2026-12-16)

Command: `cargo test --workspace --all-targets --locked` (Windows 11 x86_64).
The run passed **749 tests** with no failures or ignored tests: 593 core,
45 CLI unit, 29 CLI contract, 2 CLI case, 7 MCP stdio, 31 GUI backend, 6 testkit,
35 benchmark library, and 1 benchmark CLI test. Fourteen configured Criterion
smoke cases also completed. The same tree passed rustfmt, workspace Clippy and
Rustdoc with warnings denied, 19 frontend tests, Svelte diagnostics with zero
errors or warnings, the production frontend build, `npm audit`, `cargo deny check`
(with non-blocking transitive duplicate/unmatched-allowance warnings), 20 Python
recovery-lab helper tests, 6 release-target checks, 8 signing/publication checks,
workflow pins, release metadata, documentation consistency, links, encoding, and
diff whitespace checks. PowerShell structure validation (13 directories and 32
files) and the Git Bash structure script passed; the shell list now covers the
imaging and rescue routes.

New regressions cover enforced parser quarantine, NTFS `$I30` and multi-record
reconstruction, GPT CRCs, QCOW ancestry/cycles, adjusted carving boundaries,
bounded restart-marker JPEG, chunk-CRC-32 PNG, entry-CRC/central-directory ZIP, page-CRC/serial-sequence Ogg, and streaming-deflate/CRC-32/ISIZE gzip reassembly with ambiguity fail-closed, DFXML logical
offsets, native priority-domain reads, mapped-image resume, case-journal chain
verification, MCP paging/worker cancellation, confidence invariants, HTTP
contracts, GUI imaging/recovery/rescue plans, benchmark timeouts, and
release-secret/publication safety. The authorized TESTS-volume run verified a
byte-exact native domain image, raw NTFS `fs-check`, and same-disk session
refusal with exit 3; it is safety evidence, not a recovery-rate study. A separate
24-case fragment corpus over 26 expected files measured 22 exact, 0 partial, 4
missed, 2 duplicates, and 4 unexpected outputs from 28 candidates after
PDF `startxref`/xref-chain, MP4/ISO-BMFF box-sequence, GZIP
streaming-deflate/CRC-32/ISIZE, Ogg page-CRC/serial-sequence, ZIP
entry-CRC/central-directory, and PNG chunk-CRC-32 reassembly were added; that
is small synthetic regression evidence, not a general recovery rate.
See [`research/HARDENING_2026-12-16.md`](research/HARDENING_2026-12-16.md),
[`VERIFICATION.md`](src/VERIFICATION.md), and
[`VALIDATION/README.md`](VALIDATION/README.md).

## Previous full-workspace run (2026-12-11)

Command: `cargo test --workspace --all-targets --locked` (Windows 11 x86_64).
The run passed **619 tests**: 518 core, 28 CLI unit, 22 CLI contract,
3 MCP stdio, 22 GUI, 6 testkit, and 20 benchmark tests. No test failed or was
ignored. The same tree passed `cargo fmt --all -- --check`, workspace Clippy
with warnings denied, and a release build. New coverage includes RST-sequenced
JPEG reassembly, bit-packed allocation bitmaps, sector-aligned Windows raw
reads, and the all-zero-content recovery note. One user-authorized physical
NTFS USB SSD lab was also run; it recovered 8/8 deleted metadata records and
live content byte-exactly, but TRIM zeroed deleted clusters between +3 s and
+15 s. That is one device, not a statistical recovery rate. See the dated
sections in [`VERIFICATION.md`](src/VERIFICATION.md) and
[`VALIDATION/README.md`](VALIDATION/README.md) for full evidence.

## Previous full-workspace run (2026-12-09)

Command: `cargo test --workspace --all-targets --locked` (Windows 11 x86_64).
The run passed **561 tests**: 460 core, 28 CLI unit, 22 CLI contract,
3 MCP stdio, 22 GUI, 6 testkit, and 20 benchmark tests. No test failed or was
ignored. The same tree passed formatting, workspace Clippy with warnings denied,
Rustdoc with warnings denied, `cargo deny check`, frontend type-check/build and
`npm audit`, release-metadata, documentation-consistency, link, encoding,
release-target, project-structure, and workflow-pin checks. The pin guard
confirmed all 44 remote action references use full commit SHAs. New coverage
includes GUI mapfile selection and partial-map validation, the benchmark
quarantine regression, and in-memory fuzz targets. No physical device was
accessed. See the dated section in [`VERIFICATION.md`](src/VERIFICATION.md) for
full evidence.

## Earlier resumable-imaging run (2026-12-08)

Command: `cargo test --workspace --lib --bins --tests --examples --locked`
(Windows 11 x86_64). The run passed **545 tests**: 448 core, 27 CLI unit,
21 CLI contract, 3 MCP stdio, 21 GUI, 6 testkit, and 19 benchmark tests. No
test failed or was ignored. New coverage exercises persistent bad-range resume,
recovery after a retry patch is interrupted, retrying ranges that become
readable, and schema-1 checkpoint migration. Formatting, Clippy with warnings
denied, and Rustdoc also passed. No physical device was accessed; raw-device
power-loss behavior remains unvalidated. See the dated follow-up in
[`VERIFICATION.md`](src/VERIFICATION.md) for the full command record.

## Earlier safety-consolidation run (2026-12-07)

Command: `cargo test --workspace --lib --bins --tests --examples` (Windows 11 x86_64).
This target set runs the complete unit/integration suites without the long-running
Criterion benchmark target.

| Crate | Target | Result | Count |
|-------|--------|--------|-------|
| relift-core | lib tests, including end-to-end fixtures | PASS | 445 |
| relift-cli | binary unit tests | PASS | 27 |
| relift-cli | contract integration | PASS | 21 |
| relift-cli | MCP stdio integration | PASS | 3 |
| relift-gui | lib unit tests | PASS | 21 |
| relift-testkit | lib unit tests | PASS | 6 |
| relift-benchmark | lib unit tests | PASS | 19 |

**Total: 542 tests passed, 0 failed, 0 ignored.** The suite covers priority
rescue-domain planning, mapfile adversarial cases, safe signature export,
source-mismatched merge refusal, raw-path consent, fail-closed GUI recovery,
degraded raw identity, NTFS uninitialized tails, ext depth/cycles/empty inline
files, XFS overflow, bounded previews/content reads, and safe recursive member
persistence. Secondary experimental parsers are quarantined from normal scans;
their isolated parser tests are not normal-support evidence.

Formatting, Clippy with warnings denied, Rustdoc, `npm run check`, `npm run build`,
`npm audit --audit-level=low`, documentation/release guards, Python recovery-lab
helpers, and `cargo deny check` are also part of this audit. Exact command results
are recorded in `docs/src/VERIFICATION.md`; the release build is reported
separately from test success. No physical device was accessed.

## Earlier audit run (2026-12-07)

Command: `cargo test --workspace --all-targets --locked` (Windows 11 x86_64)

| Crate | Target | Result | Count |
|-------|--------|--------|-------|
| relift-core | lib tests, including end-to-end fixtures | PASS | 429 |
| relift-cli | lib unit tests | PASS | 25 |
| relift-cli | contract integration | PASS | 18 |
| relift-cli | MCP stdio integration | PASS | 3 |
| relift-gui | lib unit tests | PASS | 18 |
| relift-testkit | lib unit tests | PASS | 6 |
| relift-benchmark | lib unit tests | PASS | 19 |

**Total: 518 tests passed, 0 failed, 0 ignored.** Formatting and
`cargo clippy --workspace --all-targets --locked -- -D warnings` passed.
`npm run check` completed with zero diagnostics and `npm run build` passed.
`npm audit --audit-level=low` found zero vulnerabilities. `cargo deny check`
passed advisories, bans, licenses, and sources with non-blocking duplicate-
version and unused-allowance warnings. `cargo build --release --workspace
--locked` completed; the release CLI passed version and exFAT `fs-check` smoke
tests. Rustdoc passed with warnings denied.

This run adds five specification-focused `fs-check` regressions, four recovery-
list regressions, one VHD report-identity regression, and four GUI contract
regressions, plus two GUI selection-import/export tests. The recovery-lab helper
suite has fifteen tests covering the corpus path mismatch, exFAT byte cluster
size, TSK version and explicit FAT32 type flags, canonical whole-filesystem
PhotoRec scripting, bounded timeout output, engine-log capture, numeric output-
sibling harvesting, atomic partial reports,
cross-filesystem fragmentation verification, external-tool error capture, and
independent scoring behavior. Platform-specific CI fixes
for Linux directory sync, macOS `dev_t`, nightly fuzzing, and coverage installation
were verified by [CI run 47729869660](https://github.com/ShahabAhmed01/relift/actions/runs/47729869660),
including the exact XFS timeout seed replay. Additional
regressions cover forced small-volume FAT32 layouts, CorelDRAW RIFF validation,
SGI verbatim/RLE geometry and scanlines, sustained M2TS packet/PID checks,
checksummed EWF section chains, source-bounded XFS geometry, and ext4 deletion
with cleared size/extents. The ext4
cases prove journal-based size/content restoration, generation and retained-size
identity checks, malformed-newer-transaction fallback, indirect null/invalid
pointer handling, metadata-only skipping without dry-run side effects, legacy-
session safety, and authoritative empty-file planning/recovery on FAT and live
ext4.

The tests now require valid FAT32 FSInfo lead/structure/
trail signatures at primary and backup copies, complete exFAT main/backup boot
region checksums, NTFS `$MFTMirr` addressing from actual cluster geometry, and
a valid NTFS update-sequence fixup. GUI range parsing rejects ambiguous,
malformed, overflowing, and out-of-source requests; partition selection and
raw-device confirmation defaults are covered. Checkpoint resume and
JSON/CSV/HTML/DFXML report export are wired into the GUI.

A fresh nine-image, 33-record byte-built benchmark completed with 30 exact
SHA-256 recoveries, one partial, one metadata-only record, and one deliberately
unusable output, with zero false positives in that run. It is a reproducibility
and regression check, not a real-media or comparative accuracy study. Actual
CLI boot-sector checks on the regenerated FAT32/exFAT images reported all copies
intact. No physical device was accessed.

## Earlier audit run (2026-12-05)

Command: `cargo test --workspace --all-targets --locked` (Windows 11 x86_64, Rust stable 1.100.0 MSVC; working tree with the Btrfs on-disk layout and bounds fixes, the carver quadratic-scan fix, and the benchmark scoring fixes)

| Crate | Target | Result | Count |
|-------|--------|--------|-------|
| relift-core | lib tests, including end-to-end fixtures | PASS | 325 |
| relift-cli | lib unit tests | PASS | 25 |
| relift-cli | contract integration | PASS | 17 |
| relift-cli | MCP stdio integration | PASS | 3 |
| relift-gui | lib unit tests | PASS | 6 |
| relift-gui | main binary | PASS | 0 |
| relift-testkit | lib unit tests | PASS | 6 |
| relift-benchmark | lib unit tests | PASS | 17 |
| relift-benchmark | main binary | PASS | 0 |
| relift-bench | main binary (criterion smoke) | PASS | 0 |

**Total: 399 tests passed, 0 failed, 0 ignored.** The relift-core suite finished in 30.45 s. `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo doc --workspace --no-deps --locked` also passed on the same tree.

New in this run: the Btrfs parser now uses the real on-disk layout (101-byte tree headers, 25-byte items, 33-byte key pointers, 160-byte inode items, 30-byte directory-item prefixes) with checked arithmetic and deterministic tree fixtures for leaf parsing, internal-pointer traversal, and crafted overflow inputs. The carver no longer registers all-zero signatures for UFS/E57; those formats now carry real signatures (UFS superblock magic at `0x55C`, E57 `ASTM-E57` header) with validators, MPEG-TS gained a cheap precheck that rejects isolated `0x47` bytes, and a zero-filled 1 MiB image produces zero signature hits. Before this fix, a full-format carve of the 35 MiB synthetic FAT32 fixture took 159.9 s in a debug build; after the fix it takes 2.38 s, and `scan::tests::resume_after_cancelled_carve_matches_uninterrupted_scan` dropped from >900 s to 8.85 s.

Pagination tests cover global search/filter/sort, cursor navigation, invalid cursors, and a 250-row backend cap; selection tests cover streamed global rules, manual additions, and exclusions. Regression tests cover moved image paths, raw-device identity mismatch, and refusal to create session, report, imaging, or recovery output on the image source volume. The GUI recovery preflight also refuses a destination on the currently opened image volume before creating output directories. Image source volume identity and sampled fingerprint are captured from the opened read-only handle, and older session JSON remains readable. Imaging tests also cover resume after interruption with a torn map tail, changed-source refusal, unsampled source-prefix changes, modified partial-prefix refusal, hard-link alias refusals for the source and output files, and finishing the manifest after an interrupted final rename. Synthetic workflows use a test-only source adapter to model separate volumes; the real same-volume resolver is exercised on host paths. The fixtures remain synthetic; this run does not validate recovery accuracy on real media. New carver regression tests cover single-pass shared-signature resolution (DOCX not masked by ZIP, RIFF WAVE/WebP/AVI classified separately, HEIC not masked by MP4), carve-format selection, format-name validation, zero-filled input, UFS/E57 structure, and MPEG-TS noise rejection; a recovery test covers mid-file cancellation leaving partial (not failed) output; a GUI test covers the cancel-slot concurrency guard.

`npm run check` and `npm run build` passed. `npm run tauri build` produced Windows x64 MSI and NSIS installers; they were built but not installed.

Release metadata checks passed for the current source and the matching `v0.1.0` tag, and correctly rejected a `v1.0.0` mismatch and branch-triggered release. Six Node tests cover the release-overwrite guard, including API failures and malformed responses. The full `npm audit --audit-level=low` passed with zero known vulnerabilities. The release workflow itself was not executed against GitHub; it contains no local publish test.

The pinned `cargo-cyclonedx` 0.5.10 generator was run locally against the
workspace using CycloneDX 1.6 JSON, all features, and all target platforms.
Both selected outputs parsed and passed checks for format, spec version,
package identity, components, and dependency records: `relift-cli` contained
95 components and 96 dependency entries; `relift-gui` contained 496 components
and 497 dependency entries.
The release workflow now uploads these as two separate assets and includes
both in its 14-asset checksum set. This validates the generator commands and
output shape locally, not the GitHub release workflow or upload permissions.

## Generated large-session benchmark

Command: `cargo bench -p relift-bench -- candidate_pages --sample-size 10 --measurement-time 1 --warm-up-time 1` (Windows x86_64, 2026-11-28; synthetic JSONL records)

| Candidates | Global page query (median) | Global selection summary (median) |
|---:|---:|---:|
| 100,000 | 117 ms | 109 ms |
| 500,000 | 585 ms | 542 ms |

Each operation scans the candidate stream; elapsed time grows approximately linearly with row count. The page heap is capped at 250 candidate objects. This benchmark does not measure GUI rendering, process RSS, or selection-exception memory, and results are host-specific rather than product-wide performance claims.

`cargo check -p relift-core --all-targets --target x86_64-unknown-linux-gnu` also passed. The whole-workspace Linux cross-check could not complete on this Windows host because the Tauri dependency `libdbus-sys` requires a Linux pkg-config/sysroot.

The historical 2026-11-27 run is retained below as a dated record.

**Date:** 2026-11-27  
**Host:** Windows 11 x86_64  
**Toolchains:** Rust 1.100.0 (stable, MSVC, active), Rust 1.90.0 (MSVC)  
**Node.js:** 26.13.0  
**Branch:** `fix/ci-and-claim-reconciliation` (commit `0a75615`)  
**Validation basis:** Deterministic synthetic fixtures only. No physical devices accessed.

---

## Full workspace test suite

Command: `cargo test --workspace --all-targets`

| Crate | Target | Result | Count |
|-------|--------|--------|-------|
| relift-core | lib unit tests | PASS | 73 |
| relift-core | end_to_end integration | PASS | 11 |
| relift-cli | lib unit tests | PASS | 2 |
| relift-cli | contract integration | PASS | 4 |
| relift-gui | lib unit tests | PASS | 2 |
| relift-gui | main binary | PASS | 0 |
| relift-testkit | lib unit tests | PASS | 2 |
| relift-bench | main binary | PASS | 0 |

**Total: 94 tests passed, 0 failed, 0 ignored.**

### relift-core lib tests (73)

Covering: source opening/read-only behavior, truncated reads, FAT/exFAT/NTFS/ext4 filesystem parsing, carve validation (JPEG, PNG, PDF, ZIP, GIF, BMP, TIFF, MP4, SQLite, WAV, MP3, OGG, gzip, 7z, RAR4, PE, ELF, HEIC, AVIF, DOCX, XLSX, PPTX, MKV, PST, LNK, EVTX, WebP, TAR, bzip2, xz, zstd, FLAC, OLE, MPEG-TS, RAR5, ISO 9660), candidate filtering, hashing, session read/write/checkpoint/resume, scan, recover, report generation, safety (destination separation, path confinement), devices/partition mapping, and the new `registered_format_count_is_stable` guard.

### relift-core end_to_end tests (11)

- `probe_identifies_apfs` — APFS probe detection
- `probe_identifies_hfsplus` — HFS+ probe detection
- `probe_identifies_btrfs` — Btrfs probe detection
- `probe_identifies_xfs` — XFS probe detection
- `scan_metadata_reports_experimental_without_recovery` — experimental parsers reported, no recovery
- `recovers_exfat_fixture_bytes` — exFAT end-to-end SHA-256 verified
- `recovers_ntfs_fixture_bytes` — NTFS end-to-end SHA-256 verified
- `no_unexpected_files_are_written_outside_the_destination` — destination confinement
- `recovers_ext4_fixture_bytes` — ext4 end-to-end SHA-256 verified
- `destination_separation_is_still_enforced_end_to_end` — same-device refusal
- `recovers_fat32_fixture_bytes` — FAT32 end-to-end SHA-256 verified

### relift-cli tests (6)

- `error_exit_codes_are_stable` — exit code 2 for usage errors
- `partial_recovery_exit_code_is_stable` — exit code 5 for partial recovery
- 4 contract tests: `--json` output shape, exit codes, dry-run behavior, filter selection

### relift-gui tests (2)

- `scan_options_deserialize_snake_case_fields` — Tauri DTO contract
- `device_info_serializes_only_supported_fields_in_snake_case` — Tauri DTO contract

### relift-testkit tests (2)

- `fixture_boot_sector_is_fat32` — FAT32 fixture structure
- `deleted_file_data_is_present_in_the_image` — fixture contains deleted file data

---

## Lint and format checks

| Check | Command | Result |
|-------|---------|--------|
| Formatting | `cargo fmt --all -- --check` | PASS |
| Clippy | `cargo clippy --workspace --all-targets -- -D warnings` | PASS |

---

## Documentation build

| Check | Command | Result |
|-------|---------|--------|
| Rust docs | `cargo doc --workspace --no-deps` (RUSTDOCFLAGS=-D warnings) | PASS |
| mdBook site | `mdbook build docs` (0.4.35) | PASS |

---

## Dependency and license audit

| Check | Command | Result |
|-------|---------|--------|
| cargo-deny | `cargo deny check` | PASS (advisories, bans, licenses, sources all ok) |

---

## Repository guards

| Check | Command | Result |
|-------|---------|--------|
| Link check | `node scripts/check-links.mjs` | PASS (47 Markdown files, 0 broken links) |
| Encoding check | `node scripts/check-encoding.mjs` | PASS (131 text files, 0 BOM/NUL/mojibake issues) |

---

## What was NOT run

- **Fuzz smoke tests:** `cargo +nightly fuzz run` requires nightly toolchain and clang/libFuzzer; not executed in this local session. CI runs bounded in-memory fuzz targets on Linux, defaulting to five minutes per target with a `fuzz_seconds` override.
- **Benchmark smoke test:** `cargo bench -p relift-bench -- --test` not executed locally. CI runs on schedule/workflow_dispatch.
- **Frontend checks:** `npm ci`, `npm run check`, `npm run build`, `npm audit` not executed locally (Node.js script execution policy restricted in this PowerShell session). CI runs these on ubuntu-latest.
- **Tauri GUI build:** `npm run tauri build` was not executed in the latest local gate. The frontend production build and backend tests passed; no new installer was produced or installed.
- **Rust 1.90.0 MSVC test suite:** Not re-run locally on 1.90 toolchain. CI runs the full matrix (stable + 1.90 on Windows/Linux/macOS).
- **Cross-platform:** Only Windows local execution performed. Linux/macOS results come from CI history.

---

## Evidence status

| Claim | Evidence | Status |
|-------|----------|--------|
| FAT32/exFAT/NTFS/ext4 end-to-end recovery | Synthetic fixtures, SHA-256 byte comparison | Verified (11 end_to_end tests) |
| HFS+/APFS/Btrfs/XFS probe detection | Synthetic probe fixtures | Verified (4 probe tests) |
| Carving structural validation | Valid, truncated, malformed, random input tests | Verified (unit tests in carve.rs) |
| Source read-only | `ReadOnlySource` abstraction, no write methods | Code review; no write path |
| Destination separation | Same-device refusal tests | Verified (end_to_end + safety tests) |
| Session resume integrity | Checkpoint truncation, mismatch refusal, byte-identical resume | Verified (session + scan tests) |
| Real-media recovery accuracy | No physical drive or representative corpus | NOT VALIDATED |
| Signing/notarization | v0.1.0 assets unsigned | NOT CONFIGURED |
| Package-manager installation | Manifests contain placeholders | NOT SUBMITTED |
