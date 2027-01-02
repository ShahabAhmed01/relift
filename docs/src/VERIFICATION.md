# Verification status

This record separates local checks from product-release evidence. A successful synthetic test suite does not prove recovery accuracy on real devices.

## Current full-workspace gate (2027-01-02)

On Windows 11 x86_64, the release working tree passed
`cargo test --workspace --all-targets --locked --no-fail-fast` with **1300
tests**: 1084 core, 66 CLI unit, 39 CLI contract, 2 CLI case, 7 MCP stdio, 6 RAID
integration, 11 testkit, 38 GUI backend, 46 benchmark library, and 1 benchmark
CLI test. No test failed or was ignored. Configured Criterion smoke cases also
completed. `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets
--locked` with `RUSTFLAGS='-D warnings'`, and `cargo doc --workspace --no-deps
--locked` with `RUSTDOCFLAGS='-D warnings'` passed. The GUI passed `npm ci`,
Svelte diagnostics with zero errors or warnings, a production Vite build, 24
frontend tests, and `npm audit --audit-level=low` with zero vulnerabilities. Twenty Python recovery-lab helper tests, the targeted
release-target and signing/publication Node tests, and PowerShell plus Git Bash
structure verification passed. Workflow pins (56 remote references), release
metadata (1.1.0), package manifests, documentation consistency (480 formats
across 14 files), links (86 Markdown files), and encoding (351 text files)
passed. `cargo deny check` was not run in this local pass; see the CI workflow
for the dependency advisory/license/source gate.

This gate closes the compile, Clippy, and test failures that blocked the v1.1.0
tag on `79f8e90`, removes the non-functional APFS FileVault credential-unlock
stub in favor of an explicit fail-closed path, fixes `scan --unlock veracrypt`
credential routing, and repairs fragmented JPEG reassembly validation plus its
brute-force and benchmark fixtures.

## Earlier full-workspace gate (2026-12-16)

On Windows 11 x86_64, the hardened working tree passed
`cargo test --workspace --all-targets --locked` with **785 tests**: 616 core,
49 CLI unit, 31 CLI contract, 2 CLI case, 7 MCP stdio, 38 GUI backend, 6 testkit,
35 benchmark library, and 1 benchmark CLI test. No test failed or was ignored.
Fourteen configured Criterion smoke cases also completed. `cargo fmt --all --
--check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and
`cargo doc --workspace --no-deps --locked` with `RUSTDOCFLAGS='-D warnings'`
passed. `cargo deny check` passed advisories, bans, licenses, and sources;
transitive duplicate-version and unmatched-allowance warnings remain non-blocking.
The GUI passed 24 frontend tests, Svelte diagnostics with zero errors or
warnings, and a production Vite build; `npm audit --audit-level=low` reported
zero vulnerabilities. Twenty Python recovery-lab helpers, six release-target
checks, and eight signing/publication checks passed. Workflow pins (47 remote
references), release metadata, documentation consistency (480 formats across 14
files), links (73 Markdown files), encoding (281 text files), and diff whitespace
checks passed. PowerShell structure validation (13 directories and 32 files) and
the Git Bash structure script passed; the shell list now covers the imaging and
rescue routes.

New coverage includes enforced normal-parser quarantine, NTFS `$I30` and split
attribute/MFT reconstruction, GPT CRC validation, ext/confidence consistency,
adjusted-signature boundaries, bounded RST-JPEG, chunk-CRC PNG, entry-CRC ZIP,
page-CRC/serial-sequence Ogg reassembly, and streaming-deflate/CRC-32/ISIZE
gzip reassembly with ambiguity fail-closed, QCOW ancestry/cycle/depth handling, DFXML logical offsets, EWF
compressed-chunk Adler checks, native domain-restricted identity and acquisition
reads, checkpoint-matched mapfile resume, ordered rescue-plan execution and
plan-bound resume with cumulative read-once phases, reverse phase traversal
(including exclusive domain ranges), slow-read deferral to sweep, resumable
bad-range-limit aborts, per-volume encrypted-wrapper skip behavior, bounded
session parsing with fail-closed identity sampling,
session writer-lock exclusion, stale-header reload refusal, desktop case-journal
integrity commands, case-journal chain verification, MCP
schema/paging/worker cancellation, HTTP/HEAD/form decoding, GUI
imaging/recovery/rescue plans, benchmark process timeouts, and
release-secret/publication ordering. The full engineering review is
[`../research/HARDENING_2026-12-16.md`](../research/HARDENING_2026-12-16.md).

An independent 24-case fragment corpus over 26 expected files measured 22
exact, 0 partial, 4 missed, 2 duplicates, and 4 unexpected outputs from 28
candidates after RST-JPEG, PNG chunk-CRC-32, ZIP entry-CRC/central-directory,
Ogg page-CRC/serial-sequence, GZIP streaming-deflate/CRC-32/ISIZE, MP4/ISO-BMFF
box-sequence, and PDF `startxref`/xref-chain reassembly were added. It is a
small synthetic regression corpus, not a general recovery rate.

An operator-authorized TESTS-volume run additionally verified a byte-exact native
priority-domain image, raw NTFS primary/`$MFTMirr` checks, and same-disk session
refusal with exit 3 and no output. Direct `PhysicalDrive` access was denied by
Windows before reading; no elevation bypass or internal raw device was attempted.
These are focused safety checks, not failing-drive or recovery-rate evidence.

## Earlier full-workspace gate (2026-12-09)

On Windows 11 x86_64, the combined working tree passed
`cargo test --workspace --all-targets --locked` with **561 tests**: 460 core,
28 CLI unit, 22 CLI contract, 3 MCP stdio, 22 GUI, 6 testkit, and 20 benchmark.
No test failed or was ignored. `cargo fmt --all -- --check`, `cargo clippy
--workspace --all-targets --locked -- -D warnings`, and `cargo doc --workspace
--no-deps --locked` with `RUSTDOCFLAGS='-D warnings'` passed. `cargo deny check`
passed advisories, bans, licenses, and sources; duplicate-version warnings for
transitive Tauri/windows crates remain non-blocking. `npm run check` found zero
diagnostics, `npm run build` completed, and `npm audit --audit-level=low` found
zero vulnerabilities. Release-metadata, documentation-consistency (480 carve
formats across 14 files), Markdown-link (73 files), encoding (243 files),
release-target, and project-structure checks passed. No physical device was
accessed.

New coverage in this earlier run included GUI mapfile selection and fail-closed
`allow_map_partial` validation, GUI recovery through the shared geometry-aware
map opener, the benchmark quarantine regression, and in-memory fuzz targets that
remove per-iteration disk writes. Every GitHub Actions reference was pinned to a
full commit SHA; `cargo-deny`, `cargo-fuzz`, and `cargo-tarpaulin` installs were
version-pinned. The release workflow had not yet published attested assets.

The Nix expressions and Chocolatey package text were updated but could not be
evaluated or installed on this host; clean-environment package evidence and a
sustained 24-hour fuzz campaign remain open.

## Earlier safety-consolidation run (2026-12-07)

On Windows 11 x86_64, the working tree passed **542 tests** with
`cargo test --workspace --lib --bins --tests --examples`: 445 core, 27 CLI unit,
21 CLI contract, 3 MCP stdio, 21 GUI, 6 testkit, and 19 benchmark tests. No test
failed or was ignored. The target set excludes only the long-running Criterion
benchmark target. `cargo fmt --all -- --check`, `cargo clippy --workspace
--all-targets --locked -- -D warnings`, and `cargo doc --workspace --no-deps
--locked` passed. `cargo build --release --workspace --locked` completed; the
release CLI returned version 1.0.0, schema 1, and `profile=release`.

`npm run check` found zero diagnostics, `npm run build` completed, and
`npm audit --audit-level=low` found zero vulnerabilities. `cargo deny check`
passed advisories, bans, licenses, and sources after upgrading `serde_json` to
1.0.157; duplicate-version and unused-allowance warnings remain non-blocking.
Documentation consistency, link, encoding, release-target, structure, and 15
Python recovery-lab tests passed. `mdbook build docs` regenerated the site and
now emits `book/support-matrix.html`. No physical device was accessed.

New coverage includes priority ddrescue domain planning, safe signature export,
source-mismatched merge rejection, fail-closed GUI writes and immutable plans,
raw-path consent before opening, degraded raw-device identity, bounded mapfile
normalization, XFS overflow, NTFS zero initialization, ext depth/cycle/empty
inline cases, safe recursive member persistence, bounded previews/content reads,
and complete ZIP64 extents. Secondary experimental parsers are quarantined from
normal scans; their isolated synthetic parser tests are not support evidence.
The earlier XFS fuzz seed was subsequently replayed successfully in CI; bounded
smoke fuzzing is not a substitute for the sustained campaign and minimized
corpus that remain open. Current-main CI later regressed on a non-Windows unused
import; the working tree adds a Unix raw-path consent test to fix that cause,
but a new cross-platform workflow is still required.

### Follow-up: resumable bad-range imaging (2026-12-08)

After adding durable bad-range state to simple-image checkpoints, Windows 11
x86_64 passed `cargo test --workspace --lib --bins --tests --examples --locked`
with **545 tests**: 448 core, 27 CLI unit, 21 CLI contract, 3 MCP stdio, 21 GUI,
6 testkit, and 19 benchmark tests. This includes persistent bad-range resume,
recovery after a partially applied retry patch, retry of ranges that become
readable after interruption, and schema-1 map upgrade coverage. `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets
--locked -- -D warnings`, and `cargo doc --workspace --no-deps --locked` passed.
No physical device was accessed; raw-device power-loss behavior remains
unvalidated.

## Earlier local audit run (2026-12-07)

On Windows 11 x86_64, the updated working tree passed `cargo fmt --all --
--check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and
`cargo test --workspace --all-targets --locked` with **518 tests**: 429 core,
25 CLI unit, 18 CLI contract, 3 MCP stdio, 18 GUI, 6 testkit, and 19 benchmark.
`npm run check` completed with zero errors/warnings and `npm run build` produced
the production frontend. `npm audit --audit-level=low` reported zero known
vulnerabilities. `cargo build --release --workspace --locked` completed, and the
release CLI returned correct version JSON and an all-intact exFAT boot-region
report. `RUSTDOCFLAGS='-D warnings' cargo doc --workspace
--no-deps --locked` also passed. `cargo deny check` passed advisories, bans,
licenses, and sources while reporting duplicate-version and one unused-license-
allowance warnings.

The new boot-sector tests cover all FAT32 FSInfo signatures, damaged backups,
exFAT main/backup region checksums and repeated checksum entries, NTFS
last-sector backup comparison and stale-serial rejection, NTFS mirror cluster
geometry and update-sequence fixups, strict NTFS trial-geometry rejection, and
out-of-bounds ranges. Actual CLI `fs-check --json` runs against freshly
generated FAT32 and exFAT corpus images reported every primary and redundant
copy intact; the NTFS contract test reports an intact last-sector backup and a
hashed NTFS repair plan after the primary is damaged. Older intentionally
invalid images were rejected rather than reported healthy. GUI tests cover
strict volume/range selection, raw-device confirmation defaults, report request
defaults, and resume DTO compatibility. Four recovery-list tests cover valid
round trips, duplicate/zero IDs, stale source/session/candidate metadata, and
file loading; a CLI process contract covers both flags and their conflict. A VHD
report regression verifies container-aware decoded-media identity. Two additional
GUI tests cover selection import defaults and global/manual export semantics.
Fifteen root-free recovery-lab tests reproduce the failed corpus path, exFAT
cluster-size, TSK version/type flags, canonical whole-filesystem PhotoRec
scripting, bounded timeout output, engine-log capture, numeric output-sibling
harvesting, atomic partial reports, cross-filesystem
fragmentation, and external-tool error-capture issues found by runs 47617447690,
47626214274, 47629305954, and 47634827204.

Platform-specific follow-up fixes address Linux `O_PATH` directory sync, macOS
`dev_t`, nightly-only fuzzing, and the removed coverage-install action. Local
Linux/macOS cross-checks stopped at the native `wasmtime` build script because
this host lacks target C toolchains; those fixes are not claimed as locally
validated. [CI run 47729869660](https://github.com/ShahabAhmed01/relift/actions/runs/47729869660)
subsequently passed on Linux, macOS, Windows, and Linux MSRV 1.95, including
both bounded fuzz targets, coverage, documentation, and release CLI builds.
Follow-up regressions cover forced small-volume FAT32 layouts, CorelDRAW RIFF
validation, SGI verbatim/RLE geometry and scanlines, sustained M2TS packet/PID
checks, checksummed EWF section chains, and hostile XFS geometry multiplication
overflow plus source-bounded allocation-group walks. An OS-shaped ext4
fixture now clears the live inode's size and extent tree: journal-enabled
recovery restores the historical size and exact bytes, while journal-disabled
and legacy metadata-only cases skip without creating verified empty outputs or
dry-run side effects. Journal regressions reject stale generations and retained-
size mismatches and fall back from a malformed newer transaction to an older
valid copy. A 2026-12-26 extension adds journaled directory-block name
recovery: deterministic ext4 and ext3 fixtures (the ext3 shape uses an
indirect-block-mapped journal inode) clear the live directory entry and the
deleted inode's extent tree, and two journaled transactions restore the
original name, parent path, size, and exact bytes end to end; a file-type
mismatch guard refuses inode-reuse names, a strict record-chain validator
rejects non-directory blocks, and `--no-journal` disables the path. Indirect
tests distinguish sparse null pointers from invalid blocks.
Separate FAT and live-ext4 regressions preserve authoritative zero-length plans
and recovery.

A fresh `relift-benchmark full --seeds 1` run generated nine byte-built images
with 33 ground-truth records. Relift produced 30 SHA-256-exact recoveries, one
correctly classified partial recovery, one metadata-only record, and one
correctly unusable result for deliberately destroyed content, with zero false
positives in this small run. Raw results and reports were written outside Git
under the approved temporary workspace. These are deterministic synthetic
results, not a statistically representative or real-media accuracy claim. No
physical device was accessed.

At commit `b18a1a2`, [OS-created recovery-lab run 47679537983](https://github.com/ShahabAhmed01/relift/actions/runs/47679537983)
completed all 12 cases with source hashes unchanged and a complete raw JSON
artifact. Relift quick scans recovered 10/10 baseline files on every filesystem
and 11/11 fragmented-case files on ext4, exFAT, and NTFS; FAT32 fragmented was
10/11, missing only the large fragmented PNG (that run predates the later
synthetic PNG chunk-CRC, ZIP entry-CRC, Ogg page-CRC, and GZIP reassembly, and
the OS-created case has not been re-run). FAT32, exFAT, and NTFS preserved all original paths. PhotoRec recovered 4–6 exact files per non-empty case with
hundreds to thousands of separately counted unexpected outputs. Deep-scan
precision and the FAT32 fragmented miss remain open. These are disposable
loopback images, not physical-media or statistical accuracy evidence.

### Latest complete OS-created matrix (2026-12-08)

[Run 47973692384](https://github.com/ShahabAhmed01/relift/actions/runs/47973692384)
tested code revision `7dd08ca` across 12 disposable ext4, FAT32, exFAT, and NTFS
cases. It completed with `matrix_complete: true`; the raw report artifact is
available from the workflow run for 30 days. Tool versions were Relift 1.0.0,
PhotoRec 7.2, and Sleuth Kit 4.12.1.

| Tool | Simple delete | Quick format | Fragmented |
|---|---:|---:|---:|
| Relift Quick | 40/40 | 0/44 | 43/44 |
| Relift Deep | 40/40 | 10/44 | 43/44 |
| PhotoRec 7.2 | 20/40 | 10/44 | 19/44 |
| Sleuth Kit 4.12.1 | 30/40 | 22/44 | 31/44 |

These are byte-exact target counts from one deterministic small-image run, not
statistical rates or a general ranking. The fragmented miss was the deliberate
7 MiB fragmented PNG on FAT32. Quick scans preserved original paths for exact
matches on FAT32, exFAT, and NTFS; ext4 returned inode-derived names. Deep mode
emitted 19 duplicate outputs on simple-delete cases and 19 on fragmented cases,
plus 1 and 59 unexpected outputs respectively; quick-format Deep emitted 1
unexpected output. Unexpected outputs are reported separately and are not
automatically false positives. No physical device was accessed.

### Physical USB SSD on Windows (2026-12-11)

One physical test was run with explicit operator authorization on a 128 GB USB
3.0 SSD with a single NTFS volume. Relift scanned and recovered from the raw
volume read-only; all sessions and output were written to internal `D:`. After
an 8-file lab was created, `fsync`ed, and deleted, Quick scan recovered 8/8
deleted metadata records with original names, sizes, and parent paths. Deleted
content did not survive: sampled extents were byte-identical before deletion and
at +3 s, then all zeros at +15 s and +45 s. Windows reported `NTFS
DisableDeleteNotify = 0`; NTFS issued TRIM and the SSD erased the freed clusters
asynchronously. A 200,126-byte probe recovered byte-exactly when recovery beat
the zeroing window, and a 5,043-byte live control recovered byte-exactly.
Testing also found and fixed a Windows raw-device defect where non-sector-aligned
recovery reads failed with `os error 87`. This is one device and one
deterministic lab, not a representative recovery-rate estimate; see
`docs/VALIDATION/README.md` for the full method.

## Earlier local audit run (2026-12-05)

On Windows 11 x86_64 with Rust stable 1.100.0 (MSRV 1.95), the working tree
passed `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets
--locked -- -D warnings`, `cargo doc --workspace --no-deps --locked`, and
`cargo test --workspace --all-targets --locked` with **484 tests** (404 core
tests including end-to-end fixtures, 25 CLI unit, 17 CLI contract, 3 MCP stdio,
12 GUI, 6 testkit, and 17 benchmark). The core suite finished in ~18 s.
Regression coverage added in this cycle includes the corrected Btrfs on-disk
layout and checked arithmetic, carver all-zero-marker removal (UFS/E57 now use
real signatures), an MPEG-TS dense-noise precheck, a zero-filled image carve
regression, benchmark scoring classes (partial/unusable/metadata-only), moved
image paths, raw-device identity mismatches, refusal to create image, report, or
recovery outputs on the source volume, single-pass shared-signature carving
(DOCX vs ZIP, WAVE/WebP/AVI, HEIC vs MP4), carve-format selection, mid-file
recovery cancellation, XFS deleted-file metadata recovery
(superblock parse, AG inode scan, deleted/freed inode detection, extent-list
decoding, directory-entry name recovery from zombie directory blocks, directory-tree
path reconstruction from root inode, orphan inode reporting — 9 unit tests, no
real-volume validation yet), APFS deleted-file metadata recovery (container
superblock parse, volume superblock scan, Fletcher-64-checked old tree-node
scanning, deleted inode/directory-record recovery from old nodes, directory-tree
path reconstruction — 13 unit tests, no real-volume validation yet), ZFS
deleted-file metadata recovery (uberblock parsing, dnode scanning for deleted
and freed dnodes, ZAP leaf directory entry parsing — 11 unit tests, no
real-volume validation yet), F2FS deleted-file metadata recovery (superblock
parsing, inode scanning for deleted and live inodes, extent block pointer
mapping — 7 unit tests, no real-volume validation yet), ReFS deleted-file
metadata recovery (boot block parsing, object record scanning for deleted
and live objects, extent block pointer mapping — 9 unit tests, no real-volume
validation yet), ReiserFS deleted-file metadata recovery (superblock parsing,
B+ tree node scanning for stat_data items — 9 unit tests, no real-volume validation yet), ISO 9660 metadata recovery (Primary Volume Descriptor parsing, directory record scanning for files and directories, extent block pointer mapping — 7 unit tests, no real-volume validation yet), UDF metadata recovery (Volume Recognition Sequence scanning, Volume Descriptor Pointer and File Set Descriptor resolution, directory descriptor scanning — 5 unit tests, no real-volume validation yet), a GUI raw-device confirmation gate
(`allow_raw_device` is required for scanning, previewing, or recovering from
a physical disk), a GUI session-directory preflight that rejects a session on
the evidence volume before scanning starts, GUI dry-run recovery plans
(`dry_run` plus `bytes_planned` in the summary DTO), bounded in-GUI candidate
content preview that reads source extents directly (16 MiB hard cap, strict
image-decoder dimension/allocation limits, truncated images shown as hex
instead of being decoded), and an optional external-engine orchestration layer
(`crates/relift-core/src/engines.rs` plus a `relift engines` CLI command) that
runs PhotoRec, TSK `tsk_recover`, or GNU ddrescue on the same read-only source
after validating destination separation; engines are optional and absent binaries
are reported as unsupported, never silently skipped. Engine interoperability is
exercised only by unit tests (command-line syntax and destination validation);
no engine binary is installed on this host, so no end-to-end engine run has been
validated. These checks use synthetic fixtures and do not measure real-media
recovery accuracy. This is a local run; the current tree has not been pushed, so
it does not yet have a new GitHub Actions run.

The core crate also cross-compiles for `x86_64-unknown-linux-gnu`; a whole-
workspace Linux cross-check requires the Tauri `libdbus` sysroot, which is not
available on this Windows host.

On 2026-12-05, `npm ci`, `npm run check` (0 errors and 0 warnings), and
`npm run build` also passed in `crates/relift-gui`, and `npm audit
--audit-level=low` reported 0 known vulnerabilities. On 2026-11-28,
`npm run tauri build` produced Windows x64 MSI and NSIS installers. The
installers were not installed, so clean install/uninstall behavior remains
unverified.

## Gate status

| Gate | Requirement | Status | Evidence or remaining work |
|---|---|---|---|
| G1 | Linux, macOS, and Windows CI | FAIL ON COMMITTED MAIN; FIX AWAITS CI | [Run 47729869660](https://github.com/ShahabAhmed01/relift/actions/runs/47729869660) was the last fully green run at `9367332`. Current [run 47990217697](https://github.com/ShahabAhmed01/relift/actions/runs/47990217697) fails non-Windows Clippy/tests on an unused `ensure_raw_path_confirmed` import. The working tree adds Unix raw-path coverage for that import and passes local Windows compilation, but no new cross-platform run has occurred. |
| G2 | Metadata recall and precision targets | PARTIAL | Normal recovery uses deterministic FAT12/16/32, exFAT, NTFS, ext2/3/4, HFS+, and APFS fixtures with byte-exact SHA-256 verification (including dedicated FAT12/16 and ext2/ext3 variants, ext4 inline data, HFS+ catalog-slack recovery, and APFS old-node recovery). Btrfs, XFS, ReFS, F2FS, ZFS, ReiserFS, ISO 9660, and UDF remain quarantined from normal scans pending real-format conformance media. [Current-code OS-created run 47973692384](https://github.com/ShahabAhmed01/relift/actions/runs/47973692384) completed 12 cases: 40/40 simple-delete, 43/44 fragmented, and 0/44 quick-format targets in Quick mode; Deep recovered 10/44 quick-format targets and emitted duplicates/unexpected outputs. One physical NTFS USB SSD lab (2026-12-11) recovered 8/8 deleted metadata records; TRIM erased the deleted content. No representative real-media corpus or comparative accuracy study exists. |
| G3 | Carving recall and precision targets | PARTIAL | 480 identifiers are registered, including marker-only entries; only a subset has structural validators and fixture tests, and emission is validator-gated by default (`--keep-corrupted` is an explicit opt-in for magic-only `Partial` output). Validators vary in maturity. A 24-case independent fragment corpus (26 expected files) measured 22 exact, 0 partial, 4 missed, 2 duplicates, and 4 unexpected outputs from 28 candidates after RST-JPEG, PNG chunk-CRC-32, ZIP entry-CRC/central-directory, Ogg page-CRC/serial-sequence, GZIP streaming-deflate/CRC-32/ISIZE, MP4/ISO-BMFF box-sequence, and PDF `startxref`/xref-chain reassembly were added; contiguous and non-aligned JPEG/PNG/PDF, the sequential two-fragment PNG/ZIP/Ogg/GZIP/MP4/PDF, three-fragment PDF, incremental-update PDF, braided PDF pair, RST-sequenced JPEG, and duplicate-decoy first copies were byte-exact; missing-fragment cases and the deliberately ambiguous braided JPEG pair were not recovered. No representative labeled corpus or general precision/recall rate exists. |
| G4 | No source writes | PARTIAL | Read-only source abstraction and synthetic image hash checks, plus read-only physical scans/recoveries from a raw NTFS volume. A full-device before/after hash was not performed, so this is not proof against every firmware or platform write path. |
| G5 | Refuse destination on source device | PARTIAL | Raw-device physical ancestry and image-file volume checks have synthetic tests, including fail-closed same-volume writes. One physical cross-device recovery (raw `\\.\E:` source to internal `D:` destination) succeeded; physical same-device rejection was not exercised. |
| G6 | Throughput targets | PARTIAL | Criterion baselines measured on Windows 11 x86_64, Rust 1.100: signature sweep 4.10-4.48 GiB/s (64 MiB buffer); JPEG carver validation 6.6-6.8 ms / 1 MiB; ZIP carver validation 6.3-6.5 ms / 1 MiB; NTFS metadata scan ~1.05 ms; ext4 metadata scan ~0.8 ms; FAT32 metadata scan ~0.17 ms; filesystem probes 37-64 µs. A full-format debug carve of the 35 MiB synthetic FAT32 fixture dropped from 159.9 s to 2.38 s after removing all-zero UFS/E57 scan markers and adding the MPEG-TS precheck; this is a regression smoke number, not a release throughput claim. No published hardware baseline or 1 TB device measurement yet. |
| G7 | Quick scan of 1 TB NTFS under 90 seconds | PENDING | Not measured on a representative image and documented hardware |
| G8 | GUI cold start and large-result performance | PARTIAL | Generated JSONL Criterion run on Windows measured 500,000-row global page query at 585 ms median and global selection summary at 542 ms median (10 samples). UI pages cap at 100 and the backend heap at 250 candidates. Full Tauri response time, process RSS, cold start, and accessibility remain unmeasured |
| G9 | CLI JSON and exit-code contracts | PASS | CLI process tests cover version JSON, help, usage/runtime/safety exit codes, and fail-closed image scans; Tauri DTO casing contract tests |
| G10 | Resume interrupted scan after process termination | IMPLEMENTED | Volume-level checkpoint resume: `relift scan --resume` and GUI **Resume scan** revalidate source size/fingerprint, skip completed volumes, and rescan the interrupted volume from its start. Verified by unit tests (cancelled-carve, multi-volume skip, mismatch refusal, completed-session refusal), GUI DTO tests, and a real process-kill test whose resumed `candidates.jsonl` is byte-identical (SHA-256) to an uninterrupted scan. |
| G11 | 24-hour parser fuzzing | PARTIAL | [CI run 47732871524](https://github.com/ShahabAhmed01/relift/actions/runs/47732871524) found an XFS offset-overflow crash (seed 2448670665); checked arithmetic, deterministic regressions, and a later seeded replay addressed that failure. Current bounded smoke jobs pass and now default to five minutes per target with in-memory inputs, but a sustained 24-hour campaign and committed minimized corpus remain pending. |
| G12 | Signed and notarized platform releases | PENDING | Release assets are unsigned; credentials are not configured. The release workflow now requests build-provenance attestations for downloaded assets, but that is not OS code signing or notarization and it has not yet run for a published release |
| G13 | Screenshots from the running GUI | PASS | Fresh 1280 × 800 captures of the Windows Tauri app against a generated FAT32 image are in `docs/assets/demo/verified-2026-11-28/`; legacy screenshots remain unverified and unused. |
| G14 | Deployed, indexed documentation site | PARTIAL | [Docs site](https://shahabahmed01.github.io/relift/) returned HTTP 200 on 2026-11-28 with the Relift Documentation title; Google Search Console/Bing indexing and search visibility are unverified. |
| G15 | Product and documentation honesty review | PARTIAL | Claims were reconciled with implementation across README, AGENTS.md, docs/src, llms.txt/llms-full.txt, and the website on 2027-01-02; visual, accessibility, and external launch review remain |
| G16 | Installable package-manager releases | PENDING | No submission has been accepted. Homebrew #328237 is closed unmerged after template and CI failures; Scoop #8883 is closed unmerged because the manifest fails package criteria and has a layout/version issue; winget #490778 remains open with a singleton-manifest validation error and CLA requirement; Flathub #11383 is closed because it targeted the wrong base branch. AUR and Snap have not been submitted. See `../RELEASE_READINESS.md`. |
| G17 | Launch materials and distribution | PENDING | No verified launch kit or launch execution |
| G18 | Current verification record | PASS | This file records current evidence and explicitly marks remaining gates |
| G19 | Resume interrupted imaging safely | IMPLEMENTED | Synthetic tests cover cancellation after a durable checkpoint, torn JSONL tail recovery, changed source-prefix bytes including an unsampled identity region, modified-prefix refusal, source/output hard-link refusal, manifest publication after a final-rename interruption, persistent/transient bad-range resume, recovery from a partial retry patch, and append-only schema-1 map upgrade. Raw-device behavior and power-loss testing remain unvalidated. |

## Historical local checks (2026-11-15)

These rows predate the MSRV 1.95 change and the 2026-12-05 audit; they are
retained as a dated record. Host: Windows 11 x86_64. Rust stable 1.100.0 and Rust 1.90.0 MSVC. Node.js 26.13.0.

| Check | Result |
|---|---|
| cargo test --workspace --all-targets --offline | PASS, 93 tests |
| cargo +1.90.0 test --workspace --all-targets --offline | PASS, 93 tests |
| cargo clippy --workspace --all-targets -- -D warnings | PASS |
| cargo +1.90.0 doc --workspace --no-deps --offline | PASS |
| cargo fmt --all -- --check | PASS |
| npm ci in crates/relift-gui | PASS |
| npm run check | PASS, 0 errors and 0 warnings |
| npm run build | PASS |
| npm audit --omit=dev --audit-level=low | PASS, no production dependency advisories |
| npm run tauri build on Windows | PASS, produced MSI and NSIS installers |
| cmd /d /c verify_structure.bat | PASS |

The current full npm audit found no known vulnerabilities. A prior audit on
2026-11-15 reported a low-severity transitive `deepmerge` advisory; the
lockfile's current dependency tree no longer reports it.

## CI evidence

The release workflow source last passed [GitHub Actions run 43701255160](https://github.com/ShahabAhmed01/relift/actions/runs/43701255160) and run 43701736196 before the MSRV 1.95 change; those runs used stable and Rust 1.90. The release workflow has not been rerun for the current commit. The release workflow built 12 binaries and attached a SHA256SUMS manifest whose 12 entries were checked against the GitHub-reported asset digests. The benchmark job was skipped because that CI run did not request benchmark execution.

## Recovery evidence and limits

The normal recovery suite uses deterministic synthetic FAT12/16/32, exFAT, NTFS, ext2/3/4, HFS+, and APFS fixtures with byte-exact SHA-256 verification, including dedicated FAT12/16 and ext2/ext3 variants, ext4 inline data, HFS+ catalog-slack recovery, and APFS old-node recovery. Btrfs, XFS, ReFS, F2FS, ZFS, ReiserFS, ISO 9660, and UDF are quarantined from normal scans, with isolated synthetic robustness tests retained only as research evidence. The carver registers 480 format identifiers, including marker-only entries; emission is validator-gated by default (`--keep-corrupted` opts into magic-only `Partial` output); validators vary in fixture coverage and maturity, and header probes are increasingly marked partial rather than verified. Tests check source-image immutability, destination separation, path confinement, CLI JSON contracts, exit codes, Tauri DTO field names, and checkpointed image resume. A synthetic validation corpus (`crates/relift-testkit::validation`) models named failure modes, but several fixtures need stronger independent ground truth and metric thresholds. One user-authorized physical NTFS USB SSD lab recovered 8/8 deleted metadata records and byte-exact live content, but TRIM zeroed deleted clusters between +3 s and +15 s. These tests still do not measure precision or recall on a representative multi-device corpus.

macOS raw-device behavior remains untested, Windows raw-device enumeration requires elevation, and Linux destination ancestry tests are synthetic/CI-only. The single physical test used Windows.

## Release state

The latest GitHub release is [v1.1.0](https://github.com/ShahabAhmed01/relift/releases/tag/v1.1.0), marked stable, with unsigned assets, CLI and GUI CycloneDX SBOMs, a SHA256SUMS manifest, and build-provenance attestations produced by the release workflow. The checksum file detects byte mismatches and attestations bind assets to the repository workflow via `gh attestation verify`, but neither is OS code signing or publisher authentication. No signing or notarization credentials are configured. The release tag and packaged application metadata agree on `1.1.0`; the older v1.0.0 release remains unchanged. Package-manager submissions have not been accepted; the current PR states and blockers are recorded in `../RELEASE_READINESS.md`.

See docs/GAP_REPORT.md for the authoritative open work list and docs/support-matrix.md for implementation status.
