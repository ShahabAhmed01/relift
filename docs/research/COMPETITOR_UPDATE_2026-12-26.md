# Competitor Capability Update — 2026-12-26

This doc records a deep competitor sweep (PhotoRec/TestDisk 7.2, R-Studio,
UFS Explorer, DMDE, Disk Drill, Autopsy/Sleuth Kit, GNU ddrescue,
ext4magic/ext3grep/extundelete, bulk_extractor, scalpel, foremost, Magika,
Unearth, xcarver, FileSurgeon, BreadCrumb, libvshadow/vss_carver), the
gaps it exposed, and the Relift work completed in response. All claims are
evidence-bounded: fixture-tested means deterministic synthetic fixtures with
byte comparison, not real-media validation.

---

## Findings: what competitors do that Relift did not

| # | Competitor capability | Source | Relift status before | Action |
|---|---|---|---|---|
| 1 | **ext3/ext4 journal-based undelete**: ext3+ zero block pointers on delete; ext4magic/ext3grep/extundelete recover names and data from jbd2 journal copies of inode-table and *directory* blocks | ext4magic.sourceforge.net, ext3grep manpage, AlexSta field notes (2026-10) | Relift rebuilt extents/sizes from journaled inode-table copies, but **not** names: deleted ext3/ext4 files lost their directory entries entirely | **Closed (this update)**: journaled directory blocks now restore names + parent paths |
| 2 | **ext3 indirect-mapped journal inodes**: mkfs.ext3 does not enable extents, so real ext3 journal inode 8 is indirect-block mapped | Linux kernel/ext4 conventions | Relift's journal scan rejected non-extent journal inodes ("journal recovery unsupported"), so ext3 journal recovery only worked on the unusual extent-enabled ext3 | **Closed (this update)**: journal inode mapping now supports both layouts |
| 3 | **TestDisk boot-sector/FAT/MFT repair (writes)** | cgsecurity.org | Relift is read-only by construction; `partitions --repair-plan` exports hashed patch bundles for GPT/MBR only | Open by design philosophy; FAT/NTFS boot-sector repair plans are a possible extension |
| 4 | **PhotoRec expert mode (forced block size/offset)** | PhotoRec docs | Not a gap: Relift carving is byte-level, which subsumes block-aligned scanning | None needed |
| 5 | **VSS/shadow-copy browsing** | libvshadow, vss_carver, FileHound, Kinoa FTK | Not implemented | Open (P1); needs OS-produced shadow-copy fixtures |
| 6 | **AI file-type identification (Magika, ~99% precision, 5 ms/file)** | google/magika | Relift uses structural validators (stronger guarantees, no ML dependency); Magika needs ONNX Runtime, too heavy for the lean binary | Open option: optional external engine |
| 7 | **ddrescue fill/generate modes** | ddrescue manual | Relift has copy/trim/sweep/scrape/retry + reverse, not fill/generate | Open (low value) |
| 8 | **Autopsy integrated case ingest/multi-user web workflow** | sleuthkit.org | Relift has case journal + HTTP API + web UI, not multi-user ingest | Open (ecosystem) |
| 9 | **Mobile backup parsers (iPhone/Android)** | various | Not implemented | Open (P1-13) |
| 10 | **R-Studio/UFS IntelliRAW custom rules** | vendor manuals | Partially closed by `find --format` (registered validators); user-defined rules remain open | Open |

## Specification verification performed

- **USN journal record layout**: `winart.rs`'s `$UsnJrnl:$J` parser was checked
  field-by-field against MS-FSCC 2.3.62.2 (`USN_RECORD_V2`: `RecordLength` at
  0x00, `MajorVersion`/`MinorVersion` at 0x04/0x06, 64-bit file/parent
  references at 0x08/0x10, `Usn` 0x18, `TimeStamp` 0x20, `Reason` 0x28,
  `SourceInfo`/`SecurityId`/`FileAttributes` 0x2C/0x30/0x34,
  `FileNameLength`/`FileNameOffset` 0x38/0x3A). **The existing parser is
  correct.** The 128-bit-file-id V3 variant (ReFS) has a different name offset
  and is rejected fail-closed; this is now documented in `winart.rs`.
- A speculative duplicate USN parser written against a misremembered layout
  was discarded before merge after the MS-FSCC check; no duplicate code landed.

## Work completed in response (this update)

### 1. ext3/ext4 jbd2 directory-name recovery (`crates/relift-core/src/fs/ext.rs`)

Deleted ext3/ext4 files lose both their extent trees and their directory
entries. The jbd2 journal scan now also indexes journaled copies of
*directory* data blocks:

- Every journaled non-inode-table data block is checked with a strict
  record-chain validator (`dir_block_covers`): valid record lengths, full
  block coverage, at least one real named entry. Zeroed blocks, random file
  data, and stale inode-table copies are rejected.
- Valid blocks are indexed per fs block number with their transaction
  sequence; a lazily built inode-number → entries index (capped at 1,000,000
  entries; 65,536 blocks) answers name lookups.
- A deleted inode with no live/stale directory entry gets its name from the
  newest matching journaled entry whose file type agrees with the live inode
  (inode-reuse guard). The parent path is attributed through the live
  directory walk's block-ownership map; unknown owners yield an honest empty
  parent with a reason note.
- Results are labeled `likely` (never `verified`) with transaction provenance
  in `confidence.reasons` and `candidate.validation`.
- Caps and truncation are reported as session warnings. `--no-journal`
  disables everything (tested).

### 2. ext3 indirect-mapped journal inodes

`load_journal` now maps the journal inode through the generic segment mapper
(`map_inode`), supporting extent-mapped (ext4) and indirect-block-mapped
(typical ext3, mkfs.ext3 default) journal inodes. Unaligned journal segments
fail closed.

### 3. Streaming Windows-artifact scans (`crates/relift-core/src/winart.rs`)

`relift win-artifacts` previously buffered the entire scan window in memory;
on a full multi-terabyte image (the default window) that is an OOM. Both the
`$I` recycle-bin and `$UsnJrnl:$J` scanners now stream in 16 MiB windows with
128 KiB overlap (≥ the largest record, so boundary-straddling records are
always fully visible in one window). A consumed-offset watermark prevents
double-emitting records visible in two windows. Constant memory regardless of
source size.

### 4. Clippy gate repair (pre-existing, found during verification)

`veracrypt::CipherImpl` (added in `8d1dc62`) tripped `clippy::large_enum_variant`
under rustc/clippy 1.100 stable with `-D warnings`, blocking the workspace
quality gate. The cipher payloads are now boxed (pointer-sized enum,
behavior-neutral, cipher test vectors unchanged). The full workspace is
clippy-clean again.

### 5. Documentation

- `AGENTS.md`: ext journal recovery described; stale "VeraCrypt not
  implemented" claims corrected (VeraCrypt unlock landed in `8d1dc62`).
- `docs/src/GAP_REPORT.md`, `support-matrix.md`, `limitations.md`, `CLI.md`
  (undocumented `--unallocated`, `--fragmented`, `--dedup`, `--no-journal`,
  `--unlock` scan flags added), `S-TIER_ROADMAP.md` (P1-4 partial),
  `CHANGELOG.md`.

## Tests added

| Test | What it proves |
|---|---|
| `fs::ext::tests::journal_dir_name_recovers_deleted_file_name_and_path` | Name + path + content recovered end-to-end from the two journaled transactions |
| `fs::ext::tests::journal_dir_name_rejects_filetype_mismatch` | Inode-reuse guard: mismatched journaled entry does not name the inode |
| `fs::ext::tests::dir_block_covers_gate_rejects_non_directory_blocks` | Validator rejects zeroed/short/NUL-name/binary blocks |
| `end_to_end_tests::recovers_ext4_name_and_content_from_jbd2_journal` | Scan → recover → SHA-256 byte comparison |
| `end_to_end_tests::ext4_journal_dir_disabled_keeps_synthetic_name` | `--no-journal` disables name recovery |
| `end_to_end_tests::recovers_ext3_journal_name_and_content_indirect_journal` | ext3 shape (indirect-mapped journal inode, FILETYPE-only incompat) recovers byte-exactly |
| `winart::tests::usn_scan_streams_across_window_boundaries` | Boundary-straddling USN record found exactly once with absolute offsets |
| `winart::tests::recyclebin_scan_streams_across_window_boundaries` | Same for `$I` records |

Fixtures: `relift_testkit::ext4_journal_dir_image` and
`relift_testkit::ext3_journal_image` (deterministic, byte-built, two
transactions each).

## Verification status

- Full workspace test run (`cargo test --workspace --tests`, Windows x64,
  debug): **958 passed, 0 failed** across all targets, with the 18 slow
  pre-existing Veracrypt KDF tests skipped in that run.
- Veracrypt suite (separate run): **17 of 18 passed**, including every cipher
  test vector, XTS, Argon2 parameter, header-parse, and fail-closed test.
  The eighteenth (`unlock_veracrypt_rejects_wrong_password`) had not
  completed after ~60 minutes of CPU in a debug build when the run was cut
  short; see the known-issue note below. No failure was observed.
- `cargo clippy --workspace --all-targets -- -D warnings`: **clean** after
  the `CipherImpl` boxing fix (item 4 above).
- `cargo fmt --all -- --check`: **clean**.
- Rustdoc was not re-run locally for this change set; the added doc comments
  contain no intra-doc links or HTML. CI's rustdoc gate remains authoritative.
- No real-media validation was performed for the new ext journal paths; the
  fixtures are synthetic, exactly like every other fixture in this project.
  mke2fs-produced ext3/ext4 images remain the next validation step (tracked
  in `docs/VALIDATION/README.md`).

## Known issue observed (pre-existing, not from this change set)

`veracrypt::tests::unlock_veracrypt_rejects_wrong_password` runs 24 full
PBKDF2/Argon2 derivations (6 PRFs × 4 header positions) against a zero buffer
in debug builds. It had not completed after ~60 minutes of CPU when the 2026-12-26
verification run was cut short; the other 17 Veracrypt tests (including all
cipher vectors) passed. Fixes worth doing as a follow-up: memoize the
header-key derivation per unique (PRF, salt) across the four header positions
(the zero buffer reuses one salt → 4× fewer derivations), and/or give the
fail-closed tests a small synthetic header fixture instead of a zero buffer.
Not touched here to keep this change set scoped.

## Second increment (2026-12-26, later): PDF evidence report

Shipped `relift report --format pdf` (commit `3c8a219`), closing the PDF half
of roadmap P1-9: a dependency-free PDF 1.4 writer
(`crates/relift-core/src/report_pdf.rs`) producing a print-ready, paginated
evidence description (base-14 Helvetica/WinAnsi, zlib streams, byte-exact
xref, "Page N of M" footers), wired through CLI, MCP `relift_report`, and the
GUI picker. Non-WinAnsi text renders as `?` (JSON/HTML/CSV stay the
authoritative Unicode records). Validated by structural unit tests and an
independent PyPDF2 parse; PyPDF2 caught a real bug (the EOF marker was
emitted as `%%%%EOF` because Rust format strings do not double-escape `%`),
now fixed with assertions that pin the exact `\n%%EOF\n` boundary. Full
workspace: 963 tests pass, clippy `-D warnings` clean, fmt clean, svelte-check
clean, 24 frontend tests pass.

## Boot-sector repair planning: implemented (plan), validated synthetically

TestDisk's signature capability is boot-sector repair ("recover FAT32 boot
sector from its backup", "restore exFAT boot sector from backup"). Relift's
read-only model already produces the safe equivalent for partition tables
(`partitions --repair-plan` hashed patch bundles), and `fs-check` already
validates every redundant boot/superblock copy. This increment ships
`fs-check --repair-plan`: a read-only proposal to restore a damaged primary
from a validated redundant copy. Relift still never writes to the source — the
plan is the safe, reviewable equivalent of TestDisk's in-place repair.

### The core difficulty (geometry chicken-and-egg)

Locating the backup requires the sector geometry (`bytes_per_sector`, and for
FAT32 `BPB_BkBootSec`), which lives in the primary boot sector — the very
structure that may be destroyed. When the primary is zeroed, `fs-check`
classifies the volume as `unknown` and never even probes the backup, because
the BPB that would locate it is gone. A repair planner cannot trust a damaged
primary's BPB.

### The implemented approach (geometry by trial + strict validation)

`plan_boot_repair` recovers geometry by trial over the tiny standard set,
validating every candidate by its own internal structure — never by trusting
the primary:

1. When `fs-check` classifies the primary as `unknown` (destroyed), for
   `bytes_per_sector` in {512, 1024, 2048, 4096} (the only FAT/exFAT values):
   - **FAT32**: read sector 6 (the spec-standard `BPB_BkBootSec`) at `6 * bps`
     and validate it with the existing `check_fat32_boot_at`; the backup's own
     BPB must agree with the trial size (consistency guard). The first size
     that validates wins.
   - **exFAT**: the backup boot region is spec-mandated at sector 12; read
     `12 * bps` at `12 * bps` and validate with the existing
     `check_exfat_boot_region` (EXFAT signature + repeated-checksum chain); the
     region's own `SectorShift` must agree with the trial size.
2. A byte-copy action is proposed only when the primary is unrecognizable AND
   a strictly validated intact backup exists. Actions carry target/source
   offsets, length, and SHA-256 of the exact backup bytes. An intact primary,
   a missing backup, or a non-FAT32/exFAT filesystem yields an empty plan with
   an explanatory warning. Nothing is written to the source.

### Patch-bundle export

`--out-dir DIR` exports the plan's proposed bytes as SHA-256-verified patch
files plus `manifest.json` into a new or empty directory on a **separate
volume** (create-new; the source is never modified), mirroring
`export_partition_repair_bundle`. Each patch's bytes are re-read from
`source_offset` and verified against the recorded SHA-256 before writing. The
manifest carries the source identity, plan, patch list, and apply instructions.

### Validation

- Seven synthetic unit tests on the testkit FAT32/exFAT images: damaged primary
  → correct FAT32 (sector 6, 512 B) and exFAT (sector 12, 6144 B) proposals
  with SHA-256 matching the intact backup bytes; intact primary → no repair;
  primary+backup both destroyed → no repair + warning; NTFS → "not defined"
  warning; bundle export writes verified patches + manifest, refuses a
  non-empty directory, and refuses an empty plan.
- End-to-end CLI checks on the synthetic damaged images (human + `--json`
  `{check, repair_plan}` output, and `--out-dir` bundle export with the source
  on C: and the bundle on the E: test volume — separate volumes), plus the real
  physical NTFS drive E: (healthy → correct "not defined for ntfs" plan). The
  exported FAT32 patch's SHA-256 matched the pristine backup sector exactly.

### NTFS last-sector follow-up (2026-12-29)

`fs-check` now compares the NTFS last-sector backup boot sector with the
primary's OEM/0x55AA signature, BPB geometry, `$MFT`/`$MFTMirr` locations, and
volume serial. `plan_boot_repair` adds an NTFS trial over the same standard
sector sizes, reading the volume's last sector and requiring the candidate to
declare exactly the opened volume with in-bounds metadata LCNs. A zeroed primary
with an intact last-sector backup therefore produces a hashed byte-copy plan;
an intact primary produces an explanatory empty plan. The historical "not
defined for ntfs" result above came from the earlier planner; the current
intact-primary plan says the primary NTFS boot sector is intact. The new unit
tests cover intact backup comparison, damaged/stale backup rejection, exact
geometry enforcement, wrong sector-size rejection, tiny-volume overlap refusal,
and verified NTFS patch-bundle export. These are deterministic fixtures, not
real-media damaged-NTFS evidence.

### Remaining follow-ups (not shipped)

- **Real-media conformance**: this host has no mkfs.fat/mkfs.exfat/mkntfs to
  produce real FAT32/exFAT/NTFS media with a controlled damaged primary, so the
  repair path is validated synthetically only. A real-media fixture should land
  before the feature is advertised for production repair (same step pending for
  the ext journal paths).
- **DONE (2026-12-29): FAT32 FSInfo restoration** (backup FSInfo at backup+1)
  is now a second action when the boot sector is also destroyed, or the sole
  action when only the primary FSInfo is damaged. Targets overlapping a boot or
  backup location are refused. Unit tests cover the two-action restore, sole
  FSInfo restore, invalid-backup warning, overlap refusal, and a two-patch
  bundle export.
- **DONE (2026-12-29): NTFS last-sector backup restore-from-backup planning**
  shipped as described above.
- **NTFS boot-sector rebuild** (reconstruct from `$MFTMirr` + geometry, not a
  backup copy) and **FAT12/16** — separate, larger efforts.

## Remaining open gaps (priority order)

1. VSS/shadow-copy browsing (needs OS-produced fixtures).
2. APFS/FileVault credentialed unlock (last major encryption gap).
3. NTFS boot-sector *rebuild* and FAT12/16 repair (bundle export, FAT32 FSInfo
   restoration, and NTFS last-sector restore-from-backup planning shipped
   2026-12-29). Real-media conformance remains for the read-only
   FAT32/exFAT/NTFS restore-from-backup *plans*; they still need real-media
   conformance before production-repair advertising.
4. **DONE (2026-12-29):** Mobile backup parsers (iPhone `Manifest.db`, Android
   `.trashed-*`) via `relift mobile` / MCP `relift_mobile`; host-directory
   scans and create-new exports only, no live-device acquisition or encrypted
   backup decryption.
5. Chain-of-custody case report — PDF evidence report and case-journal
   integration shipped; the read-back manifest shipped 2026-12-29
   (`relift recover --readback-manifest`, see COMPETITOR_UPDATE_2026-12-29.md);
   case-journal operator-note integration remains.
6. Real-media conformance corpus (mkfs.fat/mkfs.exfat/mke2fs/cryptsetup/
   vssadmin-produced images) for every fixture-validated parser.
7. Optional Magika external-engine integration for AI file identification.
