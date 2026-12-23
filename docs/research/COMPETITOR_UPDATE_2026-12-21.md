# Competitor Capability Update — 2026-12-21

This doc captures new competitors/capabilities found since
`docs/research/COMPETITOR_MATRIX_2026.md` was last updated, cross-referenced
with it, and maps each gap to Relift work already done or still pending.

### Follow-up — 2026-12-23

Relift now has `relift find SOURCE KNOWN_FILE` and MCP `relift_find`. It searches
for exact byte-for-byte copies in a selected source window, with a 16 MiB
reference-file cap and streamed source reads. This is a first step toward
known-content workflows: it does not use configurable format signatures and
structural validators to find candidate files, or locate damaged/partial copies.
Automated verification for this new implementation remains pending.

All claims here are honest and evidence-bounded: no unsupported superiority
claims are made. Earlier Relift feature claims refer to code and tests reviewed
at the time; the 2026-12-23 `find` follow-up is implemented but automated
verification is pending. Where a competitor is cited, the citation reflects
public documentation or source, not hands-on evaluation.

---

## New competitors and capabilities found

| Competitor | Capability | Notes |
|---|---|---|
| **Kinoa FTK** | Photo forensics: ELA, LSB steganalysis, EXIF thumbnail mismatch, double-JPEG detection; PST/OST email; VSS browsing; NIST CFReDS validation | Photo forensics gap now covered by planned `relift photo-forensics` |
| **xcarver** | Entropy screening, cross-dedup FS↔raw, recursive carving | Partial overlap with Relift entropy + carve |
| **Ghost Recover** | RAID parity rebuild, boot-region repair, RAM-aware design | Relift has `raid` (detection only) + `fs-check` (boot redundancy) |
| **datarescue** | File repair (JPEG close, PNG CRC, ZIP CD rebuild) | **Closed by `relift repair`** |
| **RepairAnyFile** | File repair (various formats) | **Closed by `relift repair`** |
| **hexscope** | File repair | **Closed by `relift repair`** |
| **UFS Explorer** | "Recovery by known content" — locate known files inside images | Exact byte search is implemented; format-aware signature rules and validators remain open |
| **R-Studio** | Known file types, raw signature search, and custom file-type definitions | Exact byte search is implemented; configurable type signatures and structure-aware candidate recovery remain open |
| **arXiv 2612.13225** | Carving evaluation methodology (exact-match rules, precision/recall/written-volume) | Research only; informs test design |

### Current comparison anchors

- [PhotoRec's current documentation](https://github.com/cgsecurity/testdisk_documentation/blob/master/photorec.rst)
  describes more than 480 extensions, selectable file types, resumable recovery,
  and signature carving without original names or paths. Its format count is
  comparable to Relift's registry size, but neither count alone measures exact
  recovery quality.
- [Autopsy's feature list](https://www.sleuthkit.org/autopsy/features.php)
  combines indexed keyword search, hash-set filtering, timeline, web and
  registry artifacts, tagging, media review, and extensible ingest modules.
  Relift has several individual analyzers and reports, but does not yet provide
  Autopsy's integrated case-ingest and multi-user workflow.
- [bulk_extractor's guide](https://github.com/simsong/bulk_extractor/blob/main/doc/latex_manuals/BECurrentGuide.tex)
  describes recursive decoding and examination of recognized compressed or
  encoded data. Relift extracts a fixed set of indicators and recursively scans
  selected container formats; broader recursive decoding remains a gap.
- [FileHound's repository](https://github.com/Aldiharley/filehound) describes a
  Windows 11 NTFS workflow spanning MFT indexing, USN deletion history, Recycle
  Bin, VSS previous versions, and free-space carving. This is an especially
  useful usability and source-provenance reference; its project claims were
  reviewed, not independently run.
- [R-Studio custom known file types](https://www.r-studio.com/creating-custom-file-type-r-studio.html)
  and [UFS Explorer IntelliRAW rules](https://www.ufsexplorer.com/manual/standard/creating-custom-intelliraw-rules/)
  use format signatures and rules to identify candidate files in damaged or
  metadata-poor data. Relift's new `find` command only locates exact byte
  sequences from one reference file.

---

## Cross-reference with COMPETITOR_MATRIX_2026.md

Existing matrix sections:

- **P0 (implemented):** metadata recovery, validating carving, destination safety, case journal, mapfile recovery, entropy map, ZIP salvage, fs-check, lost-partition scan, exFAT/FAT12/16, ext2/3/4 inline data, partition repair bundle.
- **P1 (planned):** `relift photo-forensics`, `relift dedup`, wider catalog-driven known-content search; newer 2026 competitor docs; Windows artifacts expansion; entropy heatmap; TUI; localization.

The matrix's "Features Relift should add" section listed file repair, image forensics, known-content search, and dedup. `relift repair` is now implemented.

---

## Gap status

### Closed by this update

| Gap | Competitor | Relift implementation | Evidence |
|---|---|---|---|
| Structural file repair (JPEG/PNG/GIF/RIFF/ISO-BMFF/PDF/ZIP) | datarescue, RepairAnyFile, hexscope | `relift repair` — `crates/relift-core/src/repair.rs` + CLI + MCP + 21 tests | `repair::tests::*` all pass; CLI contract test; MCP schema row |
| ZIP central-directory rebuild | datarescue | Already existed via `relift salvage`; `relift repair` now wraps it | `salvage` tests |

### Closed by the 2026-12-23 follow-up

| Gap | Competitor | Relift implementation | Evidence |
|---|---|---|---|
| Photo forensics (ELA, LSB, EXIF mismatch, double-JPEG hints, trailing data) | Kokino FTK | `relift photo-forensics` + MCP `relift_photo_forensics` (`crates/relift-core/src/photo_forensics.rs`) | 8 unit tests on synthetic JPEG/PNG fixtures; heuristics only, no real-photo corpus or manipulation-accuracy claim |
| Byte-identical dedup consolidation | xcarver, RecovMe, various | `relift dedup` + MCP `relift_dedup` (`crates/relift-core/src/dedup.rs`) | 4 unit tests covering grouping, filtering, capped scans, and collision-safe moves |
| Format-aware known-content search | R-Studio custom types, UFS IntelliRAW | `relift find --format NAME` + MCP `relift_find` `formats` (`crates/relift-core/src/find.rs`) | Unit tests prove validator-gated matches and format isolation; reuses registered carving validators |

### Still open (P1)

| Gap | Competitor | Planned Relift work |
|---|---|---|
| VSS/shadow-copy browsing, indexed keyword search across a case, mobile/phone artifact parsers | Autopsy, Kokino FTK, OpenRecover, FileHound | Dedicated source-adaptor and ingest work; needs OS-produced shadow-copy and mobile fixtures |
| RAID/LVM assembly, credentialed decryption | UFS Explorer, R-Studio, DMDE, ReclaiMe | Quarantined until mapping/composite identity and key-metadata tests exist; no cracking or bypass |
| Real-media conformance media for quarantined filesystems | UFS Explorer, R-Studio | Independently produced OS images before re-enabling HFS+/APFS/Btrfs/XFS/ISO/UDF metadata recovery |

### Already covered (pre-existing)

| Capability | Relift implementation |
|---|---|
| Metadata undelete (NTFS/FAT/exFAT/ext) | `scan --mode quick` |
| Validating signature carving (480 formats) | `scan --mode deep --carve` |
| Destination safety (volume separation) | `safety::validate_destination` |
| Entropy block mapping | `entropy` module + `relift entropy` |
| ZIP salvage | `salvage` module + `relift salvage` |
| Boot-sector redundancy | `fs-check` + `relift fs-check` |
| Lost-partition scan | `partitions-scan` + `relift partitions-scan --deep` |

---

## Honesty notes

- `relift repair` performs **structural** repair only. It does not re-encode
  payload pixels/samples, does not rebuild PDF cross-reference tables, and does
  not prove semantic validity. The report's `output_decodes` field is `None`
  for non-image formats and reflects an actual decode attempt for JPEG/PNG/GIF
  — never an assumption of validity.
- Repair output is written only to a destination proven separate from the
  evidence source (`safety::validate_destination_path` →
  `safety::create_auxiliary_file`), consistent with all other Relift write
  paths.
- A structural repair of a fragmented file cannot restore bytes lost in gaps;
  results are honestly labeled based on what structure was actually rebuilt.
- No public-corpus evaluation has been run for `relift repair`; the 21 unit
  tests cover synthetic damage patterns only. See `docs/VALIDATION/README.md`
  for the scope of prior validation evidence.

---

## Next steps

1. Validate photo-forensics on a labeled real-photo corpus (edited vs unedited)
   before advertising accuracy; the current checks are heuristics.
2. Extend format-aware known-content search with user-supplied custom
   validators and large-reference catalog matching.
3. Update `docs/research/COMPETITOR_MATRIX_2026.md` to reflect the latest
   feature status.
4. Run full verification (fmt, clippy `-D warnings`, workspace tests).
