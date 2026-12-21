# Competitor Capability Update — 2026-12-21

This doc captures new competitors/capabilities found since
`docs/research/COMPETITOR_MATRIX_2026.md` was last updated, cross-referenced
with it, and maps each gap to Relift work already done or still pending.

All claims here are honest and evidence-bounded: no unsupported superiority
claims are made. Where Relift implements a feature, its behavior is covered by
tests. Where a competitor is cited, the citation reflects public documentation
or source, not hands-on evaluation.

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
| **UFS Explorer** | "Recovery by known content" — locate known files inside images | Planned `relift find` |
| **R-Studio** | Known-content search | Planned `relift find` |
| **arXiv 2612.13225** | Carving evaluation methodology (exact-match rules, precision/recall/written-volume) | Research only; informs test design |

---

## Cross-reference with COMPETITOR_MATRIX_2026.md

Existing matrix sections:

- **P0 (implemented):** metadata recovery, validating carving, destination safety, case journal, mapfile recovery, entropy map, ZIP salvage, fs-check, lost-partition scan, exFAT/FAT12/16, ext2/3/4 inline data, partition repair bundle.
- **P1 (planned):** `relift repair`, `relift photo-forensics`, `relift find`, `relift dedup`; newer 2026 competitor docs; Windows artifacts expansion; entropy heatmap; TUI; localization.

The matrix's "Features Relift should add" section listed file repair, image forensics, known-content search, and dedup. `relift repair` is now implemented.

---

## Gap status

### Closed by this update

| Gap | Competitor | Relift implementation | Evidence |
|---|---|---|---|
| Structural file repair (JPEG/PNG/GIF/RIFF/ISO-BMFF/PDF/ZIP) | datarescue, RepairAnyFile, hexscope | `relift repair` — `crates/relift-core/src/repair.rs` + CLI + MCP + 21 tests | `repair::tests::*` all pass; CLI contract test; MCP schema row |
| ZIP central-directory rebuild | datarescue | Already existed via `relift salvage`; `relift repair` now wraps it | `salvage` tests |

### Still open (P1)

| Gap | Competitor | Planned Relift work |
|---|---|---|
| Photo forensics (ELA, LSB, EXIF mismatch, double-JPEG) | Kinoa FTK | `relift photo-forensics` — reuses `preview`, `exif`, `entropy` |
| Known-content / "recovery by known content" search | UFS Explorer, R-Studio | `relift find` — header + hash verification against known file set |
| Byte-identical dedup consolidation | Various | `relift dedup` — hash-based duplicate detection |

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

1. Implement `relift photo-forensics` (ELA, multi-quality JPEG ghosts, LSB
   chi-square, EXIF thumbnail/Software mismatch, appended-data detection).
2. Implement `relift find` (known-content search by header+hash verification).
3. Implement `relift dedup` (byte-identical consolidation with content
   hashing).
4. Update `docs/research/COMPETITOR_MATRIX_2026.md` to reflect `repair` as
   implemented and the three P1 items as planned.
5. Run full verification (fmt, clippy `-D warnings`, workspace tests).
