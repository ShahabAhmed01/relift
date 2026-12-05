# S-Tier Progress Record

**Date:** 2026-12-04  
**Scope:** Relift recovery tool — upgrades toward S-tier, free, dominant recovery tooling.  
**Evidence boundary:** All claims below are backed by deterministic synthetic fixtures with SHA-256 byte comparison. No physical media has been validated. This is a regression-tracking document, not a marketing claim.

---

## Completed in this batch

| # | Feature | Evidence | Tests | Status |
|---|---------|----------|-------|--------|
| 1 | Broad filesystem identification (SquashFS, CramFS, romfs, JFFS2, Minix v1/v2/v3, NILFS2, F2FS, EROFS, ReiserFS, JFS, UFS, UDF, LVM2 PV, md RAID, bcachefs, ZFS, Linux swap, OCFS2) | `FsKind` expanded; `identify::identify` fallback; `probe_wrapper` | 20 tests in `fs::identify` | ✅ Passed |
| 2 | NTFS LZNT1 decompression (`crates/relift-core/src/lznt1.rs`) | Variable-width phrase offsets; bounded decompressor; 16-cluster compression unit grouping | 6 unit tests + end-to-end `recovers_ntfs_compressed_bytes` | ✅ Passed |
| 3 | NTFS compressed candidate emission and decompression recovery writer | `DataLocation::NtfsCompressed`; `NtfsCompressedUnit`; exhaustively matched in `candidate.rs`, `carve.rs`, `report.rs`, `recover.rs` | End-to-end byte-verified | ✅ Passed |
| 4 | FAT first-character recovery from LFN checksum | `recover_first_short_byte` brute-forces 256 values against LFN checksum; printable preferred | `first_short_byte_is_reconstructed_from_checksum`, `deleted_lfn_and_first_character_are_recovered_together` | ✅ Passed |
| 5 | FAT2 secondary-table fallback chain evidence | `Fat::read_copy`/`read_backup`; `chain_for` prefers FAT2 when it describes more clusters | `deleted_chain_is_recovered_from_the_secondary_fat` | ✅ Passed |
| 6 | FAT allocation bitmap ORs both FAT copies | `allocation_bitmap` treats a cluster as allocated when either FAT copy marks it | Covered by FAT2 chain test | ✅ Passed |
| 7 | Partition repair plan (`plan_partition_repair`) | Read-only GPT header/entry restoration, protective MBR repair, overlap reports, SHA-256 per proposed byte range; CLI: `relift partitions --repair-plan` | 2 unit tests | ✅ Passed |
| 8 | Embedded web UI (`relift serve` at `GET /`) | Single-file `webui.html` embedded via `include_str`; no network assets; no telemetry | Content-type unit tests | ✅ Passed |
| 9 | HTTP Range support on content endpoints | `resolve_byte_range` handles `bytes=start-end`, `bytes=start-`, `bytes=-N`; `HEAD` on all routes; `Content-Range` on partial responses | `http_range_parser_handles_common_forms` | ✅ Passed |
| 10 | Bounded logical range reader (`crates/relift-core/src/content.rs`) | `read_candidate_range` over all `DataLocation` variants including NTFS compressed units; `MAX_RANGE_READ` cap; path traversal rejection | 5 unit tests | ✅ Passed |

---

## Test results

```
cargo test --workspace --all-targets
```

All tests pass (target: 0 failures). Full workspace check is clean with no new warnings (one pre-existing `fetch_update` deprecation warning remains).

---

## Claims ledger entries added

| ID | Claim | Level | Location |
|----|-------|-------|----------|
| R10 | NTFS LZNT1-compressed deleted files decompress to original bytes | fixture-validated | `end_to_end_tests.rs`, `lznt1.rs` |
| R11 | FAT deleted 8.3 first character reconstructed from LFN checksum | unit-tested | `fs/fat.rs` |
| R12 | FAT chain reconstruction falls back to FAT2 | unit-tested | `fs/fat.rs` |
| I4-I6 | `relift serve` embedded UI, Range requests, safe HTML content type | unit-tested | `main.rs`, `webui.html` |
| P1-P4 | Partition repair plan is read-only, proposes GPT fixes, reports overlaps, SHA-256 per range | unit-tested | `partitions.rs` |

---

## Docs updated

- `docs/src/GAP_REPORT.md` — NTFS LZNT1 marked as implemented; FAT section added (first-char + FAT2); partition repair plan documented; embedded web UI + Range documented in interface gaps; recently-closed gaps updated
- `docs/src/CLI.md` — `relift serve` endpoints expanded (web UI, Range, HEAD, safe content types); `relift partitions --repair-plan` documented
- `docs/src/support-matrix.md` — NTFS row updated (LZNT1); FAT row updated (first-char + FAT2); new feature matrix rows for partition repair plan, web UI, Range
- `docs/src/claims-ledger.md` — R10-R12, I4-I6, P1-P4 added
- `docs/src/S_TIER_PROGRESS.md` — this file

---

## Remaining from the S-tier roadmap

The competitor matrix (`docs/research/COMPETITOR_MATRIX_2026.md`) identifies these as P0 items for domination:

| P0 | Feature | Difficulty | Blocker |
|----|---------|------------|---------|
| P0-1 | Real-media validation corpus | 4 | No physical media available locally |
| P0-2 | APFS deleted-file recovery | 5 | Complex B-tree/node structures |
| P0-3 | Credentialed encryption unlock (BitLocker/LUKS/FileVault) | 5 | **NOT SUPPORTED** — experimental derivation was disabled because it did not validate key metadata; OS-produced known-answer fixtures required |
| P0-4 | Bootable rescue media | 3 | Packaging/signing infrastructure |
| P0-5 | RAID 5/6 degraded + missing-member auto-detection | 4 | MD RAID only covers linear/0/1/4/5/6/10 |
| P0-6 | Per-drive/per-file recoverability triage | 2 | Needs SSD/TRIM detection |
| P0-7 | ddrescue compatibility suite (real mapfiles) | 2 | Real-map round-trip tests pending |
| P0-8 | HFS+ status reconciliation | 1 | **COMPLETED** — README, support matrix, claims ledger, GAP_REPORT all agree: fixture-validated (catalog B-tree + slack) |

---

## Honest evidence statement

No benchmark claims are made against PhotoRec, TestDisk, Ghost Recover, R-Studio, UFS Explorer, or any other tool. No shared-corpus accuracy study has been run. All validation is against deterministic synthetic fixtures built into `crates/relift-testkit`. The phrase "S-tier" is an aspiration, not a verified ranking.
