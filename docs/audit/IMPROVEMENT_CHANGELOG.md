# Relift Improvement Changelog

**Branch:** `audit/2026-12-10-hardening` (dirty, uncommitted)
**Base commit:** `0cdd190` (`main`)
**Date:** Thu Dec 10 2026

> **Historical audit snapshot (2026-12-10).** Current implementation status is
> tracked in `docs/src/support-matrix.md` and `docs/src/GAP_REPORT.md`. Later
> changes include implemented LUKS1/LUKS2, BitLocker, and password-only
> VeraCrypt unlock (APFS FileVault fails closed), LVM2 linear/striped and MD
> RAID member-image assembly, HFS+/APFS enabled for normal metadata recovery,
> and interactive `relift tui`.

All changes made during this audit, expressed as before/after. Nothing was
committed, pushed, released, or published.

---

## Update 2026-12-11 (after the audit commit)

- **Fragmented JPEG reassembly (narrow):** `scan --fragmented` now reassembles
  JPEGs split across free-space ranges when DRI+SOF, a continuous RST0–RST7
  sequence, unique range claims, a real EOI, and full-stream JPEG validation
  prove order. Outputs are always `likely`; general multi-format stitching
  remains absent. Byte-exact/adversarial unit tests plus a FAT32 integration
  test cover it.
- **Windows raw-device reads:** recovery previously failed with `os error 87`
  for any file length not divisible by the sector size because unbuffered
  Windows volume handles reject unaligned reads. Raw reads now use
  sector-aligned windows with an aligned fast path; a Windows regression test
  covers unaligned offsets, sector-boundary crossings, multi-chunk reads, and
  EOF. Found by physical-device testing.
- **Bounded carving read cache:** deep carving reuses small validator reads
  through a 1 MiB read-through window; a 32 MiB synthetic microbenchmark fell
  from 0.91 s to 0.63 s with byte-identical candidates.
- **Allocation bitmap correctness:** `bitmap_free_ranges` now reads bit-packed
  LSB-first bitmaps and ends free runs at the allocated block's start.
- **Zero-content warning:** recovery notes when every recovered byte is zero,
  which usually indicates TRIM or overwrite rather than an originally empty
  file.
- **Physical media evidence:** a user-authorized NTFS USB SSD lab recovered 8/8
  deleted metadata records and byte-exact live content, but TRIM zeroed deleted
  clusters between +3 s and +15 s. See `docs/VALIDATION/README.md`.

The table row below describing fragmented carving as single-extent only is the
audit-time state; the narrow RST-JPEG exception above supersedes it.

---

## Security and safety

| Area | Before | After | Evidence |
|------|--------|-------|----------|
| Encryption | Full unlock modules existed (BitLocker password/.BEK/FVEK, LUKS1/2 passphrase, APFS FileVault, VeraCrypt) with `DecryptedSource` wrapping sources for transparent decryption; `--unlock` accepted credentials | **Detection-only and fail-closed**: `unlock`, `DecryptedSource::new` → `Error::NotImplemented`; APFS/FileVault/VeraCrypt not detection evidence; no credentials accepted; crypto deps (`aes`, `argon2`, `hex`) removed; `Credentials`/`VolumeKey` Debug redacted | `crates/relift-core/src/encryption.rs`; `Cargo.toml`/`Cargo.lock`; `relift unlock` help reworded |
| Dependency safety | `cargo deny check` FAILED (RUSTSEC-2024-0436 `paste`; yanked serde 1.0.229; `cargo audit` also chrono, proc-macro-error, glib, lru) | `cargo deny check` passes (advisories/bans/licenses/sources ok); `paste` removed via ratatui 0.27→0.30 + crossterm 0.27→0.29; serde updated | `cargo deny check` log; `Cargo.toml`/`Cargo.lock` |
| Lint/fmt | `cargo fmt --all -- --check` FAILED; warnings present | `cargo fmt` clean; `cargo clippy ... -- -D warnings` clean | `relift-fmt-current.log`; `relift-clippy-current.log` |

---

## Correctness (carving + recovery)

| Area | Before | After | Evidence |
|------|--------|-------|----------|
| Carved completeness | `Validated::new` defaulted `complete = true` (header probes over-claimed completeness) | `complete = false` by default; opt-in via `establishes_exact_extent()` whitelist; validators mark exact branches locally (`complete_extent()`); header probes stay `Partial` | `carve.rs` `Validated::new` / `establishes_exact_extent` |
| `verified` semantics | Not clearly tied to completeness | `verified = complete && !map_incomplete`; partial outputs never verified; `.partial` on I/O error | `recover.rs`; regression test `partial_output_is_not_marked_verified_even_when_readback_matches` |
| Fragmented carving | `fragmented_carve.rs` stitched fragments (IntelliRAW-style) with multi-fragment guesses | **Conservative single-extent only**: one exact contiguous extent per candidate; `to_candidates` rejects multi-fragment guesses; preserves absolute offsets and sets `complete` | `fragmented_carve.rs`; CLI help reworded |
| Fragmented/registry name mismatch | Registry emits `jpg` but fragmented engine expected `jpeg`; contiguous JPEG double-counted SOI; old `to_candidates` added `volume.offset` to absolute offsets | Fixed: `jpg`/`jpeg` aligned; SOI double-count removed; absolute offsets preserved | `scan.rs`; `fragmented_carve.rs`; regression tests |
| NTFS compressed recovery | NTFS compressed writer used a separate decoder path | Uses shared `content::decode_unit`; `DataLocation::Raw` reads bounded by declared extent; `decode_unit` validates cumulative segment lengths and exact decoded length | `recover.rs`; `content.rs`; regression tests `malicious_compressed_units_are_rejected_before_allocation` |
| SQLite carving | Unbounded magic discovery; cross-database records over-deduped; zero journal checksum treated as wildcard | Magic discovery bounded before allocation; dedup keyed by `(db_offset, page_no, absolute)`; zero checksum rejected | `sqlite.rs`; regression tests |
| ZIP salvage | Collected all ZIP header hits | Streams ZIP header hits instead of collecting all | `salvage.rs` |
| MSI / OLE | MSI outranked generic OLE; `_StringPool`/`_Tables` not required | MSI requires `!_StringPool`/`!_Tables` streams; no longer outranks generic OLE; Office OLE subtype validators require real stream names | `carve.rs`; regression tests |
| Raster formats | farbfeld/Sun raster unchecked arithmetic | Checked arithmetic (overflow rejected) | `carve.rs`; regression test `overflowing_raster_dimensions_are_rejected` |
| Opus | Header search unbounded | Bounded to first page | `carve.rs`; regression test `opus_header_search_is_bounded_to_the_first_page` |
| MP4 preview | `mvhd` offsets incorrect | Corrected `mvhd` offset handling | `preview.rs`; regression test |

---

## Tooling and CLI

| Area | Before | After | Evidence |
|------|--------|-------|----------|
| TUI dependencies | `ratatui` 0.27 / `crossterm` 0.27 (unmaintained `paste`; deprecated `Frame::size()`) | `ratatui` 0.30 / `crossterm` 0.29; `Frame::size()` → `Frame::area()` | `Cargo.toml`/`Cargo.lock` |
| `relift unlock` help | Described as functional decryption for BitLocker/LUKS/APFS/VeraCrypt | Reworded: reserved command, decryption not implemented, always fails closed | `crates/relift-cli/src/main.rs` |
| `relift scan --fragmented` help | "IntelliRAW-style fragment stitching ... stitches them into partial candidates" | "conservative fragmented-carving validation ... single exact contiguous extent ... stitching is not implemented" | `crates/relift-cli/src/main.rs` |
| README | Claimed physical access is "consent-gated" with working unlock examples | Encryption is detection-only/unlock reserved/fail-closed; removed working unlock examples and duplicate unlock row | `README.md` |
| AGENTS.md | Stale: encryption unlock presented as functional; TUI/GAP_REPORT claims out of sync | Encryption detection-only; TUI exists but rendering untested; GAP_REPORT statement corrected | `AGENTS.md` |

---

## Documentation

| Area | Before | After | Evidence |
|------|--------|-------|----------|
| Stale root S_TIER docs | Claimed encryption unlock implemented (5 schemes) and IntelliRAW fragment stitching; no warning | Nine root docs (`S_TIER_FINAL_SUMMARY.md`, `S_TIER_PROGRESS_REPORT.md`, `S_TIER_EXECUTION_PLAN.md`, `S_TIER_ROADMAP.md`, `S_TIER_MASTER_PLAN.md`, `S_TIER_PLAN.md`, `S_TIER_IMPLEMENTATION_PLAN.md`, `S_TIER_ANALYSIS_AND_ROADMAP.md`, `IMPLEMENTATION_SUMMARY.md`) carry a "⚠️ Historical / superseded" banner stating encryption is detection-only/fail-closed and carving is conservative single-extent (no stitching) | Edited files (uncommitted) |
| Audit deliverables | Did not exist | Eight files under `docs/audit/`: MASTER_AUDIT.md, FINDINGS.md, VERIFICATION_MATRIX.md, COMPETITOR_ANALYSIS.md, SECURITY_AUDIT.md, TEST_EVIDENCE.md, REMAINING_GAPS.md, IMPROVEMENT_CHANGELOG.md | `docs/audit/` |

---

## Verification results (this branch)

| Check | Command | Result |
|-------|---------|--------|
| Tests | `cargo test --workspace --all-targets` | 607 passed, 0 failed at audit; 619 passed, 0 failed after the 2026-12-11 follow-up |
| Clippy | `cargo clippy --workspace --all-targets -- -D warnings` | Clean |
| Fmt | `cargo fmt --all -- --check` | Clean |
| Deny | `cargo deny check` | Pass (warnings only) |
| Release build | `cargo build --release --workspace` | Succeeded (`target/release/relift.exe`) |

---

## What was deliberately NOT changed

- Encryption unlock is **not** restored; it remains detection-only/fail-closed by design.
- Fragment stitching is **not** implemented; single-extent conservative carving remains by design.
- `safety.rs` was **reviewed but not modified** (remains at baseline `main`); see REMAINING_GAPS SAFETY-01.
- No commits, pushes, releases, or package submissions were made.
- No writes to source devices; `E:` used only for read-only scans and the
  dedicated disposable test folder; `F:` untouched; sessions/recovery on `C:`/`D:`.
