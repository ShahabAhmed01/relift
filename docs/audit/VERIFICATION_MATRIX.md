# Relift Verification Matrix

**Branch:** `audit/2026-12-10-hardening` (dirty, uncommitted)
**Base commit:** `0cdd190` (`main`)
**Date:** Thu Dec 10 2026

> **Historical audit snapshot (2026-12-10).** Current implementation status is
> tracked in `docs/src/support-matrix.md` and `docs/src/GAP_REPORT.md`. Later
> changes include implemented LUKS1/LUKS2, BitLocker, and password-only
> VeraCrypt unlock (APFS FileVault fails closed), LVM2 linear/striped and MD
> RAID member-image assembly, HFS+/APFS enabled for normal metadata recovery,
> and interactive `relift tui`.

Each row records: check, command, expected result, actual result, status, and
evidence location (log file or code reference). Status labels: **Verified**,
**Pass**, **Clean**, **Fail** (none).

---

## A. Build and lint (Next Move 1)

| # | Check | Command | Expected | Actual | Status | Evidence |
|---|-------|---------|----------|--------|--------|----------|
| A1 | Full test suite | `cargo test --workspace --all-targets` | All pass | 619 passed, 0 failed (518 core, 53 CLI, 20 benchmark, 22 GUI, 6 testkit; 2026-12-11) | Pass | `%TEMP%\relift-workspace-test-current.log` |
| A2 | Core lib tests | `cargo test -p relift-core --lib` | All pass | 506 passed, 0 failed | Pass | (in A1 log) |
| A3 | CLI tests | `cargo test -p relift-cli --all-targets` | All pass | 53 passed (28 lib + 22 contract + 3 mcp_stdio) | Pass | (in A1 log) |
| A4 | Clippy (deny warnings) | `cargo clippy --workspace --all-targets -- -D warnings` | Clean | Clean, exit 0 | Clean | `%TEMP%\relift-clippy-current.log` |
| A5 | Fmt check | `cargo fmt --all -- --check` | Clean | Clean, exit 0 | Clean | `%TEMP%\relift-fmt-current.log` |
| A6 | Deny audit | `cargo deny check` | advisories/bans/licenses/sources ok | All pass (duplicate-version + unmatched-license warnings only) | Pass | `%TEMP%\relift-deny-current.log` |
| A7 | Release build | `cargo build --release --workspace` | Succeeds | `target/release/relift.exe` built (20 MB) | Pass | `%TEMP%\relift-release-build.log` |

---

## B. SSD evidence (Next Move 4)

Authorized scope: read-only scans on external `E:`; disposable test folder
`E:\relift-audit-test\` only; `F:` untouched; sessions/recovery on internal
`C:`/`D:`.

| # | Check | Command | Expected | Actual | Status | Evidence |
|---|-------|---------|----------|--------|--------|----------|
| B1 | Real-media quick scan of `E:` | `.\target\release\relift.exe scan "\\.\E:" --session "C:\relift-e-raw-session" --mode quick --json` | Read-only; detect exFAT Ventoy; no writes | MBR + exFAT "Ventoy", 8 live / 0 deleted, 2.2 s, read-only warning, session on `C:` | Verified | `%TEMP%\opencode\e-raw.stderr` + `C:\relift-e-raw-session\` JSON |
| B2 | Synthetic scan (random data, no files) | `... scan test.img --mode deep --carve --json` | 0 candidates from magic-byte noise | 331,338 signature hits → 0 validated, 0 candidates | Verified | `%TEMP%\opencode\scan2.stderr` + session JSON |
| B3 | Carve + validate embedded ZIP | `... scan test.img --mode deep --carve --json` (ZIP at 0x1000, 918 bytes) | 1 candidate, verified | 1 emitted/validated, format `zip`, confidence `verified`, offset 0x1000 | Verified | `%TEMP%\opencode\scan4.stderr` + session JSON |
| B4 | Dry-run recovery | `... recover session --dest D:\relift-recovery --dry-run --json` | Nothing written, planned 918 bytes | considered 1, attempted 1, bytes_planned 918, verified false, status "planned" | Verified | `%TEMP%\opencode\recover-dry.stderr` |
| B5 | Real recovery | `... recover session --dest D:\relift-recovery --json` | 1 succeeded, byte-identical | succeeded 1, bytes_written 918, verified true, sha256 `9b3860ac...cf8` | Verified | `%TEMP%\opencode\recover.stderr` |
| B6 | Read-back hash match | `Get-FileHash` recovered vs source | Match | Recovered `9B3860AC...CF8` == source `evidence.zip` `9B3860AC...CF8` | Verified | Shell output (B5 recovery) |

**Caveat on B5/B6:** This demonstrates **read-back copy integrity** (destination
bytes == bytes read from source image). Because the test file was created by
the auditor, it also matches the known original. In a real deleted-file case
the original is unknown, so only read-back integrity can be claimed — not
proof of correspondence to an unknown original.

---

## C. Regression tests added (this branch)

| # | Test | File | Purpose | Status |
|---|------|------|---------|--------|
| C1 | encryption fail-closed | `encryption.rs` | unlock/decrypted-source return NotImplemented; debug redacted | Pass |
| C2 | fragmented JPEG/MP4 conservative | `fragmented_carve.rs` | contiguous exact extents plus RST-sequenced JPEG reassembly (`likely`, full-stream validated); no general stitching; absolute offsets | Pass |
| C3 | absolute offsets/completion | `fragmented_carve.rs` | `to_candidates` preserves offsets, sets complete | Pass |
| C4 | NTFS hostile lengths | `recover.rs` | malicious segment lengths fail before allocation | Pass |
| C5 | partial-not-verified | `recover.rs` | partial output never verified even if read-back matches | Pass |
| C6 | cross-database SQLite dedup | `sqlite.rs` | dedup keyed by (db_offset, page_no, absolute) | Pass |
| C7 | bounded SQLite discovery | `sqlite.rs` | magic discovery bounded before allocation | Pass |
| C8 | zero journal checksum | `sqlite.rs` | zero checksum rejected, not wildcard | Pass |
| C9 | MSI/OLE | `carve.rs` | MSI requires streams, no longer outranks generic OLE | Pass |
| C10 | raster overflow | `carve.rs` | farbfeld/Sun raster arithmetic checked | Pass |
| C11 | Opus page bound | `carve.rs` | Opus header search bounded to first page | Pass |

All core regression tests pass (506 passed, 0 failed).

---

## D. Source-code review samples

| # | Module | Reviewed | Finding | Status |
|---|--------|----------|---------|--------|
| D1 | `carve.rs` | JPEG, MP4, RAR5, SQLite, LZ4, E57, NIfTI, custom carver validators | All bounds-safe (`read_bounded`, `checked_add`, size caps, limit checks) | Verified |
| D2 | `content.rs` | `DataLocation::Raw` bounded reads; `decode_unit` validates cumulative segment lengths | Guards NTFS decompression; rejects out-of-range requests | Verified |
| D3 | `recover.rs` | NTFS compressed writer shares `content::decode_unit`; `verified = complete && !map_incomplete` | Partial outputs never verified | Verified |
| D4 | `encryption.rs` | Detection-only rewrite | Unlock fails closed; no key material accepted | Verified |
| D5 | `fragmented_carve.rs` | Conservative exact-extent engine | No stitching; rejects multi-fragment guesses | Verified |
| D6 | `safety.rs` | Destination separation, path sanitization | Sound but at baseline `main` (unmodified) | Unverified-for-hardening |
| D7 | `scan.rs` | Fragmented integration via `to_candidates`; dedup; `jpg`/`jpeg` registry name fixed | No misleading no-op warning | Verified |

---

## E. Log file locations

All logs are in `%TEMP%` =
`C:\Users\Shahab Ahmed\AppData\Local\Temp\opencode`:
- `relift-workspace-test-current.log`
- `relift-clippy-current.log`
- `relift-fmt-current.log`
- `relift-deny-current.log`
- `relift-release-build.log`
- `e-raw.stderr`, `scan2.stderr`, `scan4.stderr`, `recover-dry.stderr`, `recover.stderr`

Session directories (internal volumes only):
- `C:\relift-e-raw-session\` (E: quick scan session)
- `C:\relift-audit-session4\` (synthetic carve session)
- `C:\relift-audit-session2\`, `C:\relift-audit-session3\` (earlier synthetic scans)
- `C:\relift-zip-session\` (direct ZIP scan)
- `C:\relift-e-quick-session\` (E:\ path scan attempt — failed, expected)

Recovery output (internal volume only):
- `D:\relift-recovery\carved_000000001000.zip`

Test data (external `E:`, dedicated folder only):
- `E:\relift-audit-test\test.img`
- `E:\relift-audit-test\evidence.zip`

`F:` (VTOYEFI) was not touched.
