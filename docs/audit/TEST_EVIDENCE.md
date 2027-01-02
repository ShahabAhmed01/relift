# Relift Test Evidence

**Branch:** `audit/2026-12-10-hardening` (dirty, uncommitted)
**Base commit:** `0cdd190` (`main`)
**Date:** Thu Dec 10 2026

> **Historical audit snapshot (2026-12-10).** Current implementation status is
> tracked in `docs/src/support-matrix.md` and `docs/src/GAP_REPORT.md`. Later
> changes include implemented LUKS1/LUKS2, BitLocker, and password-only
> VeraCrypt unlock (APFS FileVault fails closed), LVM2 linear/striped and MD
> RAID member-image assembly, HFS+/APFS enabled for normal metadata recovery,
> and interactive `relift tui`.

All test commands, expected vs actual results, log locations, and relevant
hashes. Status labels: Verified / Pass / Clean / Fail (none).

---

## 1. Baseline test suite (re-run on this branch)

Command: `cargo test --workspace --all-targets`
Log: `%TEMP%\relift-workspace-test-current.log`
(`%TEMP%` = `C:\Users\Shahab Ahmed\AppData\Local\Temp\opencode`)

| Crate / target | Tests | Passed | Failed | Status |
|----------------|-------|--------|--------|--------|
| relift-core --lib | 518 | 518 | 0 | Pass |
| relift-cli --lib | 28 | 28 | 0 | Pass |
| relift-cli contract.rs | 22 | 22 | 0 | Pass |
| relift-cli mcp_stdio.rs | 3 | 3 | 0 | Pass |
| relift-benchmark | 20 | 20 | 0 | Pass |
| relift-gui | 22 | 22 | 0 | Pass |
| relift-testkit | 6 | 6 | 0 | Pass |
| **Total** | **619** | **619** | **0** | **Pass** |

The audit-time baseline was 607; the 2026-12-11 follow-up added 12 tests
(RST-JPEG reassembly, bitmap free ranges, Windows aligned raw reads, zero-content
warning, and related integration cases).

Note: PowerShell `$LASTEXITCODE`/`EXIT` from the cargo test pipeline was 0;
`test result: ok` lines confirm each suite. Stderr exit-code noise from cargo
does not indicate test failure — verify the `test result:` line.

---

## 2. Lint and audit

| Check | Command | Result | Log |
|-------|---------|--------|-----|
| Clippy | `cargo clippy --workspace --all-targets -- -D warnings` | Clean, exit 0 | `%TEMP%\relift-clippy-current.log` |
| Fmt | `cargo fmt --all -- --check` | Clean, exit 0 | `%TEMP%\relift-fmt-current.log` |
| Deny | `cargo deny check` | advisories/bans/licenses/sources pass (duplicate-version + unmatched-license warnings only) | `%TEMP%\relift-deny-current.log` |

---

## 3. Release build

Command: `cargo build --release --workspace`
Result: Succeeded; `target/release/relift.exe` (20,280,832 bytes)
Log: `%TEMP%\relift-release-build.log`

---

## 4. SSD evidence (authorized scope)

Scope: read-only scans on external `E:` (Ventoy exFAT, 119 GB); controlled
disposable test folder `E:\relift-audit-test\` only; `F:` (VTOYEFI) untouched;
sessions and recovery output on internal `C:`/`D:`.

### 4.1 Test data created on `E:\relift-audit-test\`

- `test.img`: 10 MB random-data image with an embedded valid ZIP (918 bytes,
  `readme.txt`) at offset 0x1000. Created with a PowerShell script plus
  Python `zipfile` (ZIP_STORED, no data descriptors).
- `evidence.zip`: the standalone 918-byte ZIP.

SHA-256 of `evidence.zip`:
`9b3860ac71cb928afb452eae1a2dd30c4c7530c814dac2646f274e7b06303cf8`

### 4.2 Random-data anti-false-positive test

Command:
```
.\target\release\relift.exe scan "E:\relift-audit-test\test.img" --session "C:\relift-audit-session2" --mode deep --carve --json
```
(Before ZIP was embedded; pure random data.)
Result: 331,338 signature hits → 0 validated, 0 candidates.
Log: `%TEMP%\opencode\scan2.stderr`
Status: Verified. Magic-byte hits alone never produce candidates.

### 4.3 Carve + validate embedded ZIP

Command:
```
.\target\release\relift.exe scan "E:\relift-audit-test\test.img" --session "C:\relift-audit-session4" --mode deep --carve --json
```
Result (ZIP embedded at 0x1000):
- signature_hits: 331,388; validated: 1; emitted: 1
- format: `zip`; confidence: `verified`; method: `carved`; offset 0x1000
- by_confidence: `{"verified": 1}`; by_format: `{"zip": 1}`
Log: `%TEMP%\opencode\scan4.stderr`; session `C:\relift-audit-session4\`
Status: Verified.

### 4.4 Dry-run recovery

Command:
```
.\target\release\relift.exe recover "C:\relift-audit-session4" --dest "D:\relift-recovery" --dry-run --json
```
Result:
- considered: 1; attempted: 1; succeeded: 0; bytes_planned: 918; bytes_written: 0
- verified: false; status: "planned"; note: "dry run: nothing was written"
Log: `%TEMP%\opencode\recover-dry.stderr`
Status: Verified. Dry run plans without writing or mutating the session.

### 4.5 Real recovery and read-back hash

Command:
```
.\target\release\relift.exe recover "C:\relift-audit-session4" --dest "D:\relift-recovery" --json
```
Result:
- succeeded: 1; bytes_written: 918; verified: true
- sha256: `9b3860ac71cb928afb452eae1a2dd30c4c7530c814dac2646f274e7b06303cf8`
- output_path: `\\?\D:\relift-recovery\carved_000000001000.zip`
Log: `%TEMP%\opencode\recover.stderr`
Status: Verified.

Hash comparison (`Get-FileHash -Algorithm SHA256`):
- Recovered `D:\relift-recovery\carved_000000001000.zip`:
  `9B3860AC71CB928AFB452EAE1A2DD30C4C7530C814DAC2646F274E7B06303CF8`
- Source `E:\relift-audit-test\evidence.zip`:
  `9B3860AC71CB928AFB452EAE1A2DD30C4C7530C814DAC2646F274E7B06303CF8`
- Match: True
Status: Verified — byte-identical read-back.

**Caveat:** This proves read-back copy integrity (destination == source extent).
Because the test file was auditor-created, it also matches the known original.
In a real deleted-file case the original is unknown, so only read-back
integrity can be claimed — not proof of correspondence to an unknown original.

### 4.6 Real-media quick scan of `E:`

Command:
```
.\target\release\relift.exe scan "\\.\E:" --session "C:\relift-e-raw-session" --mode quick --json
```
Result (2.2 s):
- source kind: `raw_device`; device_id `disk:2:part:1:type:7`; size 128 GB
- MBR; one exFAT volume "Ventoy"; cluster_size 131072; serial 221450B0
- 8 live entries; 0 deleted entries
- read-only warning emitted; session on `C:`; no writes to `E:`
Log: `%TEMP%\opencode\e-raw.stderr`; session `C:\relift-e-raw-session\`
Status: Verified.

---

## 5. Regression test inventory (added on this branch)

| # | Test name | File | What it guards |
|---|-----------|------|----------------|
| 1 | encryption fail-closed + redacted debug | `encryption.rs` | unlock/DecryptedSource NotImplemented; no key material in debug |
| 2 | fragmented JPEG/MP4 conservative | `fragmented_carve.rs` | single exact extent; no stitching; absolute offsets |
| 3 | absolute offsets / completion | `fragmented_carve.rs` | `to_candidates` preserves offsets, sets complete |
| 4 | multi-fragment guesses rejected | `fragmented_carve.rs` | ambiguous/out-of-bounds fragments not emitted |
| 5 | NTFS hostile lengths | `recover.rs` | malicious segment lengths fail before allocation |
| 6 | partial not verified | `recover.rs` | partial output never verified even if read-back matches |
| 7 | map-incomplete candidates skipped | `recover.rs` | map_incomplete candidates skipped in plan/write |
| 8 | cross-database SQLite dedup | `sqlite.rs` | dedup keyed by (db_offset, page_no, absolute) |
| 9 | bounded SQLite magic discovery | `sqlite.rs` | discovery bounded before allocation |
| 10 | zero journal checksum rejected | `sqlite.rs` | zero checksum not treated as wildcard |
| 11 | MSI/OLE | `carve.rs` | MSI requires streams; no longer outranks generic OLE |
| 12 | Office OLE subtype validators | `carve.rs` | require real stream names |
| 13 | raster overflow | `carve.rs` | farbfeld/Sun raster arithmetic checked |
| 14 | Opus page bound | `carve.rs` | header search bounded to first page |
| 15 | weak headers not complete | `carve.rs` | header probes stay Partial |

All pass: `cargo test -p relift-core --lib` → 506 passed, 0 failed.

---

## 6. Prior baseline (for reference, pre-audit branch)

Recorded before hardening work:
- `cargo fmt --all -- --check`: FAILED (baseline)
- Warnings present (baseline)
- `cargo deny check`: FAILED (paste/RUSTSEC-2024-0436; yanked serde 1.0.229;
  cargo audit also chrono, proc-macro-error, glib, lru)
- Baseline Rust suite: 635 tests passed (534 core, 53 CLI, 22 GUI, 20
  benchmark, 6 testkit)
- Baseline npm/Python checks: passing
Log: `%TEMP%\relift-baseline-cargo-test-full.log`

After this branch: fmt clean, clippy clean, deny pass; 619 tests pass as of
2026-12-11 (607 at the audit commit).

---

## 7. How to reproduce

1. Build: `cargo build --release --workspace`
2. Tests: `cargo test --workspace --all-targets`
3. Lint: `cargo clippy --workspace --all-targets -- -D warnings`
4. Fmt: `cargo fmt --all -- --check`
5. Deny: `cargo deny check`
6. SSD scan (read-only, session on internal volume):
   `.\target\release\relift.exe scan "\\.\E:" --session "C:\<session>" --mode quick --json`
7. Controlled carve/recover (test data on `E:\relift-audit-test\`, session +
   recovery on `C:`/`D:`):
   `.\target\release\relift.exe scan "E:\relift-audit-test\test.img" --session "C:\<session>" --mode deep --carve --json`
   `.\target\release\relift.exe recover "C:\<session>" --dest "D:\<dest>" --dry-run --json`
   `.\target\release\relift.exe recover "C:\<session>" --dest "D:\<dest>" --json`

Never point `--session` or `--dest` at `E:` root or `F:`.
