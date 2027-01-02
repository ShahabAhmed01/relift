# Relift Master Audit Report

**Project:** Relift (`https://github.com/ShahabAhmed01/relift`)
**Branch:** `audit/2026-12-10-hardening` (dirty, uncommitted)
**Base commit:** `0cdd190` (`main`)
**Audit date:** Thu Dec 10 2026
**Auditor:** AI agent (OpenCode)
**Status:** All changes left uncommitted; nothing pushed, published, or released.

> **Historical audit snapshot (2026-12-10).** Current implementation status is
> tracked in `docs/src/support-matrix.md` and `docs/src/GAP_REPORT.md`. Later
> changes include implemented LUKS1/LUKS2, BitLocker, and password-only
> VeraCrypt unlock (APFS FileVault fails closed), LVM2 linear/striped and MD
> RAID member-image assembly, HFS+/APFS enabled for normal metadata recovery,
> and interactive `relift tui`.

---

## 1. Purpose

This is the master index for an evidence-based end-to-end audit, security
hardening, and correctness review of Relift, a read-only deleted-file recovery
tool for disk images and raw devices (HDD, SSD, USB, SD).

Every claim in this report is backed by code, test, or command evidence.
Where a claim cannot be substantiated, it is labeled explicitly. Status labels
used throughout:

| Label | Meaning |
|-------|---------|
| Verified | Confirmed by code, test, or command evidence captured in this audit |
| Implemented but insufficiently tested | Code exists; coverage is thin |
| Experimental | Works in fixtures; not validated on real media |
| Detection only | Format/header is detected; no action is taken |
| Unsupported | Explicitly not implemented; fails closed |
| Unverified | Claimed but not evidenced in this audit |
| Failed | Tested and does not behave as claimed |

---

## 2. Scope and method

- Zero hallucinations: every claim needs code/test/command evidence.
- No writes to source devices. All scans are read-only. Recovery output goes
  to internal volumes (`C:`/`D:`), never to the evidence device.
- No destructive physical-media tests except user-authorized controlled
  disposable-file tests in `E:\relift-audit-test\` (external bootable Ventoy
  SSD). `F:` (VTOYEFI) is untouched. No formatting, no Ventoy system writes.
- Synthetic/disposable images used where possible.
- GPL-3.0-or-later compatibility maintained; no paid/cloud dependencies.
- Write failing regression tests before fixes (done during prior work on this
  branch).

Method:
1. Re-ran the full Rust test suite, clippy, fmt, and deny to establish a
   green baseline (see `TEST_EVIDENCE.md`).
2. Audited carving validators for slice/panic risks; reviewed `safety.rs`,
   `recover.rs`, `content.rs`, `encryption.rs`, `fragmented_carve.rs`.
3. Reconciled stale root planning docs that claimed encryption unlock and
   fragment stitching (added superseded banners).
4. Built a release CLI and ran read-only scans on the external SSD `E:`
   plus a controlled disposable test on `E:\relift-audit-test\` with session
   and recovery on internal `C:`/`D:`.
5. Wrote the eight `docs/audit/` deliverables.

---

## 3. Evidence index (captured logs)

| Log | Path | Contents |
|-----|------|----------|
| Full test run | `%TEMP%\relift-workspace-test-current.log` | `cargo test --workspace --all-targets` |
| Clippy | `%TEMP%\relift-clippy-current.log` | `cargo clippy --workspace --all-targets -- -D warnings` |
| Fmt | `%TEMP%\relift-fmt-current.log` | `cargo fmt --all -- --check` |
| Deny | `%TEMP%\relift-deny-current.log` | `cargo deny check` |
| Release build | `%TEMP%\relift-release-build.log` | `cargo build --release --workspace` |
| E: raw quick scan | `%TEMP%\opencode\e-raw.stderr` + session JSON | `relift scan \\.\E: --mode quick --json` |
| Synthetic scan | `%TEMP%\opencode\scan4.stderr` + session JSON | `relift scan test.img --mode deep --carve --json` |
| Dry-run recovery | `%TEMP%\opencode\recover-dry.stderr` | `relift recover --dry-run --json` |
| Real recovery | `%TEMP%\opencode\recover.stderr` | `relift recover --json` |
| Hash verification | (shell output) | `Get-FileHash` on recovered vs source |

Note: `%TEMP%` resolves to
`C:\Users\Shahab Ahmed\AppData\Local\Temp\opencode` on this host.

---

## 4. Build and lint baseline (Next Move 1)

All checks pass on the `audit/2026-12-10-hardening` branch:

| Check | Command | Result |
|-------|---------|--------|
| Tests | `cargo test --workspace --all-targets` | 619 passed, 0 failed (518 core, 53 CLI, 20 benchmark, 22 GUI, 6 testkit; 2026-12-11 follow-up) |
| Clippy | `cargo clippy --workspace --all-targets -- -D warnings` | Clean |
| Fmt | `cargo fmt --all -- --check` | Clean |
| Deny | `cargo deny check` | advisories/bans/licenses/sources all pass (duplicate-version and unmatched-license warnings only) |
| Release build | `cargo build --release --workspace` | Succeeded (`target/release/relift.exe`) |

See `VERIFICATION_MATRIX.md` for the full matrix.

---

## 5. Key decisions (audit branch)

| # | Decision | Status | Evidence |
|---|----------|--------|----------|
| D1 | Encryption unlock/decryption is **detection-only and fail-closed**. BitLocker (`-FVE-FS-`) and LUKS1/LUKS2 headers are detected; APFS/FileVault and VeraCrypt are NOT detection evidence. No credentials accepted, no decryption. `relift unlock` always fails closed. | Verified | `crates/relift-core/src/encryption.rs`; `--unlock` returns `Error::NotImplemented`; crypto deps (`aes`, `argon2`, `hex`) removed; `Credentials`/`VolumeKey` Debug redacted |
| D2 | Fragmented carving is **conservative**: complete contiguous extents are emitted as before, and since 2026-12-11 JPEGs split across free-space ranges are reassembled only when DRI+SOF, a continuous RST0–RST7 sequence, unique range claims, a real EOI, and full-stream JPEG validation prove order. Those outputs are always `likely`, never `verified`; general IntelliRAW-style multi-format stitching is NOT implemented, and ambiguous associations fail closed. | Verified | `crates/relift-core/src/fragmented_carve.rs` (`reassemble_fragmented_jpeg`); byte-exact/adversarial tests; FAT32 integration test; CLI help updated |
| D3 | Carved completeness is **opt-in**: `Validated::new` defaults `complete = false`. A centralized `establishes_exact_extent()` whitelist marks formats with proven terminators/totals; data-dependent validators mark exact branches locally. | Verified | `crates/relift-core/src/carve.rs` (`Validated::new`, `complete_extent`, `establishes_exact_extent`) |
| D4 | `verified` in recovery means **destination-integrity only** and requires `complete`. Partial outputs are never marked verified. | Verified | `crates/relift-core/src/recover.rs` (`verified = complete && !map_incomplete`); regression test `partial_output_is_not_marked_verified_even_when_readback_matches` |
| D5 | TUI upgraded `ratatui` 0.27→0.30 and `crossterm` 0.27→0.29; `Frame::size()` → `Frame::area()`; `paste` (RUSTSEC-2024-0436) removed. | Verified | `Cargo.toml`/`Cargo.lock`; deny check passes |

---

## 6. SSD evidence (Next Move 4)

> **Superseded volume description (2026-12-11):** By the follow-up lab in §6.4,
> `E:` had been reformatted as a single NTFS volume (label `Tests`). The exFAT
> "Ventoy" layout recorded in §6.1 describes the earlier state only.

Authorized scope: read-only scans on external `E:`; controlled disposable
test folder `E:\relift-audit-test\` only; `F:` untouched; sessions/recovery
on internal `C:`/`D:`.

### 6.1 Real-media quick scan of `E:` (read-only)

Command:
```
.\target\release\relift.exe scan "\\.\E:" --session "C:\relift-e-raw-session" --mode quick --json
```
Result (2.2 s):
- Source kind: `raw_device`, device_id `disk:2:part:1:type:7`, size 128 GB
- Partition table: MBR, one exFAT volume labeled "Ventoy"
- exFAT: cluster_size 131072, serial 221450B0, 1 FAT copy, revision 1.0
- 8 live entries, 0 deleted entries
- Read-only warning emitted ("Raw device access is read-only in Relift...")
- No writes to `E:` (session on `C:`)

Status: Verified — Relift correctly identifies the Ventoy exFAT filesystem on
the external SSD without writing to it.

### 6.2 Controlled disposable carve + recover test

Created a 10 MB random-data image at `E:\relift-audit-test\test.img` with an
embedded valid ZIP (918 bytes, `readme.txt`) at offset 0x1000.

Deep scan + carve:
```
.\target\release\relift.exe scan "E:\relift-audit-test\test.img" --session "C:\relift-audit-session4" --mode deep --carve --json
```
Result:
- signature_hits: 331,388 (random data contains many magic bytes)
- validated: 1, emitted: 1
- Format: `zip`, confidence: `verified`, method: `carved`
- Offset: 0x1000 (4096)

Dry-run recovery to `D:\relift-recovery\`:
- considered 1, attempted 1, bytes_planned 918, nothing written, verified false

Real recovery:
```
.\target\release\relift.exe recover "C:\relift-audit-session4" --dest "D:\relift-recovery" --json
```
Result:
- succeeded: 1, bytes_written: 918, verified: true
- sha256: `9b3860ac71cb928afb452eae1a2dd30c4c7530c814dac2646f274e7b06303cf8`

Hash comparison (`Get-FileHash -Algorithm SHA256`):
- Recovered file: `9B3860AC...CF8`
- Source `evidence.zip`: `9B3860AC...CF8`
- Match: True

Status: Verified — end-to-end scan → carve → validate → recover pipeline
produces a byte-identical copy. This demonstrates **read-back copy
integrity**; because the test file was created by the auditor, it also matches
the known original — in a real deleted-file case the original is unknown, so
only read-back integrity (destination matches what was read from source) can
be claimed, not proof of correspondence to an unknown original.

### 6.3 Anti-false-positive evidence

Random-data image (no embedded files): 331,338 signature hits → 0 validated,
0 candidates. Magic-byte hits alone do not produce candidates; every emitted
candidate passes a format-specific validator.

Status: Verified.

### 6.4 Update — physical NTFS SSD lab (2026-12-11)

After the operator reformatted `E:` as one NTFS volume (label `Tests`) and
explicitly authorized a controlled lab, with all sessions/recovery written to
internal `D:`:

- Quick scan after deleting an 8-file, `fsync`ed lab found 8/8 deleted NTFS
  metadata records with original names, sizes, and parent paths.
- Deleted content was not recoverable: raw sampling of the same extents matched
  the file hashes before deletion and at +3 s, then read all zeros at +15 s and
  +45 s. `fsutil behavior query DisableDeleteNotify` reported 0 (TRIM enabled),
  so NTFS issued TRIM and the SSD zeroed the freed clusters asynchronously.
- A 5,043-byte live control recovered byte-exactly. A just-deleted 200,126-byte
  probe also recovered byte-exactly while recovery beat the zeroing window.
- Testing exposed a Windows raw-device defect: recovery failed with `os error
  87` for any file length that was not a sector multiple. Raw reads now use
  sector-aligned windows with an aligned fast path; a Windows regression test
  covers unaligned offsets, boundary crossings, multi-chunk reads, and EOF.
- Recovery now appends an explicit note when every recovered byte is zero,
  instead of presenting TRIMmed content as an ordinary successful undelete.

Full method and results: `docs/VALIDATION/README.md`, "Physical USB SSD on
Windows — 2026-12-11".

---

## 7. Deliverables index

| File | Purpose |
|------|---------|
| `MASTER_AUDIT.md` | This file — scope, method, decisions, index |
| `FINDINGS.md` | All findings with status labels, code refs, impact, remediation |
| `VERIFICATION_MATRIX.md` | Test command → expected → actual → status → log → hash |
| `COMPETITOR_ANALYSIS.md` | Honest comparison vs PhotoRec, TestDisk, ddrescue, R-Studio, UFS Explorer |
| `SECURITY_AUDIT.md` | Read-only enforcement, destination separation, path sanitization, fail-closed crypto, dependencies |
| `TEST_EVIDENCE.md` | Detailed test commands, logs, hashes, regression test inventory |
| `REMAINING_GAPS.md` | Known limitations and unimplemented work |
| `IMPROVEMENT_CHANGELOG.md` | Before/after changes made during this audit |

---

## 8. Overall assessment

Relift's core safety properties are well enforced and evidenced:
- sources are opened read-only; destination separation is proven before writing;
- filenames are sanitized; magic-byte hits never become candidates without
  validator acceptance; `verified` requires completeness and is never set on
  partial outputs; encryption is detection-only and fail-closed.

Honest limitations remain: no credential-based decryption, no general
multi-format fragment stitching (only the narrow RST-sequenced JPEG exception),
no representative multi-device precision/recall corpus (one physical SSD run and
the RELIC image are single cases), SSD TRIM makes deleted data usually
unrecoverable, and `safety.rs` is still at baseline (main) state and has not been
hardened in this branch. See `REMAINING_GAPS.md`.

The audit changes were committed as `5228e3e`; the follow-up work described in
§6.4 remains uncommitted on `main`. No push, release, or package submission has
been made.
