# Relift Audit Findings

**Branch:** `audit/2026-12-10-hardening` (dirty, uncommitted)
**Base commit:** `0cdd190` (`main`)
**Date:** Thu Dec 10 2026

> **Historical audit snapshot (2026-12-10).** Current implementation status is
> tracked in `docs/src/support-matrix.md` and `docs/src/GAP_REPORT.md`. Later
> changes include implemented LUKS1/LUKS2, BitLocker, and password-only
> VeraCrypt unlock (APFS FileVault fails closed), LVM2 linear/striped and MD
> RAID member-image assembly, HFS+/APFS enabled for normal metadata recovery,
> and interactive `relift tui`.

Status labels: **Verified** | **Implemented but insufficiently tested** | **Experimental** | **Detection only** | **Unsupported** | **Unverified** | **Failed**.

Finding IDs: `SEC-*` (security), `CORR-*` (correctness), `SAFETY-*` (data safety), `DOC-*` (documentation), `DEP-*` (dependencies).

---

## SEC — Security findings

### SEC-01: Encryption unlock/decryption is detection-only and fail-closed

**Status:** Verified

**Evidence:**
- `crates/relift-core/src/encryption.rs`: `unlock`, `unlock_apfs_filevault`,
  `unlock_veracrypt`, and `DecryptedSource::new` all return
  `Error::NotImplemented`. `Credentials` and `VolumeKey` `Debug` implementations
  redact key material.
- Crypto dependencies `aes`, `argon2`, `hex` were removed from `Cargo.toml`.
- `cargo deny check` passes; `cargo test -p relift-core --lib` encryption tests
  pass (fail-closed, redacted debug, BitLocker/LUKS detection, APFS/Vera not
  evidence).
- CLI `relift unlock` help reworded: "Reserved encrypted-volume unlock command.
  Decryption is not implemented; every invocation fails closed."
- MCP server advertises: "BitLocker/LUKS/FileVault need credentials; Relift
  does not crack encryption."

**Impact:** Users cannot unlock BitLocker/LUKS/FileVault/VeraCrypt volumes
through Relift. Encrypted volumes are detected (headers only) but cannot be
scanned after credential unlock. This is a deliberate safety choice: no key
material is accepted, no cracking or bypass.

**Remediation:** None required by design. Users must unlock/convert a separate
plaintext copy with a validated external tool before scanning. Document the
limitation in `REMAINING_GAPS.md` and `AGENTS.md`.

---

### SEC-02: No key material is accepted or logged

**Status:** Verified

**Evidence:**
- `Credentials::Debug` and `VolumeKey::Debug` redacted in `encryption.rs`.
- Tests: `credential_and_key_debug_output_is_redacted`,
  `unvalidated_unlock_is_quarantined_instead_of_accepting_random_key_material`.

**Impact:** Low risk of credential leakage through debug output or logs.

**Remediation:** Maintain redaction; never add credential logging.

---

### SEC-03: Destination separation is enforced before any write

**Status:** Verified

**Evidence:**
- `crates/relift-core/src/safety.rs`: `validate_destination` proves the
  destination is on a different storage volume than an image source, or on a
  different physical disk than a raw device. Both checks fail closed if the
  relationship cannot be established.
- `ensure_destination_directory` creates missing components relative to
  retained directory handles without following symlinks.
- `AuxiliaryFile` (reports, entropy pages, timelines) is confined to a
  preflighted, source-separate root; rejects naming the source file itself
  (including symlink/hard-link aliases); creates without following symlinks
  and without replacing existing entries.
- CLI/MCP tests: `scan_refuses_same_volume_session_before_creating_output`,
  `destination_rename_never_replaces_an_existing_entry`,
  `image_destination_on_source_volume_is_refused`,
  `artifacts_out_dir_cannot_land_on_the_source_volume`,
  `recovery_preflight_refuses_the_current_image_volume`.

**Impact:** Recovery and auxiliary output cannot be written back onto the
evidence media. Fail-closed when volume relationship cannot be proven.

**Remediation:** None required. `safety.rs` remains at baseline `main` state
(unmodified on this branch) — see SAFETY-01.

---

### SEC-04: MCP server enforces safety gates

**Status:** Verified

**Evidence:**
- `crates/relift-cli/src/mcp.rs`: raw-device operations require
  `allow_raw_device: true`; recovery defaults to `dry_run: true` and refuses to
  write without `confirm: true`; imaging a raw device requires `confirm: true`.
- Tests: `recover_refuses_to_write_without_confirmation`,
  `recover_dry_run_is_the_default`, `raw_probe_and_doctor_tools_require_consent_before_opening`,
  `raw_path_is_rejected_before_an_os_open_is_attempted`,
  `mcp_stdout_stays_clean_when_a_tool_fails`, `mcp_rejects_unsupported_transports`.

**Impact:** MCP clients cannot accidentally write to devices or sources.

**Remediation:** None required.

---

## CORR — Correctness findings

### CORR-01: Magic-byte hits alone never produce candidates

**Status:** Verified

**Evidence:**
- Controlled test on `E:\relift-audit-test\test.img` (10 MB random data): 331,338
  signature hits → 0 validated, 0 candidates. (`%TEMP%\opencode\scan2.stderr`,
  session JSON)
- carve.rs module doc: "A magic-byte hit alone is worthless: random data
  contains `MZ` and `%PDF-`"; "a candidate is emitted only when an available
  format validator accepts its structure."
- Test: `zero_filled_image_produces_no_signature_hits`,
  `random_bytes_rejects_new_carvers`, `random_mz_is_rejected`.

**Impact:** No false positives from random data. High precision for carved
output.

**Remediation:** None required.

---

### CORR-02: `verified` requires completeness; partial output is never verified

**Status:** Verified

**Evidence:**
- `crates/relift-core/src/recover.rs`: `let mut complete = candidate.complete && !map_incomplete;`
  and `verified = complete && !map_incomplete` semantics; partial outputs are
  `.partial` and `verified` remains false.
- Test: `partial_output_is_not_marked_verified_even_when_readback_matches` —
  explicitly asserts a byte-perfect read-back is still not `verified` when the
  extent was incomplete.
- Test: `map_incomplete_candidates_are_skipped_in_plan_and_write_modes`.

**Impact:** Users cannot mistake a partial/zero-filled recovery for a complete,
verified file. `verified` means destination bytes match the source extent and
the extent is complete.

**Caveat:** `verified` is destination-integrity only (read-back matches source
extent). It is NOT proof that bytes match an unknown original file. In a real
deleted-file case the original is unavailable.

**Remediation:** None required. Documented in `MASTER_AUDIT.md` §6.2.

---

### CORR-03: Carved completeness is opt-in; `complete` defaults false

**Status:** Verified

**Evidence:**
- `crates/relift-core/src/carve.rs` `Validated::new`: `complete: false` with
  doc comment "A header probe is not proof of a complete file."
- `establishes_exact_extent()` whitelist; validators call
  `Validated::complete_extent()` only on exact branches (JPEG EOI, MP4 box
  chain, ZIP EOCD+offset cross-check, RAR5 last block, LZ4 content size, E57
  bounds, NIfTI voxel extent, custom carver declared total).
- Header probes stay `Partial`.
- Test: `registered_format_count_is_stable`, `weak_headers_require_structure_and_are_not_complete`.

**Impact:** Carved candidates are not over-claimed as complete. Only formats
with proven terminators/totals are promoted to `Verified` confidence.

**Remediation:** None required.

---

### CORR-04: Fragment stitching limited to RST-sequenced JPEGs

**Status:** Verified (partially remediated 2026-12-11; general stitching still absent)

**Evidence:**
- `crates/relift-core/src/fragmented_carve.rs`: the conservative engine still
  emits complete contiguous JPEG/MP4 extents and rejects arbitrary
  multi-fragment guesses. Since 2026-12-11, `reassemble_fragmented_jpeg`
  additionally reassembles a JPEG split across free-space ranges only when a
  DRI segment and continuous RST0–RST7 numbering prove order, each range is
  claimed once, a real EOI closes the stream, and the assembled bytes pass the
  ordinary `jpeg_file_extent` validator. These outputs are forced to `likely`,
  never `verified`.
- CLI help now describes this narrow exception and its limitations.
- Tests: `rst_reassembly_reconstructs_a_fragmented_jpeg_byte_exactly`,
  `rst_reassembly_fails_closed_on_broken_sequence_or_missing_eoi`,
  `rst_reassembly_rejects_contiguous_complete_jpeg`, and the FAT32 integration
  test `fragmented_pass_emits_rst_proven_jpeg_in_free_ranges`.

**Impact:** Recall improves for JPEGs written with restart markers, but MP4,
ZIP, and JPEGs without restart markers are still recovered only when contiguous.
Bytes lost in gaps are not restored, and the evidence is synthetic/loopback
rather than real fragmented camera media.

**Remediation:** Narrow RST-JPEG support added. General IntelliRAW-style
stitching remains deliberately unimplemented; see `REMAINING_GAPS.md`.

---

### CORR-05: Format registry: 480 formats, 153 without dispatch arms, 16 stubs

**Status:** Implemented but insufficiently tested

**Evidence:**
- `crates/relift-core/src/carve.rs` `MARKERS` array (~480 entries) and the
  `validate` dispatch match (lines ~5482–5640+). 153 formats have no dispatch
  arm; 16 are explicit stub validators returning `None` or `Partial` (e.g.,
  `validate_nsf`, `validate_eml`, `validate_ole_pub`, `validate_rom`, `validate_bin`).
- `registered_format_count_is_stable` test guards the count.

**Impact:** Marker-only or stub formats are detected but not structurally
validated; they remain `Partial` at best and are not emitted as complete.

**Remediation:** Continue converting stubs to real validators or explicitly
marking them marker-only; add per-format regression tests.

---

## SAFETY — Data-safety findings

### SAFETY-01: `safety.rs` is at baseline `main` (unmodified on this branch)

**Status:** Unverified (for hardening) / code appears sound

**Evidence:**
- `git diff main -- crates/relift-core/src/safety.rs` → empty (no changes on
  `audit/2026-12-10-hardening`).
- Code review of `safety.rs` (lines 1–220, 459–738): destination separation,
  path sanitization, reserved-name escaping, traversal removal, ancestor-handle
  anchoring, symlink non-following, no-clobber creation all present and
  tested (50+ `safety::tests`).

**Impact:** The safety module is well designed and tested, but it has not been
hardened or re-audited in this branch. It remains a candidate for focused
review.

**Remediation:** Add targeted safety hardening tests (symlink race,
hard-link alias, cross-volume rename) and record as Verified. Deferred to a
follow-up.

---

### SAFETY-02: Source device opened read-only; no write path to source

**Status:** Verified

**Evidence:**
- `crates/relift-core/src/source.rs`: `RawDeviceSource::open` opens OS
  read-only handle; `ReadOnlySource` trait enforces read-only reads.
- E: raw scan emitted the read-only warning and no writes occurred to `E:`
  (session on `C:`).
- Tests: `file_source_is_bounded_and_read_only`, `source::tests::*`.

**Impact:** The evidence device cannot be modified by Relift.

**Remediation:** None required.

---

### SAFETY-03: Raw-device access is consent-gated (doctor/devices) but `scan` opens `\\.\E:` directly

**Status:** Verified (behavior noted)

**Evidence:**
- `devices` and `doctor` require `--allow-raw-device` / consent for exact-path
  probes; `scan` opens the source directly (read-only) without a separate
  consent flag (warning emitted for raw devices).
- E: raw scan worked via `\\.\E:` with a read-only warning.

**Impact:** `scan \\.\E:` is read-only and safe, but the consent model is
inconsistent between `scan` (direct open + warning) and `devices`/`doctor`
(explicit consent flag). This is a UX/consistency issue, not a safety breach.

**Remediation:** Consider making raw-device consent explicit for `scan` too,
or document the distinction. Deferred.

---

## DOC — Documentation findings

### DOC-01: Stale root planning docs claimed encryption unlock and fragment stitching

**Status:** Verified (remediated)

**Evidence:**
- `S_TIER_FINAL_SUMMARY.md`, `S_TIER_PROGRESS_REPORT.md`,
  `S_TIER_EXECUTION_PLAN.md`, `S_TIER_ROADMAP.md`, `S_TIER_MASTER_PLAN.md`,
  `S_TIER_PLAN.md`, `S_TIER_IMPLEMENTATION_PLAN.md`,
  `S_TIER_ANALYSIS_AND_ROADMAP.md`, `IMPLEMENTATION_SUMMARY.md` all claimed
  implemented encryption unlock (BitLocker/LUKS/APFS FileVault/VeraCrypt) and
  IntelliRAW-style fragment stitching.
- All nine files now carry a "⚠️ Historical / superseded planning document"
  banner stating encryption is detection-only/fail-closed and carving is
  conservative single-extent (no stitching), with pointers to
  `docs/audit/` and `AGENTS.md`.

**Impact:** Readers of stale docs would form incorrect expectations about
Relift's capabilities.

**Remediation:** Banners added. No content rewritten (preserved as historical
record). Current claims live in `AGENTS.md`, `README.md`, `docs/src/`, and
`docs/audit/`.

---

### DOC-02: `docs/src/GAP_REPORT.md` and `support-matrix.md` already state encryption unlock is unimplemented

**Status:** Verified (consistent)

**Evidence:**
- `AGENTS.md`, `docs/src/GAP_REPORT.md`, `docs/src/support-matrix.md`,
  `docs/src/claims-ledger.md` state encryption unlock is unimplemented /
  detection-only.

**Impact:** The authoritative docs are consistent with the code.

**Remediation:** None required.

---

## DEP — Dependency findings

### DEP-01: Vulnerable/yanked dependencies removed or suppressed

**Status:** Verified

**Evidence:**
- `cargo deny check`: advisories ok, bans ok, licenses ok, sources ok.
- Baseline `cargo audit` failures (RUSTSEC-2024-0436 `paste`, yanked serde
  1.0.229 family, chrono, proc-macro-error, glib, lru) resolved via ratatui
  0.27→0.30 / crossterm 0.27→0.29 upgrade and serde update.
- Remaining deny output: duplicate-version and unmatched-license warnings only
  (not failures).

**Impact:** No known-vulnerable dependencies in the resolved tree.

**Remediation:** Re-run `cargo deny check` on dependency changes.

---

## Summary of findings by status

| Status | Count |
|--------|-------|
| Verified | SEC-01, SEC-02, SEC-03, SEC-04, CORR-01, CORR-02, CORR-03, CORR-04, SAFETY-02, SAFETY-03, DOC-01, DOC-02, DEP-01 |
| Implemented but insufficiently tested | CORR-05 |
| Unverified (for hardening) | SAFETY-01 |
| Unsupported | (none as findings — encryption unlock is by design) |

No finding is `Failed`.
