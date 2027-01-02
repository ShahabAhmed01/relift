# Relift Security Audit

**Branch:** `audit/2026-12-10-hardening` (dirty, uncommitted)
**Base commit:** `0cdd190` (`main`)
**Date:** Thu Dec 10 2026

> **Historical audit snapshot (2026-12-10).** Current implementation status is
> tracked in `docs/src/support-matrix.md` and `docs/src/GAP_REPORT.md`. Later
> changes include implemented LUKS1/LUKS2, BitLocker, and password-only
> VeraCrypt unlock (APFS FileVault fails closed), LVM2 linear/striped and MD
> RAID member-image assembly, HFS+/APFS enabled for normal metadata recovery,
> and interactive `relift tui`.

Scope: source-read-only enforcement, destination safety, path sanitization,
encryption handling, dependency/vulnerability posture, and MCP safety gates.
All claims backed by code or captured test/command evidence.

---

## 1. Source media is opened read-only

**Status:** Verified

`crates/relift-core/src/source.rs`:
- `RawDeviceSource::open` opens an OS read-only handle.
- `ReadOnlySource` trait exposes only read operations (`read_at`, `read_vec`,
  `len`, `identity`); there is no write method on the source abstraction.
- `open_source(path)` returns a `Box<dyn ReadOnlySource>`; image and raw-device
  paths both flow through read-only opening.

Evidence: E: raw-device scan (`\\.\E:`) completed read-only with an explicit
warning ("Raw device access is read-only in Relift...") and no writes to `E:`
(session written to `C:`). VERIFICATION_MATRIX B1.

**Residual risk:** A mounted filesystem can change underneath a raw device
during a scan (documented warning). Relift does not lock the volume. Imaging
first is recommended for mounted devices.

---

## 2. Destination safety (no writes to evidence media)

**Status:** Verified

`crates/relift-core/src/safety.rs`:
- `validate_destination(source, dest)`: canonicalizes the destination, then for
  image sources compares storage volumes; for raw devices verifies a different
  physical disk. Both fail closed if the relationship cannot be established.
- For multi-segment images (EWF sets, backing chains), **every** backing
  volume is collected and output is rejected on any of them.
- `ensure_destination_directory` creates missing path components relative to
  retained directory handles, without following symlinks.
- `AuxiliaryFile` (reports/entropy/timelines) is created under a preflighted
  source-separate root; rejects naming the source file itself (including
  symlink/hard-link aliases); creates without following symlinks and without
  replacing existing entries.

Enforced across recover, image, report, artifacts, entropy, signature-db export,
and salvage. Verified by tests:
`scan_refuses_same_volume_session_before_creating_output`,
`image_destination_on_source_volume_is_refused`,
`destination_rename_never_replaces_an_existing_entry`,
`artifacts_out_dir_cannot_land_on_the_source_volume`,
`recovery_preflight_refuses_the_current_image_volume`,
`signature_export_cannot_truncate_the_evidence_source`.

**Residual risk:** `safety.rs` is at baseline `main` (unmodified on this
branch; `git diff main -- crates/relift-core/src/safety.rs` is empty). It is
sound and well-tested but has not been hardened in this audit. FINDING SAFETY-01.

---

## 3. Filename and path sanitization

**Status:** Verified

`safety.rs`:
- Traversal components (`..`), illegal characters, trailing dots, reserved
  Windows device names (CON, PRN, AUX, NUL, COM1–LPT9, etc.) are escaped or
  removed.
- Path depth capped (MAX_PATH_DEPTH = 12); component bytes capped
  (MAX_COMPONENT_BYTES = 100).
- Final path is confined to the destination root; long names keep their
  extension.

Tests: `illegal_characters_and_trailing_dots_are_replaced`,
`reserved_windows_names_are_escaped`, `traversal_and_specials_are_removed`,
`long_names_keep_extension`, `names_cannot_escape_the_destination` (salvage).

---

## 4. Encryption: detection-only, fail-closed, no key material

**Status:** Verified

`crates/relift-core/src/encryption.rs`:
- `unlock`, `unlock_apfs_filevault`, `unlock_veracrypt`,
  `DecryptedSource::new` → `Error::NotImplemented`.
- `Credentials` / `VolumeKey` `Debug` redacted.
- APFS/FileVault and VeraCrypt are NOT detection evidence. Only BitLocker
  (`-FVE-FS-`) and LUKS1/LUKS2 headers are detected.
- Crypto dependencies `aes`, `argon2`, `hex` removed.

CLI: `relift unlock` is reserved and always fails closed ("no key material is
accepted"). MCP: `relift_recover` defaults to `dry_run: true` and requires
`confirm: true` to write; raw operations require `allow_raw_device: true`.

Tests: `credential_and_key_debug_output_is_redacted`,
`unvalidated_decrypted_sources_cannot_be_constructed`,
`unvalidated_unlock_is_quarantined_instead_of_accepting_random_key_material`,
`recover_refuses_to_write_without_confirmation`,
`raw_probe_and_doctor_tools_require_consent_before_opening`.

**Residual risk:** Users expecting to unlock encrypted media through Relift
will be unable to; they must decrypt a separate copy externally. Documented
limitation (REMAINING_GAPS.md, AGENTS.md).

---

## 5. Dependency and supply-chain posture

**Status:** Pass (with warnings only)

`cargo deny check`: advisories ok, bans ok, licenses ok, sources ok.
- Baseline RUSTSEC-2024-0436 (`paste`) resolved by removing ratatui's
  dependency on unmaintained `paste` via ratatui 0.27→0.30 /
  crossterm 0.27→0.29 upgrade.
- Yanked serde 1.0.229 family resolved via serde update.
- Remaining deny output: duplicate-version and unmatched-license warnings
  only (not failures). All licenses are GPL/MIT/Apache-compatible;
  no paid or cloud dependencies. GPL-3.0-or-later compatibility maintained.

`cargo clippy --workspace --all-targets -- -D warnings`: clean.
`cargo fmt --all -- --check`: clean.

---

## 6. MCP server safety gates

**Status:** Verified

`crates/relift-cli/src/mcp.rs` (stdio-only; `--transport tcp` rejected exit 2):
- raw-device operations require `allow_raw_device: true`; enumeration and
  doctor are metadata/local-only by default.
- recovery defaults to `dry_run: true`; writing requires `dry_run:false` +
  `confirm:true`.
- imaging a raw device requires `confirm:true`.
- stdout carries protocol messages only; diagnostics to stderr.

Tests: `mcp_rejects_unsupported_transports`, `mcp_stdout_stays_clean_when_a_tool_fails`,
`mcp_stdio_is_newline_delimited_json_rpc`, `recover_refuses_to_write_without_confirmation`,
`raw_path_is_rejected_before_an_os_open_is_attempted`,
`raw_probe_and_doctor_tools_require_consent_before_opening`.

---

## 7. Summary of security findings

| ID | Finding | Status |
|----|---------|--------|
| SEC-01 | Encryption unlock is detection-only and fail-closed | Verified |
| SEC-02 | No key material accepted or logged | Verified |
| SEC-03 | Destination separation enforced before write | Verified |
| SEC-04 | MCP safety gates (dry-run default, confirm, raw consent) | Verified |
| SAFETY-01 | `safety.rs` sound but at baseline `main` (unhardened) | Unverified-for-hardening |
| SAFETY-02 | Source opened read-only | Verified |
| SAFETY-03 | Raw-device consent model inconsistent (`scan` direct-open vs `devices`/`doctor` flag) | Verified (behavior noted) |
| DEP-01 | No known-vulnerable dependencies; deny passes | Verified |

No active vulnerabilities were identified. The principal security gaps are
**design limitations** (no encryption unlock, no general fragment stitching) and the
**unhardened baseline `safety.rs`**, none of which constitute an exploitable
defect in the current code.
