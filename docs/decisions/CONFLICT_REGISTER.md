# Conflict Register

This register records the governing choices made from the mutually exclusive
options in the master prompt. The existing Relift repository and the user's
current safety instructions take precedence over aspirational alternatives.

## Canonical decisions

| Topic | Selected decision | Deferred or rejected alternatives | Evidence / revisit condition |
|---|---|---|---|
| Product name | Relift; binary `relift` | Vestige, Unlost, Phoenix, Exhume, ApexRecover and other names from prompt variants | Existing repository identity and GitHub URL; revisit only if the owner requests a rename |
| Core implementation | Rust workspace; minimum Rust 1.95 | Parallel C/C++ recovery engines | `Cargo.toml`, shared `relift-core` API |
| Windows toolchain | MSVC target for release artifacts | GNU-only distribution | `.github/workflows/release.yml` builds `x86_64-pc-windows-msvc`; CI compiles workspace on Windows |
| Desktop UI | Tauri 2 + Svelte 5 | Electron, Slint, other frontend stacks | `crates/relift-gui`; built by the release workflow |
| CLI | Native `relift-cli` using `relift-core` | Shell wrapper around another recovery tool | `crates/relift-cli`; CLI contract tests |
| TUI | Implemented interactively (`relift tui`); non-TTY/CI use is refused with guidance to use CLI JSON or MCP | Second interface without a supported workflow | Safety-first state machine with state/key tests and a non-TTY contract test; full PTY rendering is not snapshot-tested |
| License | GPL-3.0-or-later | Conflicting MIT/Apache-only options in source prompt variants | Existing `LICENSE` and workspace package metadata |
| Source I/O | Open sources read-only; write only through explicit destination writers | In-place repair or source mutation | `ReadOnlySource`, imaging/recovery modules, destination safety tests |
| Recovery evidence | Mark fixture-validated and experimental support separately; publish only measured results | Claims of broad accuracy, superiority, or real-media validation without evidence | `docs/src/support-matrix.md`, `docs/src/GAP_REPORT.md`, `docs/src/VERIFICATION.md` |
| Sessions | Directory with JSON header and JSONL records; volume-level scan checkpoints | SQLite database | `crates/relift-core/src/session.rs`; no SQLite dependency |
| Network and telemetry | No telemetry or automatic update checks; recovery is local | Required accounts, cloud scanning, silent telemetry | No network client in the core/CLI; no update command is implemented |
| Release status | v1.1.0 stable release; unsigned artifacts, `1.1.0` embedded metadata, CLI/GUI SBOMs, checksums, and build-provenance attestations (older v1.0.0 remains published with `0.1.0` metadata) | Claiming signed, notarized, or package-manager availability | [v1.1.0 release](https://github.com/ShahabAhmed01/relift/releases/tag/v1.1.0); unsigned status and verification limits are disclosed in `docs/RELEASE_READINESS.md` |

## Filesystem and format status

| Capability | Selected status | Evidence and limitation |
|---|---|---|
| FAT12/16/32, exFAT, NTFS, ext2/3/4 | Implemented and deterministic-fixture tested | Fixture/end-to-end evidence; no real-volume accuracy corpus |
| HFS+, APFS | Enabled and deterministic-fixture tested for normal metadata recovery | HFS+ catalog-slack and APFS old-node end-to-end scan/recover/SHA-256 fixtures; encrypted APFS volumes (FileVault) are skipped for metadata; no real-volume accuracy corpus |
| Btrfs, XFS, ReFS, F2FS, ZFS, ReiserFS, ISO 9660, UDF | Quarantined from normal metadata recovery | Experimental parsers remain research-only until real-format conformance media exists; see `docs/src/support-matrix.md` and `docs/src/GAP_REPORT.md` |
| Carving | Validator-gated by default; explicit `--keep-corrupted` opt-in emits magic-only `Partial` candidates | 480 registered format identifiers (some marker-only); validated formats and maturity vary as listed in `docs/src/support-matrix.md` |
| Container images | Scanning accepts raw images, raw devices, E01/S01, VHD/VHDX, QCOW/QCOW2, and VDI (experimental fixture-tested readers) | VMDK, AFF4, DMG/UDIF, Parallels HDD/HDS, Ex01, and L01 are quarantined or unsupported; convert a copy to raw before scanning |
| LVM2 and Linux MD RAID | LVM2 linear/striped detect/assemble/scan and MD RAID linear/0/1/4/5/6/10-near detect/assemble/image on member images are implemented read-only with destination separation | Mirror/thin/clustered LVM, DDF 8-10, RAID10 far/offset, raw members, and encrypted members fail closed; no mdadm/real-array validation |
| Encryption unlock | LUKS1/LUKS2 (passphrase/keyfile), BitLocker (recovery key/user password/startup-key .BEK/clear key), and VeraCrypt (password only; keyfile rejected) credential verification and read-only decryption; APFS FileVault fails closed | `relift unlock --out` and `scan --unlock`; key verified against on-disk digest/tag/CRC before plaintext is exposed; OS/tool-produced media still needed before claiming real-media validation |
| In-progress resume | Implemented for scans (including live pause/resume in the engine and MCP) and CLI/GUI imaging | `relift scan --resume` uses volume checkpoints; live pause is engine/MCP/CLI (`--pause`/`--resume-pause`), not exposed in the GUI. `relift image --resume` verifies the checkpointed output against the current source before continuing. Bad-sector retries, retry passes, mapfile import/export, and the copy → trim → sweep → scrape → retry state machine are implemented |

## Decision records

| ADR | Status |
|---|---|
| ADR-0001 — Canonical name and stack | Accepted; details in this register |
| ADR-0002 — Read-only invariant | Accepted |
| ADR-0003 — Sparse-segment model | Accepted |
| ADR-0004 — Validated carving policy | Accepted |
| ADR-0005 — GUI/TUI decision deferred | Superseded by the implemented Tauri 2 + Svelte 5 GUI and interactive `relift tui` (non-TTY refused; full PTY snapshot testing still absent) |
| ADR-0006 — Exit-code grammar | Accepted; see `docs/CLI.md` |

## Remaining reconciliation work

- Master-prompt variants request more filesystems, formats, interfaces,
  performance targets, packaging channels, SEO work, and launch materials than
  the verified product currently provides. These are not silently treated as
  shipped; see the requirements table in `docs/VERIFICATION.md` and the gap
  report.
- Requirements that depend on physical media, representative labeled corpora,
  signing credentials, third-party registry approvals, or human publication
  remain pending until that evidence or access exists.
