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
| TUI | Deferred; no TUI is shipped | Adding a second interface without a supported workflow | No TUI crate or command exists; revisit after a concrete user need and maintainer capacity are established |
| License | GPL-3.0-or-later | Conflicting MIT/Apache-only options in source prompt variants | Existing `LICENSE` and workspace package metadata |
| Source I/O | Open sources read-only; write only through explicit destination writers | In-place repair or source mutation | `ReadOnlySource`, imaging/recovery modules, destination safety tests |
| Recovery evidence | Mark fixture-validated and experimental support separately; publish only measured results | Claims of broad accuracy, superiority, or real-media validation without evidence | `docs/src/support-matrix.md`, `docs/src/GAP_REPORT.md`, `docs/src/VERIFICATION.md` |
| Sessions | Directory with JSON header and JSONL records; volume-level scan checkpoints | SQLite database | `crates/relift-core/src/session.rs`; no SQLite dependency |
| Network and telemetry | No telemetry or automatic update checks; recovery is local | Required accounts, cloud scanning, silent telemetry | No network client in the core/CLI; no update command is implemented |
| Release status | Published v1.0.0 stable tag; unsigned artifacts and `0.1.0` embedded metadata | Claiming signed, notarized, or package-manager availability | [v1.0.0 release](https://github.com/ShahabAhmed01/relift/releases/tag/v1.0.0); version drift and unsigned assets are disclosed in `docs/RELEASE_READINESS.md` |

## Filesystem and format status

| Capability | Selected status | Evidence and limitation |
|---|---|---|
| FAT12/16/32, exFAT, NTFS, ext2/3/4 | Implemented and deterministic-fixture tested | Fixture/end-to-end evidence; no real-volume accuracy corpus |
| HFS+, APFS, Btrfs, XFS | HFS+ fixture-validated; Btrfs tree-layout parser-tested without content extents; APFS/XFS experimental partial recovery | HFS+: end-to-end catalog-slack recovery test. Btrfs: synthetic headers/items/inodes/directories, no extent/chunk mapping. APFS/XFS: parser/path/extent fixtures, no real-volume validation |
| Other filesystems | Experimental partial recovery, detection only, or unsupported depending on parser | See `docs/src/support-matrix.md` and `docs/src/GAP_REPORT.md` |
| Carving | Emit only formats with structural validators | Validated formats and unimplemented formats are listed in `docs/src/support-matrix.md` |
| Container images | Scanning accepts raw images, raw devices, E01/S01, VHD/VHDX, VMDK, QCOW/QCOW2, VDI, AFF4, DMG/UDIF, and Parallels HDD/HDS | Ex01/L01 remain unsupported; convert them to raw before scanning |
| In-progress resume | Implemented for scans and CLI imaging; no live pause | `relift scan --resume` uses volume checkpoints. `relift image --resume` verifies the checkpointed output against the current source before continuing. Bad-sector retries, retry passes, mapfile import/export, and the copy → trim → sweep → scrape → retry state machine are implemented |

## Decision records

| ADR | Status |
|---|---|
| ADR-0001 — Canonical name and stack | Accepted; details in this register |
| ADR-0002 — Read-only invariant | Accepted |
| ADR-0003 — Sparse-segment model | Accepted |
| ADR-0004 — Validated carving policy | Accepted |
| ADR-0005 — GUI/TUI decision deferred | Superseded by the implemented Tauri 2 + Svelte 5 GUI; TUI remains deferred |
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
