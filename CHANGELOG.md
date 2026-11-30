# Changelog

Notable changes to Relift are recorded here.

## [Unreleased]

### Added

- Checkpoint-based scan resume: `relift scan --resume` continues a cancelled or
  crashed scan after revalidating source identity (size, kind, fingerprint).
  Completed volumes are skipped; the interrupted volume is rescanned from its
  start. Candidate IDs are dense and `candidates.jsonl` is byte-identical to an
  uninterrupted run.
- Resumable imaging: `relift image --resume` continues from a durable,
  SHA-256-checked prefix checkpoint after verifying source identity. A normal
  run retries unreadable sectors and re-reads still-bad ranges with
  `--retry-passes`; resume continues the copied prefix and does not re-run
  those passes.
- Bad-sector-aware imaging: unreadable sectors are isolated per sector,
  zero-filled, recorded, and re-read by bounded `--retry-passes` passes that
  patch bytes which become readable (reported as `recovered_bytes` in the
  manifest). `--mapfile` writes a ddrescue-compatible good/bad-sector map.
- MCP server: `relift mcp` serves a read-only Model Context Protocol stdio
  server with 10 tools (capabilities, devices, doctor, formats, scan, list,
  session info, recover, image, partitions). Recovery defaults to dry run and
  refuses to write without `confirm=true`; raw-device operations require
  `allow_raw_device=true`, and imaging a raw device additionally requires
  `confirm=true`.
- Fuzz harnesses for the carving validator and filesystem scanner in `fuzz/`.
- Benchmark results and methodology in `docs/benches/results/`.
- Release metadata validation and release-target safety checks to prevent
  mismatched tags and accidental overwrite of published releases.

### Changed

- `scan` accepts `--session` pointing to an existing interrupted session when
  combined with `--resume`.
- Source identity checks are shared across scan resume and recovery. Raw-device
  kind, size, OS device identifier, and sampled fingerprint must match; a new
  raw-device scan stops before creating a session if the OS does not provide an
  identifier.
- Image-file session, report, imaging, and recovery outputs are refused on
  the source image's storage volume; checks use the opened image handle and
  fail closed when volume identity is unavailable. GUI recovery now preflights
  against the currently opened image, including when its storage volume has
  changed since the session was created.
- The GUI results screen now uses globally filtered and sorted keyset pages;
  bulk filter selection uses server-side rules with compact manual additions
  and exclusions instead of sending every candidate record to the browser.
- Release artifacts are gated on source/tag consistency, workspace and frontend
  checks, and a full npm audit. The checksum job waits for CLI and GUI SBOMs and
  covers them alongside the binary artifacts; upload jobs receive write
  permissions only.
- Release, package-submission, validation, safety, and competitive-research
  documentation now reflects the published v1.0.0 release and current local
  evidence.
## [0.1.0] - 2026-11-15 (preview)

### Added

- Rust workspace with a recovery core, CLI, synthetic test fixtures, Tauri GUI, and benchmark harness.
- Read-only source abstraction and destination separation checks.
- FAT, exFAT, NTFS, and ext2/3/4 metadata recovery with deterministic synthetic fixtures; experimental HFS+, APFS, Btrfs, and XFS parsers.
- Structurally validated signature carving for the formats listed in docs/support-matrix.md.
- Raw-image imaging, candidate sessions, recovery verification, JSON/CSV/HTML reports, and CLI JSON output.
- Tauri desktop flow for source selection, scanning, candidate review, and recovery.
- Cross-platform Rust CI and a desktop release workflow.
- Corrected GUI scan progress, cancellation, result filtering, and Tauri DTO field casing.
- Removed unsupported device-health, SMART, TRIM, pause/resume, and theme controls.
- Removed the incomplete FLAC validator so metadata-only matches are not emitted as audio files.
- Migrated the GUI frontend to SvelteKit 3 and Vite 8; updated the Tauri build workflow to Node.js 22.
- Added frontend CI checks and a SHA-256 manifest for release assets.
- Reconciled documentation with implemented behavior and verification evidence.

### Known limitations

- Recovery has not been validated on real physical media or a representative real-world corpus.
- HFS+, APFS, Btrfs, and XFS support remains experimental.
- Interrupted scans do not resume; imaging has no multi-pass map-file workflow.
- The desktop GUI does not provide imaging or report export.
- Release assets are unsigned and not notarized. Package-manager submissions are not accepted or verified.
- SHA256SUMS records asset hashes but does not authenticate the publisher.

See [the v0.1.0 preview release notes](docs/releases/v0.1.0.md) and [published release](https://github.com/ShahabAhmed01/relift/releases/tag/v0.1.0) for downloads, checksum verification, and safety information.
