# Changelog

Notable changes to Relift are recorded here.

## [Unreleased]

### Added

- Carve-format selection: `relift scan --carve-format <FMT>` (repeatable),
  `relift formats` to list registered formats, config `scan.carve_formats`,
  MCP `relift_scan` `carve_formats`, and a GUI deep-scan format field. Unknown
  format names are rejected with the registered list. Format selection is
  recorded in the session and reused by `--resume`.
- Single-pass signature matching: all registered signatures are matched in one
  Aho-Corasick sweep per chunk (overlapping matches included) instead of one
  memmem pass per format. Hits sharing a start offset (ZIP/OOXML, RIFF
  subtypes, `ftyp` brands, OLE) are grouped and every matching validator runs;
  the candidate with the strongest evidence (score, then signature length)
  wins. DOCX/XLSX/PPTX are no longer masked by the generic ZIP handler, WebP
  and AVI are no longer emitted as `wav`, and HEIC/AVIF are no longer emitted
  as generic MP4. OOXML/iWork brand probes are capped at the first 16 MiB of
  an archive.
- Explicit AVI (RIFF/`AVI `) marker and validator requiring `LIST hdrl` with
  `avih` plus `movi`/`idx1`; the RIFF validator now accepts only WAVE
  (`fmt `+`data`). Registered carve identifiers: 153 -> 154.
- Mid-file recovery cancellation: the recovery copy loop checks the cancel
  flag between chunks and during zero-fill, leaving the partial file reported
  as partial (not failed). The GUI recovery Cancel button is now wired to the
  engine.

### Added (new commands)

- `relift lvm <detect|assemble|scan> --pv <PATH>... [--vg <NAME> --lv <NAME>]`:
  Discover and assemble Linux LVM2 volume groups and logical volumes read-only
  from physical volume images/devices. `detect` scans members for PV labels and
  reports VGs/LVs; `assemble` builds a virtual LV source and reports geometry;
  `scan` scans an assembled LV for deleted files into a session. MCP tool:
  `relift_lvm` (added to MCP server).

### Added (signature database)

- `relift scan --signature-db <PATH>`: Import a foremost-style signature
  database (.conf) and carve with its formats. Each file is parsed and compiled
  into custom carvers scanned in addition to registered formats. Invalid lines
  are reported as warnings without aborting the scan.
- `relift scan --signature-db-export <PATH>`: Export all registered carve
  formats as a foremost-style signature database (.conf) and exit without
  touching any source.

### Added (recovery-chance scoring)

- FAT: cluster-reuse assessment for deleted entries. The FAT chain is walked
  for each deleted file; clusters whose FAT entries are now nonzero (reallocated
  to another object) downgrade confidence to Partial with an explicit reason.
  Clusters still marked free report "original content is likely intact but
  unprotected".

### Added (new commands)

- `relift fuzzy <SOURCE>`: Compute or compare ssdeep/sdhash fuzzy hashes.
  Supports `--compare <DIGEST>` and `--against <FILE>` for matching against
  digest lists. MCP tool: `relift_fuzzy`.
- `relift sqlite <SOURCE>`: Carve deleted rows from SQLite databases by parsing
  b-tree pages, freeblocks, and the freelist. Table attribution is reconstructed
  by walking each table's b-tree so carved rows carry real column names.
  MCP tool: `relift_sqlite`.
- `relift salvage <SOURCE>`: Salvage ZIP entries whose local-header structure
  validates (CRC-32 checked). Supports `--dest`, `--zip` (stored-only repaired
  ZIP), and `--allow-bad-crc`. MCP tool: `relift_salvage`.
- `relift entropy <SOURCE>`: Streaming Shannon-entropy analysis with optional
  HTML SVG heatmap (`--html`) and compact text summary (`--summary`).
  MCP tool: `relift_entropy`.
- `relift win-artifacts <SOURCE>`: Carve Windows `$Recycle.Bin` `$I` files
  (v1 ANSI / v2 UTF-16LE) and `$UsnJrnl:$J` records (v2 / v3) with FILETIME
  to ISO-8601 conversion and reason-flag names.
  MCP tool: `relift_winartifacts`.

### Added (scan enhancements)

- Parallel signature carving: `relift scan --jobs N` splits the volume into
  contiguous ranges scanned in parallel, then merges results deterministically
  with global deduplication and candidate-limit enforcement. Config key:
  `scan.jobs`.
- Recursive/decompression carving: `relift scan --recursive-depth N` descends
  into ZIP, gzip, and tar containers up to N levels, extracting members to the
  session's `embedded/` directory. Config keys: `scan.recursive_depth`,
  `scan.embed_max_bytes`.

### Fixed

- GUI: scan, recovery, and imaging now run on `spawn_blocking` so the async
  command path is not blocked by disk I/O; a second concurrent scan/recovery
  is rejected instead of silently replacing its cancel flag; the cancel slot
  is released when the operation finishes; the redundant destination
  `create_dir_all` before recovery was removed (the core performs validated
  destination creation); the results page shows a working Cancel button while
  recovering and reports "Recovery Cancelled" / "Recovery Finished With Issues"
  instead of always "Recovery Complete".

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
