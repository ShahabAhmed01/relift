# Changelog

Notable changes to Relift are recorded here.

## [Unreleased]

### Added

- **Bounded carving read cache**: deep carving now reuses source reads through a
  bounded 1 MiB read-through window instead of re-reading small validation
  ranges. On a 32 MiB random-image deep-scan microbenchmark the run fell from
  0.91 s to 0.63 s with byte-identical candidates; this is one synthetic
  microbenchmark, not a general throughput claim. Chunk scans bypass the cache.
- **Restart-marker fragmented JPEG recovery**: `scan --fragmented` can now
  reassemble a JPEG whose fragments live in separate free-space ranges when a
  continuous RST0-RST7 restart-marker sequence proves fragment order. A DRI
  segment and valid SOF are required, each free range is claimed at most once,
  a real EOI must terminate the stream, and the assembled bytes are re-validated
  as one complete JPEG. Results are always labeled `likely` (order is proven,
  but bytes lost in gaps cannot be restored); ambiguous or broken sequences fail
  closed. Covered by byte-exact and adversarial unit tests plus a FAT32
  integration test that injects a fragmented JPEG into free clusters.
- **Zero-content recovery warning**: when a complete recovered file consists
  entirely of zero bytes, the recovery record explains that the source may have
  been trimmed (TRIM) by the storage device or overwritten. This was prompted by
  a physical TRIM-enabled SSD test where metadata survived but deleted content
  was zeroed within seconds.
- **Mapfile-enforced recovery**: `relift recover --mapfile` strictly validates
  full-source ddrescue coverage, computes per-candidate good/bad/untried bytes,
  and blocks every read from non-rescued ranges. Affected files are skipped by
  default; `--allow-map-partial` explicitly preserves rescued bytes with
  zero-filled gaps while always reporting partial, unverified output. JSON
  includes `source_coverage` and `map_incomplete`, and MCP and desktop recovery
  expose the same gates. Raw recovery also validates actual device size and every
  identity-sample range before fingerprint content is read; wrong-sized or
  non-rescued samples fail closed instead of bypassing source verification.
- **Supply-chain hardening**: every GitHub Actions reference across CI, docs,
  recovery-lab, and release workflows is pinned to a full commit SHA, and CI tool
  installs pin `cargo-deny`, `cargo-fuzz`, and `cargo-tarpaulin` versions, and a
  repository guard (`scripts/check-workflow-pins.mjs`) fails CI if any remote
  action reference loses its full-SHA pin. Stale
  root-level mdBook HTML artifacts were removed so published claims come only
  from `docs/src`. Fuzz targets now run fully in memory instead of writing each
  input to disk, and CI fuzz duration defaults to five minutes per target with a
  `fuzz_seconds` override. Release workflows now request build-provenance
  attestations for every downloaded asset; the step has not yet run for a
  published release.
- **Consent-safe device discovery and diagnostics**: enumeration is now
  metadata-only, and default doctor performs no raw open or fingerprint. Exact
  raw probes require `allow_raw_device`; the GUI offers a manual raw-path flow
  with honest not-probed states. Unix raw-path tests also fix the non-Windows
  unused-import CI failure.
- **Clearer desktop scan choice**: quick metadata recovery and deep signature
  carving are now visible before scan start, with plain-language guidance on
  names, scan time, and the limits of carved results.
- **Photo review grid**: image candidates can be reviewed as bounded thumbnails
  six at a time, using read-only source previews with a 16 MiB per-image cap.
- **Priority rescue and safety consolidation**: `relift rescue-domain` exports
  filtered candidate extents and optional boot regions as a GNU ddrescue domain
  map, with source revalidation, sector alignment, overlap merging, and explicit
  uncovered-entry reporting. Normal metadata recovery is now limited to the
  reviewed FAT32/exFAT/NTFS/ext4 paths; secondary experimental parsers and
  unreliable virtual formats are quarantined pending real-format conformance.
- **Recovery safety and correctness**: GUI writes default to dry run and require
  separate confirmation bound to the reviewed request snapshot; raw-device
  consent precedes opening; session merge rejects different sources and rebuilds
  streamed output safely; recursive extraction uses anchored no-follow writes
  and verifies reused content; signature export can no longer truncate evidence.
- **Damaged-media and interoperability hardening**: ddrescue argument order,
  retries, domain maps, bounded map parsing/normalization, nonzero engine exits,
  malformed-import errors, degraded raw-device identity, and partial-status
  handling for incomplete images. `docs/research/LANDSCAPE_2026-12-07.md` adds a
  new primary-source competitor and licensing review.
- **Resumable bad-range imaging**: durable checkpoint maps now retain unreadable
  ranges across interruption, validate zero-filled sectors safely, restore
  partially applied retry patches, and retry them after resume. Existing
  schema-1 maps upgrade with an append-only marker.
- **Benchmark quarantine parity**: the fast in-process `relift` benchmark path
  now applies the same `metadata_supported` gate as production scans, so
  experimental parsers cannot contribute candidates to a result labeled
  `relift`. A regression test verifies an HFS+ image scores zero candidates and
  its ground truth remains counted as missed instead of being silently dropped.
- **Honest packaging manifests**: the Nix expressions now build the checked-out
  source instead of carrying an unverified `PLACEHOLDER_SHA256`, and unused
  OpenSSL/CMake dependencies were removed. The Chocolatey description now
  matches the support matrix (NTFS/FAT/exFAT/ext metadata recovery; HFS+/APFS
  parsers quarantined) and the current 480-format carving registry.

- **Portable recovery lists**: `relift list --selection-out FILE` exports the
  full filtered selection, and `relift recover --selection-file FILE` imports
  it. Imports are size-bounded and revalidate session ID, source identity,
  candidate existence, and per-file metadata; duplicate, stale, and wrong-source
  lists are refused. This supports editable/reviewable selection workflows
  without making a JSON file a recovery-safety bypass. The GUI also exports the
  current global/manual selection and imports it after the same validation.
- **GUI continuity and reporting**: cancelled, failed, or crashed scans can now
  resume from the shared durable volume checkpoint without leaving the desktop
  app. The results screen exports JSON, CSV, HTML, and DFXML reports through the
  same streaming, destination-validated engine as the CLI.
- **Stronger boot-sector diagnostics**: `fs-check` now validates all three FAT32
  FSInfo signatures at primary and backup locations, honors the BPB backup-boot
  sector, verifies exFAT main/backup 12-sector boot-region checksums, resolves
  NTFS `$MFTMirr` using actual cluster geometry, and checks its update-sequence
  fixup. GUI boot-sector checks now use the correct command envelope and enforce
  raw-device confirmation and strict volume/range selection.

- **S-tier evidence platform**: Windows artifact parsing (EVTX, `.lnk`,
  `$Recycle.Bin $I`, `$UsnJrnl`, prefetch, Amcache, registry hive headers),
  YARA DFIR scanning, a bounded file-preview engine (image thumbnails, text,
  PDF info, video/audio head, hex), best-effort browser URL string triage with
  absolute offsets (not schema-aware history/cookie/download recovery), a read-only local HTTP
  API (`relift serve`), and session merge/diff (`relift session-merge`,
  `relift session-diff`).
- **Expanded carving**: 480 registered format identifiers (some marker-only),
  custom declarative carvers, foremost-style signature DB import/export, and
  recursive container carving (ZIP/gzip/tar).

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

### Added (fs-check / boot-sector redundancy)

- `relift fs-check <SOURCE>`: Read-only inspection of every documented
  redundant boot-sector / superblock copy. Reports which copies are intact:
  FAT32 primary + backup boot sector (sector 6) + backup FSInfo (sector 7),
  exFAT primary + backup boot region (sector 12), and NTFS `$MFTMirr` (from
  the boot sector's declared LCN). Supports `--volume INDEX` for partitioned
  sources and `--offset`/`--length` for manual volumes. JSON output supported.
  Nothing is ever written to media. FAT32 FSInfo validation covers lead,
  structure, and trail signatures; exFAT validation covers the complete boot
  region checksum; NTFS mirror addressing uses bytes-per-sector ×
  sectors-per-cluster rather than assuming 512-byte clusters.

### Added (lost-partition deep scan)

- `relift partitions-scan --deep --session DIR`: Deep-scans each
  signature-found partition range into its own `{session}/lost-NN`
  sub-session, exactly like `relift scan --offset/--length`. With `--carve`
  each range is also carved; `--carve-format` restricts formats. Read-only:
  no partition table is ever written back to media.

### Added (extended artifact extraction)

- `relift artifacts --histogram --top N`: bulk_extractor-style histogram with
  per-kind unique/occurrence totals plus the N most frequent values globally.
- `relift artifacts --wordlist`: word frequency list over the same streamed
  strings (alphanumeric runs, optional lowercase folding).
- `relift artifacts --out-dir DIR`: writes `artifacts.json`, `histogram.txt`,
  and `wordlist.txt` for the requested sections.
- `relift artifacts` now extracts 18 indicator kinds: email, URL, domain,
  IPv4, MAC address, phone number, US SSN, IBAN, credit card, Bitcoin address,
  AWS/Google API keys, private keys, JWTs, cookies, USB VID:PID, base64
  blobs, and CVE IDs. Values are canonicalized (de-duplicated across casing and
  spacing); IBANs use mod-97 validation and SSNs reject reserved area/group/
  serial values.

### Added (SQLite WAL / journal carving)

- `relift sqlite --include-wal`: parse `<source>-wal`, verify the WAL header and
  frame checksums, and carve deleted rows from committed frames only (frames
  after the last commit are ignored). Records keep their table/column names and
  are marked `"source": "wal"`.
- `relift sqlite --include-journal`: parse `<source>-journal` headers and page
  records, verify each page checksum (zero means unverified, per the SQLite
  format), and carve the pre-transaction page images. Records are marked
  `"source": "journal"`.
- MCP `relift_sqlite` accepts `include_wal` and `include_journal`.

### Added (recovery-chance scoring extended)

- exFAT: deleted-file cluster-reuse assessment. Clusters whose FAT entries are
  now nonzero (reallocated) downgrade confidence to Partial with an explicit
  reason; clusters still marked free report "original content is likely intact
  but unprotected".
- ext2/3/4: deleted-file block-reuse assessment from the group block bitmaps.
  Blocks in the needed range that are marked allocated downgrade confidence to
  Partial with an explicit reason.

### Fixed

- **Windows raw-device unaligned reads**: recovery from a mounted volume or
  physical drive failed with `os error 87` whenever a file length was not a
  multiple of the device sector size, because unbuffered Windows volume handles
  reject unaligned offsets and lengths. Raw reads now read a sector-aligned
  window and copy out the exact requested bytes, with fast-path behavior for
  already-aligned ranges. Found by physical-device testing; a Windows regression
  test covers unaligned offsets, sector-boundary crossings, multi-chunk reads,
  and end-of-device reads.
- **Bit-packed allocation bitmap handling**: `scan --unallocated` interpreted
  each bitmap byte as one allocation unit, but the allocation bitmaps Relift
  reads are bit-packed LSB-first. Free runs also extended into the following
  allocated block instead of ending at its start. Both are fixed and covered by
  a regression test, so free-space carving no longer skips or includes the wrong
  blocks.
- Platform and lab reliability: Linux session directory synchronization now
  reopens the pinned capability directory through `/proc/self/fd` instead of
  calling `fsync` on an `O_PATH` descriptor; macOS raw-device identity uses the
  platform `dev_t`; CI fuzzing explicitly selects nightly, applies per-input
  timeouts, and uploads failure artifacts with optional seed replay; coverage
  installation no longer depends on a removed action. The OS-created lab now uses consistent
  corpus paths, a 4096-byte exFAT cluster size, and TSK's `-V` version flag.
  Fragmentation is now verified from non-contiguous payload bytes rather than
  `filefrag`, and fragmented setup writes a small first extent before a large
  separator allocation. TSK receives the known filesystem type (including
  explicit `fat32`), and external tool errors retain stderr. EWF segment
  discovery preserves extension case on case-sensitive hosts, and ReFS rejects
  oversized block-size shifts. Forced small-volume FAT32 layouts are recognized
  from BPB structure, CDR carving requires a valid CorelDRAW RIFF form and
  declared length, SGI carving checks complete geometry plus verbatim or
  per-scanline RLE payloads instead of its two-byte magic alone, M2TS requires
  eight packet headers with valid flags and distinct PIDs, and E01 requires a
  full EWF signature and Adler-checked section chain. XFS geometry uses checked
  multiplication and source-bounded allocation-group/block walks. PhotoRec is
  invoked with one canonical scripted command string. Deleted ext inodes whose
  size and extent tree were cleared now restore both from a usable jbd2 copy;
  without that evidence they are skipped as metadata-only instead of producing
  verified empty files, including in legacy sessions. Journal copies must match
  the live inode generation and any retained nonzero size; malformed newer maps
  fall back to older transactions. Null indirect pointers remain sparse holes
  rather than block zero, and invalid pointers no longer become zero-filled
  content. Authoritative empty files on other filesystems remain recoverable.
  The OS lab forces PhotoRec `partition_none`, bounds each run at 120 seconds
  with partial-output and engine-log capture, atomically saves evidence after
  every case, and supports targeted workflow-dispatch case selection. Both
  external-tool harnesses harvest PhotoRec's numeric output siblings instead of
  scoring an empty base directory, and per-case outputs are reclaimed after
  scoring unless `--keep` is set to prevent shared-tmpfs exhaustion.
- Report and recovery-list source safety checks now reopen E01 and virtual-disk
  sources through the container-aware decoder instead of treating every source
  as a raw file. A fixed-VHD regression verifies the decoded media identity.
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
