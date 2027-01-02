# Changelog

Notable changes to Relift are recorded here.

## [Unreleased]

### Added

- **Terminal UI (`relift tui`)**: Complete rewrite of the interactive terminal interface with a safety-first state machine matching the CLI. Features explicit scan mode selection (quick/deep/fragmented), candidate marking (Space/`a`), mandatory dry-run plan review before recovery, typed `RECOVER` confirmation, single-worker guard, core cancellation flag, polled event loop (progress without keypresses), and proper terminal restoration. Raw devices require `--allow-raw-device`; destination separation validated before writes. 11 state/key unit tests plus a non-TTY CLI contract test cover consent gates, typed confirmation, single-worker guard, cancellation, pagination, menu selection, and mode explicitness.
- **ddrescue fill-mode parity (`relift fill`)**: Marks bad/untried mapfile ranges in a copy of an acquired image using a cyclic pattern (default `BAD-SECTOR_`) that restarts at each run. Input image never modified; output is create-new with destination separation enforced; mapfile must cover image exactly. Dry-run mode reports planned fills without creating output. 8 unit tests cover status selection, pattern restart, dry-run, refusal of existing output, map validation, and raw-device refusal.
- **Public validation scorecard publisher (`scripts/validation/scorecard.py`)**: Aggregates `relift-realfs-v3` bakeoff reports into a Markdown scorecard (`docs/VALIDATION/SCORECARD.md`), append-only JSONL history (`docs/VALIDATION/scorecard-history.jsonl`), and machine-readable JSON summary. Honesty rules: only complete matrices in headlines, failed runs shown as failures, counts with denominators, no winner language. CI workflow step publishes scorecard after each recovery-lab run. 9 unit tests passing.
- **Recovery-lab CI integration**: The `recovery-lab.yml` workflow now publishes the running scorecard as an artifact after each run.
- **NTFS damaged-boot-sector recovery**: When an NTFS volume's primary boot sector (offset 0) is damaged or unreadable, `relift scan`/`probe` now recover the volume geometry from the backup boot sector in the volume's last sector. The backup location is found by trial over the standard sector sizes (512/1024/2048/4096), and every candidate is held to the same strict BPB validation and must self-report the sector size that located it; a healthy primary is never affected, and a damaged primary with no valid backup still fails closed. Four unit tests cover backup recovery, fail-closed, larger-sector-size location, and the healthy-primary no-op.
- **Fragmented reassembly for camera RAW, MOV, and RIFF (`scan --fragmented`)**: The fragment-graph reassembler now reconstructs fragmented TIFF-based RAW photos (DNG, CR2, NEF, ARW, ORF, PEF, RW2, 3FR, KDC — vendor-identified from the IFD0 `Make`/`DNGVersion` tags, with strip/tile extents as chaining evidence), QuickTime MOV (ISO-BMFF box chain gated on `moov`/`mdat` closure), and RIFF containers (AVI and WAV — declared-size chunk chain consumed exactly, odd payloads padded, required container chunk present). Each reconstruction re-validates the assembled bytes through the format's own structure and is labeled `likely`, never `verified`; ambiguity, truncation, or an unidentifiable vendor fails closed. Together with the existing graph formats this brings fragment-graph reassembly coverage to 20 fragment-graph formats (HEIC/AVIF, DOCX/XLSX/PPTX, 7z, MKV/WebM, MOV, AVI, WAV, and 9 RAW) on top of the conservative JPEG/PNG/ZIP/Ogg/GZIP/MP4/PDF reassemblers. Unit tests cover byte-exact two-fragment reconstruction, vendor misidentification rejection, and candidate conversion for every new evidence class.
- **BitLocker AES-CBC-with-diffuser decryption (0x8000/0x8001)**: Volumes encrypted with AES-CBC-with-diffuser can now be unlocked and decrypted read-only via `relift unlock` and `scan --unlock`. The implementation uses the FVEK data key for block decryption and the separate tweak key for position-derived IVs (sector index for the first block, absolute byte offset for subsequent blocks), matching the BitLocker specification. Wrong credentials and missing tweak keys fail closed. Five unit tests cover AES-128 and AES-256 roundtrips, sector-boundary reads, and missing-tweak-key rejection.
- **OLE compound-file stream-level extraction (`scan --carve`)**: Relift now looks inside OLE Compound File Binary Format containers (`.doc`, `.xls`, `.ppt`, `.ole`) carved during signature carving and extracts each named stream — `WordDocument`, `Workbook`, `PowerPoint Document`, `SummaryInformation`, and others — as its own recoverable candidate. The implementation parses the CFBF header, FAT sector chains, and directory, follows FAT chains to reassemble fragmented stream sectors, and re-validates each stream against the container structure. Each stream is labeled `likely` with the container offset as provenance. Malformed or inconsistent CFBFs fail closed and fall back to the generic container candidate. Eight unit tests cover header parsing, FAT chain following, multi-sector stream reconstruction, stream-name matching, and candidate conversion.
- **ext4 orphan-list recovery (`scan`)**: ext4 volumes with a damaged or missing directory can now have deleted inodes recovered via the orphan inode chain. The superblock's `s_last_orphan` field (offset 0x124) is read to find the head of the orphan list; each orphan inode's `i_dtime` field links to the next orphan. Orphan inodes are emitted as candidates named `orphan:<inode>` with `ConfidenceLabel::Partial`. Cycle detection and truncation guards prevent runaway searches. Five unit tests cover superblock parsing, multi-inode chain walking, empty orphan list, and cycle detection.

### Changed

- **Trunk build restored**: Declared the TUI's `ratatui`/`crossterm` dependencies, wired the global raw-consent flag into `cmd_tui`, adapted the TUI to current recovery-summary/session types, and replaced stale tests for the removed worker design. Piped/non-TTY `relift tui` now fails with automation guidance instead of entering raw mode.
- **Fragment-graph performance**: Header discovery now uses buffered signature anchors with chunk-boundary overlap instead of calling `find_header` at every byte. The previously stalled fragmented-scan tests complete in about 11 seconds for the seven focused cases.
- **7z fragmented reassembly**: Corrected the 7z next-header offset semantics, retained the complete physical prefix fragment, tracked consumed/expected chunk sizes, and validated assembled headers with the same raw-header CRC rule as the production 7z carver. The two-fragment benchmark case is byte-exact.
- **Quality gates**: Workspace formatting, Clippy with `-D warnings`, Rustdoc with `-D warnings`, the full Rust workspace test suite, and a Rust 1.95 CLI/all-targets check pass.
- **TUI re-enabled**: The experimental TUI is no longer disabled; it now implements the same safety model as the CLI with explicit consent gates and recovery confirmation.
- **Gap report updated**: TUI and fill command moved from "Interface gaps" to "Recently closed gaps".
- **MKV/WebM fragment reassembly fixed**: The MKV/WebM graph carver previously never terminated a fragment chain (it only ever returned "continue", so no reconstruction was ever emitted). It now reads the Segment's declared size to fix the file's exact logical end, chains free ranges overlapping the remaining segment body, and terminates at the segment end; unknown-size Segments (no provable end) fail closed. A latent EBML ID bit-masking bug in the shared size/ID decoder was also corrected. Fragmented MKV/WebM reconstruction is now byte-exact in tests.

### Documentation

- README updated with TUI and fill command examples.
- S-TIER_ROADMAP.md updated: TUI and fill command marked as DONE.
- GAP_REPORT.md updated with TUI and fill command in recently closed gaps.
- AGENTS.md corrected: VeraCrypt unlock is passphrase-only (the CLI rejects `--unlock-cred-type keyfile` for VeraCrypt); the earlier "passphrase/keyfile" claim was an overclaim. VeraCrypt keyfile support remains a known gap.
- **Claims reconciled with current code**: HFS+ and APFS are documented as
  fixture-validated and enabled for normal metadata recovery; Btrfs, XFS, ReFS,
  F2FS, ZFS, ReiserFS, ISO 9660, and UDF remain quarantined; LVM2
  linear/striped detect/assemble/scan and MD RAID linear/0/1/4/5/6/10-near
  detect/assemble/image are documented as implemented read-only; carving is
  validator-gated by default with opt-in `--keep-corrupted`; VeraCrypt is
  password-only; APFS FileVault credential unlock is documented as not
  implemented and fail-closed across README, AGENTS.md, llms.txt/llms-full.txt,
  website, and docs/src.
- **Windows Volume Shadow Copy inspection (`relift vss`, MCP `relift_vss`)**:
  read-only decoder for the VSS volume header at offset `0x1e00`, the linked
  catalog of snapshots, store block lists with forwarders/overlays, block-range
  lists, and current/previous unused-block bitmaps. `relift vss <source>` lists
  snapshots (GUIDs, creation times, machine names, store locations) and
  `--store N --out FILE` reconstructs one snapshot to a new image on a separate
  volume, refused when reconstruction metadata has any problem. The view is a
  `ReadOnlySource` so existing parsers can read it directly. 25 fixture unit
  tests; not yet validated against real Windows-created shadow copies.
- **PDF/ISO-32000 conservative fragment reassembly (`scan --fragmented`)**:
  fragmented PDFs are now reconstructed conservatively alongside JPEG, PNG,
  ZIP, Ogg, GZIP, and MP4 reassembly, and the primary PDF validator now verifies
  real cross-reference structure instead of token presence. A seed requires a
  `%PDF-d.d` header in a free range (the prefix runs from that header to the end
  of its range); the terminal fragment must contain `startxref` and `%%EOF`,
  and its referenced xref section is parsed either in the terminal fragment
  (classic `xref` table or FlateDecode cross-reference stream with
  None/PNG/TIFF predictor and direct `/Length`) or in the selected prefix. The
  assembled bytes must pass the primary validator: trailer `/Size`, `/Prev` and
  `/XRefStm` chains, and every in-use `N G obj` header offset resolve inside
  the assembled length, and the last valid revision must end at the
  reconstructed tail (trailing CR/LF only). Complete contiguous files, zero or
  multiple valid chains, cuts between `startxref` and `%%EOF`, corrupt or
  inconsistent xref data, unsupported filters, and search-budget exhaustion
  fail closed. Reconstructions are labeled `likely` (never `verified`) with
  segment provenance and `PdfXrefSequence` evidence. The independent fragment
  corpus now has 24 cases / 26 expected files (eight PDF cases were added:
  contiguous, non-aligned, sequential two- and three-fragment,
  incremental-update two-fragment, missing-fragment, duplicate-content decoy,
  and braided two-file) and scores 22 exact, 0 partial, 4 missed, 2 duplicates,
  and 4 unexpected outputs from 28 candidates under `--jobs 1` and `--jobs 2`
  with manifest SHA-256
  `D2ACC54FD28420CCE3308BB33F35EA06526224854D103D1053C8460E16A4774F`. Unit
  tests cover classic/xref-stream validation, `/Prev` chains, predictor modes,
  mismatched `/Columns`, shifted offsets, bogus headers, trailing junk,
  appended duplicate copies, mid-content/three-fragment/xref-split/xref-stream
  reassembly, contiguous rejection, duplicate tails, corrupted tails, decoys
  and trailing bytes, size/order limits, seed scanning, and a free-range FAT32
  integration test; the braided PDF pair is recovered byte-exactly because
  each file's distinct xref offsets and object headers disambiguate the two
  chains, while the missing-fragment case fails closed.

- **MP4/ISO-BMFF box-sequence fragment reassembly (`scan --fragmented`)**:
  fragmented MP4/MOV/M4A files are now reconstructed conservatively alongside
  JPEG, PNG, ZIP, Ogg, and GZIP reassembly. A seed requires a complete `ftyp`
  box in the header's free range; a bounded backtracking search then continues
  the top-level ISO-BMFF box walk across a unique chain of later free ranges
  (box headers may be split across joins). Every box must declare a valid size,
  the chain must close `mdat` exactly, and it must end at a top-level box
  boundary after `ftyp`, `mdat`, and `moov` (or `moof`) have all closed. When a
  `moov` was seen, its sample tables are cross-checked: every `stco`/`co64`
  chunk offset must land inside an assembled `mdat` payload and the declared
  `stsz` sample bytes must fit the `mdat` payloads (multi-`mdat` files keep
  searching until their offsets are covered). The assembled bytes must
  re-validate through the primary MP4 validator. Complete contiguous files,
  zero or multiple complete chains, cuts inside the `ftyp` anchor, corrupt or
  ambiguous box chains, inconsistent sample tables, and search-budget
  exhaustion fail closed. Trailing padding boxes after the logical end are
  dropped. Reconstructions are labeled `likely` (never `verified`) with segment
  provenance and `Mp4BoxSequence` evidence. A free-range-confined box-chain
  leaf probe (`mp4_complete_in_range`) additionally recovers a complete
  contiguous MP4 followed by non-box trailing data inside the same free range —
  which the strict primary validator rejects because its window-wide box walk
  cannot bound the file — as a `verified` single-fragment `ExactContiguous`
  candidate; the primary MP4 validator is deliberately left strict so it can
  never emit a fragmented file as a wrong contiguous candidate (box size
  arithmetic alone cannot tell a real continuation from gap bytes a declared
  `mdat` spans). The independent fragment corpus then had sixteen cases / 17
  expected files (four MP4 cases were added) and scored 14 exact, 0 partial, 3
  missed, 1 duplicate, and 4 unexpected outputs from 19 candidates under
  `--jobs 1` and `--jobs 2` with manifest SHA-256
  `A7C2B1796CD6EDECC43944A050FCD92CA0FFE400F5E8CCECAECF725504A3EF02`. Unit
  tests cover mid-`mdat`, inside-`moov`, and split-box-header cuts in both
  faststart and camera layouts, the PhotoRec-documented GoPro/DJI split
  header-and-mdat case, three-fragment chains, contiguous rejection, the
  contiguous-with-trailing-data leaf probe, truncated-file rejection,
  missing/ambiguous/zero-filled continuations, corrupted `stco` offsets, and
  `ftyp`-internal cuts; a FAT32 scan integration test and benchmark exactness
  tests cover the wiring.

- **GZIP streaming-deflate / CRC-32 / ISIZE fragment reassembly
  (`scan --fragmented`)**: fragmented gzip members are now reconstructed
  conservatively alongside JPEG, PNG, ZIP, and Ogg reassembly. A seed requires
  the `1F 8B 08` magic/method bytes and a complete gzip header (including any
  optional fields) in the header's free range; a bounded backtracking search
  then continues a cloned raw-deflate inflater state across a unique chain of
  later free ranges until the final deflate block, and verifies the trailing
  8-byte CRC-32/ISIZE against the decoded output (the trailer may itself be
  split across range bounds). The assembled bytes must re-validate through the
  primary gzip validator. Complete contiguous members (already emitted by the
  primary carver), cuts inside the gzip header, corrupt streams or trailer
  fields, truncation, competing complete chains, decoded output above 64 MiB,
  and a 256 MiB search/work budget exhaustion produce no output. Reconstructed
  members are labeled `likely` (never `verified`) with segment provenance and
  `GzipStreamCrcIsize` evidence. The independent fragment corpus now has twelve
  cases / 13 expected files (a two-fragment gzip case was added) and scores 10
  exact, 0 partial, 3 missed, 1 duplicate, and 4 unexpected outputs from 15
  candidates under `--jobs 1` and `--jobs 2` with manifest SHA-256
  `924EC7E10AA6C73D78FC9FCFCE1C222E45975C9D27942BC76891B66E60669AE2`.
  Unit tests cover mid-stream, header-boundary, and trailer cuts, optional
  header fields, trailing garbage after the trailer, corrupt CRC/ISIZE/deflate
  streams, truncation, ambiguity, contiguous/unsorted/zero-budget ranges, and
  candidate conversion; a FAT32 scan integration test and a benchmark exactness
  test cover the wiring.

- **Ogg page-CRC / serial-sequence fragment reassembly (`scan --fragmented`)**:
  fragmented Ogg streams are now reconstructed conservatively alongside JPEG,
  PNG, and ZIP reassembly. A seed requires `OggS` in its free range and a
  complete, CRC-verified BOS page; a bounded backtracking search then finds a
  unique chain of later free ranges whose pages keep one serial number, advance
  the page sequence by one, and verify each stored Ogg page CRC-32 (including a
  page cut at a fragment boundary, which must be completed within the next
  range) until an EOS page. The assembled bytes must re-validate through the
  primary Ogg validator. Zero or multiple complete chains, corrupt CRC/serial/
  sequence continuations, missing EOS, cuts inside fixed 27-byte page headers
  or lacing tables, pages spanning more than one boundary, and budget exhaustion
  produce no output. Reconstructed streams are labeled `likely` (never
  `verified`) with segment provenance and `OggPageCrcSequence` evidence. At
  that point the independent fragment corpus had eleven cases / 12 expected
  files (a two-fragment Ogg case was added) and scored 9 exact, 0 partial,
  3 missed, 1 duplicate, and 4 unexpected outputs from 14 candidates under
  `--jobs 1` and `--jobs 2` with manifest SHA-256
  `50E146941896DA40E0AAD5625FE9D2FE7FE4B12834D9B876991F926F4C29A576`.
  Unit tests cover page-boundary, mid-page, and mid-CRC cuts, trailing garbage
  after EOS, corrupt CRC/serial/sequence continuations, missing EOS,
  header/lacing/multi-boundary cuts, ambiguity, unsorted/zero-budget ranges,
  and candidate conversion; a FAT32 scan integration test and a benchmark
  exactness test cover the wiring.

- **ZIP entry-CRC / central-directory fragment reassembly (`scan --fragmented`)**:
  fragmented ZIP archives are now reconstructed conservatively alongside JPEG
  and PNG reassembly. A seed requires a local file header in its free range; a
  bounded backtracking search then finds a unique chain of later free ranges
  completing local entries, central-directory records, and EOCD (stored and
  deflate entries only; encryption, data descriptors, unsupported flags,
  methods, and ZIP64 placeholders fail closed). Every local entry must
  decompress/stored-match its declared size and CRC-32 within a 64 MiB total
  verification cap, central-directory records must agree with local entries,
  EOCD offsets must be relative to the assembled stream start, and the
  assembled bytes must re-validate through the primary ZIP validator. Zero or
  multiple complete chains, corrupt/missing continuations, cuts inside fixed
  headers, records spanning more than one boundary, and budget exhaustion
  produce no output. Reconstructed archives are labeled `likely` (never
  `verified`) with segment provenance and `ZipCrcSequence` evidence. At that
  point the independent fragment corpus had ten cases / 11 expected files (a
  two-fragment stored ZIP case was added) and scored 8 exact, 0 partial,
  3 missed, 1 duplicate, and 4 unexpected outputs from 13 candidates under
  `--jobs 1` and `--jobs 2` with manifest SHA-256
  `089E6D95B672700C0FFF3D65198CFEDEB182BFDB9888151E89EE7DFBC665F6E8`.
  Unit tests cover mid-data, deflate, central-directory, multi-entry
  record/comment cuts, corrupt CRCs, unsupported flags, central/local
  mismatches, ambiguity, unsorted ranges, and budget limits; a FAT32 scan
  integration test and a benchmark exactness test cover the wiring.

- **PNG chunk-CRC-32 fragment reassembly (`scan --fragmented`)**: fragmented
  PNGs are now reconstructed conservatively alongside JPEG restart-marker
  reassembly. A seed requires the PNG signature and a complete, CRC-verified
  IHDR in its free range; a bounded backtracking search then finds a unique
  chain of later free ranges where every complete chunk verifies its stored
  CRC-32 and any chunk cut at a fragment boundary verifies its CRC-32 across
  the join, ending at a zero-length IEND. The assembled stream must re-validate
  through the primary PNG validator. Zero or multiple complete chains,
  corrupt/missing continuations, cuts inside chunk headers, chunks spanning
  more than one boundary, and budget exhaustion fail closed with no output.
  Reconstructed PNGs are labeled `likely` (never `verified`) with segment
  provenance and `ChunkCrcSequence` evidence. At that point the independent
  nine-case fragment corpus over 10 expected files scored 7 exact (up from
  6; sequential two-fragment PNG was byte-exact under `--jobs 1` and
  `--jobs 2`), with 12 candidates and unchanged fail-closed braided/missing
  cases. Unit, FAT32 scan-integration, and adversarial tests cover mid-chunk
  and chunk-boundary cuts, join CRC rejection, trailing data, ambiguity,
  unsorted ranges, and budget limits.

- **NTFS backup boot-sector diagnostics and repair planning
  (`relift fs-check`)**: `fs-check` now compares the NTFS last-sector backup
  boot sector with the primary's OEM/0x55AA signature, BPB geometry,
  `$MFT`/`$MFTMirr` locations, and volume serial, alongside the existing
  `$MFTMirr` check. `fs-check --repair-plan` adds an NTFS trial over the same
  standard sector sizes used for FAT32/exFAT, reading the volume's last sector
  and requiring the candidate to declare exactly the opened volume with
  in-bounds metadata LCNs before proposing a SHA-256-hashed byte-copy restore.
  Intact NTFS primaries and stale, malformed, wrong-size, or overlapping
  candidates fail closed with explanatory warnings. The deterministic NTFS
  test fixture now writes its last-sector backup copy. Ten NTFS unit tests now
  cover intact comparison, damaged/stale backup rejection, exact-geometry
  enforcement, wrong-sector-size refusal, tiny-volume overlap refusal, and
  verified patch-bundle export. Real damaged-media conformance remains pending;
  NTFS boot-sector *rebuild* from `$MFTMirr` is still a separate follow-up.

- **Post-recovery read-back manifest (`relift recover --readback-manifest PATH`)**:
  a new `relift-core::readback` module re-reads every written recovery output
  from disk in a fresh pass, hashes it, and compares size and SHA-256 against
  what the recovery run recorded. The JSON manifest records the session, source
  identity, destination, per-file read-back results, and an `all_matched`
  verdict, closing the read-back half of the chain-of-custody work plan
  (roadmap P1-9). The manifest is written through the same destination-separation
  and create-new rules as every other output (never overwrites, never on the
  evidence volume) and is reported in the recovery summary (`readback_manifest`
  field, JSON) and console output. Partial and zero-filled outputs are reported
  honestly and are never counted as matched; a matching hash proves only that
  the destination copy equals the bytes Relift wrote, never identity with an
  unknown original. Nine unit tests cover matched/tampered/truncated/deleted
  outputs, partial honesty, failed/planned exclusion, create-new semantics, and
  serialization round-trip.

- **Metadata-derived naming for carved files
  (`relift recover --name-from-metadata`)**: a new `relift-core::metadata_naming`
  module renews opaque `carved_<offset>` names from titles embedded in the file
  bytes — Office `dc:title` (via the existing `docmeta` parser, OOXML/ODF/legacy
  OLE), MP3 ID3v2 `TIT2` (a new compact parser handling ID3v2.2/2.3/2.4 and the
  ISO-8859-1 / UTF-16-with-BOM / UTF-16BE / UTF-8 text encodings), and PDF
  `/Title` (a conservative extractor that resolves the trailer `/Info N G R`
  reference and reads `/Title` only from within that object, so bookmark titles
  are never mistaken for the document title; literal, hex, octal-escaped, and
  UTF-16 strings decode, and anything ambiguous yields no name rather than a
  guess), and JPEG photos (EXIF carries no title, so the capture timestamp names
  them — `2024-06-15_14-30-22.jpg` — via the existing `exif` parser, which is far
  more useful and sortable than the carved offset), plus FLAC and Ogg-Vorbis
  `TITLE` from Vorbis Comments and PNG `Title`/`Description` from `tEXt`,
  `iTXt`, and `zTXt` chunks (bounded inflate, fail-closed on corrupt or
  truncated input). The rename is opt-in, applies
  only to *carved* outputs (metadata-recovered files keep their real name),
  sanitizes titles into safe filename stems (hostile characters, control
  characters, reserved device names, and length are handled), never overwrites
  (collisions get a `-1`, `-2`, ... suffix), and skips files over 8 MiB. It runs
  before the read-back manifest so the manifest records the final paths.
  Forty-seven unit tests cover sanitization, ID3 frame parsing across encodings
  and versions, PDF title extraction (literal/hex/UTF-16/octal,
  Info-over-bookmark precedence, and no-Info rejection), JPEG EXIF capture-date
  naming (plus malformed-EXIF rejection), FLAC/Ogg Vorbis-comment and PNG text
  title extraction, Office title extraction from a hand-built minimal docx,
  rename/no-overwrite/suffix, and oversized-file skipping.

- **LVM2 assembly zero-fill is now observable**: `LvSource::zero_filled()` latches
  whenever a read serves synthesized zero bytes for a coverage gap between
  segments, a segment referencing a missing PV, or a short/empty member read.
  `relift lvm assemble/scan` emits a stderr warning when the latch fired (the
  JSON stdout stays valid), so assembled LV data with unbacked holes can never be
  mistaken for fully sourced evidence. Five new `lvm2` unit tests cover linear
  PV-offset mapping, gap detection, missing-PV detection, short-read detection,
  and fewer-sources-than-PVs rejection; LVM2 linear/striped assembly/scanning
  is implemented at the CLI with destination safety against PV member images
  (mirror/thin/clustered LVM remain quarantined).

### Fixed

- **APFS malformed-image timeout**: APFS container scanning now bounds its
  block walk by the bytes actually present in the volume instead of the
  untrusted `total_blocks` header field, fixing a fuzz timeout on a short NXSB
  image claiming an astronomical block count. Added a regression test.
- **CI coverage artifact and benchmark smoke args**: upload the `cobertura.xml`
  file that `cargo tarpaulin` 0.38.1 actually emits, build the `relift` CLI
  alongside `relift-benchmark`, and pass the current `simple` scenario name so
  the benchmark smoke test exercises both binaries.
- **v1.1.0 release gate restored**: fixed the workspace compile, Clippy, and
  test failures that blocked CI and the release workflow — fragmented JPEG
  reassembly now re-validates the assembled bytes through the primary JPEG
  validator and its brute-force tests split fixtures across free ranges; the
  benchmark fragmented fixture passes the JPEG argument; APFS FileVault
  credential unlock claims were removed after the non-functional stub was
  reduced to an explicit fail-closed path; and MCP/docs schema drift was
  corrected.
- **`scan --unlock veracrypt` credential routing**: scan now maps the supplied
  password to the VeraCrypt credential instead of misrouting it as a BitLocker
  password; behavior is covered by a CLI unit test.
- **CI and local test time**: `veracrypt::tests::unlock_veracrypt_rejects_wrong_password`
  ran the full production KDF sweep (five 500,000-iteration PBKDF2 variants plus
  416 MiB Argon2id) in an unoptimized debug test. That single test took
  38-110 minutes on CI runners and tripped tarpaulin's 60-second per-test
  response timeout. Header KDF cost is now an internal `KdfCost` parameter:
  production unlocks keep the exact VeraCrypt defaults (asserted by a dedicated
  test), while tests encrypt a real V2-normal header and verify both acceptance
  of the correct password and rejection of wrong passwords and non-VeraCrypt
  data using a fast KDF. The full `relift-core` suite now finishes in well under
  a minute (~25 seconds locally) instead of 40+ minutes.

### Changed

- **Removed dead encryption drafts**: deleted the orphaned
  `crates/relift-core/src/encryption/` directory (~2,205 lines of stale
  `luks.rs`, `bitlocker.rs`, `veracrypt.rs`, and an abandoned `apfs_fv.rs`) that
  was never compiled — `lib.rs` resolves those modules to the larger live
  root-level files and nothing referenced `encryption::<submodule>`. No behavior
  change; the full test suite passes unchanged.

- **CI coverage and caching**: added `Swatinem/rust-cache` to the test matrix,
  raised tarpaulin's per-test response timeout to 300 seconds, and restored the
  coverage job as a required check now that the suite completes well within
  budget. Reduced the test job timeout from 180 to 60 minutes to match measured
  runtimes.

## [1.1.0] - 2026-12-27

### Fixed

- **Clippy `large_enum_variant` on current stable**: `veracrypt::CipherImpl`
  now boxes its cipher payloads, keeping the enum pointer-sized under
  `clippy -D warnings` on rustc/clippy 1.100 (the pre-existing lint blocked
  the workspace quality gate). Behavior-neutral; cipher test vectors unchanged.

### Added

- **NTFS "extra found" pass (`relift scan --ntfs-extra-found`, config
  `scan.ntfs_extra_found`, MCP `relift_scan.ntfs_extra_found`, GUI toggle)**:
  after the live $MFT scan, an opt-in volume-wide pass recovers FILE records
  that survive *outside* the $MFT extents — moved, extended, or partially
  overwritten tables — the technique professional recovery suites (R-Studio,
  DMDE) use. Every hit must pass the live scan's structural validation
  (update-sequence fixup, bounds-checked attribute chain, `$FILE_NAME`); the
  live $MFT extents, the first metadata records at the MFT LCN, and the
  `$MFTMirr` area are excluded, orphan copies deduplicate by (name, sequence,
  size), and emitted candidates are `partial` with `mft-extra:<absolute offset>`
  record ids. The volume is streamed in 4 MiB chunks with a 3-byte overlap so a
  record straddling a chunk boundary is found exactly once. Validated by five
  unit tests (orphan emission, false-positive rejection, dedup, undamaged-volume
  baseline, chunk-boundary straddle) plus a CLI end-to-end run and a 119 GB
  physical NTFS run that emitted zero false positives.
- **ext4magic-style jbd2 journal time window (`--journal-after` /
  `--journal-before`, config `scan.journal_after`/`journal_before`, MCP, GUI)**:
  opt-in epoch-second bounds on which journaled inode-table copies may rebuild a
  deleted inode's size/extent map. Copies whose inode ctime is after
  `--journal-before` are rejected, and the newest-first search stops at a
  journaled deletion older than `--journal-after` (ext4magic's c_time > BEFORE
  and d_time < AFTER rules), which skips inode-reuse cycles from before the
  window. Active windows are disclosed in the journal-scan summary warnings and
  each rebuild's provenance note, and the bounds are recorded in session options
  so resume reproduces the same selection. No default window, so the historical
  newest-copy-first behaviour is unchanged; directory-name recovery is not
  time-filtered (journal transactions carry no timestamps). Three fixture tests
  including a two-transaction stop-rule case.
- **FAT allocation-table awareness (`--fat-table fat1|fat2|both`, config
  `scan.fat_table`, MCP, GUI)**: the FAT scan compares the two allocation-table
  copies and warns with the differing-byte count when they disagree — a healthy
  volume writes both identically, so divergence is a stale or partially
  corrupted allocation-table signal surfaced rather than hidden. `--fat-table`
  forces a single copy for damaged or stale tables; the default `both`
  preserves the historical FAT1-primary / FAT2-fallback behaviour exactly. Two
  fixture tests (disagreement warning, forced-Fat1 ignores the secondary copy).
- **Desktop GUI parity for the new passes**: the advanced scan options expose the
  NTFS "extra found" toggle, the jbd2 journal time window (`after`/`before` epoch
  seconds with validation), and the FAT table selector, wired through the Tauri
  command layer and the session resume payload.
- **Boot-sector repair planning (`relift fs-check --repair-plan`)**: a read-only
  proposal to restore a destroyed FAT32/exFAT primary boot sector from its
  validated redundant copy — the safe, reviewable equivalent of TestDisk's
  in-place "recover boot sector from backup". Because a destroyed primary's BPB
  (which declares the sector size and backup location) is unreadable, the
  planner recovers geometry by trial: for each standard sector size
  (512–4096) it reads the standard backup location (FAT32 sector 6, exFAT
  sector 12) and accepts it only when the existing strict validators
  (`check_fat32_boot_at` / `check_exfat_boot_region`) confirm it, with a
  consistency guard that the backup's own BPB/SectorShift agrees with the trial
  size. Each proposed action carries target/source offsets, length, and the
  SHA-256 of the exact backup bytes; nothing is ever written to the source. An
  intact primary, a missing backup, or a non-FAT32/exFAT filesystem yields an
  empty plan with an explanatory warning. `--out-dir DIR` exports the plan's
  proposed bytes as SHA-256-verified patch files plus `manifest.json` into a
  new or empty directory on a separate volume (create-new; the source is never
  modified), mirroring the partition-repair bundle. Seven synthetic unit tests
  plus end-to-end CLI checks (human + `--json`, bundle export to a separate
  volume) on damaged FAT32/exFAT images and the real physical NTFS drive. FAT32
  FSInfo restoration, NTFS boot-sector rebuild, and FAT12/16 are documented
  follow-ups.
- **PDF evidence reports (`relift report --format pdf`, MCP `relift_report`
  `format: "pdf"`, GUI PDF export)**: a print-ready, self-contained evidence
  description with title, session/source metadata, filesystem summary,
  warnings, and a paginated candidate table with repeating headers and
  "Page N of M" footers. Implemented as a dependency-free PDF 1.4 writer
  (`crates/relift-core/src/report_pdf.rs`): base-14 Helvetica/Helvetica-Bold
  with WinAnsi encoding (no font embedding), zlib-compressed page streams
  (`/FlateDecode`), byte-exact cross-reference table. Non-WinAnsi text (for
  example CJK file names) renders as `?` in the PDF — JSON/HTML/CSV remain the
  authoritative Unicode records. Written create-new through the same
  destination-safety checks as every other report. Validated by structural
  unit tests (xref offsets, pagination, truncation, stream round-trip) and by
  independent parsing with PyPDF2.
- **Streaming Windows-artifact scans**: `relift win-artifacts` (and the MCP
  `relift_winartifacts` tool) now read the source in bounded 16 MiB windows
  with 128 KiB overlap instead of buffering the whole window in memory, so
  full multi-terabyte disk images scan with constant memory. Records
  straddling a window boundary are picked up by the overlapping window, and
  a consumed-offset watermark prevents double-emitting records visible in two
  windows. Two new tests cover boundary straddling for both the `$I`
  recycle-bin and `$UsnJrnl:$J` scanners.
- **ext3/ext4 journal directory-name recovery**: deleted ext3/ext4 files lose
  both their extent trees and their directory entries on deletion. The jbd2
  journal scan now also indexes journaled copies of *directory* data blocks
  (strict record-chain validation, 65,536-block / 1,000,000-entry caps), so a
  deleted inode whose live entry was cleared gets its original name back, with
  the parent path attributed through the live directory walk. Name hits are
  file-type checked against the live inode, capped, reported as `likely` with
  transaction provenance in `confidence.reasons` and `validation`, and never
  `verified`. New `ext4_journal_dir_image` testkit fixture plus two
  end-to-end byte-comparison tests and three unit tests; existing journal
  inode-table recovery is unchanged.
- **Photo forensics (`relift photo-forensics`, MCP `relift_photo_forensics`)**:
  bounded read-only JPEG/PNG analysis covering Error Level Analysis (with an
  optional ELA heatmap PNG written only to a separate destination), LSB
  chi-square embedding heuristic, EXIF IFD1 thumbnail comparison against the
  downscaled main image, JPEG quantization-table quality estimate and
  non-standard-table detection, Benford first-digit DCT deviation as a
  double-compression hint, and trailing-data detection with entropy, printable
  ratio, and a signature sniff. Findings are labeled heuristics; 8 unit tests.
- **Content deduplication (`relift dedup`, MCP `relift_dedup`)**: SHA-256
  duplicate grouping over files and directories with a size prefilter and a
  bounded file cap, deterministic kept-copy selection, JSON manifest output,
  and optional `--move-duplicates` that moves extra copies outside the scanned
  roots without overwriting existing files. MCP exposes a read-only report.
- **Format-aware known-content search**: `relift find SOURCE --format jpg
  --format pdf` (and MCP `relift_find` with `formats`) uses the carving
  signature registry and structural validators to locate approved files in a
  selected source window, returning offsets, sizes, and confidence.
- **Guided desktop imaging**: the GUI now supports standard create-new and
  checkpoint-resume imaging with immutable plan review, separate raw-device and
  destination confirmation, progress/cancel, SHA-256 verification, and explicit
  manifest/bad-byte results. Staged rescue and priority-domain acquisition remain
  available in the CLI.
- **Native priority-domain rescue**: `image --rescue --domain-mapfile` consumes
  Relift/GNU ddrescue domain maps without an external engine. Raw identity
  sampling and all acquisition/retry phases stay within selected `+` ranges;
  excluded output remains zero-filled and unknown with selected/excluded byte
  accounting. Strict source-size and empty-domain checks fail before output.
- **Rescue direction, slow-read, and bad-range controls**: `image --rescue` and
  `rescue-run` now expose `--reverse` (walk each phase from the end of the
  source), `--read-timeout <SECONDS>` (defer slower copy-phase reads to sweep;
  default 30, `0` disables), and `--max-bad-blocks <N>` (stop after a durable
  checkpoint once a phase exceeds N unfinished/bad ranges). Blocking OS reads are
  timed after returning, not cancelled mid-call. Core tests cover reverse order,
  reverse domain exclusion, slow-read deferral, and resuming after a bad-range
  limit stop.
- **Bounded carving read cache**: deep carving now reuses source reads through a
  bounded 1 MiB read-through window instead of re-reading small validation
  ranges. On a 32 MiB random-image deep-scan microbenchmark the run fell from
  0.91 s to 0.63 s with byte-identical candidates; this is one synthetic
  microbenchmark, not a general throughput claim. Chunk scans bypass the cache.
- **Restart-marker fragmented JPEG recovery**: `scan --fragmented` can now
  reassemble a JPEG whose fragments live in separate free-space ranges when a
  continuous RST sequence and a DRI segment agree on the next fragment. A valid
  SOF is required, every plausible association is explored, and exactly one
  chain must reach a real EOI and re-validate as a complete JPEG. Competing
  complete chains, broken sequences, and missing EOI fail closed instead of
  choosing the earliest guess. Results are always labeled `likely`; bytes lost
  in gaps cannot be restored.
  Covered by byte-exact, adversarial, and independent braided-corpus tests.
- **Native rescue resume**: `relift image --rescue --resume` continues an
  existing native rescue image and map after validating exact source and image
  identity, complete map coverage, the saved domain, and committed good-byte
  digests. Existing `+` ranges are never reread. A restricted domain may resume
  with the same or broader domain, never a narrower one; foreign, legacy, torn,
  or incomplete maps fail closed. `--rescue-mapfile` remains create-new only.
- **Metadata-first rescue planning**: `relift rescue-plan SESSION --out-dir DIR`
  writes boot, NTFS metadata, candidate-data, and optional remainder domain maps
  plus a manifest with pairwise overlap and unique-byte accounting. It reads
  source metadata only and fails closed for non-NTFS or incomplete NTFS metadata
  layouts.
- **Ordered rescue execution**: `relift rescue-run PLAN --dest IMAGE` executes the
  four plan phases in one native image and map. Later phases reuse previously
  acquired good ranges without rereading them. The map checkpoint binds the exact
  plan bytes through an `operation_id`; `--resume` rejects changed plans, source
  mismatches, and foreign maps before modifying output, while generic
  `image --rescue --resume` refuses ordered-plan checkpoints.
- **Case journals**: `relift case init|note|tag|review|show|verify|export`
  records an append-only, SHA-256-linked history in the session. Appends use a
  session lock and durable sync; review decisions must name an existing
  candidate. The journal is tamper-evident, not a signature or certified chain
  of custody. Corrupt/tampered journals exit 1; a journal from another session
  exits 4. The desktop results screen exposes the same workflow through its
  **Case journal** panel with explicit initialization and export confirmation.
- **Session writer locking**: scans, scan resumes, and non-dry-run recovery
  take an exclusive advisory lock (`session.lock`) and reload `session.json`
  under it before writing. Concurrent writers fail closed instead of
  interleaving candidates, truncating an active resume, or mixing recovery
  logs; finishing or closing releases the lock. Read-only reports, listings,
  and dry-run recovery remain unlocked.
- **Per-volume encrypted-media reporting**: scan reports detected BitLocker or
  LUKS wrappers per volume with guidance and skips that volume's metadata and
  carving instead of treating ciphertext as an unknown filesystem. Other
  unencrypted volumes in the same source still scan.
- **Independent fragment benchmark**: `relift-benchmark fragments` materializes
  byte-built contiguous, non-aligned, sequential, braided, missing-fragment, and
  duplicate-decoy cases with real image/original hashes and physical extents.
  Reports retain every output's SHA-256, size, source runs, and
  exact/partial/duplicate/unexpected/unusable classification; partial output
  never receives exact credit.
- **Bounded MCP results and cancellation**: read-only MCP tools accept
  `cursor`/`page_size`, default to 100 records, cap at 1,000, and shrink pages to
  keep each response within 256 KiB. Scan, image, and writing recovery are
  exclusive and support request-ID cancellation; EOF cancels and joins workers.
- **Desktop priority-domain rescue**: the GUI can review a domain map's
  good/bad/unknown ranges and start a create-new native priority rescue with
  independent raw-device and destination confirmation, progress, and cancel.
  Native staged-rescue resume remains CLI-only.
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
- **Structural file repair**: `relift repair <FILE>` rebuilds damaged
  image/audio/video/PDF/ZIP containers without re-encoding payload bytes:
  JPEG end-of-image and marker-boundary truncation, PNG chunk CRC-32 and IEND,
  GIF block sub-stream and trailer, RIFF data/chunk size, ISO-BMFF trailing
  boxes, PDF %%EOF, and ZIP central directory rebuild from CRC-verified local
  headers. Read-only by default (dry run reports what would change); `--out-dir`
  writes the repaired copy to a destination proven separate from the evidence
  source. Covers the datarescue/RepairAnyFile/hexscope gap: Relift now repairs
  the containers that salvage alone could not make readable again.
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
  quarantined parsers cannot contribute candidates to a result labeled
  `relift`. A regression test verifies a Btrfs image scores zero candidates and
  any ground truth remains counted as missed instead of being silently dropped.
- **Honest packaging manifests**: the Nix expressions now build the checked-out
  source instead of carrying an unverified `PLACEHOLDER_SHA256`, and unused
  OpenSSL/CMake dependencies were removed. The Chocolatey description matches
  the support matrix (NTFS/FAT/exFAT/ext/HFS+/APFS metadata recovery; Btrfs/XFS
  and other secondary parsers quarantined) and the current 480 registered format
  identifiers.

- **FAT12/16 end-to-end fixtures**: deterministic FAT12 and FAT16 images with
  directory entries, LFN, cluster chains, first-character reconstruction, FAT2
  fallback evidence, deleted/live/orphan files, and fragmented files. Covered by
  `recovers_fat12_fixture_bytes` and `recovers_fat16_fixture_bytes` SHA-256
  byte-exact tests (`fat12_image`, `fat16_image` in `relift-testkit`).
- **ext2/3 end-to-end fixtures**: deterministic ext2 and ext3 images with
  128-byte inodes, direct + single-indirect block mapping, deleted/live/orphan
  files, and ext3 `HAS_JOURNAL` compat flag. Covered by SHA-256 byte-exact
  tests (`ext2_image`, `ext3_image` in `relift-testkit`).
- **ext4 inline data >60 bytes**: inline data longer than 60 bytes is recovered
  from the inode-body `system.data` xattr (first 60 bytes in `i_block`, tail in
  the xattr value). Validates magic `0xEA020000`, `extra_isize`, xattr entries,
  and rejects external xattr inodes fail-closed. Wired into read/map/candidate.
  Covered by `ext4_inline_image` fixture and unit tests.
- **Partition repair bundle export**: `relift partitions --repair-plan
  --out-dir DIR` exports proposed GPT header/entry patch bytes plus a SHA-256
  hashed `manifest.json` into a new or empty directory separate from the
  evidence source. Nothing is written to the source; bundles are never applied
  automatically. Core function: `export_partition_repair_bundle`.
- **fs-check breadth**: redundant boot-sector/superblock copies now also checked
  for ext2/3/4 backup superblocks (`sparse_super`/`sparse_super2`, UUID/geometry,
  metadata_csum CRC32C), Btrfs superblock mirrors, the HFS+ alternate volume
  header, bounded XFS per-AG superblocks, and APFS checkpoint NXSB copies — in
  addition to FAT32 backup boot + FSInfo, exFAT backup boot region, and NTFS
  `$MFTMirr`. Nothing is ever written to media.
- **MCP tool expansion**: `relift mcp` now exposes 35 tools (up from 22).
  New read-only tools: `relift_verify`, `relift_fs_check`, `relift_mapfile`,
  `relift_health`, `relift_evtx`, `relift_yara`, `relift_browser`,
  `relift_engines`. New write-capable tools: `relift_partitions_scan`
  (catalog/deep sub-sessions), `relift_partitions_repair` (confirm-gated bundle
  export), `relift_report` (confirm-gated report file), `relift_case`
  (confirm-gated mutations and export), and `relift_preview` (bounded 32 KiB).
  All source-opening tools gate raw devices behind `allow_raw_device`; auxiliary
  writes require `confirm: true`; pagination is advertised only on read-only
  tools.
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
  `scan` scans an assembled LV for deleted files into a session. `relift_lvm`
  MCP tool exists; LVM2 linear+striped assembly is destination-safe; mirror,
  thin provisioning, and clustered LVM remain quarantined.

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

- **Normal-scan quarantine is now real**: Btrfs, XFS, ZFS, F2FS, ReFS,
  ReiserFS, ISO 9660, and UDF no longer bypass the documented disabled parser
  boundary through `run_scan`, the public normal metadata dispatcher, or the
  benchmark (HFS+ and APFS were subsequently fixture-validated and enabled for
  normal recovery; see Unreleased). Positive-control fixtures prove the research
  parsers still work only when called explicitly. The broken TUI now fails
  closed rather than presenting unsafe workflows; LVM2 linear/striped
  detect/assemble/scan and MD RAID member-image detect/assemble/image are
  implemented read-only with destination separation (see Unreleased).
- **NTFS `$I30` evidence**: index `LAST` flags are no longer misread as deletion;
  live directories are examined for deleted-entry slack, INDX update-sequence
  fixups and header-relative bounds are enforced, and parent/sequence correlation
  is required. Slack results remain conservative metadata-only candidates.
- **NTFS multi-record reconstruction**: nonresident attributes merge by type,
  ID, name, and VCN with sequence/base-reference, gap, overlap, cycle, size, and
  physical-run checks. Split `$MFT` runlists and MFT-mapped `$Bitmap` reads are
  supported, with bounded nonresident `$ATTRIBUTE_LIST`; unsupported split lists
  and unreachable bootstrap extensions withhold affected streams explicitly.
- **Carving boundaries and allocation coverage**: adjusted markers such as MP4
  `ftyp`, TAR `ustar`, DICOM, MOBI, NIfTI, and UFS are retained across sequential
  and parallel chunk boundaries with absolute-start deduplication. Unallocated
  carving now requires bitmap coverage for every touched block, and header-only
  AIFF fragments no longer become verified complete files.
- **Backing-chain and differencing safety**: QCOW2 merges every ancestor volume
  identity, detects cycles/depth overflow, and refuses missing ancestors. VHDX
  and VDI differencing images that cannot supply parent bytes now fail closed
  instead of reading zeros. The chain-enumeration API really returns each QCOW2
  ancestor. Compressed EWF chunks verify their zlib Adler-32 trailers.
- **GPT, ext, and confidence consistency**: normal partition scans validate GPT
  header/entry CRCs and use a valid backup when available; extended MBR containers
  are not also scanned as children. Ext block bitmaps honor `first_data_block`,
  uninitialized inode groups are unknown rather than deleted, and all scanner
  confidence-label changes synchronize likelihood and assessment state.
- **Reporting and artifact correctness**: DFXML records cumulative logical
  offsets and clips extent slack, sparse holes remain unmapped, and compressed
  runs advance correctly. Shell Link fields use the real 76-byte header layout,
  preview input reads are bounded, and YARA-X multi-block scanning preserves
  boundary matches with global deduplicated caps.
- **GUI recovery integrity**: the primary results flow includes strict/partial
  mapfile controls in one immutable dry-run/write snapshot, standalone dry runs
  no longer lead to a no-op Start button, and the legacy unlinked recovery route
  was removed. Windows enumeration returns directly openable volume-device paths.
- **CLI and HTTP safety**: one global `--allow-raw-device` gate now runs before
  every raw source open, including recorded-session and external-engine paths.
  HTTP form queries receive strict bounded percent/UTF-8 decoding and every HEAD
  route/error returns headers without a body. MCP rejects unknown arguments and
  wrong types before dispatch, with exact docs/schema parity tests.
- **Resumable imaging**: an existing `--mapfile` can be reused with `--resume`
  only when its ranges exactly match the durable checkpoint; publication is
  anchored, revalidated, and atomic.
- **Release and CI security**: signing now precedes packaging and final hashing,
  certificates cannot enter release asset directories, final assets are published
  once after verification/attestation, and signing failures are not hidden.
  Retired status-file requirements no longer break repository checks, and static
  signing/publication regressions run in CI.
- **Benchmark execution evidence**: external tools now have enforced wall-clock
  deadlines, concurrent pipe draining, kill/reap and partial-output handling;
  timed-out outputs can be scored without being called successful. JSON, text,
  CSV, HTML, and raw-result reports publish atomically. The unused ddrescue option
  was removed instead of accepting a no-op benchmark configuration.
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
