# Gap report

Documented gaps in Relift's current implementation. Each gap is honest,
deliberate, and tracked.

## Current safety consolidation (2026-12-07)

The [support matrix](support-matrix.md) is authoritative for normal support.
Following a source audit, normal metadata recovery is limited to FAT12/16/32,
exFAT, NTFS, and ext2/3/4. Dedicated deterministic end-to-end fixtures now exist
for FAT12/16 and ext2/3, and ext4 inline data (up to 60 bytes in `i_block`,
longer data via inode-body `system.data` xattr). HFS+, APFS, Btrfs, XFS, ReFS,
F2FS, ZFS, ReiserFS, ISO 9660, and UDF are identified; HFS+ and APFS are now
fixture-validated for normal metadata recovery, while Btrfs, XFS, ReFS, F2FS,
ZFS, ReiserFS, ISO 9660, and UDF remain quarantined until independently produced
real-format images prove their layout, extent mapping, and live/deleted semantics. LVM2 assembly/scanning is
implemented (`relift lvm detect|assemble|scan`) for linear and striped segment types;
destination safety is enforced against PV member images. Linux MD RAID assembly is implemented read-only
for member images (linear/0/1/4/5/6/10-near, per-member data offsets, mirror
fallback, one-missing parity rebuild, blind geometry) with destination-separated
`image --dest`; validation consists of kernel-transcribed layout formulas
checked against an independent testkit generator and hand-computed vectors, not
mdadm-created or physical arrays. DDF layouts 8-10, RAID10 far/offset layouts,
raw members, and encrypted members fail closed.

VMDK, AFF4, DMG/UDIF, and Parallels are rejected by the normal source opener;
E01/S01, VHD/VHDX, QCOW/QCOW2, and VDI remain experimental fixture-tested
readers. Ex01/L01 still require conversion. `relift rescue-domain` now exports
filtered source-backed candidate extents and optional small boot regions as a
ddrescue domain map. Native `relift image --rescue --domain-mapfile` consumes
that map without reading excluded ranges; non-selected output remains zero-filled
and unknown. `relift rescue-plan` writes planning-only boot, NTFS metadata, candidate-data,
and optional-remainder phase maps with overlap accounting, and `relift rescue-run`
executes those phases into one image and native resumable map. The executor
forms cumulative phase unions, so already-acquired good ranges are never reread;
the map checkpoint binds the exact plan bytes through an `operation_id`, and
changed plans or foreign maps are rejected before output changes. Native rescue
`--resume` continues an existing image and map in place without rereading
committed `+` ranges, after validating source/image identity, full coverage,
domain compatibility, and committed-byte digests. Native rescue also supports
`--reverse` phase traversal, `--read-timeout` slow-read deferral, and
`--max-bad-blocks` abort limits that leave a resumable durable checkpoint; a
blocking OS read is timed after returning rather than cancelled mid-call. Core,
CLI, MCP, and GUI recovery now enforce a supplied mapfile: non-rescued ranges
are not read, incomplete candidates are skipped by default, and explicit
zero-filled partial output is never marked verified.

Damaged-device identity sampling now falls back to a stable degraded raw-device
identity so unreadable media can be imaged; raw matching still requires size and
OS device identity. Regular/virtual images still fail on read errors. Simple-image
resume persists bad-range transitions with durable prefix checkpoints, masks those
known zero-filled ranges during source-prefix validation, and retries them after
resuming the copy. Schema-1 maps upgrade through an append-only schema marker.
Native rescue resume validates an intact native map and committed output digests
before continuing; imported/foreign/torn maps are rejected rather than guessed.
GUI mapfile controls and a bounded domain-map coverage view are available;
CLI ordered rescue execution avoids rereading acquired ranges within a plan.
Raw-device power-loss validation remains open. Default device enumeration and
doctor no longer open raw devices;
exact-path raw probes require explicit confirmation. Other historical entries
below describe research code and must not be read as
normal-support claims.

## Recent additions (2026-12-29)

- **Mobile backup inspection and export** (`crates/relift-core/src/mobile_backup.rs`,
  `relift mobile`, MCP `relift_mobile`): scans host-directory iPhone/iPad
  backups by reading `Manifest.db` through the SQLite carver (live rows,
  freeblocks, unallocated space, freelist, and committed WAL/rollback-journal
  pages), maps 40-hex fileIDs to `<xx>/<fileID>` or legacy root blobs, reports
  missing blobs as name-only entries, and falls back to unresolved blobs with a
  warning when `Manifest.db` is absent or unreadable. Android
  `.trashed-<timestamp>-<name>` files are mapped back to original names/paths.
  CLI export is create-new, dry-run capable, refuses destinations inside or
  containing the source, and sanitizes output paths. Fixture-tested only; no
  real iPhone/Android backup media, live-device acquisition, or encrypted-backup
  decryption.
- **Drive-reported SSD/TRIM capability** (`crates/relift-core/src/ssd_trim.rs`,
  integrated into `health.rs`): parses smartctl `trim` (`supported`,
  `deterministic`, `zeroed`) and `rotation_rate`, plus a standalone 512-byte
  ATA IDENTIFY parser (model/serial/firmware, word 169 Trim bit, word 69
  DRAT/RZAT, word 217 rotation rate, LBA48/LBA28 sectors). `relift health` and
  `relift_health` now expose `is_solid_state` and `trim` capability, and
  per-file hints add a TRIM-risk note when the drive advertises TRIM. This is
  capability only: OS TRIM enablement and per-block state are not probed, and
  `query_trim_state` remains explicitly unknown. Unit-tested with synthetic
  IDENTIFY/smartctl JSON fixtures; no physical-drive validation yet.

## Recent additions (2026-12-31)

- **PDF/ISO-32000 structural validation and fragment reassembly**
  (`pdf_structure.rs`, `fragmented_carve.rs`, `scan --fragmented`): the
  primary PDF validator no longer accepts a `%PDF-` header plus token hits.
  It now reads the trailing `startxref`, decodes the referenced classic `xref`
  table or cross-reference stream (FlateDecode with None/PNG/TIFF predictor and
  direct `/Length`; `/DecodeParms /Columns` must match the `/W` row sum),
  follows `/Prev` and `/XRefStm` chains, enforces trailer `/Size` bounds and
  monotonic appended revisions, and checks that every in-use `N G obj` header
  resolves at its declared offset inside the file. Validation retains the last
  valid revision and counts only conventional trailing CR/LF after `%%EOF`;
  shifted offsets, bogus headers, unsupported filters, inconsistent tables, and a later
  revision whose xref target precedes the previous valid revision fail closed.
  Fragmented reassembly seeds from `%PDF-d.d` headers in free ranges and
  requires a terminal free range whose prefix ends at `%%EOF` with the final
  `startxref` keyword and value inside the same range. A bounded backtracking
  search joins the seed prefix, whole intermediate free ranges, and the tail;
  the xref section may live in the terminal fragment (checked against the
  segment mapping before assembly) or start in any selected prefix (verified on
  the assembled bytes). The assembled bytes must re-validate through the
  primary validator at exactly the reconstructed length. Complete contiguous
  PDFs, zero or multiple valid chains, cuts between `startxref` and `%%EOF`,
  corrupt or inconsistent xref data, unsupported filters, misordered/overlapping
  ranges, and search-budget exhaustion fail closed. Reconstructions are
  `likely`, with segment provenance and `PdfXrefSequence` evidence. Unit tests
  cover classic and xref-stream validation, `/Prev` revision chains, predictor
  modes, mismatched `/Columns`, shifted offsets, bogus headers, trailing
  CR/LF/junk, appended duplicate copies, mid-content, three-fragment, split-xref
  and xref-stream reassembly, contiguous rejection, missing/duplicate tails,
  corrupted tails, decoys and trailing bytes, size/order limits, and seed
  scanning; a FAT32 scan integration test covers the wiring. The independent
  fragment corpus now has 24 cases / 26 expected files (eight PDF cases were
  added: contiguous, non-aligned, sequential two- and three-fragment,
  incremental-update two-fragment, missing-fragment, duplicate-content decoy,
  and braided two-file) and scores 22 exact, 0 partial, 4 missed, 2 duplicates,
  4 unexpected outputs from 28 candidates under `--jobs 1` and `--jobs 2` with
  manifest SHA-256
  `D2ACC54FD28420CCE3308BB33F35EA06526224854D103D1053C8460E16A4774F`.
  The PDF cases account for 8 exact, 1 missed, 1 duplicate, and 0 unexpected:
  the braided two-file case is recovered byte-exactly because the two files'
  distinct xref offsets and object headers make each chain unique, while the
  missing-fragment case fails closed.
- **MP4/ISO-BMFF box-sequence fragment reassembly**
  (`fragmented_carve.rs`, `scan --fragmented`): fragmented MP4/MOV/M4A files
  are now reconstructed conservatively alongside JPEG, PNG, ZIP, Ogg, and GZIP
  reassembly. A seed requires a complete `ftyp` box in the header's free range;
  a bounded backtracking search then continues the top-level ISO-BMFF box walk
  across a unique chain of later free ranges (box headers may be split across
  joins). Every box must declare a valid size, the chain must close `mdat`
  exactly, and it must end at a top-level box boundary after `ftyp`, `mdat`,
  and `moov` (or `moof`) have all closed. When a `moov` was seen, its sample
  tables are cross-checked: every `stco`/`co64` chunk offset must land inside
  an assembled `mdat` payload and the declared `stsz` sample bytes must fit the
  `mdat` payloads (multi-`mdat` files keep searching until their offsets are
  covered). The assembled bytes must re-validate through the primary MP4
  validator. Complete contiguous files, zero or multiple complete chains, cuts
  inside the `ftyp` anchor, corrupt or ambiguous box chains, inconsistent
  sample tables, and search-budget exhaustion fail closed. Trailing padding
  boxes after the logical end are dropped. Reconstructions are `likely`, with
  segment provenance and `Mp4BoxSequence` evidence; same-size wrong fragments
  are formally indistinguishable, so byte-exactness is never claimed. A
  free-range-confined box-chain leaf probe (`mp4_complete_in_range`) also
  recovers a *complete contiguous* MP4 followed by non-box trailing data inside
  the same free range — the case the strict primary validator rejects because
  its window-wide box walk cannot bound the file — as a `verified`
  single-fragment `ExactContiguous` candidate. The primary MP4 validator is
  deliberately left strict: ISO-BMFF has no end-of-file terminator and box size
  arithmetic alone cannot distinguish a real continuation from gap bytes a
  declared `mdat` happens to span, so relaxing it would let the primary carver
  emit fragmented files as wrong contiguous candidates. The leaf probe is
  confined to one free range and can never span a gap. Unit tests cover
  mid-`mdat`, inside-`moov`, and split-box-header cuts in both faststart and
  camera layouts, the PhotoRec-documented GoPro/DJI split header-and-mdat
  case, three-fragment chains, contiguous rejection, the
  contiguous-with-trailing-data leaf probe, truncated-file rejection,
  missing/ambiguous/zero-filled continuations, corrupted `stco` offsets, and
  `ftyp`-internal cuts; a FAT32 scan integration test and benchmark corpus
  cases (contiguous, non-aligned, and two-fragment faststart/camera) cover the
  wiring. At that point the independent fragment corpus had sixteen cases / 17
  expected files and scored 14 exact, 0 partial, 3 missed, 1 duplicate, and 4
  unexpected outputs from 19 candidates under `--jobs 1` and `--jobs 2` with
  manifest SHA-256
  `A7C2B1796CD6EDECC43944A050FCD92CA0FFE400F5E8CCECAECF725504A3EF02`. PDF
  reassembly and eight PDF corpus cases have since been added (see the PDF
  entry above), superseding these totals.
- **GZIP streaming-deflate/CRC-32/ISIZE fragment reassembly**
  (`fragmented_carve.rs`, `scan --fragmented`): a seed requires the `1F 8B 08`
  magic/method bytes and a complete gzip header (including optional fields) in
  its free range; a bounded backtracking search continues a cloned raw-deflate
  inflater state across a unique chain of later free ranges until the final
  block, then matches the trailing 8-byte CRC-32/ISIZE against the decoded
  output (the trailer may be split across range bounds). The assembled bytes
  must re-validate through the primary gzip validator. Complete contiguous
  members, cuts inside the gzip header, corrupt streams or trailer fields,
  truncation, decoding above 64 MiB, search-budget exhaustion, and competing
  complete chains produce no output. Reconstructions are `likely`, with
  segment provenance and `GzipStreamCrcIsize` evidence. The independent
  synthetic fragment corpus now has twelve cases / 13 expected files (a
  two-fragment gzip case was added) and scores 10 exact, 0 partial, 3 missed,
  1 duplicate, and 4 unexpected outputs from 15 candidates under `--jobs 1`
  and `--jobs 2`. Remaining fragmentation gaps: general multi-format stitching,
  PDF reassembly, braided chains that are formally ambiguous, and real-media
  fragmented JPEG/PNG/ZIP/Ogg/GZIP validation are not implemented. Fragmented
  MP4/MOV box-chain stitching and PDF xref-chain reassembly have since been
  added (see the MP4 and PDF entries above).
- **Ogg page-CRC/serial-sequence fragment reassembly** (`fragmented_carve.rs`,
  `scan --fragmented`): a seed requires `OggS` in its free range and a complete
  CRC-verified BOS page; a bounded backtracking search finds a unique chain of
  later free ranges whose pages keep one serial number, advance the page
  sequence by one, verify each stored page CRC-32 (including a page cut at a
  fragment boundary, completed within the next range), and end at an EOS page.
  The assembled bytes must re-validate through the primary Ogg validator.
  Zero/multiple complete chains, corrupt CRC/serial/sequence continuations,
  missing EOS, cuts inside fixed page headers or lacing tables, pages spanning
  more than one boundary, and budget exhaustion produce no output.
  Reconstructions are `likely`, with segment provenance and
  `OggPageCrcSequence` evidence. At that point the independent synthetic
  fragment corpus had eleven cases / 12 expected files (a two-fragment Ogg case
  was added) and scores 9 exact, 0 partial, 3 missed, 1 duplicate, and 4
  unexpected outputs from 14 candidates under `--jobs 1` and `--jobs 2`.
  Remaining fragmentation gaps are unchanged: general multi-format stitching,
  fragmented MP4/MOV chains, PDF reassembly, braided chains that are formally
  ambiguous, and real-media fragmented JPEG/PNG/ZIP/Ogg/GZIP validation are not
  implemented.
- **ZIP entry-CRC/central-directory fragment reassembly** (`fragmented_carve.rs`,
  `scan --fragmented`): a seed requires a local file header in its free range;
  a bounded backtracking search finds a unique chain of later free ranges
  completing local entries, central-directory records, and EOCD. Only
  non-ZIP64 stored/deflate entries with supported flags are considered;
  encryption, data descriptors, unsupported methods/flags/placeholders, and
  cuts inside fixed headers fail closed. Every local entry's decompressed or
  stored bytes must match its declared size and CRC-32 within a 64 MiB total
  verification cap, central-directory records must agree with local entries
  and EOCD offsets, and the assembled bytes must re-validate through the
  primary ZIP validator. Reconstructions are `likely`, with segment provenance
  and `ZipCrcSequence` evidence. Zero/multiple complete chains, corrupt or
  missing continuations, records spanning more than one boundary, and budget
  exhaustion produce no output. At that point the independent synthetic
  fragment corpus had ten cases / 11 expected files (a two-fragment stored ZIP
  was added) and scored 8 exact, 0 partial, 3 missed, 1 duplicate, and 4
  unexpected outputs from 13 candidates under `--jobs 1` and `--jobs 2`.
- **PNG chunk-CRC-32 fragment reassembly** (`fragmented_carve.rs`,
  `scan --fragmented`): seeds require the PNG signature and a complete
  CRC-verified IHDR in the header's free range, then a bounded backtracking
  search finds a unique chain of later free ranges where every chunk CRC-32
  verifies (including chunks cut across a fragment boundary) and ends at a
  zero-length IEND; assembled bytes must re-validate through the primary PNG
  validator. Reconstructions are `likely`, with segment provenance and
  `ChunkCrcSequence` evidence. Zero/multiple complete chains, corrupt or
  missing continuations, cuts inside chunk headers, chunks spanning more than
  one boundary, and budget exhaustion fail closed. With PNG added, the corpus
  at that point scored 7/10 exact (previously 6/10). Remaining fragmentation
  gaps at that point were unchanged: general multi-format stitching, fragmented
  MP4/MOV chains, PDF reassembly, braided chains that are formally ambiguous,
  and real-media fragmented PNG/ZIP validation are not implemented.

## Filesystem parsing gaps

### FAT12/16/32

- Deleted 8.3 first character (`0xE5`) is reconstructed from the LFN checksum
  when an associated LFN entry is present. The checksum is brute-forced against
  all 256 byte values; printable matches are preferred. Recovery is noted in
  candidate confidence reasons.
- FAT2 (secondary FAT copy) is read as fallback chain evidence when FAT1
  clusters are zeroed or missing. Allocation bitmap treats a cluster as
  allocated when either FAT copy marks it allocated.
- FAT copy disagreement is reported: a healthy volume writes both copies
  identically, so the scan compares them and warns with the differing-byte
  count when they diverge (a stale or partially corrupted allocation table)
  instead of silently papering over it. An opt-in `--fat-table fat1|fat2|both`
  (config `scan.fat_table`, MCP `fat_table`) forces a single copy for damaged
  or stale tables; the default `both` preserves the historical
  FAT1-primary/FAT2-fallback behaviour. Bad-sector-aware table testing remains
  open.

### NTFS
- `$ATTRIBUTE_LIST`: multi-attribute records are followed with bounded list
  reads and reference/cycle checks. Nonresident DATA continuations are merged
  by type/ID/name/VCN with overlap, gap, sequence, and physical-run validation;
  split `$MFT` runlists and MFT-mapped `$Bitmap` reads are supported. Split
  nonresident attribute lists and unreachable bootstrap extensions remain
  unsupported and fail closed with warnings. Unnamed `$DATA`, named `$DATA`,
  and resident data are recovered. Named alternate data streams are emitted as
  `file:stream` candidates.
- Named alternate data streams: recovered via `$ATTRIBUTE_LIST` following and
  direct named `$DATA` attribute parsing. Emitted as `file:stream` with the
  stream name appended to the candidate name.
- `$I30` directory-index slack: deleted directory entries that linger in index
  block slack space are recovered via `$FILE_NAME` attributes found between
  valid entries or in unused index-block tails. Reported as candidates with
  `Partial` confidence.
- Compression (LZNT1) is decoded for NTFS compressed files. Compression units
  are grouped from 16-cluster runs, LZNT1-decompressed on read, and written out
  as decompressed bytes during recovery. End-to-end byte-verified test exists
  (`recovers_ntfs_compressed_bytes`).
- EFS: not decrypted; reported as unsupported when encountered.
- `$UsnJrnl`: journal not replayed.
- `$I30` directory-index slack is recovered by the dedicated scanner (see
  above).
- Opt-in `--ntfs-extra-found` pass (the R-Studio/DMDE "extra found files"
  technique): after the live $MFT scan, the whole volume is streamed for
  `FILE` records outside the $MFT extents, the first metadata records at the
  declared MFT LCN, and the `$MFTMirr` area. Every hit must pass the live
  scan's structural validation (update-sequence fixup, bounds-checked
  attribute chain, at least one `$FILE_NAME`); orphan copies deduplicate by
  (name, sequence, size); emitted candidates are `partial` with
  `mft-extra:<absolute offset>` record ids. The volume is streamed in 4 MiB
  chunks with a 3-byte overlap so a record straddling a chunk boundary is
  found exactly once. Unit-tested on the synthetic fixture (orphan emission,
  false-positive rejection, dedup, an undamaged-volume baseline that emits
  nothing, and an 8 MiB volume with orphans placed around the 4 MiB chunk
  boundary); the 2026-12-27 physical run on a 119 GB NTFS volume emitted zero
  candidates, as a healthy volume should. No real-media moved/extended-MFT
  corpus yet.

### ext2/3/4
- Inline data up to 60 bytes stored in `i_block`; longer inline data recovered
  from the inode-body `system.data` xattr (validates magic `0xEA020000`,
  `extra_isize`, xattr entries, rejects external xattr inode fail-closed).
- Encryption: encrypted inodes reported as unverified, not decrypted.
- bigalloc: filesystem refused as unsupported.
- jbd2 journal recovery (ext3/ext4): the journal (inode 8) is scanned for
  descriptor/data/commit blocks (v1/v2 superblocks, 64-bit tags, checksum
  v2/v3 tag strides, revoke blocks). Journaled copies of inode-table blocks
  rebuild the size and extent map of deleted inodes whose live metadata was
  cleared on deletion, and — since the 2026-12-26 extension — journaled
  copies of directory data blocks that pass a strict record-chain validator
  restore the original names of deleted inodes whose directory entries were
  cleared, with parent paths attributed through the live directory walk
  (the ext4magic/ext3grep technique). Name hits are file-type checked
  against the live inode, capped (65,536 directory blocks / 1,000,000
  entries), and reported as `likely` with transaction provenance, never
  `verified`. An opt-in ext4magic-style time window (`--journal-after` /
  `--journal-before`, epoch seconds) rejects copies whose inode ctime is
  after the upper bound and stops the newest-first search at a journaled
  deletion older than the lower bound; the window applies to extent/size
  rebuilding only — journaled directory-name recovery is not time-filtered
  because journal transactions carry no timestamps. Full journal *replay*
  (redo/undo of arbitrary transactions) is still not performed.
- Dedicated deterministic ext2 and ext3 end-to-end fixtures now exist with
  128-byte inodes, direct + single-indirect mappings, deleted/live/orphan files,
  and ext3 `HAS_JOURNAL` compat flag. The ext4 journal fixtures
  (`ext4_journal_image`, `ext4_journal_dir_image`) cover inode-table rebuild
  and directory-name recovery end to end with byte comparison.

### HFS+, APFS, Btrfs, XFS
- HFS+: catalog B-tree leaf-node parsing is implemented and enabled for normal
  metadata recovery. Linked and slack-recovered orphaned records are recovered
  with CNID-based path resolution via thread records. End-to-end byte-verified
  recovery test passes (`recovers_hfsplus_catalog_slack_files`). Real-media
  validation remains pending.
- APFS: old file-system tree node scan is implemented and enabled for normal
  metadata recovery. Deleted inodes and directory records are recovered from
  checksummed leaf nodes preserved in free space, with paths reconstructed from
  old directory records and extent records mapping content to physical blocks.
  End-to-end byte-verified recovery test passes (`recovers_apfs_deleted_files`).
  Supports decmpfs methods 3/4 and 7/8; encrypted volumes are skipped. Real-media
  validation remains pending.
- XFS: experimental parser is implemented and wired into scan but remains
  quarantined from normal metadata recovery. XFS recovers extent-list files and
  zombie directory names, while B+tree-mapped files remain metadata-only.
  Neither has real-volume validation.
- Btrfs: probe and tree-layout parsers are implemented but quarantined from
  normal metadata recovery. Deterministic synthetic fixtures cover the probe and
  101-byte headers, 25-byte items, 33-byte key pointers, inode items, and
  directory items. Extent and chunk-tree mapping are not implemented, so
  non-empty deleted-file content is metadata-only and real Btrfs volumes remain
  unvalidated.
- APFS/Btrfs snapshots are not enumerated as separate recovery sources.
- XFS inode-number reconstruction is approximate for B+tree leaf records.

## Carving gaps

- ZIP64 is now a dedicated registered format (`zip64`) with an end-of-central-directory validator (fixes the previous gap where it shared the ZIP validator only).
- Every emitted carve must pass a structural validator; unvalidated carves are
  never emitted.
- Recursive/decompression carving is implemented: `relift scan --recursive-depth N` descends into ZIP, gzip, and tar containers up to N levels, extracting members to the session's `embedded/` directory and emitting them as carved candidates. Parallel signature scanning is implemented via `--jobs N` (default 1). Both are configurable under `[scan]` in `relift.toml` (`jobs`, `recursive_depth`, `embed_max_bytes`).

## Database carving (closed)

- `relift sqlite` carves deleted rows from b-tree freeblocks, the unallocated
  page gap, and freelist pages, with table/column attribution from
  `sqlite_schema`.
- `--include-wal` verifies the WAL header and frame checksums and carves
  committed frames only; `--include-journal` verifies rollback-journal page
  checksums and carves pre-transaction page images. Companion records carry
  `"source": "wal"` / `"source": "journal"`.

## Triage gaps

- `relift strings` streams ASCII and UTF-16LE strings with absolute byte
  offsets and spans block boundaries without unbounded memory growth.
- `relift artifacts` extracts 18 unique indicator kinds (email, URL, domain,
  IPv4, MAC address, phone number, US SSN, IBAN, credit card with Luhn
  validation, Bitcoin address, AWS/Google API keys, private keys, JWTs,
  cookies, USB VID:PID, base64 blobs, CVE IDs) with first-occurrence offset,
  canonicalized value, and occurrence count. Canonicalization de-duplicates the
  same indicator found in different casing or spacing. IBANs are validated with
  the mod-97 algorithm; SSNs reject reserved area/group/serial values.
- `relift artifacts --histogram --top N` emits a bulk_extractor-style
  histogram: per-kind unique/occurrence totals plus the N most frequent values
  globally.
- `relift artifacts --wordlist --out-dir DIR` builds a word frequency list over
  the same streamed strings (alphanumeric runs, optional lowercase folding,
  configurable min/max length and cap) and writes `wordlist.txt`.
- `relift artifacts --out-dir DIR` additionally writes `artifacts.json`,
  `histogram.txt`, and `wordlist.txt` for the requested sections.
- `relift exif` reads JPEG/TIFF EXIF (make, model, orientation, capture
  datetime, pixel dimensions, GPS coordinates) and attaches provenance notes to
  carved JPEGs/TIFFs during signature carving.
- EXIF parsing is bounds-checked with a 512-entry IFD cap and no allocation
  proportional to attacker-supplied counts.
- Keyword/string search across whole volumes is available via `relift strings`;
  dedicated artifact scanners (email, URL, IPv4, credit card, BTC, keys) are
  available via `relift artifacts`.
- `relift find SOURCE KNOWN_FILE` searches a source window for exact copies of
  a non-empty reference file (maximum 16 MiB), reporting absolute offsets and
  overlapping matches. It does not match damaged/partial copies or perform
  fuzzy similarity search.

## Boot-sector redundancy gaps (closed)

- `relift fs-check` inspects every documented redundant boot-sector / superblock
  copy read-only and reports which are intact: FAT32 backup boot sector (sector
  6) + backup FSInfo (sector 7), exFAT backup boot region (sector 12), NTFS
  last-sector backup boot sector and `$MFTMirr` (from the boot sector's
  declared LCN with cluster geometry and update-sequence fixup), ext2/3/4
  backup superblocks (`sparse_super` /
  `sparse_super2`, UUID/geometry, metadata_csum CRC32C), Btrfs superblock
  mirrors, the HFS+ alternate volume header, bounded XFS per-AG superblocks, and
  APFS checkpoint NXSB copies. No media is ever written; Relift recovers only to
  a separate destination. Partition repair plans are exportable via
  `relift partitions --repair-plan --out-dir DIR` as patch bytes plus a hashed
  `manifest.json` written create-new only into a separate destination directory;
  nothing is applied automatically. `relift fs-check --repair-plan` adds a
  read-only boot-sector/FSInfo repair *proposal*: when a FAT32/exFAT/NTFS
  primary boot sector is destroyed but a validated redundant copy exists, it
  proposes the exact byte-copy restoration (target/source offsets, length,
  SHA-256) by recovering the sector geometry through trial over the standard
  sector sizes and backup locations, each candidate confirmed by the existing
  strict validators. NTFS trial candidates must describe exactly the opened
  volume and have in-bounds `$MFT`/`$MFTMirr` locations. For FAT32, a damaged
  primary FSInfo sector is additionally proposed for restoration from the
  validated backup FSInfo (a second action when the boot sector is also damaged,
  or the sole action when only FSInfo is damaged); targets overlapping a boot or
  backup location are refused. The plan is never applied by Relift. NTFS
  boot-sector rebuild, FAT12/16, and real-media conformance remain open.

## Lost-partition deep scan (extended)

- `relift partitions-scan --deep --session DIR` deep-scans each signature-found
  partition range into its own `{session}/lost-NN` sub-session, exactly like
  `relift scan --offset/--length`. With `--carve` it also carves each range.
- `relift partitions --repair-plan` computes a read-only partition-table repair
  plan (GPT primary/backup header restoration, GPT entry array restoration,
  protective MBR repair, overlap and out-of-bounds reports) and emits SHA-256
  hashes for every proposed byte range. Nothing is written to the source; an
  external tool must apply any proposed changes. See `plan_partition_repair`
  for the core API.

## Timeline gaps

- `relift timeline` exports a saved session as CSV or JSONL, one row per
  timestamp per file (created, modified, accessed, deleted), sorted
  chronologically. Undated candidates are omitted unless `--include-undated`.
- Timeline export reads candidates from the session JSONL; it does not rescan
  the evidence.

## Hash/NSRL gaps

- `relift hash` hashes files with MD5, SHA-1, and/or SHA-256 and optionally
  marks known-good matches against an NSRL RDS export (CSV) or a plain hash
  list. NSRL matching is case-insensitive on SHA-1/MD5 columns.
- ddrescue mapfile import and inspection are implemented via `relift mapfile`
  (`--summary`, `--validate`, `--json`). `relift image --rescue` runs the full
  copy → trim → sweep → scrape → retry rescue state machine, imports an existing
  mapfile, and exports a ddrescue-compatible mapfile. `--reverse`,
  `--read-timeout`, and `--max-bad-blocks` tune phase traversal, slow-read
  deferral, and bad-range abort limits; phase ordering remains blocking-I/O
  based and mid-call read cancellation is not available.

## Image format gaps

- Raw images and native EnCase E01/S01 (multi-segment `.E01..E99`, `.EAA..EZZ`,
  `.FAA..ZZZ`) are supported directly; `relift scan evidence.E01` works without
  conversion. `.Ex01` (EWF2) and `.L01` (logical evidence) are rejected with an
  actionable message rather than scanned raw.
- E01/S01, VHD/VHDX, QCOW/QCOW2, and VDI are experimental fixture-tested
  readers; real tool-produced corpus, backing-chain, and damaged-container
  validation remains incomplete. VMDK, AFF4, DMG/UDIF, and Parallels are
  quarantined by the normal source opener and must be converted to raw.
- Imaging can resume from a versioned JSONL checkpoint map at durable prefix
  boundaries. Checkpoints default to 256 MiB; uncheckpointed bytes are recopied
  after interruption. Unreadable sectors are retried, still-bad ranges are
  re-read with `--retry-passes`, and a ddrescue-compatible mapfile can be
  exported. `relift image --rescue` adds the full copy → trim → sweep → scrape →
  retry state machine and imports existing ddrescue/Relift mapfiles.

## Platform gaps

- Windows: raw physical disk enumeration requires elevation. Non-elevated
  sessions list drive letters only with an honest warning. If a raw device can
  be opened but the OS does not return a stable device identifier, scanning is
  refused because later resume/recovery cannot safely re-identify that source.
- Windows ARM64: no build or runtime testing yet.
- macOS: raw-device destination safety fails closed with imaging advice; macOS
  raw paths are untested.
- Linux: raw device access may require root. Destination separation resolves
  partition, stacked-device, and NVMe namespace ancestry through sysfs; virtual
  destinations whose physical backing cannot be proven are refused. Btrfs
  destinations are refused because mount metadata does not establish every
  device in a multi-device filesystem. No io_uring or `O_DIRECT` path.
- GUI bundles are unsigned: no Authenticode certificate, Apple Developer ID or
  notarization credentials are configured.

## Validation gaps

- A full `npm audit` on 2026-11-28 reported no known vulnerabilities. The
  2026-11-15 audit had reported a low-severity advisory in the development-only
  transitive `deepmerge` dependency; the current lockfile tree no longer reports
  it.
- Recovery and imaging now walk canonical destination paths from the volume
  root with no-follow directory opens, retain directory handles, and create
  output relative to those handles. This blocks traversal through symlinked or
  replaced destination ancestors after validation. Linux and macOS finalization
  use no-replace rename; Windows uses a no-overwrite move while destination
  directory handles remain open. A local process with write access can still
  modify output data or cause denial of service, and recovery files are visible
  under their final names while being written.
- Windows removes failed recovery outputs relative to the open parent handle
  instead of moving them to `.partial`; Linux and macOS retain failed outputs
  under collision-safe `.partial` names when possible.
- **Synthetic validation corpus**: `relift-testkit::validation` provides labeled
  synthetic fixtures modeling real-world failure modes (zeroed FAT chains,
  partial cluster overwrite, TRIM-like zeroing) with independent ground truth.
  `validation_corpus_precision_and_recall` measures precision and recall against
  these fixtures and asserts that any file marked `Recovered` has byte-exact
  output. This is a regression guard, not a real-media claim.
- Development-host tests primarily use deterministic synthetic fixtures (FAT32,
  exFAT, NTFS, ext4) with SHA-256 comparison. A separate 12-case OS-created
  loopback matrix, one project-run Quick scan of a third-party RELIC NTFS image,
  and one user-authorized physical NTFS USB SSD lab (2026-12-11) are documented
  in `docs/VALIDATION/README.md`. The SSD lab recovered 8/8 deleted metadata
  records and byte-exact live content, but TRIM zeroed deleted clusters between
  +3 s and +15 s. These are narrow evidence, not a representative-corpus
  validation.
- Cross-platform CI builds and runs the synthetic test suite on macOS. This
  Windows development host cannot exercise macOS raw-device behavior. Raw
  physical media has been read-only scanned and recovered on Windows only; no
  physical-media run exists for Linux or macOS.
- Broader public images, current-revision reruns, independent reproduction, and
  multi-device physical-media validation are still needed before claiming
  general real-media recovery accuracy.
- `cargo-fuzz` harnesses for the signature carver and filesystem probes are checked in under `fuzz/`, and CI runs bounded fuzz executions on Linux runners (nightly + clang). Local Windows execution is blocked because the clang/libFuzzer runtime DLL is not installed on this host; the harnesses compile cleanly. A sustained 24-hour fuzz campaign and crash-minimized corpus remain pending CI execution.
- Code coverage is measured in CI via `cargo-tarpaulin` and uploaded to Codecov.

## Destination separation

- Raw-device session, report, imaging, and recovery writes are checked against
  physical-disk ancestry where implemented and fail closed when backing cannot
  be established. macOS raw-device destination mapping remains unsupported and
  therefore refuses writes.
- Image-file session, report, image, and recovery outputs are checked against
  the source image's storage volume. Unix compares filesystem device IDs;
  Windows compares volume serials read from open file/directory handles. Checks
  fail closed if the source or destination volume cannot be resolved. GUI
  recovery preflight uses the currently opened image identity before creating
  its destination. Reports reopen and verify the recorded image before writing.
- The image-file check does not determine whether different volumes share one
  physical disk. One Windows raw NTFS source to separate internal-disk output
  workflow was exercised on 2026-12-11. A separate authorized 2026-12-16 TESTS-
  volume check refused a same-disk session with exit 3 and created no output.
  Linux/macOS and more complex raw-device layouts still lack hardware validation.

## Interface gaps

- GUI candidate results use keyset pagination with a 100-row page and a
  250-candidate backend heap cap. Search, type/confidence filters, and all
  supported sort columns apply globally; bulk selections use compact query
  rules, streamed summaries, and IDs only for manual additions/exclusions. A
  generated 500,000-row Criterion run measured 585 ms for a global page query
  and 542 ms for a global selection summary on this Windows host. Each operation
  still scans the full JSONL session; process RSS, full GUI response time, and
  memory for large sets of manual exceptions have not been measured. See
  [`TEST_RESULTS.md`](../TEST_RESULTS.md) for the benchmark setup and limits.
- The GUI exposes stop/cancel but not live pause for a running scan. Cancelled,
  failed, or crashed sessions can resume through **Resume scan**, using the same
  volume checkpoints as `relift scan --resume`. Cancel releases the operation
  slot only when the worker returns, so a second scan cannot start mid-cancel.
- The GUI previews candidate content read-only straight from the source
  extents (`candidate_preview_cmd`, 1 MiB default request, 16 MiB hard cap,
  strict image-decoder limits); the CLI `relift preview` and `serve`
  `/preview` endpoint only preview files already on disk.
- The GUI always runs a dry-run recovery plan before writing and refuses raw
  physical devices unless the user explicitly confirmed them
  (`allow_raw_device`); the session folder is validated against the source
  volume before a scan starts, so the temp-dir default fails fast and clearly
  when it shares the image's volume.
- The GUI exports JSON/CSV/HTML/DFXML reports through the same streaming,
  destination-validated engine as `relift report`. `relift serve` exposes the
  session over a local read-only HTTP API and includes an embedded single-file web UI
  at `GET /` (no network assets, no telemetry), HTTP `Range` request support on
  `GET /candidates/:id/content` and `GET /raw?path=`, `HEAD` method support,
  per-connection threading, and `Content-Type` sniffing that serves recovered
  HTML/JS as `text/plain` to prevent active-content execution in the local API
  origin. Endpoints: `GET /`, `GET /api`, `GET /session`,
  `GET /candidates[?limit=&cursor=&q=&state=&min_confidence=&sort=&order=]`,
  `GET /candidates/:id`, `GET /candidates/:id/content`, `GET /raw?path=`,
  `GET /preview?path=&max_bytes=`, `GET /evtx?source=&offset=&length=`,
  `GET /yara?source=&rule_file=&max_matches=`.
- GUI candidate results use keyset pagination with a 100-row page and a
  250-candidate backend heap cap. Search, type/confidence filters, and all
  supported sort columns apply globally; bulk selections use compact query
  rules, streamed summaries, and IDs only for manual additions/exclusions. A
  generated 500,000-row Criterion run measured 585 ms for a global page query
  and 542 ms for a global selection summary on this Windows host. Each operation
  still scans the full JSONL session; process RSS, full GUI response time, and
  memory for large sets of manual exceptions have not been measured. See
  [`TEST_RESULTS.md`](../TEST_RESULTS.md) for the benchmark setup and limits.
- The GUI exposes stop/cancel but not live pause for a running scan. Cancelled,
  failed, or crashed sessions can resume through **Resume scan**, using the same
  volume checkpoints as `relift scan --resume`. Cancel releases the operation
  slot only when the worker returns, so a second scan cannot start mid-cancel.
- The GUI previews candidate content read-only straight from the source
  extents (`candidate_preview_cmd`, 1 MiB default request, 16 MiB hard cap,
  strict image-decoder limits); the CLI `relift preview` and `serve`
  `/preview` endpoint only preview files already on disk.
- The GUI always runs a dry-run recovery plan before writing and refuses raw
  physical devices unless the user explicitly confirmed them
  (`allow_raw_device`); the session folder is validated against the source
  volume before a scan starts, so the temp-dir default fails fast and clearly
  when it shares the image's volume.
- The GUI exports JSON/CSV/HTML/DFXML reports through the same streaming,
  destination-validated engine as `relift report`. `relift serve` exposes the
  session over a local read-only HTTP API and includes an embedded single-file web UI
  at `GET /` (no network assets, no telemetry), HTTP `Range` request support on
  `GET /candidates/:id/content` and `GET /raw?path=`, `HEAD` method support,
  per-connection threading, and `Content-Type` sniffing that serves recovered
  HTML/JS as `text/plain` to prevent active-content execution in the local API
  origin. Endpoints: `GET /`, `GET /api`, `GET /session`,
  `GET /candidates[?limit=&cursor=&q=&state=&min_confidence=&sort=&order=]`,
  `GET /candidates/:id`, `GET /candidates/:id/content`, `GET /raw?path=`,
  `GET /preview?path=&max_bytes=`, `GET /evtx?source=&offset=&length=`,
  `GET /yara?source=&rule_file=&max_matches=`.

## Recently closed gaps

The following capabilities were added since the last gap report and are
unit/fixture tested:

- **Terminal UI (`relift tui`)**: the interactive terminal interface has been
  completely rewritten with a safety-first state machine. It enforces the same
  safety gates as the CLI: raw devices require `--allow-raw-device`, recovery
  always goes through a reviewed dry-run plan, and writes only occur after
  typing `RECOVER` as explicit confirmation. The new implementation features
  explicit scan mode selection, candidate marking with Space/`a`, single-worker
  guard, cancellation through core flags, polled event loop (progress updates
  without keypresses), and proper terminal restoration. 13 unit tests cover
  consent gates, typed confirmation, single-worker guard, cancellation flag,
  pagination, and mode explicitness.
- **ddrescue fill-mode parity (`relift fill`)**: marks bad/untried mapfile
  ranges in a copy of an acquired image using a cyclic pattern that restarts
  per run (e.g., `BAD-SECTOR_`). The input image is never modified; output is
  create-new with destination separation enforced; mapfile must cover the image
  exactly. Dry-run mode reports planned fills without creating output. 8 unit
  tests cover status selection, pattern restart, dry-run, refusal of existing
  output, map validation, and raw-device refusal.
- **FAT allocation-table awareness (`relift scan --fat-table`, config
  `scan.fat_table`, MCP `relift_scan.fat_table`)**: the FAT scan now compares
  the two allocation-table copies and warns with the differing-byte count when
  they disagree (a healthy volume writes both identically, so any divergence is
  a stale/corrupted-table signal surfaced rather than hidden). An opt-in
  `--fat-table fat1|fat2|both` forces a single copy for damaged or stale
  tables; the default `both` preserves the historical FAT1-primary /
  FAT2-fallback behaviour exactly. Two new fixture tests (disagreement warning,
  forced-Fat1 ignores the secondary copy).
- **ext4magic-style jbd2 journal time window (`relift scan --journal-after
  / --journal-before`, config `scan.journal_after` / `scan.journal_before`,
  MCP `relift_scan.journal_after` / `journal_before`)**: opt-in epoch-second
  bounds on which journaled inode-table copies may rebuild a deleted inode's
  size/extent map. Copies whose inode ctime is after `--journal-before` are
  rejected (ext4magic's c_time > BEFORE rule); the newest-first search stops
  at a journaled deletion older than `--journal-after` (ext4magic's
  d_time < AFTER stop rule), which skips inode-reuse cycles from before the
  window. Active windows are disclosed in the journal-scan summary warnings
  and in each rebuild's provenance note; window bounds are recorded in the
  session options so resume reproduces the same selection. Three new
  fixture tests (accept within window, reject newer copy, two-transaction
  stop rule with an older deletion plus a usable older copy). Journaled
  directory-name recovery is not time-filtered (transactions carry no
  timestamps); full journal replay remains open.
- **NTFS "extra found" pass (`relift scan --ntfs-extra-found`, config
  `scan.ntfs_extra_found`, MCP `relift_scan.ntfs_extra_found`)**: a
  volume-wide search for FILE records that survive outside the live $MFT
  extents — the technique professional recovery suites (R-Studio, DMDE) use
  for moved, extended, or partially overwritten MFTs. Chunked streaming scan
  with boundary-overlap handling, exclusion of the live $MFT ranges, the
  first 16 metadata records at the MFT LCN, and the $MFTMirr area; strict
  structural revalidation of every hit; (name, sequence, size) dedup of
  orphan copies; `partial` confidence with `mft-extra:<offset>` record ids;
  resident/non-resident/encrypted $DATA handling matches the live scan.
  Three new unit tests on the synthetic NTFS fixture.
- **Photo forensics (`relift photo-forensics`, MCP `relift_photo_forensics`)**:
  bounded read-only JPEG/PNG analysis with ELA (optional heatmap PNG via
  destination safety), LSB chi-square, EXIF thumbnail mismatch, quantization
  quality estimate and non-standard-table detection, Benford DCT deviation, and
  trailing-data sniffing. Findings are explicitly heuristic, not proof.
- **Content dedup (`relift dedup`, MCP `relift_dedup`)**: SHA-256 grouping over
  files/directories with size prefilter, deterministic kept copy, JSON
  manifest, and optional collision-safe `--move-duplicates` outside the scanned
  roots. No symbolic-link following.
- **Format-aware known-content search**: `relift find --format NAME` and MCP
  `relift_find` `formats` reuse registered carving signatures and structural
  validators to return approved offsets, sizes, and confidence inside a window.
- **Mapfile-aware recovery and raw-access consent**: `recover --mapfile` strictly
  validates full-source ddrescue coverage, computes unique physical bytes needed
  by each candidate (excluding sparse holes, resident/extracted data, and unused
  slack), blocks bad/unfinished reads, preflights actual-size raw identity
  samples before fingerprint content, and emits per-file `source_coverage` plus
  summary `map_incomplete`. Strict skip is the default; `--allow-map-partial`
  explicitly zero-fills gaps and always yields partial, unverified output. MCP
  exposes the same policy. Device enumeration is metadata-only, and raw doctor/
  probe operations require an exact path and `allow_raw_device`.
- **Specification-correct `fs-check`**: all FAT32 FSInfo signatures at primary
  and BPB-selected backup locations, exFAT main/backup boot-region checksums,
  NTFS `$MFTMirr` cluster geometry and update-sequence fixups, and strict range
  validation. GUI boot checks now use the correct request envelope and raw-device
  confirmation.
- **GUI checkpoint resume and reports**: cancelled/failed/crashed sessions resume
  through the shared volume checkpoint; JSON/CSV/HTML/DFXML reports export through
  the streaming destination-validated engine.
- **Portable recovery lists**: filtered `list --selection-out` export and
  `recover --selection-file` import with bounded input and session/source/
  candidate revalidation. GUI **Export selection** preserves global rules and
  manual exceptions; **Import list** restores them as explicit IDs. Stale,
  duplicate, and wrong-source lists are refused.
- **Windows artifact parsing** (`relift win-artifacts`, `relift evtx`):
  EVTX event logs, `.lnk` shortcuts, `$Recycle.Bin $I`, `$UsnJrnl`,
  prefetch, Amcache, registry hive headers.
- **YARA scanning** (`relift yara`): embedded DFIR rules tuned for recovery
  triage (ransomware notes, SSH/PGP/bitcoin keys, crypto miners, exfiltration
  archives, browser cookies, Windows artifacts). YARA-X multi-block scanning
  carries 64 KiB overlap with global deduplicated caps; longer/unbounded patterns
  and whole-file module semantics are not guaranteed across blocks.
- **File preview engine** (`relift preview`): bounded read-only image
  thumbnails, text, PDF info, video/audio head, hex dump.
- **Browser artifact recovery** (`relift browser`, MCP `relift_browser`):
  schema-aware deep recovery (`--mode deep`, default `auto` falls back to the
  legacy scanner) identifies Chromium-family databases (`urls`/`visits`/
  `downloads`/`cookies`) and Firefox databases (`moz_places`/
  `moz_historyvisits`/`moz_bookmarks`/`moz_cookies`/`moz_formhistories`) by
  their `sqlite_schema` tables and maps decoded rows — including rows recovered
  from freeblocks, unallocated page gaps, and freelist pages (deleted history) —
  onto structured entries with Chromium/Firefox timestamp conversion, resolved
  URL foreign keys, and Chrome `Bookmarks` JSON parsing. Cookie values are
  reported exactly as stored; Chromium-encrypted blobs are flagged `encrypted`
  and never decrypted. The legacy HTTP/HTTPS string scanner remains as the
  fallback for databases too damaged to parse structurally.
- **Local HTTP API** (`relift serve`): read-only JSON API over a session.
- **Session merge & diff** (`relift session-merge`, `relift session-diff`):
  merge sessions deduplicating by content hash; diff by path+offset.
- **APFS deleted-file metadata recovery** (`crates/relift-core/src/fs/apfs.rs`):
  container superblock (NXSB) parsing, volume superblock (APSB) discovery by
  magic scan, Fletcher-64-checked scan of every container block for old
  file-system tree leaf nodes, and deleted inode/directory-record recovery
  from old nodes. Directory-tree paths are reconstructed by walking from the
  root directory (inode 2) through old directory records, so deleted files are
  reported with their original paths. Extent physical addresses may have been
  reused, so recovery is partial-by-design (reported as Partial confidence).
  Encrypted volumes (FileVault) are skipped. 13 unit tests; no real-volume
  validation yet.
- **F2FS deleted-file metadata recovery** (`crates/relift-core/src/fs/f2fs.rs`):
  superblock parsing (magic 0xF2F52010 at offset 1024), inode scanning across
  the volume for deleted (i_links=0) and live inodes, extent block pointer
  mapping, and inline data support. Copy-on-write means physical blocks may
  have been reused, so recovery is partial-by-design (reported as Partial
  confidence for deleted files). Paths fall back to inode numbers. 7 unit
  tests; no real-volume validation yet.
- **ReFS deleted-file metadata recovery** (`crates/relift-core/src/fs/refs.rs`):
  boot block parsing (magic "ReFS" at bytes 3..7), object record scanning
  across the volume for deleted and live objects, extent block pointer
  mapping. Copy-on-write means physical blocks may have been reused, so
  recovery is partial-by-design (reported as Partial confidence for deleted
  files). Paths fall back to object numbers. 9 unit tests; no real-volume
  validation yet.
- **ReiserFS deleted-file metadata recovery** (`crates/relift-core/src/fs/reiserfs.rs`):
  superblock parsing (magic "ReIsErFs"/"ReIsEr2Fs"/"ReIsEr3Fs" at offset 64 KiB),
  B+ tree node scanning for stat_data items (inode equivalents), extent block
  pointer mapping. Copy-on-write means physical blocks may have been reused, so
  recovery is partial-by-design (reported as Partial confidence for deleted
  files). Paths fall back to inode numbers; directory entry parsing not yet
  implemented. 9 unit tests; no real-volume validation yet.
- **ISO 9660 metadata recovery** (`crates/relift-core/src/fs/iso9660.rs`):
  Primary Volume Descriptor parsing (magic "CD001" at sector 16), directory
  record scanning for files and directories, extent block pointer mapping.
  Read-only by design (no deletions), but useful for extracting files from
  unmountable optical media. Paths fall back to extent locations. 7 unit tests;
  no real-volume validation yet.
- **UDF metadata recovery** (`crates/relift-core/src/fs/udf.rs`):
  Volume Recognition Sequence parsing ("BEA01"/"NSR02"/"NSR03"), Volume
  Descriptor Pointer and File Set Descriptor resolution, directory descriptor
  scanning for files and directories, extent block pointer mapping. Read-only
  by design (no deletions), but useful for extracting files from optical media.
  Paths fall back to extent locations. 5 unit tests; no real-volume validation
  yet.
- **ZFS deleted-file metadata recovery** (`crates/relift-core/src/fs/zfs.rs`):
  uberblock parsing (magic 0xBABEAC00 at label offsets), dnode scanning for
  deleted/freed dnodes with remaining block pointers, and ZAP leaf directory
  entry parsing. Copy-on-write means physical blocks may have been reused, so
  recovery is partial-by-design (reported as Partial confidence). Paths fall
  back to object numbers without MOS tree traversal. 11 unit tests; no
  real-volume validation yet.
- **XFS deleted-file metadata recovery** (`crates/relift-core/src/fs/xfs.rs`):
  superblock parsing, allocation-group inode scanning, deleted-inode
  (nlink=0) detection, freed-inode-with-extents detection (older-kernel
  xfs_undelete behavior), and extent-list extent decoding. Directory-entry
  scanning recovers original file names and paths from zombie directory
  entries (walked from root inode). Orphan inodes (no directory entry) are
  reported with Partial confidence. Candidates are reported with
  Verified/Partial confidence. 9 unit tests; no real-volume validation yet.
- **Optional external-engine orchestration** (`crates/relift-core/src/engines.rs`,
  `relift engines` CLI command): run PhotoRec, TSK `tsk_recover`, or GNU ddrescue
  on the same read-only source after validating destination separation. Engines
  are optional (missing binaries are `Unsupported`, never silently skipped) and
  preserve Relift's read-only/destination-safety guarantees. No engine binary is
  installed on the development host, so end-to-end engine runs are not yet
  validated; unit tests cover command-line syntax and destination validation.
- **NTFS LZNT1 compression** (`crates/relift-core/src/lznt1.rs`): variable-width
  phrase offsets, bounded decompressor, compression-unit grouping from 16-cluster
  runs, decompressing recovery writer. Fixture-validated end-to-end recovery of
  an 8 KiB zero file stored in two 4096-byte LZNT1 chunks.
- **FAT first-character recovery + FAT2 fallback**: deleted 8.3 first byte
  reconstructed from LFN checksum; secondary FAT copy used as fallback chain
  evidence; allocation bitmap ORs both FAT copies.
- **Partition repair plan** (`plan_partition_repair`): read-only GPT header/entry
  restoration, protective MBR repair, overlap and out-of-bounds reports with
  SHA-256 hashes for every proposed byte range. CLI: `relift partitions
  --repair-plan`. Bundle export (`--out-dir DIR`) writes proposed patch bytes
  plus `manifest.json` create-new only into a separate destination directory;
  nothing is applied automatically.
- **FAT12/16 dedicated end-to-end fixtures**: deterministic FAT12 and FAT16
  images with directory entries, LFN, cluster chains, first-character
  reconstruction, FAT2 fallback evidence, deleted/live/orphan and fragmented
  files. Covered by `recovers_fat12_fixture_bytes` /
  `recovers_fat16_fixture_bytes` SHA-256 byte-exact tests (`fat12_image`,
  `fat16_image` in `relift-testkit`).
- **ext2/3 dedicated end-to-end fixtures**: deterministic ext2 and ext3 images
  with 128-byte inodes, direct + single-indirect block mapping, deleted/live/
  orphan files, and ext3 `HAS_JOURNAL` compat flag. Covered by SHA-256 byte-exact
  tests (`ext2_image`, `ext3_image` in `relift-testkit`).
- **ext4 inline data >60 bytes**: inline data longer than 60 bytes recovered
  from the inode-body `system.data` xattr (first 60 bytes in `i_block`, tail in
  xattr value). Validates magic `0xEA020000`, `extra_isize`, xattr entries, and
  rejects external xattr inodes fail-closed. Covered by `ext4_inline_image`
  fixture and unit tests; wired into read/map/candidate.
- **fs-check breadth**: redundant copies now also checked for ext2/3/4 backup
  superblocks (`sparse_super`/`sparse_super2`, UUID/geometry, metadata_csum
  CRC32C), Btrfs superblock mirrors, the HFS+ alternate volume header, bounded
  XFS per-AG superblocks, and APFS checkpoint NXSB copies — alongside FAT32
  backup boot + FSInfo, exFAT backup boot region, NTFS last-sector backup boot,
  and NTFS `$MFTMirr`. Nothing is ever written to media.
- **MCP tool expansion (historical checkpoint):** `relift mcp` exposed 35 tools
  at that checkpoint (up from 22). New
  read-only tools: `relift_verify`, `relift_fs_check`, `relift_mapfile`,
  `relift_health`, `relift_evtx`, `relift_yara`, `relift_browser`,
  `relift_engines`. New write-capable tools: `relift_partitions_scan`
  (catalog/deep sub-sessions), `relift_partitions_repair` (confirm-gated bundle
  export), `relift_report` (confirm-gated report file), `relift_case`
  (confirm-gated mutations/export), and `relift_preview` (bounded 32 KiB). All
  source-opening tools gate raw devices behind `allow_raw_device`; auxiliary
  writes require `confirm: true`; pagination is advertised only on read-only
  tools.

**Current MCP inventory (2026-12-31):** the server exposes 44 tools. `relift_find`
searches exact known-file bytes or validator-approved files of selected formats
using streamed source reads, supports pagination and cooperative cancellation,
and keeps the same raw-device consent gate as other source-reading tools.
`relift_photo_forensics` adds read-only image heuristics, `relift_dedup`
adds a read-only duplicate-content report, and `relift_mobile` adds read-only
mobile-backup scanning.
- **Embedded web UI + HTTP Range** (`relift serve`): single-file offline UI at
  `GET /`, Range requests on content endpoints, `HEAD` support, per-connection
  threading, safe content types.
- **Expanded carving**: 480 validator-gated formats plus custom carvers,
  foremost-style signature DB import/export, and recursive container carving.
- **Encrypted-media detection and unlock:** BitLocker and LUKS1/LUKS2
  signatures are detected. LUKS1/LUKS2 passphrase/keyfile verification and
  BitLocker recovery-key/user-password/startup-key/clear-key verification are
  implemented (`relift unlock --out`, `DecryptedSource`, `relift scan --unlock`)
  with digest/tag-verified keys, multi-key-slot support, PBKDF2/Argon2 or
  SHA-256 stretch KDFs, AES-XTS/AES-CBC, and AES-CCM key wrapping. Validation
  uses IEEE P1619/RFC vectors plus independent Python-generated LUKS1/LUKS2 and
  BitLocker fixtures with byte-exact decrypted output. VeraCrypt non-system
  file-based volume unlock is also implemented with CRC-verified headers and
  fail-closed wrong credentials; APFS FileVault unlock is also implemented
  via PBKDF2-HMAC-SHA512 key derivation and RFC 3394 AES key wrapping, with
  AES-XTS decryption; wrong credentials fail closed.
  cryptsetup/BitLocker/VeraCrypt-tool-produced OS media and known-answer
  fixtures are still required before claiming real-media validation.

- **Registry parsing** (`registry.rs`, `relift_registry` MCP tool): real REGF
  hive parser with hbin cell, NK key, VK value, subinfo list, LF/LH/LI/RI
  index, and sequence/checksum validation. Bounded reads, cycle/depth guards,
  and warnings instead of invented data. `winartifacts::scan` uses it to parse
  `regf` via `registry::parse`. JSON output injects `key_count`/`value_count`.
  Hive signing, transaction logs, and .LOG1/.LOG2 replay are not implemented.

- **EXIF GPS** (`exif.rs`): `gps_coordinates()`, `gps_gpx()`, and
  `gps_geojson()` extract lat/long/altitude from GPS IFD tags, with GPX and
  GeoJSON serialization. Zone-less timestamps parse as UTC via
  `util::rfc3339_to_unix`.

- **Timeline export** (`timeline.rs`): Bodyfile and Mactime formats added
  alongside CSV/JSONL. Unknown fields emit as `0`; exported through
  `relift timeline --format bodyfile|mactime` and MCP `relift_timeline`.

- **Carve scoring and alias limits:** EPUB and ODF mimetype packages score 96
  (outranking `zip64` at 95). OOXML document/template/macro variants score 96
  with exact `[Content_Types].xml` main content-type validation (including
  deflated entries). ZIP/package validators must score ≥96 to beat `zip64`;
  Pages/Numbers/Affinity are lowercase ZIP aliases at base ZIP score 94 unless
  app-specific evidence (Keynote `Index/*Slide*.iwa`, `index.apxl`) proves it.
  APPX/MSIX and APPXBUNDLE/MSIXBUNDLE share manifest evidence; the earlier
  marker wins the tie. CBZ/CBR/CBT require image-entry majority; CB7/CBA remain
  base aliases below canonical 7z/ACE. JAR excludes archives carrying
  other-package identity entries (WAR/EAR/OXT/APK/IPA/VSIX/XPI) so they are not
  masked. XPS/OXPS are distinguished via extracted `[Content_Types].xml`
  fixed-document evidence and exact `_rels/.rels` relationship URIs; each
  rejects the opposite family. ASF/WMA/WMV use parsed Stream Properties Object
  GUIDs with size ≥72; extent stays partial (header only).

- **Windows Volume Shadow Copy inspection (`crates/relift-core/src/vss.rs`,
  CLI `relift vss`, MCP `relift_vss`)**: read-only decoder for the VSS volume
  header at offset `0x1e00`, the linked catalog of snapshots, store block lists
  with forwarders/overlays, block-range lists, and current/previous unused-block
  bitmaps. `VssCatalog::read` lists snapshots (GUIDs, creation times, machine
  names, store locations) and `VssCatalog::open_snapshot` reconstructs one
  snapshot's view of the volume as a `ReadOnlySource` layering the selected
  store and every newer store over the current volume, following forwarders,
  unioning overlay sectors, and zeroing blocks the newest bitmap(s) mark unused.
  `write_snapshot_to` streams the reconstruction to a new file with a SHA-256.
  The CLI lists stores (`relift vss <source>`) and exports a snapshot to a new
  image on a separate volume (`--store N --out FILE`); export is refused when
  reconstruction metadata has any problem. Synthetic fixture tests cover the
  volume header, catalog, store info, block lists, forwarders, overlays,
  bitmaps, sorted snapshot chain, truncated/loop/invalid metadata, out-of-range
  volumes, and oversized source declarations (25 unit tests). Not yet validated
  against real Windows-created shadow copies; damage is reported, never
  silently ignored.

## Release gaps

- The v1.0.0 release is unsigned and not notarized. Its tag says `1.0.0`, while
  bundled application metadata and asset filenames still say `0.1.0`.
- The release workflow now verifies that source version files agree with each
  other and with the release tag, refuses branch-triggered release builds, and
  blocks overwriting a published release. The source-to-release version choice
  remains an owner decision. Future checksum generation waits for both SBOMs
  and covers all 14 payload assets (12 binaries and two SBOMs), then attaches
  the checksum manifest; v1.0.0 remains unchanged. The workflow also requests
  build-provenance attestations for every downloaded release asset after the
  checksum manifest is created. That step has not yet run for a published
  release, and it does not make the artifacts OS-code-signed or notarized.
- Release artifact generation is now gated on format/lint, workspace tests,
  frontend checks, production build, and a full npm audit. This workflow change
  has been exercised locally at the component level but has not yet run on
  GitHub Actions.
- Package-manager manifests are maintained under `packaging/` for Homebrew,
  winget, Scoop, AUR (PKGBUILD and PKGBUILD-bin), Flatpak, Snap, Chocolatey,
  and Nix (default.nix and flake.nix). The Nix expressions build the
  checked-out source and therefore carry no unverified release hash; submitted
  packages must pin a vetted revision. Chocolatey text now matches the support
  matrix instead of advertising quarantined metadata parsers. No
  package-manager submission has been accepted: Homebrew, Scoop, and Flathub
  PRs are closed unmerged; winget remains open but unmerged with validation and
  CLA blockers; AUR and Snap have not been submitted. No manifest has been
  installed as clean-environment release evidence in this session. See
  [`../../SUBMISSION_GUIDE.md`](../../SUBMISSION_GUIDE.md).
- Linux ARM64 is cross-compiled for the CLI only; GUI bundles are x86_64.

## Deliberate exclusions (not bugs)

- No simulated or mock results; every fixture-validated recovery is compared
  byte-for-byte with SHA-256.
- Legacy screenshot/video assets remain unverified under `docs/assets/` and are
  not used in the README. A separate real-app capture set using only synthetic
  data is documented at `docs/assets/demo/verified-2026-11-28/`.
- No telemetry; default offline.
- Unsupported filesystems are identified and reported, never silently claimed.
