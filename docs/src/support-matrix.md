# Support Matrix

This matrix separates what is implemented and fixture-tested from what is only
identified or experimental. It is intentionally conservative: a checkmark
means there is code plus at least a deterministic fixture or end-to-end test.

## Filesystem support

| Filesystem | Metadata undelete | Status | Notes |
|------------|-------------------|--------|-------|
| FAT12/16/32 | ✓ | Fixture-validated | Directory entries, LFN, cluster chains, deleted first-character reconstruction from LFN checksum, FAT2 secondary-table fallback chain evidence |
| exFAT | ✓ | Fixture-validated | Entry sets, allocation bitmap, NoFatChain |
| NTFS | ✓ | Fixture-validated | $MFT records, resident/non-resident data, sparse runs, $ATTRIBUTE_LIST extension records, named alternate data streams, $I30 directory-index slack, LZNT1 compressed-unit decompression |
| ext2/3/4 | ✓ | Fixture-validated | Inodes, direct/indirect blocks, extent trees, sparse/unwritten runs, JBD2 journal recovery |
| HFS+ | ✓ | Fixture-validated | Catalog B-tree leaf-node parsing; linked + slack-recovered orphaned records; CNID-based path resolution via thread records |
| APFS | Partial | Experimental (parser-tested) | Container superblock (NXSB) and volume superblock (APSB) parsed; Fletcher-64-checked scan of all blocks for old file-system tree leaf nodes recovers deleted inodes and directory records with reconstructed original paths (walked from root inode 2). decmpfs decompression (methods 3/4 zlib, 7/8 LZVN) supported for compressed files. Extent physical addresses may have been reused, so recovery is partial-by-design. Encrypted volumes (FileVault) are skipped. |
| Btrfs | Partial | Experimental (parser-tested) | 101-byte tree headers, 25-byte items, 33-byte key pointers, inode items, and directory items have deterministic synthetic tree fixtures; inode and directory metadata can be listed. Extent/chunk mapping is not implemented, so non-empty file content is not recovered |
| XFS | Partial | Experimental (parser-tested) | Superblock parsed; AG inode scan recovers deleted (nlink=0) and freed inodes with remaining extent records (older-kernel xfs_undelete behavior). Directory entry scanning recovers original paths from zombie directory entries (walked from root inode). Extent-list format decoded; B+tree-mapped files reported metadata-only. Orphan inodes (no directory entry) reported with Partial confidence. |
| UDF | Partial | Experimental (parser-tested) | Volume Recognition Sequence parsing, Volume Descriptor Pointer and File Set Descriptor resolution, directory descriptor scanning for files and directories, extent block pointer mapping. Read-only by design (no deletions), useful for optical media. Paths fall back to extent locations. |
| ISO 9660 | Partial | Experimental (parser-tested) | Primary Volume Descriptor parsing, directory record scanning for files and directories, extent block pointer mapping. Read-only by design (no deletions), but useful for extracting files from unmountable optical media. Paths fall back to extent locations. |
| ReiserFS | Partial | Experimental (parser-tested) | Superblock parsing, B+ tree node scanning for stat_data items (deleted and live inodes), extent block pointer mapping. Copy-on-write means physical blocks may have been reused, so recovery is partial-by-design. Paths fall back to inode numbers; directory entry parsing not yet implemented. |
| ReFS | Partial | Experimental (parser-tested) | Boot block parsing, object record scanning for deleted and live objects, extent block pointer mapping. Copy-on-write means physical blocks may have been reused, so recovery is partial-by-design. Paths fall back to object numbers. |
| F2FS | Partial | Experimental (parser-tested) | Superblock parsing, inode scanning for deleted (i_links=0) and live inodes, extent block pointer mapping. Copy-on-write means physical blocks may have been reused, so recovery is partial-by-design. Paths fall back to inode numbers. |
| ZFS | Partial | Experimental (parser-tested) | Uberblock parsing, dnode scanning for deleted/freed dnodes with remaining block pointers, ZAP leaf directory entry parsing. Copy-on-write means physical blocks may have been reused, so recovery is partial-by-design. Paths fall back to object numbers without MOS tree traversal. |
| LVM2 | ✓ | Fixture-validated | PV label parsing, text-format metadata parsing, LV segment mapping, read-only virtual LV assembly (`relift lvm detect|assemble|scan`) |

**Legend**

- **Fixture-validated** — exercised by the deterministic testkit and end-to-end
  scan → recover → SHA-256 tests.
- **Experimental (probe-tested)** — parser exists and is wired into scan; probe
  detection has a deterministic fixture, but metadata-based deleted-file
  recovery has not been validated against a fixture or real volume.
- **Experimental (parser-tested)** — deterministic synthetic on-disk layout
  fixtures exercise parser structure, but content mapping and real-volume
  behavior are not validated.
- **Identified only** — detected and reported; no metadata recovery.

## Platform support

| Platform | Build status | Runtime status | Notes |
|----------|--------------|----------------|-------|
| Windows x64 (MSVC) | Built locally and in CI | Synthetic fixtures run locally and in CI | Raw devices require elevation |
| Windows ARM64 | Untested | Untested | No prebuilt artifact yet |
| macOS CI runner | Built and tested in CI | Synthetic fixtures run in CI; no raw-device validation | Raw-device destination safety fails closed |
| Linux x86_64 | Built and tested in CI | Synthetic fixtures run in CI; no physical-device validation | Raw devices may require root |
| Linux ARM64 | Cross-build target | Not exercised | CLI archive built by the release workflow |
| Linux musl | Not built | Not built | Planned |

Raw-device access is implemented with a read-only handle on each platform:

- **Windows:** `CreateFileW` with `GENERIC_READ` only.
- **Linux:** `open(..., O_RDONLY)`.
- **macOS:** `open(..., O_RDONLY)`; destination checks fail closed.

There is no io_uring, `O_DIRECT`, or OS-specific direct-I/O path.

## Image format support

| Format | Read | Write | Notes |
|--------|------|-------|-------|
| Raw image (`.img`, `.dd`, `.001`, any block file) | ✓ | ✓ | Imaging writes a raw image plus SHA-256 manifest |
| E01/S01 (EWF1), VHD/VHDX, VMDK, QCOW/QCOW2, VDI, AFF4, DMG/UDIF, Parallels HDD/HDS | ✓ | Fixture-tested | Integrated with `scan`/`recover`/`image` through `open_source`; read-only |
| Ex01 (EWF2), L01 | ✗ | ✗ | Not implemented; convert to raw first |

## Carved format support

Every emitted carve must pass a structural validator. The registry contains
329 format identifiers, including marker-only entries that cannot emit
candidates yet. This count is not the number of equally mature, fixture-tested,
or end-to-end-validated formats.

| Category | Formats |
|----------|---------|
| Images | JPEG, PNG, GIF, BMP, TIFF, WebP, HEIC, AVIF, TGA, PCX, PBM, PGM, PPM, ICO, ICNS, CUR, EMF, WMF, PSD, XCF, CDR, AI, EPS, PS, EXR, HDR, ORF, RW2, X3F, CRW, CR3, RAF, MRW, DDS, NIfTI (NII) |
| Documents | PDF, DOCX, XLSX, PPTX, DOC, XLS, PPT, PUB, WPD, WPS, XLR, RTF, TEX, LYX, FB2, PAGES, NUMBERS, KEY, DWG, DXF |
| Medical | DICOM (DCM) |
| Key stores | KeePass (KDBX, KDB) |
| Archives and containers | ZIP, ZIP64, 7z, RAR4, RAR5, gzip, bzip2, xz, zstd, TAR, ISO 9660, CAB, ACE, ARJ, LZH, LZO, PAR2, RPM, XAR, DEB, BKF, ARC, ZOO, WIM, APK, ZPAQ |
| Columnar / data | Parquet |
| Video | MP4/ISO-BMFF, MKV, MPEG-TS, FLV, SWF, MXF, DPX, VOB, ASF, AVI |
| Audio | MP3, WAV/RIFF, Ogg, FLAC, AMR, AAC, M4A, WMA, AIFF, AU, MID, IT, XM, S3M, MOD, APE, VOC, SPX, WV, TTA |
| Databases | SQLite, MDB, ACCDB |
| System | PST/OST, LNK, EVTX, DBX, MSG, MBX, EML, NSF |
| Executables | PE (EXE/DLL/SYS), ELF, Mach-O, Java Class, DEX, COM, WebAssembly (WASM) |
| Fonts | TTF, OTF, WOFF, WOFF2, PFB |
| Disk / forensic | E01 (EnCase), GHO, DAR |
| Apple | Plist (binary and XML), AppleSingle |
| Game / ROM | NES |

**Not emitted:** Shn (Shorten), NSF (Lotus Notes), VFD, ROM, N64, GBA, SFC,
BIN have no working validator in this build and are not emitted despite having
markers. Formats without a registered validator are likewise not emitted. MOV is
classified as MP4/ISO-BMFF; WebM is classified as MKV. Signatures shared by
several formats (`PK\\x03\\x04`, `RIFF`, `ftyp`, the OLE magic) are matched once
per scan; every matching format is validated at that offset and the strongest
result wins, so DOCX/XLSX/PPTX are not reported as generic ZIP, WebP and AVI are
not reported as WAV, and HEIC/AVIF are not reported as generic MP4.

**Unallocated-space carving.** `relift scan --mode deep --carve --unallocated`
restricts carving to blocks the filesystem's allocation metadata (FAT, exFAT,
NTFS, ext2/3/4) marks as free, so live files are not re-carved. Unsupported
filesystems are refused with a clear error.

**Entropy hint.** Carved candidates record a Shannon-entropy sample of their
content prefix (`entropy` field), usable with the `entropy:7.0-8.0` filter to
spot overwritten or random junk. Recognized formats short-circuit this because
legitimately compressed/encrypted files are also high-entropy; it is a hint,
never proof.

The `registered_format_count_is_stable` unit test fails when the marker set
changes, so this table cannot drift silently.

## Encrypted media

Relift detects BitLocker and LUKS1/LUKS2 signatures. Credential-based unlock and
decryption are **not implemented** for BitLocker, LUKS, or APFS FileVault. The
previous experimental derivation did not validate the formats' key metadata and
has been disabled rather than allowed to accept arbitrary credentials.

Unlock or convert a **separate copy** with a validated external tool, then scan
the resulting plaintext image. Relift does not crack passwords or bypass
encryption, and it never modifies the encrypted source.

## Feature matrix

| Feature | CLI | GUI | Notes |
|---------|-----|-----|-------|
| Device enumeration | ✓ | ✓ | `relift devices` |
| Quick scan (metadata) | ✓ | ✓ | `--mode quick` |
| Deep scan (carve) | ✓ | ✓ | `--mode deep` / `--carve` |
| Unallocated-space carving | ✓ | ✗ | `--unallocated`; FAT/exFAT/NTFS/ext only |
| Keep partial results after stopping a scan | ✓ | ✓ | Scan cancellation preserves candidates already written to the session |
| Resume an interrupted scan from a checkpoint | ✓ | ✓ | CLI `--resume` or GUI **Resume scan** on cancelled/failed sessions; volume-level checkpoint. Completed volumes are skipped and the interrupted volume is rescanned from its start. Source kind, size, sampled fingerprint, and raw-device ID must match |
| Resume interrupted imaging | ✓ | ✗ | CLI `relift image --resume` validates source identity and the saved prefix; checkpoints are 256 MiB by default |
| Live file listing | ✓ | ✓ | `--live` |
| Filter by extension/confidence | ✓ | ✓ | Filter expressions |
| Advanced filters (size, entropy, state, method, dates) | ✓ | ✗ | `size:>=1M`, `entropy:7.0-8.0`, `state:carved`, `method:fat-directory`, `modified-after:2026-01-01` |
| Portable recovery-selection lists | ✓ | ✓ | CLI `list --selection-out` + `recover --selection-file`, or GUI **Export selection** / **Import list**; session/source/candidate revalidation |
| Preview (text/hex/metadata) | ✓ | ✓ | CLI previews files on disk; GUI reads bounded candidate extents directly from the source |
| SHA-256 verification | ✓ | ✓ | Default on |
| Destination safety | ✓ | ✓ | Raw-device same-disk session/recovery destinations are blocked; image-file session, report, image, and recovery output must use a different storage volume |
| Disk imaging | ✓ | ✗ | CLI only |
| Lost-partition signature scan | ✓ | ✗ | `relift partitions-scan`; estimated candidates for review, no table repair |
| Bad-sector retries and retry passes | ✓ | ✗ | `--retries` and `--retry-passes`; unreadable ranges are zero-filled |
| Damaged-media rescue state machine | ✓ | ✗ | `relift image --rescue`: copy → trim → sweep → scrape → retry; mapfile import/export |
| ddrescue mapfile import | ✓ | ✗ | `relift mapfile --summary|--validate|--json`; `--rescue-mapfile` on `relift image` |
| TOML config defaults | ✓ | ✗ | `--config` applies to scan, list, and recover; CLI values override config |
| JSON output | ✓ | ✗ | `--json` |
| JSON/CSV/HTML reports | ✓ | ✓ | `relift report` or the GUI report-format picker |
| DFXML forensic report | ✓ | ✓ | `relift report --format dfxml` or GUI DFXML export; byte-run provenance |
| Shell completions | ✓ | ✗ | `relift completions` |
| Self-tests (`doctor`) | ✓ | ✓ | Permission and device checks |
| `relift info` (source/session inspection) | ✓ | ✗ | `--json` supported |
| `relift verify` (SHA-256 audit of recovered files) | ✓ | ✗ | Re-reads outputs against stored hashes |
| `relift session` (session inspection) | ✓ | ✗ | Full session header and summary |
| `relift self-update` (update status) | ✓ | ✗ | Offline-by-default; `--check` only |
| `relift mcp` (MCP server, stdio) | ✓ | ✗ | 22 tools; raw-device and write gates enforced |
| `relift fuzzy` (ssdeep/sdhash) | ✓ | ✗ | `--compare`, `--against`, JSON |
| `relift sqlite` (deleted-row carver) | ✓ | ✗ | `--live`, `--limit`, JSON; `--include-wal`/`--include-journal` carve checksum-verified companion page images |
| `relift salvage` (ZIP recovery) | ✓ | ✗ | `--dest`, `--zip`, `--allow-bad-crc`, JSON |
| `relift entropy` (Shannon heatmap) | ✓ | ✗ | `--summary`, `--html`, JSON |
| `relift win-artifacts` ($Recycle.Bin / USN) | ✓ | ✗ | `--min-year`, JSON |
| `relift lvm` (LVM2 detect/assemble/scan) | ✓ | ✗ | `--pv`, `--vg`, `--lv`, `--session`, JSON |
| Signature DB import (`--signature-db`) | ✓ | ✗ | Foremost-style .conf parsing, custom carver compilation |
| Signature DB export (`--signature-db-export`) | ✓ | ✗ | Writes registered formats as .conf without touching any source |
| `relift fs-check` (boot-sector/superblock redundancy) | ✓ | ✓ | Read-only; FAT32 primary/backup FSInfo signatures + BPB-selected backup boot, exFAT main/backup 12-sector boot-region checksums, NTFS $MFTMirr with cluster geometry + update-sequence validation |
| Partition repair plan (`partitions --repair-plan`) | ✓ | ✗ | Read-only GPT header/entry restoration, protective MBR, overlap reports; SHA-256 per proposed byte range; nothing written to source |
| Embedded web UI (`serve` at `GET /`) | ✓ | ✗ | Single-file offline UI; no network assets; no telemetry |
| HTTP Range requests (`candidates/:id/content`, `raw?path=`) | ✓ | ✗ | `Range: bytes=` header supported; `HEAD` on all routes |
| Lost-partition deep scan (`partitions-scan --deep`) | ✓ | ✗ | Scans each found range into `{session}/lost-NN` sub-sessions |
| Extended artifacts (`--histogram`/`--wordlist`/`--out-dir`) | ✓ | ✗ | 18 indicator kinds; bulk_extractor-style histograms and wordlists |
| Recovery-chance scoring (FAT/exFAT/ext) | ✓ | ✗ | Deleted files with reallocated clusters/blocks downgraded to Partial |
| `relift triage` (type counts, duplicates, mismatches) | ✓ | ✗ | SHA-256 content dedup over a recovered directory |
| `relift identify` (content type identification) | ✓ | ✗ | Same structural validators as carving; JSON |
| Parallel carving (`--jobs`) | ✓ | ✗ | `scan.jobs` config key |
| Recursive carving (`--recursive-depth`) | ✓ | ✗ | `scan.recursive_depth` config key |

## Known limitations

See `docs/GAP_REPORT.md` and `docs/limitations.md` for the full list.



