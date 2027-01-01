# Support Matrix

This matrix separates what is implemented and fixture-tested from what is only
identified or experimental. It is intentionally conservative: a checkmark
means there is code plus at least a deterministic fixture or end-to-end test.

## Filesystem support

| Filesystem | Metadata undelete | Status | Notes |
|------------|-------------------|--------|-------|
| FAT32 | ✓ | Fixture-validated | End-to-end SHA-256 recovery; directory entries, LFN, cluster chains, first-character reconstruction, FAT2 fallback evidence; FAT1/FAT2 disagreement is reported and `--fat-table fat1\|fat2\|both` forces a copy |
| FAT12/16 | ✓ | Fixture-validated | Dedicated deterministic FAT12 and FAT16 end-to-end SHA-256 recovery fixtures; shares FAT directory/LFN, cluster chain, first-character reconstruction, FAT2 fallback evidence, and `--fat-table` copy selection |
| exFAT | ✓ | Fixture-validated | Entry sets, allocation bitmap, NoFatChain |
| NTFS | ✓ | Fixture-validated | MFT records, resident/non-resident data, sparse runs, multi-record DATA and split MFT mappings, bounded attribute lists, ADS, $I30 slack, LZNT1; zero-length streams and uninitialized tails are authoritative. Split nonresident attribute lists and unreachable bootstrap extensions fail closed. Opt-in `--ntfs-extra-found` pass scans the volume for FILE records outside the live $MFT extents (moved/extended/overwritten tables); hits require the same structural validation and are reported `partial` with `mft-extra:` ids |
| ext4 | ✓ | Fixture-validated | Inodes, direct/indirect blocks, depth-aware extent trees with cycle budgets, sparse/unwritten runs, inline data (up to 60 bytes in `i_block`, longer data via inode-body `system.data` xattr), JBD2 recovery: journaled inode-table copies rebuild cleared sizes/extents, and journaled directory blocks restore deleted-file names and parent paths (`ext4_journal_dir_image` end-to-end fixture) |
| ext2/3 | ✓ | Fixture-validated | Dedicated deterministic ext2 and ext3 end-to-end SHA-256 recovery fixtures with 128-byte inodes, direct + single-indirect mappings, deleted/live/orphan files; ext3 declares `HAS_JOURNAL` and shares the JBD2 journal recovery path. Real-media validation remains pending |
| HFS+ | ✓ | Fixture-validated | Catalog B-tree leaf-node parsing recovers linked and slack-recovered deleted records with original paths via thread records; end-to-end SHA-256 recovery test passes (`recovers_hfsplus_catalog_slack_files`). Real-media validation remains pending |
| APFS | ✓ | Fixture-validated | Old file-system tree node scan recovers deleted inodes and directory records from checksummed leaf nodes preserved in free space; extent records map content to physical blocks; end-to-end SHA-256 recovery test passes (`recovers_apfs_deleted_files`). Real-media validation remains pending |
| Btrfs | Disabled | Quarantined | Identified; synthetic tree-layout tests exist, but subvolume/chunk/extent mapping and real-media recovery are not validated |
| XFS | Disabled | Quarantined | Identified; malformed-input arithmetic is bounded, but normal recovery is disabled pending real XFS extent/inode conformance media |
| UDF / ISO 9660 | Disabled | Quarantined | Identified; experimental live-listing parsers are excluded from deleted-only scans pending correct real-layout validation |
| ReiserFS / ReFS / F2FS / ZFS | Disabled | Quarantined | Identified; heuristic experimental parsers are excluded from normal recovery pending real-format conformance evidence |
| LVM2 | ✓ for linear/striped | Fixture-validated (assembly) | Detection plus read-only assembly for linear and striped segment types via `relift lvm detect|assemble|scan`; destination safety enforced against PV member images. Mirror, thin provisioning, and clustered LVM remain quarantined |
| Linux MD RAID | ✓ | Fixture-validated (formula) | Read-only `relift raid detect/assemble/image` for linear/0/1/4/5/6/10-near member images, per-member data offsets, mirror fallback, one-missing parity rebuild (RAID 4/5/6; RAID 6 one-disk rebuilds are Q-verified), and blind geometry. Placement math transcribed from the Linux kernel and validated against an independent testkit generator and hand-computed golden vectors; no mdadm-created or physical-array validation yet. DDF layouts 8-10, RAID10 far/offset, and raw members fail closed |

**Legend**

- **Fixture-validated** — exercised by the deterministic testkit and end-to-end
  scan → recover → SHA-256 tests.
- **Experimental (parser-tested)** — deterministic synthetic fixtures exercise
  isolated parser structure, not interoperability with a real filesystem.
- **Quarantined** — identified and reported, but excluded from normal metadata
  recovery until independently produced real-format images prove exact behavior.
  Deep carving may still find content; low-level parser tests are not support.
- **Variant evidence pending** — implemented in a shared parser, but the named
  variant lacks its own end-to-end scan → recover → SHA-256 fixture.

## Platform support

| Platform | Build status | Runtime status | Notes |
|----------|--------------|----------------|-------|
| Windows x64 (MSVC) | Built locally and in CI | Synthetic fixtures run locally and in CI; one 128 GB USB NTFS SSD scan/recovery lab on 2026-12-11 | Raw devices require elevation; the lab observed deleted-cluster TRIM, not failing-drive behavior |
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

## Damaged-media and raw-access safety

| Capability | Status | Evidence / boundary |
|---|---|---|
| Metadata-only device enumeration | ✓ | Default listing does not open or fingerprint raw devices; unprobed access is not reported as readable |
| Default local doctor | ✓ | Raw check is explicitly not run; exact-path raw checks require `allow_raw_device` |
| ddrescue-map enforcement on recovery reads | ✓ | Strict full-source map validation and source-adapter tests prove bad/unfinished ranges are not read; raw actual-size and identity-sample preflight runs before fingerprint content |
| Candidate map coverage | ✓ | Good/bad/untried bytes account for logical size, overlap, sparse holes, compressed stored segments, resident/extracted data, and unused slack |
| Partial map recovery | Opt-in | `--allow-map-partial` zero-fills missing ranges; output is partial and `verified=false` |
| GUI mapfile selection | Implemented | GUI supports mapfile selection and strict skip behavior; zero-filled partial recovery is opt-in and remains unverified |
| Rescue-map coverage view | ✓ | Desktop domain inspection displays good/bad/unknown totals and a bounded 512-range table; all runs are included in accounting |
| Physical raw destination separation | ✓ | One authorized 2026-12-16 Windows TESTS-volume check refused a same-disk session with exit 3 and created no output; this does not validate other OSes or device layouts |
| Physical failing-drive validation | Not performed | Physical SSD labs were not failing-drive tests; damaged-range tests use synthetic sources and injected read errors |

## Image format support

| Format | Read | Write | Notes |
|--------|------|-------|-------|
| Raw image (`.img`, `.dd`, `.001`, any block file) | ✓ | ✓ | Imaging writes a raw image plus SHA-256 manifest |
| E01/S01 (EWF1), VHD/VHDX, QCOW/QCOW2, VDI | ✓ | Experimental fixture-tested | Read-only through `open_source`; QCOW2 ancestry/cycle/missing-parent checks fail closed, while VHDX/VDI differencing layouts are rejected. Real tool-produced corpus and failing-container behavior remain incomplete |
| VMDK, AFF4, DMG/UDIF, Parallels HDD/HDS | Quarantined | ✗ | Normal source opening rejects these formats pending real-format conformance validation; convert a copy to raw with a validated external tool |
| Ex01 (EWF2), L01 | ✗ | ✗ | Not implemented; convert to raw first |

## Carved format support

Every emitted carve must pass a structural validator. The registry contains
480 format identifiers, including marker-only entries that cannot emit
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

Relift detects BitLocker and LUKS1/LUKS2 signatures. VeraCrypt and TrueCrypt
headers expose no reliable plaintext magic, so they are never guessed from
short markers; VeraCrypt volumes are unlocked only when explicitly selected
with `--unlock veracrypt`.

**LUKS1/LUKS2 unlock is implemented** (`relift unlock`):

- Passphrase or keyfile credentials (multiple active key slots are tried).
- Key derivation: PBKDF2-HMAC-SHA1/SHA256/SHA512 and Argon2i/Argon2id (LUKS2).
- Cipher: AES-XTS (`xts-plain64`), 256- or 512-bit keys, 512/1024/2048/4096-byte
  sector sizes, with `--offset` for a LUKS volume inside a larger image.
- The recovered volume key is verified against the on-disk digest (LUKS1
  `mkDigest`, or the LUKS2 digest assigned to the key slot) before plaintext is
  exposed. Wrong credentials fail closed with an explicit error.
- `--out` writes the decrypted payload to a create-new file on a **separate
  storage volume** (same-volume and existing destinations are refused). Without
  `--out`, only credential verification and volume metadata are returned.
- Unsupported ciphers, KDFs, authenticated/integrity segments, multiple or
  missing data segments, and excessive KDF parameters fail closed.
- Validation: IEEE P1619 AES-XTS vectors and RFC PBKDF2/HMAC vectors in unit
  tests, plus independent Python-generated LUKS1/LUKS2 fixtures verified
  through the CLI with byte-exact decrypted output. cryptsetup/OS-produced media
  is not yet part of the validation corpus.

**BitLocker unlock is implemented** (`relift unlock`, `relift scan --unlock`):

- Clear key (raw 32-byte VMK), startup key / .BEK file (32 bytes), user password
  (SHA-256(SHA-256(UTF-16LE)) + stretch KDF), and recovery password (48-digit,
  dash-separated; each group divisible by 11; quotients as u16 LE) protectors.
- AES-CCM key wrapping (VMK and FVEK entries) with full tag verification.
- Cipher: AES-128-CBC (0x8002), AES-256-CBC (0x8003), AES-128-XTS (0x8004),
  AES-256-XTS (0x8005).
- Wrong credentials and tampered AES-CCM tag/ciphertext fail closed with no
  plaintext emitted.
- `--out` writes the decrypted payload to a create-new file on a **separate
  storage volume**. Without `--out`, only credential verification and volume
  metadata are returned.
- Validation: independent Python-generated BitLocker fixtures verified through
  the CLI with byte-exact decrypted output for all four protector types.

**VeraCrypt unlock is implemented** (`relift unlock`, `relift scan --unlock`):

- Password credentials for non-system, file-based volumes; V1/V2 normal and
  hidden layouts are tried automatically. Keyfiles are rejected for VeraCrypt.
- XTS mode; the registered cipher set and cascades (AES, Serpent, Twofish,
  Camellia, Kuznyechik) and the HMAC/Argon2id PRF family are supported. The
  PIM is fixed at the VeraCrypt default (not yet exposed via CLI).
- The recovered master key is verified against the on-disk CRC32 digests before
  plaintext is exposed. Wrong credentials and tampered headers fail closed.
- `--out` writes the decrypted payload to a create-new file on a **separate
  storage volume**. `scan --unlock veracrypt` scans the decrypted view in one
  step; recovery must use the separate plaintext image.
- Validation: VeraCrypt EncryptionTest.cpp cipher vectors in unit tests;
  VeraCrypt-produced media is not yet part of the validation corpus.

**APFS FileVault unlock is implemented** (`relift unlock`, `relift scan --unlock`):

- Password credentials via PBKDF2-HMAC-SHA512 key derivation and RFC 3394 AES key wrapping
- AES-XTS decryption (256-bit data key + 256-bit tweak key) via `ApfsDecryptedSource`
- The recovered volume key is verified against on-disk CRC32 digest before plaintext is exposed
- Wrong credentials fail closed with an explicit error
- `--out` writes the decrypted payload to a create-new file on a **separate storage volume**
- Unit-tested with RFC PBKDF2/HMAC vectors, RFC 3394 key-wrap test vectors, and independent Python-generated APFS crypto fixtures
- cryptsetup/OS-produced media is not yet part of the validation corpus

**Not implemented (fail closed):** none of the four supported encryption schemes remain unimplemented. For LUKS1/LUKS2, BitLocker, VeraCrypt, and APFS FileVault, unlock to a separate plaintext image with `relift unlock --out`, then scan that image, or scan the decrypted view directly with `scan --unlock`. For other schemes, unlock or convert a **separate copy** with a validated external tool, then scan the resulting plaintext image.

Before filesystem probing on each volume, Relift checks for a BitLocker or
LUKS signature at the volume start. A detected wrapper is reported in the
volume's filesystem report with guidance and a warning, and metadata recovery,
signature carving, and fragmented carving are skipped for that volume. Other
unencrypted volumes in the same image still scan normally.

Relift does not crack passwords or bypass encryption, and it never modifies
the encrypted source.

## Feature matrix

| Feature | CLI | GUI | Notes |
|---------|-----|-----|-------|
| Device enumeration | ✓ | ✓ | `relift devices` |
| Quick scan (metadata) | ✓ | ✓ | `--mode quick` |
| Deep scan (carve) | ✓ | ✓ | `--mode deep` / `--carve` |
| Unallocated-space carving | ✓ | ✗ | `--unallocated`; FAT/exFAT/NTFS/ext only |
| Keep partial results after stopping a scan | ✓ | ✓ | Scan cancellation preserves candidates already written to the session |
| Resume an interrupted scan from a checkpoint | ✓ | ✓ | CLI `--resume` or GUI **Resume scan** on cancelled/failed sessions; volume-level checkpoint. Completed volumes are skipped and the interrupted volume is rescanned from its start. Source kind, size, sampled fingerprint, and raw-device ID must match |
| Resume interrupted imaging | ✓ | ✓ | CLI `relift image --resume` or the desktop imaging page validates source identity and the saved prefix; checkpoints are 256 MiB by default |
| Live file listing | ✓ | ✓ | `--live` |
| Filter by extension/confidence | ✓ | ✓ | Filter expressions |
| Advanced filters (size, entropy, state, method, dates) | ✓ | ✗ | `size:>=1M`, `entropy:7.0-8.0`, `state:carved`, `method:fat-directory`, `modified-after:2026-01-01` |
| Portable recovery-selection lists | ✓ | ✓ | CLI `list --selection-out` + `recover --selection-file`, or GUI **Export selection** / **Import list**; session/source/candidate revalidation |
| Preview (text/hex/metadata) | ✓ | ✓ | CLI previews files on disk; GUI reads bounded candidate extents directly from the source |
| SHA-256 verification | ✓ | ✓ | Default on |
| Destination safety | ✓ | ✓ | Raw-device same-disk session/recovery destinations are blocked; image-file session, report, image, and recovery output must use a different storage volume |
| Disk imaging | ✓ | ✓ | Standard imaging with reviewed create-new/resume, progress/cancel, raw consent, verification, and bad-byte status; native staged rescue resume remains CLI-only |
| Lost-partition signature scan | ✓ | ✗ | `relift partitions-scan`; estimated candidates for review, no table repair |
| Bad-sector retries and retry passes | ✓ | ✗ | `--retries` and `--retry-passes`; unreadable ranges are zero-filled |
| Damaged-media rescue state machine | ✓ | ✓ | CLI `relift image --rescue` (including native `--resume`) and desktop create-new priority rescue: copy → trim → sweep → scrape → retry; mapfile import/export. CLI rescue also exposes `--reverse`, `--read-timeout`, and `--max-bad-blocks` |
| ddrescue mapfile import | ✓ | ✗ | `relift mapfile --summary|--validate|--json`; `--rescue-mapfile` on `relift image`; malformed imports fail instead of being ignored |
| Native rescue resume | ✓ | ✗ | `relift image --rescue --resume` validates the native source/image identity, complete map coverage, saved domain, and committed-byte digests; existing `+` ranges are never reread. Foreign or torn maps fail closed |
| Priority rescue domain | ✓ | ✓ | `relift rescue-domain SESSION --out MAP` exports filtered candidate extents and optional boot regions. Native CLI/desktop create-new rescue and GNU ddrescue consume it; reads are restricted to `+` runs and excluded output remains unknown |
| Metadata-first rescue plan | ✓ | ✗ | `relift rescue-plan SESSION --out-dir DIR` writes boot, NTFS metadata, candidate-data, and optional-remainder maps with an overlap/accounting manifest. `relift rescue-run PLAN --dest IMAGE` executes phases in order with cumulative read-once ranges and plan-bound `--resume`; changed plans and foreign maps fail closed |
| TOML config defaults | ✓ | ✗ | `--config` applies to scan, list, recover, and rescue-domain; explicit CLI values override config, including lower `jobs` and `recursive_depth` |
| JSON output | ✓ | ✗ | `--json` |
| JSON/CSV/HTML reports | ✓ | ✓ | `relift report` or the GUI report-format picker |
| DFXML forensic report | ✓ | ✓ | `relift report --format dfxml` or GUI DFXML export; byte-run provenance |
| PDF evidence report | ✓ | ✓ | `relift report --format pdf` or GUI PDF export; print-ready paginated evidence description (base-14 Helvetica/WinAnsi, zlib streams, "Page N of M" footers); non-WinAnsi text renders as `?` — JSON/HTML/CSV stay the authoritative Unicode records; independently parsed with PyPDF2 |
| Case journal | ✓ | ✓ | Append-only SHA-256-linked notes, tags, and candidate review decisions via `relift case` or the desktop **Case journal** panel; tamper-evident, not a certified chain of custody |
| Shell completions | ✓ | ✗ | `relift completions` |
| Self-tests (`doctor`) | ✓ | ✓ | Permission and device checks |
| `relift info` (source/session inspection) | ✓ | ✗ | `--json` supported |
| `relift verify` (SHA-256 audit of recovered files) | ✓ | ✗ | Re-reads outputs against stored hashes |
| `relift session` (session inspection) | ✓ | ✗ | Full session header and summary |
| `relift self-update` (update status) | ✓ | ✗ | Offline-by-default; `--check` only |
| `relift mcp` (MCP server, stdio) | ✓ | ✗ | 44 tools including exact and format-aware known-content search (`relift_find`), dedup (`relift_dedup`), photo forensics (`relift_photo_forensics`), mobile backup scan (`relift_mobile`), verify, fs-check, VSS shadow-copy listing (`relift_vss`), partitions scan/repair bundle, report, preview, case journal, mapfile, health, EVTX, YARA, browser, email, docmeta, registry, exif, timeline, and engines; raw-device, confirm, destination-separation, and session-write gates enforced |
| Mobile backup inspection/export (`relift mobile`, MCP `relift_mobile`) | Implemented | Fixture-tested | iOS `Manifest.db` live and carved SQLite rows (freeblocks/unallocated/freelist plus WAL/journal companions) resolved to blobs with missing-blob name-only entries and unresolved-blob fallback; Android `.trashed-*` name/path reconstruction; create-new dry-run export to a separate destination. Host-directory copies only; no live-device acquisition or encrypted-backup decryption; real backup media not yet validated |
| Drive-reported SSD/TRIM capability (`relift health`, MCP `relift_health`) | Implemented | Fixture-tested | ATA IDENTIFY parser plus smartctl `trim`/`rotation_rate` parsing exposes `is_solid_state` and TRIM capability (support/DRAT/RZAT) and adds TRIM risk notes to hints; capability only, not OS enablement or per-block state; no physical-drive validation |
| Known-content search | Implemented | ✗ | CLI `relift find` and MCP `relift_find`; exact bytes for a reference file capped at 16 MiB, or validator-approved files selected with `--format`; absolute match offsets; unit-tested |
| Photo forensics (`relift photo-forensics`, MCP `relift_photo_forensics`) | ✓ | ✗ | Heuristic ELA, LSB chi-square, EXIF thumbnail mismatch, JPEG quantization/quality estimate, Benford DCT deviation, trailing-data sniff, optional ELA heatmap PNG through destination safety; unit-tested synthetic fixtures only; not proof of manipulation |
| Content dedup (`relift dedup`, MCP `relift_dedup`) | ✓ | ✗ | SHA-256 duplicate grouping over files/directories with size prefilter, optional collision-safe move of extra copies outside scanned roots, JSON manifest; read-only MCP report; unit-tested |
| `relift fuzzy` (ssdeep/sdhash) | ✓ | ✗ | `--compare`, `--against`, JSON |
| `relift sqlite` (deleted-row carver) | ✓ | ✗ | `--live`, `--limit`, JSON; `--include-wal`/`--include-journal` carve checksum-verified companion page images |
| `relift salvage` (ZIP recovery) | ✓ | ✗ | `--dest`, `--zip`, `--allow-bad-crc`, JSON |
| `relift entropy` (Shannon heatmap) | ✓ | ✗ | `--summary`, `--html`, JSON |
| `relift win-artifacts` ($Recycle.Bin / USN) | ✓ | ✗ | `--min-year`, JSON; MS-FSCC `USN_RECORD_V2` layout; streaming 16 MiB-window scans so full disk images run with constant memory; ReFS 128-bit-id V3 records fail closed |
| `relift lvm` / `relift raid` | LVM: `detect`/`assemble`/`scan` implemented for linear+striped with destination safety against PV member images; RAID: `detect`/`assemble`/`image` implemented for member images | ✗ | LVM linear+striped assembly is read-only and destination-safe; mirror, thin provisioning, and clustered LVM remain quarantined. RAID supports member images for linear/0/1/4/5/6/10-near with `--blind`, `--level`, `--layout`, `--chunk`, `--rebuild-parity`, and create-new `image --dest` with destination separation from every member. DDF 8-10, RAID10 far/offset, raw members, and encrypted members fail closed; no mdadm/real-array validation yet |
| Live scan pause/resume | ✓ | ✗ | `Arc<AtomicBool>` pause flag checked at volume boundaries; scan blocks and resumes without losing progress; MCP-controllable via `pause`/`resume_pause` parameters on `relift_scan`; CLI `--pause`/`--resume-pause` |
| Signature DB and custom carver input | ✓ | ✓ | CLI imports Foremost-style `.conf` files or accepts repeatable `--custom-carver` JSON; MCP `relift_scan.custom_carvers` accepts up to 32 declarative rules per scan |
| Signature DB export (`--signature-db-export`) | ✓ | ✗ | Writes registered formats as .conf through create-new, source-alias-rejecting, destination-validated output; the source is opened read-only for identity checks |
| `relift fs-check` (boot-sector/superblock redundancy) | ✓ | ✓ | Read-only; FAT32 primary/backup FSInfo signatures + BPB-selected backup boot, exFAT main/backup 12-sector boot-region checksums, NTFS last-sector backup boot + `$MFTMirr` with cluster geometry + update-sequence validation, ext2/3/4 backup superblocks (`sparse_super`/`sparse_super2`, UUID/geometry, metadata_csum CRC32C), Btrfs mirrors, HFS+ alternate header, bounded XFS AG superblocks, and APFS checkpoint NXSB copies. `--repair-plan` additionally proposes a read-only FAT32/exFAT/NTFS boot-sector restore-from-validated-backup plus FAT32 FSInfo restoration from the validated backup FSInfo (geometry recovered by trial over standard sector sizes × standard backup locations, strict-validated, SHA-256 per action); `--out-dir` exports it as hash-verified patch files + manifest into a separate-volume create-new directory; nothing is written to the source |
| `relift vss` (Volume Shadow Copy inspection) | ✓ | ✗ | Read-only VSS volume-header (offset `0x1e00`), catalog, store block lists with forwarders/overlays, block-range lists, and current/previous unused-block bitmap decoder. `relift vss <source>` lists snapshots (GUIDs, creation times, machine names, store locations); `--store N` validates reconstruction metadata; `--store N --out FILE` reconstructs one snapshot to a new image on a separate volume, refused when reconstruction metadata has any problem. Fixture-tested; not yet validated against real Windows-created shadow copies |
| Partition repair plan (`partitions --repair-plan`) and bundle export (`--out-dir`) | ✓ | ✗ | Read-only GPT header/entry restoration, protective MBR, overlap reports; SHA-256 per proposed byte range and verified patch files + manifest written create-new only into a separate destination directory; nothing written to source or applied automatically |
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

See [the gap report](GAP_REPORT.md) and [limitations](limitations.md) for the full list.



