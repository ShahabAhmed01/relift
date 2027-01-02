# Relift

<p align="center">
  <img src="docs/assets/logo.svg" alt="Relift" width="260" />
</p>

**Free, open-source data recovery — undelete formatted or lost files from NTFS, FAT12/16/32, exFAT, ext2/3/4, HFS+, and APFS hard drives, SSDs, SD cards, USB flash drives, and disk images. Strictly read-only and forensically safe.**

Relift is a free, open-source data recovery tool that scans disk images and raw devices — hard drives, SSDs, SD cards, USB flash drives, and forensic images — without ever writing to the source. It recovers deleted files (undelete), inspects lost or formatted partitions, and carves known file types by signature, recording everything in an inspectable, resumable session and writing recovered files only to a separate, verified destination. It handles NTFS, FAT12/16/32, exFAT, ext2/3/4, HFS+, and APFS, with read-only credential unlock for BitLocker, LUKS1/2, and VeraCrypt volumes. Unsupported filesystems and unvalidated carves are reported honestly, never silently presented as recovered.

> **Release: v1.1.0.** This release adds an opt-in NTFS "extra found" pass (FILE records surviving outside the live $MFT), ext4magic-style jbd2 journal time windows, FAT allocation-table selection with copy-disagreement reporting, and matching desktop-GUI controls. Recovery evidence includes deterministic fixtures, one 12-case OS-created loopback run at code revision `7dd08ca` (Quick: 40/40 simple-delete, 43/44 fragmented, 0/44 quick-format; Deep: 40/40, 43/44, 10/44, with duplicate and unexpected outputs), one project-run Quick scan of a third-party RELIC NTFS image, and operator-authorized physical-device labs. A 2026-12-11 128 GB USB NTFS SSD scan recovered 8/8 deleted metadata records and a live control byte-exactly (SSD TRIM zeroed deleted content within seconds); a 2026-12-27 run on a 119 GB USB NTFS volume recovered 5/5 deleted metadata records and a byte-exact live control, and emitted zero extra-found false positives. These are narrow runs, not independent or representative recovery-rate estimates. [Loopback report](https://github.com/ShahabAhmed01/relift/actions/runs/47973692384) · [Validation evidence](docs/VALIDATION/README.md). Release binaries are unsigned and not notarized. Do not rely on Relift as the only copy or recovery method for important data.

> **Safety first.** Never write to the source device. Always recover to a different physical volume than the one you are scanning. Use `--dry-run` before writing any recovered files. Stop using the drive immediately after deletion — continued use overwrites deleted data.

[![CI](https://github.com/ShahabAhmed01/relift/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ShahabAhmed01/relift/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.1.0%20stable-blue)](https://github.com/ShahabAhmed01/relift/releases/tag/v1.1.0)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](LICENSE)
[![MSRV](https://img.shields.io/badge/rust-1.95%2B-blue)](Cargo.toml)
[![Tests](https://img.shields.io/badge/tests-workspace%20suite-brightgreen)](https://github.com/ShahabAhmed01/relift/actions/workflows/ci.yml)

<p align="center">
  <img src="docs/assets/demo/verified-2026-11-28/walkthrough.gif" alt="Real Relift desktop app scan, results, and recovery safety screens using a synthetic FAT32 image" width="960" />
</p>

<p align="center"><sub>Captured from the running Windows app. The demo scans generated synthetic data and stops before any recovery write.</sub></p>

<details>
<summary>View real app screenshots</summary>

![Source selection and safety notice](docs/assets/demo/verified-2026-11-28/source-selection.png)

![Completed synthetic scan](docs/assets/demo/verified-2026-11-28/scan-complete.png)

![Recovered-file candidates](docs/assets/demo/verified-2026-11-28/results.png)

![Recovery destination safety screen](docs/assets/demo/verified-2026-11-28/recovery-destination.png)
</details>

## Contents

- [Why Relift](#why-relift)
- [S-Tier Differentiators](#s-tier-differentiators)
- [What it does](#what-it-does)
- [Install](#install)
- [Quick start](#quick-start)
- [Synthetic demo](#synthetic-demo)
- [Exit codes](#exit-codes)
- [GUI](#gui)
- [Evidence and limitations](#evidence-and-limitations)
- [Comparison](#comparison)
- [Benchmarks](#benchmarks)
- [Documentation](#documentation)
- [Tests](#tests)
- [Security](#security)
- [Contributing](#contributing)
- [License](#license)

## S-Tier Differentiators

Relift is positioned as the best free, open-source data recovery tool in existence. Unlike commercial tools that charge per-feature or per-platform, Relift is entirely free (GPL-3.0-or-later) with no paid tiers, no telemetry, and no network calls during scan or recovery.

| Differentiator | Relift | PhotoRec | R-Studio | Disk Drill |
|---|---|---|---|---|
| **License / cost** | Free, GPL-3.0-or-later, all features | Free, GPL | Commercial, per-platform | Freemium, $89/yr |
| **Read-only by construction** | Type-system guarantee (`ReadOnlySource`) | Policy | Policy | Policy |
| **Validator-gated carving** | Every carved candidate validated by default (opt-in `--keep-corrupted`) | Magic-byte match | Signature-based | Signature-based |
| **Fragment graph recovery** | JPEG/PNG/ZIP/Ogg/GZIP/MP4/PDF/HEIC/AVIF/OOXML/7z/MKV/WebM/MOV/AVI/WAV/RAW | JPEG/PNG/basic | Known file types only | Universal Scan |
| **Encrypted unlock** | LUKS1/LUKS2, BitLocker, VeraCrypt | None | BitLocker, FileVault, CoreStorage | BitLocker (after unlock) |
| **Post-recovery read-back manifest** | Yes | No | No | No |
| **Metadata-derived naming** | Office/PDF/MP3/JPEG titles | Limited (Office/PDF) | Limited | Limited |
| **Case journal (tamper-evident)** | Yes | No | Forensic mode (paid) | No |
| **Interfaces** | CLI, GUI, TUI, MCP, HTTP API | CLI, GUI | GUI, CLI | GUI |
| **Languages** | 20 (incl. Arabic RTL) | Multiple | Multiple | Multiple |
| **Telemetry / network** | None | None | Optional | Optional |
| **Platforms** | Windows, macOS, Linux | Windows, macOS, Linux, BSD | Windows, macOS, Linux | Windows, macOS |

**Why these matter:**

- **Read-only by construction** means the recovery engine physically cannot write to the evidence — not just a policy that could be bypassed.
- **Validator-gated carving** means you never get false positives from magic-byte matches; emitted candidates are structurally valid by default, marker-only entries never emit, and `--keep-corrupted` is an explicit opt-in for Partial magic-only output.
- **Fragment graph recovery** reassembles files split across free-space ranges using structural evidence (CRC-32s, restart markers, box chains, xref tables), not just contiguous extents.
- **Post-recovery read-back manifest** provides an independent on-disk record that recovered bytes match what was written — chain-of-custody evidence.
- **No telemetry, no accounts, no paid tiers** — ever. Relift works offline and respects your privacy.

## Why Relift

Relift is built for situations where deleted data still exists on the media but
filesystem metadata no longer points to it. Every design decision prioritizes
the safety of the evidence over the speed of the recovery.

- **Read-only by construction.** `ReadOnlySource` exposes no write method, so
  the recovery engine cannot modify the source. Imaging and recovery write only
  to an explicitly selected destination.
- **Physical access requires an explicit path.** Device enumeration is
  metadata-only and the default doctor does not open raw media. Every CLI raw
  source open—including imaging, recovery, recorded-session readers, and external
  engines—requires the global `--allow-raw-device` confirmation before identity
  sampling. GUI/MCP operations retain their own explicit consent fields.
- **Raw-device output is checked before writes.** Relift refuses a session or
  recovery destination on the same physical disk as a raw source, including
  partition and stacked-device ancestry on Linux. For image-file sources,
  sessions, reports, recovered files, and new images must use a different
  storage volume. Relift checks this and fails closed when volume identity is
  unavailable; it does not determine whether separate volumes share a disk.
- **Recovery is verified, not assumed.** Recovered files are hashed with SHA-256
  by default. The check proves the destination bytes match what was read back;
  it does not prove they match an unknown original file.
- **Carving requires structural validation by default.** A magic-byte match alone
  is never emitted as a candidate unless the examiner explicitly requests
  `--keep-corrupted`, which emits validator-rejected matches as `Partial`
  candidates. The registry has 480 format identifiers, including marker-only
  entries; by default candidates are emitted only when a format validator
  accepts their structure. Registry size is not a count of equally mature
  formats.
- **Sessions are inspectable and resumable.** Scan results are stored as
  JSON/JSONL, and an interrupted scan can continue with `relift scan --resume`
  after the source identity is revalidated.
- **Interrupted imaging can resume.** `relift image --resume` validates the
  source identity and checks the last durable output checkpoint against both
  the saved image prefix and the current source bytes before continuing. Durable
  bad-range records let resume validate zero-filled sectors and retry those
  ranges after continuing the copy with `--retry-passes`. Existing schema-1
  checkpoints upgrade without discarding the prior durable checkpoint.
- **Damaged-media maps are enforced during recovery.** `recover --mapfile`
  preflights raw identity samples and prevents candidate reads from bad or
  untried/unfinished ranges, with per-file source coverage. Incomplete candidates
  are skipped by default; explicit `--allow-map-partial` output has zero-filled
  gaps and is never marked verified.
- **Priority rescue works natively.** `rescue-domain` exports selected candidate
  extents as a ddrescue-compatible domain map. `image --rescue
  --domain-mapfile` consumes it without GNU ddrescue, confining raw-device
  identity samples and every acquisition phase to selected `+` ranges. Excluded
  output stays zero-filled and unknown, never silently counted as rescued.
- **Offline by default.** Relift contains no network client and sends no
  telemetry. The optional MCP server is local stdio only and opens no port.

## What it does

| Area | Implemented | Evidence status |
|---|---|---|
| Filesystem metadata recovery | FAT12/16/32, exFAT, NTFS, ext2/3/4, HFS+, APFS; ext3/ext4 deleted files additionally rebuilt from jbd2 journal copies (inode-table copies restore cleared sizes/extents; journaled directory blocks restore names and parent paths, `likely` with transaction provenance; opt-in ext4magic-style `--journal-after`/`--journal-before` time window selects which copies may be used); opt-in NTFS `--ntfs-extra-found` pass recovers FILE records surviving outside the live $MFT extents (the professional-suite "extra found files" technique); FAT12/16/32 chain recovery warns when the two allocation-table copies disagree and can force a single copy (`--fat-table`) for damaged or stale tables | Fixture-validated end to end with SHA-256, including dedicated FAT12/16 and ext2/ext3 fixtures, ext4 inline data, HFS+ catalog-slack recovery, APFS old-node recovery, and ext3/ext4 journal fixtures (extent- and indirect-mapped journal inodes, plus time-window selection tests); extra-found and FAT-table paths unit-tested on synthetic fixtures; real-media validation pending |
| Filesystem detection with quarantined experimental parsers | Btrfs, XFS, ReFS, F2FS, ZFS, ReiserFS, ISO 9660, UDF | Identification and warnings only in normal scans; experimental metadata recovery is disabled pending independently produced real-format conformance media |
| Signature carving | 480 registered identifiers, including marker-only entries; only validator-backed formats emit by default (`--keep-corrupted` opts into Partial magic-only output) | Unit-tested inputs; no real-media corpus |
| Encrypted-media detection and unlock | BitLocker (`-FVE-FS-`) and LUKS1/LUKS2 headers detected; VeraCrypt is not guessed from short markers and requires explicit `--unlock veracrypt`. LUKS1/LUKS2 (passphrase/keyfile, PBKDF2/Argon2i/Argon2id, AES-XTS, multiple key slots, `--offset`), BitLocker (recovery key, user password, startup-key `.BEK`, clear key; AES-CCM key wrap, AES-CBC/XTS, AES-CBC-with-diffuser 0x8000/0x8001), and VeraCrypt (non-system file-based volumes; password only, registered ciphers/cascades, HMAC/Argon2id PRFs, on-disk CRC32 key verification) credential verification and read-only payload decryption via `relift unlock` | Fixture-validated with independent Python-generated LUKS1/LUKS2 and BitLocker fixtures (wrong credentials and tampered AES-CCM tags fail closed; byte-exact decrypted output on a separate volume) and VeraCrypt cipher vectors. OS/cryptsetup/VeraCrypt-produced media not yet validated. APFS/FileVault container detection is not inferred from short markers and credential unlock is **not implemented** and fails closed |
| Linux MD RAID (`relift raid`) | Superblock detection (`detect`), read-only assembly (`assemble`) of linear/0/1/4/5/6/10-near with per-member data offsets and mirror fallback, parity rebuild of one missing member (RAID 4/5/6; RAID 6 one-disk rebuilds are Q-verified, two-disk rebuilds carry no verification guarantee), blind assembly (`--blind --level --layout --chunk`), imaging to a separate create-new destination (`image --dest`); DDF layouts 8-10, RAID10 far/offset, and raw members fail closed | Kernel-transcribed placement formulas verified by an independent fixture generator and hand-computed golden vectors; no mdadm-created or physical-array validation yet |
| Sparse files | Holes and unwritten extents keep byte offsets | Fixture-tested |
| Map-aware damaged-media recovery | Strict ddrescue map validation, per-candidate good/bad/untried coverage, blocked non-rescued reads, optional zero-filled partial output | Unit and recovery tests; no physical failing-drive validation |
| Native priority-domain rescue | `rescue-domain` plus `image --rescue --domain-mapfile`; raw identity samples and copy/trim/sweep/scrape/retry reads stay inside selected ranges, with excluded bytes explicitly unknown | Unit-tested read boundaries, source-size rejection, output offsets, and map accounting; no physical failing-drive validation |
| CLI | scan (--deep/--carve/--fragmented/--unallocated/--ntfs-extra-found), recover, image, partitions, partitions-scan, fs-check, strings, artifacts, hex, exact known-content `find`, exif, timeline, hash, fuzzy, sqlite, salvage, repair, entropy, win-artifacts, lvm, mapfile, raid, virtual-disk, forensic-image, info, verify, health, mobile, mount, unlock, session, self-update, completions, mcp, **tui** (interactive terminal UI), **fill** (mark bad sectors in rescued images) | Process-level contract tests |
| Boot-sector redundancy (`fs-check`) | FAT32 backup boot + FSInfo, exFAT backup boot region, NTFS last-sector backup boot + `$MFTMirr`, ext2/3/4 backup superblocks, Btrfs mirrors, HFS+ alternate header, bounded XFS AG superblocks, APFS checkpoint NXSB; `--repair-plan` proposes read-only FAT32/exFAT/NTFS boot-sector restores plus FAT32 FSInfo restoration from validated backups (SHA-256 per action) with optional patch-bundle export; nothing written to media | Fixture-tested |
| Lost-partition deep scan (`partitions-scan --deep`) | Signature-found ranges scanned into `{session}/lost-NN` sub-sessions; read-only | Fixture-tested end-to-end |
| Recovery-chance scoring | FAT/exFAT/ext deleted files downgraded to Partial when clusters/blocks were reallocated | Fixture-tested |
| Photo forensics (`relift photo-forensics`) | ELA with optional heatmap PNG, LSB chi-square, EXIF thumbnail mismatch, JPEG quantization/quality estimate, Benford DCT double-compression hint, trailing-data sniff | Unit-tested synthetic fixtures; heuristics, not proof |
| Content dedup (`relift dedup`) | SHA-256 duplicate grouping across files/directories with size prefilter, JSON manifest, optional collision-safe move of extra copies | Unit-tested |
| Known-content search (`relift find`) | Exact bytes of a reference file (max 16 MiB), or validator-approved files of selected `--format` names, with absolute offsets | Unit-tested |
| Device health & recoverability triage (`relift health --consent --session DIR`) | SMART/NVMe health readout via smartctl (model, serial, reallocated/pending sectors, power-on hours, temperature, overall health) plus drive-reported solid-state/TRIM capability (smartctl `trim` object or ATA IDENTIFY parser: TRIM support, DRAT, RZAT) and honest per-file recoverability hints (intact/likely/partial/overwritten/unreadable, with a TRIM-risk note when the drive advertises TRIM) and recovery priority; capability does not prove OS TRIM enablement or per-block state, and no fabricated probabilities | Unit-tested with synthetic ATA IDENTIFY and smartctl JSON fixtures; smartctl optional and consent-gated; per-block TRIM probing remains unimplemented |
| Mobile backup inspection & export (`relift mobile`, MCP `relift_mobile`) | iPhone/iPad backup directories: `Manifest.db` name resolution from live rows and carved SQLite freeblocks/unallocated/freelist plus committed WAL/journal pages, hashed-blob lookup (`<xx>/<fileID>` and legacy root layout), missing-blob name-only entries, and unresolved-blob fallback when `Manifest.db` is absent; Android `.trashed-*` original names/paths with trash timestamp. Dry-run or create-new export of existing backing files after destination separation checks; nothing is written to the source. No live-device acquisition or encrypted-backup decryption | Fixture-tested (SQLite Manifest.db fixture with live, freeblock-deleted, missing-blob, directory-skip and unlisted-blob cases; Android trash; dry-run, no-overwrite, destination refusal); real iPhone/Android backup media not yet validated |
| Fragmented carving (`scan --deep --carve --fragmented`) | Conservative JPEG/PNG/ZIP/Ogg/GZIP/MP4/PDF validation: emits a complete contiguous extent when one exists. Additionally reassembles JPEGs split across free-space ranges when DRI+SOF, a continuous RST0–RST7 sequence, a real EOI, and a full-stream JPEG validation prove fragment order, PNGs when chunk CRC-32s verify across free-space joins up to a real IEND and the assembled bytes re-validate through the primary PNG validator, non-ZIP64 archives when local-entry CRC-32s and decompressed sizes, matching central-directory records, and EOCD offsets verify across free-space joins (stored/deflate only; encryption and data descriptors fail closed), Ogg streams when a CRC-verified BOS anchor is followed by pages that keep one serial number, advance the sequence by one, verify their stored page CRC-32s across joins, and end at an EOS page before re-validating through the primary Ogg validator, gzip members when a complete `1F 8B 08` header is in its free range, one raw-deflate stream continues across later free ranges to its final block, and the trailing CRC-32/ISIZE matches the decoded output (trailer may be split across bounds) before re-validating through the primary gzip validator, MP4/ISO-BMFF files when a complete `ftyp` anchor is continued by a top-level box chain that closes `mdat` exactly, ends at a box boundary, and passes `moov` sample-table consistency before re-validating through the primary MP4 validator, and PDFs when a `%PDF-` header plus a terminal `startxref`/`%%EOF` tail yields a unique chain whose xref table or FlateDecode cross-reference stream, `/Prev` chain, `/Size`, and in-use object headers validate on the assembled bytes. Reconstructions are always `likely` (gaps cannot be restored). A separate fragment-graph reassembler additionally reconstructs fragmented HEIC/AVIF, DOCX/XLSX/PPTX, 7z, MKV/WebM, QuickTime MOV, AVI, WAV, and TIFF-based RAW (DNG/CR2/NEF/ARW/ORF/PEF/RW2/3FR/KDC) from structural evidence (extent maps, ZIP CRC-32s, 7z folder CRCs, EBML/RIFF/box sizes, TIFF IFD chains), each re-validated on the assembled bytes; unrelated free-space markers are never stitched into a file | Unit-tested (byte-exact RST-JPEG, chunk-CRC PNG, entry-CRC ZIP, page-CRC Ogg, streaming-deflate/CRC-32/ISIZE gzip, ISO-BMFF box-sequence MP4, and xref-chain PDF reassembly, adversarial fail-closed cases, FAT32 integration tests, independent corpus cases); synthetic-only multi-fragment evidence; no real-media fragmented-media claim |
| Extended artifacts (`artifacts --histogram/--wordlist/--out-dir`) | 18 indicator kinds; bulk_extractor-style histograms and wordlists | Unit-tested |
| SQLite deleted-row carving | b-tree freeblocks, page gaps, freelist, plus checksum-verified WAL frames and rollback-journal page images (`--include-wal`/`--include-journal`) | Unit-tested |
| MCP server | stdio JSON-RPC with 44 tools including exact and format-aware known-content search (`relift_find`), `relift_dedup`, `relift_photo_forensics`, `relift_verify`, `relift_fs_check`, `relift_partitions_scan`, `relift_partitions_repair`, `relift_report`, `relift_preview`, `relift_case`, `relift_mapfile`, `relift_health`, `relift_mobile`, `relift_evtx`, `relift_yara`, `relift_browser`, `relift_email`, `relift_docmeta`, `relift_registry`, `relift_engines`, and `relift_repair`; raw-device, confirm, destination-separation, and session-write gates | Process-level contract tests |
| GUI | source selection, standard imaging/resume, create-new priority-domain rescue and map view, scan progress, filtering, previews, strict/partial map recovery | Tauri 2 + Svelte 5; reviewed immutable write plans and 24 frontend tests; see [GUI docs](docs/src/GUI.md) |
| Windows artifact parsing | EVTX event logs, `.lnk` shortcuts, `$Recycle.Bin $I`, `$UsnJrnl:$J` (MS-FSCC V2 records, streaming 16 MiB-window scans — full disk images run with constant memory), prefetch, Amcache, registry hive headers | Unit-tested |
| YARA scanning | Embedded DFIR rules (ransomware, keys, miners, exfiltration, cookies, Windows artifacts, BTC wallets) on files/sources | Unit-tested |
| File preview engine | Bounded image thumbnails, text, PDF info, video/audio head, hex dump — read-only | Unit-tested |
| Browser URL triage | Best-effort HTTP/HTTPS string extraction from SQLite-looking data with absolute offsets; cookies/downloads are not schema-parsed | Unit-tested heuristic; no browser-schema recovery claim |
| Local HTTP API | `relift serve` — read-only JSON API over a session (session, candidates, preview, EVTX, YARA) | Unit-tested |
| Session merge & diff | Merge sessions (dedup by content hash) and diff two sessions by path+offset | Unit-tested |
| Read-only FUSE mount (`relift mount`) | Browse recovered candidates at original paths without extraction; read-only source access; fail-closed on source mismatch | Linux/macOS; unit-tested filesystem tree |
| Encrypted-volume unlock (`relift unlock`, `scan --unlock`) | LUKS1/LUKS2 passphrase/keyfile verification, BitLocker recovery-key/user-password/startup-key/clear-key verification, and VeraCrypt (non-system file-based volumes) password verification (keyfiles rejected); optional decrypted plaintext image (`--out`, create-new on a separate volume); `scan --unlock` scans the decrypted view in one step for LUKS1/LUKS2, BitLocker, and VeraCrypt (recovery must use a separate plaintext image from `relift unlock --out`). APFS FileVault credential unlock is not implemented and fails closed. Relift never cracks or bypasses encryption | Unit tests incl. IEEE P1619 AES-XTS and RFC PBKDF2/HMAC vectors and VeraCrypt cipher vectors; independent Python-generated LUKS1/LUKS2 and BitLocker fixtures verified and byte-exact `--out` plaintext confirmed on a separate volume |
| Localization (i18n) | English, Spanish, French, Simplified Chinese, Arabic (RTL), German, Italian, Portuguese, Russian, Japanese, Korean, Hindi, Dutch, Turkish, Polish, Vietnamese, Thai, Indonesian, Swedish, Czech (20 languages); `RELIFT_LANG` env var; message-ID fallback to English | Unit-tested (5 tests) |
| Code signing & notarization CI | Windows Authenticode + macOS Developer ID + notarization; build-provenance attestations; SBOMs | CI workflow; conditional on secrets |

HFS+ catalog-slack recovery and APFS old-tree-node recovery are fixture-validated and enabled for normal metadata scans. Btrfs, XFS, ReFS, F2FS, ZFS, ReiserFS, ISO 9660, and UDF remain quarantined from normal metadata recovery pending real-format conformance media; their isolated synthetic parser tests are retained for robustness work, not advertised as recovery support. See the [support matrix](docs/src/support-matrix.md) for the exact boundary.

## Install

### Stable v1.1.0 release

Download the bundle for your platform from the [v1.1.0 release](https://github.com/ShahabAhmed01/relift/releases/tag/v1.1.0):

- Windows: `.msi` or `-setup.exe`
- macOS: `.dmg` (universal)
- Linux: `.AppImage`, `.deb`, or `.rpm`
- CLI-only archives for Windows x86_64, macOS x86_64/ARM64, and Linux x86_64/ARM64

The release includes `SHA256SUMS`. On Linux or macOS, verify a download with:

```sh
sha256sum --check SHA256SUMS
```

All assets are unsigned and not notarized. Checksums detect byte mismatches; they do not authenticate the publisher. Releases produced by the updated workflow also publish build-provenance attestations, which bind each asset to this repository's release workflow and can be checked with `gh attestation verify <asset> --repo ShahabAhmed01/relift`; they are not operating-system signatures. The v1.1.0 assets are produced by that workflow; the published v1.0.0 assets predate it. No package-manager submission is currently accepted; see [submission status](SUBMISSION_GUIDE.md).

### From source

Requires Rust 1.95 or newer. On Windows the MSVC toolchain is recommended:

```sh
rustup default stable-x86_64-pc-windows-msvc
cargo build --release --workspace
```

The CLI binary is `target/release/relift` (`relift.exe` on Windows). The GUI needs Node.js 22.17 or newer and the Tauri CLI:

```sh
cd crates/relift-gui
npm ci
npm run tauri build
```

## Quick start

Work on an image, not a live volume, whenever possible:

```sh
relift image /dev/sdX --allow-raw-device --dest /mnt/backup/evidence.dd
# If interrupted, resume from the last durable checkpoint:
relift image /dev/sdX --allow-raw-device --dest /mnt/backup/evidence.dd --resume
relift scan /mnt/backup/evidence.dd --session ./session
relift recover ./session --dest /mnt/recovery --dry-run
relift recover ./session --dest /mnt/recovery
```

`--dry-run` prints what would be written without writing it. Always recover to a different physical volume from the source.

Scan an existing raw image with carving:

```sh
relift scan image.dd --session ./session --mode deep
relift recover ./session --dest ./out --filter 'ext:jpg,png,pdf' --min-confidence verified
```

Continue an interrupted scan (the source must be unchanged):

```sh
relift scan image.dd --session ./session --resume
```

Other commands:

```sh
relift devices      # list visible devices and access status
relift doctor       # run local self-tests
relift strings image.dd --offsets --min-length 8
relift artifacts image.dd --type email,url,credit_card
relift hex image.dd --offset 0 --length 256
relift find image.dd known-photo.jpg --limit 100
relift exif recovered.jpg
relift timeline ./session --format csv --out timeline.csv
relift hash recovered/ --algorithm md5,sha1,sha256 --recursive
relift partitions-scan image.dd --session ./partition-catalog
relift rescue-domain ./session --allow-raw-device --out photos.map --filter 'ext:jpg,png'
relift image /dev/sdX --allow-raw-device --dest /mnt/backup/priority.img --rescue \
  --domain-mapfile photos.map --mapfile /mnt/backup/priority.map
relift verify ./session --json
relift report ./session --format html --out report.html

# Case notes, tags, and tamper-evident review history
relift case init ./session --actor "Examiner"
relift case note ./session "Preserved the original before analysis"
relift case review ./session --id 42 --decision approved --rationale "Bytes and structure match"
relift case verify ./session --json

# Triage, preview, and evidence analysis
relift win-artifacts image.dd --json
relift yara recovered/ --json
relift browser image.dd --max-hits 1000 --json
relift preview recovered/photo.jpg --max-bytes 1M --json
relift evtx image.dd --json
relift serve --session ./session --listen 127.0.0.1:8765

# Device health and per-file recoverability triage
relift health /dev/sdX --allow-raw-device --consent                                    # SMART/NVMe health + drive-reported TRIM capability
relift health /dev/sdX --allow-raw-device --consent --session ./session --json         # health + per-file recoverability hints

# Mobile backup names and existing backing files (host directory only; read-only scan)
relift mobile /path/to/iPhone-backup --json                                            # Manifest.db names + blob status
relift mobile /path/to/Android-storage --dest /mnt/recovery/mobile --dry-run           # review export plan
relift mobile /path/to/Android-storage --dest /mnt/recovery/mobile                     # create-new export

# Encrypted LUKS or BitLocker volumes: unlock to a separate plaintext image, then scan it
relift unlock luks.img --unlock luks1 --unlock-cred-file passphrase.txt --out /mnt/recovery/plain.img
relift unlock bitlocker.img --unlock bitlocker --unlock-cred-type recovery-key \
  --unlock-cred 111111-222222-333333-444444-555555-666666-777777-888888 --out /mnt/recovery/plain.img
relift scan /mnt/recovery/plain.img --session ./session
relift scan bitlocker.img --unlock bitlocker --unlock-cred-type password --unlock-cred-file password.txt --session ./session
# scan --unlock reads the decrypted view; use `relift unlock --out` + scan when you also need a plaintext copy.
# APFS FileVault unlock fails closed; VeraCrypt non-system file volumes are supported.

# Linux MD RAID member images: detect, assemble read-only, or image to a separate volume
relift raid detect member0.img member1.img member2.img member3.img
relift raid assemble member0.img member1.img member2.img member3.img --rebuild-parity --json
relift raid image member0.img member1.img member2.img member3.img --dest /mnt/recovery/array.img
relift raid assemble --blind --level 5 --layout 2 --chunk 64K member0.img member1.img member2.img member3.img

# Read-only FUSE mount of recovered candidates (Linux/macOS)
relift mount --session ./session --mountpoint /mnt/recovery-view    # browse candidates at original paths
relift mount --session ./session --mountpoint /mnt/recovery-view --foreground

# Session management
relift session-merge ./session-a ./session-b --out ./merged
relift session-diff ./session-a ./session-b --format text

# Terminal UI (headless/SSH-capable)
relift tui --source image.dd --session ./session --allow-raw-device

# Mark bad/untried sectors in a rescued image copy (ddrescue fill-mode equivalent)
relift fill rescue.dd --mapfile rescue.map --out marked.dd --statuses "?-" --pattern "BAD-SECTOR_"
```

The CLI accepts a TOML config file with `--config FILE`, or searches for
`./relift.toml` and the user config file. Config defaults apply to `scan`,
`list`, and `recover`; CLI values override them. See the
[CLI reference](docs/src/CLI.md) for the schema and all options.

See the [CLI reference](docs/src/CLI.md) for every option and the exit-code contract.

## Synthetic demo

Synthetic demo data and scripts are kept in `docs/assets/demo/`. The new GIF
and screenshots under `verified-2026-11-28/` are captures of the running Tauri
app against a generated FAT32 image. Older flat demo media and files under
`docs/assets/screenshots/` retain contradictory provenance and are not used in
the README. See the [capture record](docs/assets/demo/verified-2026-11-28/PROVENANCE.md).

On Windows, the PowerShell runner creates a fresh synthetic image, scans it,
and shows a dry run. It requires an existing destination on a different
physical disk;
writing recovered files requires `-WriteRecoveredFiles` and typing `RECOVER`
after reviewing the dry-run summary:

```powershell
powershell -File docs/assets/demo/scripts/run-demo.ps1 `
  -ReliftPath .\target\release\relift.exe `
  -DemoDirectory .\relift-demo `
  -RecoveryDestination E:\relift-recovery
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | RUNTIME |
| 2 | USAGE |
| 3 | UNSAFE (destination safety refusal) |
| 4 | MISMATCH (source != session) |
| 5 | PARTIAL |

## GUI

The desktop app uses Tauri 2 and Svelte 5. Its start screen explains Quick metadata scans and Deep scans with validated carving. It supports source selection, standard disk imaging with reviewed create-new/resume, progress/cancel, scan checkpoint resume, result filtering, individual previews, a bounded photo-review grid, JSON/CSV/HTML/DFXML/PDF report export, and strict or explicitly partial map-aware recovery with hash verification. The photo grid reads up to six images per batch, capped at 16 MiB per image (96 MiB total). Staged rescue resume remains CLI-only; create-new priority-domain rescue and map inspection are also available on desktop. A running scan cannot be paused live.

Legacy images under `docs/assets/screenshots/` have not been verified as captures
of the application. The separate `verified-2026-11-28/` capture set is documented
above, but it still needs refreshing after major UI changes.

## Terminal UI (TUI)

The `relift tui` command provides a full-screen terminal interface for headless
or SSH-based recovery workflows. It implements the same safety model as the CLI:
raw devices require `--allow-raw-device`, recovery always goes through a
reviewed dry-run plan, and writes only occur after typing `RECOVER` as
confirmation. Features include device listing, scan mode selection (quick/deep/fragmented),
candidate browsing with marking (Space/`a`), and strict recovery confirmation.

## Evidence and limitations

- **Validation boundary:** Normal FAT12/16/32, exFAT, NTFS, ext2/3/4, HFS+, and APFS metadata recovery is proven on deterministic synthetic images with byte-exact SHA-256 comparison, including dedicated FAT12/16, ext2/ext3, HFS+ catalog-slack, and APFS old-node fixtures and ext4 inline-data fixtures; real-media validation remains pending. Btrfs, XFS, and other secondary parsers are quarantined from normal scans pending real-format conformance media. The 12-case OS-created loopback matrix, one third-party RELIC NTFS Quick run, and one physical NTFS USB SSD lab add narrow evidence; no representative public-corpus or multi-device accuracy study has been validated.
- **Not tested:** Failing-drive behavior, broad SSD/TRIM behavior, hardware encryption, representative real-world fragmentation, and real-media virtual-disk chains. One SSD lab observed deleted clusters zeroed by TRIM within 15 seconds. Ex01/L01 containers are not implemented; VMDK/AFF4/DMG/Parallels are quarantined and must be converted to raw. E01/S01, VHD/VHDX, QCOW/QCOW2, and VDI are experimental fixture-tested readers.
- **Mobile backups:** `relift mobile` reads host-directory copies of iPhone/iPad backups and Android storage trash files; it does not acquire a live phone, unlock encrypted iTunes/Finder backups, or bypass device/filesystem encryption. `relift health` reports drive-advertised TRIM capability, not whether the OS issues TRIM or whether a particular block was trimmed.
- **Unsigned:** no Authenticode certificate, Apple Developer ID, or notarization credentials are configured.
- **No telemetry:** Relift makes no network calls during scanning or recovery.

Full detail: [verification record](docs/src/VERIFICATION.md), [support matrix](docs/src/support-matrix.md), [known gaps](docs/src/GAP_REPORT.md), [limitations](docs/src/limitations.md), and [threat model](docs/src/threat-model.md).

## Comparison

No representative statistical or physical-media comparative study has been run against every competitor. Relift's claims are limited to the [support matrix](docs/src/support-matrix.md) and [verification record](docs/src/VERIFICATION.md). For a detailed, source-linked competitor review, see [`docs/src/comparison.md`](docs/src/comparison.md) and [`docs/research/COMPETITIVE_ANALYSIS.md`](docs/research/COMPETITIVE_ANALYSIS.md).

Relift is free, open-source (GPL-3.0-or-later), with no paid tiers, no telemetry, and no network calls during scan or recovery. Key capabilities versus common alternatives:

| Capability | Relift | PhotoRec | R-Studio | Disk Drill |
|---|---|---|---|---|
| License / cost | Free, GPL-3.0-or-later, all features | Free, GPL | Commercial, per-platform | Freemium ($89/yr) |
| Read-only by construction | Type-system guarantee | Policy | Policy | Policy |
| Validator-gated carving | Every carved candidate validated by default (opt-in `--keep-corrupted`) | Magic-byte match | Signature-based | Signature-based |
| Fragment graph recovery | 15+ formats (incl. HEIC/AVIF, OOXML, 7z, MKV, MOV, RAW) | JPEG/PNG/basic | Known file types only | Universal Scan |
| Encrypted unlock | LUKS1/LUKS2, BitLocker, VeraCrypt | None | BitLocker, FileVault, CoreStorage | BitLocker (after unlock) |
| Read-back manifest | Yes | No | No | No |
| Metadata-derived naming | Office/PDF/MP3/JPEG | Limited (Office/PDF) | Limited | Limited |
| Case journal | Yes | No | Forensic mode (paid) | No |
| Interfaces | CLI, GUI, TUI, MCP, HTTP | CLI, GUI | GUI, CLI | GUI |
| Languages | 20 (incl. Arabic RTL) | Multiple | Multiple | Multiple |

LVM2 assembly/scanning is implemented (`relift lvm detect|assemble|scan`) for linear and striped segment types with destination safety; Linux MD RAID assembly is implemented for the listed layouts but has only kernel-transcribed formula validation, not mdadm or physical-array validation. Relift is not a replacement for in-place partition repair or a certified forensic suite.

## Benchmarks

Targets and measured results are kept separate. The latest recorded run (2026-11-26, Windows 11 x86_64, Rust 1.100) is documented in [`docs/benches/METHODOLOGY.md`](docs/benches/METHODOLOGY.md). Raw benchmark output is generated locally with `cargo bench -p relift-bench` and is not committed to the repository:

| Metric | Target | Latest measured |
|---|---|---|
| Signature sweep (64 MiB buffer) | >= 4 GB/s | 3.74-4.00 GiB/s |
| JPEG validation (1 MiB) | - | 6.20-6.52 ms |
| ZIP validation (1 MiB) | - | 6.26-6.59 ms |
| FAT32 metadata scan | - | 212-223 us |
| NTFS metadata scan | - | 1.01-1.07 ms |
| ext4 metadata scan | - | 786-802 us |
| Filesystem probes | - | 49-72 us |
| Quick scan (1 TB NTFS) | < 90 s | not measured |
| Memory (4 TB scan) | < 350 MB RSS | not measured |

The sweep result is below its 4 GB/s target and regressed against the previous local baseline. See [`docs/benches/METHODOLOGY.md`](docs/benches/METHODOLOGY.md) before quoting numbers.

## Documentation

- [Documentation site](https://shahabahmed01.github.io/relift/)
- [CLI reference](docs/src/CLI.md)
- [Case journals](docs/src/case.md)
- [Architecture](docs/src/architecture.md)
- [Support matrix](docs/src/support-matrix.md)
- [Competitive analysis](docs/research/COMPETITIVE_ANALYSIS.md)
- [2026-12-16 deep hardening and competitor review](docs/research/HARDENING_2026-12-16.md)
- [Deep engineering audit and evidence-first roadmap](docs/research/S_TIER_AUDIT_2026-12-06.md)
- [Threat model](docs/src/threat-model.md)
- [Limitations](docs/src/limitations.md)
- [Gap report](docs/src/GAP_REPORT.md)
- [Verification record](docs/src/VERIFICATION.md)
- [Architecture decision records](docs/decisions/)
- [Benchmark methodology](docs/benches/METHODOLOGY.md)

## Tests

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo doc --workspace --no-deps
```

CI runs the suite on Linux, macOS, and Windows with stable Rust and the 1.95 MSRV. Current local results and exact per-target counts are recorded in the [verification record](docs/src/VERIFICATION.md) and dated [test results](docs/TEST_RESULTS.md); historical counts are not reused as current claims. These tests use deterministic synthetic fixtures and do not establish recovery accuracy on real volumes. A local generated 500,000-candidate benchmark measured a 585 ms backend page query and a 542 ms global selection summary; these results do not measure full GUI response time or memory use.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability disclosure and the security model. Relift opens sources read-only and refuses unsafe destinations; it does not sandbox a hostile local process that already has write access to the destination.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). New carvers need valid, truncated, and malformed fixtures before registration.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).

---

<p align="center">
  <img src="docs/assets/social-preview.png" alt="Relift social preview" width="640" height="320" />
</p>

<p align="center">
  <a href="https://shahabahmed01.github.io/relift/">Documentation site</a> ·
  <a href="docs/src/CLI.md">CLI reference</a> ·
  <a href="docs/src/support-matrix.md">Support matrix</a> ·
  <a href="docs/src/VERIFICATION.md">Verification record</a> ·
  <a href="SECURITY.md">Security policy</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>



