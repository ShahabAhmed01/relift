# AGENTS.md — Relift AI Agent Integration Guide

This document describes how to use Relift from an AI agent or script. It provides
the canonical command recipes, safety rules, and machine-readable interfaces.

## What Relift does

Relift recovers deleted files from disk images and raw devices (HDD, SSD, USB,
SD). It uses:

- **Filesystem metadata recovery** (NTFS $MFT, FAT12/16/32 and exFAT
  directories, ext2/3/4 inodes, HFS+ catalog B-tree, APFS old file-system tree
  nodes) for original names/paths/timestamps. HFS+ and APFS are fixture-validated
  for normal metadata scans. For ext3/ext4, deleted inodes whose extent trees
  and directory entries were cleared on deletion are rebuilt from jbd2 journal
  copies of inode-table blocks (size + extents) and directory blocks (original
  names + parent paths), reported as `likely` with transaction provenance.
  Btrfs, XFS, ReFS, F2FS, ZFS, ReiserFS, ISO 9660, and UDF are detected and
  reported but their metadata parsers are quarantined from normal scans.
- **Signature carving** (480 registered format identifiers; some are markers
  only. By default every emitted candidate must pass a format-specific
  validator; the explicit `--keep-corrupted` opt-in emits magic-only `Partial`
  candidates.)
- **Encrypted-media detection** for BitLocker (`-FVE-FS-`) and LUKS1/LUKS2 headers. **LUKS1/LUKS2 and BitLocker credential verification and read-only decryption are implemented** (`relift unlock`, `relift_core::encryption`, `relift_core::bitlocker`): passphrase or keyfile, PBKDF2-HMAC-SHA1/256/512 or Argon2i/Argon2id (LUKS), SHA-256 stretch KDF (BitLocker), AES-XTS, AES-CBC, **AES-CBC-with-diffuser (0x8000/0x8001)**, AES-CCM key wrapping with full tag verification (BitLocker), multiple key slots, volume offset, and optional `--out` plaintext image on a separate volume. The recovered volume key is verified against the on-disk digest before plaintext is exposed; wrong credentials and unsupported parameters fail closed. **VeraCrypt credential unlock is implemented** for non-system file-based volumes (V1/V2 normal and hidden layouts, XTS mode, registered ciphers and cascades, HMAC and Argon2id PRFs, password only — keyfiles are rejected; key verified against on-disk CRC32 digests; wrong credentials fail closed). APFS/FileVault credential unlock is **not implemented** and fails closed; APFS/FileVault and VeraCrypt are not detected from short markers (VeraCrypt requires explicit `--unlock veracrypt`). On-the-fly `scan --unlock` is implemented for LUKS1/LUKS2, BitLocker, and VeraCrypt (unlock then scan the decrypted view; recovery must use a plaintext copy from `relift unlock --out`). No cracking or bypass.
- **Linux MD RAID** (`relift raid`): read-only superblock detection (`detect`),
  assembly (`assemble`) of linear/0/1/4/5/6/10-near with per-member data offsets
  and mirror fallback, optional `--rebuild-parity` for missing members (RAID 4/5
  XOR; RAID 6 one-disk rebuilds are Q-verified, two-disk rebuilds carry no
  verification guarantee), blind assembly (`--blind --level --layout --chunk`),
  and imaging to a separate create-new destination (`image --dest`). The layout
  math is transcribed from the Linux kernel and checked against independent
  generated fixtures and hand-computed golden vectors; it has not yet been
  validated against mdadm-created or physical arrays. DDF layouts 8-10, RAID10
  far/offset layouts, and raw member devices fail closed; image each member
  first. LVM2 detect/assemble/scan is implemented read-only for linear and
  striped segment types (mirror/thin/clustered fail closed); image each member first.
- **Boot-sector redundancy check** (`relift fs-check`): read-only inspection of
  the primary boot/superblock and every documented redundant copy (FAT32 backup
  boot sector + FSInfo, exFAT backup boot region, NTFS last-sector backup boot
  sector and $MFTMirr), reporting which copies are intact. `--repair-plan`
  adds a read-only FAT32/exFAT/NTFS boot-sector restore-from-validated-backup
  proposal (geometry recovered by trial over standard sector sizes × standard
  backup locations, strict-validated, SHA-256 per action), plus FAT32 FSInfo
  restoration from the validated backup FSInfo when the primary FSInfo is
  damaged; Relift never writes the repair to the source.
- **Windows Volume Shadow Copy inspection** (`relift vss <source>`): read-only
  decoder for the VSS volume header at offset `0x1e00`, the linked snapshot
  catalog, store block lists with forwarders/overlays, block-range lists, and
  current/previous unused-block bitmaps. `relift vss <source>` lists snapshots
  (GUIDs, creation times, machine names, store locations); `--store N`
  validates reconstruction metadata; `--store N --out FILE` reconstructs one
  snapshot to a new image on a separate volume, refused when reconstruction
  metadata has any problem. The view is a `ReadOnlySource`; candidate offsets
  inside the exported image refer to the snapshot view, so scan/recover run
  against the exported copy. Fixture-tested; not yet validated against real
  Windows-created shadow copies.
- **Lost-partition deep scan** (`relift partitions-scan --deep`): finds lost
  partitions by filesystem signature and deep-scans each found range into its
  own sub-session, read-only.
- **Extended artifact extraction** (`relift artifacts --histogram
  --wordlist --out-dir DIR`): bulk_extractor-style histograms, wordlists, and
  18 indicator kinds (email, URL, domain, IPv4, MAC, phone, SSN, IBAN, credit
  card, Bitcoin, AWS/Google keys, private keys, JWT, cookies, USB VID:PID,
  base64, CVE) with absolute byte offsets.
- **Strict read-only** on source; recovery only to a different physical volume

## Installation

```bash
# From source (Rust)
cargo build --release --workspace
# Binary: target/release/relift (or relift.exe on Windows)

# GUI (Tauri)
cd crates/relift-gui
# Node.js 22.17 or newer
npm ci
npm run tauri build
```

The latest GitHub release is v1.1.0 (stable), published with unsigned artifacts
(CLI and GUI CycloneDX SBOMs plus a SHA256SUMS manifest) and build-provenance
attestations produced by the release workflow (`gh attestation verify <asset>
--repo ShahabAhmed01/relift`). The release tag and packaged application
metadata agree on 1.1.0; the older v1.0.0 release remains published unchanged
with its 0.1.0 metadata drift. As of 2026-11-28, no package-manager submission
is accepted: Homebrew, Scoop, and Flathub pull requests are closed unmerged;
the winget pull request is open but has validation and CLA blockers; AUR and
Snap have not been submitted. See SUBMISSION_GUIDE.md for links and current
verification limits.

## Safety rules (MUST follow)

1. **Never write to the source device.** Relift enforces this, but agents must
   not bypass it.
2. **Keep all output off the evidence device.** Verify that `--session` and
   `--dest` are on a different physical device for raw-device scans. Relift
   checks image-file session and recovery volumes, but agents must still choose
   a volume that does not share the image's physical disk when required by the
   case. Use `lsblk`/`diskutil`/`Get-PhysicalDisk` before specifying paths.
3. **Use `--dry-run` first.** Preview what would be recovered without writing.
4. **Ask the human** before touching any physical device. Confirm source path
   and destination.
5. **Stop using the drive** immediately after deletion. Continued use overwrites
   data.

Every CLI command that opens a raw path—including recorded raw sources used by
`recover`, `report`, `serve`, and external engines—requires the global
`--allow-raw-device` flag before any device open or identity sampling. Image
files do not need it. GUI and MCP retain their explicit per-operation gates.

## Canonical recipes

### 1. Quick scan (metadata only, fast, preserves names/paths)

```bash
relift scan /dev/sdX --allow-raw-device --session ./session --mode quick
relift recover ./session --allow-raw-device --dest /mnt/recovery --dry-run
# If dry-run looks good:
relift recover ./session --allow-raw-device --dest /mnt/recovery
```

### 2. Deep scan (carving + metadata, thorough)

```bash
relift scan /dev/sdX --allow-raw-device --session ./session --mode deep
relift recover ./session --allow-raw-device --dest /mnt/recovery --dry-run
relift recover ./session --allow-raw-device --dest /mnt/recovery

# Carve only selected formats (names from `relift formats`; repeatable)
relift scan image.dd --session ./session --mode deep \
  --carve-format jpg --carve-format png --carve-format pdf
```

### 3. Recover only specific files (by extension, confidence, path)

```bash
relift scan image.dd --session ./session --carve
relift recover ./session --dest /mnt/recovery \
  --filter 'ext:jpg,png,pdf' \
  --min-confidence verified \
  --dry-run
relift recover ./session --dest /mnt/recovery \
  --filter 'ext:jpg,png,pdf' \
  --min-confidence verified
```

### 4. Image a failing drive first, then scan the image

```bash
relift image /dev/sdX --allow-raw-device --dest /mnt/backup/drive.img
# If the command is interrupted, rerun the same command with --resume:
relift image /dev/sdX --allow-raw-device --dest /mnt/backup/drive.img --resume
relift scan /mnt/backup/drive.img --session ./session --carve
relift recover ./session --dest /mnt/recovery
```

### 5. Scriptable JSON workflow

```bash
# Scan with JSON output
relift scan /dev/sdX --allow-raw-device --session ./session --carve --json > scan.json

# Recover selected IDs
relift recover ./session --dest /mnt/recovery --id 123 --id 456 --json

# Or export/review a filtered selection, then revalidate it before recovery
relift list ./session --filter 'ext:jpg,png' --selection-out ./selection.json
relift recover ./session --dest /mnt/recovery --selection-file ./selection.json --dry-run
```

### 6. Carve only unallocated (free) space

```bash
# Skip live files; carve only blocks the filesystem marks free
relift scan image.dd --session ./session --mode deep --carve --unallocated
```

### 7. Advanced candidate filters

```bash
# Size range + high entropy + carved only
relift list ./session --filter 'size:100K-50M' --filter 'entropy:7.0-8.0' \
  --filter 'state:carved'

# Recent deletions only
relift list ./session --filter 'modified-after:2026-01-01'
```

### 8. Damaged-drive rescue (copy → trim → sweep → scrape → retry)

```bash
# Rescue a failing drive, importing any existing mapfile and exporting a new one
relift image /dev/sdX --allow-raw-device --dest /mnt/backup/rescue-new.img --rescue \
  --rescue-mapfile /mnt/backup/rescue.map --mapfile /mnt/backup/rescue-new.map
relift mapfile /mnt/backup/rescue-new.map --summary --validate --size 500G
# If interrupted, continue the same native image/map in place:
relift image /dev/sdX --allow-raw-device --dest /mnt/backup/rescue-new.img \
  --rescue --resume --mapfile /mnt/backup/rescue-new.map
```

To acquire selected file extents first, generate a domain from an existing
session, then use native rescue or GNU ddrescue. Native rescue confines raw
identity samples and every acquisition phase to `+` domain ranges; excluded
output remains zero-filled and unknown:

```bash
relift rescue-domain ./session --allow-raw-device --out /mnt/backup/photos.map --filter 'ext:jpg,png'
relift image /dev/sdX --allow-raw-device --dest /mnt/backup/priority.img --rescue \
  --domain-mapfile /mnt/backup/photos.map --mapfile /mnt/backup/priority.map
```

The domain must describe the exact source. It selects eligible ranges;
`--rescue-mapfile` separately imports acquisition state. A domain-restricted
image is partial until a later full pass rescues the remaining ranges.

### 9. DFXML forensic report

```bash
relift report ./session --format dfxml --out ./report.dfxml
```

### 10. Map-aware damaged-media recovery

```bash
# The map must describe the exact opened source with complete contiguous runs.
# Bad and untried/unfinished ranges are never read; affected files are skipped.
relift recover ./session --dest /mnt/recovery --mapfile /mnt/backup/rescue.map --dry-run

# Only with operator approval: preserve rescued portions and zero-fill gaps.
# Outputs are Partial and verified=false; their hashes describe zero-filled copies.
relift recover ./session --dest /mnt/recovery \
  --mapfile /mnt/backup/rescue.map --allow-map-partial
```

Review `source_coverage` and `map_incomplete` in JSON. Map-incomplete selections
exit with partial status (5). Never describe zero-filled output as original data.
For raw sources, actual-geometry identity samples are preflighted before
fingerprint reads; if this fails, open the rescued image instead of bypassing
source verification.

### 11. Case notes, tags, and review history

```bash
relift case init ./session --actor "Examiner"
relift case note ./session "Preserved the original before analysis" --actor "Examiner"
relift case tag ./session photos
relift case review ./session --id 42 --decision approved \
  --rationale "Structure and recovered bytes match the original"
relift case verify ./session --json
relift case export ./session --out /mnt/case-output/case-actions.json
```

The session-local journal is append-only and SHA-256-linked. It is tamper-evident,
not a digital signature or certified chain of custody. Review decisions must
reference an existing candidate. Export uses normal destination separation.

### 12. Mobile backups and drive TRIM capability

```bash
# Read-only scan of a host-directory iPhone/iPad backup or Android storage tree
relift mobile /path/to/iPhone-backup --json
relift mobile /path/to/Android-storage --dest /mnt/recovery/mobile --dry-run
relift mobile /path/to/Android-storage --dest /mnt/recovery/mobile

# Drive-reported solid-state/TRIM capability (smartctl requires explicit consent)
relift health /dev/sdX --allow-raw-device --consent --json
```

`relift mobile` reads `Manifest.db` with the SQLite carver (live rows plus
freeblocks, unallocated space, freelist, and committed WAL/journal pages) and
maps iPhone blobs, reports missing blobs as name-only entries, and reconstructs
Android `.trashed-*` names. Export is create-new, never overwrites, and refuses
destinations inside or containing the source; always dry-run first. It does not
acquire a live phone or decrypt encrypted backups. `relift health` reports
drive-advertised TRIM capability (support/DRAT/RZAT) and solid-state
classification, which is not proof that the OS issues TRIM or that any block
was trimmed.

### 13. Windows Volume Shadow Copy inspection

```bash
# List shadow copies inside an NTFS volume (read-only)
relift vss /mnt/evidence/ntfs-image.dd --json
# With a raw device (human confirmation required first)
relift vss /dev/sdX1 --allow-raw-device --volume 1 --json
# Validate one store's reconstruction metadata
relift vss /mnt/evidence/ntfs-image.dd --store 0 --json
# Reconstruct snapshot 0 to a new image on a separate volume (refused if metadata
# is incomplete or the destination shares the source's volume)
relift vss /mnt/evidence/ntfs-image.dd --store 0 --out /mnt/recovery/snapshot-0.img
# Then scan the exported snapshot image (candidate offsets refer to the snapshot view)
relift scan /mnt/recovery/snapshot-0.img --session ./snap-session --mode deep
```

`relift vss` never writes to the source. Export is create-new and is refused when
the snapshot's store/block-list/bitmap metadata has any recorded problem or when
`--out` would share the source's storage volume. The reconstruction is
fixture-tested but not yet validated against real Windows-created shadow copies,
so treat exported snapshots as best-effort until real-media validation exists.

Default device enumeration and `relift doctor` do not open raw devices. Raw
probing/doctor checks require an exact path plus `--allow-raw-device` after human
confirmation.

## Machine-readable interfaces

### TOML configuration

`--config FILE` applies defaults to `scan`, `list`, and `recover`; explicit CLI
options override config values. Without an explicit path Relift checks
`./relift.toml`, then the user config directory. Unknown keys and invalid modes
or confidence labels are rejected.

```toml
[scan]
mode = "deep"
include_live = false
carve = true
max_candidates = 1000000
# Optional: restrict carving to these registered format names (all when unset).
# Unknown names are rejected. CLI --carve-format overrides this list.
carve_formats = ["jpg", "png", "pdf"]
# Optional: NTFS-only "extra found" pass (orphan FILE records outside the live
# $MFT extents). CLI --ntfs-extra-found overrides this.
ntfs_extra_found = false
# Optional: ext4magic-style jbd2 journal time window (epoch seconds).
# journal_after = 1704078246
# journal_before = 1704164646
# Optional: FAT12/16/32 chain source — "fat1", "fat2", or "both" (default).
# fat_table = "both"

[recover]
verify = true
min_confidence = "likely"

[output]
dest = "/mnt/recovery"

[filter]
ext = ["jpg", "png"]
format = ["pdf"]
name = ["IMG_"]
path = ["DCIM"]
min_confidence = "likely"
```

### JSON output (`--json`)

All commands support `--json` for machine-readable output.

**Scan output:** a `SessionHeader` JSON object with `source`, `filesystems`,
`summary`, `warnings`, `status`, and `schema` fields.

**Recovery output:** a `RecoverySummary` JSON object with `destination`,
`considered`, `attempted`, `succeeded`, `partial`, `failed`, `skipped`,
`bytes_written`, `dry_run`, `bytes_planned`, `results`, `warnings`, `started`,
and `finished` fields.

**List output:** a JSON object with `session`, `total`, `shown`, and
`candidates` (array of `Candidate` objects).

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Runtime error |
| 2 | Usage error |
| 3 | Unsafe destination or destination safety could not be proven |
| 4 | Source mismatch (session vs actual source) |
| 5 | Partial (some files failed) |

### Progress events (stderr)

Real-time progress on stderr (when not `--json`):

```
scan      45%  450000000 / 1000000000
carve     12%  120000000 / 1000000000
recover   80%  80 / 100
```

### Shell completions

```bash
relift completions bash > /etc/bash_completion.d/relift
relift completions zsh > ~/.zfunc/_relift
relift completions fish > ~/.config/fish/completions/relift.fish
relift completions powershell > relift.ps1
```

## Incomplete or not implemented

The following are tracked in `docs/src/GAP_REPORT.md`:

- **TUI**: `relift tui` provides an interactive terminal workflow for device/session selection, scan mode, candidate marking, dry-run planning, and typed `RECOVER` confirmation. Raw-device access still requires the global `--allow-raw-device` flag; non-interactive stdio (piped/CI) is refused with guidance to use the CLI JSON or MCP. State transitions and the non-TTY guard are unit/contract tested, but full PTY rendering is not snapshot-tested. CLI, GUI, and MCP remain the primary automation interfaces.
- **Self-update** (`relift self-update`): status stub; no update check or install.
- **Scanning virtual/forensic images**: E01/S01 (EWF1), VHD/VHDX, QCOW/QCOW2,
  and VDI are experimental fixture-tested readers through `VirtualDiskReader`.
  VMDK, AFF4, DMG/UDIF, Parallels, Ex01, and L01 are quarantined or unimplemented;
  convert a copy to raw with a validated external tool before scanning.
- **Lost-partition recovery**: `relift partitions-scan` reports signature-based
  candidate ranges, and `partitions-scan --deep --session DIR` scans each range
  into its own `{session}/lost-NN` sub-session. It does not repair a partition
  table (no in-place writes).
- **Bad-sector-aware imaging**: `relift image` tolerates unreadable sectors
  with bounded retries, zero-fills them, writes a ddrescue-compatible
  `--mapfile`, and runs `--retry-passes` over still-unreadable ranges.
  `--rescue` runs the full copy → trim → sweep → scrape → retry state machine
  and `--rescue-mapfile` imports an existing ddrescue-compatible mapfile. It is
  not a forensic acquisition substitute; validate the mapfile and hash the
  result.
- **Code signing / notarization**: CI workflow supports Windows Authenticode and macOS Developer ID + notarization (conditional on secrets); build-provenance attestations and SBOMs are generated for every release.

### MCP server (implemented, stdio)

`relift mcp` starts a read-only Model Context Protocol server on stdin/stdout.
It speaks newline-delimited JSON-RPC 2.0 and supports protocol versions
`2024-11-05`, `2025-03-26`, and `2025-06-18`. Diagnostics go to stderr; stdout
carries protocol messages only.

Tools:

| Tool | Purpose |
|------|---------|
| `relift_capabilities` | Version, filesystems, safety policy, limitations |
| `relift_devices` | Metadata-only enumeration; exact-path raw probe requires consent |
| `relift_doctor` | Self-tests without raw access by default; exact-path raw check requires consent |
| `relift_formats` | Registered carve formats and count (usable with `relift scan --carve-format`) |
| `relift_scan` | Read-only scan into a session; accepts up to 32 declarative `custom_carvers` in MCP arguments, which enable carving and are stored for scan resume |
| `relift_list` | Filter and page candidates |
| `relift_session_info` | Session header and candidate count |
| `relift_recover` | Dry run by default; writing needs `dry_run:false` + `confirm:true` |
| `relift_image` | Create a verified image; raw devices need `confirm:true` |
| `relift_partitions` | MBR/GPT/APM table and filesystem probe |
| `relift_strings` | Extract ASCII and UTF-16LE strings |
| `relift_find` | Find exact byte-for-byte occurrences of a reference file (maximum 16 MiB), or find validator-approved files of selected formats (`formats`), in a source image/device |
| `relift_artifacts` | Extract indicators (emails, URLs, cards, keys, etc.) |
| `relift_exif` | Read EXIF metadata from JPEG/TIFF |
| `relift_timeline` | Build a forensic timeline from a session |
| `relift_hash` | Hash files and match against NSRL |
| `relift_identify` | Identify file type from contents |
| `relift_triage` | Summarize a directory of recovered files |
| `relift_fuzzy` | Compute or compare ssdeep/sdhash fuzzy hashes |
| `relift_sqlite` | Carve deleted SQLite rows |
| `relift_salvage` | Salvage ZIP entries |
| `relift_entropy` | Map block-level Shannon entropy |
| `relift_repair` | Structurally repair damaged images, audio, video, PDF, ZIP |
| `relift_photo_forensics` | Heuristic image analysis (ELA, LSB chi-square, EXIF thumbnail mismatch, quantization/Benford, trailing data) |
| `relift_dedup` | Group byte-identical files by SHA-256 and report duplicate groups and reclaimable bytes |
| `relift_winartifacts` | Carve Windows artifacts ($Recycle.Bin, USN journal) |
| `relift_verify` | Verify recovered outputs against stored SHA-256 hashes; optionally flag all-zero files |
| `relift_fs_check` | Compare primary and redundant boot-sector/superblock copies (FAT32, exFAT, NTFS, ext2/3/4, Btrfs, HFS+, XFS, APFS) |
| `relift_vss` | List Windows Volume Shadow Copy snapshots inside an NTFS volume and validate one store's reconstruction metadata (read-only; export via the CLI `relift vss --store N --out FILE`) |
| `relift_partitions_scan` | Signature-scan for lost partitions; optional catalog session and deep per-range sub-sessions |
| `relift_partitions_repair` | Read-only repair plan with proposed-byte hashes; optional confirm-gated patch bundle export (`out_dir`) |
| `relift_report` | Write a JSON, HTML, CSV, DFXML or PDF session report; requires `confirm: true` |
| `relift_preview` | Bounded read-only preview of a recovered/host file (text, hex, metadata) |
| `relift_case` | Read or append the hash-linked case journal (`show`/`verify` read-only; mutations and export require `confirm: true`) |
| `relift_mapfile` | Parse/summarize a ddrescue-compatible mapfile; optionally validate full-domain coverage |
| `relift_health` | Drive health readout (smartctl only with `consent: true`), drive-reported solid-state/TRIM capability, plus optional recoverability hints |
| `relift_mobile` | Read-only scan of an iPhone/iPad backup directory or Android `.trashed-*` storage tree (never exports or writes files) |
| `relift_evtx` | Parse Windows EVTX records from a bounded window (max 64 MiB) |
| `relift_yara` | Scan a bounded window with embedded plus user YARA rules (max 64 MiB) |
| `relift_browser` | Extract browser history/cookie/download records from SQLite-format regions in a bounded window (max 64 MiB) |
| `relift_engines` | List optional external engines detected on PATH and package hints (never executes them) |

Safety gates enforced by the server:

- raw-device operations require `allow_raw_device: true`; device enumeration and
  doctor are metadata/local-only by default, while exact-path probes require it;
- recovery defaults to `dry_run: true` and refuses to write without
  `confirm: true`;
- imaging a raw device requires `confirm: true`;
- destination separation remains enforced by `relift-core`;
- at most four tools run concurrently, and scan/image/writing recovery,
  session-writing partition scans, repair bundle export, report writing, and
  case journal mutations are exclusive. `notifications/cancelled` targets a
  request ID; EOF cancels and joins workers. Scan, recover, image, deep
  partition sub-scans, and `relift_find` observe cooperative cancellation
  mid-call;
- result pages default to 100 records, cap at 1,000, and never exceed 256 KiB
  serialized. Continue with `page.next_cursor` only on the same read-only tool
  and unchanged non-pagination arguments. Write-capable tools never accept
  cursors.

Example Claude Desktop or compatible MCP client configuration (Windows path
shown; use the real absolute path):

```json
{
  "mcpServers": {
    "relift": {
      "command": "C:\\\\path\\\\to\\\\relift.exe",
      "args": ["mcp"]
    }
  }
}
```

Only `stdio` is implemented. `--transport tcp` is rejected with exit code 2.

## Limitations agents must communicate

- **SSD TRIM:** Deleted data on TRIM-enabled SSDs is usually unrecoverable.
  `relift health --consent` reports drive-advertised TRIM capability only; it
  does not prove OS TRIM enablement or per-block state.
- **Mobile backups:** `relift mobile` operates on host-directory copies of
  iPhone/iPad backups and Android storage (`Manifest.db` + blobs and
  `.trashed-*` files). It does not acquire a live phone, decrypt encrypted
  backups, or bypass device security; export only copies backing files that
  still exist in the backup directory.
- **Full format/overwrite:** Zeroed sectors cannot be recovered.
- **Encryption:** BitLocker and LUKS1/LUKS2 header detection (VeraCrypt is not guessed from markers and requires explicit `--unlock veracrypt`). LUKS1/LUKS2 (passphrase/keyfile), BitLocker (recovery key, user password, startup-key .BEK, clear key), and VeraCrypt (non-system file-based volumes: password, registered ciphers and cascades) unlock and decryption are implemented via `relift unlock --out` (create-new on a separate volume) and `scan --unlock` (scans the decrypted view; recovery must use the plaintext copy from `relift unlock --out`). VeraCrypt keyfile credentials are **not** implemented (the CLI rejects `--unlock-cred-type keyfile` for VeraCrypt); APFS FileVault credential unlock is **not** implemented and fails closed. No cracking or bypass.
- **RAID:** Linux MD RAID assembly is implemented for linear/0/1/4/5/6/10-near member images only. Raw members, DDF layouts, RAID10 far/offset layouts, and encrypted members are not supported. RAID 6 two-missing-disk reconstruction cannot be verified mathematically; validate output before trusting it. No mdadm-created or physical-array validation exists yet; LVM2 detect/assemble/scan is implemented read-only for linear and striped segment types.
- **Physical damage:** Clicking/beeping drives — stop, image first, consider
  professional service.
- **Fragmented files:** May be partial; confidence score reflects this.
- **All-zero output:** Recovery appends a note when every recovered byte is
  zero. This usually means the clusters were trimmed or overwritten, not that
  the file was originally empty. Verify content before treating an all-zero
  file as a successful undelete.
- **Validation scope:** Recovery evidence includes deterministic fixtures and
  a 12-case OS-created loopback bake-off at code revision `7dd08ca` (run
  `47973692384`). Quick scan recovered 40/40 simple-delete targets, 43/44
  fragmented targets, and 0/44 quick-format targets; deep scan recovered
  40/40, 43/44, and 10/44 respectively, with duplicate and unexpected outputs.
  A user-authorized 2026-12-11 test on a 128 GB USB SSD with NTFS recovered
  8/8 deleted metadata records (names, sizes, paths) and a live file
  byte-exactly, but TRIM zeroed deleted clusters between +3 s and +15 s, so no
  deleted content survived. These are single deterministic runs and one device,
  not physical-drive failure-mode coverage or a statistical recovery rate. See
  `docs/VALIDATION/README.md` for per-tool results.

## Example agent prompt

> "I need to recover deleted photos from a USB drive. The drive is /dev/sdb1
> (FAT32). I have a separate recovery drive at /mnt/recovery. Please:
> 1. Verify the source and destination are different physical devices for a
>    raw-device source; for an image source, verify they are on different
>    storage volumes
> 2. Run a quick scan first to see if metadata undelete works
> 3. If that finds nothing, run a deep scan with carving
> 4. Only recover files with 'verified' or 'likely' confidence
> 5. Show me a dry-run summary before writing anything"

The agent should execute the commands in order, show the human each step's
output, and ask for confirmation before the final recovery.



