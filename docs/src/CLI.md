# CLI Reference

## Global options

```
relift [GLOBAL_OPTIONS] <COMMAND> [COMMAND_OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--json` | Emit machine-readable JSON on stdout |
| `--help` | Show help |
| `--version` | Print version |
| `--config <FILE>` | Use a TOML config file; otherwise search `./relift.toml` and the user config directory. Applies to `scan`, `list`, `recover`, and `rescue-domain`. |
| `--allow-raw-device` | Confirm every exact raw-device path referenced by this invocation before any raw open or identity sampling. Global and accepted before or after the subcommand; image files do not need it |

Config values are defaults. Explicit command-line values take precedence. Unknown
keys and invalid modes/confidence labels are rejected. Supported settings:

```toml
[scan]
mode = "deep"                 # quick or deep
include_live = false
carve = false
max_candidates = 1000000
carve_formats = ["jpg", "png", "pdf"]  # optional; all when omitted
dedup = false                 # skip duplicate carved content
keep_corrupted = false        # also keep magic-header matches that fail validation
brute_force = false           # brute-force JPEG fragment reassembly (try all RST starts)
low_memory = false            # smaller buffers for constrained systems
pause = false                 # start scans in paused state (MCP control)
jobs = 1                      # worker threads for signature scan
recursive_depth = 0           # container recursion levels; 0 disables
embed_max_bytes = 33554432     # per-container/member bound; must be positive
journal = true                # jbd2 journal recovery for ext3/ext4
# journal_after = 1704078246  # optional ext4magic-style window bounds (epoch seconds)
# journal_before = 1704164646
ntfs_extra_found = false      # NTFS extra-found pass (orphan MFT records)
# fat_table = "both"          # FAT12/16/32 chain source: fat1, fat2, or both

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

## Commands

### `relift devices`

List volume and block-device metadata exposed by the operating system **without
opening or fingerprinting raw disks**. Unprobed entries are labeled accordingly;
`accessible` is not inferred from a device name. An exact raw device can be
probed read-only only after explicit confirmation:

```
relift devices [--json]
relift devices --source /dev/sdX --allow-raw-device --json
# Windows example: relift devices --source '\\.\PhysicalDrive1' --allow-raw-device
```

The GUI likewise leaves raw entries unprobed and accepts an exact raw path. It
does not open that path until the user confirms the subsequent operation.

### `relift scan`

Probe filesystems and write deleted-file candidates to a session directory.

Keep the session directory off the evidence storage. Raw-device scans enforce
physical-disk separation before creating or reopening the session. For an
image-file source, Relift checks that the session volume differs from the image
volume and fails closed when it cannot identify either volume. A raw-device
scan also stops before creating a session if the OS does not provide a device
identifier that can be checked again during resume and recovery.

```
relift scan <SOURCE> --session <DIR> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | Disk image path or raw device (e.g., `image.dd`, `\\.\PhysicalDrive1`) |
| `--allow-raw-device` | Confirm the exact raw-device source path before Relift opens it; not needed for image files |
| `--session <DIR>` | New or empty directory for session output; an existing interrupted session with `--resume` (required) |
| `--resume` | Continue an interrupted session. Uses the session's recorded options and requires an unchanged source |
| `--mode <MODE>` | Scan preset: `quick` (metadata only) or `deep` (metadata + validating carving). Default: config value or `quick`. |
| `--live` | Also list files that are still allocated |
| `--no-live` | Disable live entries, including a config default |
| `--carve` | Run signature carving in addition to metadata recovery (implied by `--mode deep`) |
| `--no-carve` | Disable carving, including config and deep-mode defaults |
| `--volume <INDEX>` | Scan only this volume index (repeatable) |
| `--offset <BYTES>` | Manual volume offset in bytes (requires `--length`) |
| `--length <BYTES>` | Manual volume length in bytes (requires `--offset`) |
| `--max-candidates <N>` | Stop after this many candidates (default: config value or 1,000,000) |
| `--carve-format <FORMAT>` | Restrict carving to this format (repeatable); see `relift formats`. Overrides config `scan.carve_formats`. Default: all registered formats |
| `--custom-carver <JSON>` | Add a user-defined custom carver from a JSON spec (repeatable). Uses the same `name`, `ext`, `magic`, `max_size`, and `length` strategy shape as MCP `relift_scan.custom_carvers` |
| `--signature-db <PATH>` | Import a foremost-style signature database (.conf) and carve with its formats (repeatable). Invalid lines are reported as warnings |
| `--signature-db-export <PATH>` | Export all registered carve formats as a foremost-style signature database (.conf) and exit. The source is opened read-only for identity checks; output is create-new, alias-rejecting, and destination-validated |
| `--jobs <N>` | Worker threads for the signature scan (`1` is sequential). Default: config `scan.jobs` or `1`. |
| `--recursive-depth <N>` | Recurse into container candidates (ZIP, gzip, tar, etc.) this many levels deep during carving. `0` disables. Default: config `scan.recursive_depth` or `0`. |
| `--unallocated` | Only carve unallocated (free) space, skipping blocks the filesystem's allocation metadata marks as live. Supported for FAT/exFAT/NTFS/ext. |
| `--fragmented` | Also run conservative fragmented-carving validation after carving (complete contiguous JPEG/PNG/ZIP/Ogg/GZIP/MP4/PDF extents plus RST-sequence JPEG, chunk-CRC PNG, entry-CRC/central-directory ZIP, page-CRC/serial-sequence Ogg, streaming-deflate/CRC-32/ISIZE gzip, ISO-BMFF box-sequence MP4, and `startxref`/xref-chain PDF reassembly across free-space ranges, labeled `likely`). |
| `--dedup` | Skip carved candidates whose content SHA-256 was already emitted. |
| `--keep-corrupted` | Also emit carved candidates whose structural validator rejected them but whose magic-byte signature matched. These are labeled `Partial` with a "corrupted, kept on request" note. Config key `scan.keep_corrupted`. |
| `--brute-force` | Also run brute-force JPEG fragment reassembly: tries every RST starting number and falls back to a default restart interval when DRI is absent. Returns `Partial`-confidence reconstructions. Config key `scan.brute_force`. |
| `--low-memory` | Use smaller read buffers and tighter reassembly budgets to reduce memory usage on constrained systems. Config key `scan.low_memory`. |
| `--pause` | Start the scan in a paused state. The scan blocks at volume check points until paused is cleared externally (primarily useful with MCP where the server holds the pause flag). Config key `scan.pause`. |
| `--resume-pause` | Clear the pause flag so the scan runs normally. Use with `--resume` to continue a paused scan from a previous invocation. |
| `--no-journal` | Disable jbd2 journal recovery for ext3/ext4. By default the journal is scanned: journaled inode-table copies rebuild deleted inodes whose extent tree was zeroed on deletion, and journaled directory blocks restore names and parent paths of deleted inodes whose directory entries were cleared (reported as `likely` with transaction provenance). |
| `--journal-after <EPOCH>` | ext4magic-style journal time window (lower bound, Unix epoch seconds). The newest-first search of journaled inode copies stops at a journaled deletion older than this, skipping inode-reuse cycles from before the window. Opt-in. |
| `--journal-before <EPOCH>` | Upper bound of the same window. Journaled copies whose inode ctime is after this are rejected. The window applies to extent/size rebuilding; journaled directory-name recovery is not time-filtered (journal transactions carry no timestamps). Without either flag the historical newest-copy-first behaviour is unchanged. |
| `--ntfs-extra-found` | NTFS only: after the live $MFT scan, search the whole volume for FILE records that survive outside the $MFT extents (moved/extended tables, older MFT locations, records overwritten into free space) — the "extra found files" technique used by professional recovery suites. Every hit must pass the same structural validation (update-sequence fixup, attribute chain, `$FILE_NAME`); emitted candidates are `partial` with `mft-extra:<offset>` record ids. Opt-in; config key `scan.ntfs_extra_found`. |
| `--fat-table <KIND>` | FAT12/16/32 only: `fat1`, `fat2`, or `both` (default). `both` uses whichever copy best describes each chain (the historical behaviour); `fat1`/`fat2` force a single copy for damaged or stale tables. The scan always warns when FAT1 and FAT2 disagree, since a healthy volume writes both copies identically. Config key `scan.fat_table`. |
| `--unlock <KIND>` | On-the-fly encrypted scanning for `bitlocker`, `luks1`, `luks2`, or `veracrypt` (APFS FileVault fails closed); pair with `--unlock-cred`/`--unlock-cred-file` and optional `--unlock-cred-type`. |
| `--json` | Machine-readable JSON output |

**Examples:**

```sh
# Quick metadata scan (never reads the whole volume). Confirm the exact raw
# device and make sure the evidence destination is on separate storage.
relift scan /dev/sdb --allow-raw-device --session ./session

# Deep scan with validating signature carving
relift scan image.dd --session ./session --mode deep

# Deep scan carving only photos and PDFs
relift scan image.dd --session ./session --mode deep --carve-format jpg --carve-format png --carve-format pdf

# Continue a cancelled or crashed scan (the source must be unchanged)
relift scan image.dd --session ./session --resume

# Scan only a specific volume index
relift scan /dev/sdb --allow-raw-device --session ./session --volume 2

# Manual volume range
relift scan image.dd --session ./session --offset 1048576 --length 1000000000

# Carve only unallocated (free) space, skipping live files
relift scan image.dd --session ./session --mode deep --carve --unallocated
```

**Resume semantics.** The checkpoint advances only after a whole volume has
been scanned and its candidates have been flushed to disk. `--resume` skips
volumes already recorded as complete and rescans the interrupted volume from
its start; candidates written after the last completed volume are discarded.
The session's recorded options (carving, live entries, volume selection, manual
range, candidate limit) are reused. The source is re-opened read-only and its
size and sampled fingerprint must match the session, otherwise resume is
refused with exit code 4. Live pause/resume is not supported. Interrupted image
copies can continue with `relift image --resume`; their durable checkpoint map
preserves known bad ranges, validates their zero-filled output bytes, and retries
them after the resumed copy with `--retry-passes`.

### `relift list`

List candidates saved in a session without writing anything.

```
relift list <SESSION> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SESSION>` | Session directory produced by `relift scan` |
| `--filter <EXPR>` | Filter candidates (repeatable): `ext:jpg,png`, `format:pdf`, `name:IMG_`, `path:DCIM` |
| `--min-confidence <LABEL>` | Hide candidates below this confidence (`verified`, `likely`, `partial`, `unverified`) |
| `--limit <N>` | Maximum rows to print (0 means all) (default: 100) |
| `--selection-out <FILE>` | Export every candidate matching the active filters as a recovery-selection JSON file, independent of `--limit`; existing files are never overwritten |
| `--json` | Machine-readable JSON output |

**Filter expressions:**

```
ext:jpg,png,mp4          # by file extension or filename extension
format:pdf               # by recorded candidate format
name:IMG_                # case-insensitive filename substring
path:DCIM                # case-insensitive path substring
size:>=1M                # byte size, comparators > >= < <= =, suffixes K/M/G/T
size:100K-10M            # inclusive byte range
entropy:7.0-8.0          # Shannon entropy range of carved content prefix
state:deleted|live|carved # how the candidate was found
method:carved|fat-directory|ext-inode|ntfs-mft-resident|... # recovery method
modified-after:2026-01-01 # ISO date/datetime comparison
modified-before:2026-06-01
created-after:2026-01-01T00:00:00
accessed-before:2026-12-31
```

Multiple `--filter` expressions are ANDed; comma-separated values within one
expression are ORed. Two `size:` expressions intersect. `entropy:` only matches
candidates that recorded an entropy (carved ones).

**Examples:**

```sh
# List all candidates (first 100)
relift list ./session

# Only verified JPEGs and PNGs
relift list ./session --filter 'ext:jpg,png' --min-confidence verified

# JSON output
relift list ./session --json

# Export the filtered selection for review or later recovery
relift list ./session --filter 'ext:jpg,png' --min-confidence likely \
  --selection-out ./photos-selection.json
```

### `relift recover`

Recover candidates from a session into a destination directory. The source's
identity must still match the session record; a changed image is refused.
For raw-device sources, Relift checks physical-disk separation. For image-file
sources, Relift checks that the destination volume differs from the source
image volume and fails closed if it cannot identify either volume.

```
relift recover <SESSION> --dest <DIR> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SESSION>` | Session directory produced by `relift scan` |
| `--dest <DIR>` | Destination directory; image sources require a different storage volume, raw-device sources require a different physical disk. Can come from `[output].dest`. |
| `--source <PATH>` | Re-open this source instead of the path recorded in the session |
| `--filter <EXPR>` | Filter candidates (repeatable): same expressions as `relift list` |
| `--dry-run` | Plan only: validate source and destination, list what would be written. No files are written and the session is not modified. |
| `--no-verify` | Do not re-read each output file after writing it (verification is on by default) |
| `--verify` | Re-read each output file, overriding a config setting that disables verification |
| `--min-confidence <LABEL>` | Skip candidates below this confidence (`verified`, `likely`, `partial`, `unverified`) |
| `--id <N>` | Recover only these candidate IDs (repeatable) |
| `--selection-file <FILE>` | Recover IDs from `list --selection-out`; revalidates session ID, source identity, and every candidate's metadata. Conflicts with `--id` |
| `--mapfile <FILE>` | Enforce a ddrescue map for this exact source. Bad and untried/unfinished ranges are never read; affected candidates are skipped by default |
| `--allow-map-partial` | With `--mapfile`, write rescued portions and zero-fill bad/untried gaps. Output is always `partial` and `verified=false`; requires `--mapfile` |
| `--readback-manifest <PATH>` | After recovery, re-read every written output from disk, hash it, and write a JSON read-back manifest (session, source identity, per-file size/SHA-256 match, and `matched`/`incomplete`/`mismatched`/`unreadable` counts). `all_matched` is true only when every output is complete and still matches its recorded size and SHA-256; a partial output can match the bytes written while remaining incomplete. Create-new; never overwrites; must be on a volume separate from the evidence. Ignored for `--dry-run` |
| `--name-from-metadata` | Rename **carved** outputs from metadata embedded in their bytes: Office `dc:title`, MP3 ID3v2 `TIT2`, PDF Info `/Title`, FLAC/Ogg-Vorbis Comments `TITLE`, PNG `tEXt`/`iTXt`/`zTXt` Title/Description, and JPEG EXIF capture date (e.g. `2024-06-15_14-30-22.jpg`) — replacing the opaque `carved_<offset>` name. Best effort; never overwrites (collisions get a `-1`, `-2`, ... suffix); files over 8 MiB are skipped; metadata-recovered files keep their real name |
| `--json` | Machine-readable JSON output, including per-file `source_coverage` and summary `map_incomplete` when a map is used, and `readback_manifest` when one is written |

**Examples:**

```sh
# Recover all candidates
relift recover ./session --dest /mnt/recovery

# Only verified JPEGs, dry run first
relift recover ./session --dest /mnt/recovery --filter 'ext:jpg' --min-confidence verified --dry-run

# Recover specific IDs only
relift recover ./session --dest /mnt/recovery --id 123 --id 456

# Revalidate and recover a previously exported selection
relift recover ./session --dest /mnt/recovery \
  --selection-file ./photos-selection.json --dry-run

# Enforce acquisition-map coverage without re-reading bad/unfinished areas
relift recover ./session --dest /mnt/recovery --mapfile rescue.map --dry-run

# Explicitly salvage partial files; missing ranges become zeroes, never verified data
relift recover ./session --dest /mnt/recovery \
  --mapfile rescue.map --allow-map-partial

# Without post-write hash verification
relift recover ./session --dest /mnt/recovery --no-verify

# Produce a post-recovery read-back manifest (custody evidence) on a separate volume
relift recover ./session --dest /mnt/recovery \
  --readback-manifest /mnt/case-output/readback.json

# Name carved Office/MP3 outputs from their embedded titles
relift recover ./session --dest /mnt/recovery --name-from-metadata
```

A recovery map must contain contiguous, non-overlapping runs covering exactly
the opened source size; gaps, overlaps, and wrong-sized maps are refused.
Coverage is calculated from the physical reads each candidate actually needs:
cluster slack beyond its logical size, sparse zero holes, resident data, and
previously extracted members are not invented as source reads. Non-rescued
ranges are blocked in the read-only source adapter, not merely displayed as a
warning. For a raw source, Relift opens the handle only for actual geometry,
rejects a map/source size mismatch, and preflights every identity-sample range
before fingerprint content is read. If a sample is non-rescued, use the rescued
image; fingerprint verification is never bypassed. Skipped or zero-filled
map-incomplete selections produce partial exit status (5). A destination
read-back hash in partial mode proves only the integrity of the zero-filled copy,
never the missing original bytes.

### `relift image`

Copy a source to a new image file and write a SHA-256 manifest. Existing files
are never overwritten.

```
relift image <SOURCE> --dest <FILE> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | Disk image or raw device path |
| `--dest <FILE>` | New image file to create (never overwrites existing) |
| `--resume` | Resume from the last durable checkpoint in the existing `.partial` image and `.relift-map.jsonl` file. With `--rescue`, continue the existing native rescue image and native map in place instead |
| `--no-verify` | Do not re-read the finished image to verify its hash; known bad sectors still produce partial exit status |
| `--retries <N>` | Retries per failed read before marking a sector bad (default 3) |
| `--retry-passes <N>` | Additional passes over still-unreadable ranges (default 2) |
| `--mapfile <FILE>` | Write a ddrescue-compatible good/bad mapfile. With simple `--resume`, an existing map must exactly match the durable checkpoint and is atomically revalidated/replaced; arbitrary maps are never overwritten. With `--rescue --resume`, this names the existing native rescue map and defaults to `<DEST stem>.relift-map` |
| `--rescue` | Run copy → trim → sweep → scrape → retry acquisition instead of simple imaging. Combine with `--resume` to continue an interrupted native rescue |
| `--reverse` | With `--rescue`, process each phase from the end of the source backwards (default forward) |
| `--read-timeout <SECONDS>` | With `--rescue`, defer copy-phase reads that finish slower than this to the sweep phase (default 30; `0` disables). A blocking operating-system read is not interrupted mid-call; it is timed and deferred after returning |
| `--max-bad-blocks <N>` | With `--rescue`, stop once a phase has more than `N` unfinished or bad ranges (default 0 = unlimited). The durable image/map checkpoint written before the stop can be continued with a higher or unlimited limit using `--rescue --resume` |
| `--rescue-mapfile <FILE>` | Import an acquisition-state mapfile with `--rescue`; missing/malformed imports fail. Good ranges are recopied because the destination image is always new. Not valid with `--resume` |
| `--domain-mapfile <FILE>` | With `--rescue`, read only `+` runs in a ddrescue domain map. The map must cover the exact source; excluded output stays zero-filled and unknown |
| `--json` | Machine-readable JSON output, including selected and excluded domain byte counts and whether the rescue was resumed |

**Example:**

```sh
relift image /dev/sdb --allow-raw-device --dest /mnt/backup/drive.img
```

If imaging is interrupted, rerun the same command with `--resume`. Relift
revalidates the source identity and checks the saved image prefix against the
current source bytes before continuing. This re-reads the checkpointed prefix;
known zero-filled bad ranges are accounted for from the durable map. Checkpoints
are synced every 256 MiB by default; an interruption may require recopying bytes
since the last checkpoint. `--resume` only applies to a Relift partial image and
its matching map file. It retries persisted bad ranges after the remaining copy
using `--retry-passes`. Relift can import an existing ddrescue mapfile and
implements the copy → trim → sweep → scrape → retry rescue state machine with
`--rescue` on `relift image`, plus `relift mapfile` to inspect or import
mapfiles. A separate `--domain-mapfile` restricts every phase and retry to the
domain's `+` runs; it does not mark excluded bytes as rescued. Its output image
has the full source size for offset preservation, but non-selected ranges remain
zero-filled and `?` in the new mapfile, and the command exits with partial
status while any selected or excluded range is not good.

An interrupted native rescue can be continued with the same `--rescue` command,
the same `--dest`, and `--resume`. Relift validates the native map's source
identity, image-file identity, complete coverage, saved domain, and committed
good-byte digest before writing. Existing `+` ranges are not reread; committed
output bytes are rehashed from the destination. A restricted rescue may resume
with the same or a broader `--domain-mapfile` (including none for the full
source), but never with a narrower or disjoint domain. Foreign, legacy, torn, or
otherwise incomplete maps fail closed. `--rescue-mapfile` is rejected with
`--resume` because imported maps are create-new acquisition state.

`--reverse` walks each rescue phase from the end of the source backwards.
`--read-timeout` treats a copy-phase read that completes after the threshold as
slow: the chunk is not written, is marked `?`, and is retried in the sweep
phase. Synchronous OS reads cannot be cancelled mid-call, so this controls
ordering after the call returns rather than imposing a hard I/O timeout.
`--max-bad-blocks` stops a phase once its map contains more than the configured
number of unfinished/bad ranges; the latest durable checkpoint is left intact,
and the same command with `--resume` can continue after raising or removing the
limit.

### `relift mapfile`

Inspect or import a ddrescue-compatible bad-sector mapfile. Prints good/bad/
unknown byte coverage, run counts, and (with `--validate`) contiguity
coverage for a given rescue-domain size.

```
relift mapfile <MAPFILE> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<MAPFILE>` | ddrescue/Relift mapfile path |
| `--summary` | Print a human-readable good/bad/unknown summary |
| `--validate` | Require runs to be contiguous and cover [0, size) |
| `--size <BYTES>` | Rescue-domain size for `--validate` (e.g. 500G, 2TiB) |
| `--json` | Machine-readable JSON output |

**Example:**

```sh
relift mapfile copy.map --summary --validate --size 500G
```

### `relift rescue-domain`

Build a ddrescue-compatible `--domain-mapfile` from the source-backed extents of
selected candidates in an existing session. This lets an operator image valuable
file data before a later full-device pass. Relift reopens the source read-only,
verifies its identity against the session, streams candidates, aligns physical
ranges to source sectors, merges overlaps, and fails on out-of-source extents.

```
relift rescue-domain <SESSION> --out <FILE> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SESSION>` | Session directory produced by `relift scan` |
| `--out <FILE>` | New domain mapfile; existing files and source aliases are refused |
| `--source <PATH>` | Reopen a moved source instead of the recorded path; content identity must still match |
| `--filter <EXPR>` | Use the same repeatable candidate filters as `list`/`recover` |
| `--min-confidence <LABEL>` | Exclude candidates below this confidence |
| `--file-data-only` | Exclude source/GPT boot regions and each recorded volume's first 512 bytes |
| `--json` | Machine-readable plan, source identity, warnings, and Relift/ddrescue options |

By default, the map includes the first and last 1 MiB of the source and each
recorded volume's first 512 bytes. These small regions do **not** constitute a
complete filesystem-metadata rescue plan. Resident, metadata-only, zero-length,
and extracted candidates without direct physical extents are counted and
reported as uncovered. No range is invented from a declared file size.

```sh
relift rescue-domain ./session --allow-raw-device --out photos.map --filter 'ext:jpg,png'
# After verifying the exact source and destination devices, use either engine:
relift image /dev/sdX --allow-raw-device --dest /mnt/recovery/partial.img --rescue \
  --domain-mapfile photos.map --mapfile /mnt/recovery/rescue.map
# Or:
ddrescue --domain-mapfile=photos.map /dev/sdX /mnt/recovery/partial.img /mnt/recovery/rescue.map
# Continue later with a full pass using the same image and resume map.
```

Native domain rescue never reads non-`+` domain ranges during raw-device
identity sampling or acquisition. Regular image files retain their normal
identity sampling; acquisition from them is still domain-restricted. The command
reports `domain_bytes`, `excluded_bytes`, and the normal good/bad/unknown
accounting in JSON. The domain map and `--rescue-mapfile` are independent inputs: the former
selects eligible ranges, while the latter seeds acquisition status.

The external-engine adapter also accepts `--domain-mapfile` for GNU ddrescue.
An existing ddrescue destination is refused unless its resume mapfile is
explicitly supplied. Nonzero engine exits are failures.

### `relift rescue-plan`

Write an ordered metadata-first rescue plan for an existing NTFS scan session.
The plan directory contains `manifest.json` plus four version-1 phase maps:
boot, NTFS metadata, candidate data, and remainder. The manifest records pairwise
overlap and unique-byte accounting. Planning only reads source metadata and
never acquires device content or acts as resume state.

```
relift rescue-plan <SESSION> --out-dir <DIR> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SESSION>` | Session directory produced by `relift scan` |
| `--out-dir <DIR>` | New or empty output directory separate from the source |
| `--source <PATH>` | Reopen a moved source instead of the recorded path; identity must match |
| `--filter <EXPR>` | Filter candidates included in the candidate-data phase (repeatable) |
| `--min-confidence <LABEL>` | Exclude candidates below this confidence |
| `--json` | Machine-readable plan manifest, phase accounting, and next command |

Only NTFS volumes are supported. Non-NTFS, incomplete NTFS metadata layouts, and
non-empty output directories fail closed.

### `relift rescue-run`

Execute an existing `rescue-plan` in priority order into a new rescue image and
native resumable mapfile. Phases are cumulative: a range already acquired as
good by an earlier phase is never read again. Without `--include-remainder`,
only the boot, metadata, and candidate-data phases are acquired and the run
exits with partial status (5) because the remainder stays unknown.

```
relift rescue-run <PLAN_DIR> --dest <FILE> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<PLAN_DIR>` | Rescue-plan directory containing `manifest.json` and its four phase maps |
| `--dest <FILE>` | New rescue image, or the matching existing image with `--resume` |
| `--mapfile <FILE>` | Native output mapfile (default: `DEST` with a `.relift-map` extension) |
| `--source <PATH>` | Reopen a moved source; content identity must match the plan |
| `--resume` | Continue only the matching plan/image/map checkpoint |
| `--include-remainder` | Acquire the remaining source ranges after the priority phases |
| `--retry-passes <N>` | Retry passes over unreadable ranges within each cumulative phase (default: 2) |
| `--reverse` | Process each phase from the end of the source backwards |
| `--read-timeout <SECONDS>` | Defer copy-phase reads that finish slower than this to that phase's sweep (default: 30; `0` disables) |
| `--max-bad-blocks <N>` | Stop once a phase has more than `N` unfinished or bad ranges (default: 0 = unlimited); the durable checkpoint can be continued with `--resume` after raising or removing the limit |
| `--json` | Machine-readable result with plan id, completed phases, and good/bad/unknown accounting |

The output map records the ordered-plan `operation_id`, derived from the exact
manifest and phase-map bytes. `--resume` rejects a changed plan, source, image,
or foreign map before modifying output; generic `relift image --rescue --resume`
rejects an ordered-plan checkpoint and directs the operator to `rescue-run`.
Create-new refuses to overwrite existing output. Output and mapfile must be
different files on a volume separate from the evidence source.

### `relift doctor`

Run self-tests for hashing, carving, and temporary storage. By default the raw
check is reported as **not run** and no physical device is opened or
fingerprinted. Raw access requires an exact path and separate confirmation:

```
relift doctor [--json]
relift doctor --raw-device /dev/sdX --allow-raw-device --json
```

The same rule applies to MCP `relift_doctor`: an omitted `raw_device` performs
no physical access; supplying one requires `allow_raw_device: true`.

### `relift formats`

List the registered carve formats and their count. A registered identifier is
not a guarantee of emission: marker-only entries never emit, and every emitted
candidate must pass a format-specific structural validator. Use these names with
`relift scan --carve-format <FORMAT>` (repeatable), config `scan.carve_formats`,
or the MCP `relift_scan` `carve_formats` array.

```
relift formats [--json]
```

### `relift report`

Render a saved session as JSON, HTML, CSV, DFXML, or PDF.
For image-file sessions, Relift reopens the recorded source read-only and checks
its identity and storage volume before writing the report. The recorded source
path must still be accessible and match the session.

```
relift report <SESSION> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SESSION>` | Session directory produced by `relift scan` |
| `--format <FORMAT>` | Report format: `json`, `html`, `csv`, `dfxml`, or `pdf` (default: `json`) |
| `--out <FILE>` | Output file (defaults to `<session>/report.<format>`) |
| `--limit <N>` | Maximum candidates to list (0 means all) (default: 0) |
| `--json` | Machine-readable JSON output |

The `pdf` format is a print-ready, self-contained evidence description: title,
session/source metadata, filesystem summary, warnings, and a paginated candidate
table with repeating headers and page footers ("Page N of M"). It uses the
base-14 Helvetica fonts with WinAnsi encoding (no font embedding), so any PDF
viewer can open it. File names outside WinAnsi (for example CJK) render as `?`
in the PDF; the JSON/HTML/CSV reports remain the authoritative Unicode records.
Page content streams are zlib-compressed. Like all reports, the PDF is written
create-new through destination-safety checks and never overwrites an existing
file.

### `relift case`

Manage a session-local append-only case journal with examiner notes, tags,
candidate review decisions, and SHA-256-linked history.

| Action | Purpose |
|--------|---------|
| `relift case init <SESSION> [--actor NAME]` | Create the journal and its genesis event; never reinitialize an existing case |
| `relift case show <SESSION> [--limit N]` | Verify and show tags, latest decisions, and up to 1,000 recent events (default 50) |
| `relift case note <SESSION> <TEXT> [--actor NAME]` | Append an examiner note |
| `relift case tag <SESSION> <TAG> [--remove] [--actor NAME]` | Add or remove a tag |
| `relift case review <SESSION> --id N --decision LABEL --rationale TEXT [--actor NAME]` | Record a review for an existing candidate; labels are `approved`, `rejected`, `needs_review`, `recovered`, `partial`, `false_positive` |
| `relift case verify <SESSION>` | Revalidate session identity, sequence, links, and every event hash |
| `relift case export <SESSION> --out FILE` | Write the complete verified journal as JSON through destination-safety checks |

All actions support global `--json`. See [Case journals](case.md) for durability,
locking, resource limits, and why the hash chain is tamper-evident rather than a
certified chain of custody.

### `relift version`

Print version and schema information.

```
relift version [--json]
```

### `relift completions`

Generate shell completions for your shell.

```
relift completions <SHELL>
```

Supported shells: `bash`, `zsh`, `fish`, `powershell`, `elvish`.

**Example:**

```sh
relift completions bash > /etc/bash_completion.d/relift
relift completions powershell > relift.ps1
```

### `relift partitions` and `relift partitions-scan`

`partitions` reads an existing MBR/GPT/APM table. `partitions-scan` checks
sector boundaries for known filesystem signatures and probes likely volume
starts; reported ranges are estimates for review, not a repaired partition
table. `--session` writes a catalog-only session and does not scan files.

```sh
relift partitions image.dd --probe
relift partitions-scan image.dd --max-bytes 500G --session ./partition-catalog
```

Add `--deep --session DIR` to deep-scan each found range into its own
`{session}/lost-NN` sub-session (read-only), exactly like `relift scan
--offset/--length`. With `--carve` each range is also carved; `--carve-format`
restricts formats:

```sh
relift partitions-scan image.dd --max-bytes 500G --session ./partition-catalog \
  --deep --carve --carve-format jpg --carve-format pdf
# Then:
relift list ./partition-catalog/lost-01 --filter 'ext:jpg,pdf'
relift recover ./partition-catalog/lost-01 --dest ./out --dry-run
```

### `relift strings`

Stream printable ASCII and UTF-16LE strings from an image or raw device with
absolute byte offsets. Read-only.

```sh
relift strings image.dd --offsets --min-length 8 --limit 0
relift strings image.dd --utf16_only --offset 1MiB --length 512MiB
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | Disk image path or raw device |
| `--offset <BYTES>` | Start scanning at this byte offset (supports K/M/G suffixes) |
| `--length <BYTES>` | Stop after this many bytes (default: to end of source) |
| `--min-length <N>` | Minimum string length (default: 4) |
| `--max-length <N>` | Split strings longer than this (default: 4096) |
| `--ascii_only` | Scan only ASCII strings |
| `--utf16_only` | Scan only UTF-16LE strings |
| `--offsets` | Prefix each line with its byte offset |
| `--limit <N>` | Maximum hits to print (0 means unlimited; default: 1000) |

### `relift artifacts`

Extract unique indicators — email addresses, URLs, domains, IPv4 addresses, MAC
addresses, phone numbers, US SSNs, IBANs, payment-card numbers (Luhn-validated),
Bitcoin addresses, AWS and Google API keys, private keys, JWTs, cookies, USB
VID:PID pairs, base64 blobs, and CVE IDs — each with its canonicalized value,
first-occurrence offset, and occurrence count. Read-only.

Values are canonicalized so the same indicator found in different casing or
spacing de-duplicates to one entry; IBANs are validated with the mod-97
algorithm and SSNs reject reserved area/group/serial values.

```sh
relift artifacts image.dd --type email,url,credit_card --limit 500
relift artifacts image.dd --min-length 8 --type ssn,iban,phone
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | Disk image path or raw device |
| `--offset <BYTES>` | Start scanning at this byte offset |
| `--length <BYTES>` | Stop after this many bytes |
| `--type <KIND>` | Artifact kind to extract (repeatable or comma-separated); omit for all |
| `--min-length <N>` | Minimum string length considered (default: 4) |
| `--limit <N>` | Maximum unique artifacts to keep (default: 10,000) |
| `--histogram` | Also print a bulk_extractor-style per-kind histogram and top values |
| `--top <N>` | How many top values the histogram keeps (default: 100) |
| `--wordlist` | Also build a word frequency list over the same strings |
| `--word-min <N>` | Minimum word length for --wordlist (default: 4) |
| `--word-max <N>` | Maximum word length for --wordlist (default: 64) |
| `--word-limit <N>` | Maximum unique words kept (default: 10,000; 0 = 100k cap) |
| `--word-lowercase` | Fold wordlist words to lowercase before counting |
| `--out-dir <DIR>` | Write artifacts.json, histogram.txt, and wordlist.txt here |

Known kinds: `email`, `url`, `domain`, `ipv4`, `mac_address`, `phone`, `ssn`,
`iban`, `credit_card`, `bitcoin_address`, `aws_access_key`, `google_api_key`,
`private_key`, `jwt`, `cookie`, `usb`, `base64`, `cve`.

When `--histogram` is given without an explicit `--limit`, the limit is raised
to 250,000 so the histogram covers the whole volume rather than just the first
10,000 hits.

### `relift fs-check`

Inspect every documented redundant boot-sector / superblock copy read-only and
report which are intact. Nothing is ever written to media; `partitions
--repair-plan --out-dir DIR` can export an unapplied patch bundle for a
separate copy.

With `--repair-plan`, also compute a read-only boot-sector/FSInfo repair
proposal: when the primary boot sector is destroyed but a validated redundant
copy exists, propose the exact byte-copy restoration (target/source offsets,
length, and SHA-256) without writing anything. This is the safe, reviewable
equivalent of TestDisk's "recover boot sector from backup". Because a
destroyed primary's BPB (which declares the sector size and backup location) is
unreadable, the planner recovers geometry by trial: for each standard sector
size (512–4096) it reads the standard backup location — FAT32 sector 6, exFAT
sector 12, or the NTFS volume's last sector — and accepts it only when the
existing strict validators confirm it. An NTFS trial candidate must also
describe exactly the opened volume and carry in-bounds `$MFT`/`$MFTMirr`
locations, so a stale or foreign last-sector copy is refused. For FAT32, a
damaged primary FSInfo sector (located from the validated BPB) is additionally
proposed for restoration from the validated backup FSInfo immediately after the
backup boot sector; this is a second action when the boot sector is also
destroyed, or the sole action when only the primary FSInfo is damaged. Targets
overlapping a boot or backup location are refused. A plan is proposed only for
FAT32/exFAT/NTFS with a validated intact backup; an intact primary, a missing
backup, or another filesystem yields an empty plan with an explanatory note.
NTFS boot-sector *rebuild* and FAT12/16 remain follow-ups.

Currently checked: FAT32 primary/backup FSInfo lead, structure, and trail
signatures plus the BPB-selected backup boot sector (normally sector 6); exFAT
primary + backup 12-sector boot regions with repeated-checksum validation; NTFS
last-sector backup boot sector compared with the primary's OEM/0x55AA
signature, BPB geometry, and serial, plus `$MFTMirr` resolved from its declared
LCN using the BPB cluster geometry and validated with its update-sequence
fixup; ext2/3/4 backup superblocks selected
from `sparse_super` group numbers or `sparse_super2` backup block groups, with
UUID/geometry and metadata_csum CRC32C checks; Btrfs superblock mirrors at
64 KiB, 64 MiB, and 256 GiB; the HFS+ alternate volume header; XFS per-AG
superblocks (bounded to the first checked allocation groups); and APFS
checkpoint container superblocks in the checkpoint descriptor area.

```sh
relift fs-check image.dd
relift fs-check /dev/sdX1 --allow-raw-device --volume 2 --json
relift fs-check image.dd --offset 0 --length 100M
relift fs-check image.dd --repair-plan          # propose boot-sector/FSInfo restores
relift fs-check image.dd --repair-plan --json   # {check, repair_plan} JSON
relift fs-check image.dd --repair-plan --out-dir DIR   # export a patch bundle
```

### `relift vss`

List Windows Volume Shadow Copy (VSS) snapshots inside an NTFS volume and
reconstruct one to a new image. Everything is read-only; nothing is ever written
to the evidence source.

`relift vss <source>` reads the VSS volume header at offset `0x1e00`, walks the
linked catalog of snapshots, and lists each snapshot (creation time, GUIDs,
volume size, store locations, machine names, attribute flags). Volumes without a
VSS header are reported as absent — not an error. `--volume N`, `--offset` /
`--length`, and `--allow-raw-device` behave like `fs-check`.

`relift vss <source> --store N` validates snapshot `N` (0 is the oldest) and
reports whether its reconstruction metadata is complete: block descriptors,
forwarders, overlays, and the newest store's current/previous bitmaps. Any
inconsistency is listed as a problem and the snapshot is marked incomplete.

`relift vss <source> --store N --out FILE` reconstructs snapshot `N` by
layering its store and every newer store over the current volume (following
forwarders, unioning overlay 512-byte sectors, and zeroing blocks the newest
bitmap(s) mark unused) and writes the full view to `FILE`, a new image on a
separate storage volume. The write is create-new and is refused when
reconstruction metadata has any problem or when `FILE` would share the source's
volume. The exported image is the snapshot view: candidate offsets inside it
refer to the snapshot, not to the original volume, so scan and recover must run
against the exported copy. This is fixture-tested and not yet validated against
real Windows-created shadow copies; damage is reported, never silently ignored.

```sh
relift vss image.dd
relift vss /dev/sdX1 --allow-raw-device --volume 2 --json
relift vss image.dd --store 0 --json
relift vss image.dd --store 0 --out /mnt/recovery/snapshot-0.img
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | Disk image path or raw device |
| `--offset <BYTES>` | Start the volume at this byte offset (requires `--length`) |
| `--length <BYTES>` | Volume length in bytes (requires `--offset`) |
| `--volume <INDEX>` | Volume index to check (requires a partitioned source) |
| `--repair-plan` | Also compute a read-only boot-sector/FSInfo repair plan (FAT32/exFAT/NTFS boot restore and FAT32 FSInfo restore-from-backup proposals with SHA-256); nothing is written to the source |
| `--out-dir <DIR>` | With `--repair-plan`, export the proposed bytes as hash-verified patch files plus `manifest.json` into a new or empty directory on a **separate volume** (create-new; the source is never modified). An operator reviews the manifest and applies patches with a validated external tool only to a separate copy |

### `relift hex`

Hex-dump a byte range of an image or device, capped at 16 MiB per invocation.

```sh
relift hex image.dd --offset 0 --length 256
relift hex image.dd --offset 0x1000 --length 4K --json
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | Disk image path or raw device |
| `--offset <BYTES>` | Start offset (supports K/M/G and 0x hex suffixes; default: 0) |
| `--length <BYTES>` | Bytes to dump (supports K/M/G; default: 256, capped at 16 MiB) |

### `relift find`

Locate exact copies of a known file, or validator-approved files of selected
formats, in an image or device. Relift streams the selected source window in
bounded chunks, reports absolute byte offsets, and includes overlapping matches.
The reference file is limited to 16 MiB; for a larger file, use a distinctive
fragment as the reference. `--format NAME` (repeatable) uses the same signature
registry and structural validators as carving and returns offsets, sizes, and
confidence for each validated match. Exact byte search does not establish that
a partial or damaged copy is recoverable. An unreadable source range stops the
search with an error instead of being treated as zero-filled data.

```sh
relift find image.dd known-photo.jpg --json
relift find image.dd distinctive-fragment.bin --offset 8G --length 2G --limit 50
relift find image.dd --format jpg --format png --limit 20 --json
relift find /dev/sdX1 sample.pdf --allow-raw-device --json
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | Disk image path or raw device; raw devices require `--allow-raw-device` |
| `<KNOWN_FILE>` | Non-empty reference file, at most 16 MiB (mutually exclusive with `--format`) |
| `--format <FORMAT>` | Registered format name to find with structural validation; repeatable (mutually exclusive with `<KNOWN_FILE>`) |
| `--offset <BYTES>` | Start of the source search window (default: 0) |
| `--length <BYTES>` | Size of the source search window (default: through end of source) |
| `--limit <N>` | Maximum matches to return (default: 1000, maximum: 10000) |

### `relift exif`

Read EXIF metadata (camera make/model, capture date/time, GPS coordinates,
pixel dimensions) from a JPEG or TIFF file, or from a byte offset inside an
image. Read-only.

```sh
relift exif recovered.jpg
relift exif image.dd --offset 0x1234000 --length 4M --json
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | JPEG/TIFF file or disk image |
| `--offset <BYTES>` | Byte offset of the JPEG/TIFF data (default: 0) |
| `--length <BYTES>` | Maximum bytes to read when locating EXIF (default: 4M) |

### `relift timeline`

Build a chronological forensic timeline — one row per timestamp per file
(created, modified, accessed, deleted) — from a saved scan session. Read-only.

```sh
relift timeline ./session --format csv --out timeline.csv
relift timeline ./session --format jsonl --include-undated --json
```

| Option | Description |
|--------|-------------|
| `<SESSION>` | Session directory produced by `relift scan` |
| `--format <FORMAT>` | Output format: `csv` or `jsonl` (default: `csv`) |
| `--out <FILE>` | Output file (default: stdout) |
| `--include-undated` | Include candidates that have no timestamps |

### `relift hash`

Hash files with MD5, SHA-1, and/or SHA-256, and optionally mark known-good
matches against an NSRL RDS export or a plain hash list.

```sh
relift hash recovered/ --algorithm md5,sha1,sha256 --recursive
relift hash recovered/ --nsrl known-good.txt --json
```

| Option | Description |
|--------|-------------|
| `<PATHS...>` | Files or directories to hash |
| `--algorithm <LIST>` | Comma-separated algorithms: `md5`, `sha1`, `sha256` (default: `sha256`) |
| `--recursive` | Recurse into directories |
| `--nsrl <FILE>` | NSRL RDS export (CSV) or plain list of known-good hashes |

### `relift info`, `relift verify`, and `relift session`

`info` prints source or session identity information. `verify` streams the
recovered outputs and checks their SHA-256 values against the session log;
paths outside the recorded destination are rejected. Partial recovery records
are reported as incomplete. `session --full` includes the candidate listing.

```sh
relift info image.dd --verbose
relift verify ./session --json
relift session ./session --full
```

### `relift virtual-disk` and `relift forensic-image`

These commands inspect container metadata. Experimental fixture-tested E01/S01,
VHD/VHDX, QCOW/QCOW2, and VDI containers can also be passed directly to
`relift scan`, `relift image`, and `relift recover` through the read-only
virtual-disk source. VMDK, AFF4, Ex01/L01, DMG/UDIF, and Parallels HDD/HDS are
quarantined or unimplemented; convert a copy to raw with a validated external
tool before scanning. Required QCOW2 backing files must open successfully;
unsupported VHDX/VDI differencing layouts fail closed rather than substituting
zeros for parent data.

### `relift health`

Reads optional SMART/NVMe diagnostics through the separately installed
`smartctl` binary when `--consent` is supplied, and emits per-file
recoverability hints when a session is given. The JSON/health output includes
drive-reported solid-state classification and TRIM capability (parsed from
smartctl's `trim` object or ATA IDENTIFY data: TRIM support, DRAT, RZAT). This
is capability only; Relift does not probe whether the OS issues TRIM or whether
a specific block was trimmed, and `query_trim_state` remains explicitly unknown.
Per-file hints add a TRIM-risk note when the drive advertises TRIM.

| Option | Meaning |
|---|---|
| `<SOURCE>` | Disk image or raw device. Raw devices also require `--allow-raw-device` after human confirmation |
| `--consent` | Allow running `smartctl` on the source |
| `--session <DIR>` | Optional session whose candidates receive recoverability hints |
| `--json` | Machine-readable output |

### `relift mobile`

Scans a host-directory copy of an iPhone/iPad backup or Android storage tree
read-only. For iOS backups, `Manifest.db` is read with Relift's SQLite carver
(live rows, freeblocks, unallocated space, freelist, and committed WAL/journal
pages) to map hashed backing blobs (`<xx>/<fileID>` or legacy root layout) to
original domains and paths; missing blobs are reported as name-only deleted
entries, and unresolved blobs are listed with a warning when `Manifest.db` is
absent or unreadable. For Android storage, `.trashed-<timestamp>-<original>`
files are mapped back to their original directory and name. This does not
acquire a live phone or decrypt encrypted backups.

With `--dest DIR`, existing backing files are copied create-new (never
overwritten) after destination-separation checks refuse a destination equal to,
inside, or containing the source. `--dry-run` reports the plan without writing.

| Option | Meaning |
|---|---|
| `<SOURCE>` | iPhone/iPad backup directory or Android storage/DCIM directory |
| `--dest <DIR>` | Copy existing backing files to this separate destination |
| `--dry-run` | Plan the export without creating directories or files |
| `--limit <N>` | Cap candidates listed and exported (a warning records truncation) |
| `--json` | Machine-readable output (`scan` report plus optional `export` summary) |

Exit code `5` (`EXIT_PARTIAL`) indicates one or more export records failed; exit
code `3` (`EXIT_UNSAFE`) indicates a destination-safety refusal.

### `relift mcp`

Starts a read-only MCP server over stdio. It speaks newline-delimited JSON-RPC
2.0, supports MCP protocol versions `2024-11-05`, `2025-03-26`, and
`2025-06-18`, and exposes 44 tools, including `relift_health`, `relift_mobile`,
`relift_verify`, `relift_case`, `relift_report`, `relift_partitions_scan`,
`relift_partitions_repair`, `relift_browser`, `relift_email`, `relift_docmeta`,
and `relift_registry`.
See the [MCP server documentation](mcp.md) for schemas and safety gates.

```json
{
  "mcpServers": {
    "relift": {
      "command": "/usr/local/bin/relift",
      "args": ["mcp"]
    }
  }
}
```

Safety gates are part of the protocol, not just documentation: raw-device
operations require `allow_raw_device: true`; recovery is a dry run unless
`dry_run: false` and `confirm: true` are both supplied; imaging a raw device
requires `confirm: true`; report writing, partition repair bundle export, and
case journal mutations/export require `confirm: true`; `relift_health` runs
`smartctl` only with `consent: true`. `relift-core` still enforces destination
separation. Only `stdio` is implemented; `--transport tcp` exits with code 2.

### `relift self-update`

This command is a status stub. It does not query or install releases.

### `relift fuzzy`

Compute or compare ssdeep/sdhash fuzzy hashes of a file. ssdeep output uses the
canonical `fuzzy_hash_buf(..., 0)` format (no ELIMSEQ); comparison eliminates
repeated sequences internally.

```
relift fuzzy <SOURCE> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | File or device to hash |
| `--json` | Machine-readable JSON output |
| `--offset <BYTES>` | Byte offset within the source |
| `--length <BYTES>` | Number of bytes to hash (default: to end of source) |
| `--algorithm <ALGORITHM>` | `ssdeep` (default) or `sdhash` |
| `--compare <DIGEST>` | Compare against this digest string instead of printing a new one |
| `--against <FILE>` | Read candidate digests (one per line) and show the best matches |

### `relift sqlite`

Carve deleted rows from SQLite database files by parsing b-tree pages, freeblocks,
the unallocated gap, and the freelist. Live rows are optional and off by default.
Records are attributed to real table names and column names via `sqlite_schema`.

With `--include-wal` and/or `--include-journal`, the companion files
`<source>-wal` and `<source>-journal` are parsed read-only as well:

- **WAL:** only checksum-valid committed frames are scanned; frames after the
  last commit are ignored, and the WAL header/frame checksums are verified.
- **Rollback journal:** each page record's checksum is verified, and pre-transaction
  page images are carved. A stored zero checksum is rejected rather than treated
  as a wildcard.

Companion records carry `"source": "wal"` or `"source": "journal"` in JSON and
keep the table/column attribution of the main database.

```
relift sqlite <SOURCE> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | SQLite database file |
| `--offset <BYTES>` | Start scanning at this byte offset |
| `--length <BYTES>` | Stop after this many bytes |
| `--live` | Include live (non-deleted) rows |
| `--schema` | Include the rows of `sqlite_schema` itself |
| `--include-wal` | Also carve committed frames from `<source>-wal` |
| `--include-journal` | Also carve checksum-valid pages from `<source>-journal` |
| `--table <NAME>` | Only report rows from this table (repeatable) |
| `--max-records <N>` | Stop after this many carved records (default: 100000) |
| `--max-payload <BYTES>` | Reject payload lengths above this value |
| `--limit <N>` | Maximum records to print (0 means all) (default: 200) |
| `--json` | Machine-readable JSON output |

### `relift salvage`

Scan a ZIP archive for local headers and recover entries whose structure
validates. Repaired output writes stored entries only.

```
relift salvage <SOURCE> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | ZIP file to salvage |
| `--dest <DIR>` | Write recovered entries to this directory |
| `--zip` | Write a repaired ZIP (stored entries only) to `--dest` |
| `--allow-bad-crc` | List entries even when CRC-32 does not match |
| `--json` | Machine-readable JSON output |

### `relift repair`

Structurally repair a damaged image/audio/video/PDF/ZIP file. The repair
rebuilds containers (JPEG end-of-image, PNG chunks/CRC-32, GIF trailer, RIFF
data size, ISO-BMFF trailing boxes, PDF %%EOF, ZIP central directory) without
re-encoding payload bytes. Read-only by default: reports what would change
without writing. Use `--out-dir` to write the repaired copy to a destination
proven separate from the evidence source.

```
relift repair <SOURCE> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | Damaged file to repair |
| `--format <FORMAT>` | Force format: jpeg, png, gif, wav, avi, mp4, mov, pdf, zip (auto-detected if omitted) |
| `--out-dir <DIR>` | Write the repaired copy here (must be separate from source). Omit for dry run |
| `--out-name <NAME>` | Explicit output file name inside `--out-dir` |
| `--max-input <BYTES>` | Maximum input bytes to buffer (default: 256M) |
| `--json` | Machine-readable JSON output |

### `relift photo-forensics`

Analyze a JPEG or PNG for image-forensic heuristics: Error Level Analysis
(ELA), LSB chi-square analysis, EXIF thumbnail mismatch, JPEG quantization and
estimated quality, Benford first-digit DCT deviation (double-compression hint),
and trailing data after the image end marker. Every finding is a heuristic
signal, not proof of manipulation. The source is read-only; an optional ELA
heatmap PNG is written only to a destination proven separate from the source.

```sh
relift photo-forensics recovered/photo.jpg --json
relift photo-forensics image.dd --offset 1MiB --length 4MiB --ela-out ela.png
relift photo-forensics /dev/sdX1 --offset 0 --len 2MiB --allow-raw-device
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | JPEG/PNG file or a disk image containing one; raw devices require `--allow-raw-device` |
| `--offset <BYTES>` | Byte offset of the image inside the source (default: 0) |
| `--length <BYTES>` | Bytes to read from the offset (default: rest of source) |
| `--ela-quality <N>` | JPEG quality for ELA recompression, 1 through 100 (default: 90) |
| `--ela-out <FILE>` | Write the ELA heatmap PNG here (must be separate from the source) |
| `--max-input <BYTES>` | Maximum input bytes to buffer (default: 64M) |
| `--json` | Machine-readable JSON output |

### `relift dedup`

Find byte-identical duplicate files by SHA-256 across one or more files or
directories. Files are grouped by size first, so only same-size candidates are
hashed. Symbolic links are not followed and the kept copy is always the first
path in sorted order. Read-only by default; `--move-duplicates DIR` moves extra
copies into a directory outside the scanned roots without overwriting existing
files.

```sh
relift dedup ./recovered --recursive
relift dedup ./session-a ./session-b --recursive --json --manifest dedup.json
relift dedup ./recovered --recursive --move-duplicates ./duplicates
```

| Option | Description |
|--------|-------------|
| `<PATHS>...` | Files or directories to scan |
| `--recursive` | Descend into subdirectories |
| `--min-size <BYTES>` | Ignore files smaller than this size (default: 0) |
| `--max-files <N>` | Stop after collecting this many files (default: 200000) |
| `--move-duplicates <DIR>` | Move extra copies here (must be outside scanned roots) |
| `--manifest <FILE>` | Write the report JSON to a new file |
| `--json` | Machine-readable JSON output |

### `relift entropy`

Analyze Shannon entropy across fixed-size blocks of a file and emit an optional
HTML heatmap report.

```
relift entropy <SOURCE> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | File to analyze |
| `--json` | Machine-readable JSON output |
| `--summary` | Print a compact text summary |
| `--html <PATH>` | Write an HTML SVG heatmap report to this path |

`--html` is an auxiliary output and must be on a different storage volume from
an image-file source, or a different physical disk from a raw source. Raw sources
also require the global `--allow-raw-device`; there is no entropy `--dest`
option. Existing files are never overwritten.

### `relift win-artifacts`

Carve Windows forensic artifacts from a raw volume or image: `$Recycle.Bin`
`$I` files (v1 and v2) and `$UsnJrnl:$J` records (v2 and v3).

```
relift win-artifacts <SOURCE> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | File or device to scan |
| `--json` | Machine-readable JSON output |
| `--min-year <YEAR>` | Reject FILETIME timestamps before this year (default: 1980) |

### `relift serve`

Serve a local, read-only HTTP API and embedded web UI over a recovery session
directory. Binds to `127.0.0.1` by default and never writes to the evidence.

```
relift serve --session <DIR> [--listen <ADDR>]
```

Endpoints: `GET /` (embedded web UI), `GET /api` (API index), `GET /session`,
`GET /candidates[?limit=&cursor=&q=&state=&min_confidence=&sort=&order=]`,
`GET /candidates/:id`, `GET /candidates/:id/content` (HTTP Range supported),
`GET /raw?path=` (HTTP Range supported), `GET /preview?path=&max_bytes=`,
`GET /evtx?source=&offset=&length=`, `GET /yara?source=&rule_file=&max_matches=`.
`HEAD` is supported on all GET routes. Recovered HTML/JS is served as
`text/plain` to prevent active-content execution in the local API origin.

| Option | Description |
|--------|-------------|
| `--session <DIR>` | Session directory to expose (defaults to `./session`) |
| `--listen <ADDR>` | Bind address (default: `127.0.0.1:8765`) |

### `relift partitions`

Read or plan-repair a partition table. Nothing is ever written to the source.

```
relift partitions <SOURCE> [--probe] [--repair-plan] [--out-dir <DIR>] [--json]
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | Disk image path or raw device |
| `--probe` | Also probe filesystem on each partition |
| `--repair-plan` | Compute a read-only repair plan (GPT headers, entries, protective MBR, overlaps) with SHA-256 hashes per proposed byte range |
| `--out-dir <DIR>` | With `--repair-plan`, export proposed patch bytes plus `manifest.json` into a new or empty directory on a destination separate from the evidence source; requires `--repair-plan`. Nothing is written to the source, and bundles are never applied automatically |
| `--json` | Emit machine-readable JSON on stdout (bundle JSON when `--out-dir` is set) |

### `relift session-merge`

Merge two recovery sessions into one, deduplicating carved candidates by
content SHA-256 and metadata candidates by path+offset. Writes the merged
session to `--out`.

```
relift session-merge <A> <B> --out <DIR> [--json]
```

### `relift session-diff`

Diff two recovery sessions: list candidates present in one but not the other,
matched by path + volume offset.

```
relift session-diff <A> <B> [--format json|text] [--json]
```

### `relift preview`

Generate a bounded, read-only preview of a recovered file (image thumbnail,
text, PDF info, video/audio head, or hex dump). Never writes to the source.

```
relift preview <PATH> [--max-bytes <BYTES>] [--json]
```

| Option | Description |
|--------|-------------|
| `<PATH>` | File to preview |
| `--max-bytes <BYTES>` | Cap for bytes read (default: `1M`; hard maximum 16 MiB) |
| `--json` | Machine-readable JSON output |

### `relift evtx`

Parse Windows Event Log (EVTX) records from a source or offset.

```
relift evtx <SOURCE> [--offset <BYTES>] [--length <BYTES>] [--json]
```

### `relift yara`

Scan a file or source with embedded YARA rules tuned for recovery/DFIR triage
(ransomware notes, SSH/PGP keys, crypto miners, exfiltration archives, browser
cookies, Windows artifacts, bitcoin wallets).

```
relift yara <SOURCE> [--rule-file <FILE>] [--max-matches <N>] [--json]
```

### `relift browser`

Best-effort extraction of HTTP/HTTPS URL strings from SQLite-looking data with
absolute offsets. This is heuristic triage, not schema-aware Chrome/Firefox
history, cookie, or download recovery.

```
relift browser <SOURCE> [--max-hits <N>] [--json]
```

### `relift unlock`

Verify credentials against the on-disk key metadata and optionally write the
decrypted payload to a new plaintext image on a separate storage volume.
Nothing is written to the encrypted source. Implemented schemes: `luks1`,
`luks2`, `bitlocker`, and `veracrypt`; `apfs-fv` fails closed as unsupported.

```
relift unlock <SOURCE> --unlock luks1|luks2|bitlocker|veracrypt [CREDENTIAL] [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `<SOURCE>` | Encrypted image file or raw device (raw devices require global `--allow-raw-device`) |
| `--unlock <KIND>` | `luks1`, `luks2`, `bitlocker`, and `veracrypt` are implemented. `apfs-fv` fails closed as unsupported |
| `--unlock-cred <CREDENTIAL>` | LUKS passphrase, BitLocker recovery key (48-digit) or password (with `--unlock-cred-type password`), or VeraCrypt password (mutually exclusive with `--unlock-cred-file`) |
| `--unlock-cred-file <FILE>` | Read the credential from a file. UTF-8 passphrase/recovery-key text has trailing CR/LF stripped; with `--unlock-cred-type keyfile` (LUKS only) or `bek` (BitLocker .BEK, 32 bytes), use the raw file bytes |
| `--unlock-cred-type <TYPE>` | `password` (default), `keyfile` for LUKS, `recovery-key`/`bek` for BitLocker. Keyfile is rejected for BitLocker and VeraCrypt; recovery-key/bek are rejected for LUKS and VeraCrypt |
| `--offset <BYTES>` | Byte offset of the encrypted volume inside the source (default `0`) |
| `--out <FILE>` | Write the decrypted payload to a create-new file on a separate storage volume. Existing files are never overwritten; same-volume destinations are refused with exit code 3 |
| `--json` | Machine-readable output with scheme metadata (version, cipher, key slot, KDF, data geometry) and output SHA-256 when `--out` is used |

Supported LUKS parameters: AES-XTS (`xts-plain64`) with 256- or 512-bit keys,
512/1024/2048/4096-byte segment sectors, PBKDF2-HMAC-SHA1/SHA256/SHA512, and
Argon2i/Argon2id key slots. Multiple active key slots are tried; the recovered
volume key is always verified against the on-disk digest (LUKS1 `mkDigest` or a
LUKS2 digest assigned to the slot) before plaintext is exposed. BitLocker
supports clear key, startup key (.BEK), user password, and recovery password
protectors with AES-CCM tag verification and AES-CBC/XTS payload ciphers.
VeraCrypt supports non-system file-based volumes with a password (keyfiles are
rejected), V1/V2 normal and hidden layouts, registered ciphers/cascades, and
HMAC/Argon2id PRFs, verified against on-disk CRC32 digests. Wrong credentials
return exit code 1. Unsupported ciphers, KDFs, authenticated segments, and
excessive KDF parameters fail closed. On-the-fly encrypted scanning
(`relift scan --unlock`) unlocks LUKS1/LUKS2, BitLocker, or VeraCrypt and scans
the decrypted view in one step; recovery from that session must use a plaintext
image written with `relift unlock --out`. APFS FileVault credential unlock is
not implemented and fails closed.

## Exit codes

| Code | Constant | Meaning |
|------|----------|---------|
| 0 | `EXIT_OK` | Success |
| 1 | `EXIT_RUNTIME` | Runtime error |
| 2 | `EXIT_USAGE` | Usage/argument error |
| 3 | `EXIT_UNSAFE` | Destination is invalid or safety could not be proven |
| 4 | `EXIT_MISMATCH` | Source mismatch (session source != actual source) |
| 5 | `EXIT_PARTIAL` | Partial (some files failed or were incomplete) |

## Not implemented

The following options and services are not part of the current CLI:

- `--mode formatted`, `--mode lost-partition`
- APFS FileVault credential unlock (`--unlock apfs-fv` fails closed; decrypt a separate copy with a validated external tool, then scan the plaintext image)
- `--quiet`, `--dry-run` on `scan`
- `--preserve-paths`, `--preserve-times`, `--on-conflict` on `recover`
- `--map` and `--rate-limit` on `image`
- Filter expressions: `mime:`, `date:`, `conf:`, `hash:` (`size:` and named timestamp filters are implemented)
- JSON Schema files (`docs/schemas/`)
