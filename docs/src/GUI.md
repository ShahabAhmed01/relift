# Desktop GUI

Relift's desktop interface uses Tauri 2 and Svelte 5. It calls the shared
`relift-core` library through Tauri commands. The GUI is a subset of the CLI;
see [`CLI.md`](CLI.md) for staged rescue, shell completions, and other commands.

## Choose a source

The first screen lists device metadata visible to the operating system and lets
the user select a raw image file or enter an exact raw device path. Enumeration
does not open or fingerprint raw disks; entries are labeled **Not probed** until
an operation explicitly confirms and opens that path. The view shows path, type,
size/filesystem label when available, probe state, and any OS-provided note. It
does not inspect SMART health or reliably determine SSD TRIM status. Raw images and
E01/S01, VHD/VHDX, QCOW/QCOW2, and VDI are read experimentally. VMDK, AFF4,
DMG/UDIF, Parallels, Ex01, and L01 must be converted to raw first; the normal
opener rejects quarantined formats.

The safety notice recommends stopping use of the source and recovering to a
different volume. Raw-device output separation is checked against physical
disks. For image-file scans, the core checks that the session and recovery
destination use a different storage volume from the image and refuses when it
cannot identify the volumes. The image check does not determine whether two
volumes share one physical disk. If the source is failing, consider
professional recovery or image it before scanning.

The two scan strategies are shown before the main scan button. **Quick scan**
reads filesystem metadata and is the recommended first choice for recent
deletions when names and folders matter. **Deep scan** also runs validated
signature carving; it can find content after formatting or filesystem damage,
but takes longer and carved results may have no original name or may include
extra matches. Both strategies inspect the source read-only.

Advanced options include listing files that are still allocated, selecting
carve formats for a deep scan, the opt-in NTFS "extra found" pass (search for
orphan FILE records outside the live $MFT), the ext4magic-style jbd2 journal
time window (`after`/`before` epoch seconds), choosing a session output folder
on a separate volume, and running a read-only FAT32/exFAT/NTFS boot-sector
redundancy check.

Formatted-partition recovery, lost-partition recovery, and worker-thread
controls are not implemented in the GUI.

## Scan

The scan screen receives progress events from the running scan and displays
phase, bytes processed, elapsed time, estimated throughput, ETA, and the number
of candidates saved in the session. ETA and throughput are estimates, not
promises. The user can stop the scan and keep results already written to the
session. Live pause is not implemented. A cancelled, failed, or crashed scan
can be reopened with **Resume scan**; the shared engine revalidates the source,
skips completed volumes, and regenerates the interrupted volume from its last
durable checkpoint.

Candidates are reviewed after the scan finishes or is stopped. The GUI does
not preview or recover candidates while scanning.

## Review and recover

The results screen loads 100 candidates per page. Text search, type and
confidence filters, and sorting apply across the full session. “Select all
matching” captures the active filters; Verified+ selection uses its own global
rule. The backend streams the JSONL file and retains at most 250 full candidate
records while building a page. Bulk-selection totals are streamed; IDs are
stored only for manual additions and exclusions. Each query reads the full
candidate file. A generated 500,000-row local benchmark measured 585 ms for a
global page query and 542 ms for a selection summary. These timings do not
measure full Tauri screen response, process memory, or memory for manual
selection exceptions.
The preview shows candidate metadata and validator notes plus bounded content
read directly from the source: image thumbnails, text, PDF/media information,
or a hex fallback. Strict byte and decoder limits apply.

When the image type filter is active, **Photo grid** shows image candidates as
thumbnails six at a time. Opening the grid reads previews directly from the
source only after the user chooses that view; reads are capped at 16 MiB per
image and 96 MiB per six-image batch. Larger images are skipped with an
explanation. The existing individual preview remains available from the grid
and list.

The user selects a destination folder and starts recovery. Every write begins
with a dry run, and the actual write uses the exact immutable destination and
selection snapshot shown in that plan. Backend IPC requests also default to dry
run and require a separate `confirm=true` for writes. Raw-device consent is
checked before the source is opened or fingerprinted. The shared recovery engine
validates the destination and verifies output hashes by default. The GUI shows
recovered, partial, failed, and byte counts when the operation finishes.

For damaged media, the plan step accepts an optional ddrescue-compatible
mapfile. When one is selected, every read is limited to rescued ranges, files
touching bad or unfinished ranges are skipped by default, and the plan and
result report map-incomplete candidates. An explicit checkbox enables
zero-filled partial output; those files are always reported as partial and
never verified. The backend uses the same geometry-aware opener as the CLI, so
raw-device identity samples are preflighted before fingerprint content is read.

Recovery destination safety is still subject to the platform limits in
[`support-matrix.md`](support-matrix.md).

The results screen also exports the streamed session as JSON, CSV, HTML, or
DFXML. Reports are new files on a validated separate volume; existing files are
never overwritten. **Export selection** writes the current global/manual
selection as a recovery list, and **Import list** restores it after revalidating
the session, source, and every candidate. Imported entries become explicit
selection IDs, so the original filter rules are not presumed to be stable.

## Case journal

**Case journal** on the results screen opens the session's append-only case
journal. If none exists, the panel can initialize it only after explicit
confirmation. Once initialized, the examiner can add notes, add or remove tags,
record a review decision for the selected candidate, verify the hash chain, and
export the verified journal to a new file after a save-dialog confirmation.
Every action goes through the same backend integrity checks as `relift case`:
session identity, event sequence, links, and hashes are revalidated, imports
fail on a corrupt or foreign journal, and export refuses to overwrite. The
journal is tamper-evident, not a digital signature or certified chain of
custody; see [Case journals](case.md).

## Create a disk image

**Create image** on the start screen opens a guided standard-imaging workflow.
The user selects an image or exact raw-device path and a destination on separate
storage, chooses SHA-256 verification and create-new or resume mode, then reviews
an immutable plan. Nothing opens or writes before that review. Raw access and the
destination write require separate explicit confirmations; backend requests also
fail closed when `confirm` or raw consent is missing.

Progress events support cancellation at a durable checkpoint. Resume uses the
original destination path and revalidates its partial image and checkpoint map.
The result exposes image/manifest paths, SHA-256, verification state, bad-byte
runs, retry-recovered bytes, and elapsed time. Create-new never overwrites an
existing image, manifest, partial image, or checkpoint. This is standard imaging,
not the CLI's staged rescue or priority-domain workflow.

## Priority-domain rescue

The imaging screen also links to **Priority-domain rescue**. This workflow takes
an existing scan session and ddrescue domain map, inspects the map without
opening the raw source, and presents a bounded range table with good/bad/unknown
byte accounting. The operator reviews the session, domain, and both new output
paths before writing. Raw-device and destination confirmations are independent.

Native copy/trim/sweep/scrape/retry progress is shown with cancellation support.
The result includes selected/excluded bytes, bad/unknown accounting, and the
output map. Raw sessions are allowed only when every normal identity sample is
inside the domain; otherwise the backend refuses rather than weakening source
verification. This desktop workflow is create-new only and does not currently
resume an existing rescue image.

## Current exclusions

- No desktop ordered rescue-plan execution, staged-rescue resume, or graphical
  rescue-map editor; use `relift rescue-plan`, `relift rescue-run`, `relift image
  --rescue`, and `relift rescue-domain` from the CLI.
- No folder-tree view.
- No live pause control for a running scan; checkpoint resume is available after
  cancellation, failure, or a crash.
- No device-health, SMART, or TRIM diagnosis.
- The older screenshots in `docs/assets/screenshots/` remain unverified and are not product evidence. A separate real-app capture set is recorded in [GUI_CAPTURE.md](../GUI_CAPTURE.md) and [its provenance](../assets/demo/verified-2026-11-28/PROVENANCE.md). Those captures use generated synthetic data; they do not establish recovery
accuracy on real media.

The GUI is built in the release workflow, but platform runtime behavior,
accessibility, cold-start time, and large-result performance have not been
measured as release gates. See [`VERIFICATION.md`](VERIFICATION.md).
