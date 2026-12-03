# Desktop GUI

Relift's desktop interface uses Tauri 2 and Svelte 5. It calls the shared
`relift-core` library through Tauri commands. The GUI is a subset of the CLI;
see [`CLI.md`](CLI.md) for imaging, report export, shell completions, and other
commands.

## Choose a source

The first screen lists devices visible to the operating system and lets the
user select a raw image file. It shows the device path, type, size, filesystem
label when available, accessibility status, and any OS-provided note. It does
not inspect SMART health or reliably determine SSD TRIM status. Raw images,
E01/S01, VHD/VHDX, VMDK, QCOW/QCOW2, and VDI images are supported directly;
AFF4, Ex01/L01, DMG/UDIF, and Parallels HDD/HDS must be converted to raw first.

The safety notice recommends stopping use of the source and recovering to a
different volume. Raw-device output separation is checked against physical
disks. For image-file scans, the core checks that the session and recovery
destination use a different storage volume from the image and refuses when it
cannot identify the volumes. The image check does not determine whether two
volumes share one physical disk. If the source is failing, consider
professional recovery or image it before scanning.

Advanced options currently include:

- Quick scan: filesystem metadata.
- Deep scan: metadata plus validated signature carving.
- Include files that are still allocated.

Formatted-partition recovery, lost-partition recovery, and worker-thread
controls are not implemented.

## Scan

The scan screen receives progress events from the running scan and displays
phase, bytes processed, elapsed time, estimated throughput, ETA, and the number
of candidates saved in the session. ETA and throughput are estimates, not
promises. The user can stop the scan and keep results already written to the
session. Live pause is not implemented, and the GUI does not expose the CLI's
checkpoint-resume workflow.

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
The preview shows candidate metadata and validator notes; it does not render the
recovered file contents.

The user selects a destination folder and starts recovery. The shared recovery
engine validates the destination and verifies output hashes by default. The GUI
shows recovered, partial, failed, and byte counts when the operation finishes.
Recovery destination safety is still subject to the platform limits in
[`support-matrix.md`](support-matrix.md).

## Current exclusions

- No imaging workflow in the GUI; use `relift image` from the CLI.
- No report format picker in the GUI; use `relift report` from the CLI.
- No content viewer or folder-tree view.
- No pause/resume for a running scan, and no resume control in the GUI; the
  backend supports `relift scan --resume` from the CLI.
- No device-health, SMART, or TRIM diagnosis.
- The older screenshots in `docs/assets/screenshots/` remain unverified and are not product evidence. A separate real-app capture set is recorded in [GUI_CAPTURE.md](../GUI_CAPTURE.md) and [its provenance](../assets/demo/verified-2026-11-28/PROVENANCE.md). Those captures use generated synthetic data; they do not establish recovery accuracy on real media.

The GUI is built in the release workflow, but platform runtime behavior,
accessibility, cold-start time, and large-result performance have not been
measured as release gates. See [`VERIFICATION.md`](VERIFICATION.md).
