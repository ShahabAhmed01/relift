# Relift project summary

Relift is a Rust command-line and Tauri desktop application for scanning raw disk images and devices for recoverable files. Source access uses a read-only abstraction. Raw-device session and recovery destinations must pass physical-disk separation checks. For image-file workflows, sessions, reports, recovered files, and new images must be placed on a different storage volume from the source image; the program checks this and fails closed when it cannot identify the volumes.

## Workspace

| Crate | Purpose |
|---|---|
| relift-core | Scanning, filesystem metadata parsing, signature carving, imaging, recovery, reports and destination safety |
| relift-cli | CLI commands and machine-readable output |
| relift-testkit | Deterministic synthetic FAT32, exFAT, NTFS, ext4, HFS+, APFS, Btrfs, and XFS fixtures |
| relift-gui | SvelteKit frontend |
| relift-gui/src-tauri | Tauri commands and desktop packaging |
| relift-bench | Criterion benchmark harness |

## Supported scope

The current support and verification boundaries are maintained in docs/src/support-matrix.md and docs/src/VERIFICATION.md. FAT12/16/32, exFAT, NTFS, ext2/3/4, HFS+, and APFS have synthetic fixture coverage (including HFS+ catalog-slack and APFS old-node recovery) and are enabled for normal metadata scans. Btrfs, XFS, ReFS, F2FS, ZFS, ReiserFS, ISO 9660, and UDF remain quarantined from normal metadata recovery; isolated parser fixtures are robustness evidence only. Signature carving emits only candidates accepted by registered validators by default; the explicit `--keep-corrupted` opt-in emits magic-only `Partial` candidates. ZIP64 has a dedicated validator that requires ZIP64-specific structures, so an ordinary ZIP is left to the ZIP validator. The registry includes marker-only entries; validator coverage and maturity vary by format.

Raw images, E01/S01 (EWF1), VHD/VHDX, QCOW/QCOW2, and VDI images are accepted
directly as experimental readers; VMDK, AFF4, DMG/UDIF, and Parallels are
quarantined and must be converted to raw with a validated external tool.
Ex01/L01 containers are not implemented. Imaging can resume from durable prefix
checkpoints with
`relift image --resume`; it retries unreadable sectors, runs bounded retry
passes, imports/exports ddrescue-compatible mapfiles, and supports the full
copy → trim → sweep → scrape → retry rescue state machine. Sessions use JSON and
JSONL files; a cancelled or crashed scan can be continued with
`relift scan --resume` (volume-level checkpoint). The GUI supports source
selection, scan progress, checkpoint resume, result filtering, JSON/CSV/HTML/
DFXML report export, and recovery. Standard imaging/resume is available in the GUI; staged rescue remains CLI-only. Live scan pause/resume is implemented in the scan engine and MCP-controllable; the GUI does not expose pause controls.

## Verification

The latest recorded Rust workspace suite passes 1301 tests (2027-01-02), including resumable imaging, map-enforced recovery, the case journal, ext3/ext4 jbd2 journal name+extent recovery, HFS+/APFS fixture recovery, fragmented JPEG reassembly, and streaming Windows-artifact scans; see `docs/TEST_RESULTS.md` for dated runs. Formatting, Clippy, Rustdoc, 24 frontend tests, and the GUI checks are recorded separately. A Windows x64 Tauri MSI/NSIS bundle was previously built but not installed. A generated 500,000-candidate benchmark measured a 585 ms backend page query and a 542 ms global selection summary; this does not measure full GUI response time or process memory. Carving registers 480 format identifiers, including marker-only entries; see `docs/src/formats.md` for validator coverage details.

Recovery accuracy evidence includes deterministic fixtures, the independent fragment corpus, and a 12-case OS-created loopback bake-off at code revision `7dd08ca`: quick scan recovered 40/40 simple-delete targets, 43/44 fragmented targets, and 0/44 quick-format targets; deep scan recovered 40/40, 43/44, and 10/44 respectively, with duplicate and unexpected outputs. The twelve-case fragment corpus over 13 expected files measured 10 exact, 0 partial, 3 missed, 1 duplicate, and 4 unexpected outputs from 15 candidates after RST-JPEG, PNG chunk-CRC-32, ZIP entry-CRC/central-directory, Ogg page-CRC/serial-sequence, and GZIP streaming-deflate/CRC-32/ISIZE reassembly were added. One user-authorized physical NTFS USB SSD lab recovered 8/8 deleted metadata records, but TRIM zeroed deleted clusters within seconds. These are small deterministic runs and one device, not a general recovery rate or representative corpus. Open release gates are listed in `docs/GAP_REPORT.md`; see `docs/VALIDATION/README.md` for exact evidence limits.

## Build

    cargo build --release --workspace
    cargo test --workspace --all-targets

For the GUI, install Node.js 22.17 or newer, then run:

    cd crates/relift-gui
    npm ci
    npm run check
    npm run tauri build

See README.md and the docs directory for the full references.
