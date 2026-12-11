# Troubleshooting

Use the command reference in [`CLI.md`](CLI.md) for available flags. Relift does
not implement `--max-mem`, `--threads`, `--rate-limit`, or a forensic mode.
Bad-sector mapfiles are supported (`relift mapfile`, `image --rescue
--rescue-mapfile`, and `--mapfile`). Scan and image resume are available through
`scan --resume` and `image --resume`; neither is a live pause control.

## Device access

- Raw-device access may require Administrator on Windows or elevated
  permissions on Linux and macOS.
- Prefer a raw image when possible. E01/S01 (EWF1), VHD/VHDX, VMDK,
  QCOW/QCOW2, and VDI containers can be scanned directly; convert AFF4,
  Ex01/L01, DMG/UDIF, and Parallels HDD/HDS to raw first.
- `relift devices` lists devices visible to the operating system.
- `relift doctor` runs local self-tests and also attempts a read-only open and
  a 512-byte read from a platform-specific raw-device path. Confirm with the
  device owner before running it on a system with physical media attached.

## Scan problems

### The scan finds no candidates

Run a quick metadata scan first. If it finds nothing and the filesystem or
source is suitable, a deep scan also runs the supported signature validators:

```sh
relift scan image.dd --session ./session --mode quick
relift scan image.dd --session ./deep-session --mode deep
```

Deleted content may already have been overwritten or erased by SSD TRIM. A
full overwrite cannot be reversed. Encrypted volumes are not decrypted by
Relift. Recovery adds a note when every recovered byte is zero, which usually
means the source clusters were trimmed or overwritten rather than that the file
was originally empty.

### The session directory is not empty

Use a new or empty directory for `--session`. A scan does not overwrite an
existing session's files.

### The scan is interrupted

Candidates already written to the session are retained. Continue the same
session with `relift scan <source> --session <dir> --resume`; the source must be
unchanged. Resume skips volumes already completed and rescans the interrupted
volume from its start, discarding candidates written after the last completed
volume. The GUI's stop action cancels scanning and keeps the results already
recorded; **Resume scan** continues the same checkpointed session.

### The source changes before recovery

Relift compares source kind and size/fingerprint with the session. Raw-device
identity must also match the OS device identifier. If identity differs,
re-scan the source into a new session. Image files can be moved without
changing their identity. The `--source` option can select the intended source
path, but does not bypass the identity check.

## Recovery problems

### The destination is rejected

For a raw-device source, choose a directory on a different physical disk;
Relift rejects known same-disk destinations and refuses ambiguous backing.
For an image-file source, choose a different storage volume for the session or
destination. Relift checks this and refuses when it cannot identify the
volumes. It does not determine whether distinct volumes share one physical
disk. Use an ordinary local volume when possible.

Run recovery with `--dry-run` first. Confirm the destination matches the
storage policy for the source before writing.

### A recovered file is partial or will not open

Content can be incomplete if the original file was fragmented, overwritten,
truncated, or only partially validated. Confidence labels describe the
available recovery evidence; they are not probabilities or guarantees that an
application can open the file. SHA-256 verification checks that output bytes
were written consistently, not that they match an unavailable original.

### Recovery stops with an error

Inspect the JSON or human-readable recovery summary and run
`relift report <SESSION> --format json`. Linux and macOS may retain a failed
output under a collision-safe `.partial` name; Windows removes failed output.

## Imaging problems

`relift image` creates a new raw image and refuses to overwrite an existing
destination. If a run was interrupted, use the same source and destination
with `--resume`; Relift checks the source identity and verifies the saved
checkpoint prefix against both the partial image and current source bytes
before continuing. This re-reads the checkpointed source range. It does not
retry bad sectors or perform multiple recovery passes. For a failing or
physically damaged drive, stop using it and consider professional recovery or a
dedicated imaging tool designed for read errors.

## GUI problems

The GUI requires the platform's Tauri webview runtime and the native build
dependencies listed by Tauri. On Windows, install WebView2 if it is missing.
On Linux, install WebKitGTK and the system dependencies required by the
distribution. Release bundles are unsigned and may produce operating-system
warnings.

## Still stuck?

Check [`GAP_REPORT.md`](GAP_REPORT.md), [`limitations.md`](limitations.md), and
the current [GitHub issues](https://github.com/ShahabAhmed01/relift/issues).
Include Relift version, OS, filesystem, source type (image or device), command,
and relevant warning/error output. Do not attach images or recovered files that
contain private data.
