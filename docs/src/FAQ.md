# Frequently Asked Questions

## Recovery and safety

### What does Relift do?

Relift scans raw disk images and raw devices for recoverable filesystem
metadata and structurally validated file signatures. It stores findings in a
session directory, then can write selected files to a separate destination.
The main workflows are documented in [`CLI.md`](CLI.md).

### Which filesystems are supported?

FAT12/16/32, exFAT, NTFS, ext2/3/4, HFS+, and APFS have deterministic synthetic
fixture coverage and are enabled for normal metadata scans (including HFS+
catalog-slack and APFS old-tree-node recovery). Btrfs, XFS, ReFS, F2FS, ZFS,
ReiserFS, ISO 9660, and UDF remain quarantined from normal metadata recovery;
they are identified and reported, with isolated parser fixtures retained only as
robustness evidence. One user-authorized physical NTFS USB SSD
lab on 2026-12-11 recovered 8/8 deleted metadata records and a live control;
TRIM zeroed the deleted content within 15 seconds. This is one device, not a
representative accuracy result. See the [support matrix](support-matrix.md)
and [validation record](../VALIDATION/README.md).

### What file types can it carve?

Relift emits only formats with structural validators by default. The current
list and known omissions are in [`support-matrix.md`](support-matrix.md). A
recognized signature alone is not enough to emit a candidate unless the
explicit `--keep-corrupted` option requests `Partial` magic-only output.

### Does Relift write to the source?

Scanning uses a read-only source interface. For raw-device scans, Relift checks
that session and recovery output are on another physical disk. For image-file
workflows, it checks that sessions, reports, recovered files, and new images
use a different storage volume from the source image, and refuses writes when
it cannot identify the volumes. The image-file check does not determine
whether two distinct volumes share one physical disk. Run recovery with
`--dry-run` first. Do not let an agent access a physical device without first
confirming the source and destination with a human.

### Can I recover deleted data from an SSD?

Sometimes, if the content has not been erased or overwritten. TRIM and garbage
collection often make deleted SSD content unrecoverable. Relift does not
determine that data is recoverable just because metadata remains.

### What happens after a format or overwrite?

If sectors were overwritten or discarded, their previous bytes cannot be
recovered by software. A quick format may leave some metadata or content; a
full overwrite generally does not.

### Does Relift support encryption or RAID reconstruction?

Relift does not crack or bypass encryption. It can verify and decrypt
LUKS1/LUKS2 volumes with a known passphrase or keyfile (`relift unlock`, writing
the plaintext to a separate volume with `--out`), after which you can scan that
plaintext image. BitLocker clear-key, startup key (.BEK), user password, and
recovery password unlock are implemented via `relift unlock` and `relift scan
--unlock` (AES-CCM tag verification enforced; wrong credentials fail closed).
VeraCrypt non-system file-based volumes are supported with a password (keyfiles
are rejected); APFS FileVault unlock is not implemented, so unlock or convert a
separate copy with a validated external tool first.
LVM2 linear/striped detect/assemble/scan and Linux MD RAID linear/0/1/4/5/6/10-near
detect/assemble/image are implemented read-only on member images, with destination
separation enforced. Mirror/thin/clustered LVM, DDF layouts 8-10, and RAID10
far/offset fail closed; image each member first. Unsupported or encrypted members
must be decrypted or assembled with authorized tools first.

### Can it read E01, VHD, VMDK, QCOW2, or DMG images?

E01/S01, VHD/VHDX, QCOW/QCOW2, and VDI are experimental fixture-tested
readers. VMDK, AFF4, DMG/UDIF, Parallels, Ex01, and L01 are quarantined or
unimplemented; convert a copy to raw with a validated external tool first.

### How do I handle a failing drive?

Stop using it. If it is clicking, beeping, disconnecting, or returning repeated
read errors, consider professional recovery. Relift's `image` command can
resume from durable checkpoints, retry unreadable sectors, re-read still-bad
ranges with `--retry-passes`, and export a ddrescue-compatible mapfile. With
`--rescue` it runs the full copy → trim → sweep → scrape → retry state machine,
and `--rescue-mapfile` imports an existing ddrescue-compatible mapfile.
`--reverse`, `--read-timeout`, and `--max-bad-blocks` control phase direction,
slow-read deferral to sweep, and bad-range abort limits (an abort checkpoints so
`--rescue --resume` can continue). Blocking OS reads are timed after returning,
not cancelled mid-call. It is not a forensic acquisition substitute. Image to a
different physical volume before scanning when the device is stable enough to
read.

### Can I pause or resume a scan?

Relift cannot pause a running scan. If a scan is cancelled or the process
crashes, `relift scan <source> --session <dir> --resume` continues it after
revalidating the source. Completed volumes are skipped and the interrupted
volume is rescanned from its start, so that volume's candidates are regenerated
rather than duplicated. The GUI exposes **Resume scan** for cancelled, failed,
or crashed sessions using the same checkpoints.

## Using Relift

### How do I start with an image?

```sh
relift scan image.dd --session ./session --mode quick
relift list ./session
relift recover ./session --dest /mnt/recovery --dry-run
```

Keep both the session and recovery output on a different storage volume from
the image file. Relift checks this and refuses to write if it cannot identify
the volumes. Review the dry-run output and confirm the destination before
running recovery without `--dry-run`.

### How do I scan for carved files?

```sh
relift scan image.dd --session ./session --mode deep
```

Deep mode includes metadata scanning and validated signature carving. Carved
files may be partial, especially when the original file was fragmented or
overwritten.

### How do I select files to recover?

Use candidate IDs, extensions, confidence labels, or path/name filters. For
example:

```sh
relift recover ./session --dest /mnt/recovery \
  --filter 'ext:jpg,png,pdf' --min-confidence likely --dry-run
```

The complete filter grammar is in [`CLI.md`](CLI.md). Confidence labels are
evidence categories, not probabilities or guarantees that an application can
open the file.

### Does Relift verify recovered files?

Yes. Recovery re-reads and SHA-256 checks output files by default. The
`--no-verify` option disables that check. Relift does not verify files by
comparing them with an original copy unless you supply that comparison
separately.

### What is a session directory?

A session is a directory containing `session.json`, `candidates.jsonl`,
`recovered.jsonl`, an advisory `session.lock`, and a short README. It is not a
SQLite database. Session fields are versioned; see [`CLI.md`](CLI.md) and the
implementation overview in [`architecture.md`](architecture.md).

### What does `relift doctor` check?

It runs local storage, hashing, and carving self-tests, checks telemetry/network
status, and attempts a read-only open and 512-byte read from a platform-specific
raw-device path. It may therefore access a physical device; do not run it on
behalf of someone else without confirming first.

## Interfaces and distribution

### Is there a GUI?

Yes. The desktop app uses Tauri 2 and Svelte 5. It covers source selection,
standard imaging and resume, scanning, checkpoint resume, result review,
preview, JSON/CSV/HTML/DFXML report export, and recovery; staged rescue
execution remains CLI-only. See [`GUI.md`](GUI.md).

### Is there a TUI or self-update command?

Yes. `relift tui` provides an interactive terminal workflow (non-TTY use is
refused with guidance to use CLI JSON or MCP). `relift self-update` is only an
offline status command (`--check` reports status); it does not download or
install updates.

### Does Relift send files or telemetry over the network?

The core and CLI have no network client or telemetry. No account or cloud
service is required.

### Is there a stable release or package-manager installer?

The [v1.1.0 release](https://github.com/ShahabAhmed01/relift/releases/tag/v1.1.0)
is marked stable and includes unsigned assets with a SHA256SUMS file and
build-provenance attestations when produced by the updated workflow. It is not
signed or notarized. No package-manager submission is currently accepted:
several PRs were closed unmerged, winget remains open with validation and CLA
blockers, and AUR/Snap have not been submitted. See
[`../RELEASE_READINESS.md`](../RELEASE_READINESS.md).

## Validation limits

The checked-in tests use deterministic synthetic fixtures plus a 12-case
OS-created loopback matrix, one third-party NTFS image run, and narrow physical
NTFS USB labs. No representative labeled accuracy corpus, 24-hour fuzz campaign,
or hardware performance target has been validated. Relift is not certified for
forensic evidence acquisition; see [`forensic-use.md`](forensic-use.md) and
[`VERIFICATION.md`](VERIFICATION.md).
