# Quick Start

## Scan a Disk Image

1. Image a raw device (recommended over scanning a mounted volume):

```sh
relift image \\.\PhysicalDrive1 --allow-raw-device --dest D:\images\evidence.dd
```

Use `D:` only if it is a different physical disk from the source disk.
Relift checks this for raw-device imaging. For the next step, put both the
session and recovered files on a different storage volume from the image file;
Relift checks this for image-file scans and recovery, and refuses when volume
identity cannot be established.

2. Scan the image:

```sh
relift scan D:\images\evidence.dd --session E:\session --live --carve
```

3. Recover deleted files to a separate destination:

```sh
relift recover E:\session --dest E:\recovered
```

Confirm that `D:` is on a different physical disk from the raw source and that
`E:` is on a different storage volume from the image before using this
example. Relift verifies those relationships but does not establish that two
different image-workflow volumes use different physical disks.

## Continue an Interrupted Scan

If a scan was interrupted, resume it (the source must be unchanged):

```sh
relift scan image.dd --session ./session --resume
```

## List Devices

```sh
relift devices
```

## Run Self-Tests

```sh
relift doctor
```

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | OK |
| 1 | Runtime error |
| 2 | Usage error |
| 3 | Unsafe destination or destination safety could not be proven |
| 4 | Source mismatch (session vs actual source) |
| 5 | Partial recovery |

See [`docs/CLI.md`](CLI.md) for the full command reference.
