# Relift Documentation

Welcome to the Relift documentation. Relift is a free, open-source, read-only deleted-file recovery tool for disk images and drives.

> **Validation boundary.** Evidence includes deterministic fixtures, a 12-case OS-created loopback matrix, one project-run Quick scan of a third-party RELIC NTFS image (198/270 intact deleted files exact), and one operator-authorized physical NTFS USB SSD lab on 2026-12-11 (8/8 deleted metadata records; TRIM zeroed deleted content within 15 seconds). No representative public-corpus or multi-device accuracy study has been completed. Release binaries are unsigned. See [Verification](VERIFICATION.md) for the current evidence boundary.

## What Relift Does

Relift scans disk images and raw devices without writing to them, records what it finds in a session directory, and recovers validated byte ranges only to a separate destination. Unsupported filesystems and unvalidated carves are reported, never silently presented as recovered.

## Key Features

- **Read-only by construction** – `ReadOnlySource` exposes no write method; the engine cannot modify the source device
- **Byte-for-byte recovery** verified against synthetic fixtures with SHA-256
- **Filesystem metadata recovery** – FAT32, exFAT, NTFS, and ext4 are fixture-validated; FAT12/16 and ext2/3 are shared-parser variants pending separate fixtures. HFS+, APFS, Btrfs, XFS, and other secondary parsers are quarantined from normal scans
- **Signature carving** – 480 registered identifiers, including marker-only entries; only validator-backed formats emit candidates, and validation maturity varies (full registry in [Supported Formats](formats.md))
- **Map-aware damaged-media recovery** – ddrescue good/bad/untried coverage is enforced on every source read; optional zero-filled partial output is never marked verified
- **Native priority rescue** – selected candidate extents can be imaged before a full pass, with raw identity samples and every rescue phase confined to the same domain
- **Guided desktop imaging** – reviewed create-new/resume, progress/cancel, SHA-256 verification, and explicit bad-byte status
- **Consent-gated raw access** – enumeration and default doctor do not open physical devices; exact-path raw operations require confirmation
- **Session-based workflow** – scan → session → recover → report, with checkpoint resume
- **Cross-platform** – Windows, macOS, and Linux
- **No telemetry** – fully offline by default

## Quick Links

- [Installation](installation.md)
- [Quick Start](quickstart.md)
- [CLI Reference](CLI.md)
- [GUI Usage](GUI.md)
- [Case Journals](case.md)
- [Filesystem Support](filesystems.md)
- [Supported Formats](formats.md)
- [Verification](VERIFICATION.md)
- [Limitations](limitations.md)
- [Gap Report](GAP_REPORT.md)
- [2026-12-16 Deep Hardening and Competitor Review](../research/HARDENING_2026-12-16.md)
