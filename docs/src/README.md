# Relift Documentation

Welcome to the Relift documentation. Relift is a free, open-source, read-only deleted-file recovery tool for disk images and drives.

> **Validation boundary.** Evidence includes deterministic fixtures, a 12-case OS-created loopback matrix, one project-run Quick scan of a third-party RELIC NTFS image (198/270 intact deleted files exact), and one operator-authorized physical NTFS USB SSD lab on 2026-12-11 (8/8 deleted metadata records; TRIM zeroed deleted content within 15 seconds). No representative public-corpus or multi-device accuracy study has been completed. Release binaries are unsigned. See [Verification](VERIFICATION.md) for the current evidence boundary.

## What Relift Does

Relift scans disk images and raw devices without writing to them, records what it finds in a session directory, and recovers validated byte ranges only to a separate destination. Unsupported filesystems and unvalidated carves are reported, never silently presented as recovered.

## Key Features

- **Read-only by construction** – `ReadOnlySource` exposes no write method; the engine cannot modify the source device
- **Byte-for-byte recovery** verified against synthetic fixtures with SHA-256
- **Filesystem metadata recovery** – FAT12/16/32, exFAT, NTFS, ext2/3/4, HFS+, and APFS are fixture-validated for normal metadata scans (including dedicated FAT12/16 and ext2/ext3 fixtures, HFS+ catalog-slack recovery, and APFS old-node recovery); Btrfs, XFS, ReFS, F2FS, ZFS, ReiserFS, ISO 9660, and UDF remain quarantined from normal scans. LVM2 linear+striped detect/assemble/scan is read-only and destination-safe.
- **Signature carving** – 480 registered identifiers, including marker-only entries; only validator-backed formats emit candidates by default (`--keep-corrupted` opts into `Partial` magic-only output), and validation maturity varies (full registry in [Supported Formats](formats.md))
- **Encrypted-volume unlock** – LUKS1/LUKS2, BitLocker, and VeraCrypt credential unlock via `relift unlock` and `relift scan --unlock`; wrong credentials fail closed; decrypted plaintext written to a separate volume. APFS FileVault credential unlock is not implemented and fails closed
- **Fragment graph recovery** – JPEG/PNG/ZIP/Ogg/GZIP/MP4/PDF/HEIC/AVIF/OOXML/7z/MKV/WebM/MOV/AVI/WAV/RAW fragment reassembly via the fragment graph architecture with physical block coverage tracking and non-overlap guarantees
- **Live scan pause/resume** – `Arc<AtomicBool>` pause flag checked at volume boundaries; scan blocks and resumes without losing progress; MCP-controllable
- **Map-aware damaged-media recovery** – ddrescue good/bad/untried coverage is enforced on every source read; optional zero-filled partial output is never marked verified
- **Native priority rescue** – selected candidate extents can be imaged before a full pass, with raw identity samples and every rescue phase confined to the same domain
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
