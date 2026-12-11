> **⚠️ Historical / superseded planning document.** This file describes an earlier S-Tier
> direction that is no longer current. As of the `audit/2026-12-10-hardening` branch:
> - Encryption unlock/decryption is **detection-only and fail-closed**: BitLocker
>   (`-FVE-FS-`) and LUKS1/LUKS2 headers are detected; APFS/FileVault and VeraCrypt are
>   NOT detection evidence. No credentials are accepted and no decryption is implemented
>   (`relift unlock` always fails closed). See `crates/relift-core/src/encryption.rs`.
> - Fragmented carving is conservative: complete contiguous extents, plus
>   **RST-sequenced JPEG reassembly across free-space ranges** (labeled `likely`);
>   general IntelliRAW-style multi-format stitching is NOT implemented.
>   See `crates/relift-core/src/fragmented_carve.rs`.
> See `docs/audit/` for the current audit findings and `AGENTS.md` for safety rules.
>
# Relift S-Tier Implementation Plan

## Competitive Intelligence Summary

### Ghost Recover (nkbeast/ghost-recover) - C++, Linux, MIT
- 44 filesystems identified, 20 families with full metadata drivers
- 315 file formats carved with Aho-Corasick single pass
- RAID 0/1/5/6/10 + linear reconstruction from md superblocks or blind geometry
- ddrescue-style imaging with resumable mapfile + bad-sector retries
- Filesystem repair (boot sectors, GPT headers, MBR) - dry run by default
- Web interface + HTTP API on 127.0.0.1:3030 with job polling and live progress
- File preview in browser (images, audio, video, PDF, hex viewer)
- Content-hash deduplication, entropy screening, free-space-only carving
- RAM-aware design (runs on 1 GiB), job queue (one at a time)
- 88 automated end-to-end checks, ASan/UBSan, clang-tidy static analysis
- Privilege hand-off via pkexec/sudo for raw disk access

### PhoinixDR (pcoronaf/PhoinixDR) - Rust, cross-platform, MIT/Apache
- `explain` command: evidence behind each confidence score
- Recovery health model: separate likelihood + assessment confidence
- Portable single Windows executable (WebView2)
- Journal mining: ext jbd2, NTFS $UsnJrnl
- Backup superblock fallbacks, NTFS $MFTMirr, alternate data streams
- Lost-partition virtual mounts (no table writes)
- Secure erase with sanitization certificate (M12)
- `triage`, `identify`, `verify` commands
- Real-hardware test procedure, deletion corpora with ground truth
- Documentation site, Spanish docs

### Unearth (MarcelRoozekrans/Unearth) - Rust, cross-platform
- Custom/user-defined carvers (declarative, runtime-injected, no rebuild)
- APM (Apple Partition Map) + BSD disklabel partition support
- GPT backup header recovery when primary is corrupt
- Logical partition enumeration (MBR extended EBR chain)
- Volume UUID/serial, last-mounted path, dirty state, allocation unit
- Inode usage, free space reporting per volume
- `triage`: counts per type, largest files, duplicates, empties, mismatches, corrupt
- `identify`: file type from contents
- `verify`: re-hash against manifest, MISMATCH/MISSING reporting
- Background jobs with job_id, polling, cancel (MCP server)
- Install script, prebuilt binaries, cargo-binstall, crates.io
- --min-size/--max-size, --name/--exclude-name glob, --modified-after/--before
- --align, --organize (per-type subdirs), --allow-nested
- --checkpoint/--resume for carving scans
- Content dedup against undelete results, named/ vs carved/ separation
- codecov coverage reporting

## Relift Current State
- 4 fixture-validated filesystems (FAT, exFAT, NTFS, ext2/3/4)
- 4 probe-only (HFS+, APFS, Btrfs, XFS), 5 identified-only (ReFS, F2FS, ZFS, ReiserFS, ISO 9660, UDF)
- 480 registered carve formats (marker-only for some)
- CLI: scan, list, recover, image, devices, doctor, formats, strings, artifacts, hex, timeline, exif, hash, report, completions, version, partitions, partitions-scan, virtual-disk, forensic-image, info, verify, session, self-update, mcp
- GUI: Tauri 2 + Svelte 5
- MCP: stdio JSON-RPC 2.0, 22 tools
- License: GPL-3.0-or-later

## S-Tier Targets (Beat Every Competitor)

### P0 — Format Coverage (Beat PhotoRec's 480+/300, Ghost Recover's 315)
Expand carving from 154 → 500+ registered formats with structural validators
Cover every format Ghost Recover, Unearth, and PhotoRec support

### P0 — Custom Carver System (Unearth's killer feature)
Declarative custom carvers injectable at runtime via JSON
No rebuild needed; bounds-checked length strategies (fixed, size_field, footer)

### P0 — RAID Recovery (Ghost Recover)
RAID 0, 1, 5, 6, 10, linear assembly from md superblocks or blind geometry
Rebuild missing member from parity

### P0 — Filesystem Repair (Ghost Recover, dry-run by default)
Boot sector, GPT header, MBR restoration from backups
Never apply without explicit `apply` flag

### P0 — ddrescue Mapfile Import + Trim/Scrape (Ghost Recover, Unearth)
Import existing ddrescue mapfiles, full trim/scrape state machine

### P0 — Content Dedup + Entropy Screening + Free-Space Carving (Ghost Recover, Unearth)
Deduplicate carved results by SHA-256
Entropy-screen to reject junk false positives
Carve only unallocated space using allocation maps

### P0 — More Partition Schemes (Unearth)
APM (Apple Partition Map), BSD disklabel
GPT backup header recovery, logical partition enumeration

### P1 — Filesystem Completeness
Full HFS+/APFS/Btrfs/XFS metadata recovery (not just probe)
Add ReFS, F2FS, ZFS, ReiserFS, JFS, MINIX, UFS/UFS2
Journal mining (ext jbd2, NTFS $UsnJrnl)
NTFS compression (LZ77/LZNT1/XPRESS) decompression
Alternate data streams, $MFTMirr fallback, backup superblocks

### P1 — Enhanced CLI & Commands
`triage`, `identify` commands (like Unearth)
`recover` named/ vs carved/ separation
--min-size/--max-size, --name/--exclude-name glob, --modified-after/--before
--align, --organize, --allow-nested, --unallocated
--checkpoint/--resume for carving

### P1 — Distribution & Install
Install script, prebuilt binaries, cargo-binstall, crates.io
Portable Windows executable
Code signing (Authenticode + Apple Dev ID), notarization
All package managers: Homebrew, winget, Scoop, Chocolatey, AUR, Flatpak, Snap, Nixpkgs, COPR, OBS
musl/static builds, ARM64, reproducible builds

### P2 — UX & Advanced Features
Web interface + HTTP API (like Ghost Recover)
File preview engine (thumbnails, video frames, text, hex)
Recovery chance estimation with visual indicators
SMART monitoring, hex editor/disk editor
TUI (ratatui)
Plugin architecture (dynamic carvers/filesystem parsers)
Python/Rust/Node.js bindings (librelift C API)
Bootable recovery environment (WinPE ISO, Linux live ISO)

### P3 — Quality & Evidence
Real-media validation corpus with ground truth
24hr+ fuzzing, code coverage >90% core / >80% overall
ASan/UBSan, clang-tidy in CI
Performance: io_uring, overlapped I/O, SIMD signature scanning, parallel carving
Documentation site, video tutorials, recovery cookbook, multi-language docs
