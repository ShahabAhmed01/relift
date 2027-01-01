# Recovery Tool Comparison

This page documents how Relift compares to other data recovery tools, based on
vendor documentation and primary-source research. Relift has not been evaluated
in a reproducible, head-to-head recovery study against every competitor. The
repository contains deterministic synthetic fixtures and narrow real-media
validation, not a representative corpus. This page therefore does not rank
recovery tools or claim superiority in speed, accuracy, safety, or completeness.

## Competitor landscape

| Product | License / Cost | Platforms | Filesystems | Carving | Encryption | RAID / LVM | Imaging | Notes |
|---------|---------------|-----------|-------------|---------|------------|------------|---------|-------|
| **Relift** | Free, GPL-3.0-or-later | Windows, macOS, Linux | FAT12/16/32, exFAT, NTFS, ext2/3/4, HFS+ (fixture-validated); APFS, Btrfs, XFS, ReFS, F2FS, ZFS, ReiserFS, ISO 9660, UDF (experimental/quarantined) | 480 validator-gated formats; fragment graph for JPEG/PNG/ZIP/Ogg/GZIP/MP4/PDF/HEIC/AVIF/OOXML/7z/MKV/WebM/MOV/AVI/WAV/RAW | LUKS1/LUKS2, BitLocker, VeraCrypt, APFS FileVault credential unlock | MD RAID linear/0/1/4/5/6/10-near read-only; LVM2 linear+striped assembly read-only | Raw, durable-prefix resume, retry passes, ddrescue mapfile, copy→trim→sweep→scrape→retry state machine | Read-only by construction; destination separation; case journal; MCP+HTTP+CLI+GUI+TUI; 20 languages |
| **PhotoRec / TestDisk** | Free, GPL | Windows, macOS, Linux, BSD | ext2/3/4, FAT12/16/32, NTFS, HFS+, exFAT, and many more via carving | 300+ file families / 480+ extensions; paranoid mode; brute-force fragmented JPEG; carve unallocated only | None | None | None (TestDisk repairs partitions; PhotoRec does not image) | No original filenames; `report.xml` with byte runs; resume; keep-corrupted-files option; low-memory mode |
| **R-Studio** | Commercial | Windows, macOS, Linux | FAT12/16/32, exFAT, NTFS, ReFS, HFS/HFS+/HFSX, APFS, Ext2/3/4, XFS, UFS1/2/BigEndian, ISO9660, UStar/Tar/CPIO/Pax | Known file types / Extra Found Files; custom signatures; IntelligentScan (metadata + carving together) | BitLocker (ToGo + System), Apple CoreStorage/FileVault/Fusion Drive | Software RAID 0/1/4/5/6, custom layouts, virtual RAIDs, reverse RAID, Linux mdadm, LVM, Windows dynamic disks, Storage Spaces | Multi-pass imaging, bad-sector retries, virtual disk formats (VMDK, VHD/VHDX, E01/EWF, AFF, DMG) | Network recovery; forensic mode with audit log; file masks; recovery lists; hex editor; preview; S.M.A.R.T. |
| **Disk Drill** | Freemium ($89/yr or $149 lifetime) | Windows, macOS | NTFS, FAT32, exFAT, APFS, HFS+, ext4, RAW disks | ~400 formats; Universal Scan; Advanced Camera Recovery (fragmented camera/drone/GoPro video) | BitLocker (once unlocked) | RAID 0/1/5/6/10, JBOD, NAS over network | Byte-to-byte backup; multi-pass imaging | Recovery chances prediction; file preview; S.M.A.R.T. monitoring; Recovery Vault (proactive); Guaranteed Recovery (macOS) |
| **DMDE** | Free (limited) / Paid | Windows, macOS, Linux, DOS | FAT, exFAT, NTFS, ext2/3/4, HFS+, APFS, ReFS, Btrfs, XFS | NTFS Extra Found Files; shifted MFT records; virtual file system reconstruction | None | None | Resumable multi-pass disk copying; E01 read support (Professional) | Free edition limited to 4,000 files per recovery operation; tiered reconstruction (More/Less); INDX merging |
| **TestDisk** | Free, GPL | Windows, macOS, Linux, BSD | ext2/3/4, FAT12/16/32, NTFS, exFAT, HFS+, and more | N/A (partition repair tool) | None | None | None | Repairs partition tables, rebuilds boot sectors, undeletes from FAT/NTFS/ext; not a file carver |

## What Relift does that competitors don't (free/open-source)

- **Read-only by construction**: The `ReadOnlySource` trait exposes no write method at the type-system level — not just a policy. Every scan, carve, and recovery module receives a `&dyn ReadOnlySource` and physically cannot modify the evidence.
- **Validator-gated carving**: A magic-byte match alone is never emitted. Every candidate must pass a format-specific structural validator. The registry has 480 format identifiers, but only validator-backed formats emit candidates.
- **Fragment graph architecture**: Bounded DFS over free ranges with physical block coverage tracking, non-overlap guarantees, alternative layout enumeration, and confidence scoring. Reconstructions are `likely`, never `verified` when fragments are joined.
- **Priority-domain native rescue**: `rescue-domain` exports selected candidate extents as a ddrescue-compatible domain map; `image --rescue --domain-mapfile` consumes it without GNU ddrescue, confining every acquisition phase to selected `+` ranges.
- **Post-recovery read-back manifest**: `relift recover --readback-manifest` re-reads every output from disk in a fresh pass, hashes it, and compares against the recorded hash — an independent on-disk chain-of-custody artifact.
- **Metadata-derived naming**: `relift recover --name-from-metadata` renames carved files from embedded Office `dc:title`, MP3 ID3v2 `TIT2`, PDF Info `/Title`, JPEG EXIF capture timestamps, FLAC/Ogg Vorbis Comments, PNG text chunks.
- **Case journal**: Tamper-evident, SHA-256-linked session journal for notes, tags, and review decisions.
- **MCP + HTTP + CLI + GUI + TUI**: Five interfaces, all local/offline, no telemetry, no network calls during scan or recovery.
- **20 languages** including Arabic RTL, with message-ID fallback to English.
- **Honest evidence disclosure**: Synthetic fixture evidence is published with SHA-256 byte comparison; limitations are documented, not hidden behind marketing claims.

## What competitors do that Relift does not yet

These are tracked gaps, not bugs. Relift deliberately avoids some (in-place partition repair) by design; others are on the roadmap.

| Capability | Competitors | Relift status |
|------------|-------------|---------------|
| APFS FileVault credential unlock | R-Studio, Disk Drill | **Implemented** — PBKDF2-HMAC-SHA512 key derivation + RFC 3394 AES key wrapping + AES-XTS decryption; wrong credentials fail closed |
| Advanced camera/video fragment reconstruction | Disk Drill (Advanced Camera Recovery) | **Partial** — fragment graph covers MP4/MOV/AVI/WAV/RAW, but no camera-specific heuristic pipeline |
| LVM2 assembly + scan | R-Studio | **Implemented** — `relift lvm detect|assemble|scan` assembles linear/striped LVs as read-only virtual sources; destination safety enforced against PV member images |
| DDF / Intel Matrix / RAID10 far/offset | R-Studio | **Fail closed** — MD RAID covers linear/0/1/4/5/6/10-near only |
| Windows Dynamic Disks (LDM) | R-Studio | **Not implemented** |
| Windows Storage Spaces | R-Studio | **Not implemented** |
| VMDK / AFF4 / DMG/UDIF / Parallels | R-Studio | **Quarantined** — must be converted to raw first |
| Real-media accuracy scorecard | PhotoRec (20+ years), commercial tools (customer base) | **In progress** — 12-case OS-created loopback + physical USB labs; no published cross-tool scorecard yet |
| Code signing / notarization | Commercial tools | **Not configured** — unsigned releases; CI supports it conditionally on secrets |
| Package manager acceptance | PhotoRec (many distros) | **Submissions blocked** — Homebrew/Scoop/Flathub closed; winget open with CLA blockers |
| Live scan pause/resume | PhotoRec | **Implemented** — `Arc<AtomicBool>` pause flag checked at volume boundaries; scan blocks and resumes without losing progress; MCP-controllable | Not implemented (cancel + resume only) |
| Brute-force fragmented JPEG | PhotoRec | **Implemented** — tries all 8 RST start numbers, falls back to default DRI, returns Partial-confidence reconstructions | **Implemented** (CPU-intensive bruteforce mode) |
| Keep corrupted files option | PhotoRec | **Implemented** — `--keep-corrupted` emits magic-header matches as Partial candidates | **Implemented** (keep corrupted files option) |
| Low memory mode | PhotoRec | **Implemented** — `--low-memory` uses 256 KiB scan chunks | **Implemented** (low memory option) |
| Low memory mode | PhotoRec | **Not implemented** |
| Network recovery | R-Studio | **Not implemented** — MCP/HTTP are local only |
| Proactive data protection (Recovery Vault, Guaranteed Recovery) | Disk Drill | **Not in scope** — Relift is a recovery tool, not a protection tool |

## How to choose a tool for your case

Compare the exact filesystem, deletion/format scenario, image format, and platform you need:

1. **NTFS/FAT/exFAT/ext deleted files with original names**: Relift metadata recovery is fixture-validated. Use `scan --mode quick` first.
2. **Formatted or RAW drive with no usable metadata**: Use `scan --mode deep --carve` with validator-gated carving.
3. **Fragmented photos/videos (camera cards)**: Relift's fragment graph handles JPEG/PNG/ZIP/Ogg/GZIP/MP4/PDF and HEIC/AVIF/OOXML/7z/MKV/WebM/MOV/AVI/WAV/RAW. Disk Drill's Advanced Camera Recovery may find additional camera-specific fragments.
4. **Encrypted volume**: Relift unlocks LUKS1/LUKS2, BitLocker, and VeraCrypt. APFS FileVault is not supported — use an external tool to decrypt to a separate image, then scan it.
5. **RAID array**: Relift assembles MD RAID linear/0/1/4/5/6/10-near read-only. R-Studio supports more layouts.
6. **Failing drive**: Relift's rescue state machine (copy→trim→sweep→scrape→retry) with ddrescue mapfile compatibility. Image first, then scan the image.
7. **Forensic case with audit requirements**: Relift's case journal, read-back manifest, destination separation, and read-only architecture are designed for this.

For a failing or irreplaceable drive, stop using it immediately and consider imaging it first. Relift is not certified for forensic evidence acquisition.

See [`support-matrix.md`](support-matrix.md) and [`VERIFICATION.md`](VERIFICATION.md) for the evidence and gaps. The representative, source-linked product review is in the [recovery software landscape](../research/COMPETITIVE_ANALYSIS.md).