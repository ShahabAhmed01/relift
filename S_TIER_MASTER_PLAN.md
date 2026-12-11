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
# Relift S-Tier Master Plan: Dominating Free Data Recovery Tool

## Executive Summary

**Goal**: Make Relift the #1 free/open-source data recovery tool on every platform — beating PhotoRec, TestDisk, ddrescue, Unearth, Retrova, breadcrumb-rs, and commercial suites (R-Studio, UFS Explorer, DMDE) in safety, format coverage, features, and trustworthiness.

**Current state**: v1.0.0, 480 carve formats, 4 fixture-validated filesystems, read-only by construction, validator-gated carving, rescue imaging, RAID/LVM, MCP server, GUI (Tauri/Svelte), HTTP API, forensic tools (YARA, EVTX, SQLite, artifacts).

**Competitive gaps (P0)**:
1. Encryption unlock (BitLocker, LUKS1/LUKS2, FileVault) — breadcrumb-rs, Retrova have this; Relift only detects
2. Full APFS/Btrfs/XFS/HFS+ metadata recovery — quarantined in Relift
3. Native AFF4, VMDK, DMG/UDIF, Parallels image support — quarantined
4. Code signing (Authenticode, Apple Developer ID) — unsigned releases
5. Package managers (Homebrew, winget, Scoop, AUR, Flatpak, Snap, Nix, Chocolatey) — 0 accepted
6. Real-media validation corpus — synthetic only
7. TUI interface — CLI only for terminal
8. Per-file recoverability triage (TRIM/SMART) — not implemented
9. Fragmented file carving (IntelliRAW-style) — not implemented
10. librelift C API / Python/Node bindings — not implemented

---

## Phase 0: Foundation & Credibility (Weeks 1-2)

### P0-1: Real-Media Validation Corpus
Build 100+ disk images with ground truth across FAT32, exFAT, NTFS, ext4, HFS+, APFS with 3 deletion methods. Publish precision/recall/F1 benchmarks vs PhotoRec, TestDisk, Unearth.

### P0-2: Documentation & Competitive Positioning
- Update README with honest comparison table vs all competitors
- Create `docs/comparison/` with detailed vs PhotoRec, vs TestDisk, vs ddrescue, vs Unearth, vs Retrova, vs breadcrumb-rs
- Create recovery cookbook with real-world scenarios
- SEO-optimized docs site

---

## Phase 1: Encryption Unlock (Weeks 3-6) — BIGGEST COMPETITIVE GAP

### P1-1: BitLocker Unlock
Implement AES-XTS-128/256, AES-CBC-128/256, AES-CBC + Elephant diffuser (Vista/7). Support:
- 48-digit recovery key
- Password
- .BEK startup key file
- Raw FVEK
- Suspended volumes
- TPM-only → error (cannot unlock from image)

### P1-2: LUKS1/LUKS2 Unlock
- PBKDF2 and Argon2 keyslots
- Passphrase and keyfile
- AES-XTS, AES-CBC, AES-CBC-ESSIV

### P1-3: APFS FileVault Unlock
- Per-volume key unwrapping
- AES-XTS
- Password-based

### P1-4: DecryptedSource Integration
Wire `DecryptedSource` into scan/recover/image pipeline so encrypted volumes can be scanned after credential unlock.

---

## Phase 2: Filesystem Completeness (Weeks 7-12)

### P2-1: Enable Quarantined Filesystems
Move HFS+, APFS, Btrfs, XFS from quarantined to fixture-validated:
- HFS+: Full catalog B-tree, extents-overflow, thread records, path reconstruction
- APFS: Checkpoint mapping, NXSB/APSB, ephemeral objects, snapshot awareness, clones
- Btrfs: Chunk tree, extent tree, subvolumes, snapshots, RAID mapping
- XFS: AG headers, inode B+trees, directory blocks, zombie entries

### P2-2: Add New Filesystems
- ReFS, F2FS, ZFS, ReiserFS, JFS, MINIX, UFS/UFS2, Nilfs2, Bcachefs

### P2-3: NTFS Enhancements
- $UsnJrnl replay for recent deletions
- $I30 slack parsing
- Alternate data streams
- Sparse file handling improvements

---

## Phase 3: Carving Excellence (Weeks 13-18)

### P3-1: Expand to 600+ Formats
Add all PhotoRec 480+ extensions and breadcrumb-rs formats:
- Additional RAW camera: CR2, NEF, ARW, PEF, SR2, SRW
- Additional video: HEVC, H.265, AV1, VP9
- Additional documents: DOCM, XLSM, PPTM, VSD, VSDX
- Additional databases: MYD, MYI, FRM, PDB
- Additional email: PST (already), OST (already)
- Additional disk: VHD, VHDX, VMDK, QCOW2 (already), VDI (already)

### P3-2: Fragmented File Carving (IntelliRAW-style)
- Cross-reference validation for JPEG, MP4, ZIP, PDF
- Cluster chain reconstruction heuristics
- Fragment stitching with confidence scoring

### P3-3: Custom Signature Editor
- GUI-based signature editor
- Import/export signature databases
- Built-in validator/tester

---

## Phase 4: Advanced Recovery Features (Weeks 19-26)

### P4-1: Per-File Recoverability Triage
- TRIM/UNMAP detection via ATA/NVMe commands
- SMART monitoring (read SMART attributes all platforms)
- Per-file states: Intact/Likely/Partial/Overwritten/Zeroed/Name-Only
- Bitmap + sampled-content checks for overwrite detection
- Visual indicators (green/yellow/red) in GUI

### P4-2: Fragmented File Reconstruction
- RAID-style parity reconstruction for fragmented files
- Cross-file fragment matching

### P4-3: Search Index Integration
- Windows Search Index (Windows.edb) parsing
- macOS Spotlight (.Spotlight-V100) parsing
- Linux Tracker (tracker-store) parsing
- Reconstruct filenames/paths from search DB when FS metadata is gone

---

## Phase 5: RAID & Advanced Storage (Weeks 27-34)

### P5-1: RAID Auto-Detection
- Blind geometry detection (chunk size, rotation, disk order)
- RAID 0, 1, 4, 5, 6, 10, 50, 60
- Single-member parity reconstruction (RAID 5/6)
- NAS: Synology SHR, Drobo BeyondRAID, QNAP
- VMFS, Storage Spaces, LDM, Apple RAID

### P5-2: LVM2 Enhancements
- Snapshot support, thin provisioning
- Volume group assembly from PV images

---

## Phase 6: Encryption & Forensics Depth (Weeks 35-40)

### P6-1: VeraCrypt/TrueCrypt Support
- Header detection, password/keyfile prompt
- Cascaded ciphers (AES-Twofish-Serpent, etc.)

### P6-2: eCryptfs / fscrypt
- Policy detection, key management integration

### P6-3: Advanced Forensics
- Memory dump analysis
- Hibernation file (hiberfil.sys) parsing
- Pagefile.sys carving
- $MFT.MFT, $LogFile parsing

---

## Phase 7: UX & Interfaces (Weeks 41-48)

### P7-1: TUI Interface (ratatui)
- Full terminal UI with scan, browse, filter, preview, recover
- Vim-like keybindings
- Mouse support
- Color themes

### P7-2: GUI Excellence
- Multi-tab sessions
- Drag-drop source/destination
- Real-time preview pane
- Filter builder UI
- Column sorting/customization
- Dark/light/system theme
- WCAG 2.1 AA accessibility
- High-DPI support
- Large result set virtualization (100k+ items)
- Session library/history, comparison view, merge, tag/annotate

### P7-3: i18n (7+ languages)
- English, French, Spanish, Simplified Chinese, Hindi, Arabic, Portuguese
- Automatic system-language detection

---

## Phase 8: Platform & Distribution (Weeks 49-56)

### P8-1: Code Signing & Notarization
- Windows Authenticode (EV cert)
- Apple Developer ID + Notarization
- Linux GPG signing

### P8-2: Package Managers
- Homebrew (macOS/Linux)
- winget (Windows)
- Scoop (Windows)
- Chocolatey (Windows)
- AUR (Arch Linux)
- Flatpak (Flathub)
- Snap (Snapcraft)
- Nixpkgs
- Fedora COPR / openSUSE OBS

### P8-3: Portable Builds
- Windows ARM64 native build + CI
- Linux musl static builds
- Alpine compatibility
- Reproducible builds

### P8-4: Bootable Rescue Media
- WinPE-based ISO for Windows
- Linux live ISO (Arch/Alpine based)
- PXE network boot support
- Automatic hardware detection
- UEFI + legacy BIOS

---

## Phase 9: Ecosystem & Developer Experience (Weeks 57-64)

### P9-1: librelift C API & Bindings
- C API header (librelift.h)
- Python bindings (pyo3)
- Node.js bindings (napi-rs)
- Rust crate (relift-core as library)

### P9-2: Plugin Architecture
- Dynamic carver plugins (Rust cdylib)
- Filesystem parser plugins
- Output format plugins
- Plugin signing and provenance

### P9-3: Local AI Triage
- Offline model (candle/burn) for result ranking
- Reproducible ranking, no telemetry
- Confidence score explanation ("explain" command)

### P9-4: Sustained Fuzzing
- 24hr+ fuzz campaigns for all parsers
- Corpus minimization
- CI integration (nightly)

### P9-5: Code Coverage
- Target: >90% core, >80% overall
- CI coverage reporting

---

## Phase 10: Launch & Community (Weeks 65-72)

### G1: Release Dominance
- Signed releases on all platforms
- All 8 package managers
- musl/ARM64 builds
- Reproducible builds with SBOM + attestations

### G2: Launch Materials
- Screenshots, demo video, benchmark page
- Comparison matrix (honest, evidence-based)
- Video tutorials, recovery cookbook
- Multi-language docs

### G3: Community
- 10k+ GitHub stars, 100+ contributors
- Listed in awesome-dfir, SANS tool list
- Academic citations (>10)
- DFIR conference presentations

---

## Competitive "Kill Shots" — Features No One Else Has

| Feature | Why Unique | Status |
|---------|-----------|--------|
| Validator-gated carving + MCP | PhotoRec: magic bytes only. Unearth: no validator evidence. | ✅ Implemented |
| Rescue imaging + filesystem awareness | ddrescue: no FS awareness. Relift: rescue→scan→recover in one toolchain. | ✅ Implemented |
| Partition repair plan (read-only) | TestDisk/DMDE/Ghost write repairs. Relift: proposes SHA-256'd ranges, never writes. | ✅ Implemented |
| fs-check (boot redundancy) | No tool does read-only redundancy audit across FAT32/exFAT/NTFS. | ✅ Implemented |
| SQLite deleted-row carving | Only Relift + Belkasoft do this. | ✅ Implemented |
| Public benchmark corpus | No OSS tool publishes precision/recall on shared corpus. | ⏳ Phase 0 |
| Per-file recoverability triage | OpenRecover/Unlost do NTFS only. Relift: cross-FS + SSD/TRIM. | ⏳ Phase 4 |
| AI-native (MCP + HTTP + CLI JSON) | Unearth has MCP only. Commercial = closed. | ✅ Implemented |
| Encryption unlock (BitLocker/LUKS/FileVault) | breadcrumb-rs, Retrova have it. Relift: detection only. | ⏳ Phase 1 |
| Fragmented file carving | IntelliRAW/PhotoRec have partial. Relift: full with confidence scoring. | ⏳ Phase 3 |
| TUI + GUI + HTTP + MCP + CLI JSON | 5 interfaces, all free, all open source. | ⏳ Phase 7 (TUI) |

---

## Success Metrics for S-Tier Dominance

| Metric | Current | Target |
|--------|---------|--------|
| Real-media precision | Unknown | ≥90% FAT/NTFS/ext4 |
| Real-media recall | Unknown | ≥85% FAT/NTFS/ext4 |
| False positive rate | Unknown | <5% carved |
| Carve formats | 480 | 600+ |
| Filesystems (metadata) | 4 validated | 12+ validated |
| Encryption unlock | Detection only | BitLocker + LUKS + FileVault |
| Package managers | 0 accepted | 8/8 major |
| GitHub stars | ~current | >10k |
| Code coverage | Unknown | >90% core |
| Sustained fuzzing | Bounded CI | 24hr nightly |
| Code signing | None | All platforms |
| TUI | None | Full ratatui TUI |
| C API / bindings | None | librelift + Python + Node |

---

## Immediate Next Steps (This Week)

1. **Start encryption unlock implementation** — BitLocker AES-XTS, LUKS PBKDF2/Argon2
2. **Add missing carve formats** — reach 500+ registered formats
3. **Create TUI** — ratatui-based terminal interface
4. **Build real-media corpus** — start with FAT32/NTFS/ext4 synthetic images
5. **Enable quarantined filesystems** — HFS+, APFS, Btrfs, XFS to fixture-validated
6. **Add per-file triage** — TRIM detection, SMART monitoring
