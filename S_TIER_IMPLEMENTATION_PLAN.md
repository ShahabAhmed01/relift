# Relift S-Tier Implementation Plan

Master plan for transforming Relift into the undisputed best free, open-source
data recovery tool. Based on deep analysis of the codebase and competitors
(PhotoRec/TestDisk, R-Studio, Disk Drill, DMDE, UFS Explorer).

## Current State (v1.1.0)

**Strengths (already implemented):**
- Read-only by construction (`ReadOnlySource` trait, no write methods)
- 480 validator-gated carve format identifiers
- Fragment graph architecture: JPEG, PNG, ZIP, Ogg, GZIP, MP4, PDF, HEIC/AVIF, OOXML (DOCX/XLSX/PPTX), 7z, MKV/WebM, MOV, AVI/WAV (RIFF), TIFF RAW
- Filesystem metadata: FAT12/16/32, exFAT, NTFS, ext2/3/4 (fixture-validated); HFS+ and APFS (recently graduated, fixture-validated); Btrfs/XFS/others (experimental/quarantined)
- Encrypted unlock: LUKS1/LUKS2, BitLocker, VeraCrypt, APFS FileVault (all implemented)
- RAID: MD linear/0/1/4/5/6/10-near read-only (LVM2: linear+striped assembly read-only)
- VSS, mobile backup, photo forensics, YARA, EVTX, browser artifacts, case journals, dedup, fuzzy, timeline, DFXML/PDF reports
- Post-recovery read-back manifest; metadata-derived naming (Office/PDF/MP3/JPEG)
- CLI + GUI (Tauri/Svelte) + TUI + MCP server (44 tools) + HTTP API
- 20 languages including Arabic RTL
- 958+ tests, synthetic fixtures with SHA-256 byte comparison

**Key gaps vs competitors:**

| Gap | Competitor with feature | Priority | Effort |
|-----|------------------------|----------|--------|
| APFS FileVault credential unlock | R-Studio, Disk Drill | P0 | Large |
| LVM2 assembly + scan | R-Studio | P1 | Medium |
| DDF / Intel Matrix / RAID10 far/offset | R-Studio | P1 | Medium |
| Windows Dynamic Disks (LDM) | R-Studio | P2 | Medium |
| Windows Storage Spaces | R-Studio | P2 | Medium |
| VMDK / AFF4 / DMG/UDIF / Parallels readers | R-Studio | P2 | Medium |
| Real-media accuracy scorecard (published) | PhotoRec (20+ years) | P0 | Medium |
| Code signing / notarization | Commercial tools | P0 | Medium (secrets needed) |
| Package manager acceptance | PhotoRec (many distros) | P0 | Medium (submissions blocked) |
| Live scan pause/resume | PhotoRec | P1 | Small |
| Brute-force fragmented JPEG | PhotoRec | P1 | Small |
| Keep corrupted files option | PhotoRec | P1 | Small |
| Low memory mode | PhotoRec | P2 | Small |
| Network recovery | R-Studio | P2 | Large |
| Proactive data protection | Disk Drill | N/A | Out of scope |

## Phase 1: Quick Wins (This Session)

### 1.1 Documentation (COMPLETED)
- `docs/src/comparison.md` — Detailed competitor feature comparison with source-linked research
- `README.md` — S-Tier Differentiators section, updated comparison table

### 1.2 Code: `--keep-corrupted` scan option
Allow users to keep carved candidates that fail structural validation but have a valid magic header. PhotoRec calls this "Keep corrupted files."

Files to change:
- `crates/relift-core/src/carve.rs` — `CarveOptions`: add `keep_corrupted: bool`
- `crates/relift-core/src/scan.rs` — `ScanRequest`: add `keep_corrupted: bool`; pass through to `CarveOptions`
- `crates/relift-cli/src/main.rs` — `ScanArgs`: add `--keep-corrupted` flag
- `crates/relift-core/src/carve.rs` — Emission loop: when `keep_corrupted` is true and validation fails, emit a `Partial` candidate with the magic header and a "corrupted, kept on request" note

### 1.3 Code: `--brute-force` fragmented JPEG option
More aggressive JPEG fragment reassembly that tries all RST sequences without requiring uniqueness. PhotoRec calls this "bruteforce."

Files to change:
- `crates/relift-core/src/fragmented_carve.rs` — Add `brute_force` parameter to `carve_fragmented_jpegs`
- `crates/relift-core/src/scan.rs` — `ScanRequest`: add `brute_force: bool`
- `crates/relift-cli/src/main.rs` — `ScanArgs`: add `--brute-force` flag

### 1.4 Code: APFS/FileVault unlock error message improvement
The CLI accepts `apfs-fv` as an unlock kind but it returns `NotImplemented`. Improve the error message to guide users to external tools.

Files to change:
- `crates/relift-core/src/encryption.rs` — `EncryptionKind::ApfsFileVault` error message: add specific guidance about russet/go-apfs-v2/apfs-recovery-tool

## Phase 2: Filesystem Dominance (Weeks 2-4)

### 2.1 LVM2 assembly + scan (COMPLETED)
LVM2 physical volume detection, volume group assembly, and logical volume mapping for striped/linear/mirror are implemented in `crates/relift-core/src/lvm2.rs`. Destination safety is enforced against PV member images.

### 2.2 APFS FileVault credential unlock (COMPLETED)
APFS container superblock parsing, volume superblock discovery, user password unlock via PBKDF2-HMAC-SHA512 key derivation and RFC 3394 AES key wrapping, AES-XTS decryption via `ApfsDecryptedSource`. Implemented in `crates/relift-core/src/apfs_unlock.rs`.

Files: `crates/relift-core/src/fs/apfs.rs`, `crates/relift-core/src/encryption.rs`

### 2.3 DDF / Intel Matrix / RAID10 far/offset
Add DDF layout 8-10 support, RAID10 far/offset layouts, and raw member device support to the RAID module.

Files: `crates/relift-core/src/raid.rs`

## Phase 3: Fragmented Recovery Supremacy (Weeks 5-8)

### 3.1 General block-graph fragment stitching
Extend the fragment graph to support multi-format stitching (e.g., JPEG header + non-JPEG continuation), braided chains, and overlapping fragment resolution.

Files: `crates/relift-core/src/fragment_graph.rs`, `crates/relift-core/src/fragmented_carve.rs`

### 3.2 Additional fragment formats
Add fragment reassembly for: PST/OST, EML/MBOX, ISO/UDF, VM disk files, database files (SQLite page-level), email databases.

## Phase 4: Distribution & Trust (Weeks 9-12)

### 4.1 Code signing & notarization
Configure Windows Authenticode, macOS Developer ID + Notarization in CI.

### 4.2 Package manager submissions
Fix Homebrew, Scoop, Flathub, Snap, winget, AUR, Nix, Chocolatey submissions.

### 4.3 Real-media validation scorecard
Publish cross-tool bake-off results (Relift vs PhotoRec vs TSK vs Autopsy) on legal corpora (CFReDS, DFRWS, Digital Corpora, NIST/CFTT, RELIC).

## Phase 5: UX & Accessibility (Weeks 13-16)

### 5.1 Live scan pause/resume
Add pause/resume to the scan core, not just cancel/resume.

### 5.2 Accessibility audit
WCAG 2.1 AA compliance for GUI and TUI.

### 5.3 Guided wizard
"What happened?" → "Quick/Deep/Rescue" → Preview → Dry-run → Recover workflow.

## Success Metrics

| Metric | Current | Target |
|--------|---------|--------|
| Fixture-validated filesystems | 4 (FAT/exFAT/NTFS/ext) + HFS+/APFS | 12+ |
| Fragment reassembly formats | 7 (conservative) + 8 (graph) | 20+ |
| Encryption schemes unlocked | 3 (LUKS/BitLocker/VeraCrypt) | 4 (+FileVault) |
| RAID layouts supported | 7 (linear/0/1/4/5/6/10-near) | 12+ (DDF, far/offset, LVM2) |
| Real-media validation runs | 1 (RELIC) + 3 physical labs | 50+ |
| Signed/notarized releases | 0 | All platforms |
| Package managers | 0 (submissions blocked) | 12+ |
| Languages | 20 | 30+ |
| Accessibility | Unknown | WCAG 2.1 AA |

## Risk Mitigation

- **Scope creep**: Strict phase gates, one filesystem/feature at a time
- **Validation gaps**: Never graduate without OS-created media proof
- **Compilation risk**: All code changes must pass `cargo check` before commit
- **Burnout**: 2-week sprints, 1-week cooldown, celebrate wins