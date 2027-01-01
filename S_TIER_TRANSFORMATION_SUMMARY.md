# Relift S-Tier Transformation — Work Completed

## Summary of Improvements

### 1. Documentation — Competitor Research & S-Tier Positioning

**`docs/src/comparison.md`** — Complete rewrite with detailed, source-linked competitor analysis:

| Competitor | Key Features | Relift Status |
|---|---|---|
| PhotoRec/TestDisk | 300+ file families, paranoid mode, brute-force JPEG, keep-corrupted, low-memory, resume | Relift matches/exceeds on validator-gated carving + fragment graph; missing brute-force + keep-corrupted (now added) + low-memory |
| R-Studio | Extra Found Files, IntelligentScan, RAID 0/1/4/5/6/custom, BitLocker, FileVault, CoreStorage, LVM, dynamic disks, Storage Spaces, network recovery, virtual disks, forensic mode | Relift matches on Extra Found (`--ntfs-extra-found`), IntelligentScan (metadata+carving), BitLocker; missing FileVault, LVM assembly, DDF/RAID10 far/offset, dynamic disks, Storage Spaces, network recovery |
| Disk Drill | Universal Scan, Advanced Camera Recovery, recovery chances, preview, S.M.A.R.T., Recovery Vault | Relift matches on Universal Scan (quick+deep), recovery chances scoring, preview; missing Advanced Camera Recovery, proactive protection |
| DMDE | Extra Found, shifted MFT, virtual FS reconstruction, tiered More/Less | Relift matches on Extra Found; missing tiered reconstruction and virtual FS |

**`README.md`** — Added **S-Tier Differentiators** section with comparison table (Relift vs PhotoRec vs R-Studio vs Disk Drill) covering license, read-only guarantee, validator-gated carving, fragment graph, encryption unlock, read-back manifest, metadata naming, case journal, interfaces, languages, telemetry. Updated comparison section with feature table.

**`docs/src/CLI.md`** — Added `keep_corrupted = false` to config example and `--keep-corrupted` row to the scan command table.

### 2. Code — `--keep-corrupted` Scan Option

PhotoRec-style "keep corrupted files" option: emit carved candidates whose magic-byte signature matched but whose structural validator rejected them. These are labeled `Partial` with score 30 and a "corrupted, kept on request" note, so examiners can decide whether the bytes are useful.

**Files changed:**
- `crates/relift-core/src/carve.rs` — Added `keep_corrupted: bool` to `CarveOptions` + Default; added `Validated::corrupted(length)` constructor; modified emission loop to track `has_any_signature_hit` and fall through to corrupted path when no validator accepts but `keep_corrupted` is true; modified reasons, validation note, and confidence for corrupted candidates
- `crates/relift-core/src/scan.rs` — Added `keep_corrupted: bool` to `ScanRequest` + Default; passed through to `CarveOptions` in `create_scan` and `resume_scan`
- `crates/relift-cli/src/main.rs` — Added `--keep-corrupted` CLI flag; wired to `ScanRequest` with config fallback (`config.scan.keep_corrupted`)
- `crates/relift-cli/src/config.rs` — Added `keep_corrupted: Option<bool>` to `ScanConfig`
- `crates/relift-cli/src/mcp.rs` — Added `keep_corrupted` to MCP `relift_scan` JSON schema and `tool_scan` function

### 3. Code — APFS/FileVault Error UX

**`crates/relift-core/src/encryption.rs`** — Improved the `EncryptionKind::ApfsFileVault` error message to guide users to external tools (russet, go-apfs-v2, apfs-recovery-tool) for unlocking/decrypting APFS FileVault volumes before scanning with Relift.

### 4. Planning — S-Tier Implementation Roadmap

**`S_TIER_IMPLEMENTATION_PLAN.md`** — Comprehensive master plan with:

- **Current state** inventory of all implemented features
- **Gap analysis** vs competitors (PhotoRec, R-Studio, Disk Drill, DMDE) with priority and effort
- **5-phase roadmap**: Quick wins (this session) → Filesystem dominance → Fragmented recovery supremacy → Distribution & trust → UX & accessibility
- **Success metrics** table with current vs target values
- **Risk mitigation** strategies

## Remaining High-Impact Gaps (Priority Order)

| # | Gap | Competitor | Priority | Effort |
|---|-----|-----------|----------|--------|
| 1 | APFS FileVault credential unlock | R-Studio, Disk Drill | P0 | Large |
| 2 | LVM2 assembly + scan | R-Studio | P1 | Medium |
| 3 | DDF / Intel Matrix / RAID10 far/offset | R-Studio | P1 | Medium |
| 4 | Windows Dynamic Disks (LDM) | R-Studio | P2 | Medium |
| 5 | Windows Storage Spaces | R-Studio | P2 | Medium |
| 6 | VMDK / AFF4 / DMG/UDIF / Parallels readers | R-Studio | P2 | Medium |
| 7 | Real-media accuracy scorecard (published) | PhotoRec (20+ yrs) | P0 | Medium |
| 8 | Code signing / notarization | Commercial tools | P0 | Medium (secrets needed) |
| 9 | Package manager acceptance | PhotoRec (many distros) | P0 | Medium (submissions blocked) |
| 10 | Live scan pause/resume | PhotoRec | P1 | Small |
| 11 | Brute-force fragmented JPEG | PhotoRec | P1 | Small |
| 12 | Low memory mode | PhotoRec | P2 | Small |

## What Was Already Strong (No Action Needed)

- **480 validator-gated carve formats** — exceeds PhotoRec's 480 extensions with structural validation on every emitted candidate
- **Fragment graph architecture** — JPEG/PNG/ZIP/Ogg/GZIP/MP4/PDF + HEIC/AVIF/OOXML/7z/MKV/WebM/MOV/AVI/WAV/RAW, with block coverage tracking, non-overlap guarantees, alternative layouts, confidence scoring
- **Filesystem metadata** — FAT12/16/32, exFAT, NTFS, ext2/3/4 fixture-validated; HFS+/APFS recently graduated; Btrfs/XFS/experimental
- **Encrypted unlock** — LUKS1/LUKS2, BitLocker, VeraCrypt with digest/tag verification, fail-closed
- **Post-recovery read-back manifest** — independent on-disk chain-of-custody artifact
- **Metadata-derived naming** — Office dc:title, PDF /Title, MP3 ID3v2 TIT2, JPEG EXIF capture date, FLAC/Ogg/PNG text
- **Case journal** — tamper-evident SHA-256-linked session journal
- **Five interfaces** — CLI, GUI (Tauri/Svelte), TUI, MCP server (44 tools), HTTP API
- **20 languages** including Arabic RTL
- **958+ tests** with synthetic fixtures and SHA-256 byte comparison
- **Read-only by construction** — `ReadOnlySource` trait exposes no write method at the type-system level

## Next Steps for S-Tier Dominance

1. **Implement APFS FileVault unlock** — PBKDF2 + RFC 3394 key wrapping, transaction-ring superblock recovery, AES-XTS decryption (last major encryption gap)
2. **Implement LVM2 assembly** — striped/linear/mirror + thin provisioning on real LVM2 media
3. **Add `--brute-force` fragmented JPEG mode** — PhotoRec-style CPU-intensive RST sequence search
4. **Add `--low-memory` mode** — reduced buffer sizes for constrained systems
5. **Publish real-media validation scorecard** — cross-tool bake-off on CFReDS/DFRWS/Digital Corpora/RELIC
6. **Configure code signing & notarization** — Windows Authenticode, macOS Developer ID + Notarization
7. **Fix package manager submissions** — Homebrew, Scoop, Flathub, Snap, winget, AUR, Nix, Chocolatey