# Phase 2: Evidence & Validation Campaign

## Status: Core Architecture Complete ✅

The fragment graph architecture with HEIC/AVIF, OOXML (DOCX/XLSX/PPTX), and 7z fragment reassembly is **complete and integrated** into the scan pipeline.

---

## 🎯 Phase 2 Objectives (Next 2 Weeks)

### 1. Run Validation Suite
- [ ] Complete fragmented carving tests (currently running in background)
- [ ] Run full `relift-core` test suite
- [ ] Run `relift-cli` integration tests
- [ ] Verify no regressions in existing formats

### 2. Add to Benchmark Corpus
- [ ] Generate HEIC/AVIF fragment fixtures for `relift-benchmark`
- [ ] Generate OOXML (DOCX/XLSX/PPTX) fragment fixtures
- [ ] Generate 7z fragment fixtures
- [ ] Run benchmark with new formats
- [ ] Compare scores with legacy formats

### 3. OS-Created Loopback Matrix
- [ ] Run 12-case matrix (FAT12/16/32, exFAT, NTFS, ext2/3/4)
- [ ] Include HEIC, OOXML, 7z test files on each filesystem
- [ ] Publish raw JSON results
- [ ] Compare with PhotoRec/TSK baseline

### 4. RELIC Corpus Scoring
- [ ] Score new formats against RELIC v1.0 images
- [ ] Generate comparative scorecard (Relift vs PhotoRec vs TSK)
- [ ] Publish methodology and raw results

---

## 📊 Phase 3: Filesystem Dominance (Month 2-3)

| Filesystem | Priority | Key Work |
|------------|----------|----------|
| **HFS+** | P0 | Real extent/path tests, journal replay, hardlink/alias resolution |
| **APFS** | P0 | Snapshot-aware recovery, extent mapping, FileVault unlock |
| **Btrfs** | P0 | Extent/chunk tree mapping, subvolume enumeration, compression |
| **XFS** | P0 | B+tree extent mapping, inode reconstruction |
| **F2FS** | P1 | Complete implementation (superblock + inode + extent + checkpoint) |
| **ZFS** | P1 | Pool/dataset detection, dnode mapping, copy-on-write recovery |
| **ReFS** | P1 | Full metadata recovery, resilient structure handling |

---

## 📊 Phase 4: Fragmented Recovery Supremacy (Month 3-4)

| Format | Priority | Why |
|--------|----------|-----|
| **RAW** (CR2/NEF/ARW/DNG) | P0 | Photographer critical, TIFF-based |
| **MKV/WebM** | P0 | Video containers, EBML structure |
| **SQLite** | P1 | Already have row carver, need page-level fragment reassembly |
| **PST/OST** | P1 | Enterprise email |
| **AVI/MOV** | P1 | Legacy + pro video |
| **E01/AFF4** | P2 | Forensic containers |

---

## 📊 Phase 5: Encryption & Complex Storage (Month 4-5)

| Feature | Status | Target |
|---------|--------|--------|
| FileVault 2 (APFS) | ❌ Fail closed | ✅ Credential unlock + decryption |
| LUKS2 Argon2id | ✅ | ✅ Validated on cryptsetup media |
| BitLocker | ✅ | ✅ Validated on Windows-created media |
| VeraCrypt | ✅ | ✅ Validated on VeraCrypt-created media |
| LVM2 assembly + scan | ❌ Quarantined | ✅ Striped/linear/mirror + thin |
| RAID 6 two-disk rebuild | ⚠️ No verification | ✅ Q-verified or explicit "unverified" |
| Storage Spaces / CoreStorage | ❌ | ✅ Detect + assemble |
| Hardware bridges (OPAL, eDrive) | ❌ | ✅ Detect + unlock |

---

## 📊 Phase 6: Consumer-Grade UX (Month 5-6)

- [ ] **Localization**: 20+ languages, RTL (Arabic/Hebrew) - reference Reclaim
- [ ] **Accessibility**: WCAG 2.1 AA compliance (keyboard nav, screen readers, reduced motion)
- [ ] **Guided Wizard**: "What happened?" → Scan → Preview → Dry-run → Recover
- [ ] **Live scan pause/resume** (not just cancel)
- [ ] **Photo grid**: Thumbnails with capture dates, EXIF preview, multi-select
- [ ] **Windows VSS browsing** in GUI (currently CLI-only)
- [ ] **Portable packages**: No-install ZIP, AppImage, standalone exe
- [ ] **Clean install/uninstall tests** on all platforms

---

## 📊 Phase 7: Trustworthy Distribution (Month 6)

- [ ] **Windows**: Authenticode signing + MSIX/Store
- [ ] **macOS**: Developer ID + Notarization (Gatekeeper pass)
- [ ] **Linux**: Flatpak (Flathub), Snap (Snapcraft), Nix, Homebrew, Scoop, Chocolatey, winget, AUR
- [ ] **Reproducible builds**: `cargo build --release` → bit-identical artifacts
- [ ] **SBOMs + Provenance attestations** (already in CI, need signing)
- [ ] **Fix version metadata**: Packaged app reports 0.1.0 vs 1.1.0

---

## 📋 Current Implementation Summary

| Component | Status | Lines | Notes |
|-----------|--------|-------|-------|
| Fragment Graph Core | ✅ | ~700 | BlockRange, ValidatedFragment, FragmentEvidence, FragmentGraph, FragmentSearch |
| HEIC/AVIF | ✅ | ~800 | ISO-BMFF, iloc-guided chaining |
| OOXML (DOCX/XLSX/PPTX) | ✅ | ~750 | ZIP + XML, CRC-32 guided |
| 7z | ✅ | ~800 | Header + metadata, folder/coder CRCs |
| Integration | ✅ | ~200 | carve_fragmented_graph(), to_candidates() |
| Scan Integration | ✅ | ~20 | Added to run_fragmented_carving() |
| **Total New Code** | | **~3,250** | |

---

## ✅ Build Status

- **relift-core**: ✅ Release build succeeds (2m 17s)
- **Tests**: Running in background (93 fragmented tests)
- **Warnings only**: 43 warnings (dead code, unused vars) - zero errors

---

## 🚀 Next Actions

1. **Wait for test completion** - Verify all 93 fragmented tests pass
2. **Run full test suite** - `cargo test --workspace`
3. **Add benchmark fixtures** - HEIC, OOXML, 7z fragment cases
4. **Publish validation results** - Start evidence campaign