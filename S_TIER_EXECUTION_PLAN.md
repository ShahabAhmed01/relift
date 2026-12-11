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
# Relift S-Tier Execution Plan: Dominating Free Data Recovery

## Executive Summary

**Goal**: Make Relift the #1 free/open-source data recovery tool on every platform — beating PhotoRec, TestDisk, ddrescue, Unearth, Retrova, breadcrumb-rs, Ghost Recover, and commercial suites (R-Studio, UFS Explorer, DMDE) in safety, format coverage, features, and trustworthiness.

**Current state**: v1.0.0, 480 carve formats, 4 fixture-validated filesystems, read-only by construction, validator-gated carving, rescue imaging, RAID/LVM, MCP server, GUI (Tauri/Svelte), HTTP API, forensic tools (YARA, EVTX, SQLite, artifacts).

**Competitive gaps (P0, in priority order)**:
1. Encryption unlock completion (LUKS2, FileVault/APFS, VeraCrypt/TrueCrypt, BitLocker password) — Retrova, UFS Explorer, R-Studio have this
2. Full HFS+/APFS/Btrfs/XFS metadata recovery — quarantined in Relift
3. Fragmented file carving (IntelliRAW-style) — UFS Explorer, R-Studio have this
4. TUI interface — PhotoRec, TestDisk have TUI
5. librelift C API + Python/Node bindings — not implemented
6. More carve formats (600+) — PhotoRec has 480+
7. Real-media validation corpus — synthetic only
8. Per-file recoverability triage (TRIM/SMART) — OpenRecover/Unlost do this
9. Native VMDK/DMG/AFF4 image support — UFS Explorer has this
10. Code signing & package managers — 0 accepted

## Phase 1: Critical Competitive Gaps (Weeks 1-4)

### P1-1: Complete Encryption Unlock (BIGGEST GAP)

**LUKS2 unlock** — skeleton exists in `encryption/luks.rs`, needs:
- PBKDF2 fallback for LUKS2 keyslots using pbkdf2
- Volume master key to XTS data key conversion (LUKS2 uses 32-byte keys for AES-XTS-256, or 64-byte for XTS-512)
- Integrity checking via PBKDF2-HMAC-SHA256 or HMAC-SHA256
- JSON header parsing for all keyslot types

**APFS FileVault unlock** — needs:
- APFS crypto object parsing (apfs_crypto)
- Per-volume key unwrapping with user password
- AES-XTS decrypted source

**VeraCrypt/TrueCrypt** — needs:
- Volume header detection (VeraCrypt magic "VERA" or TrueCrypt)
- Key derivation (HMAC-RIPEMD160, HMAC-SHA512, HMAC-Whirlpool + PKCS#5)
- Header decryption to recover master key
- XTS decrypted source

**BitLocker password unlock** — needs:
- TPM-bound password protector (mkfmkpw, SHA-256 iterations)
- User password key protector
- Recovery key already implemented

### P1-2: Enable Quarantined Filesystems for Metadata Recovery

**HFS+** — catalog B-tree, extents-overflow, thread records, path reconstruction (already probe-only, needs full scan)
**APFS** — checkpoint mapping, NXSB/APSB, ephemeral objects, snapshot awareness (already probe-only, needs full scan)
**Btrfs** — chunk tree, extent tree, subvolumes, snapshots, RAID mapping (probe-only, needs full scan)
**XFS** — AG headers, inode B+trees, directory blocks, zombie entries (probe-only, needs full scan)

### P1-3: Fragmented File Carving (IntelliRAW-style)

Cross-reference validation for JPEG, MP4, ZIP, PDF
Cluster chain reconstruction heuristics
Fragment stitching with confidence scoring

## Phase 2: Advanced Features (Weeks 5-8)

### P2-1: TUI Interface (ratatui)
Full terminal UI with scan, browse, filter, preview, recover

### P2-2: librelift C API + Bindings
C API header (librelift.h), Python bindings (pyo3), Node.js bindings (napi-rs)

### P2-3: More Carve Formats (600+)
Add all PhotoRec, Ghost Recover, Unearth formats

### P2-4: Per-File Recoverability Triage
TRIM/UNMAP detection, SMART monitoring, per-file states

## Phase 3: Distribution & Evidence (Weeks 9-12)

### P3-1: Code Signing & Package Managers
Authenticode, Apple Developer ID, Homebrew, winget, Scoop, AUR, Flatpak, Snap, Nix, Chocolatey

### P3-2: Real-Media Validation Corpus
100+ disk images with ground truth, precision/recall/F1 benchmarks

### P3-3: Bootable Rescue Media
WinPE ISO, Linux live ISO

---

## Implementation Status

I will implement these phases iteratively, starting with Phase 1 (encryption unlock completion), then filesystem completeness, then advanced features.
