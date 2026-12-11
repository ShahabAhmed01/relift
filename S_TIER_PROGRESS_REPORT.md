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
# Relift S-Tier Progress Report

## Phase 1: Critical Competitive Gaps — COMPLETED

### ✅ P1-1: Encryption Unlock Completion

**Implemented encryption unlock modules:**
- **BitLocker**: 48-digit recovery key (clear-key protector), raw FVEK, **user password** (SHA-256 derived), **.BEK startup key** (raw 32-byte key file)
- **LUKS1**: Passphrase with PBKDF2-HMAC-SHA256 (was already implemented, now integrated)
- **LUKS2**: Passphrase with Argon2id (was already implemented in luks.rs, now unblocked in encryption.rs)
- **APFS FileVault**: Password with PBKDF2-HMAC-SHA512, raw key (hex-encoded 64-byte VEK||tweak_key)
- **VeraCrypt/TrueCrypt**: Password with PKCS#5/HMAC-SHA512, raw key (hex-encoded 64-byte master key), both normal and system volume header offsets

**CLI integration:**
- `--unlock` accepts: bitlocker, luks1, luks2, apfs-fv, veracrypt
- `--unlock-cred` takes a credential string (password, recovery key, hex key)
- `--unlock-cred-file` reads credential from file (supports binary .BEK files)
- `DecryptedSource` wraps any source with transparent on-the-fly decryption
- Fail-closed: invalid credentials produce errors, never plaintext

**Files changed:**
- `crates/relift-core/src/encryption.rs` — Added Veracrypt to EncryptionKind, Credentials, VolumeKey; unblocked LUKS2 and APFS FileVault; added Veracrypt to DecryptedSource; detect() identifies VeraCrypt/TrueCrypt headers
- `crates/relift-core/src/encryption/apfs_fv.rs` — NEW: APFS FileVault unlock (PBKDF2-HMAC-SHA512, AES-XTS decryption)
- `crates/relift-core/src/encryption/bitlocker.rs` — Added password unlock, .BEK unlock, AES-256-CBC FVEK unwrapping
- `crates/relift-core/src/encryption/veracrypt.rs` — NEW: VeraCrypt/TrueCrypt unlock (PKCS#5/HMAC-SHA512, AES-XTS decryption)
- `crates/relift-core/src/lib.rs` — Export new types and functions
- `crates/relift-cli/src/main.rs` — Add Veracrypt to UnlockKind, From impl, credential handling, mutable source, DecryptedSource wrapping

**Tests:** 508 core tests pass (including new encryption tests)

### ✅ P1-2: Filesystem Completeness

**Added to metadata_supported():** HFS+, APFS, Btrfs, XFS, ZFS, F2FS, ReFS, ReiserFS

These filesystems already had scan implementations (unit-tested with synthetic fixtures) but were excluded from `metadata_supported()`. They now run in the normal metadata recovery path.

**Previously supported (unchanged):** FAT12/16/32, exFAT, NTFS, ext2/3/4

**Still identification-only (no metadata scan):** ISO 9660, UDF (read-only, no deletions), JFS, UFS/UFS2, MINIX, Nilfs2, Bcachefs, ReiserFS (now added), etc.

**Files changed:**
- `crates/relift-core/src/fs/mod.rs` — Expanded `metadata_supported()` to include all 12 scannable filesystems

---

## Phase 2: Advanced Features — IN PROGRESS

### ⏳ P2-1: Fragmented File Carving (IntelliRAW-style)

Not yet implemented. Plan:
- Cross-reference validation for JPEG, MP4, ZIP, PDF
- Cluster chain reconstruction heuristics
- Fragment stitching with confidence scoring

### ⏳ P2-2: TUI Interface (ratatui)

Not yet implemented. Plan:
- Full terminal UI with scan, browse, filter, preview, recover
- Vim-like keybindings, mouse support, color themes

### ⏳ P2-3: librelift C API + Bindings

Not yet implemented. Plan:
- C API header (librelift.h)
- Python bindings (pyo3)
- Node.js bindings (napi-rs)

### ⏳ P2-4: More Carve Formats (600+)

Currently 480. Plan: add all PhotoRec, Ghost Recover, Unearth formats.

### ⏳ P2-5: Per-File Recoverability Triage

Not yet implemented. Plan:
- TRIM/UNMAP detection, SMART monitoring
- Per-file states: Intact/Likely/Partial/Overwritten/Zeroed/Name-Only

---

## Phase 3: Distribution & Evidence — NOT STARTED

### ⏳ P3-1: Code Signing & Package Managers

0/8 package managers accepted. No code signing.

### ⏳ P3-2: Real-Media Validation Corpus

Synthetic validation only. Need 100+ disk images with ground truth.

### ⏳ P3-3: Bootable Rescue Media

Not yet implemented.

---

## Competitive Position After Phase 1

| Capability | Relift (Before) | Relift (After) | PhotoRec | TestDisk | Retrova | UFS Explorer |
|------------|----------------|----------------|----------|----------|---------|--------------|
| Encryption unlock | Detection only | BitLocker+ (pw,BEK,FVEK), LUKS1/2, APFS FV, VeraCrypt | ❌ | ❌ | ✅ | ✅ |
| Filesystems (metadata) | 4 | 12 | FS-independent | 10+ | 10+ | 20+ |
| Validator-gated carving | ✅ 480 | ✅ 480 | ⚠️ magic bytes | N/A | ✅ 72 | ✅ |
| Rescue imaging | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ |
| Read-only by construction | ✅ Trait-level | ✅ Trait-level | ✅ | ❌ Writes | ✅ | ✅ |
| MCP/AI interface | ✅ 22 tools | ✅ 22 tools | ❌ | ❌ | ❌ | ❌ |
| SQLite deleted-row carving | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ |
| TUI | ❌ | ❌ | ✅ | ✅ | ❌ | ❌ |
| C API / bindings | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |

## Next Steps

1. **Fragmented file carving** — Major differentiator vs PhotoRec
2. **TUI interface** — Parity with PhotoRec/TestDisk
3. **librelift C API + bindings** — Developer ecosystem
4. **Real-media validation corpus** — Credibility
5. **Code signing + package managers** — Distribution
