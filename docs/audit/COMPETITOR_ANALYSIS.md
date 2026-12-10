# Relift Competitor Analysis

**Branch:** `audit/2026-12-10-hardening` (dirty, uncommitted)
**Base commit:** `0cdd190` (`main`)
**Date:** Thu Dec 10 2026

## Basis of comparison

This analysis is grounded in **observed Relift behavior** (code, tests, and
captured command evidence on this branch), **not** in stale planning documents.
Several root `S_TIER_*.md` files formerly claimed Relift implements encryption
unlock and IntelliRAW-style fragment stitching; those claims are now marked
superseded. The truthful position:

- **Encryption:** detection-only and fail-closed. BitLocker (`-FVE-FS-`) and
  LUKS1/LUKS2 headers are detected; APFS/FileVault and VeraCrypt are NOT
  detection evidence. No credentials accepted, no decryption implemented.
- **Fragmented carving:** conservative single-extent only. No IntelliRAW-style
  stitching; ambiguous multi-fragment associations fail closed.
- **Filesystems:** FAT/exFAT/NTFS/ext metadata recovery fixture-validated;
  HFS+/APFS/Btrfs/XFS probe-only or experimental; others identified-only.

Competitors referenced: PhotoRec, TestDisk, GNU ddrescue, R-Studio, UFS
Explorer. Claims about competitors are general market knowledge and are not
exhaustively re-verified here; they are labeled accordingly.

---

## Capability matrix

| Capability | Relift (this branch) | PhotoRec | TestDisk | GNU ddrescue | R-Studio / UFS Explorer (typical) |
|------------|----------------------|----------|----------|--------------|-----------------------------------|
| License | GPL-3.0-or-later | GPL | GPL | GPL | Commercial (paid) |
| Read-only source enforcement | Yes (enforced, fail-closed) | Yes | Yes | Yes (imaging) | Yes |
| Destination separation enforced | Yes (volume/disk, fail-closed) | Manual | Manual | User-managed | Yes |
| Filesystem metadata undelete | FAT/exFAT/NTFS/ext (fixture-validated) | FAT/NTFS/exFAT/etc. | FAT/NTFS/ext/etc. | N/A (image tool) | Broad, incl. APFS/HFS+ |
| Signature carving | 480 formats; validator-gated; complete opt-in | ~300 formats; carving | Limited | N/A | Broad |
| Fragment stitching | **No** — single exact extent only | Yes (IntelliRAW-style) | Limited | N/A | Yes |
| Encrypted-volume unlock | **No** — detection only, fail-closed | No | No | No | **Yes** (BitLocker/LUKS/FileVault/VeraCrypt with credentials) |
| Encrypted-volume detection | BitLocker, LUKS1/2 (headers) | No | No | No | Yes |
| Bad-sector-aware imaging | Yes (mapfile, retry, zero-fill) | No | No | **Yes** (reference tool) | Yes |
| Lost-partition deep scan | Yes (signature-based, per-range sub-session) | No | Yes (testdisk) | No | Yes |
| Forensic artifacts (histogram, wordlist, indicators) | Yes (18 indicator kinds) | No | No | No | Limited |
| DFXML forensic report | Yes | No | No | No | Yes |
| CLI + JSON + MCP + GUI + TUI | CLI+JSON+MCP+GUI; TUI exists (rendering untested) | CLI | CLI | CLI | GUI |
| Automated test suite | 607 tests, 0 failures | Limited | Limited | Limited | Vendor |
| Real-media precision/recall published | **No** — synthetic fixtures only | Limited | Limited | N/A | Vendor claims |
| SSD TRIM caveat documented | Yes | Yes | Yes | Yes | Yes |

## Honest assessment

### Where Relift is strong (evidence-backed)

1. **Safety engineering.** Read-only source enforcement, destination
   separation proven before writing (fail-closed if unprovable), filename
   sanitization, traversal/reserved-name/symlink protection, and no-clobber
   output creation are all enforced and tested (VERIFICATION_MATRIX A3–A4,
   B1; FINDINGS SEC-03, SAFETY-02). This exceeds the default posture of many
   carving tools where destination safety is manual.

2. **Validator-gated carving with no magic-byte false positives.**
   331,338 signature hits in random data → 0 candidates (VERIFICATION_MATRIX
   B2). Every emitted candidate passes a format-specific validator. This is a
   real precision advantage over naive carvers.

3. **Honest completeness model.** `complete` defaults false; only formats with
   proven terminators/totals are promoted; `verified` means destination
   integrity only and is never set on partial output (FINDINGS CORR-02, CORR-03).
   This avoids over-claiming recovered file completeness.

4. **Transparent limitations.** Encryption unlock is explicitly not implemented
   and fails closed; no key material is accepted; SSD TRIM and fragmentation
   limits are documented (AGENTS.md, FINDINGS SEC-01).

### Where Relift is weaker (honest gaps)

1. **No encrypted-volume unlock.** Unlike R-Studio/UFS Explorer, Relift cannot
   scan a BitLocker/LUKS/FileVault/VeraCrypt volume after credential unlock.
   Users must decrypt a separate copy externally first. This is by design
   (no cracking/bypass), but it is a functional gap for encrypted-media cases.
   (FINDINGS SEC-01; REMAINING_GAPS)

2. **No fragment stitching.** Unlike PhotoRec (IntelliRAW) and commercial
   tools, Relift does not reassemble fragmented files from non-contiguous
   extents. Fragmented deleted files are recovered only when contiguous.
   Recall for fragmented files is lower. (FINDINGS CORR-04; REMAINING_GAPS)

3. **No published real-media precision/recall.** Validation is on deterministic
   synthetic fixtures (FAT32/exFAT/NTFS/ext4) and a 12-case OS-created loopback
   bake-off at a prior code revision. No public-corpus or real-drive
   precision/recall/F1 numbers exist. (REMAINING_GAPS)

4. **Filesystem coverage uneven.** FAT/exFAT/NTFS/ext are fixture-validated;
   HFS+/APFS/Btrfs/XFS are probe-only or experimental; ReFS/F2FS/ZFS/ReiserFS/
   UDF are identified-only or missing. (FINDINGS CORR-05)

5. **TUI rendering untested.** `relift tui` exists but automated tests cover
   data paths, not terminal rendering. (AGENTS.md)

## Bottom line

Relift is best positioned as a **safe, open-source, validator-gated carving
and metadata-undelete tool for unencrypted FAT/exFAT/NTFS/ext media**, with
strong forensic artifact extraction and bad-sector-aware imaging. It is **not**
a substitute for commercial encrypted-volume recovery (R-Studio/UFS Explorer)
or for fragmented-file reassembly (PhotoRec IntelliRAW). Users with encrypted
or heavily fragmented media should use the appropriate specialist tool, or
decrypt/ image first and scan the plaintext copy with Relift.
