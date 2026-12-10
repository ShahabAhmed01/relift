# Relift Remaining Gaps

**Branch:** `audit/2026-12-10-hardening` (dirty, uncommitted)
**Base commit:** `0cdd190` (`main`)
**Date:** Thu Dec 10 2026

Honest inventory of limitations, unimplemented work, and unverified claims.
These are **not** defects in the current code; they are deliberate design
choices or known out-of-scope areas. Status labels: Detection only /
Unsupported / Experimental / Unverified / Implemented but insufficiently
tested.

---

## 1. Encryption: detection only, no unlock (by design)

**Gap:** Relift cannot unlock or decrypt BitLocker, LUKS1/LUKS2, APFS
FileVault, or VeraCrypt volumes. Only BitLocker (`-FVE-FS-`) and LUKS1/LUKS2
headers are detected; APFS/FileVault and VeraCrypt are not detection evidence.
No credentials are accepted; `relift unlock` always fails closed.

**Status:** Unsupported (deliberate).

**Evidence:** `crates/relift-core/src/encryption.rs` — `unlock`,
`DecryptedSource::new` → `Error::NotImplemented`; crypto deps (`aes`,
`argon2`, `hex`) removed; `cargo test` encryption tests pass.

**Workaround:** Unlock/convert a separate plaintext copy with a validated
external tool, then scan the copy with Relift. Do not attempt to crack or
bypass encryption.

**Reference:** AGENTS.md "Limitations agents must communicate"; FINDINGS SEC-01.

---

## 2. Fragmented carving: no stitching (by design)

**Gap:** Relift emits only a single exact contiguous extent per candidate.
IntelliRAW-style fragment stitching (reassembling non-contiguous fragments of
a fragmented JPEG/MP4/ZIP) is NOT implemented. Ambiguous multi-fragment
associations fail closed.

**Status:** Unsupported (deliberate, conservative fail-closed).

**Evidence:** `crates/relift-core/src/fragmented_carve.rs` — `to_candidates`
rejects multi-fragment guesses; CLI help: "non-contiguous stitching is not
implemented"; regression tests pass.

**Impact:** Recall for fragmented deleted files (common on FAT/exFAT/NTFS) is
lower than tools that stitch (e.g., PhotoRec IntelliRAW, commercial tools).
Contiguous files are recovered fully and marked `Verified` when a terminator
is proven.

**Workaround:** Use a stitching-capable tool for heavily fragmented media, or
accept partial/contiguous recovery from Relift.

**Reference:** FINDINGS CORR-04; COMPETITOR_ANALYSIS.md.

---

## 3. No published real-media precision/recall

**Gap:** Validation is on deterministic synthetic fixtures (FAT32/exFAT/NTFS/
ext4 with known deleted files) and a 12-case OS-created loopback bake-off at a
prior code revision (`7dd08ca`, run `47973692384`). No public-corpus or
real-drive precision/recall/F1 numbers exist.

**Status:** Unverified (for real-media performance).

**Evidence:** AGENTS.md "Validation scope"; `crates/relift-testkit/examples/
validation_corpus.rs` builds synthetic images and measures precision/recall/F1
per filesystem — but this is a fixture runner, not published real-media
evidence.

**Impact:** Users cannot gauge Relift's real-world recovery rates from this
repo alone.

**Workaround:** Run `relift-testkit` validation corpus on representative
images; treat results as indicative, not conclusive.

---

## 4. Uneven filesystem coverage

**Gap:** FAT32/exFAT/NTFS/ext2/3/4 are fixture-validated for metadata
undelete. HFS+/APFS/Btrfs/XFS are probe-only or experimental. ReFS/F2FS/ZFS/
ReiserFS/UDF are identified-only or missing.

**Status:** Implemented but insufficiently tested (for the non-validated
filesystems).

**Evidence:** `crates/relift-core/src/fs/identify.rs` probes; `metadata_supported()`
gates metadata recovery; FINDING CORR-05 (480 registered formats, 153 without
dispatch arms, 16 stub validators).

**Impact:** Deleted-file recovery on APFS/HFS+/Btrfs/XFS media is not
fixture-validated; treat results as experimental.

**Reference:** AGENTS.md GAP_REPORT TUI/filesystem statements; docs/src.

---

## 5. `safety.rs` at baseline (unhardened on this branch)

**Gap:** `crates/relift-core/src/safety.rs` is unmodified from `main`
(`git diff main -- crates/relift-core/src/safety.rs` is empty). It is sound
and well-tested (destination separation, path sanitization, symlink
non-following, no-clobber), but it has not been hardened or re-audited in
this branch.

**Status:** Unverified-for-hardening.

**Evidence:** No changes to `safety.rs` on `audit/2026-12-10-hardening`;
50+ `safety::tests` pass.

**Recommended follow-up:** Add targeted safety hardening tests (symlink race,
hard-link alias, cross-volume rename, volume-identification failure paths)
and re-run deny/clippy.

---

## 6. Raw-device consent model inconsistency

**Gap:** `devices` and `doctor` require an explicit `--allow-raw-device`
consent flag for exact-path probes; `scan` opens a raw device directly
(read-only) with only a warning, no separate consent flag.

**Status:** Verified behavior; UX/consistency gap.

**Evidence:** `crates/relift-cli/src/main.rs` — `scan` calls `open_source`
directly; `devices`/`doctor` gate on `allow_raw_device`. E: raw scan worked
via `\\.\E:` with a warning.

**Impact:** Not a safety breach (all reads are read-only), but the consent
model is inconsistent across commands.

**Workaround:** Treat `scan \\.\<device>` as a raw-device operation and confirm
the path with the operator before running.

**Reference:** AGENTS.md safety rule 4 ("Ask the human before touching any
physical device").

---

## 7. SSD TRIM

**Gap:** Deleted data on TRIM-enabled SSDs is usually unrecoverable (TRIM
zeroes or unmaps deleted blocks).

**Status:** Documented limitation.

**Evidence:** AGENTS.md "Limitations agents must communicate".

**Impact:** If the source SSD has TRIM enabled and has been used since
deletion, carving will likely find nothing.

**Workaround:** Stop using the drive immediately; image first; scan the image.

---

## 8. Full format / overwrite

**Gap:** Zeroed or overwritten sectors cannot be recovered.

**Status:** Documented limitation.

**Impact:** Files whose clusters have been reused or zeroed are unrecoverable
by any tool.

---

## 9. Virtual-disk image formats

**Gap:** E01/S01 (EWF1), VHD/VHDX, QCOW/QCOW2, VDI are experimental fixture-
tested readers through `VirtualDiskReader`. VMDK, AFF4, DMG/UDIF, Parallels,
Ex01, and L01 are quarantined or unimplemented.

**Status:** Experimental / Quarantined / Unimplemented.

**Evidence:** AGENTS.md "Incomplete or not implemented".

**Workaround:** Convert a copy to raw with a validated external tool before
scanning.

---

## 10. Lost-partition repair

**Gap:** `relift partitions-scan` reports signature-based candidate ranges and
deep-scans each range into its own sub-session, but does **not** repair a
partition table (no in-place writes).

**Status:** Implemented (read-only detection); repair unsupported.

**Evidence:** AGENTS.md; `crates/relift-core/src/partitions.rs`.

---

## 11. TUI rendering untested

**Gap:** `relift tui` exists, but automated tests cover data paths rather than
terminal rendering; CLI, GUI, and MCP are the primary supported interfaces.

**Status:** Implemented but insufficiently tested.

**Evidence:** AGENTS.md; `docs/src/GAP_REPORT.md`.

---

## 12. Self-update

**Gap:** `relift self-update` is a status stub; no update check or install.

**Status:** Unimplemented.

**Evidence:** AGENTS.md "Incomplete or not implemented".

---

## Summary table

| Area | Gap | Status |
|------|-----|--------|
| Encryption | No unlock/decryption; detection only | Unsupported (by design) |
| Fragmented files | No stitching; single extent only | Unsupported (by design) |
| Real-media precision/recall | Not published; fixtures only | Unverified |
| Filesystems | HFS+/APFS/Btrfs/XFS probe-only; others missing | Insufficiently tested |
| `safety.rs` | At baseline; unhardened | Unverified-for-hardening |
| Raw consent | Inconsistent between `scan` and `devices`/`doctor` | Behavior noted |
| SSD TRIM | Deleted data usually unrecoverable | Documented limitation |
| Overwritten/zeroed sectors | Unrecoverable | Documented limitation |
| Virtual disk formats | Experimental/quarantined/unimplemented | Experimental |
| Lost-partition repair | Detection only, no in-place write | Read-only only |
| TUI rendering | Untested | Insufficiently tested |
| Self-update | Stub | Unimplemented |
