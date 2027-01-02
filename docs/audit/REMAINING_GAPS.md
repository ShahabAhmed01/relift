# Relift Remaining Gaps

**Branch:** `audit/2026-12-10-hardening` (dirty, uncommitted)
**Base commit:** `0cdd190` (`main`)
**Date:** Thu Dec 10 2026

> **Historical audit snapshot (2026-12-10).** Current implementation status is
> tracked in `docs/src/support-matrix.md` and `docs/src/GAP_REPORT.md`. Later
> changes include implemented LUKS1/LUKS2, BitLocker, and password-only
> VeraCrypt unlock (APFS FileVault fails closed), LVM2 linear/striped and MD
> RAID member-image assembly, HFS+/APFS enabled for normal metadata recovery,
> and interactive `relift tui`.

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

## 2. Fragmented carving: narrow JPEG/PNG/ZIP/Ogg/GZIP/MP4/PDF exceptions, general stitching absent

**Gap:** General IntelliRAW-style fragment stitching (reassembling arbitrary
non-contiguous fragments of any file type) is NOT implemented. Relift
reassembles JPEGs across separate free-space ranges when a DRI segment and a
continuous RST0–RST7 restart-marker sequence prove fragment order, each range
is claimed once, and a real EOI plus full-stream validation close the file. It
reassembles PNGs when every chunk CRC-32 verifies across free-space joins up to
a real IEND and the assembled bytes re-validate through the primary PNG
validator, non-ZIP64 ZIPs when local entry CRC-32s/decompressed sizes,
central-directory records, and EOCD offsets verify across joins (stored/deflate
only; encryption and data descriptors fail closed), Ogg streams when a
CRC-verified BOS anchor is followed by pages that keep one serial number,
advance the page sequence by one, verify each stored page CRC-32 across joins,
and end at an EOS page before primary Ogg re-validation, gzip members when
one raw-deflate stream continues across joins to its final block and the
trailing CRC-32/ISIZE matches the decoded output before primary gzip
re-validation, MP4/ISO-BMFF files when a complete `ftyp` anchor is followed by
a top-level box chain that closes `mdat` exactly, ends at a box boundary, and
passes `moov` sample-table offset/size consistency before primary MP4
re-validation, and PDFs when a `%PDF-` header plus a terminal `startxref`/
`%%EOF` tail yields a unique chain whose xref table or FlateDecode
cross-reference stream, `/Prev` chain, `/Size`, and every in-use object header
validate on the assembled bytes. Those multi-fragment results are labeled
`likely`, never `verified`; bytes missing from gaps are not restored. JPEGs
without restart markers and other fragmented formats remain contiguous-only,
and ambiguous associations or budget exhaustion fail closed.

**Status:** Narrow multi-fragment JPEG/PNG/ZIP/Ogg/GZIP/MP4/PDF support;
general stitching unsupported (deliberate, conservative fail-closed).

**Evidence:** `crates/relift-core/src/fragmented_carve.rs` and
`crates/relift-core/src/pdf_structure.rs` —
`reassemble_fragmented_jpeg` requires DRI+SOF, RST sequence continuity, unique
range claims, EOI, and a final `jpeg_file_extent` validation;
`reassemble_fragmented_png` requires a complete CRC-verified IHDR and chunk
CRC-32 continuity to a zero-length IEND with primary PNG validation;
`reassemble_fragmented_zip` requires verified entry CRC-32s/sizes,
central-directory agreement, EOCD offsets, and primary ZIP validation;
`reassemble_fragmented_ogg` requires a complete CRC-verified BOS page, one
serial number, consecutive page sequence numbers, per-page CRC-32 verification
across joins to an EOS page, and primary Ogg validation;
`reassemble_fragmented_gzip` requires a complete gzip header, a continued
raw-deflate stream, a trailer CRC-32/ISIZE matching decoded output, and primary
gzip validation; `reassemble_fragmented_mp4` requires a complete `ftyp` anchor,
a closed box chain ending at a top-level boundary, `moov` sample-table
consistency, and primary MP4 validation; `reassemble_fragmented_pdf` requires a
terminal `startxref`/`%%EOF` tail and full `validate_pdf_file` re-validation of
the assembled bytes; `to_candidates` still rejects any other multi-fragment
guess. Tests: `rst_reassembly_reconstructs_a_fragmented_jpeg_byte_exactly`,
`rst_reassembly_fails_closed_on_broken_sequence_or_missing_eoi`,
`png_reassembly_reconstructs_mid_chunk_cut_byte_exactly`,
`zip_reassembly_reconstructs_mid_data_cut_byte_exactly`,
`ogg_reassembly_reconstructs_boundary_mid_page_and_crc_cuts_byte_exactly`,
`gzip_reassembly_reconstructs_mid_stream_and_trailer_cuts_byte_exactly`,
`mp4_reassembly_reconstructs_mid_mdat_cut_byte_exactly`,
`pdf_reassembly_reconstructs_a_mid_content_cut_byte_exactly`, the FAT32
integration tests
`fragmented_pass_emits_rst_proven_jpeg_in_free_ranges`,
`fragmented_pass_emits_png_chunk_crc_candidate_in_free_ranges`,
`fragmented_pass_emits_zip_entry_crc_candidate_in_free_ranges`,
`fragmented_pass_emits_ogg_page_crc_candidate_in_free_ranges`,
`fragmented_pass_emits_gzip_stream_crc_candidate_in_free_ranges`,
`fragmented_pass_emits_mp4_box_sequence_candidate_in_free_ranges`, and
`fragmented_pass_emits_pdf_xref_sequence_candidate_in_free_ranges`, and the
independent corpus cases for each format.

**Impact:** Recall improves for deleted JPEGs written with restart markers and
for deleted PNG/ZIP/Ogg/GZIP/MP4/PDF files whose structural checks complete
across fragments; other fragmented formats still recover only when contiguous.
Evidence is synthetic/loopback, not real fragmented camera media.

**Workaround:** Use a stitching-capable tool for other heavily fragmented
media, or accept partial/contiguous recovery from Relift.

**Reference:** FINDINGS CORR-04; COMPETITOR_ANALYSIS.md.

---

## 3. No representative real-media precision/recall

**Gap:** Validation is on deterministic synthetic fixtures (FAT32/exFAT/NTFS/
ext4), a 12-case OS-created loopback bake-off at a prior code revision
(`7dd08ca`, run `47973692384`), and the RELIC v1.0 NTFS image (198 byte-exact
among 270 intact deleted files; 73.3% recall of intact files, 84.6% F1 in one
Quick run). A user-authorized 2026-12-11 test on one 128 GB USB SSD recovered
8/8 deleted NTFS metadata records and a live control byte-exactly, but the SSD
TRIMmed deleted clusters between +3 s and +15 s, so no deleted content survived
that test. No multi-device, representative precision/recall/F1 estimate exists.

**Status:** Partially measured; not statistically representative.

**Evidence:** AGENTS.md "Validation scope"; `docs/VALIDATION/README.md`
(including the physical USB SSD section); `crates/relift-testkit/examples/
validation_corpus.rs` builds synthetic images and measures precision/recall/F1
per filesystem — a fixture runner, not a real-media benchmark.

**Impact:** Users cannot infer a general real-world recovery rate from this
repo alone, and TRIM-enabled SSDs may lose deleted content before any tool can
read it.

**Workaround:** Run `relift-testkit` validation corpus on representative
images; treat results as indicative, not conclusive. For SSDs, stop using the
drive immediately and expect TRIM to have already erased deleted content.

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
| Fragmented files | General stitching absent; narrow JPEG RST, PNG chunk-CRC, ZIP entry-CRC, Ogg page-CRC/serial-sequence, GZIP streaming-deflate/CRC-32/ISIZE, and MP4/ISO-BMFF box-sequence reassembly (`likely`, fail-closed) | Narrow support; general stitching unsupported |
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
