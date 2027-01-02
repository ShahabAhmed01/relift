# Known Limitations

This document lists current, verified limitations. It intentionally avoids
claiming features that are not implemented. See `docs/GAP_REPORT.md` for the
tracked work list.

## Filesystem parsing

### NTFS
- `$ATTRIBUTE_LIST` is followed for unnamed data and named streams, up to a
  bounded number of extension records.
- Named alternate data streams are recovered as separate `file:stream`
  candidates.
- `$I30` directory-index slack is scanned for deleted entries whose
  `$FILE_NAME` attributes survive in index-block slack space.
- LZNT1-compressed deleted files are decoded; EFS encryption is reported, not decoded.
- `$LogFile` and `$UsnJrnl` are not replayed.
- Hardlinks/reparse points are not resolved; only the first known name is used.

### FAT12/16/32
- A quick format zeroes the FAT; cluster chains are lost. Deleted files are
  assumed contiguous, which can truncate or over-extend output.
- The `0xE5` delete marker destroys the first short-name byte. LFN is used when
  available; otherwise the missing byte becomes `_`.
- Corrupt LFN checksums do not invalidate the decoded name; the checksum is
  treated as informational.

### exFAT
- `NoFatChain` is handled; when a FAT chain is expected but zeroed, recovery
  falls back to contiguous allocation and may be incomplete.
- The allocation bitmap is used for probing, not as a complete free-space map.

### ext2/3/4
- Deletion commonly zeroes extent/block pointers and clears directory entries.
  Recovery uses surviving inode fields, directory entries, contiguous-run
  heuristics, and (for ext3/ext4) jbd2 journal copies.
- Inline data up to 60 bytes stored in `i_block` and longer inline data stored
  in the inode-body `system.data` xattr (with `extra_isize` and xattr-entry
  validation) are recovered; inline data stored in external xattr inodes is
  refused.
- fscrypt-encrypted inodes are reported as unverified, not decrypted.
- `bigalloc` is refused as unsupported.
- Full journal replay is not performed. The JBD2 journal is read to recover
  older inode-table copies (size + extent map) when a usable copy is present,
  and older directory-block copies that pass a strict record-chain validator to
  restore deleted-file names and parent paths. Name hits are file-type checked
  against the live inode, capped, and reported as `likely` with transaction
  provenance, never `verified`. Indirect-block-mapped (typical ext3) and
  extent-mapped journal inodes are both supported.

### HFS+
- Catalog B-tree leaf-node parsing implemented, including linked records and
  slack-recovered orphaned records. Live and deleted file records recovered with
  CNID-based path resolution via thread records. End-to-end byte-verified
  recovery tests exist (`recovers_hfsplus_catalog_slack_files`).
- Journal replay and hardlink/alias resolution not implemented.

### APFS
- Deleted records are recovered from old check-summed file-system tree nodes
  preserved in free space, with extent records mapping content to physical
  blocks. Fixture-validated end to end (`recovers_apfs_deleted_files`); real
  volumes are not yet validated.
- APFS snapshot trees are not enumerated as separate recovery sources.
- APFS clone extents are not decoded.
- APFS FileVault credential unlock is not implemented and fails closed; decrypt
  a separate copy with a validated external tool, then scan the plaintext image.
  Relift does not infer FileVault from the APFS container magic alone.

### Btrfs, XFS
- Experimental parsers and deterministic on-disk-layout fixtures exist, but
  both remain quarantined from normal metadata recovery. Btrfs has synthetic
  tree fixtures for headers, items, inodes, and directory entries, but its
  extent and chunk trees are not mapped, so non-empty content is not
  recoverable. XFS recovers deleted/freed inodes with extent lists in isolated
  parser fixtures but is not validated on real volumes, and XFS B+tree-mapped
  content remains metadata-only.
- Btrfs compressed extents (zstd/lzo) are not decompressed.
- XFS inode numbers from B+tree leaves are approximate.

### Encryption (summary)
- LUKS1/LUKS2 passphrase/keyfile unlock and decryption are implemented for
  AES-XTS (`relift unlock`), validated with independent Python-generated
  fixtures (no OS/cryptsetup-produced media yet).
- BitLocker clear-key, startup key (.BEK), user password, and recovery password
  unlock are implemented via `relift unlock` and `relift scan --unlock`, validated
  with independent Python-generated fixtures (AES-CCM tag verification enforced;
  wrong credentials fail closed).
- VeraCrypt non-system file-based volumes are supported with a password
  (keyfiles are rejected), validated with VeraCrypt cipher vectors; no
  VeraCrypt-produced media has been tested yet.

### ReFS / F2FS / ZFS / ReiserFS / ISO 9660 / UDF
- Experimental parser fixtures exist for partial metadata recovery, but no real
  volumes are validated. Copy-on-write physical addresses may have been reused;
  paths can fall back to object/inode numbers, and ISO/UDF extraction is not
  deleted-file recovery. Raw carving may still find content on underlying bytes.

## Carving

### Formats without a dedicated validator
- ZIP64 shares the `PK\x03\x04` local-header magic with ZIP and has a
  dedicated end-of-central-directory validator (`validate_zip64`), so it is
  emitted as `zip64` rather than masked by ZIP.
- Marker-only entries in the registry do not emit candidates; by default every
  emitted carve must pass its format-specific validator. The explicit
  `--keep-corrupted` option emits validator-rejected magic matches as `Partial`
  candidates. Validator coverage and maturity vary by format.

### Fragmentation
- Bifragment gap carving is not implemented for most formats.
- JPEG restart-marker reassembly requires a DRI interval, a contiguous
  non-EOI prefix, and a unique chain of later ranges whose restart numbers
  continue the sequence and end at a real EOI. All plausible chains are
  explored; competing complete reconstructions, broken sequences, or missing
  EOI produce no output. Reassembled files are labeled `likely`, never
  `verified`, because bytes lost inside a gap cannot be proven absent.
- PNG chunk-CRC reassembly requires a complete CRC-verified IHDR in the
  header's free range, then a unique chain of later free ranges in which every
  chunk verifies its CRC-32 and any chunk cut at a fragment boundary verifies
  across the join, ending at a zero-length IEND; the assembled bytes must
  re-validate through the primary PNG validator. A cut inside a chunk header,
  a chunk spanning more than one fragment boundary, a corrupt or missing
  continuation, budget exhaustion, or competing complete chains fail closed
  with no output. Reassembled PNGs are labeled `likely` with segment
  provenance, never `verified`.
- ZIP entry-CRC reassembly is limited to non-ZIP64 archives whose first local
  header is in a free range and whose entries use stored (0) or deflate (8)
  with unencrypted data and no data descriptor. Every local entry's compressed
  stream must decompress to its declared size and CRC-32, total verified output
  is bounded at 64 MiB, central-directory records must agree with local entries
  and EOCD offsets, and the assembled bytes must re-validate through the primary
  ZIP validator. Cuts inside fixed headers, archives spanning more than one
  boundary per record, unsupported flags/methods/placeholders, corrupt or
  missing continuations, budget exhaustion, or competing complete chains fail
  closed with no output. Reassembled archives are labeled `likely` with segment
  provenance, never `verified`.
- Ogg page-CRC reassembly requires an `OggS` capture pattern and a complete
  CRC-verified BOS page in the header's free range, then a unique chain of later
  free ranges whose pages keep one serial number, advance the page sequence by
  one, verify their stored page CRC-32 (including a page cut at a fragment
  boundary, which must be completed within the next range), and end at an EOS
  page; the assembled bytes must re-validate through the primary Ogg validator.
  Cuts inside the fixed 27-byte page header or lacing table, pages spanning more
  than one fragment boundary, corrupt or missing continuations, budget
  exhaustion, or competing complete chains fail closed with no output.
  Reassembled streams are labeled `likely` with segment provenance, never
  `verified`.
- GZIP reassembly requires the `1F 8B 08` magic/method bytes and a complete
  gzip header (including optional fields) in the header's free range, then a
  unique chain of later free ranges that continues one raw-deflate stream to
  its final block and supplies an 8-byte trailer whose CRC-32 and ISIZE match
  the decoded output (the trailer may itself be split across range bounds).
  The assembled bytes must re-validate through the primary gzip validator.
  Complete contiguous members, cuts inside the gzip header, invalid streams,
  bad CRC-32/ISIZE, missing trailer bytes, decoded output above 64 MiB, search
  budget exhaustion, or competing complete chains fail closed with no output.
  Reassembled members are labeled `likely` with segment provenance, never
  `verified`.
- MP4/ISO-BMFF box-sequence reassembly requires a complete `ftyp` box in the
  header's free range, then a unique chain of later free ranges that keeps the
  top-level box chain structurally valid (box headers may be split across
  joins), closes `mdat` exactly, and ends at a top-level box boundary after
  `ftyp`, `mdat`, and `moov` (or `moof`) have all closed. When a `moov` was
  seen, every `stco`/`co64` chunk offset must land inside an assembled `mdat`
  payload and the declared `stsz` sample bytes must fit the `mdat` payloads;
  the assembled bytes must re-validate through the primary MP4 validator.
  ISO-BMFF has no end-of-file terminator and box size arithmetic alone cannot
  distinguish a real continuation from gap bytes a declared `mdat` happens to
  span, so the primary MP4 validator stays strict (its window-wide box walk
  must consume the window exactly); a complete contiguous file followed by
  non-box trailing data inside one free range is instead recovered by a
  free-range-confined box-chain leaf probe and emitted as `verified`. Cuts
  inside the `ftyp` anchor, zero or multiple complete chains, corrupt or
  ambiguous box chains, inconsistent sample tables, and search-budget
  exhaustion fail closed with no output. Trailing padding boxes after the
  logical end are dropped, and chains whose media bytes were replaced by
  same-size wrong fragments are formally indistinguishable, so reconstructions
  are labeled `likely` with segment provenance, never `verified`.
- PDF xref-chain reassembly requires a `%PDF-d.d` header in a free range and a
  unique chain of later free ranges ending in a terminal range whose prefix
  contains the final `startxref` keyword/value and reaches `%%EOF` (plus any
  trailing CR/LF). Every non-final fragment is consumed through the end of its
  free range; the xref section may start in the terminal fragment or in any
  earlier selected fragment. The assembled bytes must re-validate through the
  primary PDF validator: classic `xref` table or FlateDecode cross-reference
  stream (None/PNG/TIFF predictor, direct `/Length`), `/Prev` and `/XRefStm`
  chains, trailer `/Size` bounds, and every in-use `N G obj` header at its
  declared offset. Complete contiguous PDFs, cuts between `startxref` and
  `%%EOF`, corrupt or ambiguous chains, unsupported filters, and search-budget
  exhaustion fail closed with no output. Reassembled PDFs are labeled `likely`
  with segment provenance and `PdfXrefSequence` evidence, never `verified`.
- JPEG recovery after a large non-JPEG gap is heuristic and may truncate or
  over-extend.

### Limits
Per-format size caps are enforced by each validator; files exceeding the cap
are not carved. See the constants in `crates/relift-core/src/carve.rs`.

## Platform

### Windows
- Raw physical disk access requires administrator elevation.
- Non-elevated runs list drive letters only and warn.
- GUI requires the WebView2 runtime (included in Windows 10 1809+).

### macOS
- Raw-device destination safety fails closed; imaging is recommended.
- Full Disk Access is required for raw devices.
- Raw-device paths have not been exercised in this repository.
- No signing/notarization: Gatekeeper warnings are expected.

### Linux
- Raw block devices normally require root.
- No io_uring or `O_DIRECT` path; reads use ordinary positioned file I/O.
- LVM2 assembly and scanning are implemented (`relift lvm detect|assemble|scan`) for linear and striped segment types; destination safety is enforced against PV member images. Detection-only remains for LVs whose members cannot all be opened.
- Linux MD RAID assembly is read-only (`relift raid detect|assemble|image`) for
  linear/0/1/4/5/6/10-near member images. DDF layouts, RAID10 far/offset
  layouts, raw member devices, and encrypted members are not reconstructed.
  Placement math is validated against an independent fixture generator and
  hand-computed golden vectors, not mdadm-created or physical arrays. RAID 6
  two-missing-member reconstruction carries no verification guarantee; validate
  output before relying on it.

## Recovery

### Destination safety
- For raw-device sources, session and recovery destinations on the same
  physical disk are refused. For image-file sources, session, report, image,
  and recovery outputs must use a different storage volume from the image.
  This volume check does not determine whether two volumes share one physical
  disk.
- Network and FUSE destinations are allowed but atomicity is not guaranteed.

### Verification
- SHA-256 is computed by default; `--no-verify` disables the re-read check.
- Failed-output handling differs by platform: Windows removes a failed output;
  Linux and macOS retain a collision-safe `.partial` file when possible.
- Sparse holes are written as zeroes and included in the hash.

### Imaging
- Interrupted copies can resume from a durable prefix checkpoint with
  `relift image --resume`. Checkpoints are 256 MiB apart by default; uncommitted
  bytes are recopied. Resume hashes the saved prefix and re-reads the same
  source range to ensure the bytes still match.
- Imaging tolerates unreadable sectors with bounded retries, zero-fills them,
  records a ddrescue-compatible mapfile, and can re-read still-bad ranges with
  `--retry-passes`. `relift image --rescue` runs the copy → trim → sweep →
  scrape → retry state machine and imports existing mapfiles. It is not a
  forensic acquisition substitute; hash and validate the result.
- Native rescue accepts `--reverse` (walk each phase from the end of the
  source), `--read-timeout <SECONDS>` (defer copy-phase reads that complete
  slower than the threshold to sweep; blocking OS reads are timed and deferred
  after returning, not interrupted mid-call), and `--max-bad-blocks <N>` (stop
  once a phase exceeds N unfinished/bad ranges). A bad-block-limit stop leaves
  the durable checkpoint intact and can be continued with `--rescue --resume`
  after raising or removing the limit.

### Sessions
- Sessions are directories with `session.json`, `candidates.jsonl`,
  `recovered.jsonl`, and an advisory `session.lock`; they do not use SQLite.
- Completed sessions can be listed, recovered, and reported later. A cancelled
  or crashed scan can be continued with `relift scan --resume`; the checkpoint
  is volume-level, so the interrupted volume is rescanned from its start.
  Active writers hold `session.lock`, and scan resume or non-dry-run recovery
  fails closed if another writer is active.
- Recovery and scan resume require matching source kind, size, and sampled
  fingerprint. Raw-device identity must also match; scans fail early when the
  operating system cannot provide an identifier. Image paths may move if the
  underlying image identity is unchanged.

## Boot-sector redundancy (`fs-check`)

- `fs-check` only inspects documented redundant copies: FAT32 backup boot
  sector (sector 6) + backup FSInfo (sector 7), exFAT backup boot region
  (sector 12), NTFS last-sector backup boot sector and `$MFTMirr`, ext2/3/4
  backup superblocks, Btrfs mirrors, the HFS+ alternate header, bounded XFS AG
  superblocks, and APFS checkpoint NXSB copies. It is read-only and never
  repairs media. Filesystems without a documented redundant copy report only
  the primary.
- An "intact" copy means the signature and structural markers are present; it
  does not guarantee the filesystem is fully consistent or recoverable.

## Windows Volume Shadow Copy (`relift vss`, MCP `relift_vss`)

- VSS decoding is fixture-tested against a synthetic two-snapshot volume and is
  **not yet validated against real Windows-created shadow copies**. Treat
  reconstructions as best-effort until real-media validation exists.
- Damage is reported, never silently ignored: `VssCatalog::problems` and
  `VssSnapshotSource::problems` record unreadable or inconsistent structures,
  and the CLI refuses to export a snapshot whose reconstruction metadata has any
  problem.
- `relift_vss` (MCP) is read-only and reports whether a store can be
  reconstructed; it does not export images. Use the CLI `relift vss --store N
  --out FILE` to export a snapshot image to a separate storage volume.
- The exported image is a snapshot view: candidate offsets inside it refer to
  the snapshot, not to the original volume. Scan and recover must run against
  the exported copy, not the source.
- VSS is a separate read-only source wrapper, like `DecryptedSource`; it does
  not grant write access to shadow-store internals and never modifies the
  evidence volume.

## Lost-partition deep scan (`partitions-scan --deep`)

- Ranges are estimates from signature matching, not a repaired partition table.
  No MBR/GPT/APM is ever written back to media.
- Deep sub-sessions scan each range independently; overlapping or adjacent
  ranges are not merged beyond the initial lost-partition scan deduplication.
- Recovery-chance scoring (FAT/exFAT/ext) is probabilistic: a cluster or block
  marked free by the allocation metadata may still have been overwritten by a
  later write, and a cluster marked allocated may belong to slack that was never
  reused. Scores are a guide, not a guarantee.
