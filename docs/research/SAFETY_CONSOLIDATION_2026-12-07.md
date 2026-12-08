# Relift safety and capability consolidation — 2026-12-07

## Scope and method

This cycle reviewed the 81,000-line workspace across core sources, recovery,
imaging, sessions, filesystem parsers, carving, virtual containers, CLI, MCP,
HTTP, Tauri/Svelte, tests, packaging, CI, licensing, and public claims. Primary-
source competitor research is in `LANDSCAPE_2026-12-07.md`. No physical device
was accessed and no proprietary code was copied.

The goal is not a superiority claim. The defensible target is the most
trustworthy free recovery workflow: source integrity, honest evidence,
interoperability, reproducible tests, and useful automation.

## Highest-impact changes

### Priority rescue and ddrescue interoperability

- Added `relift rescue-domain`, backed by `relift-core/src/rescue_domain.rs`.
  It streams filtered session candidates, revalidates source identity, aligns
  physical extents to source sectors, merges overlap, rejects out-of-source
  ranges, and emits a GNU ddrescue `--domain-mapfile` through safe output
  handling. Small source/volume boot regions are optional; they are not called
  complete filesystem metadata. Uncovered entries are reported.
- Replaced mapfile normalization with an O(n log n) interval sweep, strict
  checked validation, and a 64 MiB loader bound. Unrepresented ranges are now
  unknown rather than implicitly good.
- Corrected external ddrescue argument order to `source → destination →
  mapfile`, applied retry options, validated domain bounds, refused accidental
  existing-image overwrite unless resume was explicit, and propagated nonzero
  engine exits.
- Malformed `--rescue-mapfile` imports now fail instead of silently starting a
  new acquisition. Incomplete images return partial status even with
  `--no-verify`.

### Source and destination integrity

- Closed a direct `--signature-db-export` source-truncation path using the
  shared create-new, alias-rejecting, destination-validated writer.
- Raw-device consent is checked from paths before opening/fingerprinting in MCP
  and Tauri. Raw volumes receive the same confirmation as whole disks.
- Raw identity sampling now falls back to a stable degraded-device identity
  when sectors are unreadable, allowing damaged-media acquisition to start.
  Raw matching still requires size and OS device identity; ordinary and virtual
  images still propagate read failures.
- Recursive extraction now uses anchored no-follow creation and verifies every
  byte of reused content-addressed members instead of trusting existing files
  or following ambient paths.
- Session merge requires matching recorded sources before output, streams
  candidates, reassigns IDs, deduplicates only carved content by hash, retains
  distinct metadata paths, rebuilds all summary fields, and publishes the
  header only after the candidate stream is durable.

### GUI and MCP fail-closed behavior

- Tauri recovery DTOs default to dry run and require separate `confirm=true`
  for writes. Unknown confidence labels are rejected before source access.
- Dry-run and actual recovery use the same immutable destination/selection
  request snapshot. Stale preview responses cannot appear under another
  candidate.
- MCP identification is bounded to 16 MiB, uses `BufferSource`, checks raw
  consent before opening, and no longer writes predictable temporary files.
  Advertised `MiB` and existing hexadecimal size forms work.
- Removed unused GUI filesystem/shell plugins and the shell-open capability.

### Parser and carver correctness

- Normal metadata recovery is restricted to the reviewed FAT32, exFAT, NTFS,
  and ext4 paths. FAT12/16 and ext2/3 are implemented variants without separate
  end-to-end fixtures. HFS+, APFS, Btrfs, XFS, ReFS, F2FS, ZFS, ReiserFS, ISO
  9660, and UDF are quarantined from normal scans pending real-format media.
- XFS offset/add/multiply operations are checked, with deterministic overflow
  regressions for the class found by upstream fuzzing.
- NTFS zeroes bytes beyond `initialized_size` instead of exposing stale cluster
  contents, and treats zero `$DATA` sizes as authoritative for main streams and
  ADSs.
- ext honors inode extent depth, rejects cycles/shared children with a bounded
  visited set, and preserves truly empty inline files as zero length.
- ZIP64 extent calculation now includes the complete EOCD, locator, and
  standard EOCD, using the correct central-directory offset field.
- CAB, RPM, PAR2, QCOW2, VHDX, VMDK, and VDI validation fixes replace impossible
  checks or unverified complete claims. Header-only results are marked partial.
- Preview input and NTFS decompression are bounded. Nested `moov/mvhd` duration
  parsing handles versions 0 and 1 correctly.
- Speculative `DecryptedSource` construction and reads now fail closed;
  unvalidated cryptographic dependencies were removed.

### Quarantined containers and storage

- VMDK, AFF4, DMG/UDIF, and Parallels are rejected by the normal source opener
  pending real-format conformance. E01/S01, VHD/VHDX, QCOW/QCOW2, and VDI remain
  experimental fixture-tested readers.
- LVM2 and Linux MD RAID recovery output is quarantined: striped/parity layouts,
  composite identity, and destination separation are not validated for safe
  recovery output.

### Project engineering and claims

- Added `THIRD_PARTY_NOTICES.md` and full MIT/BSD/OFL license texts. CLI release
  archives now include the executable, project license, README, notices, and
  license texts.
- The support matrix is now in mdBook navigation and generated output. Public
  claims distinguish normal support, variants lacking fixtures, experimental
  readers, and quarantined research code.
- Release CLI artifacts depend on repository checks and fuzzing. The release
  workflow calls the complete CI workflow rather than a reduced validation
  subset.
- `serde_json` was upgraded to 1.0.157, resolving RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650. `cargo-deny` passes advisory, ban, license, and source
  checks.
- Deterministic packaging fixes cover flat ZIP layout, current archive hashes,
  Chocolatey, AUR documentation path, Scoop, and Nix syntax/lockfile handling.
  Package acceptance and clean-install verification remain separate gates.

## Validation evidence

The final local target suite has **542 passing tests**, with no failures or
ignored tests: 445 core, 27 CLI unit, 21 CLI contract, 3 MCP stdio, 21 GUI, 6
testkit, and 19 benchmark tests. Formatting, Clippy with warnings denied,
Rustdoc, optimized workspace build, frontend check/build/audit, documentation
and release guards, Python recovery-lab helpers, and `cargo deny` passed.
`mdbook build docs` emits `book/support-matrix.html`.

These are deterministic synthetic and narrow OS-created results, not physical-
media accuracy evidence or a superiority benchmark. Exact records are in
`docs/TEST_RESULTS.md` and `docs/src/VERIFICATION.md`.

## Remaining release blockers and next priorities

1. **Replay the failing upstream fuzz seed and obtain a new green CI run.**
   Local XFS regressions are necessary but not a substitute for this gate.
2. **Build independent real-format conformance corpora.** Use OS-produced and
   legally redistributable images with exact ground truth before re-enabling any
   quarantined parser or container. Do not turn parser count back into a marketing
   metric without byte-exact evidence.
3. **Damaged-image resume state — completed 2026-12-08.** Simple-image checkpoint
   schema 2 persists bad-range transitions alongside durable prefix digests.
   Resume masks recorded zero-filled ranges while validating the prefix, restores
   any partially patched retry ranges to zero, rejects newly unreadable ranges
   outside that map, and retries known bad ranges after continuing the copy.
   Schema-1 maps upgrade with an append-only marker.
   Synthetic tests cover persistent and transient bad sectors plus migration;
   raw-device power-loss behavior remains unvalidated.
4. **Bind raw destination checks to opened-handle physical identity.** A path
   replacement race must not change which disk is evaluated after the source was
   opened. Composite RAID/LVM identity needs every member's backing identity.
5. **Map-aware recovery reads — completed 2026-12-09; caching remains open.**
   Core, CLI, and MCP recovery now intersect required candidate extents with
   mapfile good/bad/untried states, block non-rescued reads, skip incomplete
   candidates by default, and make explicit zero-filled partial output
   unverified. GUI mapfile controls and read-once caching remain future work.
6. **Continue high-value stable-parser work.** NTFS index-root/attribute-list
   continuation and fragmented-MFT/bitmap behavior, FAT/exFAT ownership and
   directory slack, ext journal commit/allocator bounds, and SQLite overflow
   chains are higher value than adding more heuristic filesystems.
7. **Implement bounded fragmented-file reconstruction with independent ground
   truth.** Start with JPEG and one container family; preserve alternative
   layouts and ambiguity rather than returning plausible wrong bytes.
8. **Release only after full validation.** Signing/notarization, clean
   install/uninstall tests, exact asset inventories, package-manager review, and
   physical-device test protocols remain unfinished.

## License and reuse policy

The new implementation is original Rust against public specifications and
existing Relift APIs. Public behavior informed priority rescue, validation, and
interoperability design; no proprietary implementation was copied. Any future
reuse must retain copyright and license notices, verify per-file compatibility,
and add independent tests. GPL-3.0-only code cannot simply be relicensed as
GPL-3.0-or-later. Corpus redistribution rights must be recorded separately from
generator licenses.
