# Relift deep hardening and competitor review

**Date:** 2026-12-16

**Starting revision:** `343ea7a24771e15899e0493895d2429882cb8763`, plus the pre-existing uncommitted 2026-12-15 review and CLI scan-consent changes

**Working tree:** contains the changes described here; this is not a published release or an independent audit

## Purpose and method

This pass combined:

- implementation-led review of the recovery, source, partition, NTFS, carving,
  imaging, virtual-disk, session, reporting, CLI, GUI, MCP, HTTP, benchmark,
  release, and test paths;
- comparison with current upstream project documentation and public repositories
  for TestDisk/PhotoRec, GNU ddrescue, The Sleuth Kit/Autopsy, bulk_extractor,
  Foremost/Scalpel, extundelete/ext4magic, ntfsundelete, RecuperaBit, R-Studio,
  DMDE, UFS Explorer, Disk Drill, Recuva, and newer open-source recovery tools;
- targeted correctness and safety fixes with regression tests;
- full workspace/frontend/repository verification; and
- operator-authorized tests confined to the disposable TESTS volume. No internal
  raw NVMe device was opened.

The comparison is a capability and engineering review, not proof that Relift is
better than every competitor on every device. Vendor feature pages are not
independent recovery-accuracy evidence. No responsible recovery tool can promise
complete recovery after TRIM, overwrite, encryption, or physical destruction.

## Executive result

Relift had a broad interface and many features before this pass, but the most
important problems were correctness boundaries rather than missing checkboxes.
The initial implementation review found experimental parsers enabled despite a
documented quarantine, NTFS index flags confused with deletion, unsafe backing-
chain fallback, lost adjusted-signature carves, unvalidated GPT integrity,
incorrect DFXML fragment offsets, inconsistent confidence state, and release/
interface safety gaps. Those issues took priority over adding more formats.

The resulting tree is substantially more conservative and capable:

- the normal support boundary is enforced in production and benchmark paths;
- native priority-domain rescue works without GNU ddrescue;
- NTFS multi-record and fragmented-MFT reconstruction is implemented;
- desktop standard imaging and map-aware recovery are usable end to end;
- raw access is consistently consent-gated across the CLI;
- release signing/publication order and secret handling are corrected; and
- every completed work item has focused regression coverage plus the full suite.

This is a strong foundation, not an “S-tier” certification or a universal
superiority claim.

## Highest-impact corrections

| Area | Defect found | Resolution and evidence |
|---|---|---|
| Filesystem gate | HFS+/APFS/Btrfs/XFS/ZFS/F2FS/ReFS/ReiserFS could run despite being documented as quarantined | `FsKind::metadata_supported` is restricted to reviewed FAT/exFAT/NTFS/ext variants. Both `run_scan` and the public normal metadata dispatcher enforce it. A recoverable HFS+ positive-control fixture proves only explicit research calls emit candidates. |
| NTFS `$I30` | `LAST` flag `0x0002` was treated as deletion; live-directory slack was skipped; INDX parsing lacked proper fixups | Correct index layouts and LAST semantics, live-directory slack inspection, update-sequence fixups, bounded header-declared slack, and parent/sequence correlation. Ordinary last entries are not emitted. |
| NTFS continuations | Nonzero starting VCNs and split MFT mappings could not be reconstructed | Multi-record attributes merge by type/ID/name/VCN with base-reference, sequence, overlap, gap, cycle, size, and run-bound checks. Split `$MFT` and MFT-mapped `$Bitmap` reads are supported; unsupported split lists/bootstrap cases fail closed. |
| QCOW/virtual disks | Ancestor identities were incomplete, nested depth guards reset, missing parents could become zeros, and chain enumeration returned only the child | Full ancestor ID union, shared cycle/depth state, fail-closed ancestors, working child-first chain enumeration. VHDX/VDI differencing and VDI `block_extra` are rejected when correct parent/layout reads are unavailable. |
| Carving | Negative-adjust markers could disappear at 4 MiB boundaries; out-of-bitmap blocks passed as unallocated; AIFF header probes could be promoted | Look-behind ownership and absolute-start dedup for sequential/parallel scans; complete allocation-map coverage required; AIFF header-only candidates stay partial. Tests cover MP4, TAR, MOBI, DICOM, NIfTI, and UFS with one and two workers. |
| Partition integrity | Normal GPT scans did not validate header or entry-array CRCs | Validated primary/backup selection, warnings on one damaged copy, refusal when both are invalid, and no extended-MBR container/child double scan. Repair planning remains read-only and available. |
| ext/confidence | `first_data_block` was omitted; uninitialized inode groups looked deleted; labels diverged from likelihood/assessment | Correct group-relative geometry, unknown allocation for uninitialized groups, and a single `Confidence::set_label` synchronization path with serialization invariants. |
| DFXML | Every extent could use logical offset zero and include cluster slack | Cumulative logical offsets for extents/segments/compressed units, sparse holes without fake physical offsets, and logical-size clipping. The 6000-byte two-extent regression yields 4096 and 1904 bytes. |
| Recovery evidence | `DataLocation::None` could be called intact/100% | Missing/empty locations are unknown, resident evidence can be intact, and unavailable TRIM/SMART data never becomes positive health evidence. |
| EWF/artifacts/previews | Compressed EWF chunks missed trailer checks; LNK offsets were wrong; file images bypassed input caps; YARA missed boundary matches | zlib Adler-32 verification, actual ShellLinkHeader layout, bounded file-backed preview, and YARA-X multi-block overlap with global deduplicated caps. |
| HTTP/MCP | Form encoding and HEAD semantics were broken; MCP silently ignored bad argument types/keys | Strict bounded percent/UTF-8 form decoding, GET-equivalent headers with empty HEAD bodies on all routes/errors, schema-driven invalid-params rejection before dispatch, and exact docs/schema parity. |
| GUI | Primary recovery lacked map controls, standalone dry-run Start was a no-op, Windows paths were not directly openable | Immutable strict/partial map snapshots shared by dry-run/write, working standalone continuation, directly openable `\\.\C:` paths, and removal of the duplicate legacy route. |
| CLI safety | Several raw paths could open before consent | One global `--allow-raw-device` scope guards every CLI source open, including recorded-session and external-engine paths. HTTP workers receive their own scoped consent. |
| Broken surfaces | TUI navigation/progress/recovery gates were unsafe; RAID/LVM output was not dependable | TUI and RAID/LVM assemble/scan/image actions return explicit unsupported errors. RAID/LVM metadata detection on member images remains. A 1 MiB RAID stack buffer was also moved to the heap after it caused Windows stack overflow. |
| Release pipeline | Certificates could enter `dist/*`; checksums/attestations preceded signed bytes; archives were signed instead of payloads; failures were hidden | Build → sign actual payloads → package → verify → final checksums/attestations → publish once. Certificates live outside artifacts, private-material patterns are rejected, and static workflow invariants run in CI. |

## New or completed capabilities

### Native priority-domain rescue

`relift rescue-domain` already generated a ddrescue-compatible domain from
selected candidate extents. The native imager could not consume it. Now:

```sh
relift image /dev/sdX --allow-raw-device --dest /mnt/recovery/priority.img \
  --rescue --domain-mapfile photos.map --mapfile /mnt/recovery/priority.map
```

- Raw-device identity samples are selected from within domain `+` runs before
  acquisition begins.
- Copy, trim, sweep, scrape, and retry phases intersect their work with the same
  domain. A separate `--rescue-mapfile` retains acquisition-state semantics.
- The domain must describe the exact source and select at least one byte.
- Excluded output retains source offsets but remains zero-filled and `?` in the
  new map. It is not counted as good or verified evidence.
- JSON reports `domain_bytes`, `excluded_bytes`, and normal good/bad/unknown
  totals. Unknown/excluded data produces partial status.
- Unit tests use a recording/fault-injecting source to prove excluded ranges are
  never read during acquisition and that map/output accounting is exact.

This is a useful step toward UFS/R-Studio-style prioritized imaging. It is not a
complete metadata-first phase planner, read-once cache, or failing-drive parity
claim.

### Guided desktop imaging and recovery

The desktop app now includes standard create-new and checkpoint-resume imaging:

- immutable source/destination/options review before invocation;
- independent raw-device and destination-write confirmations;
- progress, cancellation at durable checkpoints, and reviewed resume;
- SHA-256 verification and manifest paths; and
- explicit unreadable-range and retry-recovered-byte results.

The primary recovery flow now preserves mapfile and zero-fill choices in the same
immutable snapshot used for dry run and writing. Staged rescue and domain imaging
remain CLI-only. Frontend and backend contracts are tested, but platform GUI
accessibility and cold-start performance still need dedicated review.

### Benchmark and API reliability

External benchmark processes now have wall-clock deadlines, concurrent pipe
draining, kill/reap, partial logs, and timeout scoring that never marks the run
successful. Reports publish atomically. The unused ddrescue benchmark option was
removed. MCP argument validation is runtime-enforced rather than delegated to a
client, and its documentation table is checked against the live schema.

### Case journal and bounded MCP results

`relift case init|note|tag|review|show|verify|export` records an append-only,
SHA-256-linked journal in the session with a lock and durable sync. Review
decisions must reference an existing candidate; corrupt or tampered journals exit
1, and a journal copied from another session exits 4. The journal is
tamper-evident, not a digital signature or a certified chain of custody.

Read-only MCP tools now accept `cursor`/`page_size`, default to 100 records, cap
at 1,000, and shrink pages to keep responses within 256 KiB. Scan, image, and
writing recovery are exclusive; request-ID cancellation and EOF cancellation
join workers. These bounds are regression-tested, but MCP throughput and
long-running memory behavior remain unmeasured.

### Fragmented JPEG reconstruction and exact-byte corpus

`scan --fragmented` now explores every plausible restart-sequenced continuation
through a bounded backtracking search (4,096 nodes and 8 complete chains) rather
than committing to the first range that matches the next marker. A candidate is
emitted only when exactly one chain reaches a validator-approved EOI; zero or
multiple complete chains fail closed. Free ranges must be sorted,
non-overlapping, and within the total reconstruction budget. Reassembled output
is labeled `likely`, never `verified`.

The independent nine-case corpus is byte-built with real image/original hashes
and physical extents. Over 10 expected files it produced 6 exact recoveries,
0 partial outputs, 4 misses, 1 duplicate, and 4 unexpected outputs from 11
candidates. Contiguous and non-aligned PNG/JPEG, the restart-sequenced JPEG, and
the duplicate-decoy first copy were byte-exact. Sequential PNG fragmentation is
not reconstructed; the missing-fragment case correctly failed; and the braided
pair failed closed because both continuations form complete validator-approved
chains. This is small synthetic regression evidence, not a recovery rate.

**Update (2026-12-30):** PNG chunk-CRC-32 reassembly was added after this
report. The same nine-case corpus yielded 7 exact, 0 partial, 3 missed,
0 unusable, 1 duplicate, and 4 unexpected outputs from 12 candidates: the
sequential two-fragment PNG is reconstructed byte-exactly (labeled `likely`,
with both source segments and verified chunks). Braided JPEG ambiguity and
missing fragments still fail closed. Re-runs under `--jobs 1` and `--jobs 2`
matched.

**Update (2026-12-30, ZIP):** ZIP entry-CRC/central-directory reassembly was
then added and a two-fragment stored ZIP case was added to the corpus (at that
point ten cases / 11 expected files; manifest SHA-256
`089E6D95B672700C0FFF3D65198CFEDEB182BFDB9888151E89EE7DFBC665F6E8`). Scores
at that point were 8 exact, 0 partial, 3 missed, 0 unusable, 1 duplicate, and 4
unexpected outputs from 13 candidates under both `--jobs 1` and `--jobs 2`:
the sequential two-fragment ZIP is reconstructed byte-exactly (labeled
`likely`, with both source segments and verified entry CRC-32s), while braided
JPEG ambiguity and missing fragments still fail closed.

**Update (2026-12-30, Ogg):** Ogg page-CRC/serial-sequence reassembly was then
added and a two-fragment Ogg case was added to the corpus (eleven cases /
12 expected files; manifest SHA-256
`50E146941896DA40E0AAD5625FE9D2FE7FE4B12834D9B876991F926F4C29A576`). Scores
at that point were 9 exact, 0 partial, 3 missed, 0 unusable, 1 duplicate, and 4
unexpected outputs from 14 candidates under both `--jobs 1` and `--jobs 2`:
the sequential two-fragment Ogg stream was reconstructed byte-exactly (labeled
`likely`, with both source segments and verified page CRC-32s, serial, and
sequence numbers), while braided JPEG ambiguity and missing fragments still
failed closed.

**Update (2026-12-30, GZIP):** GZIP streaming-deflate/CRC-32/ISIZE reassembly
was then added and a two-fragment gzip case was added to the corpus (twelve
cases / 13 expected files; manifest SHA-256
`924EC7E10AA6C73D78FC9FCFCE1C222E45975C9D27942BC76891B66E60669AE2`). Current
scores are 10 exact, 0 partial, 3 missed, 0 unusable, 1 duplicate, and 4
unexpected outputs from 15 candidates under both `--jobs 1` and `--jobs 2`:
the sequential two-fragment gzip member is reconstructed byte-exactly (labeled
`likely`, with both source segments and a trailer-verified CRC-32/ISIZE), while
braided JPEG ambiguity and missing fragments still fail closed.

## Competitor lessons applied

- **PhotoRec/TestDisk:** signature counts and detection are not enough. Relift
  keeps validator-gated output and now closes adjusted-boundary and allocation
  coverage defects. TestDisk's source-repair role remains deliberately separate.
- **GNU ddrescue:** mapfiles and domains must be interoperable and honest.
  Relift can consume its own priority maps and resume with an existing external
  map only after exact checkpoint validation. ddrescue remains the mature failing-
  media reference, with reverse/fill/generate workflows and field history Relift
  does not match.
- **TSK/Autopsy:** case management and investigation breadth remain larger in
  Autopsy. Autopsy 4.23 also has MCP, so Relift focuses on cross-platform,
  schema-validated recovery automation and source-extent evidence instead of
  treating MCP alone as a differentiator.
- **bulk_extractor:** recursion and transformation provenance matter. Relift has
  bounded recursive carving/artifacts, but broader recursive artifact decoding
  and deterministic resource-exhaustion testing remain follow-up work.
- **ext4magic/extundelete:** ext4magic is abandoned and warns against current
  ext4 use. Relift's maintained bounded JBD2 path is valuable, but it is not full
  authenticated journal replay or directory-history recovery.
- **ntfsundelete/RecuperaBit:** extended MFT records and damaged-volume mapping
  are hard correctness problems. Relift now handles split attributes/MFT more
  conservatively; RecuperaBit remains a useful reconstruction comparator.
- **R-Studio/UFS/DMDE:** commercial suites still lead in validated filesystem,
  RAID/complex-storage, encryption, and professional workflow breadth. Relift
  should not imitate their support lists without OS-produced conformance media.
- **Disk Drill:** live review and camera-fragment reconstruction are compelling.
  Relift should prioritize independent fragment benchmarks and review UX over
  another registry-count increase.
- **NIST/CFTT carving tests:** public reports show mixed fragmented/non-aligned
  results even for mature tools. Relift's benchmark roadmap now explicitly uses
  exact bytes, decodability, duplicates, unexpected outputs, and fragment ground
  truth rather than treating a signature match as success.

See [`COMPETITOR_MATRIX_2026.md`](COMPETITOR_MATRIX_2026.md) for the sourced
capability matrix and its evidence limitations.

## Verification performed

### Full automated suite

- `cargo fmt --all -- --check` — passed.
- `cargo clippy --workspace --all-targets --locked -- -D warnings` — passed.
- `cargo test --workspace --all-targets --locked` — **749 tests passed**:
  - 593 `relift-core`;
  - 83 CLI unit/contract/case/MCP;
  - 36 benchmark library/CLI;
  - 31 GUI backend; and
  - 6 testkit.
- 14 configured Criterion smoke cases completed.
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` — passed.
- GUI: **19 frontend tests**, Svelte diagnostics with zero errors/warnings, and
  production Vite build passed.
- `npm audit --audit-level=low` — zero reported vulnerabilities.
- `cargo deny check` — advisories, bans, licenses, and sources passed; transitive
  duplicate-version and unmatched-allowance warnings remain non-blocking.
- Python recovery-lab helpers: **20 tests passed**, plus byte-compilation.
- Release target checks: **6 passed**; signing/publication checks: **8 passed**.
- Workflow action pins, release metadata, documentation consistency, links,
  encoding, and whitespace checks passed.
- PowerShell structure validation (13 directories and 32 files) and the Git Bash
  structure script passed. The shell structure list now covers the imaging and
  rescue routes.

These results establish regression behavior on this Windows host, not recovery
accuracy across real media or other platforms.

### Authorized TESTS-volume evidence

A generated 16 KiB source was domain-rescued to the separate TESTS volume:

- 6,144 selected good bytes, 10,240 excluded/unknown bytes, zero bad bytes;
- partial status, as required;
- byte-exact match against an independently constructed expected output; and
- valid ddrescue map with 37.5% good and 62.5% unknown.

Relevant SHA-256 values:

- source: `4c58a94495e36f0e722ff754ae80da16d56f688873327a84c9a22d6c756ff931`
- output: `43b6e2542a157e3d18c5fc7be61b227dcadc17da55dac9356f719e03ae731cea`

On the explicitly authorized raw TESTS volume, `fs-check` validated the NTFS
primary boot sector and `$MFTMirr` record/fixups read-only. A Quick scan with its
session on that same volume was refused with exit 3 and created no session.
Direct `PhysicalDrive` access was denied by Windows before reading; no elevation
bypass or alternate disk was attempted.

### Independent fragment benchmark

Two runs of the byte-built fragment corpus (`--jobs 1` and `--jobs 2`) produced
identical deterministic manifests (SHA-256
`AF9EFB0CA949B618F5A4364AD7D3E3FD3AA9BC2858951E4D45B36F4D5B9553EE`) and
identical scores on 2026-12-16: 6 exact, 0 partial, 4 missed, 1 duplicate,
4 unexpected from 11 candidates over 9 cases and 10 expected files. After PNG
chunk-CRC-32 reassembly was added, the 2026-12-30 re-run kept that nine-case
manifest and scored 7 exact, 0 partial, 3 missed, 1 duplicate, 4 unexpected
from 12 candidates. After ZIP entry-CRC/central-directory reassembly was added
and a two-fragment ZIP case was added, the 2026-12-30 re-runs under `--jobs 1`
and `--jobs 2` produced a deterministic manifest (SHA-256
`089E6D95B672700C0FFF3D65198CFEDEB182BFDB9888151E89EE7DFBC665F6E8`) over 10
cases and 11 expected files, scoring 8 exact, 0 partial, 3 missed, 1 duplicate,
4 unexpected from 13 candidates. After Ogg page-CRC/serial-sequence reassembly
was added and a two-fragment Ogg case was added, the 2026-12-30 re-runs under
`--jobs 1` and `--jobs 2` produced a deterministic manifest (SHA-256
`50E146941896DA40E0AAD5625FE9D2FE7FE4B12834D9B876991F926F4C29A576`) over 11
cases and 12 expected files, scoring 9 exact, 0 partial, 3 missed, 1 duplicate,
4 unexpected from 14 candidates. After GZIP streaming-deflate/CRC-32/ISIZE
reassembly was added and a two-fragment gzip case was added, the 2026-12-30
re-runs under `--jobs 1` and `--jobs 2` produced a new deterministic manifest
(SHA-256 `924EC7E10AA6C73D78FC9FCFCE1C222E45975C9D27942BC76891B66E60669AE2`)
over 12 cases and 13 expected files, scoring 10 exact, 0 partial, 3 missed,
1 duplicate, 4 unexpected from 15 candidates. Contiguous and non-aligned
PNG/JPEG cases, the restart-sequenced JPEG, the sequential two-fragment PNG,
ZIP, Ogg, and gzip, and the duplicate-decoy first copy are byte-exact. The
missing-fragment case still fails, and the braided pair fails closed because
both candidate continuations form complete validator-approved chains. The JSON
report retains every output hash and source run; unexpected output was not
credited. This is a small synthetic corpus, not a recovery-rate estimate.

## Remaining high-priority work

1. **Publish current-revision comparative evidence.** Run complete OS-created
   matrices, RELIC and other legal public corpora, and NIST/CFTT-style fragment
   cases with durable raw JSON, precision/recall, duplicates, unexpected output,
   runtime, memory, and tool versions.
2. **Prove fragmented reconstruction per format.** Keep the conservative
   RST-JPEG, chunk-CRC PNG, entry-CRC/central-directory ZIP,
   page-CRC/serial-sequence Ogg, and streaming-deflate/CRC-32/ISIZE gzip paths;
   the independent corpus covers contiguous, non-aligned, sequential, braided,
   missing, and duplicate cases. Add more formats, nested and interleaved
   layouts, and larger OS-created images before generalizing.
3. **Earn filesystem support.** APFS/HFS+/XFS/Btrfs and other quarantined parsers
   need independently produced real-format images, extent/path tests, sparse and
   compressed cases, and exact-byte recovery before re-enabling.
4. **Finish damaged-media acquisition.** Native CLI rescue now exposes
   reverse-phase traversal, slow-read deferral, and bad-range abort limits with
   a resumable checkpoint. Remaining: complete metadata-first plans beyond
   NTFS, crash-safe read-once caching, visual map coverage, interruptible
   slow-zone I/O, and real ddrescue interoperability/fault-injection comparisons.
5. **Redesign complex storage and encryption carefully.** RAID/LVM output stays
   disabled until mapping and composite identity are sound. Credentialed
   BitLocker/LUKS/FileVault support requires valid and invalid OS-produced key-
   metadata tests; no bypass or cracking belongs in the project.
6. **Complete product workflows.** Live scan review, localization/accessibility
   review, Windows results mounting, and GUI staged-rescue controls remain. The
   desktop results screen now exposes case-journal note/tag/review/export.
7. **Validate distribution and performance.** Sign/notarize real release outputs
   on runners with credentials, test clean install/uninstall, refresh verified
   screenshots, measure Deep-scan throughput/memory on large public images, and
   obtain package-manager acceptance rather than equating manifests with releases.

The project should be promoted as a free, offline-first, safety-focused recovery
engine with strong provenance and automation—not as a tool that guarantees
recovery or has already surpassed every mature specialist.
