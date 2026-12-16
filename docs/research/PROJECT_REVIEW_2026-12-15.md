# Relift project and competitor review

**Reviewed:** 2026-12-15

**Repository revision at review start:** `343ea7a24771e15899e0493895d2429882cb8763` (`main`)

**Method:** repository inventory, workspace manifests, architecture/support/verification documents, core source and recovery paths, CLI/MCP/GUI boundaries, benchmark and test harnesses, CI/release workflows, plus current upstream project documentation and public GitHub repositories. Competitor binaries were not installed or run. This review is a product and engineering assessment, not a recovery-accuracy certification or an exhaustive audit of every format validator.

**Follow-up:** the deeper implementation hardening, additional competitor evidence, and final test/physical-safety results are recorded in [`HARDENING_2026-12-16.md`](HARDENING_2026-12-16.md).

## Executive assessment

Relift is already much broader than a basic undelete program. It combines
metadata recovery, validator-gated carving, disk imaging and resume, ddrescue
map handling, recovery planning and verification, reports, a desktop GUI, a
CLI, and an MCP interface. Optional adapters already let operators invoke
PhotoRec, The Sleuth Kit's `tsk_recover`, and GNU ddrescue while Relift checks
source and destination constraints. Several facilities that appear in
competitor feature lists are already present here: custom Foremost-style
signature databases, unallocated-space carving, candidate previews, session
resume, hash verification, artifact extraction, and map-aware recovery.

The limiting factor is evidence, not the size of the feature list. Strong
synthetic and OS-created results exist, and one physical NTFS USB SSD was tested
on 2026-12-11. That one run recovered all eight deleted metadata records and a
live control byte-exactly, while TRIM erased deleted content within seconds.
It does not establish a general recovery rate, damaged-drive behavior, or
cross-platform raw-device safety. Filesystem recovery maturity is also uneven;
FAT32, exFAT, NTFS, and ext4 have the strongest end-to-end fixture evidence,
while several other parsers remain quarantined.

No responsible project can prove that it is better than every recovery tool on
every device and failure mode. Relift can become a leading free tool by
publishing reproducible comparative evidence, improving damaged-media
prioritization, making safe workflows easier to follow, and broadening tested
filesystem and image-format coverage without weakening its evidence rules.

## Project map

The workspace contains six Rust packages:

| Package | Role | Review notes |
|---|---|---|
| `relift-core` | Read-only sources, filesystem/partition parsing, candidates, carving, sessions, recovery, imaging, safety, reports, and analysis modules | Main correctness and safety boundary. `ReadOnlySource` has no write operation; candidate confidence and completeness are represented separately. |
| `relift-cli` | Command-line interface, JSON contracts, TUI, HTTP/MCP-facing orchestration | Broadest command coverage. Session scan output streams to JSONL and resumes at volume checkpoints. |
| `relift-gui` | Tauri 2 / Svelte desktop application | Scan, review, previews/photo grid, reports, recovery and mapfile controls; imaging is still CLI-only. |
| `relift-testkit` | Deterministic synthetic images and validation helpers | Useful regression evidence, not a replacement for real filesystem images. |
| `relift-bench` | Criterion microbenchmarks | Measures selected operations; does not establish whole-drive throughput or recovery accuracy. |
| `relift-benchmark` | Ground-truth corpus and multi-tool accuracy harness | Scores exact, partial, metadata-only, and unusable outcomes. It explicitly rejects unsupported synthetic scenarios rather than relabeling unchanged data. |

The most important safety flow is coherent: source adapters expose reads only;
candidate extents retain offsets and provenance; recovery revalidates source
identity and destination separation; output is written under confined paths
and SHA-256 checked. MCP and GUI flows add explicit gates for raw-device and
write operations. The CLI `scan` command now also requires
`--allow-raw-device` for paths that Relift recognizes as raw devices.

The project also has a real release-engineering base: cross-platform CI,
dependency and license checks, bounded fuzz workflows, SBOM/provenance support,
checksums, and release packaging. The published v1.0.0 still has unsigned
assets and a packaged version mismatch, and no package-manager submission has
been accepted. Those are adoption barriers rather than recovery-engine gaps.

## What the comparison found

The useful comparison is by task. These tools are not all direct substitutes;
several are mature engines or forensic platforms that solve different parts of
the workflow.

| Project | Established strength | Relift status and useful next step |
|---|---|---|
| [TestDisk / PhotoRec](https://www.cgsecurity.org/testdisk_doc/) | Long field history, broad signature coverage, resume, user-selected formats, unallocated scans, and specialized JPEG recovery. PhotoRec can recover content without filesystem metadata, but carved names and paths are generally lost. | Relift already offers PhotoRec as an optional external engine and supports custom signatures. Keep native structural validation strict; benchmark both on the same licensed corpus and distinguish engine provenance in reports. |
| [The Sleuth Kit](https://github.com/sleuthkit/sleuthkit) and [Autopsy](https://github.com/sleuthkit/autopsy) | Composable forensic parsers and a mature case/ingest ecosystem with tagging, review, timelines, and reports. | Relift already wraps `tsk_recover` and includes timelines, hashes, artifacts, and reports. A persistent case model, notes/tags, and an append-only action log are meaningful workflow gaps if Relift expands beyond recovery. |
| [GNU ddrescue](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html) | Reference implementation for damaged-media acquisition: durable mapfiles, staged passes, resume, domain maps, and nuanced read controls. | Relift already images, resumes, retries, exchanges mapfiles, and performs a staged rescue. Finish metadata-first phases and differential-test real GNU mapfiles; do not claim equivalent behavior until failing-media and interoperability evidence exists. |
| [Scalpel 3](https://github.com/nolaforensix/scalpel3-release) | Parallel carving architecture with block maps, checkpoints, and general fragmented-file reconstruction experiments. | Relift's fragmented path is deliberately narrow: contiguous JPEG/MP4 plus RST-sequenced JPEG reconstruction, always downgraded to `likely`. Use Scalpel 3 and its fragment generator as differential references; build general stitching only with adversarial ground truth and false-positive scoring. |
| [bulk_extractor](https://github.com/simsong/bulk_extractor) | High-throughput forensic feature extraction, histograms, and recursive decoding. | Relift has artifact indicators, histograms, wordlists, and bounded container recursion. Compare output schemas and coverage; prioritize safe decoding/resource limits and import/export interoperability over simply adding more regexes. |
| [OpenRecover](https://github.com/Cukkoo12/OpenRecover) and [Open Recovr](https://github.com/jlerouge/open-recovr) | Newer consumer-focused projects emphasize a simple desktop workflow and accessible presentation, with recovery logic centered on NTFS metadata and/or PhotoRec. | Relift has more interfaces and a wider forensic workflow. The lesson is to shorten the path from device selection to preview and safe recovery, and to make status and confidence understandable without hiding limitations. Their README claims are self-published, not comparative test evidence. |
| [Reclaim](https://github.com/sudo-py-dev/reclaim) | Consumer-facing Rust GUI with cross-platform packaging and Hebrew/RTL support. | Relift has a larger existing GUI and backend. Localization, keyboard/screen-reader review, and clean install/uninstall evidence are practical adoption work. |
| [Taphonomy](https://github.com/fahadbilalsaleem/taphonomy) | Narrow FAT32 recovery with unusually explicit coverage accounting and decision records. | Relift has broader parsers and recovery paths. Continue making unsupported or skipped ranges visible in every result and report; no candidate count should imply complete source coverage. |

The comparison used repository and project documentation, not benchmark claims
from marketing pages. The independent information missing from all public
feature lists is a common, legally usable corpus run with identical scoring,
tool versions, and hardware.

## Ranked work

### P0 — Evidence that users can reproduce

1. **Maintain one public validation scorecard.** Record tool revision, operating
   system, source-image hash, target paths and hashes, exact/partial/metadata
   outcomes, duplicates, unexpected outputs, runtime, peak memory, and bytes
   read. Keep synthetic fixtures, OS-created images, public forensic images,
   and authorized physical-device work in separate result groups.
2. **Run the same legal corpus through Relift, PhotoRec, and TSK.** Use pinned
   tool versions and an independent generator such as
   [Woodblock](https://github.com/fkie-cad/woodblock) for fragmented and
   interleaved ground truth. Publish the runner and raw machine-readable
   results. A win on one metric must not hide lower precision or extra output.
3. **Expand physical validation safely.** Use disposable media and explicit
   operator approval. Cover healthy USB devices, read errors through a
   controlled fault-injection layer, and supported OSes. Never run failure
   testing on a user's evidence drive.

### P1 — Recover more when the drive is failing

4. **Complete phased priority imaging.** Extend candidate-based domain maps to
   explicit phases for partition/boot metadata, filesystem catalogs, directory
   metadata, selected files, then remaining ranges. Report unknown coverage and
   never silently treat unread bytes as zero. The current `rescue-domain`
   command is a useful foundation, not a complete metadata-first rescue plan.
5. **Add read-once acquisition caching only with crash-safe map/image commits.**
   Repeated scans should not reread a degrading source. Acceptance needs
   interruption tests proving that map state never claims bytes that were not
   durably written and verified.
6. **Develop general fragmented reconstruction behind an explicit mode.**
   Start with one format at a time and a block-ownership graph. Require bounded
   search, non-overlap, source-offset evidence, retained alternatives when
   ambiguous, and exactness tests against independently generated ground
   truth. Keep uncertain results partial or likely.

### P1 — Raise the confidence of filesystem and image support

7. Add independently produced conformance images for existing quarantined
   parsers before enabling them in normal scans. Prioritize APFS/HFS+ and the
   largest user populations; validate snapshots, sparse files, compression,
   and copy-on-write extent reuse separately.
8. Expand forensic container support through optional, version-pinned backends
   where practical. Keep each backend's unsupported variants visible and
   preserve its license notices. A reader's ability to decode an image does not
   prove that its filesystem recovery is correct.
9. Audit all 480 carve identifiers by status: marker-only, validator-backed,
   format-tested, and end-to-end-tested. Publish those counts separately and
   turn common formats with stub validators into focused contributions.

### P2 — Make adoption and contribution easier

10. Fix the published version/installer metadata mismatch, obtain signing and
    notarization credentials, and complete clean install/uninstall checks.
    Revisit Homebrew, Scoop, winget, Flathub, and Linux package submissions only
    with exact manifests and reviewer-requested evidence.
11. Improve first-run GUI guidance: stop using the source, image before deep
    scans on unstable media, explain TRIM, show why a result is likely/partial,
    and keep destination-device separation visible. Add localization and
    accessibility review.
12. Consider a case layer with append-only, hash-chained user actions, notes,
    tags, and export manifests if Relift's intended users need investigation
    management. Keep it separate from claims about certified chain of custody.

## Corrections made during this review

- Root and book introductions incorrectly said no physical drive had been
  tested. They now report the 2026-12-11 single-device SSD result and its TRIM
  outcome without treating it as a recovery-rate estimate.
- The support matrix said GUI mapfile selection was future work. The GUI has
  mapfile selection, strict skip behavior, and an opt-in partial mode; the
  matrix now reflects that implementation.
- Raw-device consent was inconsistent in CLI `scan` compared with GUI/MCP.
  CLI scans now require `--allow-raw-device` before Relift opens a recognized
  raw-device path. Image-file scans are unaffected.

These changes improve documentation accuracy and one safety boundary. They do
not increase the measured recovery rate, validate a new filesystem, or replace
the prioritized evidence work above.

## Verification performed for this review

After the CLI consent change and documentation updates, the Windows workspace
passed `cargo fmt --all` and `cargo test --workspace --all-targets --locked`.
The run covered 625 Rust unit/contract tests across the core, CLI, MCP, GUI,
testkit, and benchmark packages; all passed. Criterion's configured benchmark
smoke cases also completed. No physical device was opened during this run.
