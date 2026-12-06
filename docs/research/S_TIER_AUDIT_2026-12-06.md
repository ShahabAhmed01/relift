# Relift deep audit and evidence-first execution roadmap

**Reviewed:** 2026-12-06
**Scope:** Source architecture, safety and recovery workflows, synthetic benchmark,
GUI/CLI/MCP surfaces, release gates, and representative primary-source competitor
research. This is not an exhaustive census of every recovery utility, a shared
corpus head-to-head, or a claim that Relift is superior to another product.

## 1. Executive assessment

Relift already has an unusually broad foundation: read-only source abstractions,
destination confinement, metadata recovery, validator-gated carving, damaged-media
imaging, sessions, RAID/LVM readers, forensic triage, CLI/JSON, desktop GUI,
loopback HTTP, and MCP automation. Its most defensible differentiators are not the
number of registered signatures or filesystem names. They are:

1. **Safety is part of the architecture.** Evidence reads use `ReadOnlySource`;
   writes use confined destination handles and collision-safe creation.
2. **Recovery evidence is inspectable.** Candidates retain extents, provenance,
   confidence, validation notes, and source identity rather than a bare success
   flag.
3. **The complete workflow is local and scriptable.** JSON/JSONL sessions,
   resumable scans and imaging, CLI JSON, MCP, DFXML, and offline report formats
   are useful to both individuals and investigators.
4. **Regression evidence is reproducible.** The workspace suite and benchmark
   generator compare recovered bytes with independent ground truth instead of
   trusting the tool's own success labels.
5. **Limitations are public.** Synthetic-only recovery evidence, unsigned release
   assets, partial parser depth, and missing real-media benchmarks are disclosed.

The project should therefore aim to become the **most trustworthy free recovery
workflow**, not to claim an unmeasured “S-tier” ranking. The remaining dominant
risk is depth and independent evidence: many experimental parsers exist, but no
representative real-media corpus, cross-tool study, or physical-device validation
has been published.

## 2. Architecture audit

### Core flow

- `source.rs` and `virtual_disk.rs` expose bounded positional reads and sampled
  source identity. Raw devices additionally require stable OS identity.
- `partitions.rs`, `fs/`, and `carve.rs` turn metadata and validated signature
  hits into structured `Candidate` records.
- `session.rs` streams JSONL candidates and advances volume checkpoints only
  after candidate data is durable. Listing/recovery paths can stream records;
  some older CLI convenience paths still materialize all candidates.
- `recover.rs`, `imaging.rs`, `rescue.rs`, and `safety.rs` handle writes. Output
  paths are sanitized and confined, source/output aliases are checked, and
  recovery hashes are read back when verification is enabled.
- `relift-cli` provides the broadest interface. The Tauri GUI uses the same core;
  MCP and loopback HTTP provide automation and local integration.
- `relift-testkit` builds deterministic images. `relift-benchmark` adds labeled
  scenarios and strict exact/partial/unusable scoring. The Linux recovery lab can
  create OS-driver-produced loopback images, but a successful full lab run is not
  yet published evidence.

### Confirmed strengths

- Crash-safe session headers and volume-level resume; source mismatch refusal.
- Safe output creation and no-follow directory traversal.
- Streaming candidate pages with bounded heaps and global selection rules.
- A single Aho-Corasick signature sweep with shared-signature disambiguation.
- Original-name recovery is kept distinct from carving and metadata-only results.
- CLI/MCP write gates and GUI raw-device confirmation.
- No telemetry, accounts, cloud dependency, or automatic network recovery path.

### Areas that need continued scrutiny

- Experimental filesystem parsers must not be treated as equally mature. APFS,
  XFS, Btrfs, ZFS, ReFS, F2FS, ReiserFS, ISO, and UDF need OS-created and public
  corpus validation before broad recovery claims.
- Carving remains weakest for fragmented content. Signature count does not solve
  interleaved extents, missing footers, or alternative reconstruction ambiguity.
- Full GUI runtime, accessibility, process RSS, and very large-session behavior
  need measurement; backend pagination benchmarks are not whole-app evidence.
- Release assets remain unsigned/not notarized, and package-manager acceptance
  and clean-install testing are incomplete.
- Physical-device behavior, power loss, failing-media timing, TRIM, and real
  fragmentation remain outside current validation.

## 3. Primary-source competitor findings

| Project | Documented strength | Appropriate Relift response |
|---|---|---|
| [TestDisk / PhotoRec](https://www.cgsecurity.org/testdisk_doc/photorec.html) | Mature cross-platform recovery; 480+ extensions across ~300 families; unallocated mode, resumable recovery, structural/paranoid options, fragmented-JPEG work, and extensive field use | Preserve validators and original-name separation. Compare on the same legal corpus. Use the optional external-engine adapter as a fallback, not as a claim of native parity. |
| [GNU ddrescue](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html) | Persistent mapfiles and mature bad-area algorithms with selective passes and operational modes | Differential-test real mapfiles and resume in both directions. Do not call the state machine parity until interoperability and failing-media behavior are measured. |
| [The Sleuth Kit / Autopsy](https://sleuthkit.org/autopsy/features.php) | Mature filesystem analysis, case-based ingest, hash sets, tags/comments, timelines, reporting, and many OS artifacts | Keep native recovery focused. Add case notes/tags and interoperable evidence exports before duplicating the entire Autopsy platform. |
| [Scalpel 3](https://github.com/nolaforensix/scalpel3-release) | Evidence-aware fragmented reassembly, block maps, checkpoints, fragmentator ground truth, DFRWS workflows, and block-validation architecture | Highest-value long-term carving lesson. Design a fragment graph with block evidence, non-overlap, alternative layouts, and independent fixtures. Consider a reviewed adapter or port only with notices and regression evidence. |
| [Foremost / Scalpel 2](https://github.com/sleuthkit/scalpel) | Configurable header/footer carving and asynchronous matching; upstream itself warns about false positives | Relift already imports Foremost-style databases. Keep structural validation mandatory; do not regress to magic-only output. |
| [bulk_extractor](https://github.com/simsong/bulk_extractor) | Scanner framework, feature files, histograms, decoders, Windows/network/image scanners, and wordlists | Expand artifact interoperability and safe declarative scanners. Native executable plugins would require a new trust and sandbox model. |
| [GHOST RECOVER](https://github.com/nkbeast/ghost-recover) | Broad Linux recovery claims, low-RAM design, OS-created fixture strategy, web previews, RAID, and repair workflows | Adopt the testing discipline and memory measurements, not unverified superiority claims. Relift must retain its no-in-place-repair boundary. |
| [Digler](https://github.com/ostafen/digler) | DFXML-driven post-scan recovery, plugins, and read-only FUSE mounting of scan results | A read-only recovered-candidate mount is a useful future interface after confinement and cross-platform design are proven. |
| [Reclaim](https://github.com/sudo-py-dev/reclaim) | MIT Rust desktop app; 7 languages and Hebrew RTL, keyboard/reduced-motion support, portable packages, health/sector diagnostics, and update workflow | Prioritize localization, RTL, keyboard accessibility, and portable release testing. Relift can remain offline-by-default rather than copying automatic updates. |
| [R-Studio](https://www.r-studio.com/Unformat_Help/r-studiofeat.html?nav=index) | Recovery chances, editable recovery lists, regions, advanced RAID/encryption/filesystem support, network recovery, and professional previews | Recovery-list export/import is now implemented with revalidation. Recovery chances need evidence, not arbitrary percentages. Advanced storage support requires valid fixtures. |
| [DMDE](https://dmde.com/manual/datarecovery.html) | Detailed recovery reports and hashes, cluster maps, volume versions, technical disk workflows | Strengthen per-file provenance, bad-sector presentation, and forensic report review. Keep disk editing outside the evidence source. |
| [UFS Explorer](https://www.ufsexplorer.com/ufs-explorer-raid-recovery) | Broad RAID/NAS, filesystem, virtual storage, and credential-based encryption support | Prioritize md geometry validation, degraded arrays, Btrfs extents, and credential-based unlock only with OS-produced valid/invalid fixtures. |
| [Disk Drill](https://www.cleverfiles.com/data-recovery-software.html) | Polished previews, recovery-chance workflow, byte-to-byte backup, SMART, and camera-fragment recovery | Add accessible previews and health context where the OS exposes them honestly. Fragmented camera/video recovery needs a dedicated evidence engine. |
| [extundelete](https://extundelete.sourceforge.net/) / [ext4magic](http://ext4magic.sourceforge.net/ext4magic_en.html) | JBD2 journal inode and directory history, time-window selection, owner/mode/timestamp restoration, and disaster analysis | Extend Relift's current older-inode recovery to journal directory copies and time-window reconstruction with real ext3/ext4 driver fixtures. |
| [RecovMe](https://github.com/trevnedai/recovme) | Guided orchestration of established recovery utilities | Relift's optional engines should remain provenance- and safety-gated; external-tool availability is not native support. |

### Features intentionally not copied blindly

- In-place partition/filesystem repair and disk editors. Relift's evidence model is
  read-only; read-only repair plans are acceptable, source writes are not.
- Password cracking, encryption bypass, or accepting credentials without complete
  key-metadata validation.
- Magic-only candidate emission or treating registry size as recovery accuracy.
- Native plugin DLLs or remote recovery without an explicit threat model,
  authentication, transport security, and sandboxing.
- Telemetry, accounts, paid feature gates, or unsupported “best tool” rankings.

## 4. Improvements completed in this audit cycle

### Boot-sector correctness and GUI safety

`fs-check` now validates FAT32 primary/backup FSInfo lead, structure, and trail
signatures, honors `BPB_BkBootSec`, validates exFAT main/backup 12-sector
boot-region checksums, resolves NTFS `$MFTMirr` with actual cluster geometry,
and checks its update-sequence fixup. Volume bounds and filesystem reporting are
validated. The GUI now sends the correct command envelope, enforces raw-device
confirmation for boot checks and imaging, and rejects malformed or ambiguous
volume ranges instead of silently using zero.

### GUI continuity and reporting

Cancelled, failed, or crashed scans can resume through the same durable volume
checkpoint as the CLI. The results screen exports JSON, CSV, HTML, and DFXML via
the existing streaming, destination-validated report engine.

### Revalidating recovery lists

`relift list --selection-out FILE` exports every candidate matching active
filters. `relift recover --selection-file FILE` imports the selection with a
64 MiB input cap and checks schema, session ID, source identity, duplicate IDs,
candidate existence, and per-file metadata. This implements the useful part of
R-Studio's editable recovery-list workflow without allowing a stale JSON file to
choose unrelated source bytes. Report and list safety resolution now also uses
the container-aware source opener, with a fixed-VHD regression proving that the
decoded media identity is preserved. The GUI also exports the current global/
manual selection and imports it as explicit IDs after revalidation.

### Verification performed

- Full workspace suite, Clippy with warnings denied, formatting, Svelte checks,
  and production frontend build were run locally.
- Fresh FAT32 and exFAT corpus images passed actual CLI boot-region checks;
  deliberately corrupted structures were rejected in regression tests.
- A nine-image, 33-record byte-built benchmark recorded 30 exact SHA-256
  recoveries, one partial, one metadata-only record, and one deliberately
  unusable output, with zero false positives in that small run. These numbers
  describe only that synthetic run, not real-media accuracy.

## 5. Prioritized execution roadmap

### P0 — Independent correctness evidence

1. **Publish a successful OS-created loopback lab report.** Run the existing Linux
   lab for FAT32/exFAT/NTFS/ext4 with known original hashes, real deletion,
   quick-format, overwrite, and verified multi-run fragmentation. Preserve raw
   commands, tool versions, image hashes, and unexpected outputs.
2. **Build a legal public-corpus harness.** Use CFReDS, DFRWS, and Digital Corpora
   only after documenting redistribution and ground-truth provenance. Score
   Relift, PhotoRec, and TSK under the same strict exact/partial/unusable rules.
3. **Differential-test imaging.** Compare real ddrescue maps and resumed outputs
   in both directions with injected read failures. Record behavior that differs
   intentionally instead of calling it a bug or parity.
4. **Audit every experimental parser against OS-created images.** Start with
   APFS and XFS content extents and Btrfs extent/chunk mapping. Unsupported
   features must produce explicit metadata-only or partial results, never
   apparently valid wrong bytes.
5. **Sustain parser fuzzing.** Keep minimized crash/hang corpora and add
   differential fixtures for integer overflow, decompression bombs, cyclic
   metadata, and oversized allocations.

### P1 — Recovery depth that matters

1. **Fragment reconstruction framework.** Model physical blocks, candidate
   extents, coverage, confidence, and alternative layouts. Start with JPEG and
   one container family; require known-fragment ground truth and non-overlap.
   Scalpel 3's architecture and fragmentator are appropriate references.
2. **ext3/ext4 journal history.** Add directory-block history and deletion-time
   windows to current JBD2 inode recovery, validated against ext4magic and
   extundelete fixtures without claiming their maturity.
3. **Btrfs content mapping and APFS snapshots.** Implement extent/chunk mapping
   and snapshot-aware source selection only with independent fixtures. Add
   credential-based encryption only after valid and invalid OS-produced key
   metadata tests pass.
4. **RAID geometry validation.** Exercise degraded/missing-member cases and
   ambiguous blind-geometry results. Report alternatives instead of selecting a
   guess. NAS/vendor RAID and encryption remain later specialist milestones.
5. **Candidate recoverability from content.** Use bounded decode/read tests and
   overwrite evidence to improve confidence. Do not convert heuristic labels
   into fabricated probabilities.

### P1 — Usability and adoption

1. Localization infrastructure, initial English plus one RTL locale, keyboard
   navigation, visible focus, screen-reader labels, reduced motion, and automated
   accessibility checks. Reclaim is a useful reference for scope.
2. GUI imaging/rescue wizard with dry-run destination checks, mapfile visibility,
   cancellation, and resume. The core already exists; expose it without hiding
   risk behind a one-click button.
3. Case notes, candidate tags/comments, recovery-list export/import in the GUI,
   and reviewable chain-of-evidence report bundles.
4. Full-app performance/RSS measurements and a session index if profiling shows
   repeated JSONL scans are the bottleneck. Do not add a database prematurely.
5. Optional read-only mount of recovered candidates after a dedicated path,
   handle-lifetime, and platform security review.

### P2 — Trustworthy distribution

1. Reproducible release builds, SBOM/provenance, signing/notarization credentials,
   clean-install/uninstall tests, and portable packages.
2. Fix package-manager manifests from reviewer feedback; acceptance matters more
   than the number of manifest files in the repository.
3. Fresh verified screenshots, a synthetic walkthrough, public benchmark pages,
   and clear support/status badges generated from evidence rather than edited by
   hand.
4. A TUI only if user demand justifies another interface. It is lower value than
   independent recovery evidence and fragmented-file correctness.

## 6. Licensing and reuse policy

Relift is GPL-3.0-or-later. MIT/BSD/Apache-licensed ideas or code may be reusable
with their notices and license obligations. Scalpel 3 is GPL-3.0-only, which is
compatible with distribution of a combined GPLv3 work, but its C architecture,
runtime dependencies, validator maturity, and native-code trust boundary make a
wholesale drop-in undesirable. Any future copied or ported code must retain
copyright/license notices, document provenance, and include independent tests.
Proprietary product code must not be copied; only public behavior and documented
workflows should inform original implementations.

The code added in this audit cycle is original Rust against public format
specifications and existing Relift APIs; no third-party implementation was
embedded.

## 7. Meaningful success criteria

- Published OS-created and public-corpus raw results with independent rerun
  instructions.
- Exact byte recovery and false-positive behavior reported per filesystem,
  scenario, and tool; partial output never counted as exact.
- No source writes in before/after image hashes and no confined-output escapes in
  adversarial tests.
- Fragmented-file fixtures demonstrate correct reconstruction or explicit
  ambiguity, never silently scrambled output.
- Clean installations on documented platforms and accessible completion of the
  source → scan → preview → dry-run → recovery workflow.
- Community adoption follows trustworthy evidence and usability; star counts and
  dominance language are not engineering acceptance criteria.
