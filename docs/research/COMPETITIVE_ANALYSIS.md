# Recovery software landscape and product implications

**Reviewed:** 2026-11-28; feature-gap pass extended 2026-12-27
**Scope:** Representative primary-source desk research. This is not an
exhaustive market census, a test of competing products, or a head-to-head
recovery benchmark. Feature summaries reflect vendor/project documentation
linked below and may change. No shared real-media corpus was used.

## 2026-12-27 feature-gap pass: competitor techniques mapped to Relift

Primary-source review of DMDE's virtual-file-system reconstruction and Full
Scan manuals, R-Studio's IntelligentScan/Extra Found documentation, and
ext4magic/extundelete time-option documentation produced this mapping of
distinctive competitor techniques to Relift's status:

| Competitor technique | Source | Relift status after this pass |
|---|---|---|
| **Extra Found Files**: recover FILE records that survive outside the recognized MFT (moved/extended/overwritten tables), validated structurally, deduplicated, placed in a separate result class | R-Studio "Extra Found Files" recovery option; DMDE "Include Extra Found (NTFS)" reconstruction option | **Implemented** as opt-in `relift scan --ntfs-extra-found` (config `scan.ntfs_extra_found`, MCP `relift_scan.ntfs_extra_found`): volume-wide streamed search, live-$MFT/$MFTMirr/metadata-record exclusion, strict fixup+attribute+$FILE_NAME revalidation, (name, sequence, size) dedup, `partial` confidence, `mft-extra:<offset>` record ids. Unit-tested on the synthetic fixture; no real moved/extended-MFT corpus yet |
| **Virtual file system reconstruction**: rebuild directory structure from found MFT/INDX records with More/Less result tiers, INDX merging with timestamp checks, journal ($LogFile) processing | DMDE reconstruction manual | Partial: Relift resolves parent paths from the full MFT record map and recovers $I30 index slack, but has no tiered reconstruction control and does not process $LogFile (reported unsupported) |
| **FAT table selection/testing** (FAT1 vs FAT2 vs both, bad-sector avoidance) | DMDE FAT tables options | **Implemented (opt-in), 2026-12-27.** `--fat-table fat1\|fat2\|both` (default `both`) selects the allocation-table copy chain recovery may use; the scan also warns whenever FAT1 and FAT2 disagree, since a healthy volume writes both identically. Relift reads FAT2 as fallback evidence and ORs both copies for the bitmap, as before. Bad-sector-aware table testing remains open |
| **Shifted MFT records** (records found at non-standard offsets during Full Scan) | DMDE "Include Shifted (NTFS)" | Partial: the extra-found pass now recovers records outside the live table regardless of offset, which covers the shifted-record case for emission, without DMDE's probabilistic assignment |
| **Journal time windows** (`-a`/`-b` after/before epoch seconds, `-t` transaction numbers, default 24 h window) for selecting which journaled inode copies to use | ext4magic time options; extundelete `--after`/`--before` | **Implemented (opt-in), 2026-12-27.** `--journal-after`/`--journal-before` (epoch seconds) reject copies whose inode ctime is after the upper bound and stop the newest-first search at a journaled deletion older than the lower bound — ext4magic's c_time > BEFORE and d_time < AFTER rules. No default window (Relift never changes historical behaviour silently); directory-name recovery is not time-filtered (transactions carry no timestamps); `-t` transaction selection and full journal replay remain open |
| **Multi-stage magic recovery** for whole-filesystem deletion (MAGIC-1/MAGIC-2 classes from block-bitmap and lost-in-journal analysis) | ext4magic `-M`/`-m` | Not implemented; tracked as ext journal replay work |
| **Probabilistic record-type assignment across partition versions** (IntelligentScan) | R-Studio drive scan | Deliberately not copied: Relift emits only structurally validated records and refuses probabilistic filesystem claims. The extra-found pass adopts the technique's *result* (orphan record emission) without its probability model |

Remaining gaps this pass did not close (all previously tracked): $LogFile
processing, FAT table selection UI, ext4magic transaction-number selection
(`-t`) and full journal replay, real-media validation corpora, and the
quarantined secondary parsers. The journal time-window gap was closed
afterward (see the row above).

## Recovery products

| Product | Availability and workflow | Documented strengths | Practical lesson for Relift |
|---|---|---|---|
| [TestDisk / PhotoRec](https://www.cgsecurity.org/testdisk_doc/presentation.html) | Free, open source, Windows/macOS/Linux; separate partition-repair and file-carving tools | PhotoRec supports selecting formats, resuming recovery, and warns that fragmented files may be incomplete. It can recover content without original names or directory structure. | Keep name/path recovery and carving distinct. Preserve resume and format selection, but gate emitted candidates on structural validators and disclose fragmentation limits. |
| [RecovMe](https://github.com/trevnedai/recovme) | Free, GPL-3.0 project with GUI and CLI workflows around established recovery utilities | Combines a metadata-oriented quick path with a deeper carving workflow and additional device-specific workflows. | A clear sequence across existing tools can reduce user effort. Do not bundle or call external engines until license, provenance, platform, and source-safety boundaries are reviewed. |
| [Windows File Recovery](https://support.microsoft.com/en-us/windows/experience/backup-recovery/windows-file-recovery) | Free Microsoft Store command-line app for Windows 10/11; source and destination drives must differ | Provides Regular and Extensive modes with path/name filters; non-NTFS filesystems require Extensive mode. | Short source-to-destination commands and named modes are easy to explain. Relift can make safety and scan choices more legible while keeping a cross-platform CLI. |
| [Recuva](https://www.ccleaner.com/recuva/download) | Windows GUI; free and paid editions are listed for home use | Offers a focused consumer recovery workflow; vendor feature table lists virtual hard-drive support and automatic updates in paid editions. | Make scan state and recoverability understandable to non-specialists. Keep Relift local and avoid implying a scan result guarantees intact file contents. |
| [DMDE](https://dmde.com/manual/editions.html) | Windows, macOS, Linux, and DOS product; free edition with limits and paid licenses | The free edition includes basic features and allows up to 4,000 files per recovery operation from the active panel. Paid editions add, among other things, nested-directory restoration and resumable multi-pass disk copying. | State edition limits plainly and make large result sets manageable. Separate disk acquisition features from deleted-file recovery. |
| [R-Studio](https://www.r-studio.com/Unformat_Help/r-studiofeat.html?nav=index) | Commercial recovery products for Windows, macOS, and Linux, plus a service-oriented edition | Its feature documentation covers advanced filesystem recovery, RAID, network recovery, disk images, and bad-sector controls. | Professional workflows have substantial breadth. Relift should prioritize tested use cases and honest support boundaries instead of copying a long feature checklist. |

## Evidence-based capability comparison

`Documented` means the linked primary source describes the capability; it does
not mean that Relift independently validated the competitor. `Partial` means
the feature is present with a stated limit. `Not a focus / not established`
avoids inferring absence from a feature page that does not discuss it.

| Product | Cost and platforms | Metadata and original paths | Signature carving | Imaging / failing-media workflow | Comparative quality evidence |
|---|---|---|---|---|---|
| **Relift** | Free, GPL-3.0-or-later; Windows, macOS, Linux releases | Partial: deterministic fixtures for FAT, exFAT, NTFS, ext2/3/4 and HFS+ catalog slack; experimental APFS/XFS partial recovery; Btrfs tree-layout parser fixtures without extent mapping | Validator-gated candidates; 480 registry identifiers, including marker-only entries | Partial: raw imaging, durable prefix resume, bounded retries, retry passes, ddrescue mapfile import/export, and a copy → trim → sweep → scrape → retry rescue state machine | Deterministic fixtures plus a 12-case OS-created loopback run at code revision `7dd08ca`; no physical-media accuracy study; GUI uses bounded candidate pages; a local 500k-row backend query measured 585 ms, while full GUI response and memory remain unmeasured |
| **TestDisk / PhotoRec** | Free, open source; Windows, macOS, Linux | TestDisk supports filesystem-oriented undelete/copy workflows. PhotoRec carving does not preserve original filenames or directory structure. | PhotoRec documents more than 480 extensions across about 300 file families, format selection, and resume | Not the primary bad-media imaging workflow | Long-established upstream project; not run against Relift's fixtures |
| **RecovMe** | Free, GPL-3.0 project; GUI and CLI | Quick metadata-oriented workflow through established tools | Deep workflow coordinates PhotoRec | Adds other device-specific workflows; not compared as an imager | No shared corpus or independent run in this review |
| **Windows File Recovery** | Free Microsoft Store app; Windows 10/11 CLI | Regular/Extensive modes with path/name filters; non-NTFS requires Extensive | Extensive mode is documented for broader recovery; no validator comparison performed | Not a disk-imaging tool | No shared corpus or independent run in this review |
| **Recuva** | Free home-use edition and paid tiers; Windows | Consumer deleted-file recovery workflow | Vendor page lists advanced file recovery; no validator coverage comparison performed | Vendor lists virtual hard-drive support in paid tiers; not an acquisition comparison | No shared corpus or independent run in this review |
| **DMDE** | Free edition with limits; paid licenses; Windows, macOS, Linux, DOS | Filesystem-oriented recovery; free edition permits up to 4,000 files per recovery operation from the active panel | Not rated from the reviewed edition page | Paid Professional features include logs, resumable disk copying, and multiple passes | No shared corpus or independent run in this review |
| **R-Studio** | Commercial products; Windows, macOS, Linux | Broad professional recovery feature set | Not rated from the reviewed feature page | Vendor documentation includes disk images and bad-sector controls | No shared corpus or independent run in this review |

### Assessment method and limits

The comparison prioritizes user-visible capabilities that can be supported by
official project/vendor documentation. It does not assign a weighted numeric
score: recovery accuracy, real-world reliability, performance, accessibility,
security practice, and install quality were not measured under common
conditions. Scoring those dimensions from feature pages or source inspection
alone would create false precision. A future score should follow a published
corpus, test protocol, hardware profile, clean-install matrix, and security
review shared across the compared products.

Evidence-backed Relift strengths are its free GPL license, local/offline
workflow, explicit read-only source abstraction, raw-device destination
checks, output verification, and tests that compare synthetic recovered bytes
with fixture ground truth. Limits are material: no real-media accuracy data,
image-file output separation has only synthetic and local-host coverage, only
partial filesystem and format validation, and incomplete bad-sector imaging. A local generated-candidate
benchmark measured backend query time; full GUI responsiveness and process
memory at large session sizes remain unmeasured.
Established alternatives remain stronger in mature partition workflows,
carving breadth, professional filesystem/RAID recovery, and recovery from
failing media. Relift's full-screen response time and memory use at large
session sizes are not measured. No overall superiority claim is supported.

## Lessons adopted, deferred, and rejected

- **Retained and reinforced:** Keep the quick metadata path and deeper carving
  path easy to select; report resume boundaries; keep original filesystem names
  distinct from carved output; expose confidence and validator evidence. These
  capabilities already exist in Relift and this research supports preserving
  them while documenting their limits.
- **Retained as a safety boundary:** TestDisk's partition repair and commercial
  tools' repair-oriented features are outside Relift's source-read-only model.
  Do not add in-place filesystem or partition repair.
- **Deferred:** Do not bundle PhotoRec, The Sleuth Kit, or another external
  engine until license compatibility, binary provenance, dependency updates,
  output attribution, and read-only behavior are reviewed. RecovMe is useful as
  a workflow example, but its orchestration does not by itself justify adding
  more runtime engines.
- **Rejected:** Do not turn the 480 registered identifiers into a headline
  claim of 480 equally supported formats, or score Relift above competitors
  using undocumented feature counts. Current validator coverage and fixture
  evidence vary materially.
- **Deferred until evidence exists:** Do not publish speed or accuracy
  superiority claims without running all tools on the same legal corpus and
  disclosed hardware.

## Prioritized product work

| Priority | Improvement | Acceptance evidence |
|---|---|---|
| P1 | Validate large-session GUI responsiveness and memory | Backend pagination and global selection correctness are covered on generated 500,000-row data; local query timing is recorded. Measure full Tauri response time, process RSS, and manual-exception memory before making a GUI scale claim |
| P1 | Align release and package metadata; exercise clean install/uninstall | Versioned source and manifests match an actual release; clean install evidence per claimed OS; signatures/provenance where available |
| P1 | Build a redistributable real-media validation corpus | Published ground truth, provenance, hashes, false-positive and byte-accuracy results |
| P2 | Validate ddrescue mapfile compatibility and the full trim/scrape state machine against real ddrescue maps; implementation, retries, retry passes, mapfile export, and fault-injection tests exist | Compatibility tests against ddrescue maps; no source writes |
| P2 | Expand metadata recovery through native parsers or reviewed adapters | License/supply-chain review and fixture coverage before a filesystem is described as supported |

The image-file output-volume check is implemented in the current working tree.
Cross-platform runtime validation and real-media validation remain open.

PhotoRec's official documentation lists more than 480 extensions across about
300 file families. This is a project-published coverage figure, not an
independent quality measure. DMDE's recovery limit is stated in its own edition
documentation. Recuva's edition and feature details come from its vendor page.
No speed, accuracy, or safety ranking is implied by this table.

## Adjacent tools and capabilities

| Project | Role | Relevant capability | Integration consideration |
|---|---|---|---|
| [GNU ddrescue](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html) | Disk acquisition, not deleted-file recovery | Persistent mapfile, resumable copying, bad-area handling, and selective retries/passes | Relift imaging checkpoints a durable prefix, retries unreadable sectors, runs bounded retry passes, imports/exports a ddrescue-compatible mapfile, and runs a copy → trim → sweep → scrape → retry state machine. Cross-tool mapfile compatibility still needs validation against real ddrescue maps. |
| [The Sleuth Kit](https://github.com/sleuthkit/sleuthkit) | Forensic filesystem analysis library and command-line tools | Mature filesystem analysis used by other forensic workflows | Review licenses component by component, along with binary provenance, result attribution, packaging, and read-only guarantees before any adapter. |
| [Foremost](https://github.com/korczis/foremost) | Configurable command-line file carving | Header/footer signature rules and configurable formats | A signature match alone is weak evidence. Preserve Relift's validator requirement and distinguish confidence levels. |

## Relift's current position

- Rust workspace with one shared recovery core, CLI, Tauri/Svelte desktop app,
  synthetic fixture toolkit, and benchmark crate.
- Source reads are exposed through a read-only abstraction. Raw-device recovery
  destinations are checked against physical-device identity and fail closed
  when separation cannot be established. For image files, the current code
  checks that output uses a different storage volume from the source image and
  fails closed when volume identity is unavailable. It does not establish
  whether separate volumes share one physical disk.
- Metadata recovery has deterministic end-to-end fixture coverage for FAT,
  exFAT, NTFS, ext2/3/4, and HFS+ catalog slack. Btrfs has synthetic tree-layout
  parser fixtures but no extent/chunk mapping, so non-empty content is not
  recoverable. APFS/XFS have experimental parser-tested partial deleted-file
  recovery. No real-volume recovery is established.
- The carver registry has 480 format identifiers. This includes marker-only
  entries; it is not a count of mature or independently tested formats.
  Candidates are emitted only where a format validator accepts them.
- Scan sessions resume at volume checkpoints. Imaging resumes from checksummed
  prefix checkpoints. A checkpointed prefix is reread and compared on resume.
  Bad-sector retries, bounded retry passes, mapfile import/export, and the
  copy → trim → sweep → scrape → retry state machine are implemented.
- Recovery verifies output bytes by default. `relift verify` independently
  streams SHA-256 checks and confines paths to the session's recorded output.
- Scanning accepts raw images, raw devices, E01/S01, VHD/VHDX, VMDK,
  QCOW/QCOW2, VDI, AFF4, DMG/UDIF, and Parallels HDD/HDS. Ex01/L01 still require
  conversion to raw.

See the [support matrix](../src/support-matrix.md),
[verification record](../src/VERIFICATION.md), and
[claims ledger](../src/claims-ledger.md) for evidence and limits.

## Highest-value product lessons

1. **Prioritize trustworthy outcomes.** Grow format coverage only with
   validators, malformed-input tests, and fixtures with known expected bytes.
2. **Improve acquisition resilience.** Validate the implemented ddrescue
   mapfile import/export and copy → trim → sweep → scrape → retry state machine
   against real ddrescue maps before claiming parity with ddrescue-style rescue
   workflows.
3. **Make large scans usable.** Add bounded-memory candidate pagination and
   preserve global filtering/sorting semantics across pages.
4. **Build a legal real-media corpus.** Record source provenance, filesystem,
   deletion method, expected names/bytes, and hashes; publish false-positive,
   byte-accuracy, and metadata-recovery results.
5. **Close the image-output safety gap.** Prove image scan session/output
   separation across supported operating systems, or fail closed when the
   physical backing cannot be established.
6. **Review integrations deliberately.** Prototype external filesystem engines
   only after licensing, supply-chain provenance, and read-only behavior are
   demonstrated.

These are roadmap recommendations. No integration or comparative performance
result is claimed here.

## Sources

- [PhotoRec user manual](https://www.cgsecurity.org/testdisk_doc/photorec.html)
- [TestDisk/PhotoRec presentation](https://www.cgsecurity.org/testdisk_doc/presentation.html)
- [RecovMe repository](https://github.com/trevnedai/recovme)
- [Microsoft Windows File Recovery documentation](https://support.microsoft.com/en-us/windows/experience/backup-recovery/windows-file-recovery)
- [Recuva download and edition information](https://www.ccleaner.com/recuva/download)
- [DMDE edition limits](https://dmde.com/manual/editions.html)
- [DMDE virtual file system reconstruction manual](https://dmde.com/manual/reconstruction.html)
- [DMDE 4.4 manual (Full Scan)](https://dmde.com/docs/dmde-4-4-4-manual.pdf)
- [R-Studio feature documentation](https://www.r-studio.com/Unformat_Help/r-studiofeat.html?nav=index)
- [R-Studio Recovery Manual (IntelligentScan, Extra Found Files)](https://www.r-studio.com/downloads/Recovery_Manual.pdf)
- [R-Studio file recovery basics](https://www.r-studio.com/file-recovery-basics.html)
- [ext4magic time options](https://ext4magic.sourceforge.net/time-options_en.html)
- [ext4magic manpage](https://ext4magic.sourceforge.net/manpage_en.html)
- [extundelete options](https://extundelete.sourceforge.net/options.html)
- [GNU ddrescue manual](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [The Sleuth Kit repository](https://github.com/sleuthkit/sleuthkit)
- [Foremost repository](https://github.com/korczis/foremost)
