# 2026 Data-Recovery Competitor Matrix

**Baseline reviewed:** 2026-12-04; Relift status corrected 2026-12-05; selected competitor releases and project documentation rechecked 2026-12-08.
**Scope:** Desk research on 20 open-source/free tools and 10 commercial products, plus the 2025–2026 Rust recovery cohort; one Relift Quick run against RELIC's public NTFS corpus is recorded in [`validation evidence`](../VALIDATION/README.md). This extends, and does not replace, [`COMPETITIVE_ANALYSIS.md`](COMPETITIVE_ANALYSIS.md) (reviewed 2026-11-28).
**Bottom line:** Relift has a credible safety-first, cross-platform core and an unusual automation surface. It does not have the filesystem breadth, encryption handling, field evidence, or consumer polish of the mature commercial suites. No overall winner is declared.

> **Later evidence update (2026-12-15):** After this matrix's 2026-12-08 baseline, one operator-authorized physical NTFS USB SSD lab was completed on 2026-12-11. It recovered 8/8 deleted metadata records and a live control byte-exactly; TRIM zeroed deleted content within 15 seconds. This single-device result does not change the matrix's comparative grades or establish a general recovery rate. See [`PROJECT_REVIEW_2026-12-15.md`](PROJECT_REVIEW_2026-12-15.md) and [`validation evidence`](../VALIDATION/README.md).

> **Feature follow-up (2026-12-23):** The baseline below predates `relift find`. The current worktree adds exact byte-sequence lookup for reference files up to 16 MiB in CLI and MCP. This is partial overlap with R-Studio/UFS Explorer known-content workflows; catalog-driven matching and damaged-copy search remain open. Automated verification is pending. See [`COMPETITOR_UPDATE_2026-12-21.md`](COMPETITOR_UPDATE_2026-12-21.md).

> **Feature follow-up (2026-12-26):** A deep competitor sweep (PhotoRec/TestDisk 7.2, R-Studio, UFS Explorer, DMDE, Autopsy, ddrescue, ext4magic/ext3grep/extundelete, bulk_extractor, scalpel, foremost, Magika, Unearth, xcarver, libvshadow) closed the ext3/ext4 journal gap: journaled directory blocks now restore deleted-file names and parent paths, and indirect-block-mapped (real ext3) journal inodes are supported. Windows-artifact scans now stream in bounded windows (no whole-image buffering). The USN `$J` record layout was verified against MS-FSCC. Fixture-tested only; no real-media validation. See [`COMPETITOR_UPDATE_2026-12-26.md`](COMPETITOR_UPDATE_2026-12-26.md).

## Method, evidence grades, and limits

This is primarily a documentation and source review, not a hands-on cross-tool bake-off. Relift alone was run on one public corpus image; no competing product was installed or run here. Vendor and project claims are reported as claims. Feature-page silence is **not** proof of absence; those cells say **not established**.

| Grade | Meaning |
|---|---|
| **A** | Source code and automated tests inspected (not executed); claims trace to code/tests. |
| **B** | Source or detailed project docs inspected; test coverage partial or not independently run. |
| **C** | Vendor documentation only; features documented, not independently verified. |
| **D** | Conflicting, stale, or insufficient sources; treat as unresolved. |

Conventions: **Yes** = documented and plausible from the reviewed source;
**Partial** = documented with a material limit; **?** = not established from the reviewed sources (not a "no"); **No** = the source explicitly says absent or the product is not that kind of tool. Versions, prices, and edition limits are as published on the review date and can change. "Commercial" means proprietary, closed-source software; it does not imply better quality.

### Relift baseline used for comparison

Relift is GPL-3.0-or-later, Rust 1.95+, with CLI, Tauri/Svelte GUI, local HTTP API, and a 22-tool stdio MCP server. Public claim boundary: 480 carve-registry identifiers (including marker-only entries), validator-gated emission, fixture-validated metadata recovery for FAT32, exFAT, NTFS, and ext4, with FAT12/16 and ext2/3 as shared-parser variants pending dedicated fixtures. HFS+, APFS, Btrfs, XFS, ZFS, F2FS, ReFS, ReiserFS, ISO 9660, and UDF are identified but quarantined from normal metadata recovery. Evidence includes deterministic fixtures, a 12-case OS-created loopback run, one public RELIC NTFS run, and one physical NTFS USB SSD lab with TRIM-limited deleted content; none is a general recovery-rate estimate. RAID/LVM output, credentialed decryption, and in-place repair are not supported [S31][S32][S33].

## Executive read

- **Mature narrow tools still set the reference points.** TestDisk/PhotoRec for partition repair plus carving, GNU ddrescue for failing-media acquisition, and The Sleuth Kit/Autopsy for forensic filesystem analysis are old, widely used, and documented in detail [S1][S5][S7][S8].
- **Commercial suites win on breadth, not transparency.** R-Studio and UFS Explorer document dozens of filesystems, RAID layouts, LVM/Storage Spaces, and credentialed encryption that no open-source tool here matches end-to-end [S36][S38].
- **The 2025–2026 open-source cohort is converging:** read-only engines, filesystem-aware undelete, signature carving, bad-sector imaging, and AI/MCP interfaces (Unearth, Relift). Reclaim, OpenRecover, and Unlost target narrower consumer niches [S25][S26][S29][S30].
- **Relift's defensible differentiators are safety, validator evidence, rescue workflow, and automation** — not format count, real-world accuracy, or commercial-grade RAID/encryption coverage [S31][S32].
- **The biggest credibility gap is still breadth and repeatability of real-filesystem evidence.** Relift has deterministic fixtures, one 12-case OS-created loopback run at code revision `7dd08ca`, one Quick run against RELIC's NTFS deleted-file image at `42981d9` (198/270 intact deleted files byte-exactly), and one physical NTFS USB SSD lab on 2026-12-11 (8/8 deleted metadata records and a live control, but TRIM erased deleted content). Ghost Recover has 88 synthetic checks; OpenRecover cites a 268,000-file personal run. RELIC's Open Recovr/PhotoRec results and Relift's runs remain narrow project-published evidence, not statistical rankings [S23][S25][S31][S58].

### Independent carving evidence and 2026 workflow updates

NIST/CFTT's 2024 graphic-carving fixtures are useful because they test exact
output rather than signature counts. In those version- and graphics-specific
reports, [PhotoRec 7.2-WIP](https://www.dhs.gov/sites/default/files/2024-09/24_0919_st_test_report_for_graphic_file_carving_tool_photorec_7.2-wip_0.pdf),
[Autopsy 4.21](https://www.dhs.gov/sites/default/files/2024-09/24_0919_st_test_results_for_graphic_file_carving_tool_autopsy_4.21.0_0.pdf),
[R-Studio T80+ 9.3](https://www.dhs.gov/sites/default/files/2024-09/24_0919_st_test_report_for_graphic_file_carving_tool_r-studio_t80_9.3.191230_0.pdf),
and [Scalpel 1.60](https://www.dhs.gov/sites/default/files/2024-09/24_0919_st_test_report_for_graphic_file_carving_tool_scalpel_1.60_0.pdf)
all showed limitations on at least some non-aligned or fragmented cases. These
old, narrow tests are not an overall ranking, but they support making fragmented
correctness and false-output accounting a public Relift regression target.

Autopsy 4.23 added its own Windows-only stdio MCP server in 2026, so MCP alone
is no longer an open-source differentiator. Relift's useful distinction is a
cross-platform recovery API with versioned safety/result contracts. ext4magic's
project page now labels it abandoned and warns against current ext4 filesystems;
Relift's maintained, bounded JBD2-assisted path is therefore an opportunity, but
not proof of equivalent journal replay. [RecuperaBit](https://github.com/Lazza/RecuperaBit)
is a stronger NTFS reconstruction comparator for damaged tables and quick-formatted
media. Disk Drill's camera-fragment reconstruction and UFS Explorer's on-demand
imaging remain specialist capabilities to benchmark, not features to imitate
without independent ground truth.

### Selected live-source updates — 2026-12-08

These are capabilities described by the projects' own release pages or
READMEs; this review did not install the tools or verify their recovery claims.

- **OpenRecover v0.2.1** (released Dec 7) now documents Windows Shadow Copy
  browsing, save/open and resumable scans, a photo thumbnail view, per-file
  verification reports, and bad-sector-aware imaging. Its README also reports
  Linux as experimental. This makes snapshot browsing and visual review clear
  consumer-workflow gaps for Relift; they do not establish independent recovery
  accuracy [S25].
- **Reclaim v0.2.8** (released Dec 2) documents 10 languages, keyboard and
  reduced-motion support, a short “what to do first” guide, and a plain-language
  drive-health verdict. Its documented recovery scope remains narrower and
  free-space carving does not preserve original paths [S26].
- **RecovMe v0.3.3** (released Nov 19) describes a default Quick-then-Deep
  workflow, photo organization using capture dates, and Android/iPhone backup
  recovery built around separately attributed tools and data sources. These
  are useful workflow and packaging ideas; they are not native-engine parity
  [S27].
- **Unearth v0.4.1** remains the closest small Rust CLI/MCP peer in this review;
  its project documentation describes filesystem undelete, custom carvers,
  carving, and bad-sector imaging [S29].

### Additional projects found in the wider GitHub review

These projects were discovered during a broader search on 2026-12-08. Their
README claims were reviewed, but the tools were not installed or run.

| Project | Documented strength | What Relift should learn | Limit in this review |
|---|---|---|---|
| [FileHound](https://github.com/Aldiharley/filehound) | Windows 11 NTFS search plus recovery from Recycle Bin metadata, USN history, Previous Versions/Shadow Copies, and free-space carving; reports per-file hashes and DFXML [S53] | A source-by-source recovery view can make Windows-native recovery understandable. Shadow-copy results need their own provenance and must be copied to a separate destination. | Windows-only; README and tests were inspected remotely, not executed here. |
| [Full Recovery](https://github.com/snb-dev/Full-recovery) | Early-stage Windows/macOS/Linux/Android app; filesystem undelete plus carving, image previews, and platform-specific phone trash/cache workflows [S54] | Keep platform-specific data sources visibly distinct; phone recovery must state the OS access boundary and exact source (trash, cache, backup). | Project labels itself early development; platform and accuracy claims are not independently validated. |
| [SectorRec](https://geo-tp.github.io/SectorRec/) | Guided cross-platform desktop workflow that orchestrates PhotoRec, TSK, TestDisk, and ddrescue; image resume, SMART details, and portable packages [S55] | Clear per-case method guidance and a safe imaging workflow help novices choose a method before scanning. External engine results must retain engine/version attribution. | The site describes an orchestration frontend, not an independent recovery engine; no shared benchmark was found. |
| [recovery-qt](https://github.com/sinanislekdemir/recovery-qt) | Qt GUI derived from PhotoRec with selective browsing, previews, filesystem-aware scans, cancelable operations, and documented LUKS support [S56] | Reviewable selective recovery and cancellation are core workflow expectations; encrypted-source support needs independently verified credential handling. | README describes broad filesystem support that this desk review did not validate against real volumes. |
| [Open Recovr](https://github.com/jlerouge/open-recovr) | Cross-platform one-screen app with a quick/deep flow, original-name NTFS recovery, previews, per-file structure checks, 9 languages, and optional PhotoRec engine [S57] | Report why each candidate is intact, damaged, or empty before the user recovers it; keep native and external engine results distinguishable. | The project’s RELIC benchmark publishes one run per image/tool on one PC; it is useful evidence, not an independent or statistical study [S58]. |
| [SectorForge](https://github.com/terraseraph/sectorforge) | Portable Windows/Linux app; resumable imaging, bad-sector map, metadata recovery, carving, and partial confidence when a candidate overlaps unreadable areas [S59] | Use acquisition-map state when deciding whether recovered extents are complete; this directly addresses Relift’s open map-aware recovery-read gap. | Project README documents the behavior; this review did not run it, and its Storage Spaces safety limitation is disclosed by its author. |
| [Trace Recovery](https://github.com/RedTeamMatrix/trace-recovery) | Windows forensic-review prototype with source-extent provenance, case notes/tags/timelines, and bounded CRC-verified PNG reconstruction over one forward gap [S60] | A narrowly bounded, explainable fragment reconstruction strategy is a useful design reference for Relift’s fragmentation work. | Prototype scope; one PNG gap model is not general fragmented-file recovery. |
| [RELIC dataset](https://github.com/jlerouge/relic-dataset) | CC0 corpus of five Windows-created 2 GB images, aged through repeated writes/deletes, with per-file ground truth and an official scorer [S58] | Keep the dataset as a recurring regression corpus; score exact recovery, damaged output, junk, live-file output, and intact-file recall separately. | Relift Quick scored 198/270 intact NTFS deleted files exact (73.3% recall) on one image/run; published Open Recovr/PhotoRec comparisons are also single project runs. FAT32/exFAT truth lacks extents, so recall is underestimated there [S58]. |

The new findings reinforce four product priorities: recover Windows-native
versions as explicitly attributed read-only sources, explain scan-method choice
before a user starts, preserve engine/source provenance in every report, and
expand public-corpus validation across Relift modes and the other RELIC images.
They do not justify copying claims or broad parser support without byte-exact
validation.

Relift now presents Quick and Deep scan choices directly on the desktop start
screen and has added an opt-in photo grid that reads up to six bounded,
read-only thumbnails per page. The latest complete small-image matrix ran at
`7dd08ca`; Quick-format recovery and Deep-mode candidate precision remain
limited. The strongest remaining adoption lessons are
localization, accessibility, and a Windows snapshot workflow. Snapshot access
is platform-specific and privileged, so it needs a separate safety and
provenance design before implementation.

## Capability matrix: open-source and free tools

| Product | License | Platforms | Metadata undelete | Carving | Imaging / rescue | Partition / RAID / crypto | UX / API | Ev. |
|---|---|---|---|---|---|---|---|---|
| **TestDisk / PhotoRec 7.2** | GPL-2.0+ [S1] | Windows, macOS, Linux, DOS, BSD [S1] | TestDisk: FAT/exFAT/NTFS/ext2; copies files from deleted ext2-4 [S3][S4] | PhotoRec: 480+ extensions, ~300 families; structural and "paranoid" checks; resume; unallocated-only; no names/paths [S1][S2] | No native imager; docs point to ddrescue [S2] | Repairs MBR/GPT, FAT/NTFS/HFS+ boot sectors, FAT tables, MFT mirror; detects APFS/Btrfs/ZFS/LUKS/md/LVM; no LUKS decryption [S1][S3][S4] | TUI + QPhotoRec [S1] | A/B |
| **GNU ddrescue 1.30** | GPL-2.0+ [S5] | Unix-like [S5] | None | None | Mapfile, copy/trim/sweep/scrape, retry passes, reverse, fill/generate, sparse, domain mapfile [S5] | None | CLI [S5] | A |
| **The Sleuth Kit / Autopsy 4** | TSK: mixed IBM/CPL/GPL; Autopsy: Apache-2.0 [S7][S9] | Windows, Linux, macOS; Autopsy fully tested on Windows per README [S9] | `fls`, `ils`, `icat`, `blkls`, `mactime`; NTFS/FAT/exFAT/HFS+/ext/UFS/Yaffs2/ISO9660 [S7][S8] | No native carver advertised; unallocated extraction; external carvers common [S8] | Reads raw/E01; acquisition imager not documented [S8] | `mmls` partition tables; no RAID/LVM/encryption unlock documented [S7] | Autopsy GUI; TSK CLI; HTML/XLS reports; timeline, keyword, hash, registry, LNK, email, EXIF, Android [S8] | A/B |
| **Foremost 1.5.7** | Public domain (US Government work) [S12] | Linux, BSD, macOS [S10][S11] | None | Config-driven header/footer, max size, case sensitivity, internal structures; no names [S10] | Works on dd images/drives; no imager [S10] | None | CLI [S10] | B |
| **Scalpel** | Apache-2.0 [S13] | Unix-like [S13] | None | Config-driven header/footer; rewrite of Foremost 0.69; not actively maintained [S13] | Works on images; no imager [S13] | None | CLI [S13] | B |
| **bulk_extractor 2.2.0** | GPL-3.0+ [S15] | Unix-like; no native Windows build documented [S14] | None | Feature extraction, not file recovery: emails, URLs, cards, keys, histograms, wordlists, DFXML, recursive decompression [S14] | Works on images; no imager [S14] | None | CLI + DFXML [S14] | A/B |
| **ext4magic 0.3.2** | GPL [S16] | Linux [S16] | ext3/4 journal, inode copies, directory entries, hardlinks/symlinks, owner/time restoration; magic/disaster modes; time windows [S16] | Carving as the last step of a multi-stage recovery [S16] | Recommends a dd copy; no imager [S16] | ext only [S16] | CLI [S16] | B |
| **extundelete 0.2.4** | GPL-2.0 [S18] | Linux [S17] | ext3/4 journal + directory entries; no hardlinks/symlinks/xattrs [S17] | None | Manual dd copy; no imager [S17] | ext only [S17] | CLI [S17] | B |
| **ntfs-3g / ntfsundelete** | GPL-2.0 [S19] | Linux/Unix [S19] | `$MFT` records; scan/undelete/copy; no compressed/encrypted files; no attribute-list records; `-O` optimistic mode [S20] | None | None | NTFS only; no unlock [S20] | CLI [S20] | A/B |
| **HFSExplorer 2026.4.9** | GPL-3.0 [S21] | Java: Windows, macOS, Linux [S21] | Read-only browse of HFS/HFS+/HFSX; no undelete documented [S21] | None | Can create a disk image from a volume; reads DMG/sparsebundle incl. zlib/bzip2/AES-128/256 [S21] | MBR/GPT/APM; encrypted disk images, not FileVault volume unlock [S21] | GUI + text mode [S21] | B |
| **hfsutils 3.2.6** | GPL-2.0+ [S22] | Unix, Windows/DOS ports [S22] | HFS only (not HFS+); CLI/X/Tcl/C library; read/write/manipulate [S22] | None | None | None | CLI, X, Tcl [S22] | B |
| **Ghost Recover** | MIT [S23] | Linux [S23] | 44 filesystems; raw metadata walks; FAT LFN checksum, directory slack, orphan chains [S23] | 315 formats across 14 categories [S23] | Clones failing drives; RAID 0/1/5/6/10/linear; repairs ext/FAT/NTFS boot regions and GPT headers from backups [S23] | RAID assembly; repair; no encryption documented [S23] | Web UI, CLI, HTTP API [S23] | A/B |
| **Digler 0.1.0** | MIT [S24] | Go: cross-platform [S24] | Carving-first; no filesystem-aware undelete documented [S24] | Plugin scanners; DFXML reports; FUSE mount on Linux; early development [S24] | Works on images/raw devices; no imager documented [S24] | None documented [S24] | CLI + desktop + FUSE [S24] | B |
| **OpenRecover 0.2.1** | MIT [S25] | Windows; Linux described as experimental [S25] | NTFS `$MFT` (ATTRIBUTE_LIST, resident, dataruns, sparse/LZNT1), exFAT deleted entries, FAT32 `0xE5`+LFN; deleted-folder tree; overwrite/TRIM states [S25] | Multi-core signature carving for photos, video/audio, documents [S25] | Bad-sector imaging; lost-partition search via boot sectors/backups and `$MFTMirr`; Windows Shadow Copies [S25] | Lost partitions; no RAID/encryption documented [S25] | egui GUI + CLI; photo thumbnails, scan resume, per-file verification reports [S25] | B |
| **Reclaim 0.2.8** | MIT [S26] | Windows, macOS, Linux [S26] | Free-space carving only; no original names/folders [S26] | Content-based; 64 MiB buffer cap for some formats; MP4/MOV not in documented list [S26] | Opens disk images; no imager [S26] | No RAID/encryption; internal APFS not supported [S26] | Slint GUI, 10 languages, preview, keyboard/reduced-motion support [S26] | B |
| **RecovMe 0.3.3** | GPL-3.0+ [S27] | macOS 11+ Apple silicon, Windows 10/11 [S27] | TSK `tsk_recover` for FAT/exFAT/NTFS with names/folders [S27] | PhotoRec, 480+ types [S27] | Quick-then-Deep orchestration; source read-only, destination must differ; Android trash and iPhone backups [S27] | No RAID; BitLocker volumes must be unlocked first [S27] | Tauri GUI + CLI; photo outputs organized by capture date [S27] | B |
| **afro 0.1.0** | GPL-3.0 [S28] | Python; APFS [S28] | APFS NXSB/APSB/node parsing; deleted-file recovery; requires partition offset [S28] | APFS node carving; no general format carver [S28] | Works on images; no imager [S28] | APFS only; snapshots/encryption/compression not documented [S28] | CLI [S28] | B/D |
| **Unearth 0.4.1** | MIT [S29] | Rust: cross-platform [S29] | FAT/exFAT/NTFS/ext/HFS+ undelete with names, paths, timestamps [S29] | 150+ formats; per-scan custom carvers; bounds-checked sizing [S29] | Bad-sector-tolerant imaging; lost-partition recovery [S29] | Lost partitions; no RAID/encryption documented [S29] | CLI + MCP [S29] | A/B |
| **Unlost** | MIT [S30] | Windows 10/11 [S30] | NTFS `$MFT`; Recycle Bin `$I/$R`; existing VSS; honest file states [S30] | None yet (roadmap) [S30] | Planned, not implemented [S30] | No RAID; BitLocker-locked drives rated, not unlocked [S30] | WinUI [S30] | A/B |
| **Relift 1.0.0** | GPL-3.0+ [S31] | Windows, macOS, Linux [S31] | FAT32/exFAT/NTFS/ext4 fixture-validated; FAT12/16 and ext2/3 variants pending dedicated fixtures; secondary parsers quarantined [S31][S32][S33] | 480 identifiers (incl. marker-only), validator-gated, custom signature DBs; 22 MCP tools [S31] | Raw imaging, resume, retries, ddrescue maps, staged rescue, native priority-domain rescue, lost-partition deep scans, `fs-check` [S31][S32] | RAID/LVM detection only; output quarantined. No encryption unlock or in-place repair [S33] | CLI, GUI, HTTP, MCP [S31] | A (fixtures + 12-case loopback + one RELIC run + one physical NTFS SSD lab; narrow evidence) |

## Capability matrix: commercial products

| Product | License | Platforms | Filesystem/metadata coverage | Carving | Imaging / failing media | RAID / LVM / encryption | UX / API | Ev. |
|---|---|---|---|---|---|---|---|---|
| **DMDE** | Proprietary [S34] | Windows, macOS, Linux, DOS [S34] | FAT/exFAT/NTFS/ReFS/ext2-4/HFS+/APFS/Btrfs; free edition 4,000 files from one folder [S34][S35] | Raw/signature recovery; custom signatures not established [S34] | Cloning and disk images; E01 read; paid multi-pass/resume [S35] | RAID 0/1/4/5/6/custom; partition manager; encryption not established [S34] | GUI + console; technical UI [S34] | C |
| **R-Studio 9.x** | Proprietary [S36] | Windows, macOS, Linux [S36] | NTFS/ReFS/FAT/exFAT/HFS+/APFS/UFS/XFS/ext/ISO; journal processing; compressed/encrypted NTFS; ADS; dedup [S36][S37] | Raw known-file-type scan; user-defined signatures [S36] | Byte-to-byte copy, bad-sector controls, network recovery [S36] | RAID 0/1/4/5/6/10/1E/5E/5EE/6E; auto parameters; reverse RAID; BitLocker/FileVault/LUKS/mdadm/Storage Spaces/Apple RAID [S36] | GUI; network; hex editor; S.M.A.R.T. [S36] | C |
| **UFS Explorer Professional 10.23** | Proprietary [S38] | Windows, macOS, Linux [S38] | FAT/exFAT/NTFS/ReFS/APFS/HFS+/ext/XFS/Btrfs/F2FS/ZFS/UFS/VMFS/NSS; ReFS dedup [S38][S39] | Raw recovery; custom RAID definitions [S38] | Bad-sector maps; adaptive RAID reconstruction; VMFS; iSCSI; DDF/mdadm/LVM/Storage Spaces/BeyondRAID/SHR/RAID-Z [S38] | Broad credentialed encryption: LUKS/LUKS2, FileVault 2, APFS, BitLocker, VeraCrypt, TrueCrypt, eCryptFS, OpenBSD BIO, hardware bridges [S38] | GUI; professional workflow [S38] | C |
| **Disk Drill 6.x** | Proprietary [S40] | Windows, macOS [S40] | Consumer filesystems; deep scan signature recovery; Recovery Vault metadata [S40] | Signature deep scan; preview; 100 MB free [S40] | Byte-to-byte backup; multi-pass bad sectors; adaptive block size; skip slow zones [S41] | Lost-partition recovery; RAID/encryption not documented [S40] | Polished GUI; Recovery Vault [S40] | C |
| **EaseUS Data Recovery Wizard 21.0** | Proprietary [S42] | Windows, macOS [S42][S43] | FAT/exFAT/NTFS/NTFS5/ext2-4/HFS+/ReFS/APFS; RAW recovery [S42][S43] | Signature RAW recovery; video reconstruction; SmartSector Rebuild for fragmented files [S43] | Bootable WinPE; backup image; RAID since 19.2.5; BitLocker detection; ZFS in 20.1 [S43] | RAID; lost partitions; encrypted volumes need credentials [S43] | Consumer GUI; on-device AI filtering [S43] | C |
| **Recuva 1.54** | Proprietary [S44] | Windows [S44] | FAT12/16/32, exFAT, NTFS; quick/deep scan [S44] | Deep scan for common formats; no custom signatures documented [S44] | Virtual hard-drive support in Pro; no imager [S44] | No RAID/encryption documented [S44] | Simple GUI; secure overwrite [S44] | C |
| **MiniTool Power Data Recovery 13.2** | Proprietary [S45] | Windows [S45] | FAT/exFAT/NTFS/NTFS5/ext2-4/HFS+/ISO/UDF; docs inconsistent across pages [S45] | RAW recovery for listed types; preview; 1 GB free [S45][S46] | WinPE bootable media; dynamic disk/RAID [S45] | Dynamic volumes/RAID; encryption not established [S45] | Consumer GUI [S45] | C |
| **Stellar Data Recovery 14.0** | Proprietary [S47] | Windows, macOS [S47] | NTFS/FAT/exFAT; Toolkit adds HFS/ext/APFS; 300+ file types [S47][S48] | Signature deep scan; photo/video repair [S47] | Disk imaging, SMART, bootable; RAID 0/5/6/SHR/nested; BitLocker with credentials; VM images; NAS Btrfs [S48] | RAID; BitLocker; no key bypass [S48] | Consumer/pro GUI; free 1 GB [S47] | C |
| **GetDataBack** | Proprietary [S49] | Windows [S49] | NTFS/FAT/exFAT/ext/HFS+/APFS; four escalating sophistication levels; names/paths [S49] | Metadata-first; raw carving not separately documented [S49] | Read-only; can create image files; RAID via separate RAID Reconstructor/VIM [S49][S50] | RAID 0/5 via separate tool; encryption not documented [S50] | GUI [S49] | C |
| **ReclaiMe File Recovery / Pro** | Proprietary [S51] | Windows [S51] | FAT/exFAT/NTFS/ReFS/ext/XFS/Btrfs/APFS/HFS+/UFS; Standard vs Ultimate [S51] | RAW-volume recovery; carving breadth not established [S51] | Pro imager with bad-block handling; VHD/VHDX; RAID 0/5/0+1/1+0/6; free RAID Recovery add-on [S51][S52] | RAID; Pro adds LVM/ZFS/VMFS/RAID-Z; encryption not established [S52] | GUI; no bootable media [S51] | C |

**Spelling note:** the vendor's product is **ReclaiMe**; "ReclaMe" is treated as a misspelling, not a separate product [S51].

## The 2025–2026 Rust cohort

| Project | Status at review | License | Niche | What is genuinely new | Evidence |
|---|---|---|---|---|---|
| **Relift** | v1.0.0 | GPL-3.0+ | Integrated safety-first suite | GUI/CLI/HTTP/MCP, validator-gated carving, rescue imaging, `fs-check`, lost-partition sub-sessions | A, fixtures + 12-case loopback + one RELIC run + one physical NTFS SSD lab; narrow evidence [S31] |
| **Unearth** | v0.4.1, Oct 2026 | MIT | CLI/MCP carving + undelete | 150+ carvers, per-scan custom carvers, bad-sector imaging, MCP | A/B, no shared corpus [S29] |
| **Reclaim** | v0.2.8, Dec 2026 | MIT | Consumer free-space carving | Rust/Slint GUI, 10 languages, preview, small binary | B, limited formats [S26] |
| **OpenRecover** | v0.2.1, Dec 2026 | MIT | Windows NTFS/exFAT/FAT32 recovery | Pure Rust/egui, lost partitions, VSS browsing, thumbnail review | B, self-reported 268k files [S25] |
| **Unlost** | early | MIT | Windows NTFS-only undelete | Recycle Bin/VSS first, honest per-file states, read-only by construction | A/B, narrow scope [S30] |

Digler is Go, not Rust, but belongs in the same modern open-source cohort because of its plugin carvers, DFXML, and FUSE mount [S24]. Ghost Recover is the most feature-dense new open-source engine in this review [S23].

## Product notes

### TestDisk / PhotoRec

**License/platforms:** GPL-2.0-or-later; Windows, macOS, Linux, DOS, BSD [S1].  
**Metadata/carving:** TestDisk undeletes FAT/exFAT/NTFS/ext2 and can copy files from deleted ext2/3/4 partitions. PhotoRec is the carver: 480+ extensions across ~300 families, structural checks, "paranoid" validation by default, resume, unallocated-only mode, and no original names or paths [S1][S2][S3][S4].  
**Imaging/partitions/RAID/crypto:** TestDisk repairs partition tables, MBR, FAT/NTFS/HFS+ boot sectors, FAT tables, and the NTFS MFT mirror; it detects APFS, Btrfs, ZFS, LUKS, Linux md RAID, and LVM/LVM2, but does not decrypt LUKS. PhotoRec does not image; its docs point to ddrescue [S1][S2][S3][S4].  
**UX/evidence:** TUI plus QPhotoRec. Two decades of field use, but no shared-corpus accuracy benchmark in the reviewed documentation [S1][S2].

### GNU ddrescue

**License/platforms:** GPL-2.0-or-later; Unix-like [S5].  
**Metadata/carving:** None. It is an acquisition tool, not a deleted-file recovery tool [S5].  
**Imaging/partitions/RAID/crypto:** The reference workflow: copy good areas first, maintain a mapfile, then trim, sweep, scrape, and retry bad areas. It supports reverse direction, `--fill-mode`, `--generate-mode`, sparse output, and domain mapfiles. No partition repair, RAID assembly, or decryption [S5].  
**UX/evidence:** CLI only; mature and widely used; mapfile semantics are the de facto interoperability target for rescue imaging [S5][S6].

### The Sleuth Kit / Autopsy

**License/platforms:** TSK uses mixed IBM/CPL/GPL licenses; Autopsy is Apache-2.0. Autopsy is cross-platform but its own README says it is fully tested only on Windows [S7][S9].  
**Metadata/carving:** TSK provides `fls`, `ils`, `icat`, `blkls`, and `mactime` over NTFS, FAT, exFAT, HFS+, ext, UFS, Yaffs2, and ISO9660. Autopsy adds ingest modules, timeline, keyword search, hash sets, registry/LNK/email/EXIF analysis, and Android artifacts. The reviewed Autopsy feature list does not advertise a native signature carver; carving is normally external [S7][S8].  
**Imaging/partitions/RAID/crypto:** Autopsy ingests raw/E01 images and local drives. TSK exposes partition tables via `mmls`; no RAID/LVM assembly or encryption unlock is documented in the reviewed feature pages [S7][S8].  
**UX/evidence:** Autopsy GUI plus TSK CLI; HTML/XLS/body reports. Strong forensic ecosystem, but not a recovery-accuracy benchmark and not a consumer undelete tool [S8].

### Foremost

**License/platforms:** Public domain (US Government work); Linux, BSD, macOS [S10][S12].  
**Metadata/carving:** No filesystem metadata recovery. Carving is driven by a configuration file that sets extension, case sensitivity, maximum size, and header/footer; built-in types also inspect internal structures. Output has no original names or paths [S10].  
**Imaging/partitions/RAID/crypto:** Works on dd-style images or raw drives; no imager, partition repair, RAID, or encryption support [S10].  
**UX/evidence:** CLI; historically important and simple, but old and without a modern validation test suite in the reviewed repository [S10][S11].

### Scalpel

**License/platforms:** Apache-2.0; Unix-like [S13].  
**Metadata/carving:** A performance-oriented rewrite of Foremost 0.69 with config-driven header/footer carving. It does not recover metadata names/paths [S13].  
**Imaging/partitions/RAID/crypto:** Works on images; no imager, partition repair, RAID, or encryption support [S13].  
**UX/evidence:** CLI; the README says it is not actively maintained. Treat it as a legacy carver, not a maintained recovery suite [S13].

### bulk_extractor

**License/platforms:** GPL-3.0-or-later; C++; Unix-like, with no native Windows build documented in the reviewed repository [S14][S15].  
**Metadata/carving:** Not a file recovery tool. It scans raw streams for features (emails, URLs, domains, IPs, cards, keys), produces histograms and wordlists, recursively decompresses containers, and emits DFXML [S14].  
**Imaging/partitions/RAID/crypto:** Works on images; no imager, partition repair, RAID, or decryption [S14].  
**UX/evidence:** CLI/DFXML. Peer-reviewed origins and active maintenance, but its purpose is triage/extraction, not undelete [S14].

### ext4magic

**License/platforms:** GPL; Linux; ext3/ext4 [S16].  
**Metadata/carving:** Mines the journal for inode copies and directory entries, restores hardlinks/symlinks, owner/group, timestamps, and optional attributes. Magic mode is a multi-stage recovery; disaster mode uses superblock backups for damaged filesystems. A carving step is included at the end [S16].  
**Imaging/partitions/RAID/crypto:** Recommends working from a dd copy; no imager, partition repair, RAID, or encryption support. ext only [S16].  
**UX/evidence:** CLI; release 0.3.2 is from 2014. The documentation is candid that journal coverage is probabilistic and recovered files must be checked [S16].

### extundelete

**License/platforms:** GPL-2.0; Linux; ext3/ext4 [S17][S18].  
**Metadata/carving:** Uses the journal and deleted directory entries to restore contents and names. It explicitly does not restore hardlinks, symlinks, or extended attributes [S17].  
**Imaging/partitions/RAID/crypto:** Manual dd copy recommended; no imager, partition repair, RAID, or encryption support [S17].  
**UX/evidence:** CLI; release 0.2.4 is from 2013. Simple and useful for classic ext3/ext4 deletions, but not a modern cross-filesystem tool [S17].

### ntfs-3g / ntfsundelete

**License/platforms:** GPL-2.0; Linux/Unix [S19].  
**Metadata/carving:** `ntfsundelete` scans `$MFT` records, then undeletes or copies selected files. The man page states limits: compressed and encrypted files are not recovered, attribute-list records are not handled, and `-O` allows optimistic recovery of fragmented files [S20].  
**Imaging/partitions/RAID/crypto:** NTFS-only; no imager, partition repair, RAID, or encryption unlock [S20].  
**UX/evidence:** CLI; mature NTFS driver with a long deployment history, but the undelete tool has explicit structural limits and no shared-corpus validation [S19][S20].

### HFSExplorer

**License/platforms:** GPL-3.0; Java; Windows, macOS, Linux [S21].  
**Metadata/carving:** Read-only browsing of HFS, HFS+, and HFSX volumes. The reviewed feature page does not document deleted-file recovery [S21].  
**Imaging/partitions/RAID/crypto:** Can create a disk image from a volume; reads DMG/sparsebundle images including zlib/bzip2 and AES-128/AES-256 encryption; supports MBR/GPT/APM. It does not unlock FileVault volumes [S21].  
**UX/evidence:** GUI plus a text-mode HFS+ utility. Actively updated in 2026, but it is an access/inspection tool, not an undelete engine [S21].

### hfsutils

**License/platforms:** GPL-2.0-or-later; Unix with Windows/DOS ports [S22].  
**Metadata/carving:** HFS classic only (not HFS+); CLI, X front-end, Tcl interface, and C library for mounting, listing, copying, and formatting HFS volumes [S22].  
**Imaging/partitions/RAID/crypto:** No imager, partition repair, RAID, or encryption. HFS+ is explicitly not supported [S22].  
**UX/evidence:** Legacy CLI/X/Tcl; useful for old HFS media, not modern macOS recovery [S22].

### Ghost Recover

**License/platforms:** MIT; Linux [S23].  
**Metadata/carving:** Walks raw metadata for 44 filesystems, including FAT LFN checksum recovery, directory slack, orphaned cluster chains, and ext/NTFS structures. Carves 315 formats across 14 categories [S23].  
**Imaging/partitions/RAID/crypto:** Clones failing drives; reassembles RAID 0/1/5/6/10/linear; repairs ext/FAT/NTFS boot regions and GPT headers from backups. No encryption support is documented [S23].  
**UX/evidence:** Web UI, CLI, and local HTTP API. The project reports 88 automated checks on synthetic ext4/ext2/NTFS/FAT32/exFAT/Btrfs/XFS/ISO/UDF fixtures, verified by MD5, and lists real-world fidelity tests as future work. Treat the 44/315/88 numbers as project self-reported [S23].

### Digler

**License/platforms:** MIT; Go; cross-platform [S24].  
**Metadata/carving:** Carving-first, filesystem-agnostic scanning. Plugins add custom scanners; results are emitted as DFXML and can be recovered selectively from the report. A Linux FUSE mount exposes scan results as a filesystem [S24].  
**Imaging/partitions/RAID/crypto:** Works on disk images and raw devices; no imager, partition repair, RAID, or encryption support is documented [S24].  
**UX/evidence:** CLI plus desktop app; v0.1.0 and explicitly early. Good extensibility design, but no published accuracy or real-media validation [S24].

### OpenRecover

**License/platforms:** MIT; Rust with egui; Windows [S25].  
**Metadata/carving:** NTFS `$MFT` parsing with ATTRIBUTE_LIST, resident data, signed dataruns, sparse/LZNT1 streams, and deleted-folder tree reconstruction; exFAT deleted directory entries; FAT32 `0xE5` entries and LFN. It marks overwritten and TRIM-zeroed files instead of pretending they are intact [S25].  
**Imaging/partitions/RAID/crypto:** Imaging; lost-partition search from boot sectors and backups; `$MFTMirr` fallback. No RAID or encryption support [S25].  
**UX/evidence:** egui GUI plus CLI; v0.1.5. The README cites a personal 268,000-file/40 GB run and includes tests, but there is no independent benchmark [S25].

### Reclaim

**License/platforms:** MIT; Rust/Slint; Windows, macOS, Linux [S26].  
**Metadata/carving:** Free-space carving only. It does not recover original names or folders; most outputs get generated names. The documented format list omits MP4/MOV, and some formats are subject to a 64 MiB buffer limit [S26].  
**Imaging/partitions/RAID/crypto:** Opens disk images; no imager, partition repair, RAID, or encryption. Internal APFS is explicitly not yet supported [S26].  
**UX/evidence:** Clean Slint GUI, 7 languages, preview, keyboard navigation. Good consumer UX for a narrow case; no accuracy data [S26].

### RecovMe

**License/platforms:** GPL-3.0-or-later; Tauri; macOS 11+ Apple silicon and Windows 10/11 [S27].  
**Metadata/carving:** Orchestrates two mature engines: TSK `tsk_recover` for FAT/exFAT/NTFS metadata (names and folders), and PhotoRec (480+ types) for deep carving. It does not implement its own recovery engine [S27].  
**Imaging/partitions/RAID/crypto:** Reads sources read-only and refuses to save to the same drive; adds Android trash and iPhone/iPad backup workflows. No RAID; BitLocker volumes must be unlocked first [S27].  
**UX/evidence:** GUI plus CLI; free, no paywall. The value is workflow and packaging, not novel recovery science; no independent benchmark [S27].

### afro

**License/platforms:** GPL-3.0; Python; APFS [S28].  
**Metadata/carving:** Parses APFS containers and recovers deleted files via NXSB/APSB/node structures; requires the APFS partition offset. Also supports APFS node carving [S28].  
**Imaging/partitions/RAID/crypto:** APFS only. The reviewed README does not document snapshots, encryption, or compression support; no imager, partition repair, or RAID [S28].  
**UX/evidence:** CLI; archived in 2022, last release 2019. Important research code, but not a maintained modern APFS recovery product [S28].

### Unearth

**License/platforms:** MIT; Rust; cross-platform [S29].  
**Metadata/carving:** Filesystem-aware undelete for FAT/exFAT/NTFS/ext/HFS+ with names, paths, sizes, and timestamps; 150+ signature carvers with bounds-checked sizing and per-scan custom carvers [S29].  
**Imaging/partitions/RAID/crypto:** Read-only, bad-sector-tolerant imaging; lost-partition recovery; MCP server for AI agents. No RAID or encryption support is documented [S29].  
**UX/evidence:** CLI plus MCP; v0.4.1. The closest open-source architectural peer to Relift, but with less imaging/rescue machinery and no encryption or repair story [S29].

### Unlost

**License/platforms:** MIT; Rust/WinUI; Windows 10/11 [S30].  
**Metadata/carving:** NTFS `$MFT` only. It surfaces intact copies first (Recycle Bin `$I/$R`, existing VSS), then grades deleted files as intact, likely, partial, zeroed, overwritten, name-only, or not recoverable, with a reason for each [S30].  
**Imaging/partitions/RAID/crypto:** Imaging is planned but not implemented; no carving; no RAID. BitLocker-locked drives are rated but not unlocked [S30].  
**UX/evidence:** WinUI; read-only by construction and unusually honest about uncertainty. Tests cover synthetic NTFS volumes and Windows-made VHDX images; scope is deliberately narrow [S30].

### Relift

**License/platforms:** GPL-3.0-or-later; Rust; Windows, macOS, Linux. Release tag is v1.0.0, but packaged application metadata still reports 0.1.0 [S31].  
**Metadata/carving:** Fixture-validated metadata recovery for FAT32, exFAT, NTFS, and ext4; FAT12/16 and ext2/3 share those parsers but await dedicated variant fixtures. HFS+, APFS, Btrfs, XFS, ZFS, F2FS, ReFS, ReiserFS, ISO 9660, and UDF are quarantined from normal scans. Carving uses 480 registered identifiers, with emission only after a format validator accepts the candidate, plus Foremost-style custom signature databases [S31][S32][S33].
**Imaging/partitions/RAID/crypto:** Raw imaging with checksummed resume, bounded bad-sector retries, ddrescue-compatible mapfile import/export, and a copy → trim → sweep → scrape → retry rescue state machine. Native domain rescue can prioritize selected candidate extents while confining raw identity samples and acquisition reads to that domain. `partitions-scan --deep` scans signature-found ranges into sub-sessions; `fs-check` verifies FAT32/exFAT/NTFS redundancy. RAID/LVM detection is available on member images, but assembly/scanning/imaging output is quarantined. No BitLocker/LUKS/VeraCrypt/FileVault unlock [S31][S32][S33].
**UX/evidence:** CLI, GUI, local HTTP API, and 22 MCP tools. Transparency includes a claims ledger, support matrix, and SHA-256 verification. Evidence includes synthetic fixtures, a 12-case OS-created loopback run, one RELIC NTFS run, and one physical NTFS USB SSD lab with TRIM-limited deleted content; there is still no independent or representative accuracy study [S31][S32].

### DMDE

**License/platforms:** Proprietary; Windows, macOS, Linux, DOS [S34].  
**Metadata/carving:** Broad filesystem support (FAT/exFAT/NTFS/ReFS/ext/HFS+/APFS/Btrfs). The free edition recovers up to 4,000 files from one folder; paid editions remove the limit. Raw/signature recovery is documented; custom signature support is not established from the reviewed pages [S34][S35].  
**Imaging/partitions/RAID/crypto:** Cloning, disk images, E01 read, partition manager/undelete, RAID 0/1/4/5/6/custom, and resumable multi-pass copying in paid editions. Encryption support is not established [S34][S35].  
**UX/evidence:** GUI and console; technical, low-cost, and widely used. Vendor documentation only; no independent benchmark [S34].

### R-Studio

**License/platforms:** Proprietary; Windows, macOS, Linux [S36].  
**Metadata/carving:** Very broad: NTFS/ReFS/FAT/exFAT/HFS+/APFS/UFS/XFS/ext/ISO; journal processing, compressed/encrypted NTFS, alternate data streams, deduplication, APFS encryption. Raw known-file-type scan with user-defined signatures [S36][S37].  
**Imaging/partitions/RAID/crypto:** Byte-to-byte copy, bad-sector controls, and network recovery. RAID 0/1/4/5/6/10/1E/5E/5EE/6E with automatic parameter recognition and reverse RAID; BitLocker/FileVault/LUKS/mdadm/Storage Spaces/Apple RAID/CoreStorage support. Credentials are still required; this is not a password cracker [S36].  
**UX/evidence:** Professional GUI, hex editor, S.M.A.R.T. monitoring. A long-standing commercial reference, but vendor-documented only here [S36].

### UFS Explorer

**License/platforms:** Proprietary; Windows, macOS, Linux [S38].  
**Metadata/carving:** The broadest filesystem list in this review: FAT/exFAT/NTFS/ReFS/APFS/HFS+/ext/XFS/Btrfs/F2FS/ZFS/UFS/VMFS/NSS, with full deleted-file support for many and limited support for UFS/ZFS. Raw recovery and custom RAID definitions are documented [S38][S39].  
**Imaging/partitions/RAID/crypto:** Bad-sector maps, adaptive RAID reconstruction, VMFS, iSCSI, DDF, mdadm, LVM, Storage Spaces, BeyondRAID, Synology SHR, and RAID-Z. Encryption covers LUKS/LUKS2, FileVault 2, APFS, BitLocker, VeraCrypt, TrueCrypt, eCryptFS, OpenBSD BIO, and hardware bridges; keys are required [S38].  
**UX/evidence:** Professional GUI and deep storage support. Vendor-documented only; the feature depth is credible but not independently benchmarked here [S38].

### Disk Drill

**License/platforms:** Proprietary; Windows, macOS [S40].  
**Metadata/carving:** Consumer-oriented recovery with deep signature scan and preview. Recovery Vault stores metadata for protected files so deletions can be recovered with names; it does not store file contents [S40].  
**Imaging/partitions/RAID/crypto:** Byte-to-byte backup with multi-pass bad-sector handling, adaptive block size, and skip-slow-zone support. Lost-partition recovery is documented; RAID/encryption support is not [S40][S41].  
**UX/evidence:** Polished GUI and strong consumer onboarding. Vendor-documented only; no independent accuracy data in this review [S40].

### EaseUS Data Recovery Wizard

**License/platforms:** Proprietary; Windows, macOS [S42][S43].  
**Metadata/carving:** FAT/exFAT/NTFS/NTFS5/ext2-4/HFS+/ReFS/APFS; RAW recovery for damaged directories. Recent versions add SmartSector Rebuild for fragmented FAT32/exFAT/RAW files and video reconstruction [S42][S43].  
**Imaging/partitions/RAID/crypto:** Bootable WinPE media, backup images, RAID recovery (since 19.2.5), BitLocker detection, and ZFS support (20.1). Encrypted volumes still require valid credentials [S43].  
**UX/evidence:** Consumer GUI with on-device AI filtering in 21.0. Feature claims are vendor-published; no independent benchmark [S43].

### Recuva

**License/platforms:** Proprietary; Windows [S44].  
**Metadata/carving:** FAT12/16/32, exFAT, and NTFS; quick scan and deep scan for common formats. It is aimed at accidental deletion and formatted drives, not forensic breadth [S44].  
**Imaging/partitions/RAID/crypto:** Virtual hard-drive support in the paid edition; no imager, RAID, or encryption support documented [S44].  
**UX/evidence:** Simple wizard-style GUI and a free tier. Vendor-documented only; no shared-corpus accuracy data [S44].

### MiniTool Power Data Recovery

**License/platforms:** Proprietary; Windows [S45].  
**Metadata/carving:** FAT/exFAT/NTFS/NTFS5/ext2-4/HFS+/ISO/UDF, though official pages are inconsistent about the exact list. RAW recovery covers a long list of documents, archives, media, email, and databases; free edition is capped at 1 GB [S45][S46].  
**Imaging/partitions/RAID/crypto:** WinPE bootable media, dynamic-disk/RAID recovery, lost/formatted partition recovery. Encryption support is not established [S45].  
**UX/evidence:** Consumer GUI with preview. Vendor-documented only; verify the edition's filesystem list before relying on it [S45].

### Stellar Data Recovery

**License/platforms:** Proprietary; Windows and macOS [S47].  
**Metadata/carving:** NTFS/FAT/exFAT for the standard Windows product; the Toolkit adds HFS/ext/APFS and 300+ file types. Deep scan is signature-based; photo/video repair is a separate selling point [S47][S48].  
**Imaging/partitions/RAID/crypto:** Disk imaging, SMART monitoring, bootable media, RAID 0/5/6/SHR/nested arrays, BitLocker with credentials, VM images, and NAS Btrfs recovery in the Toolkit. No key bypass [S48].  
**UX/evidence:** Consumer/pro GUI with edition-gated features. Vendor-documented only; no independent benchmark [S47].

### GetDataBack

**License/platforms:** Proprietary; Windows [S49].  
**Metadata/carving:** NTFS/FAT/exFAT/ext/HFS+/APFS with four escalating sophistication levels; restores names and directory structure. The vendor describes it as read-only [S49].  
**Imaging/partitions/RAID/crypto:** Can create image files and work from images; RAID 0/5 reconstruction is handled by the separate Runtime RAID Reconstructor and VIM files, not by GetDataBack alone. Encryption support is not documented [S49][S50].  
**UX/evidence:** Long-standing Windows GUI with a simple one-click workflow. Vendor-documented only; no independent benchmark [S49].

### ReclaiMe

**License/platforms:** Proprietary; Windows [S51].  
**Metadata/carving:** File Recovery covers FAT/exFAT/NTFS/ReFS/ext/XFS/Btrfs/APFS/HFS+/UFS; Standard versus Ultimate editions gate the non-Windows filesystems. ReclaiMe Pro adds professional filesystem and storage coverage. RAW-volume recovery is documented; carving breadth is not established [S51].  
**Imaging/partitions/RAID/crypto:** File Recovery includes RAID 0/5/0+1/1+0/6 with a free RAID Recovery add-on and NAS devices; Pro adds an imager, VHD/VHDX output, LVM, ZFS, VMFS, and RAID-Z. Encryption support is not established [S51][S52].  
**UX/evidence:** Simple GUI, preview, no bootable media. Vendor-documented only; edition boundaries matter [S51].

## What Relift already matches

| Capability | Relift evidence | Closest comparator | Verdict |
|---|---|---|---|
| Read-only source handling | `ReadOnlySource`; OS read-only handles [S32] | HFSExplorer, GetDataBack, Unlost | **Parity** on intent; Relift exposes it as an API boundary. |
| FAT/exFAT/NTFS/ext4 metadata undelete | Fixture-validated, SHA-256 byte comparison [S32] | TestDisk, ntfs-3g, ext4magic | **Parity** for common deletions; narrower than commercial suites. |
| HFS+ metadata recovery | Experimental byte-built parser tests exist, but HFS+ is quarantined from normal scans [S31][S32] | HFSExplorer (access only), R-Studio/UFS (commercial) | **Behind**; do not claim parity until independently produced real-format extent/path tests pass. |
| Validator-gated carving | 480 identifiers; only validator-accepted candidates emit; custom signature databases are bounds-checked [S31][S32] | PhotoRec "paranoid" mode | **Comparable validation discipline**; PhotoRec uses 480+ extensions across families. |
| Bad-media imaging and resume | Checksummed prefix resume, retries, retry passes, mapfile, rescue state machine, native priority-domain reads [S31][S32] | GNU ddrescue | **Partial parity**; ddrescue retains reverse/fill/generate and decades of field use. Relift can consume its own domain maps, but has no failing-drive equivalence evidence. |
| Lost-partition discovery | `partitions-scan`, `--deep` sub-sessions [S31][S32] | TestDisk, DMDE, R-Studio, UFS | **Partial parity** on finding; no table repair by design. |
| Boot-sector redundancy check | `fs-check` for FAT32 backup boot/FSInfo, exFAT backup boot, NTFS last-sector backup boot and `$MFTMirr` [S31] | TestDisk repair workflows | **Differentiator** in read-only form; limited filesystem coverage. |
| Virtual-disk reading | E01/S01, VHD/VHDX, QCOW/QCOW2, and VDI are experimental fixture-tested readers; VMDK/AFF4/DMG/Parallels are quarantined; Ex01/L01 missing [S32] | Autopsy, DMDE, R-Studio, UFS | **Behind on validated breadth**; full QCOW ancestry/cycle checks now fail closed, but real tool-produced corpus validation remains. |
| LVM2 and Linux MD RAID | Detection on member images; assembly/scanning/imaging output is quarantined [S33] | R-Studio, UFS, TestDisk | **Behind**; research mapping code is not presented as validated recovery support. |
| Output verification | SHA-256 verification by default; path confinement [S31] | Commercial suites vary | **Differentiator** in transparency; not chain-of-custody. |
| Automation surface | CLI, GUI, HTTP, 22 schema-validated MCP tools [S31] | Unearth and Autopsy 4.23 MCP; commercial GUIs | **Strong cross-platform recovery automation**, but not unique MCP availability; behind commercial UX polish and Autopsy case management. |
| Artifact triage | YARA, EVTX, `$UsnJrnl`, SQLite, browser history [S31] | Autopsy ingest modules | **Partial parity**; narrower than Autopsy's module ecosystem. |
| Documentation honesty | Claims ledger, support matrix, limitations sections [S31][S32][S33] | Rare among competitors | **Differentiator**; the HFS+ status conflict was resolved on 2026-12-05 and needs continued maintenance. |
| Encryption handling | No BitLocker/LUKS/VeraCrypt/FileVault unlock [S33] | R-Studio, UFS, Stellar | **No match**; a major addressable gap. |
| In-place repair | Read-only by design; no partition/filesystem writes [S32] | TestDisk, DMDE, Ghost Recover | **Intentional non-goal**; do not copy. |

## Features Relift should add to dominate

"Dominate" means becoming the default open-source choice for safety-first, cross-platform recovery — not beating every commercial suite on every feature. Priority is impact (5 = common, high-consequence case) times difficulty (5 = multi-quarter/specialist work), then ordered by dependency.

### P0 — do next

| # | Feature | Impact | Difficulty | Why it matters | Acceptance evidence |
|---|---|---|---|---|---|
| P0-1 | **Public-corpus validation and benchmark** | 5 | 4 | Synthetic-only evidence is the biggest credibility gap versus mature tools. RELIC offers a permissively licensed starting corpus, but only five images across NTFS/FAT32/exFAT and no independent Relift score [S58]. | First rerun RELIC v1.0 from pinned image hashes against Relift and reference tools; respect NTFS intact-extent truth and report FAT32/exFAT recall as underestimated. Then extend to 100+ documented images across 6 filesystems and 3 deletion methods; record precision/recall/false positives, speed/RSS, source hashes, commands, and third-party reruns. |
| P0-2 | **APFS real-volume validation and snapshot depth** | 5 | 5 | APFS is the default macOS filesystem; Relift has experimental old-node recovery but no real-volume evidence, while commercial tools document mature recovery. | OS-created unencrypted APFS images; names, paths, extents, sparse files; snapshot-aware tests; published limits. |
| P0-3 | **Credentialed encryption unlock (BitLocker, LUKS/LUKS2, FileVault 2/APFS)** | 5 | 5 | Large classes of modern drives are unreadable without it; competitors document support, Relift has none. | Test images with known keys; password/recovery-key entry; fail closed without credentials; no key extraction or bypass; read-only scan after unlock. |
| P0-4 | **Bootable rescue media** | 5 | 3 | System-drive recovery is common; EaseUS, MiniTool, Stellar, and R-Studio document bootable workflows. | Reproducible WinPE and Linux ISO builds; signed hashes; network-free operation; source/destination separation; UEFI and legacy BIOS tests. |
| P0-5 | **RAID 5/6 degraded and missing-member reconstruction with auto-detection** | 4 | 4 | Relift's MD support is narrow; R-Studio, UFS, ReclaiMe, and GetDataBack document auto-detection and missing-member recovery. | Auto-detect MD RAID 0/1/4/5/6/10; reconstruct with one missing member; import bad-sector maps; fixture and real-image tests; explicit unsupported-layout errors. |
| P0-6 | **Per-drive and per-file recoverability triage (SSD/TRIM, overwrite, partial)** | 4 | 2 | OpenRecover and Unlost already expose honest overwrite/TRIM states; users need to know before spending time or money. | Per-drive SSD/TRIM/encryption status; per-file intact/likely/partial/overwritten/zeroed/name-only states with reasons; bitmap and sampled-content checks; UI and JSON. |
| P0-7 | **ddrescue compatibility suite (real mapfiles, reverse/fill/generate/domain modes)** | 4 | 2 | Relift implements the hard parts; validating them against real ddrescue maps turns a claim into a differentiator. | Round-trip tests with ddrescue 1.30 maps; differential tests for trim/sweep/scrape and retry passes; reverse/fill/generate/domain support or explicit non-goals. |
| P0-8 | **Reconcile HFS+ status across README, support matrix, and claims ledger** | 4 | 1 | Completed 2026-12-05: contradictory support claims are a credibility risk and made HFS+ impossible to market. | One authoritative status; linked fixture/test evidence; corrected claims in all three documents. |

### P1 — next quarter

| # | Feature | Impact | Difficulty | Why it matters | Acceptance evidence |
|---|---|---|---|---|---|
| P1-1 | **Btrfs and XFS metadata undelete** | 4 | 5 | Linux users expect more than probe detection; R-Studio/UFS document these filesystems. | Fixture and real-image tests for deleted inodes/extents; names/paths where available; explicit partial states. |
| P1-2 | **Custom carver/signature API** | 4 | 3 | Implemented across CLI and MCP: `--signature-db` imports Foremost-style configs, `--custom-carver` and `relift_scan.custom_carvers` compile bounded declarative rules, and `--signature-db-export` is available. MCP limits each scan to 32 rules and rejects invalid definitions before source open. | Declarative, bounds-checked signature spec; per-scan custom carvers; validator requirement; docs and tests. |
| P1-3 | **Case reporting and chain-of-custody export** | 4 | 3 | Autopsy and commercial forensic tools own this workflow; Relift has DFXML but not a full case narrative. | HTML/PDF report; source hashes, tool version, timestamps, operator notes; evidence inventory; reproducible manifest; no unsupported "court-ready" claim. |
| P1-4 | **Read-only partition-table export and virtual mount** | 4 | 3 | TestDisk repairs; Relift refuses to write. A read-only export would close the usability gap without violating the safety model. | Export MBR/GPT/APM map as a file; mount reconstructed volumes read-only; no source writes; tests for overlapping/malformed tables. |
| P1-5 | **ext4 journal forensics (magic/disaster modes, time windows)** | 3 | 3 | ext4magic goes deeper than Relift's JBD2 recovery; forensic users need journal timelines. | Journal transaction listing; inode-copy browsing; time-window filters; disaster-mode superblock backup use; fixture tests. |
| P1-6 | **APFS snapshots and encrypted APFS after unlock** | 4 | 4 | Modern macOS recovery often depends on snapshots; this follows P0-2/P0-3. | Snapshot enumeration; read-only mount; recovery from snapshot; encrypted-volume tests with keys. |
| P1-7 | **Boot-sector redundancy for ext and APFS** | 3 | 2 | `fs-check` is a differentiator; extending it to ext superblock backups and APFS checkpoints broadens it. | Detect primary/backup superblocks; report mismatches; never write; fixture tests. |
| P1-8 | **ReFS/F2FS/ZFS metadata recovery** | 3 | 5 | Growing niches; commercial tools partially cover them. | Per-filesystem fixture and real-image tests; deleted-file recovery or explicit read-only access limits. |

### P2 — later or partner

| # | Feature | Impact | Difficulty | Why it matters | Acceptance evidence |
|---|---|---|---|---|---|
| P2-1 | **NAS and VMFS recovery** | 3 | 5 | UFS Explorer and ReclaiMe Pro cover VMFS/NAS; Relift does not. | Read-only VMFS/NAS image support; RAID metadata; documented limits; real-image tests. |
| P2-2 | **Mobile backup and Android trash import** | 3 | 3 | RecovMe and commercial mobile tools own this workflow; it is adjacent to Relift's core. | iPhone backup parser; Android trash `.trashed-*` import; no device writes; privacy review. |
| P2-3 | **Network recovery** | 3 | 4 | R-Studio documents recovery over LAN; Relift is local-only by design. | Authenticated, encrypted remote session; read-only source; explicit threat model; opt-in. |
| P2-4 | **Local AI result triage** | 3 | 3 | EaseUS 21.0 advertises on-device AI filtering; Relift could rank candidates without uploading data. | Offline model; reproducible ranking; no telemetry; precision/recall evaluation; user override. |
| P2-5 | **Plugin marketplace / carver registry** | 2 | 4 | Digler/Unearth show demand for extensibility; a curated registry could scale coverage. | Signed plugins; validator tests; provenance; revocation; no arbitrary code by default. |
| P2-6 | **In-place partition/filesystem repair** | 1 | 5 | TestDisk/DMDE/Ghost own this, but it conflicts with Relift's read-only model. | Do **not** build; offer read-only reconstruction/export instead. |

## Claims that would be dishonest or unsupported

| Do not say | Why it is wrong or unproven | Say instead |
|---|---|---|
| "Relift supports 320 formats." | 480 is a registry count including marker-only entries; only validator-backed formats emit, and only a subset has fixtures [S31][S32]. | "480 registered identifiers; validator-gated emission; fixture coverage is narrower." |
| "Relift recovers APFS/Btrfs/XFS deleted files." | APFS/XFS have experimental partial parser-tested recovery; Btrfs has synthetic tree-layout parser fixtures for inode and directory metadata but no extent/chunk mapping, so file content is not recovered [S32]. | "APFS/XFS partial recovery is parser-tested and unvalidated on real volumes; Btrfs metadata listing is parser-tested on synthetic trees without content-extent mapping." |
| "HFS+ is fully supported." | HFS+ catalog-slack recovery is fixture-validated but synthetic-only; no real HFS+ media validation has been published [S31][S32]. | "HFS+ catalog-slack recovery passes deterministic end-to-end fixtures; real-media validation is pending." |
| "Relift is forensic-grade / court-ready." | No chain-of-custody, no independent validation, no real-media study, unsigned releases [S31][S33]. | "Read-only, hash-verifying recovery suitable for investigation; not a certified forensic suite." |
| "Relift is faster/more accurate than PhotoRec or R-Studio." | No shared corpus, hardware profile, or reproducible benchmark has been run [S31]. | "No comparative performance or accuracy claim is supported yet." |
| "Relift recovers TRIMmed SSDs." | TRIM typically erases the data; Relift cannot reverse it [S31]. | "TRIM may make recovery impossible; Relift can report the risk but not undo it." |
| "Relift repairs partitions or filesystems." | Relift is read-only by design; it scans and reconstructs virtually, but does not write repairs [S32]. | "Relift finds lost partitions and verifies boot-sector redundancy read-only; it does not repair tables." |
| "Relift does full RAID recovery." | Only Linux MD linear/0/1/4/5/6/10 read-only, with single-member parity; other layouts and encrypted members are unsupported [S33]. | "Read-only MD RAID assembly for common layouts; no DDF, hardware-controller metadata, or encrypted members." |
| "Relift unlocks encrypted drives." | LUKS1/LUKS2 passphrase/keyfile verification and AES-XTS decryption are implemented (`relift unlock`, validated with IEEE/RFC vectors and independent Python-generated fixtures; no cryptsetup/OS-produced media yet). BitLocker, VeraCrypt, and FileVault unlock are not implemented [S33]. | "Relift unlocks LUKS1/LUKS2 to a separate plaintext image with a known credential; other schemes must be unlocked or converted with another tool first." |
| "Relift is ddrescue-equivalent." | Mapfile import/export and rescue phases exist, but real-map compatibility and reverse/fill/generate/domain modes are not validated [S31][S32]. | "ddrescue-style rescue workflow with a compatible mapfile; validation against real ddrescue maps is pending." |
| "Relift's cross-platform raw-device safety is proven." | Raw-device tests are synthetic/local; macOS destination safety fails closed; no physical-device validation [S32]. | "Read-only handles and destination checks are implemented; physical-device validation is pending." |
| "Relift supports all virtual disks." | Ex01/L01 are not implemented; AFF4/DMG/Parallels are read-only and fixture-tested [S32]. | "Supports E01/S01, VHD/VHDX, VMDK, QCOW/QCOW2, VDI, AFF4, DMG/UDIF, and Parallels; Ex01/L01 need conversion." |
| "PhotoRec supports 480 formats." | The docs say 480+ extensions across ~300 families; a family is not a format and carving does not recover names [S1][S2]. | "PhotoRec recognizes 480+ extensions across about 300 families." |
| "Commercial tool X lacks Y." | A feature page that omits Y is not proof of absence [S36][S38]. | "Y is not established from the reviewed vendor documentation." |
| "OpenRecover recovered 268,000 files, so it is proven." | That is a self-reported personal run, not a controlled benchmark [S25]. | "The project reports a 268,000-file personal run; independent validation is absent." |
| "Ghost Recover's 44 filesystems/315 formats/88 checks prove superiority." | All three are project self-reported; the checks are synthetic fixtures, and real-world fidelity is future work [S23]. | "Ghost Recover reports 44 filesystems, 315 formats, and 88 synthetic checks." |
| "Relift is the only tool with MCP." | Unearth also ships an MCP server [S29]. | "Relift is one of the few recovery tools with an MCP server." |
| "Relift is the only validator-gated carver." | PhotoRec's paranoid mode also validates and rejects invalid files [S2]. | "Relift exposes validator-gated candidates and confidence metadata; PhotoRec has comparable validation." |

## Case-fit guide

| Case | Best-documented options | Relift position |
|---|---|---|
| Deleted files with names on FAT/exFAT/NTFS/ext4 | TestDisk, ntfs-3g, ext4magic, Relift | **Strong**, if the filesystem is fixture-covered and the media is not encrypted. |
| Deleted photos/videos after format | PhotoRec, Ghost Recover, Open Recovr, OpenRecover, Relift | **Validator-gated outputs**; format breadth leads, while Relift public-corpus evidence remains one NTFS Quick run. |
| Failing HDD/SSD, repeated read errors | GNU ddrescue, Relift, Disk Drill, GetDataBack | **Good conceptual parity**; ddrescue remains the reference, and Relift needs real-map validation. |
| Lost partition table | TestDisk, DMDE, R-Studio, UFS | **Partial**: Relift finds and scans, but does not repair. |
| RAID 0/1/5/6 recovery | R-Studio, UFS, ReclaiMe Pro, GetDataBack + RAID Reconstructor, TestDisk, Ghost Recover | **Limited**: MD-only, no hardware metadata, no encrypted members. |
| APFS deleted files | R-Studio, UFS, Disk Drill, GetDataBack; afro (archived) | **Experimental**: old-node deleted-record recovery with path reconstruction and decmpfs support; no real-volume validation or snapshots. |
| BitLocker/LUKS/FileVault volume | R-Studio, UFS, Stellar (with credentials) | **Not yet**: no unlock. |
| Forensic triage and reporting | Autopsy/TSK, bulk_extractor, Relift artifacts | **Partial**: good extraction, no full case/chain-of-custody workflow. |
| Fully offline, scriptable, no telemetry | PhotoRec, ddrescue, TSK, Unearth, Relift | **Strong**: CLI/HTTP/MCP and local-only design. |

## Open questions and unresolved evidence

- RELIC provides five CC0 images and file-level ground truth. This review independently ran Relift Quick on the NTFS deleted-file image using the official scorer; it is one image and one run, not a broad bake-off. Open Recovr and PhotoRec figures remain project-published single runs [S58].
- No public-corpus result has yet been repeated across Relift modes, seeds, or all five RELIC images. The wider competitor matrix remains desk research, not a hands-on cross-tool bake-off.
- Commercial feature pages are marketing artifacts. Omission is not evidence of absence; this is why the matrices use "not established."
- Relift's HFS+ status conflict was resolved on 2026-12-05: README, support matrix, claims ledger, and validation documents now agree that catalog-B-tree slack recovery is fixture-validated and real-media validation is pending [S31][S32][S33].
- PhotoRec's "480+" is an extension count across families, not 480 independent format validators [S1][S2].
- Ghost Recover's 44/315/88 figures are self-reported synthetic results [S23]; OpenRecover's 268,000-file figure is an anecdote [S25].
- ReclaiMe's edition boundaries (File Recovery Standard/Ultimate vs Pro) materially change the filesystem and RAID feature set; verify the edition before comparing [S51][S52].
- UFS Explorer and R-Studio have the deepest documented storage/encryption coverage, but their prices, licensing, and support terms were not compared; this is a capability review, not a procurement recommendation.
- As of this matrix's 2026-12-08 baseline, Relift had no physical-media validation. One physical SSD lab was subsequently completed; signed/notarized releases and accepted package-manager submissions remain open adoption gaps [S31][S33].

## Sources

Baseline links were accessed 2026-12-04; selected project READMEs were rechecked
2026-12-08. Vendor pages can change without notice; version numbers are those
displayed on the review date.

- [S1] TestDisk/PhotoRec presentation, CGSecurity: https://www.cgsecurity.org/testdisk_doc/presentation.html
- [S2] PhotoRec chapter (7.2), CGSecurity: https://www.cgsecurity.org/testdisk_doc/photorec.html
- [S3] TestDisk wiki, CGSecurity: https://www.cgsecurity.org/wiki/TestDisk
- [S4] TestDisk documentation (partition and file recovery): https://www.cgsecurity.org/testdisk_doc/testdisk.html
- [S5] GNU ddrescue manual: https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html
- [S6] GNU ddrescue project page, Savannah: https://savannah.gnu.org/projects/ddrescue
- [S7] The Sleuth Kit repository: https://github.com/sleuthkit/sleuthkit
- [S8] Autopsy features: https://www.sleuthkit.org/autopsy/features.php
- [S9] Autopsy repository and README: https://github.com/sleuthkit/autopsy
- [S10] Foremost repository: https://github.com/korczis/foremost
- [S11] Foremost project page: https://foremost.sourceforge.net
- [S12] Debian copyright for Foremost (public domain): https://sources.debian.org/data/main/f/foremost/1.5.7-11/debian/copyright
- [S13] Scalpel README: https://github.com/sleuthkit/scalpel
- [S14] bulk_extractor repository: https://github.com/simsong/bulk_extractor
- [S15] bulk_extractor license: https://github.com/simsong/bulk_extractor/blob/main/COPYING
- [S16] ext4magic documentation: https://ext4magic.sourceforge.net/ext4magic_en.html
- [S17] extundelete project page: https://extundelete.sourceforge.net/
- [S18] Debian copyright for extundelete (GPL-2): https://sources.debian.org/data/main/e/extundelete/0.2.4-3/debian/copyright
- [S19] ntfs-3g repository: https://github.com/tuxera/ntfs-3g
- [S20] ntfsundelete manual: https://www.mankier.com/8/ntfsundelete
- [S21] HFSExplorer: https://www.catacombae.org/hfsexplorer/
- [S22] hfsutils: http://www.mars.org/home/rob/proj/hfs/
- [S23] Ghost Recover: https://github.com/nkbeast/ghost-recover
- [S24] Digler: https://github.com/ostafen/digler
- [S25] OpenRecover: https://github.com/Cukkoo12/OpenRecover
- [S26] Reclaim: https://github.com/sudo-py-dev/reclaim
- [S27] RecovMe: https://github.com/trevnedai/recovme
- [S28] afro: https://github.com/cugu/afro
- [S29] Unearth: https://github.com/MarcelRoozekrans/Unearth
- [S30] Unlost Recovery: https://github.com/yusufky63/unlost-recovery
- [S31] Relift README: https://github.com/ShahabAhmed01/relift/blob/main/README.md
- [S32] Relift support matrix: https://github.com/ShahabAhmed01/relift/blob/main/docs/src/support-matrix.md
- [S33] Relift claims ledger: https://github.com/ShahabAhmed01/relift/blob/main/docs/src/claims-ledger.md
- [S34] DMDE: https://dmde.com/
- [S35] DMDE editions/manual: https://dmde.com/manual/editions.html
- [S36] R-Studio features: https://www.r-studio.com/Unformat_Help/r-studiofeat.html
- [S37] R-Studio for Mac features: https://www.r-studio.com/data_recovery_macintosh/
- [S38] UFS Explorer Professional Recovery: https://www.ufsexplorer.com/ufs-explorer-professional-recovery/
- [S39] UFS Explorer Professional manual: https://www.ufsexplorer.com/manual/pro/
- [S40] Disk Drill for Windows: https://www.cleverfiles.com/data-recovery-software.html
- [S41] Disk Drill byte-to-byte backup: https://www.cleverfiles.com/help/dmg-iso-backup.html
- [S42] EaseUS Data Recovery Wizard help: https://www.easeus.com/support/data-recovery-for-windows/index.html
- [S43] EaseUS release notes: https://www.easeus.com/datarecoverywizard/history.htm
- [S44] Recuva: https://www.ccleaner.com/recuva
- [S45] MiniTool Power Data Recovery specification: https://www.minitool.com/help-pdr/software-requirements-specification.html
- [S46] MiniTool edition comparison: https://www.minitool.com/data-recovery-software/power-data-recovery-comparison.html
- [S47] Stellar Data Recovery for Windows: https://www.stellarinfo.com/windows-data-recovery.php
- [S48] Stellar RAID recovery: https://www.stellarinfo.com/windows-raid-recovery.php
- [S49] GetDataBack: https://runtime.org/data-recovery-software.htm
- [S50] Runtime RAID Reconstructor: https://www.runtime.org/raid.htm
- [S51] ReclaiMe: https://www.reclaime.com/
- [S52] ReclaiMe Pro features: https://www.reclaime-pro.com/features/multiple-filesystems.aspx
- [S53] FileHound repository: https://github.com/Aldiharley/filehound
- [S54] Full Recovery repository: https://github.com/snb-dev/Full-recovery
- [S55] SectorRec project site and source links: https://geo-tp.github.io/SectorRec/
- [S56] recovery-qt repository: https://github.com/sinanislekdemir/recovery-qt
- [S57] Open Recovr repository: https://github.com/jlerouge/open-recovr
- [S58] RELIC public dataset and benchmark: https://github.com/jlerouge/relic-dataset
- [S59] SectorForge repository: https://github.com/terraseraph/sectorforge
- [S60] Trace Recovery repository: https://github.com/RedTeamMatrix/trace-recovery
