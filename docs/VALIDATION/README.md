# Validation evidence

Relift separates reproducible regression tests from recovery-accuracy evidence.
**The automated tools in this directory do not test physical drives.** Do not
treat a passing build, a fixture count, or a generated percentage as proof of
real-media reliability.

## Evidence states

1. **Byte-built synthetic fixture tested** — deterministic in-repo images with
   independent original SHA-256 hashes. Current metadata-recovery evidence is in
   this tier. The 480 carve-registry identifiers are not 480 equally validated
   formats; fixture coverage varies by validator.
2. **Operating-system-created loopback image tested** — a regular file is
   formatted, populated, and modified by a real filesystem driver. The latest
   complete matrix, [run 47973692384](https://github.com/ShahabAhmed01/relift/actions/runs/47973692384),
   tested code revision `7dd08ca` across 12 cases and uploaded its raw JSON
   report. Relift Quick recovered 40/40 simple-delete targets, 43/44 fragmented
   targets, and 0/44 quick-format targets; Deep recovered 40/40, 43/44, and
   10/44 respectively. Deep emitted duplicates and unexpected outputs. This is
   one small deterministic run, not physical-media validation or a statistical
   recovery rate. The artifact is retained for 30 days.
3. **Public corpus tested** — RELIC v1.0's CC0 NTFS deleted-file image has
   been scored with its published ground truth; see the result below. This is
   one image and one Relift run, not a general recovery-rate estimate.
4. **Physical-media tested** — real drives or volumes. Several user-authorized
   runs exist (below), all on single NTFS USB volumes with TRIM-limited deleted
   content; none is a general recovery-rate estimate.

## Byte-built benchmark crate

`relift-benchmark` generates only explicitly modeled filesystem/scenario
combinations. Unsupported combinations are skipped, not relabeled. Ground truth
contains original bytes and hashes; trim-like zeroing, partial overwrite, and
true two-run FAT fragmentation mutate the actual fixture.

```sh
cargo test -p relift-benchmark --locked
cargo run -p relift-benchmark --locked -- full \
  --output "$TEMP/relift-benchmark" --seeds 1
```

Metrics are strict:

- exact recovery requires a complete SHA-256 match, even when carving lost the
  original name;
- partial output receives no fractional exact-recovery credit;
- duplicates, unexpected outputs, and deliberately unrecoverable files are
  reported separately;
- per-filesystem/scenario aggregation retains false positives;
- Relift's documented partial-recovery exit code 5 is harvested, not mistaken
  for total tool failure;
- the fast in-process `relift` path applies the same production
  `metadata_supported` gate as `run_scan`, so quarantined experimental parsers
  cannot contribute candidates to a `relift` score. Ground truth for such an
  image is still scored as missed;
- external tools have wall-clock deadlines with partial-output capture. Timeout
  or nonzero exit sets `success=false` even when already-produced files are
  harvested and scored. Reports and raw tool results publish atomically.

Generated images, original payloads, work directories, and reports are ignored
by Git. The earlier committed accuracy artifacts were withdrawn because they
reused unchanged images under different scenario labels and used incompatible,
misleading metrics. They must not be cited.

### Independent fragment corpus — 2026-12-16

`cargo run -p relift-benchmark --locked -- fragments --output DIR --jobs N`
materializes twenty-four byte-built cases and twenty-six expected files, each
with an independent image and original SHA-256. Exact recovery requires
complete byte equality; partial prefixes, duplicates, unexpected outputs, and
unusable (zero/sparse-only) outputs are counted separately. Reports retain
every output's hash, size, physical source runs, and classification.

The run was executed with `--jobs 1` and `--jobs 2` into separate new
directories, first on 2026-12-16 and re-executed on 2026-12-30 after adding
PNG chunk-CRC-32, ZIP entry-CRC/central-directory, Ogg page-CRC/
serial-sequence, gzip streaming-deflate/CRC-32/ISIZE, and MP4/ISO-BMFF
box-sequence reassembly, and again on 2026-12-31 after adding PDF
`startxref`/xref-chain reassembly. Both runs produced the same deterministic
corpus manifest (SHA-256
`D2ACC54FD28420CCE3308BB33F35EA06526224854D103D1053C8460E16A4774F`) and the
same scores:

| Case | Expected | Exact | Missed | Duplicate | Unexpected |
|---|---:|---:|---:|---:|---:|
| png-contiguous | 1 | 1 | 0 | 0 | 0 |
| png-non-aligned | 1 | 1 | 0 | 0 | 0 |
| png-sequential-two-fragments | 1 | 1 | 0 | 0 | 0 |
| zip-sequential-two-fragments | 1 | 1 | 0 | 0 | 0 |
| ogg-sequential-two-fragments | 1 | 1 | 0 | 0 | 0 |
| gzip-sequential-two-fragments | 1 | 1 | 0 | 0 | 0 |
| pdf-contiguous | 1 | 1 | 0 | 0 | 0 |
| pdf-non-aligned | 1 | 1 | 0 | 0 | 0 |
| pdf-sequential-two-fragments | 1 | 1 | 0 | 0 | 0 |
| pdf-three-fragments | 1 | 1 | 0 | 0 | 0 |
| pdf-incremental-two-fragments | 1 | 1 | 0 | 0 | 0 |
| pdf-missing-fragment | 1 | 0 | 1 | 0 | 0 |
| pdf-duplicate-content-decoy | 1 | 1 | 0 | 1 | 0 |
| pdf-braided-two-files | 2 | 2 | 0 | 0 | 0 |
| mp4-contiguous | 1 | 1 | 0 | 0 | 0 |
| mp4-non-aligned | 1 | 1 | 0 | 0 | 0 |
| mp4-sequential-two-fragments | 1 | 1 | 0 | 0 | 0 |
| mp4-camera-two-fragments | 1 | 1 | 0 | 0 | 0 |
| jpeg-contiguous | 1 | 1 | 0 | 0 | 0 |
| jpeg-non-aligned | 1 | 1 | 0 | 0 | 0 |
| jpeg-sequential-two-fragments | 1 | 1 | 0 | 0 | 1 |
| jpeg-braided-two-files | 2 | 0 | 2 | 0 | 1 |
| jpeg-missing-restart-fragment | 1 | 0 | 1 | 0 | 2 |
| jpeg-duplicate-content-decoy | 1 | 1 | 0 | 1 | 0 |
| **Total** | **26** | **22** | **4** | **2** | **4** |

There were 28 candidates; every case classified all candidates, with no
unusable outputs. The braided pair is deliberately ambiguous at the
restart-marker layer: both files' continuations begin with the same expected
RST number and each yields a complete, validator-approved chain, so Relift
emits neither rather than guessing. The sequential two-fragment PNG is
reassembled byte-exactly by verifying the cut IDAT chunk's CRC-32 across the
join (and IEND after it); it is emitted as `likely` with two source segments,
never `verified`. The sequential two-fragment ZIP is likewise reassembled
byte-exactly by verifying the cut entry's CRC-32 and uncompressed size,
central-directory agreement, and EOCD offsets across the join; it is emitted
as `likely` with two source segments. The sequential two-fragment Ogg stream
is reassembled byte-exactly by verifying the cut page's CRC-32 across the
join, one serial number, consecutive page sequence numbers, and an EOS page;
it is emitted as `likely` with two source segments. The sequential
two-fragment gzip member is reassembled byte-exactly by continuing one
raw-deflate inflater state across the join and matching the trailer CRC-32 and
ISIZE; it is emitted as `likely` with two source segments. The sequential
two-fragment, three-fragment, and incremental-update PDFs are reassembled
byte-exactly by joining the `%PDF-` prefix, any intermediate ranges, and the
`%%EOF` tail and validating `startxref`/xref tables (or cross-reference stream),
`/Prev` revision chains, and every in-use object header against the assembled
bytes; they are emitted as `likely` with the contributing segments. The
braided two-PDF case is recovered byte-exactly for both files because each
file's distinct xref offsets and object headers disambiguate the cross-range
chains; the missing-fragment PDF cannot complete, and the duplicate PDF
decoy's second copy is classified as a duplicate. Every PDF case had zero
unexpected outputs. The missing-fragment JPEG case still cannot complete, and
the JPEG duplicate decoy's second copy is classified as a duplicate, not exact
or unexpected output. These counts are from one small synthetic corpus and do
not establish a general recovery rate or a competitor ranking.

## Operating-system recovery lab

The lab requires Linux root for disposable loop/tmpfs mounts and an explicit
`--allow-loop-mounts` acknowledgement. It creates new regular-file images only;
it never accepts a source device or an existing evidence image. It uses a
separate tmpfs for sessions/recovery, performs a dry run before recovery, and
verifies the source hash before and after every case.

```sh
cargo build --release --locked -p relift-cli
sudo python3 scripts/validation/realfs_bakeoff.py \
  --relift "$PWD/target/release/relift" \
  --work-dir "$RUNNER_TEMP/relift-realfs-work" \
  --report "$RUNNER_TEMP/realfs-report.json" \
  --allow-loop-mounts
```

Install the platform packages first: `e2fsprogs`, `dosfstools`, `exfatprogs`,
`ntfs-3g`, `testdisk`, and `sleuthkit`. The lab verifies fragmentation from
non-contiguous payload bytes in the raw image; if the driver produces one
contiguous payload, that case is rejected rather than scored as fragmented.
Quick-format cases use the real formatter again and do not assume which old
structures survive.

Root-free helper tests run on any supported Python 3 platform:

```sh
python -m unittest scripts/validation/test_realfs_bakeoff.py
python -m py_compile \
  scripts/validation/realfs_bakeoff.py \
  scripts/validation/test_realfs_bakeoff.py
```

`.github/workflows/recovery-lab.yml` runs the helper tests on changes and the
full bake-off on demand/weekly, uploading the raw JSON report. A workflow file
is not evidence that the job has run successfully. The first manual run
(47617447690) exposed harness-only corpus path, exFAT cluster-unit, and TSK
version-flag defects; those are fixed and covered by root-free tests. A second
run exposed filesystem-dependent fragmentation checks and incomplete external-
tool errors, now replaced by raw-image fragmentation proof, explicit TSK typing,
and preserved stderr. Run 47634827204 then showed that PhotoRec could consume
its 900-second timeout repeatedly and that writing only a final report lost all
evidence when the job timed out. The lab now uses explicit `partition_none`, a
120-second PhotoRec bound with partial-output capture, atomic reports after
every case, PhotoRec engine-log capture, and workflow-dispatch
filesystem/scenario/tool selectors. Run 47654191332 additionally exposed
PhotoRec's numeric sibling output directories and tmpfs exhaustion from earlier
cases. Both harnesses now harvest only `recovered` and numeric `recovered.N`
siblings, and recovered outputs are removed after scoring unless `--keep` is
set. Twenty root-free tests cover these harness behaviors. No recovery-accuracy
result is claimed from failed preparation or timed-out runs. The harness now
emits report schema v3 with the selected matrix, source commit and workflow run,
filesystem formatter versions, per-case generation seed, and exact formatter
commands with the image path replaced by `$IMAGE`. Some filesystem formatter
version commands return a nonzero status while still printing a version; the
harness extracts only recognized version lines in those cases. The latest
complete matrix above used schema v1; a full matrix has not yet been run with
the v3 report format.

The v3 report fields were verified in a focused one-case run at code revision
`42981d9` ([run 47978551533](https://github.com/ShahabAhmed01/relift/actions/runs/47978551533)). Its selected matrix was ext4 / simple-delete / Relift Quick, seed `10000`; the sanitized formatter command was `mkfs.ext4 -q -F -b 1024 -I 256 $IMAGE`. The run recovered all 10 deleted ground-truth files byte-exactly, with no missing, duplicate, known-live, or unexpected output. Relift was 1.0.0 and `mkfs.ext4` was mke2fs 1.47.2. The report records the full commit, run ID/attempt, image hash, and v3 schema. Its JSON SHA-256 is `F4FAF753BE7BE706B6BA13B032B8F89AC164789CF79D1F503BCB9F0B01EA974`. This is a focused schema check, not a full-matrix accuracy result.

One ext4/simple-delete v2 workflow run ([47976997846](https://github.com/ShahabAhmed01/relift/actions/runs/47976997846)) completed, but artifact review found that `sudo` had dropped its workflow identifiers and dosfstools/exfatprogs' version banners were incorrectly treated as failures. That run is harness-debugging evidence only and is not included in recovery results; schema v3 records explicit `LAB_*` provenance variables and extracts the recognized version lines.

### RELIC v1.0 public corpus: NTFS deleted files — 2026-12-08

Relift 1.0.0 was built from code revision `42981d9` and run against the
dataset's `ntfs-deleted.vhd`, a fixed 2 GiB virtual disk. The expected image
SHA-256 was
`eb5fde2bbb57c958b88fc897d73633e4a70449b32dbb8cff57aeca243d60fb9e`; it
matched before and after scanning/recovery. The image was stored on `D:` and
the session and recovery output on `C:`. No physical device was opened.

The official [RELIC scorer](https://github.com/jlerouge/relic-dataset) was
used against the dataset's file-level truth. Relift Quick identified 315
deleted candidates and the dry run planned 744,501,109 bytes before recovery.
The scorer found 198 byte-exact files among 270 deleted files whose content
remained intact, one damaged deleted file, and no junk files. The dataset has
771 deleted files in total. The official metrics were 73.3% recall of intact
deleted files and 84.6% F1. Its 100.0% precision figure includes 75 known-live
files among Relift's outputs, so it must not be read as deleted-file-only
precision. The run also produced 40 extra copies. This is one NTFS image, one
Quick run, and one scorer; it is not a statistical estimate or evidence for
physical media.

The public README reports, for its own single runs on one PC, 219 exact files
and 81.1% recall for Open Recovr 0.4.0, and 222 exact files and 87.4% recall
for PhotoRec 7.2. Those project-published results are useful context, not
independent reruns or a controlled ranking. Relift Quick's lower recall shows
that metadata-only Quick mode is not a replacement for a carver when content
coverage is the priority.

The `--mode deep --jobs 1` attempt was interrupted after more than 14 minutes;
it is excluded from scoring. A separate `--mode deep --jobs 8` attempt was
interrupted at 30 minutes without a completed session or score; its partial
candidate index is excluded. The source image still matched the expected
SHA-256 after both Deep attempts. These are performance observations on one
Windows host, not a representative runtime benchmark. Follow-up code review
found that the one-byte MPEG-TS sync marker could cause a separate 1.5 KiB
source read for every `0x47` hit. Relift now checks those hits against the
already-buffered scan chunk first. The focused four-test MPEG-TS suite passes,
including a regression assertion that dense 2 MiB sync noise needs only one
source read. A full-corpus Deep retest of this change remains outstanding.

### Physical USB SSD on Windows — 2026-12-11

One physical test was run with explicit operator authorization. The source was a
128 GB USB 3.0 SSD containing a single ~128 GB NTFS volume; identifying serial
and bus details are omitted. Sessions and recovered output were written to
internal storage on `D:`, never to the source. Relift performed read-only scans
and recoveries; the test harness created, `fsync`ed, and deleted its own files
through normal filesystem APIs.

- **Metadata:** after deleting 8 files (text, PDF, PNG, ZIP, WAV, RST JPEG, and
  random binary), Quick scan identified 8/8 deleted records with original names,
  sizes, and parent paths. This is real NTFS metadata recovery, not carving.
- **Deleted content:** it did not survive. Sampling the same raw extents showed
  byte-identical data before deletion and at +3 s, then all zeros at +15 s and
  +45 s. Windows reported `NTFS DisableDeleteNotify = 0`, so NTFS issued TRIM on
  delete and this SSD zeroed the freed clusters asynchronously. A
  200,126-byte probe recovered byte-exactly when recovery ran before the
  zeroing window; later recoveries produced all-zero files.
- **Live control:** a 5,043-byte live file recovered byte-exactly from the raw
  volume (SHA-256
  `f8948f5e27f48aa38edb70334bf464065535ab1ab6a5dda4fb1ca5d0f345cb38`), and a
  pre-delete raw-extent read matched the probe's file hash. This verifies the raw
  read and recovery path independently of deletion.
- **Defect found and fixed:** before this test, Windows raw-device recovery
  failed with `os error 87` for any file whose length was not a multiple of the
  sector size, because the unbuffered volume handle rejects unaligned reads. Raw
  reads now use sector-aligned windows and copy out the requested bytes; the
  live control and deleted probes above were recovered after that fix.

Recovery now adds an explicit note when every recovered byte is zero, instead of
presenting an all-zero output as an ordinary successful undelete. These results
confirm the documented TRIM limitation rather than a Relift recovery rate:
metadata can survive, but content on a TRIM-enabled SSD may disappear within
seconds. Raw JSON and sessions remained in the local work directory and are not
committed.

### Authorized TESTS volume: domain imaging and raw safety — 2026-12-16

A disposable 128 GB USB NTFS volume was made available for testing. No internal
raw device was accessed, no source was formatted or repaired, and no deleted-file
recovery rate is claimed from these checks.

- **Native priority-domain imaging:** a generated 16 KiB regular-file source
  (SHA-256 `4c58a94495e36f0e722ff754ae80da16d56f688873327a84c9a22d6c756ff931`)
  was rescued with two selected ranges to the separate TESTS volume. The run
  reported 6,144 good bytes, 10,240 excluded/unknown bytes, and zero bad bytes;
  it correctly returned partial status. Every output byte matched an independently
  constructed expected image (SHA-256
  `43b6e2542a157e3d18c5fc7be61b227dcadc17da55dac9356f719e03ae731cea`),
  and the ddrescue map validated as 37.5% good and 62.5% unknown. This is a
  deterministic end-to-end CLI test, not failing-media evidence.
- **Raw NTFS redundancy check:** `fs-check` on the explicitly authorized raw
  TESTS volume succeeded read-only. It validated the NTFS primary boot sector
  and `$MFTMirr` FILE record/update-sequence fixup. No files were scanned or
  recovered by this command. This run predates the 2026-12-29 last-sector
  backup boot-sector probe and repair plan; those are covered by deterministic
  fixtures and a CLI contract test, not by physical damaged-media evidence.
- **Same-disk refusal:** a Quick scan of that raw volume with its session also
  on TESTS was refused with destination-safety exit 3 before a session directory
  was created. This directly exercised physical-disk output separation on the
  authorized volume; it was not a metadata scan or recovery attempt.
- **Access boundary:** direct `PhysicalDrive` access was denied by Windows with
  os error 5 before any raw read. No elevation bypass or alternate internal disk
  was attempted. The later successful checks used only the authorized raw TESTS
  volume path.

### Physical USB flash volume on Windows — 2026-12-26

A second physical test was run with explicit operator authorization on a
disposable 119 GB USB 3.0 flash volume (single NTFS volume, MBR-partitioned,
on its own physical disk). Identifying details are omitted. Sessions, recovery
output, and reports were written to an internal NVMe volume on a different
physical disk; the source was opened read-only only as an exact raw volume path
with explicit raw-device confirmation. No internal raw device was accessed, and
no deleted-file recovery rate is claimed.

- **Deleted metadata:** two test files (a 262,144-byte binary and a 5,041-byte
  text file, original SHA-256 recorded before deletion) were created and
  permanently deleted, then a Quick scan of the raw volume identified both with
  original names, parent paths, and sizes at confidence `likely`. The scan
  surfaced six deleted records in total; four older deleted records from prior
  testing on the same volume were also present.
- **Deleted content:** did not survive. Both recovered files were all zeros and
  Relift appended its explicit all-zero/TRIM note — the same behavior documented
  for the 2026-12-11 SSD. The planned byte count (267,185 = 262,144 + 5,041) and
  the original directory structure were correct.
- **Live control (byte-exact):** a 131,072-byte live file was scanned with
  `--live` (candidate confidence `verified`) and recovered byte-exactly from the
  raw volume (SHA-256
  `C8D9D258CD71A5D421072F75972C470434D9333D0F5DBBC566EFA7C978A4D30F` matched
  the pre-delete original). This verifies the raw-device NTFS read and recovery
  path independently of deletion and TRIM.
- **Destination separation:** the raw source on the USB volume with its session,
  recovery output, and reports on the internal NVMe volume (different physical
  disk) was accepted; the separation check passed as designed.
- **PDF report:** a PDF evidence report of the 20-candidate session was
  generated and independently parsed (page count, metadata, candidate names,
  page footers), confirming the new PDF format on real forensic data.
- **Fail-closed MFT handling:** one MFT record with a non-resident attribute
  (empty runlist, nonzero VCN) was withheld with a warning rather than guessed.

These results confirm the documented TRIM limitation on physical media and
independently verify byte-exact live recovery and deleted-file metadata recovery
on a second physical device. They are not a statistical recovery-rate estimate.
Raw sessions, recovered files, and reports remained in the local work directory
and are not committed.

### Same 119 GB USB volume: extra-found pass and stale-MFT attribution — 2026-12-27

A follow-up run with explicit operator authorization on the same 119 GB USB 3.0
NTFS volume used for the 2026-12-26 test. It exercised the new opt-in NTFS
`--ntfs-extra-found` pass and stale-MFT-record attribution on physical media.
Sessions and recovery output were written to an internal NVMe volume on a
different physical disk; the source was opened read-only only as an exact raw
volume path with explicit raw-device confirmation.

- **Deleted metadata:** five test files (1,049-byte text, 2,097-byte text in a
  nested directory, 5,242,880-byte random binary, 90,282-byte JPEG, and a
  314,572,800-byte random binary; original SHA-256 recorded before deletion)
  were created and permanently deleted. Quick scan identified 5/5 with original
  names, parent paths (including the nested directory), and sizes at confidence
  `likely`/86, with allocation-bitmap evidence that the inspected clusters were
  free.
- **Extra-found pass (first physical run):** `--ntfs-extra-found` scanned the
  entire 119 GB volume and emitted zero candidates — correct for a healthy
  volume whose records all live inside the $MFT, and a zero-false-positive
  result on real media. The fixture-level behavior (orphan emission,
  false-positive rejection, dedup) is covered by unit tests.
- **Stale-MFT attribution safety net:** the volume still carried ~125 older
  deleted records from prior testing. Their parent references resolve to
  record numbers that new test files had since reused, producing paths that
  point at non-directory parents. Relift downgraded every such record to
  `partial`/60 with the explicit reason "parent reference does not point at a
  directory" plus the parent-sequence mismatch reason, instead of presenting
  the bogus paths as clean results. A `--min-confidence likely` recovery
  excludes them automatically.
- **Deleted content:** did not survive. All five recoveries were all zeros and
  Relift appended its explicit all-zero/TRIM note to each. An independent raw
  read at the exact extents recorded in the session (e.g. offset 26,046,464 for
  the 5 MiB file) confirmed the clusters are zero on the media itself, so the
  recovery read the correct locations; the drive zeroes freed clusters between
  deletion and scan, as documented for the 2026-12-11 and 2026-12-26 devices.
- **Live control (byte-exact):** a 131,072-byte live file was scanned with
  `--live` (candidate `verified`/96) and recovered byte-exactly from the raw
  volume (SHA-256
  `8F21AD14620F6C51E12E3A9F1D6175DF9789C18D6E69C9424207247D1A6D96E7` matched
  the pre-delete original). This verifies the raw-device NTFS read and recovery
  path independently of deletion and TRIM.
- **Destination separation:** the raw USB source with its session and recovery
  output on the internal NVMe volume (different physical disk) was accepted as
  designed. The test files were deleted from the volume afterwards; only the
  pre-existing `relift-validation` folder remains.

These results confirm the TRIM limitation a third time on physical media, show
the extra-found pass is silent on a healthy volume, and demonstrate the
stale-MFT confidence downgrade on real record-reuse data. They are not a
statistical recovery-rate estimate. Raw sessions, recovered files, and reports
remained in the local work directory and are not committed.

### Latest complete matrix — 2026-12-08

[Run 47973692384](https://github.com/ShahabAhmed01/relift/actions/runs/47973692384)
tested code revision `7dd08ca` on disposable OS-created ext4, FAT32, exFAT, and
NTFS images. It completed 12 filesystem/scenario cases for Relift Quick, Relift
Deep, PhotoRec, and `tsk_recover` (Sleuth Kit). Relift reported version 1.0.0;
PhotoRec was 7.2 and Sleuth Kit was 4.12.1. The workflow report recorded
`matrix_complete: true`, generated at `2026-12-08T02:54:11Z`; its downloaded
JSON SHA-256 was
`e455fba682b9be6a3f8029ccd745ad1cf20f64e59be2c25b9d08bcad3f11f6dc`.

Byte-exact target counts from this single deterministic run:

| Tool | Simple delete | Quick format | Fragmented |
|---|---:|---:|---:|
| Relift Quick | 40/40 | 0/44 | 43/44 |
| Relift Deep | 40/40 | 10/44 | 43/44 |
| PhotoRec 7.2 | 20/40 | 10/44 | 19/44 |
| Sleuth Kit 4.12.1 | 30/40 | 22/44 | 31/44 |

The fragmented miss was the deliberately fragmented 7 MiB PNG on FAT32. Quick
recovery preserved original paths for exact matches on FAT32, exFAT, and NTFS;
ext4 recovered exact bytes but returned inode-derived names. Deep mode reported
19 duplicate outputs in simple-delete cases and 19 in fragmented cases, plus
1 and 59 unexpected outputs respectively; quick-format Deep reported 1
unexpected output. The lab counts unexpected outputs separately and does not
assume they are false positives. PhotoRec emitted thousands of unmatched
outputs across the matrix. These counts describe this fixture and these tool
versions only; they do not establish a general ranking or recovery rate.

The raw run artifact is retained for 30 days. It includes full tool output and
runner paths; the summary above is the durable record without runner-local
paths. The lab
verified source-image hashes before and after each case. No physical device was
accessed.

### Earlier complete matrix — 2026-12-06

At commit `b18a1a2`, [run 47679537983](https://github.com/ShahabAhmed01/relift/actions/runs/47679537983)
completed all 12 cases and uploaded `matrix_complete: true` evidence. Relift
quick scans recovered every baseline target byte-exactly (10/10) and every
fragmented-case target (11/11) on ext4, exFAT, and NTFS; FAT32 fragmented was
10/11. FAT32, exFAT, and NTFS quick scans preserved original paths. PhotoRec
recovered 4–6 exact files per non-empty case with hundreds to thousands of
separately counted unexpected outputs. The newer run above supersedes this
result for current-source evidence. Follow-up run 47729873448 measured the
M2TS/E01 validator fixes: NTFS simple-delete unexpected outputs fell from 67 to
1 while retaining 10/10 exact recoveries, and quick-format unexpected outputs
fell from 65 to 0. Seeded CI run 47729869660 also completed the exact XFS
timeout replay without a hang.

## Scoring and publication requirements

- Record tool versions, commands, image hashes, original hashes, expected
  deletion state, and exact/partial/missing outcomes.
- Keep exact SHA-256 recovery, original-path preservation, duplicates, known
  live files, and unexpected outputs separate. Unexpected outputs are not
  automatically false positives.
- Never count partial output as byte-exact recovery.
- Publish raw results and methodology before quoting percentages or making a
  comparative claim. One small deterministic run is not a statistical estimate.
- Do not commit actual disk images, copyrighted/restricted corpora, private
  paths, usernames, credentials, or physical-device identifiers.
- Sanitize any command transcript before publication. Do not claim
  physical-media validation without actual, separately authorized testing.
