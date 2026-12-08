# Validation evidence

Relift separates reproducible regression tests from recovery-accuracy evidence.
**No physical drives are tested by these tools.** Do not treat a passing build,
a fixture count, or a generated percentage as proof of real-media reliability.

## Evidence states

1. **Byte-built synthetic fixture tested** — deterministic in-repo images with
   independent original SHA-256 hashes. Current metadata-recovery evidence is in
   this tier. The 329 carve-registry identifiers are not 329 equally validated
   formats; fixture coverage varies by validator.
2. **Operating-system-created loopback image tested** — a regular file is
   formatted, populated, and modified by a real filesystem driver. Run
   [47679537983](https://github.com/ShahabAhmed01/relift/actions/runs/47679537983)
   completed 12 cases at commit `b18a1a2` and uploaded a raw report. Later engine
   changes have not been re-run through the full matrix, so this result is
   evidence for that tested revision, not a validation claim for current HEAD.
   Loopback testing is not physical-media validation.
3. **Public corpus tested** — CFReDS, DFRWS, Digital Corpora, or another
   redistributable corpus with independently documented ground truth. Not done;
   no corpus has been downloaded, licensed, or scored.
4. **Physical-media tested** — real drives or volumes. Not done and not
   attempted by the autonomous agent.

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
  for total tool failure.

Generated images, original payloads, work directories, and reports are ignored
by Git. The earlier committed accuracy artifacts were withdrawn because they
reused unchanged images under different scenario labels and used incompatible,
misleading metrics. They must not be cited.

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
set. Fifteen root-free tests cover these harness behaviors. No recovery-accuracy
result is claimed from failed preparation or timed-out runs.

At commit `b18a1a2`, [run 47679537983](https://github.com/ShahabAhmed01/relift/actions/runs/47679537983)
completed all 12 cases and uploaded `matrix_complete: true` evidence. Relift
quick scans recovered every baseline deleted file byte-exactly (10/10) and every
fragmented-case file (11/11) on ext4, exFAT, and NTFS; FAT32 fragmented was
10/11, missing only the deliberately fragmented 7 MiB PNG. FAT32, exFAT, and
NTFS quick scans preserved all original paths. PhotoRec recovered 4–6 exact
files per non-empty case but also emitted hundreds to thousands of unexpected
outputs, which remain separate from exact matches. Deep-scan precision remains
a work item. This is one deterministic small-image run, not a comparative rate
or real-device claim. Follow-up run 47729873448 measured the M2TS/E01 validator
fixes: NTFS simple-delete unexpected outputs fell from 67 to 1 while retaining
10/10 exact recoveries, and quick-format unexpected outputs fell from 65 to 0.
Seeded CI run 47729869660 also completed the exact XFS timeout replay without a
hang.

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
