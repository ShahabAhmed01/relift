# Recovery Tool Comparison

Relift has not been evaluated in a reproducible, head-to-head recovery study.
The repository contains deterministic synthetic fixtures, not a representative
corpus of deleted files or measurements against other products. This page
therefore does not rank recovery tools or claim that Relift is faster, more
accurate, safer in practice, or more complete than another product.

## What has evidence in this repository

- FAT12/16/32, exFAT, NTFS, ext2/3/4, and HFS+ catalog-slack recovery have
  synthetic fixture tests.
- APFS and XFS have experimental on-disk-layout parser fixtures for partial
  deleted-file metadata recovery, not real-volume evidence. Btrfs has probe and
  synthetic tree-layout parser fixtures but no extent/chunk mapping, so non-empty
  content recovery is not implemented.
- Carved candidates are emitted only after a format-specific validator accepts
  them; that does not establish recovery accuracy on real-world data.
- Raw-device session and recovery destinations are checked against physical
  backing; raw-device behavior has not been tested against physical disks.
  For image files, the program checks that session, report, image, and recovery
  outputs use a different storage volume from the source. This check does not
  determine whether distinct volumes share one physical disk.
- The CLI can export JSON, HTML, and CSV reports. The GUI covers a subset of
  CLI capabilities.

See [`support-matrix.md`](support-matrix.md) and
[`VERIFICATION.md`](VERIFICATION.md) for the evidence and gaps.
The representative, source-linked product review is in the
[recovery software landscape](../research/COMPETITIVE_ANALYSIS.md).

## How to compare tools for a recovery case

Compare the exact filesystem, deletion/format scenario, image format, and
platform you need. Use a disposable test image with known file contents, record
which files each tool restores byte-for-byte, and publish the test image,
commands, tool versions, and system profile. Do not compare headline format
counts or scan speed unless the inputs and validation rules are equivalent.

For a failing or irreplaceable drive, stop using it and consider a professional
recovery service. Relift is not certified for forensic evidence acquisition,
partition repair, RAID reconstruction, or encrypted-volume recovery.
