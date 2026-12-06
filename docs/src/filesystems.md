# Filesystem support reference

This document summarizes what the current parsers implement. The status and test evidence are in the [support matrix](support-matrix.md). A parser being present does not establish recovery accuracy on a real volume.

## Fixture-tested parsers

### FAT12, FAT16, FAT32

The parser reads directory entries, long file names, and cluster chains. Deleted data may be incomplete when allocation metadata has been cleared or clusters have been reused. The short-name deletion marker loses its first byte.

### exFAT

The parser reads directory entry sets and uses allocation metadata and the NoFatChain flag. Recovery can be incomplete when the expected FAT chain is unavailable or the file data has been overwritten.

### NTFS

The parser reads MFT records, resident and non-resident data, runlists, sparse runs, ATTRIBUTE_LIST continuation records, named alternate data streams, $I30 slack, and LZNT1-compressed data. It does not decrypt EFS or replay the USN journal or LogFile. Recycle Bin and USN artifacts are available through separate triage commands.

### ext2, ext3, ext4

The parser reads inode metadata, supported block/extent mappings, directory entries, sparse extents, and unwritten extents. It can recover older inode copies from usable JBD2 journal blocks but does not replay the journal. It does not recover inline data larger than 60 bytes, decrypt fscrypt data, or support bigalloc. Deletion and reuse can remove the metadata needed to locate content.

## Experimental parsers

HFS+ has fixture-validated catalog B-tree recovery, including slack-recovered
orphaned records. APFS, Btrfs, and XFS parsers are wired into scanning.
Deterministic probe fixtures and end-to-end detection tests exist
(`probe_identifies_hfsplus`, `probe_identifies_apfs`, `probe_identifies_btrfs`,
`probe_identifies_xfs`). Btrfs additionally has synthetic tree-layout parser
fixtures for headers, items, inodes, and directory entries, but no extent or
chunk mapping, so non-empty deleted-file content is not recoverable. APFS/XFS
have experimental parser-tested partial deleted-file metadata recovery with the
limits described in the support matrix. Treat these paths as experimental.
Snapshot enumeration, encryption, hardlink resolution, and other
filesystem-specific cases are incomplete; see [limitations](limitations.md).

## Experimental recovery in additional parsers

ReFS, F2FS, ZFS, ReiserFS, ISO 9660, and UDF have parser fixtures for partial
metadata recovery. They have no real-volume validation; paths and content
locations can be incomplete, and ISO/UDF extraction is not deleted-file recovery.

## Scan mode

Quick mode scans supported filesystem metadata. Deep mode also runs the registered signature validators. The separate `partitions-scan` command searches for lost partition boot-sector signatures and stores its results in a catalog-only session; it does not reconstruct partition tables or recover files directly. See [CLI](CLI.md) for exact options.

## Evidence boundary

Current metadata recovery evidence is from deterministic synthetic FAT32,
exFAT, NTFS, ext4, and HFS+ fixtures. Btrfs has synthetic tree-layout parser
tests but no content-extent mapping. No real physical volume or representative
real-media corpus has been validated. For details, use the [support
matrix](support-matrix.md), [limitations](limitations.md), and [gap
report](GAP_REPORT.md).
