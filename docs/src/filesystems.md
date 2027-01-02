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

The parser reads inode metadata, supported block/extent mappings, directory entries, sparse extents, and unwritten extents. Inline data up to 60 bytes in `i_block` and longer inline data in the inode-body `system.data` xattr are recovered; inline data in external xattr blocks is refused. It can recover older inode copies from usable JBD2 journal blocks but does not replay the journal. It does not decrypt fscrypt data or support bigalloc. Deletion and reuse can remove the metadata needed to locate content.

### HFS+

Catalog B-tree leaf-node parsing recovers linked and slack-recovered deleted
records with original paths via thread records, validated end to end on a
synthetic fixture (`recovers_hfsplus_catalog_slack_files`).

### APFS

Old file-system tree node scanning recovers deleted inodes and directory
records from checksummed leaf nodes preserved in free space, with extent
mapping, validated end to end on a synthetic fixture (`recovers_apfs_deleted_files`).

## Quarantined experimental parsers

Btrfs, XFS, ReFS, F2FS, ZFS, ReiserFS, ISO 9660, and UDF are identified and
reported, but their experimental metadata parsers do **not** run in normal
scans. The audit found incompatible real-layout assumptions and unproven extent
mappings in these paths. Isolated byte-built parser fixtures remain useful for
robustness work, but they are not recovery-support evidence. Deep carving
remains available. Each parser must pass independently produced real-format
images with exact bytes, correct live/deleted semantics, and bounded
malformed-input behavior before it can return to normal recovery.

LVM2 linear+striped detect/assemble/scan and Linux MD RAID
linear/0/1/4/5/6/10-near detect/assemble/image are implemented read-only and
destination-safe on member images, but have not yet been validated against
mdadm-created or physical arrays. Mirror/thin/clustered LVM, DDF layouts 8-10,
and RAID10 far/offset layouts fail closed.

## Scan mode

Quick mode scans supported filesystem metadata. Deep mode also runs the registered signature validators. The separate `partitions-scan` command searches for lost partition boot-sector signatures and stores its results in a catalog-only session; it does not reconstruct partition tables or recover files directly. See [CLI](CLI.md) for exact options.

## Evidence boundary

Current normal-path metadata evidence is from deterministic synthetic
FAT12/16/32, exFAT, NTFS, ext2/3/4, HFS+, and APFS fixtures, including dedicated
FAT12/16 and ext2/ext3 end-to-end fixtures, ext4 inline-data coverage, HFS+
catalog-slack recovery, and APFS old-node recovery. Real-media validation of
those parsers remains pending. OS-created loopback runs provide
additional narrow evidence, not a representative physical-media study. For
details, use the [support matrix](support-matrix.md),
[limitations](limitations.md), and [gap report](GAP_REPORT.md).
