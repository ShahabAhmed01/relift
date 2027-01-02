# Forensic Use and Evidence Handling

Relift is a data-recovery utility, not a certified forensic acquisition tool.
It has no case-management mode, full-source hash manifest, investigator fields,
hardware write-blocker control, or trusted chain-of-custody log. DFXML byte-run
export and SHA-256 read-back verification exist, but scan resume is a crash-
recovery convenience, not a custody control. Do not describe its output as a
validated forensic image or a complete chain-of-custody record.

For legally or professionally consequential evidence, follow your
organization's procedures and applicable standards. Use a hardware write
blocker and a validated forensic acquisition tool when required. Have a
qualified examiner review the acquisition and analysis plan.

## Safer recovery workflow

1. Stop using the source device. Do not write recovered output back to it.
2. Confirm the source and destination with the operator. The destination must
   be a different physical volume.
3. If appropriate, create a raw image on the separate destination. Relift's
   image command writes a SHA-256 manifest, can resume from durable prefix
   checkpoints, retries unreadable sectors, and can export a ddrescue-compatible
   mapfile. With `--rescue` it runs the full copy → trim → sweep → scrape →
   retry state machine, and `--rescue-mapfile` imports an existing
   ddrescue-compatible mapfile. It is not a forensic acquisition substitute.
4. Scan the image, review candidates, and run a dry-run recovery.
5. Recover only after confirming the dry-run and destination. Keep the image,
   session directory, report, and recovered output under controlled storage.

Example for an already-created raw image:

```sh
relift scan /evidence/source.img --session /work/session --mode quick
relift list /work/session --json
relift recover /work/session --dest /recovery --dry-run
# After reviewing the plan and confirming /recovery is a separate physical volume:
relift recover /work/session --dest /recovery
relift report /work/session --format dfxml --out /work/report.dfxml
```

For metadata plus carving, use `--mode deep`. Raw device paths, permissions,
and destination checks vary by operating system; see
[`support-matrix.md`](support-matrix.md).

## What the session records

The session directory stores a versioned JSON header, candidate JSONL records,
recovery-result JSONL records, and a README. The source identity uses a
fingerprint derived from source size and sampled bytes; it is not a cryptographic
hash of every source byte. Recovered output files are SHA-256 verified by
default after writing. The image manifest contains the image copy's hash.

These records are useful for repeatable recovery work, but are not a tamper-proof
audit log and do not replace independent evidence acquisition, full-source
hashing, timestamps from a trusted clock, or examiner notes. Preserve copies
and compute any hashes required by your procedure independently.

## Important limits

- The source abstraction is read-only, but this alone does not certify forensic
  soundness or prevent the operating system from changing a mounted source.
- For raw-device sources, Relift checks destination physical backing and fails
  closed when it cannot establish separation. For image-file sources, Relift
  checks that sessions and recovery destinations use a different storage
  volume from the image and fails closed when volume identity is unknown. The
  check does not determine whether separate volumes share one physical disk.
- E01/S01, VHD/VHDX, QCOW/QCOW2, and VDI are experimental fixture-tested
  readers. VMDK, AFF4, DMG/UDIF, Parallels, Ex01, and L01 must be converted to
  raw with a validated external tool.
- Normal metadata recovery has deterministic FAT12/16/32, exFAT, NTFS,
  ext2/3/4, HFS+, and APFS fixture evidence and narrow OS-created loopback
  runs, not representative physical-media validation. Btrfs, XFS, ReFS, F2FS,
  ZFS, ReiserFS, ISO 9660, and UDF metadata parsers are quarantined from normal
  scans.
- Relift can verify and decrypt LUKS1/LUKS2, BitLocker, and VeraCrypt
  non-system file-based volumes with known credentials (`relift unlock --out`
  to a separate plaintext image, or `scan --unlock` to scan the decrypted view
  without writing plaintext). It does not decrypt APFS FileVault. LVM2
  linear/striped detect/assemble/scan is implemented read-only with destination
  safety against PV member images; Linux MD RAID assembly/image is implemented
  for member images (linear/0/1/4/5/6/10-near) with formula and
  independent-fixture validation, not mdadm/physical-array validation.
  Partition repair is planning-only; nothing is written to media.
- There is no `--forensic`, `--case-id`, or `--investigator` mode. SHA-256
  recovery verification is on by default and can be disabled with `--no-verify`;
  JSON/CSV/HTML/DFXML reports are available.

See [`limitations.md`](limitations.md), [`GAP_REPORT.md`](GAP_REPORT.md), and
[`VERIFICATION.md`](VERIFICATION.md) for current support and evidence status.
