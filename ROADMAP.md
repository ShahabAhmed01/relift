# Roadmap

This roadmap lists open work only. The authoritative support and release gaps are in `docs/src/GAP_REPORT.md` and `docs/src/VERIFICATION.md`. The latest implementation review is [`docs/research/HARDENING_2026-12-16.md`](docs/research/HARDENING_2026-12-16.md); the earlier source-linked audit is in [`docs/research/S_TIER_AUDIT_2026-12-06.md`](docs/research/S_TIER_AUDIT_2026-12-06.md). No dates are promises.

## Priority 1: Independent evidence and safety

- Produce a current-revision, full-schema operating-system-created loopback matrix and preserve sanitized raw JSON, hashes, commands, exact/partial/missing outcomes, and verified multi-run fragmentation durably rather than only in expiring artifacts.
- Expand the single RELIC NTFS Quick result into repeated current-revision Quick/Deep runs and a legally redistributable public corpus from CFReDS, DFRWS, Digital Corpora, and NIST/CFTT carving fixtures with independently documented ground truth; compare Relift, PhotoRec, Autopsy, and TSK under one protocol.
- Differential-test real ddrescue mapfiles and interrupted output in both directions with injected read failures.
- Audit every experimental filesystem parser against OS-created images, beginning with APFS/XFS content extents and Btrfs extent/chunk mapping.
- Run sustained parser fuzzing, retain minimized crash/hang corpora, and measure full-app memory and responsiveness on large sessions.
- Validate physical-device behavior only in an approved, controlled setup; autonomous tests remain limited to synthetic images.

## Priority 2: Recovery depth and product scope

- Build an evidence-aware fragmented-file reconstruction engine with block coverage, alternative layouts, and independently generated fragment ground truth. Start with one format rather than adding more marker-only registrations.
- Extend ext3/ext4 JBD2 recovery to directory history and deletion-time windows, validated against ext4magic/extundelete workflows.
- Implement Btrfs content extents and APFS snapshot-aware recovery only with independent fixtures. Credential-based encryption requires valid and invalid OS-produced key-metadata tests.
- Validate degraded/missing-member RAID behavior and ambiguous blind geometry; report alternatives rather than guesses.
- Add Ex01/L01 readers only with format-specific validation and independent fixtures. Graduate the existing experimental E01/VHD/VHDX/QCOW2/VDI readers using real tool-produced media; keep quarantined formats closed until equivalent evidence exists.
- Complete localization/RTL, keyboard and screen-reader accessibility, reduced motion, and GUI staged-rescue/map-coverage workflows. Standard desktop imaging is implemented.
- Reassess a TUI only when there is a concrete supported use case.

## Priority 3: Trustworthy distribution

- Configure Windows code signing and Apple Developer ID signing/notarization; add reproducible build/provenance evidence alongside the existing checksum manifests and SBOMs.
- Validate clean install, upgrade, portable, and uninstall paths for every published bundle.
- Address package-manager reviewer feedback and obtain actual acceptance; manifest presence is not distribution evidence.
- Refresh verified GUI captures and publish benchmark results with raw data and methodology rather than superiority claims.

Do not represent a roadmap item as implemented until its tests and evidence are added to the support matrix and verification record.
