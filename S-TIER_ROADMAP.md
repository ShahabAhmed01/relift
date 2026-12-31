# Relift S-Tier Roadmap — Dominating Free Data Recovery

**Goal:** Make Relift the best free, open-source, cross-platform data recovery tool in the world — better than every commercial and open-source competitor on every dimension that matters: safety, features, speed, validation, and usability.

**License:** GPL-3.0-or-later (remains free forever; no paid tiers, no feature gating, no telemetry, no cloud).

---

## Current State (v1.0.0)

| Dimension | Status | Gap vs leaders |
|---|---|---|
| Filesystem metadata | FAT/exFAT/NTFS/ext4 validated; HFS+/APFS/Btrfs/XFS/ZFS/F2FS/ReFS/ReiserFS/ISO/UDF experimental | No APFS/Btrfs/XFS extent mapping; no real-media validation |
| Signature carving | 480 registered IDs, validator-gated | Fragmented reconstruction limited to narrow JPEG RST, PNG chunk-CRC, ZIP entry-CRC, Ogg page-CRC/serial-sequence, GZIP streaming-deflate/CRC-32/ISIZE, MP4/ISO-BMFF box-sequence, and PDF `startxref`/xref-chain reassembly; no general block-graph reassembly |
| Encryption | LUKS1/LUKS2 and BitLocker unlock implemented (passphrase/keyfile; recovery key/password/BEK/clear key; `relift unlock --out`, `scan --unlock`) | No APFS FileVault/VeraCrypt; no OS-produced validation media yet |
| RAID/Storage | MD RAID detect + read-only assembly/image of linear/0/1/4/5/6/10-near, one-missing parity rebuild, mirror fallback, blind geometry; LVM detect only | No DDF/Storage Spaces/VMFS/NAS; no mdadm/physical validation; no RAID10 far/offset; no encrypted members |
| Imaging/rescue | ddrescue maps, rescue state machine, domain rescue | No reverse/fill/generate; no real-ddrescue interop validation; no bootable media |
| Forensic triage | YARA, EVTX, WinArt, SQLite, browser, email, docmeta, registry, artifacts, exif, entropy, mobile backup host-directory scan/export (iOS Manifest.db + Android trash), VSS shadow-copy listing/reconstruction (`relift vss`) | No live-phone acquisition or encrypted-backup decryption; VSS not yet validated against real Windows-created shadow copies; no case-journal/PDF-report integration |
| UX/Automation | CLI, Tauri GUI, HTTP API, 43 MCP tools | No TUI; no live pause; GUI accessibility unmeasured; no bootable media |
| Validation | Synthetic fixtures + 12-case loopback + 1 RELIC run + 1 SSD lab | No public-corpus scorecard; no independent reruns; unsigned releases |
| Distribution | MSM/Deb/RPM/AppImage/MSI/NSIS + packaging dirs | Unsigned/notarized; no accepted package-manager submissions |

---

## S-Tier Feature Plan (Priority Order)

### P0 — Credentialed Encryption Unlock (the #1 gap)

Commercial tools (R-Studio, UFS Explorer, Stellar, DMDE) recover from BitLocker, LUKS/LUKS2, FileVault, and VeraCrypt volumes. Relift currently only *detects* them. Without unlock, Relift cannot serve the most common real-world scenario: an encrypted drive that won't boot.

| Item | Description | Difficulty | Acceptance |
|---|---|---|---|
| P0-1 | **DONE (core + CLI + tests).** **LUKS1/LUKS2 pure-Rust decryption** — PBKDF2/Argon2 key derivation, AES-XTS payload decryption, multiple key slots, volume offset, `relift unlock --out` to a separate volume. Validated with IEEE P1619/RFC vectors and independent Python-generated fixtures. Remaining: cryptsetup/OS-produced known-answer media; AES-CBC non-XTS ciphers fail closed | 5 | Unlock LUKS1/LUKS2 test images with known passphrases/keyfiles; fail closed on wrong credentials; no key logging |
| P0-2 | **DONE (core + CLI + tests).** **BitLocker decryption** — FVEK recovery from recovery key / password / startup key / clear key, AES-CCM key-wrap verification, AES-CBC/XTS payload decryption, `relift unlock --out`, `scan --unlock` | 5 | Unlock BitLocker images with 48-digit recovery key, password, or `.BEK`; TPM/SID protectors documented as unsupported. Validated with independent Python-generated fixtures; BitLocker-tool-produced media pending |
| P0-3 | **VeraCrypt decryption** — AES/Serpent/Twofish cascades, PBKDF2/HMAC-Whirlpool/SHA-512, hidden volume support | 5 | Unlock VeraCrypt containers/volumes with known passwords; fail closed on wrong credentials |
| P0-4 | **APFS/FileVault 2 decryption** — XTS payload decryption, decmpfs methods 3/4/7/8 | 5 | Unlock APFS images with known password; snapshot access after unlock |
| P0-5 | **DONE.** `unlock` command, `DecryptedSource` wrapper, and `scan --unlock` are implemented for LUKS1/LUKS2 and BitLocker (scan runs against the decrypted view; recovery uses a separate plaintext image from `relift unlock --out`) | 4 | Encrypted source opens read-only, credential gated, decrypted bytes stream to scanner |

### P0 — Real-Media Validation & Scorecard

| Item | Description | Acceptance |
|---|---|---|
| P0-6 | **Woodblock-seeded fragmented corpus** — deterministic contiguous, reversed, braided, nested, ambiguous fragments across JPEG/PNG/PDF/ZIP/MP4 | Ground-truth JSON with exact offsets/sizes/hashes |
| P0-7 | **Public-corpus harness** — CFReDS/DFRWS/Digital Corpora images with redistribution rights recorded; score Relift vs PhotoRec/TSK under exact/partial/unusable rules | Published scorecard with commands, hashes, RSS/time |
| P0-8 | **OS-created loopback lab** — FAT32/exFAT/NTFS/ext4/HFS+/APFS deletion + quick-format + overwrite cases, multi-run | Raw commands, image hashes, tool versions, unexpected outputs |

### P0 — Phased Domain Rescue (complete SalvageMap-equivalent)

| Item | Description | Acceptance |
|---|---|---|
| P0-9 | **Phase 0: partition tables/VBRs** — read first | Metadata ranges prioritized before data |
| P0-10 | **Phase 1: filesystem catalog** — NTFS $MFT, ext inode tables, HFS+ catalog, secondary extent metadata | Directory structure recovered before file data |
| P0-11 | **Phase 2: directories** — directory entries and paths | Named file recovery possible before bulk data |
| P0-12 | **Phase 3: user-selected files** then remaining allocated extents | Domain maps from parsed metadata, not re-reads |
| P0-13 | **Reverse/fill/generate/domain modes** — ddrescue interoperability | Round-trip with real ddrescue 1.30 maps |
| P0-13a | **DONE.** **ddrescue fill-mode parity (`relift fill`)** — marks bad/untried ranges in a copy with cyclic pattern restarting per run; dry-run, create-new output, map validation | Round-trip with ddrescue 1.30 fill maps; 8 unit tests |
| P0-13b | **DONE.** **Terminal UI (`relift tui`)** — headless/SSH recovery with safety state machine matching CLI; explicit mode, dry-run plan, typed RECOVER confirmation | 13 unit tests covering consent, confirmation, cancellation, pagination |

### P0 — Platform & Distribution

| Item | Description | Acceptance |
|---|---|---|
| P0-14 | **Code signing & notarization** — Windows Authenticode, macOS Developer ID + notarization | Signed release assets, SBOMs, provenance attestations |
| P0-15 | **Package-manager acceptance** — Homebrew, Scoop, winget, AUR, Snap, Flatpak, Chocolatey | At least 3 accepted submissions with clean-install evidence |
| P0-16 | **Bootable rescue media** — WinPE + Linux ISO, UEFI + legacy BIOS | Network-free, source/destination separation, signed hashes |

### P1 — Filesystem Depth

| Item | Description |
|---|---|
| P1-1 | **Btrfs extent + chunk mapping** — real deleted-file content recovery, not metadata-only |
| P1-2 | **XFS extent mapping** — B+tree-mapped files, real content |
| P1-3 | **APFS snapshots** — enumerate snapshots, recover from snapshot |
| P1-4 | **ext4 journal forensics** — JBD2 directory-block history **DONE (2026-12-26: journaled directory blocks restore deleted-file names + parent paths; inode-table copies restore extents/sizes; `ext4_journal_dir_image` fixture + e2e tests)**; time-window selection, magic/disaster modes remain |
| P1-5 | **HFS+ real-media validation** — move from fixture-validated to real-volume validated |

### P1 — Fragment Reconstruction

| Item | Description |
|---|---|
| P1-6 | **Block-graph fragment reassembly** — JPEG, PNG, PDF, ZIP, MP4 with block ownership, non-overlap, alternative layouts |
| P1-7 | **Woodblock + Scalpel 3 fragmentator** — independent fragment ground truth, exactness and false-positive scoring |

### P1 — Forensic & Case Workflow

| Item | Description |
|---|---|
| P1-8 | **DONE (2026-12-31).** **VSS / Shadow Copy browsing** — pure-Rust decoder
  (`crates/relift-core/src/vss.rs`) for the VSS volume header at offset
  `0x1e00`, the linked snapshot catalog, store block lists with forwarders/
  overlays, block-range lists, and current/previous unused-block bitmaps.
  `relift vss <source>` lists snapshots (GUIDs, creation times, machine names,
  store locations); `--store N --out FILE` reconstructs one snapshot to a new
  image on a separate volume, refused when reconstruction metadata has any
  problem. The reconstructed view is a `ReadOnlySource`. 25 fixture unit tests;
  not yet validated against real Windows-created shadow copies. No libvshadow
  dependency; no AGPL code. |
| P1-9 | **Chain-of-custody case report** — PDF + HTML evidence inventory, source hashes, tool version, timestamps, operator notes, read-back manifest. **PDF evidence report DONE (2026-12-26: `relift report --format pdf`, dependency-free PDF 1.4 writer, PyPDF2-validated); read-back manifest DONE (2026-12-29: `relift recover --readback-manifest`, `relift-core::readback` re-reads every output and records size/SHA-256 match); case-journal operator-note integration remains** |
| P1-10 | **Read-only partition-table export + virtual mount** — export MBR/GPT/APM map; mount reconstructed volumes read-only (FUSE) |

### P1 — Triage & Intelligence

| Item | Description |
|---|---|
| P1-11 | **Per-drive SSD/TRIM status** — **PARTIAL (2026-12-29):** drive-reported capability from smartctl `trim`/`rotation_rate` and ATA IDENTIFY (`ssd_trim.rs`) now appears in `relift health`/`relift_health` as `is_solid_state` + `trim` (support/DRAT/RZAT), and hints note TRIM risk. Per-block TRIM/UNMAP probing (`query_trim_state`) remains explicitly unknown, and capability is not OS enablement or proof a block was trimmed |
| P1-12 | **Local offline AI triage** — on-device candidate ranking, no uploads, user override |
| P1-13 | **Mobile backup recovery** — **DONE (2026-12-29):** `mobile_backup.rs` parses iPhone/iPad `Manifest.db` live + carved SQLite rows (with WAL/journal companions), maps blobs, reports missing-blob name-only entries, falls back to unresolved blobs, and maps Android `.trashed-*` files; `relift mobile` exports create-new after dry-run/destination checks and MCP `relift_mobile` scans read-only. Live-device acquisition and encrypted-backup decryption are out of scope |

### P2 — Ecosystem

| Item | Description |
|---|---|
| P2-1 | **Plugin/carver marketplace** — signed plugins, validator tests, provenance, revocation |
| P2-2 | **Network recovery** — authenticated encrypted remote session, read-only source, opt-in |
| P2-3 | **TUI** — **DONE (2026-12-31):** safety-first state machine with explicit mode selection, dry-run plan, typed RECOVER confirmation, single-worker guard, core cancellation, 13 unit tests |

---

## What "Better Than Every Competitor" Means

| Capability | Relift (after S-Tier) | PhotoRec | R-Studio/UFS | TestDisk | ddrescue |
|---|---|---|---|---|---|
| Free / open source | Yes (GPLv3) | Yes | No | Yes | Yes |
| Cross-platform CLI+GUI+MCP+TUI | Yes | TUI only | GUI only | TUI/GUI | CLI |
| Read-only by construction | Yes | Yes | Partial | Partial | Yes |
| Destination safety enforcement | Yes | No | No | No | N/A |
| Validator-gated carving | Yes | Paranoid mode | Yes | N/A | N/A |
| Encryption unlock | **Yes (P0)** | No | Yes | No | No |
| RAID 5/6 missing-member | **Yes (P0/P1)** | No | Yes | Partial | No |
| Phased domain rescue | **Yes (P0)** | No | Yes | No | Yes (reference) |
| Bootable rescue media | **Yes (P0)** | No | Yes | No | No |
| Code-signed releases | **Yes (P0)** | No | Yes | No | No |
| Case/chain-of-custody | **Yes (P1)** | No | Limited | No | No |
| VSS shadow copies | **Yes (P1)** | No | Yes | No | No |
| Public validation scorecard | **Yes (P0)** | No | No | No | No |
| No telemetry / offline | Yes | Yes | No | Yes | Yes |

---

## Implementation Sequence

1. **Week 1:** LUKS1/LUKS2 pure-Rust decryption + BitLocker via libbde adapter sketch
2. **Week 2:** VeraCrypt + APFS/FileVault decryption; encrypted scan workflow
3. **Week 3:** Phased domain rescue (metadata-first phases); reverse/fill/generate
4. **Week 4:** Woodblock validation corpus + public-corpus scorecard harness
5. **Week 5:** Btrfs/XFS extent mapping; APFS snapshots
6. **Week 6:** Block-graph fragment reconstruction; VSS shadow-copy browsing
   (**DONE ahead of schedule, 2026-12-31**: pure-Rust `relift vss` implemented
   and fixture-tested).
7. **Week 7:** Chain-of-custody case reporting (PDF); read-only virtual mount
8. **Week 8:** Code signing/notarization; package-manager submissions; bootable media

---

**Principle:** Every new feature keeps Relift read-only on the source, destination-separated, credential-gated, fail-closed, and locally auditable. No telemetry, no accounts, no paid tiers, ever.
