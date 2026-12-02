# S-Tier session 2026-12-02 — research findings and implementation log

## Competitor research (what they do better, and what we adopt)

| Source | Capability they have | Relift status before this session | Action in this session |
|---|---|---|---|
| extundelete / ext4magic / unearth (Rust) | ext4 **jbd2 journal scan** to recover inodes whose extent tree was zeroed on delete | Not implemented (GAP_REPORT) | **Implement**: new `fs/jbd2.rs`, wired into `fs/ext.rs` |
| unearth (Rust) | HFS+ **catalog-slack** deleted file records | HFS+ probe only | **Implement** in `fs/hfs.rs` |
| R-Studio / TSK / winfr | NTFS **`$ATTRIBUTE_LIST` + named ADS** | Only unnamed `$DATA` | **Implement** in `fs/ntfs.rs` |
| R-Studio / DMDE / unearth | **LVM2** PV/VG/LV read-only assembly | MD RAID only | **Implement** new `lvm.rs`, surfaced via `relift lvm` + scan volumes |
| bulk_extractor | **Histograms** (email/domain/ccn/url/IP/ether), wordlists, more scanners (phone, SSN, IBAN, cookies, USB, base64, ZIP/gzip headers, EXIF) | `relift artifacts` has 10 kinds, no histograms/wordlist | **Extend** `triage.rs` + CLI `--histogram`/`--wordlist` + new kinds |
| foremost / scalpel / PhotoRec | **Config-file signature DBs** (header/footer rules) | `--custom-carver` JSON only | **Implement** `relift signatures import/export` (foremost-style conf) + `scan --signature-db` |
| Recuva / DMDE / R-Studio | **Recovery-chance / overwrite probability** per file | NTFS bitmap-reuse check only | **Extend** allocation-reuse scoring to FAT/exFAT/ext candidates |
| PhotoRec | 480+ extensions / ~300 families | 251 registry entries, validator-gated (already ahead on *validation* honesty) | Keep; registry already covers most families |
| digler | FUSE mount of scan results (Linux) | none | Deferred (platform-specific, needs fuse crate); documented |
| digler / PhotoRec | Plugin architecture | none | Deferred; custom signature DB + custom carvers cover the practical need |
| All commercial tools | Package-manager distribution | Submission guide only | **Add manifests**: Homebrew, winget, Scoop, AUR, Flathub, Snap, Chocolatey, Nix |
| CI best practice | Coverage gate | none | **Add llvm-cov job** to ci.yml |

License note: all adopted ideas are re-implemented in Rust inside this GPL-3.0-or-later
project; no third-party code is copied (GPL-2+ C code would be license-compatible
but is not drop-in for a Rust engine; ideas and on-disk format knowledge are what
matter and are public specifications).

## Implementation log

(entries appended as work lands; each item lands with unit/fixture tests and
docs updates: GAP_REPORT, support-matrix, CLI.md, CHANGELOG, README)

### Completed

| # | Item | Status | Details |
|---|------|--------|---------|
| 1 | ext4 JBD2 journal recovery | Done | `crates/relift-core/src/fs/ext.rs` — `build_journal`, `load_journal`, `journal_inode_segments`; zeroed-extent rebuild tested end-to-end (`recovers_ext4_zeroed_extents_from_jbd2_journal`, `ext4_journal_disabled_reports_unmapped_data`) |
| 2 | NTFS `$ATTRIBUTE_LIST` + named ADS | Done | `crates/relift-core/src/fs/ntfs.rs` — `ATTR_ATTRIBUTE_LIST` constant, `parse_attribute_list`, extension-record following (bounded 64), named ADS emitted as `file:stream`; fixture test adds `/streamed.txt:$ALTERNATE` |
| 3 | HFS+ catalog-slack recovery | Done | `crates/relift-core/src/fs/hfs.rs` — `parse_catalog_key`, `parse_linked_record`, `slack_scan_node`, `resolve_path`; linked + slack records recovered; `hfsplus_full_image` fixture with linked + slack deleted files; end-to-end test (`recovers_hfsplus_catalog_slack_files`) |
| 4 | LVM2 read-only assembly | Done | `crates/relift-core/src/lvm2.rs` — PV label parsing, text-format metadata parsing, LV segment mapping, `LvSource` virtual read-only source; CLI: `relift lvm detect|assemble|scan --pv --vg --lv [--session]` |
| 5 | FAT recovery-chance / overwrite scoring | Done | `crates/relift-core/src/fs/fat.rs` — `check_cluster_reuse` walks FAT entries for needed clusters; nonzero (reallocated) entries downgrade confidence to Partial |
| 6 | Signature DB import/export | Done | `crates/relift-core/src/carve.rs` — `parse_signature_db`, `compile_signature_db`, `export_signature_db`; CLI: `--signature-db <PATH>` (import), `--signature-db-export <PATH>` (export) |
| 7 | Package-manager manifests | Done | `packaging/chocolatey/`, `packaging/nix/` added; existing Homebrew, winget, Scoop, AUR, Flatpak, Snap verified |
| 8 | CI coverage job | Done | `.github/workflows/ci.yml` — cargo-tarpaulin coverage job, Codecov upload |
| 9 | Docs updates | Done | CHANGELOG.md, GAP_REPORT.md, support-matrix.md, CLI.md |

### Deferred

| # | Item | Reason |
|---|------|--------|
| A | bulk_extractor-style histograms/wordlist + new scanner kinds | `triage.rs` and `relift artifacts` exist; histogram/wordlist not yet implemented |
| B | FUSE mount (digler) | Platform-specific; needs fuse crate |
| C | Plugin .so architecture | Custom signature DB + custom carvers cover the practical need |
