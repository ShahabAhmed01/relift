# S-Tier Session Plan (2026-12-01)

Deep analysis complete. Baseline: Rust workspace (relift-core / cli / gui / testkit /
bench), ~250 registered carve formats with validators, metadata recovery for
FAT/exFAT/NTFS/ext2-4, E01 + VHD/VHDX/VMDK/QCOW2/VDI readers, imaging with
checkpoint resume + ddrescue-style rescue, MCP server, Tauri GUI, 190+ tests.

Competitor research (PhotoRec/TestDisk, DMDE, R-Studio, Autopsy/Sleuth Kit,
Ghost Recover, ddrescue, Recuva, Windows File Recovery) shows the remaining
gaps where leaders are ahead:

1. **RAID reassembly** (Ghost Recover, DMDE, R-Studio) — Relift only detects the
   signature. -> read-only virtual RAID assembly (md superblocks 0.90/1.x +
   blind geometry; linear/0/1/4/5/6/10; parity reconstruction of missing
   members) as a `ReadOnlySource`, plus `relift raid detect|scan|image`.
2. **Content-hash dedup + entropy screening of carves** (Ghost Recover) —
   Relift records an entropy hint but never dedups. -> `--dedup` at scan time.
3. **ZIP64 dedicated validator** — tracked gap in GAP_REPORT. -> `zip64` format.
4. **Signature DB export/import** (Foremost/Scalpel-style) — Relift has custom
   carvers but no registry export. -> `relift signatures export|validate` +
   `--carver-db`.
5. **Local web API** (Ghost Recover serves 127.0.0.1:3030) — Relift has CLI/GUI/
   MCP but no HTTP API. -> `relift serve` loopback-only read-only HTTP API with
   Range-capable content streaming.

Licensing note: Relift is GPL-3.0-or-later. All new code here is original Rust
written against public on-disk format specifications (md superblock layout,
ZIP64, etc.); no third-party code is copied. Permissively licensed ideas
(MIT/Apache/BSD/GPL) would be compatible if vendored later, with attribution.

## Implementation order

1. `crates/relift-core/src/raid.rs` + lib.rs export + CLI `raid` subcommand
   (+ `recover --raid-member`) + tests.
2. `--dedup` (CarveOptions/ScanRequest/SessionOptions/CLI/config) + tests.
3. `zip64` validator + registry/docs count updates + tests.
4. `relift signatures export|validate` + `--carver-db` + tests.
5. `crates/relift-core/src/serve.rs` + `relift serve` CLI + tests.
6. Docs: README, docs/src/CLI.md, GAP_REPORT, support-matrix, formats.md,
   llms.txt, AGENTS.md recipes, S_TIER_PROGRESS_REPORT.
7. `cargo fmt`, `clippy -D warnings`, full `cargo test --workspace`.
