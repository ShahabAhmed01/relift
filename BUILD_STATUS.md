# Build and verification status

**Last local verification:** 2026-12-07, Windows 11 x86_64
**Toolchains:** Rust 1.100.0 stable MSVC (MSRV 1.95), Node.js 26.13.0

## Current local checks

| Check | Result |
|---|---|
| Rust formatting | PASS: `cargo fmt --all -- --check` |
| Workspace tests | PASS: 518 tests, `cargo test --workspace --all-targets --locked` |
| Rust lints | PASS: `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| Rust documentation | PASS: `RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --locked` |
| Optimized workspace build | PASS: `cargo build --release --workspace --locked` |
| Release CLI smoke test | PASS: version JSON and exFAT main/backup boot-region checks |
| Svelte and TypeScript | PASS: `npm run check`, 0 errors and 0 warnings |
| Frontend production build | PASS: `npm run build` |
| Windows Tauri bundle build | PASS: `npm run tauri build` produced x64 MSI and NSIS installers; not installed |
| Full npm dependency audit | PASS: `npm audit --audit-level=low`, 0 known vulnerabilities |
| Rust dependency/license policy | PASS: `cargo deny check` advisories/bans/licenses/sources ok; non-blocking duplicate-crate and unmatched-license-allowance warnings remain |
| Linux/macOS cross-check | BLOCKED LOCALLY: target C toolchain unavailable for `wasmtime`; CI run 47729869660 passed on both platforms and Linux MSRV 1.95 |
| Markdown links | PASS: `node scripts/check-links.mjs` |
| Text encoding | PASS: `node scripts/check-encoding.mjs` |
| Documentation consistency | PASS: `node scripts/check-docs-consistency.mjs`, 480 registered carve identifiers |
| Candidate-page scale benchmark | PASS: generated 500k-row JSONL; page query 585 ms and global selection summary 542 ms median on this Windows host |
| Release metadata check | PASS: Cargo, Tauri, npm, lockfile, and citation versions agree at 1.0.0; tag mismatch and branch-dispatch cases rejected |
| Release-target safety tests | PASS: 6 Node tests cover new/draft/published tags, HTTP failures, malformed responses, and encoded tags |

Carver regression note (2026-12-05): the UFS and E57 markers no longer use all-zero signatures (which matched every zero byte and made a 35 MiB full-format debug carve take ~160 s); they now use the real UFS superblock magic at offset `0x55C` and the E57 `ASTM-E57` header. MPEG-TS rejects isolated `0x47` bytes with a cheap precheck. After the fix the same debug carve runs in 2.38 s and a 1 MiB zero-filled image produces zero signature hits.

The test suite uses deterministic synthetic fixtures. It does not establish
recovery accuracy on real media. No physical device was accessed. Commit
`9367332` was pushed and [CI run 47729869660](https://github.com/ShahabAhmed01/relift/actions/runs/47729869660)
passed all test, seeded fuzz, coverage, documentation, dependency, and release
CLI gates.
