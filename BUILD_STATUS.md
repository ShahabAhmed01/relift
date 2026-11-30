# Build and verification status

**Last local verification:** 2026-11-28, Windows 11 x86_64
**Toolchains:** Rust 1.100.0 MSVC, Rust 1.90.0 MSVC, Node.js 26.13.0

## Current local checks

| Check | Result |
|---|---|
| Rust formatting | PASS: `cargo fmt --all -- --check` |
| Workspace tests | PASS: 165 tests, `cargo test --workspace --all-targets` |
| Rust lints | PASS: `cargo clippy --workspace --all-targets -- -D warnings` |
| Rust documentation | PASS: `cargo doc --workspace --no-deps` |
| Svelte and TypeScript | PASS: `npm run check`, 0 errors and 0 warnings |
| Frontend production build | PASS: `npm run build` |
| Windows Tauri bundle build | PASS: `npm run tauri build` produced x64 MSI and NSIS installers; not installed |
| Full npm dependency audit | PASS: `npm audit --audit-level=low`, 0 known vulnerabilities |
| Rust dependency/license policy | PASS: `cargo deny check`; emits non-blocking duplicate-crate and unmatched-license-allowance warnings |
| Linux core cross-compilation | PASS: `cargo check -p relift-core --all-targets --target x86_64-unknown-linux-gnu`; full workspace cross-check is unavailable without the Tauri `libdbus` sysroot |
| Markdown links | PASS: `node scripts/check-links.mjs`, 61 Markdown files |
| Text encoding | PASS: `node scripts/check-encoding.mjs`, 156 text files |
| Documentation consistency | PASS: `node scripts/check-docs-consistency.mjs`, 165 tests and 154 registered carve identifiers |
| Candidate-page scale benchmark | PASS: generated 500k-row JSONL; page query 585 ms and global selection summary 542 ms median on this Windows host |
| Release metadata check | PASS: Cargo, Tauri, npm, lockfile, and citation versions agree at 0.1.0; tag mismatch and branch-dispatch cases rejected |
| Release-target safety tests | PASS: 6 Node tests cover new/draft/published tags, HTTP failures, malformed responses, and encoded tags |

The test suite uses deterministic synthetic fixtures. It does not establish
recovery accuracy on real media. No physical device was accessed. This working
tree has not been pushed, so these changes do not have a new GitHub Actions CI
run.

The candidate-page benchmark uses generated JSONL records and Criterion's
10-sample local run. It measures backend query latency, not full GUI response
time or process memory. Page candidate retention is capped at 250 records;
manual selection exceptions grow with the number of exceptions.
The release workflow now gives write permission only to artifact-upload jobs,
rejects mismatched or non-tag releases, refuses to overwrite a published
release, validates the source before building, and waits for CLI and GUI SBOM
generation before producing a 14-entry SHA-256 manifest (12 binary assets and
two SBOMs). The updated workflow has not yet run on GitHub Actions; the working
tree has not been pushed.

## Existing release evidence

The [v1.0.0 GitHub release](https://github.com/ShahabAhmed01/relift/releases/tag/v1.0.0)
is marked stable and has 12 distributable assets plus `SHA256SUMS`. Assets are
unsigned and macOS bundles are not notarized. The release tag says `v1.0.0`,
while packaged application metadata and asset filenames say `0.1.0`. A dated
static checksum comparison is recorded in
[`docs/RELEASE_READINESS.md`](docs/RELEASE_READINESS.md); it does not
authenticate the publisher. No package-manager submission has been accepted.

Earlier cross-platform CI evidence is linked from the release and verification
records. It predates the current working-tree changes and is not evidence that
this update passed remote CI. A fresh `npm run tauri build` on 2026-11-28
produced the Windows x64 MSI and NSIS bundles. They were built but not
installed; clean install/uninstall behavior remains unverified.

## Workspace

- `crates/relift-core`: recovery engine, filesystem parsers, source/output safety
- `crates/relift-cli`: CLI and machine-readable interfaces
- `crates/relift-gui`: SvelteKit frontend
- `crates/relift-gui/src-tauri`: Tauri desktop backend
- `crates/relift-testkit`: deterministic synthetic fixtures
- `crates/relift-bench`: Criterion benchmark harness

## Open verification gaps

Real-media validation, cross-platform runtime coverage for image-file volume
checks, long-duration fuzzing, performance targets, macOS raw-device behavior, signed
and reproducible release artifacts, clean-installer testing for every claimed
platform, and accepted package-manager distribution remain outstanding. See
[`docs/src/GAP_REPORT.md`](docs/src/GAP_REPORT.md),
[`docs/src/VERIFICATION.md`](docs/src/VERIFICATION.md), and
[`docs/RELEASE_READINESS.md`](docs/RELEASE_READINESS.md).
