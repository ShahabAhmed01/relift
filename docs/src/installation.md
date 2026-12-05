# Installation

## From Source (Rust)

Requires Rust 1.95 or newer. On Windows, the MSVC toolchain is recommended:

```sh
rustup default stable-x86_64-pc-windows-msvc
cargo build --release --workspace
```

The CLI binary is `target/release/relift.exe` (Windows) or `target/release/relift` (Unix).

## Desktop GUI (Tauri)

The GUI requires Node.js 22.17 or newer:

```sh
cd crates/relift-gui
npm ci
npm run tauri build
```

This produces Windows MSI and NSIS installers in `target/release/bundle/`.

## Prebuilt Binaries

The [v1.0.0 stable release](https://github.com/ShahabAhmed01/relift/releases/tag/v1.0.0) includes:

- Windows: MSI and NSIS installers plus a CLI archive (x86_64)
- macOS: universal GUI bundle plus x86_64 and arm64 CLI archives
- Linux: AppImage, deb, and rpm packages plus x86_64 and ARM64 CLI archives
- `SHA256SUMS` manifest for the release assets

All assets are unsigned and macOS bundles are not notarized; hashes detect byte mismatches but do not authenticate the publisher. The release tag is `v1.0.0`, while packaged application metadata remains `0.1.0`.

## Package Managers

No package-manager submission is currently accepted. Homebrew, Scoop, and Flathub PRs are closed unmerged; winget has an open PR with validation and CLA blockers. AUR and Snap have not been submitted. See [submission status](../../SUBMISSION_GUIDE.md) for links and details.
