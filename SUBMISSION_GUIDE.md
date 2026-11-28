# Package manager submission status

**Checked:** 2026-11-28. No package-manager submission has been accepted. The
manifests in `packaging/` are working drafts, not endorsed installers. The
published [v1.0.0 release](https://github.com/ShahabAhmed01/relift/releases/tag/v1.0.0)
is marked stable, but its release tag is ahead of the packaged application
metadata (`0.1.0`). Assets are unsigned and the checksum manifest does not
authenticate the publisher.

## Current upstream submissions

| Ecosystem | Upstream review | State on 2026-11-28 | Current result |
|---|---|---|---|
| Homebrew | [homebrew-core #328237](https://github.com/Homebrew/homebrew-core/pull/328237) | Closed, unmerged | Formula and CI issues were reported. No Homebrew Core package is available. |
| Scoop | [ScoopInstaller/Main #8883](https://github.com/ScoopInstaller/Main/pull/8883) | Closed, unmerged | Maintainers directed the package to a separate bucket; the submitted manifest also had version/archive layout issues. |
| winget | [microsoft/winget-pkgs #490778](https://github.com/microsoft/winget-pkgs/pull/490778) | Open, unmerged | Validation reports the singleton manifest format; CLA completion is also required. |
| Flathub | [flathub/flathub #11383](https://github.com/flathub/flathub/pull/11383) | Closed, unmerged | Submission targeted the wrong base branch; a correctly based `new-pr` submission is required. |
| AUR | None | Not submitted | A PKGBUILD draft exists; no package is available through AUR. |
| Snap | None | Not submitted | A snapcraft draft exists; no package is available through the Snap Store. |

The PR state is not an acceptance signal: all four linked pull requests are
unmerged, and none makes an installable package available to users. Check the
linked upstream pages before acting because review state can change.

## Before another submission

1. Align release tag, embedded application version, package version, and asset
   names before preparing new manifests.
2. Use only final release URLs and calculate checksums from the exact published
   bytes. Do not reuse placeholder or stale values.
3. Read the target repository's current contribution rules and manifest schema.
4. Run the upstream validator and perform a clean install and uninstall on the
   target platform.
5. Record the linked PR and its final merged state here only after checking it.

An owner-controlled registry submission, publication, or message to a package
maintainer remains an external action and is not performed by this document
update.
