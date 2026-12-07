# Third-party notices

Relift is distributed under GPL-3.0-or-later; see [LICENSE](LICENSE). The
following third-party works retain their own licenses. This file supplements,
and does not replace, notices embedded in source files, package metadata, and
license files under [licenses/](licenses/).

No proprietary recovery-tool code or unlicensed FileScraper code is embedded.
The 2026 safety-consolidation changes use original implementations against
public format specifications and documented command-line interfaces.

## Bundled documentation assets

| Work | Copyright / attribution | License and notice |
|---|---|---|
| Font Awesome 4.7.0 CSS and fonts | Dave Gandy and Font Awesome contributors; attribution in `FontAwesome/css/font-awesome.css` | Fonts: SIL OFL 1.1 (`licenses/SIL-OFL-1.1.txt`); CSS: MIT (`licenses/MIT.txt`); upstream: <https://github.com/FortAwesome/Font-Awesome> |
| Open Sans fonts | Open Sans project contributors | Apache-2.0; full text in `fonts/OPEN-SANS-LICENSE.txt` |
| Source Code Pro fonts | Copyright 2010, 2012 Adobe Systems Incorporated; Reserved Font Name `Source` | SIL OFL 1.1; full text in `fonts/SOURCE-CODE-PRO-LICENSE.txt` and `licenses/SIL-OFL-1.1.txt` |
| Highlight.js 10.1.1 | Copyright (c) 2006–2020 Ivan Sagalaev | BSD-3-Clause; full text in `licenses/BSD-3-Clause.txt` |
| clipboard.js 2.0.4 | Zeno Rocha | MIT; full text in `licenses/MIT.txt` |
| mark.js 8.11.1 | Copyright (c) 2014–2018 Julian Kühnel | MIT; full text in `licenses/MIT.txt` |
| elasticlunr 0.9.5 | Copyright (C) 2017 Oliver Nightingale and Wei Song | MIT; full text in `licenses/MIT.txt` |

The generated `book/` copies of these assets are covered by the same notices.

## Recovery algorithms and research attribution

- `crates/relift-core/src/fuzzy.rs` documents its ssdeep/CTPH interoperability
  lineage: Copyright (C) 2002 Andrew Tridgell, 2006 ManTech International,
  2013 Helmut Grohne, and 2017–2026 Tsukasa OI; reference code GPL-2.0-or-later.
  Relift's combined work is distributed under GPL-3.0-or-later.
- `crates/relift-core/src/fs/xfs.rs` records deleted-file strategy concepts from
  xfs_undelete and Kokino (`crates/kokino-xfs`, Apache-2.0, Kokino project
  contributors; <https://github.com/kokino/kokino>). No assertion is made that
  the quarantined XFS parser is production-ready.
- External tools such as GNU ddrescue, PhotoRec/TestDisk, and The Sleuth Kit are
  optional processes, not embedded Relift code. Their licenses and source
  availability obligations remain with those distributions. A command-line
  adapter is not a license exemption or a claim of engine parity.

## Rust and JavaScript dependencies

Rust package names, versions, sources, and checksums are recorded in
`Cargo.lock`; frontend packages are recorded in
`crates/relift-gui/package-lock.json`. License policy is checked with
`cargo-deny` and the JavaScript audit in CI. Release SBOMs provide machine-
readable dependency inventories when the release workflow is run. Those files
are part of the corresponding-source and attribution record, not a substitute
for license texts that a particular package requires redistributors to include.

Notable directly integrated libraries include `yara-x` (BSD-3-Clause), `evtx`
(MIT/Apache-2.0), `image` (MIT/Apache-2.0), Tauri (MIT/Apache-2.0), Svelte
(MIT), and Lucide icons (ISC). Their upstream license texts are available from
the package sources referenced by the lockfiles and release SBOMs.

## License-text index

- `licenses/MIT.txt` — MIT license used by the bundled works listed above.
- `licenses/BSD-3-Clause.txt` — Highlight.js license and copyright.
- `licenses/SIL-OFL-1.1.txt` — SIL Open Font License used by font assets.
- `fonts/OPEN-SANS-LICENSE.txt` — Apache-2.0 license for Open Sans.
- `fonts/SOURCE-CODE-PRO-LICENSE.txt` — Source Code Pro copyright and OFL notice.
