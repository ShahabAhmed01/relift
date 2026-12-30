# Competitor Capability Update — 2026-12-29

This doc records a second deep competitor sweep (fresh web + GitHub survey),
the gaps it confirmed, and the Relift work completed in response. All claims are
evidence-bounded: "fixture-tested" means deterministic synthetic fixtures with
byte comparison, not real-media validation. URLs below were fetched during the
sweep.

---

## Findings: what competitors do that Relift did not

| # | Competitor capability | Source | Relift status before | Action |
|---|---|---|---|---|
| 1 | **TestDisk-NG v7.11.1-ng** verifies **22 real OS-formatted filesystems byte-for-byte (SHA-256)** across macOS/Linux under ASan+UBSan, with a real-file carving corpus and exact gzip/bzip2 stream trimming validated by CRC | [release](https://github.com/cwmoriarty/TestDisk-NG/releases/tag/v7.11.1-ng) | Relift already ships a real-OS loopback lab (`scripts/validation/realfs_bakeoff.py` + `recovery-lab.yml` CI, e2fsprogs/dosfstools/exfatprogs/ntfs-3g + PhotoRec/TSK comparison) | **Already covered**; adopt the exact-stream-trimming (CRC) validator idea for gzip/bz2 members |
| 2 | **Post-recovery read-back / evidence manifest** (commercial forensic suites produce a signed inventory of recovered outputs) | vendor manuals | Recovery verified each file in-memory during the write, but there was **no standalone, post-run manifest artifact** | **Closed (this update)**: `relift recover --readback-manifest` |
| 3 | **Magika 1.0** (Google, Nov 2025): Rust rewrite, ONNX Runtime via `ort`, 200+ types, ~99% accuracy, ~2 ms, reads first ~2 KB | [announcement](https://opensource.googleblog.com/2025/11/announcing-magika-10-now-faster-smarter.html) | Relift uses structural validators (stronger guarantees); no ML dependency | Open option: optional external engine; too heavy for the lean binary by design |
| 4 | **Unearth 0.4.0** (Rust): MCP server with **runtime-injectable declarative custom carvers** (`custom_carvers` arg: magic + length rule) | [GitHub](https://github.com/MarcelRoozekrans/Unearth) | Relift already had CLI custom-carver JSON and foremost-style database import; MCP did not expose per-scan definitions | **Closed in this pass**: `relift_scan.custom_carvers`, capped at 32 definitions and checked before source open |
| 5 | **DMDE 4.4.0.828**: NTFS **`$LogFile` journal processing** for recent-operation recovery; extfs reconstruction from superblock+group-descriptor copies | [changelog](https://dmde.com/changelog.html) | Relift reads `$UsnJrnl:$J` for artifacts but does not mine `$LogFile` for undelete | Open (NTFS depth follow-up) |
| 6 | **bulk_extractor 2.2.0**: recursive "probe every byte" decoding (attempts decompression/decode of arbitrary sequences, re-examines results) | [README](https://github.com/simsong/bulk_extractor/blob/main/README.md) | Relift's artifacts engine is indicator-based | Open (recursive-decode probing concept) |
| 7 | **GNU ddrescue 1.30** (Jan 2026): dead-head recovery heuristics improved orders of magnitude; 1.29.1 `--bad-sector-data` | [announcement](https://lists.gnu.org/archive/html/info-gnu/2026-01/msg00001.html) | Relift rescue state machine + mapfile compat is solid; no `--bad-sector-data` equivalent | Open (study 1.30 heuristics; add bad-sector-data option) |
| 8 | **vshadow-rs / vscexplorer**: pure-Rust, cross-platform VSS parsing (no Windows APIs/FUSE); VSS browsing from E01+dd images | [vshadow-rs](https://github.com/jupyterj0nes/vshadow-rs), [vscexplorer](https://github.com/sujayadkesar/vscexplorer) | Not implemented | Open (P1; study/reimplement, AGPL licensing care) |
| 9 | **APFS ecosystem**: russet (Rust FUSE FileVault unlock), go-apfs-v2, apfs-recovery-tool (VEK via PBKDF2 + RFC 3394, transaction-ring superblock recovery, orphan-inode scanning) | GitHub (see links in sweep) | APFS/FileVault credentialed unlock not implemented; fails closed | Open (last major encryption gap) |
| 10 | **Open Recovr** (MIT, Rust+egui): carved files named from EXIF/ID3/PDF metadata; per-file Intact/Damaged/Empty integrity status | [r/datarecovery](https://www.reddit.com/r/datarecovery/comments/1xsi3ai) | Relift names carved files `carved_{offset}.{ext}`; per-file status already exists | **Closed (this update)**: Office + MP3 + PDF + JPEG-EXIF-date metadata naming shipped via `--name-from-metadata` |

## Verification performed

- Confirmed the existing real-OS validation harness is present and wired to CI:
  `scripts/validation/realfs_bakeoff.py` (31 KB), `test_realfs_bakeoff.py`,
  `win_validation.py`, and `.github/workflows/recovery-lab.yml` (OS-created
  filesystem bakeoff against PhotoRec/TSK, scheduled weekly + dispatch). The
  "real-media corpus" gap is therefore **substantially addressed already**; what
  remains is publishing a running scorecard, not building the harness.
- Confirmed the VeraCrypt slow-test issue recorded on 2026-12-26 is **already
  fixed** (commit `29a6bc9` injected `KdfCost::fast_for_tests`; the full core
  suite now runs in ~25 s).

## Work completed in response (this update)

### 0. Agent-defined custom carvers

`relift_scan.custom_carvers` accepts up to 32 typed JSON definitions and stores
the compiled rules in the session, so scan resume uses the same definitions.
Supplying a non-empty list enables carving. The nested MCP schema and runtime
checks reject malformed shapes before a source is opened. Core compilation
rejects unknown size-field endianness, out-of-bounds magic offsets, unknown
config fields, and oversized marker strings instead of silently accepting
ambiguous or excessive definitions.

### 1. Post-recovery read-back manifest (`crates/relift-core/src/readback.rs`)

Recovery already re-read each output in-memory during the write to set the
`verified` flag, but there was no standalone, post-run custody artifact. This
update ships `relift recover --readback-manifest PATH`:

- `build_readback_manifest(session, source_identity, summary)` re-reads every
  `Recovered`/`Partial` output **from disk** (a fresh `stat` + SHA-256), compares
  size and hash against the recovery record, and classifies each entry
  matched / incomplete / mismatched / unreadable. `all_matched` is true only
  when every output is a complete recovery and its read-back matches. `Failed`,
  `Skipped`, and dry-run `Planned` results have no committed output and are
  excluded.
- `write_readback_manifest(source, path, manifest)` writes the JSON manifest
  through `safety::create_auxiliary_file` — create-new, never overwrites, refused
  on the evidence volume, exactly like reports and case exports.
- The recovery summary carries an optional `readback_manifest` path (JSON
  `readback_manifest` field, skipped when absent), surfaced in the console
  summary as well.
- **Honesty rules:** partial and zero-filled outputs are reported with their
  expected-vs-written sizes and are never counted as fully matched; a matching
  hash proves only that the destination copy equals the bytes Relift wrote —
  never identity with an unknown original file. The manifest is tamper-evident,
  not a digital signature.

### Focused tests (9 present; suite passed locally on 2026-12-29)

| Test | What it proves |
|---|---|
| `matched_outputs_are_counted_and_verified` | Clean re-read → every entry matched, `all_matched` true |
| `tampered_output_is_reported_as_mismatched` | A flipped byte on disk → hash mismatch, `all_matched` false |
| `truncated_output_fails_the_size_check` | Short file → size mismatch |
| `deleted_output_is_unreadable_not_matched` | Missing file → unreadable, never silently matched |
| `partial_output_can_match_written_bytes_but_is_not_a_full_match` | Partial copy proves destination integrity while remaining incomplete and keeping `all_matched` false |
| `zero_filled_partial_is_not_a_complete_match_when_sizes_are_equal` | Zero-filled output with the expected length remains incomplete even when its read-back hash matches |
| `failed_and_planned_results_are_excluded` | Only written outputs are read back |
| `write_manifest_is_valid_json_and_create_new` | Valid JSON; second write to the same path fails (no clobber) |
| `manifest_serializes_round_trip` | JSON round-trip preserves counts and entries |

### 2. Metadata-derived naming for carved files (`crates/relift-core/src/metadata_naming.rs`)

Open Recovr wins user goodwill by naming carved files from embedded metadata
instead of opaque offsets. This update ships `relift recover --name-from-metadata`:

- `suggest_name(bytes)` sniffs the buffer and returns an embedded title:
  Office documents (`dc:title` via the existing `docmeta` parser, covering
  OOXML/ODF/legacy OLE), MP3s (a new compact ID3v2 `TIT2` parser supporting
  ID3v2.2/2.3/2.4 and the ISO-8859-1, UTF-16-with-BOM, UTF-16BE, and UTF-8 text
  encodings), PDFs (a conservative `/Title` extractor), and JPEG photos (named
  from their EXIF capture timestamp via the existing `exif` parser — EXIF has no
  title, but `2024-06-15_14-30-22.jpg` beats `carved_<offset>.jpg` and sorts).
- `sanitize_stem` turns a raw title into a safe filename stem: hostile characters
  (`< > : " / \ | ? *`) and control characters are replaced/dropped, whitespace is
  collapsed, leading/trailing spaces and dots are trimmed, length is capped, and
  empty stems and Windows reserved device names (`CON`, `COM1`, ...) are rejected.
- `rename_output_by_metadata` renews a carved output in place, preserving its
  extension, only when the title differs and does not collide; collisions get a
  `-1`, `-2`, ... suffix; files over 8 MiB are skipped; it never overwrites.
- The CLI applies it only to `carved` outputs (metadata-recovered files keep their
  real name), before the read-back manifest, so the manifest records final paths.
- **PDF `/Title` is read conservatively, not guessed**: the trailer `/Info N G R`
  reference is resolved and `/Title` is taken only from within that object, so
  bookmark/outline titles are never mistaken for the document title. Literal,
  hex, octal-escaped, and UTF-16 strings decode; an Info dictionary stored in a
  compressed object stream, or a title that exists only in an XMP stream, yields
  no name rather than a wrong one.

### Tests added (34, all passing)

Sanitization (plain/hostile/control/dot-trim/reserved/length), ID3 parsing across
encodings and versions plus multi-frame and garbage rejection, PDF title
extraction (literal/hex/UTF-16BE/octal escapes, Info-over-bookmark precedence,
and no-Info rejection), JPEG EXIF capture-date naming (plus malformed-EXIF and
no-EXIF rejection), Office title extraction from a hand-built minimal stored
docx, `suggest_name` recognition and `None` cases, and rename behavior (success,
no-overwrite suffixing, non-media skip, oversized skip, already-matching skip).

### Validation run for this pass

After the MCP custom-carver and read-back completeness changes,
`cargo test --workspace --all-targets --locked` passed on 2026-12-29. The new
core and MCP regression tests passed as part of that run. `rustfmt --check`,
`git diff --check`, and `node scripts/check-docs-consistency.mjs` also passed;
the consistency checker verified 480 registered carve formats across 14 files.

## Remaining open gaps (priority order)

1. **Metadata-derived naming — DONE for the common document/photo/media cases
   (2026-12-29, extended):** Office `dc:title`, MP3 ID3v2 `TIT2`, PDF Info
   `/Title`, JPEG EXIF capture-date, FLAC/Ogg-Vorbis Comments `TITLE`, and PNG
   `tEXt`/`iTXt`/`zTXt` Title/Description shipped via
   `relift recover --name-from-metadata` (the FLAC/Ogg/PNG extensions and their
   13 tests landed after this sweep; 47 metadata-naming tests total). Exotic
   encodings (XMP-only PDF titles, compressed object streams) intentionally
   yield no name; prefix-read naming for files larger than 8 MiB remains an
   optional follow-up.
2. **APFS/FileVault credentialed unlock** — last major encryption gap; techniques
   now public and cross-validated by three independent implementations.
3. **VSS / shadow-copy browsing** — pure-Rust parser precedent exists (vshadow-rs).
4. **NTFS `$LogFile` mining** and **FAT12/16 repair** — NTFS depth follow-ups.
5. **General block-graph fragment stitching** (MP4/ZIP/PDF) — hardest, highest
   recall payoff.
6. **Published running scorecard** from the existing recovery-lab CI.

## Principle reaffirmed

Every addition keeps Relift read-only on the source, destination-separated,
credential-gated, fail-closed, and locally auditable. No telemetry, no accounts,
no paid tiers, ever.
