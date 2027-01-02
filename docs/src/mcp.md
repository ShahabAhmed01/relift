# MCP Server

Relift ships a read-only [Model Context Protocol](https://modelcontextprotocol.io)
server for AI agents and automation. It uses the stdio transport, so no port is
opened and no network access is required.

```sh
relift mcp
```

The process speaks newline-delimited JSON-RPC 2.0 on stdin/stdout. Diagnostics
and the startup banner go to stderr, so stdout stays protocol-clean. Supported
protocol versions are `2024-11-05`, `2025-03-26`, and `2025-06-18`; an unknown
requested version falls back to the newest supported one.

## Client configuration

```json
{
  "mcpServers": {
    "relift": {
      "command": "/usr/local/bin/relift",
      "args": ["mcp"]
    }
  }
}
```

On Windows, use the absolute path to `relift.exe` and escape backslashes.

## Tools

| Tool | Arguments | Purpose |
|------|-----------|---------|
| `relift_capabilities` | `cursor`, `page_size` | Version, filesystems, carve-format count, safety policy, limitations |
| `relift_devices` | optional `source`, `allow_raw_device`, `cursor`, `page_size` | Metadata-only enumeration by default; exact-path raw probe only with confirmation |
| `relift_doctor` | optional `raw_device`, `allow_raw_device`, `cursor`, `page_size` | Local self-tests without physical access by default; opt-in exact-path raw read |
| `relift_formats` | `cursor`, `page_size` | Every registered carve format |
| `relift_scan` | `source`, `session`, `mode`, `carve`, `carve_formats`, `custom_carvers`, `include_live`, `journal`, `journal_after`, `journal_before`, `ntfs_extra_found`, `fat_table`, `max_candidates`, `keep_corrupted`, `brute_force`, `low_memory`, `pause`, `resume_pause`, `offset`, `length`, `resume`, `jobs`, `recursive_depth`, `allow_raw_device`, `unlock`, `unlock_cred`, `unlock_cred_file`, `unlock_cred_type` | Read-only scan into a session; optional credential unlock before scanning (LUKS1, LUKS2, BitLocker, and VeraCrypt; `apfs-fv` fails closed because APFS FileVault unlock is not implemented). `custom_carvers` adds up to 32 declarative, validator-gated carvers and enables carving when non-empty. Each uses `name`, `ext`, `magic` (hex), `max_size`, and a `length` object with `strategy: "fixed"` (`size`), `"size_field"` (`offset`, `width`, `endian`, `mul`, `add`), or `"footer"` (`marker`, `trailing`). `ntfs_extra_found` runs the opt-in NTFS orphan-MFT-record pass; `journal_after`/`journal_before` (epoch seconds) apply the opt-in ext4magic-style jbd2 time window; `fat_table` (fat1/fat2/both) selects the FAT allocation-table copy for chain recovery; `keep_corrupted` emits validator-rejected signature matches as Partial; `brute_force` enables permissive JPEG restart-marker reassembly; `low_memory` tightens read and reassembly budgets; `pause` starts the scan paused until `resume_pause` clears the flag |

### Agent-defined carvers

`relift_scan.custom_carvers` accepts at most 32 JSON objects. The same shape is
available to the CLI as repeatable `--custom-carver <JSON>` arguments. The
magic, optional secondary bytes, and footer marker are hex. A non-empty list
enables carving, and each rule is retained in the session so a resumed scan
uses the same definitions.

```json
{
  "name": "Example container",
  "ext": "exm",
  "magic": "45 58 41 4D",
  "max_size": 1048576,
  "length": { "strategy": "fixed", "size": 4096 },
  "secondary": { "offset": 4, "bytes": "01 00" }
}
```

Length strategies are `fixed` with `size`, `size_field` with `offset`, `width`
(`8`, `16`, `32`, or `64` bits), `endian` (`le` or `be`), `mul`, and `add`, or
`footer` with a hex `marker` and `trailing` byte count. Definitions must pass
the core bounds and extension checks. MCP rejects invalid definitions before it
opens the scan source; the CLI uses the same core checks.
| `relift_list` | `session`, `limit`, `offset`, `min_confidence`, `filter`, `cursor`, `page_size` | Filter and page candidates |
| `relift_session_info` | `session`, `cursor`, `page_size` | Session header and candidate count |
| `relift_recover` | `session`, `dest`, `source`, `dry_run`, `confirm`, `verify`, `ids`, `min_confidence`, `filter`, `mapfile`, `allow_map_partial`, `allow_raw_device` | Plan or perform recovery, optionally enforcing ddrescue map coverage |
| `relift_image` | `source`, `dest`, `verify`, `retries`, `retry_passes`, `mapfile`, `allow_raw_device`, `confirm` | Create a verified image |
| `relift_partitions` | `source`, `allow_raw_device`, `cursor`, `page_size` | Read MBR/GPT/APM and probe filesystems |
| `relift_strings` | `source`, `offset`, `length`, `min_length`, `max_length`, `ascii_only`, `utf16_only`, `limit`, `allow_raw_device`, `cursor`, `page_size` | Extract ASCII and UTF-16LE strings |
| `relift_find` | `source`, `known_file`, `formats`, `offset`, `length`, `limit`, `allow_raw_device`, `cursor`, `page_size` | Find exact occurrences of a non-empty reference file (max 16 MiB) or validator-approved files of selected formats; returns absolute byte offsets |
| `relift_artifacts` | `source`, `offset`, `length`, `types`, `min_length`, `limit`, `histogram`, `top`, `wordlist`, `word_min`, `word_max`, `word_limit`, `word_lowercase`, `allow_raw_device`, `cursor`, `page_size` | Extract indicators (emails, URLs, cards, keys, etc.) |
| `relift_exif` | `source`, `offset`, `length`, `format`, `allow_raw_device`, `cursor`, `page_size` | Read EXIF metadata from JPEG/TIFF, optionally exporting GPX or GeoJSON |
| `relift_timeline` | `session`, `include_undated`, `format`, `cursor`, `page_size` | Build a forensic timeline from a session (JSON, JSONL, CSV, bodyfile, mactime) |
| `relift_hash` | `paths`, `algorithm`, `recursive`, `nsrl`, `cursor`, `page_size` | Hash files and match against NSRL |
| `relift_identify` | `paths`, `allow_raw_device`, `cursor`, `page_size` | Identify file type from contents |
| `relift_triage` | `dir`, `cursor`, `page_size` | Summarize a directory of recovered files |
| `relift_dedup` | `paths`, `recursive`, `min_size`, `max_files`, `cursor`, `page_size` | Group byte-identical files by SHA-256 and report duplicate groups and reclaimable bytes (read-only) |
| `relift_fuzzy` | `source`, `offset`, `length`, `algorithm`, `compare`, `allow_raw_device`, `cursor`, `page_size` | Compute or compare ssdeep/sdhash fuzzy hashes |
| `relift_sqlite` | `source`, `offset`, `length`, `include_live`, `include_schema`, `include_wal`, `include_journal`, `tables`, `max_records`, `allow_raw_device`, `cursor`, `page_size` | Carve deleted SQLite rows |
| `relift_salvage` | `source`, `offset`, `length`, `require_crc`, `max_entry_bytes`, `max_entries`, `allow_raw_device`, `cursor`, `page_size` | List salvageable ZIP entries without writing them |
| `relift_entropy` | `source`, `offset`, `length`, `block_size`, `max_blocks`, `include_blocks`, `allow_raw_device`, `cursor`, `page_size` | Map block-level Shannon entropy |
| `relift_repair` | `source`, `format`, `max_input`, `allow_raw_device`, `cursor`, `page_size` | Structurally repair a damaged image/audio/video/PDF/ZIP file; read-only dry run reports what would change |
| `relift_photo_forensics` | `source`, `offset`, `length`, `ela_quality`, `max_input`, `allow_raw_device`, `cursor`, `page_size` | Analyze a JPEG/PNG for ELA, LSB chi-square, EXIF thumbnail mismatch, quantization quality, Benford DCT deviation, and trailing data (heuristics) |
| `relift_winartifacts` | `source`, `offset`, `length`, `min_year`, `max_year`, `max_records`, `allow_raw_device`, `cursor`, `page_size` | Carve Windows artifacts ($Recycle.Bin, USN journal) |
| `relift_verify` | `session`, `all_zero_check`, `cursor`, `page_size` | Verify recovered outputs against stored SHA-256 hashes; optionally flag all-zero files |
| `relift_fs_check` | `source`, `offset`, `length`, `volume`, `allow_raw_device`, `cursor`, `page_size` | Compare primary and redundant boot-sector/superblock copies (FAT32, exFAT, NTFS including the last-sector backup boot copy, ext2/3/4, Btrfs, HFS+, XFS, APFS) |
| `relift_vss` | `source`, `offset`, `length`, `volume`, `store`, `allow_raw_device` | List Windows Volume Shadow Copy (VSS) snapshots inside an NTFS volume and validate one store's reconstruction metadata (read-only; use the CLI `relift vss --store N --out FILE` to export a snapshot image to a separate volume) |
| `relift_partitions_scan` | `source`, `max_bytes`, `session`, `deep`, `carve`, `carve_formats`, `allow_raw_device` | Signature-scan for lost partitions; optional catalog session and deep per-range sub-sessions (writes sessions) |
| `relift_partitions_repair` | `source`, `out_dir`, `confirm`, `allow_raw_device` | Read-only repair plan with proposed-byte hashes; optional confirm-gated patch bundle export (`out_dir`) |
| `relift_report` | `session`, `dest`, `format`, `limit`, `confirm`, `allow_raw_device` | Write a JSON, HTML, CSV or DFXML session report; requires `confirm: true` |
| `relift_preview` | `path`, `max_bytes`, `allow_raw_device` | Bounded read-only preview of a recovered/host file (text, hex, metadata); raw paths require explicit consent |
| `relift_case` | `session`, `action`, `actor`, `limit`, `text`, `tag`, `remove`, `candidate_id`, `decision`, `rationale`, `out`, `confirm`, `allow_raw_device` | Read or append the hash-linked case journal (`show`/`verify` read-only; mutations and export require `confirm: true`) |
| `relift_mapfile` | `path`, `validate`, `size`, `cursor`, `page_size` | Parse/summarize a ddrescue-compatible mapfile; optionally validate full-domain coverage |
| `relift_health` | `source`, `consent`, `session`, `allow_raw_device`, `cursor`, `page_size` | Drive health readout (smartctl only with `consent: true`), drive-reported solid-state/TRIM capability (not OS enablement), plus optional recoverability hints |
| `relift_mobile` | `dir`, `limit`, `cursor`, `page_size` | Read-only scan of an iPhone/iPad backup (`Manifest.db` live and carved SQLite rows plus WAL/journal, hashed blobs, missing-blob name-only entries) or Android `.trashed-*` storage tree; never exports or writes files |
| `relift_evtx` | `source`, `offset`, `length`, `allow_raw_device`, `cursor`, `page_size` | Parse Windows EVTX records from a bounded window (max 64 MiB) |
| `relift_yara` | `source`, `offset`, `length`, `rule_files`, `max_matches`, `allow_raw_device`, `cursor`, `page_size` | Scan a bounded window with embedded plus user YARA rules (max 64 MiB) |
| `relift_browser` | `source`, `offset`, `length`, `max_hits`, `mode`, `deleted_only`, `allow_raw_device`, `cursor`, `page_size` | Extract browser history/visits/cookies/downloads/bookmarks/form history from SQLite or Chromium Bookmarks regions in a bounded window (max 64 MiB) |
| `relift_email` | `source`, `offset`, `length`, `max_messages`, `max_message_bytes`, `max_body_preview_chars`, `allow_raw_device`, `cursor`, `page_size` | Parse EML/MBOX messages or carve RFC 822 headers/attachments from a bounded window (max 64 MiB) |
| `relift_docmeta` | `source`, `offset`, `length`, `allow_raw_device`, `cursor`, `page_size` | Inspect OOXML, OpenDocument, and OLE SummaryInformation document metadata inside a bounded window (max 64 MiB) |
| `relift_registry` | `source`, `offset`, `length`, `max_keys`, `max_values`, `max_value_bytes`, `allow_raw_device`, `cursor`, `page_size` | Parse a Windows Registry hive (regf base block, hbin cells, keys and values) inside a bounded window (max 64 MiB) |
| `relift_engines` | `cursor`, `page_size` | List optional external engines detected on PATH and package hints (never executes them) |

Two resources are also available: `relift://capabilities` and
`relift://formats`. Every tool accepts optional `cursor` and `page_size` for
result pagination except `relift_scan`, `relift_recover`, `relift_image`,
`relift_partitions_scan`, `relift_partitions_repair`, `relift_report`,
`relift_preview`, and `relift_case`; write-capable tools never accept cursors.
Pages default to 100 records, are capped at 1,000, and are reduced further when
needed to keep the complete JSON-RPC response within 256 KiB. Continue with the
opaque `page.next_cursor` returned by the previous page. A cursor is valid only
for the same tool and unchanged non-pagination arguments; malformed, replayed,
wrong-query, or write-operation cursors fail before dispatch.

Requests are validated against these schemas before a tool runs: unknown
arguments, missing required values, and incorrect scalar or array item types
return JSON-RPC `-32602` without opening a source or creating output.

## Safety gates

The server enforces the same rules as the CLI, plus explicit consent gates for
agents:

1. **Sources are opened read-only.** There is no MCP tool that writes to a
   source.
2. **Raw devices are gated.** Every tool that opens a source (`relift_scan`,
   `relift_recover`, `relift_image`, `relift_partitions`, `relift_strings`,
   `relift_find`, `relift_artifacts`, `relift_exif`, `relift_fuzzy`, `relift_sqlite`,
   `relift_salvage`, `relift_entropy`, `relift_repair`, `relift_photo_forensics`, `relift_winartifacts`, `relift_fs_check`,
   `relift_partitions_scan`, `relift_partitions_repair`, `relift_health`,
   `relift_evtx`, `relift_yara`, `relift_browser`, `relift_email`,
   `relift_docmeta`, `relift_registry`) rejects a raw-device source
   unless `allow_raw_device: true` is supplied. `relift_report` and
   `relift_case` with `action: "export"` also require `allow_raw_device: true`
   when the recorded session source is a raw device. `relift_devices` is
   metadata-only unless an exact `source` and the flag are supplied;
   `relift_doctor` performs no raw access unless an exact `raw_device` and the
   flag are supplied. Set the flag only after the human confirms the intended
   evidence path and mount state.
3. **Recovery is a dry run by default.** `relift_recover` defaults to
   `dry_run: true`. Writing requires both `dry_run: false` and
   `confirm: true`, which should only follow human approval of the destination
   and file selection.
4. **Raw-device imaging needs confirmation.** `relift_image` requires
   `confirm: true` for a raw-device source.
5. **Destination separation is still enforced by `relift-core`.** A destination
   on the source's physical volume is refused even if every MCP flag is set.
   This applies to sessions (including `relift_partitions_scan` catalog and
   `lost-NN` sub-sessions), report files, case-journal exports and partition
   repair bundles.
6. **Recovery maps are enforced.** `relift_recover` accepts a `mapfile` for the
   exact opened source. Bad/unfinished ranges are never read. Affected files are
   skipped unless `allow_map_partial: true`; that mode writes zero-filled gaps,
   returns `partial`, and leaves `verified=false`. Raw identity samples and
   actual device size are checked before fingerprint reads. Review
   `source_coverage` and `map_incomplete` in the result.
7. **Auxiliary writes are confirm-gated.** `relift_report` (report file),
   `relift_partitions_repair` with `out_dir` (patch bundle), and `relift_case`
   mutations (`init`, `note`, `tag`, `review`, `export`) require
   `confirm: true` after human approval of the destination and action. Read-only
   tools never require confirmation. `relift_partitions_scan` writes only when
   `session` is supplied, matching the session-write behavior of `relift_scan`.
8. **External diagnostics need consent.** `relift_health` never runs `smartctl`
   unless `consent: true`; `relift_engines` only reports whether external
   binaries exist on PATH and never executes them. `relift_mobile` reads only a
   host directory path (`dir`); it does not open live devices or export files
   (use the CLI `relift mobile --dest DIR` after reviewing the scan).
9. **Work is bounded and cancellable.** At most four tools run concurrently;
   excess calls receive a backpressure error. Scan, image, writing recovery,
   session-writing partition scans, partition repair bundle export, report
   writing, and case-journal mutations are mutually exclusive. EOF requests
   cancellation of active workers and the coordinator joins them before
   shutdown. Scan, recover, image, deep partition sub-scans, and `relift_find`
   observe cooperative cancellation; other active operations finish before
   cancellation can be reported. `relift_find` checks cancellation while
   scanning; its reference is capped at 16 MiB and source reads are streamed.
   Per-request source windows for EVTX, YARA, browser, preview, and identify are
   bounded, and oversized result collections are paged or rejected against the
   256 KiB response cap.

## Typical agent flow

1. `relift_capabilities` and `relift_devices` to establish the environment.
2. `relift_scan` with `mode: "quick"` on an image, or on a raw device only
   after human confirmation.
3. `relift_list` with `min_confidence: "likely"` and an extension filter.
4. `relift_recover` with the default `dry_run: true`.
5. Show the dry-run summary to the human.
6. Only after approval, call `relift_recover` again with `dry_run: false` and
   `confirm: true`.
7. Call `relift_verify` (optionally `all_zero_check: true`) to confirm recovered
   outputs against stored SHA-256 hashes and flag TRIM/zero-filled results.
8. Use `relift_fs_check`, `relift_partitions_scan`, `relift_partitions_repair`,
   `relift_mapfile`, `relift_health`, `relift_mobile`, `relift_evtx`,
   `relift_yara`, `relift_browser`, and `relift_engines` for read-only
   diagnostics;
   `relift_report`, confirm-gated repair-bundle export, and `relift_case`
   provide destination-validated reporting and chain-of-custody journaling.
9. Ask the human before any write-capable call (`relift_report`,
   `relift_partitions_scan` with `session`, `relift_partitions_repair` with
   `out_dir`, or `relift_case` mutations/export).

## Limitations

- Only `stdio` is implemented. `--transport tcp` exits with code 2.
- Scan, recover, image, deep partition sub-scans, and `relift_find` support
  cooperative mid-operation cancellation. Other active core operations finish
  before cancellation is reported; queued calls can be cancelled before
  dispatch and EOF may wait for those operations.
- Tool results include JSON text plus `structuredContent`. Result pages and the
  hard 256 KiB response cap bound large collections, but applications should still
  use narrow filters for very large evidence sets.
- The same recovery limitations apply: SSD TRIM, overwritten sectors,
  encryption, physical damage, and fragmented files.
- `relift_health` reports drive-advertised TRIM capability, not whether the OS
  issues TRIM/discard or whether a specific block was trimmed. `relift_mobile`
  scans host-directory backups only and does not perform live-device
  acquisition or encrypted-backup decryption; export is CLI-only so it remains
  destination-gated and dry-run reviewable.
