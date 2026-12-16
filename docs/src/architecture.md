# Architecture

Relift is a Rust workspace with one shared recovery library, a native CLI, a
Tauri desktop application, deterministic test fixtures, and a Criterion
benchmark crate. The CLI and GUI call the same `relift-core` APIs.

## Data flow

```mermaid
flowchart LR
    A[Image or raw device] --> B[Read-only source]
    B --> C[Partition and filesystem probes]
    C --> D[Metadata scan]
    C --> E[Validated carving when requested]
    D --> F[Candidate session]
    E --> F
    F --> G[CLI or GUI review]
    G --> H[Destination validation]
    H --> I[Recovery writer]
    I --> J[Output hash verification]
    B --> K[Imaging command]
    K --> L[New raw image and manifest]
```

## Crate responsibilities

| Crate | Responsibility |
|---|---|
| `relift-core` | Read-only sources, device enumeration, partition and filesystem parsing, carving validation, sessions, safe recovery and imaging writers, reports |
| `relift-cli` | `devices`, `scan`, `list`, `recover`, `image`, `doctor`, `report`, `version`, and shell completion commands |
| `relift-gui` | Tauri 2 commands and Svelte 5 interface backed by `relift-core` |
| `relift-testkit` | Deterministic synthetic disk and filesystem fixtures used by tests |
| `relift-bench` | Criterion microbenchmarks; results are not a substitute for real-media performance measurements |

## Source and scan path

`ReadOnlySource` provides positional reads and identity information but has no
write operation. The CLI and GUI open regular image files or platform raw
devices through this abstraction. Every CLI raw open first requires the global
`--allow-raw-device`; GUI and MCP use per-operation consent. Raw-device access
and physical-disk identification have platform-specific limits described in
[`support-matrix.md`](support-matrix.md).

The scanner probes partitions and supported filesystems. Quick mode scans
metadata; deep mode also runs the signature validators. Metadata and carve
results become `Candidate` records with source locations, extents, recovery
method, and confidence. Experimental parsers are listed separately from
fixture-validated filesystems.

## Session format

A session is a directory, not a database:

- `session.json` stores schema version, source identity, scan options, summary,
  filesystem reports, warnings, and recovery totals.
- `candidates.jsonl` stores one candidate per line and is appended as results
  are produced.
- `recovered.jsonl` records recovery results.
- `session.lock` is an advisory writer lock held by an active scan, scan
  resume, or non-dry-run recovery. It is safe to keep and is not evidence; a
  second writer fails closed instead of mixing session history.
- `case-actions.jsonl` optionally records notes, tags, review decisions, and a
  SHA-256-linked action history. Its lock file is only a writer-coordination aid.
- `README.txt` describes the session.

Candidate records stream to disk rather than being accumulated into one
in-memory result list. A completed session can be listed, recovered, or
reported again. `session.json` also stores a volume-level checkpoint: after a
volume's metadata and carving work is flushed and synced, the checkpoint records
the volume index and the durable length of `candidates.jsonl`. `relift scan
--resume` truncates back to that boundary, rebuilds the summary from the
surviving records, and continues. The interrupted volume is rescanned from its
start; there is no chunk-level checkpoint. Scan resume and non-dry-run recovery
take the session writer lock and reload `session.json` under it before
truncating or appending, so concurrent writers cannot interleave history.
Read-only reports, candidate listings, and dry-run recovery do not lock.

The optional case journal is independent of candidate truth. It verifies every
sequence/link/hash before use and uses durable append writes plus an exclusive
writer lock. This makes history tampering visible, but it is not a signature or
certified chain of custody; the original source and candidate extents remain the
recovery evidence. The desktop results screen exposes the same journal through a
review panel for initialization, notes, tags, per-candidate review decisions,
verification, and confirmed export.

## Recovery and imaging writes

The recovery path opens and validates the source, compares its identity with
the session, validates the destination, then writes only under the selected
destination directory. Destination handling uses anchored directory handles,
no-follow path traversal, and collision-safe file creation/finalization. For
raw-device sources, supported platforms reject same-device destinations and
fail closed when physical backing cannot be proven. For image-file sources,
session, recovery, report, and image destinations must resolve to a different
storage volume; the check fails closed when either volume cannot be identified.
This image-file check identifies volumes, not the physical disk underneath
each volume. Platform details and remaining limits are in
[`GAP_REPORT.md`](GAP_REPORT.md).

Recovered files are re-read and SHA-256 checked by default. `--no-verify`
disables this post-write check. The `image` command copies from a read-only
source to a new raw image destination and writes a SHA-256 manifest; it does not
overwrite an existing destination. Rescue mode can restrict raw identity samples
and all acquisition phases to a ddrescue domain map. Non-selected output remains
zero-filled and unknown, so a partial image cannot masquerade as a full copy.
Native rescue exposes `--reverse`, `--read-timeout` (slow copy reads are
deferred to sweep after the blocking read returns), and `--max-bad-blocks`
(abort after a durable checkpoint that `--resume` can continue).

## Interfaces

The CLI exposes the complete current command set and machine-readable JSON.
The GUI covers source selection, standard imaging/resume, scanning, checkpoint
resume, result review, preview, JSON/CSV/HTML/DFXML report export, case journal
review, priority-domain rescue, and recovery. Ordered phase execution
(`rescue-run`) and staged rescue resume remain CLI-only. The GUI can stop a scan
and keep partial results; it does not pause a running scan. See
[`CLI.md`](CLI.md) and [`GUI.md`](GUI.md) for user-facing behavior.

## Verification boundaries

Tests prove behavior on deterministic synthetic fixtures, including byte-level
recovery comparisons and destination safety cases. CI builds and tests the
workspace on Windows, macOS, and Linux. One operator-authorized physical NTFS
USB SSD scan/recovery was performed on Windows on 2026-12-11: deleted metadata
was recovered, while TRIM erased deleted content during the test. This single
device run does not establish general recovery accuracy or failing-drive
behavior. A separate 2026-12-16 TESTS-volume run verified raw NTFS redundancy
checks and same-disk session refusal without creating output. See
[`VERIFICATION.md`](VERIFICATION.md).
