# Case journals

Relift can attach an append-only case journal to an existing recovery session.
It records examiner notes, tags, candidate review decisions, and the session's
creation event without modifying the source evidence or candidate history.

## Workflow

```sh
relift case init ./session --actor "Examiner"
relift case note ./session "Preserved the original before analysis" --actor "Examiner"
relift case tag ./session photos
relift case review ./session --id 42 --decision approved \
  --rationale "Structure and recovered bytes match the original"
relift case show ./session --limit 50
relift case verify ./session --json
relift case export ./session --out /mnt/case-output/case-actions.json
```

`show` displays tags, the latest decision per candidate, and a bounded list of
recent events. `export` writes the complete verified journal as JSON to a new
file through the normal source/destination separation checks; existing files are
never overwritten. The desktop results screen provides the same workflow through
its **Case journal** panel, with explicit confirmation before initialization or
export.

## Integrity and persistence

`case-actions.jsonl` contains one event per line. Each event includes:

- schema version and zero-based sequence;
- timestamp, event kind, actor, summary, and structured details;
- previous event SHA-256; and
- its own SHA-256 over the canonical event fields.

Opening or extending a journal verifies the session ID, sequence, every previous-
hash link, and every event hash. A mismatch stops the operation. `case verify`
exits with status 1 when the journal is corrupt or has been modified, and status
4 only when the journal belongs to a different session than the one opened.
Appends use a session-local exclusive lock and re-read the head under that lock,
preventing two writers from silently forking history. Durable file sync completes
before the CLI reports success. Review decisions must reference a candidate that exists in the
same session and use one of: `approved`, `rejected`, `needs_review`, `recovered`,
`partial`, or `false_positive`.

**The chain is tamper-evident, not a digital signature or certified chain of
custody.** Anyone able to rewrite the entire file can recompute its hashes. The
journal does not prove who an actor was, that timestamps are trustworthy, or that
source bytes are authentic. Preserve read-only copies and use an external trusted
signing/attestation process when those guarantees are required.

## Resource and safety limits

- Journal input: 256 MiB and 100,000 events.
- Details: 128 KiB per event and 256 object fields.
- Actor: 256 characters; tag: 128; summary/rationale: 32 KiB.
- Empty fields and NUL bytes are rejected.
- Journal creation never reinitializes or replaces an existing case.

If Relift crashes, `case-actions.lock` can remain as stale evidence of the
interrupted writer. After confirming that no other Relift process is using the
session, remove only that lock file and reopen/verify the journal before making
another change. Never remove a lock while another writer may be active.

The journal lives inside the already validated session directory. Exported case
files must be on a separate volume from an image source or a separate physical
disk from a raw source. Notes can contain sensitive investigation data, so protect
them with the same access controls as the evidence and recovered files.
