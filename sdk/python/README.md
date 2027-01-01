# relift-sdk — Python SDK for Relift

A typed Python client for the [Relift](https://github.com/ShahabAhmed01/relift)
free, open-source, read-only data recovery tool.

The SDK shells out to the `relift` CLI and parses its JSON output. It is
read-only by construction: it never writes to a source device and relies on the
CLI's own destination-safety checks.

## Install

```bash
pip install relift-sdk
```

Or from this repository:

```bash
pip install ./sdk/python
```

## Quick start

```python
from relift_sdk import ReliftClient

client = ReliftClient()  # binary must be on PATH, or pass binary="/path/to/relift"

# Scan an image with carving
session = client.scan(
    "evidence.dd",
    session_dir="./session",
    deep=True,
    carve=True,
    fragmented=True,
)

# List likely+ JPEG/PNG candidates
candidates = client.list_candidates(
    "./session",
    ext=["jpg", "png"],
    min_confidence="likely",
)

# Dry-run recovery first
plan = client.recover(
    "./session",
    dest="/mnt/recovery",
    ids=[c.id for c in candidates],
    dry_run=True,
)
print(f"would recover {plan.succeeded} of {plan.considered}")

# Confirm the recovery
client.recover(
    "./session",
    dest="/mnt/recovery",
    ids=[c.id for c in candidates],
    dry_run=False,
)
```

## Safety

- Never point `--dest` at the same physical volume as the source.
- Always review a `dry_run=True` plan before writing.
- The SDK mirrors the CLI's exit codes and raises `ReliftError` on failure.

## License

GPL-3.0-or-later.
