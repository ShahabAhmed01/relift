# relift-js — Node.js SDK for Relift

A typed TypeScript client for the [Relift](https://github.com/ShahabAhmed01/relift)
free, open-source, read-only data recovery tool.

It shells out to the `relift` CLI and parses its JSON output. Read-only by
construction: it never writes to a source device and relies on the CLI's own
destination-safety checks.

## Install

```bash
npm install relift-js
```

Or from this repository:

```bash
npm install ./sdk/node
```

## Quick start

```ts
import { ReliftClient } from "relift-js";

const client = new ReliftClient(); // `relift` on PATH, or binary: "/path/to/relift"

// Scan an image with carving
const session = await client.scan("evidence.dd", "./session", {
  deep: true,
  carve: true,
  fragmented: true,
});

// List likely+ JPEG/PNG candidates
const candidates = await client.listCandidates("./session", {
  ext: ["jpg", "png"],
  minConfidence: "likely",
});

// Dry-run recovery first
const plan = await client.recover("./session", "/mnt/recovery", {
  ids: candidates.map((c) => c.id),
  dryRun: true,
});
console.log(`would recover ${plan.succeeded} of ${plan.considered}`);

// Confirm
await client.recover("./session", "/mnt/recovery", {
  ids: candidates.map((c) => c.id),
  dryRun: false,
});
```

## Safety

- Never point `--dest` at the same physical volume as the source.
- Always review a `dryRun: true` plan before writing.
- The SDK mirrors the CLI's exit codes and throws `ReliftError` on failure.

## License

GPL-3.0-or-later.
