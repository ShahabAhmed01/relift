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
| `relift_capabilities` | none | Version, filesystems, carve-format count, safety policy, limitations |
| `relift_devices` | none | Enumerate volumes and readable disks |
| `relift_doctor` | none | Hashing, carving, storage, and raw-access self-tests |
| `relift_formats` | none | Every registered carve format |
| `relift_scan` | `source`, `session`, `mode`, `carve`, `include_live`, `max_candidates`, `offset`, `length`, `resume`, `allow_raw_device` | Read-only scan into a session |
| `relift_list` | `session`, `limit`, `offset`, `min_confidence`, `filter` | Filter and page candidates |
| `relift_session_info` | `session` | Session header and candidate count |
| `relift_recover` | `session`, `dest`, `source`, `dry_run`, `confirm`, `verify`, `ids`, `min_confidence`, `filter`, `allow_raw_device` | Plan or perform recovery |
| `relift_image` | `source`, `dest`, `verify`, `retries`, `retry_passes`, `mapfile`, `allow_raw_device`, `confirm` | Create a verified image |
| `relift_partitions` | `source`, `allow_raw_device` | Read MBR/GPT/APM and probe filesystems |

Two resources are also available: `relift://capabilities` and
`relift://formats`.

## Safety gates

The server enforces the same rules as the CLI, plus explicit consent gates for
agents:

1. **Sources are opened read-only.** There is no MCP tool that writes to a
   source.
2. **Raw devices are gated.** `relift_scan`, `relift_recover`, `relift_image`,
   and `relift_partitions` reject a raw-device source unless
   `allow_raw_device: true` is supplied. Set it only after the human confirms
   the exact device path, that it is the intended evidence device, and that it
   is not mounted.
3. **Recovery is a dry run by default.** `relift_recover` defaults to
   `dry_run: true`. Writing requires both `dry_run: false` and
   `confirm: true`, which should only follow human approval of the destination
   and file selection.
4. **Raw-device imaging needs confirmation.** `relift_image` requires
   `confirm: true` for a raw-device source.
5. **Destination separation is still enforced by `relift-core`.** A destination
   on the source's physical volume is refused even if every MCP flag is set.

## Typical agent flow

1. `relift_capabilities` and `relift_devices` to establish the environment.
2. `relift_scan` with `mode: "quick"` on an image, or on a raw device only
   after human confirmation.
3. `relift_list` with `min_confidence: "likely"` and an extension filter.
4. `relift_recover` with the default `dry_run: true`.
5. Show the dry-run summary to the human.
6. Only after approval, call `relift_recover` again with `dry_run: false` and
   `confirm: true`.

## Limitations

- Only `stdio` is implemented. `--transport tcp` exits with code 2.
- The server does not cancel an in-flight scan on `notifications/cancelled`;
  close stdin or terminate the process to stop work.
- Tool results are JSON text plus `structuredContent`. Large candidate lists
  are bounded by `limit` (maximum 1000).
- The same recovery limitations apply: SSD TRIM, overwritten sectors,
  encryption, physical damage, and fragmented files.
