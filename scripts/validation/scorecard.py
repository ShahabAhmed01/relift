#!/usr/bin/env python3
"""Publish a running, evidence-bounded recovery scorecard from realfs bakeoff reports.

Aggregates one or more `relift-realfs-v3` JSON reports (produced by
`realfs_bakeoff.py`, e.g. the weekly recovery-lab CI run) into:

  * a public Markdown scorecard (`--out`, default docs/VALIDATION/SCORECARD.md)
  * an append-only JSONL history row per report (`--history`)
  * a machine-readable summary on stdout (`--json`)

Honesty rules (mirroring the bakeoff protocol):
  * Only schema `relift-realfs-v3` reports are accepted; anything else is refused.
  * Incomplete matrices (`matrix_complete: false`) are listed but never mixed
    into headline totals.
  * Failed tool runs are shown as failures, never averaged into recall.
  * Counts are always shown with denominators; no "winner"/"better" language.
  * Tool versions, code revision, run id, and the report limitations travel
    with every published table.
  * Duplicate (revision, run, case, tool) rows are counted once.

This script never runs recovery tools itself and never touches devices.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

SCHEMA = "relift-realfs-v3"
TOOL_ORDER = ["relift-quick", "relift-deep", "photorec", "tsk"]


def load_reports(paths: list[Path]) -> list[dict]:
    reports = []
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("schema") != SCHEMA:
            raise ValueError(f"{path}: unsupported schema {data.get('schema')!r}; expected {SCHEMA}")
        data["_path"] = str(path)
        reports.append(data)
    return reports


def dedup_rows(reports: list[dict]) -> tuple[list[dict], list[dict]]:
    """Return (complete_rows, partial_rows); each row is one tool-on-one-case."""
    seen: set[tuple] = set()
    complete: list[dict] = []
    partial: list[dict] = []
    for report in reports:
        rid = (report.get("code_revision"), report.get("workflow_run_id"),
               report.get("workflow_run_attempt"), report.get("generated_at"))
        for case in report.get("cases", []):
            for tool in case.get("tools", []):
                key = rid + (case.get("case"), tool.get("tool"))
                if key in seen:
                    continue
                seen.add(key)
                row = {
                    "case": case.get("case"),
                    "filesystem": case.get("filesystem"),
                    "scenario": case.get("scenario"),
                    "tool": tool.get("tool"),
                    "success": bool(tool.get("success")),
                    "error": tool.get("error"),
                    "byte_exact": int(tool.get("byte_exact", 0)),
                    "deleted_ground_truth": int(tool.get("deleted_ground_truth", 0)),
                    "path_preserved": int(tool.get("path_preserved", 0)),
                    "duplicate_outputs": int(tool.get("duplicate_outputs", 0)),
                    "unexpected_outputs": int(tool.get("unexpected_outputs", 0)),
                    "known_live_outputs": int(tool.get("known_live_outputs", 0)),
                    "duration_seconds": tool.get("duration_seconds"),
                    "matrix_complete": bool(report.get("matrix_complete")),
                    "code_revision": report.get("code_revision"),
                    "run_id": report.get("workflow_run_id"),
                    "generated_at": report.get("generated_at"),
                }
                (complete if row["matrix_complete"] else partial).append(row)
    return complete, partial


def aggregate(rows: list[dict]) -> dict:
    tools = sorted({r["tool"] for r in rows},
                   key=lambda t: (TOOL_ORDER.index(t) if t in TOOL_ORDER else 99, t))
    filesystems = sorted({r["filesystem"] for r in rows})
    table = {}
    for tool in tools:
        for fs in filesystems:
            sel = [r for r in rows if r["tool"] == tool and r["filesystem"] == fs]
            ok = [r for r in sel if r["success"]]
            durations = [r["duration_seconds"] for r in ok
                         if isinstance(r["duration_seconds"], (int, float))]
            table[(tool, fs)] = {
                "cases": len(sel),
                "failed_runs": len(sel) - len(ok),
                "byte_exact": sum(r["byte_exact"] for r in ok),
                "deleted_ground_truth": sum(r["deleted_ground_truth"] for r in ok),
                "path_preserved": sum(r["path_preserved"] for r in ok),
                "duplicate_outputs": sum(r["duplicate_outputs"] for r in ok),
                "unexpected_outputs": sum(r["unexpected_outputs"] for r in ok),
                "median_seconds": statistics.median(durations) if durations else None,
            }
    return {"tools": tools, "filesystems": filesystems, "table": table}


def fmt_rate(num: int, den: int) -> str:
    return f"{num}/{den}" + (f" ({100.0 * num / den:.1f}%)" if den else "")


def render_markdown(reports: list[dict], complete: list[dict], partial: list[dict]) -> str:
    lines = ["# Relift recovery scorecard", ""]
    lines += [
        "Generated by `scripts/validation/scorecard.py` from `relift-realfs-v3`",
        "bakeoff reports (OS-created loopback filesystems, SHA-256 byte-exact",
        "scoring against deletion ground truth). Counts are shown with",
        "denominators; partial outputs never count as byte-exact. This is a",
        "running lab record, not a statistical recovery-rate estimate and not a",
        "superiority claim.", ""]
    if complete:
        agg = aggregate(complete)
        lines += ["## Headline totals (complete matrices only)", ""]
        header = "| Tool | Filesystem | Byte-exact | Path preserved | Duplicates | Unexpected | Failed runs | Median s |"
        lines += [header, "|---|---|---|---|---|---|---|---|"]
        for tool in agg["tools"]:
            for fs in agg["filesystems"]:
                cell = agg["table"][(tool, fs)]
                if cell["cases"] == 0:
                    continue
                med = f"{cell['median_seconds']:.1f}" if cell["median_seconds"] is not None else "—"
                lines.append(
                    f"| {tool} | {fs} | {fmt_rate(cell['byte_exact'], cell['deleted_ground_truth'])} "
                    f"| {cell['path_preserved']} | {cell['duplicate_outputs']} | {cell['unexpected_outputs']} "
                    f"| {cell['failed_runs']} | {med} |")
        lines.append("")
        lines += ["## Per-case detail", ""]
        lines += ["| Case | Filesystem | Tool | Byte-exact | Path kept | Dup | Unexpected | Status |",
                  "|---|---|---|---|---|---|---|---|"]
        for r in sorted(complete, key=lambda r: (r["case"] or "", r["tool"] or "")):
            status = "ok" if r["success"] else f"FAILED: {str(r['error'])[:80]}"
            lines.append(
                f"| {r['case']} | {r['filesystem']} | {r['tool']} "
                f"| {fmt_rate(r['byte_exact'], r['deleted_ground_truth'])} | {r['path_preserved']} "
                f"| {r['duplicate_outputs']} | {r['unexpected_outputs']} | {status} |")
        lines.append("")
    else:
        lines += ["_No complete-matrix reports supplied; no headline totals published._", ""]
    if partial:
        lines += ["## Partial (in-progress) matrices — excluded from totals", ""]
        for r in partial:
            lines.append(f"- {r['case']} / {r['tool']}: "
                         f"{fmt_rate(r['byte_exact'], r['deleted_ground_truth'])} "
                         f"(run {r['run_id']}, matrix incomplete)")
        lines.append("")
    lines += ["## Provenance", ""]
    for report in reports:
        lines.append(f"- Report `{report['_path']}` generated {report.get('generated_at')}")
        lines.append(f"  - code revision: `{report.get('code_revision')}`; run: `{report.get('workflow_run_id')}`"
                     f" (attempt {report.get('workflow_run_attempt')})")
        lines.append(f"  - matrix_complete: {report.get('matrix_complete')}; cases: {report.get('case_count')}")
        versions = report.get("tool_versions", {})
        for name in sorted(versions):
            first = str(versions[name]).splitlines()[0][:100]
            lines.append(f"  - {name}: {first}")
    lines.append("")
    lines += ["## Limitations (verbatim from the bakeoff protocol)", ""]
    limitations: list[str] = []
    for report in reports:
        for item in report.get("limitations", []):
            if item not in limitations:
                limitations.append(item)
    lines += [f"- {item}" for item in limitations]
    lines.append("")
    return "\n".join(lines)


def history_row(report: dict) -> dict:
    rows = []
    for case in report.get("cases", []):
        for tool in case.get("tools", []):
            rows.append((tool.get("tool"), bool(tool.get("success")),
                         int(tool.get("byte_exact", 0)), int(tool.get("deleted_ground_truth", 0))))
    totals: dict = {}
    for tool, ok, exact, truth in rows:
        entry = totals.setdefault(tool, {"byte_exact": 0, "deleted_ground_truth": 0, "failed_runs": 0})
        if ok:
            entry["byte_exact"] += exact
            entry["deleted_ground_truth"] += truth
        else:
            entry["failed_runs"] += 1
    return {
        "schema": "relift-scorecard-history-v1",
        "generated_at": report.get("generated_at"),
        "code_revision": report.get("code_revision"),
        "run_id": report.get("workflow_run_id"),
        "run_attempt": report.get("workflow_run_attempt"),
        "matrix_complete": bool(report.get("matrix_complete")),
        "case_count": report.get("case_count"),
        "totals": totals,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", type=Path)
    parser.add_argument("--out", type=Path, default=Path("docs/VALIDATION/SCORECARD.md"))
    parser.add_argument("--history", type=Path, default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        reports = load_reports(args.reports)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"scorecard: {error}", file=sys.stderr)
        return 2
    complete, partial = dedup_rows(reports)
    markdown = render_markdown(reports, complete, partial)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(markdown, encoding="utf-8")
    if args.history:
        args.history.parent.mkdir(parents=True, exist_ok=True)
        with args.history.open("a", encoding="utf-8") as handle:
            for report in reports:
                handle.write(json.dumps(history_row(report), sort_keys=True) + "\n")
    if args.json:
        summary = {
            "reports": len(reports),
            "complete_rows": len(complete),
            "partial_rows": len(partial),
            "out": str(args.out),
        }
        if complete:
            agg = aggregate(complete)
            summary["totals"] = {
                f"{tool}/{fs}": cell for (tool, fs), cell in agg["table"].items() if cell["cases"]
            }
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"scorecard: wrote {args.out} ({len(complete)} complete rows, {len(partial)} partial rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())