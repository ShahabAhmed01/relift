#!/usr/bin/env python3
"""Unit tests for the scorecard publisher."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).parent))
import scorecard


SAMPLE_REPORT = {
    "schema": "relift-realfs-v3",
    "code_revision": "abc123",
    "workflow_run_id": 12345,
    "workflow_run_attempt": 1,
    "generated_at": "2026-12-31T12:00:00Z",
    "matrix_complete": True,
    "case_count": 1,
    "tool_versions": {
        "relift": "1.1.0-abc123",
        "photorec": "7.2",
        "tsk": "4.11.0"
    },
    "limitations": [
        "Synthetic fixtures only; no real-media validation.",
        "SSD TRIM behavior not tested."
    ],
    "cases": [{
        "case": "fat32-simple-delete",
        "filesystem": "fat32",
        "scenario": "simple-delete",
        "tools": [
            {
                "tool": "relift-quick",
                "success": True,
                "byte_exact": 10,
                "deleted_ground_truth": 10,
                "path_preserved": 10,
                "duplicate_outputs": 0,
                "unexpected_outputs": 0,
                "known_live_outputs": 0,
                "duration_seconds": 2.5
            },
            {
                "tool": "relift-deep",
                "success": True,
                "byte_exact": 10,
                "deleted_ground_truth": 10,
                "path_preserved": 10,
                "duplicate_outputs": 1,
                "unexpected_outputs": 0,
                "known_live_outputs": 0,
                "duration_seconds": 15.3
            },
            {
                "tool": "photorec",
                "success": True,
                "byte_exact": 8,
                "deleted_ground_truth": 10,
                "path_preserved": 0,
                "duplicate_outputs": 2,
                "unexpected_outputs": 1,
                "known_live_outputs": 0,
                "duration_seconds": 8.1
            },
            {
                "tool": "tsk",
                "success": False,
                "error": "unsupported filesystem",
                "byte_exact": 0,
                "deleted_ground_truth": 10,
                "path_preserved": 0,
                "duplicate_outputs": 0,
                "unexpected_outputs": 0,
                "known_live_outputs": 0,
                "duration_seconds": None
            }
        ]
    }]
}


def test_load_reports():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "report.json"
        p.write_text(json.dumps(SAMPLE_REPORT))
        reports = scorecard.load_reports([p])
        assert len(reports) == 1
        assert reports[0]["schema"] == "relift-realfs-v3"


def test_load_reports_wrong_schema():
    bad_report = {"schema": "other", "code_revision": "x"}
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "bad.json"
        p.write_text(json.dumps(bad_report))
        try:
            scorecard.load_reports([p])
            assert False, "should have raised"
        except ValueError as e:
            assert "unsupported schema" in str(e)


def test_dedup_rows():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "report.json"
        p.write_text(json.dumps(SAMPLE_REPORT))
        reports = scorecard.load_reports([p])
        complete, partial = scorecard.dedup_rows(reports)
        assert len(complete) == 4  # 4 tools
        assert len(partial) == 0


def test_dedup_duplicate_rows():
    # Two identical reports should dedup
    with tempfile.TemporaryDirectory() as td:
        p1 = Path(td) / "report1.json"
        p2 = Path(td) / "report2.json"
        p1.write_text(json.dumps(SAMPLE_REPORT))
        p2.write_text(json.dumps(SAMPLE_REPORT))
        reports = scorecard.load_reports([p1, p2])
        complete, partial = scorecard.dedup_rows(reports)
        assert len(complete) == 4  # still 4 tools, not 8


def test_aggregate():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "report.json"
        p.write_text(json.dumps(SAMPLE_REPORT))
        reports = scorecard.load_reports([p])
        complete, _ = scorecard.dedup_rows(reports)
        agg = scorecard.aggregate(complete)
        assert "relift-quick" in agg["tools"]
        assert "fat32" in agg["filesystems"]
        cell = agg["table"][("relift-quick", "fat32")]
        assert cell["byte_exact"] == 10
        assert cell["deleted_ground_truth"] == 10
        assert cell["failed_runs"] == 0


def test_fmt_rate():
    assert scorecard.fmt_rate(8, 10) == "8/10 (80.0%)"
    assert scorecard.fmt_rate(0, 10) == "0/10 (0.0%)"
    assert scorecard.fmt_rate(10, 10) == "10/10 (100.0%)"
    assert scorecard.fmt_rate(5, 0) == "5/0"


def test_render_markdown():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "report.json"
        p.write_text(json.dumps(SAMPLE_REPORT))
        reports = scorecard.load_reports([p])
        complete, partial = scorecard.dedup_rows(reports)
        md = scorecard.render_markdown(reports, complete, partial)
        assert "# Relift recovery scorecard" in md
        assert "relift-quick" in md
        assert "photorec" in md
        assert "8/10" in md  # photorec byte-exact
        assert "FAILED" in md  # tsk failed
        assert "Synthetic fixtures only" in md


def test_history_row():
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "report.json"
        p.write_text(json.dumps(SAMPLE_REPORT))
        reports = scorecard.load_reports([p])
        hist = scorecard.history_row(reports[0])
        assert hist["schema"] == "relift-scorecard-history-v1"
        assert "relift-quick" in hist["totals"]
        assert hist["totals"]["relift-quick"]["byte_exact"] == 10
        assert hist["totals"]["tsk"]["failed_runs"] == 1


def test_partial_matrix_excluded_from_headline():
    # Create a report with matrix_complete: false
    partial_report = SAMPLE_REPORT.copy()
    partial_report["matrix_complete"] = False
    partial_report["workflow_run_id"] = 12346
    with tempfile.TemporaryDirectory() as td:
        p1 = Path(td) / "complete.json"
        p2 = Path(td) / "partial.json"
        p1.write_text(json.dumps(SAMPLE_REPORT))
        p2.write_text(json.dumps(partial_report))
        reports = scorecard.load_reports([p1, p2])
        complete, partial = scorecard.dedup_rows(reports)
        # Only complete matrix rows should be in complete
        assert len(complete) == 4
        assert len(partial) == 4


if __name__ == "__main__":
    test_load_reports()
    test_load_reports_wrong_schema()
    test_dedup_rows()
    test_dedup_duplicate_rows()
    test_aggregate()
    test_fmt_rate()
    test_render_markdown()
    test_history_row()
    test_partial_matrix_excluded_from_headline()
    print("All scorecard tests passed!")