"""Tests for all 6 anti-patterns, pricing, baseline diff, receipt tampering, demo, and HTML XSS safety."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from buckettrace.analyzer import analyze_events, diff_report_dicts
from buckettrace.demo import build_demo_report
from buckettrace.models import StorageEvent
from buckettrace.policy import PolicyConfig
from buckettrace.reports import render_html_report, render_markdown_report, render_terminal_summary


def test_demo_triggers_all_six_antipatterns_plus_cross_region_and_blocked_write() -> None:
    report = build_demo_report(runs_per_month=720, workers=12)
    codes = {ap.code for ap in report.anti_patterns}
    assert codes == {
        "REQUEST_AMPLIFICATION",
        "N_PLUS_ONE_HEAD",
        "DUPLICATE_OBJECT_READ",
        "SMALL_FILE_EXPLOSION",
        "DEEP_LIST_SCAN",
        "ORPHANED_MULTIPART_UPLOAD",
        "CROSS_REGION_EGRESS",
    }
    assert report.status == "BLOCKED"
    assert report.blocked_calls == 1
    assert report.bytes_prevented == 50_541_363
    assert report.receipt.verified_zero_protected_writes is True
    assert report.cost.projected_monthly_cost_usd > 50.0
    cross_ap = [a for a in report.anti_patterns if a.code == "CROSS_REGION_EGRESS"][0]
    assert "pipeline/enrich.py:61" in cross_ap.caller

    term = render_terminal_summary(report)
    assert "BLOCKED WRITES" in term
    assert "Zero-Write Receipt: VERIFIED" in term

    md = render_markdown_report(report)
    assert "<!-- buckettrace-pr-comment -->" in md
    assert "gs://prod-warehouse/customers/2026-12/part-000.parquet" in md


def test_html_report_xss_escaping_and_zero_egress() -> None:
    evil_uri = 's3://prod-bkt/</script><img src=x onerror=alert("xss")>'
    ev = StorageEvent(
        timestamp="2026-12-27T09:00:00Z",
        provider="s3",
        operation="PUT",
        raw_operation="PutObject",
        uri=evil_uri,
        bucket="prod-bkt",
        key='</script><img src=x onerror=alert("xss")>',
        prefix="s3://prod-bkt/",
        is_mutating=True,
        blocked=True,
        block_rule="--deny-write s3://prod-*",
        bytes_prevented=1024,
        caller_file="evil</script>.py",
        caller_line=12,
        caller_func="bad",
        hook_source="http.client",
    )
    rep = analyze_events(
        [ev],
        policy=PolicyConfig(deny_write=["s3://prod-*"]),
        command=["python", "run.py"],
        duration_seconds=0.5,
        child_exit_code=1,
        tool_version="0.1.0",
    )
    doc = render_html_report(rep)
    # Must NEVER contain unescaped </script> inside JSON island
    assert doc.count("</script>") == 2  # Exactly one for bt-data, one for inline renderer
    assert "\\u003c/script\\u003e" in doc
    assert "default-src 'none'" in doc
    assert "fonts.googleapis.com" not in doc
    assert "cdn.jsdelivr.net" not in doc


def test_receipt_tampering_fails_verify_receipt_cli(tmp_path: Path) -> None:
    report = build_demo_report()
    receipt_path = tmp_path / "receipt.json"
    receipt_data = report.receipt.to_dict()
    receipt_path.write_text(json.dumps(receipt_data, indent=2), encoding="utf-8")

    ok = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(receipt_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0
    assert "VERIFIED" in ok.stdout

    # Tamper with one field
    receipt_data["mutating_calls_blocked"] = 0
    receipt_path.write_text(json.dumps(receipt_data, indent=2), encoding="utf-8")
    tampered = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(receipt_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert tampered.returncode == 2
    assert "TAMPERED" in tampered.stderr


def test_baseline_diff_catches_regression_and_cli_exit_code(tmp_path: Path) -> None:
    base = {
        "summary": {
            "total_calls": 100,
            "list_calls": 5,
            "head_calls": 20,
            "get_calls": 70,
            "put_calls": 5,
            "delete_calls": 0,
            "blocked_calls": 0,
            "bytes_read": 1000,
            "bytes_written": 500,
        },
        "cost": {"total_run_cost_usd": 0.001, "projected_monthly_cost_usd": 0.72},
        "prefixes": [{"prefix": "gs://lake/raw/"}],
    }
    curr = {
        "summary": {
            "total_calls": 350,
            "list_calls": 5,
            "head_calls": 270,
            "get_calls": 70,
            "put_calls": 5,
            "delete_calls": 0,
            "blocked_calls": 0,
            "bytes_read": 1000,
            "bytes_written": 500,
        },
        "cost": {"total_run_cost_usd": 0.005, "projected_monthly_cost_usd": 3.60},
        "prefixes": [{"prefix": "gs://lake/raw/"}, {"prefix": "gs://lake/new/"}],
    }
    diff = diff_report_dicts(base, curr, max_pct_increase=25.0)
    assert diff["regressed"] is True
    assert any("HEAD calls" in r for r in diff["regressions"])
    assert diff["new_prefixes"] == ["gs://lake/new/"]

    base_p = tmp_path / "base.json"
    curr_p = tmp_path / "curr.json"
    base_p.write_text(json.dumps(base), encoding="utf-8")
    curr_p.write_text(json.dumps(curr), encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "buckettrace.cli",
            "diff",
            str(base_p),
            str(curr_p),
            "--max-pct-increase",
            "25",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    assert "REGRESSED" in proc.stdout


def test_cli_demo_and_report_commands(tmp_path: Path) -> None:
    out_dir = tmp_path / "demo"
    proc = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "demo", "--out-dir", str(out_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert (out_dir / "demo-report.html").is_file()
    assert (out_dir / "demo-trace.json").is_file()
    assert (out_dir / "demo-receipt.json").is_file()

    # Re-render HTML with overridden projection via `buckettrace report`
    re_html = tmp_path / "reprojected.html"
    proc2 = subprocess.run(
        [
            sys.executable,
            "-m",
            "buckettrace.cli",
            "report",
            str(out_dir / "demo-trace.json"),
            "--runs-per-month",
            "30",
            "--workers",
            "1",
            "--html-out",
            str(re_html),
            "--quiet",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0
    assert re_html.is_file()
