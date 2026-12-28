"""Built-in pytest11 plugin (`pytest --buckettrace`) for storage regression & write-guard tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from buckettrace.hooks import GuardSession
from buckettrace.models import StorageEvent, TraceReport, atomic_write_text
from buckettrace.policy import (
    BudgetConfig,
    PolicyConfig,
    load_policy_toml,
    parse_bucket_region_spec,
)


def pytest_addoption(parser: Any) -> None:
    group = parser.getgroup("buckettrace", "Object-storage call tracing, write blocking & CI budgets")
    group.addoption(
        "--buckettrace",
        action="store_true",
        default=False,
        help="Enable buckettrace S3/GCS/R2 hooks for this pytest session.",
    )
    group.addoption(
        "--buckettrace-config",
        action="store",
        default="",
        help="Path to .buckettrace.toml configuration file.",
    )
    group.addoption(
        "--buckettrace-deny-write",
        action="append",
        default=[],
        help="Block writes matching glob pattern (repeatable, e.g. gs://prod-*).",
    )
    group.addoption(
        "--buckettrace-allow-write",
        action="append",
        default=[],
        help="Allow writes ONLY to matching glob pattern (repeatable).",
    )
    group.addoption(
        "--buckettrace-read-only",
        action="store_true",
        default=False,
        help="Block all mutating object-storage calls during tests.",
    )
    group.addoption(
        "--buckettrace-mode",
        action="store",
        default=None,
        choices=("enforce", "audit"),
        help="Override policy mode: enforce or audit (defaults to config file or enforce).",
    )
    group.addoption(
        "--buckettrace-max-list",
        action="store",
        type=int,
        default=None,
        help="Fail test session if LIST calls exceed this limit.",
    )
    group.addoption(
        "--buckettrace-max-head",
        action="store",
        type=int,
        default=None,
        help="Fail test session if HEAD calls exceed this limit.",
    )
    group.addoption(
        "--buckettrace-max-get",
        action="store",
        type=int,
        default=None,
        help="Fail test session if GET calls exceed this limit.",
    )
    group.addoption(
        "--buckettrace-max-put",
        action="store",
        type=int,
        default=None,
        help="Fail test session if PUT/write calls exceed this limit.",
    )
    group.addoption(
        "--buckettrace-max-delete",
        action="store",
        type=int,
        default=None,
        help="Fail test session if DELETE calls exceed this limit.",
    )
    group.addoption(
        "--buckettrace-max-total",
        action="store",
        type=int,
        default=None,
        help="Fail test session if total calls exceed this limit.",
    )
    group.addoption(
        "--buckettrace-max-amplification",
        action="store",
        type=float,
        default=None,
        help="Fail test session if metadata amplification ratio exceeds this limit.",
    )
    group.addoption(
        "--buckettrace-max-cost-usd",
        action="store",
        type=float,
        default=None,
        help="Fail test session if estimated API cost exceeds this USD limit.",
    )
    group.addoption(
        "--buckettrace-max-bytes-read",
        action="store",
        type=int,
        default=None,
        help="Fail test session if bytes read exceeds this limit.",
    )
    group.addoption(
        "--buckettrace-max-bytes-written",
        action="store",
        type=int,
        default=None,
        help="Fail test session if bytes written exceeds this limit.",
    )
    group.addoption(
        "--buckettrace-compute-region",
        action="store",
        default="",
        help="Compute region for cross-region egress warnings (e.g. us-central1).",
    )
    group.addoption(
        "--buckettrace-bucket-region",
        action="append",
        default=[],
        help="Explicit bucket region mapping for egress calculations (repeatable, e.g. gs://prod-lake=europe-west1).",
    )
    group.addoption(
        "--buckettrace-custom-host",
        action="append",
        default=[],
        help="Additional S3/GCS-compatible hostname to trace (repeatable).",
    )
    group.addoption(
        "--buckettrace-allow-native-untraced",
        action="store_true",
        default=False,
        help="Acknowledge loaded C++/Rust native storage modules (polars, duckdb, pyarrow.fs) without downgrading the receipt.",
    )
    group.addoption(
        "--buckettrace-runs-per-month",
        action="store",
        type=int,
        default=None,
        help="Monthly run multiplier for cost projection.",
    )
    group.addoption(
        "--buckettrace-workers",
        action="store",
        type=int,
        default=None,
        help="Parallel worker multiplier for cost projection.",
    )
    group.addoption(
        "--buckettrace-fail-on-audit",
        action="store_true",
        default=False,
        help="Fail test session in audit mode if any protected write would have been blocked.",
    )
    group.addoption(
        "--buckettrace-allow-blocked-in-tests",
        action="store_true",
        default=False,
        help="Do not force exitstatus=1 when blocked writes were intentionally caught by tests (e.g. pytest.raises).",
    )
    group.addoption(
        "--buckettrace-json",
        action="store",
        default="",
        help="Write JSON trace report to this path after pytest completes.",
    )
    group.addoption(
        "--buckettrace-html",
        action="store",
        default="",
        help="Write self-contained HTML report to this path after pytest completes.",
    )
    group.addoption(
        "--buckettrace-markdown",
        action="store",
        default="",
        help="Write Markdown summary report to this path after pytest completes.",
    )
    group.addoption(
        "--buckettrace-receipt",
        action="store",
        default="",
        help="Write SHA-256 Zero-Write Integrity Receipt JSON after pytest completes.",
    )


def _is_xdist_worker(config: Any) -> bool:
    return hasattr(config, "workerinput")


def _build_policy_from_pytest_config(config: Any) -> PolicyConfig:
    cfg_path = config.getoption("--buckettrace-config")
    base = load_policy_toml(Path(cfg_path)) if cfg_path else PolicyConfig()

    deny = list(base.deny_write) + list(config.getoption("--buckettrace-deny-write") or [])
    allow = list(base.allow_write) + list(config.getoption("--buckettrace-allow-write") or [])
    custom_hosts = list(base.custom_hosts) + list(config.getoption("--buckettrace-custom-host") or [])
    read_only = bool(base.read_only or config.getoption("--buckettrace-read-only"))
    cli_mode = config.getoption("--buckettrace-mode")
    mode = cli_mode if cli_mode is not None else base.mode

    b = base.budgets

    def pick(opt: str, fallback: Any) -> Any:
        val = config.getoption(opt)
        return val if val is not None else fallback

    budgets = BudgetConfig(
        max_list=pick("--buckettrace-max-list", b.max_list),
        max_head=pick("--buckettrace-max-head", b.max_head),
        max_get=pick("--buckettrace-max-get", b.max_get),
        max_put=pick("--buckettrace-max-put", b.max_put),
        max_delete=pick("--buckettrace-max-delete", b.max_delete),
        max_total=pick("--buckettrace-max-total", b.max_total),
        max_amplification=pick("--buckettrace-max-amplification", b.max_amplification),
        max_cost_usd=pick("--buckettrace-max-cost-usd", b.max_cost_usd),
        max_bytes_read=pick("--buckettrace-max-bytes-read", b.max_bytes_read),
        max_bytes_written=pick("--buckettrace-max-bytes-written", b.max_bytes_written),
    )
    bucket_regions = dict(base.bucket_regions)
    for spec in config.getoption("--buckettrace-bucket-region") or []:
        bk, bv = parse_bucket_region_spec(spec)
        bucket_regions[bk] = bv
    allow_native = bool(
        base.allow_native_untraced or config.getoption("--buckettrace-allow-native-untraced")
    )

    return PolicyConfig(
        mode=mode,
        read_only=read_only,
        deny_write=deny,
        allow_write=allow,
        compute_region=config.getoption("--buckettrace-compute-region") or base.compute_region,
        custom_hosts=custom_hosts,
        allow_native_untraced=allow_native,
        bucket_regions=bucket_regions,
        runs_per_month=pick("--buckettrace-runs-per-month", base.runs_per_month),
        workers=pick("--buckettrace-workers", base.workers),
        budgets=budgets,
        pricing_overrides=base.pricing_overrides,
    )


def _any_buckettrace_option_set(config: Any) -> bool:
    return bool(
        config.getoption("--buckettrace", default=False)
        or config.getoption("--buckettrace-config", default="")
        or config.getoption("--buckettrace-deny-write", default=[])
        or config.getoption("--buckettrace-allow-write", default=[])
        or config.getoption("--buckettrace-read-only", default=False)
        or config.getoption("--buckettrace-mode", default=None) is not None
        or config.getoption("--buckettrace-max-list", default=None) is not None
        or config.getoption("--buckettrace-max-head", default=None) is not None
        or config.getoption("--buckettrace-max-get", default=None) is not None
        or config.getoption("--buckettrace-max-put", default=None) is not None
        or config.getoption("--buckettrace-max-delete", default=None) is not None
        or config.getoption("--buckettrace-max-total", default=None) is not None
        or config.getoption("--buckettrace-max-amplification", default=None) is not None
        or config.getoption("--buckettrace-max-cost-usd", default=None) is not None
        or config.getoption("--buckettrace-max-bytes-read", default=None) is not None
        or config.getoption("--buckettrace-max-bytes-written", default=None) is not None
        or config.getoption("--buckettrace-compute-region", default="")
        or config.getoption("--buckettrace-bucket-region", default=[])
        or config.getoption("--buckettrace-custom-host", default=[])
        or config.getoption("--buckettrace-allow-native-untraced", default=False)
        or config.getoption("--buckettrace-runs-per-month", default=None) is not None
        or config.getoption("--buckettrace-workers", default=None) is not None
        or config.getoption("--buckettrace-fail-on-audit", default=False)
        or config.getoption("--buckettrace-allow-blocked-in-tests", default=False)
        or config.getoption("--buckettrace-json", default="")
        or config.getoption("--buckettrace-html", default="")
        or config.getoption("--buckettrace-markdown", default="")
        or config.getoption("--buckettrace-receipt", default="")
    )


class _XdistCollector:
    """Registered only when pytest-xdist is loaded so pluggy never complains without xdist."""

    def __init__(self, bt_session: GuardSession) -> None:
        self._bt_session = bt_session

    def pytest_testnodedown(self, node: Any, error: Any) -> None:
        workeroutput = getattr(node, "workeroutput", None)
        if not isinstance(workeroutput, dict):
            return
        raw_events = workeroutput.get("buckettrace_events")
        if isinstance(raw_events, list):
            for item in raw_events:
                if isinstance(item, dict):
                    self._bt_session.recorder.record(StorageEvent.from_dict(item))
        raw_native = workeroutput.get("buckettrace_native_modules")
        if isinstance(raw_native, list):
            self._bt_session.recorder.add_native_modules(
                [str(m) for m in raw_native if isinstance(m, str)]
            )


def pytest_configure(config: Any) -> None:
    if not _any_buckettrace_option_set(config):
        config._buckettrace_session = None
        return
    try:
        policy = _build_policy_from_pytest_config(config)
    except Exception as exc:
        import pytest as _pytest

        raise _pytest.UsageError(f"buckettrace configuration error: {exc}") from exc
    session = GuardSession(policy, command=["pytest"], raise_on_budget=False)
    session.start()
    config._buckettrace_session = session
    if not _is_xdist_worker(config) and config.pluginmanager.hasplugin("xdist"):
        collector = _XdistCollector(session)
        config.pluginmanager.register(collector, name="buckettrace_xdist")
        config._buckettrace_xdist_collector = collector


def pytest_unconfigure(config: Any) -> None:
    """Guarantee recorder removal even if pytest aborts before sessionfinish."""
    collector = getattr(config, "_buckettrace_xdist_collector", None)
    if collector is not None:
        config.pluginmanager.unregister(collector)
        config._buckettrace_xdist_collector = None
    bt_session: GuardSession | None = getattr(config, "_buckettrace_session", None)
    if bt_session is not None:
        bt_session.stop()


def pytest_sessionfinish(session: Any, exitstatus: int) -> None:
    bt_session: GuardSession | None = getattr(session.config, "_buckettrace_session", None)
    if bt_session is None:
        return
    report: TraceReport = bt_session.stop(child_exit_code=int(exitstatus))
    session.config._buckettrace_report = report

    # Under pytest-xdist, send raw events and native-module detections to the controller.
    if _is_xdist_worker(session.config):
        workeroutput = getattr(session.config, "workeroutput", None)
        if isinstance(workeroutput, dict):
            workeroutput["buckettrace_events"] = [e.to_dict() for e in report.events]
            workeroutput["buckettrace_native_modules"] = list(report.unmonitored_native_modules)
        return

    json_out = session.config.getoption("--buckettrace-json", default="")
    if json_out:
        atomic_write_text(Path(json_out), json.dumps(report.to_dict(), indent=2, allow_nan=False))

    html_out = session.config.getoption("--buckettrace-html", default="")
    if html_out:
        from buckettrace.reports import render_html_report

        atomic_write_text(Path(html_out), render_html_report(report))

    md_out = session.config.getoption("--buckettrace-markdown", default="")
    if md_out:
        from buckettrace.reports import render_markdown_report

        atomic_write_text(Path(md_out), render_markdown_report(report))

    receipt_out = session.config.getoption("--buckettrace-receipt", default="")
    if receipt_out:
        atomic_write_text(
            Path(receipt_out), json.dumps(report.receipt.to_dict(), indent=2, allow_nan=False)
        )

    allow_blocked = bool(session.config.getoption("--buckettrace-allow-blocked-in-tests", default=False))
    fail_on_audit = bool(session.config.getoption("--buckettrace-fail-on-audit", default=False))
    should_fail = bool(
        report.budget_violations
        or (report.blocked_calls > 0 and not allow_blocked)
        or (report.would_block_calls > 0 and fail_on_audit)
    )
    if should_fail and exitstatus == 0:
        session.exitstatus = 1


def pytest_terminal_summary(terminalreporter: Any, exitstatus: int, config: Any) -> None:
    if _is_xdist_worker(config):
        return
    report: TraceReport | None = getattr(config, "_buckettrace_report", None)
    if report is None:
        return
    from buckettrace.reports import format_usd

    terminalreporter.write_sep("=", "buckettrace summary")
    terminalreporter.write_line(
        f"Status: {report.status} | Calls: {report.total_calls:,} "
        f"(LIST={report.list_calls:,}, HEAD={report.head_calls:,}, "
        f"GET={report.get_calls + report.get_range_calls:,}, PUT={report.put_calls:,}, "
        f"DEL={report.delete_calls:,}) | Blocked: {report.blocked_calls:,} | "
        f"Est. cost: {format_usd(report.cost.total_run_cost_usd)}/run "
        f"({format_usd(report.cost.projected_monthly_cost_usd)}/mo)"
    )
    for violation in report.budget_violations:
        terminalreporter.write_line(f"BUDGET VIOLATION: {violation.message}")
    if report.unmonitored_native_modules:
        mods_str = ", ".join(report.unmonitored_native_modules)
        terminalreporter.write_line(
            f"PARTIAL COVERAGE: Native storage engine(s) detected ({mods_str}) without "
            "--proxy-upstream — C++/Rust HTTPS calls bypass Python HTTP hooks."
        )
    for ap in report.anti_patterns[:5]:
        terminalreporter.write_line(f"ANTI-PATTERN [{ap.severity}] {ap.title} ({ap.caller})")
