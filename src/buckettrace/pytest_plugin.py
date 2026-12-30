"""Built-in pytest11 plugin (`pytest --buckettrace`) for storage regression & write-guard tests."""

from __future__ import annotations

import atexit
import json
import os
import sys
from pathlib import Path
from types import FrameType
from typing import Any

import pytest

from buckettrace.hooks import INHERITED_SESSIONS, GuardSession
from buckettrace.models import StorageEvent, TraceReport, atomic_write_text, is_native_client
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
        help="Acknowledge loaded C++/Rust native storage modules (polars, duckdb) without downgrading the receipt.",
    )
    group.addoption(
        "--buckettrace-allow-untraced",
        action="append",
        default=[],
        metavar="NAME",
        help="Accept one native engine or program that buckettrace cannot see into (repeatable, e.g. duckdb, make).",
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
        help="Fail test session in audit mode if any protected write would have been blocked, or if something "
        "could not be checked.",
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


def _process_is_xdist_worker() -> bool:
    """The same question before pytest has set ``workerinput``.

    The variable alone proves nothing, because a pytest that a test starts inherits it. Workers read
    their program from standard input.
    """
    fed_by_execnet = any("sys.stdin.readline" in arg for arg in sys.orig_argv[1:4])
    return "PYTEST_XDIST_WORKER" in os.environ and fed_by_execnet


class _EarlyConfig:
    """Reads options before pytest has finished parsing, when conftest files are not loaded yet."""

    def __init__(self, config: Any) -> None:
        self._known = config.known_args_namespace

    def getoption(self, name: str, default: Any = None) -> Any:
        return getattr(self._known, name.lstrip("-").replace("-", "_"), default)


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
        allow_untraced=list(base.allow_untraced)
        + list(config.getoption("--buckettrace-allow-untraced") or []),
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
        or config.getoption("--buckettrace-allow-untraced", default=[])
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

    def pytest_configure_node(self, node: Any) -> None:
        node.workerinput[_TRACE_DIR] = self._bt_session.child_trace_dir

    def pytest_testnodedown(self, node: Any, error: Any) -> None:
        workeroutput = getattr(node, "workeroutput", None)
        if not isinstance(workeroutput, dict):
            # The worker crashed. On this machine its calls are on disk; from elsewhere they are lost.
            traces = Path(self._bt_session.child_trace_dir).glob("trace-*.jsonl")
            if not (getattr(node.gateway.spec, "popen", False) and any(traces)):
                self._bt_session.recorder.damaged = True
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
        raw_programs = workeroutput.get("buckettrace_programs")
        if isinstance(raw_programs, dict):
            for name, caller in raw_programs.items():
                self._bt_session.recorder.add_program(str(name), str(caller))
        if workeroutput.get("buckettrace_damaged"):
            self._bt_session.recorder.damaged = True
        for source in workeroutput.get("buckettrace_uncounted") or []:
            self._bt_session.recorder.add_uncounted(str(source))


_SESSION = "_buckettrace_session"
_TRACE_DIR = "buckettrace_trace_dir"


def _guarded_by_controller(trace_dir: str | None = None) -> bool:
    """True when this worker was started with the controller's guard and writes into its trace.

    Workers on other machines are not: they get a guard of their own and send their calls back.
    """
    sessions = [s for s in INHERITED_SESSIONS if s.kind == "pytest"]
    return any(trace_dir is None or s.inherited_trace_dir == trace_dir for s in sessions)


def _start_session(config: Any, options: Any, *, worker: bool) -> None:
    policy = _build_policy_from_pytest_config(options)
    session = GuardSession(policy, command=["pytest"], raise_on_budget=False, kind="pytest")
    session.start()
    setattr(config, _SESSION, session)
    if not worker:
        atexit.register(_finish, config, at_exit=True)


def _finish_if_never_configured(config: Any) -> None:
    """A mistake in conftest.py or in the options ends pytest before ``pytest_unconfigure`` exists."""
    if not getattr(config, "_buckettrace_configured", False):
        _finish(config)


@pytest.hookimpl(tryfirst=True)
def pytest_load_initial_conftests(early_config: Any) -> None:
    """Start before the first conftest runs: it may already write to storage."""
    options = _EarlyConfig(early_config)
    if not _any_buckettrace_option_set(options):
        return
    worker = _process_is_xdist_worker()
    if worker and _guarded_by_controller():
        return
    try:
        _start_session(early_config, options, worker=worker)
    except Exception:
        return  # pytest_configure runs into the same error, and pytest can report it from there
    if not worker:
        early_config.add_cleanup(lambda: _finish_if_never_configured(early_config))


def pytest_configure(config: Any) -> None:
    config._buckettrace_configured = True
    if not _any_buckettrace_option_set(config):
        setattr(config, _SESSION, None)
        return
    if _is_xdist_worker(config) and _guarded_by_controller(config.workerinput.get(_TRACE_DIR, "")):
        return
    if getattr(config, _SESSION, None) is None:
        try:
            _start_session(config, config, worker=_is_xdist_worker(config))
        except Exception as exc:
            raise pytest.UsageError(f"buckettrace configuration error: {exc}") from exc
    if not _is_xdist_worker(config) and config.pluginmanager.hasplugin("xdist"):
        collector = _XdistCollector(getattr(config, _SESSION))
        config.pluginmanager.register(collector, name="buckettrace_xdist")
        config._buckettrace_xdist_collector = collector


def _pytest_is_the_program() -> bool:
    """False when a script, a test, or another tool called ``pytest.main()`` and goes on afterwards."""
    own = {"pytest_cmdline_main", "pytest_unconfigure"}  # The hooks that this session is in when it ends
    for newest in sys._current_frames().values():
        frame: FrameType | None = newest
        while frame is not None:
            name = frame.f_code.co_name
            if name.startswith("pytest_") and name not in own:
                return False  # Another pytest session goes on, and its test or conftest called this one
            frame = frame.f_back
    main = sys.modules.get("__main__")
    spec = getattr(main, "__spec__", None)
    name = os.path.basename(sys.argv[0] if sys.argv else "").lower().removesuffix(".exe")
    return name in {"pytest", "py.test"} or getattr(spec, "name", "") == "pytest.__main__"


@pytest.hookimpl(trylast=True)
def pytest_unconfigure(config: Any) -> None:
    """End the guard after every other plugin and conftest had its say, and correct the report."""
    collector = getattr(config, "_buckettrace_xdist_collector", None)
    if collector is not None:
        config.pluginmanager.unregister(collector)
        config._buckettrace_xdist_collector = None
    if getattr(config, _SESSION, None) is None:
        return
    if _is_xdist_worker(config):
        return  # The worker has reported and exits now; keep blocking until it is gone
    if _pytest_is_the_program():
        # atexit handlers of the tests still run. Ours was registered before them and so runs after.
        _correct_report(config, getattr(config, _SESSION).checkpoint())
    else:
        _finish(config)


def _finish(config: Any, at_exit: bool = False) -> None:
    bt_session: GuardSession | None = getattr(config, _SESSION, None)
    if bt_session is not None:
        setattr(config, _SESSION, None)
        fails_now = _correct_report(config, bt_session.stop())
        if fails_now and at_exit and _pytest_is_the_program():
            sys.stderr = _FailingAtExit(sys.stderr)  # type: ignore[assignment]


class _FailingAtExit:
    """Stands in for ``sys.stderr`` and makes Python end with exit code 120 instead of 0.

    When ``atexit`` handlers run, pytest has handed over its exit code. Python changes it only if it cannot
    flush its streams. ``os._exit`` would skip what other handlers still have to do, such as saving data.
    """

    closed = False

    def __init__(self, stream: Any) -> None:
        self._stream = stream

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)

    def flush(self) -> None:
        if self._stream is not None:
            self._stream.flush()
        if sys.is_finalizing():
            raise OSError("a rule was broken after the last test")


def _correct_report(config: Any, now: TraceReport) -> bool:
    """Rewrite the report when something happened after the last one. True when the session fails only now."""
    before: TraceReport | None = getattr(config, "_buckettrace_report", None)
    if before is None:
        return False
    now.child_exit_code = before.child_exit_code
    late = len(now.events) - len(before.events)
    if (
        not late
        and now.unseen == before.unseen
        and now.uncounted_clients == before.uncounted_clients
        and now.instrumented == before.instrumented
        and now.acknowledged_untraced == before.acknowledged_untraced
    ):
        return False
    config._buckettrace_report = now
    _write_outputs(config, now)
    print(
        f"buckettrace: {late} more storage call(s) after the last test, status now {now.status}; "
        "report files updated",
        file=sys.stderr,
    )
    session = getattr(config, "_buckettrace_pytest_session", None)
    if session is not None and session.exitstatus == 0 and _should_fail(config, now):
        session.exitstatus = 1
        return True
    return False


def _should_fail(config: Any, report: TraceReport) -> bool:
    allow_blocked = bool(config.getoption("--buckettrace-allow-blocked-in-tests", default=False))
    fail_on_audit = bool(config.getoption("--buckettrace-fail-on-audit", default=False))
    return bool(
        not report.instrumented
        or report.budget_violations
        or report.write_guard_unproven
        or (report.blocked_calls > 0 and not allow_blocked)
        or (fail_on_audit and (report.would_block_calls > 0 or report.audit_unproven))
    )


def _write_outputs(config: Any, report: TraceReport) -> None:
    json_out = config.getoption("--buckettrace-json", default="")
    if json_out:
        atomic_write_text(Path(json_out), json.dumps(report.to_dict(), indent=2, allow_nan=False))
    html_out = config.getoption("--buckettrace-html", default="")
    if html_out:
        from buckettrace.reports import render_html_report

        atomic_write_text(Path(html_out), render_html_report(report))
    md_out = config.getoption("--buckettrace-markdown", default="")
    if md_out:
        from buckettrace.reports import render_markdown_report

        atomic_write_text(Path(md_out), render_markdown_report(report))
    receipt_out = config.getoption("--buckettrace-receipt", default="")
    if receipt_out:
        atomic_write_text(
            Path(receipt_out), json.dumps(report.receipt.to_dict(), indent=2, allow_nan=False)
        )


def pytest_sessionfinish(session: Any, exitstatus: int) -> None:
    config = session.config
    bt_session: GuardSession | None = getattr(config, _SESSION, None)
    if bt_session is None:
        return
    report = bt_session.checkpoint(child_exit_code=int(exitstatus))
    config._buckettrace_report = report
    config._buckettrace_pytest_session = session

    # Under pytest-xdist, send raw events and gaps to the controller, which applies --allow-untraced itself.
    if _is_xdist_worker(config):
        workeroutput = getattr(config, "workeroutput", None)
        if isinstance(workeroutput, dict):
            workeroutput["buckettrace_events"] = [e.to_dict() for e in report.events]
            accepted = report.acknowledged_untraced
            workeroutput["buckettrace_native_modules"] = [
                *report.unmonitored_native_modules, *(n for n in accepted if is_native_client(n))
            ]  # fmt: skip
            workeroutput["buckettrace_programs"] = {
                **report.program_callers, **{n: "" for n in accepted if not is_native_client(n)}
            }  # fmt: skip
            workeroutput["buckettrace_uncounted"] = list(report.uncounted_clients)
            workeroutput["buckettrace_damaged"] = report.damaged
        return

    _write_outputs(config, report)
    if _should_fail(config, report) and exitstatus == 0:
        session.exitstatus = 1


def pytest_terminal_summary(terminalreporter: Any, exitstatus: int, config: Any) -> None:
    if _is_xdist_worker(config):
        return
    report: TraceReport | None = getattr(config, "_buckettrace_report", None)
    if report is None:
        return
    from buckettrace.reports import allow_hint, coverage_notes, format_usd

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
    for note in coverage_notes(report):
        terminalreporter.write_line(f"PARTIAL COVERAGE: {note}")
    if report.damaged:
        terminalreporter.write_line(
            "Session failed: a trace is damaged, or a pytest-xdist worker ended without reporting its calls."
        )
    if report.write_guard_unproven:
        hint = allow_hint(report.unseen).replace("--allow-untraced", "--buckettrace-allow-untraced")
        terminalreporter.write_line(
            f"Session failed: write rules are on and something ran outside them. If it is safe, add {hint}"
        )
    for ap in report.anti_patterns[:5]:
        terminalreporter.write_line(f"ANTI-PATTERN [{ap.severity}] {ap.title} ({ap.caller})")
