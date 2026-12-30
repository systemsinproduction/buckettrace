"""Zero-dependency IPython / Jupyter Notebook extension (`%load_ext buckettrace`).

Usage in JupyterLab, VS Code Notebooks, or Google Colab:

    %load_ext buckettrace

    # Guard a single cell and display an inline Flexoki summary card:
    %%buckettrace --deny-write gs://prod-* --max-head 100 --runs-per-month 720
    df = pd.read_parquet("gs://prod-lake/events/")

    # Or guard an entire notebook session across cells:
    %buckettrace start --read-only
    ...
    %buckettrace status
    %buckettrace stop
"""

from __future__ import annotations

import argparse
import keyword
import asyncio
import shlex
from pathlib import Path
from typing import Any

from buckettrace.hooks import GuardSession, install_hooks
from buckettrace.models import BucketBudgetExceededError, BucketWriteBlockedError, TraceReport
from buckettrace.policy import (
    BudgetConfig,
    PolicyConfig,
    load_policy_toml,
    parse_bucket_region_spec,
)
from buckettrace.reports import render_jupyter_html


class _MagicArgParser(argparse.ArgumentParser):
    """ArgumentParser that raises ValueError instead of calling sys.exit inside a notebook."""

    def error(self, message: str) -> Any:
        raise ValueError(f"buckettrace magic argument error: {message}")


def _build_magic_parser() -> _MagicArgParser:
    p = _MagicArgParser(prog="%%buckettrace", add_help=False)
    p.add_argument("--config", default="")
    p.add_argument("--mode", choices=("enforce", "audit"), default=None)
    p.add_argument("--read-only", action="store_true")
    p.add_argument("--deny-write", action="append", default=[])
    p.add_argument("--allow-write", action="append", default=[])
    p.add_argument("--compute-region", default="")
    p.add_argument("--bucket-region", action="append", default=[])
    p.add_argument("--custom-host", action="append", default=[])
    p.add_argument("--allow-native-untraced", action="store_true")
    p.add_argument("--allow-untraced", action="append", default=[])
    p.add_argument("--runs-per-month", type=int, default=None)
    p.add_argument("--workers", type=int, default=None)
    p.add_argument("--max-list", type=int, default=None)
    p.add_argument("--max-head", type=int, default=None)
    p.add_argument("--max-get", type=int, default=None)
    p.add_argument("--max-put", type=int, default=None)
    p.add_argument("--max-delete", type=int, default=None)
    p.add_argument("--max-total", type=int, default=None)
    p.add_argument("--max-amplification", type=float, default=None)
    p.add_argument("--max-cost-usd", type=float, default=None)
    p.add_argument("--max-bytes-read", type=int, default=None)
    p.add_argument("--max-bytes-written", type=int, default=None)
    p.add_argument("--var", default="_buckettrace_last_report")
    p.add_argument("--quiet", action="store_true")
    return p


def _parse_magic_policy(line: str) -> tuple[PolicyConfig, str, bool]:
    tokens = shlex.split(line or "")
    args = _build_magic_parser().parse_args(tokens)
    var_name = str(args.var or "").strip()
    if var_name and (not var_name.isidentifier() or keyword.iskeyword(var_name)):
        raise ValueError(f"Invalid --var identifier {var_name!r}: must be a non-keyword Python identifier")
    base = load_policy_toml(Path(args.config)) if args.config else PolicyConfig()
    b = base.budgets

    def pick(val: Any, fallback: Any) -> Any:
        return val if val is not None else fallback

    bucket_regions = dict(base.bucket_regions)
    for spec in args.bucket_region or []:
        bk, bv = parse_bucket_region_spec(spec)
        bucket_regions[bk] = bv

    policy = PolicyConfig(
        mode=args.mode if args.mode is not None else base.mode,
        read_only=bool(base.read_only or args.read_only),
        deny_write=list(base.deny_write) + list(args.deny_write or []),
        allow_write=list(base.allow_write) + list(args.allow_write or []),
        compute_region=args.compute_region or base.compute_region,
        custom_hosts=list(base.custom_hosts) + list(args.custom_host or []),
        allow_native_untraced=bool(base.allow_native_untraced or args.allow_native_untraced),
        allow_untraced=list(base.allow_untraced) + list(args.allow_untraced or []),
        bucket_regions=bucket_regions,
        runs_per_month=pick(args.runs_per_month, base.runs_per_month),
        workers=pick(args.workers, base.workers),
        budgets=BudgetConfig(
            max_list=pick(args.max_list, b.max_list),
            max_head=pick(args.max_head, b.max_head),
            max_get=pick(args.max_get, b.max_get),
            max_put=pick(args.max_put, b.max_put),
            max_delete=pick(args.max_delete, b.max_delete),
            max_total=pick(args.max_total, b.max_total),
            max_amplification=pick(args.max_amplification, b.max_amplification),
            max_cost_usd=pick(args.max_cost_usd, b.max_cost_usd),
            max_bytes_read=pick(args.max_bytes_read, b.max_bytes_read),
            max_bytes_written=pick(args.max_bytes_written, b.max_bytes_written),
        ),
        pricing_overrides=base.pricing_overrides,
    )
    return (policy, var_name, bool(args.quiet))


def _display_report(report: TraceReport, ipython: Any | None = None) -> None:
    try:
        from IPython.display import HTML, display  # type: ignore[import-not-found]

        display(HTML(render_jupyter_html(report)))
    except ImportError:
        from buckettrace.reports import render_terminal_summary

        print(render_terminal_summary(report))


class BucketTraceNotebookController:
    """Manages `%buckettrace` line magic and `%%buckettrace` cell magic in IPython."""

    def __init__(self, ipython: Any) -> None:
        self.ipython = ipython
        self.active_session: GuardSession | None = None
        self._active_var: str = "_buckettrace_last_report"
        self._active_quiet: bool = False

    def line_magic(self, line: str) -> TraceReport | None:
        tokens = shlex.split(line or "")
        if not tokens or tokens[0].lower() in {"status", "report"}:
            if len(tokens) > 1:
                raise ValueError(
                    f"Unexpected arguments for %buckettrace {tokens[0]}: {' '.join(tokens[1:])}"
                )
            if self.active_session is None:
                print(
                    "buckettrace: no active notebook session. Start one with `%buckettrace start --read-only`."
                )
                return None
            # Returning TraceReport lets Jupyter render _repr_html_() once without duplication.
            return self.active_session.report

        action = tokens[0].lower()
        rest = " ".join(shlex.quote(t) for t in tokens[1:])
        if action == "start":
            # Parse & validate BEFORE touching active_session so bad flags never disable an active guard!
            policy, var_name, quiet = _parse_magic_policy(rest)
            if self.active_session is not None:
                self.active_session.stop()
                self.active_session = None
            self.active_session = GuardSession(
                policy, command=["%buckettrace", "start", *tokens[1:]], raise_on_budget=False
            )
            self._active_var = var_name or "_buckettrace_last_report"
            self._active_quiet = quiet
            self.active_session.start()
            if not quiet:
                print(
                    f"buckettrace active (mode={policy.mode}, read_only={policy.read_only}, "
                    f"deny_write={policy.deny_write}, allow_write={policy.allow_write})"
                )
            return None

        if action == "stop":
            if len(tokens) > 1:
                raise ValueError(
                    f"Unexpected arguments for %buckettrace stop: {' '.join(tokens[1:])}"
                )
            if self.active_session is None:
                print("buckettrace: no active notebook session to stop.")
                return None
            rep = self.active_session.stop()
            self.active_session = None
            var_target = self._active_var or "_buckettrace_last_report"
            quiet_mode = self._active_quiet
            self._active_var = "_buckettrace_last_report"
            self._active_quiet = False
            self.ipython.user_ns[var_target] = rep
            if var_target != "_buckettrace_last_report":
                self.ipython.user_ns["_buckettrace_last_report"] = rep
            # Return TraceReport so Jupyter renders _repr_html_() once unless started with --quiet.
            return None if quiet_mode else rep

        raise ValueError(
            f"Unknown %buckettrace action {action!r}; expected 'start', 'status', or 'stop'."
        )

    def _needs_running_loop(self, cell: str) -> bool:
        """True for a cell with a top-level ``await`` in Jupyter, whose event loop is running already."""
        if "await" not in cell and "async" not in cell:
            return False
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return False
        try:
            code = self.ipython.transform_cell(cell)
            return bool(self.ipython.should_run_async(cell, transformed_cell=code))
        except Exception:
            return False  # A mistake in the cell, which running it will show

    def cell_magic(self, line: str, cell: str) -> TraceReport | None:
        policy, var_name, quiet = _parse_magic_policy(line)
        if self._needs_running_loop(cell):
            raise ValueError(
                "This cell uses `await` outside a function, which %%buckettrace cannot run. "
                "Put `%buckettrace start` in a cell before it and `%buckettrace stop` in one after it."
            )
        session = GuardSession(
            policy, command=["%%buckettrace", *shlex.split(line or "")], raise_on_budget=False
        )
        session.start()
        error_before: BaseException | None = None
        error_in: BaseException | None = None
        try:
            result = self.ipython.run_cell(cell)
            error_before = getattr(result, "error_before_exec", None)
            error_in = getattr(result, "error_in_exec", None)
        finally:
            caught = error_before or error_in
            rep = session.stop(child_exit_code=1 if caught is not None else 0)
            if var_name:
                self.ipython.user_ns[var_name] = rep

        # On SyntaxError before execution, do not emit a misleading green CLEAN report card.
        if error_before is not None:
            return None
        if error_in is not None:
            if isinstance(error_in, BucketWriteBlockedError):
                return None if quiet else rep
            # Surface non-block errors cleanly without hiding them behind a green CLEAN card.
            if (rep.total_calls > 0 or rep.blocked_calls > 0 or rep.incomplete) and not quiet:
                _display_report(rep, self.ipython)
            return None
        if rep.budget_violations:
            if not quiet:
                _display_report(rep, self.ipython)
            raise BucketBudgetExceededError(rep.budget_violations)
        return None if quiet else rep


def load_ipython_extension(ipython: Any) -> None:
    """IPython extension entry point loaded via `%load_ext buckettrace`."""
    prev: BucketTraceNotebookController | None = getattr(
        ipython, "_buckettrace_controller", None
    )
    if prev is not None and prev.active_session is not None:
        prev.active_session.stop()
        prev.active_session = None
    # From here on, every storage client a later cell opens is known, even outside a guarded cell
    install_hooks()
    ctrl = BucketTraceNotebookController(ipython)
    ipython._buckettrace_controller = ctrl
    ipython.register_magic_function(ctrl.line_magic, "line", "buckettrace")
    ipython.register_magic_function(ctrl.cell_magic, "cell", "buckettrace")


def unload_ipython_extension(ipython: Any) -> None:
    """Cleanly stop any active notebook guard when `%unload_ext buckettrace` runs."""
    ctrl: BucketTraceNotebookController | None = getattr(
        ipython, "_buckettrace_controller", None
    )
    if ctrl is not None and ctrl.active_session is not None:
        ctrl.active_session.stop()
        ctrl.active_session = None
