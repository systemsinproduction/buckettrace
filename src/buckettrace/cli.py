"""Command-line interface for buckettrace."""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import signal
import subprocess  # nosec B404
import sys
import time
import tomllib
import webbrowser
from pathlib import Path
from typing import Any

from buckettrace.analyzer import RECEIPT_SCHEMA_VERSION, analyze_events, diff_report_dicts
from buckettrace.children import (
    delete_folder,
    hook_environment,
    inherited_layers,
    new_root_folder,
    write_layers,
)
from buckettrace.demo import build_demo_report
from buckettrace.hooks import TraceRecorder, __version__
from buckettrace.journal import (
    STILL_RUNNING,
    CollectedTraces,
    StartedChild,
    collect_traces,
    named_programs,
    still_running,
)
from buckettrace.models import StorageEvent, TraceReport, atomic_write_text, is_native_client
from buckettrace.policy import (
    BudgetConfig,
    PolicyConfig,
    load_policy_toml,
    parse_bucket_region_spec,
)
from buckettrace.processes import (  # noqa: F401  # The flag check is part of the CLI's behaviour
    _check_python_isolation_flags,
    inspect_command,
    lost_hooks,
)
from buckettrace.proxy import StorageEndpointProxy
from buckettrace.reports import (
    allow_hint,
    coverage_notes,
    render_diff_markdown,
    render_diff_terminal,
    render_html_report,
    render_markdown_report,
    render_terminal_summary,
)
from buckettrace.signals import GroupWatch, end_like, wait_for

_REQUIRED_RECEIPT_KEYS = frozenset(
    {
        "schema_version",
        "generated_at",
        "command",
        "mode",
        "read_only",
        "deny_write",
        "allow_write",
        "instrumented",
        "unmonitored_native_modules",
        "unmonitored_programs",
        "acknowledged_untraced",
        "uncounted_clients",
        "proxy_upstream",
        "total_calls",
        "mutating_calls_allowed",
        "mutating_calls_blocked",
        "mutating_calls_would_block",
        "bytes_written_allowed",
        "bytes_prevented",
        "protected_write_calls_succeeded",
        "verified_zero_protected_writes",
        "sha256",
    }
)


def _check_finite_nonneg(value: float | None, name: str) -> float | None:
    if value is None:
        return None
    if not math.isfinite(value) or value < 0.0:
        raise ValueError(f"{name} must be a finite non-negative number, got {value!r}")
    return value


def _check_positive_int(value: int | None, name: str) -> int | None:
    if value is None:
        return None
    if value < 1:
        raise ValueError(f"{name} must be >= 1, got {value}")
    return value


def _merge_policy(args: argparse.Namespace) -> PolicyConfig:
    cfg_raw = getattr(args, "config", "")
    if cfg_raw:
        cfg_path = Path(cfg_raw)
        if not cfg_path.is_file():
            raise ValueError(f"Config file not found: {cfg_path}")
        base = load_policy_toml(cfg_path)
    else:
        base = PolicyConfig()

    deny = list(base.deny_write) + list(getattr(args, "deny_write", None) or [])
    allow = list(base.allow_write) + list(getattr(args, "allow_write", None) or [])
    custom_hosts = list(base.custom_hosts) + list(getattr(args, "custom_host", None) or [])
    bucket_regions = dict(base.bucket_regions)
    for spec in getattr(args, "bucket_region", None) or []:
        bk, bv = parse_bucket_region_spec(spec)
        bucket_regions[bk] = bv
    allow_native_untraced = bool(
        base.allow_native_untraced or getattr(args, "allow_native_untraced", False)
    )
    allow_untraced = list(base.allow_untraced) + list(getattr(args, "allow_untraced", None) or [])

    mode = getattr(args, "mode", None) or base.mode
    read_only = bool(base.read_only or getattr(args, "read_only", False))
    compute_region = (
        getattr(args, "compute_region", "")
        or base.compute_region
        or os.environ.get("AWS_REGION", "")
        or os.environ.get("AWS_DEFAULT_REGION", "")
        or os.environ.get("GOOGLE_CLOUD_REGION", "")
    )
    runs_per_month = (
        args.runs_per_month
        if getattr(args, "runs_per_month", None) is not None
        else base.runs_per_month
    )
    workers = args.workers if getattr(args, "workers", None) is not None else base.workers

    b = base.budgets

    def pick(attr: str, fallback: Any) -> Any:
        val = getattr(args, attr, None)
        return val if val is not None else fallback

    budgets = BudgetConfig(
        max_list=pick("max_list", b.max_list),
        max_head=pick("max_head", b.max_head),
        max_get=pick("max_get", b.max_get),
        max_put=pick("max_put", b.max_put),
        max_delete=pick("max_delete", b.max_delete),
        max_total=pick("max_total", b.max_total),
        max_amplification=pick("max_amplification", b.max_amplification),
        max_cost_usd=pick("max_cost_usd", b.max_cost_usd),
        max_bytes_read=pick("max_bytes_read", b.max_bytes_read),
        max_bytes_written=pick("max_bytes_written", b.max_bytes_written),
    )

    return PolicyConfig(
        mode=mode,
        read_only=read_only,
        deny_write=deny,
        allow_write=allow,
        compute_region=compute_region,
        custom_hosts=custom_hosts,
        allow_native_untraced=allow_native_untraced,
        allow_untraced=allow_untraced,
        bucket_regions=bucket_regions,
        runs_per_month=runs_per_month,
        workers=workers,
        budgets=budgets,
        pricing_overrides=base.pricing_overrides,
    )


_WHY_NOT = {
    "flag": (
        "Error: wrapped Python invocation uses -I, -E, or -S, which disables PYTHONPATH/sitecustomize "
        "and would silently bypass buckettrace hooks. Remove the isolation flag."
    ),
    "variables": (
        "Error: this command replaces PYTHONPATH or another variable that buckettrace needs, or clears the "
        "environment, which would silently bypass its hooks. Set the variable in front of buckettrace, as in "
        "`PYTHONPATH=src buckettrace run -- python job.py`, or keep the old value: PYTHONPATH=src:$PYTHONPATH."
    ),
}


def _reach_proxy_directly(env: dict[str, str]) -> None:
    """Keep requests to our own local proxy away from a company proxy named in the environment."""
    if not any(k.lower() in {"http_proxy", "https_proxy", "all_proxy"} and v for k, v in env.items()):
        return
    given = {key: env.get(key, "") for key in ("no_proxy", "NO_PROXY")}
    for key, value in given.items():
        current = value or next((v for v in given.values() if v), "")
        if current.strip() != "*":
            env[key] = ",".join([*([current] if current else []), "127.0.0.1", "localhost"])


def _print_json(report: TraceReport) -> None:
    try:
        print(json.dumps(report.to_dict(), indent=2, allow_nan=False), flush=True)
    except BrokenPipeError:
        _drop_stdout()  # The exit code still has to tell how the run went


def _drop_stdout() -> None:
    """The reader has gone, as with ``| head``. Without this Python complains once more at exit."""
    os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _start_command(cmd: list[str], env: dict[str, str]) -> subprocess.Popen[bytes]:
    """Start the command as a shell would, which runs a script without a ``#!`` line itself."""
    if hasattr(signal, "SIGCHLD") and signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN:
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)  # Else the system forgets how the command ended
    try:
        return subprocess.Popen(cmd, env=env, close_fds=os.name == "nt")  # nosec B603
    except OSError as exc:
        if exc.errno != errno.ENOEXEC or os.name == "nt":
            raise
        path = shutil.which(cmd[0]) or cmd[0]
        with open(path, "rb") as file:
            if b"\0" in file.read(512):
                raise  # A program for another machine
        return subprocess.Popen(["/bin/sh", path, *cmd[1:]], env=env, close_fds=False)  # nosec B603


def _cmd_run(args: argparse.Namespace) -> int:
    cmd = list(args.cmd or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print(
            "Error: missing command after `--`. Example: buckettrace run -- python job.py",
            file=sys.stderr,
        )
        return 2

    try:
        policy = _merge_policy(args)
    except (ValueError, OSError, tomllib.TOMLDecodeError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    reason = lost_hooks(cmd, proxied=bool(args.proxy_upstream))
    if reason:
        print(_WHY_NOT[reason], file=sys.stderr)
        return 2

    proxy: StorageEndpointProxy | None = None
    proxy_recorder = TraceRecorder(policy, command=cmd)

    started = time.monotonic()
    watch = GroupWatch(cmd)
    tmp_path = new_root_folder("run")
    left_running = False
    try:
        cfg_file = tmp_path / "guards.json"
        trace_dir = tmp_path / "traces"
        trace_dir.mkdir()

        env = os.environ.copy()
        try:
            outer_guards = inherited_layers()
        except (OSError, ValueError) as exc:
            print(f"Error: cannot read the guard this command runs under: {exc}", file=sys.stderr)
            return 2

        # Start optional proxy BEFORE writing the config so proxy's loopback host:port is
        # automatically registered in custom_hosts for exact Python file:line attribution!
        if args.proxy_upstream:
            trace_nonce = secrets.token_hex(16)
            try:
                proxy = StorageEndpointProxy(
                    args.proxy_upstream, proxy_recorder, trace_nonce=trace_nonce
                )
                proxy.start()
            except ValueError as exc:
                print(f"Proxy configuration error: {exc}", file=sys.stderr)
                return 2
            proxy_netloc = f"127.0.0.1:{proxy.port}"
            if proxy_netloc not in policy.custom_hosts:
                policy.custom_hosts.append(proxy_netloc)
            env["AWS_ENDPOINT_URL"] = proxy.endpoint_url
            env["AWS_ENDPOINT_URL_S3"] = proxy.endpoint_url
            env["STORAGE_EMULATOR_HOST"] = proxy.endpoint_url
            env["BUCKETTRACE_PROXY_URL"] = proxy.endpoint_url
            env["BUCKETTRACE_PROXY_UPSTREAM"] = args.proxy_upstream
            env["BUCKETTRACE_TRACE_NONCE"] = trace_nonce
            _reach_proxy_directly(env)

        own_guard = {"kind": "run", "policy": policy.to_dict(), "trace_dir": str(trace_dir)}
        write_layers(cfg_file, [*outer_guards, own_guard])
        env.update(hook_environment(cfg_file, str(trace_dir), env, scope="run"))

        launch = inspect_command(cmd, env=env)
        try:
            # Executes user-supplied command directly with shell=False.
            # It keeps the files a shell opened for it, as in `python load.py <(gunzip -c data.gz)`.
            with _start_command(cmd, env) as proc:
                ended = wait_for(proc, watch)
                child_rc = ended if ended >= 0 else 128 - ended
        except OSError as exc:
            print(f"Error executing command {cmd[0]!r}: {exc}", file=sys.stderr)
            return 2
        finally:
            if proxy is not None:
                proxy.stop()

        elapsed = max(0.0, time.monotonic() - started)
        own = CollectedTraces()
        if launch.expect_label:
            child = StartedChild(
                proc.pid, launch.expect_label, "the command itself", program=launch.program
            )
            own.expected.append(child)
        own.named.extend(named_programs(launch, "the command itself", proc.pid))
        if ended < 0:  # A shell that a signal ended did not get to its last command
            for program in own.named:
                program.ended = time.time()
        left_running = still_running(collect_traces(trace_dir, own=own), patience=1.0)
        traces = collect_traces(trace_dir, own=own, patience=0.0)
    finally:
        watch.close()
        if not left_running:
            delete_folder(tmp_path)

    for err in traces.errors:
        print(f"Error: corrupt trace fragment {err}", file=sys.stderr)
    events: list[StorageEvent] = [*proxy_recorder.events(), *traces.events]
    events.sort(key=lambda e: e.timestamp)

    programs = {
        **{name: "the command itself" for name in launch.gaps},
        **traces.silent_programs(),
        **traces.programs,
    }
    if left_running:
        programs[STILL_RUNNING] = ""
        print(
            f"buckettrace: a process of this run goes on, and so does its guard. Its files stay in {tmp_path}",
            file=sys.stderr,
        )

    # An inert command such as `echo` is no evidence of enforcement, but no gap either
    is_damaged = bool(traces.errors)
    instrumented = not is_damaged and (bool(traces.processes) or proxy is not None)
    report = analyze_events(
        events,
        policy=policy,
        command=cmd,
        duration_seconds=elapsed,
        child_exit_code=child_rc,
        tool_version=__version__,
        instrumented=instrumented,
        damaged=is_damaged,
        unmonitored_native_modules=traces.native_modules,
        unmonitored_programs=programs,
        uncounted_clients=traces.uncounted,
        proxy_upstream=args.proxy_upstream,
    )
    for line in coverage_notes(report):
        print(f"buckettrace WARNING: {line}", file=sys.stderr)

    if not args.quiet:
        # Standard output belongs to the command, whose output may go into a file or a pipe
        print(render_terminal_summary(report, stream=sys.stderr), file=sys.stderr)

    if args.json_stdout:
        _print_json(report)
    if args.json_out:
        atomic_write_text(
            Path(args.json_out), json.dumps(report.to_dict(), indent=2, allow_nan=False)
        )
    if args.markdown_out:
        atomic_write_text(Path(args.markdown_out), render_markdown_report(report))
    if args.html_out:
        atomic_write_text(Path(args.html_out), render_html_report(report))
    if args.receipt_out:
        atomic_write_text(
            Path(args.receipt_out), json.dumps(report.receipt.to_dict(), indent=2, allow_nan=False)
        )

    if ended == -2:
        end_like(ended)  # Does not come back, except on Windows
    if traces.errors:
        return 2
    if report.write_guard_unproven or (args.fail_on_audit and report.audit_unproven):
        print(
            "buckettrace: exit 2, because write rules are on and something ran outside them. "
            f"If it is safe, name it: {allow_hint(report.unseen)}",
            file=sys.stderr,
        )
        return 2
    if report.blocked_calls > 0 or report.budget_violations:
        return 2
    if report.would_block_calls > 0 and args.fail_on_audit:
        return 2
    return child_rc


def _cmd_report(args: argparse.Namespace) -> int:
    in_path = Path(args.trace_json)
    if not in_path.is_file():
        print(f"Error: trace file not found: {in_path}", file=sys.stderr)
        return 2
    try:
        raw = json.loads(in_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("trace JSON must be a JSON object")
        _check_positive_int(args.runs_per_month, "--runs-per-month")
        _check_positive_int(args.workers, "--workers")
        rec_raw: Any = raw.get("receipt") or {}
        if not isinstance(rec_raw, dict):
            raise ValueError("trace receipt must be a JSON object")
        version = rec_raw.get("schema_version") if rec_raw else RECEIPT_SCHEMA_VERSION
        names_programs = all("unmonitored_programs" in part for part in (raw, rec_raw) if part)
        if type(version) is not int or version != RECEIPT_SCHEMA_VERSION or not names_programs:
            raise ValueError(
                "this trace was written by buckettrace 0.1.0 or is not complete, so nothing can be proved "
                f"with it. Run the command again with {__version__}"
            )
        if not isinstance(raw.get("events"), list):
            raise ValueError("trace JSON must include an 'events' list")
        events = [StorageEvent.from_dict(e) for e in raw["events"]]
        cost_raw = raw.get("cost") or {}
        pol_extra: Any = raw.get("policy") if isinstance(raw.get("policy"), dict) else {}
        budgets_raw = pol_extra.get("budgets") if isinstance(pol_extra.get("budgets"), dict) else {}
        budgets = BudgetConfig(
            max_list=budgets_raw.get("max_list"),
            max_head=budgets_raw.get("max_head"),
            max_get=budgets_raw.get("max_get"),
            max_put=budgets_raw.get("max_put"),
            max_delete=budgets_raw.get("max_delete"),
            max_total=budgets_raw.get("max_total"),
            max_amplification=budgets_raw.get("max_amplification"),
            max_cost_usd=budgets_raw.get("max_cost_usd"),
            max_bytes_read=budgets_raw.get("max_bytes_read"),
            max_bytes_written=budgets_raw.get("max_bytes_written"),
        )
        overrides_raw = (
            pol_extra.get("pricing_overrides")
            if isinstance(pol_extra.get("pricing_overrides"), dict)
            else {}
        )
        custom_hosts_raw = (
            pol_extra.get("custom_hosts")
            if isinstance(pol_extra.get("custom_hosts"), list)
            else []
        )
        bucket_regions_raw = pol_extra.get("bucket_regions")
        bucket_regions: dict[str, str] = {}
        if bucket_regions_raw is not None:
            if not isinstance(bucket_regions_raw, dict):
                raise ValueError("policy.bucket_regions must be a JSON object")
            for k, v in bucket_regions_raw.items():
                if not isinstance(k, str) or not isinstance(v, str):
                    raise ValueError("policy.bucket_regions keys and values must be strings")
                bucket_regions[k] = v
        for spec in getattr(args, "bucket_region", None) or []:
            bk, bv = parse_bucket_region_spec(spec)
            bucket_regions[bk] = bv
        # Fail closed: trace JSON missing 'instrumented' (or receipt.instrumented=False) must NOT claim True
        top_inst = raw.get("instrumented")
        rec_inst = rec_raw.get("instrumented")
        instrumented_val = (
            top_inst is True and (rec_inst is None or rec_inst is True)
        )
        # Fail closed: take gaps from the trace AND from its receipt, whichever names more
        def named(key: str) -> set[str]:
            found: set[str] = set()
            for src_name, src in (("trace", raw), ("receipt", rec_raw)):
                names = src.get(key)
                if names is None:
                    continue
                if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                    raise ValueError(f"{src_name} {key} must be a list of strings")
                found.update(n.strip() for n in names if n.strip())
            return found

        native_names = named("unmonitored_native_modules")
        callers_raw: Any = raw.get("program_callers") if isinstance(raw.get("program_callers"), dict) else {}
        program_names = {
            n: str(callers_raw.get(n, "")) for n in named("unmonitored_programs")
        }
        # The new receipt names those that the user vouched for as well
        for name in named("acknowledged_untraced"):
            if is_native_client(name):
                native_names.add(name)
            else:
                program_names.setdefault(name, str(callers_raw.get(name, "")))
        uncounted_names = named("uncounted_clients")
        proxy_upstream = raw.get("proxy_upstream") or ""
        in_receipt = rec_raw.get("proxy_upstream") or "" if rec_raw else proxy_upstream
        if not isinstance(proxy_upstream, str) or in_receipt != proxy_upstream:
            raise ValueError("proxy_upstream must be a string, and the same in the trace and in its receipt")
        policy = PolicyConfig(
            mode=str(raw.get("mode", "enforce")),
            read_only=raw.get("read_only", False),
            deny_write=raw.get("deny_write") or [],
            allow_write=raw.get("allow_write") or [],
            compute_region=args.compute_region or str(raw.get("compute_region", "")),
            custom_hosts=[str(h) for h in custom_hosts_raw],
            allow_native_untraced=pol_extra.get("allow_native_untraced", False),
            allow_untraced=pol_extra.get("allow_untraced") or [],
            bucket_regions=bucket_regions,
            runs_per_month=(
                args.runs_per_month
                if args.runs_per_month is not None
                else int(cost_raw.get("runs_per_month", 30))
            ),
            workers=(
                args.workers if args.workers is not None else int(cost_raw.get("workers", 1))
            ),
            budgets=budgets,
            pricing_overrides=overrides_raw,
        )
    except Exception as exc:
        print(f"Error loading trace JSON or options: {exc}", file=sys.stderr)
        return 2

    report = analyze_events(
        events,
        policy=policy,
        command=list(raw.get("command") or []),
        duration_seconds=float(raw.get("duration_seconds", 0.0)),
        child_exit_code=int(raw.get("child_exit_code", 0)),
        tool_version=str(raw.get("tool_version", __version__)),
        generated_at=str(raw.get("generated_at", "")) or None,
        instrumented=instrumented_val,
        damaged=raw.get("damaged", False) is not False,
        unmonitored_native_modules=native_names,
        unmonitored_programs=program_names,
        uncounted_clients=uncounted_names,
        proxy_upstream=proxy_upstream,
    )

    if not args.quiet:
        print(render_terminal_summary(report))
    if args.html_out:
        atomic_write_text(Path(args.html_out), render_html_report(report))
    if args.markdown_out:
        atomic_write_text(Path(args.markdown_out), render_markdown_report(report))
    if args.receipt_out:
        atomic_write_text(
            Path(args.receipt_out), json.dumps(report.receipt.to_dict(), indent=2, allow_nan=False)
        )
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    try:
        max_pct = _check_finite_nonneg(args.max_pct_increase, "--max-pct-increase")
        max_cost = _check_finite_nonneg(args.max_cost_delta_usd, "--max-cost-delta-usd")
        base = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        curr = json.loads(Path(args.current).read_text(encoding="utf-8"))
        if not isinstance(base, dict) or not isinstance(curr, dict):
            raise ValueError("Trace files must contain JSON objects")
        diff = diff_report_dicts(
            base,
            curr,
            max_pct_increase=max_pct,
            max_cost_delta_usd=max_cost,
        )
    except Exception as exc:
        print(f"Error loading trace files or thresholds: {exc}", file=sys.stderr)
        return 2

    print(render_diff_terminal(diff))
    if args.markdown_out:
        atomic_write_text(Path(args.markdown_out), render_diff_markdown(diff))
    if args.json_out:
        atomic_write_text(Path(args.json_out), json.dumps(diff, indent=2, allow_nan=False))
    return 2 if diff["regressed"] else 0


def _cmd_verify_receipt(args: argparse.Namespace) -> int:
    path = Path(args.receipt_json)
    if not path.is_file():
        print(f"Error: receipt not found: {path}", file=sys.stderr)
        return 2
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"Error reading receipt JSON: {exc}", file=sys.stderr)
        return 2

    if not isinstance(data, dict):
        print("INVALID: receipt must be a JSON object", file=sys.stderr)
        return 2

    sv = data.get("schema_version")
    if isinstance(sv, bool) or not isinstance(sv, int):
        print(f"INVALID: unsupported receipt schema_version: {sv!r}", file=sys.stderr)
        return 2
    if sv == 1:
        print(
            "FAILED: this receipt was written by buckettrace 0.1.0, which could report VERIFIED although "
            "a child process or pyarrow had written to a protected bucket. Run the command again with "
            f"{__version__}.",
            file=sys.stderr,
        )
        return 2

    missing = _REQUIRED_RECEIPT_KEYS - set(data.keys())
    if missing:
        print(f"INVALID: receipt missing required fields: {sorted(missing)}", file=sys.stderr)
        return 2
    extra = set(data.keys()) - _REQUIRED_RECEIPT_KEYS
    if extra:
        print(f"INVALID: receipt contains unexpected fields: {sorted(extra)}", file=sys.stderr)
        return 2
    if not isinstance(data.get("generated_at"), str) or not data["generated_at"].strip():
        print("INVALID: receipt generated_at must be a non-empty string", file=sys.stderr)
        return 2

    if sv != RECEIPT_SCHEMA_VERSION:
        print(f"INVALID: unsupported receipt schema_version: {sv!r}", file=sys.stderr)
        return 2

    claimed_sha = data.get("sha256")
    if not isinstance(claimed_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", claimed_sha):
        print("INVALID: receipt sha256 must be a 64-char lowercase hex digest", file=sys.stderr)
        return 2

    body = {k: v for k, v in data.items() if k != "sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    actual_sha = hashlib.sha256(canonical).hexdigest()

    if actual_sha != claimed_sha:
        print(
            f"TAMPERED: receipt sha256 mismatch (claimed {claimed_sha[:16]}..., actual {actual_sha[:16]}...)",
            file=sys.stderr,
        )
        return 2

    # Validate strict scalar and collection types for every security-relevant receipt field
    name_lists = (
        "unmonitored_native_modules",
        "unmonitored_programs",
        "acknowledged_untraced",
        "uncounted_clients",
    )
    for list_field in ("command", "deny_write", "allow_write", *name_lists):
        lv = data.get(list_field)
        if not isinstance(lv, list) or not all(isinstance(x, str) for x in lv):
            print(f"INVALID: receipt {list_field!r} must be a list of strings", file=sys.stderr)
            return 2
    for name_field in ("deny_write", "allow_write", *name_lists):
        if any(not x.strip() for x in data[name_field]):
            print(f"INVALID: receipt {name_field!r} entries must be non-empty strings", file=sys.stderr)
            return 2
    if not isinstance(data.get("proxy_upstream"), str):
        print("INVALID: receipt 'proxy_upstream' must be a string", file=sys.stderr)
        return 2

    for int_field in (
        "total_calls",
        "mutating_calls_allowed",
        "mutating_calls_blocked",
        "mutating_calls_would_block",
        "bytes_written_allowed",
        "bytes_prevented",
        "protected_write_calls_succeeded",
    ):
        iv = data.get(int_field)
        if isinstance(iv, bool) or not isinstance(iv, int) or iv < 0:
            print(
                f"INVALID: receipt {int_field!r} must be a non-negative integer",
                file=sys.stderr,
            )
            return 2

    if not isinstance(data.get("read_only"), bool) or not isinstance(data.get("instrumented"), bool):
        print("INVALID: receipt read_only and instrumented must be booleans", file=sys.stderr)
        return 2

    mode = data.get("mode")
    instrumented = data.get("instrumented")
    unmonitored_native = data["unmonitored_native_modules"]
    unmonitored_programs = data["unmonitored_programs"]
    has_guard = bool(data["read_only"] or data["deny_write"] or data["allow_write"])
    verified_flag = data.get("verified_zero_protected_writes")
    protected_succeeded = data.get("protected_write_calls_succeeded")
    would_block = data.get("mutating_calls_would_block")
    read_only_violated = bool(data["read_only"]) and (
        data["mutating_calls_allowed"] > 0 or data["bytes_written_allowed"] > 0
    )

    if (
        mode != "enforce"
        or instrumented is not True
        or bool(unmonitored_native)
        or bool(unmonitored_programs)
        or not has_guard
        or verified_flag is not True
        or protected_succeeded != 0
        or would_block != 0
        or read_only_violated
    ):
        partial_note = (
            f" PARTIAL COVERAGE (NATIVE ENGINE DETECTED: {', '.join(unmonitored_native)})."
            if unmonitored_native
            else ""
        )
        if unmonitored_programs:
            partial_note += f" RAN OUTSIDE THE GUARD: {', '.join(unmonitored_programs)}."
        if read_only_violated:
            partial_note += " READ-ONLY GUARD INCONSISTENT WITH ALLOWED WRITES."
        print(
            f"FAILED: receipt checksum valid, but enforcement proof not satisfied.{partial_note} "
            f"(mode={mode!r}, instrumented={instrumented!r}, has_guard={has_guard!r}, "
            f"unmonitored_native_modules={unmonitored_native!r}, "
            f"unmonitored_programs={unmonitored_programs!r}, "
            f"verified_zero_protected_writes={verified_flag!r}, "
            f"protected_write_calls_succeeded={protected_succeeded!r}, "
            f"mutating_calls_allowed={data['mutating_calls_allowed']!r}, "
            f"bytes_written_allowed={data['bytes_written_allowed']!r}, "
            f"mutating_calls_would_block={would_block!r})",
            file=sys.stderr,
        )
        return 2

    total_calls = data["total_calls"]
    blocked_calls = data["mutating_calls_blocked"]
    print(
        f"VERIFIED: Zero-Write Integrity Receipt valid (sha256:{actual_sha[:16]}..., "
        f"total_calls={total_calls:,}, "
        f"blocked={blocked_calls:,}, "
        f"protected_writes_succeeded=0)"
    )
    if data["proxy_upstream"]:
        print(f"Scope: traffic that native clients and other programs sent to {data['proxy_upstream']}.")
    if data["acknowledged_untraced"]:
        print(f"Not checked, accepted by the user: {', '.join(data['acknowledged_untraced'])}.")
    if data["uncounted_clients"]:
        print(f"Requests not counted (writes were still checked): {', '.join(data['uncounted_clients'])}.")
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    path = Path(args.config)
    if not path.is_file():
        print(f"Error: config file not found: {path}", file=sys.stderr)
        return 2
    try:
        cfg = load_policy_toml(path)
    except Exception as exc:
        print(f"INVALID config {path}: {exc}", file=sys.stderr)
        return 2
    print(
        f"VALID {path} (mode={cfg.mode}, read_only={cfg.read_only}, "
        f"deny_write={len(cfg.deny_write)}, allow_write={len(cfg.allow_write)})"
    )
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    try:
        _check_positive_int(args.runs_per_month, "--runs-per-month")
        _check_positive_int(args.workers, "--workers")
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = build_demo_report(runs_per_month=args.runs_per_month, workers=args.workers)

    html_path = out_dir / "demo-report.html"
    json_path = out_dir / "demo-trace.json"
    md_path = out_dir / "demo-summary.md"
    receipt_path = out_dir / "demo-receipt.json"

    atomic_write_text(
        html_path, render_html_report(report, title="buckettrace · Interactive Demo Report")
    )
    atomic_write_text(json_path, json.dumps(report.to_dict(), indent=2, allow_nan=False))
    atomic_write_text(md_path, render_markdown_report(report))
    atomic_write_text(receipt_path, json.dumps(report.receipt.to_dict(), indent=2, allow_nan=False))

    print(render_terminal_summary(report))
    print("")
    print(f"Interactive HTML report : {html_path.resolve()}")
    print(f"Trace JSON              : {json_path.resolve()}")
    print(f"Zero-Write Receipt      : {receipt_path.resolve()}")

    if args.open:
        webbrowser.open(html_path.resolve().as_uri())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="buckettrace",
        description="strace for S3, GCS, and Cloudflare R2 — block accidental prod writes and expose hidden API bills.",
    )
    parser.add_argument("--version", action="version", version=f"buckettrace {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_run = sub.add_parser(
        "run",
        help="Wrap any Python script or endpoint-configured binary to trace, cost, and block bucket calls.",
    )
    p_run.add_argument("--config", default="", help="Path to .buckettrace.toml config file.")
    p_run.add_argument("--mode", choices=("enforce", "audit"), default=None, help="enforce (block) or audit (warn only).")
    p_run.add_argument("--read-only", action="store_true", help="Block ALL mutating writes/deletes across all buckets.")
    p_run.add_argument("--deny-write", action="append", default=[], help="Block writes matching glob (e.g. gs://prod-*).")
    p_run.add_argument("--allow-write", action="append", default=[], help="Allow writes ONLY to matching glob (fail-closed).")
    p_run.add_argument("--compute-region", default="", help="Compute region for cross-region egress warnings (e.g. us-central1).")
    p_run.add_argument("--bucket-region", action="append", default=[], metavar="URI=REGION", help="Explicit bucket region mapping for egress estimates (repeatable, e.g. gs://prod-lake=europe-west1).")
    p_run.add_argument("--custom-host", action="append", default=[], help="Additional S3/GCS-compatible hostname to trace.")
    p_run.add_argument("--allow-native-untraced", action="store_true", help="Acknowledge loaded C++/Rust native storage modules (polars, duckdb) without downgrading the receipt.")
    p_run.add_argument("--allow-untraced", action="append", default=[], metavar="NAME", help="Accept one native engine or program that buckettrace cannot see into (repeatable, e.g. duckdb, make). The receipt lists it.")
    p_run.add_argument("--proxy-upstream", default="", help="Start local 127.0.0.1 proxy forwarding to this MinIO/LocalStack/GCS emulator URL.")
    p_run.add_argument("--runs-per-month", type=int, default=None, help="Monthly run count for cost projection (default: 30).")
    p_run.add_argument("--workers", type=int, default=None, help="Parallel worker multiplier for cost projection (default: 1).")
    p_run.add_argument("--max-list", type=int, default=None, help="Fail if LIST calls exceed this budget.")
    p_run.add_argument("--max-head", type=int, default=None, help="Fail if HEAD calls exceed this budget.")
    p_run.add_argument("--max-get", type=int, default=None, help="Fail if GET calls exceed this budget.")
    p_run.add_argument("--max-put", type=int, default=None, help="Fail if PUT/write calls exceed this budget.")
    p_run.add_argument("--max-delete", type=int, default=None, help="Fail if DELETE calls exceed this budget.")
    p_run.add_argument("--max-total", type=int, default=None, help="Fail if total calls exceed this budget.")
    p_run.add_argument("--max-amplification", type=float, default=None, help="Fail if metadata amplification ratio exceeds limit.")
    p_run.add_argument("--max-cost-usd", type=float, default=None, help="Fail if estimated per-run cost exceeds USD limit.")
    p_run.add_argument("--max-bytes-read", type=int, default=None, help="Fail if bytes read exceeds limit.")
    p_run.add_argument("--max-bytes-written", type=int, default=None, help="Fail if bytes written exceeds limit.")
    p_run.add_argument("--fail-on-audit", action="store_true", help="Exit 2 in audit mode if any write would have been blocked, or if something could not be checked.")
    p_run.add_argument("--json-out", default="", help="Write complete trace JSON report to file.")
    p_run.add_argument("--json-stdout", action="store_true", help="Print JSON report to stdout, after the command's own output.")
    p_run.add_argument("--markdown-out", default="", help="Write GitHub PR Markdown report to file.")
    p_run.add_argument("--html-out", default="", help="Write self-contained interactive HTML report to file.")
    p_run.add_argument("--receipt-out", default="", help="Write SHA-256 Zero-Write Integrity Receipt JSON to file.")
    p_run.add_argument("--quiet", action="store_true", help="Suppress terminal summary output.")
    p_run.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute after `--`.")
    p_run.set_defaults(func=_cmd_run)

    p_rep = sub.add_parser("report", help="Render or re-project HTML/Markdown reports from a saved trace JSON.")
    p_rep.add_argument("trace_json", help="Input trace JSON produced by `buckettrace run --json-out`.")
    p_rep.add_argument("--compute-region", default="", help="Override compute region.")
    p_rep.add_argument("--bucket-region", action="append", default=[], metavar="URI=REGION", help="Override/add explicit bucket region mapping (repeatable, e.g. gs://prod-lake=europe-west1).")
    p_rep.add_argument("--runs-per-month", type=int, default=None, help="Override runs/month projection.")
    p_rep.add_argument("--workers", type=int, default=None, help="Override parallel worker projection.")
    p_rep.add_argument("--html-out", default="", help="Write interactive HTML report.")
    p_rep.add_argument("--markdown-out", default="", help="Write Markdown summary.")
    p_rep.add_argument("--receipt-out", default="", help="Write SHA-256 Zero-Write Integrity Receipt JSON.")
    p_rep.add_argument("--quiet", action="store_true", help="Suppress terminal output.")
    p_rep.set_defaults(func=_cmd_report)

    p_diff = sub.add_parser("diff", help="Compare a PR trace against a baseline trace to catch storage regressions.")
    p_diff.add_argument("baseline", help="Baseline trace JSON (e.g. from main branch).")
    p_diff.add_argument("current", help="Current PR trace JSON.")
    p_diff.add_argument("--max-pct-increase", type=float, default=None, help="Fail if LIST/HEAD/total calls jump by more than this percent.")
    p_diff.add_argument("--max-cost-delta-usd", type=float, default=None, help="Fail if per-run cost increases by more than this USD amount.")
    p_diff.add_argument("--markdown-out", default="", help="Write Markdown diff table for PR comment.")
    p_diff.add_argument("--json-out", default="", help="Write JSON diff output.")
    p_diff.set_defaults(func=_cmd_diff)

    p_ver = sub.add_parser("verify-receipt", help="Verify SHA-256 checksum and enforcement fields of a Zero-Write Integrity Receipt offline.")
    p_ver.add_argument("receipt_json", help="Path to Zero-Write Integrity Receipt JSON.")
    p_ver.set_defaults(func=_cmd_verify_receipt)

    p_val = sub.add_parser("validate", help="Validate a .buckettrace.toml config file (fail-closed).")
    p_val.add_argument("config", help="Path to .buckettrace.toml.")
    p_val.set_defaults(func=_cmd_validate)

    p_demo = sub.add_parser("demo", help="Run a 3-second offline demo with zero cloud credentials.")
    p_demo.add_argument("--out-dir", default=".buckettrace-demo", help="Directory for demo HTML/JSON/receipt outputs.")
    p_demo.add_argument("--runs-per-month", type=int, default=720, help="Initial runs/month projection (default: 720 hourly).")
    p_demo.add_argument("--workers", type=int, default=12, help="Initial parallel workers projection (default: 12).")
    p_demo.add_argument("--open", action="store_true", help="Open the interactive HTML demo report in your browser.")
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    # A caller may have closed our output, as `>&-` does. Python then has no stream at all.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        code = int(args.func(args))
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        _drop_stdout()
        return 141  # What a shell reports for a program that lost its reader


if __name__ == "__main__":
    raise SystemExit(main())
