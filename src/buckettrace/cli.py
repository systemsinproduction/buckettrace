"""Command-line interface for buckettrace."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import secrets
import shlex
import subprocess  # nosec B404
import sys
import tempfile
import time
import tomllib
import webbrowser
from pathlib import Path
from typing import Any

from buckettrace.analyzer import analyze_events, diff_report_dicts
from buckettrace.demo import build_demo_report
from buckettrace.hooks import TraceRecorder, __version__
from buckettrace.models import StorageEvent, atomic_write_text
from buckettrace.policy import (
    BudgetConfig,
    PolicyConfig,
    load_policy_toml,
    parse_bucket_region_spec,
)
from buckettrace.proxy import StorageEndpointProxy
from buckettrace.reports import (
    render_diff_markdown,
    render_diff_terminal,
    render_html_report,
    render_markdown_report,
    render_terminal_summary,
)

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
        bucket_regions=bucket_regions,
        runs_per_month=runs_per_month,
        workers=workers,
        budgets=budgets,
        pricing_overrides=base.pricing_overrides,
    )


_PYTHON_ISOLATION_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "pwsh", "powershell", "powershell.exe"})
_PYTHON_ISOLATION_ENV_VARS = frozenset(
    {
        "PYTHONPATH",
        "BUCKETTRACE_CONFIG",
        "BUCKETTRACE_TRACE_DIR",
        "BUCKETTRACE_PKG_PARENT",
        "BUCKETTRACE_PROXY_URL",
        "BUCKETTRACE_TRACE_NONCE",
        "AWS_ENDPOINT_URL",
        "AWS_ENDPOINT_URL_S3",
        "STORAGE_EMULATOR_HOST",
    }
)
_PYTHON_LONG_VAL_FLAGS = frozenset({"--check-hash-based-pycs"})
_ISOLATION_VAR_ALT = "|".join(sorted(_PYTHON_ISOLATION_ENV_VARS))
_SHELL_ISOLATION_RE = re.compile(
    rf"(?:^|[;&|\n]\s*)(?:"
    rf"(?:env\s+(?:-[a-zA-Z]*i|--ignore-environment)\b)"
    rf"|(?:env\s+[^\n;&|]*(?:-u\s*(?:{_ISOLATION_VAR_ALT})\b|--unset(?:=|\s+)(?:{_ISOLATION_VAR_ALT})\b))"
    rf"|(?:(?:export\s+|unset\s+|env\s+)?(?:{_ISOLATION_VAR_ALT})(?:=|\b))"
    rf"|(?:(?:[\w./\\-]+)?(?:python[\d.]*|py(?:\.exe)?)\s+(?:-[a-zA-Z0-9]*[IES]\b))"
    rf")"
)


def _is_python_exe(token: str) -> bool:
    exe = Path(token).name.lower()
    return exe.startswith("python") or exe in {"py", "py.exe", "pyw", "pyw.exe"}


def _unwrap_command_prefix(cmd: list[str]) -> tuple[list[str], bool]:
    """Strip common command wrappers (env, uv run, poetry run, nice, timeout, exec).

    Returns ``(remaining_cmd, forces_bypass)`` where ``forces_bypass=True`` means the wrapper
    itself strips instrumentation env vars (e.g. ``env -i`` or ``env -u PYTHONPATH``).
    """
    cur = list(cmd)
    while cur:
        exe = Path(cur[0]).name.lower()
        if exe == "env":
            idx = 1
            while idx < len(cur):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in {"-i", "--ignore-environment"} or (
                    tok.startswith("-") and not tok.startswith("--") and "i" in tok[1:]
                ):
                    return ([], True)
                if tok in {"-u", "--unset"}:
                    if idx + 1 < len(cur) and cur[idx + 1] in _PYTHON_ISOLATION_ENV_VARS:
                        return ([], True)
                    idx += 2
                    continue
                if tok.startswith("-u") and len(tok) > 2:
                    if tok[2:] in _PYTHON_ISOLATION_ENV_VARS:
                        return ([], True)
                    idx += 1
                    continue
                if tok.startswith("--unset="):
                    if tok.split("=", 1)[1] in _PYTHON_ISOLATION_ENV_VARS:
                        return ([], True)
                    idx += 1
                    continue
                if tok in {"-S", "--split-string"} and idx + 1 < len(cur):
                    try:
                        split_toks = shlex.split(cur[idx + 1])
                    except ValueError:
                        return ([], True)
                    cur = split_toks + cur[idx + 2 :]
                    idx = 0
                    break
                if tok.startswith("--split-string="):
                    try:
                        split_toks = shlex.split(tok.split("=", 1)[1])
                    except ValueError:
                        return ([], True)
                    cur = split_toks + cur[idx + 1 :]
                    idx = 0
                    break
                if tok.startswith("-") and not tok.startswith("--") and "S" in tok[1:]:
                    s_pos = tok.index("S", 1)
                    rest_after_s = tok[s_pos + 1 :]
                    if rest_after_s:
                        try:
                            split_toks = shlex.split(rest_after_s)
                        except ValueError:
                            return ([], True)
                        cur = split_toks + cur[idx + 1 :]
                    elif idx + 1 < len(cur):
                        try:
                            split_toks = shlex.split(cur[idx + 1])
                        except ValueError:
                            return ([], True)
                        cur = split_toks + cur[idx + 2 :]
                    else:
                        return ([], True)
                    idx = 0
                    break
                if tok in {"-C", "--chdir"}:
                    idx += 2
                    continue
                if tok.startswith(("-C", "--chdir=")):
                    idx += 1
                    continue
                if tok.startswith("-"):
                    idx += 1
                    continue
                if "=" in tok and not tok.startswith("="):
                    if tok.split("=", 1)[0] in _PYTHON_ISOLATION_ENV_VARS:
                        return ([], True)
                    idx += 1
                    continue
                break
            cur = cur[idx:]
            continue
        if exe in {"uv", "poetry", "pipenv", "conda"}:
            # Find 'run' subcommand and skip wrapper flags until inner executable
            if "run" in cur[1:4]:
                run_pos = cur.index("run", 1, 4)
                idx = run_pos + 1
                while idx < len(cur):
                    tok = cur[idx]
                    if tok == "--":
                        idx += 1
                        break
                    if tok.startswith("-"):
                        # Value-taking flags like --with / --group / --extra / --package / --env-file
                        if "=" not in tok and tok in {
                            "-n",
                            "-p",
                            "-w",
                            "-C",
                            "--name",
                            "--prefix",
                            "--python",
                            "--with",
                            "--with-editable",
                            "--with-requirements",
                            "--group",
                            "--only-group",
                            "--no-group",
                            "--extra",
                            "--package",
                            "--directory",
                            "--cwd",
                            "--project",
                            "--env-file",
                        }:
                            idx += 2
                        else:
                            idx += 1
                        continue
                    break
                cur = cur[idx:]
                continue
        if exe in {"exec", "nice", "nohup"}:
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                if cur[idx] in {"-n"} and idx + 1 < len(cur):
                    idx += 2
                else:
                    idx += 1
            cur = cur[idx:]
            continue
        if exe == "timeout":
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                if cur[idx] in {"-s", "-k", "--signal", "--kill-after"} and idx + 1 < len(cur):
                    idx += 2
                else:
                    idx += 1
            if idx < len(cur):
                idx += 1  # skip duration positional arg
            cur = cur[idx:]
            continue
        break
    return (cur, False)


def _check_python_isolation_flags(cmd: list[str]) -> bool:
    """Return True if cmd launches python with -I/-E/-S or strips env vars (e.g. env -i)."""
    if not cmd:
        return False
    inner, forced_bypass = _unwrap_command_prefix(cmd)
    if forced_bypass:
        return True
    if not inner:
        return False

    exe = Path(inner[0]).name.lower()
    if exe in _PYTHON_ISOLATION_SHELLS:
        for i, tok in enumerate(inner[1:], start=1):
            is_c_flag = tok.lower() in {"-c", "/c"} or (
                tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]
            )
            if is_c_flag and i + 1 < len(inner):
                script = inner[i + 1]
                if _SHELL_ISOLATION_RE.search(script):
                    return True
                for seg in re.split(r"[;&|\n]+", script):
                    seg_s = seg.strip()
                    if not seg_s:
                        continue
                    try:
                        sub_toks = shlex.split(seg_s)
                    except ValueError:
                        continue
                    if not sub_toks:
                        continue
                    # Strip POSIX shell compound lead keywords (e.g. `if true; then python3 -I job.py; fi`)
                    while sub_toks and sub_toks[0] in {
                        "if",
                        "then",
                        "else",
                        "elif",
                        "do",
                        "while",
                        "until",
                        "!",
                        "{",
                        "(",
                    }:
                        sub_toks = sub_toks[1:]
                    if not sub_toks:
                        continue
                    # Detect inline VAR=... prefixes (e.g. `PYTHONPATH= python3 job.py`)
                    for st in sub_toks:
                        if "=" in st and not st.startswith(("-", "=")):
                            if st.split("=", 1)[0] in _PYTHON_ISOLATION_ENV_VARS:
                                return True
                            continue
                        break
                    if _check_python_isolation_flags(sub_toks):
                        return True
        return False

    if not _is_python_exe(inner[0]):
        return False
    idx = 1
    while idx < len(inner):
        tok = inner[idx]
        if tok == "--" or not tok.startswith("-") or tok == "-":
            break
        if tok.startswith("--"):
            if tok in _PYTHON_LONG_VAL_FLAGS:
                idx += 2
            else:
                idx += 1
            continue
        # Step through single-char flags cleanly, respecting value-taking flags (-W, -X, -c, -m)
        chars = tok[1:]
        pos = 0
        stop_all = False
        while pos < len(chars):
            ch = chars[pos]
            if ch in {"I", "E", "S"}:
                return True
            if ch in {"c", "m"}:
                stop_all = True
                break
            if ch in {"W", "X"}:
                if pos == len(chars) - 1:
                    idx += 1
                break
            pos += 1
        if stop_all:
            break
        idx += 1
    return False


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

    if _check_python_isolation_flags(cmd) and not args.proxy_upstream:
        print(
            "Error: wrapped Python invocation uses -I, -E, or -S, which disables PYTHONPATH/sitecustomize "
            "and would silently bypass buckettrace hooks. Remove the flag or use --proxy-upstream.",
            file=sys.stderr,
        )
        return 2

    bootstrap_dir = str((Path(__file__).resolve().parent / "_bootstrap").resolve())
    pkg_parent = str(Path(__file__).resolve().parent.parent.resolve())

    proxy: StorageEndpointProxy | None = None
    proxy_recorder = TraceRecorder(policy, command=cmd)
    trace_nonce = ""

    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="buckettrace-") as tmpdir:
        tmp_path = Path(tmpdir)
        cfg_file = tmp_path / "policy.json"
        trace_dir = tmp_path / "traces"
        trace_dir.mkdir(parents=True, exist_ok=True)

        env = os.environ.copy()
        env["BUCKETTRACE_CONFIG"] = str(cfg_file)
        env["BUCKETTRACE_TRACE_DIR"] = str(trace_dir)
        env["BUCKETTRACE_PKG_PARENT"] = pkg_parent

        # Prepend ONLY the isolated _bootstrap dir (never site-packages) so child venvs stay clean
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{bootstrap_dir}{os.pathsep}{existing_pp}" if existing_pp else bootstrap_dir
        )

        # Start optional proxy BEFORE writing policy.json so proxy's loopback host:port is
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
            env["BUCKETTRACE_TRACE_NONCE"] = trace_nonce

        atomic_write_text(cfg_file, json.dumps(policy.to_dict()), mode=0o600)

        try:
            # Executes user-supplied command directly with shell=False.
            proc = subprocess.run(cmd, env=env, check=False)  # nosec B603
            child_rc = int(proc.returncode)
        except OSError as exc:
            print(f"Error executing command {cmd[0]!r}: {exc}", file=sys.stderr)
            return 2
        finally:
            if proxy is not None:
                proxy.stop()

        elapsed = max(0.0, time.monotonic() - started)

        events: list[StorageEvent] = list(proxy_recorder.events())
        corrupt_fragments = 0
        init_ids: set[str] = set()
        for init_file in sorted(trace_dir.glob("init-*.json")):
            init_ids.add(init_file.stem[len("init-") :])

        flushed_ids: set[str] = set()
        child_native_mods: set[str] = set()
        for trace_file in sorted(trace_dir.glob("trace-*.json")):
            try:
                raw = json.loads(trace_file.read_text(encoding="utf-8"))
                if (
                    not isinstance(raw, dict)
                    or not isinstance(raw.get("events"), list)
                    or raw.get("clean_exit") is not True
                ):
                    raise ValueError("malformed or incomplete trace fragment structure")
                raw_native = raw.get("native_modules", [])
                if not isinstance(raw_native, list) or not all(
                    isinstance(m, str) for m in raw_native
                ):
                    raise ValueError("malformed native_modules list in trace fragment")
                for m in raw_native:
                    if m.strip():
                        child_native_mods.add(m.strip())
                for item in raw["events"]:
                    events.append(StorageEvent.from_dict(item))
                flushed_ids.add(trace_file.stem[len("trace-") :])
            except Exception as exc:
                corrupt_fragments += 1
                print(
                    f"Error: corrupt trace fragment {trace_file.name}: {exc}",
                    file=sys.stderr,
                )

    unflushed_ids = init_ids - flushed_ids
    proxy_active = proxy is not None
    instrumented = (
        corrupt_fragments == 0
        and len(unflushed_ids) == 0
        and (len(flushed_ids) > 0 or proxy_active)
    )
    unmonitored_native = (
        [] if (proxy_active or policy.allow_native_untraced) else sorted(child_native_mods)
    )
    if unflushed_ids:
        print(
            f"buckettrace WARNING: {len(unflushed_ids)} instrumented child process(es) exited "
            "without flushing trace events (e.g. os._exit/SIGKILL); zero-write receipt cannot be verified.",
            file=sys.stderr,
        )
    if unmonitored_native:
        print(
            f"buckettrace WARNING: Native storage engine(s) detected ({', '.join(unmonitored_native)}) "
            "without --proxy-upstream — C++/Rust HTTPS calls bypass Python HTTP hooks.",
            file=sys.stderr,
        )

    events.sort(key=lambda e: e.timestamp)

    report = analyze_events(
        events,
        policy=policy,
        command=cmd,
        duration_seconds=elapsed,
        child_exit_code=child_rc,
        tool_version=__version__,
        instrumented=instrumented,
        unmonitored_native_modules=unmonitored_native,
    )

    if not args.quiet:
        print(
            render_terminal_summary(report),
            file=sys.stderr if args.json_stdout else sys.stdout,
        )

    if args.json_stdout:
        print(json.dumps(report.to_dict(), indent=2, allow_nan=False))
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

    has_enforce_guard = policy.mode == "enforce" and (
        policy.read_only or bool(policy.deny_write) or bool(policy.allow_write)
    )
    if corrupt_fragments > 0:
        return 2
    if unflushed_ids and has_enforce_guard:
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
        _check_positive_int(args.runs_per_month, "--runs-per-month")
        _check_positive_int(args.workers, "--workers")
        events = [StorageEvent.from_dict(e) for e in (raw.get("events") or [])]
        cost_raw = raw.get("cost") or {}
        pol_extra = raw.get("policy") if isinstance(raw.get("policy"), dict) else {}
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
        allow_native_raw = bool(pol_extra.get("allow_native_untraced", False))
        # Fail closed: trace JSON missing 'instrumented' (or receipt.instrumented=False) must NOT claim True
        rec_raw = raw.get("receipt") if isinstance(raw.get("receipt"), dict) else {}
        top_inst = raw.get("instrumented")
        rec_inst = rec_raw.get("instrumented")
        instrumented_val = (
            top_inst is True and (rec_inst is None or rec_inst is True)
        )
        # Fail closed: union top-level AND receipt unmonitored_native_modules when present
        native_union: set[str] = set()
        for src_name, raw_native in (
            ("unmonitored_native_modules", raw.get("unmonitored_native_modules")),
            ("receipt.unmonitored_native_modules", rec_raw.get("unmonitored_native_modules")),
        ):
            if raw_native is None:
                continue
            if not isinstance(raw_native, list) or not all(
                isinstance(m, str) for m in raw_native
            ):
                raise ValueError(f"{src_name} must be a list of strings")
            for m in raw_native:
                if m.strip():
                    native_union.add(m.strip())
        unmonitored_native = sorted(native_union)
        policy = PolicyConfig(
            mode=str(raw.get("mode", "enforce")),
            read_only=bool(raw.get("read_only", False)),
            deny_write=list(raw.get("deny_write") or []),
            allow_write=list(raw.get("allow_write") or []),
            compute_region=args.compute_region or str(raw.get("compute_region", "")),
            custom_hosts=[str(h) for h in custom_hosts_raw],
            allow_native_untraced=allow_native_raw,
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
        unmonitored_native_modules=unmonitored_native,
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

    sv = data.get("schema_version")
    if isinstance(sv, bool) or sv != 1:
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
    for list_field in ("command", "deny_write", "allow_write", "unmonitored_native_modules"):
        lv = data.get(list_field)
        if not isinstance(lv, list) or not all(isinstance(x, str) for x in lv):
            print(f"INVALID: receipt {list_field!r} must be a list of strings", file=sys.stderr)
            return 2
    if any(not x.strip() for x in data["unmonitored_native_modules"]):
        print(
            "INVALID: receipt 'unmonitored_native_modules' entries must be non-empty strings",
            file=sys.stderr,
        )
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
    unmonitored_native = data.get("unmonitored_native_modules")
    has_guard = bool(data["read_only"] or data["deny_write"] or data["allow_write"])
    verified_flag = data.get("verified_zero_protected_writes")
    protected_succeeded = data.get("protected_write_calls_succeeded")
    would_block = data.get("mutating_calls_would_block")

    if (
        mode != "enforce"
        or instrumented is not True
        or bool(unmonitored_native)
        or not has_guard
        or verified_flag is not True
        or protected_succeeded != 0
        or would_block != 0
    ):
        partial_note = (
            f" PARTIAL COVERAGE (NATIVE ENGINE DETECTED: {', '.join(unmonitored_native)})."
            if unmonitored_native
            else ""
        )
        print(
            f"FAILED: receipt checksum valid, but enforcement proof not satisfied.{partial_note} "
            f"(mode={mode!r}, instrumented={instrumented!r}, has_guard={has_guard!r}, "
            f"unmonitored_native_modules={unmonitored_native!r}, "
            f"verified_zero_protected_writes={verified_flag!r}, "
            f"protected_write_calls_succeeded={protected_succeeded!r}, "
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
    p_run.add_argument("--allow-native-untraced", action="store_true", help="Acknowledge loaded C++/Rust native storage modules (polars, duckdb, pyarrow.fs) without downgrading the receipt.")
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
    p_run.add_argument("--fail-on-audit", action="store_true", help="Exit 2 in audit mode if any write would have been blocked.")
    p_run.add_argument("--json-out", default="", help="Write complete trace JSON report to file.")
    p_run.add_argument("--json-stdout", action="store_true", help="Print JSON report to stdout (terminal summary goes to stderr).")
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
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
