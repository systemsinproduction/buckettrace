"""Auto-loaded by Python when `buckettrace run` wraps a child Python process (fail-closed)."""

from __future__ import annotations

import atexit
import importlib.util
import json
import os
import sys
import uuid
from pathlib import Path


def _chain_existing_sitecustomize() -> None:
    """Load any user-configured sitecustomize.py further down sys.path."""
    this_dir = str(Path(__file__).resolve().parent)
    for entry in list(sys.path):
        if not entry:
            continue
        try:
            if str(Path(entry).resolve()) == this_dir:
                continue
        except OSError:
            continue
        candidate = Path(entry) / "sitecustomize.py"
        if candidate.is_file():
            spec = importlib.util.spec_from_file_location("_user_sitecustomize", candidate)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
            break


def _import_buckettrace_deterministically() -> tuple[object, object, object, object]:
    """Load buckettrace from BUCKETTRACE_PKG_PARENT first; fail closed if configured path is invalid."""
    pkg_parent = os.environ.get("BUCKETTRACE_PKG_PARENT", "").strip()
    inserted = False
    if pkg_parent:
        if not (Path(pkg_parent) / "buckettrace" / "__init__.py").is_file():
            raise RuntimeError(
                f"BUCKETTRACE_PKG_PARENT does not contain a valid buckettrace package: {pkg_parent!r}"
            )
        sys.path.insert(0, pkg_parent)
        inserted = True
    try:
        from buckettrace.hooks import GuardSession
        from buckettrace.models import atomic_write_text, detect_native_storage_modules
        from buckettrace.policy import PolicyConfig

        return (GuardSession, atomic_write_text, PolicyConfig, detect_native_storage_modules)
    finally:
        if inserted and pkg_parent in sys.path:
            try:
                sys.path.remove(pkg_parent)
            except ValueError:
                pass


def _bootstrap_buckettrace() -> None:
    cfg_path_raw = os.environ.get("BUCKETTRACE_CONFIG", "").strip()
    out_dir_raw = os.environ.get("BUCKETTRACE_TRACE_DIR", "").strip()
    if not cfg_path_raw and not out_dir_raw:
        return

    # Fail closed if buckettrace bootstrap variables are set but malformed/unreadable
    if not cfg_path_raw or not out_dir_raw:
        print(
            "buckettrace FATAL: incomplete bootstrap environment (BUCKETTRACE_CONFIG / BUCKETTRACE_TRACE_DIR)",
            file=sys.stderr,
        )
        sys.stderr.flush()
        os._exit(2)

    cfg_path = Path(cfg_path_raw)
    out_dir = Path(out_dir_raw)
    if not cfg_path.is_file():
        print(f"buckettrace FATAL: policy config file missing: {cfg_path}", file=sys.stderr)
        sys.stderr.flush()
        os._exit(2)

    try:
        raw_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        GuardSession, atomic_write_text, PolicyConfig, detect_native_storage_modules = (
            _import_buckettrace_deterministically()
        )
        policy = PolicyConfig.from_dict(raw_cfg)  # type: ignore[attr-defined]
    except Exception as exc:
        print(f"buckettrace FATAL: failed to initialize fail-closed guard: {exc}", file=sys.stderr)
        sys.stderr.flush()
        os._exit(2)

    session = GuardSession(policy, command=sys.argv)  # type: ignore[operator]
    session.start()

    state = {"run_id": f"{os.getpid()}-{uuid.uuid4().hex[:8]}", "flushed": False}

    def _write_init_marker() -> None:
        try:
            init_file = out_dir / f"init-{state['run_id']}.json"
            atomic_write_text(  # type: ignore[operator]
                init_file,
                json.dumps({"pid": os.getpid(), "run_id": state["run_id"]}),
                mode=0o600,
            )
        except OSError as exc:
            print(f"buckettrace FATAL: failed to write init marker: {exc}", file=sys.stderr)
            sys.stderr.flush()
            os._exit(2)

    _write_init_marker()

    def _after_fork() -> None:
        state["run_id"] = f"{os.getpid()}-{uuid.uuid4().hex[:8]}"
        state["flushed"] = False
        _write_init_marker()

    if hasattr(os, "register_at_fork"):
        os.register_at_fork(after_in_child=_after_fork)

    def _flush() -> None:
        if state["flushed"]:
            return
        state["flushed"] = True
        try:
            events = [e.to_dict() for e in session.recorder.events()]
            native_mods = detect_native_storage_modules()  # type: ignore[operator]
            out_file = out_dir / f"trace-{state['run_id']}.json"
            atomic_write_text(  # type: ignore[operator]
                out_file,
                json.dumps(
                    {
                        "run_id": state["run_id"],
                        "clean_exit": True,
                        "native_modules": native_mods,
                        "events": events,
                    }
                ),
                mode=0o600,
            )
        except OSError as exc:
            # Leave init-<run_id>.json unmatched so parent CLI detects unflushed child and fails closed
            print(f"buckettrace warning: failed to flush trace: {exc}", file=sys.stderr)

    atexit.register(_flush)


# Install fail-closed guard FIRST so any user sitecustomize.py code is also guarded.
_bootstrap_buckettrace()
_chain_existing_sitecustomize()
