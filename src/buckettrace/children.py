"""Pass active guards on to child Python processes through the environment.

``buckettrace run`` always did this for the command it starts. ``guard()``, the pytest plugin and
the notebook magics now do the same, so a pipeline started with ``subprocess`` is guarded too.
"""

from __future__ import annotations

import atexit
import itertools
import json
import os
import re
import stat
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from buckettrace.journal import FOLDER_PREFIX, is_running, lost_mark, read_traces
from buckettrace.policy import PolicyConfig
from buckettrace.processes import BOOTSTRAP_DIR, HOOK_ENV_VARS, PROXY_ENV_VARS

PKG_PARENT = str(Path(__file__).resolve().parent.parent)
IGNORES_CASE = os.name == "nt"  # `PythonPath` is the same variable as `PYTHONPATH`


def parse_layers(config_path: str, trace_dir: str) -> list[dict[str, Any]]:
    """Read a bootstrap config: a list of guards, or one plain policy plus its trace directory."""
    raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("bootstrap config must be a JSON object")
    if "guards" not in raw:
        return [{"kind": "run", "policy": raw, "trace_dir": trace_dir}]
    guards = raw["guards"]
    if not isinstance(guards, list) or not guards:
        raise ValueError("bootstrap config lists no guards")
    for item in guards:
        if not isinstance(item, dict) or not isinstance(item.get("policy"), dict):
            raise ValueError("bootstrap config has a guard without a policy")
        if not isinstance(item.get("trace_dir"), str) or not item["trace_dir"]:
            raise ValueError("bootstrap config has a guard without a trace directory")
    return guards


def inherited_layers(env: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Guards this process was started under."""
    src = os.environ if env is None else env
    cfg = src.get("BUCKETTRACE_CONFIG", "").strip()
    trace_dir = src.get("BUCKETTRACE_TRACE_DIR", "").strip()
    if not cfg or not trace_dir or not Path(cfg).is_file():
        return []
    return parse_layers(cfg, trace_dir)


def write_layers(path: Path, layers: list[dict[str, Any]]) -> None:
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"guards": layers}, fh)
    os.replace(tmp, path)


def add_bootstrap(pythonpath: str) -> str:
    """Put the bootstrap folder first. Empty entries stay, because they mean the current folder."""
    if not pythonpath:
        return BOOTSTRAP_DIR
    rest = [p for p in pythonpath.split(os.pathsep) if p != BOOTSTRAP_DIR]
    return os.pathsep.join([BOOTSTRAP_DIR, *rest])


def remove_bootstrap(pythonpath: str) -> str | None:
    """The value without our folder, or None when nothing else was in it."""
    rest = [p for p in pythonpath.split(os.pathsep) if p != BOOTSTRAP_DIR]
    return os.pathsep.join(rest) if rest else None


def hook_environment(config: Path, trace_dir: str, base: dict[str, str], *, scope: str) -> dict[str, str]:
    """Variables that make a child Python load the hooks."""
    return {
        "BUCKETTRACE_CONFIG": str(config),
        "BUCKETTRACE_TRACE_DIR": trace_dir,
        "BUCKETTRACE_PKG_PARENT": PKG_PARENT,
        "BUCKETTRACE_SCOPE": scope,
        "PYTHONPATH": add_bootstrap(base.get("PYTHONPATH", "")),
    }


def _machine() -> str:
    """Tells apart containers that share a temp folder: a process id means nothing outside its own."""
    import zlib

    name = os.uname().nodename if hasattr(os, "uname") else os.environ.get("COMPUTERNAME", "")
    return f"{zlib.crc32(name.encode()):08x}"


def new_root_folder(kind: str) -> Path:
    """Make the private folder of a guard, and clear away those of guards that were killed."""
    import tempfile

    temp = Path(tempfile.gettempdir())
    # One folder for all guards of a user, because a temporary folder may hold very many other files
    ours = temp / f"{FOLDER_PREFIX}{os.getuid() if hasattr(os, 'getuid') else 'guards'}"
    try:
        ours.mkdir(mode=0o700, exist_ok=True)
        info = ours.lstat()
        safe = os.name == "nt" or (
            stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077
        )
    except OSError:
        safe = False
    if not safe:  # Somebody else made it
        return Path(tempfile.mkdtemp(prefix=f"{FOLDER_PREFIX}{kind}-"))
    _remove_stale_folders(ours)
    return Path(tempfile.mkdtemp(prefix=f"{kind}-{_machine()}-{os.getpid()}-", dir=ours))


def _remove_stale_folders(ours: Path) -> None:
    pattern = re.compile(rf"(?:run|guard)-{_machine()}-(\d+)-\w+")
    a_day_ago = time.time() - 86400
    try:
        with os.scandir(ours) as entries:
            candidates = [(Path(e.path), m) for e in entries if (m := pattern.fullmatch(e.name))]
        for folder, match in candidates:
            if folder.lstat().st_mtime < a_day_ago and not is_running(int(match[1])):
                # A service that a run left behind still needs its folder
                traces = [read_traces(d) for d in folder.iterdir() if d.is_dir()]
                if not any(is_running(p.pid) for t in traces for p in t.processes):
                    delete_folder(folder)
    except OSError:
        return


def delete_folder(path: Path) -> None:
    import shutil

    shutil.rmtree(path, ignore_errors=True)
    try:
        lost_mark(path).unlink(missing_ok=True)
    except OSError:
        return


def _covers(given: dict[str, str], hook: dict[str, str]) -> bool:
    """True when ``given`` already names a config with all active guards, as `buckettrace run` writes."""
    try:
        ours = parse_layers(hook["BUCKETTRACE_CONFIG"], hook["BUCKETTRACE_TRACE_DIR"])
        theirs = parse_layers(given.get("BUCKETTRACE_CONFIG", ""), given.get("BUCKETTRACE_TRACE_DIR", ""))
    except (OSError, ValueError):
        return False
    return {g["trace_dir"] for g in ours} <= {g["trace_dir"] for g in theirs}


class _ChildGuards:
    """Keeps this process's environment in step with its active guards."""

    def __init__(self) -> None:
        # The variables this process was started with, in case the program changes its environment
        self._handed_down: dict[str, str] = {}
        self._handed_down_proxy: dict[str, str] = {}
        self._numbers = itertools.count(1)
        self._reset()

    def remember_inherited(self) -> None:
        self._handed_down = {k: os.environ[k] for k in HOOK_ENV_VARS if k in os.environ}
        if os.environ.get("BUCKETTRACE_PROXY_URL"):
            self._handed_down_proxy = {k: os.environ[k] for k in PROXY_ENV_VARS if k in os.environ}

    def proxy_env(self) -> dict[str, str]:
        """The variables that lead a client to the proxy of `buckettrace run`; empty when there is none."""
        if self._handed_down_proxy:
            return dict(self._handed_down_proxy)
        if self._saved_proxy:
            return dict(self._saved_proxy)
        if os.environ.get("BUCKETTRACE_PROXY_URL"):
            return {k: os.environ[k] for k in PROXY_ENV_VARS if k in os.environ}
        return {}

    def hook_env(self) -> dict[str, str]:
        """The hook variables every child should get right now; empty when no guard is on."""
        if self._pid == os.getpid() and self._set:
            return {k: self._set[k] for k in HOOK_ENV_VARS}
        if self._pid != os.getpid() and self._set and os.path.isfile(self._set["BUCKETTRACE_CONFIG"]):
            return {k: self._set[k] for k in HOOK_ENV_VARS}  # Forked from a guarded process
        return dict(self._handed_down)

    def child_env(self, env: Mapping[Any, Any] | None) -> dict[str, str] | None:
        """Return the environment for a child with the hooks and the proxy in it, or None to keep ``env``."""
        self.check_fork()
        hook, proxy = self.hook_env(), self.proxy_env()
        if not hook and not proxy:
            return None
        given = {os.fsdecode(k): os.fsdecode(v) for k, v in (os.environ if env is None else env).items()}
        if IGNORES_CASE:
            ours = {*HOOK_ENV_VARS, *PROXY_ENV_VARS, "PYTHONPATH"}
            given = {k.upper() if k.upper() in ours else k: v for k, v in given.items()}
        # The program may have chosen another server on purpose. Then the report says so.
        merged = {**proxy, **given}
        if hook:
            if given.get("BUCKETTRACE_CONFIG") != hook["BUCKETTRACE_CONFIG"] and not _covers(given, hook):
                merged.update(hook)
            merged.update({k: v for k, v in hook.items() if not merged.get(k)})
            merged["PYTHONPATH"] = add_bootstrap(given.get("PYTHONPATH", ""))
        return None if merged == given else merged

    @contextmanager
    def hooked_environ(self) -> Iterator[None]:
        """Repair this process's own environment while something starts a child from it.

        Other threads may start one in the meantime, so it stays like this until the last of them is done.
        """
        self.check_fork()
        with self._lock:
            for key, value in (self.child_env(None) or {}).items():
                before = os.environ.get(key)
                if before != value:
                    os.environ[key] = value
                    # When the program changes a variable again while a child starts, that is its new value
                    self._repaired[key] = (before, value)
            self._starting += 1
        try:
            yield
        finally:
            with self._lock:
                self._starting -= 1
                if not self._starting:
                    for key, (before, value) in self._repaired.items():
                        if os.environ.get(key) != value:
                            continue
                        if before is None:
                            del os.environ[key]
                        else:
                            os.environ[key] = before
                    self._repaired.clear()

    def _reset(self) -> None:
        self._lock = threading.RLock()
        self._pid = os.getpid()
        self._own: list[tuple[str, dict[str, Any]]] = []
        self._inherited: list[dict[str, Any]] = []
        self._saved: dict[str, str | None] = {}
        self._saved_proxy: dict[str, str] = {}
        self._set: dict[str, str] = {}
        self._root: Path | None = None
        self._starting = 0  # How many threads are in ``hooked_environ``
        self._repaired: dict[str, tuple[str | None, str]] = {}  # What stood in a variable, and what does now

    def check_fork(self) -> None:
        if self._pid != os.getpid():
            if self._set:
                self._handed_down = {k: self._set[k] for k in HOOK_ENV_VARS}
            self._reset()  # A forked child keeps the parent's environment as its starting point

    def add(self, policy: PolicyConfig, *, kind: str) -> tuple[str, str]:
        """Register a guard; returns ``(guard id, trace directory)``."""
        self.check_fork()
        with self._lock:
            if self._root is None:
                self._inherited = inherited_layers()
                self._saved = {k: os.environ.get(k) for k in (*HOOK_ENV_VARS, "PYTHONPATH")}
                if not self._handed_down_proxy and os.environ.get("BUCKETTRACE_PROXY_URL"):
                    self._saved_proxy = {k: os.environ[k] for k in PROXY_ENV_VARS if k in os.environ}
                self._root = new_root_folder("guard")
            guard_id = f"g-{next(self._numbers)}"
            (self._root / guard_id).mkdir(mode=0o700)
            trace_dir = str(self._root / guard_id)
            self._own.append(
                (guard_id, {"kind": kind, "policy": policy.to_dict(), "trace_dir": trace_dir})
            )
            self._publish()
            return (guard_id, trace_dir)

    def remove(self, guard_id: str) -> None:
        self.check_fork()
        with self._lock:
            if not any(gid == guard_id for gid, _ in self._own):
                return
            self._own = [(gid, layer) for gid, layer in self._own if gid != guard_id]
            if self._own:
                self._publish()
            else:
                self._restore()

    def _publish(self) -> None:
        if self._root is None:
            return
        layers = [*self._inherited, *(layer for _, layer in self._own)]
        config = self._root / "guards.json"
        write_layers(config, layers)
        base = {k: v for k, v in os.environ.items()}
        self._set = hook_environment(config, layers[0]["trace_dir"], base, scope="guard")
        os.environ.update(self._set)

    def _drop_bootstrap_path(self) -> None:
        rest = remove_bootstrap(os.environ.get("PYTHONPATH", ""))
        if rest is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = rest

    def _restore(self) -> None:
        for key, value in self._set.items():
            if os.environ.get(key) != value:
                # Changed by the program while the guard was on: keep its value, minus our entry
                if key == "PYTHONPATH" and not self._saved.get("BUCKETTRACE_CONFIG"):
                    self._drop_bootstrap_path()
                continue
            old = self._saved.get(key)
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old
        self._root = None
        self._set = {}
        self._saved = {}
        self._saved_proxy = {}
        self._inherited = []

    def discard(self, trace_dir: str) -> None:
        """Delete a finished guard's traces, and the shared config once no guard needs it."""
        self.check_fork()
        path = Path(trace_dir)
        with self._lock:
            delete_folder(path)
            root = path.parent
            if root != self._root and not list(root.glob("g-*")):
                delete_folder(root)

    def cleanup(self) -> None:
        if self._pid == os.getpid() and self._root is not None:
            delete_folder(self._root)


CHILD_GUARDS = _ChildGuards()
atexit.register(CHILD_GUARDS.cleanup)
