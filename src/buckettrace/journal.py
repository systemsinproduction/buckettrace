"""Append-only trace files: each call is on disk the moment it finishes, so killed processes lose nothing."""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import uuid
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from buckettrace.models import StorageEvent
from buckettrace.processes import NOT_SEEN_YET, python_program

_PREFIX = "trace-"
_BROKEN_PREFIX = "broken-"
FOLDER_PREFIX = "buckettrace-"  # Of the folder that holds the folders of all guards
_SUFFIX = ".jsonl"
FORKED = "forked"
HELPER = "helper"
# A Python process that lives shorter than this may be ended before it has loaded anything
_START_UP_SECONDS = 5.0


def _process_role() -> str:
    """``helper`` for multiprocessing's fork server, which never runs user code itself."""
    argv = " ".join(getattr(sys, "orig_argv", sys.argv)[:6])
    return HELPER if "multiprocessing.forkserver" in argv else "program"


def lost_mark(root: Path) -> Path:
    """Where a process says that it could not write its trace in the guard's folder ``root``.

    It lies in the temporary folder itself, where every user may create files.
    """
    base = root.parent.parent if root.parent.name.startswith(FOLDER_PREFIX) else root.parent
    return base / f"{root.name}.lost"


def mark_lost(directory: str | Path) -> None:
    """Tell the reader that a process could not reach its trace."""
    try:
        os.close(os.open(lost_mark(Path(directory).parent), os.O_WRONLY | os.O_CREAT, 0o600))
    except OSError:
        return


class Journal:
    """One JSON-lines file per process.

    The file is opened for each line and never kept open. Programs close descriptors they do not know
    after a fork, and the number may then belong to one of their own files. The lock is reentrant,
    because a signal handler may make a storage call while the same thread writes a line.
    """

    def __init__(self, directory: str | Path, *, role: str = "") -> None:
        self.directory = Path(directory)
        self.run_id = f"{os.getpid()}-{uuid.uuid4().hex[:8]}"
        self.path = self.directory / f"{_PREFIX}{self.run_id}{_SUFFIX}"
        self._lock = threading.RLock()
        self._open = True
        header = {
            "pid": os.getpid(),
            "ppid": os.getppid(),
            "role": role or _process_role(),
            "name": python_program(getattr(sys, "orig_argv", sys.argv)),
            "at": time.time(),
        }
        self._append(self._line("init", header), os.O_CREAT | os.O_EXCL)

    @staticmethod
    def _line(kind: str, data: dict[str, Any]) -> bytes:
        return (json.dumps({"t": kind, **data}, separators=(",", ":")) + "\n").encode("utf-8")

    def _append(self, line: bytes, extra_flags: int = 0) -> None:
        flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0) | extra_flags
        fd = os.open(self.path, flags, 0o600)
        try:
            view = memoryview(line)
            while view:
                view = view[os.write(fd, view) :]
        finally:
            os.close(fd)

    def write(self, kind: str, **data: Any) -> None:
        line = self._line(kind, data)
        with self._lock:
            if not self._open:
                return
            try:
                self._append(line)
            except OSError as exc:
                self._open = False
                self._mark_broken(exc)

    def event(self, event: StorageEvent, number: int | None = None) -> None:
        self.write("event", event=event.to_dict(), **({} if number is None else {"n": number}))

    def _mark_broken(self, exc: OSError) -> None:
        """A lost line must never look like a quiet run, so leave a mark that the reader cannot miss."""
        try:
            os.stat(self.directory)
        except (FileNotFoundError, NotADirectoryError):
            return  # The guard that asked for this trace has already finished
        except OSError:
            pass  # Out of reach, for example after the program gave up its privileges
        print(f"buckettrace warning: failed to write trace: {exc}", file=sys.stderr)
        try:
            os.replace(self.path, self.directory / f"{_BROKEN_PREFIX}{self.run_id}{_SUFFIX}")
            return
        except OSError:
            pass
        mark_lost(self.directory)

    def close(self) -> None:
        self.write("exit")
        with self._lock:
            self._open = False


@dataclass
class ProcessTrace:
    pid: int
    ppid: int
    role: str
    name: str = ""  # What this Python runs, see ``python_program``
    at: float = 0.0
    finished: bool = False


@dataclass
class StartedChild:
    """A process that has to report in as hooked Python."""

    pid: int
    name: str
    caller: str
    is_copy: bool = False  # Forked and never replaced, as multiprocessing does
    since: float = 0.0  # Only a report after this moment counts: ``os.exec*`` keeps the process id
    started: float = field(default_factory=time.time)
    ended: float = 0.0  # When our program ended it

    def answered_by(self, process: ProcessTrace) -> bool:
        if process.role == FORKED and not self.is_copy:
            return False  # Written between fork and exec; says nothing about the program after it
        return self.pid in {process.pid, process.ppid} and process.at >= self.since

    @property
    def ended_at_once(self) -> bool:
        """True when our program ended it before Python can have started."""
        return 0 < self.ended < self.started + _START_UP_SECONDS


@dataclass
class CollectedTraces:
    """Everything the processes of one run wrote down."""

    events: list[StorageEvent] = field(default_factory=list)
    native_modules: set[str] = field(default_factory=set)
    programs: dict[str, str] = field(default_factory=dict)  # program name -> where it was started
    uncounted: set[str] = field(default_factory=set)
    expected: list[StartedChild] = field(default_factory=list)
    # Programs that a shell or ``os.exec*`` started and that may be Python: name, caller
    named: list[tuple[str, str]] = field(default_factory=list)
    # Python that a shell left behind in the background: name, caller, and whether the shell surely got there
    behind: list[tuple[str, str, bool]] = field(default_factory=list)
    running: list[int] = field(default_factory=list)  # Programs that outlived the process that started them
    processes: list[ProcessTrace] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def has_reported(self, child: StartedChild) -> bool:
        return any(child.answered_by(p) for p in self.processes)

    def child_ended(self, pid: int, at: float) -> None:
        for child in self.expected:
            if child.pid == pid and not child.ended:
                child.ended = at

    def silent_programs(self) -> dict[str, str]:
        """Programs that should have reported in as hooked Python and did not, with their callers."""
        silent: dict[str, str] = {}
        needed: Counter[str] = Counter()
        for child in self.expected:
            if self.has_reported(child):
                needed[child.name] += 1
            elif not child.ended_at_once:
                silent.setdefault(f"{child.name} (did not load the hooks)", child.caller)
        for name, caller in self.named:
            needed[name] += 1
            if self._count_reports_of(name) < needed[name]:
                silent.setdefault(f"{_shown(name)} (did not load the hooks)", caller)
        for name, caller in self.not_seen_yet(sure=True):
            silent.setdefault(f"{_shown(name)} {NOT_SEEN_YET}", caller)
        return silent

    def not_seen_yet(self, *, sure: bool) -> list[tuple[str, str]]:
        """Python in the background that has not reported in: what surely runs, or what may run as well."""
        started: Counter[str] = Counter(name for name, _ in self.named)
        waiting: list[tuple[str, str]] = []
        for name, caller, runs in self.behind:
            if runs or not sure:
                started[name] += 1
                if self._count_reports_of(name) < started[name]:
                    waiting.append((name, caller))
        return waiting

    def _count_reports_of(self, name: str) -> int:
        names: Iterable[str] = (p.name for p in self.processes if p.role not in {FORKED, HELPER})
        if "$" in name:  # `python "$SCRIPT"`: only the shell knows what stands for the variable
            parts = re.split(r"\$(?:\(\(\.\.\.\)\)|\(\.\.\.\)|\{[^}]*\}|\w+|[@*#?$!-])", name)
            pattern = re.compile(".*".join(re.escape(part) for part in parts), re.DOTALL)
            return sum(pattern.match(n) is not None for n in names)
        # Poetry starts a project's own commands as `python -c "... sys.argv = ['name'] ... import_module(...)"`
        return sum(
            n == name or (n.startswith("-c ") and "import_module(" in n and f"'{name}'" in n) for n in names
        )


def _shown(name: str) -> str:
    return "python -c" if name.startswith("-c ") else name


def _read_file(path: Path, out: CollectedTraces) -> None:
    raw = path.read_bytes()
    for _ in range(5):
        if raw.endswith(b"\n"):
            break
        time.sleep(0.02)  # A running child may be in the middle of a line
        raw = path.read_bytes()
    else:
        raise ValueError("last line is cut off")
    proc: ProcessTrace | None = None
    unanswered: dict[int, dict[str, Any]] = {}  # Requests that went out, by number
    for line in raw.splitlines():
        item = json.loads(line)
        kind = item["t"]
        if kind == "init":
            proc = ProcessTrace(
                int(item["pid"]),
                int(item["ppid"]),
                str(item["role"]),
                str(item["name"]),
                float(item["at"]),
            )
            out.processes.append(proc)
        elif proc is None:
            raise ValueError("first line is not the process header")
        elif kind == "event":
            unanswered.pop(item.get("n", 0), None)
            out.events.append(StorageEvent.from_dict(item["event"]))
        elif kind == "sent":
            unanswered[int(item["n"])] = item["event"]
        elif kind == "unsent":
            unanswered.pop(int(item["n"]), None)
        elif kind == "native":
            out.native_modules.add(str(item["module"]))
        elif kind == "program":
            out.programs.setdefault(str(item["name"]), str(item["caller"]))
        elif kind == "uncounted":
            out.uncounted.add(str(item["source"]))
        elif kind == "child":
            out.expected.append(StartedChild(**item["child"]))
        elif kind == "named":
            out.named.append((str(item["name"]), str(item["caller"])))
        elif kind == "behind":
            out.behind.append((str(item["name"]), str(item["caller"]), bool(item["sure"])))
        elif kind == "ended":
            out.child_ended(int(item["pid"]), float(item["at"]))
        elif kind == "running":
            out.running.append(int(item["pid"]))
        elif kind == "exit":
            proc.finished = True
        else:
            raise ValueError(f"unknown line type {kind!r}")
    # The process was ended before the answers came. The server has got the requests all the same.
    out.events.extend(StorageEvent.from_dict(event) for event in unanswered.values())


def read_traces(directory: str | Path) -> CollectedTraces:
    out = CollectedTraces()
    base = Path(directory)
    for path in sorted(base.glob(f"{_PREFIX}*{_SUFFIX}")):
        try:
            _read_file(path, out)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            out.errors.append(f"{path.name}: {exc}")
    for path in sorted(base.glob(f"{_BROKEN_PREFIX}*{_SUFFIX}")):
        out.errors.append(f"{path.name}: a trace line could not be written")
    if lost_mark(base.parent).exists():
        out.errors.append(f"{base.parent.name}: a process could not reach its trace any more")
    return out


STILL_RUNNING = "a child process that is still running"


def still_running(traces: CollectedTraces, *, patience: float) -> bool:
    """True when a child outlives the guard. Give those that are about to end some time."""
    if traces.not_seen_yet(sure=True):
        return True  # It needs the files of the guard once it starts
    open_pids = [p.pid for p in traces.processes if not p.finished and p.role != HELPER] + traces.running
    deadline = time.monotonic() + patience
    while any(is_running(pid) for pid in open_pids):
        if time.monotonic() >= deadline:
            return True
        time.sleep(0.02)
    return False


def is_running(pid: int) -> bool:
    """True when ``pid`` still runs. A finished child nobody has waited for counts as ended."""
    if pid <= 0:
        return False
    if os.name == "nt":
        return _is_running_windows(pid)
    try:
        ended = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if ended is not None:
            return False
    except (ChildProcessError, AttributeError):
        pass  # Not our direct child, or the platform has no waitid
    except OSError:
        pass
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _is_running_windows(pid: int) -> bool:
    # os.kill(pid, 0) would send CTRL_C on Windows, so ask the kernel instead
    import ctypes

    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    synchronize, wait_timeout = 0x00100000, 0x00000102
    handle = kernel32.OpenProcess(synchronize, False, pid)
    if not handle:
        return False
    try:
        return bool(kernel32.WaitForSingleObject(handle, 0) == wait_timeout)
    finally:
        kernel32.CloseHandle(handle)


def collect_traces(
    directory: str | Path, *, own: CollectedTraces | None = None, patience: float = 3.0
) -> CollectedTraces:
    """Read all traces, giving hooked children that just started a moment to report in."""
    started = time.monotonic()
    deadline = started + patience
    while True:
        out = read_traces(directory)
        if own is not None:
            out.expected.extend(own.expected)
            out.named.extend(own.named)
            out.behind.extend(own.behind)
            out.running.extend(own.running)
        waiting = any(not out.has_reported(c) and is_running(c.pid) for c in out.expected)
        # What a shell may have left behind needs a moment to start as well
        waiting = waiting or bool(out.not_seen_yet(sure=time.monotonic() > started + 1.0))
        if not waiting or time.monotonic() >= deadline:
            return out
        time.sleep(0.05)
