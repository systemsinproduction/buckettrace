"""Append-only trace files: each call is on disk the moment it finishes, so killed processes lose nothing."""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from buckettrace.models import StorageEvent
from buckettrace.processes import NOT_SEEN_YET, Launch, python_program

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
    code = python_program(getattr(sys, "orig_argv", sys.argv))
    starts_server = code.startswith("-c ") and "from multiprocessing.forkserver import main; main(" in code
    return HELPER if starts_server else "program"


def lost_mark(root: Path) -> Path:
    """Where a process says that it could not write its trace in the guard's folder ``root``.

    It lies in the temporary folder itself, where every user may create files.
    """
    base = root.parent.parent if root.parent.name.startswith(FOLDER_PREFIX) else root.parent
    return base / f"{root.name}.lost"


def mark_lost(directory: str | Path) -> None:
    """Tell the reader that a process could not reach its trace."""
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        os.close(os.open(lost_mark(Path(directory).parent), flags, 0o600))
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
        """Say that the program has ended. Calls that a thread or ``__del__`` makes even later still count."""
        self.write("exit")


@dataclass
class ProcessTrace:
    pid: int
    ppid: int
    role: str
    name: str = ""  # What this Python runs, see ``python_program``
    at: float = 0.0
    finished: bool = False
    trace: str = ""  # The name of its file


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
    program: str = ""  # What it runs, as far as that is known

    def answered_by(self, process: ProcessTrace) -> bool:
        if process.role == FORKED and not self.is_copy:
            return False  # Written between fork and exec; says nothing about the program after it
        return self.pid in {process.pid, process.ppid} and process.at >= self.since

    @property
    def ended_at_once(self) -> bool:
        """True when our program ended it before Python can have started."""
        return _ended_at_once(self.pid, self.started, self.ended)


def _ended_at_once(pid: int, started: float, ended: float) -> bool:
    if not 0 < ended < started + _START_UP_SECONDS:
        return False
    # It may have ignored the signal. Much later another program may have got its process id.
    return time.time() - ended > 60.0 or not is_running(pid)


@dataclass
class NamedProgram:
    """Python that has to report in under its name, because no process id of its own is known."""

    name: str
    caller: str
    shell_pid: int = 0  # Of the shell that starts it, if that is known
    later: bool = False  # Left behind in the background, where it may start when its caller has long gone on
    sure: bool = True  # The shell surely gets there
    started: float = field(default_factory=time.time)
    ended: float = 0.0  # When our program ended the shell
    noted_by: str = ""  # The trace that says so, which is no report of the program itself

    def is_run_by(self, process: ProcessTrace) -> bool:
        if process.role in {FORKED, HELPER} or (self.noted_by and process.trace == self.noted_by):
            return False
        if "$" in self.name:  # `python "$SCRIPT"`: only the shell knows what stands for the variable
            parts = re.split(r"\$(?:\(\(\.\.\.\)\)|\(\.\.\.\)|\{[^}]*\}|\w+|[@*#?$!-])", self.name)
            return re.match(".*".join(re.escape(p) for p in parts), process.name, re.DOTALL) is not None
        # Poetry starts a project's own commands as `python -c "... sys.argv = ['name'] ... import_module(...)"`
        return process.name == self.name or (
            process.name.startswith("-c ") and "import_module(" in process.name and f"'{self.name}'" in process.name
        )


@dataclass
class CollectedTraces:
    """Everything the processes of one run wrote down."""

    events: list[StorageEvent] = field(default_factory=list)
    native_modules: set[str] = field(default_factory=set)
    programs: dict[str, str] = field(default_factory=dict)  # program name -> where it was started
    uncounted: set[str] = field(default_factory=set)
    expected: list[StartedChild] = field(default_factory=list)
    named: list[NamedProgram] = field(default_factory=list)
    running: list[int] = field(default_factory=list)  # Programs that outlived the process that started them
    processes: list[ProcessTrace] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def child_ended(self, pid: int, at: float) -> None:
        for child in self.expected:
            if child.pid == pid and not child.ended:
                child.ended = at
        for program in self.named:
            if program.shell_pid == pid and not program.ended:
                program.ended = at

    def unanswered(self) -> tuple[list[StartedChild], list[NamedProgram]]:
        """What was started and has not reported in. Each report speaks for one start only.

        The surest matches come first: by process id and by what runs, then by one of them.
        """
        free = dict(enumerate(self.processes))
        by_id: dict[int, list[int]] = {}
        by_parent: dict[int, list[int]] = {}
        by_name: dict[str, list[int]] = {}
        for number, process in reversed(free.items()):
            by_id.setdefault(process.pid, []).append(number)
            by_parent.setdefault(process.ppid, []).append(number)
            by_name.setdefault("-c" if process.name.startswith("-c ") else process.name, []).append(number)

        def take(numbers: list[int], fits: Callable[[ProcessTrace], bool]) -> bool:
            while numbers and numbers[-1] not in free:
                numbers.pop()
            found = next((n for n in reversed(numbers) if n in free and fits(free[n])), None)
            if found is not None:
                del free[found]
            return found is not None

        def runs(child: StartedChild) -> Callable[[ProcessTrace], bool]:
            wanted = NamedProgram(child.program, child.caller)
            return lambda p: child.answered_by(p) and bool(child.program) and wanted.is_run_by(p)

        def is_program(process: ProcessTrace) -> bool:
            return process.role != FORKED

        def has_the_name(one: NamedProgram) -> bool:
            if "$" in one.name:
                return take(sorted(free, reverse=True), one.is_run_by)
            return take(by_name.get(one.name, []), one.is_run_by) or take(by_name.get("-c", []), one.is_run_by)

        # ``os.exec*`` keeps the process id, so the last program under it is the one to look for first
        children = sorted(self.expected, key=lambda c: -c.since)
        children = [c for c in children if not take(by_id.get(c.pid, []), runs(c))]
        children = [c for c in children if not take(by_id.get(c.pid, []), c.answered_by)]
        children = [c for c in children if not take(by_parent.get(c.pid, []), runs(c))]
        named = sorted(self.named, key=lambda n: not n.sure)
        named = [n for n in named if not n.shell_pid or not take(by_parent.get(n.shell_pid, []), n.is_run_by)]
        named = [n for n in named if not has_the_name(n)]
        children = [c for c in children if not take(by_parent.get(c.pid, []), c.answered_by)]
        # The name may be written in another way, as with `python *.py`
        named = [n for n in named if not n.shell_pid or not take(by_parent.get(n.shell_pid, []), is_program)]
        reported = {pid for number, p in enumerate(self.processes) if number not in free for pid in (p.pid, p.ppid)}
        # A shell that our program ended did start Python with hooks, but did not get to its last command
        named = [n for n in named if not (n.ended and n.shell_pid in reported)]
        named = [n for n in named if not _ended_at_once(n.shell_pid, n.started, n.ended)]
        return ([c for c in children if not c.ended_at_once], named)

    def silent_programs(self) -> dict[str, str]:
        """Programs that should have reported in as hooked Python and did not, with their callers."""
        children, named = self.unanswered()
        silent = {f"{c.name} (did not load the hooks)": c.caller for c in reversed(children)}
        for one in named:
            if one.sure:
                why = NOT_SEEN_YET if one.later or is_running(one.shell_pid) else "(did not load the hooks)"
                silent.setdefault(f"{_shown(one.name)} {why}", one.caller)
        return silent

    def starts_later(self) -> bool:
        """True when a shell surely starts Python in the background that has not reported in yet."""
        return any(n.later and n.sure for n in self.unanswered()[1])


def named_programs(launch: Launch, caller: str, pid: int) -> list[NamedProgram]:
    """What has to report in under its name after ``launch``, which has got the process id ``pid`` if any."""
    found = [NamedProgram(n, caller, shell_pid=pid) for n in launch.maybe if not pid or n != launch.expect_label]
    return found + [NamedProgram(n, caller, shell_pid=pid, later=True, sure=sure) for n, sure in launch.behind]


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
        if b"\n" not in raw:
            # Ended while it wrote its first line, before any of the program ran. If it should have
            # reported, whoever started it still waits for that.
            return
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
                trace=path.name,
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
            out.named.append(replace(NamedProgram(**item["program"]), noted_by=path.name))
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
    if traces.starts_later():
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
            out.running.extend(own.running)
        children, named = out.unanswered()
        waiting = any(is_running(c.pid) for c in children) or any(is_running(n.shell_pid) for n in named)
        # What a shell may have left behind needs a moment to start as well
        only_sure = time.monotonic() > started + 1.0
        waiting = waiting or any(n.later and (n.sure or not only_sure) for n in named)
        if not waiting or time.monotonic() >= deadline:
            return out
        time.sleep(0.05)
