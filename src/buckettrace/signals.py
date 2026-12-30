"""Wait for a command and hand signals on to it, so that it ends as it would without buckettrace."""

from __future__ import annotations

import os
import selectors
import signal
import subprocess  # nosec B404
import sys
import time
from collections.abc import Sequence
from typing import Any

from buckettrace import coverage

_PASSED_ON = ("SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT", "SIGUSR1", "SIGUSR2")
_FROM_KEYBOARD = ("SIGINT", "SIGQUIT")


def _signals() -> list[signal.Signals]:
    """The signals to pass on, without those that ``nohup`` or a background job told us to ignore."""
    known = [getattr(signal, name) for name in _PASSED_ON if hasattr(signal, name)]
    return [s for s in known if signal.getsignal(s) != signal.SIG_IGN]


# Runs in a process of its own and writes a byte for every signal it gets. When buckettrace is gone and
# has not said that the command has ended, it ends the command, as would have happened without buckettrace.
_WATCHER = """
import os, signal, sys
signals = [int(number) for number in sys.argv[1].split(",")]
os.set_blocking(1, False)
for number in signals:
    signal.signal(number, lambda *_: None)
signal.set_wakeup_fd(1, warn_on_full_buffer=False)
signal.pthread_sigmask(signal.SIG_UNBLOCK, signals)
try:
    os.write(1, bytes(1))
except OSError:
    pass  # Buckettrace has already gone
command = 0
while message := os.read(0, 64):
    command = int(message.split()[-1])
if command:
    os.kill(command, signal.SIGKILL)
"""


class GroupWatch:
    """Tells a signal that the command has got as well from one for buckettrace alone.

    Ctrl-C in a terminal and tools such as ``timeout`` signal the whole process group, and a second
    signal would interrupt the cleanup of the command. So a small helper sits in the group and reports
    what arrives there. Its command line ends with the words of the command: ``pkill -f job.py`` finds
    both of them, and ``pkill -f "buckettrace run"`` finds neither.
    """

    def __init__(self, command: Sequence[str] = ()) -> None:
        self._helper: subprocess.Popen[bytes] | None = None
        self._reports = -1
        self._stop = -1
        self._last_seen: dict[int, float] = {}
        signals = _signals() if os.name != "nt" else []
        if signals and sys.executable:
            self._start(signals, command)

    def _start(self, signals: list[signal.Signals], command: Sequence[str]) -> None:
        reports, report = os.pipe()
        stopped, stop = os.pipe()
        os.set_blocking(reports, False)
        numbers = ",".join(str(int(s)) for s in signals)
        # Blocked until the helper is ready for them
        before = signal.pthread_sigmask(signal.SIG_BLOCK, signals)
        try:
            for words in (command, ()):  # Without the words if they are too long to be given twice
                try:
                    with coverage.own_program():
                        self._helper = subprocess.Popen(  # nosec B603
                            [sys.executable, "-I", "-S", "-c", _WATCHER, numbers, *words],
                            stdin=stopped,
                            stdout=report,
                            stderr=subprocess.DEVNULL,
                        )
                    break
                except (OSError, ValueError):
                    continue
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, before)
            os.close(report)
            os.close(stopped)
        self._reports, self._stop = reports, stop

    def command_is(self, pid: int) -> None:
        """Say which process to end if buckettrace is killed; 0 when there is none any more."""
        if self._helper is not None:
            try:
                os.write(self._stop, b"%d " % pid)
            except OSError:
                return  # Somebody has ended the helper

    def group_got(self, signum: int) -> bool:
        """True when the command has received this signal too."""
        start = time.monotonic()
        # `timeout` signals its child and then the whole group, which is still one request
        while time.monotonic() - self._last_seen.get(signum, float("-inf")) > 0.3:
            # The helper says 0 when it is ready, and before that what has come while it was starting
            patience = 0.25 if 0 in self._last_seen else 2.0
            left = start + patience - time.monotonic()
            if self._helper is None or (left > 0 and not self._listen(left)):
                return signal.Signals(signum).name in _FROM_KEYBOARD and _in_foreground()
            if left <= 0:
                return False
        return True

    def _listen(self, patience: float) -> bool:
        """Take in what the helper has to say. False when it has ended."""
        with selectors.DefaultSelector() as selector:
            selector.register(self._reports, selectors.EVENT_READ)
            selector.select(patience)
        try:
            said = os.read(self._reports, 64)
        except BlockingIOError:
            return True  # Nothing, or a second signal has interrupted this and read it
        now = time.monotonic()
        for number in said:  # Of a signal, or 0 once it is ready for them
            self._last_seen[number] = now
        return said != b""

    def close(self) -> None:
        for fd in (self._stop, self._reports):
            if fd >= 0:
                os.close(fd)
        self._stop = self._reports = -1
        if self._helper is not None:
            self._helper.kill()  # It may still be starting, and there is nothing left for it to do
            self._helper.wait()
            self._helper = None


def _in_foreground() -> bool:
    """True when a terminal sends its keyboard signals to our process group."""
    try:
        return os.isatty(0) and os.tcgetpgrp(0) == os.getpgrp()
    except (OSError, AttributeError):
        return sys.platform == "win32"


def wait_for(proc: subprocess.Popen[bytes], watch: GroupWatch) -> int:
    """Wait for the command, which handles signals itself, so that a report is always written.

    Returns its exit code, or a negative number when a signal ended it.
    """

    def pass_on(signum: int, _frame: Any) -> None:
        if not watch.group_got(signum):
            proc.send_signal(signum)

    watch.command_is(proc.pid)
    previous: dict[signal.Signals, Any] = {}
    # A Windows console sends Ctrl-C to every program in it
    wanted = _signals() if os.name != "nt" else [signal.SIGTERM]
    try:
        for signum in wanted:
            previous[signum] = signal.signal(signum, pass_on)
    except ValueError:
        pass  # Only the main thread may set handlers
    try:
        while True:
            try:
                return int(proc.wait())
            except KeyboardInterrupt:
                continue  # The command decides what Ctrl-C means
    except BaseException:
        proc.kill()
        try:
            proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            proc.poll()
        raise
    finally:
        watch.command_is(0)
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def end_like(code: int) -> int:
    """Turn the result of ``wait_for`` into an exit code.

    When Ctrl-C ended the command, it has to end buckettrace too: a shell stops a loop only if the
    program in it died from the signal, and goes on after an ordinary exit code.
    """
    if code == -signal.SIGINT and os.name != "nt":
        for stream in (sys.stdout, sys.stderr):
            if stream is not None:
                stream.flush()
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGINT)
    return code if code >= 0 else 128 - code
