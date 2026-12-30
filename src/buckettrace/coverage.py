"""Notice storage clients and programs that the HTTP hooks cannot see.

Nothing here blocks a call. It records what stayed out of sight, so that a report never claims
more than was checked.
"""

from __future__ import annotations

import functools
import gc
import inspect
import os
import signal
import sys
import threading
import time
import weakref
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from typing import Any, Protocol

from buckettrace import processes
from buckettrace.children import CHILD_GUARDS, IGNORES_CASE
from buckettrace.journal import is_running

NoteClient = Callable[[str], None]


class NoteLaunch(Protocol):
    """Told about each started program. See ``StartedChild`` for the keywords."""

    def __call__(
        self, launch: processes.Launch, pid: int | None, *, is_copy: bool = False, since: float = 0.0
    ) -> None: ...


# Cloud libraries run a program of the user's choice to fetch credentials
_CREDENTIAL_MODULES = frozenset(
    {"botocore.credentials", "aiobotocore.credentials", "google.auth._cloud_sdk", "google.auth.pluggable"}
)

# Set while ``Popen`` runs, which may itself call ``os.posix_spawn``: that is one start, not two
_IN_POPEN = threading.local()

# With these a program ends another one. SIGUSR1, SIGSTOP, or 0 mean something else.
_FATAL_SIGNALS = frozenset(
    getattr(signal, name)
    for name in ("SIGKILL", "SIGTERM", "SIGINT", "SIGHUP", "SIGQUIT", "SIGABRT")
    if hasattr(signal, name)
)


@contextmanager
def own_program() -> Iterator[None]:
    """Start a program of buckettrace itself, which is no part of what it watches."""
    _IN_POPEN.now = True
    try:
        yield
    finally:
        _IN_POPEN.now = False


GRPC_LABEL = "grpc"
CRT_LABEL = "awscrt"


class OpenClients:
    """Native clients that are alive in this process, whether or not a guard was on when they opened."""

    def __init__(self) -> None:
        self._alive: dict[str, weakref.WeakSet[Any]] = {}
        self._forever: set[str] = set()

    def add(self, label: str, client: Any) -> None:
        try:
            self._alive.setdefault(label, weakref.WeakSet()).add(client)
        except TypeError:
            self._forever.add(label)  # Cannot be watched, so assume it stays open

    def add_untracked(self, label: str) -> None:
        self._forever.add(label)

    def labels(self) -> set[str]:
        return self._forever | {label for label, alive in self._alive.items() if len(alive)}


def is_storage_channel(target: Any) -> bool:
    name = (target.decode("utf-8", "replace") if isinstance(target, bytes) else str(target)).lower()
    return "storage" in name and "googleapis.com" in name


# gcsfs asks for the layout of every bucket it meets, and does everything else over HTTPS
_HARMLESS_RPCS = ("/GetStorageLayout",)


@functools.lru_cache(maxsize=None)
def _noting_class(cls: type, note: Callable[[], None]) -> type:
    """A subclass of one of gRPC's callables that says when it is used for something that matters."""

    def make(name: str) -> Any:
        orig = getattr(cls, name)

        @functools.wraps(orig)
        def call(self: Any, *args: Any, **kwargs: Any) -> Any:
            method = getattr(self, "_method", "")
            method = method.decode("utf-8", "replace") if isinstance(method, bytes) else str(method)
            if not method.endswith(_HARMLESS_RPCS):
                note()
            return orig(self, *args, **kwargs)

        return call

    names = [n for n in ("__call__", "with_call", "future") if hasattr(cls, n)]
    return type(cls.__name__, (cls,), {"__slots__": (), **{n: make(n) for n in names}})


def patch_grpc(module: Any, note: Callable[[], None]) -> None:
    """Watch the calls on channels to Google's storage service, which the HTTP hooks cannot see.

    An open channel proves nothing: google-cloud-storage and gcsfs open one and then use HTTPS.
    """

    def watch(channel: Any, kind: str) -> None:
        orig = getattr(channel, kind)

        @functools.wraps(orig)
        def new_callable(*args: Any, **kwargs: Any) -> Any:
            made = orig(*args, **kwargs)
            try:
                made.__class__ = _noting_class(type(made), note)
            except TypeError:
                note()  # Its calls cannot be watched
            return made

        setattr(channel, kind, new_callable)

    for name in ("secure_channel", "insecure_channel"):
        orig = getattr(module, name, None)
        if orig is None:
            continue

        def make(orig_fn: Any) -> Any:
            @functools.wraps(orig_fn)
            def open_channel(target: Any, *args: Any, **kwargs: Any) -> Any:
                channel = orig_fn(target, *args, **kwargs)
                if is_storage_channel(target):
                    for kind in ("unary_unary", "unary_stream", "stream_unary", "stream_stream"):
                        watch(channel, kind)
                return channel

            return open_channel

        setattr(module, name, make(orig))


def patch_awscrt_s3(module: Any, note: Callable[[str, Any], None]) -> None:
    """boto3 imports awscrt when it is installed; only its S3 client bypasses the hooks."""
    cls = getattr(module, "S3Client", None)
    if cls is None:
        return
    orig = cls.__init__

    @functools.wraps(orig)
    def init(self: Any, *args: Any, **kwargs: Any) -> None:
        orig(self, *args, **kwargs)
        note(CRT_LABEL, self)

    cls.__init__ = init


def find_open_clients(note: Callable[[str, Any], None]) -> None:
    """Find gRPC and CRT storage clients that were opened before the hooks existed."""
    has_grpc = "google.cloud._storage_v2" in sys.modules
    if not has_grpc and "awscrt.s3" not in sys.modules:
        return
    for obj in gc.get_objects():
        cls = type(obj)
        module = getattr(cls, "__module__", "") or ""
        if not isinstance(module, str):
            continue
        if module == "awscrt.s3" and cls.__name__ == "S3Client":
            note(CRT_LABEL, obj)
        elif module.startswith("google.cloud._storage_v2") and cls.__name__.endswith("Transport"):
            note(GRPC_LABEL, obj)


def _text_env(env: Any) -> dict[str, str] | None:
    if env is None:
        return None
    text = {os.fsdecode(k): os.fsdecode(v) for k, v in dict(env).items()}
    return {k.upper(): v for k, v in text.items()} if IGNORES_CASE else text


def _text_path(path: Any) -> str | None:
    return None if path is None else os.fsdecode(path)


def _with_env_check(launch: processes.Launch, env: Any) -> processes.Launch:
    """Name Python that starts without the hook variables, such as after ``os.environ.clear()``."""
    text_env = _text_env(env)
    if launch.is_python and not processes.env_carries_hooks(text_env):
        return replace(
            launch,
            gaps=(*launch.gaps, "python (hooks switched off)"),
            expect_label="",
            is_python=False,
            maybe=(),
            program="",
            behind=(),
        )
    if not launch.inert and processes.is_proxied() and not processes.env_carries_proxy(text_env):
        return replace(
            launch,
            gaps=(*launch.gaps, "child (clears hook variables)"),
        )
    return launch


def _is_housekeeping() -> bool:
    """True when a library starts the program for itself, and not for the user's code.

    boto3 and google-auth fetch credentials this way, and Poetry asks ``python -I`` about an environment.
    """
    frame = sys._getframe(2)
    for _ in range(40):
        if frame is None:
            return False
        module = str(frame.f_globals.get("__name__"))
        if module in _CREDENTIAL_MODULES:
            return True
        if module.startswith("poetry.utils.env") and frame.f_code.co_name == "run_python_script":
            return True
        frame = frame.f_back  # type: ignore[assignment]
    return False


def _watch_ending(
    owner: Any, name: str, pid_of: Callable[..., int], active: Callable[[], bool], ended: Callable[[int], None]
) -> None:
    """Notice when the program ends one of its children. A pool may do so before Python has started."""
    orig = getattr(owner, name, None)
    if orig is None:
        return

    @functools.wraps(orig)
    def end(*args: Any, **kwargs: Any) -> Any:
        pid = pid_of(*args, **kwargs) if active() else 0
        was_alive = is_running(pid)
        result = orig(*args, **kwargs)
        if was_alive:
            ended(pid)
        return result

    setattr(owner, name, end)


def patch_subprocess(
    module: Any,
    active: Callable[[], bool],
    note: NoteLaunch,
    ended: Callable[[int], None],
    watch: Callable[[Any], None],
) -> None:
    popen = module.Popen
    orig_init = popen.__init__
    names = [p for p in inspect.signature(orig_init).parameters][1:]

    @functools.wraps(orig_init)
    def init(self: Any, *args: Any, **kwargs: Any) -> None:
        if not active() or getattr(_IN_POPEN, "now", False):
            orig_init(self, *args, **kwargs)
            return
        given = {**dict(zip(names, args)), **kwargs}
        changed: dict[str, Any] = {}
        if "args" in given:
            changed["args"] = given["args"] = processes.plain_args(given["args"])
        launch = processes.inspect_popen(
            given.get("args", ()),
            through_shell=bool(given.get("shell")),
            executable=given.get("executable"),
            env=_text_env(given.get("env")),
            cwd=_text_path(given.get("cwd")),
        )
        if launch.gaps and _is_housekeeping():
            launch = processes.Launch()
        if not launch.inert:
            # Python is guarded whatever environment the program chose, also behind `make` or `bash`
            env = CHILD_GUARDS.child_env(given.get("env"))
            if env is not None:
                changed["env"] = given["env"] = env
        for name, value in changed.items():
            position = names.index(name)
            if position < len(args):
                args = (*args[:position], value, *args[position + 1 :])
            else:
                kwargs[name] = value
        with own_program():
            orig_init(self, *args, **kwargs)
        note(_with_env_check(launch, given.get("env")), self.pid)
        if not launch.inert:
            watch(self)

    popen.__init__ = init
    if os.name == "nt":
        for name in ("terminate", "kill"):
            _watch_ending(popen, name, lambda self: self.pid, active, ended)


def patch_multiprocessing(
    module: Any, active: Callable[[], bool], note: NoteLaunch, ended: Callable[[int], None]
) -> None:
    """Workers are started below ``subprocess``: hand them the hooks and wait for them to report."""
    cls = module.BaseProcess
    orig_start = cls.start

    @functools.wraps(orig_start)
    def start(self: Any) -> None:
        if not active():
            orig_start(self)
            return
        with CHILD_GUARDS.hooked_environ():
            orig_start(self)
        note(processes.Launch(expect_label="python worker", is_python=True), self.pid, is_copy=True)

    cls.start = start
    if os.name == "nt":
        for name in ("terminate", "kill"):
            _watch_ending(cls, name, lambda self: self.pid or 0, active, ended)


def workers_already_running() -> bool:
    """True when a worker pool or subinterpreter exists that knows nothing about a guard that starts now."""
    for name in ("multiprocessing", "multiprocess", "billiard"):
        module = sys.modules.get(name)
        if module is not None and f"{name}.process" in sys.modules and module.active_children():
            return True
    for name in ("loky.reusable_executor", "joblib.externals.loky.reusable_executor"):
        executor = getattr(sys.modules.get(name), "_reusable_executor", None)
        if getattr(executor, "_processes", None):
            return True
    interpreters = getattr(sys.modules.get("_interpreters"), "list_all", list)
    return len(interpreters()) > 1


def _start_from_loop(
    call: Callable[..., Any], target: Any, through_shell: bool, args: Any, kwargs: dict[str, Any]
) -> tuple[processes.Launch, Any]:
    """Look at a program that an event loop is about to start, and give it the hooks."""
    launch = processes.inspect_popen(
        target,
        through_shell=through_shell,
        executable=kwargs.get("executable"),
        env=_text_env(kwargs.get("env")),
        cwd=_text_path(kwargs.get("cwd")),
    )
    if launch.gaps and _is_housekeeping():
        launch = processes.Launch()
    if not launch.inert:
        env = CHILD_GUARDS.child_env(kwargs.get("env"))
        if env is not None:
            kwargs["env"] = env
    return (_with_env_check(launch, kwargs.get("env")), call(*args, **kwargs))


def patch_loop_subprocess(
    loop_cls: Any, active: Callable[[], bool], note: NoteLaunch, watch: Callable[[Any], None]
) -> None:
    """uvloop starts programs in C. With asyncio's own loop, the ``subprocess`` hook does the work."""

    def wrap(name: str, through_shell: bool) -> None:
        orig = getattr(loop_cls, name, None)
        if orig is None or getattr(orig, "_buckettrace_hook", False):
            return

        @functools.wraps(orig)
        async def start(self: Any, protocol_factory: Any, *args: Any, **kwargs: Any) -> Any:
            if not active():
                return await orig(self, protocol_factory, *args, **kwargs)
            target = (args[0] if args else kwargs.get("cmd", "")) if through_shell else args
            launch, started = _start_from_loop(
                orig, target, through_shell, (self, protocol_factory, *args), kwargs
            )
            transport, protocol = await started
            note(launch, transport.get_pid())
            if not launch.inert:
                watch(transport)
            return (transport, protocol)

        start._buckettrace_hook = True  # type: ignore[attr-defined]
        setattr(loop_cls, name, start)

    wrap("subprocess_exec", False)
    wrap("subprocess_shell", True)


def patch_asyncio_subprocess(module: Any, active: Callable[[], bool], note: NoteLaunch) -> None:
    """The same for a loop written in C or Rust whose class allows no hooks."""

    def wrap(name: str, through_shell: bool) -> None:
        orig = getattr(module, name)

        @functools.wraps(orig)
        async def create(*args: Any, **kwargs: Any) -> Any:
            loop = type(sys.modules["asyncio.events"].get_running_loop())
            is_native = any(base.__module__.startswith(("uvloop", "winloop", "rloop")) for base in loop.__mro__)
            method = getattr(loop, "subprocess_shell" if through_shell else "subprocess_exec", None)
            if not active() or not is_native or getattr(method, "_buckettrace_hook", False):
                return await orig(*args, **kwargs)
            target = (args[0] if args else kwargs.get("cmd", "")) if through_shell else args
            launch, started = _start_from_loop(orig, target, through_shell, args, kwargs)
            process = await started
            note(launch, process.pid)
            return process

        setattr(module, name, create)
        package = sys.modules.get("asyncio")
        if package is not None and getattr(package, name, None) is orig:
            setattr(package, name, create)

    wrap("create_subprocess_exec", False)
    wrap("create_subprocess_shell", True)


def patch_interpreters(active: Callable[[], bool], note: NoteLaunch) -> None:
    """Subinterpreters (Python 3.14) get hooks only when bootstrap & env vars are intact."""
    module = sys.modules.get("_interpreters")
    orig = getattr(module, "create", None)
    if orig is None or hasattr(orig, "__wrapped__"):
        return

    @functools.wraps(orig)
    def create(*args: Any, **kwargs: Any) -> Any:
        if not active():
            return orig(*args, **kwargs)
        with CHILD_GUARDS.hooked_environ():
            unhooked = processes.BOOTSTRAP_DIR not in sys.path or not processes.env_carries_hooks(None)
            interpreter = orig(*args, **kwargs)
        if unhooked:
            note(processes.Launch(gaps=("subinterpreter",)), None)
        return interpreter

    setattr(module, "create", create)


def patch_os(active: Callable[[], bool], note: NoteLaunch, ended: Callable[[int], None]) -> None:
    """Cover the ways to start and end a program that do not go through ``subprocess``."""

    def program(path: Any, argv: Any, env: Any) -> processes.Launch:
        try:
            words = [os.fsdecode(path), *(os.fsdecode(a) for a in list(argv)[1:])]
        except TypeError:
            return processes.Launch(gaps=("unknown program",))
        return processes.inspect_command(words, env=_text_env(env))

    def wrap(name: str, call: Callable[..., Any]) -> None:
        orig = getattr(os, name, None)
        if orig is None:
            return

        @functools.wraps(orig)
        def guarded(*args: Any, **kwargs: Any) -> Any:
            return call(orig, *args, **kwargs) if active() else orig(*args, **kwargs)

        setattr(os, name, guarded)

    def with_env(launch: processes.Launch, env: Any) -> tuple[processes.Launch, Any]:
        if not launch.inert:
            env = CHILD_GUARDS.child_env(env) or env
        return (_with_env_check(launch, env), env)

    def system(orig: Any, command: Any) -> Any:
        launch = processes.inspect_shell_script(os.fsdecode(command))
        with CHILD_GUARDS.hooked_environ():
            launch = _with_env_check(launch, None)
            result = orig(command)
        note(launch, None)
        return result

    def note_exec(launch: processes.Launch) -> None:
        # It never returns, and the new program keeps our process id
        note(launch, None if launch.maybe else os.getpid(), since=time.time())

    def nothing_to_run(path: Any) -> bool:
        """``os.execvp`` tries every folder on PATH, and programs try one command after another."""
        return not isinstance(path, int) and not os.path.isfile(path)

    def execv(orig: Any, path: Any, argv: Any) -> Any:
        if nothing_to_run(path):
            return orig(path, argv)
        argv_list = list(argv) if not isinstance(argv, (list, tuple)) else argv
        launch, env = with_env(program(path, argv_list, None), None)
        note_exec(launch)
        return orig(path, argv_list) if env is None else orig_execve(path, argv_list, env)

    def execve(orig: Any, path: Any, argv: Any, env: Any) -> Any:
        if nothing_to_run(path):
            return orig(path, argv, env)
        argv_list = list(argv) if not isinstance(argv, (list, tuple)) else argv
        launch, env = with_env(program(path, argv_list, env), env)
        note_exec(launch)
        return orig(path, argv_list, env)

    def posix_spawn(orig: Any, path: Any, argv: Any, env: Any, **kwargs: Any) -> Any:
        if getattr(_IN_POPEN, "now", False):
            return orig(path, argv, env, **kwargs)
        argv_list = list(argv) if not isinstance(argv, (list, tuple)) else argv
        launch, env = with_env(program(path, argv_list, env), env)
        pid = orig(path, argv_list, env, **kwargs)
        note(launch, pid)
        return pid

    if os.name != "nt":  # On POSIX the whole standard library ends processes through these two
        _watch_ending(os, "kill", lambda pid, sig: abs(pid) if sig in _FATAL_SIGNALS else 0, active, ended)
        _watch_ending(os, "killpg", lambda pgid, sig: pgid if sig in _FATAL_SIGNALS else 0, active, ended)
    orig_execve = os.execve
    wrap("system", system)
    wrap("execv", execv)
    wrap("execve", execve)
    wrap("posix_spawn", posix_spawn)
    wrap("posix_spawnp", posix_spawn)
    if os.name == "nt":

        def spawnv(orig: Any, mode: Any, path: Any, argv: Any) -> Any:
            argv_list = list(argv) if not isinstance(argv, (list, tuple)) else argv
            launch = program(path, argv_list, None)
            with CHILD_GUARDS.hooked_environ():
                launch = _with_env_check(launch, None)
                result = orig(mode, path, argv_list)
            note(launch, None)
            return result

        def spawnve(orig: Any, mode: Any, path: Any, argv: Any, env: Any) -> Any:
            argv_list = list(argv) if not isinstance(argv, (list, tuple)) else argv
            launch, env = with_env(program(path, argv_list, env), env)
            result = orig(mode, path, argv_list, env)
            note(launch, None)
            return result

        def startfile(orig: Any, path: Any, *args: Any, **kwargs: Any) -> Any:
            result = orig(path, *args, **kwargs)
            note(processes.Launch(gaps=(os.path.basename(os.fsdecode(path)),)), None)
            return result

        wrap("spawnv", spawnv)
        wrap("spawnve", spawnve)
        wrap("startfile", startfile)
