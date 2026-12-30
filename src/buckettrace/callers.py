"""Find the line of user code behind a storage call, also when a library makes it on another thread."""

from __future__ import annotations

import contextvars
import functools
import inspect
import os
import re
import sys
import sysconfig
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

Caller = tuple[str, int, str]
# A caller whose file name has not been made relative to the current folder yet: (resolved path, name,
# line, function). Most are remembered for work that never touches storage, so formatting can wait.
_Raw = tuple[str, str, int, str]

_PACKAGE_DIR = str(Path(__file__).resolve().parent)

# Packages that make storage calls for others. A line inside them is never the answer to "which of my
# lines did this?". Other installed packages may well be the user's own code.
_LIBRARIES = frozenset(
    {
        "aiobotocore", "aiohttp", "aioitertools", "anyio", "awscrt", "awscli", "awswrangler", "backoff",
        "boto3", "botocore", "click", "cloudpathlib", "concurrent", "dask", "datasets", "deltalake",
        "distributed", "duckdb", "fsspec", "gcsfs", "geopandas", "gevent", "google", "googleapiclient",
        "grpc", "h11", "h2", "httpcore", "httpcore2", "httplib2", "httpx", "httpx2", "huggingface_hub",
        "importlib", "intake",
        "ipykernel", "IPython", "jmespath", "joblib", "loky", "moto", "multiprocess", "numpy", "pandas",
        "pluggy", "polars", "psutil", "pyarrow", "pydantic", "_pytest", "pytest", "ray", "requests",
        "retry", "retrying", "s3fs", "s3path", "s3transfer", "sklearn", "smart_open", "sniffio", "tenacity",
        "torch", "tornado", "tqdm", "traitlets", "typer", "universal_pathlib", "urllib3", "uvloop",
        "wrapt", "xarray", "xdist", "yarl", "zarr",
    }
)  # fmt: skip
_STDLIB_PREFIXES = tuple(
    str(Path(p).resolve()).rstrip(os.sep) + os.sep
    for p in {
        os.path.dirname(os.__file__),
        sysconfig.get_path("stdlib") or "",
        sysconfig.get_path("platstdlib") or "",
    }
    if p
)
_SCRIPT_DIRS = tuple(
    {
        str(Path(p).resolve())
        for p in (sysconfig.get_path("scripts") or "", os.path.dirname(sys.executable or ""))
        if p
    }
)
_LIBRARY_ROOTS = ("/site-packages/", "/dist-packages/")

# What a stack frame tells about who made the call, best answer first
_USER, _INSTALLED, _STUB, _LIBRARY, _INTERNAL = range(5)

# Set where user code hands work to a thread pool or an event loop. The worker's own call stack
# holds only library frames, so this is the only link back to the line that asked for the work.
_ORIGIN: contextvars.ContextVar[_Raw | None] = contextvars.ContextVar(
    "buckettrace_origin", default=None
)


def _library_folder(norm: str) -> str:
    """The path from a known library's folder on, for libraries outside site-packages.

    An installer (`pip install --target`) leaves ``*.dist-info`` folders next to the packages. Without
    them, a package called ``datasets`` or ``google`` is the user's own.
    """
    parts = norm.split("/")
    for idx, part in enumerate(parts[:-1]):
        if part in _LIBRARIES and _is_install_folder("/".join(parts[:idx]) or "/"):
            return "/".join(parts[idx:])
    return ""


@functools.lru_cache(maxsize=1024)
def _is_install_folder(folder: str) -> bool:
    try:
        return any(name.endswith(".dist-info") for name in os.listdir(folder))
    except (OSError, ValueError):
        return False


@functools.lru_cache(maxsize=8192)
def _classify_file_in(filename: str, cwd: str) -> tuple[int, str, str]:
    """Return ``(kind, resolved path, display name)``; cached because every call walks the stack."""
    norm = filename.replace("\\", "/")
    base = os.path.basename(norm)
    try:
        path_obj = Path(filename) if os.path.isabs(filename) or not cwd else Path(cwd) / filename
        resolved = str(path_obj.resolve())
    except (OSError, ValueError):
        resolved = filename
    if resolved.startswith(_PACKAGE_DIR + os.sep):
        return (_INTERNAL, resolved, base)
    if "/ipykernel_" in norm:
        # Jupyter compiles each cell to a temporary file with a meaningless number as name
        return (_USER, "", "<notebook-cell>")
    for root in _LIBRARY_ROOTS:
        if root in norm:
            inside = norm.rsplit(root, 1)[1]
            top = inside.split("/", 1)[0].removesuffix(".py")
            kind = _LIBRARY if top in _LIBRARIES else _INSTALLED
            return (kind, resolved, inside)
    if resolved.startswith(_STDLIB_PREFIXES):
        return (_INTERNAL, resolved, base)
    if os.path.dirname(resolved) in _SCRIPT_DIRS:
        return (_STUB, resolved, base)
    inside = _library_folder(norm)
    if inside:
        return (_LIBRARY, resolved, inside)
    return (_USER, resolved, base)


def _classify_file(filename: str) -> tuple[int, str, str]:
    if os.path.isabs(filename):
        return _classify_file_in(filename, "")
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = ""
    return _classify_file_in(filename, cwd)


@functools.lru_cache(maxsize=8192)
def _display(resolved: str, name: str, cwd: str) -> str:
    """Show files below the current folder with their relative path."""
    try:
        root = str(Path(cwd).resolve())
        if resolved.startswith(root + os.sep):
            return os.path.relpath(resolved, root)
    except (OSError, ValueError):
        pass
    return name


def _format(raw: _Raw) -> Caller:
    resolved, name, line, func = raw
    try:
        return (_display(resolved, name, os.getcwd()) if resolved else name, line, func)
    except OSError:
        return (name, line, func)


# Frames of coroutines and async generators, and of the generators that ``types.coroutine`` makes awaitable
_ASYNC_CODE = inspect.CO_COROUTINE | inspect.CO_ASYNC_GENERATOR | inspect.CO_ITERABLE_COROUTINE
_LOOP_FILE = os.sep + os.path.join("asyncio", "events.py")


def _starts_a_worker(frame: Any) -> bool:
    """True for the ``python -c "from multiprocessing.spawn import ..."`` behind a worker process."""
    if frame.f_back is not None or frame.f_code.co_filename != "<string>":
        return False
    starts = r"from (?:multiprocessing|multiprocess|billiard)\.\w+ import (?:spawn_main|main)\b"
    return any(re.match(starts, arg) for arg in getattr(sys, "orig_argv", ())[1:])


def _walk(frame: Any, *, within_task: bool = False) -> tuple[int, _Raw] | None:
    """Return the most telling frame of a stack, innermost first among equals.

    Below a task lies the event loop, and below that the line that started the loop. That line says
    nothing about the task, so ``within_task`` stops in front of it.
    """
    best: tuple[int, _Raw] | None = None
    in_coroutine = False
    while frame is not None:
        code = frame.f_code
        filename = code.co_filename
        if within_task:
            if (in_coroutine and not code.co_flags & _ASYNC_CODE) or filename.endswith(_LOOP_FILE):
                break
            in_coroutine = bool(code.co_flags & _ASYNC_CODE)
        if filename.startswith("<"):
            # Interactive Jupyter / IPython / `python -c` user code frames
            if filename.startswith("<ipython-input-") or (
                filename in {"<notebook-cell>", "<string>", "<stdin>"} and not _starts_a_worker(frame)
            ):
                return (_USER, ("", filename, frame.f_lineno, code.co_name))
        elif filename:
            kind, resolved, name = _classify_file(filename)
            if kind == _USER:
                return (_USER, (resolved, name, frame.f_lineno, code.co_name))
            if kind != _INTERNAL and (best is None or kind < best[0]):
                shown = f"<library>/{name}" if kind == _LIBRARY else name
                best = (kind, ("", shown, frame.f_lineno, code.co_name))
        frame = frame.f_back
    return best


def _waiting_caller() -> _Raw | None:
    """The user line behind a thread that a C++ library started.

    Such a thread has no Python stack above the callback. It works for a Python thread that waits
    inside the library, and when only one thread runs user code, that is the one.
    """
    known = getattr(threading, "_active", {}).get(threading.get_ident())
    if known is not None and not isinstance(known, threading._DummyThread):  # type: ignore[attr-defined]
        return None
    found: list[_Raw] = []
    for ident, frame in sys._current_frames().items():
        if ident != threading.get_ident():
            best = _walk(frame)
            if best is not None and best[0] == _USER:
                found.append(best[1])
    return found[0] if len(found) == 1 else None


def _responsible(frame: Any) -> _Raw | None:
    """The line of user code that is responsible for work started at ``frame``."""
    best = _walk(frame, within_task=True)
    if best is not None and best[0] == _USER:
        return best[1]
    # Unlike current_thread(), this lookup does not create an entry for a thread of a C++ library
    thread = getattr(threading, "_active", {}).get(threading.get_ident())
    origin = _ORIGIN.get() or getattr(thread, "_buckettrace_origin", None)
    if origin is not None:
        return origin  # type: ignore[no-any-return]
    best = _walk(frame)
    if best is not None and best[0] == _USER:
        return best[1]
    if best is not None and best[0] in {_INSTALLED, _STUB}:
        return best[1]
    return _waiting_caller()


def current_origin() -> Caller | None:
    """The line of user code behind the current call, or None if only libraries are involved."""
    raw = _responsible(sys._getframe(1))
    return _format(raw) if raw is not None else None


def find_user_caller() -> Caller:
    """Return the ``(file, line, function)`` of the user code behind the current call."""
    frame = sys._getframe(1)
    raw = _responsible(frame)
    if raw is None:
        best = _walk(frame)
        raw = best[1] if best is not None else ("", "<unknown>", 0, "")
    return _format(raw)


def _forget_origin(token: contextvars.Token[_Raw | None]) -> None:
    """A coroutine that is dropped with its event loop ends in another context: nothing to undo there."""
    try:
        _ORIGIN.reset(token)
    except ValueError:
        return


def run_with_origin(origin: _Raw, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Any:
    token = _ORIGIN.set(origin)
    try:
        return fn(*args, **kwargs)
    finally:
        _forget_origin(token)


def patch_thread_pool(module: Any, active: Callable[[], bool]) -> None:
    """Remember who submitted work to a ThreadPoolExecutor (boto3 transfers, ``pool.map``)."""
    pool_cls = module.ThreadPoolExecutor
    orig_submit = pool_cls.submit

    @functools.wraps(orig_submit)
    def submit(self: Any, fn: Any, /, *args: Any, **kwargs: Any) -> Any:
        # Interpreter pools pickle the function, so leave their submissions alone
        if active() and type(self).__name__ != "InterpreterPoolExecutor":
            origin = _responsible(sys._getframe(1))
            if origin is not None:
                return orig_submit(self, run_with_origin, origin, fn, *args, **kwargs)
        return orig_submit(self, fn, *args, **kwargs)

    pool_cls.submit = submit


def patch_asyncio_tasks(module: Any, active: Callable[[], bool]) -> None:
    """Remember who sent a coroutine to another thread's loop (fsspec, s3fs, gcsfs)."""
    orig = module.run_coroutine_threadsafe

    @functools.wraps(orig)
    def run_coroutine_threadsafe(coro: Any, loop: Any) -> Any:
        origin = _responsible(sys._getframe(1)) if active() else None
        if origin is None:
            return orig(coro, loop)
        # call_soon_threadsafe copies this thread's context, so the coroutine sees the value
        return run_with_origin(origin, orig, coro, loop)

    module.run_coroutine_threadsafe = run_coroutine_threadsafe
    package = sys.modules.get("asyncio")
    if package is not None and getattr(package, "run_coroutine_threadsafe", None) is orig:
        package.run_coroutine_threadsafe = run_coroutine_threadsafe  # type: ignore[attr-defined]


def patch_to_thread(module: Any, active: Callable[[], bool]) -> None:
    """``asyncio.to_thread(s3.get_object, ...)`` runs in a copy of the context as it is now."""
    orig = module.to_thread

    @functools.wraps(orig)
    async def to_thread(func: Any, /, *args: Any, **kwargs: Any) -> Any:
        origin = _responsible(sys._getframe(0)) if active() else None
        token = _ORIGIN.set(origin or _ORIGIN.get())
        try:
            return await orig(func, *args, **kwargs)
        finally:
            _forget_origin(token)

    module.to_thread = to_thread
    package = sys.modules.get("asyncio")
    if package is not None and getattr(package, "to_thread", None) is orig:
        package.to_thread = to_thread  # type: ignore[attr-defined]


def patch_threads(module: Any, active: Callable[[], bool]) -> None:
    """Remember who started a thread (``Thread(target=s3.get_object)``)."""
    orig = module.Thread.start

    @functools.wraps(orig)
    def start(self: Any) -> None:
        if active():
            self._buckettrace_origin = _responsible(sys._getframe(1))
        orig(self)

    module.Thread.start = start


def patch_event_loop(loop_cls: Any, active: Callable[[], bool]) -> None:
    """Remember who created a task (``asyncio.gather(*(client.head_object(...) ...))``)."""
    if loop_cls is None:
        return
    orig = loop_cls.create_task

    @functools.wraps(orig)
    def create_task(self: Any, coro: Any, **kwargs: Any) -> Any:
        if active() and kwargs.get("context") is None:
            origin = _responsible(sys._getframe(1))
            if origin is not None:
                return run_with_origin(origin, orig, self, coro, **kwargs)
        return orig(self, coro, **kwargs)

    loop_cls.create_task = create_task
