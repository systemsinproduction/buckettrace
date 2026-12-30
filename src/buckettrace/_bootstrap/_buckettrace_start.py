"""Turn on the guards that a parent process handed down. Loaded by ``sitecustomize`` next to it."""

from __future__ import annotations

# Python itself has loaded these three. Import nothing else up here, see ``_ImportLog``.
import builtins
import os
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any

_LOADED_BY_PYTHON = frozenset(sys.modules)
_USERS_OWN = "_user_sitecustomize"
_HERE = os.path.dirname(os.path.abspath(__file__))


class _ImportLog:
    """Who imported what while it is on. Needed when another ``sitecustomize.py`` runs after us.

    Homebrew's one imports ``re`` and with it ``enum``. Then a program's own ``enum.py`` is not used,
    with or without buckettrace, so the standard one must stay.
    """

    def __init__(self) -> None:
        self.imports: dict[str, set[str]] = {}

    def __enter__(self) -> _ImportLog:
        original = self._original = builtins.__import__

        def logged(name: str, globals: Any = None, locals: Any = None, fromlist: Any = (), level: int = 0) -> Any:
            if level == 0:
                self.imports.setdefault((globals or {}).get("__name__", ""), set()).add(name.partition(".")[0])
            return original(name, globals, locals, fromlist, level)

        self._logged = logged
        builtins.__import__ = logged
        return self

    def __exit__(self, *exc: object) -> None:
        if builtins.__import__ is self._logged:
            builtins.__import__ = self._original

    def needed_by(self, module: str) -> set[str]:
        """Everything that ``module`` has loaded, directly or through another module."""
        found: set[str] = set()
        todo = [module]
        while todo:
            for name in self.imports.get(todo.pop(), ()):
                if name not in found:
                    found.add(name)
                    todo.append(name)
        return found


def _give_way_to_local_modules(keep: set[str]) -> None:
    """Let a module of the user's program win over a standard one, as it does without buckettrace.

    A program with its own ``token.py`` gets that file, because Python looks next to the script first.
    The hooks have already imported the standard ``token``, so forget that one again. The hooks keep
    their own reference to it.
    """
    from buckettrace.hooks import forget_module
    from buckettrace.processes import script_folder

    folders = [] if sys.flags.safe_path else [script_folder(sys.orig_argv)]
    for entry in sys.path:
        if entry and os.path.isfile(os.path.join(entry, "os.py")):
            break  # The standard library. What comes before it wins over it.
        folders.append(entry)
    early = [name for name in sys.modules if name not in _LOADED_BY_PYTHON]
    standard = ({name.partition(".")[0] for name in early} & sys.stdlib_module_names) - keep
    local: set[str] = set()
    for folder in folders:
        if folder is not None and folder != _HERE:
            try:
                names = set(os.listdir(folder or "."))
            except OSError:
                continue
            local.update(m for m in standard if f"{m}.py" in names)
            # A folder without __init__.py does not win over the standard module
            packages = standard & names
            local.update(m for m in packages if os.path.isfile(os.path.join(folder, m, "__init__.py")))
    for name in early:
        if name.partition(".")[0] in local:
            del sys.modules[name]
            forget_module(name)


def _users_own_sitecustomize() -> str:
    """The ``sitecustomize.py`` that ours hides, if there is one further down the path."""
    for entry in list(sys.path):
        candidate = os.path.join(entry, "sitecustomize.py")
        if entry and os.path.realpath(entry) != os.path.realpath(_HERE) and os.path.isfile(candidate):
            return candidate
    return ""


def _run(path: str) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location(_USERS_OWN, path)
    if spec and spec.loader:
        mod = importlib.util.module_from_spec(spec)
        sys.modules[_USERS_OWN] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop(_USERS_OWN, None)
            raise


def _start_guards(cfg_path: str, trace_dir: str) -> None:
    """Load buckettrace from BUCKETTRACE_PKG_PARENT first; fail closed if that path is invalid."""
    pkg_parent = os.environ.get("BUCKETTRACE_PKG_PARENT", "").strip()
    if pkg_parent:
        if not os.path.isfile(os.path.join(pkg_parent, "buckettrace", "__init__.py")):
            raise RuntimeError(
                f"BUCKETTRACE_PKG_PARENT does not contain a valid buckettrace package: {pkg_parent!r}"
            )
        sys.path.insert(0, pkg_parent)
    try:
        import atexit

        from buckettrace.children import parse_layers
        from buckettrace.hooks import finish_inherited_guards, start_inherited_guards

        start_inherited_guards(parse_layers(cfg_path, trace_dir), command=list(sys.argv))
        atexit.register(finish_inherited_guards)
    finally:
        if pkg_parent and pkg_parent in sys.path:
            sys.path.remove(pkg_parent)


def _is_resource_tracker() -> bool:
    """True for multiprocessing's helper that cleans up semaphores and shared memory after the program."""
    head, _, end = sys.orig_argv[-1].partition(".resource_tracker import main;main(")
    known = head in {"from multiprocessing", "from multiprocess"} and end[-1:] == ")" and end[:-1].isdigit()
    return known and sys.argv == ["-c"]


def _start(fail: Callable[[str], None]) -> bool:
    """Start the guards; False when there are none."""
    cfg_path = os.environ.get("BUCKETTRACE_CONFIG", "").strip()
    trace_dir = os.environ.get("BUCKETTRACE_TRACE_DIR", "").strip()
    if not cfg_path and not trace_dir:
        return False
    if _is_resource_tracker():
        return False  # It outlives the run it belongs to

    # Fail closed if buckettrace bootstrap variables are set but malformed/unreadable
    if not cfg_path or not trace_dir:
        fail("incomplete bootstrap environment (BUCKETTRACE_CONFIG / BUCKETTRACE_TRACE_DIR)")
    try:
        os.stat(cfg_path)
    except FileNotFoundError:
        if os.environ.get("BUCKETTRACE_SCOPE") == "guard":
            return False  # The guard() block that set this variable has ended
        fail(
            f"policy config file missing: {cfg_path}. The `buckettrace run` that guarded this process has "
            "ended; remove BUCKETTRACE_CONFIG and BUCKETTRACE_TRACE_DIR from its environment to go on"
        )
    except OSError as exc:
        fail(f"cannot read the policy config: {exc}")
    try:
        _start_guards(cfg_path, trace_dir)
    except Exception as exc:
        fail(f"failed to initialize fail-closed guard: {exc}")
    return True


def start(fail: Callable[[str], None]) -> None:
    own = _users_own_sitecustomize()
    if not own:
        if _start(fail):
            _give_way_to_local_modules(set())
        return
    with _ImportLog() as log:
        guarded = _start(fail)  # First, so that the user's own file is guarded too
        _run(own)
    if guarded:
        _give_way_to_local_modules(log.needed_by(_USERS_OWN))
