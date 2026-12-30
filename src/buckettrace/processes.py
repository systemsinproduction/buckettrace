"""Work out what a launched command is: hooked Python, a harmless tool, or a program nobody can see into."""

from __future__ import annotations

import functools
import os
import re
import shlex
import sys
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar, cast

from buckettrace import shell, tools

_POSIX_SHELLS = frozenset({"ash", "bash", "dash", "ksh", "mksh", "sh", "zsh"})
_WINDOWS_SHELLS = frozenset({"cmd", "powershell", "pwsh"})
# Replacing one of these takes the hooks out of a Python that starts below
_HOOK_VARS = frozenset(
    {"PYTHONPATH", "BUCKETTRACE_CONFIG", "BUCKETTRACE_TRACE_DIR", "BUCKETTRACE_PKG_PARENT", "BUCKETTRACE_SCOPE"}
)
# And one of these takes a client off the proxy, when there is one
_PROXY_VARS = frozenset(
    {
        "AWS_ENDPOINT_URL",
        "AWS_ENDPOINT_URL_S3",
        "BUCKETTRACE_PROXY_URL",
        "BUCKETTRACE_TRACE_NONCE",
        "STORAGE_EMULATOR_HOST",
    }
)
PROXY_ENV_VARS = tuple(sorted(_PROXY_VARS))
# They name a file that a shell reads before its script. ``ENV`` is no such name here: only a shell that
# somebody types into reads it, and many programs have a variable of that name.
_SHELL_STARTUP_VARS = frozenset({"BASH_ENV", "ZDOTDIR"})
_PYTHON_RE = re.compile(r"(?:python|pypy)w?(?:\d[\d.]*)?[td]*(?:-intel64|-dbg)?|pyw?")
_PYTHON_LONG_VAL_FLAGS = frozenset({"--check-hash-based-pycs"})
_PYTHON_INFO_FLAGS = frozenset({"-V", "-VV", "--version", "-h", "--help", "-?", "--help-all", "--help-env"})
_VERSION_FLAGS = frozenset({"--version", "-version", "-V", "--help"})
_ENV_MANAGERS = frozenset({"uv", "poetry", "pipenv", "conda"})
_MANAGER_OPTIONS_WITH_VALUE = frozenset(
    {
        # conda and poetry
        "-n", "--name", "--prefix", "--cwd",
        # uv
        "-C", "-P", "-b", "-c", "-f", "-i", "-p", "-w", "--allow-insecure-host", "--build-constraint",
        "--cache-dir", "--color", "--config-file", "--config-setting", "--config-settings-package",
        "--constraints", "--default-index", "--directory", "--env-file", "--exclude-newer",
        "--exclude-newer-package", "--extra", "--extra-index-url", "--find-links", "--fork-strategy",
        "--group", "--index", "--index-strategy", "--index-url", "--keyring-provider", "--link-mode",
        "--no-binary-package", "--no-build-isolation-package", "--no-build-package", "--no-extra",
        "--no-group", "--no-sources-package", "--only-group", "--overrides", "--package", "--prerelease",
        "--project", "--python", "--python-downloads", "--python-platform", "--python-preference",
        "--refresh-package", "--reinstall-package", "--resolution", "--upgrade-package", "--with",
        "--with-editable", "--with-requirements",
    }
)  # fmt: skip
_SYSTEM_FOLDERS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/nix/store/")
# Installed programs live here. A script in them may still be the user's own, a compiled program hardly is.
_INSTALL_ROOTS = ("/usr/", "/opt/", "/snap/", "/Applications/", "/Library/", "/System/")
_SHELL_BUILTINS = frozenset(
    {
        ":", "((", "[", "[[", "break", "cd", "continue", "declare", "dirs", "disown", "echo", "exit", "false",
        "getopts", "hash", "jobs", "kill", "let", "local", "popd", "printf", "pushd", "pwd", "read",
        "readonly", "rem", "return", "set", "shift", "shopt", "test", "times", "true", "type", "typeset",
        "ulimit", "umask", "unalias", "wait",
    }
)  # fmt: skip
# Parts of the shell that can run something else
_SHELL_STARTERS = frozenset(
    {".", "alias", "declare", "eval", "exec", "export", "mapfile", "readarray", "source", "trap", "typeset", "unset"}
)
HOOK_ENV_VARS = (
    "BUCKETTRACE_CONFIG",
    "BUCKETTRACE_TRACE_DIR",
    "BUCKETTRACE_PKG_PARENT",
    "BUCKETTRACE_SCOPE",
)
BOOTSTRAP_DIR = str((Path(__file__).resolve().parent / "_bootstrap").resolve())

NOT_SEEN_YET = "(left in the background, has not started yet)"
_SWITCHED_OFF = "python (hooks switched off)"
_CLEARS = "(clears hook variables)"
_CHANGES = "shell script (changes hook variables)"
# Stands for the text that ``xargs -I{}`` puts into a command
_FROM_INPUT = "$LINE_FOR_XARGS"


@dataclass(frozen=True)
class Launch:
    """What a started command means for coverage."""

    gaps: tuple[str, ...] = ()  # Names of programs whose storage calls cannot be seen
    expect_label: str = ""  # Set when the process should report in as hooked Python
    maybe: tuple[str, ...] = ()  # Programs only the process itself can tell about, such as shims
    is_python: bool = False  # A Python command that can take the hooks through its environment
    direct: bool = False  # Started without a wrapper, so its parent is the process that asked for it
    program: str = ""  # What the expected Python runs, for a start that gives no process id
    may_not_run: bool = False  # Behind ``xargs`` without input, or ``flock`` without the lock
    # Python that a shell leaves behind in the background, and whether the shell surely gets there
    behind: tuple[tuple[str, bool], ...] = ()

    @property
    def inert(self) -> bool:
        return not self.gaps and not self.expect_label and not self.is_python and not self.maybe


_INERT = Launch()
# Stands in an environment whose variables nobody can know, as after `export $(cat .env)`. Any Python that
# gets it has to report in under its name, because its hooks may be gone.
_UNKNOWN_VARIABLES = "?"
_Look = TypeVar("_Look", bound=Callable[..., Launch])


def _program_name(token: str) -> str:
    """``C:\\venv\\Scripts\\uv.exe`` and ``/usr/bin/uv`` -> ``uv``."""
    name = re.split(r"[\\/]", token.strip())[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _is_python_exe(token: str) -> bool:
    return _PYTHON_RE.fullmatch(_program_name(token)) is not None


def _active_proxy_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """The variables that lead clients to buckettrace's proxy; empty when there is none."""
    from buckettrace.children import CHILD_GUARDS

    pinned = CHILD_GUARDS.proxy_env()
    if pinned.get("BUCKETTRACE_PROXY_URL"):
        return pinned
    for src in (env, os.environ):
        if src and src.get("BUCKETTRACE_PROXY_URL"):
            return {k: src[k] for k in _PROXY_VARS if k in src}
    return {}


def is_proxied(env: Mapping[str, str] | None = None) -> bool:
    return bool(_active_proxy_env(env))


def env_carries_proxy(env: Mapping[str, str] | None) -> bool:
    """True when a client started with ``env`` still goes through the proxy, or when there is none."""
    expected = _active_proxy_env(env)
    src: Mapping[str, str] = os.environ if env is None else env
    return all(src.get(name) == value for name, value in expected.items() if value)


def _as_if_set(value: str, name: str) -> str:
    """Fill in ``${NAME:-x}`` and ``${NAME:+x}`` for a variable that has a value, as those of the hooks do."""
    value = re.sub(rf"%{name}%|\$env:{name}\b", lambda _: f"${name}", value, flags=re.IGNORECASE)
    value = re.sub(r"\$\{(\w+)\}", r"$\1", value)
    for _ in range(4):  # From the inside out, as deep as anybody writes them
        value = re.sub(rf"\$\{{{name}:?[-=?][^{{}}]*\}}", lambda _: f"${name}", value)
        value = re.sub(rf"\$\{{{name}:?\+([^{{}}]*)\}}", r"\1", value)
    return value


def _takes_hooks_away(assignment: str, *, proxied: bool) -> bool:
    """True when a variable of the hooks loses its value: ``PYTHONPATH=src``, but not ``src:$PYTHONPATH``.

    A name without ``=`` stands for a variable that is unset or no longer exported.
    """
    target, has_value, value = assignment.partition("=")
    found = re.fullmatch(r"(\w+)(\[.*\])?(\+?)", target, re.DOTALL)
    if found is None or (found[1] not in _HOOK_VARS and not (proxied and found[1] in _PROXY_VARS)):
        return False
    name, index, appends = found.groups()
    if not has_value or index:
        return True  # `PYTHONPATH[0]=x` replaces the value of the variable
    value = _as_if_set(value, name)
    if name != "PYTHONPATH":
        return value != "" if appends else value != f"${name}"
    if appends:
        return not value.startswith((":", ";")) and value != ""  # It would change the last folder
    return "$PYTHONPATH" not in re.split(r"[:;]", value)


@dataclass
class _Unwrapped:
    command: list[str]
    clears: bool = False  # Replaced or cleared the variables that carry the hooks
    managed: bool = False  # Started by ``uv run`` and the like, which choose the Python
    unknown_variables: bool = False  # ``env $(cat .env) python job.py``
    from_input: bool = False  # ``xargs nice``: the program is in the input
    may_not_run: bool = False
    startup_script: bool = False  # ``env BASH_ENV=file`` makes a shell read that file first
    path: str | None = None  # Where ``env PATH=...`` or ``env -P ...`` looks for the program


def _split_string_of_env(words: Sequence[str], idx: int) -> list[str] | None:
    """Put the words of ``env -S 'NAME=x python job.py'`` in place of the option at ``idx``."""
    found = re.fullmatch(r"--split-string(?:=(.*))?|-[^-S]*S(.*)", words[idx], re.DOTALL)
    if found is None:
        return None
    text = found[1] or found[2]
    rest = words[idx + 1 :] if text else words[idx + 2 :]
    # They may hold options of ``env`` as well, so they are read once more
    return ["env", *shlex.split(text or "".join(words[idx + 1 : idx + 2])), *rest]


def _unwrap(cmd: Sequence[str], env: Mapping[str, str] | None, cwd: str | None) -> _Unwrapped:
    """Strip command wrappers (env, uv run, poetry run, nice, timeout, xargs)."""
    proxied = is_proxied(env)
    managed = unknown = from_input = may_not_run = startup_script = False
    path: str | None = None

    def clears(assignment_or_name: str) -> bool:
        return _takes_hooks_away(assignment_or_name, proxied=proxied)

    def look_in(folders: str) -> str:
        known = os.environ if env is None else env
        return os.pathsep.join(_expand(folder, known) for folder in folders.split(os.pathsep))

    cur = list(cmd)
    while cur:
        exe = _program_name(cur[0])
        if exe == "env":
            idx = 1
            while idx < len(cur):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in {"-", "--ignore-environment"} or (
                    tok.startswith("--ignore-e") or re.match(r"-[^-]*i", tok) is not None
                ):
                    return _Unwrapped([], clears=True)
                if tok in {"-u", "--unset"}:
                    if idx + 1 < len(cur) and clears(cur[idx + 1]):
                        return _Unwrapped([], clears=True)
                    idx += 2
                    continue
                if tok.startswith("-u") and len(tok) > 2:
                    if clears(tok[2:]):
                        return _Unwrapped([], clears=True)
                    idx += 1
                    continue
                if tok.startswith("--unset="):
                    if clears(tok.split("=", 1)[1]):
                        return _Unwrapped([], clears=True)
                    idx += 1
                    continue
                if tok.startswith("-P"):  # Of BSD and macOS
                    path = look_in(tok[2:] or "".join(cur[idx + 1 : idx + 2]))
                    idx += 1 if tok[2:] else 2
                    continue
                if tok in {"-C", "--chdir", "-a", "--argv0"}:
                    idx += 2
                    continue
                if tok.startswith(("-C", "--chdir=")):
                    idx += 1
                    continue
                if tok.startswith("-"):
                    try:
                        split = _split_string_of_env(cur, idx)
                    except ValueError:
                        return _Unwrapped([], clears=True)
                    if split is not None:
                        cur, idx = split, 0
                    idx += 1
                    continue
                if tok == "$(...)" and idx + 1 < len(cur):
                    unknown = True
                    idx += 1
                    continue
                if "=" in tok and not tok.startswith("="):
                    if clears(tok):
                        return _Unwrapped([], clears=True)
                    name, _, value = tok.partition("=")
                    if name == "PATH":
                        path = look_in(value)
                    startup_script = startup_script or (name in _SHELL_STARTUP_VARS and value != "")
                    idx += 1
                    continue
                break
            cur = cur[idx:]
            continue
        if exe in _ENV_MANAGERS and "run" in cur[1:4]:
            managed = True
            # Skip the wrapper's own options until the inner command
            run_pos = cur.index("run", 1, 4)
            idx = run_pos + 1
            while idx < len(cur):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok.startswith("-"):
                    if tok in _MANAGER_OPTIONS_WITH_VALUE:
                        idx += 2
                    else:
                        idx += 1
                    continue
                break
            cur = cur[idx:]
            continue
        if exe not in tools.WRAPPERS:
            break  # The usual case; looking for the file is what takes time
        found = _find_program(cur[0], _with_path(env, path), cwd)
        if _is_the_real_tool(cur[0], found, cwd, own_path=path is not None):
            args = cur[1:]
            if any(clears(name) for name in tools.taken_from_environment(exe, args)):
                return _Unwrapped([], clears=True)
            cur = tools.command_behind(exe, args)
            may_not_run = may_not_run or exe in {"flock", "xargs"}
            if exe == "xargs" and cur:
                from_input = True
                line = tools.placeholder_of_xargs(args)
                cur = [w.replace(line, _FROM_INPUT) for w in cur] if line else cur
            continue
        break
    return _Unwrapped(
        cur,
        managed=managed,
        unknown_variables=unknown,
        from_input=from_input and (not cur or _FROM_INPUT in cur[0]),
        may_not_run=may_not_run,
        startup_script=startup_script,
        path=path,
    )


def _with_path(env: Mapping[str, str] | None, path: str | None) -> Mapping[str, str] | None:
    return env if path is None else {**(os.environ if env is None else env), "PATH": path}


def _isolation_flag(cmd: Sequence[str]) -> str:
    """The first of Python's ``-I``, ``-E``, and ``-S`` in front of the script, or ``""``."""
    is_py_launcher = _program_name(cmd[0]) in {"py", "pyw"}
    idx = 1
    while idx < len(cmd):
        tok = cmd[idx]
        if tok == "--" or not tok.startswith("-") or tok == "-":
            break
        if is_py_launcher and (
            tok.startswith("-V:")
            or tok == "-V"
            or re.fullmatch(r"-[23](?:\.\d+)?(?:-\d+)?(?:-arm64)?", tok, re.IGNORECASE) is not None
        ):
            idx += 2 if tok == "-V" else 1
            continue
        if tok.startswith("--"):
            idx += 2 if tok in _PYTHON_LONG_VAL_FLAGS else 1
            continue
        for pos, flag in enumerate(tok[1:], start=2):
            if flag in "IES":
                return flag
            if flag in "cm":
                return ""
            if flag in "WX":
                idx += 0 if tok[pos:] else 1  # The value is the next word
                break
        idx += 1
    return ""


def _shell_call(args: Sequence[str], *, windows: bool) -> tuple[str | None, bool, bool]:
    """Return the script behind ``-c``, whether the shell reads a profile first, and whether it has ``-e``.

    The script is None for a script file and for a shell that reads its commands from the input.
    """
    if windows:
        for idx, tok in enumerate(args):
            if tok.lower() in {"/c", "/k", "-command", "-c"}:
                return (" ".join(args[idx + 1 :]), False, False)
            if not tok.startswith(("/", "-")) or tok.lower() in {"-file", "-f"}:
                break
        return (None, False, False)
    has_script = reads_profile = stops = False
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in {"--rcfile", "--init-file"}:
            reads_profile = True
            idx += 2
            continue
        if tok == "--login":
            reads_profile = True
        elif tok in {"--", "-"} or not tok.startswith(("-", "+")):
            idx += tok in {"--", "-"}
            break  # The first word that is no option is the script, or the file with it
        elif not tok.startswith("--"):
            has_script = has_script or "c" in tok
            reads_profile = reads_profile or bool(set(tok) & {"l", "i"})
            stops = stops or (tok.startswith("-") and "e" in tok)
            if set(tok) & {"o", "O"}:  # `-o pipefail`
                idx += 1
                stops = stops or args[idx : idx + 1] == ["errexit"]
        idx += 1
    return (args[idx] if has_script and idx < len(args) else None, reads_profile, stops)


def env_carries_hooks(env: Mapping[str, str] | None) -> bool:
    """True when a Python started with ``env`` will load the buckettrace bootstrap."""
    src: Mapping[str, str] = os.environ if env is None else env
    if not src.get("BUCKETTRACE_CONFIG") or not src.get("BUCKETTRACE_TRACE_DIR"):
        return False
    if os.environ.get("BUCKETTRACE_PKG_PARENT") and not src.get("BUCKETTRACE_PKG_PARENT"):
        return False
    if os.environ.get("BUCKETTRACE_SCOPE") == "run" and src.get("BUCKETTRACE_SCOPE") == "guard":
        return False
    return BOOTSTRAP_DIR in (src.get("PYTHONPATH") or "").split(os.pathsep)


def _which(name: str, path: str | None) -> str | None:
    import shutil

    return shutil.which(name, path=path)


def _launcher_interpreter(path: str) -> str:
    """Tell whether a Windows ``.exe`` is a stub that pip or uv made for a Python console script.

    Both append the script, or the path of its interpreter, to a small generic program.
    """
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - 16384))
            tail = fh.read().lower()
    except OSError:
        return ""
    return "python" if b"__main__.py" in tail or b"python.exe" in tail or b"pythonw.exe" in tail else ""


def _find_program(token: str, env: Mapping[str, str] | None, cwd: str | None) -> str:
    """The file a command name stands for, or ``""``. A child looks for it from its own folder."""
    src: Mapping[str, str] = os.environ if env is None else env
    if not os.path.dirname(token):
        return _which(token, src.get("PATH")) or ""
    path = os.path.join(cwd, token) if cwd else token
    return path if os.path.isfile(path) else (_which(path, None) or "")


def _file_head(path: str, size: int = 512) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(size)
    except OSError:
        return b""


def _wraps_the_system_tool(path: str, name: str) -> bool:
    """True for a script that hands over to ``/bin/<name>``, as sandboxes and build caches install them."""
    code = [line for line in _file_head(path, 65536).splitlines() if not line.lstrip().startswith(b"#")]
    call = re.compile(rb"(?:^|[\s;|&(=])[\"']?/(?:usr/)?s?bin/" + re.escape(name.encode()) + rb"(?![\w./-])")
    return any(call.search(line) for line in code)


def _is_the_real_tool(token: str, found: str, cwd: str | None, *, own_path: bool = False) -> bool:
    """False when a project's own program carries the name of a harmless tool, such as ``./bin/sync``.

    ``own_path`` says that the command brings its own PATH, as ``env PATH=/tmp/x ls`` does.
    """
    name = _program_name(token)
    explicit = bool(os.path.dirname(token))
    if not found and (explicit or own_path):
        return token.startswith(_SYSTEM_FOLDERS)  # `./install` in a folder that was not read right
    if not found or not (explicit or own_path or tools.is_usual_script_name(name)):
        return True  # Not found: nothing runs, or the shell has its own version
    path = os.path.abspath(found)
    if path.startswith(_SYSTEM_FOLDERS) or "shims" in Path(path).parts:
        return True
    if os.name == "nt":
        roots = [os.environ.get(var, "") for var in ("SystemRoot", "ProgramFiles")]
        if any(root and path.lower().startswith(root.lower() + os.sep) for root in roots):
            return True
    if _file_head(path, 2) == b"#!":
        return _wraps_the_system_tool(path, name)
    try:
        folders = {os.path.abspath(cwd or "."), os.getcwd()}
    except OSError:
        folders = set()
    if any(f != os.path.dirname(f) and path.startswith(f + os.sep) for f in folders):
        return False
    installed = (*_INSTALL_ROOTS, sys.prefix + os.sep, sys.base_prefix + os.sep)
    return os.name == "nt" or not (explicit or own_path) or path.startswith(installed)


def _script_interpreter(found: str) -> str:
    """Return the interpreter line of a script, or ``""`` for binaries and files that do not exist."""
    head = _file_head(found) if found else b""
    if head.startswith(b"MZ"):
        return _launcher_interpreter(found)
    if not head.startswith(b"#!"):
        return ""
    lines = head.decode("utf-8", errors="replace").splitlines()
    first = lines[0][2:].strip()
    # pip writes "#!/bin/sh" plus an exec line when the interpreter path is too long for a shebang
    if first.endswith("/sh") and len(lines) > 1 and "exec" in lines[1] and "python" in lines[1]:
        return lines[1].replace("'" * 3, "").replace("exec'", "exec", 1)
    return first


def python_program(argv: Sequence[str]) -> str:
    """Name what a Python command line runs: script, module, or ``-c`` plus the start of its code."""
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok.startswith("--"):
            idx += 2 if tok in _PYTHON_LONG_VAL_FLAGS else 1
            continue
        if not tok.startswith("-") or tok == "-":
            return _program_name(tok)
        for pos, flag in enumerate(tok[1:], start=2):
            value = tok[pos:] or (argv[idx + 1] if idx + 1 < len(argv) else "")
            if flag == "m":
                return value.lower().removesuffix(".__main__")
            if flag == "c":
                return f"-c {value[:500].lower()}"
            if flag in "WX":
                idx += 0 if tok[pos:] else 1
                break
        idx += 1
    return ""


def script_folder(argv: Sequence[str]) -> str | None:
    """The folder that Python puts first on ``sys.path`` for this command line; None when it adds none."""
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if not tok.startswith("-") or tok == "-":
            return os.path.realpath(tok if os.path.isdir(tok) else os.path.dirname(tok) or ".")
        if tok == "--":
            idx += 1
            continue
        if tok.startswith("--"):
            if tok in _PYTHON_LONG_VAL_FLAGS:
                idx += 1
            idx += 1
            continue
        for pos, flag in enumerate(tok[1:], start=2):
            if flag == "P":
                return None
            if flag in "cm":
                return ""
            if flag in "WX":
                if not tok[pos:]:
                    idx += 1
                break
        idx += 1
    return ""


def _expand(value: str, env: Mapping[str, str]) -> str:
    """Fill in ``$NAME``, ``${NAME}``, and a leading ``~`` as far as they are known."""
    full = re.sub(r"\$\{?(\w+)\}?", lambda m: env.get(m[1], m[0]), value)
    return env.get("HOME", "~") + full[1:] if re.match(r"~(?=/|$)", full) else full


class _ShellState:
    """The parts of a shell's state that decide which file a command name stands for."""

    def __init__(self, env: Mapping[str, str] | None, cwd: str | None) -> None:
        self.env: dict[str, str] = dict(os.environ if env is None else env)
        self.cwd = cwd
        self.goes_on = True  # False once a `cd` or `mkdir` may fail, and with it all that depends on it
        self._folders: list[str | None] = []  # Of `pushd`
        self._before = cwd  # Where `cd -` leads
        self._made: set[str] = set()

    def assign(self, words: Sequence[str]) -> None:
        for word in words:
            name, eq, value = word.partition("=")
            if name == "PATH" and eq:
                parts = [_expand(p, self.env) for p in value.split(os.pathsep)]
                self.env["PATH"] = os.pathsep.join(os.path.join(self.cwd or "", p) for p in parts)

    def change_folder(self, name: str, words: Sequence[str]) -> None:
        target = next((w for w in words if not w.startswith("-")), "" if name != "cd" else "~")
        before = self.cwd
        if name == "pushd" and target:
            self._folders.append(self.cwd)
        if list(words[:1]) == ["-"]:
            self.cwd = self._before
        elif name == "popd" and self._folders:
            self.cwd = self._folders.pop()
        elif target:
            self.cwd = self._path(target)
        self._before = before
        self.goes_on = self.goes_on and (os.path.isdir(self.cwd or ".") or self.cwd in self._made)

    def make_folder(self, words: Sequence[str]) -> None:
        if not any(re.fullmatch(r"-[a-z]*p[a-z]*|--parents", w) for w in words):
            self.goes_on = False
        self._made.update(self._path(w) for w in words)

    def _path(self, name: str) -> str:
        return os.path.normpath(os.path.join(self.cwd or "", _expand(name, self.env)))


def _is_activation(cmd: Sequence[str]) -> bool:
    """``source venv/bin/activate`` and ``conda activate env`` only change the shell's variables."""
    if cmd[0] in {"source", ".", "call"}:
        return len(cmd) >= 2 and shell.is_activation_script(cmd[1])
    return cmd[0] in {"conda", "mamba", "micromamba"} and list(cmd[1:2]) in (["activate"], ["deactivate"])


def _never_fails(look: _Look) -> _Look:
    """An error in here must become a gap in the report, and not an error in the user's program."""

    @functools.wraps(look)
    def inspect(*args: Any, **kwargs: Any) -> Launch:
        try:
            return look(*args, **kwargs)
        except Exception:
            return Launch(gaps=("unknown program",))

    return cast(_Look, inspect)


def _combine(launches: Sequence[Launch]) -> Launch:
    """What several commands mean together, none of which surely runs."""
    return Launch(
        gaps=tuple(dict.fromkeys(g for one in launches for g in one.gaps)),
        is_python=any(one.is_python for one in launches),
        maybe=tuple(m for one in launches for m in one.maybe),
        behind=tuple((name, False) for one in launches for name, _ in one.behind),
    )


def _sums_run_commands(script: str, commands: Sequence[shell.Command]) -> bool:
    """True for ``a='x[$(date)]'; echo $((a))``: a sum in bash runs what the text of a variable names."""
    if not re.search(r"\(\(|\blet\s|\b(?:declare|typeset|local)\s+-[A-Za-z]*i", script):
        return False
    texts = [w.text.partition("=")[2] for c in commands for w in c.words if w.assigns]
    # The reader shows a command that runs right there as `$(...)`. Any other one is text so far.
    as_text = any(re.search(r"\$\((?!\.\.\.\)|\()|`", text) for text in texts)
    return as_text and any("[" in text for text in texts)


@_never_fails
def inspect_shell_script(
    script: str,
    *,
    env: Mapping[str, str] | None = None,
    windows: bool | None = None,
    cwd: str | None = None,
    reads_profile: bool = False,
    stops_at_errors: bool = False,
    only_bash: bool = False,
    functions: Collection[str] = (),
    sure_functions: Collection[str] = (),
) -> Launch:
    """Classify every program named in a ``sh -c`` script; anything unreadable counts as unseen.

    A shell that reads a profile may end up with another PYTHONPATH, so each Python has to report in.
    ``functions`` are those the script finds, as the handler of a ``trap`` does.
    """
    for_windows = os.name == "nt" if windows is None else windows
    try:
        if for_windows:
            parsed = shell.read_windows_script(script)
        else:
            parsed = shell.read_script(script, only_bash=only_bash, stops_at_errors=stops_at_errors)
    except shell.Unreadable:
        return Launch(gaps=("shell script",))
    state = _ShellState(env, cwd)
    proxied = is_proxied(env)
    exported = {key[10:-2] for key in state.env if key.startswith("BASH_FUNC_")}  # Set by `export -f name`
    all_functions = {*functions, *parsed.functions, *exported}
    gaps: list[str] = []
    maybe: list[str] = []
    behind: list[tuple[str, bool]] = []
    is_python = False
    expect = program = ""
    path_before: str | None = None
    if not for_windows and _sums_run_commands(script, parsed.commands):
        gaps.append("shell script")

    def changes_hooks(words: Sequence[str], *, removes: bool = False) -> bool:
        return any(_takes_hooks_away(w, proxied=proxied) for w in words if removes or "=" in w)

    def has_flag(cmd: Sequence[str], sign: str, letter: str) -> bool:
        return any(re.fullmatch(rf"\{sign}[A-Za-z]*{letter}[A-Za-z]*", t) for t in cmd[1:])

    def sets_startup_file(words: Sequence[str]) -> bool:
        return any(w.partition("=")[0] in _SHELL_STARTUP_VARS and w.partition("=")[2] for w in words)

    def exists(name: str) -> bool:
        return bool(_find_program(name, state.env, state.cwd))

    for command in parsed.commands:
        if path_before is not None:
            state.env["PATH"], path_before = path_before, None
        words = list(command.words)
        count = 0
        while count < len(words) and words[count].assigns:
            count += 1
        assignments = [w.text for w in words[:count]]
        if count < len(words) and any(a.startswith("PATH=") for a in assignments):
            path_before = state.env.get("PATH", "")  # `PATH=/bin ls` is for this command alone
        state.assign(assignments)
        replaced = changes_hooks(assignments)
        if any(a.startswith("PS4=") and re.search(r"\$\(|`", a.replace("$(...)", "")) for a in assignments):
            gaps.append("shell script")  # `set -x` runs it for every line
        if sets_startup_file(assignments):
            gaps.append("shell script")
        words = words[count:]
        skips_functions = False
        while len(words) > 1 and words[0].text in {"command", "builtin"}:
            skips_functions = True
            words = words[1:]
            while words and words[0].text in {"-p", "--"}:
                words = words[1:]
        if skips_functions and words and words[0].text in {"-v", "-V", "-pv", "-pV"}:
            continue
        if not words:
            if replaced:
                gaps.append(_CHANGES)
            continue
        cmd = [w.text for w in words]
        name = cmd[0]
        if name in all_functions and not skips_functions:
            sure = name in command.functions or name in sure_functions
            if sure or not exists(name):
                continue  # What the function does is part of the script
        if words[0].dynamic:
            if command.in_a_sum:
                continue  # `(($i + 1))` as a shell without sums reads it
        elif command.doubtful and not (name in _SHELL_STARTERS or exists(name)):
            continue  # `((i++))` in the same way: there is no program called "i++"
        if words[0].dynamic or name in {"eval", "mapfile", "readarray"}:
            gaps.append("shell script")
        elif name == "trap":
            handler = next((t for t in cmd[1:] if t != "--"), "-")
            if not handler.startswith("-"):
                found = inspect_shell_script(
                    handler,
                    env=state.env,
                    windows=False,
                    cwd=state.cwd,
                    only_bash=only_bash,
                    functions=all_functions,
                    sure_functions={*sure_functions, *command.functions},
                )
                gaps.extend(found.gaps)
                maybe.extend(found.maybe)
                behind.extend(found.behind)
                is_python = is_python or found.is_python
        elif name == "alias":
            gaps.extend(["shell script"] if any("=" in t for t in cmd[1:]) else [])
        elif name in {"export", "unset", "declare", "typeset", "readonly", "local"}:
            state.assign(cmd[1:])
            declares = name in {"declare", "typeset", "local"}
            unexports = name == "unset" or (
                has_flag(cmd, "-", "n") if name == "export" else declares and has_flag(cmd, "+", "x")
            )
            if changes_hooks(cmd[1:], removes=unexports):
                gaps.append(_CHANGES)
            second_names = [t.partition("=")[2] for t in cmd[1:]] if declares and has_flag(cmd, "-", "n") else []
            if changes_hooks(second_names, removes=True):
                gaps.append(_CHANGES)  # `declare -n other=PYTHONPATH`
            if sets_startup_file(cmd[1:]):
                gaps.append("shell script")
            if any(w.dynamic and not w.assigns for w in words[1:]):
                state.env[_UNKNOWN_VARIABLES] = "1"
            if has_flag(cmd, "-", "f"):
                state.env.update((f"BASH_FUNC_{t}%%", "") for t in cmd[1:] if name != "unset" and t in all_functions)
        elif _is_activation(cmd):
            continue
        elif name in {"source", "."}:
            gaps.append("shell script")
        elif name == "read" or (name == "printf" and cmd[1:2] and cmd[1].startswith("-v")):
            # `printf -v NAME text` writes to a variable, too
            targets = cmd[1:] if name == "read" else [cmd[1][2:] or "".join(cmd[2:3])]
            if changes_hooks([t.partition("=")[0] for t in targets], removes=True):
                gaps.append(_CHANGES)
        elif for_windows and name.lower() == "set":
            if changes_hooks([t.partition("=")[0].upper() + t[t.find("=") :] for t in cmd[1:] if "=" in t]):
                gaps.append(_CHANGES)
        elif name in _SHELL_BUILTINS:
            if name in {"cd", "pushd", "popd"}:
                state.change_folder(name, cmd[1:])
        else:
            if name == "mkdir":
                state.make_folder(cmd[1:])
            if name == "exec" and len(cmd) > 1 and not cmd[1].startswith("-"):
                cmd = cmd[1:]  # The program takes the place of the shell
            found = inspect_command(cmd, env=state.env, cwd=state.cwd)
            if replaced and (found.is_python or found.maybe):
                gaps.append(_SWITCHED_OFF)
                continue
            if replaced and proxied and found.gaps:
                gaps.append(_CHANGES)  # The proxy covers a program only as long as its address is known
            gaps.extend(found.gaps)
            maybe.extend(found.maybe)
            behind.extend(found.behind)
            is_python = is_python or found.is_python
            surely_runs = command.certain and state.goes_on and not command.in_background
            if (reads_profile or _UNKNOWN_VARIABLES in state.env) and found.program:
                maybe.extend([] if found.maybe else [found.program])
            elif command.in_background and found.program:
                behind.append((found.program, command.reached and state.goes_on))
            elif found.is_python and not found.maybe and surely_runs and not found.may_not_run and exists(cmd[0]):
                if found.direct and not expect:
                    expect = f"{found.expect_label} in a shell"
                    program = found.program
                elif found.program:
                    # One process id stands for the whole shell, so the others have to report by name
                    maybe.append(found.program)
    return Launch(
        gaps=tuple(dict.fromkeys(gaps)),
        is_python=is_python,
        expect_label=expect,
        maybe=tuple(maybe),
        program=program,
        behind=tuple(behind),
    )


@_never_fails
def inspect_command(
    argv: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    inside: Collection[str] = (),
) -> Launch:
    """Classify an argument list without running it. ``inside`` holds the scripts that led here."""
    cmd = [str(a) for a in argv]
    if not cmd or not cmd[0]:
        return _INERT
    unwrapped = _unwrap(cmd, env, cwd)
    inner = unwrapped.command
    if unwrapped.clears:
        return Launch(gaps=(f"{_program_name(cmd[0])} {_CLEARS}",))
    if unwrapped.from_input:
        return Launch(gaps=("xargs",))
    if not inner:
        return _INERT
    env = _with_path(env, unwrapped.path)
    if unwrapped.unknown_variables:
        env = {**(os.environ if env is None else env), _UNKNOWN_VARIABLES: "1"}
    direct = inner == cmd
    name, args = _program_name(inner[0]), inner[1:]
    file = _find_program(inner[0], env, cwd)
    if len(args) == 1 and args[0] in _VERSION_FLAGS and not _is_python_exe(inner[0]):
        return _INERT

    if name in _POSIX_SHELLS or name in _WINDOWS_SHELLS:
        windows = name in _WINDOWS_SHELLS
        script, reads_profile, stops_at_errors = _shell_call(args, windows=windows)
        if script is None:
            return Launch(gaps=(name,))
        if unwrapped.startup_script:
            return Launch(gaps=("shell script",))
        return inspect_shell_script(
            script,
            env=env,
            windows=windows,
            cwd=cwd,
            reads_profile=reads_profile,
            stops_at_errors=stops_at_errors,
            only_bash=name == "bash" and not {"--posix", "posix"} & set(args),
        )
    is_real = _is_the_real_tool(inner[0], file, cwd, own_path=unwrapped.path is not None)
    if name in tools.CLEARING_WRAPPERS and is_real:
        behind = tools.command_behind(name, args)
        if not behind and tools.opens_a_shell(name, args):
            return Launch(gaps=(name,))
        # It clears the environment, and with it the hooks
        below = inspect_command(behind, env=env, cwd=cwd)
        if below.inert:
            return _INERT
        lost = [_SWITCHED_OFF] if below.is_python else []
        lost += [f"{name} {_CLEARS}"] if is_proxied(env) else []  # And the address of the proxy
        return Launch(gaps=(*below.gaps, *lost))
    if name == "find" and is_real:
        return _combine([inspect_command(c, env=env, cwd=cwd) for c in tools.commands_of_find(args)])

    if _is_python_exe(inner[0]):
        if args and args[0] in _PYTHON_INFO_FLAGS:
            return _INERT  # Prints and exits before Python loads any start-up hook
        flag = _isolation_flag(inner)
        if flag:
            return Launch(gaps=(f"python -{flag}",))
        program = python_program(inner)
        if env is not None and _UNKNOWN_VARIABLES in env:
            return Launch(is_python=True, maybe=(program,), program=program)
        return Launch(
            expect_label="python",
            is_python=True,
            direct=direct,
            program=program,
            may_not_run=unwrapped.may_not_run,
        )

    scripts = tools.scripts_inside(name, args) if name != "find" else None
    if scripts is not None and is_real:
        return _combine([inspect_shell_script(text, env=env, windows=False, cwd=cwd) for text in scripts])
    if unwrapped.managed or "shims" in Path(file).parts:
        # `uv run pytest` or a pyenv shim: only the process itself can tell whether it is Python
        return Launch(expect_label=name, is_python=True, maybe=(name,))
    interpreter = "" if file in inside else _script_interpreter(file)
    if interpreter:
        try:
            runs = inspect_command([*shlex.split(interpreter), file], env=env, inside=(*inside, file))
        except ValueError:
            runs = Launch(gaps=(name,))
        if runs.is_python and not runs.gaps:
            maybe = (name,) if runs.maybe else ()  # `#!/usr/bin/env -S uv run --script`
            return Launch(
                expect_label=name,
                is_python=True,
                maybe=maybe,
                direct=direct,
                program=name,
                may_not_run=unwrapped.may_not_run,
            )
        if any(is_python_gap(g) for g in runs.gaps):
            return Launch(gaps=(f"{name} ({runs.gaps[0]})",))
    return Launch(gaps=(name,))


def lost_hooks(cmd: Sequence[str], *, proxied: bool = False) -> str:
    """Why a Python in this command would start without the hooks: ``flag``, ``variables``, or ``""``."""
    launch = inspect_command(cmd, env={**os.environ, "BUCKETTRACE_PROXY_URL": "x"} if proxied else None)
    if any(re.fullmatch(r".*python -[IES]\)?", gap) for gap in launch.gaps):
        return "flag"
    changed = any(gap.endswith(_CLEARS) or gap in {_SWITCHED_OFF, _CHANGES} for gap in launch.gaps)
    return "variables" if changed else ""


def _check_python_isolation_flags(cmd: list[str]) -> bool:
    """Return True if cmd launches python with -I/-E/-S or strips env vars (e.g. env -i)."""
    return bool(lost_hooks(cmd, proxied=True))


def plain_args(args: Any) -> Any:
    """Turn a one-time iterator into a list, so that reading it here does not empty it for Popen."""
    return args if isinstance(args, (str, bytes, os.PathLike, list, tuple)) else list(args)


@_never_fails
def inspect_popen(
    args: Any,
    *,
    through_shell: bool,
    executable: Any,
    env: Mapping[str, str] | None,
    cwd: str | None = None,
) -> Launch:
    """Classify the arguments given to ``subprocess.Popen``."""
    if isinstance(args, (str, bytes, os.PathLike)):
        argv = [os.fsdecode(args)]
    else:
        try:
            argv = [os.fsdecode(a) for a in args]
        except TypeError:
            return Launch(gaps=("unknown program",))
    if through_shell:
        return inspect_shell_script(argv[0], env=env, cwd=cwd) if argv else _INERT
    if executable is not None and argv:
        argv = [os.fsdecode(executable), *argv[1:]]
    if os.name == "nt" and len(argv) == 1 and not os.path.exists(argv[0]):
        try:
            argv = [word.strip('"') for word in shlex.split(argv[0], posix=False)]
        except ValueError:
            return Launch(gaps=("unknown program",))
    return inspect_command(argv, env=env, cwd=cwd)


def is_python_gap(name: str) -> bool:
    """True for gaps that a storage proxy does NOT close (unhooked Python, opaque shells, or env-clearing)."""
    return (
        name.startswith(("python", "a worker", "a child", "subinterpreter"))
        or name in {"shell script", "unknown program", "sudo", "doas", "xargs"}
        or name.endswith(("(did not load the hooks)", NOT_SEEN_YET, _CLEARS))
        or name == _CHANGES
        or re.search(r"\(python -[IES]\)$", name) is not None
    )
