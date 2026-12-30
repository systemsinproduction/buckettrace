"""What is known about common programs: which cannot write to a bucket, and which start another one."""

from __future__ import annotations

import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass

# Tools that libraries and scripts start all the time and that cannot write to a bucket themselves.
# Those that start other programs on request are listed below, see ``_COMMAND_OPTIONS``.
_HARMLESS = frozenset(
    {
        # Files and text
        "awk", "b2sum", "base64", "basename", "bc", "bunzip2", "bzcat", "bzgrep", "bzip2", "cat", "chgrp",
        "chmod", "chown", "cksum", "cmp", "column", "comm", "cp", "csplit", "cut", "dd", "diff", "dirname",
        "du", "echo", "egrep", "envsubst", "expand", "expr", "factor", "fgrep", "file", "fmt", "fold", "gawk",
        "getfacl", "grep", "gunzip", "gzip", "head", "hexdump", "iconv", "install", "join", "jq", "lbzip2",
        "less", "ln", "look", "ls", "lz4", "lz4cat", "lzcat", "lzma", "lzop", "mawk", "md5", "md5sum",
        "mkdir", "mkfifo", "mktemp", "more", "mv", "nawk", "nl", "numfmt", "od", "paste", "patch", "pbzip2",
        "pigz", "pixz", "plzip", "pr", "printf", "pv", "readlink", "realpath", "rev", "rm", "rmdir", "sed",
        "seq", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "shasum", "shuf", "sort",
        "split", "stat", "strings", "sum", "sync", "tac", "tail", "tar", "tee", "touch", "tr", "tree",
        "truncate", "tsort", "unexpand", "uniq", "unlink", "unlz4", "unlzma", "unpigz", "unxz", "unzip",
        "unzstd", "wc", "xxd", "xz", "xzcat", "xzgrep", "yes", "zcat", "zcmp", "zdiff", "zgrep", "zip",
        "zstd", "zstdcat", "zstdgrep", "zstdmt",
        # The machine and its processes
        "arch", "cal", "chcp", "clear", "date", "df", "dig", "dmesg", "dpkg", "dpkg-query", "false",
        "fc-cache", "fc-list", "fc-match", "free", "fuser", "getconf", "getent", "groups", "host", "hostname",
        "hostnamectl", "id", "ifconfig", "ioreg", "iostat", "journalctl", "kill", "killall", "ldconfig",
        "ldd", "locale", "localectl", "log", "logger", "logname", "lsb_release", "lsblk", "lscpu", "lsmod",
        "lsof", "lspci", "lsusb", "man", "md5deep", "mountpoint", "netstat", "nproc", "nslookup",
        "nvidia-smi", "pagesize", "pgrep", "pidof", "ping", "ping6", "pkg-config", "pkill", "printenv", "ps",
        "pstree", "pwd", "rocm-smi", "rpm", "sleep", "ss", "stty", "sw_vers", "sysctl", "system_profiler",
        "systeminfo", "tasklist", "test", "[", "top", "tput", "traceroute", "true", "tty", "tzutil", "uname",
        "uptime", "users", "ver", "vmstat", "w", "wevtutil", "where", "which", "who", "whoami", "wmic",
        # Compilers and drawing
        "dot", "install_name_tool", "lipo", "neato", "otool", "xcode-select",
    }
)  # fmt: skip
_BUILD_TOOL_RE = re.compile(
    r"(?:[\w.]+-)*(?:ar|as|c\+\+|cc|cc1plus|clang|clang\+\+|cpp|g\+\+|gcc|gfortran|icc|icpc|ld|ld\.lld|nm|nvcc"
    r"|objcopy|objdump|ranlib|readelf|strip)(?:-\d[\d.]*)?"
)
# Names that a project may well give to a script of its own
_ALSO_A_USUAL_NAME = frozenset(
    {
        "arch", "cal", "clear", "column", "comm", "date", "diff", "dot", "expand", "factor", "file", "fmt",
        "fold", "free", "host", "install", "join", "less", "log", "logger", "look", "man", "more", "paste",
        "patch", "pr", "split", "stat", "strip", "sum", "sync", "test", "time", "top", "touch", "tree",
        "users", "w", "watch", "where", "who", "zip",
    }
)  # fmt: skip

_GIT_HARMLESS = frozenset(
    {
        "--exec-path", "--help", "--version", "-v", "add", "am", "annotate", "apply", "archive", "blame",
        "branch", "bundle", "cat-file", "check-attr", "check-ignore", "check-ref-format", "checkout",
        "checkout-index", "cherry", "cherry-pick", "clean", "clone", "commit", "commit-tree", "config",
        "count-objects", "describe", "diff", "diff-files", "diff-index", "diff-tree", "fetch",
        "for-each-ref", "format-patch", "fsck", "gc", "grep", "hash-object", "help", "init", "log",
        "ls-files", "ls-remote", "ls-tree", "maintenance", "merge", "merge-base", "merge-file", "mktree",
        "mv", "name-rev", "notes", "pack-refs", "prune", "pull", "push", "range-diff", "read-tree", "rebase",
        "reflog", "remote", "repack", "reset", "restore", "rev-list", "rev-parse", "revert", "rm",
        "shortlog", "show", "show-branch", "show-ref", "sparse-checkout", "stash", "status", "submodule",
        "switch", "symbolic-ref", "tag", "update-index", "update-ref", "var", "verify-commit", "verify-tag",
        "version", "whatchanged", "worktree", "write-tree",
    }
)  # fmt: skip


@dataclass(frozen=True)
class _CommandOptions:
    """The options of a program that take a command, which it runs through a shell."""

    long: tuple[str, ...]
    short: str = ""
    with_value: str = ""  # Other letters that take a value, so that `-fI` is a file called "I"
    others: tuple[str, ...] = ()  # Options of their own that start like one of ``long``
    next_word: bool = True  # The command may be the next word, and not only a part of the same one


_COMMAND_OPTIONS = {
    "dpkg": _CommandOptions(("--pre-invoke", "--post-invoke", "--status-logger")),
    "install": _CommandOptions(("--strip-program",)),
    "man": _CommandOptions(("--pager", "--html"), "PH", "CLMRSTeEmprs"),
    "rpm": _CommandOptions(("--pipe",)),
    "sort": _CommandOptions(("--compress-program",), "", "StTk"),
    "split": _CommandOptions(("--filter",)),
    "tar": _CommandOptions(
        ("--use-compress-program", "--to-command", "--info-script", "--new-volume-script", "--rmt-command",
         "--rsh-command", "--checkpoint-action"),
        "IF", "CHKLNTVXbfg", ("--checkpoint",),
    ),
    "zip": _CommandOptions(("--unzip-command", "-TT")),
}  # fmt: skip
_GIT_COMMAND_OPTIONS = {
    "archive": _CommandOptions(("--exec",)),
    "clone": _CommandOptions(("--upload-pack",), "u", "bcjo"),
    "fetch": _CommandOptions(("--upload-pack",)),
    "fetch-pack": _CommandOptions(("--exec", "--upload-pack")),
    "grep": _CommandOptions(("--open-files-in-pager",), "O", "ABCefm", next_word=False),
    "ls-remote": _CommandOptions(("--exec", "--upload-pack")),
    "pull": _CommandOptions(("--upload-pack",)),
    "push": _CommandOptions(("--receive-pack", "--exec")),
    "rebase": _CommandOptions(("--exec",), "x", "CXs"),
}
# Settings for `git -c name=command`
_GIT_COMMAND_SETTING_RE = re.compile(
    r"(?:core\.(?:askpass|editor|fsmonitor|gitproxy|hookspath|pager|sshcommand)|sequence\.editor|diff\.external"
    r"|pager\..*|protocol\.ext\.allow|uploadpack\.packobjectshook"
    r"|.*\.(?:clean|cmd|command|driver|helper|process|program|receivepack|smudge|textconv|uploadpack|vcs)|alias\..*)",
    re.IGNORECASE,
)
_GIT_HELPERS = frozenset({"ssh", "gpg", "gpg2", "ssh-keygen"})  # Harmless when git starts them

# Parts of larger tools that have nothing to do with buckets
_HARMLESS_SUBCOMMANDS = {
    "aws": frozenset({"configure", "help", "sso", "sts"}),
    "brew": frozenset({"--cellar", "--prefix", "--repository", "config", "info", "list"}),
    "gcloud": frozenset({"auth", "config", "help", "info", "version"}),
    "openssl": frozenset({"dgst", "enc", "md5", "rand", "sha1", "sha256", "sha384", "sha512", "version"}),
    "uv": frozenset(
        {"add", "cache", "export", "help", "init", "lock", "pip", "python", "remove", "self", "sync", "tree",
         "venv", "version"}
    ),
}  # fmt: skip
_SWITCHES = frozenset({"-q", "--quiet", "--no-cli-pager", "--no-user-output-enabled", "--offline"})
_SWITCHES_WITH_VALUE = frozenset(
    {"--account", "--configuration", "--directory", "--format", "--output", "--profile", "--project", "--region"}
)

# Programs that start the command behind their options, with the options that take a value
WRAPPERS: dict[str, frozenset[str]] = {
    "arch": frozenset({"-arch", "-d", "-e"}),
    "caffeinate": frozenset({"-t", "-w"}),
    "exec": frozenset({"-a"}),
    "flock": frozenset({"--command", "--conflict-exit-code", "--timeout", "--wait", "-E", "-c", "-w"}),
    "ionice": frozenset({"--class", "--classdata", "-c", "-n"}),
    "nice": frozenset({"--adjustment", "-n"}),
    "nohup": frozenset(),
    "numactl": frozenset(
        {"--cpunodebind", "--interleave", "--membind", "--physcpubind", "--preferred", "-C", "-N", "-i", "-m", "-p"}
    ),
    "setsid": frozenset(),
    "stdbuf": frozenset({"--error", "--input", "--output", "-e", "-i", "-o"}),
    "taskset": frozenset({"-c", "--cpu-list"}),
    "time": frozenset({"--format", "--output", "-f", "-o"}),
    "timeout": frozenset({"--kill-after", "--signal", "-k", "-s"}),
    "watch": frozenset({"--equexit", "--interval", "-n", "-q"}),
    "xargs": frozenset(
        {"--arg-file", "--delimiter", "--max-args", "--max-chars", "--max-procs", "--process-slot-var", "-E",
         "-I", "-J", "-L", "-P", "-R", "-S", "-a", "-d", "-n", "-s"}
    ),
}  # fmt: skip
# These start it with an environment of their own
CLEARING_WRAPPERS: dict[str, frozenset[str]] = {
    "doas": frozenset({"-C", "-u"}),
    "sudo": frozenset(
        {"--chdir", "--chroot", "--close-from", "--command-timeout", "--group", "--host", "--other-user",
         "--prompt", "--role", "--type", "--user", "-C", "-D", "-R", "-T", "-U", "-g", "-h", "-p", "-r", "-t",
         "-u"}
    ),
}  # fmt: skip
# How many words stand between the options and the command: a duration, a lock file, a set of processors
_WORDS_BEFORE_COMMAND = {"flock": 1, "taskset": 1, "timeout": 1}
# Their options are whole words with one dash, so `-arm64` is no list of letters
_WHOLE_WORD_OPTIONS = frozenset({"arch"})


def _split_options(name: str, args: Sequence[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """Separate the options of a wrapper, each with its value, from the words behind them."""
    with_value = WRAPPERS.get(name) or CLEARING_WRAPPERS.get(name, frozenset())
    options: list[tuple[str, str]] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        idx += 1
        if tok == "--":
            break
        if not tok.startswith("-") or tok == "-":
            idx -= 1
            break
        if tok.startswith("--") or name in _WHOLE_WORD_OPTIONS:
            option, has_value, value = tok.partition("=")
            if not has_value and option in with_value and idx < len(args):
                value = args[idx]
                idx += 1
            options.append((option, value))
            continue
        for pos, letter in enumerate(tok[1:], start=2):
            if f"-{letter}" not in with_value:
                options.append((f"-{letter}", ""))
                continue
            value = tok[pos:]
            if not value and idx < len(args):
                value = args[idx]
                idx += 1
            options.append((f"-{letter}", value))
            break
    return (options, list(args[idx:]))


def command_behind(name: str, args: Sequence[str]) -> list[str]:
    """The command that the wrapper ``name`` starts, or nothing when it only prints something."""
    options, rest = _split_options(name, args)
    given = {option for option, _ in options}
    if name in {"taskset", "ionice"} and given & {"-p", "--pid"}:
        return []
    if name == "flock" and given & {"-c", "--command"}:  # In front of the lock file
        return ["sh", "-c", next(value for option, value in options if option in {"-c", "--command"})]
    if not (name == "taskset" and given & {"-c", "--cpu-list"}):  # With them the set belongs to the option
        rest = rest[_WORDS_BEFORE_COMMAND.get(name, 0) :]
    if name == "flock" and rest[:1] in (["-c"], ["--command"]):
        return ["sh", "-c", *rest[1:2]]
    if name == "watch" and rest and not given & {"-x", "--exec"}:
        return ["sh", "-c", " ".join(rest)]
    if name in CLEARING_WRAPPERS:
        if opens_a_shell(name, args) and rest:
            return ["sh", "-c", " ".join(rest)]
        while rest and re.match(r"[A-Za-z_]\w*=", rest[0]):
            del rest[0]
    return rest


def taken_from_environment(name: str, args: Sequence[str]) -> list[str]:
    """What a wrapper unsets or sets for the command behind it. ``exec -c`` and ``arch -c`` clear everything."""
    options, _ = _split_options(name, args)
    if name in {"exec", "arch"} and any(option == "-c" for option, _ in options):
        return ["PYTHONPATH"]
    return [value for option, value in options if name == "arch" and option in {"-d", "-e"}]


def placeholder_of_xargs(args: Sequence[str]) -> str:
    """The text that ``xargs -I{}`` replaces with a line of its input, or ``""``."""
    for option, value in _split_options("xargs", args)[0]:
        if option in {"-I", "-J"}:
            return value
        if option in {"-i", "--replace"}:
            return value or next((a[2:] for a in args if re.match(r"-i.", a)), "{}")
    return ""


def opens_a_shell(name: str, args: Sequence[str]) -> bool:
    """True for ``sudo -s`` and ``sudo -i``, which then read commands from their input."""
    options, _ = _split_options(name, args)
    return any(option in {"-s", "-i", "--shell", "--login"} for option, _ in options)


def is_harmless_name(name: str) -> bool:
    return name in _HARMLESS or _BUILD_TOOL_RE.fullmatch(name) is not None


def is_usual_script_name(name: str) -> bool:
    return name in _ALSO_A_USUAL_NAME


def _awk_program(args: Sequence[str]) -> str | None:
    """The program text among the arguments, or None when it comes from a file."""
    idx = 0
    while idx < len(args) and args[idx].startswith("-") and len(args[idx]) > 1:
        tok = args[idx]
        if tok == "--":
            idx += 1
            break
        if tok[:2] not in {"-F", "-v"} and tok not in {"--csv", "--posix", "--traditional"}:
            return None
        idx += 2 if tok in {"-F", "-v"} else 1
    return args[idx] if idx < len(args) else ""


# Inside a pattern of awk or sed: `[...]`, in which the character that ends the pattern may stand.
# The `+` behind a repetition keeps it from trying every other way to read a long text.
_SET = r"\[\^?\]?(?:\[:\w+:\]|\[=[^=\n]+=\]|\[\.[^.\n]+\.\]|\\.|[^\]\\\n])*+\]"
_AWK_PATTERN = rf"/(?:\\.|{_SET}|[^/\\\n\[])++/"
_AWK_WORD = (
    r"""(?P<skip>\s+|\#[^\n]*|\\\n)|(?P<text>"(?:\\.|[^"\\])*+")|(?P<name>[A-Za-z_]\w*)|(?P<number>[\d.]\w*)"""
    r"""|(?P<sign>\|\||\+\+|--|.)"""
)
_AWK_RE = re.compile(_AWK_WORD, re.DOTALL)
_AWK_START_RE = re.compile(rf"(?P<pattern>{_AWK_PATTERN})|{_AWK_WORD}", re.DOTALL)


def _awk_runs_commands(program: str) -> bool:
    """True when an awk program has a pipe, ``system``, or a call by name, or cannot be read."""
    pos = 0
    after_value = False  # Behind a value `/` divides. Elsewhere it starts a pattern.
    while pos < len(program):
        found = (_AWK_RE if after_value else _AWK_START_RE).match(program, pos)
        if found is None:
            return True
        pos = found.end()
        kind = found.lastgroup
        if kind == "skip" or found[0] in {"++", "--"}:
            continue  # `n++ / 2` divides, and `++n` is followed by a name anyway
        if found[0] in {"|", "@", '"', "system"} or (found[0] == "/" and not after_value):
            return True
        after_value = kind in {"text", "number", "pattern"} or found[0] in {")", "]", "$"}
        if kind == "name":
            after_value = found[0] not in {"print", "printf", "return", "in", "case", "else", "do"}
    return False


def _sed_scripts(args: Sequence[str]) -> list[str] | None:
    """The scripts among the arguments of sed, or None when they come from a file."""
    scripts: list[str] = []
    words: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        idx += 1
        if tok == "--":
            words += args[idx:]
            break
        if tok.startswith("--"):
            option, _, value = tok.partition("=")
            if len(option) > 2 and "--file".startswith(option):
                return None
            if len(option) > 3 and "--expression".startswith(option):
                scripts.append(value or "".join(args[idx : idx + 1]))
                idx += not value
            elif option == "--line-length" and not value:
                idx += 1
        elif tok.startswith("-") and len(tok) > 1:
            letters = re.match(r"-([^efilI]*)([efilI]?)(.*)", tok, re.DOTALL)
            option, value = (letters[2], letters[3]) if letters else ("", "")
            if option == "f":
                return None
            if option == "e":
                scripts.append(value or "".join(args[idx : idx + 1]))
                idx += not value
            elif option == "l" and not value:
                idx += len(args) > idx and args[idx].isdigit()
        else:
            words.append(tok)
    return scripts or words[:1]


# The same for sed, where a backslash inside the brackets is an ordinary character
_SED_SET = r"\[\^?\]?(?:\[:\w+:\]|\[=[^=\n]+=\]|\[\.[^.\n]+\.\]|[^\]\n])*+\]"
# Of the shell around it: "${from},${to}p", "$1p", "$((n + 1))d", which the reader above shows as `$((...))`
_SED_VARIABLE = r"\$\{[^}]*\}|\$[A-Za-z_]\w+|\$[0-9@*#?]|\$\(\(\.\.\.\)\)|\$\(\.\.\.\)"
_SED_PLACE_RE = re.compile(
    rf"(?:{_SED_VARIABLE}|\d+|\$|/(?:\\.|{_SED_SET}|[^/\\\n\[])*+/[IM]*|\\(.)(?:\\.|(?!\1).)*+\1[IM]*)(?:~\d+)?",
    re.DOTALL,
)


def _sed_runs_commands(script: str) -> bool:
    """True when a sed script has the command ``e`` or ``s///e``, or cannot be read."""
    pos = 0

    def skip(pattern: str) -> str:
        nonlocal pos
        found = re.compile(pattern, re.DOTALL).match(script, pos)
        pos = found.end() if found else pos
        return found[0] if found else ""

    def skip_place() -> bool:
        nonlocal pos
        found = _SED_PLACE_RE.match(script, pos)
        pos = found.end() if found else pos
        return found is not None

    while True:
        skip(r"[\s;{}]+")
        if pos >= len(script):
            return False
        if skip(rf"(?:{_SED_VARIABLE})(?=\s|;|$)"):
            continue
        if skip_place():
            skip(r"\s*")
            if skip(r",\s*"):
                skip(r"[+~]")
                skip_place()
        skip(r"[\s!]*")
        if skip(rf"(?:{_SED_VARIABLE})(?=\s|;|$)"):
            continue  # Commands in a variable of the shell, which hardly ever start a program
        name = script[pos : pos + 1]
        pos += 1
        if name == "#":
            skip(r"[^\n]*")
        elif name in {"a", "i", "c"}:
            skip(r"(?:\\.|[^\n\\])*\\?")  # A text goes on behind a line that ends in a backslash
        elif name in {"r", "R", "w", "W"}:
            skip(r"[^\n]*")
        elif name in {":", "b", "t", "T"}:
            skip(r"[ \t]*[^\s;}]*")
        elif name in {"l", "L", "q", "Q"}:
            skip(r"[ \t]*\d*")
        elif name in {"s", "y"} and pos < len(script):
            end = re.escape(script[pos])
            plain = rf"(?:\\.|(?!{end}).)*+"
            # A bracket that nothing closes ends the part, or a text full of them would take very long
            part = plain if end == r"\[" else rf"(?:\\.|{_SED_SET}|(?!{end})[^\[])*+"
            before = pos
            if not skip(rf"{end}{part if name == 's' else plain}{end}{plain}{end}"):
                pos = before
                if not skip(rf"{end}{plain}{end}{plain}{end}"):
                    return True
            flags = skip(rf"(?:[gpIiMm\d\s]|e|{_SED_VARIABLE})*") if name == "s" else ""
            if "e" in re.sub(_SED_VARIABLE, "", flags):
                return True
            if name == "s" and script[pos : pos + 1] == "w":
                skip(r"[^\n]*")
        elif name == "" or name not in "=dDgGhHnNpPxzF{}":
            return bool(name)


def commands_of_find(args: Sequence[str]) -> list[list[str]]:
    """The commands in ``find ... -exec cmd {} \\;``."""
    found: list[list[str]] = []
    current: list[str] | None = None
    for tok in args:
        if current is None:
            if tok in {"-exec", "-execdir", "-ok", "-okdir"}:
                current = []
        elif tok in {";", "+"}:
            found.append(current)
            current = None
        else:
            current.append(tok)
    return [*found, current] if current else found


def _first_words(args: Sequence[str]) -> list[str]:
    """The arguments from the first one that is no option."""
    idx = 0
    while idx < len(args):
        if args[idx] in _SWITCHES_WITH_VALUE:
            idx += 2
        elif args[idx] in _SWITCHES or re.match(r"--[\w-]+=", args[idx]):
            idx += 1
        else:
            break
    return list(args[idx:])


def _values_of(known: _CommandOptions, args: Sequence[str]) -> list[str]:
    """The commands given to the options in ``known``, in every form that getopt accepts."""
    found: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        idx += 1
        if tok == "--":
            break
        if tok in known.long:
            found += args[idx : idx + 1] if known.next_word else []
            idx += known.next_word
        elif tok.startswith("--"):
            option, has_value, value = tok.partition("=")
            if len(option) > 2 and option not in known.others and any(n.startswith(option) for n in known.long):
                found += [value] if has_value else args[idx : idx + 1] if known.next_word else []
        elif tok.startswith("-"):
            for pos, letter in enumerate(tok[1:], start=2):
                if letter in known.short + known.with_value:
                    if letter in known.short and not known.next_word:
                        found += [tok[pos:]] if tok[pos:] else []
                        break
                    value = tok[pos:] or "".join(args[idx : idx + 1])
                    idx += not tok[pos:]
                    found += [value] if letter in known.short else []
                    break
    return found


def _tar_commands(args: Sequence[str]) -> list[str]:
    known = _COMMAND_OPTIONS["tar"]
    if args and not args[0].startswith("-"):  # `tar cIf zstd a.tar`: the values follow in the same order
        letters = [letter for letter in args[0] if letter in known.short + known.with_value]
        given = [word for letter, word in zip(letters, args[1:]) if letter in known.short]
        args = args[1 + len(letters) :]
    else:
        given = []
    actions = ("dot", "echo", "bell", "ttyout", "sleep", "totals", "wait")
    found = [*given, *_values_of(known, args)]
    return [value.removeprefix("exec=") for value in found if not value.startswith(actions)]


def _is_git_helper(command: str) -> bool:
    """True for ``ssh -i key``, but not when it starts something else besides or on the other machine."""
    text = command.replace("$(...)", "")
    starts_more = re.search(r"[;&|`<>()\n]|proxycommand|localcommand", text, re.IGNORECASE)
    return command.split()[:1] != [] and command.split()[0] in _GIT_HELPERS and starts_more is None


def _git_setting(setting: str) -> list[str]:
    """The command in ``core.sshCommand=ssh -i key`` and other settings that take one."""
    name, _, value = setting.partition("=")
    low = name.lower()
    # They let git run programs that are not named here
    if low == "core.hookspath":
        return [] if value in {"", "/dev/null"} else ["git-hooks"]
    if low == "protocol.ext.allow":
        return ["git-remote-ext"] if value.lower() == "always" else []
    # `credential.helper=store` names a part of git
    names_program = bool(re.search(r"[/!]", value)) or not low.endswith(".helper")
    if not _GIT_COMMAND_SETTING_RE.fullmatch(name) or not names_program or value in {"true", "false"}:
        return []
    command = value.removeprefix("!")
    return [] if low.endswith((".sshcommand", ".program")) and _is_git_helper(command) else [command]


def _git_commands(args: Sequence[str]) -> list[str] | None:
    found: list[str] = []
    rest = list(args)
    while rest and rest[0].startswith("-"):
        option, _, value = rest[0].partition("=")
        if option == "-c":
            found += _git_setting("".join(rest[1:2]))
        elif rest[0] in _GIT_HARMLESS:
            break
        elif option not in {"-C", "-P", "--git-dir", "--literal-pathspecs", "--namespace", "--no-optional-locks",
                            "--no-pager", "--no-replace-objects", "--work-tree", "-p", "--paginate"}:
            return None  # fmt: skip
        takes_word = option in {"-c", "-C"} or (option in {"--git-dir", "--work-tree", "--namespace"} and not value)
        rest = rest[2 if takes_word else 1 :]
    if rest and rest[0] not in _GIT_HARMLESS:
        return None
    if rest[:1] == ["submodule"] and "foreach" in rest:
        script = [word for word in rest[rest.index("foreach") + 1 :] if word not in {"--quiet", "--recursive", "-q"}]
        found.append(" ".join(script))
    elif rest and rest[0] in _GIT_COMMAND_OPTIONS:
        found += _values_of(_GIT_COMMAND_OPTIONS[rest[0]], rest[1:])
        if rest[0] == "clone":
            settings = _values_of(_CommandOptions(("--config",), "c", "bjou"), rest[1:])
            found += [command for setting in settings for command in _git_setting(setting)]
    return [c for c in found if c.split()[:1]]


def scripts_inside(name: str, args: Sequence[str]) -> list[str] | None:
    """The shell scripts that a harmless program runs because of its arguments, usually none.

    Returns None when the program is not known to be harmless, or not with these arguments.
    """
    if name in {"awk", "gawk", "mawk", "nawk"}:
        program = _awk_program(args)
        return None if program is None or _awk_runs_commands(program) else []
    if name == "sed":
        scripts = _sed_scripts(args)
        return None if scripts is None or _sed_runs_commands("\n".join(scripts)) else []
    if name == "git":
        return _git_commands(args)
    if name == "tar":
        return _tar_commands(args)
    if name in _HARMLESS_SUBCOMMANDS:
        return [] if _HARMLESS_SUBCOMMANDS[name] & set(_first_words(args)[:1]) else None
    if not is_harmless_name(name) or _starts_programs(name, args):
        return None
    return _values_of(_COMMAND_OPTIONS[name], args) if name in _COMMAND_OPTIONS else []


def _starts_programs(name: str, args: Collection[str]) -> bool:
    """True for rare arguments with which a harmless tool starts any program."""
    if name == "wmic":
        return "call" in {a.lower() for a in args}  # wmic process call create "..."
    if name == "rpm":
        return any("%(" in a or "%{lua:" in a for a in args)
    return "-wrapper" in args  # Of gcc
