"""Read a shell script far enough to list every command in it.

This is no shell: nothing is run and variables keep their names. The one promise is that a command is
never lost. Whatever cannot be read with certainty raises ``Unreadable``, and where shells read the
same text differently, the commands of every reading are listed.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Collection
from dataclasses import dataclass, field


class Unreadable(ValueError):
    """Only a real shell can tell what this script will run."""


class Broken(Unreadable):
    """No shell accepts this, for example because of an open quote. It runs the lines before and stops."""

    def __init__(self, reason: str, token: int = 0) -> None:
        super().__init__(reason)
        self.token = token  # The number of the token that does not fit


@dataclass
class Word:
    """One word, with its quotes removed."""

    text: str
    quote_at: int | None = None  # Where the first quoted character is; None when nothing is quoted
    dynamic: bool = False  # Contains a variable or the output of a command
    at: int = 0  # Position in the script
    may_stop: bool = False  # ``${NAME:?message}`` ends the script when NAME is not set
    is_descriptor: bool = False  # The number of an open file in front of a redirection, as in `2>f`

    @property
    def keyword(self) -> str:
        """The word where the shell looks for keywords. Quoted words are never keywords."""
        return self.text if self.quote_at is None and not self.dynamic else ""

    @property
    def assigns(self) -> str:
        """The variable that ``NAME=value`` sets, or ``""``."""
        found = re.match(r"([A-Za-z_]\w*)(\[(?:[^][]|\[[^][]*\])*\])?\+?=", self.text)
        # Quotes may stand around the index, as in `m["$k"]=1`, but not around the name
        plain = 0 if found is None else found.end(1) + bool(found[2]) if found[2] else found.end()
        if found is None or (self.quote_at is not None and self.quote_at < plain):
            return ""
        return found[1]


@dataclass
class Command:
    """A command of a script: assignments in front of it, its name, and its arguments."""

    words: list[Word]
    certain: bool = False  # The script surely gets here, and waits for the command
    reached: bool = False  # The script surely gets here, maybe in brackets or in the background
    in_background: bool = False
    functions: frozenset[str] = frozenset()  # Names that surely stand for a function here
    doubtful: bool = False  # Some shells see a command here and others do not
    in_a_sum: bool = False  # The latter, because they know sums such as ``(($x + 1))``

    @property
    def at(self) -> int:
        return self.words[0].at

    @property
    def name(self) -> Word | None:
        return next((w for w in self.words if not w.assigns), None)

    @property
    def texts(self) -> tuple[str, ...]:
        return tuple(w.text for w in self.words)


@dataclass
class _Function:
    name: str
    at: int
    certain: bool  # Defined for the whole script, whichever way it goes


@dataclass
class Script:
    commands: list[Command] = field(default_factory=list)
    definitions: list[_Function] = field(default_factory=list)
    bodies: list[tuple[int, int]] = field(default_factory=list)  # From where to where functions go

    @property
    def functions(self) -> set[str]:
        """Every name that is a function somewhere in the script."""
        return {f.name for f in self.definitions}


class _Operator(str):
    at: int = 0


_Token = Word | _Operator

_OPERATOR_RE = re.compile(
    r"&>>|&>|&&|&|\|\||\|&|\||;;&|;;|;&|;|<<<|<<-|<<|<&|<>|<|>>|>&|>\||>|\(|\)|\n"
)
_REDIRECTIONS = ("<", ">", "&>")
_CASE_ENDS = frozenset({";;", ";&", ";;&"})
# They do not fail in practice, so what follows them behind ``&&`` surely runs. Whoever uses this has
# to check the folders of ``cd`` and ``mkdir``.
_SURE_TO_SUCCEED = frozenset(
    {":", "cd", "set", "export", "unset", "echo", "true", "printf", "mkdir", "pushd", "shopt", "umask", "ulimit"}
)
_BLOCK_ENDS = frozenset({"fi", "done", "}", "esac", ")"})
_MAY_LEAVE = frozenset({"exit", "return", "exec", "break", "continue"})
# Behind these the shell looks for a command, and so for keywords
_BEFORE_COMMAND = frozenset({"if", "then", "elif", "else", "while", "until", "do", "{", "!", "time", "coproc"})

# How shells differ. bash reads none of these the POSIX way, and dash all of them.
QUOTES = "quotes"  # An apostrophe in "${x:-it's}" is text
BRACKETS = "brackets"  # ((a)) is a command in two subshells, not a sum
DOLLAR = "dollar"  # $'a' is a dollar sign and an ordinary text
_READINGS: tuple[frozenset[str], ...] = (
    frozenset(),
    frozenset({QUOTES}),  # bash when it runs as `sh`
    frozenset({QUOTES, BRACKETS}),
    frozenset({QUOTES, BRACKETS, DOLLAR}),
)


class _Lexer:
    """Splits a script into words and operators. Commands inside ``$(...)`` go to ``nested``."""

    def __init__(self, text: str, posix: frozenset[str] = frozenset(), *, at: int | None = None) -> None:
        self.text = text
        self.pos = 0
        self.posix = posix
        self.differences: set[str] = set()  # Where shells disagree about this script
        self.nested: list[Script] = []
        self.top: list[_Token] = []  # The tokens of the script itself
        self._at_fixed = at  # A part of a larger script counts as one place in it
        self._heredocs: list[tuple[str, bool, bool]] = []  # End mark, quoted, tabs in front of lines
        self._may_stop = False
        self._no_sums: set[int] = set()  # Trying these places again would double the work at every level

    def _at(self, *starts: str) -> bool:
        return self.text.startswith(starts, self.pos)

    def _place(self, pos: int) -> int:
        return pos if self._at_fixed is None else self._at_fixed

    def _operator(self, text: str) -> _Operator:
        op = _Operator(text)
        op.at = self._place(self.pos)
        return op

    def tokens(self, out: list[_Token], *, until_bracket: bool = False) -> list[_Token]:
        brackets = 0
        starts_command = True  # A keyword counts only where a command may start
        cases = 0  # Open `case` blocks
        case_words = 0  # 1: the next word is what `case` looks at. 2: the next one is `in`
        in_pattern = False  # The bracket behind the pattern of a `case` closes nothing
        names_function = False  # Behind the word `function`
        while self.pos < len(self.text):
            ch = self.text[self.pos]
            if ch in " \t":
                self.pos += 1
                continue
            if self._at("\\\n"):
                self.pos += 2
                continue
            if ch == "#":
                end = self.text.find("\n", self.pos)
                self.pos = len(self.text) if end < 0 else end
                continue
            if self._at("((") and not in_pattern and self._sum_command(out):
                starts_command = True  # Of a loop: `for ((...)) {`
                continue
            found = None if self._at("<(", ">(") else _OPERATOR_RE.match(self.text, self.pos)
            if found is not None:
                op = self._operator(found[0])
                if op == ")" and until_bracket and brackets == 0 and not in_pattern:
                    self.pos += 1
                    return out
                if in_pattern:
                    in_pattern = op != ")"
                elif op in _CASE_ENDS and cases:
                    in_pattern = True
                else:
                    brackets = max(0, brackets + (op == "(") - (op == ")"))
                starts_command = starts_command or not op.startswith(_REDIRECTIONS)
                self.pos = found.end()
                out.append(op)
                if op == "\n":
                    self._skip_heredocs()
                continue
            is_target = bool(out) and isinstance(out[-1], _Operator) and out[-1].startswith(_REDIRECTIONS)
            word = self._word()
            if word.is_descriptor and not is_target:
                continue
            if is_target:
                if out[-1] in ("<<", "<<-"):
                    self._heredocs.append((word.text, word.quote_at is not None, out[-1] == "<<-"))
                out.append(word)
                continue
            keyword = word.keyword
            if case_words == 1:
                case_words = 2
            elif case_words == 2:
                case_words, in_pattern = 0, keyword == "in"
                starts_command = True
            elif starts_command and keyword == "esac":
                cases, in_pattern = max(0, cases - 1), False
            elif starts_command and keyword == "case" and not in_pattern:
                cases, case_words, starts_command = cases + 1, 1, False
            elif names_function:
                names_function, starts_command = False, True
            elif starts_command and keyword == "function":
                names_function, starts_command = True, False
            else:
                starts_command = starts_command and keyword in _BEFORE_COMMAND
            out.append(word)
        if until_bracket:
            raise Broken("no closing bracket")
        return out

    def _word(self) -> Word:
        start = self.pos
        self._may_stop = False
        text: list[str] = []
        length = 0
        quote_at: int | None = None
        dynamic = False

        def add(part: str, *, quoted: bool = False) -> None:
            nonlocal length, quote_at
            if quoted and quote_at is None:
                quote_at = length
            text.append(part)
            length += len(part)

        while self.pos < len(self.text):
            ch = self.text[self.pos]
            if ch == "\\":
                if self._at("\\\n"):
                    self.pos += 2
                    continue
                add(self.text[self.pos + 1 : self.pos + 2], quoted=True)
                self.pos += 2
            elif ch == "'":
                add(self._until_quote(), quoted=True)
            elif ch == '"' or self._at('$"'):
                part, varies = self._double_quoted()
                add(part, quoted=True)
                dynamic = dynamic or varies
            elif self._at("$'") and self._reads_escapes():
                add(self._ansi_quoted(), quoted=True)
            elif ch in "$`" or self._at("<(", ">("):
                part = self._expansion()
                add(part)
                dynamic = dynamic or part != "$"
            elif ch == "(" and re.fullmatch(r"[A-Za-z_]\w*(\[[^]]*\])?\+?=", "".join(text)):
                self.pos += 1
                self.tokens([], until_bracket=True)  # An array: its words are data
                add("(...)", quoted=True)
            elif ch in " \t\n;&|()<>":
                break
            else:
                add(ch)
                self.pos += 1
        joined = "".join(text)
        names_file = quote_at is None and re.fullmatch(r"\d+|\{[A-Za-z_]\w*\}", joined) and self._at("<", ">")
        return Word(joined, quote_at, dynamic, self._place(start), self._may_stop, is_descriptor=bool(names_file))

    def _until_quote(self) -> str:
        start = self.pos + 1
        end = self.text.find("'", start)
        if end < 0:
            raise Broken("no closing quote")
        self.pos = end + 1
        return self.text[start:end]

    def _quoted_but_expanded(self) -> None:
        """In ``"${x:-'$(ls)'}"`` the apostrophes only pair up. The command between them is run."""
        start = self.pos
        inner = self._part(self._until_quote(), start)
        inner.read_input()
        self.nested.extend(inner.nested)

    def _reads_escapes(self) -> bool:
        self.differences.add(DOLLAR)
        return DOLLAR not in self.posix

    def _ansi_quoted(self) -> str:
        found = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.DOTALL).match(self.text, self.pos)
        if found is None:
            raise Broken("no closing quote")
        self.pos = found.end()
        try:
            return found[1].encode("latin-1", "backslashreplace").decode("unicode_escape")
        except UnicodeDecodeError as exc:
            raise Unreadable("unknown escape") from exc

    def _double_quoted(self) -> tuple[str, bool]:
        self.pos += 2 if self._at('$"') else 1
        out: list[str] = []
        dynamic = False
        while self.pos < len(self.text):
            ch = self.text[self.pos]
            if ch == '"':
                self.pos += 1
                return ("".join(out), dynamic)
            if ch == "\\":
                following = self.text[self.pos + 1 : self.pos + 2]
                if following != "\n":
                    out.append(following if following and following in '"$`\\' else ch + following)
                self.pos += 2
            elif ch in "$`" and not self._at('$"', "$'"):
                part = self._expansion(quoted=True)
                out.append(part)
                dynamic = dynamic or part != "$"
            else:
                out.append(ch)
                self.pos += 1
        raise Broken("no closing quote")

    def _expansion(self, *, quoted: bool = False) -> str:
        """Read ``$name``, ``${...}``, ``$((...))``, ``$(...)``, backticks, or ``<(...)``."""
        start = self.pos
        if self._at("$((") and self._sum(start + 3):
            return "$((...))"
        if self._at("$(", "<(", ">("):
            self.pos += 2
            self.nested.append(_read_commands(self.tokens([], until_bracket=True)))
            return "$(...)"
        if self._at("`"):
            found = re.compile(r"`((?:[^`\\]|\\.)*)`", re.DOTALL).match(self.text, start)
            if found is None:
                raise Broken("no closing backtick")
            self.pos = found.end()
            escaped = r'\\([`\\$"])' if quoted else r"\\([`\\$])"
            inner = self._part(re.sub(escaped, r"\1", found[1]), start)
            try:
                self.nested.extend(inner.scripts())
            except Broken as exc:
                raise Unreadable("the shell reads this only when it gets there") from exc
            return "$(...)"
        if self._at("${"):
            self.pos += 2
            self._braces(quoted=quoted)
            return self.text[start : self.pos]
        found = re.compile(r"\$(?:[A-Za-z_]\w*|[0-9@*#?$!_-])").match(self.text, start)
        self.pos = found.end() if found else start + 1
        return found[0] if found else "$"

    def _part(self, text: str, start: int) -> _Lexer:
        """A reader for text that lies at ``start`` in this script."""
        part = _Lexer(text, self.posix, at=self._place(start))
        part.differences = self.differences
        return part

    def _braces(self, *, quoted: bool) -> None:
        """Skip to the end of ``${name:-...}``, whose default value may hold quotes and commands."""
        if re.compile(r"[\s|]").match(self.text, self.pos):
            raise Unreadable("${ command; } of new shells")
        default = re.compile(r"!?(?:\w+|[@*#?$!-])(?:\[[^]]*\])?:?[-=?+]").match(self.text, self.pos)
        self._may_stop = self._may_stop or (default is not None and default[0].endswith("?"))
        while self.pos < len(self.text):
            ch = self.text[self.pos]
            if ch == "}":
                self.pos += 1
                return
            if ch == "\\":
                self.pos += 2
            elif ch == "'" and quoted and default:
                self.differences.add(QUOTES)
                if QUOTES in self.posix:
                    self.pos += 1
                else:
                    self._quoted_but_expanded()
            elif ch == "'":
                self._until_quote()
            elif ch == '"':
                self._double_quoted()
            elif self._at("$'") and not quoted and self._reads_escapes():
                self._ansi_quoted()
            elif ch in "$`":
                self._expansion(quoted=quoted)
            else:
                self.pos += 1
        raise Broken("no closing brace")

    def _sum(self, start: int) -> bool:
        """Read the calculation that begins at ``start``, and the commands in it, up to its ``))``.

        Returns False, and reads nothing, when no ``))`` closes it: then it is a command in brackets.
        """
        if start in self._no_sums:
            return False
        before = (self.pos, len(self.nested))
        self.pos = start
        depth = 0
        try:
            while self.pos < len(self.text):
                ch = self.text[self.pos]
                if ch == "'":
                    self._quoted_but_expanded()
                elif ch == '"':
                    self._double_quoted()
                elif ch in "$`":
                    self._expansion(quoted=True)
                elif ch == ")" and depth == 0:
                    if not self._at("))"):
                        break
                    self.pos += 2
                    return True
                else:
                    depth += (ch == "(") - (ch == ")")
                    self.pos += 2 if ch == "\\" else 1
        except Broken:
            pass
        self.pos = before[0]
        del self.nested[before[1] :]
        self._no_sums.add(start)
        return False

    def _sum_command(self, before: list[_Token]) -> bool:
        """Skip ``((...))``, unless the two brackets open one subshell inside another."""
        start = self.pos
        after_for = bool(before) and _keyword(before[-1]) == "for"
        if BRACKETS in self.posix and not after_for:
            return False
        if not self._sum(start + 2):
            return False
        if not after_for:
            self.differences.add(BRACKETS)
        before.append(Word("((", quote_at=0, at=self._place(start)))
        return True

    def _line(self) -> str:
        end = self.text.find("\n", self.pos)
        end = len(self.text) if end < 0 else end
        line = self.text[self.pos : end]
        self.pos = min(end + 1, len(self.text))
        return line

    def _skip_heredocs(self) -> None:
        """The lines up to the end mark are the input of a command. ``$(...)`` in them is still run."""
        heredocs, self._heredocs = self._heredocs, []
        for mark, quoted, tabs in heredocs:
            start = self.pos
            body: list[str] = []
            while self.pos < len(self.text):
                line = self._line()
                parts = 1
                while not quoted and self.pos < len(self.text) and _goes_on(line):
                    line = line[:-1] + self._line()
                    parts += 1
                if (line.lstrip("\t") if tabs else line) == mark:
                    if parts > 1:
                        raise Unreadable("an end mark in two lines")
                    break
                body.append(line)
            if not quoted:
                inner = self._part("\n".join(body), start)
                try:
                    inner.read_input()
                except Broken as exc:
                    raise Unreadable("the shell reads this only when it gets there") from exc
                self.nested.extend(inner.nested)

    def read_input(self) -> None:
        """Find the commands in the text of a here-document, where quotes mean nothing."""
        self.posix = self.posix | {QUOTES}
        while self.pos < len(self.text):
            ch = self.text[self.pos]
            if ch in "$`":
                self._expansion(quoted=True)
            else:
                self.pos += 2 if ch == "\\" else 1

    def scripts(self) -> list[Script]:
        """The script itself, then every script inside ``$(...)``."""
        own = _read_commands(self.tokens(self.top))
        return [own, *self.nested]


def _goes_on(line: str) -> bool:
    """True when the end of the line is escaped, so that the next one belongs to it."""
    return (len(line) - len(line.rstrip("\\"))) % 2 == 1


def _read_commands(tokens: list[_Token], *, stops_at_errors: bool = False) -> Script:
    script = Script()
    words: list[Word] = []
    before = ";"  # The operator in front of the current command
    open_bodies: list[tuple[int, int, int]] = []  # Of functions: where, and the blocks and brackets around
    just_defined = False
    blocks = 0  # Open if, for, while, and case blocks, and groups in braces
    cases = 0
    brackets = 0
    in_pattern = False  # Between `case x in` or `;;` and the bracket behind the pattern
    in_loop_head = False  # Behind `for x in ...`, whose body may stand in braces
    may_have_left = False  # An `exit` came before, or a command that may fail under `set -e`
    needs_variables = False  # `set -u`: a variable that is not set ends the script
    certain = True
    # Every open block: whether it runs for sure once the script gets there, and its first command
    opened: list[tuple[bool, int]] = []
    closed_from = 0  # The first command of the block that has just been closed
    chain_from = 0  # The first command of a chain such as `a && b | c`
    pos = 0

    def is_reached() -> bool:
        if before in {"(", "{"}:
            return True  # What matters is whether the block is reached
        return before in {";", "\n", "&"} or (before in {"&&", "|", "|&"} and certain)

    def finish(after: str) -> None:
        nonlocal words, certain, may_have_left, stops_at_errors, needs_variables, chain_from
        if not words:
            if before in _BLOCK_ENDS and after in {"&&", "||"}:
                certain = False  # What the whole block returns is not known
            elif before in _BLOCK_ENDS and after == "&":
                leave_behind(closed_from)
            return
        reached = is_reached()
        if before in {";", "\n", "&"}:
            certain = True
        elif before in {"(", "{"}:
            certain = reached
        elif before not in {"&&", "|", "|&"}:
            certain = False
        if before not in {"&&", "||", "|", "|&"}:
            chain_from = len(script.commands)
        reached = reached and not may_have_left and all(runs for runs, _ in opened)
        surely = reached and not blocks and not brackets
        script.commands.append(Command(words, surely, reached))
        if after == "&":
            leave_behind(chain_from)
        names = [w for w in words if not w.assigns] or [Word("")]
        name, args = names[0].text, [w.text for w in names[1:]]
        activates = name in {"source", "."} and bool(args) and is_activation_script(args[0])
        may_fail = name not in _SURE_TO_SUCCEED and not activates
        if after == "||" or (after == "&&" and may_fail):
            certain = False
        if name in _MAY_LEAVE or (stops_at_errors and may_fail) or any(w.may_stop for w in words):
            may_have_left = True
        elif needs_variables and any(re.search(r"\$\{?[A-Za-z_]\w*(?:\}|\b(?![:\w-]))", w.text) for w in words):
            may_have_left = True
        stops_at_errors = stops_at_errors or (name == "set" and _stops_at_errors(args))
        needs_variables = needs_variables or (name == "set" and _stops_at_errors(args, letter="u", word="nounset"))
        words = []

    def leave_behind(first: int) -> None:
        for command in script.commands[first:]:
            command.in_background = True

    def close_block() -> None:
        nonlocal closed_from
        closed_from = opened.pop()[1] if opened else 0

    def define(name: Word) -> None:
        always = before in {";", "\n", "&"}
        script.definitions.append(_Function(name.text, name.at, always and not blocks and not brackets))
        open_bodies.append((name.at, blocks, brackets))

    def close_bodies(at: int) -> None:
        nonlocal just_defined
        while open_bodies and before != "function" and open_bodies[-1][1:] == (blocks, brackets):
            script.bodies.append((open_bodies.pop()[0], at))
            just_defined = True

    while pos < len(tokens):
        tok = tokens[pos]
        pos += 1
        close_bodies(tokens[pos - 2].at if pos > 1 else 0)
        if just_defined and isinstance(tok, _Operator) and not tok.startswith(_REDIRECTIONS):
            just_defined = False
            if tok in ("|", "|&", "&"):  # Defined in a process of its own, and gone with it
                script.definitions[-1].certain = False
        if in_pattern:
            if isinstance(tok, Word) and tok.keyword == "esac":
                in_pattern = False
                close_block()
                blocks, cases = max(0, blocks - 1), max(0, cases - 1)
                before = "esac"
            elif tok == ")" and isinstance(tok, _Operator):
                in_pattern = False
                before = ")"
            continue
        if isinstance(tok, Word):
            keyword = "" if words else tok.keyword
            if keyword in {"if", "while", "until", "{"}:
                if not (keyword == "{" and in_loop_head):
                    blocks += 1
                    runs = keyword == "{" and is_reached()
                    opened.append((runs, len(script.commands)))
                    before = keyword
                else:
                    before = "do"
                in_loop_head = False
            elif keyword == "time" and not _text(tokens[pos] if pos < len(tokens) else _Operator("")).startswith("-"):
                continue
            elif keyword == "time" and _text(tokens[pos]) == "-p":
                pos += 1
            elif keyword in {"then", "else", "elif", "do", "!", "coproc"}:
                in_loop_head = False
                before = keyword
            elif keyword in _BLOCK_ENDS:
                close_block()
                blocks = max(0, blocks - 1)
                cases = max(0, cases - (keyword == "esac"))
                before = keyword
            elif keyword in {"for", "select"}:
                blocks += 1
                opened.append((False, len(script.commands)))
                in_loop_head = True
                if pos < len(tokens) and _text(tokens[pos]) == "((":
                    pos += 1
                    continue
                has_values = pos + 1 < len(tokens) and _keyword(tokens[pos + 1]) == "in"
                while pos < len(tokens) and isinstance(tokens[pos], Word):
                    if not has_values and _keyword(tokens[pos]) == "do":
                        break  # `for x do`
                    pos += 1
            elif keyword == "case":
                blocks, cases = blocks + 1, cases + 1
                opened.append((False, len(script.commands)))
                while pos < len(tokens) and _keyword(tokens[pos]) != "in":
                    pos += 1
                pos += 1
                in_pattern = True
            elif keyword == "function" and pos < len(tokens) and isinstance(tokens[pos], Word):
                define(tokens[pos])
                pos += 1
                if tokens[pos : pos + 2] == ["(", ")"]:
                    pos += 2
                before = "function"
            elif keyword == "[[":
                while pos < len(tokens) and _keyword(tokens[pos]) != "]]":
                    pos += 1
                if pos == len(tokens):
                    raise Broken("no closing ]]", pos - 1)
                pos += 1
                words = [Word("[[")]
            else:
                words.append(tok)
            continue
        if tok.startswith(_REDIRECTIONS):
            if pos >= len(tokens) or not isinstance(tokens[pos], Word):
                raise Broken("redirection without a target", pos - 1)
            pos += 1
            continue
        if tok == "(":
            if words and tokens[pos : pos + 1] == [")"] and len(words) == 1:
                define(words[0])
                words = []
                pos += 1
                before = "function"
                continue
            if words:
                raise Broken("bracket inside a command", pos - 1)
            brackets += 1
            opened.append((is_reached(), len(script.commands)))
            before = "("
            continue
        if tok == "\n" and before == "function" and not words:
            continue
        finish(tok)
        if tok == ")":
            close_block()
            brackets = max(0, brackets - 1)
        elif tok in _CASE_ENDS and cases:
            in_pattern = True
        elif tok == "\n" and before in {"&&", "||", "|", "|&"}:
            if not words and script.commands and _open_ended(tokens, pos - 2):
                continue  # The command goes on in the next line
        before = str(tok)
    finish(";")
    end = tokens[-1].at if tokens else 0
    script.bodies.extend((start, end) for start, _, _ in open_bodies)
    return script


def _open_ended(tokens: list[_Token], pos: int) -> bool:
    """True when the token at ``pos`` is an operator that needs another command, or a line end behind one."""
    while pos >= 0 and isinstance(tokens[pos], _Operator) and tokens[pos] == "\n":
        pos -= 1
    return pos >= 0 and isinstance(tokens[pos], _Operator) and tokens[pos] in ("&&", "||", "|", "|&")


def _keyword(token: _Token) -> str:
    return token.keyword if isinstance(token, Word) else ""


def _text(token: _Token) -> str:
    return token.text if isinstance(token, Word) else str(token)


def is_activation_script(path: str) -> bool:
    """True for the file that ``venv`` and conda put into an environment."""
    name = re.split(r"[\\/]", path)[-1].lower()
    return name in {f"activate{ending}" for ending in ("", ".bat", ".csh", ".fish", ".nu", ".ps1", ".xsh")}


def _stops_at_errors(args: Collection[str], *, letter: str = "e", word: str = "errexit") -> bool:
    """True for the arguments of ``set -e`` and of ``bash -euo pipefail``."""
    return any(re.fullmatch(rf"-[a-zA-Z]*{letter}[a-zA-Z]*", a) for a in args) or word in args


def _find_functions(scripts: list[Script]) -> None:
    """Note at every command which names surely stand for a function there, and not for a program."""
    main = scripts[0]
    names = {f.name for s in scripts for f in s.definitions}
    if not names:
        return
    bodies = [body for s in scripts for body in s.bodies]
    commands = [c for s in scripts for c in s.commands]
    outermost: list[tuple[int, int]] = []
    for start, end in sorted(bodies):
        if not outermost or start >= outermost[-1][1]:
            outermost.append((start, end))
        else:
            outermost[-1] = (outermost[-1][0], max(end, outermost[-1][1]))
    starts = [start for start, _ in outermost]

    def is_inside(at: int) -> bool:
        index = bisect.bisect_left(starts, at) - 1
        return index >= 0 and at <= outermost[index][1]

    inside = {id(c) for c in commands if is_inside(c.at)}
    # What a function runs, it runs at the first call of any function or later
    first_call = min(
        (c.at for c in commands if id(c) not in inside and _may_call(c, names)), default=float("inf")
    )
    unsets = [c.words for c in commands if _is_unset(c)]
    removed = {w.text for words in unsets for w in words}
    varies = any(w.dynamic for words in unsets for w in words)
    sure = [] if varies else [f for f in main.definitions if f.certain and f.name not in removed]
    first_of: dict[str, int] = {}
    for one in sure:
        first_of.setdefault(one.name, one.at)
    for command in commands:
        at = first_call if id(command) in inside else command.at
        name = command.name
        if name is not None and name.text == "trap":  # Its handler may call any of them
            command.functions = frozenset(n for n, defined in first_of.items() if defined < at)
        elif name is not None and first_of.get(name.text, at) < at:
            command.functions = frozenset({name.text})


def _is_unset(command: Command) -> bool:
    """True for ``unset``, also behind ``builtin`` and ``command``."""
    names = [w.text for w in command.words if not w.assigns and w.text not in {"builtin", "command", "-p", "--"}]
    return names[:1] == ["unset"]


def _may_call(command: Command, functions: Collection[str]) -> bool:
    name = command.name
    return name is not None and (name.dynamic or name.text in functions or name.text in {"trap", "eval", ".", "source"})


def _lines_before(tokens: list[_Token], pos: int) -> list[_Token]:
    ends = [i for i, tok in enumerate(tokens[:pos]) if isinstance(tok, _Operator) and tok == "\n"]
    return tokens[: ends[-1]] if ends else []


def _read_as(text: str, posix: frozenset[str], *, stops_at_errors: bool) -> tuple[Script, bool, set[str]]:
    """Read the script as one kind of shell does. Returns whether the script is broken for it as well."""
    lexer = _Lexer(text, posix)
    broken = False
    try:
        tokens = lexer.tokens(lexer.top)
    except Broken:
        broken = True
        tokens = _lines_before(lexer.top, len(lexer.top))
    while True:
        try:
            main = _read_commands(tokens, stops_at_errors=stops_at_errors)
            break
        except Broken as exc:
            broken = True
            tokens = _lines_before(tokens, exc.token)
    _find_functions([main, *lexer.nested])
    for script in lexer.nested:
        main.definitions.extend(script.definitions)
        main.commands.extend(Command(c.words, functions=c.functions) for c in script.commands)
    return (main, broken, lexer.differences)


def read_script(text: str, *, only_bash: bool = False, stops_at_errors: bool = False) -> Script:
    """List the commands of a POSIX or bash script, those inside ``$(...)`` included.

    ``sh`` is another shell on every system. A command that only some shells would run is ``doubtful``.
    """
    if "/dev/tcp/" in text or "/dev/udp/" in text:
        raise Unreadable("network connection of bash itself")
    text = text.replace("\r\n", "\n")
    main, broken, differences = _read_as(text, _READINGS[0], stops_at_errors=stops_at_errors)
    if only_bash or not differences and not broken:
        if broken:
            raise Broken("a quote or bracket is not closed")
        return main
    others = [_read_as(text, posix, stops_at_errors=stops_at_errors) for posix in _READINGS[1:]]
    readings = [(main, broken), *((script, is_broken) for script, is_broken, _ in others)]
    if all(is_broken for _, is_broken in readings):
        raise Broken("a quote or bracket is not closed")
    whole = [script for script, is_broken in readings if not is_broken]
    everywhere = set.intersection(*({c.texts for c in script.commands} for script in whole))
    with_sums = [
        {c.texts for c in script.commands}
        for (script, is_broken), posix in zip(readings, _READINGS)
        if BRACKETS not in posix and not is_broken
    ]
    functions: dict[tuple[str, ...], frozenset[str]] = {}
    for script, _ in readings:
        for command in script.commands:
            functions[command.texts] = functions.get(command.texts, command.functions) & command.functions
    merged = whole[0]
    known = {c.texts for c in merged.commands}
    for script, _ in readings:
        if script is not merged:
            merged.definitions.extend(script.definitions)
            merged.commands.extend(c for c in script.commands if c.texts not in known)
            known.update(c.texts for c in script.commands)
    for command in merged.commands:
        command.functions = functions[command.texts]
        command.doubtful = command.texts not in everywhere
        command.in_a_sum = bool(with_sums) and not any(command.texts in texts for texts in with_sums)
        command.certain = command.certain and not command.doubtful and len(whole) == len(readings)
    return merged


def read_windows_script(text: str) -> Script:
    """List the commands of a ``cmd /c`` or simple PowerShell line."""
    if re.search(r"`|\$\(|<<|@[\"']|\{", text):
        raise Unreadable("needs a shell to tell what will run")
    tokens: list[_Token] = []
    pattern = re.compile(r'\s+|(&&|\|\||[;&|()\n]|\d?>>?(?:&\d)?|<)|((?:"[^"]*"|\^.|[^\s"&|;()<>^])+)')
    pos = 0
    text = text.strip()
    while pos < len(text):
        found = pattern.match(text, pos)
        if found is None:
            raise Unreadable("no closing quote")
        pos = found.end()
        if found[1]:
            op = found[1].lstrip("0123456789")
            if "&" in op and op.startswith(">"):
                continue  # 2>&1 has no target of its own
            tokens.append(_Operator(";" if op == "&" else op))
        elif found[2]:
            word = found[2]
            at = 0 if '"' in word or "^" in word else None
            plain = re.sub(r"\^(.)", r"\1", word.replace('"', ""))
            tokens.append(Word(plain, at, dynamic="$" in word or bool(re.search(r"%\w+%", word))))
    at_start = [pos == 0 or isinstance(tokens[pos - 1], _Operator) for pos in range(len(tokens))]
    if any(start and _text(tok).lower() in {"if", "for"} for start, tok in zip(at_start, tokens)):
        raise Unreadable("cmd writes them in another way than the shells below")
    return _read_commands(tokens)
