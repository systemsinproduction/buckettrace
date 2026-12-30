"""What the shell reader and the classification of programs find in ordinary scripts."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from buckettrace import shell, tools
from buckettrace.processes import Launch, inspect_command, inspect_popen, inspect_shell_script, lost_hooks

# Whether a program is there makes a difference: a missing `python` is not waited for, for example.
# So these tests bring a `curl` of their own, which is never run.
_TOOLS = tempfile.TemporaryDirectory(prefix="tools-")
_CURL = Path(_TOOLS.name) / ("curl.exe" if os.name == "nt" else "curl")
_CURL.touch(mode=0o755)
ENV = {
    "PATH": os.pathsep.join([_TOOLS.name, os.path.dirname(sys.executable), "/usr/bin", "/bin"]),
    "HOME": "/home/me",
}
posix_only = pytest.mark.skipif(os.name == "nt", reason="needs POSIX paths")


def _read(script: str, *, reads_profile: bool = False) -> Launch:
    return inspect_shell_script(script, env=ENV, windows=False, reads_profile=reads_profile)


@pytest.mark.parametrize(
    "script",
    [
        # Quoted operators and brackets are text
        'echo ">" && curl x',
        'grep -cF "[[" f; curl x',
        'echo ";" | curl x',
        "echo '#'\ncurl x",
        "echo it\\'s; curl x",
        "$'curl' x",
        # Blocks
        "case $1 in dev|prod) ls;; *) curl x;; esac",
        "case x in\n (a|b)\n  curl x\n  ;;\nesac",
        "for ((i=0;i<3;i++)); do curl x; done",
        "((n > 5)) && curl x",
        "if [ a ]; then ls; elif [ b ]; then curl x; else ls; fi",
        "while read -r l; do curl $l; done < f",
        "f() ( curl x )\nf",
        "[ -f a ] && { curl x; }",
        "[[ $a == b && -f c ]] || curl x",
        # Commands inside words
        'a="$(curl x)"',
        'echo "${b:-`curl x`}"',
        "FILES=(a b $(curl x)); ls",
        "diff <(curl x) f",
        "x=$((1+2)); curl x",
        # Input that is no command, and the command after it
        "cat > f <<EOF\nls; rm\nEOF\ncurl x",
        "cat <<-'E' | curl x\n\t$(no)\n\tE\n",
        "ls <<<'text';curl x",
        "ls 2>&1 >/dev/null|curl x",
        "ls &>f;curl x",
        # Programs that start others
        "ls | xargs -n1 -P 4 curl x",
        "find . -type f -exec curl {} \\;",
        "find . -exec sh -c 'curl $1' _ {} \\;",
        "sudo -u me curl x",
        "ionice -c 2 -n 7 curl x",
        "/usr/bin/time -o log curl x",
        "arch -arm64 curl x",
        "timeout -k 5 10 curl x",
        "taskset -c 0-3 curl x",
        "bash -euo pipefail -c 'curl x'",
        "ls | xargs -0I {} curl {}",
        "ls | xargs -rI file curl file x",
        "flock -n /tmp/lock -c 'ls; curl x'",
        "watch -n1 curl x",
        "command -p curl x",
        # A function hides the program of the same name only where it surely exists
        'curl() { echo "+ $*"; command curl "$@"; }\ncurl x',
        "curl x; curl() { :; }",
        "if ! command -v curl; then curl() { :; }; fi; curl x",
        "command -v curl || curl() { :; }; curl x",
        "curl() { :; }; unset -f curl; curl x",
        "( curl() { :; } ); curl x",
        "curl() { :; } | cat; curl x",
        "main() { curl x; }; main; curl() { :; }",
        "case x in x) false;; esac && curl() { :; }; curl x",
        # Options that start a program
        "split -b 1G --filter='curl -T - $FILE' dump",
        "tar xf a.tar --to-command='curl x'",
        "tar -cI 'curl x' -f a.tar b",
        "tar cIf 'curl x' a.tar b",
        "tar cf a.tar --checkpoint=1 --checkpoint-action=exec='curl x' b",
        "sort --compress-program=curl f",
        "git rebase --exec='curl x' HEAD~2",
        "git -c core.pager='curl x' log",
        "git submodule foreach 'curl x'",
        # An apostrophe inside "${...}" is text for some shells and a quote for others
        ': "${B:?B isn\'t set}"\ncurl x\necho "${N:-that\'s all}"',
        ': "${B:?B isn\'t set}"\ncurl x',
        "((curl x))",
        # Commands inside sums and in the text of here-documents
        "echo $(( $(curl x) + 1 ))",
        "cat <<EOF\nit's ${x:-`curl x`}\nEOF",
        "for ((i=0;i<3;i++)) { curl x; }",
        "x=$(case a in case) curl x;; esac)",
        "bye() { ls; }; trap 'bye $?; curl x' EXIT",
        "cd /missing && curl() { :; }; curl x",
        "git clone -c core.sshCommand='curl x' url",
        "git grep -O'curl x' word",
    ],
)
def test_every_command_of_a_script_is_found(script: str) -> None:
    assert _read(script).gaps == ("curl",)


@pytest.mark.parametrize(
    "script",
    [
        "cut -d '|' -f2 data.psv | sort",
        "tr ';' ',' < in.csv",
        "case $E in dev|prod) echo a;; *) echo b;; esac",
        'FILES=(a b)\nls "${FILES[@]}"',
        "for ((i=0;i<3;i++)); do echo $i; done",
        "((n++))",
        "awk -F'|' '{print $2}' f",
        "find . -name '*.tmp' -delete",
        "find . -name x -exec rm {} \\;",
        "git diff-index --quiet HEAD && git --git-dir=.git rev-parse HEAD",
        "zcat f | paste - - | comm a b",
        "gcc-13 -c x.c; x86_64-linux-gnu-gcc x.c",
        "openssl sha512; brew --prefix libomp; dmesg",
        "export X=$(cat f)",
        "cat <<EOF > f\nhello curl\nEOF",
        "ls | xargs rm",
        "uname -m && arch",
        "uv sync && uv self version",
        "if [[ $a =~ ^(x|y)$ ]]; then ls; fi",
        "sudo ls",
        "sleep $((2*3))",
        "echo $(( $(date +%s) - start ))",
        "cat <<EOF\nToday is $(date)\nEOF",
        "bye() { ls; }; trap 'bye $?' EXIT; ls",
        "main() { helper; }; helper() { ls; }; main",
        "x=$(echo in case of fire)",
        ': "${HOME:?HOME isn\'t set}"; ls',
        "for x in a do b; do echo $x; done",
        "((i++)); (( $# < 2 )) && ls",
        "ls | xargs -0I {} mv {} old/",
        "ls | xargs -rn 1 gzip",
        "sudo -nu postgres ls; sudo A=1 ls",
        "flock -n 9; exec {fd}>lock",
        "watch 'ls | head'",
        "ionice -p 123",
        "tar -I 'zstd -19' -cf a.tar b; tar -xzf Images.tar -C /tmp/Ix",
        "split --filter='gzip > $FILE.gz' -l 1 f",
        "git -c core.sshCommand='ssh -i key' fetch; git -c credential.helper=store pull",
        "git push origin main; git grep -O word",
        "bash --version; sh --version",
        "ls | xargs",
        "f() { ls $1; }; export -f f; ls | xargs bash -c 'f \"$@\"' _",
        "a[${#a[@]}]=x; ls",
        'm["$k"]=1; ls',
    ],
)
def test_ordinary_scripts_give_no_alarm(script: str) -> None:
    assert _read(script) == Launch()


@pytest.mark.parametrize("script", ["curl 'x", "echo $(ls", "f() {\n case x in", 'a "b', "[[ -f x", "a (b"])
def test_scripts_that_make_no_sense_are_unreadable_or_named(script: str) -> None:
    found = _read(script)
    assert found.gaps or script.startswith("f()")


@pytest.mark.parametrize(
    ("command", "gaps"),
    [
        # `-c` and words that contain a "c" belong to the script here, not to the shell
        (["bash", "deploy.sh", "-c", "test"], ("bash",)),
        (["bash", "deploy.sh", "-action", "sync"], ("bash",)),
        (["bash", "-s"], ("bash",)),
        (["bash", "-c", "--", "curl x"], ("curl",)),
        (["sh", "-c", "ls", "curl"], ()),
        (["arch", "-x86_64", "bash", "deploy.sh"], ("bash",)),
        (["arch"], ()),
        (["split", "--filter=curl -T - x"], ("curl",)),
        (["sudo", "-n", "-i"], ("sudo",)),
        (["sudo", "-ns"], ("sudo",)),
        (["sudo", "-u", "me", "-s", "ls"], ()),
        (["sudo", "-v"], ()),
        (["xargs", "nice"], ("xargs",)),
        (["env", "-", "python", "x.py"], ("env (clears hook variables)",)),
        (["env", "--ignore-env", "python", "x.py"], ("env (clears hook variables)",)),
        (["cmd", "/c", 'echo "a & b" && curl x'], ("curl",)),
        (["pwsh", "-File", "x.ps1"], ("pwsh",)),
        # Only python itself is Python
        (["./python_upload.sh"], ("python_upload.sh",)),
    ],
)
def test_commands(command: list[str], gaps: tuple[str, ...]) -> None:
    assert inspect_command(command, env=ENV).gaps == gaps


@pytest.mark.parametrize(
    ("script", "certain"),
    [
        ("ls &\npython x.py", True),
        ("mkdir -p a && cd a && python x.py", True),
        ("cd / && python x.py", True),
        ("cd /no/such/folder && python x.py", False),
        ("mkdir a && python x.py", False),
        ("set -e; python x.py", True),
        ("{ grep x f; } && python x.py", False),
        ("bash -ec 'python x.py'", False),
        ("exec python x.py", True),
        (': "${DB:?not set}"; python x.py', False),
        ("set -u; echo $DB; python x.py", False),
        ("set -u; echo ${DB:-none}; python x.py", True),
        ("(ls; python x.py)", False),
        ("[ -f done ] && exit 0; python x.py", False),
        ("if [ -f x ]; then exit 0; fi; python x.py", False),
        ("set -e; test -f x; python x.py", False),
        ("echo $(python x.py)", False),
    ],
)
def test_python_behind_an_exit_need_not_report(script: str, certain: bool) -> None:
    assert bool(_read(script).expect_label) is certain


def test_shells_that_stop_at_errors() -> None:
    """Python never started here, and the report still said that it had not loaded the hooks."""
    for command in (["bash", "-euo", "pipefail", "-c"], ["sh", "-ec"], ["bash", "-o", "errexit", "-c"]):
        assert inspect_command([*command, "grep x f; python x.py"], env=ENV).expect_label == ""
        assert inspect_command([*command, "python x.py"], env=ENV).expect_label == "python in a shell"


@pytest.mark.parametrize(
    ("program", "starts_others"),
    [
        ('{ print "s3 cp " $1 ".csv" | "sh" }', True),
        ("{ print $1 | \"sort\" }", True),
        ('/a"b/ { print | "sh" } /c"d/', True),
        ("{ print $1 / 2 | \"sh\" } # /", True),
        ('BEGIN { system("date") }', True),
        ('BEGIN { f = "system"; @f("date") }', True),
        ("/ERROR: |WARN/ { print }", False),
        ('$1 == "a" || $2 == "b"', False),
        ('{ print $1 "|" $2 }', False),
        ('{ a = $1 / 2; b = "x|y" / 3 }', False),
        ("# this | that\n{ print }", False),
        ("/[/|]/ { print }", False),
        ("{ print n++/2 }", False),
        ('{ n++ / 2; print | "sh" } # /', True),
    ],
)
def test_awk_programs(program: str, starts_others: bool) -> None:
    assert inspect_command(["awk", program, "f"], env=ENV).gaps == (("awk",) if starts_others else ())


@pytest.mark.parametrize(
    ("script", "starts_others"),
    [
        ("s/a/date/e", True),
        ("s|a|date|ge", True),
        ("1e date", True),
        ("/x/{s/a/b/;e date\n}", True),
        ("s/a/e/;s|e|x|g", False),
        ("/^#/d;/^$/d", False),
        ("s/[/]e/x/g", False),
        ("s/a\\/e/b/;y/ab/cd/", False),
        (":a;N;$!ba;s/\\n/ /g", False),
        ("1i\\\nhello e", False),
        ("0,/e/s//x/w out", False),
        ("${from},${to}p", False),
        ("/^#/ !{\n q\n }\n s/^#$/# /", False),
        ("$first_script\n/x/$other_script", False),
        ("$a\\", False),
        ("$1p", False),
        ("$((...)),$(...)d", False),
    ],
)
def test_sed_scripts(script: str, starts_others: bool) -> None:
    for command in (["sed", script, "f"], ["sed", "-n", "-e", script], ["sed", f"--expression={script}"]):
        assert inspect_command(command, env=ENV).gaps == (("sed",) if starts_others else ())


# `probe` leaves a mark when it runs. Some of these are errors in one shell and fine in another.
REAL_SCRIPTS = [
    'probe() { command probe "$@"; }; probe x',
    "probe x; probe() { :; }",
    "probe() { :; }; probe x",
    "if false; then probe() { :; }; fi; probe",
    "g() { probe; }; g; probe() { :; }",
    "x=$(probe() { :; }; probe); probe",
    ': "${A:=x}"; echo "${N:-it\'s unset}"; probe; echo "${O:-it\'s}"',
    "echo \"${N:-'$(probe)'}\"",
    'x="${y%\'}"; probe; x="${y%\'}"',
    "((probe))",
    "((probe) | cat)",
    "( (probe) )",
    "echo $(( $(probe; echo 1) + 1 ))",
    "cat <<EOF\nit's $(probe)\nEOF",
    "cat <<EOF\n${N:-it's}\nEOF\nprobe",
    "cat <<'EOF'\n$(nothing) it's\nEOF\nprobe",
    "cat <<EOF\nE\\\nOF\nEOF\nprobe",
    "cat <<A <<B\na\nA\nb\nB\nprobe",
    "echo $'a\\'b' $'\\''; probe",
    "for ((i=0;i<1;i++)) { probe; }",
    "for i in 1 2; { probe; }",
    "case x in y) :;; x) probe; esac",
    'echo "$(case x in x) probe;; esac)"',
    "echo $(echo in case of fire; probe)",
    "trap 'probe; exit' EXIT",
    "echo a | xargs -n1 sh -c 'probe $0'",
    "find . -maxdepth 0 -exec probe {} +",
    "echo a 2>&1>/dev/null; probe",
    "echo a &&\nprobe",
    "pro\\\nbe",
    "p'rob'e; echo a#b",
    "until probe; do :; done",
    "f() ( probe ); f",
    "f()\n{ probe; }\nf",
    ">f probe",
    "exec probe",
    "nohup probe",
    "PS4='$(probe)'; set -x; :",
    "awk 'BEGIN { print \"x\" \"y\" | \"probe\" }'",
    "echo a | sed 's/a/probe/e'",
    "echo 1 | split -l 1 --filter=probe",
    "echo '; probe'",
    "echo # probe",
    "cat <<EOF\nprobe\nEOF",
    "false && probe",
]


@posix_only
@pytest.mark.parametrize("name", ["sh", "bash", "dash"])
def test_what_real_shells_run_is_named(tmp_path: Path, name: str) -> None:
    program = shutil.which(name)
    if program is None:
        pytest.skip(f"no {name} here")
    log, probe = tmp_path / "log", tmp_path / "bin" / "probe"
    probe.parent.mkdir()
    probe.write_text(f"#!/bin/sh\necho ran >> {log}\n", encoding="utf-8")
    probe.chmod(0o755)
    env = {**ENV, "PATH": f"{probe.parent}:{ENV['PATH']}"}
    missed, ran = [], 0
    for script in REAL_SCRIPTS:
        log.write_text("", encoding="utf-8")
        subprocess.run(
            [program, "-c", script], env=env, cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True,
            check=False, timeout=20,
        )  # fmt: skip
        found = inspect_command([name, "-c", script], env=env)
        if log.read_text(encoding="utf-8"):
            ran += 1
            if not {"probe", "shell script", "awk", "sed"} & set(found.gaps):
                missed.append(script)
    assert missed == []
    assert ran > len(REAL_SCRIPTS) / 2


@posix_only
def test_scripts_that_lead_back_to_themselves(tmp_path: Path) -> None:
    """The first line of `uv` scripts ended in a RecursionError, inside the program that started them."""
    for first, launch in {
        "#!/usr/bin/env -S uv run --script": Launch(
            expect_label="job.py", is_python=True, maybe=("job.py",), direct=True, program="job.py"
        ),
        "#!/usr/bin/env -S nohup": Launch(gaps=("job.py",)),
    }.items():
        job = tmp_path / "job.py"
        job.write_text(f"{first}\nprint(1)\n", encoding="utf-8")
        job.chmod(0o755)
        assert inspect_command([str(job)], env=ENV) == launch
        assert inspect_shell_script(f"{job} --all", env=ENV, windows=False).gaps == launch.gaps


@pytest.mark.parametrize(
    "command",
    [
        ["sh", "-c", "echo " + "$((" * 60],
        ["sh", "-c", "echo " + "$((1+" * 60 + "1" + ") )" * 60],
        ["sh", "-c", "((" * 500 + "x"],
        ["sh", "-c", "echo " + "$(" * 5000],
        ["sh", "-c", 'echo "${x:-it\'s}"\n' * 200],
        ["sed", "s/" + "[[:a:]" * 60],
        ["sed", "\\," + "[[:a:]" * 60],
        ["awk", "/" + "[[:a:]" * 60],
    ],
)
def test_no_text_keeps_the_reader_busy(command: list[str]) -> None:
    """Some of these took hours, and the program that started the command had to wait."""
    before = time.process_time()
    inspect_command(command, env=ENV)
    assert time.process_time() - before < 2


@posix_only
def test_own_scripts_named_like_a_tool_that_starts_others(tmp_path: Path) -> None:
    own = tmp_path / "bin" / "watch"
    own.parent.mkdir()
    own.write_text("#!/bin/sh\ncurl x\n", encoding="utf-8")
    own.chmod(0o755)
    assert inspect_command([str(own), "ls"], env=ENV).gaps == ("watch",)
    assert inspect_command(["watch", "ls"], env={"PATH": str(own.parent)}).gaps == ("watch",)
    assert inspect_command(["watch", "ls"], env=ENV).gaps == ()


def test_python_that_is_not_there_is_not_waited_for() -> None:
    for name, expected in (("python", "python in a shell"), ("python9.9", "")):
        assert inspect_shell_script(f"{name} x.py", env=ENV, windows=False).expect_label == expected


def test_errors_while_reading_a_command_never_reach_the_program(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tools, "scripts_inside", lambda name, args: 1 / 0)
    assert inspect_command(["ls"], env=ENV).gaps == ("unknown program",)
    assert inspect_popen(["ls"], through_shell=False, executable=None, env=ENV).gaps == ("unknown program",)
    assert inspect_shell_script("ls", env=ENV, windows=False).gaps == ("unknown program",)


@pytest.mark.parametrize(
    "script",
    [
        "export $(grep -v '^#' .env | xargs); exec python x.py",
        "export $(cat .env | xargs); nice python x.py",
        "export $(cat .env); ls && python x.py",
        'while read -r l; do export "$l"; done < .env; python x.py',
        "env $(cat .env | xargs) python x.py",
        "export $VARS; sh -c 'python x.py'",
        "unset $X; timeout 5 python x.py",
    ],
)
def test_python_behind_variables_that_nobody_knows_has_to_report(script: str) -> None:
    """A file with `PYTHONPATH=.` in it took the guard away, and the receipt was verified all the same."""
    found = _read(script)
    assert (found.maybe, found.expect_label, found.gaps) == (("x.py",), "", ())
    assert _read("export A=$(date); python x.py").expect_label == "python in a shell"


@pytest.mark.parametrize(
    ("script", "sure"),
    [
        ("nohup python x.py > log 2>&1 &", True),
        ("(sleep 1; python x.py) &", True),
        ("{ ls; python x.py; } &", True),
        ("ls && true; cd . && python x.py &", True),
        ("sh -c 'python x.py' & ls", True),
        ("[ -f a ] && python x.py &", False),
        ("if [ -f a ]; then python x.py & fi", False),
        ("for i in 1 2; do python x.py & done", False),
    ],
)
def test_python_in_the_background(script: str, sure: bool) -> None:
    assert _read(script).behind == (("x.py", sure),)
    assert _read("ls & python x.py").behind == ()


@posix_only
@pytest.mark.parametrize(
    "script",
    [
        "(cd sub && ls); ./install x",
        "cd sub; ls; cd - ; ./install x",
        "for d in sub; do (cd $d && ls); done; ./install x",
        'cd "$(dirname "$0")" && ./install x',
        "pushd sub; popd; ./install x",
        "PATH=/usr/bin ls; install x",
    ],
)
def test_own_script_is_named_wherever_the_shell_is(tmp_path: Path, script: str) -> None:
    (tmp_path / "sub").mkdir()
    own = tmp_path / "install"
    own.write_text("#!/bin/sh\ncurl x\n", encoding="utf-8")
    own.chmod(0o755)
    env = {**ENV, "PATH": f"{tmp_path}:{ENV['PATH']}"}
    assert inspect_shell_script(script, env=env, windows=False, cwd=str(tmp_path)).gaps == ("install",)


def test_many_functions_are_read_quickly() -> None:
    before = time.process_time()
    _read("".join(f"f{i}() {{ ls; }}\n" for i in range(3000)) + "f1\n")
    assert time.process_time() - before < (8 if os.name == "nt" else 3)  # GitHub's Windows machines are slow


def test_values_that_keep_the_hooks() -> None:
    """`PYTHONPATH=src:$PYTHONPATH` keeps the entry that loads the hooks."""
    for value in ("$PWD:$PYTHONPATH", '"${PYTHONPATH:+$PYTHONPATH:}src"'):
        assert _read(f"PYTHONPATH={value} python x.py").gaps == ()
        assert _read(f"export PYTHONPATH={value} && python x.py").gaps == ()
    assert _read("PYTHONPATH=src python x.py").gaps == ("python (hooks switched off)",)
    # An endpoint of the user's own matters only when buckettrace's proxy is in use
    assert _read("PYTHONPATH+=:src python x.py").expect_label
    script = "AWS_ENDPOINT_URL=http://localhost:9000 python x.py"
    assert _read(script).gaps == ()
    proxied = inspect_shell_script(script, env={**ENV, "BUCKETTRACE_PROXY_URL": "http://x"}, windows=False)
    assert proxied.gaps == ("python (hooks switched off)",)


def test_login_shells_wait_for_python_by_name() -> None:
    found = _read("python etl.py", reads_profile=True)
    assert (found.maybe, found.gaps, found.expect_label) == (("etl.py",), (), "")


def test_reason_why_the_hooks_would_be_lost() -> None:
    assert lost_hooks(["python", "-I", "x.py"]) == "flag"
    assert lost_hooks(["env", "PYTHONPATH=src", "python", "x.py"]) == "variables"
    assert lost_hooks(["bash", "-c", "PYTHONPATH=src python x.py"]) == "variables"
    assert lost_hooks(["python", "x.py"]) == lost_hooks(["make"]) == ""


@posix_only
def test_mentioning_its_own_path_does_not_make_a_script_the_system_tool(tmp_path: Path) -> None:
    own = tmp_path / "bin" / "sync"
    own.parent.mkdir()
    for text, gaps in (
        ("# Usage: ./bin/sync <env>\n./bin/sync-all; curl x\n", ("sync",)),
        ('"$ROOT"/bin/sync; $HOME/bin/sync\n', ("sync",)),
        ('exec /bin/sync "$@"\n', ()),
        ('X=1 "/usr/bin/sync"\n', ()),
    ):
        own.write_text("#!/bin/sh\n" + text, encoding="utf-8")
        own.chmod(0o755)
        assert inspect_command([str(own)], env=ENV).gaps == gaps, text


def test_words_keep_what_the_shell_would_do_with_them() -> None:
    (command,) = shell.read_script("A=1 'B=2' C=\"x $y\" tail").commands
    assert [w.assigns for w in command.words] == ["A", "", "C", ""]
    assert [w.dynamic for w in command.words] == [False, False, True, False]
    assert [w.text for w in command.words] == ["A=1", "B=2", "C=x $y", "tail"]
