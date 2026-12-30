"""Failures found in 0.1.0 by running it against real SDKs and servers. Standard library only."""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import http.client
import json
import multiprocessing
import os
import pickle
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import types
from pathlib import Path
from typing import Any

import pytest

import buckettrace
from buckettrace import callers, coverage, journal
from buckettrace.analyzer import analyze_events, diff_report_dicts
from buckettrace.children import CHILD_GUARDS
from buckettrace.hooks import GuardSession, TraceRecorder
from buckettrace.models import BucketBudgetExceededError, BucketWriteBlockedError, StorageEvent
from buckettrace.policy import PolicyConfig, PolicyEngine, load_policy_toml
from buckettrace.pricing import event_egress_cost
from buckettrace.processes import inspect_command, inspect_shell_script
from buckettrace.proxy import StorageEndpointProxy
from buckettrace.uri import (
    classify_botocore_operation,
    describe_native_write,
    parse_http_storage_request,
)
from tests.test_hooks_and_proxy import _MockStorageServer

PUT = (
    "import sys, urllib.request as u\n"
    "u.urlopen(u.Request(sys.argv[1], data=b'x', method='PUT')).read()\n"
)
posix_only = pytest.mark.skipif(os.name == "nt", reason="needs POSIX process calls")


def _host(server: _MockStorageServer) -> str:
    return server.url.split("//", 1)[1]


def _run(args: list[str], *command: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "run", *args, "--", *command],
        capture_output=True,
        text=True,
        check=False,
    )


def _writes(server: _MockStorageServer) -> list[str]:
    return [path for method, path, _ in server.received if method == "PUT"]


# --- Child processes -------------------------------------------------------------------------


def test_guard_covers_python_children(tmp_path: Path) -> None:
    """0.1.0 let a child of guard() write to a protected bucket and still said VERIFIED."""
    script = tmp_path / "job.py"
    script.write_text(PUT, encoding="utf-8")
    before = dict(os.environ)
    with _MockStorageServer() as server:
        with buckettrace.guard(deny_write=["s3://prod-*"], custom_hosts=[_host(server)]) as session:
            denied = subprocess.run(
                [sys.executable, str(script), f"{server.url}/prod-x/a"], capture_output=True, text=True
            )
            # An explicit environment without the hook variables must not be a way out
            clean_env = {k: v for k, v in before.items() if not k.startswith("BUCKETTRACE_")}
            denied_env = subprocess.run(
                [sys.executable, str(script), f"{server.url}/prod-x/b"], env=clean_env, capture_output=True
            )
            subprocess.run([sys.executable, str(script), f"{server.url}/scratch/a"], check=True)
        assert _writes(server) == ["/scratch/a"]
    assert denied.returncode != 0 and "BucketWriteBlockedError" in denied.stderr
    assert denied_env.returncode != 0
    report = session.report
    assert (report.blocked_calls, report.put_calls) == (2, 1)
    assert report.receipt.verified_zero_protected_writes is True
    assert {e.caller_file for e in report.events} == {"job.py"}
    assert dict(os.environ) == before


def test_pytest_plugin_covers_python_children(tmp_path: Path) -> None:
    job = tmp_path / "job.py"
    job.write_text(PUT, encoding="utf-8")
    with _MockStorageServer() as server:
        test_file = tmp_path / "test_pipeline.py"
        test_file.write_text(
            "import subprocess, sys\n"
            "def test_pipeline():\n"
            f"    subprocess.run([sys.executable, {str(job)!r}, {server.url + '/prod-x/a'!r}])\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(test_file),
                "--buckettrace-deny-write", "s3://prod-*",
                "--buckettrace-custom-host", _host(server),
                "--buckettrace-receipt", str(tmp_path / "receipt.json"),
            ],
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        assert _writes(server) == []
    assert proc.returncode == 1, proc.stdout
    receipt = json.loads((tmp_path / "receipt.json").read_text(encoding="utf-8"))
    assert receipt["mutating_calls_blocked"] == 1


def test_pytest_plugin_guards_conftest_and_the_very_end(tmp_path: Path) -> None:
    """0.1.0 started after conftest.py had run and stopped before the last hooks and exit handlers."""
    with _MockStorageServer() as server:
        (tmp_path / "conftest.py").write_text(
            "import atexit, http.client\n"
            "def put(key):\n"
            f"    conn = http.client.HTTPConnection({_host(server)!r})\n"
            "    try: conn.request('PUT', '/prod-x/' + key, body=b'x'); conn.getresponse()\n"
            "    except Exception as exc: print(type(exc).__name__, key, flush=True)\n"
            "put('import')\n"
            "def pytest_configure(config): put('configure')\n"
            "def pytest_unconfigure(config): put('unconfigure')\n"
            "atexit.register(put, 'atexit')\n",
            encoding="utf-8",
        )
        (tmp_path / "test_ok.py").write_text("def test_ok(): pass\n", encoding="utf-8")
        receipt = tmp_path / "receipt.json"
        proc = subprocess.run(
            [
                sys.executable, "-m", "pytest", "-q", "-s", "-p", "no:cacheprovider", str(tmp_path),
                "--buckettrace-deny-write", "s3://prod-*",
                "--buckettrace-custom-host", _host(server),
                "--buckettrace-receipt", str(receipt),
            ],
            capture_output=True, text=True, check=False, cwd=tmp_path,
        )  # fmt: skip
        assert _writes(server) == []
    assert proc.returncode == 1, proc.stdout
    assert proc.stdout.count("BucketWriteBlockedError") == 4, proc.stdout
    assert json.loads(receipt.read_text(encoding="utf-8"))["mutating_calls_blocked"] == 4


def test_nested_guards_reach_children_and_end_in_any_order(tmp_path: Path) -> None:
    script = tmp_path / "job.py"
    script.write_text(PUT, encoding="utf-8")

    def child(bucket: str) -> bool:
        cmd = [sys.executable, str(script), f"{server.url}/{bucket}/a"]
        return subprocess.run(cmd, capture_output=True).returncode == 0

    before = dict(os.environ)
    with _MockStorageServer() as server:
        hosts = [_host(server)]
        outer = GuardSession(PolicyConfig(deny_write=["s3://prod-*"], custom_hosts=hosts)).start()
        inner = GuardSession(PolicyConfig(allow_write=["s3://ok*", "s3://prod-*"], custom_hosts=hosts)).start()
        assert [child("prod-x"), child("other"), child("ok")] == [False, False, True]
        outer.stop()
        assert [child("prod-x"), child("other")] == [True, False]
        inner.stop()
        assert child("other") is True
    assert dict(os.environ) == before
    assert CHILD_GUARDS._root is None


def test_children_that_outlive_the_guard_or_predate_it(tmp_path: Path) -> None:
    code = "import sys, time; print('up', flush=True); time.sleep(30)"
    with buckettrace.guard(read_only=True) as session:
        child = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)
        assert child.stdout is not None and child.stdout.readline().strip() == b"up"
    child.kill()
    child.communicate()
    assert session.report.unmonitored_programs == ["a child process that is still running"]
    assert session.report.receipt.verified_zero_protected_writes is False

    with concurrent.futures.ProcessPoolExecutor(1, multiprocessing.get_context("spawn")) as pool:
        pool.submit(int, "1").result()
        with buckettrace.guard(read_only=True) as session:
            pool.submit(int, "1").result()  # This worker has never heard of the guard
    assert session.report.unmonitored_programs == ["a worker process started before the guard"]
    assert session.report.receipt.verified_zero_protected_writes is False


@posix_only
def test_empty_pythonpath_entries_survive(tmp_path: Path) -> None:
    """An empty entry means the current folder. Dropping it broke imports."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "helper_in_cwd.py").write_text("value = 1\n", encoding="utf-8")
    job = tmp_path / "scripts" / "job.py"
    job.write_text("import helper_in_cwd; print('ok', helper_in_cwd.value)\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "run", "--read-only", "--", sys.executable, str(job)],
        cwd=tmp_path, env={**os.environ, "PYTHONPATH": ":src"}, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert proc.returncode == 0 and "ok 1" in proc.stdout, proc.stderr


@pytest.mark.skipif(shutil.which("bash") is None or os.name == "nt", reason="needs bash")
def test_login_shell_that_resets_pythonpath_is_noticed(tmp_path: Path) -> None:
    (tmp_path / ".bash_profile").write_text("export PYTHONPATH=/somewhere\n", encoding="utf-8")
    code = f"import subprocess; subprocess.run(['bash', '-lc', {sys.executable + ' -c pass'!r}])"
    proc = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "run", "--read-only", "--", sys.executable, "-c", code],
        env={**os.environ, "HOME": str(tmp_path)}, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert proc.returncode == 2
    assert "python -c (did not load the hooks)" in proc.stderr


@posix_only
@pytest.mark.parametrize(("name", "code"), [("SIGINT", 0), ("SIGTERM", 143)])
def test_signals_leave_the_job_in_charge_and_still_give_a_report(
    tmp_path: Path, name: str, code: int
) -> None:
    job = tmp_path / "job.py"
    job.write_text(
        "import time\n"
        "try: print('up', flush=True); time.sleep(30)\n"
        "except KeyboardInterrupt: time.sleep(0.3); print('cleanup done', flush=True)\n",
        encoding="utf-8",
    )
    receipt = tmp_path / "receipt.json"
    proc = subprocess.Popen(
        [sys.executable, "-m", "buckettrace.cli", "run", "--read-only", "--receipt-out", str(receipt),
         "--", sys.executable, str(job)],
        stdout=subprocess.PIPE, text=True, start_new_session=True,
        # Shells start background jobs with Ctrl-C ignored, and children inherit that
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
    )  # fmt: skip
    assert proc.stdout is not None and proc.stdout.readline().strip() == "up"
    if name == "SIGINT":  # A terminal sends Ctrl-C to the whole group
        os.killpg(proc.pid, signal.SIGINT)
    else:
        proc.send_signal(signal.SIGTERM)
    out, _ = proc.communicate(timeout=30)
    assert proc.returncode == code
    assert ("cleanup done" in out) is (name == "SIGINT")
    assert json.loads(receipt.read_text(encoding="utf-8"))["verified_zero_protected_writes"] is True


@pytest.mark.parametrize("flag", ["-I", "-E", "-S"])
def test_isolated_python_child_is_named(flag: str) -> None:
    code = f"import subprocess, sys; subprocess.run([sys.executable, {flag!r}, '-c', 'pass'])"
    proc = _run(["--read-only"], sys.executable, "-c", code)
    assert proc.returncode == 2
    assert f"UNVERIFIED (ran outside the guard: python {flag})" in proc.stderr
    assert f"--allow-untraced 'python {flag}'" in proc.stderr


@posix_only
@pytest.mark.parametrize(
    "start",
    [
        "os.environ.clear(); subprocess.run(cmd)",
        "os.environ['PYTHONPATH'] = 'src'; subprocess.run(cmd)",
        "subprocess.run(cmd, env=dict(os.environ, PYTHONPATH='src'))",
        "subprocess.run(cmd, env={})",
        "subprocess.run(map(str, cmd), env={})",
        "os.environ.clear(); os.system(' '.join(cmd))",
        "(os.fork() or os.execve(cmd[0], cmd, {})) and os.wait()",
        "os.environ.clear(); (os.fork() or os.execv(cmd[0], cmd)) and os.wait()",
        "os.waitpid(os.posix_spawn(cmd[0], cmd, {}), 0)",
        "os.spawnve(os.P_WAIT, cmd[0], cmd, {})",
        "os.environ.clear(); ctx = multiprocessing.get_context('spawn'); "
        "p = ctx.Process(target=runpy.run_path, args=(cmd[1],)); p.start(); p.join()",
    ],
)
def test_children_are_guarded_whatever_their_environment(tmp_path: Path, start: str) -> None:
    with _MockStorageServer() as server:
        job = tmp_path / "job.py"
        job.write_text(
            "import http.client\n"
            f"conn = http.client.HTTPConnection({_host(server)!r})\n"
            "conn.request('PUT', '/prod-x/a', body=b'x'); conn.getresponse()\n",
            encoding="utf-8",
        )
        main = tmp_path / "main.py"
        main.write_text(
            "import multiprocessing, os, runpy, subprocess, sys\n"
            f"cmd = [sys.executable, {str(job)!r}]\n"
            f"if __name__ == '__main__':\n    {start}\n",
            encoding="utf-8",
        )
        rules = ["--deny-write", "s3://prod-*", "--custom-host", _host(server)]
        proc = _run(rules, sys.executable, str(main))
        assert _writes(server) == []
    assert proc.returncode == 2, proc.stderr
    assert "BLOCKED" in proc.stderr and "VERIFIED (0 protected writes succeeded)" in proc.stderr


@posix_only
def test_external_program_fails_the_run_until_accepted(tmp_path: Path) -> None:
    """0.1.0 said VERIFIED after a script had used curl to write to a protected bucket."""
    tool = tmp_path / "uploader"
    tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    tool.chmod(0o755)
    job = tmp_path / "job.py"
    job.write_text(f"import subprocess\nsubprocess.run([{str(tool)!r}])\n", encoding="utf-8")
    receipt = tmp_path / "receipt.json"
    base = ["--deny-write", "s3://prod-*", "--receipt-out", str(receipt)]

    proc = _run(base, sys.executable, str(job))
    assert proc.returncode == 2
    assert "INCOMPLETE" in proc.stderr
    assert re.search(r"uploader \(started at .*job\.py:2\)", proc.stderr)
    data = json.loads(receipt.read_text(encoding="utf-8"))
    assert data["unmonitored_programs"] == ["uploader"]
    assert data["verified_zero_protected_writes"] is False

    accepted = _run([*base, "--allow-untraced", "uploader"], sys.executable, str(job))
    assert accepted.returncode == 0, accepted.stderr
    data = json.loads(receipt.read_text(encoding="utf-8"))
    assert data["verified_zero_protected_writes"] is True
    assert data["acknowledged_untraced"] == ["uploader"]  # The receipt keeps the exception visible
    verify = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(receipt)],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert verify.returncode == 0
    assert "Not checked, accepted by the user: uploader" in verify.stdout

    # Without write rules or budgets there is nothing to prove, so the run only warns
    assert _run([], sys.executable, str(job)).returncode == 0
    # The same goes for a script that is the command itself, even when it also starts Python
    assert _run(base, "/bin/sh", "-c", f"{sys.executable} -c pass; {tool}").returncode == 2


@pytest.mark.parametrize(
    ("command", "gaps", "is_python"),
    [
        (["python", "job.py"], (), True),
        (["python3.12", "-u", "-m", "pkg"], (), True),
        (["python", "--version"], (), False),
        (["env", "A=1", "python", "job.py"], (), True),
        (["uv", "run", "python", "job.py"], (), True),
        (["aws", "s3", "cp", "a", "b"], ("aws",), False),
        (["/usr/bin/gsutil", "rm", "gs://x"], ("gsutil",), False),
        ([r"C:\tools\s5cmd.exe", "rm"], ("s5cmd",), False),
        (["timeout", "5", "rclone", "sync"], ("rclone",), False),
        (["env", "-i", "python", "job.py"], ("env (clears hook variables)",), False),
        (["bash", "deploy.sh"], ("bash",), False),
        (["git", "rev-parse", "HEAD"], (), False),
        (["git", "push"], (), False),
        (["node", "--version"], (), False),
        (["find", ".", "-name", "x"], (), False),
        (["find", ".", "-exec", "aws", ";"], ("aws",), False),
        (["find", ".", "-name", "*.tmp", "-exec", "rm", "{}", "+"], (), False),
        ([r"C:\tools\uv.exe", "run", "python", "a.py"], (), True),
        (["uname", "-p"], (), False),
        (["bash", "-c", "python a.py && aws s3 rm s3://x"], ("aws",), True),
        (["sh", "-c", "PYTHONPATH= python a.py"], ("python (hooks switched off)",), False),
    ],
)
def test_command_classification(command: list[str], gaps: tuple[str, ...], is_python: bool) -> None:
    launch = inspect_command(command, env={"PATH": "/nonexistent"})
    assert (launch.gaps, launch.is_python) == (gaps, is_python)


@pytest.mark.parametrize(
    ("script", "gaps"),
    [
        ("echo hi | wc -l > out.txt 2>&1", ()),
        ("cd /tmp; python -c 'import x; print(1)'", ()),
        ("for i in 1 2; do python a.py; done", ()),
        ("if true; then curl -T f https://x; fi", ("curl",)),
        ("out=$(aws s3 ls)", ("aws",)),
        ("$TOOL cp a b", ("shell script",)),
        ("unset PYTHONPATH; python a.py", ("shell script (changes hook variables)",)),
        ("python 'unterminated", ("shell script",)),
        ("X=1 rclone copy a b\npython b.py", ("rclone",)),
        ("source .venv/bin/activate && python a.py", ()),
        ("source settings.sh; python a.py", ("shell script",)),
    ],
)
def test_shell_script_classification(script: str, gaps: tuple[str, ...]) -> None:
    assert inspect_shell_script(script, env={"PATH": "/nonexistent"}, windows=False).gaps == gaps


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        ("cd / && python a.py", True),
        ("cd /no/such/folder && python a.py", False),
        ("test -f x; python a.py", True),
        ("echo a | python a.py", True),
        ("test -f x && python a.py", False),
        ("make || python a.py", False),
        ("python a.py &", False),
        ("if true; then python a.py; fi", False),
    ],
)
def test_python_in_a_shell_has_to_report_only_when_it_surely_runs(script: str, expected: bool) -> None:
    if os.name == "nt":
        script = script.replace("cd / ", "cd . ")
    found = inspect_shell_script(script, env={"PATH": os.path.dirname(sys.executable)}, windows=False)
    assert bool(found.expect_label) is expected


def test_windows_launchers_and_paths(tmp_path: Path) -> None:
    """pip turns console scripts into .exe files; 0.2.0 must not take pytest.exe for a foreign tool."""
    pip_made = tmp_path / "pytest.exe"
    pip_made.write_bytes(b"MZ" + b"\0" * 90_000 + b"#!C:\\venv\\python.exe\r\nPK\x03\x04__main__.py")
    other = tmp_path / "s5cmd.exe"
    other.write_bytes(b"MZ" + b"\0" * 90_000)
    assert inspect_command([str(pip_made), "-q"]).expect_label == "pytest"
    assert inspect_command([str(other), "rm"]).gaps == ("s5cmd",)
    found = inspect_shell_script(r'"C:\my venv\python.exe" job.py && C:\t\aws.exe s3 ls', windows=True)
    assert (found.is_python, found.gaps) == (True, ("aws",))


# --- multiprocessing and killed processes ----------------------------------------------------


def _pool_put(target: tuple[str, str]) -> str:
    # http.client, because urllib's proxy lookup crashes in forked processes on macOS
    host, path = target
    conn = http.client.HTTPConnection(host)
    try:
        conn.request("PUT", path, body=b"x")
        conn.getresponse().read()
        return "written"
    except BucketWriteBlockedError:
        return "blocked"
    finally:
        conn.close()


@pytest.mark.parametrize("method", multiprocessing.get_all_start_methods())
def test_multiprocessing_calls_are_counted(method: str) -> None:
    """0.1.0 lost the calls of forked workers, so budgets passed that had been exceeded."""
    ctx = multiprocessing.get_context(method)
    with _MockStorageServer() as server:
        host = _host(server)
        targets = [(host, f"/scratch/{i}") for i in range(4)] + [(host, "/prod-x/a")]
        with pytest.raises(BucketBudgetExceededError, match=r"calls \(4\) exceeded max_put \(1\)"):
            with buckettrace.guard(
                deny_write=["s3://prod-*"], custom_hosts=[_host(server)], max_put=1
            ) as session:
                # Leaving the pool's block terminates the workers with a signal
                with ctx.Pool(2) as pool:
                    results = pool.map_async(_pool_put, targets, chunksize=1).get(timeout=60)
        assert sorted(_writes(server)) == [f"/scratch/{i}" for i in range(4)]
    assert results == ["written"] * 4 + ["blocked"]
    assert (session.report.put_calls, session.report.blocked_calls) == (4, 1)
    assert session.report.receipt.verified_zero_protected_writes is True


def _blocked_put(target: tuple[str, str]) -> None:
    http.client.HTTPConnection(target[0]).request("PUT", target[1], body=b"x")


def test_blocked_write_in_a_worker_reaches_the_parent() -> None:
    """The error could not be read back from its pickle, so ``Pool.map`` waited forever."""
    error = pickle.loads(
        pickle.dumps(BucketWriteBlockedError(uri="s3://b/k", operation="PUT", rule="r", caller="a.py:1"))
    )
    assert (error.uri, error.caller) == ("s3://b/k", "a.py:1") and "s3://b/k" in str(error)
    with _MockStorageServer() as server:
        target = (_host(server), "/prod-x/a")
        with buckettrace.guard(deny_write=["s3://prod-*"], custom_hosts=[target[0]]) as session:
            with multiprocessing.get_context("spawn").Pool(1) as pool:
                with pytest.raises(BucketWriteBlockedError, match="prod-x/a"):
                    pool.map_async(_blocked_put, [target]).get(timeout=60)
    assert session.report.blocked_calls == 1


@pytest.mark.skipif(sys.version_info < (3, 14), reason="InterpreterPoolExecutor is new in 3.14")
def test_subinterpreters_are_hooked_under_run_and_named_under_guard(tmp_path: Path) -> None:
    job = tmp_path / "job.py"
    job.write_text(
        "import sys, buckettrace\n"
        "from concurrent.futures import InterpreterPoolExecutor\n"
        "def put(host):\n"
        "    import http.client\n"
        "    conn = http.client.HTTPConnection(host)\n"
        "    try: conn.request('PUT', '/prod-x/a', body=b'x')\n"
        "    except Exception as exc: return type(exc).__name__\n"
        "    return conn.getresponse().status\n"
        "if __name__ == '__main__':\n"
        "    with InterpreterPoolExecutor(1) as pool: print(pool.submit(put, sys.argv[1]).result())\n",
        encoding="utf-8",
    )
    with _MockStorageServer() as server:
        rules = ["--deny-write", "s3://prod-*", "--custom-host", _host(server)]
        proc = _run(rules, sys.executable, str(job), _host(server))
        assert _writes(server) == []
    assert "BucketWriteBlockedError" in proc.stdout and proc.returncode == 2
    with buckettrace.guard(read_only=True) as session:
        from concurrent.futures import InterpreterPoolExecutor

        with InterpreterPoolExecutor(1) as pool:
            assert pool.submit(int, "1").result() == 1
    assert session.report.unmonitored_programs == ["subinterpreter"]
    assert session.report.receipt.verified_zero_protected_writes is False


@posix_only
def test_killed_process_keeps_its_calls(tmp_path: Path) -> None:
    job = tmp_path / "job.py"
    job.write_text(PUT + "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n", encoding="utf-8")
    trace = tmp_path / "trace.json"
    with _MockStorageServer() as server:
        proc = _run(
            ["--custom-host", _host(server), "--max-put", "0", "--json-out", str(trace)],
            sys.executable, str(job), f"{server.url}/scratch/a",
        )  # fmt: skip
    assert proc.returncode == 2
    assert json.loads(trace.read_text(encoding="utf-8"))["summary"]["put_calls"] == 1


def test_unwritable_or_damaged_journal_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    jrn = journal.Journal(tmp_path)

    def disk_full(*args: Any) -> int:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(journal.os, "write", disk_full)
    jrn.write("native", module="duckdb")
    monkeypatch.undo()
    assert "No space left on device" in capsys.readouterr().err
    cut = '{"t":"init","pid":1,"ppid":0,"role":"program"}\n{"t":"ev'
    (tmp_path / "trace-1-cut.jsonl").write_text(cut, encoding="utf-8")
    traces = journal.read_traces(tmp_path)
    assert len(traces.errors) == 2
    rec = TraceRecorder(PolicyConfig(read_only=True))
    assert rec.build_report(traces=traces).receipt.verified_zero_protected_writes is False


@posix_only
def test_process_that_closes_all_descriptors_keeps_its_trace(tmp_path: Path) -> None:
    """Daemons close every open file. The journal must survive, and must never write into their files."""
    log = tmp_path / "own.log"
    job = tmp_path / "job.py"
    job.write_text(
        "import os, sys\n"
        "if os.fork() == 0:\n"
        "    os.closerange(3, 256)\n"
        f"    files = [open({str(log)!r} + str(i), 'w') for i in range(20)]\n"
        "    import http.client\n"
        "    conn = http.client.HTTPConnection(sys.argv[1])\n"
        "    conn.request('PUT', '/scratch/a', body=b'x'); conn.getresponse().read()\n"
        "    os._exit(0)\n"
        "os.wait()\n",
        encoding="utf-8",
    )
    trace = tmp_path / "trace.json"
    with _MockStorageServer() as server:
        proc = _run(
            ["--read-only", "--mode", "audit", "--custom-host", _host(server), "--json-out", str(trace)],
            sys.executable, str(job), _host(server),
        )  # fmt: skip
    assert proc.returncode == 0, proc.stderr
    assert json.loads(trace.read_text(encoding="utf-8"))["summary"]["put_calls"] == 1
    assert all(p.read_text(encoding="utf-8") == "" for p in tmp_path.glob("own.log*"))


# --- Where a call came from ------------------------------------------------------------------


def _library_function(tmp_path: Path, source: str) -> Any:
    """Compile ``source`` as if it were an installed library."""
    folder = tmp_path / "site-packages" / "somelib"
    folder.mkdir(parents=True)
    path = folder / "core.py"
    path.write_text(source, encoding="utf-8")
    module = types.ModuleType("somelib")
    exec(compile(source, str(path), "exec"), module.__dict__)
    return module


def test_call_site_survives_threads_and_event_loops(tmp_path: Path) -> None:
    """0.1.0 blamed a line inside s3fs, gcsfs, or botocore for calls made on another thread."""
    lib = _library_function(
        tmp_path,
        "import asyncio, urllib.request\n"
        "def get(url): return urllib.request.urlopen(url).read()\n"
        "async def aget(url): return get(url)\n",
    )
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    try:
        with _MockStorageServer() as server:
            url = f"{server.url}/lake/a"
            with buckettrace.guard(custom_hosts=[_host(server)]) as session:
                with concurrent.futures.ThreadPoolExecutor(1) as pool:
                    pool.submit(lib.get, url).result()
                asyncio.run_coroutine_threadsafe(lib.aget(url), loop).result()

                async def gather() -> None:
                    await asyncio.gather(lib.aget(url), lib.aget(url))

                asyncio.run(gather())
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join()
        loop.close()
    events = session.report.events
    assert len(events) == 4
    assert {Path(e.caller_file).name for e in events} == {Path(__file__).name}
    assert len({e.caller_line for e in events}) == 3


def test_files_are_told_apart(tmp_path: Path) -> None:
    def kind(path: Path, *, package: bool = False) -> tuple[int, str]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")
        if package:
            (path.parent / "__init__.py").write_text("", encoding="utf-8")
        found = callers._classify_file(str(path))
        return (found[0], found[2])

    site = tmp_path / "lib" / "python3.12" / "site-packages"
    assert kind(site / "s3fs" / "core.py") == (callers._LIBRARY, "s3fs/core.py")
    # A job installed as a package is the user's code, also when the venv folder holds the stdlib
    assert kind(site / "mycompany" / "job.py") == (callers._INSTALLED, "mycompany/job.py")
    # A folder or a package of the user is not a library because of its name; an installed copy is
    assert kind(tmp_path / "boto3" / "sync_job.py")[0] == callers._USER
    assert kind(tmp_path / "project" / "datasets" / "loader.py", package=True)[0] == callers._USER
    (tmp_path / "layer" / "boto3-1.0.dist-info").mkdir(parents=True)
    assert kind(tmp_path / "layer" / "boto3" / "client.py", package=True)[0] == callers._LIBRARY
    assert callers._classify_file(http.client.__file__)[0] == callers._INTERNAL


def test_jupyter_cells_have_a_readable_name() -> None:
    scope: dict[str, Any] = {"find": callers.find_user_caller}
    exec(compile("\nwhere = find()", "/tmp/ipykernel_4711/2843219.py", "exec"), scope)
    assert scope["where"] == ("<notebook-cell>", 2, "<module>")


# --- Requests inside requests ----------------------------------------------------------------


@pytest.mark.parametrize("outer", ["/scratch/big", "/api/upload"])
def test_writes_made_while_another_upload_is_streaming_are_checked(outer: str) -> None:
    """Hooks slept while a request was being sent, also for calls made by its own body generator."""
    with _MockStorageServer() as server:
        host = _host(server)
        plain = host.replace("127.0.0.1", "localhost")  # Not registered, so no storage as far as we know

        def body() -> Any:
            with contextlib.closing(http.client.HTTPConnection(host)) as inner:
                inner.request("GET", "/scratch/part")
                yield inner.getresponse().read()[:3]
            with contextlib.closing(http.client.HTTPConnection(host)) as inner:
                inner.request("PUT", "/prod-x/a", body=b"x")

        with buckettrace.guard(deny_write=["s3://prod-*"], custom_hosts=[host]) as session:
            address = host if outer.startswith("/scratch") else plain
            with contextlib.closing(http.client.HTTPConnection(address)) as conn:
                with pytest.raises(BucketWriteBlockedError):
                    conn.request("PUT", outer, body=body(), headers={"Content-Length": "6"})
        assert "/prod-x/a" not in _writes(server)
    assert (session.report.blocked_calls, session.report.get_calls) == (1, 1)


def test_requests_through_a_tunnel_are_checked() -> None:
    conn = http.client.HTTPSConnection("127.0.0.1", 9)
    conn.set_tunnel("prod-x.s3.amazonaws.com", 443)
    with buckettrace.guard(deny_write=["s3://prod-*"]) as session:
        with pytest.raises(BucketWriteBlockedError):
            conn.request("PUT", "/a", body=b"x")
    assert session.report.events[0].uri == "s3://prod-x/a"


# --- Proxy -----------------------------------------------------------------------------------


def test_proxy_keeps_a_signed_host_and_rewrites_the_rest() -> None:
    """0.1.0 replaced the signed Host header, so MinIO refused every request through the proxy."""
    seen: list[str] = []

    class Handler(__import__("http.server").server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.headers["Host"])
            port = self.server.server_address[1]
            self.send_response(200)
            self.send_header("Location", f"http://127.0.0.1:{port}/upload?upload_id=1")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            return

    server = __import__("http.server").server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    upstream = f"127.0.0.1:{server.server_address[1]}"
    proxy = StorageEndpointProxy(f"http://{upstream}", TraceRecorder(PolicyConfig()))
    proxy.start()
    own = f"127.0.0.1:{proxy.port}"
    v4 = "AWS4-HMAC-SHA256 Credential=a/b/c, SignedHeaders=host;x-amz-date, Signature=0"
    try:
        for path, headers in (
            ("/b/k", {"Authorization": v4}),
            ("/b/k?X-Amz-SignedHeaders=host", {}),
            ("/b/k", {"Authorization": v4.replace("host;", "")}),
            ("/b/k", {}),
        ):
            conn = http.client.HTTPConnection(own)
            conn.request("GET", path, headers=headers)
            location = conn.getresponse().headers["Location"]
            conn.close()
            # Upload sessions stay on the proxy instead of leading around it
            assert location == f"http://{own}/upload?upload_id=1"
    finally:
        proxy.stop()
        server.shutdown()
        server.server_close()
    assert seen == [own, own, upstream, upstream]


def test_proxy_passes_parallel_and_large_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    """0.1.0 answered 503 when more than 8 requests were open, and refused bodies over 128 MiB."""
    import http.server

    sizes: list[int] = []
    together = threading.Barrier(24)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            together.wait(timeout=20)  # Answer only once all 24 requests have arrived
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_PUT(self) -> None:
            left = size = int(self.headers["Content-Length"])
            while left:
                left -= len(self.rfile.read(min(left, 1 << 20)))
            sizes.append(size)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    upstream = f"http://127.0.0.1:{server.server_address[1]}"
    monkeypatch.setattr("buckettrace.proxy._BODY_MEMORY_BYTES", 1024)  # Use the file on disk
    proxy = StorageEndpointProxy(upstream, TraceRecorder(PolicyConfig()))
    proxy.start()

    def send(method: str, body: bytes | None = None) -> int:
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=30)
        try:
            conn.request(method, "/scratch/a", body=body)
            return conn.getresponse().status
        finally:
            conn.close()

    try:
        with concurrent.futures.ThreadPoolExecutor(24) as pool:
            assert list(pool.map(lambda _: send("GET"), range(24))) == [200] * 24
        assert send("PUT", b"x" * 3_000_000) == 200
    finally:
        proxy.stop()
        server.shutdown()
        server.server_close()
    assert sizes == [3_000_000]


# --- Rules -----------------------------------------------------------------------------------


def _allowed(request: Any, **rules: Any) -> bool:
    return not TraceRecorder(PolicyConfig(**rules)).evaluate(request)[0]


def test_rules_match_every_key_and_fail_towards_blocking() -> None:
    def put(key: str, bucket: str = "lake") -> Any:
        return classify_botocore_operation("PutObject", {"Bucket": bucket, "Key": key})

    deny = {"deny_write": ["s3://lake/prod/*"]}
    assert not _allowed(put("prod/a\nb"), **deny)  # `.` does not match a line break by default
    assert not _allowed(put("prod/a\n"), **deny)
    assert not _allowed(put("Prod/a"), **deny)  # Deny rules ignore case
    assert _allowed(put("scratch/a"), **deny)
    allow = {"allow_write": ["s3://lake/scratch/*"]}
    assert _allowed(put("scratch/a\nb"), **allow)
    assert not _allowed(put("Scratch/a"), **allow)  # Allow rules respect it
    engine = PolicyEngine(PolicyConfig(deny_write=["s3://lake/Prod/*"]))
    assert not engine.evaluate_write("s3://lake/prod/x", True).allowed


R2 = "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com"


def test_s3_rules_cover_s3_clients_of_r2_and_gcs() -> None:
    call = {"Bucket": "prod-x", "Key": "a"}
    r2 = classify_botocore_operation("PutObject", call, endpoint_url=R2)
    gcs = classify_botocore_operation("PutObject", call, endpoint_url="https://storage.googleapis.com")
    raw = parse_http_storage_request("PUT", f"{R2}/prod-x/a")
    assert raw is not None
    for request in (r2, gcs, raw):
        assert not _allowed(request, deny_write=["s3://prod-*"])
        assert _allowed(request, deny_write=["s3://other-*"])
    assert not _allowed(r2, deny_write=["r2://prod-*"])
    # An allow rule has to name the real provider: too narrow is the safe direction
    assert not _allowed(r2, allow_write=["s3://prod-*"])
    assert _allowed(r2, allow_write=["r2://prod-*"])
    native = parse_http_storage_request("PUT", "https://storage.googleapis.com/prod-x/a")
    assert native is not None and _allowed(native, deny_write=["s3://prod-*"])


def test_access_points_hide_the_bucket() -> None:
    arn = "arn:aws:s3:us-east-1:123456789012:accesspoint/feed"
    requests = [
        classify_botocore_operation("PutObject", {"Bucket": arn, "Key": "a"}),
        classify_botocore_operation("PutObject", {"Bucket": "feed-abc123-s3alias", "Key": "a"}),
        parse_http_storage_request(
            "PUT", "https://feed-123456789012.s3-accesspoint.us-east-1.amazonaws.com/a"
        ),
    ]
    for request in requests:
        assert not _allowed(request, deny_write=["s3://prod-*"])
        assert _allowed(request)
    assert _allowed(requests[0], deny_write=["s3://prod-*"], allow_write=[f"s3://{arn}/*"])


@pytest.mark.parametrize(
    "url",
    [
        "https://bucket.vpce-1a2b3c-d4e5.s3.us-east-1.vpce.amazonaws.com/prod-x/a",
        "https://prod-x.bucket.vpce-1a2b3c-d4e5.s3.us-east-1.vpce.amazonaws.com/a",
    ],
)
def test_vpc_endpoints_are_recognised(url: str) -> None:
    request = parse_http_storage_request("PUT", url)
    assert request is not None
    assert (request.uri, request.region) == ("s3://prod-x/a", "us-east-1")


@pytest.mark.parametrize(
    "request_",
    [
        classify_botocore_operation("PutBucketLifecycleConfiguration", {"Bucket": "lake"}),
        classify_botocore_operation("DeleteBucket", {"Bucket": "lake"}),
        classify_botocore_operation(
            "RenameObject", {"Bucket": "lake", "Key": "scratch/a", "RenameSource": "/lake/prod/a"}
        ),
        parse_http_storage_request("PUT", "https://lake.s3.amazonaws.com/?lifecycle"),
        parse_http_storage_request(
            "PUT",
            "https://lake.s3.amazonaws.com/scratch/a?renameObject",
            {"x-amz-rename-source": "/lake/prod/a"},
        ),
    ],
)
def test_operations_that_reach_a_protected_folder_from_outside(request_: Any) -> None:
    assert not _allowed(request_, deny_write=["s3://lake/prod/*"])
    assert _allowed(request_, deny_write=["s3://other/*"])


def test_gcs_folder_operations_and_old_host_names() -> None:
    base = "https://storage.googleapis.com/storage/v1/b/lake"
    rename = parse_http_storage_request("POST", f"{base}/folders/prod%2F/renameTo/folders/x%2F")
    managed = parse_http_storage_request("DELETE", f"{base}/managedFolders/prod%2F")
    for request in (rename, managed):
        assert request is not None and not _allowed(request, deny_write=["gs://lake/prod/*"])
    old = parse_http_storage_request("PUT", "https://commondatastorage.googleapis.com/prod-x/a")
    legacy = parse_http_storage_request("PUT", "https://prod_lake.s3.amazonaws.com/a")
    assert old is not None and old.uri == "gs://prod-x/a"
    assert legacy is not None and legacy.uri == "s3://prod_lake/a"
    session = classify_botocore_operation("CreateSession", {"Bucket": "prod-x--use1-az4--x-s3"})
    assert _allowed(session, read_only=True)


def test_recursive_delete_is_compared_with_the_whole_folder() -> None:
    def delete(key: str) -> Any:
        return describe_native_write("s3", "DELETE", "lake", key, tree=True)

    deny = {"deny_write": ["s3://lake/prod/*"]}
    assert not _allowed(delete(""), **deny)
    assert not _allowed(delete("prod"), **deny)
    assert not _allowed(delete("prod/2026"), **deny)
    assert _allowed(delete("scratch"), **deny)
    assert not _allowed(delete("a"), deny_write=["s3://lake/a/b/*.parquet"])
    allow = {"allow_write": ["s3://lake/scratch/*"]}
    assert _allowed(delete("scratch/x"), **allow)
    assert _allowed(delete("scratch"), **allow)
    assert not _allowed(delete(""), **allow)
    assert not _allowed(delete("scratchy"), **allow)
    assert not _allowed(delete("x"), allow_write=["s3://lake/x/*.parquet"])


# --- What a report may claim -----------------------------------------------------------------


def _report(**kwargs: Any) -> Any:
    policy = kwargs.pop("policy", PolicyConfig(read_only=True))
    return analyze_events(
        kwargs.pop("events", []), policy=policy, command=["x"], duration_seconds=0.1,
        child_exit_code=0, tool_version="0.2.0", **kwargs,
    )  # fmt: skip


def test_uncounted_requests_break_budgets_but_not_the_write_receipt() -> None:
    from buckettrace.policy import BudgetConfig

    policy = PolicyConfig(read_only=True, budgets=BudgetConfig(max_list=5))
    report = _report(policy=policy, uncounted_clients=["pyarrow.fs"])
    assert report.status == "BUDGET_EXCEEDED"
    assert "max_list cannot be checked" in report.budget_violations[0].message
    assert report.receipt.verified_zero_protected_writes is True
    assert _report(uncounted_clients=["pyarrow.fs"]).status == "INCOMPLETE"


def test_proxy_vouches_for_programs_but_not_for_unhooked_python() -> None:
    report = _report(
        proxy_upstream="http://127.0.0.1:9000",
        unmonitored_programs={"my-go-binary": "", "python -I": "a.py:1"},
        unmonitored_native_modules=["duckdb"],
    )
    assert (report.unseen, report.status) == (["python -I"], "INCOMPLETE")
    assert report.receipt.verified_zero_protected_writes is False


def test_diff_refuses_to_judge_an_incomplete_trace() -> None:
    base = _report().to_dict()
    current = _report(uncounted_clients=["pyarrow.fs"]).to_dict()
    assert diff_report_dicts(base, current)["regressed"] is False
    judged = diff_report_dicts(base, current, max_pct_increase=25)
    assert judged["regressed"] is True and "pyarrow.fs" in judged["regressions"][0]


def test_receipts_of_version_1_are_rejected(tmp_path: Path) -> None:
    old = {k: v for k, v in _report().receipt.to_dict().items() if k != "sha256"}
    old["schema_version"] = 1
    old["sha256"] = "0" * 64
    path = tmp_path / "old.json"
    path.write_text(json.dumps(old), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(path)],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert proc.returncode == 2 and "0.1.0" in proc.stderr


def test_report_command_keeps_every_gap(tmp_path: Path) -> None:
    policy = PolicyConfig(read_only=True, allow_untraced=["make", "duckdb"])
    saved = _report(
        policy=policy,
        unmonitored_programs={"curl": "a.py:3", "make": "b.py:1"},
        unmonitored_native_modules=["duckdb", "polars"],
        uncounted_clients=["pyarrow.fs"],
    ).to_dict()
    trace, receipt = tmp_path / "t.json", tmp_path / "r.json"
    trace.write_text(json.dumps(saved), encoding="utf-8")
    subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "report", str(trace), "--quiet", "--receipt-out", str(receipt)],
        check=True,
    )  # fmt: skip
    again = json.loads(receipt.read_text(encoding="utf-8"))
    assert again == saved["receipt"]
    assert again["acknowledged_untraced"] == ["duckdb", "make"]


def test_allow_untraced_in_config(tmp_path: Path) -> None:
    path = tmp_path / ".buckettrace.toml"
    path.write_text('[guard]\nallow_untraced = ["Make"]\n', encoding="utf-8")
    assert load_policy_toml(path).allow_untraced == ["make"]
    path.write_text('[guard]\nallow_untraced = "make"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="allow_untraced"):
        load_policy_toml(path)


# --- Clients outside the hooks ----------------------------------------------------------------


def test_grpc_counts_only_when_it_is_used_for_storage() -> None:
    """0.1.0 marked every run with google-cloud-storage as partial, because the import loads gRPC.

    gcsfs even opens a channel, and asks for the layout of each bucket before it goes on over HTTPS.
    """
    noted: list[str] = []

    class Method:
        def __init__(self, name: str) -> None:
            self._method = name

        def __call__(self, request: str) -> str:
            return f"answer to {request}"

        def future(self, request: str) -> str:
            return "later"

    class Channel:
        def unary_unary(self, name: str) -> Method:
            return Method(name)

        unary_stream = stream_unary = stream_stream = unary_unary

    fake = types.SimpleNamespace(secure_channel=lambda target, creds=None: Channel())
    coverage.patch_grpc(fake, lambda: noted.append("grpc"))
    other = fake.secure_channel("bigquery.googleapis.com:443").unary_unary("/google.Query/Run")
    storage = fake.secure_channel("google-c2p:///storage.googleapis.com", None)
    layout = storage.unary_unary("/google.storage.control.v2.StorageControl/GetStorageLayout")
    delete = storage.unary_unary("/google.storage.v2.Storage/DeleteObject")
    assert other("x") == layout("x") == "answer to x"
    assert noted == []
    assert isinstance(delete, Method) and delete("x") == "answer to x"
    assert delete.future("x") == "later"
    assert noted == ["grpc", "grpc"]


def test_open_clients_are_forgotten_once_closed() -> None:
    class Client:
        pass

    clients = coverage.OpenClients()
    client = Client()
    clients.add("awscrt", client)
    assert clients.labels() == {"awscrt"}
    del client
    for _ in range(50):
        if not clients.labels():
            break
        time.sleep(0.01)
    assert clients.labels() == set()


# --- Prices ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bucket_region", "compute_region", "price"),
    [
        ("europe-west1", "us-central1", 0.05),
        ("us-east1", "us-central1", 0.02),
        ("asia-northeast1", "asia-south1", 0.08),
        ("southamerica-east1", "us-central1", 0.14),
        ("australia-southeast1", "europe-west1", 0.10),
        ("us-central1", "us-east-1", 0.12),  # To AWS: internet price, first tier
    ],
)
def test_gcs_transfer_prices(bucket_region: str, compute_region: str, price: float) -> None:
    event = StorageEvent(
        timestamp="t", provider="gcs", operation="GET", raw_operation="", uri="gs://b/k", bucket="b",
        key="k", prefix="gs://b/", is_mutating=False, bytes_read=1024**3, region=bucket_region,
    )  # fmt: skip
    assert event_egress_cost(event, compute_region=compute_region) == pytest.approx(price)
