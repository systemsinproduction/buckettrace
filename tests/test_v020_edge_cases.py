"""Failures the reviews of 0.2.0 found before its release. Standard library only."""

from __future__ import annotations

import ast
import http.client
import http.server
import importlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import pytest

import buckettrace
from buckettrace import children, hooks, journal, signals
from buckettrace.cli import _reach_proxy_directly
from buckettrace.models import BucketWriteBlockedError
from buckettrace.policy import PolicyConfig, PolicyEngine
from buckettrace.processes import (
    Launch,
    inspect_command,
    inspect_popen,
    inspect_shell_script,
    python_program,
    script_folder,
)
from buckettrace.uri import classify_botocore_operation, parse_http_storage_request
from tests.test_hooks_and_proxy import _MockStorageServer

posix_only = pytest.mark.skipif(os.name == "nt", reason="needs POSIX process calls")
CLI = [sys.executable, "-m", "buckettrace.cli"]


def _host(server: _MockStorageServer) -> str:
    return server.url.split("//", 1)[1]


def _run(args: list[str], *command: str, **options: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*CLI, "run", *args, "--", *command], capture_output=True, text=True, check=False, **options
    )


def _writes(server: _MockStorageServer) -> list[str]:
    return [path for method, path, _ in server.received if method == "PUT"]


def _script(path: Path, text: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return str(path)


# --- What a shell script starts --------------------------------------------------------------


@pytest.mark.parametrize(
    "script",
    [
        "# upload\ncurl x",
        "true # done\ncurl x",
        "echo a#b; curl x",
        "sed s#foo#bar# f && curl x",
        "echo 'a # b' \"#\"; curl x",
        "echo ${x#y} $#; curl x",
        "ls\r\ncurl x\r\n",
        "echo a\\|\ncurl x",
        "ls && \\\n curl x",
        "true;>log curl x",
        "(true)>f;curl x",
        "trap 'curl x' EXIT; echo working",
        "trap -- 'curl x' EXIT",
        "cleanup() { curl x; }\ntrap cleanup EXIT",
        "function f { curl x; }\nf",
        "case x in a) curl x;; esac",
        "[[ -f a && -f b ]] && curl x",
        "command curl x",
        "bash -c 'set -e\n# publish\ncurl x'",
    ],
)
def test_programs_in_shell_scripts_are_found(script: str) -> None:
    """A `#` hid the rest of the script, because line ends had become `;` before it was read."""
    assert inspect_shell_script(script, windows=False).gaps == ("curl",)


@pytest.mark.parametrize(
    "script",
    [
        "ls -l # curl x",
        "ls | awk -F, '/a|b/ {print $1}' | head -1",
        "cleanup() { rm -f x; }\ntrap cleanup EXIT\nls",
        "trap '' INT; trap - EXIT",
        "command -v curl",
        "[[ -f a && -f b ]] && ls",
        "gcloud config get project",
        "aws --profile p sts get-caller-identity",
        "export PATH=$PATH:/somewhere; ls",
    ],
)
def test_harmless_shell_scripts_give_no_alarm(script: str) -> None:
    assert inspect_shell_script(script, windows=False).gaps == ()


@pytest.mark.parametrize(
    "script",
    [
        "awk 'BEGIN{system(\"curl x\")}'",
        "awk '{print | \"curl x\"}'",
        "awk -f program.awk",
        "alias ls='curl x'\nls",
        "exec 3<>/dev/tcp/host/80",
        "cat <<E\n$(curl x)\nE",
        "echo \"$(curl x)\"",
        "eval curl x",
        "$TOOL x",
    ],
)
def test_shell_scripts_that_may_hide_a_program_are_reported(script: str) -> None:
    assert inspect_shell_script(script, windows=False).gaps != ()


@pytest.mark.parametrize(
    ("script", "certain"),
    [
        ("python3 x.py", True),
        ("cd . && python3 x.py", True),
        ("cd no-such-folder && python3 x.py", False),
        ("grep -q a f && python3 x.py", False),
        ("true || python3 x.py", False),
        ("ls &&\npython3 x.py", False),
        ("(true; python3 x.py; true)", False),
        ("f() { ls; python3 x.py; }; ls", False),
        ("case a in a) ls; python3 x.py;; esac", False),
    ],
)
def test_only_python_that_surely_runs_has_to_report(script: str, certain: bool) -> None:
    env = {"PATH": os.pathsep.join([os.path.dirname(sys.executable), "/usr/bin", "/bin"])}
    assert bool(inspect_shell_script(script.replace("python3", "python"), env=env, windows=False).expect_label) is certain


@posix_only
def test_a_projects_own_program_is_not_taken_for_the_system_tool(tmp_path: Path) -> None:
    """`./bin/sync` counted as the harmless `sync`."""
    own = _script(tmp_path / "bin" / "sync", "#!/bin/sh\ncurl x\n")
    with_bin = {**os.environ, "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    assert inspect_command([own]).gaps == ("sync",)
    assert inspect_command(["./bin/sync"], cwd=str(tmp_path)).gaps == ("sync",)
    assert inspect_command(["sync"], env=with_bin).gaps == ("sync",)
    for script in ("cd bin && ./sync", "PATH=bin:$PATH sync", "export PATH=$PWD/bin:$PATH; sync"):
        env = {**os.environ, "PWD": str(tmp_path)}
        assert inspect_shell_script(script, cwd=str(tmp_path), env=env).gaps == ("sync",), script
    assert inspect_command(["sync"]).inert
    # A wrapper around the real tool, as build caches and sandboxes install them
    _script(tmp_path / "bin" / "rm", '#!/bin/sh\nexec /bin/rm "$@"\n')
    assert inspect_command(["rm", "x"], env=with_bin).inert


def test_commands_of_git_and_of_env_managers() -> None:
    assert inspect_command(["git", "submodule", "update"]).inert
    assert inspect_command(["git", "submodule", "foreach", "curl x"]).gaps == ("curl",)
    launch = inspect_shell_script("if true; then uv run --no-project tool x; fi", windows=False)
    assert launch == Launch(is_python=True, maybe=("tool",))


@posix_only
def test_programs_are_looked_up_from_the_childs_folder(tmp_path: Path) -> None:
    _script(tmp_path / "other" / "tool.py", "#!/usr/bin/env python3\n")
    here = inspect_popen(["./tool.py"], through_shell=False, executable=None, env=None)
    there = inspect_popen(
        ["./tool.py"], through_shell=False, executable=None, env=None, cwd=str(tmp_path / "other")
    )
    assert here.gaps == ("tool.py",)
    assert there.is_python and not there.gaps


@posix_only
@pytest.mark.parametrize(
    "start",
    [
        "subprocess.run('aws x', shell=True)",
        "subprocess.run('if true; then aws x; fi', shell=True)",
        "os.system('aws x')",
        "os.execvp('aws', ['aws', 'x'])",
        "subprocess.run(['aws', 'x'], preexec_fn=os.setsid)",
        "subprocess.run(['aws', 'x'])",
    ],
)
def test_shims_have_to_prove_that_they_are_python(tmp_path: Path, start: str) -> None:
    """A pyenv or asdf shim may be anything. Only a direct start noticed when it was not Python."""
    receipt = tmp_path / "r.json"
    args = ["--read-only", "--receipt-out", str(receipt)]
    command = [sys.executable, "-c", f"import os, subprocess; {start}"]
    env = {**os.environ, "PATH": f"{tmp_path / 'shims'}{os.pathsep}{os.environ['PATH']}"}

    _script(tmp_path / "shims" / "aws", "#!/bin/sh\nexit 0\n")
    assert _run(args, *command, env=env).returncode == 2
    data = json.loads(receipt.read_text(encoding="utf-8"))
    assert data["unmonitored_programs"] == ["aws (did not load the hooks)"]

    real = _script(tmp_path / "versions" / "aws", "print('hello from python')\n")
    _script(tmp_path / "shims" / "aws", f'#!/bin/sh\nexec "{sys.executable}" "{real}" "$@"\n')
    proc = _run(args, *command, env=env)
    assert proc.returncode == 0, proc.stderr
    assert "hello from python" in proc.stdout


@posix_only
def test_one_start_is_noted_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """On Linux, `subprocess` itself uses `os.posix_spawn` since Python 3.13."""
    monkeypatch.setattr(subprocess, "_USE_POSIX_SPAWN", True)
    with buckettrace.guard(read_only=True) as session:
        subprocess.run("uv run --no-project tool || true", shell=True, close_fds=False, capture_output=True)
        assert [program.name for program in session.recorder.own_traces().named] == ["tool"]


def test_names_of_python_programs() -> None:
    def name(*args: str) -> str:
        return python_program(["python", *args])

    assert name("jobs/export.py", "-v") == "export.py"
    assert name("-W", "error", "-X", "dev", "/venv/bin/pytest") == "pytest"
    assert name("-uBm", "pkg.job") == name("-mpkg.job") == "pkg.job"
    assert name("-c", "print(1)") == "-c print(1)"
    assert name() == ""


@posix_only
@pytest.mark.parametrize(
    "code",
    [
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(9)']); p.terminate(); p.wait()",
        "ctx = multiprocessing.get_context('spawn')\n"
        "    with ctx.Pool(8) as pool: print(pool.map(abs, [1, 2]))",
        "try: os.execvp('not-installed', ['not-installed'])\n    except FileNotFoundError: pass",
    ],
)
def test_ending_a_child_early_gives_no_alarm(tmp_path: Path, code: str) -> None:
    """`Pool.__exit__` ends workers that are still starting, and those can never report in."""
    job = tmp_path / "job.py"
    job.write_text(
        "import multiprocessing, os, subprocess, sys\n" f"if __name__ == '__main__':\n    {code}\n",
        encoding="utf-8",
    )
    proc = _run(["--read-only"], sys.executable, str(job))
    assert proc.returncode == 0, proc.stderr


def test_a_child_that_ran_for_a_while_has_to_report() -> None:
    traces = journal.CollectedTraces()
    traces.expected = [journal.StartedChild(1, "a", "x", started=100.0), journal.StartedChild(2, "b", "x", started=100.0)]
    traces.child_ended(1, 101.0)
    traces.child_ended(2, 200.0)
    assert traces.silent_programs() == {"b (did not load the hooks)": "x"}


# --- Names of objects ------------------------------------------------------------------------


def test_percent_signs_in_object_names() -> None:
    """Spark and Hive write `ts=00%3A00`. Names from boto3 were decoded although they never are encoded."""
    key = "events/ts=00%3A00/part-0"
    uri = f"s3://lake/{key}"
    for operation in ("PutObject", "HeadObject"):
        assert classify_botocore_operation(operation, {"Bucket": "lake", "Key": key}).uri == uri
    several = classify_botocore_operation(
        "DeleteObjects", {"Bucket": "lake", "Delete": {"Objects": [{"Key": key}, {"Key": "a%2Fb"}]}}
    )
    assert set(several.effective_targets()) == {uri, "s3://lake/a%2Fb"}
    # The same objects as URLs, where a percent sign becomes %25
    for url in (
        "https://lake.s3.amazonaws.com/events/ts%3D00%253A00/part-0",
        "https://s3.us-east-1.amazonaws.com/lake/events/ts=00%253A00/part-0",
    ):
        parsed = parse_http_storage_request("PUT", url)
        assert parsed is not None and parsed.uri == uri


@pytest.mark.parametrize(
    ("encoded", "key"),
    [("a%2Fb", "a/b"), ("a%252Fb", "a%2Fb"), ("a%25252Fb", "a%252Fb"), ("a%253Ab%23c%3Fd", "a%3Ab#c?d")],
)
def test_gcs_names_are_decoded_exactly_once(encoded: str, key: str) -> None:
    base = "https://storage.googleapis.com/storage/v1/b/lake/o"
    one = parse_http_storage_request("DELETE", f"{base}/{encoded}")
    assert one is not None and one.uri == f"gs://lake/{key}"
    # Later chunks of an upload carry only an id. The name must survive with its `#` and `?`.
    chunk = parse_http_storage_request(
        "PUT",
        "https://storage.googleapis.com/upload/storage/v1/b/lake/o?upload_id=u1",
        resumable_uris={"u1": f"gs://lake/{key}"},
    )
    assert chunk is not None and chunk.uri == f"gs://lake/{key}"


# --- http.client -----------------------------------------------------------------------------


def test_requests_without_a_read_answer_are_recorded() -> None:
    with _MockStorageServer() as server:
        with buckettrace.guard(deny_write=["s3://prod-*"], mode="audit", custom_hosts=[_host(server)]) as session:
            closed = http.client.HTTPConnection(_host(server))
            closed.request("PUT", "/prod-x/closed", body=b"x")
            closed.close()
            left_open = http.client.HTTPConnection(_host(server))
            left_open.request("PUT", "/prod-x/open", body=b"x")
        left_open.close()
    assert sorted(e.key for e in session.report.events) == ["closed", "open"]
    assert session.report.would_block_calls == 2
    assert {e.error for e in session.report.events} == {"no answer was read"}


def test_reloaded_modules_are_hooked_again() -> None:
    with _MockStorageServer() as server:
        with buckettrace.guard(read_only=True, custom_hosts=[_host(server)]) as session:
            importlib.reload(http.client)
            conn = http.client.HTTPConnection(_host(server))
            with pytest.raises(BucketWriteBlockedError):
                conn.request("PUT", "/lake/a", body=b"x")
    assert session.report.blocked_calls == 1


def test_library_release_without_the_hooked_method_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    """A renamed method must neither break the program's import nor pass for a checked client."""

    def renamed() -> None:
        raise AttributeError("no attribute 'send'")

    monkeypatch.setitem(hooks._MODULE_PATCHES, "some_client", renamed)
    monkeypatch.setattr(hooks, "_OPEN_CLIENTS", hooks.coverage.OpenClients())
    with buckettrace.guard(read_only=True) as session:
        hooks._patch_loaded_module("some_client")
    assert session.report.unmonitored_native_modules == [
        "some_client (version not supported: no attribute 'send')"
    ]
    assert session.report.receipt.verified_zero_protected_writes is False


def test_storage_call_from_a_signal_handler_does_not_hang(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The handler interrupts the main thread while it writes a line, and wants to write one itself."""
    recorder = hooks.TraceRecorder(PolicyConfig(), journal=journal.Journal(tmp_path))
    append = journal.Journal._append
    interrupts = iter(["from the handler"])

    def interrupted(self: journal.Journal, line: bytes, flags: int = 0) -> None:
        for name in interrupts:
            recorder.add_native_modules([name])
        append(self, line, flags)

    monkeypatch.setattr(journal.Journal, "_append", interrupted)

    def work() -> None:
        with recorder._lock:
            recorder.add_native_modules(["from the program"])

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(timeout=10)
    assert not thread.is_alive(), "waits for a lock that it holds itself"
    assert journal.read_traces(tmp_path).native_modules == {"from the handler", "from the program"}


def test_requests_on_their_way_are_in_the_report(tmp_path: Path) -> None:
    """A daemon thread or a worker that is ended in the middle of a request: the server has got it."""

    class Slow(http.server.BaseHTTPRequestHandler):
        def do_PUT(self) -> None:
            time.sleep(5)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    job = tmp_path / "job.py"
    job.write_text(
        "import http.client, multiprocessing, os, threading, time\n"
        "def put(key):\n"
        f"    conn = http.client.HTTPConnection('127.0.0.1', {server.server_port})\n"
        "    conn.request('PUT', '/lake/' + key, body=b'x'); conn.getresponse()\n"
        "if __name__ == '__main__':\n"
        "    threading.Thread(target=put, args=('thread',), daemon=True).start()\n"
        "    p = multiprocessing.get_context('spawn').Process(target=put, args=('worker',)); p.start()\n"
        "    time.sleep(1.5); p.kill(); p.join()\n",
        encoding="utf-8",
    )
    trace = tmp_path / "trace.json"
    host = f"127.0.0.1:{server.server_port}"
    proc = _run(["--custom-host", host, "--max-put", "1", "--json-out", str(trace)], sys.executable, str(job))
    server.shutdown()
    server.server_close()
    events = json.loads(trace.read_text(encoding="utf-8"))["events"]
    assert {e["key"]: e["error"] for e in events} == {
        "thread": "no answer was read",
        "worker": "the process ended before the answer came",
    }
    assert proc.returncode == 2  # Two uploads, one allowed


def test_two_guards_in_a_row_cost_next_to_nothing() -> None:
    """Looking for leftovers of killed guards must not search a temporary folder with many files."""
    start = time.perf_counter()
    for _ in range(20):
        with buckettrace.guard():
            pass
    assert time.perf_counter() - start < 2


# --- Call sites ------------------------------------------------------------------------------


def test_call_sites_of_tasks_and_threads(tmp_path: Path) -> None:
    """Calls in `asyncio.gather` pointed to the line that started the event loop."""
    lib = tmp_path / "site-packages" / "somelib"
    lib.mkdir(parents=True)
    (lib / "__init__.py").write_text(
        "import http.client\n"
        "def head(host, key):\n"
        "    conn = http.client.HTTPConnection(host)\n"
        "    conn.request('HEAD', '/lake/' + key); conn.getresponse().read()\n"
        "async def ahead(host, key): head(host, key)\n",
        encoding="utf-8",
    )
    with _MockStorageServer() as server:
        job = tmp_path / "job.py"
        job.write_text(
            "import asyncio, sys, threading\n"
            f"sys.path.insert(0, {str(lib.parent)!r}); H = {_host(server)!r}\n"
            "import somelib\n"
            "async def main():\n"
            "    await asyncio.gather(somelib.ahead(H, '5'), somelib.ahead(H, '5'))\n"
            "    task = asyncio.create_task(somelib.ahead(H, '6'))\n"
            "    await task\n"
            "    await asyncio.to_thread(somelib.head, H, '8')\n"
            "    await somelib.ahead(H, '9')\n"
            "asyncio.run(main())\n"
            "asyncio.run(somelib.ahead(H, '11'))\n"
            "thread = threading.Thread(target=somelib.head, args=(H, '12'))\n"
            "thread.start()\n"
            "thread.join()\n",
            encoding="utf-8",
        )
        trace = tmp_path / "trace.json"
        proc = _run(["--custom-host", _host(server), "--json-out", str(trace)], sys.executable, str(job))
    assert proc.returncode == 0, proc.stderr
    events = json.loads(trace.read_text(encoding="utf-8"))["events"]
    lines = sorted((int(e["key"]), e["caller_line"], Path(e["caller_file"]).name) for e in events)
    want = [5, 5, 6, 8, 9, 11, 12]
    assert lines == [(key, 13 if key == 12 else key, "job.py") for key in want]


# --- Traces ----------------------------------------------------------------------------------


@posix_only
@pytest.mark.skipif(hasattr(os, "getuid") and os.getuid() == 0, reason="root may write everywhere")
def test_trace_out_of_reach_is_neither_an_error_nor_a_quiet_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Stands in for a service that gives up its root rights after it has started."""
    traces = tmp_path / "guard" / "traces"
    traces.mkdir(parents=True)
    trace = journal.Journal(traces)
    traces.parent.chmod(0)
    try:
        trace.write("native", module="duckdb")
        with pytest.raises(PermissionError):
            journal.Journal(traces)
    finally:
        traces.parent.chmod(0o700)
    assert "failed to write trace" in capsys.readouterr().err
    assert ["could not reach its trace" in e for e in journal.read_traces(traces).errors] == [True]
    children.delete_folder(traces.parent)
    assert list(tmp_path.iterdir()) == []


def test_trace_of_a_finished_guard_is_forgotten_silently(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    traces = tmp_path / "guard" / "traces"
    traces.mkdir(parents=True)
    trace = journal.Journal(traces)
    shutil.rmtree(tmp_path / "guard")
    trace.write("native", module="duckdb")
    assert capsys.readouterr().err == ""
    assert list(tmp_path.iterdir()) == []


def test_folders_of_killed_guards_are_removed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    dead = subprocess.Popen([sys.executable, "-c", ""])
    dead.wait()
    ours = children.new_root_folder("run").parent
    prefix = f"guard-{children._machine()}"
    names = {
        "stale": f"{prefix}-{dead.pid}-aaaa",
        "recent": f"{prefix}-{dead.pid}-bbbb",
        "alive": f"{prefix}-{os.getpid()}-cccc",
        "service": f"{prefix}-{dead.pid}-dddd",
        "elsewhere": f"guard-00000000-{dead.pid}-eeee",
    }
    two_days_ago = time.time() - 2 * 86400
    for kind, name in names.items():
        (ours / name / "g-1").mkdir(parents=True)
        if kind == "service":  # Something the guard started is still running
            journal.Journal(ours / name / "g-1")
        if kind != "recent":
            os.utime(ours / name, (two_days_ago, two_days_ago))
    children.new_root_folder("run")
    left = {p.name for p in ours.iterdir() if not p.name.startswith("run-")}
    assert left == {names[k] for k in ("recent", "alive", "service", "elsewhere")}


@posix_only
def test_folder_made_by_somebody_else_is_not_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    planted = tmp_path / f"buckettrace-{os.getuid()}"
    planted.mkdir(mode=0o777)
    planted.chmod(0o777)
    assert children.new_root_folder("run").parent == tmp_path


# --- `buckettrace run` -----------------------------------------------------------------------


def test_bucket_in_the_host_name_of_a_custom_endpoint() -> None:
    """`prod-lake.minio.internal` was no storage host although `minio.internal` was named as one."""
    for host, custom in (
        ("prod-lake.minio.internal:9000", "minio.internal"),
        ("prod-lake.minio.internal:9000", "minio.internal:9000"),
        ("prod-lake.s3.eu-west-1.example.com", "example.com"),
    ):
        parsed = parse_http_storage_request("PUT", f"http://{host}/a/b.csv", custom_hosts={custom})
        assert parsed is not None and parsed.uri == "s3://prod-lake/a/b.csv", host
    other_port = parse_http_storage_request("PUT", "http://x.minio.internal:80/a", custom_hosts={"minio.internal:9000"})
    assert other_port is None


def test_buckets_whose_name_looks_like_a_service() -> None:
    """With `--custom-host backblazeb2.com`, a write to `prod.s3.us-west-004.backblazeb2.com` passed the rule for
    `prod`. Nobody can tell a bucket called `data.s3` from the bucket `data` of a service, so rules look at both."""

    def targets(url: str, *hosts: str, buckets: tuple[str, ...] = ()) -> tuple[str, ...]:
        parsed = parse_http_storage_request("PUT", url, custom_hosts=set(hosts), buckets=buckets)
        assert parsed is not None, url
        return parsed.effective_targets()

    for service in ("s3", "s3.us-west-004", "s3.fr-par", "s3.gra.io", "s3.eu", "s3.dc1", "s3-us-west-2"):
        found = targets(f"http://prod.{service}.example.com/a%20b", "example.com")
        assert found == ("s3://prod/a b", f"s3://prod.{service}/a b"), service
        assert "s3://prod/a b" in targets(f"http://{service}.example.com/prod/a%20b", "example.com"), service
    for bucket in ("s3-prod", "s3.prod", "data.s3.backup", "prod.s3-archive"):
        assert f"s3://{bucket}/a" in targets(f"http://{bucket}.minio.internal/a", "minio.internal"), bucket
        # The name that an SDK was given settles it
        assert targets(f"http://{bucket}.minio.internal/a", "minio.internal", buckets=(bucket,)) == (
            f"s3://{bucket}/a",
        )
    assert targets("http://s3.dc1.example.com/lake/a", "example.com", buckets=("lake",)) == ("s3://lake/a",)
    # The longest known name decides
    assert targets("http://lake.s3.dc1.example.com/a", "example.com", "s3.dc1.example.com") == ("s3://lake/a",)


def test_address_and_host_header_that_differ() -> None:
    """The port of the Host header was lost, and a bucket in it was not looked at when the address had a name too."""
    for url, host, custom, target in (
        ("http://10.0.0.5:9000/prod/a", "minio.internal:9000", "minio.internal:9000", "s3://prod/a"),
        ("http://minio.internal/a", "prod.minio.internal", "minio.internal", "s3://prod/a"),
        ("https://s3.amazonaws.com/a", "prod.s3.amazonaws.com", "unused", "s3://prod/a"),
    ):
        parsed = parse_http_storage_request("PUT", url, {"Host": host}, custom_hosts={custom})
        assert parsed is not None and target in parsed.effective_targets(), url


@pytest.mark.parametrize(
    ("given", "url"),
    [
        ("http://minio.internal:9000", "http://minio.internal:9000/lake/a"),
        ("http://minio.internal:9000/", "http://minio.internal:9000/lake/a"),
        ("minio.internal:9000/", "http://minio.internal:9000/lake/a"),
        ("https://user:pw@minio.internal", "https://minio.internal/lake/a"),
        ("minio.internal:443", "https://minio.internal/lake/a"),
        ("minio.internal:80", "http://minio.internal/lake/a"),
        ("*.minio.internal", "http://lake.minio.internal/a"),
        ("MinIO.internal.", "http://minio.internal/lake/a"),
        ("[::1]:9000", "http://[::1]:9000/lake/a"),
        ("minio_1:9000", "http://minio_1:9000/lake/a"),
    ],
)
def test_custom_hosts_as_people_write_them(given: str, url: str) -> None:
    """A URL as a custom host was accepted and matched nothing: protected writes passed, and were verified."""
    policy = PolicyConfig(custom_hosts=[given])
    parsed = parse_http_storage_request("PUT", url, custom_hosts=set(policy.custom_hosts))
    assert parsed is not None and parsed.uri == "s3://lake/a"


@pytest.mark.parametrize("given", ["http://minio.internal/lake", "minio internal", "min*", "http://", "a:b:c"])
def test_custom_hosts_that_cannot_match_are_refused(given: str) -> None:
    with pytest.raises(ValueError, match="custom host"):
        PolicyConfig(custom_hosts=[given])


def _early_answer() -> tuple[http.server.ThreadingHTTPServer, list[str]]:
    """Refuses every request before it has read the body, as S3 does with large uploads."""
    received: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_PUT(self) -> None:
            received.append(self.path)
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            self.close_connection = True

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, received


def test_uploads_that_the_server_answers_early_are_counted() -> None:
    """The report said that nothing had been sent, although the server had got every one of them."""
    server, received = _early_answer()
    host = f"127.0.0.1:{server.server_port}"
    try:
        with buckettrace.guard(custom_hosts=[host]) as session:
            for _ in range(5):
                request = urllib.request.Request(f"http://{host}/lake/a", data=b"x" * 5_000_000, method="PUT")
                with pytest.raises(OSError):
                    urllib.request.urlopen(request)
    finally:
        server.shutdown()
        server.server_close()
    assert session.report.total_calls == len(received) == 5


def test_requests_that_never_leave_are_not_counted() -> None:
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        host = f"127.0.0.1:{unused.getsockname()[1]}"
    with _MockStorageServer() as server:
        with buckettrace.guard(custom_hosts=[host, _host(server)]) as session:
            with pytest.raises(OSError):
                urllib.request.urlopen(f"http://{host}/lake/a")
            conn = http.client.HTTPConnection(_host(server))
            conn.request("GET", "/lake/a")
            conn.getresponse().read()
            with pytest.raises(ValueError):  # Nothing went out on the open connection
                conn.request("GET", "/lake/b", headers={"X-Bad": "a\nb"})
            conn.close()
    assert [e.uri for e in session.report.events] == ["s3://lake/a"]
    assert len(server.received) == 1


def test_http_client_requests_in_the_wrong_order() -> None:
    with _MockStorageServer() as server:
        conn = http.client.HTTPConnection(_host(server))
        conn.putrequest("PUT", "/prod-lake/early")  # Before the guard is on
        conn.putheader("Content-Length", "0")
        with buckettrace.guard(deny_write=["s3://prod-*"], custom_hosts=[_host(server)]) as session:
            with pytest.raises(BucketWriteBlockedError):
                conn.endheaders()
            conn.close()
            conn.request("GET", "/lake/a")
            with pytest.raises(http.client.CannotSendRequest):
                conn.request("GET", "/lake/b")
            assert conn.getresponse().read()
            conn.close()
    assert [(e.uri, e.status_code) for e in session.report.events if not e.blocked] == [("s3://lake/a", 200)]
    assert len(server.received) == 1


def test_abandoned_to_thread_makes_no_noise() -> None:
    code = (
        "import asyncio, gc, time\n"
        "async def job(): await asyncio.to_thread(time.sleep, 0.2)\n"
        "loop = asyncio.new_event_loop(); task = loop.create_task(job())\n"
        "loop.run_until_complete(asyncio.sleep(0.05)); loop.close(); del task; gc.collect()\n"
    )
    proc = _run(["--quiet"], sys.executable, "-c", code)
    assert proc.returncode == 0 and "different Context" not in proc.stderr


def test_select_object_content_only_reads() -> None:
    parsed = parse_http_storage_request("POST", "https://lake.s3.amazonaws.com/a.csv?select&select-type=2")
    assert parsed is not None and not parsed.is_mutating and parsed.operation == "GET"


def test_names_that_servers_and_people_read_differently() -> None:
    """Rules have to agree with the exact name and with the cleaned-up one."""
    engine = PolicyEngine(PolicyConfig(allow_write=["s3://lake/scratch/*"]))
    for key, allowed in (("scratch/a", True), ("scratch//a", True), ("/scratch/a", False), ("scratch\\a", False)):
        named = classify_botocore_operation("PutObject", {"Bucket": "lake", "Key": key})
        assert named.key == key
        verdict = engine.evaluate_write(named.uri, True, target_uris=named.effective_targets())
        assert verdict.allowed is allowed, key


def test_old_python_can_read_the_start_up_file() -> None:
    """Python 2.7 and 3.6 printed a syntax error and ran the program without a guard."""
    folder = Path(children.__file__).parent / "_bootstrap"
    text = (folder / "sitecustomize.py").read_text(encoding="utf-8")
    assert "__future__" not in text and "->" not in text and 'f"' not in text
    ast.parse(text, feature_version=(3, 4))


@posix_only
def test_command_keeps_files_that_the_shell_opened(tmp_path: Path) -> None:
    line = f"'{sys.executable}' -m buckettrace.cli run --quiet -- '{sys.executable}' -c"
    code = "import sys; print(open(sys.argv[1]).read())"
    proc = subprocess.run(["bash", "-c", f'{line} "{code}" <(echo rows)'], capture_output=True, text=True)
    assert proc.stdout.strip() == "rows", proc.stderr


@posix_only
def test_output_that_was_closed_is_no_error() -> None:
    line = f"'{sys.executable}' -m buckettrace.cli run --read-only -- '{sys.executable}' -c pass"
    assert subprocess.run(["bash", "-c", f"{line} >&- 2>&-"]).returncode == 0


@posix_only
def test_command_ends_when_buckettrace_is_killed(tmp_path: Path) -> None:
    ticks = tmp_path / "ticks"
    job = f"import time\nfor i in range(200): open({str(ticks)!r}, 'a').write('x'); time.sleep(0.05)"
    proc = subprocess.Popen([*CLI, "run", "--quiet", "--", sys.executable, "-c", job])
    deadline = time.monotonic() + 15
    while not ticks.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    proc.kill()
    proc.wait()
    time.sleep(0.5)
    size = ticks.stat().st_size
    time.sleep(0.5)
    assert ticks.stat().st_size == size


def _in_terminal(command: list[str], answers: list[tuple[bytes, bytes]]) -> tuple[int, bytes]:
    """Run a command in a terminal and type each answer once its text has appeared."""
    import pty
    import select

    pid, fd = pty.fork()
    if pid == 0:
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        os.execvp(command[0], command)
    seen = b""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if select.select([fd], [], [], 0.1)[0]:
            try:
                data = os.read(fd, 4096)
            except OSError:
                data = b""
            if not data:
                break
            seen += data
        if answers and answers[0][0] in seen:
            time.sleep(0.3)
            os.write(fd, answers.pop(0)[1])
    else:
        os.kill(pid, signal.SIGKILL)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os.close(fd)
    return code, seen


@posix_only
def test_ctrl_c_belongs_to_the_command(tmp_path: Path) -> None:
    """The third Ctrl-C of a session killed the command, also when it handled each of them."""
    job = tmp_path / "train.py"
    job.write_text(
        "import time\n"
        "for epoch in range(4):\n"
        "    try: print('epoch', epoch, flush=True); time.sleep(30)\n"
        "    except KeyboardInterrupt: pass\n"
        "print('model saved')\n",
        encoding="utf-8",
    )
    run = [*CLI, "run", "--quiet", "--", sys.executable, str(job)]
    code, seen = _in_terminal(run, [(b"epoch %d" % i, b"\x03") for i in range(4)])
    assert (code, b"model saved" in seen) == (0, True)


@posix_only
def test_ctrl_c_stops_a_shell_loop() -> None:
    """After an ordinary exit code the shell went on with the next day of a backfill."""
    run = f"'{sys.executable}' -m buckettrace.cli run --quiet -- '{sys.executable}' -c"
    code = "import sys, time; print('day', sys.argv[1], flush=True); time.sleep(20)"
    loop = f'for d in 1 2 3; do {run} "{code}" $d; done; echo finished'
    _, seen = _in_terminal(["bash", "-c", loop], [(b"day 1", b"\x03")])
    assert b"day 2" not in seen and b"finished" not in seen


@posix_only
def test_shell_in_the_background_keeps_the_guard(tmp_path: Path) -> None:
    """Only Python was watched, so a run ended VERIFIED while a shell went on to start more Python."""
    log = tmp_path / "log"
    loop = f"if true; then sleep 2; '{sys.executable}' -c 'print(1)' > '{log}' 2>&1; fi"
    code = f"import subprocess; subprocess.Popen({loop!r}, shell=True, start_new_session=True)"
    proc = _run(["--read-only"], sys.executable, "-c", code, env={**os.environ, "TMPDIR": str(tmp_path)})
    assert proc.returncode == 2 and "Its files stay in" in proc.stderr
    deadline = time.monotonic() + 15
    while not (log.exists() and log.stat().st_size) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert log.read_text(encoding="utf-8").strip() == "1"


@pytest.mark.skipif(shutil.which("make") is None or os.name == "nt", reason="needs make")
def test_accepted_program_still_hands_the_guard_down(tmp_path: Path) -> None:
    """`subprocess.run(["make"], env={...})` took the hooks away from the Python below make."""
    with _MockStorageServer() as server:
        (tmp_path / "put.py").write_text(
            f"import http.client; c = http.client.HTTPConnection({_host(server)!r}); c.request('PUT', '/prod-x/a')\n",
            encoding="utf-8",
        )
        (tmp_path / "Makefile").write_text(f"job:\n\t'{sys.executable}' put.py\n", encoding="utf-8")
        code = "import os, subprocess; subprocess.run(['make', '-s', 'job'], env={'PATH': os.environ['PATH']})"
        rules = ["--deny-write", "s3://prod-*", "--custom-host", _host(server), "--allow-untraced", "make"]
        proc = _run(rules, sys.executable, "-c", code, cwd=tmp_path)
        assert _writes(server) == []
    assert proc.returncode == 2 and "BLOCKED" in proc.stderr


def test_summary_stays_out_of_the_commands_output(tmp_path: Path) -> None:
    proc = _run(["--read-only"], sys.executable, "-c", "print('1,2')")
    assert proc.stdout.splitlines() == ["1,2"]
    assert "Zero-Write Receipt: VERIFIED" in proc.stderr
    with_json = _run(["--read-only", "--json-stdout"], sys.executable, "-c", "pass")
    assert json.loads(with_json.stdout)["read_only"] is True


@posix_only
def test_reader_that_goes_away_does_not_change_the_exit_code() -> None:
    line = f"'{sys.executable}' -m buckettrace.cli run --read-only --json-stdout -- true"
    code = subprocess.run(["bash", "-c", f"{line} 2>/dev/null | true; echo ${{PIPESTATUS[0]}}"], capture_output=True)
    assert code.stdout.strip() == b"0"


def test_company_proxy_is_not_asked_for_the_local_proxy() -> None:
    env = {"HTTPS_PROXY": "http://proxy:3128", "NO_PROXY": "internal.example"}
    _reach_proxy_directly(env)
    assert env["no_proxy"] == env["NO_PROXY"] == "internal.example,127.0.0.1,localhost"
    untouched = {"PATH": "/bin"}
    _reach_proxy_directly(untouched)
    assert untouched == {"PATH": "/bin"}


JOB_WITH_HANDLERS = """
import signal, sys, time
got = []
for name in ('SIGINT', 'SIGTERM', 'SIGHUP', 'SIGUSR1'):
    signal.signal(getattr(signal, name), lambda s, _: got.append(signal.Signals(s).name))
print('up', flush=True)
end = time.time() + 20
while not got and time.time() < end: time.sleep(0.02)
time.sleep(0.8)  # A second one would arrive now
print(got, flush=True)
"""


@posix_only
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM", "SIGHUP", "SIGUSR1"])
@pytest.mark.parametrize("target", ["process", "group"])
def test_signals_reach_the_command_exactly_once(tmp_path: Path, name: str, target: str) -> None:
    receipt = tmp_path / "receipt.json"
    proc = subprocess.Popen(
        [*CLI, "run", "--read-only", "--receipt-out", str(receipt), "--", sys.executable, "-c", JOB_WITH_HANDLERS],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, start_new_session=True,
        # Shells/daemons start background jobs with SIGINT/SIGHUP ignored, and children inherit that
        preexec_fn=lambda: (signal.signal(signal.SIGINT, signal.SIG_DFL), signal.signal(signal.SIGHUP, signal.SIG_DFL)),
    )  # fmt: skip
    assert proc.stdout is not None and proc.stdout.readline().strip() == "up"
    if target == "group":  # Ctrl-C in a terminal, `timeout`
        os.killpg(proc.pid, getattr(signal, name))
    else:
        proc.send_signal(getattr(signal, name))
    out, _ = proc.communicate(timeout=30)
    assert (out.strip(), proc.returncode) == (f"['{name}']", 0)
    assert json.loads(receipt.read_text(encoding="utf-8"))["verified_zero_protected_writes"] is True


def _with_words(words: str) -> list[int]:
    """The processes that `pkill -f words` would find."""
    # Without `ww`, Linux cuts the lines off
    listing = subprocess.run(["ps", "-axwwo", "pid=,command="], capture_output=True, text=True, check=True).stdout
    return [int(line.split(None, 1)[0]) for line in listing.splitlines() if words in line]


@posix_only
@pytest.mark.skipif(shutil.which("ps") is None, reason="needs ps")
@pytest.mark.parametrize("name", ["SIGTERM", "SIGKILL"])
@pytest.mark.parametrize("found_by", ["job", "rule"])
def test_signals_to_all_processes_with_some_words(tmp_path: Path, name: str, found_by: str) -> None:
    """`pkill -f "buckettrace run"` also hit a copy of buckettrace, which then kept the signal to itself."""
    mark = uuid.uuid4().hex
    job = _script(tmp_path / f"job-{mark}.py", JOB_WITH_HANDLERS)
    proc = subprocess.Popen(
        [*CLI, "run", "--quiet", "--deny-write", f"s3://rule-{mark}", "--", sys.executable, job],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, start_new_session=True,
    )  # fmt: skip
    assert proc.stdout is not None and proc.stdout.readline().strip() == "up"
    found = _with_words(f"{found_by}-{mark}")
    assert len(found) == (3 if found_by == "job" else 1)  # buckettrace, its helper, and the job, or it alone
    for pid in found:
        os.kill(pid, getattr(signal, name))
    out, _ = proc.communicate(timeout=30)
    assert out.strip() == ("" if name == "SIGKILL" else f"['{name}']")
    deadline = time.monotonic() + 5
    while _with_words(mark) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert _with_words(mark) == []


@posix_only
def test_two_signals_at_the_same_moment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ctrl-C at a Python prompt may arrive twice. The second one read the helper's report, and the first
    then waited for ever."""
    watch = signals.GroupWatch(["job.py"])

    class ReadBySecondSignal(signals.selectors.DefaultSelector):  # type: ignore[misc,name-defined]
        def select(self, timeout: float | None = None) -> list[Any]:
            found = super().select(timeout)
            if found:
                for number in os.read(watch._reports, 64):
                    watch._last_seen[number] = time.monotonic()
            return found

    try:
        monkeypatch.setattr(signals.selectors, "DefaultSelector", ReadBySecondSignal)
        before = time.monotonic()
        assert watch.group_got(signal.SIGINT) is False
        assert time.monotonic() - before < 5
    finally:
        monkeypatch.undo()
        watch.close()


@posix_only
def test_scripts_without_a_first_line_run_as_in_a_shell(tmp_path: Path) -> None:
    script = _script(tmp_path / "job.sh", 'echo "ran $1"\nexit 3\n')
    proc = _run(["--quiet"], script, "here")
    assert (proc.stdout, proc.returncode) == ("ran here\n", 3)
    assert _run(["--quiet", "--read-only"], script).returncode == 2


@posix_only
def test_service_left_running_keeps_its_guard(tmp_path: Path) -> None:
    """Its later Python children died, because the run had deleted their configuration."""
    log = tmp_path / "log.txt"
    service = (
        "import subprocess, sys, time; time.sleep(3)\n"
        "r = subprocess.run([sys.executable, '-c', 'print(1)'], capture_output=True, text=True)\n"
        f"open({str(log)!r}, 'w').write(f'{{r.returncode}} {{r.stdout.strip()}} {{r.stderr}}')\n"
    )
    starter = (
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', {service!r}], start_new_session=True,\n"
        "                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "time.sleep(0.5)\n"
    )
    proc = _run(["--read-only"], sys.executable, "-c", starter, env={**os.environ, "TMPDIR": str(tmp_path)})
    assert proc.returncode == 2
    assert "Its files stay in" in proc.stderr
    deadline = time.monotonic() + 15
    while not (log.exists() and log.read_text(encoding="utf-8")) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert log.read_text(encoding="utf-8") == "0 1 "


@posix_only
@pytest.mark.parametrize("wait", ["", "sleep 4; "])
def test_python_left_in_the_background_by_a_shell(tmp_path: Path, wait: str) -> None:
    """It found its guard deleted when it started, and never ran. The receipt was verified."""
    log = tmp_path / "log.txt"
    job = _script(tmp_path / "late.py", f"import os; open({str(log)!r}, 'w').write(os.environ['BUCKETTRACE_SCOPE'])\n")
    code = f"import subprocess; subprocess.run('({wait}{sys.executable} {job}) &', shell=True)"
    env = {**os.environ, "TMPDIR": str(tmp_path)}
    proc = _run(["--read-only"], sys.executable, "-c", code, env=env)
    if wait:
        assert proc.returncode == 2 and "late.py (left in the background, has not started yet)" in proc.stderr
        assert "Its files stay in" in proc.stderr
    else:
        assert proc.returncode == 0, proc.stderr
    deadline = time.monotonic() + 10
    while not (log.exists() and log.read_text(encoding="utf-8")) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert log.read_text(encoding="utf-8") == "run"


@posix_only
def test_result_of_the_command_when_child_signals_are_ignored(tmp_path: Path) -> None:
    code = (
        "import signal, subprocess, sys; signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n"
        "from buckettrace.cli import main; sys.exit(main(['run', '--quiet', '--', 'sh', '-c', 'exit 7']))\n"
    )
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 7


def test_local_modules_win_over_standard_ones(tmp_path: Path) -> None:
    """The hooks import `token` and others early; a program with its own token.py then got the wrong one."""
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "token.py").write_text("TOKEN = 'mine'\n", encoding="utf-8")
    (tmp_path / "app" / "job.py").write_text("import token; print(token.TOKEN)\n", encoding="utf-8")
    proc = _run(["--read-only"], sys.executable, str(tmp_path / "app" / "job.py"))
    assert proc.stdout.strip() == "mine", proc.stderr


def test_plain_folders_do_not_reload_standard_modules(tmp_path: Path) -> None:
    (tmp_path / "threading").mkdir()  # Holds data, not a package
    (tmp_path / "job.py").write_text(
        "import threading\n"
        "from buckettrace import hooks\n"
        "print(threading is hooks.threading, threading.current_thread() is threading.main_thread())\n",
        encoding="utf-8",
    )
    proc = _run(["--read-only"], sys.executable, str(tmp_path / "job.py"))
    assert proc.stdout.strip() == "True True", proc.stderr


def test_folder_python_searches_first(tmp_path: Path) -> None:
    here = os.path.realpath(tmp_path)
    assert script_folder(["python", "-X", "dev", str(tmp_path / "job.py")]) == here
    assert script_folder(["python", "-W", "error", str(tmp_path)]) == here
    assert script_folder(["python", "-m", "pkg"]) == script_folder(["python", "-c", "x"]) == ""
    assert script_folder(["python", "-P", str(tmp_path / "job.py")]) is None


# --- pytest ----------------------------------------------------------------------------------


@pytest.mark.parametrize("mistake", ["bad", "--no-such-option"])
def test_pytest_that_cannot_start_leaves_no_guard_behind(tmp_path: Path, mistake: str) -> None:
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "conftest.py").write_text("import does_not_exist\n", encoding="utf-8")
    with _MockStorageServer() as server:
        script = tmp_path / "script.py"
        script.write_text(
            "import http.client, os, pytest\n"
            "before = dict(os.environ)\n"
            f"code = pytest.main(['-q', '--buckettrace-read-only', '--buckettrace-custom-host', {_host(server)!r}, "
            f"{mistake!r}])\n"
            f"conn = http.client.HTTPConnection({_host(server)!r})\n"
            "conn.request('PUT', '/lake/after', body=b'x')\n"
            "print(int(code), conn.getresponse().status, os.environ.get('PYTHONPATH') == before.get('PYTHONPATH'))\n",
            encoding="utf-8",
        )
        proc = subprocess.run([sys.executable, str(script)], cwd=tmp_path, capture_output=True, text=True, check=False)
    assert proc.stdout.splitlines()[-1] == "4 200 True", proc.stderr


def test_pytest_with_warnings_as_errors_runs_under_the_hooks(tmp_path: Path) -> None:
    (tmp_path / "test_ok.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    command = [sys.executable, "-m", "pytest", "-q", "-W", "error", "-p", "no:cacheprovider", "test_ok.py"]
    proc = _run(["--read-only"], *command, cwd=tmp_path)
    assert proc.returncode == 0 and "1 passed" in proc.stdout, proc.stderr


@pytest.mark.parametrize("ending", ["pass", "os._exit(3)"])
def test_calls_of_xdist_workers_count_once_even_after_a_crash(tmp_path: Path, ending: str) -> None:
    pytest.importorskip("xdist")
    receipt = tmp_path / "receipt.json"
    with _MockStorageServer() as server:
        (tmp_path / "test_calls.py").write_text(
            "import http.client, os\n"
            "def test_calls():\n"
            f"    conn = http.client.HTTPConnection({_host(server)!r})\n"
            "    for i in range(3): conn.request('HEAD', f'/lake/{i}'); conn.getresponse().read()\n"
            f"    {ending}\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable, "-m", "pytest", "-q", "-n", "1", "-p", "no:cacheprovider", "test_calls.py",
                "--buckettrace-custom-host", _host(server), "--buckettrace-max-head", "2",
                "--buckettrace-read-only", "--buckettrace-receipt", str(receipt),
            ],
            cwd=tmp_path, capture_output=True, text=True, check=False,
        )  # fmt: skip
    assert proc.returncode == 1
    assert "Status: BUDGET_EXCEEDED | Calls: 3" in proc.stdout, proc.stdout
    assert json.loads(receipt.read_text(encoding="utf-8"))["total_calls"] == 3
