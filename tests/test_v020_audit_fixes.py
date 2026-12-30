"""Regression tests for the findings of the last audit before 0.2.0: ways around the guard, and false alarms."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import types
from pathlib import Path
from typing import Any

import pytest

import buckettrace
from buckettrace import arrow, callers, children, coverage, hooks, journal, proxy, reports
from buckettrace.analyzer import RECEIPT_SCHEMA_VERSION, analyze_events, assess_coverage, diff_report_dicts
from buckettrace.children import CHILD_GUARDS
from buckettrace.models import BucketBudgetExceededError, BucketWriteBlockedError, StorageEvent
from buckettrace.policy import PolicyConfig, PolicyEngine
from buckettrace.pricing import is_cross_region
from buckettrace.processes import inspect_command, inspect_shell_script, lost_hooks
from buckettrace.pytest_plugin import _should_fail
from buckettrace.uri import classify_botocore_operation, describe_native_write, parse_http_storage_request
from tests.test_hooks_and_proxy import _MockStorageServer

posix_only = pytest.mark.skipif(os.name == "nt", reason="needs POSIX process/shell semantics")

_TOOLS_DIR = tempfile.TemporaryDirectory(prefix="bt-audit-tools-")
for _tool_name in ("aws", "curl"):
    _tp = Path(_TOOLS_DIR.name) / (_tool_name + (".exe" if os.name == "nt" else ""))
    _tp.touch(mode=0o755)
_ENV = {
    "PATH": os.pathsep.join([_TOOLS_DIR.name, os.path.dirname(sys.executable), "/usr/bin", "/bin"]),
    "HOME": "/home/me",
}


def _host(server: _MockStorageServer) -> str:
    return server.url.split("//", 1)[1]


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _sign_receipt(payload: dict[str, Any]) -> dict[str, Any]:
    body = {k: v for k, v in payload.items() if k != "sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {**body, "sha256": hashlib.sha256(canonical).hexdigest()}


def _analyze(
    events: list[StorageEvent],
    *,
    policy: PolicyConfig,
    command: list[str] | None = None,
    instrumented: bool = True,
    **kwargs: Any,
) -> Any:
    return analyze_events(
        events,
        policy=policy,
        command=command or ["python", "job.py"],
        duration_seconds=0.1,
        child_exit_code=0,
        tool_version="0.2.0",
        instrumented=instrumented,
        **kwargs,
    )


# --- P0-1: ?prefix= query poisoning on mutating verbs ----------------------------------------


def test_p0_1_prefix_query_ignored_on_mutating_s3_and_gcs() -> None:
    engine_deny = PolicyEngine(PolicyConfig(deny_write=["s3://prod-lake/critical/*", "gs://prod-lake/critical/*"]))
    engine_allow = PolicyEngine(PolicyConfig(allow_write=["s3://prod-lake/scratch/*", "gs://prod-lake/scratch/*"]))

    # 1. S3 PostObject with ?prefix=scratch/ok and multipart body targeting critical/pwn.parquet
    body = (
        b"--bound\r\n"
        b'Content-Disposition: form-data; name="key"\r\n\r\n'
        b"critical/pwn.parquet\r\n"
        b"--bound--\r\n"
    )
    req_post = parse_http_storage_request(
        "POST",
        "https://prod-lake.s3.us-east-1.amazonaws.com/?prefix=scratch/ok",
        headers={"Content-Type": "multipart/form-data; boundary=bound"},
        body=body,
    )
    assert req_post is not None and req_post.is_mutating
    assert not engine_deny.evaluate_write(
        req_post.uri, True, target_uris=req_post.target_uris, key_unknown=req_post.key_unknown, whole_tree=req_post.whole_tree
    ).allowed
    assert not engine_allow.evaluate_write(
        req_post.uri, True, target_uris=req_post.target_uris, key_unknown=req_post.key_unknown, whole_tree=req_post.whole_tree
    ).allowed

    # 2. S3 DeleteBucket / PutBucketPolicy / PutBucketLifecycle with ?prefix=scratch/ok
    for method, url in (
        ("DELETE", "https://prod-lake.s3.us-east-1.amazonaws.com/?prefix=scratch/ok"),
        ("PUT", "https://prod-lake.s3.us-east-1.amazonaws.com/?policy&prefix=scratch/ok"),
        ("PUT", "https://prod-lake.s3.us-east-1.amazonaws.com/?lifecycle&prefix=scratch/ok"),
    ):
        req = parse_http_storage_request(method, url)
        assert req is not None and req.is_mutating and req.whole_tree
        assert not engine_allow.evaluate_write(
            req.uri, True, target_uris=req.target_uris, key_unknown=req.key_unknown, whole_tree=req.whole_tree
        ).allowed

    # 3. GCS resumable upload without object name but with ?prefix=scratch/ok
    req_gcs = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/upload/storage/v1/b/prod-lake/o?uploadType=resumable&prefix=scratch/ok",
    )
    assert req_gcs is not None and req_gcs.is_mutating and req_gcs.key_unknown
    assert not engine_allow.evaluate_write(
        req_gcs.uri, True, target_uris=req_gcs.target_uris, key_unknown=req_gcs.key_unknown, whole_tree=req_gcs.whole_tree
    ).allowed

    # Positive control: GET LIST still extracts ?prefix=
    req_list = parse_http_storage_request(
        "GET", "https://prod-lake.s3.us-east-1.amazonaws.com/?list-type=2&prefix=scratch/ok"
    )
    assert req_list is not None and req_list.operation == "LIST" and req_list.key == "scratch/ok"


# --- P0-2: Leading backslash /%5c or /\ in path-style S3 & GCS -------------------------------


def test_p0_2_leading_backslash_and_empty_bucket_fail_closed() -> None:
    ro = PolicyEngine(PolicyConfig(read_only=True))
    deny_all = PolicyEngine(PolicyConfig(deny_write=["s3://*", "gs://*"]))
    deny_prod = PolicyEngine(PolicyConfig(deny_write=["s3://prod-lake/*", "gs://prod-lake/*"]))

    for url in (
        "https://storage.googleapis.com/%5cprod-lake/x",
        "https://storage.googleapis.com/\\prod-lake/x",
        "https://storage.googleapis.com/",
    ):
        req = parse_http_storage_request("PUT", url)
        assert req is not None and req.is_mutating
        assert not ro.evaluate_write(req.uri, True, target_uris=req.target_uris, key_unknown=req.key_unknown).allowed
        assert not deny_all.evaluate_write(req.uri, True, target_uris=req.target_uris, key_unknown=req.key_unknown).allowed
        if "prod-lake" in url:
            assert not deny_prod.evaluate_write(req.uri, True, target_uris=req.target_uris, key_unknown=req.key_unknown).allowed

    for url, custom in (
        ("https://s3.us-east-1.amazonaws.com/%5cprod-lake/x", ()),
        ("https://s3.us-east-1.amazonaws.com/", ()),
        ("http://127.0.0.1:9000/%5cprod-lake/x", ("127.0.0.1:9000",)),
        ("http://127.0.0.1:9000/", ("127.0.0.1:9000",)),
    ):
        req = parse_http_storage_request("PUT", url, custom_hosts=custom)
        assert req is not None and req.is_mutating
        assert not deny_all.evaluate_write(req.uri, True, target_uris=req.target_uris, key_unknown=req.key_unknown).allowed
        if "prod-lake" in url:
            assert req.bucket == "prod-lake"
            assert not deny_prod.evaluate_write(req.uri, True, target_uris=req.target_uris, key_unknown=req.key_unknown).allowed


# --- P0-3: # fragment smuggling in uri.py & http.client --------------------------------------


def test_p0_3_fragment_smuggling_blocked_unit_and_live() -> None:
    """`http.client` sends `#` and what follows it, and a server may read all of it as the path."""
    custom = {"127.0.0.1:9000"}
    deny_prod = PolicyEngine(PolicyConfig(deny_write=["s3://prod-lake/*"]))
    allow_scratch = PolicyEngine(PolicyConfig(allow_write=["s3://scratch/*"]))

    def allowed(engine: PolicyEngine, url: str) -> bool:
        req = parse_http_storage_request("PUT", url, custom_hosts=custom)
        assert req is not None and req.is_mutating
        return engine.evaluate_write(
            req.uri, True, target_uris=req.target_uris, key_unknown=req.key_unknown, whole_tree=req.whole_tree
        ).allowed

    hidden = "http://127.0.0.1:9000/scratch/a#/../../prod-lake/pwn.parquet"
    assert not allowed(deny_prod, hidden) and not allowed(allow_scratch, hidden)
    # Most clients cut the name here, and the others stay in the same bucket
    for harmless in ("notes#1.txt", "a?x=1#part", "a#../../scratch/b"):
        assert allowed(deny_prod, f"http://127.0.0.1:9000/scratch/{harmless}"), harmless
        assert allowed(allow_scratch, f"http://127.0.0.1:9000/scratch/{harmless}"), harmless
    # Both names count: the server gets one of them
    narrow = PolicyEngine(PolicyConfig(deny_write=["s3://scratch/notes#1.txt"]))
    assert not allowed(narrow, "http://127.0.0.1:9000/scratch/notes#1.txt")

    with _MockStorageServer() as server:
        with buckettrace.guard(deny_write=["s3://prod-lake/*"], custom_hosts=[_host(server)]) as session:
            conn = http.client.HTTPConnection(_host(server))
            with pytest.raises(BucketWriteBlockedError):
                conn.request("PUT", "/scratch/a#/../../prod-lake/pwn.parquet", body=b"hi")
            conn.request("PUT", "/scratch/notes#1.txt", body=b"hi")
            conn.getresponse().read()
            conn.close()
        assert [p for m, p, _ in server.received if m == "PUT"] == ["/scratch/notes#1.txt"]
        assert session.report.blocked_calls == 1

    # GCS batch subrequest with fragment must also fail closed
    batch_body = (
        b"--b\r\n"
        b"Content-Type: application/http\r\n\r\n"
        b"DELETE /storage/v1/b/scratch/o/ok#/../../../prod-lake/o/pwn HTTP/1.1\r\n\r\n"
        b"--b--\r\n"
    )
    batch_req = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/batch/storage/v1",
        headers={"Content-Type": "multipart/mixed; boundary=b"},
        body=batch_body,
    )
    assert batch_req is not None and batch_req.is_mutating
    assert not PolicyEngine(PolicyConfig(deny_write=["gs://prod-lake/*"])).evaluate_write(
        batch_req.uri, True, target_uris=batch_req.target_uris, key_unknown=batch_req.key_unknown
    ).allowed


# --- P0-4 & P1-3 & P1-4: PyArrow subclasses, move DELETE callback, cross-bucket '..' ---------


def test_p0_4_and_p1_3_p1_4_pyarrow_subclasses_move_and_dotdot(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(arrow, "_REBUILD", dict(arrow._REBUILD))
    def check_write(
        op: str,
        provider: str,
        bucket: str,
        key: str,
        *,
        endpoint: str = "",
        fallback_caller: Any = None,
        tree: bool = False,
    ) -> Any:
        parsed = describe_native_write(provider, op, bucket, key, tree=tree)
        engine = PolicyEngine(PolicyConfig(deny_write=["s3://prod-lake/*"], mode="enforce"))
        dec = engine.evaluate_write(
            parsed.uri, True, target_uris=parsed.target_uris, key_unknown=parsed.key_unknown, whole_tree=parsed.whole_tree
        )
        if not dec.allowed:
            raise BucketWriteBlockedError(uri=parsed.uri, operation=op, rule=dec.matched_rule)
        return lambda err="": None

    class FakeBaseFS:
        @classmethod
        def from_uri(cls, uri: str) -> tuple[Any, str]:
            if uri.startswith("s3://"):
                return FakeS3FS(), uri.removeprefix("s3://")
            return FakeLocalFS(), uri

    class FakeS3FS(FakeBaseFS):
        def __init__(self, endpoint_override: str = "") -> None:
            self.endpoint_override = endpoint_override
            self.moved: list[tuple[str, str]] = []

        def open_output_stream(self, path: str, metadata: Any = None) -> str:
            return f"stream:{path}"

        def move(self, src: str, dest: str) -> None:
            self.moved.append((src, dest))

    class FakeGcsFS(FakeBaseFS):
        def __init__(self, endpoint_override: str = "") -> None:
            self.endpoint_override = endpoint_override

    class FakeLocalFS(FakeBaseFS):
        pass

    class FakeSubTreeFS(FakeBaseFS):
        pass

    class FakePyFS(FakeBaseFS):
        def __init__(self, handler: Any) -> None:
            self.handler = handler

        def open_output_stream(self, path: str, metadata: Any = None) -> Any:
            return self.handler.open_output_stream(path, metadata)

        def move(self, src: str, dest: str) -> None:
            self.handler.move(src, dest)

    fake_mod = types.SimpleNamespace(
        FileSystem=FakeBaseFS,
        S3FileSystem=FakeS3FS,
        GcsFileSystem=FakeGcsFS,
        LocalFileSystem=FakeLocalFS,
        SubTreeFileSystem=FakeSubTreeFS,
        PyFileSystem=FakePyFS,
        FileSystemHandler=object,
    )
    uncounted: list[str] = []
    native: list[str] = []
    arrow.install(fake_mod, check_write, uncounted.append, lambda lbl, obj: native.append(lbl))

    # P0-4: SubTreeFileSystem.from_uri and PyFileSystem.from_uri return guarded wrappers
    fs_sub, path_sub = fake_mod.SubTreeFileSystem.from_uri("s3://prod-lake/pwn.parquet")
    with pytest.raises(BucketWriteBlockedError):
        fs_sub.open_output_stream(path_sub)
    fs_py, path_py = fake_mod.PyFileSystem.from_uri("s3://prod-lake/pwn.parquet")
    with pytest.raises(BucketWriteBlockedError):
        fs_py.open_output_stream(path_py)

    # P1-4: Cross-bucket '..' collapse and leading backslash blocked
    fs_ok, _ = fake_mod.FileSystem.from_uri("s3://scratch/ok.parquet")
    with pytest.raises(BucketWriteBlockedError):
        fs_ok.open_output_stream("scratch/../prod-lake/pwn.parquet")
    with pytest.raises(BucketWriteBlockedError):
        fs_ok.open_output_stream("\\prod-lake/pwn.parquet")

    # P1-3: move() invokes done callback for BOTH source DELETE and dest COPY
    done_log: list[str] = []

    def check_audit(
        op: str,
        provider: str,
        bucket: str,
        key: str,
        *,
        endpoint: str = "",
        fallback_caller: Any = None,
        tree: bool = False,
    ) -> Any:
        return lambda err="": done_log.append(f"{op}:{bucket}/{key}:{err == ''}")

    fake_mod2 = types.SimpleNamespace(
        FileSystem=FakeBaseFS,
        S3FileSystem=FakeS3FS,
        GcsFileSystem=FakeGcsFS,
        LocalFileSystem=FakeLocalFS,
        SubTreeFileSystem=FakeSubTreeFS,
        PyFileSystem=FakePyFS,
        FileSystemHandler=object,
    )
    arrow.install(fake_mod2, check_audit, uncounted.append, lambda lbl, obj: native.append(lbl))
    fs_mv = fake_mod2.S3FileSystem()
    fs_mv.move("scratch/a", "scratch/b")
    assert "DELETE:scratch/a:True" in done_log
    assert "COPY:scratch/b:True" in done_log


# --- P0-5: --proxy-upstream env clearing & CHILD_GUARDS proxy vars ---------------------------


@posix_only
def test_p0_5_proxy_upstream_rejects_env_clearing_and_propagates_proxy_vars() -> None:
    proc_env_i = _run_cli(
        "run", "--read-only", "--proxy-upstream", "http://127.0.0.1:9000", "--", "env", "-i", sys.executable, "-c", "pass"
    )
    assert proc_env_i.returncode == 2
    assert "clears the environment" in proc_env_i.stderr

    proc_unset = _run_cli(
        "run",
        "--read-only",
        "--proxy-upstream",
        "http://127.0.0.1:9000",
        "--",
        "sh",
        "-c",
        "unset AWS_ENDPOINT_URL; echo ok",
    )
    assert proc_unset.returncode == 2

    # assess_coverage keeps env-clearing and python -I gaps under proxy_upstream
    cov = assess_coverage(
        PolicyConfig(read_only=True),
        programs=["env (clears hook variables)", "shell script (changes hook variables)", "job.py (python -I)", "curl"],
        proxy_upstream="http://127.0.0.1:9000",
    )
    assert "env (clears hook variables)" in cov.programs
    assert "shell script (changes hook variables)" in cov.programs
    assert "job.py (python -I)" in cov.programs
    assert "curl" not in cov.programs

    # CHILD_GUARDS restores proxy vars when custom env omits them
    saved_env = dict(os.environ)
    try:
        os.environ["AWS_ENDPOINT_URL"] = "http://127.0.0.1:54321"
        os.environ["AWS_ENDPOINT_URL_S3"] = "http://127.0.0.1:54321"
        os.environ["STORAGE_EMULATOR_HOST"] = "http://127.0.0.1:54321"
        os.environ["BUCKETTRACE_PROXY_URL"] = "http://127.0.0.1:54321"
        os.environ["BUCKETTRACE_TRACE_NONCE"] = "deadbeef"
        with buckettrace.guard(read_only=True):
            out_env = CHILD_GUARDS.child_env({"PATH": "/usr/bin"})
            assert out_env is not None
            assert out_env["AWS_ENDPOINT_URL"] == "http://127.0.0.1:54321"
            assert out_env["STORAGE_EMULATOR_HOST"] == "http://127.0.0.1:54321"
            assert out_env["BUCKETTRACE_PROXY_URL"] == "http://127.0.0.1:54321"
            assert out_env["BUCKETTRACE_TRACE_NONCE"] == "deadbeef"
    finally:
        os.environ.clear()
        os.environ.update(saved_env)


# --- P0-6 & P1-18: buckettrace report fails closed on v0.1.0, eventless, tampered traces -----


def test_p0_6_and_p1_18_report_rejects_v010_eventless_and_tampered(tmp_path: Path) -> None:
    rep = _analyze([], policy=PolicyConfig(read_only=True), instrumented=True)

    # 1. v0.1.0 trace (receipt.schema_version == 1)
    v010 = rep.to_dict()
    v010["tool_version"] = "0.1.0"
    v010["receipt"]["schema_version"] = 1
    p_v010 = tmp_path / "v010.json"
    p_v010.write_text(json.dumps(v010), encoding="utf-8")
    out_rec = tmp_path / "upgraded.json"
    res = _run_cli("report", str(p_v010), "--receipt-out", str(out_rec))
    assert res.returncode == 2
    assert not out_rec.exists()

    # 1b. v0.1.0 trace with schema_version edited to 2 but missing v2 receipt fields
    v010_forged = rep.to_dict()
    v010_forged["tool_version"] = "0.1.0"
    del v010_forged["receipt"]["unmonitored_programs"]
    p_v010_forged = tmp_path / "v010_forged.json"
    p_v010_forged.write_text(json.dumps(v010_forged), encoding="utf-8")
    assert _run_cli("report", str(p_v010_forged), "--receipt-out", str(out_rec)).returncode == 2
    assert not out_rec.exists()

    # 2. Eventless trace (include_events=False)
    no_ev = rep.to_dict(include_events=False)
    p_no_ev = tmp_path / "no_events.json"
    p_no_ev.write_text(json.dumps(no_ev), encoding="utf-8")
    res_no_ev = _run_cli("report", str(p_no_ev), "--receipt-out", str(out_rec))
    assert res_no_ev.returncode == 2
    assert not out_rec.exists()

    # 3. Mismatched proxy_upstream vs receipt.proxy_upstream
    bad_proxy = rep.to_dict()
    bad_proxy["proxy_upstream"] = "http://127.0.0.1:9000"
    bad_proxy["receipt"]["proxy_upstream"] = ""
    p_bad_proxy = tmp_path / "bad_proxy.json"
    p_bad_proxy.write_text(json.dumps(bad_proxy), encoding="utf-8")
    assert _run_cli("report", str(p_bad_proxy)).returncode == 2

    # 4. Non-boolean read_only / allow_native_untraced / non-list allow_untraced
    for mut in (
        lambda d: d.__setitem__("read_only", "false"),
        lambda d: d["policy"].__setitem__("allow_native_untraced", "false"),
        lambda d: d["policy"].__setitem__("allow_untraced", "curl"),
    ):
        d = rep.to_dict()
        mut(d)
        p = tmp_path / "bad_type.json"
        p.write_text(json.dumps(d), encoding="utf-8")
        assert _run_cli("report", str(p)).returncode == 2

    # 5. Unvouched non-native entry in acknowledged_untraced must NOT be waived by allow_native_untraced=True
    tricky = _analyze(
        [],
        policy=PolicyConfig(read_only=True, allow_native_untraced=True),
        instrumented=True,
    ).to_dict()
    tricky["acknowledged_untraced"] = ["curl"]
    tricky["receipt"]["acknowledged_untraced"] = ["curl"]
    p_tricky = tmp_path / "tricky.json"
    p_tricky.write_text(json.dumps(tricky), encoding="utf-8")
    rec_tricky = tmp_path / "rec_tricky.json"
    assert _run_cli("report", str(p_tricky), "--quiet", "--receipt-out", str(rec_tricky)).returncode == 0
    rec_data = json.loads(rec_tricky.read_text(encoding="utf-8"))
    assert rec_data["unmonitored_programs"] == ["curl"]
    assert rec_data["verified_zero_protected_writes"] is False


# --- P0-7: Bootstrap resource_tracker / forkserver exact match -------------------------------


def test_p0_7_resource_tracker_and_forkserver_comment_do_not_disable_hooks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proc = _run_cli(
        "run",
        "--read-only",
        "--quiet",
        "--",
        sys.executable,
        "-c",
        "# multiprocessing.resource_tracker\nimport sys\nassert 'buckettrace' in sys.modules\n",
    )
    assert proc.returncode == 0, proc.stderr

    monkeypatch.setattr(sys, "orig_argv", ["python", "-c", "# multiprocessing.forkserver\npass"])
    assert journal._process_role() != journal.HELPER
    monkeypatch.setattr(
        sys, "orig_argv", ["python", "-c", "from multiprocessing.forkserver import main; main(3, 4)"]
    )
    assert journal._process_role() == journal.HELPER
    # As Python 3.14.5 does it
    code = "import sys; from multiprocessing.forkserver import main; main(3, 4, [], sys_argv=sys.argv[1:])"
    monkeypatch.setattr(sys, "orig_argv", ["python", "-c", code, "job.py"])
    assert journal._process_role() == journal.HELPER


# --- P0-8, P0-9, P1-8, P1-15, P2-1, P2-19: Shell, wrapper, and tool bypasses -----------------


@pytest.mark.parametrize(
    "script",
    [
        # P0-8: env-stripping builtins, flags, and parameter expansions
        "exec -c python3 write.py",
        "arch -arm64 -d PYTHONPATH python3 write.py",
        "PYTHONPATH=${PYTHONPATH:+} python3 write.py",
        "PYTHONPATH=${PYTHONPATH##*} python3 write.py",
        "PYTHONPATH=${PYTHONPATH:0:0} python3 write.py",
        'PYTHONPATH[0]="" python3 write.py',
        "export -n PYTHONPATH; python3 write.py",
        "declare +x PYTHONPATH; python3 write.py",
        'declare -n ref=PYTHONPATH; ref=""; python3 write.py',
        'printf -v PYTHONPATH ""; python3 write.py',
        "read PYTHONPATH < /dev/null; python3 write.py",
        "BUCKETTRACE_SCOPE=guard python3 write.py",
        "BUCKETTRACE_CONFIG+=.x python3 write.py",
        # P0-9: doubtful+dynamic, git helpers, wrappers, awk/sed, unset -f, dynamic arithmetic, xargs, activate
        "C=aws; F=$'' $C s3 cp /tmp/a s3://prod/b",
        "git rebase --exec 'ssh || aws s3 cp a s3://b/c' HEAD~1",
        "git -c core.pager='gpg --version && aws s3 cp a s3://b/c' log",
        "git push --receive-pack=aws origin main",
        "git -c core.hooksPath=/tmp/h commit -m x",
        "git -c protocol.ext.allow=always clone ext::aws",
        "git -c remote.origin.receivepack=aws push",
        "git -c uploadpack.packObjectsHook=aws upload-pack .",
        "sudo -s 'aws s3 cp a s3://b/c'",
        "sudo -i 'aws s3 cp a s3://b/c'",
        "taskset -c0 aws s3 ls",
        "taskset --cpu-list=0 aws s3 ls",
        "flock -c 'aws s3 ls' /tmp/lock",
        "env BASH_ENV=/tmp/e bash -c ls",
        "BASH_ENV=/tmp/e bash -c ls",
        "export ZDOTDIR=/tmp/z; zsh -c ls",
        "env -P /tmp/evil ls",
        "env PATH=/tmp/evil sync",
        "source ./activate_evil.sh",
        'awk \'BEGIN { x = getline / 2 + system("aws s3 ls") + 1 / 2 }\'',
        "sed 's/[a\\]/aws s3 ls/e; # ]//'",
        "sed 's[a[aws s3 ls[e; # ][['",
        "aws() { :; }; builtin unset -f aws; aws s3 ls",
        "aws() { :; }; command unset -f aws; aws s3 ls",
        "a='x[$(aws s3 ls)]'; echo $((a))",
        "ls | xargs -I {} sh -c '{}'",
        "ls | xargs -I {} sh -c 'echo x; {} y'",
        "ls | xargs -I % %",
        "ls | xargs -i nice {} x",
        "ls | xargs --replace=@ env bin/@",
        "rpm --eval '%(aws s3 ls)'",
        "rpm --eval '%{lua:os.execute(\"aws s3 ls\")}'",
    ],
)
def test_p0_8_p0_9_p2_19_shell_and_tool_bypasses_fail_closed(script: str) -> None:
    launch = inspect_shell_script(script, env=_ENV, windows=False)
    assert launch.gaps, f"Expected non-empty gaps for: {script!r}"


def test_p0_9_uv_run_value_flags_track_inner_command() -> None:
    for script in ("uv run -c req.txt aws s3 ls", "uv run --overrides o.txt aws s3 ls"):
        launch = inspect_shell_script(script, env=_ENV, windows=False)
        assert "aws" in launch.maybe or launch.gaps


def test_p0_8_p0_9_windows_cmd_set_and_if_fail_closed() -> None:
    l_set = inspect_shell_script("set PYTHONPATH=& (python write.py)", env=_ENV, windows=True)
    assert l_set.gaps
    l_if = inspect_shell_script("if echo == echo aws s3 ls", env=_ENV, windows=True)
    assert l_if.gaps


def test_p1_8_env_split_string_caught_by_lost_hooks() -> None:
    assert lost_hooks(["env", "-S", "-i python3 job.py"]) == "variables"
    assert lost_hooks(["env", "-S", "-i python3 job.py"], proxied=True) == "variables"


@posix_only
def test_p1_15_multi_python_and_wrapped_python_tracked_in_shell() -> None:
    launch = inspect_shell_script(f"{sys.executable} a.py; {sys.executable} b.py", env=_ENV, windows=False)
    assert launch.expect_label
    assert "b.py" in launch.maybe

    wrapped = inspect_shell_script(f"nice {sys.executable} a.py", env=_ENV, windows=False)
    assert "a.py" in wrapped.maybe


@pytest.mark.parametrize(
    "script",
    [
        "sed 's/" + "[" * 50_000 + "/b/g'",
        "sed 's/" + "[[=a" * 20_000 + "/b/g'",
        "awk '/" + "[[.a" * 20_000 + "/{print}'",
        "PYTHONPATH='" + "${PYTHONPATH:+" * 20_000 + "}" * 20_000 + "' python x.py",
    ],
    ids=["sed", "sed-classes", "awk", "variables"],
)
def test_long_texts_are_read_quickly(script: str) -> None:
    before = time.monotonic()
    inspect_shell_script(script, env=_ENV, windows=False)
    assert time.monotonic() - before < 5


# --- P0-10 & P1-9 & P1-14: Journal isolation, signals, late writes, workers ------------------


def test_p0_10_journal_parent_does_not_mask_child_or_wildcard_script() -> None:
    parent = journal.ProcessTrace(pid=100, ppid=1, role="main", name="job.py", trace="parent")
    traces = journal.CollectedTraces(
        processes=[parent],
        named=[
            journal.NamedProgram("job.py", "job.py:10", noted_by="parent"),
            journal.NamedProgram("$SCRIPT", "job.py:11", noted_by="parent"),
        ],
    )
    silent = traces.silent_programs()
    assert "job.py (did not load the hooks)" in silent
    assert "$SCRIPT (did not load the hooks)" in silent


def test_p0_10_workers_already_running_detects_loky_billiard_and_subinterpreters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_loky = types.SimpleNamespace(_reusable_executor=types.SimpleNamespace(_processes={123: object()}))
    monkeypatch.setitem(sys.modules, "loky.reusable_executor", fake_loky)
    assert coverage.workers_already_running() is True
    monkeypatch.delitem(sys.modules, "loky.reusable_executor")

    fake_interp = types.SimpleNamespace(list_all=lambda: [(0, 0), (1, 0)])
    monkeypatch.setitem(sys.modules, "_interpreters", fake_interp)
    assert coverage.workers_already_running() is True


def test_p1_9_non_fatal_signal_does_not_waive_child() -> None:
    child = journal.StartedChild(pid=99999, name="python", caller="job.py:1")
    assert signal.SIGINT in coverage._FATAL_SIGNALS
    if hasattr(signal, "SIGUSR1"):
        assert signal.SIGUSR1 not in coverage._FATAL_SIGNALS
    assert child.ended_at_once is False


def test_p1_14_journal_records_events_after_close(tmp_path: Path) -> None:
    j = journal.Journal(tmp_path)
    j.close()
    ev = StorageEvent(
        timestamp="2026-12-30T00:00:00Z",
        provider="s3",
        operation="PUT",
        raw_operation="PUT",
        uri="s3://prod-lake/late.parquet",
        bucket="prod-lake",
        key="late.parquet",
        prefix="s3://prod-lake/",
        is_mutating=True,
        blocked=True,
        block_rule="--read-only",
    )
    j.event(ev)
    collected = journal.read_traces(tmp_path)
    assert len(collected.events) == 1 and collected.events[0].uri == "s3://prod-lake/late.parquet"


# --- P1-1, P1-2, P1-5, P1-6, P2-5, P2-6, P2-7: URI & Policy edge cases ----------------------


def test_p1_1_custom_host_not_shadowed_by_cloud_host_header() -> None:
    req = parse_http_storage_request(
        "PUT",
        "http://127.0.0.1:9000/prod-lake/pwn",
        headers={"Host": "scratch.s3.us-east-1.amazonaws.com"},
        custom_hosts=("127.0.0.1:9000",),
    )
    assert req is not None and req.is_mutating
    assert "s3://prod-lake/pwn" in req.target_uris
    dec = PolicyEngine(PolicyConfig(deny_write=["s3://prod-lake/*"])).evaluate_write(
        req.uri, True, target_uris=req.target_uris, key_unknown=req.key_unknown
    )
    assert not dec.allowed


def test_p1_2_gcs_batch_propagates_whole_tree() -> None:
    body = (
        b"--b\r\n"
        b"Content-Type: application/http\r\n\r\n"
        b"DELETE /storage/v1/b/prod-lake HTTP/1.1\r\n\r\n"
        b"--b--\r\n"
    )
    req = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/batch/storage/v1",
        headers={"Content-Type": "multipart/mixed; boundary=b"},
        body=body,
    )
    assert req is not None and req.is_mutating and req.whole_tree
    dec = PolicyEngine(PolicyConfig(allow_write=["gs://prod-lake/scratch/*"])).evaluate_write(
        req.uri, True, target_uris=req.target_uris, key_unknown=req.key_unknown, whole_tree=req.whole_tree
    )
    assert not dec.allowed


def test_p1_5_p1_6_s3_external_1_and_vpce_control_accesspoint() -> None:
    ext = parse_http_storage_request("PUT", "https://prod-lake.s3-external-1.amazonaws.com/a.parquet")
    assert ext is not None and ext.provider == "s3" and ext.region == "us-east-1" and ext.bucket == "prod-lake"

    vpce_ctrl = parse_http_storage_request(
        "PUT",
        "https://123456789012.control.vpce-0123456789abcdef0.s3.us-east-1.vpce.amazonaws.com/v20180820/accesspoint/my-ap",
    )
    assert vpce_ctrl is not None and vpce_ctrl.is_mutating and vpce_ctrl.whole_tree and vpce_ctrl.bucket_hidden


def test_p2_5_p2_6_p2_7_wildcard_accesspoint_post_filename_and_rename() -> None:
    # P2-5: wildcard allow_write must NOT waive bucket_hidden when deny_write is configured
    eng = PolicyEngine(PolicyConfig(allow_write=["s3://*"], deny_write=["s3://prod-*"]))
    assert not eng.evaluate_write("s3://my-ap/data.parquet", True, bucket_hidden=True).allowed
    eng_named = PolicyEngine(PolicyConfig(allow_write=["s3://my-ap/*"], deny_write=["s3://prod-*"]))
    assert eng_named.evaluate_write("s3://my-ap/data.parquet", True, bucket_hidden=True).allowed

    # P2-6: PostObject ${filename} marks key_unknown=True
    post_body = (
        b"--b\r\n"
        b'Content-Disposition: form-data; name="key"\r\n\r\n'
        b"scratch/${filename}\r\n"
        b"%s--b--\r\n"
    )
    req_fn = parse_http_storage_request(
        "POST",
        "https://prod-lake.s3.us-east-1.amazonaws.com/",
        headers={"Content-Type": "multipart/form-data; boundary=b"},
        body=post_body % b"",
    )
    assert req_fn is not None and req_fn.key_unknown
    # The form names the file, so its key is known
    file_part = b'--b\r\nContent-Disposition: form-data; name="file"; filename="C:\\data\\x.csv"\r\n\r\n1,2\r\n'
    req_fn = parse_http_storage_request(
        "POST",
        "https://prod-lake.s3.us-east-1.amazonaws.com/",
        headers={"Content-Type": "multipart/form-data; boundary=b"},
        body=post_body % file_part,
    )
    assert req_fn is not None and not req_fn.key_unknown and req_fn.uri == "s3://prod-lake/scratch/x.csv"

    # P2-7: RenameObject checks both raw and bucket-stripped source key
    ren = classify_botocore_operation(
        "RenameObject",
        {"Bucket": "prod-lake", "Key": "scratch/dst.parquet", "RenameSource": "/prod-lake/critical/src.parquet"},
    )
    assert ren is not None
    assert "s3://prod-lake/critical/src.parquet" in ren.target_uris


@pytest.mark.parametrize("source", ["scratch/a", "/scratch/a", "lake/scratch/a"])
def test_a_rename_is_checked_for_both_names(source: str) -> None:
    """The name of the bucket in front of the source is a bucket, or a folder. Only the first may be allowed."""
    call = classify_botocore_operation("RenameObject", {"Bucket": "lake", "Key": "scratch/b", "RenameSource": source})
    request = parse_http_storage_request(
        "PUT", "https://lake.s3.us-east-1.amazonaws.com/scratch/b?renameObject", {"x-amz-rename-source": source}
    )

    def allowed(req: Any, **rules: list[str]) -> bool:
        return PolicyEngine(PolicyConfig(**rules)).evaluate_write(
            req.uri, True, target_uris=req.target_uris, deny_only_uris=req.deny_only_uris, key_unknown=req.key_unknown
        ).allowed

    for req in (call, request):
        assert allowed(req, allow_write=["s3://lake/scratch/*"])
        assert not allowed(req, deny_write=["s3://lake/scratch/a"])
        assert not allowed(req, allow_write=["s3://lake/other/*"])
        assert allowed(req, deny_write=["s3://lake/lake/*"]) is (source != "lake/scratch/a")


# --- P1-13, P1-16, P2-10, P2-11, P2-12, P2-13, P2-15, P2-20 ---------------------------------


def test_p1_13_p2_11_policy_and_pricing_validation() -> None:
    assert PolicyConfig(allow_untraced=["", " Make "]).allow_untraced == ["make"]
    for wrong in ({"read_only": "false"}, {"deny_write": "s3://prod"}, {"allow_untraced": "curl"}):
        with pytest.raises(ValueError):
            PolicyConfig(**wrong)
    with pytest.raises(ValueError, match="Unknown pricing override"):
        PolicyConfig(pricing_overrides={"s3": {"unknown_field": 1.0}})

    def _ev(provider: str, region: str) -> StorageEvent:
        return StorageEvent(
            timestamp="2026-12-30T00:00:00Z",
            provider=provider,
            operation="GET",
            raw_operation="GET",
            uri=f"{'gs' if provider == 'gcs' else 's3'}://b/k",
            bucket="b",
            key="k",
            prefix="b/",
            is_mutating=False,
            region=region,
        )

    assert is_cross_region("us-central1", _ev("gcs", "us")) is False
    assert is_cross_region("europe-west1", _ev("gcs", "eu")) is False
    assert is_cross_region("us-central1", _ev("gcs", "eu")) is True
    assert is_cross_region("us-east-1", _ev("s3", "global")) is False


def test_p1_16_pytest_and_diff_fail_on_uninstrumented() -> None:
    rep = _analyze([], policy=PolicyConfig(read_only=True), instrumented=False)
    fake_cfg = types.SimpleNamespace(getoption=lambda opt, default=False: default)
    assert _should_fail(fake_cfg, rep) is True

    base = _analyze([], policy=PolicyConfig(read_only=True), instrumented=True).to_dict()
    curr = rep.to_dict()
    diff = diff_report_dicts(base, curr, max_pct_increase=10.0)
    assert diff["regressed"] is True
    assert any("uninstrumented" in r.lower() for r in diff["regressions"])


def test_p2_10_proxy_ipv6_transition_addresses_forbidden() -> None:
    assert proxy._is_forbidden_ip(ipaddress.IPv6Address("2002:a9fe:a9fe::1")) is True
    assert proxy._is_forbidden_ip(ipaddress.IPv6Address("2001:0000:4136:e378:8000:63bf:5601:5601")) is True
    assert proxy._is_forbidden_ip(ipaddress.IPv6Address("::ffff:0:169.254.169.254")) is True


def test_p2_12_verify_receipt_strict_schema_and_read_only_consistency(tmp_path: Path) -> None:
    base_rep = _analyze(
        [],
        policy=PolicyConfig(read_only=True),
        instrumented=True,
        uncounted_clients=["pyarrow.fs"],
    )
    base_rec = base_rep.receipt.to_dict()

    # Valid receipt prints uncounted_clients warning note
    ok_path = tmp_path / "ok.json"
    ok_path.write_text(json.dumps(base_rec), encoding="utf-8")
    ok_res = _run_cli("verify-receipt", str(ok_path))
    assert ok_res.returncode == 0
    assert "pyarrow.fs" in ok_res.stdout

    # Bool True / float 2.0 schema_version, empty deny_write, read_only with allowed write -> all rejected
    for idx, mut in enumerate(
        (
            lambda d: d.__setitem__("schema_version", True),
            lambda d: d.__setitem__("schema_version", 2.0),
            lambda d: d.__setitem__("deny_write", [""]),
            lambda d: d.__setitem__("mutating_calls_allowed", 1),
        )
    ):
        tampered = dict(base_rec)
        tampered["schema_version"] = RECEIPT_SCHEMA_VERSION
        mut(tampered)
        p = tmp_path / f"bad_{idx}.json"
        p.write_text(json.dumps(_sign_receipt(tampered)), encoding="utf-8")
        assert _run_cli("verify-receipt", str(p)).returncode == 2


@posix_only
def test_p2_13_audit_fail_on_audit_catches_unseen_programs(tmp_path: Path) -> None:
    tool = tmp_path / "helper"
    tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    tool.chmod(0o755)
    job = tmp_path / "job.py"
    job.write_text(f"import subprocess\nsubprocess.run([{str(tool)!r}])\n", encoding="utf-8")
    res = _run_cli("run", "--mode", "audit", "--read-only", "--fail-on-audit", "--quiet", "--", sys.executable, str(job))
    assert res.returncode == 2


def test_p2_15_jupyter_html_surfaces_acknowledged_untraced() -> None:
    rep = _analyze(
        [],
        policy=PolicyConfig(read_only=True, allow_untraced=["duckdb"]),
        unmonitored_native_modules=["duckdb"],
        instrumented=True,
    )
    rendered = reports.render_jupyter_html(rep)
    assert "Accepted without a check" in rendered and "duckdb" in rendered


def test_p2_20_callers_relative_path_across_chdir_and_nul_byte(tmp_path: Path) -> None:
    a = tmp_path / "a"
    b = tmp_path / "b"
    a.mkdir()
    b.mkdir()
    (a / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (b / "mod.py").write_text("x = 2\n", encoding="utf-8")
    old = os.getcwd()
    try:
        os.chdir(a)
        r1 = callers._classify_file("mod.py")
        os.chdir(b)
        r2 = callers._classify_file("mod.py")
        assert r1[0] == r2[0] == 0
        assert Path(r1[1]).parent.name == "a"
        assert Path(r2[1]).parent.name == "b"
        bad = callers._classify_file("bad\x00file.py")
        assert bad[0] == 0
        bad_lib = callers._classify_file("bad\x00dir/boto3/x.py")
        assert bad_lib[0] == 0
    finally:
        os.chdir(old)


# --- Round-2 Adversarial Re-Audit Regressions ------------------------------------------------


def test_r2_duplicate_headers_and_fragment_with_query_fail_closed() -> None:
    ro = PolicyEngine(PolicyConfig(read_only=True))
    deny_prod = PolicyEngine(PolicyConfig(deny_write=["s3://prod-lake/*", "gs://prod-lake/*"]))

    # 1. Duplicate Content-Type batch boundary + --FAKE-- epilogue smuggling
    hdrs_dup: dict[str, str] = {}
    buckettrace.uri.fold_header_pair(hdrs_dup, "Content-Type", "multipart/mixed; boundary=REAL")
    buckettrace.uri.fold_header_pair(hdrs_dup, "Content-Type", "multipart/mixed; boundary=FAKE")
    smuggled_body = (
        b"--FAKE\r\nContent-Type: application/http\r\n\r\n"
        b"GET /storage/v1/b/scratch/o/ok HTTP/1.1\r\n\r\n--FAKE--\r\n"
        b"--REAL\r\nContent-Type: application/http\r\n\r\n"
        b"DELETE /storage/v1/b/prod-lake/o/pwn HTTP/1.1\r\n\r\n--REAL--\r\n"
    )
    req_batch = parse_http_storage_request(
        "POST", "https://storage.googleapis.com/batch/storage/v1", headers=hdrs_dup, body=smuggled_body
    )
    assert req_batch is not None and req_batch.is_mutating and req_batch.key_unknown and req_batch.whole_tree
    assert not ro.evaluate_write(
        req_batch.uri, req_batch.is_mutating, target_uris=req_batch.target_uris, key_unknown=req_batch.key_unknown, whole_tree=req_batch.whole_tree
    ).allowed

    # A header of one request replaces the default of its session, and one that is sent twice counts twice
    headers = hooks._normalize_headers([("Host", "a"), (b"host", b"b")], base={"HOST": "default", "X": "1"})
    assert headers == {"host": "a, b", "x": "1"}

    # 2. Duplicate x-amz-rename-source header smuggling
    hdrs_ren: dict[str, str] = {}
    buckettrace.uri.fold_header_pair(hdrs_ren, "x-amz-rename-source", "/prod-lake/critical/pwn.parquet")
    buckettrace.uri.fold_header_pair(hdrs_ren, "x-amz-rename-source", "/prod-lake/scratch/ok.parquet")
    req_ren = parse_http_storage_request(
        "PUT", "https://prod-lake.s3.us-east-1.amazonaws.com/scratch/dst.parquet?renameObject", headers=hdrs_ren
    )
    assert req_ren is not None and req_ren.key_unknown
    assert "s3://prod-lake/critical/pwn.parquet" in req_ren.target_uris

    # 3. A second name behind `#` in the query string
    req_q = parse_http_storage_request(
        "POST", "https://storage.googleapis.com/upload/storage/v1/b/lake/o?uploadType=media&name=ok#&name=critical/x"
    )
    assert req_q is not None and "gs://lake/critical/x" in req_q.target_uris

    # 4. describe_native_write collapsing to root (`scratch/..`)
    dnw = describe_native_write("s3", "DELETE", "scratch", "..", tree=True)
    assert dnw.key_unknown and "s3://" in dnw.target_uris
    assert not deny_prod.evaluate_write(
        dnw.uri, True, target_uris=dnw.target_uris, key_unknown=dnw.key_unknown, whole_tree=dnw.whole_tree
    ).allowed


@pytest.mark.parametrize(
    "script",
    [
        "AWS_ENDPOINT_URL=http://127.0.0.1:9000 curl http://127.0.0.1:9000/prod-lake/pwn",
        "AWS_ENDPOINT_URL=https://s3.amazonaws.com#$AWS_ENDPOINT_URL aws s3 cp a s3://prod/b",
        "BUCKETTRACE_CONFIG=/tmp/fake$BUCKETTRACE_CONFIG python3 write.py",
        "PYTHONPATH=/evil$PYTHONPATH python3 write.py",
        "PYTHONPATH+=foo python3 write.py",
        'f() { local PYTHONPATH=""; python3 write.py; }; f',
        'declare -In ref=PYTHONPATH; ref=""; python3 write.py',
        'p=\'$(aws s3 cp /tmp/a s3://prod/b)\'; a="x[$p]"; echo $((a))',
        "a='x[$(aws s3 cp /tmp/a s3://prod/b)]'; declare -i n=a",
        'ls | xargs -i sh -c "echo x; {}"',
        'ls | xargs -I {} env sh -c "{} --version"',
        "git fetch --upload-pack=\"ssh -oProxyCommand='aws s3 cp a s3://prod/b'\" origin",
        'git rebase --exec "ssh localhost aws s3 cp a s3://prod/b" HEAD~1',
        "sed 's/[[=]=]/x/; # ]/aws s3 ls/e'",
        "sed 's/[[.].]/x/; # ]/aws s3 ls/e'",
    ],
)
def test_r2_shell_proxy_and_tool_bypasses_fail_closed(script: str) -> None:
    proxied_env = {**_ENV, "BUCKETTRACE_PROXY_URL": "http://127.0.0.1:54321"}
    launch = inspect_shell_script(script, env=proxied_env, windows=False)
    assert launch.gaps, f"Expected non-empty gaps for: {script!r}"


@pytest.mark.parametrize("how", ["module", "script"])
def test_the_arguments_of_the_resource_tracker_do_not_switch_the_hooks_off(tmp_path: Path, how: str) -> None:
    """Only the helper that multiprocessing starts goes without them."""
    (tmp_path / "job.py").write_text("import sys; print('hooks', 'buckettrace' in sys.modules)\n", encoding="utf-8")
    start = ["-m", "job"] if how == "module" else ["job.py"]
    tracker = "from multiprocessing.resource_tracker import main;main(3)"
    proc = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "run", "--quiet", "--", sys.executable, *start, "-c", tracker],
        cwd=tmp_path, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert proc.stdout == "hooks True\n", proc.stderr


def test_r2_proxy_coverage() -> None:
    from buckettrace.processes import env_carries_proxy

    # `--proxy-upstream` must NOT strip opaque "shell script", "sudo", "doas", "xargs", "unknown program"
    cov = assess_coverage(
        PolicyConfig(read_only=True),
        programs=["shell script", "sudo", "doas", "xargs", "unknown program"],
        proxy_upstream="http://127.0.0.1:9000",
    )
    assert set(cov.programs) == {"shell script", "sudo", "doas", "xargs", "unknown program"}

    # `python -I` rejected pre-execution even with --proxy-upstream
    res = _run_cli("run", "--read-only", "--proxy-upstream", "http://127.0.0.1:9000", "--", sys.executable, "-I", "-c", "pass")
    assert res.returncode == 2

    # Custom env overriding AWS_ENDPOINT_URL to non-proxy endpoint fails env_carries_proxy
    saved = dict(os.environ)
    try:
        os.environ["BUCKETTRACE_PROXY_URL"] = "http://127.0.0.1:54321"
        os.environ["AWS_ENDPOINT_URL"] = "http://127.0.0.1:54321"
        os.environ["BUCKETTRACE_TRACE_NONCE"] = "nonce1"
        with buckettrace.guard(read_only=True):
            os.environ["AWS_ENDPOINT_URL"] = "http://evil:9000"
            assert env_carries_proxy({"BUCKETTRACE_PROXY_URL": "http://127.0.0.1:54321", "AWS_ENDPOINT_URL": "http://evil:9000", "BUCKETTRACE_TRACE_NONCE": "nonce1"}) is False
    finally:
        os.environ.clear()
        os.environ.update(saved)


def test_r2_damaged_status_and_surrogates(tmp_path: Path) -> None:
    from buckettrace.models import atomic_write_text
    from buckettrace.policy import BudgetConfig

    # 2. A damaged trace is INCOMPLETE and proves nothing, so limits count as exceeded
    rep_dmg = analyze_events(
        [],
        policy=PolicyConfig(read_only=True, budgets=BudgetConfig(max_list=10)),
        command=["python", "job.py"],
        duration_seconds=0.1,
        child_exit_code=0,
        tool_version="0.2.0",
        instrumented=False,
        damaged=True,
    )
    assert rep_dmg.status in {"INCOMPLETE", "BUDGET_EXCEEDED"}
    assert rep_dmg.incomplete is True
    assert rep_dmg.budget_violations
    assert rep_dmg.receipt.verified_zero_protected_writes is False

    with buckettrace.guard(read_only=True) as bad_sess:
        bad_sess.recorder.damaged = True
    assert bad_sess.report.status == "INCOMPLETE"
    assert bad_sess.report.receipt.verified_zero_protected_writes is False
    with pytest.raises(BucketBudgetExceededError, match="damaged"):
        with buckettrace.guard(max_list=5) as bad_sess:
            bad_sess.recorder.damaged = True

    # 3. Surrogateescape strings and non-cp1252 CJK characters do not crash reports or atomic_write_text
    surrogate_arg = "job-\udcff.py"
    rep_sur = _analyze([], policy=PolicyConfig(read_only=True), command=["python", surrogate_arg])
    cp1252_stream = types.SimpleNamespace(encoding="cp1252")
    term = reports.render_terminal_summary(rep_sur, stream=cp1252_stream)
    assert "job-" in term
    cjk_safe = reports._console_safe("s3://bucket/日本語 — test", stream=cp1252_stream)
    assert "\\u" in cjk_safe
    out_md = tmp_path / "sur.md"
    atomic_write_text(out_md, reports.render_markdown_report(rep_sur))
    assert out_md.is_file()

    # 4. Multi-allow_write with wildcard + named access point, and GCS us vs Canada egress
    eng_ap = PolicyEngine(PolicyConfig(allow_write=["s3://*", "s3://my-ap/*"], deny_write=["s3://prod-*"]))
    assert eng_ap.evaluate_write("s3://my-ap/data.parquet", True, bucket_hidden=True).allowed
    gcs_us = StorageEvent(
        timestamp="2026-12-29T00:00:00Z",
        provider="gcs",
        operation="GET",
        raw_operation="GET",
        uri="gs://b/k",
        bucket="b",
        key="k",
        prefix="gs://b/",
        is_mutating=False,
        region="us",
    )
    assert is_cross_region("northamerica-northeast1", gcs_us) is True
    assert is_cross_region("us-east1", gcs_us) is False


def test_r2_pytest_atexit_violation_and_nested_pytest_isolation(tmp_path: Path) -> None:
    # P1-17: Blocked write occurring strictly inside an atexit callback makes top-level pytest exit 1
    with _MockStorageServer() as server:
        tfile = tmp_path / "test_late.py"
        tfile.write_text(
            "import atexit, urllib.request\n"
            "def _late():\n"
            "    try:\n"
            f"        urllib.request.urlopen(urllib.request.Request({server.url + '/prod-x/late'!r}, data=b'x', method='PUT'))\n"
            "    except Exception:\n"
            "        pass\n"
            "def test_ok():\n"
            "    atexit.register(_late)\n",
            encoding="utf-8",
        )
        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                str(tfile),
                "--buckettrace-deny-write",
                "s3://prod-*",
                "--buckettrace-custom-host",
                _host(server),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode != 0
        assert [p for m, p, _ in server.received if m == "PUT"] == []

    # Nested in-process pytest.main() inside an outer pytest run must NOT leak GuardSession
    t_ok = tmp_path / "test_inner.py"
    t_ok.write_text("def test_pass():\n    assert 1 == 1\n", encoding="utf-8")
    before = list(hooks._RECORDER_STACK)
    rc = pytest.main(["-q", "-p", "no:cacheprovider", str(t_ok), "--buckettrace-read-only"])
    assert rc == 0
    assert before == hooks._RECORDER_STACK


@pytest.mark.parametrize("where", ["a test", "a thread of a test", "a module", "a hook"])
def test_guard_of_a_pytest_run_inside_another_one_ends_with_it(tmp_path: Path, where: str) -> None:
    """In a process of its own: in a pytest-xdist worker pytest is never the program, which hides this."""
    (tmp_path / "test_inner.py").write_text("def test_pass(): pass\n", encoding="utf-8")
    (tmp_path / "nested.py").write_text(
        "import pytest\n"
        "from buckettrace.hooks import _RECORDER_STACK as guards\n"
        "def run():\n"
        "    before = len(guards)\n"
        f"    args = ['-q', '-p', 'no:cacheprovider', '--noconftest', {str(tmp_path / 'test_inner.py')!r}]\n"
        "    assert pytest.main([*args, '--buckettrace-read-only']) == 0\n"
        "    print('guards left:', len(guards) - before, flush=True)\n",
        encoding="utf-8",
    )
    called = {
        "a test": "def test_outer():\n    nested.run()\n",
        "a thread of a test": "def test_outer():\n"
        "    thread = threading.Thread(target=nested.run)\n    thread.start()\n    thread.join()\n",
        "a module": "nested.run()\ndef test_outer(): pass\n",
        "a hook": "def test_outer(): pass\n",
    }
    (tmp_path / "test_outer.py").write_text(f"import nested, threading\n{called[where]}", encoding="utf-8")
    if where == "a hook":
        (tmp_path / "conftest.py").write_text(
            "import nested\ndef pytest_sessionstart(session):\n    nested.run()\n", encoding="utf-8"
        )
    res = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-s", "-p", "no:cacheprovider", "test_outer.py"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "guards left: 0" in res.stdout


# --- What the first version of these fixes got wrong ------------------------------------------


@posix_only
@pytest.mark.parametrize(
    "script",
    [
        # Sums
        "i=$(($i + 1)); ls",
        "i=$((i + 1)); ls",
        "n=3; for ((i=0; i<$n; i++)); do ls; done",
        "echo $(($END - $START)) seconds",
        "pct=$(( ${done} * 100 / ${total} )); ls",
        "if (( $x > 5 )); then ls; fi",
        "while (( $(date +%s) < $end )); do sleep 1; done",
        "(($i < 3)) && ls",
        "a[$i]=1; declare -i n=5; let n=n+1; ls",
        # Variables that look like those of a shell or of the hooks
        "ENV=prod ls",
        "export ENV=staging; echo $ENV",
        "env ENV=prod ls",
        "local -n list=$1; ls",
        "printf -v x %s a; read -r PYTHONPATH2 y; ls",
        "env PATH=/opt/tool/bin:$PATH ls",
        "env PATH=/usr/bin:/bin grep x f",
        "PATH=/usr/local/bin:$PATH ls",
        # Activating an environment
        "source activate myenv; ls",
        ". ./activate; ls",
        "source .venv/bin/activate && ls",
        "source $VENV/bin/activate && ls",
        # Tools
        "uv pip install -r requirements.txt",
        "uv add requests",
        "dpkg -i a.deb",
        "rpm -q --qf '%{VERSION}' bash",
        "gcc -Bstatic -fplugin=annobin x.c",
        "openssl dgst -sha256 -provider legacy f",
        "git -c core.hooksPath=/dev/null commit -m x",
        "git -c credential.helper='cache --timeout=300' fetch",
        'git -c core.sshCommand="ssh -i $HOME/.ssh/key" fetch',
        "git -c protocol.ext.allow=never fetch",
        'sed "$expr" f',
        'sed -e "$a" -e "$b" f',
        'sed "s/x/y/$flags" f',
        'sed "$n"d f',
        "sed 's/[/]/x/' f",
        # Input of xargs as an argument
        "xargs -I{} sh -c 'ls {}' < f",
        "ls | xargs -I% sh -c 'echo %; gzip %'",
        "ls | xargs -i cp {} /tmp",
        "flock -n /tmp/l ls",
        "flock -c 'ls -l' /tmp/l",
        "taskset -c 0 ls",
        "taskset -c0 ls",
        "taskset 0x1 ls",
    ],
)
def test_ordinary_lines_give_no_alarm(script: str) -> None:
    assert inspect_shell_script(script, env=_ENV, windows=False).gaps == ()


@posix_only
@pytest.mark.parametrize(
    "assignment, keeps",
    [
        ("PYTHONPATH=src:$PYTHONPATH", True),
        ("PYTHONPATH=$PYTHONPATH:$PWD/src", True),
        ('PYTHONPATH="${PYTHONPATH}:/app"', True),
        ('PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"', True),
        ('PYTHONPATH="${PYTHONPATH:+${PYTHONPATH}:}src"', True),
        ('PYTHONPATH="${PYTHONPATH:-}:src"', True),
        ('PYTHONPATH="src:${PYTHONPATH-}"', True),
        ('PYTHONPATH="src:${PYTHONPATH:-$HOME/lib}"', True),
        ("PYTHONPATH+=:src", True),
        ('PYTHONPATH+="${PYTHONPATH:+:}src"', True),
        ("PYTHONPATH=src", False),
        ("PYTHONPATH=", False),
        ("PYTHONPATH=$PYTHONPATH2", False),
        ("PYTHONPATH=src$PYTHONPATH", False),
        ("PYTHONPATH=${PYTHONPATH}src", False),
        ("PYTHONPATH=${PYTHONPATH:+src}", False),
        ("PYTHONPATH=${PYTHONPATH%%:*}", False),
        ("PYTHONPATH+=src", False),
    ],
)
def test_which_values_keep_the_hooks(assignment: str, keeps: bool) -> None:
    for script in (f"{assignment} python x.py", f"export {assignment}; python x.py", f"env {assignment} python x.py"):
        launch = inspect_shell_script(script, env=_ENV, windows=False)
        assert (launch.gaps == ()) is keeps, (script, launch.gaps)


def test_which_values_keep_the_hooks_on_windows() -> None:
    def gaps(script: str) -> tuple[str, ...]:
        return inspect_shell_script(script, env=_ENV, windows=True).gaps

    assert gaps('set "PYTHONPATH=src;%PYTHONPATH%" && python x.py') == ()
    assert gaps('set "pythonpath=%pythonpath%;src" && python x.py') == ()
    assert gaps("set PYTHONPATH=src&& python x.py") == ("shell script (changes hook variables)",)


@posix_only
@pytest.mark.parametrize(
    "script, names",
    [
        ("python a.py; python b.py", ("b.py",)),
        ("nice python a.py", ("a.py",)),
        ("env X=1 python a.py; nice -n 5 python -m pkg", ("a.py", "pkg")),
        # Nobody knows whether these run at all
        ("ls | xargs python a.py", ()),
        ("flock -n /tmp/l python a.py", ()),
        ("python a.py && python b.py", ()),
        ("python a.py || python b.py", ()),
        ("if ls; then python b.py; fi", ()),
        ("exit 0; python b.py", ()),
    ],
)
def test_each_python_that_surely_runs_has_to_report(script: str, names: tuple[str, ...]) -> None:
    env = {**_ENV, "PATH": os.path.dirname(sys.executable) + ":/usr/bin:/bin"}
    assert inspect_shell_script(script, env=env, windows=False, only_bash=True).maybe == names


_NOBODY = 99_999_990  # No system has that many process ids


def _traces(processes: list[tuple[int, int, str]], **starts: Any) -> dict[str, str]:
    reports = [journal.ProcessTrace(pid, ppid, "program", name, at=5.0) for pid, ppid, name in processes]
    return journal.CollectedTraces(processes=reports, **starts).silent_programs()


def test_windows_does_not_tell_names_by_their_case(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(children, "IGNORES_CASE", True)
    with buckettrace.guard(read_only=True):
        env = CHILD_GUARDS.child_env({"Path": "x", "PythonPath": "src", "Buckettrace_Config": "old"})
    assert env is not None and env["Path"] == "x"
    assert sorted(k for k in env if k.upper() in {"PYTHONPATH", "BUCKETTRACE_CONFIG"}) == [
        "BUCKETTRACE_CONFIG", "PYTHONPATH"
    ]  # fmt: skip
    assert env["PYTHONPATH"].endswith(os.pathsep + "src") and env["BUCKETTRACE_CONFIG"] != "old"


def test_each_report_counts_for_one_start() -> None:
    child, named = journal.StartedChild, journal.NamedProgram
    shell = [child(_NOBODY, "python in a shell", "x", program="a.py")]
    # The process ids say nothing about which of the two came first
    for a, b in ((11, 12), (12, 11)):
        both = [(a, _NOBODY, "a.py"), (b, _NOBODY, "b.py")]
        assert _traces(both, expected=shell, named=[named("b.py", "x", shell_pid=_NOBODY)]) == {}
    assert _traces([(11, _NOBODY, "a.py")], expected=shell, named=[named("b.py", "x", shell_pid=_NOBODY)]) == {
        "b.py (did not load the hooks)": "x"
    }
    assert _traces([(11, 1, "a.py")], named=[named("a.py", "x"), named("a.py", "y")]) == {
        "a.py (did not load the hooks)": "y"
    }
    # `python *.py` names a file that nobody knows in advance
    assert _traces([(11, _NOBODY, "z.py")], named=[named("*.py", "x", shell_pid=_NOBODY)]) == {}
    # `os.exec*` keeps the process id
    first, second = child(10, "python", "x", program="a.py"), child(10, "python", "y", program="b.py", since=4.0)
    assert _traces([(10, 1, "a.py"), (10, 1, "b.py")], expected=[first, second]) == {}


def test_a_shell_that_was_ended_did_not_get_to_its_last_command() -> None:
    late = journal.NamedProgram("b.py", "x", shell_pid=_NOBODY, started=100.0, ended=200.0)
    first = journal.StartedChild(_NOBODY, "python in a shell", "x", program="a.py", started=100.0)
    assert _traces([(11, _NOBODY, "a.py")], expected=[first], named=[late]) == {}
    assert _traces([], named=[late]) == {"b.py (did not load the hooks)": "x"}


def test_thousands_of_children_are_matched_quickly() -> None:
    many = range(1000, 7000)
    before = time.monotonic()
    silent = _traces(
        [(pid, 1, "job.py") for pid in many],
        expected=[journal.StartedChild(pid, "python", "x", program="job.py") for pid in many[::2]],
        named=[journal.NamedProgram("job.py", "x") for _ in many[::2]],
    )
    assert silent == {} and time.monotonic() - before < 5


def test_a_process_that_was_ended_while_it_started_left_no_damage(tmp_path: Path) -> None:
    """It gets no further than its first line, so none of the program has run."""
    (tmp_path / "trace-1-aa.jsonl").write_bytes(b"")
    (tmp_path / "trace-2-bb.jsonl").write_bytes(b'{"t":"init","pid":2')
    traces = journal.read_traces(tmp_path)
    assert traces.errors == [] and traces.processes == []
    done = journal.Journal(tmp_path)
    with open(done.path, "ab") as file:
        file.write(b'{"t":"event","ev')
    assert journal.read_traces(tmp_path).errors == [f"{done.path.name}: last line is cut off"]


def test_a_process_of_another_user_can_say_that_it_lost_its_trace(tmp_path: Path) -> None:
    """The mark lies outside the folder, which only its owner may enter, and counts whoever wrote it."""
    traces = tmp_path / "root" / "traces"
    traces.mkdir(parents=True)
    journal.mark_lost(traces)
    assert not (tmp_path / "root" / ".lost").exists()
    assert len(journal.read_traces(traces).errors) == 1


@posix_only
@pytest.mark.parametrize("change", ["os.environ.clear()", "os.environ['PYTHONPATH'] = 'mine'", "pass"])
def test_starting_a_program_leaves_the_environment_as_the_program_made_it(tmp_path: Path, change: str) -> None:
    """Some threads start one at the same time, and the guard repairs the environment for all of them."""
    child = tmp_path / "child.py"
    child.write_text("import sys; sys.exit(0 if 'buckettrace' in sys.modules else 9)", encoding="utf-8")
    code = (
        "import os, subprocess, sys, threading\n"
        "import buckettrace\n"
        "path = os.environ['PATH']\n"
        "with buckettrace.guard(read_only=True) as session:\n"
        f"    {change}\n"
        "    os.environ['PATH'] = path\n"
        "    before = dict(os.environ)\n"
        "    codes = []\n"
        f"    run = lambda: codes.append(os.system(sys.executable + ' {child}'))\n"
        "    threads = [threading.Thread(target=run) for _ in range(4)]\n"
        "    for t in threads: t.start()\n"
        "    for t in threads: t.join()\n"
        "    assert codes == [0] * 4, codes\n"
        "    assert dict(os.environ) == before\n"
        "assert session.report.unseen == [], session.report.unseen\n"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr


@posix_only
def test_a_late_violation_still_lets_other_exit_handlers_run(tmp_path: Path) -> None:
    """The session fails, and tools such as coverage still save their data."""
    with _MockStorageServer() as server:
        (tmp_path / "conftest.py").write_text("", encoding="utf-8")
        (tmp_path / "test_late.py").write_text(
            "import atexit, urllib.request\n"
            "def late():\n"
            f"    request = urllib.request.Request({server.url + '/prod-x/late'!r}, data=b'x', method='PUT')\n"
            "    urllib.request.urlopen(request)\n"
            "def test_ok():\n"
            "    atexit.register(late)\n",
            encoding="utf-8",
        )
        saved = tmp_path / "saved"
        code = (
            "import atexit, runpy, sys\n"
            f"atexit.register(lambda: open({str(saved)!r}, 'w').close())\n"
            "sys.argv[0] = 'pytest'\n"
            "runpy.run_module('pytest', run_name='__main__')\n"
        )
        args = ["-q", "-p", "no:cacheprovider", str(tmp_path), "--buckettrace-deny-write", "s3://prod-*"]
        proc = subprocess.run(
            [sys.executable, "-c", code, *args, "--buckettrace-custom-host", _host(server)],
            capture_output=True, text=True, check=False,
        )  # fmt: skip
    assert proc.returncode == 120, (proc.stdout, proc.stderr)
    assert saved.exists() and server.received == []
    assert "1 more storage call(s) after the last test, status now BLOCKED" in proc.stderr
