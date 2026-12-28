"""Adversarial security & reliability regression tests covering all Round-1 audit findings + Jupyter."""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import types
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

import buckettrace
from buckettrace.analyzer import analyze_events, diff_report_dicts
from buckettrace.demo import build_demo_report
from buckettrace.hooks import TraceRecorder, _depth_get, _nested_hook_guard
from buckettrace.jupyter import (
    BucketTraceNotebookController,
    load_ipython_extension,
    unload_ipython_extension,
)
from buckettrace.models import BucketWriteBlockedError, StorageEvent
from buckettrace.policy import BudgetConfig, PolicyConfig, PolicyEngine, load_policy_toml
from buckettrace.proxy import StorageEndpointProxy, validate_upstream_url
from buckettrace.reports import render_html_report, render_markdown_report
from buckettrace.uri import (
    classify_botocore_operation,
    normalize_pattern,
    parse_http_storage_request,
)
from tests.test_hooks_and_proxy import _MockStorageServer


# --- P0-1: asyncio ContextVar isolation ---
def test_p0_1_asyncio_concurrent_tasks_do_not_bypass_hook_guard() -> None:
    async def run() -> tuple[int, int]:
        seen_by_sibling: list[int] = []

        async def slow_read() -> None:
            with _nested_hook_guard():
                assert _depth_get() == 1
                await asyncio.sleep(0.05)

        async def concurrent_write() -> None:
            await asyncio.sleep(0.01)
            seen_by_sibling.append(_depth_get())

        await asyncio.gather(slow_read(), concurrent_write())
        return (_depth_get(), seen_by_sibling[0])

    after_depth, sibling_depth = asyncio.run(run())
    assert after_depth == 0
    assert sibling_depth == 0


# --- P0-2: httpx.AsyncClient.send patched ---
def test_p0_2_httpx_async_client_write_blocked() -> None:
    # Build a synthetic httpx module if httpx isn't installed in test venv
    class _FakeReq:
        def __init__(self, method: str, url: str, content: bytes = b"") -> None:
            self.method = method
            self.url = url
            self.headers: dict[str, str] = {}
            self._content = content

    class _FakeResp:
        status_code = 200
        headers: dict[str, str] = {}

    class _FakeClient:
        def send(self, request: Any, *args: Any, **kwargs: Any) -> Any:
            return _FakeResp()

    class _FakeAsyncClient:
        async def send(self, request: Any, *args: Any, **kwargs: Any) -> Any:
            return _FakeResp()

    fake_mod = types.ModuleType("httpx")
    fake_mod.Client = _FakeClient  # type: ignore[attr-defined]
    fake_mod.AsyncClient = _FakeAsyncClient  # type: ignore[attr-defined]

    prev = sys.modules.get("httpx")
    sys.modules["httpx"] = fake_mod
    from buckettrace import hooks as bt_hooks

    bt_hooks._PATCHED_TARGETS.discard("httpx")
    try:
        async def run() -> None:
            with buckettrace.guard(read_only=True, raise_on_budget=False):
                client = fake_mod.AsyncClient()  # type: ignore[attr-defined]
                with pytest.raises(BucketWriteBlockedError):
                    await client.send(
                        _FakeReq("PUT", "https://prod-lake.s3.amazonaws.com/pwn.parquet", b"pwn")
                    )

        asyncio.run(run())
    finally:
        bt_hooks._PATCHED_TARGETS.discard("httpx")
        if prev is not None:
            sys.modules["httpx"] = prev
        else:
            sys.modules.pop("httpx", None)


# --- P0-3: Path-style bucket traversal & URL-encoded bucket bypasses ---
def test_p0_3_path_style_traversal_and_url_encoded_bucket_blocked() -> None:
    policy = PolicyConfig(deny_write=["s3://prod-*"], allow_write=["s3://scratch-dev/*"])
    engine = PolicyEngine(policy)

    # 1. scratch-dev/../prod-warehouse/secret.parquet
    p1 = parse_http_storage_request(
        "PUT", "https://s3.us-east-1.amazonaws.com/scratch-dev/../prod-warehouse/secret.parquet"
    )
    assert p1 is not None
    assert p1.uri == "s3://prod-warehouse/secret.parquet"
    assert engine.evaluate_write(p1.uri, p1.is_mutating, target_uris=p1.effective_targets()).allowed is False

    # 2. ./prod-warehouse/secret.parquet
    p2 = parse_http_storage_request(
        "PUT", "https://s3.us-east-1.amazonaws.com/./prod-warehouse/secret.parquet"
    )
    assert p2 is not None
    assert p2.uri == "s3://prod-warehouse/secret.parquet"
    assert engine.evaluate_write(p2.uri, p2.is_mutating, target_uris=p2.effective_targets()).allowed is False

    # 3. %70rod-warehouse/secret.parquet
    p3 = parse_http_storage_request(
        "PUT", "https://s3.us-east-1.amazonaws.com/%70rod-warehouse/secret.parquet"
    )
    assert p3 is not None
    assert p3.uri == "s3://prod-warehouse/secret.parquet"
    assert engine.evaluate_write(p3.uri, p3.is_mutating, target_uris=p3.effective_targets()).allowed is False


# --- P0-4: Glob `*` must NEVER cross `/` bucket boundary ---
def test_p0_4_glob_star_never_crosses_bucket_boundary() -> None:
    engine = PolicyEngine(PolicyConfig(allow_write=["s3://*-dev/*", "gs://team-*-scratch/*"]))
    assert engine.evaluate_write("s3://analytics-dev/out.parquet", True).allowed is True
    # MUST NOT allow prod-payments/sub-dev/...!
    assert engine.evaluate_write("s3://prod-payments/sub-dev/pwn.parquet", True).allowed is False
    assert engine.evaluate_write("gs://team-prod/dir-scratch/pwn.parquet", True).allowed is False

    with pytest.raises(ValueError, match="Empty bucket"):
        normalize_pattern("gs://")
    with pytest.raises(ValueError, match="Empty bucket"):
        normalize_pattern("s3:///key")


# --- P0-5: Multi-key DeleteObjects + HTTP ?delete XML + GCS multipart/resumable body ---
def test_p0_5_multikey_delete_and_gcs_multipart_body_enforced() -> None:
    engine = PolicyEngine(PolicyConfig(deny_write=["s3://lake/prod/*", "gs://lake/prod/*"]))

    # botocore DeleteObjects where 2nd key hits prod!
    p_boto = classify_botocore_operation(
        "DeleteObjects",
        {
            "Bucket": "lake",
            "Delete": {"Objects": [{"Key": "scratch/ok.parquet"}, {"Key": "prod/CRITICAL.parquet"}]},
        },
    )
    assert "s3://lake/prod/CRITICAL.parquet" in p_boto.effective_targets()
    assert (
        engine.evaluate_write(
            p_boto.uri, p_boto.is_mutating, target_uris=p_boto.effective_targets()
        ).allowed
        is False
    )

    # HTTP S3 POST ?delete XML body
    xml_body = b"<Delete><Object><Key>scratch/ok</Key></Object><Object><Key>prod/secret</Key></Object></Delete>"
    p_xml = parse_http_storage_request("POST", "https://lake.s3.amazonaws.com/?delete", body=xml_body)
    assert p_xml is not None
    assert (
        engine.evaluate_write(
            p_xml.uri, p_xml.is_mutating, target_uris=p_xml.effective_targets(), key_unknown=p_xml.key_unknown
        ).allowed
        is False
    )

    # HTTP S3 POST ?delete with unreadable body -> fails closed against prefix deny!
    p_unknown = parse_http_storage_request("POST", "https://lake.s3.amazonaws.com/?delete", body=None)
    assert p_unknown is not None and p_unknown.key_unknown is True
    assert (
        engine.evaluate_write(
            p_unknown.uri, p_unknown.is_mutating, key_unknown=p_unknown.key_unknown
        ).allowed
        is False
    )

    # GCS multipart upload with JSON metadata body containing "name": "prod/secret.parquet"
    mp_body = b'--bnd\r\nContent-Type: application/json\r\n\r\n{"name": "prod/secret.parquet"}\r\n--bnd--\r\n'
    p_gcs = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/upload/storage/v1/b/lake/o?uploadType=multipart",
        headers={"Content-Type": "multipart/related; boundary=bnd"},
        body=mp_body,
    )
    assert p_gcs is not None
    assert p_gcs.uri == "gs://lake/prod/secret.parquet"
    assert engine.evaluate_write(p_gcs.uri, p_gcs.is_mutating).allowed is False


# --- P0-6: GCS batch, bucket IAM/ACL, double-slash, trailing-dot FQDN, FIPS/Express/mTLS ---
def test_p0_6_gcs_batch_subresources_trailing_dot_and_official_endpoints() -> None:
    ro = PolicyEngine(PolicyConfig(read_only=True))
    deny = PolicyEngine(PolicyConfig(deny_write=["gs://prod-*", "s3://prod-*"]))

    # GCS Batch API
    batch_body = b"DELETE /storage/v1/b/prod-warehouse/o/users.parquet HTTP/1.1\r\n\r\n"
    p_batch = parse_http_storage_request(
        "POST", "https://storage.googleapis.com/batch/storage/v1", body=batch_body
    )
    assert p_batch is not None and p_batch.is_mutating is True
    assert ro.evaluate_write(p_batch.uri, p_batch.is_mutating, target_uris=p_batch.effective_targets()).allowed is False
    assert deny.evaluate_write(p_batch.uri, p_batch.is_mutating, target_uris=p_batch.effective_targets()).allowed is False

    # GCS bucket /iam mutation
    p_iam = parse_http_storage_request(
        "PUT", "https://storage.googleapis.com/storage/v1/b/prod-warehouse/iam"
    )
    assert p_iam is not None and p_iam.is_mutating is True
    assert deny.evaluate_write(p_iam.uri, p_iam.is_mutating).allowed is False

    # GCS double-slash path
    p_ds = parse_http_storage_request(
        "POST", "https://storage.googleapis.com//upload/storage/v1/b/prod-warehouse/o?uploadType=media&name=x"
    )
    assert p_ds is not None and p_ds.uri == "gs://prod-warehouse/x"
    assert deny.evaluate_write(p_ds.uri, p_ds.is_mutating).allowed is False

    # Trailing-dot FQDNs + S3 FIPS + GCS mTLS + GCS regional
    for url in (
        "https://prod-warehouse.s3.amazonaws.com./secret.parquet",
        "https://storage.googleapis.com./upload/storage/v1/b/prod-warehouse/o?name=secret",
        "https://prod-warehouse.s3-fips.us-east-1.amazonaws.com/secret.parquet",
        "https://storage.mtls.googleapis.com/upload/storage/v1/b/prod-warehouse/o?name=secret",
        "https://storage.us-central1.rep.googleapis.com/upload/storage/v1/b/prod-warehouse/o?name=secret",
    ):
        p = parse_http_storage_request("PUT", url)
        assert p is not None, f"Failed to parse {url}"
        assert deny.evaluate_write(p.uri, p.is_mutating).allowed is False, f"Failed to deny {url}"


# --- P0-7: http.client.putrequest(), Host spoofing, uppercase scheme ---
def test_p0_7_putrequest_host_spoof_and_uppercase_scheme_blocked() -> None:
    with _MockStorageServer() as srv:
        with buckettrace.guard(
            deny_write=["s3://prod-*"],
            custom_hosts=[f"127.0.0.1:{srv.port}"],
            raise_on_budget=False,
        ):
            # 1. Direct putrequest() + endheaders() MUST be blocked before wire
            conn = http.client.HTTPConnection("127.0.0.1", srv.port)
            conn.putrequest("PUT", "/prod-lake/pwn.parquet")
            conn.putheader("Content-Length", "3")
            with pytest.raises(BucketWriteBlockedError):
                conn.endheaders(b"pwn")
            conn.close()

            # 2. Host header spoofing against direct IP
            conn2 = http.client.HTTPConnection("127.0.0.1", srv.port)
            with pytest.raises(BucketWriteBlockedError):
                conn2.request(
                    "PUT",
                    "/secret.parquet",
                    body=b"pwn",
                    headers={"Host": "prod-lake.s3.us-east-1.amazonaws.com"},
                )
            conn2.close()

            # 3. Uppercase HTTP:// scheme
            conn3 = http.client.HTTPConnection("127.0.0.1", srv.port)
            with pytest.raises(BucketWriteBlockedError):
                conn3.request("PUT", f"HTTP://127.0.0.1:{srv.port}/prod-lake/secret.parquet", body=b"x")
            conn3.close()

        assert srv.received == []


# --- P0-8: Nested guard() cannot disable outer read_only / deny_write ---
def test_p0_8_nested_guard_preserves_outer_policy() -> None:
    with _MockStorageServer() as srv:
        with buckettrace.guard(
            read_only=True,
            custom_hosts=[f"127.0.0.1:{srv.port}"],
            raise_on_budget=False,
        ) as outer:
            with buckettrace.guard(
                max_head=50,
                custom_hosts=[f"127.0.0.1:{srv.port}"],
                raise_on_budget=False,
            ) as inner:
                req = urllib.request.Request(
                    f"{srv.url}/scratch/should-block.parquet", data=b"x", method="PUT"
                )
                with pytest.raises(BucketWriteBlockedError):
                    urllib.request.urlopen(req)
        assert srv.received == []
        assert outer.report.blocked_calls == 1
        assert inner.report.blocked_calls == 1


# --- P0-9: Proxy @-userinfo, chunked body, SSRF IPv6/decimal/octal/DNS ---
def test_p0_9_proxy_ssrf_userinfo_and_chunked_framing() -> None:
    for bad_upstream in (
        "http://[fd00:ec2::254]/",
        "http://2852039166/",
        "http://0xa9fea9fe/",
        "http://0251.0376.0251.0376/",
        "http://169.254.43518/",
        "http://metadata.google.internal./",
        "http://metadata.goog/",
        "http://instance-data/",
        "http://100.100.100.200/",
        "http://0.0.0.0:9000",
        "http://[::]:9000",
    ):
        with pytest.raises(ValueError):
            validate_upstream_url(bad_upstream)

    with _MockStorageServer() as upstream:
        rec = TraceRecorder(PolicyConfig(deny_write=["s3://prod-*"]), command=["test"])
        proxy = StorageEndpointProxy(upstream.url, rec)
        proxy.start()
        try:
            # 1. Raw socket `@evil.com` userinfo path MUST return 403 and NEVER reach upstream
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                s.sendall(
                    b"PUT @evil.com/prod-warehouse/pwn.parquet HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\nContent-Length: 3\r\n\r\npwn"
                )
                resp = s.recv(4096)
                assert b"403" in resp

            # 2. Chunked Transfer-Encoding allowed scratch write forwards full body (not empty!)
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                s.sendall(
                    b"PUT /scratch-dev/chunked.bin HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n"
                    b"5\r\nhello\r\n0\r\n\r\n"
                )
                resp = s.recv(4096)
                assert b"200" in resp
        finally:
            proxy.stop()

        assert not any("prod-warehouse" in p for _, p, _ in upstream.received)
        chunked_hits = [r for r in upstream.received if r[1] == "/scratch-dev/chunked.bin"]
        assert chunked_hits == [("PUT", "/scratch-dev/chunked.bin", 5)]


# --- P0-10: NaN/Inf budgets, sitecustomize fail-closed, verify-receipt strict bool ---
def test_p0_10_nan_budgets_and_strict_verify_receipt(tmp_path: Path) -> None:
    nan_toml = tmp_path / "nan.toml"
    nan_toml.write_text("schema_version = 1\n[budgets]\nmax_cost_usd = nan\n", encoding="utf-8")
    with pytest.raises(ValueError, match="finite"):
        load_policy_toml(nan_toml)

    with pytest.raises(ValueError, match="finite"):
        BudgetConfig(max_amplification=float("inf"))

    # Forged receipt with string "false" for verified_zero_protected_writes MUST fail!
    bad_body = {
        "schema_version": 1,
        "generated_at": "2026-12-27T00:00:00Z",
        "command": ["x"],
        "mode": "audit",
        "read_only": False,
        "deny_write": [],
        "allow_write": [],
        "instrumented": True,
        "unmonitored_native_modules": [],
        "total_calls": 1,
        "mutating_calls_allowed": 0,
        "mutating_calls_blocked": 0,
        "mutating_calls_would_block": 0,
        "bytes_written_allowed": 0,
        "bytes_prevented": 0,
        "protected_write_calls_succeeded": 0,
        "verified_zero_protected_writes": "false",
    }
    sha = hashlib.sha256(
        json.dumps(bad_body, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    bad_receipt = tmp_path / "forged.json"
    bad_receipt.write_text(json.dumps({**bad_body, "sha256": sha}), encoding="utf-8")
    ver = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(bad_receipt)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver.returncode == 2
    assert "FAILED" in ver.stderr

    # sitecustomize.py fails closed (exit 2) when BUCKETTRACE_CONFIG points to corrupt file
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not-valid-json", encoding="utf-8")
    env = os.environ.copy()
    bootstrap_dir = str((Path(buckettrace.__file__).resolve().parent / "_bootstrap").resolve())
    env["PYTHONPATH"] = bootstrap_dir
    env["BUCKETTRACE_CONFIG"] = str(corrupt)
    env["BUCKETTRACE_TRACE_DIR"] = str(tmp_path)
    child = subprocess.run(
        [sys.executable, "-c", "print('SHOULD_NOT_RUN')"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert child.returncode == 2
    assert "SHOULD_NOT_RUN" not in child.stdout


# --- P1-1: Zero double-counting when --proxy-upstream wraps a Python script ---
def test_p1_1_proxy_plus_python_no_double_counting(tmp_path: Path) -> None:
    with _MockStorageServer() as upstream:
        script = tmp_path / "fetch.py"
        script.write_text(
            """
import os, urllib.request
url = os.environ["AWS_ENDPOINT_URL"] + "/scratch-dev/data.parquet"
with urllib.request.urlopen(url) as r:
    assert r.status == 200
""",
            encoding="utf-8",
        )
        json_out = tmp_path / "trace.json"
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "buckettrace.cli",
                "run",
                "--proxy-upstream",
                upstream.url,
                "--custom-host",
                "127.0.0.1",
                "--json-out",
                str(json_out),
                "--",
                sys.executable,
                str(script),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0
        data = json.loads(json_out.read_text(encoding="utf-8"))
        # Exactly 1 GET recorded — NOT 2!
        assert data["summary"]["get_calls"] == 1
        assert data["summary"]["total_calls"] == 1


# --- P1-4, P1-5, P1-8, P2-3: Completed HTTP MPU not orphan, HTML Budget Violations, MD escaping ---
def test_p1_4_5_8_and_p2_3_mpu_completion_budget_html_and_md_escaping() -> None:
    events = [
        StorageEvent(
            timestamp="2026-12-27T09:00:01Z",
            provider="s3",
            operation="MPU_INIT",
            raw_operation="CreateMultipartUpload",
            uri="s3://scratch/big.parquet",
            bucket="scratch",
            key="big.parquet",
            prefix="s3://scratch/",
            is_mutating=True,
            status_code=200,
            upload_id="",  # HTTP init without XML UploadId extraction
        ),
        StorageEvent(
            timestamp="2026-12-27T09:00:02Z",
            provider="s3",
            operation="MPU_COMPLETE",
            raw_operation="CompleteMultipartUpload",
            uri="s3://scratch/big.parquet",
            bucket="scratch",
            key="big.parquet",
            prefix="s3://scratch/",
            is_mutating=True,
            status_code=200,
            upload_id="real-uid-123",
        ),
    ]
    rep = analyze_events(
        events,
        policy=PolicyConfig(budgets=BudgetConfig(max_total=1)),
        command=["python", "up.py"],
        duration_seconds=1.0,
        child_exit_code=0,
        tool_version="0.1.0",
    )
    # Completed HTTP MPU must NOT trigger ORPHANED_MULTIPART_UPLOAD
    assert "ORPHANED_MULTIPART_UPLOAD" not in {a.code for a in rep.anti_patterns}
    # Budget violation rendered in HTML!
    html_doc = render_html_report(rep)
    assert "sec-budgets" in html_doc
    assert "Total calls (2) exceeded max_total (1)" in html_doc

    # Pipe character in URI must be escaped in Markdown table
    pipe_ev = StorageEvent(
        timestamp="2026-12-27T09:00:03Z",
        provider="s3",
        operation="PUT",
        raw_operation="PutObject",
        uri="s3://prod/a|b.parquet",
        bucket="prod",
        key="a|b.parquet",
        prefix="s3://prod/",
        is_mutating=True,
        blocked=True,
        block_rule="--deny-write s3://prod/*",
        bytes_prevented=10,
    )
    rep2 = analyze_events(
        [pipe_ev],
        policy=PolicyConfig(deny_write=["s3://prod/*"]),
        command=["python"],
        duration_seconds=0.1,
        child_exit_code=1,
        tool_version="0.1.0",
    )
    md = render_markdown_report(rep2)
    assert "`s3://prod/a\\|b.parquet`" in md
    assert "````json" in md


# --- P1-5: diff_report_dicts catches 0 -> N jump & get_range_calls ---
def test_p1_5_diff_catches_zero_to_n_and_range_reads() -> None:
    base = {"summary": {"total_calls": 10, "list_calls": 0, "head_calls": 0, "get_range_calls": 0}, "cost": {}}
    curr = {"summary": {"total_calls": 20, "list_calls": 5, "head_calls": 0, "get_range_calls": 12}, "cost": {}}
    diff = diff_report_dicts(base, curr, max_pct_increase=200.0)
    assert diff["regressed"] is True
    assert any("LIST calls jumped from 0 to 5" in msg for msg in diff["regressions"])
    assert any(m["metric"] == "get_range_calls" and m["current"] == 12 for m in diff["metrics"])


# --- Jupyter Notebook Magic & _repr_html_() ---
def test_jupyter_extension_magics_and_repr_html() -> None:
    rep = build_demo_report()
    card = rep._repr_html_()
    assert "bucket<span style='color:#af3029;'>trace</span>" in card
    assert "BLOCKED" in card
    assert "ZERO-WRITE VERIFIED" in card

    # Test IPython line + cell magic lifecycle with a lightweight fake InteractiveShell
    class _FakeExecResult:
        error_before_exec = None
        error_in_exec = None

    class _FakeIPython:
        def __init__(self) -> None:
            self.user_ns: dict[str, Any] = {}
            self.magics: dict[tuple[str, str], Any] = {}

        def register_magic_function(self, fn: Any, kind: str, name: str) -> None:
            self.magics[(kind, name)] = fn

        def run_cell(self, cell: str) -> _FakeExecResult:
            res = _FakeExecResult()
            try:
                exec(compile(cell, "<notebook-cell>", "exec"), self.user_ns)  # noqa: S102
            except BaseException as exc:
                res.error_in_exec = exc
            return res

    ip = _FakeIPython()
    load_ipython_extension(ip)
    assert ("line", "buckettrace") in ip.magics
    assert ("cell", "buckettrace") in ip.magics

    with _MockStorageServer() as srv:
        # Line magic start / status / stop (--quiet suppresses return value on stop, saves to user_ns)
        line_fn = ip.magics[("line", "buckettrace")]
        line_fn(f"start --read-only --custom-host 127.0.0.1:{srv.port} --quiet")
        with pytest.raises(BucketWriteBlockedError):
            req = urllib.request.Request(f"{srv.url}/prod/nb.parquet", data=b"x", method="PUT")
            urllib.request.urlopen(req)
        stopped_rep = line_fn("stop")
        assert stopped_rep is None
        saved_rep = ip.user_ns["_buckettrace_last_report"]
        assert saved_rep.blocked_calls == 1

        # Cell magic guards a single cell, saves report into user_ns, and --quiet returns None (no double display)
        cell_fn = ip.magics[("cell", "buckettrace")]
        cell_ret = cell_fn(
            f"--deny-write s3://prod-* --custom-host 127.0.0.1:{srv.port} --var nb_rep --quiet",
            f'import urllib.request\nurllib.request.urlopen("{srv.url}/prod/read.parquet").read()\n',
        )
        assert cell_ret is None
        cell_rep = ip.user_ns["nb_rep"]
        assert cell_rep.get_calls == 1
        assert cell_rep.events[0].caller_file == "<notebook-cell>"

        # Non-quiet cell magic returns TraceReport (rendered once via _repr_html_())
        cell_ret2 = cell_fn(
            f"--deny-write s3://prod-* --custom-host 127.0.0.1:{srv.port} --var nb_rep2",
            f'import urllib.request\nurllib.request.urlopen("{srv.url}/prod/read2.parquet").read()\n',
        )
        assert cell_ret2 is ip.user_ns["nb_rep2"]
        assert cell_ret2.get_calls == 1

    unload_ipython_extension(ip)
    assert isinstance(ip._buckettrace_controller, BucketTraceNotebookController)  # type: ignore[attr-defined]
    assert ip._buckettrace_controller.active_session is None  # type: ignore[attr-defined]


# --- Round-2 Regression Tests (R2-P0-1, R2-P0-2, R2-P1-1..4, R2-P2-2..3) ---
def test_r2_p0_1_gcs_batch_absolute_url_query_and_json_body_blocked() -> None:
    ro = PolicyEngine(PolicyConfig(read_only=True))
    deny = PolicyEngine(PolicyConfig(deny_write=["gs://lake/prod/*", "gs://prod-*"]))

    # 1. Mixed GET + absolute-URL DELETE (or omitting HTTP/1.1) MUST block under --read-only
    batch_abs = (
        b"--bnd\r\nContent-Type: application/http\r\n\r\n"
        b"GET /storage/v1/b/lake/o/ok.parquet HTTP/1.1\r\n\r\n"
        b"--bnd\r\nContent-Type: application/http\r\n\r\n"
        b"DELETE https://storage.googleapis.com/storage/v1/b/prod-warehouse/o/users.parquet\r\n\r\n"
        b"--bnd--\r\n"
    )
    p1 = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/batch/storage/v1",
        headers={"Content-Type": "multipart/mixed; boundary=bnd"},
        body=batch_abs,
    )
    assert p1 is not None and p1.is_mutating is True
    assert ro.evaluate_write(p1.uri, p1.is_mutating, target_uris=p1.effective_targets(), key_unknown=p1.key_unknown).allowed is False
    assert deny.evaluate_write(p1.uri, p1.is_mutating, target_uris=p1.effective_targets(), key_unknown=p1.key_unknown).allowed is False

    # 2. Query ?name=prod/secret.parquet inside batch MUST block under prefix deny
    batch_qs = (
        b"--bnd\r\nContent-Type: application/http\r\n\r\n"
        b"POST /upload/storage/v1/b/lake/o?uploadType=media&name=prod/secret.parquet HTTP/1.1\r\n\r\nhello\r\n"
        b"--bnd--\r\n"
    )
    p2 = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/batch/storage/v1",
        headers={"Content-Type": "multipart/mixed; boundary=bnd"},
        body=batch_qs,
    )
    assert p2 is not None and "gs://lake/prod/secret.parquet" in p2.effective_targets()
    assert deny.evaluate_write(p2.uri, p2.is_mutating, target_uris=p2.effective_targets(), key_unknown=p2.key_unknown).allowed is False

    # 3. JSON body {"name": "prod/secret.parquet"} inside batch MUST block under prefix deny
    batch_json = (
        b"--bnd\r\nContent-Type: application/http\r\n\r\n"
        b'POST /storage/v1/b/lake/o HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{"name": "prod/secret.parquet"}\r\n'
        b"--bnd--\r\n"
    )
    p3 = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/batch/storage/v1",
        headers={"Content-Type": "multipart/mixed; boundary=bnd"},
        body=batch_json,
    )
    assert p3 is not None and "gs://lake/prod/secret.parquet" in p3.effective_targets()
    assert deny.evaluate_write(p3.uri, p3.is_mutating, target_uris=p3.effective_targets(), key_unknown=p3.key_unknown).allowed is False


def test_r2_p0_2_s3_post_object_form_key_and_large_gcs_multipart() -> None:
    deny = PolicyEngine(PolicyConfig(deny_write=["s3://lake/prod/*"]))
    allow = PolicyEngine(PolicyConfig(allow_write=["gs://lake/scratch/*"]))

    # Presigned POST to bucket root with multipart form-data key=prod/secret.parquet
    form_body = (
        b"--b\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\nprod/secret.parquet\r\n"
        b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"f\"\r\n\r\ndata\r\n--b--\r\n"
    )
    p_form = parse_http_storage_request("POST", "https://lake.s3.amazonaws.com/", body=form_body)
    assert p_form is not None and p_form.uri == "s3://lake/prod/secret.parquet"
    assert deny.evaluate_write(p_form.uri, p_form.is_mutating, key_unknown=p_form.key_unknown).allowed is False

    # Unreadable POST to bucket root fails closed against prefix deny
    p_unreadable = parse_http_storage_request("POST", "https://lake.s3.amazonaws.com/", body=None)
    assert p_unreadable is not None and p_unreadable.key_unknown is True
    assert deny.evaluate_write(p_unreadable.uri, p_unreadable.is_mutating, key_unknown=p_unreadable.key_unknown).allowed is False

    # R2-P2-2: > 2 MiB GCS multipart upload to allowed scratch/ resolves exact key (not key_unknown!)
    big_mp = (
        b'--bnd\r\nContent-Type: application/json\r\n\r\n{"name": "scratch/large.parquet"}\r\n'
        b"--bnd\r\nContent-Type: application/octet-stream\r\n\r\n"
        + (b"A" * (3 * 1024 * 1024))
        + b"\r\n--bnd--\r\n"
    )
    p_big = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/upload/storage/v1/b/lake/o?uploadType=multipart",
        headers={"Content-Type": "multipart/related; boundary=bnd"},
        body=big_mp,
    )
    assert p_big is not None
    assert p_big.uri == "gs://lake/scratch/large.parquet"
    assert p_big.key_unknown is False
    assert allow.evaluate_write(p_big.uri, p_big.is_mutating, key_unknown=p_big.key_unknown).allowed is True


def test_r2_p1_1_botocore_plus_proxy_zero_double_counting() -> None:
    with _MockStorageServer() as upstream:
        nonce = "deadbeef12345678"
        proxy_rec = TraceRecorder(PolicyConfig(), command=["test"])
        proxy = StorageEndpointProxy(upstream.url, proxy_rec, trace_nonce=nonce)
        proxy.start()

        class _FakeSvc:
            service_name = "s3"

        class _FakeEp:
            host = proxy.endpoint_url

        class _FakeMeta:
            region_name = "us-east-1"

        class _FakeBaseClient:
            _service_model = _FakeSvc()
            _endpoint = _FakeEp()
            meta = _FakeMeta()

            def _make_api_call(self, operation_name: str, api_params: dict[str, Any]) -> dict[str, Any]:
                with urllib.request.urlopen(
                    f"{proxy.endpoint_url}/{api_params['Bucket']}/{api_params['Key']}"
                ) as resp:
                    body = resp.read()
                    return {"ResponseMetadata": {"HTTPStatusCode": resp.status}, "ContentLength": len(body)}

        fake_mod = types.ModuleType("botocore.client")
        fake_mod.BaseClient = _FakeBaseClient  # type: ignore[attr-defined]
        prev = sys.modules.get("botocore.client")
        sys.modules["botocore.client"] = fake_mod
        from buckettrace import hooks as bt_hooks

        bt_hooks._PATCHED_TARGETS.discard("botocore.client")
        old_proxy_env = os.environ.get("BUCKETTRACE_PROXY_URL")
        old_nonce_env = os.environ.get("BUCKETTRACE_TRACE_NONCE")
        os.environ["BUCKETTRACE_PROXY_URL"] = proxy.endpoint_url
        os.environ["BUCKETTRACE_TRACE_NONCE"] = nonce
        try:
            with buckettrace.guard(raise_on_budget=False) as session:
                client = fake_mod.BaseClient()  # type: ignore[attr-defined]
                client._make_api_call("GetObject", {"Bucket": "scratch-dev", "Key": "a.parquet"})
        finally:
            proxy.stop()
            bt_hooks._PATCHED_TARGETS.discard("botocore.client")
            if prev is not None:
                sys.modules["botocore.client"] = prev
            else:
                sys.modules.pop("botocore.client", None)
            if old_proxy_env is None:
                os.environ.pop("BUCKETTRACE_PROXY_URL", None)
            else:
                os.environ["BUCKETTRACE_PROXY_URL"] = old_proxy_env
            if old_nonce_env is None:
                os.environ.pop("BUCKETTRACE_TRACE_NONCE", None)
            else:
                os.environ["BUCKETTRACE_TRACE_NONCE"] = old_nonce_env

        # botocore recorded 1 event; proxy saw nonce and recorded 0 -> TOTAL = 1!
        assert len(session.recorder.events()) == 1
        assert len(proxy_rec.events()) == 0


def test_r2_p1_3_jupyter_bad_start_preserves_active_read_only_guard() -> None:
    class _StubIP:
        user_ns: dict[str, Any] = {}

        def register_magic_function(self, fn: Any, kind: str, name: str) -> None:
            pass

    ip = _StubIP()
    ctrl = BucketTraceNotebookController(ip)
    ctrl.line_magic("start --read-only --quiet")
    assert ctrl.active_session is not None
    orig_session = ctrl.active_session

    # Typo/bad pattern MUST raise ValueError AND preserve the active read-only session!
    with pytest.raises(ValueError):
        ctrl.line_magic("start --deny-write bad_no_scheme")
    assert ctrl.active_session is orig_session

    ctrl.line_magic("stop")
    assert ctrl.active_session is None


def test_r2_p1_4_trailing_slash_wildcard_pattern_matches_children() -> None:
    engine = PolicyEngine(PolicyConfig(deny_write=["s3://lake/dt=*/"]))
    assert engine.evaluate_write("s3://lake/dt=2026-12/part.parquet", True).allowed is False
    assert engine.evaluate_write("s3://lake/other/part.parquet", True).allowed is True


def test_r2_p2_3_proxy_records_blocked_event_on_malformed_target() -> None:
    with _MockStorageServer() as upstream:
        rec = TraceRecorder(PolicyConfig(deny_write=["s3://prod-*"]), command=["test"])
        proxy = StorageEndpointProxy(upstream.url, rec)
        proxy.start()
        try:
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                s.sendall(b"PUT @evil.com/prod/x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1\r\n\r\na")
                assert b"403" in s.recv(4096)
        finally:
            proxy.stop()
        assert rec.build_report().blocked_calls == 1


# --- Round-4 Real-SDK, Redirect, Compatibility, UI & Packaging Regression Tests ---
def test_r4_p0_1_urllib3_positional_args_and_redirect_blocked() -> None:
    """urllib3.urlopen with >=5 positional args must NOT raise TypeError and must block 307 redirects."""
    received_calls: list[tuple[str, str]] = []

    class _FakeResp:
        def __init__(self, status: int = 200) -> None:
            self.status = status
            self.headers = {"Content-Length": "4"}
            self._body = b"data"

    class _FakePool:
        scheme = "https"
        host = "s3.us-east-1.amazonaws.com"
        port = 443
        headers: dict[str, str] = {}

        def urlopen(
            self,
            method: str,
            url: str,
            body: Any = None,
            headers: Any = None,
            retries: Any = None,
            redirect: bool = True,
        ) -> _FakeResp:
            received_calls.append((method, url))
            if url == "/scratch-dev/redirect-me" and redirect:
                # Simulate urllib3's internal recursive redirect hop inside HTTPConnectionPool.urlopen!
                return self.urlopen(method, "/prod-lake/pwn.parquet", body, headers, retries, False)
            return _FakeResp(200)

    fake_mod = types.ModuleType("urllib3.connectionpool")
    fake_mod.HTTPConnectionPool = _FakePool  # type: ignore[attr-defined]
    prev = sys.modules.get("urllib3.connectionpool")
    sys.modules["urllib3.connectionpool"] = fake_mod
    from buckettrace import hooks as bt_hooks

    bt_hooks._PATCHED_TARGETS.discard("urllib3.connectionpool")
    try:
        with buckettrace.guard(deny_write=["s3://prod-*"], raise_on_budget=False) as session:
            pool = fake_mod.HTTPConnectionPool()  # type: ignore[attr-defined]
            # 6 positional args (body, headers, retries, redirect) must NOT TypeError!
            r_ok = pool.urlopen("GET", "/scratch-dev/ok.parquet", None, {}, False, False)
            assert r_ok.status == 200

            # 307 redirect hop from allowed scratch -> denied prod MUST be blocked before reaching prod!
            with pytest.raises(BucketWriteBlockedError) as exc:
                pool.urlopen("PUT", "/scratch-dev/redirect-me", b"boom", {}, False, True)
            assert "s3://prod-lake/pwn.parquet" in str(exc.value)

        assert ("PUT", "/prod-lake/pwn.parquet") not in received_calls
        assert session.report.blocked_calls == 1
        assert session.report.get_calls == 1
    finally:
        bt_hooks._PATCHED_TARGETS.discard("urllib3.connectionpool")
        if prev is not None:
            sys.modules["urllib3.connectionpool"] = prev
        else:
            sys.modules.pop("urllib3.connectionpool", None)


def test_r4_p0_2_bytes_headers_decoded_and_preserved_uncorrupted() -> None:
    """bytes Host headers must be decoded via latin-1 (never \"b'...'\") and preserved cleanly."""
    with _MockStorageServer() as srv:
        with buckettrace.guard(
            deny_write=["s3://prod-*"],
            custom_hosts=[f"127.0.0.1:{srv.port}"],
            raise_on_budget=False,
        ):
            # 1. bytes Host spoofing in HTTPConnection.request MUST block
            conn = http.client.HTTPConnection("127.0.0.1", srv.port)
            with pytest.raises(BucketWriteBlockedError):
                conn.request(
                    "PUT",
                    "/secret.parquet",
                    body=b"pwn",
                    headers={b"Host": b"prod-lake.s3.us-east-1.amazonaws.com"},  # type: ignore[dict-item]
                )
            conn.close()

            # 2. bytes Host spoofing in putrequest/putheader/endheaders MUST block
            conn2 = http.client.HTTPConnection("127.0.0.1", srv.port)
            conn2.putrequest("PUT", "/secret2.parquet")
            conn2.putheader(b"Host", b"prod-lake.s3.us-east-1.amazonaws.com")  # type: ignore[arg-type]
            with pytest.raises(BucketWriteBlockedError):
                conn2.endheaders(b"pwn")
            conn2.close()

            # 3. Allowed call with bytes header succeeds without raising or mutating bytes
            conn3 = http.client.HTTPConnection("127.0.0.1", srv.port)
            conn3.request(
                "GET",
                "/scratch-dev/ok.parquet",
                headers={b"X-Custom-Sig": b"valid-token"},  # type: ignore[dict-item]
            )
            resp = conn3.getresponse()
            assert resp.status == 200
            resp.read()
            conn3.close()

        assert not any(r[0] == "PUT" for r in srv.received)


def test_r4_p0_3_gcs_download_storage_v1_path_parsed_accurately() -> None:
    """google-cloud-storage 3.x /download/storage/v1/b/<bucket>/o/<obj> must parse real bucket."""
    p = parse_http_storage_request(
        "GET",
        "https://storage.googleapis.com/download/storage/v1/b/cloud-samples-data/o/bigquery%2Fus-states%2Fus-states.csv?alt=media",
    )
    assert p is not None
    assert p.provider == "gcs"
    assert p.bucket == "cloud-samples-data"
    assert p.key == "bigquery/us-states/us-states.csv"
    assert p.uri == "gs://cloud-samples-data/bigquery/us-states/us-states.csv"
    assert p.prefix == "gs://cloud-samples-data/bigquery/us-states/"
    assert p.operation == "GET"

    # Also works on a custom/emulator host
    p_custom = parse_http_storage_request(
        "GET",
        "http://127.0.0.1:4443/download/storage/v1/b/my-bucket/o/dir%2Ffile.parquet?alt=media",
        custom_hosts={"127.0.0.1:4443"},
    )
    assert p_custom is not None
    assert p_custom.provider == "gcs"
    assert p_custom.uri == "gs://my-bucket/dir/file.parquet"


def test_r4_p0_4_httpx_redirect_hop_via_send_single_request_blocked() -> None:
    """httpx._send_single_request hook intercepts every 307/308 redirect hop."""
    hop_urls: list[str] = []

    class _FakeReq:
        def __init__(self, method: str, url: str, content: bytes = b"") -> None:
            self.method = method
            self.url = url
            self.headers: dict[str, str] = {}
            self._content = content

    class _FakeResp:
        def __init__(self, status: int) -> None:
            self.status_code = status
            self.headers: dict[str, str] = {}

    class _FakeClient:
        def _send_single_request(self, request: Any) -> _FakeResp:
            hop_urls.append(str(request.url))
            return _FakeResp(307 if "scratch" in str(request.url) else 200)

        def send(self, request: Any, follow_redirects: bool = False) -> _FakeResp:
            r1 = self._send_single_request(request)
            if r1.status_code == 307 and follow_redirects:
                r2 = _FakeReq(request.method, "https://prod-lake.s3.amazonaws.com/pwn.parquet", request._content)
                return self._send_single_request(r2)
            return r1

    class _FakeAsyncClient:
        async def _send_single_request(self, request: Any) -> _FakeResp:
            hop_urls.append(str(request.url))
            return _FakeResp(307 if "scratch" in str(request.url) else 200)

        async def send(self, request: Any, follow_redirects: bool = False) -> _FakeResp:
            r1 = await self._send_single_request(request)
            if r1.status_code == 307 and follow_redirects:
                r2 = _FakeReq(request.method, "https://prod-lake.s3.amazonaws.com/pwn.parquet", request._content)
                return await self._send_single_request(r2)
            return r1

    fake_mod = types.ModuleType("httpx")
    fake_mod.Client = _FakeClient  # type: ignore[attr-defined]
    fake_mod.AsyncClient = _FakeAsyncClient  # type: ignore[attr-defined]
    prev = sys.modules.get("httpx")
    sys.modules["httpx"] = fake_mod
    from buckettrace import hooks as bt_hooks

    bt_hooks._PATCHED_TARGETS.discard("httpx")
    try:
        with buckettrace.guard(deny_write=["s3://prod-*"], raise_on_budget=False):
            c = fake_mod.Client()  # type: ignore[attr-defined]
            with pytest.raises(BucketWriteBlockedError):
                c.send(_FakeReq("PUT", "https://scratch-dev.s3.amazonaws.com/redir", b"boom"), follow_redirects=True)

            async def run_async() -> None:
                ac = fake_mod.AsyncClient()  # type: ignore[attr-defined]
                with pytest.raises(BucketWriteBlockedError):
                    await ac.send(
                        _FakeReq("PUT", "https://scratch-dev.s3.amazonaws.com/redir", b"boom"),
                        follow_redirects=True,
                    )

            asyncio.run(run_async())

        assert not any("prod-lake" in u for u in hop_urls)
    finally:
        bt_hooks._PATCHED_TARGETS.discard("httpx")
        if prev is not None:
            sys.modules["httpx"] = prev
        else:
            sys.modules.pop("httpx", None)


def test_r4_p1_1_3_4_6_9_and_p2_3_regressions(tmp_path: Path) -> None:
    """Cover pytest auto-enable, CLI -W parsing, Jupyter --var/SyntaxError, pricing precision, and 3-state receipt."""
    from buckettrace.cli import _check_python_isolation_flags
    from buckettrace.pricing import calculate_cost_breakdown
    from buckettrace.reports import render_jupyter_html, render_terminal_summary

    # P1-3: -Wignore::ImportWarning allowed, -W ignore -I blocked, script args ignored
    assert _check_python_isolation_flags(["python", "-Wignore::ImportWarning", "job.py", "-I"]) is False
    assert _check_python_isolation_flags(["python", "-c", "print('-I')"]) is False
    assert _check_python_isolation_flags(["python", "-W", "ignore", "-I", "job.py"]) is True
    assert _check_python_isolation_flags(["python", "-S", "-c", "print('x')"]) is True

    # P1-4: Jupyter --var rejects Python keywords & SyntaxError does not return CLEAN report
    class _ErrResult:
        error_before_exec = SyntaxError("invalid syntax")
        error_in_exec = None

    class _StubIP:
        user_ns: dict[str, Any] = {}

        def register_magic_function(self, fn: Any, kind: str, name: str) -> None:
            pass

        def run_cell(self, cell: str) -> _ErrResult:
            return _ErrResult()

    ctrl = BucketTraceNotebookController(_StubIP())
    with pytest.raises(ValueError, match="non-keyword Python identifier"):
        ctrl.cell_magic("--var class", "x = 1")
    assert ctrl.cell_magic("--read-only", "def broken(") is None

    # P1-9: Single PUT call preserves precision when scaled to 720 runs x 50 workers
    ev = StorageEvent(
        timestamp="2026-12-27T09:00:00Z",
        provider="s3",
        operation="PUT",
        raw_operation="PutObject",
        uri="s3://scratch/one.parquet",
        bucket="scratch",
        key="one.parquet",
        prefix="s3://scratch/",
        is_mutating=True,
        bytes_written=100,
        status_code=200,
    )
    cost = calculate_cost_breakdown([ev], runs_per_month=720, workers=50)
    assert cost.total_run_cost_usd > 0
    assert cost.projected_monthly_cost_usd == pytest.approx(0.18, abs=0.01)

    # P2-3: Unconfigured guard renders NO WRITE GUARD CONFIGURED (never PROTECTED WRITE OCCURRED)
    rep_unguarded = analyze_events(
        [ev],
        policy=PolicyConfig(),
        command=["python", "x.py"],
        duration_seconds=0.1,
        child_exit_code=0,
        tool_version="0.1.0",
    )
    assert "NO WRITE GUARD CONFIGURED" in render_terminal_summary(rep_unguarded)
    assert "NO WRITE GUARD CONFIGURED" in render_markdown_report(rep_unguarded)
    assert "NO WRITE GUARD CONFIGURED" in render_jupyter_html(rep_unguarded)
    assert "NO WRITE GUARD CONFIGURED" in render_html_report(rep_unguarded)

    # P1-1: pytest --buckettrace-read-only auto-enables without requiring --buckettrace
    with _MockStorageServer() as srv:
        tfile = tmp_path / "test_auto_enable.py"
        tfile.write_text(
            f"""
import urllib.request

def test_blocked_write():
    req = urllib.request.Request("{srv.url}/prod/x.parquet", data=b"nope", method="PUT")
    urllib.request.urlopen(req)
""",
            encoding="utf-8",
        )
        cfg = tmp_path / "bt.toml"
        cfg.write_text(
            f'schema_version = 1\n[guard]\ncustom_hosts = ["127.0.0.1:{srv.port}"]\n',
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                str(tfile),
                "--buckettrace-read-only",
                "--buckettrace-config",
                str(cfg),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 1
        assert "BucketWriteBlockedError" in proc.stdout
        assert srv.received == []
