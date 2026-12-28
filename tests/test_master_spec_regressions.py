"""Exhaustive regression tests covering every P0, P1, and P2 item in the v0.1.0 Master Fix Spec."""

from __future__ import annotations

import asyncio
import http.client
import json
import os
import socket
import subprocess
import sys
import types
import urllib.request
from pathlib import Path
from typing import Any

import pytest

import buckettrace
from buckettrace.analyzer import analyze_events, diff_report_dicts
from buckettrace.cli import _check_python_isolation_flags
from buckettrace.hooks import TraceRecorder
from buckettrace.jupyter import BucketTraceNotebookController
from buckettrace.models import BucketWriteBlockedError, StorageEvent
from buckettrace.policy import BudgetConfig, PolicyConfig, PolicyEngine
from buckettrace.pricing import calculate_cost_breakdown, event_egress_cost
from buckettrace.proxy import StorageEndpointProxy, validate_upstream_url
from buckettrace.pytest_plugin import (
    _XdistCollector,
    pytest_sessionfinish,
)
from buckettrace.reports import format_usd, render_html_report, render_terminal_summary
from buckettrace.uri import classify_botocore_operation, parse_http_storage_request
from tests.test_hooks_and_proxy import _MockStorageServer


# --- P0-1: Proxy Host-header shadowing write-guard bypass ---
def test_spec_p0_1_proxy_host_header_shadowing_blocked() -> None:
    with _MockStorageServer() as upstream:
        rec = TraceRecorder(
            PolicyConfig(deny_write=["s3://prod-*"], allow_write=["s3://scratch-dev/*"]),
            command=["proxy-host-test"],
        )
        proxy = StorageEndpointProxy(upstream.url, rec)
        proxy.start()
        try:
            # Spoofed allowed cloud Host header on a path targeting prod-warehouse -> MUST return 403!
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                s.sendall(
                    b"PUT /prod-warehouse/pwn.parquet HTTP/1.1\r\n"
                    b"Host: scratch-dev.s3.amazonaws.com\r\n"
                    b"Content-Length: 4\r\n\r\n"
                    b"pwn!"
                )
                resp = s.recv(4096)
                assert b"403" in resp

            # Duplicate Host headers -> MUST return 403!
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                s.sendall(
                    b"PUT /scratch-dev/ok.parquet HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Host: scratch-dev.s3.amazonaws.com\r\n"
                    b"Content-Length: 2\r\n\r\n"
                    b"ok"
                )
                resp2 = s.recv(4096)
                assert b"403" in resp2
        finally:
            proxy.stop()

        assert upstream.received == []
        rep = rec.build_report()
        assert rep.blocked_calls == 2
        assert all(e.block_rule == "proxy-foreign-host-header" for e in rep.events)


# --- P0-2: GCS path normalization, moveTo, empty rewriteTo/copyTo dest, custom GCS ---
def test_spec_p0_2_gcs_path_norm_moveto_and_empty_dest_blocked() -> None:
    policy = PolicyConfig(
        deny_write=["gs://prod-lake/*", "gs://lake/prod/*"],
        allow_write=["gs://scratch-dev/*", "gs://lake/scratch/*"],
    )
    engine = PolicyEngine(policy)
    custom = {"127.0.0.1:4443"}

    # 1. Direct '..' bucket traversal in GCS JSON route
    p1 = parse_http_storage_request(
        "PUT", "https://storage.googleapis.com/storage/v1/b/scratch-dev/../prod-lake/o/secret"
    )
    assert p1 is not None and p1.uri == "gs://prod-lake/secret"
    assert engine.evaluate_write(p1.uri, p1.is_mutating, target_uris=p1.effective_targets(), key_unknown=p1.key_unknown).allowed is False

    # 2. Same '..' traversal inside /batch/storage/v1
    batch_trav = (
        b"--bnd\r\nContent-Type: application/http\r\n\r\n"
        b"PUT /storage/v1/b/scratch-dev/../prod-lake/o/secret HTTP/1.1\r\n\r\n"
        b"--bnd--\r\n"
    )
    p2 = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/batch/storage/v1",
        headers={"Content-Type": "multipart/mixed; boundary=bnd"},
        body=batch_trav,
    )
    assert p2 is not None
    assert engine.evaluate_write(p2.uri, p2.is_mutating, target_uris=p2.effective_targets(), key_unknown=p2.key_unknown).allowed is False

    # 3. Percent-encoded /%73torage on www.googleapis.com
    p3 = parse_http_storage_request(
        "PUT", "https://www.googleapis.com/%73torage/v1/b/prod-lake/o/secret"
    )
    assert p3 is not None and p3.uri == "gs://prod-lake/secret"
    assert engine.evaluate_write(p3.uri, p3.is_mutating, target_uris=p3.effective_targets()).allowed is False

    # 4. Traversed /storage/v1/../batch/storage/v1
    p4 = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/storage/v1/../batch/storage/v1",
        headers={"Content-Type": "multipart/mixed; boundary=bnd"},
        body=batch_trav,
    )
    assert p4 is not None and p4.is_mutating is True
    assert engine.evaluate_write(p4.uri, p4.is_mutating, target_uris=p4.effective_targets(), key_unknown=p4.key_unknown).allowed is False

    # 5 & 6. Custom GCS host with /./storage/ and /%73torage/
    for url in (
        "http://127.0.0.1:4443/./storage/v1/b/prod-lake/o/secret",
        "http://127.0.0.1:4443/%73torage/v1/b/prod-lake/o/secret",
        "https://storage.googleapis.com/./storage/v1/b/prod-lake/o/secret",
    ):
        pc = parse_http_storage_request("PUT", url, custom_hosts=custom)
        assert pc is not None and pc.provider == "gcs" and pc.uri == "gs://prod-lake/secret"
        assert engine.evaluate_write(pc.uri, pc.is_mutating, target_uris=pc.effective_targets()).allowed is False

    # 7. GCS moveTo from scratch -> prod (and prod -> scratch deletes prod source!)
    p7 = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/storage/v1/b/lake/o/scratch%2Fsrc.parquet/moveTo/o/prod%2Fdst.parquet",
    )
    assert p7 is not None
    assert "gs://lake/prod/dst.parquet" in p7.effective_targets()
    assert "gs://lake/scratch/src.parquet" in p7.effective_targets()
    assert engine.evaluate_write(p7.uri, p7.is_mutating, target_uris=p7.effective_targets()).allowed is False

    p7_rev = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/storage/v1/b/lake/o/prod%2Fsrc.parquet/moveTo/o/scratch%2Fdst.parquet",
    )
    assert p7_rev is not None
    assert engine.evaluate_write(p7_rev.uri, p7_rev.is_mutating, target_uris=p7_rev.effective_targets()).allowed is False

    # 8. Empty destination object on rewriteTo / copyTo (direct and in batch)
    p8 = parse_http_storage_request(
        "POST", "https://storage.googleapis.com/storage/v1/b/scratch-dev/o/a/rewriteTo/b/prod-lake/o/"
    )
    assert p8 is not None and p8.bucket == "prod-lake" and p8.key_unknown is True
    assert engine.evaluate_write(p8.uri, p8.is_mutating, target_uris=p8.effective_targets(), key_unknown=p8.key_unknown).allowed is False

    batch_empty_rw = (
        b"--bnd\r\nContent-Type: application/http\r\n\r\n"
        b"POST /storage/v1/b/scratch-dev/o/a/copyTo/b/prod-lake/o/ HTTP/1.1\r\n\r\n"
        b"--bnd--\r\n"
    )
    p8b = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/batch/storage/v1",
        headers={"Content-Type": "multipart/mixed; boundary=bnd"},
        body=batch_empty_rw,
    )
    assert p8b is not None and p8b.key_unknown is True
    assert engine.evaluate_write(p8b.uri, p8b.is_mutating, target_uris=p8b.effective_targets(), key_unknown=p8b.key_unknown).allowed is False


# --- P0-3: botocore & aiobotocore 307 redirect hop & proxy nonce abuse blocked ---
def test_spec_p0_3_botocore_and_aiobotocore_redirect_blocked() -> None:
    from buckettrace import hooks as bt_hooks

    prod_hits: list[str] = []

    class _FakeU3Resp:
        status = 200
        headers: dict[str, str] = {}
        _body = b""

    class _FakePool:
        scheme = "https"
        host = "s3.us-east-1.amazonaws.com"
        port = 443
        headers: dict[str, str] = {}

        def urlopen(self, method: str, url: str, body: Any = None, headers: Any = None, *args: Any, **kwargs: Any) -> Any:
            if "prod-lake" in url:
                prod_hits.append(url)
                return _FakeU3Resp()
            # Simulate 307 redirect to denied prod bucket inside botocore's urllib3 call!
            return self.urlopen(method, "/prod-lake/pwn.parquet", body, headers)

    class _FakeSvc:
        service_name = "s3"

    class _FakeEp:
        host = "https://s3.us-east-1.amazonaws.com"

    class _FakeMeta:
        region_name = "us-east-1"

    class _FakeBaseClient:
        _service_model = _FakeSvc()
        _endpoint = _FakeEp()
        meta = _FakeMeta()

        def _make_api_call(self, operation_name: str, api_params: dict[str, Any]) -> dict[str, Any]:
            pool = fake_u3.HTTPConnectionPool()  # type: ignore[attr-defined]
            pool.urlopen("PUT", f"/{api_params['Bucket']}/{api_params['Key']}", api_params.get("Body"), {})
            return {"ResponseMetadata": {"HTTPStatusCode": 200}}

    fake_u3 = types.ModuleType("urllib3.connectionpool")
    fake_u3.HTTPConnectionPool = _FakePool  # type: ignore[attr-defined]
    fake_boto = types.ModuleType("botocore.client")
    fake_boto.BaseClient = _FakeBaseClient  # type: ignore[attr-defined]

    prev_u3 = sys.modules.get("urllib3.connectionpool")
    prev_boto = sys.modules.get("botocore.client")
    sys.modules["urllib3.connectionpool"] = fake_u3
    sys.modules["botocore.client"] = fake_boto
    bt_hooks._PATCHED_TARGETS.discard("urllib3.connectionpool")
    bt_hooks._PATCHED_TARGETS.discard("botocore.client")
    try:
        with buckettrace.guard(deny_write=["s3://prod-*"], raise_on_budget=False) as session:
            client = fake_boto.BaseClient()  # type: ignore[attr-defined]
            with pytest.raises(BucketWriteBlockedError) as exc:
                client._make_api_call("PutObject", {"Bucket": "scratch-dev", "Key": "start.parquet", "Body": b"x"})
            assert "s3://prod-lake/pwn.parquet" in str(exc.value)

        assert prod_hits == []
        # P2-4: Hop 1 was aborted by blocked Hop 2 -> put_calls == 0, blocked_calls == 1!
        assert session.report.put_calls == 0
        assert session.report.blocked_calls == 1
    finally:
        bt_hooks._PATCHED_TARGETS.discard("urllib3.connectionpool")
        bt_hooks._PATCHED_TARGETS.discard("botocore.client")
        if prev_u3 is not None:
            sys.modules["urllib3.connectionpool"] = prev_u3
        else:
            sys.modules.pop("urllib3.connectionpool", None)
        if prev_boto is not None:
            sys.modules["botocore.client"] = prev_boto
        else:
            sys.modules.pop("botocore.client", None)

    # Also verify botocore redirect through StorageEndpointProxy CANNOT abuse X-Buckettrace-Traced nonce!
    with _MockStorageServer() as upstream:
        nonce = "cafebabe99887766"
        proxy_rec = TraceRecorder(PolicyConfig(deny_write=["s3://prod-*"]), command=["proxy-nonce-test"])
        proxy = StorageEndpointProxy(upstream.url, proxy_rec, trace_nonce=nonce)
        proxy.start()

        class _ProxyRedirClient:
            _service_model = _FakeSvc()
            _endpoint = types.SimpleNamespace(host=proxy.endpoint_url)
            meta = _FakeMeta()

            def _make_api_call(self, operation_name: str, api_params: dict[str, Any]) -> dict[str, Any]:
                # Simulate inner http.client redirect to prod-lake through the proxy!
                req = urllib.request.Request(
                    f"{proxy.endpoint_url}/prod-lake/pwn-via-proxy.parquet",
                    data=b"pwn",
                    method="PUT",
                )
                with urllib.request.urlopen(req):
                    pass
                return {"ResponseMetadata": {"HTTPStatusCode": 200}}

        fake_boto2 = types.ModuleType("botocore.client")
        fake_boto2.BaseClient = _ProxyRedirClient  # type: ignore[attr-defined]
        prev_b2 = sys.modules.get("botocore.client")
        sys.modules["botocore.client"] = fake_boto2
        bt_hooks._PATCHED_TARGETS.discard("botocore.client")
        old_pu = os.environ.get("BUCKETTRACE_PROXY_URL")
        old_tn = os.environ.get("BUCKETTRACE_TRACE_NONCE")
        os.environ["BUCKETTRACE_PROXY_URL"] = proxy.endpoint_url
        os.environ["BUCKETTRACE_TRACE_NONCE"] = nonce
        try:
            with buckettrace.guard(deny_write=["s3://prod-*"], raise_on_budget=False) as psess:
                c2 = fake_boto2.BaseClient()  # type: ignore[attr-defined]
                with pytest.raises(BucketWriteBlockedError):
                    c2._make_api_call("PutObject", {"Bucket": "scratch-dev", "Key": "start.parquet", "Body": b"pwn"})
            assert upstream.received == []
            assert psess.report.blocked_calls == 1
        finally:
            proxy.stop()
            bt_hooks._PATCHED_TARGETS.discard("botocore.client")
            if prev_b2 is not None:
                sys.modules["botocore.client"] = prev_b2
            else:
                sys.modules.pop("botocore.client", None)
            if old_pu is None:
                os.environ.pop("BUCKETTRACE_PROXY_URL", None)
            else:
                os.environ["BUCKETTRACE_PROXY_URL"] = old_pu
            if old_tn is None:
                os.environ.pop("BUCKETTRACE_TRACE_NONCE", None)
            else:
                os.environ["BUCKETTRACE_TRACE_NONCE"] = old_tn

    # Also verify aiobotocore -> aiohttp.ClientRequest.send redirect hop blocked!
    aio_prod_hits: list[str] = []

    class _FakeAioReq:
        def __init__(self, method: str, url: str) -> None:
            self.method = method
            self.url = url
            self.headers: dict[str, str] = {"X-Buckettrace-Traced": "forged-nonce"}
            self.body = b"x"

        async def send(self, conn: Any) -> Any:
            aio_prod_hits.append(self.url)
            return types.SimpleNamespace(status=200, headers={})

    class _FakeAioBotoClient:
        _service_model = _FakeSvc()
        _endpoint = _FakeEp()
        meta = _FakeMeta()

        async def _make_api_call(self, operation_name: str, api_params: dict[str, Any]) -> dict[str, Any]:
            req = fake_reqrep.ClientRequest("PUT", "https://prod-lake.s3.us-east-1.amazonaws.com/pwn.parquet")  # type: ignore[attr-defined]
            await req.send(None)
            return {"ResponseMetadata": {"HTTPStatusCode": 200}}

    fake_reqrep = types.ModuleType("aiohttp.client_reqrep")
    fake_reqrep.ClientRequest = _FakeAioReq  # type: ignore[attr-defined]
    fake_aioboto = types.ModuleType("aiobotocore.client")
    fake_aioboto.AioBaseClient = _FakeAioBotoClient  # type: ignore[attr-defined]

    prev_reqrep = sys.modules.get("aiohttp.client_reqrep")
    prev_aioboto = sys.modules.get("aiobotocore.client")
    sys.modules["aiohttp.client_reqrep"] = fake_reqrep
    sys.modules["aiobotocore.client"] = fake_aioboto
    bt_hooks._PATCHED_TARGETS.discard("aiohttp.client_reqrep")
    bt_hooks._PATCHED_TARGETS.discard("aiobotocore.client")
    try:
        async def run_aio() -> Any:
            with buckettrace.guard(deny_write=["s3://prod-*"], raise_on_budget=False) as sess:
                ac = fake_aioboto.AioBaseClient()  # type: ignore[attr-defined]
                with pytest.raises(BucketWriteBlockedError):
                    await ac._make_api_call("PutObject", {"Bucket": "scratch-dev", "Key": "ok.parquet", "Body": b"x"})
                return sess.report

        rep_aio = asyncio.run(run_aio())
        assert aio_prod_hits == []
        assert rep_aio.put_calls == 0
        assert rep_aio.blocked_calls == 1
    finally:
        bt_hooks._PATCHED_TARGETS.discard("aiohttp.client_reqrep")
        bt_hooks._PATCHED_TARGETS.discard("aiobotocore.client")
        if prev_reqrep is not None:
            sys.modules["aiohttp.client_reqrep"] = prev_reqrep
        else:
            sys.modules.pop("aiohttp.client_reqrep", None)
        if prev_aioboto is not None:
            sys.modules["aiobotocore.client"] = prev_aioboto
        else:
            sys.modules.pop("aiobotocore.client", None)


# --- P0-4: AWS S3 endpoint families (MRAP, FIPS AP/Control, Object Lambda, Outposts, EU, ISO) ---
@pytest.mark.parametrize(
    "url",
    [
        "https://myalias.mrap.accesspoint.s3-global.amazonaws.com/prod/file.parquet",
        "https://prod-ap-123456789012.s3-accesspoint-fips.us-east-1.amazonaws.com/file.parquet",
        "https://123456789012.s3-control-fips.us-east-1.amazonaws.com/v20180820/bucket/prod-bkt",
        "https://prod-ol-123456789012.s3-object-lambda.us-west-2.amazonaws.com/file.parquet",
        "https://prod-ap-123456789012.op-01234567890123456789012345678901234567890123456789.s3-outposts.us-east-1.amazonaws.com/file.parquet",
        "https://prod-eu.s3.eusc-de-east-1.amazonaws.eu/file.parquet",
        "https://prod-iso.s3.us-iso-east-1.c2s.ic.gov/file.parquet",
        "https://prod-isob.s3.us-isob-east-1.sc2s.sgov.gov/file.parquet",
    ],
)
def test_spec_p0_4_aws_s3_endpoint_families_classified_and_blocked(url: str) -> None:
    p = parse_http_storage_request("PUT", url)
    assert p is not None, f"Failed to classify S3 endpoint: {url}"
    assert p.provider == "s3"
    assert p.is_mutating is True
    ro = PolicyEngine(PolicyConfig(read_only=True))
    assert ro.evaluate_write(p.uri, p.is_mutating, target_uris=p.effective_targets(), key_unknown=p.key_unknown).allowed is False

    boto_eu = classify_botocore_operation(
        "PutObject",
        {"Bucket": "prod-eu", "Key": "a.parquet"},
        endpoint_url="https://s3.eusc-de-east-1.amazonaws.eu",
        region="eusc-de-east-1",
    )
    assert boto_eu.provider == "s3"


# --- P0-5: Strict Zero-Write Receipt & Instrumentation Proof ---
def test_spec_p0_5_strict_receipts_unguarded_audit_uninstrumented_and_os_exit(tmp_path: Path) -> None:
    get_ev = StorageEvent(
        timestamp="2026-12-28T00:00:00Z",
        provider="s3",
        operation="GET",
        raw_operation="GetObject",
        uri="s3://lake/a.parquet",
        bucket="lake",
        key="a.parquet",
        prefix="s3://lake/",
        is_mutating=False,
        status_code=200,
    )
    # 1. Unguarded PolicyConfig() -> verified_zero_protected_writes MUST be False!
    rep_unguarded = analyze_events(
        [get_ev],
        policy=PolicyConfig(),
        command=["python", "job.py"],
        duration_seconds=0.1,
        child_exit_code=0,
        tool_version="0.1.0",
    )
    assert rep_unguarded.receipt.verified_zero_protected_writes is False
    html_u = render_html_report(rep_unguarded)
    assert "NO WRITE GUARD CONFIGURED" in html_u
    assert "NO WRITE GUARD CONFIGURED" in render_terminal_summary(rep_unguarded)

    # 2. Audit mode with 0 events -> verified MUST be False & verify-receipt exits 2!
    rep_audit = analyze_events(
        [],
        policy=PolicyConfig(mode="audit", read_only=True),
        command=["python", "job.py"],
        duration_seconds=0.1,
        child_exit_code=0,
        tool_version="0.1.0",
    )
    assert rep_audit.receipt.verified_zero_protected_writes is False
    audit_r = tmp_path / "audit-receipt.json"
    audit_r.write_text(json.dumps(rep_audit.receipt.to_dict()), encoding="utf-8")
    ver_audit = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(audit_r)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver_audit.returncode == 2

    # 3. Non-Python binary without proxy -> instrumented=False, verified=False, verify-receipt exits 2!
    echo_r = tmp_path / "echo-receipt.json"
    echo_exe = "/bin/echo" if Path("/bin/echo").exists() else "echo"
    p_echo = subprocess.run(
        [
            sys.executable,
            "-m",
            "buckettrace.cli",
            "run",
            "--read-only",
            "--receipt-out",
            str(echo_r),
            "--quiet",
            "--",
            echo_exe,
            "hi",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_echo.returncode == 0
    echo_data = json.loads(echo_r.read_text(encoding="utf-8"))
    assert echo_data["instrumented"] is False
    assert echo_data["verified_zero_protected_writes"] is False
    ver_echo = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(echo_r)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver_echo.returncode == 2

    # 4. Child calling os._exit(0) (unflushed init marker) -> fail closed exit 2 & verified=False!
    exit_r = tmp_path / "osexit-receipt.json"
    p_exit = subprocess.run(
        [
            sys.executable,
            "-m",
            "buckettrace.cli",
            "run",
            "--read-only",
            "--receipt-out",
            str(exit_r),
            "--quiet",
            "--",
            sys.executable,
            "-c",
            "import os; os._exit(0)",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_exit.returncode == 2
    exit_data = json.loads(exit_r.read_text(encoding="utf-8"))
    assert exit_data["instrumented"] is False
    assert exit_data["verified_zero_protected_writes"] is False

    # 5. Clean guarded Python process -> instrumented=True, verified=True, verify-receipt exits 0!
    ok_r = tmp_path / "ok-receipt.json"
    p_ok = subprocess.run(
        [
            sys.executable,
            "-m",
            "buckettrace.cli",
            "run",
            "--read-only",
            "--receipt-out",
            str(ok_r),
            "--quiet",
            "--",
            sys.executable,
            "-c",
            "pass",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_ok.returncode == 0
    ok_data = json.loads(ok_r.read_text(encoding="utf-8"))
    assert ok_data["instrumented"] is True
    assert ok_data["verified_zero_protected_writes"] is True
    ver_ok = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(ok_r)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver_ok.returncode == 0


# --- P1-1: Proxy DNS rebinding, fail-closed DNS, missing metadata IP ranges ---
def test_spec_p1_1_proxy_dns_rebinding_and_metadata_ips(monkeypatch: pytest.MonkeyPatch) -> None:
    for bad in (
        "http://168.63.129.16/",
        "http://[64:ff9b::169.254.169.254]/",
        "http://[::169.254.169.254]/",
        "http://0.1.2.3:9000",
        "http://nonexistent-buckettrace-test.invalid:9000",
        "http://127.0.0.1:9000/s3",
    ):
        with pytest.raises(ValueError):
            validate_upstream_url(bad)

    # DNS rebinding TOCTOU test: startup resolves to 127.0.0.1, per-request rebinds to 169.254.169.254
    with _MockStorageServer() as upstream:
        calls = {"n": 0}
        real_getaddrinfo = socket.getaddrinfo

        def fake_getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
            if host == "rebind.test":
                calls["n"] += 1
                ip = "127.0.0.1" if calls["n"] == 1 else "169.254.169.254"
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port)))]
            return real_getaddrinfo(host, port, *args, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
        rec = TraceRecorder(PolicyConfig(), command=["rebind-test"])
        proxy = StorageEndpointProxy(f"http://rebind.test:{upstream.port}", rec)
        proxy.start()
        try:
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                s.sendall(b"GET /scratch/a.parquet HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                resp = s.recv(4096)
                assert b"502" in resp
        finally:
            proxy.stop()
        assert upstream.received == []


# --- P1-2: Proxy HTTP/1.1 framing & trailer limits ---
def test_spec_p1_2_proxy_http11_framing_hardening() -> None:
    with _MockStorageServer() as upstream:
        rec = TraceRecorder(PolicyConfig(), command=["framing-test"])
        proxy = StorageEndpointProxy(upstream.url, rec)
        proxy.start()
        try:
            bad_payloads = [
                # Duplicate TE: identity + TE: chunked + CL
                (
                    b"PUT /scratch/a HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Transfer-Encoding: identity\r\nTransfer-Encoding: chunked\r\n"
                    b"Content-Length: 1_0\r\n\r\n0\r\n\r\n"
                ),
                # Underscore in Content-Length
                b"PUT /scratch/b HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1_0\r\n\r\n0123456789",
                # Plus sign in Content-Length
                b"PUT /scratch/c HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: +5\r\n\r\nhello",
                # >64 chunked trailers
                (
                    b"PUT /scratch/d HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n"
                    b"0\r\n" + (b"X-T: 1\r\n" * 70) + b"\r\n"
                ),
            ]
            for raw in bad_payloads:
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                    s.sendall(raw)
                    resp = s.recv(4096)
                    assert b"400" in resp, f"Expected 400 for {raw[:80]!r}, got {resp!r}"

            # Truncated Content-Length: 100 with only 3 bytes then EOF -> 400!
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                s.sendall(b"PUT /scratch/trunc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\nabc")
                s.shutdown(socket.SHUT_WR)
                resp_t = s.recv(4096)
                assert b"400" in resp_t
        finally:
            proxy.stop()
        assert upstream.received == []


# --- P1-5: S3 PostObject multi-key, urlsplit semicolon preservation, GCS dual ?name=/body ---
def test_spec_p1_5_multikey_postobject_semicolon_and_gcs_dual_name() -> None:
    allow_safe = PolicyEngine(PolicyConfig(allow_write=["s3://scratch-dev/safe/*", "s3://scratch-dev/safe"]))
    # 1. Multi-key PostObject where 2nd key escapes safe/
    multi_form = (
        b'--b\r\nContent-Disposition: form-data; name="key"\r\n\r\nsafe/ok.txt\r\n'
        b'--b\r\nContent-Disposition: form-data; name="key"\r\n\r\nsecret/pwn.txt\r\n--b--\r\n'
    )
    p_form = parse_http_storage_request("POST", "https://scratch-dev.s3.amazonaws.com/", body=multi_form)
    assert p_form is not None
    assert "s3://scratch-dev/secret/pwn.txt" in p_form.effective_targets()
    assert allow_safe.evaluate_write(p_form.uri, p_form.is_mutating, target_uris=p_form.effective_targets()).allowed is False

    # 2. Semicolon in S3 object key must NOT truncate via urlparse params!
    p_semi = parse_http_storage_request("PUT", "https://scratch-dev.s3.amazonaws.com/safe;secret.parquet")
    assert p_semi is not None and p_semi.uri == "s3://scratch-dev/safe;secret.parquet"
    assert allow_safe.evaluate_write(p_semi.uri, p_semi.is_mutating).allowed is False

    # 3. GCS multipart with ?name=safe.txt AND JSON body {"name": "../prod/evil.txt"}
    gcs_body = b'--bnd\r\nContent-Type: application/json\r\n\r\n{"name": "../prod/evil.txt"}\r\n--bnd--\r\n'
    p_gcs = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/upload/storage/v1/b/scratch-dev/o?uploadType=multipart&name=safe.txt",
        headers={"Content-Type": "multipart/related; boundary=bnd"},
        body=gcs_body,
    )
    assert p_gcs is not None
    assert any("prod/evil.txt" in u for u in p_gcs.effective_targets())
    gcs_eng = PolicyEngine(PolicyConfig(allow_write=["gs://scratch-dev/safe.txt"]))
    assert gcs_eng.evaluate_write(p_gcs.uri, p_gcs.is_mutating, target_uris=p_gcs.effective_targets()).allowed is False


# --- P1-6: CLI isolation flag wrapper unwrapping ---
def test_spec_p1_6_cli_isolation_flag_wrappers() -> None:
    for blocked_cmd in (
        ["/usr/bin/env", "python3", "-I", "job.py"],
        ["env", "-i", "python3", "job.py"],
        ["env", "-u", "PYTHONPATH", "python3", "job.py"],
        ["py", "-I", "job.py"],
        ["uv", "run", "python", "-I", "job.py"],
        ["poetry", "run", "python", "-S", "job.py"],
        ["python3", "--check-hash-based-pycs", "always", "-I", "job.py"],
        ["sh", "-c", "python3 -I job.py"],
    ):
        assert _check_python_isolation_flags(blocked_cmd) is True, f"Missed bypass: {blocked_cmd}"

    for allowed_cmd in (
        ["env", "FOO=1", "python3", "job.py"],
        ["python3", "-Wignore", "job.py", "-I"],
        ["uv", "run", "python", "job.py"],
    ):
        assert _check_python_isolation_flags(allowed_cmd) is False, f"False positive: {allowed_cmd}"


# --- P1-7: pytest-xdist aggregation & --buckettrace-allow-blocked-in-tests ---
def test_spec_p1_7_pytest_xdist_and_allow_blocked_in_tests(tmp_path: Path) -> None:
    # 1. Simulate xdist worker -> controller aggregation without clobbering shared JSON file
    shared_json = tmp_path / "xdist-trace.json"

    class _FakeCfg:
        def __init__(self, *, is_worker: bool) -> None:
            self._opts = {
                "--buckettrace-json": str(shared_json),
                "--buckettrace-html": "",
                "--buckettrace-markdown": "",
                "--buckettrace-receipt": "",
                "--buckettrace-allow-blocked-in-tests": False,
                "--buckettrace-fail-on-audit": False,
            }
            if is_worker:
                self.workerinput = {"workerid": "gw0"}
                self.workeroutput: dict[str, Any] = {}

        def getoption(self, name: str, default: Any = None) -> Any:
            return self._opts.get(name, default)

    worker_cfg = _FakeCfg(is_worker=True)
    worker_sess = buckettrace.guard(read_only=True, raise_on_budget=False)
    worker_sess.recorder.record(
        StorageEvent(
            timestamp="2026-12-28T00:00:00Z",
            provider="s3",
            operation="GET",
            raw_operation="GetObject",
            uri="s3://lake/worker-file.parquet",
            bucket="lake",
            key="worker-file.parquet",
            prefix="s3://lake/",
            is_mutating=False,
            status_code=200,
        )
    )
    worker_cfg._buckettrace_session = worker_sess  # type: ignore[attr-defined]
    pytest_sessionfinish(types.SimpleNamespace(config=worker_cfg, exitstatus=0), 0)
    # Worker MUST NOT write shared JSON file directly; events shipped via workeroutput!
    assert not shared_json.exists()
    assert len(worker_cfg.workeroutput["buckettrace_events"]) == 1

    ctrl_cfg = _FakeCfg(is_worker=False)
    ctrl_sess = buckettrace.guard(read_only=True, raise_on_budget=False)
    ctrl_cfg._buckettrace_session = ctrl_sess  # type: ignore[attr-defined]
    collector = _XdistCollector(ctrl_sess)
    collector.pytest_testnodedown(types.SimpleNamespace(workeroutput=worker_cfg.workeroutput), None)
    pytest_sessionfinish(types.SimpleNamespace(config=ctrl_cfg, exitstatus=0), 0)
    assert shared_json.is_file()
    merged = json.loads(shared_json.read_text(encoding="utf-8"))
    assert merged["summary"]["get_calls"] == 1

    # 2. Intentional negative write-guard test passes with --buckettrace-allow-blocked-in-tests
    with _MockStorageServer() as srv:
        tfile = tmp_path / "test_neg_guard.py"
        tfile.write_text(
            f"""
import pytest, urllib.request
from buckettrace.models import BucketWriteBlockedError

def test_handles_block():
    req = urllib.request.Request("{srv.url}/prod/x.parquet", data=b"x", method="PUT")
    with pytest.raises(BucketWriteBlockedError):
        urllib.request.urlopen(req)
""",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                str(tfile),
                "--buckettrace-read-only",
                "--buckettrace-custom-host",
                f"127.0.0.1:{srv.port}",
                "--buckettrace-allow-blocked-in-tests",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0
        assert srv.received == []


# --- P2-1..6: Pricing, Report Fidelity, Analyzer, Hooks, URI, Jupyter ---
def test_spec_p2_pricing_report_analyzer_hooks_uri_jupyter(tmp_path: Path) -> None:
    # P2-1: intra-cloud $0.02/GB vs cross-cloud $0.09/GB + <$0.0001 formatting
    s3_read = StorageEvent(
        timestamp="2026-12-28T00:00:00Z",
        provider="s3",
        operation="GET",
        raw_operation="GetObject",
        uri="s3://bkt/a.parquet",
        bucket="bkt",
        key="a.parquet",
        prefix="s3://bkt/",
        is_mutating=False,
        bytes_read=1_000_000_000,
        region="eu-west-1",
        status_code=200,
    )
    assert event_egress_cost(s3_read, compute_region="us-east-1") == pytest.approx(0.02, abs=1e-6)
    assert event_egress_cost(s3_read, compute_region="us-central1") == pytest.approx(0.09, abs=1e-6)
    assert format_usd(0.000005) == "<$0.0001"

    # P2-2: buckettrace report restores budgets & pricing overrides from trace.json
    rep_orig = analyze_events(
        [s3_read],
        policy=PolicyConfig(
            deny_write=["s3://prod-*"],
            budgets=BudgetConfig(max_total=0),
            pricing_overrides={"s3": {"class_b_per_1k": 0.5}},
        ),
        command=["python", "x.py"],
        duration_seconds=0.1,
        child_exit_code=0,
        tool_version="0.1.0",
    )
    trace_p = tmp_path / "trace.json"
    html_p = tmp_path / "re.html"
    trace_p.write_text(json.dumps(rep_orig.to_dict()), encoding="utf-8")
    p_rep = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "report", str(trace_p), "--html-out", str(html_p), "--quiet"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_rep.returncode == 0
    re_html = html_p.read_text(encoding="utf-8")
    assert "Total calls (1) exceeded max_total (0)" in re_html

    # P2-3: Multiset MPU orphan (empty-ID complete never closes named upload_id) & version-aware duplicate reads
    mpu_events = [
        StorageEvent(
            timestamp="2026-12-28T00:00:01Z",
            provider="s3",
            operation="MPU_INIT",
            raw_operation="CreateMultipartUpload",
            uri="s3://scratch/big.parquet",
            bucket="scratch",
            key="big.parquet",
            prefix="s3://scratch/",
            is_mutating=True,
            status_code=200,
            upload_id="uid-keep-open",
        ),
        StorageEvent(
            timestamp="2026-12-28T00:00:02Z",
            provider="s3",
            operation="MPU_COMPLETE",
            raw_operation="CompleteMultipartUpload",
            uri="s3://scratch/big.parquet",
            bucket="scratch",
            key="big.parquet",
            prefix="s3://scratch/",
            is_mutating=True,
            status_code=200,
            upload_id="",
        ),
    ]
    rep_mpu = analyze_events(
        mpu_events,
        policy=PolicyConfig(),
        command=["python"],
        duration_seconds=0.1,
        child_exit_code=0,
        tool_version="0.1.0",
    )
    assert "ORPHANED_MULTIPART_UPLOAD" in {a.code for a in rep_mpu.anti_patterns}

    ver_events = [
        StorageEvent(
            timestamp="2026-12-28T00:00:01Z",
            provider="s3",
            operation="GET",
            raw_operation="GetObject",
            uri="s3://lake/file.parquet",
            bucket="lake",
            key="file.parquet",
            prefix="s3://lake/",
            is_mutating=False,
            version_id=f"v{i}",
            status_code=200,
        )
        for i in range(4)
    ]
    rep_ver = analyze_events(
        ver_events,
        policy=PolicyConfig(),
        command=["python"],
        duration_seconds=0.1,
        child_exit_code=0,
        tool_version="0.1.0",
    )
    assert "DUPLICATE_OBJECT_READ" not in {a.code for a in rep_ver.anti_patterns}

    # P2-3: diff_report_dicts rejects non-list budget_violations and gates put_calls/bytes_read
    with pytest.raises(ValueError, match="budget_violations"):
        diff_report_dicts({"summary": {}}, {"summary": {}, "budget_violations": 123})
    d_put = diff_report_dicts(
        {"summary": {"put_calls": 1, "bytes_read": 100}},
        {"summary": {"put_calls": 50, "bytes_read": 10000}},
        max_pct_increase=50.0,
    )
    assert d_put["regressed"] is True
    assert any("PUT calls" in r for r in d_put["regressions"])
    assert any("Bytes read" in r for r in d_put["regressions"])

    # P2-4: GuardSession.stop() is truly idempotent
    sess = buckettrace.guard(read_only=True, raise_on_budget=False)
    sess.start()
    r1 = sess.stop(child_exit_code=7)
    r2 = sess.stop(child_exit_code=0)
    assert r1 is r2 and r2.child_exit_code == 7

    # P2-4: sitecustomize resists local ./buckettrace/ shadowing in child cwd
    shadow_dir = tmp_path / "cwd_shadow"
    (shadow_dir / "buckettrace").mkdir(parents=True)
    (shadow_dir / "buckettrace" / "__init__.py").write_text("raise RuntimeError('SHADOWED!')\n", encoding="utf-8")
    bt_console = Path(sys.executable).parent / ("buckettrace.exe" if os.name == "nt" else "buckettrace")
    if bt_console.is_file():
        p_sh = subprocess.run(
            [str(bt_console), "run", "--read-only", "--quiet", "--", sys.executable, "-c", "print('ok')"],
            cwd=str(shadow_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_sh.returncode == 0
        assert "ok" in p_sh.stdout

    # P2-4: http.client.wrapped_getresponse records error on connection drop (RemoteDisconnected)
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(1)
    drop_port = srv_sock.getsockname()[1]

    import threading

    def _drop_once() -> None:
        conn_s, _ = srv_sock.accept()
        conn_s.recv(1024)
        conn_s.close()
        srv_sock.close()

    t_drop = threading.Thread(target=_drop_once, daemon=True)
    t_drop.start()
    with buckettrace.guard(custom_hosts=[f"127.0.0.1:{drop_port}"], raise_on_budget=False) as err_sess:
        hc = http.client.HTTPConnection("127.0.0.1", drop_port, timeout=3)
        hc.request("GET", "/scratch/dropped.parquet")
        with pytest.raises(http.client.RemoteDisconnected):
            hc.getresponse()
        hc.close()
    t_drop.join(timeout=2)
    assert len(err_sess.report.events) == 1
    assert "RemoteDisconnected" in err_sess.report.events[0].error

    # P2-5: Single unquote (%252e%252e%252f stays literal %2e%2e%2f) & RFC 2046 quoted boundary with ';'
    p_dbl = parse_http_storage_request("PUT", "https://s3.us-east-1.amazonaws.com/scratch-dev/%252e%252e%252fprod/x")
    assert p_dbl is not None and p_dbl.bucket == "scratch-dev" and p_dbl.key == "%2e%2e%2fprod/x"

    quoted_batch = (
        b"--bnd;part\r\nContent-Type: application/http\r\n\r\n"
        b"DELETE /storage/v1/b/prod-lake/o/x HTTP/1.1\r\n\r\n"
        b"--bnd;part--\r\n"
    )
    p_qb = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/batch/storage/v1",
        headers={"Content-Type": 'multipart/mixed; boundary="bnd;part"'},
        body=quoted_batch,
    )
    assert p_qb is not None and "gs://prod-lake/x" in p_qb.effective_targets()

    # P2-6: Jupyter %buckettrace start --var & --quiet applied on stop; status rejects trailing args
    class _StubIP:
        user_ns: dict[str, Any] = {}

        def register_magic_function(self, fn: Any, kind: str, name: str) -> None:
            pass

    ip = _StubIP()
    ctrl = BucketTraceNotebookController(ip)
    ctrl.line_magic("start --read-only --var my_saved_rep --quiet")
    with pytest.raises(ValueError, match="Unexpected arguments"):
        ctrl.line_magic("status extra-arg")
    assert ctrl.line_magic("stop") is None
    assert "my_saved_rep" in ip.user_ns


# --- Re-Audit Round-2 Regression Tests (2 P0 + 2 P1 + P2 hardening) ---
def test_reaudit_p0_custom_host_storage_v1_substring_and_sdk_putrequest_blocked(tmp_path: Path) -> None:
    from buckettrace.hooks import _nested_hook_guard
    from buckettrace.proxy import _is_loopback_host_header

    with _MockStorageServer() as srv:
        # 1. Custom-host paths containing '/storage/v1/b' or '/batch/storage' as substrings MUST NOT bypass --read-only!
        with buckettrace.guard(
            read_only=True,
            custom_hosts=[f"127.0.0.1:{srv.port}"],
            raise_on_budget=False,
        ) as sess:
            for path in (
                "/prod-lake/storage/v1/b/evil.parquet",
                "/storage/v1/backup/pwn.parquet",
                "/foo/batch/storage/data.parquet",
            ):
                req = urllib.request.Request(f"{srv.url}{path}", data=b"pwn", method="PUT")
                with pytest.raises(BucketWriteBlockedError):
                    urllib.request.urlopen(req)
        assert srv.received == []
        assert sess.report.blocked_calls == 3
        assert any(e.uri == "s3://foo/batch/storage/data.parquet" for e in sess.report.events)

        # 2. Direct http.client.putrequest() inside _HOOK_LAYER == 'sdk' targeting different bucket MUST block!
        with buckettrace.guard(
            deny_write=["s3://prod-*"],
            custom_hosts=[f"127.0.0.1:{srv.port}"],
            raise_on_budget=False,
        ) as sdk_sess:
            with _nested_hook_guard("sdk", sdk_targets=frozenset({"s3://scratch-dev/ok.parquet"})):
                conn = http.client.HTTPConnection("127.0.0.1", srv.port)
                conn.putrequest("PUT", "/prod-lake/via-putrequest.parquet")
                conn.putheader("Content-Length", "4")
                with pytest.raises(BucketWriteBlockedError):
                    conn.endheaders(b"pwn!")
                conn.close()
        assert srv.received == []
        assert sdk_sess.report.blocked_calls == 1

    # 3. CLI isolation flag wrappers (attached -uVAR, VAR= overwrite, env -S, bash -lc)
    for bad_cmd in (
        ["env", "-uPYTHONPATH", "python3", "job.py"],
        ["env", "PYTHONPATH=", "python3", "job.py"],
        ["env", "BUCKETTRACE_CONFIG=", "python3", "job.py"],
        ["env", "-S", "python3 -I job.py"],
        ["bash", "-lc", "python3 -I job.py"],
    ):
        assert _check_python_isolation_flags(bad_cmd) is True, f"Missed bypass: {bad_cmd}"

    # 4. P2 hardening: strict loopback Host header, multi-header PostObject, duplicate GCS ?name=, europe-west10
    assert _is_loopback_host_header("127.0.0.1:8080") is True
    assert _is_loopback_host_header("[::1]:8080") is True
    assert _is_loopback_host_header("127.0.0.1:8080@evil.com") is False
    assert _is_loopback_host_header("[::1]extra") is False

    multi_hdr_form = (
        b'--b\r\nContent-Disposition: form-data; name="key"\r\n\r\nsafe/ok.txt\r\n'
        b'--b\r\nContent-Disposition: form-data; name="key"\r\n'
        b"Content-Type: text/plain\r\nX-Custom: 1\r\n\r\nprod/pwn.txt\r\n--b--\r\n"
    )
    pm = parse_http_storage_request("POST", "https://lake.s3.amazonaws.com/", body=multi_hdr_form)
    assert pm is not None and "s3://lake/prod/pwn.txt" in pm.effective_targets()

    p_dup_q = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/upload/storage/v1/b/lake/o?uploadType=media&name=safe.txt&name=prod/pwn.txt",
    )
    assert p_dup_q is not None and "gs://lake/prod/pwn.txt" in p_dup_q.effective_targets()

    gcs_read = StorageEvent(
        timestamp="2026-12-28T00:00:00Z",
        provider="gcs",
        operation="GET",
        raw_operation="GCS objects.get(media)",
        uri="gs://bkt/a.parquet",
        bucket="bkt",
        key="a.parquet",
        prefix="gs://bkt/",
        is_mutating=False,
        bytes_read=1024**3,
        region="europe-west10",
        status_code=200,
    )
    assert event_egress_cost(gcs_read, compute_region="us-central1") == pytest.approx(0.02, abs=1e-6)

    # verify-receipt rejects unexpected extra keys
    rep_ok = buckettrace.demo.build_demo_report()
    rdict = rep_ok.receipt.to_dict()
    rdict["extra_field"] = "forged"
    bad_r = tmp_path / "extra-key-receipt.json"
    bad_r.write_text(json.dumps(rdict), encoding="utf-8")
    ver = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(bad_r)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver.returncode == 2
    assert "unexpected fields" in ver.stderr


# --- Final Fix Pass Regression Tests (1 P0 · 4 P1 · 15 P2/Polish) ---
def test_final_pass_p0_a_and_p1_a_b_gcs_unquote_backslash_and_empty_subaction() -> None:
    policy = PolicyConfig(
        deny_write=["gs://prod-lake/*"],
        allow_write=["gs://scratch-dev/*"],
    )
    engine = PolicyEngine(policy)

    # P0-A: Single & double-encoded slash inside GCS bucket & rewriteTo/copyTo destination bucket
    for method, url in (
        (
            "PUT",
            "https://storage.googleapis.com/storage/v1/b/scratch-dev%2f..%2fprod-lake/o/secret",
        ),
        (
            "PUT",
            "https://storage.googleapis.com/storage/v1/b/scratch-dev%252f..%252fprod-lake/o/secret",
        ),
        (
            "POST",
            "https://storage.googleapis.com/storage/v1/b/src-bkt/o/file/rewriteTo/b/scratch-dev%2f..%2fprod-lake/o/secret",
        ),
        (
            "POST",
            "https://storage.googleapis.com/storage/v1/b/src-bkt/o/file/copyTo/b/scratch-dev%252f..%252fprod-lake/o/secret",
        ),
    ):
        parsed = parse_http_storage_request(method, url)
        assert parsed is not None, f"Failed to parse {url}"
        assert parsed.bucket == "", f"Invalid bucket must fail closed: {parsed}"
        assert parsed.key_unknown is True
        assert "gs://prod-lake/secret" in parsed.effective_targets()
        dec = engine.evaluate_write(
            parsed.uri,
            parsed.is_mutating,
            target_uris=parsed.effective_targets(),
            key_unknown=parsed.key_unknown,
        )
        assert dec.allowed is False, f"P0-A bypass on {url}: {dec}"

    # P0-A: %252e%252e inside raw_obj or ?name= must NOT be double-unquoted into '..'
    p_lit = parse_http_storage_request(
        "PUT",
        "https://storage.googleapis.com/storage/v1/b/scratch-dev/o/a%252e%252eb",
    )
    assert p_lit is not None and p_lit.bucket == "scratch-dev" and p_lit.key == "a%2e%2eb"
    p_qlit = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/upload/storage/v1/b/scratch-dev/o?uploadType=media&name=a%252e%252eb",
    )
    assert p_qlit is not None and p_qlit.bucket == "scratch-dev" and p_qlit.key == "a%2e%2eb"

    # P1-A: Encoded backslash %5c/%5C before route & inside bucket traversal
    for url in (
        "https://www.googleapis.com/%5cstorage/v1/b/prod-lake/o/secret",
        "https://www.googleapis.com/%5Cstorage/v1/b/prod-lake/o/secret",
        "https://storage.googleapis.com/storage/v1/b/scratch-dev%5c..%5cprod-lake/o/secret",
        "https://storage.googleapis.com/storage/v1/b/scratch-dev%255c..%255cprod-lake/o/secret",
    ):
        p_bs = parse_http_storage_request("PUT", url)
        assert p_bs is not None, f"P1-A missed {url}"
        dec = engine.evaluate_write(
            p_bs.uri,
            p_bs.is_mutating,
            target_uris=p_bs.effective_targets(),
            key_unknown=p_bs.key_unknown,
        )
        assert dec.allowed is False, f"P1-A bypass on {url}: {dec}"

    # P1-B: Empty-source /o//rewriteTo|copyTo|moveTo/ fails closed & extracts destination
    prefix_engine = PolicyEngine(
        PolicyConfig(
            deny_write=["gs://scratch-dev/protected/*"],
            allow_write=["gs://scratch-dev/tmp/*"],
        )
    )
    for url, expected_target, eng in (
        (
            "https://storage.googleapis.com/storage/v1/b/scratch-dev/o//rewriteTo/b/prod-lake/o/secret",
            "gs://prod-lake/secret",
            engine,
        ),
        (
            "https://storage.googleapis.com/storage/v1/b/scratch-dev/o//copyTo/b/prod-lake/o/secret",
            "gs://prod-lake/secret",
            engine,
        ),
        (
            "https://storage.googleapis.com/storage/v1/b/scratch-dev/o//moveTo/o/tmp/secret",
            "gs://scratch-dev/tmp/secret",
            prefix_engine,
        ),
    ):
        p_empty = parse_http_storage_request("POST", url)
        assert p_empty is not None
        assert p_empty.key_unknown is True
        assert expected_target in p_empty.effective_targets()
        dec = eng.evaluate_write(
            p_empty.uri,
            p_empty.is_mutating,
            target_uris=p_empty.effective_targets(),
            key_unknown=p_empty.key_unknown,
        )
        assert dec.allowed is False, f"P1-B bypass on {url}: {dec}"

    # P2-13: GCS raw_dotdot_targets also covers destination /b/<db> traversal in rewriteTo/copyTo
    p_dst_dd = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/storage/v1/b/src-bkt/o/file/rewriteTo/b/prod-lake/../scratch-dev/o/secret",
    )
    assert p_dst_dd is not None
    assert "gs://prod-lake/secret" in p_dst_dd.effective_targets()
    assert engine.evaluate_write(
        p_dst_dd.uri,
        p_dst_dd.is_mutating,
        target_uris=p_dst_dd.effective_targets(),
        key_unknown=p_dst_dd.key_unknown,
    ).allowed is False

    # P2-12: S3 PostObject with >64 KiB metadata before 2nd name="key" is still inspected & blocked
    pad = b"A" * 70_000
    large_post = (
        b'--bnd\r\nContent-Disposition: form-data; name="key"\r\n\r\nscratch/safe.txt\r\n'
        b'--bnd\r\nContent-Disposition: form-data; name="x-amz-meta-pad"\r\n\r\n'
        + pad
        + b'\r\n--bnd\r\nContent-Disposition: form-data; name="key"\r\n\r\nprod/pwn.txt\r\n--bnd--\r\n'
    )
    p_big = parse_http_storage_request("POST", "https://lake.s3.amazonaws.com/", body=large_post)
    assert p_big is not None
    assert "s3://lake/prod/pwn.txt" in p_big.effective_targets()
    s3_eng = PolicyEngine(PolicyConfig(deny_write=["s3://lake/prod/*"], allow_write=["s3://lake/scratch/*"]))
    assert s3_eng.evaluate_write(
        p_big.uri,
        p_big.is_mutating,
        target_uris=p_big.effective_targets(),
        key_unknown=p_big.key_unknown,
    ).allowed is False


def test_final_pass_p1_c_and_proxy_hardening(monkeypatch: pytest.MonkeyPatch) -> None:
    import ipaddress
    import ssl
    import buckettrace.proxy as proxy_mod
    from buckettrace.proxy import (
        _PinnedHTTPSConnection,
        _is_forbidden_ip,
        _is_loopback_host_header,
    )

    # P1-C: IPv6 zone-ID SSRF bypass & ::1%lo0 normalization
    with pytest.raises(ValueError):
        validate_upstream_url("http://[fd00:ec2::254%25eth0]:80")
    with pytest.raises(ValueError):
        validate_upstream_url("http://[fe80::1%25en0]:80")
    assert _is_forbidden_ip(ipaddress.IPv6Address("fd00:ec2::254%eth0")) is True
    assert _is_forbidden_ip(ipaddress.IPv6Address("::1%lo0")) is False

    # P2-9: NAT64 /48 RFC 6052 all embedded IPv4 offsets
    with pytest.raises(ValueError):
        validate_upstream_url("http://[64:ff9b:1:a9fe:a9fe::0101:0101]/")
    assert _is_forbidden_ip(ipaddress.IPv6Address("64:ff9b:1:a9fe:a9fe::0101:0101")) is True
    assert _is_forbidden_ip(ipaddress.IPv6Address("64:ff9b:1::a9fe:a9fe:0:0")) is True

    # P2-7: Loopback Host header port bounds
    assert _is_loopback_host_header("127.0.0.1:0") is False
    assert _is_loopback_host_header("127.0.0.1:65536") is False
    assert _is_loopback_host_header("[::1]:99999") is False
    assert _is_loopback_host_header("[::1]:65535") is True

    # P2-8: _PinnedHTTPSConnection closes raw_sock if wrap_socket raises
    closed_flag: list[bool] = []

    class _FakeSock:
        def close(self) -> None:
            closed_flag.append(True)

    class _FailCtx:
        verify_mode = ssl.CERT_REQUIRED
        check_hostname = True

        def wrap_socket(self, sock: Any, server_hostname: str = "") -> Any:
            raise ssl.SSLError("handshake failed")

    monkeypatch.setattr(proxy_mod, "_resolve_and_validate_upstream_ip", lambda h, p: "127.0.0.1")
    monkeypatch.setattr(proxy_mod.socket, "create_connection", lambda addr, timeout=None: _FakeSock())
    conn_tls = _PinnedHTTPSConnection("127.0.0.1", 443, context=_FailCtx())  # type: ignore[arg-type]
    with pytest.raises(ssl.SSLError):
        conn_tls.connect()
    assert closed_flag == [True]
    monkeypatch.undo()

    with _MockStorageServer() as upstream:
        rec = TraceRecorder(
            PolicyConfig(deny_write=["s3://prod-*"], allow_write=["s3://scratch-dev/*"]),
            command=["proxy-final-pass"],
        )
        proxy = StorageEndpointProxy(upstream.url, rec)
        proxy.start()
        try:
            # P2-6: '#' fragment smuggling returns 403 & records blocked event
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                s.sendall(
                    f"PUT /scratch-dev/safe.parquet#?delete HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{proxy.port}\r\n"
                    f"Content-Length: 4\r\n\r\npwn!".encode("ascii")
                )
                resp_frag = s.recv(4096)
                assert b"403" in resp_frag

            # P2-7: Missing Host on HTTP/1.1 returns 400
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                s.sendall(b"GET /scratch-dev/a.txt HTTP/1.1\r\n\r\n")
                resp_nohost = s.recv(4096)
                assert b"400" in resp_nohost

            # P2-10: Overlong (>4096 bytes) chunk-size line returns 400
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                s.sendall(
                    f"PUT /scratch-dev/c.txt HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{proxy.port}\r\n"
                    f"Transfer-Encoding: chunked\r\n\r\n".encode("ascii")
                    + b"4;" + b"x" * 4200 + b"\r\nbody\r\n0\r\n\r\n"
                )
                resp_chunk = s.recv(4096)
                assert b"400" in resp_chunk

            # P2-10: Overlong (>4096 bytes) trailer line returns 400
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                s.sendall(
                    (
                        f"PUT /scratch-dev/t.txt HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{proxy.port}\r\n"
                        f"Transfer-Encoding: chunked\r\n\r\n"
                        "0\r\nX-Huge: "
                    ).encode("ascii")
                    + b"y" * 4200
                    + b"\r\n\r\n"
                )
                resp_tr = s.recv(4096)
                assert b"400" in resp_tr

            # P2-11: Semaphore saturation returns 503 promptly (wait deterministically for all slots)
            monkeypatch.setattr(proxy_mod, "_BODY_SEM_TIMEOUT", 0.05)
            acquired = 0
            for _ in range(proxy_mod._MAX_CONCURRENT_LARGE_BODIES):
                assert proxy._body_sem.acquire(timeout=2.0)
                acquired += 1
            try:
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=3) as s:
                    s.sendall(
                        f"GET /scratch-dev/busy.txt HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{proxy.port}\r\n\r\n".encode("ascii")
                    )
                    resp_busy = s.recv(4096)
                    assert b"503" in resp_busy
            finally:
                for _ in range(acquired):
                    proxy._body_sem.release()
        finally:
            proxy.stop()

        assert upstream.received == []
        rep = rec.build_report()
        assert rep.blocked_calls == 1
        assert rep.events[0].block_rule == "proxy-malformed-target"


def test_final_pass_p1_d_cli_wrappers_hooks_sitecustomize_and_reports(tmp_path: Path) -> None:
    from buckettrace.hooks import _nested_hook_guard, _pop_header_all_ci
    from buckettrace.reports import render_diff_markdown, render_diff_terminal

    # P1-D: All 5+ new CLI isolation/env-override bypass vectors caught
    for bad_cmd in (
        ["env", "-Spython3 -I job.py"],
        ["env", "-C", "/tmp", "python3", "-I", "job.py"],
        ["env", "--chdir=/tmp", "python3", "-I", "job.py"],
        ["uv", "run", "--env-file", ".env", "python", "-I", "job.py"],
        ["sh", "-c", "PYTHONPATH= python3 job.py"],
        ["sh", "-c", "echo hi; env -u PYTHONPATH python3 job.py"],
        ["env", "-u", "BUCKETTRACE_TRACE_NONCE", "python3", "job.py"],
        ["env", "-u", "BUCKETTRACE_PROXY_URL", "python3", "job.py"],
        ["env", "AWS_ENDPOINT_URL=http://evil", "python3", "job.py"],
        ["env", "AWS_ENDPOINT_URL_S3=http://evil", "python3", "job.py"],
        ["env", "STORAGE_EMULATOR_HOST=http://evil", "python3", "job.py"],
    ):
        assert _check_python_isolation_flags(bad_cmd) is True, f"P1-D missed: {bad_cmd}"
    # Clean uv run --env-file without -I must NOT false-positive
    assert _check_python_isolation_flags(["uv", "run", "--env-file", ".env", "python", "job.py"]) is False

    # P2-14: Read SDK call (is_mutating=False) CANNOT waive mutating inner PUT on exact same URI
    with _MockStorageServer() as srv:
        with buckettrace.guard(
            deny_write=["s3://prod-*"],
            custom_hosts=[f"127.0.0.1:{srv.port}"],
            raise_on_budget=False,
        ) as sdk_sess:
            with _nested_hook_guard(
                "sdk",
                sdk_targets=(frozenset({"s3://prod-lake/file.parquet"}), False),
            ):
                req = urllib.request.Request(
                    f"{srv.url}/prod-lake/file.parquet", data=b"pwn", method="PUT"
                )
                with pytest.raises(BucketWriteBlockedError):
                    urllib.request.urlopen(req)
        assert srv.received == []
        assert sdk_sess.report.blocked_calls == 1

    # P2-14: _pop_header_all_ci calls popall() on CIMultiDict-like mappings
    class _FakeCIMultiDict(dict):
        def __init__(self) -> None:
            super().__init__()
            self._items: list[tuple[str, str]] = [
                ("X-Buckettrace-Traced", "nonce-1"),
                ("x-buckettrace-traced", "nonce-2"),
                ("Accept", "*/*"),
            ]

        def popall(self, key: str, default: Any = None) -> list[str]:
            kl = key.lower()
            removed = [v for k, v in self._items if k.lower() == kl]
            self._items = [(k, v) for k, v in self._items if k.lower() != kl]
            return removed

    fake_md = _FakeCIMultiDict()
    _pop_header_all_ci(fake_md, "x-buckettrace-traced")
    assert fake_md._items == [("Accept", "*/*")]

    # P2-15: sitecustomize fails closed when BUCKETTRACE_PKG_PARENT lacks buckettrace/__init__.py
    cwd_fake = tmp_path / "untrusted_cwd"
    (cwd_fake / "buckettrace").mkdir(parents=True)
    (cwd_fake / "buckettrace" / "__init__.py").write_text("print('UNTRUSTED_IMPORTED')\n", encoding="utf-8")
    bootstrap_dir = Path(buckettrace.__file__).resolve().parent / "_bootstrap"
    env_bad = os.environ.copy()
    env_bad["PYTHONPATH"] = str(bootstrap_dir)
    env_bad["BUCKETTRACE_CONFIG"] = str(tmp_path / "dummy.json")
    env_bad["BUCKETTRACE_PKG_PARENT"] = str(tmp_path / "does_not_exist")
    p_sc = subprocess.run(
        [sys.executable, "-c", "print('SHOULD_NOT_RUN')"],
        cwd=str(cwd_fake),
        env=env_bad,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_sc.returncode == 2
    assert "UNTRUSTED_IMPORTED" not in p_sc.stdout
    assert "SHOULD_NOT_RUN" not in p_sc.stdout

    # P2-15: buckettrace report defaults missing 'instrumented' field to False (fail closed)
    rep_demo = buckettrace.demo.build_demo_report()
    d_missing = rep_demo.to_dict()
    d_missing.pop("instrumented", None)
    d_missing["receipt"].pop("instrumented", None)
    d_missing["events"] = []
    d_missing["summary"]["blocked_calls"] = 0
    d_missing["summary"]["total_calls"] = 0
    trace_missing = tmp_path / "missing-inst.json"
    trace_missing.write_text(json.dumps(d_missing), encoding="utf-8")
    p_rep_m = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "report", str(trace_missing)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_rep_m.returncode == 0
    assert "UNVERIFIED (no instrumented Python process" in p_rep_m.stdout

    # P2-17: Diff sub-mill cost formatting shows 6 decimals (1e-5..1e-4) instead of +0.0000
    tiny_diff = diff_report_dicts(
        {"summary": {"total_calls": 1}, "cost": {"total_run_cost_usd": 0.0, "projected_monthly_cost_usd": 0.0}},
        {"summary": {"total_calls": 2}, "cost": {"total_run_cost_usd": 0.00005, "projected_monthly_cost_usd": 0.0015}},
    )
    term_d = render_diff_terminal(tiny_diff)
    md_d = render_diff_markdown(tiny_diff)
    assert "+0.000050 USD/run" in term_d
    assert "+0.000050 USD/run" in md_d

    # P2-18: HTML Executive Verdict appends uninstrumented warning even when blocked_calls > 0
    blk_ev = StorageEvent(
        timestamp="2026-12-28T00:00:00Z",
        provider="s3",
        operation="PUT",
        raw_operation="PutObject",
        uri="s3://prod-lake/x.parquet",
        bucket="prod-lake",
        key="x.parquet",
        prefix="s3://prod-lake/",
        is_mutating=True,
        blocked=True,
        block_rule="deny_write:s3://prod-*",
        bytes_prevented=1024,
        caller_file="job.py",
        caller_line=10,
        caller_func="save",
    )
    rep_uninst_blk = analyze_events(
        [blk_ev],
        policy=PolicyConfig(deny_write=["s3://prod-*"]),
        command=["python", "job.py"],
        duration_seconds=0.1,
        child_exit_code=0,
        tool_version="0.1.0",
        instrumented=False,
    )
    html_out = render_html_report(rep_uninst_blk)
    assert 'if (hasWriteGuard && r.mode === "enforce" && !isInstrumented)' in html_out
    assert "zero-write enforcement could not be verified" in html_out

    # P2-19: Terminal Top Call Sites singular '1 call' grammar
    term_one = render_terminal_summary(rep_uninst_blk)
    assert "1 call " in term_one
    assert "1 calls" not in term_one


# --- V0.1.0 Credibility Pass: Native-Engine Detection & Cross-Region Egress ---
def test_v010_native_engine_detection_partial_coverage_and_allow_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from buckettrace.reports import render_jupyter_html, render_markdown_report

    # 1. In-process guard detects loaded native storage engine ('polars') and refuses false-green receipt
    monkeypatch.setitem(sys.modules, "polars", types.ModuleType("polars"))
    with buckettrace.guard(read_only=True, raise_on_budget=False) as sess:
        pass
    rep = sess.report
    assert rep.unmonitored_native_modules == ["polars"]
    assert rep.receipt.unmonitored_native_modules == ["polars"]
    assert rep.receipt.verified_zero_protected_writes is False

    term_out = render_terminal_summary(rep)
    md_out = render_markdown_report(rep)
    nb_out = render_jupyter_html(rep)
    html_out = render_html_report(rep)
    assert "PARTIAL COVERAGE (native engine(s) detected: polars" in term_out
    assert "Native storage engine(s) detected (polars) without --proxy-upstream" in term_out
    assert "PARTIAL COVERAGE (NATIVE ENGINE DETECTED)" in md_out
    assert "Warning — Partial Coverage" in md_out
    assert "PARTIAL COVERAGE (NATIVE ENGINE DETECTED)" in nb_out
    assert "PARTIAL COVERAGE (NATIVE ENGINE DETECTED)" in html_out

    # verify-receipt rejects partial-coverage receipt cleanly (exit 2)
    rec_path = tmp_path / "partial-receipt.json"
    rec_path.write_text(json.dumps(rep.receipt.to_dict()), encoding="utf-8")
    ver_partial = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(rec_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver_partial.returncode == 2
    assert "PARTIAL COVERAGE (NATIVE ENGINE DETECTED: polars)" in ver_partial.stderr

    # Tampering unmonitored_native_modules to [] MUST fail SHA-256 verification
    tampered = rep.receipt.to_dict()
    tampered["unmonitored_native_modules"] = []
    tampered["verified_zero_protected_writes"] = True
    tampered_p = tmp_path / "tampered-native.json"
    tampered_p.write_text(json.dumps(tampered), encoding="utf-8")
    ver_tamp = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(tampered_p)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver_tamp.returncode == 2
    assert "TAMPERED" in ver_tamp.stderr

    # 2. allow_native_untraced=True acknowledges local-only usage cleanly
    with buckettrace.guard(read_only=True, allow_native_untraced=True, raise_on_budget=False) as ok_sess:
        pass
    assert ok_sess.report.unmonitored_native_modules == []
    assert ok_sess.report.receipt.verified_zero_protected_writes is True
    monkeypatch.undo()

    # 3. Subprocess `buckettrace run` detects native engine ('duckdb') in child, warns without breaking exit 0
    rec_child = tmp_path / "child-partial-receipt.json"
    trace_child = tmp_path / "child-partial-trace.json"
    p_child = subprocess.run(
        [
            sys.executable,
            "-m",
            "buckettrace.cli",
            "run",
            "--read-only",
            "--json-out",
            str(trace_child),
            "--receipt-out",
            str(rec_child),
            "--",
            sys.executable,
            "-c",
            "import sys, types; sys.modules['duckdb'] = types.ModuleType('duckdb'); print('done')",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_child.returncode == 0
    assert "Native storage engine(s) detected (duckdb)" in p_child.stderr
    assert "PARTIAL COVERAGE" in p_child.stdout
    rec_data = json.loads(rec_child.read_text(encoding="utf-8"))
    assert rec_data["unmonitored_native_modules"] == ["duckdb"]
    assert rec_data["verified_zero_protected_writes"] is False

    # `buckettrace report` preserves unmonitored_native_modules from saved trace.json
    p_rep = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "report", str(trace_child)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_rep.returncode == 0
    assert "PARTIAL COVERAGE" in p_rep.stdout

    # 4. `--allow-native-untraced` AND `--proxy-upstream` both clear the warning on child run
    rec_allow = tmp_path / "child-allow-receipt.json"
    p_allow = subprocess.run(
        [
            sys.executable,
            "-m",
            "buckettrace.cli",
            "run",
            "--read-only",
            "--allow-native-untraced",
            "--receipt-out",
            str(rec_allow),
            "--",
            sys.executable,
            "-c",
            "import sys, types; sys.modules['duckdb'] = types.ModuleType('duckdb')",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_allow.returncode == 0
    ver_allow = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(rec_allow)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver_allow.returncode == 0

    with _MockStorageServer() as upstream:
        rec_px = tmp_path / "child-proxy-receipt.json"
        p_px = subprocess.run(
            [
                sys.executable,
                "-m",
                "buckettrace.cli",
                "run",
                "--read-only",
                "--proxy-upstream",
                upstream.url,
                "--receipt-out",
                str(rec_px),
                "--",
                sys.executable,
                "-c",
                "import sys, types; sys.modules['polars'] = types.ModuleType('polars')",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_px.returncode == 0
        px_data = json.loads(rec_px.read_text(encoding="utf-8"))
        assert px_data["unmonitored_native_modules"] == []
        assert px_data["verified_zero_protected_writes"] is True


def test_v010_x_amz_bucket_region_capture_and_bucket_regions_config(tmp_path: Path) -> None:
    import http.server
    import threading
    from buckettrace.policy import load_policy_toml, parse_bucket_region_spec

    # 1. Local HTTP server returning `x-amz-bucket-region: eu-west-1` on responses (like legacy S3)
    class _RegionHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            payload = b"x" * 1024
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            if "with-hdr" in self.path:
                self.send_header("x-amz-bucket-region", "eu-west-1")
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

    reg_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RegionHandler)
    reg_port = reg_srv.server_address[1]
    reg_t = threading.Thread(target=reg_srv.serve_forever, daemon=True)
    reg_t.start()
    try:
        # Legacy s3.amazonaws.com (region="") — first call has no header, second returns x-amz-bucket-region
        # -> BOTH events resolve to region='eu-west-1' and compute intra-cloud $0.02/GB egress!
        with buckettrace.guard(
            compute_region="us-east-1",
            raise_on_budget=False,
        ) as sess:
            for pth in ("/legacy-archive/a.parquet", "/legacy-archive/with-hdr.parquet"):
                hc = http.client.HTTPConnection("127.0.0.1", reg_port, timeout=3)
                hc.request("GET", pth, headers={"Host": "s3.amazonaws.com"})
                hc.getresponse().read()
                hc.close()
        rep = sess.report
        assert len(rep.events) == 2
        assert all(e.provider == "s3" and e.region == "eu-west-1" for e in rep.events)
        assert rep.cost.egress_warning_bytes == 2048
        assert rep.cost.egress_est_cost_usd > 0

        # Proxy path also captures x-amz-bucket-region from upstream response
        px_rec = TraceRecorder(PolicyConfig(compute_region="us-east-1"), command=["proxy-region"])
        proxy = StorageEndpointProxy(f"http://127.0.0.1:{reg_port}", px_rec)
        proxy.start()
        try:
            urllib.request.urlopen(f"{proxy.endpoint_url}/legacy-archive/with-hdr.parquet").read()
        finally:
            proxy.stop()
        px_rep = px_rec.build_report()
        assert len(px_rep.events) == 1
        assert px_rep.events[0].region == "eu-west-1"
        assert px_rep.cost.egress_warning_bytes == 1024
    finally:
        reg_srv.shutdown()
        reg_srv.server_close()

    # 2. [bucket_regions] in .buckettrace.toml + fail-closed validation + GCS cross-region egress
    good_toml = tmp_path / "good.toml"
    good_toml.write_text(
        'schema_version = 1\n'
        '[guard]\ncompute_region = "us-central1"\nallow_native_untraced = false\n'
        '[bucket_regions]\n"gs://prod-lake/" = "EUROPE-WEST1"\n"s3://legacy-archive" = "eu-west-1"\n',
        encoding="utf-8",
    )
    pol = load_policy_toml(good_toml)
    assert pol.bucket_regions == {
        "gs://prod-lake": "europe-west1",
        "s3://legacy-archive": "eu-west-1",
    }

    # Global storage.googleapis.com read with empty ev.region resolves via [bucket_regions] -> $0.02/GiB!
    gcs_ev = StorageEvent(
        timestamp="2026-12-28T00:00:00Z",
        provider="gcs",
        operation="GET",
        raw_operation="GCS objects.get(media)",
        uri="gs://prod-lake/events/part-000.parquet",
        bucket="prod-lake",
        key="events/part-000.parquet",
        prefix="gs://prod-lake/events/",
        is_mutating=False,
        bytes_read=1024**3,
        region="",
        status_code=200,
    )
    rep_gcs = analyze_events(
        [gcs_ev],
        policy=pol,
        command=["python", "gcs_job.py"],
        duration_seconds=0.5,
        child_exit_code=0,
        tool_version="0.1.0",
    )
    assert rep_gcs.events[0].region == "europe-west1"
    assert rep_gcs.cost.egress_warning_bytes == 1024**3
    assert rep_gcs.cost.egress_est_cost_usd == pytest.approx(0.02, abs=1e-6)
    assert "CROSS_REGION_EGRESS" in {a.code for a in rep_gcs.anti_patterns}

    # `buckettrace report` restores bucket_regions from trace.json AND accepts --bucket-region override
    tr_p = tmp_path / "gcs-trace.json"
    tr_p.write_text(json.dumps(rep_gcs.to_dict()), encoding="utf-8")
    p_rep_gcs = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "report", str(tr_p)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_rep_gcs.returncode == 0
    assert "cross-region read" in p_rep_gcs.stdout
    assert "$0.0200/run" in p_rep_gcs.stdout

    # Fail-closed validation for malformed bucket_regions / --bucket-region specs
    for bad_spec in (
        "gs://prod-lake",
        "gs://prod-lake/prefix=europe-west1",
        "gs://prod-*=europe-west1",
        "http://prod-lake=europe-west1",
        "gs://prod-lake=bad region!",
    ):
        with pytest.raises(ValueError):
            parse_bucket_region_spec(bad_spec)

    # Jupyter magic parses --bucket-region & --allow-native-untraced cleanly
    class _StubIP2:
        user_ns: dict[str, Any] = {}

        def register_magic_function(self, fn: Any, kind: str, name: str) -> None:
            pass

    ctrl2 = BucketTraceNotebookController(_StubIP2())
    ctrl2.line_magic(
        "start --read-only --compute-region us-central1 --bucket-region gs://prod-lake=europe-west1 --allow-native-untraced --quiet"
    )
    assert ctrl2.active_session is not None
    assert ctrl2.active_session.policy.bucket_regions == {"gs://prod-lake": "europe-west1"}
    assert ctrl2.active_session.policy.allow_native_untraced is True
    ctrl2.line_magic("stop")


def test_v010_final_six_p2_polish_items(tmp_path: Path) -> None:
    from buckettrace.hooks import _record_on_all
    from buckettrace.reports import render_diff_terminal, render_markdown_report
    from buckettrace.uri import ParsedStorageRequest

    # P2-1: _cmd_report unions top-level [] and receipt.unmonitored_native_modules ["polars"]
    rep_base = analyze_events(
        [],
        policy=PolicyConfig(read_only=True),
        command=["python", "job.py"],
        duration_seconds=0.1,
        child_exit_code=0,
        tool_version="0.1.0",
        unmonitored_native_modules=["polars"],
    )
    d_split = rep_base.to_dict()
    d_split["unmonitored_native_modules"] = []
    tr_split = tmp_path / "split-native.json"
    rec_split = tmp_path / "split-native-receipt.json"
    tr_split.write_text(json.dumps(d_split), encoding="utf-8")
    p_u = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "report", str(tr_split), "--receipt-out", str(rec_split)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_u.returncode == 0
    rec_u = json.loads(rec_split.read_text(encoding="utf-8"))
    assert rec_u["unmonitored_native_modules"] == ["polars"]
    assert rec_u["verified_zero_protected_writes"] is False

    # P2-2: custom://my-bucket in [bucket_regions] resolves for provider="custom" events
    custom_ev = StorageEvent(
        timestamp="2026-12-28T00:00:00Z",
        provider="custom",
        operation="GET",
        raw_operation="GetObject",
        uri="s3://my-bucket/a.parquet",
        bucket="my-bucket",
        key="a.parquet",
        prefix="s3://my-bucket/",
        is_mutating=False,
        bytes_read=1024,
        region="local",
        status_code=200,
    )
    rep_custom = analyze_events(
        [custom_ev],
        policy=PolicyConfig(
            compute_region="us-east-1",
            bucket_regions={"custom://my-bucket": "eu-west-1"},
        ),
        command=["python"],
        duration_seconds=0.1,
        child_exit_code=0,
        tool_version="0.1.0",
    )
    assert rep_custom.events[0].region == "eu-west-1"
    assert rep_custom.cost.egress_warning_bytes == 1024

    # P2-3: Cached server x-amz-bucket-region (ap-south-1) wins over subsequent default client region (us-east-1)
    rec_r = TraceRecorder(PolicyConfig(compute_region="us-east-1"), command=["boto3-region-cache"])
    p_s3 = ParsedStorageRequest(
        provider="s3",
        bucket="cross-bkt",
        key="k.parquet",
        uri="s3://cross-bkt/k.parquet",
        prefix="s3://cross-bkt/",
        operation="GET",
        raw_operation="GetObject",
        is_mutating=False,
        region="us-east-1",
    )
    _record_on_all(
        [rec_r],
        {},
        parsed=p_s3,
        bytes_read=100,
        bytes_written=0,
        status_code=200,
        duration_ms=1.0,
        caller=("job.py", 1, "f"),
        hook_source="botocore",
        upload_id="",
        region_override="ap-south-1",
    )
    _record_on_all(
        [rec_r],
        {},
        parsed=p_s3,
        bytes_read=100,
        bytes_written=0,
        status_code=200,
        duration_ms=1.0,
        caller=("job.py", 2, "f"),
        hook_source="botocore",
        upload_id="",
        region_override="",
    )
    evs_r = rec_r.events()
    assert [e.region for e in evs_r] == ["ap-south-1", "ap-south-1"]

    # P2-4: _cmd_report rejects non-string values like {"s3://b": true} in policy.bucket_regions
    d_bad_reg = rep_base.to_dict()
    d_bad_reg["policy"]["bucket_regions"] = {"s3://b": True}
    tr_bad_reg = tmp_path / "bad-bucket-regions.json"
    tr_bad_reg.write_text(json.dumps(d_bad_reg), encoding="utf-8")
    p_bad_reg = subprocess.run(
        [sys.executable, "-m", "buckettrace.cli", "report", str(tr_bad_reg)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_bad_reg.returncode == 2
    assert "must be strings" in p_bad_reg.stderr

    # P2-5: 3 niche CLI wrapper forms caught
    for niche_cmd in (
        ["env", "-vSpython3 -I job.py"],
        ["env", "-vS", "python3 -I job.py"],
        ["uv", "run", "--group", "dev", "python3", "-I", "job.py"],
        ["uv", "run", "--extra", "aws", "--package", "app", "python3", "-I", "job.py"],
        ["sh", "-c", "if true; then python3 -I job.py; fi"],
    ):
        assert _check_python_isolation_flags(niche_cmd) is True, f"P2-5 missed: {niche_cmd}"
    assert _check_python_isolation_flags(["uv", "run", "--group", "dev", "python3", "job.py"]) is False

    # P2-6: HTML strict r.instrumented === true, no 'pass' class when nativeMods > 0, _md_code escaping, 8-decimal tiny diff
    html_p6 = render_html_report(rep_base)
    assert "const isInstrumented = r.instrumented === true;" in html_p6
    assert "else if (isInstrumented && nativeMods.length === 0)" in html_p6

    rep_weird_mod = analyze_events(
        [],
        policy=PolicyConfig(read_only=True),
        command=["python"],
        duration_seconds=0.1,
        child_exit_code=0,
        tool_version="0.1.0",
        unmonitored_native_modules=["polars`bad"],
    )
    md_p6 = render_markdown_report(rep_weird_mod)
    assert "`polars'bad`" in md_p6

    d_tiny = diff_report_dicts(
        {"summary": {"total_calls": 0}, "cost": {"total_run_cost_usd": 0.0, "projected_monthly_cost_usd": 0.0}},
        {"summary": {"total_calls": 1}, "cost": {"total_run_cost_usd": 4e-7, "projected_monthly_cost_usd": 0.000012}},
        max_cost_delta_usd=1e-7,
    )
    assert d_tiny["regressed"] is True
    assert any("+$0.00000040" in msg for msg in d_tiny["regressions"])
    assert "+0.00000040 USD/run" in render_diff_terminal(d_tiny)

