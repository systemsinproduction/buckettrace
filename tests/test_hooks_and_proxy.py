"""End-to-end integration tests for Python hooks, CLI subprocess tracing, proxy, and pytest plugin."""

from __future__ import annotations

import http.server
import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

import buckettrace
from buckettrace.hooks import TraceRecorder
from buckettrace.models import BucketBudgetExceededError, BucketWriteBlockedError
from buckettrace.policy import PolicyConfig
from buckettrace.proxy import StorageEndpointProxy, validate_upstream_url


class _MockStorageServer:
    """Ephemeral 127.0.0.1 HTTP server mimicking S3/GCS REST responses."""

    def __init__(self) -> None:
        self.received: list[tuple[str, str, int]] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _record(self) -> bytes:
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length > 0 else b""
                with parent._lock:
                    parent.received.append((self.command, self.path, len(body)))
                return body

            def do_GET(self) -> None:
                self._record()
                payload = b"x" * 2048
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_HEAD(self) -> None:
                self._record()
                self.send_response(200)
                self.send_header("Content-Length", "2048")
                self.end_headers()

            def do_PUT(self) -> None:
                self._record()
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_DELETE(self) -> None:
                self._record()
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _MockStorageServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)


def test_guard_context_blocks_write_before_wire_and_attributes_caller() -> None:
    with _MockStorageServer() as srv:
        with buckettrace.guard(
            deny_write=["s3://prod-*"],
            custom_hosts=[f"127.0.0.1:{srv.port}"],
            raise_on_budget=False,
        ) as session:
            # Allowed GET
            with urllib.request.urlopen(f"{srv.url}/prod-lake/data/file.parquet") as resp:
                assert resp.status == 200
                assert len(resp.read()) == 2048

            # Allowed scratch PUT
            req_ok = urllib.request.Request(
                f"{srv.url}/scratch-dev/out.parquet", data=b"hello-scratch", method="PUT"
            )
            with urllib.request.urlopen(req_ok) as resp:
                assert resp.status == 200

            # Blocked prod PUT — MUST raise before contacting server
            req_bad = urllib.request.Request(
                f"{srv.url}/prod-lake/data/overwrite.parquet",
                data=b"DANGER-OVERWRITE",
                method="PUT",
            )
            with pytest.raises(BucketWriteBlockedError) as exc_info:
                urllib.request.urlopen(req_bad)
            assert "s3://prod-lake/data/overwrite.parquet" in str(exc_info.value)

        # Verify server NEVER saw the blocked prod PUT!
        mutating_prod = [r for r in srv.received if r[0] == "PUT" and "prod-lake" in r[1]]
        assert mutating_prod == []

        rep = session.report
        assert rep.status == "BLOCKED"
        assert rep.blocked_calls == 1
        assert rep.bytes_prevented == len(b"DANGER-OVERWRITE")
        assert rep.bytes_read == 2048
        assert rep.bytes_written == len(b"hello-scratch")
        assert rep.receipt.verified_zero_protected_writes is True
        # Caller attribution points to this test file
        blocked = [e for e in rep.events if e.blocked][0]
        assert "test_hooks_and_proxy.py" in blocked.caller_file


def test_guard_audit_mode_and_budget_enforcement() -> None:
    with _MockStorageServer() as srv:
        # Audit mode allows write through while marking would_block=True and receipt unverified
        with buckettrace.guard(
            deny_write=["s3://prod-*"],
            mode="audit",
            custom_hosts=[f"127.0.0.1:{srv.port}"],
            raise_on_budget=False,
        ) as session:
            req = urllib.request.Request(
                f"{srv.url}/prod-lake/audit.parquet", data=b"abc", method="PUT"
            )
            with urllib.request.urlopen(req) as resp:
                assert resp.status == 200

        rep = session.report
        assert rep.status == "AUDIT_VIOLATION"
        assert rep.would_block_calls == 1
        assert rep.receipt.verified_zero_protected_writes is False

        # Budget violation raises BucketBudgetExceededError on clean exit
        with pytest.raises(BucketBudgetExceededError):
            with buckettrace.guard(
                custom_hosts=[f"127.0.0.1:{srv.port}"],
                max_head=1,
                raise_on_budget=True,
            ):
                for idx in range(3):
                    req = urllib.request.Request(
                        f"{srv.url}/scratch/k{idx}.parquet", method="HEAD"
                    )
                    with urllib.request.urlopen(req):
                        pass


def test_cli_run_wraps_unmodified_python_and_grandchild_subprocess(tmp_path: Path) -> None:
    with _MockStorageServer() as srv:
        grandchild = tmp_path / "worker.py"
        grandchild.write_text(
            f"""
import urllib.request
req = urllib.request.Request("{srv.url}/scratch-dev/part.parquet", data=b"ok", method="PUT")
with urllib.request.urlopen(req):
    pass
""",
            encoding="utf-8",
        )
        parent_script = tmp_path / "job.py"
        parent_script.write_text(
            f"""
import subprocess, sys, urllib.request
with urllib.request.urlopen("{srv.url}/prod-lake/input.parquet"):
    pass
subprocess.run([sys.executable, {str(grandchild)!r}], check=True)
# Trigger blocked write
req = urllib.request.Request("{srv.url}/prod-lake/bad.parquet", data=b"nope", method="PUT")
urllib.request.urlopen(req)
""",
            encoding="utf-8",
        )

        json_out = tmp_path / "trace.json"
        receipt_out = tmp_path / "receipt.json"
        html_out = tmp_path / "report.html"

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "buckettrace.cli",
                "run",
                "--deny-write",
                "s3://prod-*",
                "--custom-host",
                f"127.0.0.1:{srv.port}",
                "--json-out",
                str(json_out),
                "--receipt-out",
                str(receipt_out),
                "--html-out",
                str(html_out),
                "--",
                sys.executable,
                str(parent_script),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        # Blocked write -> fail-closed exit code 2
        assert proc.returncode == 2
        assert json_out.is_file()
        assert receipt_out.is_file()
        assert html_out.is_file()

        data = json.loads(json_out.read_text(encoding="utf-8"))
        # Captured parent GET + grandchild PUT + parent blocked PUT!
        assert data["summary"]["get_calls"] == 1
        assert data["summary"]["put_calls"] == 1
        assert data["summary"]["blocked_calls"] == 1
        # Mock server received zero writes to prod-lake!
        assert not any(r[0] == "PUT" and "prod-lake" in r[1] for r in srv.received)

        # Receipt verifies cleanly offline
        ver = subprocess.run(
            [sys.executable, "-m", "buckettrace.cli", "verify-receipt", str(receipt_out)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert ver.returncode == 0
        assert "VERIFIED" in ver.stdout


def test_loopback_proxy_blocks_prod_writes_and_ssrf() -> None:
    with pytest.raises(ValueError, match="metadata"):
        validate_upstream_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(ValueError, match="metadata"):
        validate_upstream_url("http://metadata.google.internal/computeMetadata/v1/")

    with _MockStorageServer() as upstream:
        policy = PolicyConfig(deny_write=["s3://prod-*", "gs://prod-*"])
        rec = TraceRecorder(policy, command=["proxy-test"])
        proxy = StorageEndpointProxy(upstream.url, rec)
        proxy.start()
        try:
            # Allowed read through proxy
            with urllib.request.urlopen(f"{proxy.endpoint_url}/prod-lake/ok.parquet") as r:
                assert r.status == 200
                assert len(r.read()) == 2048

            # Blocked S3 PUT -> 403 XML AccessDenied, upstream untouched
            req = urllib.request.Request(
                f"{proxy.endpoint_url}/prod-lake/blocked.parquet", data=b"boom", method="PUT"
            )
            with pytest.raises(urllib.error.HTTPError) as err:
                urllib.request.urlopen(req)
            try:
                assert err.value.code == 403
                assert b"AccessDenied" in err.value.read()
            finally:
                err.value.close()

            # Blocked GCS JSON POST -> 403 JSON
            gcs_req = urllib.request.Request(
                f"{proxy.endpoint_url}/upload/storage/v1/b/prod-gcs/o?name=bad.parquet",
                data=b"boom2",
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as err2:
                urllib.request.urlopen(gcs_req)
            try:
                assert err2.value.code == 403
                body = json.loads(err2.value.read().decode("utf-8"))
                assert body["error"]["code"] == 403
            finally:
                err2.value.close()
        finally:
            proxy.stop()

        assert not any(r[0] in {"PUT", "POST"} for r in upstream.received)
        rep = rec.build_report()
        assert rep.blocked_calls == 2
        assert rep.get_calls == 1
        assert rep.receipt.verified_zero_protected_writes is True


def test_pytest_plugin_integration(tmp_path: Path) -> None:
    with _MockStorageServer() as srv:
        test_file = tmp_path / "test_sample_pipeline.py"
        test_file.write_text(
            f"""
import urllib.request

def test_reads_ok():
    for i in range(3):
        req = urllib.request.Request("{srv.url}/scratch-dev/k{{i}}.parquet", method="HEAD")
        with urllib.request.urlopen(req):
            pass
""",
            encoding="utf-8",
        )
        cfg_file = tmp_path / "bt.toml"
        cfg_file.write_text(
            f'schema_version = 1\n[guard]\ncustom_hosts = ["127.0.0.1:{srv.port}"]\n',
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                str(test_file),
                "--buckettrace",
                "--buckettrace-config",
                str(cfg_file),
                "--buckettrace-max-head",
                "1",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        # 3 HEAD calls exceeded --buckettrace-max-head 1 -> session fails!
        assert proc.returncode == 1
        assert "BUDGET VIOLATION" in proc.stdout
