"""Run the documented examples with the real SDKs against a local S3 server.

These tests need boto3, moto[server], s3fs, gcsfs, pandas, and pyarrow. They are skipped when one is
missing, unless BUCKETTRACE_REQUIRE_REAL_SDKS=1 is set, as in the `real-sdk-compat` CI job. Each test
runs its code in a fresh interpreter, because that is how the hooks meet the libraries in practice.
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import select
import socket
import ssl
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from tests.test_hooks_and_proxy import _MockStorageServer

NEEDED = (
    "boto3", "moto", "flask", "s3fs", "gcsfs", "pandas", "pyarrow", "google.cloud.storage", "aiohttp",
    "httpx", "httpx2", "httpcore", "tornado",
)  # fmt: skip


def _missing() -> list[str]:
    missing = []
    for name in NEEDED:
        try:
            if importlib.util.find_spec(name) is None:
                missing.append(name)
        except ModuleNotFoundError:
            missing.append(name)
    return missing


if _missing() and os.environ.get("BUCKETTRACE_REQUIRE_REAL_SDKS") != "1":
    pytest.skip(f"not installed: {', '.join(_missing())}", allow_module_level=True)


def test_every_sdk_is_installed() -> None:
    assert _missing() == []


@pytest.fixture(scope="module")
def s3() -> Iterator[tuple[str, Any]]:
    import boto3
    from moto.server import ThreadedMotoServer

    server = ThreadedMotoServer(ip_address="127.0.0.1", port=0)
    server.start()
    host, port = server.get_host_and_port()
    url = f"http://{host}:{port}"
    client = boto3.client(
        "s3", endpoint_url=url, region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y"
    )
    for bucket in ("prod-lake", "scratch"):
        client.create_bucket(Bucket=bucket)
    yield url, client
    server.stop()


def _keys(client: Any, bucket: str) -> list[str]:
    return [o["Key"] for o in client.list_objects_v2(Bucket=bucket).get("Contents", [])]


def _trace(
    tmp_path: Path, url: str, code: str, *args: str, **variables: str
) -> tuple[int, str, dict[str, Any]]:
    script, trace = tmp_path / "job.py", tmp_path / "trace.json"
    script.write_text(code, encoding="utf-8")
    env = {
        **os.environ,
        "AWS_ACCESS_KEY_ID": "x",
        "AWS_SECRET_ACCESS_KEY": "y",
        "AWS_DEFAULT_REGION": "us-east-1",
        **({"AWS_ENDPOINT_URL": url} if url else {}),
        **variables,
    }
    where = ["--custom-host", urlsplit(url).netloc] if url else []
    proc = subprocess.run(
        [
            sys.executable, "-m", "buckettrace.cli", "run", "--deny-write", "s3://prod-*", *where,
            "--json-out", str(trace), *args, "--", sys.executable, str(script),
        ],
        capture_output=True, text=True, check=False, env=env, timeout=120,
    )  # fmt: skip
    return proc.returncode, proc.stdout + proc.stderr, json.loads(trace.read_text(encoding="utf-8"))


def _callers(data: dict[str, Any]) -> set[tuple[str, int]]:
    return {(Path(e["caller_file"]).name, e["caller_line"]) for e in data["events"]}


# S3FileSystem() ignores AWS_ENDPOINT_URL, so without this the tests would talk to AWS
LOCAL_S3 = (
    "import os\n"
    "def local_s3():\n"
    "    host = os.environ['AWS_ENDPOINT_URL'].split('//')[1]\n"
    "    return pf.S3FileSystem(endpoint_override=host, scheme='http', region='us-east-1')\n"
)
FRAME = "import pandas as pd\ndf = pd.DataFrame({'id': [1, 2, 3]})\n"


@pytest.mark.parametrize(
    "write",
    [
        "df.to_parquet('s3://prod-lake/customers/part-000.parquet')",  # The README example
        "df.to_parquet('s3://prod-lake/by-id', partition_cols=['id'])",
        "df.to_parquet('s3://prod-lake/part.parquet', storage_options={})",
        "df.to_csv('s3://prod-lake/part.csv')",
    ],
)
def test_pandas_write_to_protected_bucket_is_blocked(s3: Any, tmp_path: Path, write: str) -> None:
    """In 0.1.0 the first example reached the bucket, and the run reported CLEAN with 0 calls."""
    url, client = s3
    code, output, data = _trace(tmp_path, url, FRAME + write)
    assert _keys(client, "prod-lake") == []
    assert code == 2 and "BucketWriteBlockedError" in output
    assert data["status"] == "BLOCKED"
    # pyarrow writes the partitions from several threads, and may give up after the first error
    assert data["summary"]["blocked_calls"] in ({1, 2, 3} if "partition_cols" in write else {1})
    assert _callers(data) == {("job.py", 3)}
    assert data["receipt"]["verified_zero_protected_writes"] is True


def test_pandas_read_is_counted_or_reported(s3: Any, tmp_path: Path) -> None:
    url, _ = s3
    path = "s3://scratch/events/part.parquet"
    code, output, data = _trace(tmp_path, url, FRAME + f"df.to_parquet({path!r})\npd.read_parquet({path!r})\n")
    assert (code, data["status"], data["uncounted_clients"]) == (0, "INCOMPLETE", ["pyarrow.fs"])
    assert "storage_options={}" in output
    # A limit on requests cannot be judged here, so it must not pass
    code, output, _ = _trace(tmp_path, url, FRAME + f"pd.read_parquet({path!r})\n", "--max-list", "50")
    assert code == 2 and "max_list cannot be checked" in output
    # Through s3fs every request is counted
    code, _, data = _trace(
        tmp_path, url, FRAME + f"pd.read_parquet({path!r}, storage_options={{}})\n", "--max-list", "50"
    )
    assert (code, data["uncounted_clients"]) == (0, [])
    assert data["summary"]["total_calls"] > 0
    # pyarrow reads from threads that it starts in C++; those calls belong to this line too
    assert _callers(data) == {("job.py", 3)}


@pytest.mark.parametrize(
    "write",
    [
        "pq.write_table(t, 's3://prod-lake/a.parquet')",
        "pq.write_table(t, 'prod-lake/a.parquet', filesystem=local_s3())",
        "ds.write_dataset(t, 's3://prod-lake/ds', format='parquet')",
        "local_s3().delete_dir('prod-lake')",
        "pf.copy_files('s3://scratch/seed', 's3://prod-lake/copy')",
    ],
)
def test_pyarrow_writes_are_blocked(s3: Any, tmp_path: Path, write: str) -> None:
    url, client = s3
    client.put_object(Bucket="scratch", Key="seed/a", Body=b"1")
    head = (
        "import pyarrow as pa, pyarrow.fs as pf, pyarrow.dataset as ds, pyarrow.parquet as pq\n"
        "t = pa.table({'a': [1]})\n" + LOCAL_S3
    )
    _, output, data = _trace(tmp_path, url, head + write)
    assert "BucketWriteBlockedError" in output
    assert data["summary"]["blocked_calls"] >= 1
    assert _keys(client, "prod-lake") == []


def test_pyarrow_filesystems_behave_like_the_originals(s3: Any, tmp_path: Path) -> None:
    url, _ = s3
    code, output, _ = _trace(
        tmp_path,
        url,
        "import pickle, pyarrow as pa, pyarrow.dataset as ds, pyarrow.fs as pf, pyarrow.parquet as pq\n"
        + LOCAL_S3 +
        "assert pf.S3FileSystem(region='eu-west-1').region == 'eu-west-1'\n"
        "fs = local_s3()\n"
        "assert isinstance(fs, pf.S3FileSystem) and isinstance(fs, pf.FileSystem)\n"
        "assert not isinstance(pf.LocalFileSystem(), pf.S3FileSystem)\n"
        "assert issubclass(pf.LocalFileSystem, pf.FileSystem)\n"
        "assert fs.type_name == 's3'\n"
        "assert pickle.loads(pickle.dumps(fs)) == fs\n"
        "pq.write_table(pa.table({'a': [1, 2]}), 'scratch/t/x.parquet', filesystem=fs)\n"
        "assert pq.read_table('scratch/t', filesystem=fs).num_rows == 2\n"
        "assert [f.base_name for f in fs.get_file_info(pf.FileSelector('scratch/t'))] == ['x.parquet']\n"
        "data = pickle.loads(pickle.dumps(ds.dataset('scratch/t', filesystem=fs)))\n"
        "assert data.count_rows() == 2 and isinstance(data.filesystem, pf.S3FileSystem)\n"
        "assert type(pf.S3FileSystem.from_uri('s3://scratch/t')[0]) is type(fs)\n"
        "fs.delete_file('scratch/t/x.parquet')\n"
        "print('all good')\n",
    )
    assert code == 0 and "all good" in output, output


def test_call_sites_of_real_sdks(s3: Any, tmp_path: Path) -> None:
    """0.1.0 reported s3fs/core.py and botocore/client.py for the calls on lines 6 to 10."""
    url, _ = s3
    code, output, data = _trace(
        tmp_path,
        url,
        "import boto3, s3fs, tempfile, os\n"
        "from concurrent.futures import ThreadPoolExecutor\n"
        "s3, fs = boto3.client('s3'), s3fs.S3FileSystem()\n"
        "big = os.path.join(tempfile.mkdtemp(), 'big')\n"
        "open(big, 'wb').write(b'x' * 9_000_000)\n"
        "s3.upload_file(big, 'scratch', 'big')\n"
        "s3.download_file('scratch', 'big', big)\n"
        "fs.pipe('scratch/p', b'1')\n"
        "fs.exists('scratch/p')\n"
        "list(ThreadPoolExecutor(2).map(lambda k: s3.head_object(Bucket='scratch', Key=k), ['p', 'big']))\n",
    )
    assert code == 0, output
    assert _callers(data) == {("job.py", line) for line in (6, 7, 8, 9, 10)}
    assert data["summary"]["put_calls"] == 1 and data["summary"]["other_mutating_calls"] >= 4


@pytest.mark.parametrize("module", ["google.cloud.storage", "gcsfs", "s3fs", "pyarrow.parquet", "boto3"])
def test_importing_an_sdk_does_not_spoil_the_receipt(s3: Any, tmp_path: Path, module: str) -> None:
    """0.1.0 could never verify a run that imported google-cloud-storage, gcsfs, or pyarrow.parquet."""
    code, output, data = _trace(tmp_path, s3[0], f"import {module}\n")
    assert (code, data["status"]) == (0, "CLEAN"), output
    assert data["receipt"]["verified_zero_protected_writes"] is True


def test_retries_count_as_requests() -> None:
    import boto3
    from botocore.config import Config

    import buckettrace

    seen: list[str] = []

    class Busy(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            seen.append(self.path)
            self.send_response(503 if len(seen) < 3 else 200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Busy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    client = boto3.client(
        "s3", endpoint_url=f"http://127.0.0.1:{server.server_address[1]}", region_name="us-east-1",
        aws_access_key_id="x", aws_secret_access_key="y",
        config=Config(retries={"mode": "standard", "max_attempts": 4}),
    )  # fmt: skip
    try:
        with buckettrace.guard() as session:
            client.head_object(Bucket="scratch", Key="a")
    finally:
        server.shutdown()
        server.server_close()
    assert session.report.head_calls == len(seen) == 3


@pytest.mark.parametrize("client", ["requests", "httpx", "aiohttp"])
def test_writes_from_inside_a_streaming_upload_are_blocked(s3: Any, tmp_path: Path, client: str) -> None:
    url, real = s3
    code = (
        "import asyncio, sys, boto3, requests, httpx, aiohttp\n"
        "s3 = boto3.client('s3')\n"
        "def body():\n    s3.put_object(Bucket='prod-lake', Key='inner', Body=b'x'); yield b'1'\n"
        "async def abody():\n    s3.put_object(Bucket='prod-lake', Key='inner', Body=b'x'); yield b'1'\n"
        "async def send(url):\n"
        "    async with aiohttp.ClientSession() as session: await session.put(url, data=abody())\n"
        f"url = {url + '/scratch/outer'!r}\n"
        "{'requests': lambda: requests.put(url, data=body()), 'httpx': lambda: httpx.put(url, content=body()),\n"
        f" 'aiohttp': lambda: asyncio.run(send(url))}}[{client!r}]()\n"
    )
    _, output, data = _trace(tmp_path, url, code)
    assert _keys(real, "prod-lake") == []
    assert data["summary"]["blocked_calls"] == 1, output


class _SignatureServer(http.server.BaseHTTPRequestHandler):
    """Stores objects, but only for requests whose AWS signature matches, like MinIO."""

    objects: dict[str, bytes] = {}

    def _handle(self) -> None:
        from botocore.auth import S3SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.credentials import Credentials

        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        given = self.headers["Authorization"]
        signed = given.split("SignedHeaders=")[1].split(",")[0].split(";")
        request = AWSRequest(self.command, f"http://{self.headers['Host']}{self.path}", data=body)
        for name in signed:
            request.headers[name] = self.headers[name]
        request.context["timestamp"] = self.headers["X-Amz-Date"]
        auth = S3SigV4Auth(Credentials("key", "secret"), "s3", "us-east-1")
        text = auth.string_to_sign(request, auth.canonical_request(request))
        valid = given.endswith(f"Signature={auth.signature(text, request)}")
        if valid and self.command == "PUT":
            self.objects[self.path] = body
        answer = self.objects.get(self.path, b"") if self.command == "GET" else b""
        self.send_response(200 if valid else 403)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    do_GET = do_PUT = _handle

    def log_message(self, *args: Any) -> None:
        return


def test_pyarrow_through_the_proxy_is_counted_once(s3: Any, tmp_path: Path) -> None:
    url, _ = s3
    code, output, data = _trace(
        tmp_path,
        url,
        "import pyarrow as pa, pyarrow.parquet as pq\n"
        "pq.write_table(pa.table({'a': [1]}), 's3://scratch/once/a.parquet')\n",
        "--proxy-upstream",
        url,
    )
    assert code == 0, output
    assert {e["hook_source"] for e in data["events"]} == {"proxy"}
    assert (data["uncounted_clients"], data["status"]) == ([], "CLEAN")
    # A client that goes around the proxy is checked, and reported as not counted
    direct = (
        "import pyarrow.fs as pf\n"
        f"fs = pf.S3FileSystem(endpoint_override={urlsplit(url).netloc!r}, scheme='http', region='us-east-1')\n"
    )
    _, _, data = _trace(
        tmp_path, url, direct + "fs.open_output_stream('prod-lake/a')\n", "--proxy-upstream", url
    )
    assert (data["summary"]["blocked_calls"], data["uncounted_clients"]) == (1, [])
    _, _, data = _trace(
        tmp_path, url, direct + "fs.get_file_info('scratch/once/a.parquet')\n", "--proxy-upstream", url
    )
    assert (data["summary"]["total_calls"], data["uncounted_clients"]) == (0, ["pyarrow.fs"])


def test_proxy_works_with_a_server_that_checks_signatures(tmp_path: Path) -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SignatureServer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    job = tmp_path / "job.py"
    job.write_text(
        "import boto3\ns3 = boto3.client('s3')\n"
        "s3.put_object(Bucket='scratch', Key='a', Body=b'hello')\n"
        "print(s3.get_object(Bucket='scratch', Key='a')['Body'].read())\n"
        "s3.put_object(Bucket='prod-lake', Key='a', Body=b'hello')\n",
        encoding="utf-8",
    )
    env = {
        **os.environ,
        "AWS_ACCESS_KEY_ID": "key",
        "AWS_SECRET_ACCESS_KEY": "secret",
        "AWS_DEFAULT_REGION": "us-east-1",
    }
    try:
        proc = subprocess.run(
            [
                sys.executable, "-m", "buckettrace.cli", "run", "--deny-write", "s3://prod-*",
                "--proxy-upstream", f"http://127.0.0.1:{server.server_address[1]}",
                "--", sys.executable, str(job),
            ],
            capture_output=True, text=True, check=False, env=env, timeout=120,
        )  # fmt: skip
    finally:
        server.shutdown()
        server.server_close()
    assert "b'hello'" in proc.stdout, proc.stderr
    assert "BucketWriteBlockedError" in proc.stderr
    assert list(_SignatureServer.objects) == ["/scratch/a"]


@pytest.fixture()
def redirecting() -> Iterator[tuple[int, list[tuple[str, str]]]]:
    """`localhost` stands for a download portal that sends clients on to the storage host 127.0.0.1."""
    received: list[tuple[str, str]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _answer(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            host = self.headers["Host"].split(":")[0]
            received.append((self.command, f"{host}{self.path}"))
            self.send_response(307 if host == "localhost" else 200)
            if host == "localhost":
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}{self.path}")  # type: ignore[attr-defined]
            self.send_header("Content-Length", "5")
            self.end_headers()
            self.wfile.write(b"a,b,c")

        do_GET = do_PUT = _answer

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port, received
    server.shutdown()
    server.server_close()


REDIRECTS = {
    "aiohttp": """
async def main():
    async with aiohttp.ClientSession() as s:
        async with s.request(METHOD, URL, data=BODY) as r: print(r.status, await r.read())
asyncio.run(main())
""",
    "httpx": "r = httpx.request(METHOD, URL, content=BODY, follow_redirects=True); print(r.status_code, r.content)\n",
    "requests": "r = requests.request(METHOD, URL, data=BODY); print(r.status_code, r.content)\n",
    "tornado": """
from tornado.httpclient import AsyncHTTPClient, HTTPClient, HTTPRequest
r = HTTPClient().fetch(HTTPRequest(URL, method=METHOD, body=BODY)); print(r.code, r.body)
""",
}


@pytest.mark.parametrize("client", sorted(REDIRECTS))
def test_redirects_from_other_sites_to_storage(redirecting: Any, tmp_path: Path, client: str) -> None:
    """aiohttp crashed here, because a hook had looked at the headers before they had arrived."""
    port, received = redirecting

    def run(method: str, path: str) -> tuple[int, str, dict[str, Any]]:
        head = (
            f"import asyncio, {client}\n"
            f"METHOD, URL, BODY = {method!r}, 'http://localhost:{port}{path}', {None if method == 'GET' else b'x'!r}\n"
        )
        return _trace(tmp_path, f"http://127.0.0.1:{port}", head + REDIRECTS[client])

    code, output, data = run("GET", "/scratch/a.csv")
    assert code == 0 and "200 b'a,b,c'" in output, output
    assert [(e["uri"], e["status_code"], e["bytes_read"]) for e in data["events"]] == [
        ("s3://scratch/a.csv", 200, 5)
    ]
    assert received == [("GET", "localhost/scratch/a.csv"), ("GET", "127.0.0.1/scratch/a.csv")]
    received.clear()
    code, output, data = run("PUT", "/prod-lake/a.csv")
    assert code == 2 and "BucketWriteBlockedError" in output, output
    assert received == [("PUT", "localhost/prod-lake/a.csv")]


@pytest.mark.parametrize(
    "send",
    [
        "print(httpcore.request(METHOD, URL, content=b'x').status)",
        "async def main():\n"
        "    async with httpcore.AsyncConnectionPool() as pool:\n"
        "        print((await pool.request(METHOD, URL, content=b'x')).status)\n"
        "asyncio.run(main())",
    ],
)
def test_httpcore_on_its_own_is_checked_and_counted(redirecting: Any, tmp_path: Path, send: str) -> None:
    port, received = redirecting
    url = f"http://127.0.0.1:{port}"
    for bucket, expected in (("scratch", 0), ("prod-lake", 2)):
        head = f"import asyncio, httpcore\nMETHOD, URL = 'PUT', '{url}/{bucket}/a'\n"
        code, output, data = _trace(tmp_path, url, head + send)
        assert code == expected, output
        assert [e["hook_source"] for e in data["events"]] == ["httpcore"]
    assert received == [("PUT", "127.0.0.1/scratch/a")]


def test_object_names_with_percent_signs(s3: Any, tmp_path: Path) -> None:
    """Spark and Hive write `ts=00%3A00` into names. Such a rule never matched and calls counted twice."""
    url, client = s3
    code = (
        "import boto3, s3fs\n"
        "key = 'events/ts=00%3A00/part-0'\n"
        "s3 = boto3.client('s3')\n"
        "s3.put_object(Bucket='scratch', Key=key, Body=b'1')\n"
        "s3.head_object(Bucket='scratch', Key=key)\n"
        "s3fs.S3FileSystem(use_listings_cache=False).info('scratch/' + key)\n"
    )
    rule = "s3://scratch/events/ts=00%3A00/*"
    status, output, data = _trace(tmp_path, url, code, "--allow-write", rule)
    assert status == 0, output
    assert {e["uri"] for e in data["events"]} == {"s3://scratch/events/ts=00%3A00/part-0"}
    assert [e["operation"] for e in data["events"]] == ["PUT", "HEAD", "HEAD"]  # Once per call
    status, output, _ = _trace(tmp_path, url, code, "--deny-write", rule)
    assert status == 2 and "BucketWriteBlockedError" in output
    client.delete_object(Bucket="scratch", Key="events/ts=00%3A00/part-0")


@pytest.mark.parametrize("rule", [("--deny-write", "s3://scratch/prod/*"), ("--allow-write", "s3://scratch/ok/*")])
def test_requests_that_name_objects_in_their_body(s3: Any, tmp_path: Path, rule: tuple[str, str]) -> None:
    """urllib3 2 sends the body after the headers. The hook below it took the name for unknown, blocked the
    request because of a folder rule, and counted it twice without one."""
    url, client = s3
    client.put_object(Bucket="scratch", Key="ok/old", Body=b"x")
    code = (
        "import boto3, requests\n"
        "s3 = boto3.client('s3')\n"
        "s3.delete_objects(Bucket='scratch', Delete={'Objects': [{'Key': 'ok/old'}]})\n"
        "post = s3.generate_presigned_post('scratch', 'ok/form')\n"
        "print(requests.post(post['url'], data=post['fields'], files={'file': b'x'}).status_code)\n"
        "url = s3.generate_presigned_url('put_object', {'Bucket': 'scratch', 'Key': 'ok/day=1/a b'})\n"
        "print(requests.put(url, data=b'x').status_code)\n"
    )
    status, output, data = _trace(tmp_path, url, code, *rule)
    assert status == 0, output
    assert [(e["operation"], e["key"]) for e in data["events"]] == [
        ("DELETE", "ok/old"), ("PUT", "ok/form"), ("PUT", "ok/day=1/a b"),
    ]  # fmt: skip
    blocked = code.replace("ok/old", "prod/old")
    status, output, _ = _trace(tmp_path, url, blocked, *rule)
    assert status == 2 and "BucketWriteBlockedError" in output
    client.delete_objects(Bucket="scratch", Delete={"Objects": [{"Key": "ok/form"}, {"Key": "ok/day=1/a b"}]})


@pytest.fixture()
def flaky() -> Iterator[tuple[int, list[str]]]:
    """Answers GCS and S3 requests with an empty object, and drops the connection for keys with `drop`."""
    received: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _answer(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            received.append(f"{self.command} {self.path}")
            if "drop" in self.path:
                self.close_connection = True
                return
            answer = b"{}" if b"name" in body or "storage/v1" in self.path else b""
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = _answer

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port, received
    server.shutdown()
    server.server_close()


def test_google_uploads_under_a_folder_rule(flaky: Any, tmp_path: Path) -> None:
    port, received = flaky
    code = (
        "from google.auth.credentials import AnonymousCredentials\n"
        "from google.cloud import storage\n"
        f"client = storage.Client('p', AnonymousCredentials(), client_options={{'api_endpoint': 'http://127.0.0.1:{port}'}})\n"
        "client.bucket('lake').blob('ok/a').upload_from_string(b'x')\n"
        "import gcsfs\n"
        f"fs = gcsfs.GCSFileSystem(token='anon', project='p', endpoint_url='http://127.0.0.1:{port}')\n"
        "fs.cat_file('lake/day=1/part 0.csv')\n"
    )
    status, output, data = _trace(tmp_path, f"http://127.0.0.1:{port}", code, "--deny-write", "gs://lake/prod/*")
    assert status == 0, output
    seen = {(e["operation"], e["key"]) for e in data["events"]}
    assert {("PUT", "ok/a"), ("GET", "day=1/part 0.csv")} <= seen
    assert len(data["events"]) == len(received), received


@pytest.mark.parametrize(
    "read",
    [
        "boto3.client('s3', config=Config(retries={'max_attempts': 2})).get_object(Bucket='lake', Key='drop')",
        "asyncio.run(aio('/lake/drop'))",
        "s3fs.S3FileSystem(config_kwargs={'retries': {'max_attempts': 1}}).cat_file('lake/drop')",
        "requests.get(BASE + '/lake/drop')",
    ],
)
def test_attempts_without_an_answer_are_counted(flaky: Any, tmp_path: Path, read: str) -> None:
    port, received = flaky
    code = (
        "import asyncio, aiohttp, boto3, requests, s3fs\n"
        "from botocore.config import Config\n"
        f"BASE = 'http://127.0.0.1:{port}'\n"
        "async def aio(path):\n"
        "    async with aiohttp.ClientSession() as s:\n"
        "        async with s.get(BASE + path) as r: await r.read()\n"
        f"try: {read}\n"
        "except Exception as exc: print(type(exc).__name__)\n"
    )
    _, output, data = _trace(tmp_path, f"http://127.0.0.1:{port}", code)
    assert received, output
    assert len(data["events"]) == len(received), output


# --- The real host names over HTTPS ----------------------------------------------------------


def _certificate(folder: Path) -> tuple[Path, Path]:
    """A certificate for the cloud's host names, and the authority that has signed it."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    start = datetime.now(timezone.utc) - timedelta(days=1)
    names = [
        "storage.googleapis.com", "s3.amazonaws.com", "*.s3.amazonaws.com", "*.s3.us-east-1.amazonaws.com",
        "*.s3-accesspoint.us-east-1.amazonaws.com",
    ]  # fmt: skip
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test authority")])

    def certificate(subject: str, public: Any, extensions: list[tuple[Any, bool]]) -> Any:
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
            .issuer_name(ca_name)
            .public_key(public)
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(start + timedelta(days=30))
        )
        for extension, critical in extensions:
            builder = builder.add_extension(extension, critical)
        return builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    signs = x509.KeyUsage(True, False, False, False, False, True, True, False, False)
    ca_id = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    authority, server = folder / "ca.pem", folder / "server.pem"
    authority.write_bytes(
        certificate(
            "test authority",
            ca_key.public_key(),
            [(x509.BasicConstraints(True, None), True), (signs, True), (ca_id, False)],
        )
    )
    issuer = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key())
    alternative = x509.SubjectAlternativeName([x509.DNSName(name) for name in names])
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    server.write_bytes(certificate("cloud", key.public_key(), [(alternative, False), (issuer, False)]) + private)
    return authority, server


# Every host name leads to this machine, and port 443 to the test server
CLOUD = """
import os, socket
HERE = '127.0.0.1'
def nearby(host, port, *args, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (HERE, {'https': 443}.get(port, int(port or 0))))]
def rerouted(connect):
    def call(self, address):
        return connect(self, (HERE, int(os.environ['CLOUD_PORT'])) if address == (HERE, 443) else address)
    return call
socket.getaddrinfo = nearby
socket.socket.connect, socket.socket.connect_ex = rerouted(socket.socket.connect), rerouted(socket.socket.connect_ex)
"""


@pytest.fixture(scope="module")
def cloud(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[dict[str, str], list[str]]]:
    """Answers for Google and AWS over HTTPS. A second port is a company proxy that passes CONNECT on."""
    authority, certificate = _certificate(tmp_path_factory.mktemp("cloud"))
    received: list[str] = []

    class Cloud(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _answer(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            received.append(f"{self.command} {self.headers['Host']}{self.path}")
            status, answer, extra = 200, b"", {"Content-Type": "application/json"}
            if self.path.startswith("/batch"):
                extra = {"Content-Type": "multipart/mixed; boundary=B"}
                answer = (
                    b"--B\r\nContent-Type: application/http\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n\r\n--B--"
                )
            elif "uploadType=resumable" in self.path and "upload_id" not in self.path:
                extra["Location"] = f"https://{self.headers['Host']}{self.path}&upload_id=1"
            elif "storage/v1" in self.path:
                answer = b'{"name": "x", "bucket": "lake"}'
            elif self.path.endswith("?delete"):
                extra, answer = {"Content-Type": "application/xml"}, b"<DeleteResult/>"
            self.send_response(status)
            for name, value in {**extra, "Content-Length": str(len(answer))}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(answer)

        do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = _answer

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Cloud)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)

    class CompanyProxy(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_CONNECT(self) -> None:
            with socket.create_connection(("127.0.0.1", server.server_port)) as target:
                self.send_response(200)
                self.end_headers()
                ends = {self.connection: target, target: self.connection}
                while True:
                    for ready in select.select(list(ends), [], [])[0]:
                        data = ready.recv(65536)
                        if not data:
                            return
                        ends[ready].sendall(data)

    proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CompanyProxy)
    for one in (server, proxy):
        one.daemon_threads = True
        threading.Thread(target=one.serve_forever, daemon=True).start()
    variables = {
        "CLOUD_PORT": str(server.server_port), "COMPANY_PROXY": f"http://127.0.0.1:{proxy.server_port}",
        **dict.fromkeys(("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "AWS_CA_BUNDLE"), str(authority)),
    }  # fmt: skip
    yield variables, received
    for one in (server, proxy):
        one.shutdown()
        one.server_close()


UPLOADS = """
import asyncio, io, aiohttp, boto3, httpx, requests, s3fs, urllib.request
from google.auth.credentials import AnonymousCredentials
from google.cloud import storage
s3 = boto3.client('s3')
s3.delete_objects(Bucket='lake', Delete={'Objects': [{'Key': 'ok/a'}]})
s3.put_object(Bucket='lake', Key='ok/b c', Body=b'x')
form = s3.generate_presigned_post('lake', 'ok/form')
requests.post(form['url'], data=form['fields'], files={'file': b'x'}).raise_for_status()
httpx.post(form['url'], data=form['fields'], files={'file': b'x'}).raise_for_status()
url = s3.generate_presigned_url('put_object', {'Bucket': 'lake', 'Key': 'ok/day=1/a b'})
urllib.request.urlopen(urllib.request.Request(url, data=b'x', method='PUT'))
async def aio():
    async with aiohttp.ClientSession() as session:
        data = aiohttp.FormData(form['fields'])
        data.add_field('file', b'x')
        (await session.post(form['url'], data=data)).raise_for_status()
        (await session.put(url, data=b'x')).raise_for_status()
asyncio.run(aio())
s3fs.S3FileSystem().pipe_file('lake/ok/pipe', b'x')
bucket = storage.Client('p', AnonymousCredentials()).bucket('lake')
bucket.blob('ok/simple').upload_from_string('x', checksum=None)
bucket.blob('ok/resumable', chunk_size=2**18).upload_from_file(io.BytesIO(b'x' * 300_000), checksum=None)
with bucket.client.batch(): bucket.blob('ok/old').delete()
"""


@pytest.mark.parametrize("rule", ["", "--deny-write", "--allow-write"])
def test_uploads_to_the_real_host_names(cloud: Any, tmp_path: Path, rule: str) -> None:
    """Over HTTPS every upload that names its object in the body was counted twice, and blocked by folder rules."""
    variables, received = cloud
    received.clear()
    folder = "prod" if rule == "--deny-write" else "ok"
    rules = [rule, f"s3://lake/{folder}/*", rule, f"gs://lake/{folder}/*"] if rule else []
    status, output, data = _trace(tmp_path, "", CLOUD + UPLOADS, *rules, **variables)
    assert status == 0, output
    assert len(data["events"]) == len(received) > 12, received
    assert {e["bucket"] for e in data["events"]} == {"lake"}
    assert data["receipt"]["verified_zero_protected_writes"] is True


def test_writes_to_protected_folders_over_https(cloud: Any, tmp_path: Path) -> None:
    variables, received = cloud
    received.clear()
    lines = UPLOADS.replace("ok/", "prod/").splitlines()
    first_write = next(i for i, line in enumerate(lines) if line.startswith("s3.delete_objects"))
    guarded = [f"try: {line}\nexcept Exception: pass" for line in lines[first_write:] if line.startswith(("s3.", "requ", "httpx", "bucket.", "s3fs", "urllib"))]
    code = "\n".join([*lines[:first_write], *(x for x in lines[first_write:] if x.startswith(("form", "url ", "bucket ="))), *guarded])
    _, output, data = _trace(
        tmp_path, "", CLOUD + code, "--deny-write", "s3://lake/prod/*", "--deny-write", "gs://lake/prod/*", **variables
    )
    assert received == [], output
    assert data["summary"]["blocked_calls"] >= len(guarded)


def test_access_points_named_by_their_arn(cloud: Any, tmp_path: Path) -> None:
    """The SDK gets an ARN and the request a host name. The rule names the ARN, and the call is one call."""
    variables, received = cloud
    received.clear()
    arn = "arn:aws:s3:us-east-1:123456789012:accesspoint/my-ap"
    code = f"import boto3\ns3 = boto3.client('s3')\ns3.put_object(Bucket={arn!r}, Key='a b', Body=b'x')\n"
    status, output, data = _trace(tmp_path, "", CLOUD + code, "--allow-write", f"s3://{arn}/*", **variables)
    assert (status, len(data["events"]), len(received)) == (0, 1, 1), output
    status, _, data = _trace(tmp_path, "", CLOUD + code, "--allow-write", "s3://other/*", **variables)
    assert (status, data["summary"]["blocked_calls"], len(received)) == (2, 1, 1)


def test_requests_through_a_company_proxy(cloud: Any, tmp_path: Path) -> None:
    """aiohttp asks the proxy for a connection first, and the hook took that for the request itself."""
    variables, received = cloud
    received.clear()
    proxy = {"HTTPS_PROXY": variables["COMPANY_PROXY"], "https_proxy": variables["COMPANY_PROXY"]}
    code = (
        "import asyncio, aiohttp, boto3, requests, s3fs\n"
        "s3fs.S3FileSystem().pipe_file('lake/ok/a', b'x')\n"
        "form = boto3.client('s3').generate_presigned_post('lake', 'ok/form')\n"
        "requests.post(form['url'], data=form['fields'], files={'file': b'x'}).raise_for_status()\n"
        "async def main():\n"
        "    async with aiohttp.ClientSession(trust_env=True) as session:\n"
        "        data = aiohttp.FormData(form['fields'])\n"
        "        data.add_field('file', b'x')\n"
        "        (await session.post(form['url'], data=data)).raise_for_status()\n"
        "asyncio.run(main())\n"
    )
    status, output, data = _trace(
        tmp_path, "", CLOUD + code, "--allow-write", "s3://lake/ok/*", **variables, **proxy
    )
    assert (status, len(data["events"]), len(received)) == (0, 3, 3), output


def test_requests_without_a_connection_are_not_counted(tmp_path: Path) -> None:
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{unused.getsockname()[1]}"
    code = f"""
import asyncio, aiohttp, boto3, httpcore, httpx, requests, s3fs, tornado.httpclient
from requests.adapters import HTTPAdapter
from urllib3.util import Retry
URL = {url + "/lake/a"!r}
again = requests.Session()
again.mount('http://', HTTPAdapter(max_retries=Retry(2, backoff_factor=0)))
async def with_aiohttp():
    async with aiohttp.ClientSession() as session: await session.get(URL)
async def with_httpx():
    async with httpx.AsyncClient() as client: await client.get(URL)
for call in (
    lambda: boto3.client('s3').get_object(Bucket='lake', Key='a'), lambda: again.get(URL), lambda: httpx.get(URL),
    lambda: asyncio.run(with_httpx()), lambda: httpcore.request('GET', URL), lambda: asyncio.run(with_aiohttp()),
    lambda: tornado.httpclient.HTTPClient().fetch(URL), lambda: s3fs.S3FileSystem().cat_file('lake/a'),
):
    try: call()
    except Exception as exc: print(type(exc).__name__)
"""
    _, output, data = _trace(tmp_path, url, code, AWS_MAX_ATTEMPTS="2")
    assert output.count("Error") >= 8, output
    assert data["events"] == []


@pytest.fixture()
def tired() -> Iterator[tuple[str, list[str]]]:
    """Answers the first two requests for each key with `busy` in it by 503, and drops the connection of a
    client that comes back for a second request, as servers do with idle ones."""
    received: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        served = 0

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _answer(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            received.append(f"{self.command} {self.path}")
            self.served += 1
            if "idle" in self.path and self.served > 1:
                self.close_connection = True
                return
            busy = "busy" in self.path and received.count(received[-1]) < 3
            body = b"" if self.command != "GET" or busy else b"0123456789"
            self.send_response(503 if busy else 200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_HEAD = do_PUT = _answer

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", received
    server.shutdown()
    server.server_close()


def test_every_attempt_keeps_its_own_answer(tired: Any, tmp_path: Path) -> None:
    """The bytes of the object were counted once for every attempt, and every attempt seemed to succeed."""
    url, received = tired
    code = (
        "import requests\n"
        "from requests.adapters import HTTPAdapter\n"
        "from urllib3.util import Retry\n"
        "session = requests.Session()\n"
        "session.mount('http://', HTTPAdapter(max_retries=Retry(3, status_forcelist=[503], backoff_factor=0)))\n"
        f"assert session.get('{url}/lake/busy').content == b'0123456789'\n"
    )
    status, output, data = _trace(tmp_path, url, code)
    assert status == 0, output
    assert sorted(e["status_code"] for e in data["events"]) == [200, 503, 503]
    assert (sum(e["bytes_read"] for e in data["events"]), len(received)) == (10, 3)


def test_requests_that_aiohttp_sends_again(tired: Any, tmp_path: Path) -> None:
    """aiohttp repeats a request on its own when an idle connection has died. The hook below did not know that it
    belonged to an SDK: it was not counted, or blocked under the name of the access point."""
    url, received = tired
    code = (
        "import asyncio\n"
        "from aiobotocore.config import AioConfig\n"
        "from aiobotocore.session import get_session\n"
        "async def main():\n"
        "    config = AioConfig(max_pool_connections=1, retries={'max_attempts': 1})\n"
        "    async with get_session().create_client('s3', config=config) as s3:\n"
        "        for name in ('one', 'two', 'three'): await s3.put_object(Bucket='lake', Key=f'idle-{name}', Body=b'x')\n"
        "asyncio.run(main())\n"
    )
    script = code.replace("asyncio.run(main())", "import buckettrace\nasyncio.run(main())")
    status, output, data = _trace(tmp_path, url, script, "--allow-write", "s3://lake/*")
    assert status == 0, output
    assert len(data["events"]) == len(received) > 3, received


def test_endpoint_with_a_path(tired: Any, tmp_path: Path) -> None:
    """Gateways such as `https://host/storage/v1/s3`: the path was taken for the name of the bucket."""
    url, received = tired
    code = (
        "import boto3, s3fs\n"
        f"endpoint = '{url}/storage/s3'\n"
        "boto3.client('s3', endpoint_url=endpoint).put_object(Bucket='lake', Key='ok/a', Body=b'x')\n"
        "s3fs.S3FileSystem(client_kwargs={'endpoint_url': endpoint}).pipe_file('lake/ok/b', b'x')\n"
    )
    status, output, data = _trace(tmp_path, url, code, "--allow-write", "s3://lake/ok/*")
    assert status == 0, output
    assert [e["uri"] for e in data["events"]] == ["s3://lake/ok/a", "s3://lake/ok/b"]
    assert received == ["PUT /storage/s3/lake/ok/a", "PUT /storage/s3/lake/ok/b"]


@pytest.mark.parametrize(
    "send",
    [
        "httpx2.put(f'{URL}/{bucket}/a', content=b'x')",
        "httpcore2.request('PUT', f'{URL}/{bucket}/a', content=b'x')",
        "asyncio.run(with_client(bucket))",
        "asyncio.run(with_sdk(bucket))",
    ],
)
def test_httpx2_and_the_sdk_on_top_of_it(tired: Any, tmp_path: Path, send: str) -> None:
    """The fork of httpx that aiobotocore prefers, which was not known at all."""
    url, received = tired
    code = f"""
import asyncio, httpcore2, httpx2
from aiobotocore.config import AioConfig
from aiobotocore.httpxsession import HttpxSession
from aiobotocore.session import get_session
URL = {url!r}
async def with_client(bucket):
    async with httpx2.AsyncClient() as client: await client.put(f'{{URL}}/{{bucket}}/a', content=b'x')
async def with_sdk(bucket):
    config = AioConfig(http_session_cls=HttpxSession, retries={{'max_attempts': 1}})
    async with get_session().create_client('s3', config=config) as s3:
        await s3.put_object(Bucket=bucket, Key='a', Body=b'x')
for bucket in ('lake', 'prod-lake'):
    {send}
"""
    status, output, data = _trace(tmp_path, url, code)
    assert status == 2 and "BucketWriteBlockedError" in output, output
    assert [(e["uri"], e["blocked"]) for e in data["events"]] == [("s3://lake/a", False), ("s3://prod-lake/a", True)]
    assert [line.removeprefix("PUT ").removeprefix(url) for line in received] == ["/lake/a"]


def test_redirect_of_tornado_to_a_closed_port(tmp_path: Path) -> None:
    """The first request got an answer, and was forgotten because the second one had no connection."""
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        closed = f"http://127.0.0.1:{unused.getsockname()[1]}/lake/b"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(307)
            self.send_header("Location", closed)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    code = (
        "import tornado.httpclient\n"
        f"try: tornado.httpclient.HTTPClient().fetch('{url}/lake/a')\n"
        "except ConnectionRefusedError: print('refused')\n"
    )
    _, output, data = _trace(tmp_path, url, code, "--custom-host", urlsplit(closed).netloc)
    server.shutdown()
    server.server_close()
    assert "refused" in output
    assert [(e["key"], e["status_code"]) for e in data["events"]] == [("a", 307)]


def test_lines_of_uvloop_and_of_worker_processes(s3: Any, tmp_path: Path) -> None:
    pytest.importorskip("uvloop")
    url, client = s3
    client.put_object(Bucket="scratch", Key="line", Body=b"1")
    code = f"""
import asyncio, multiprocessing, httpx, requests, uvloop
URL = {url + "/scratch/line"!r}
async def main():
    async with httpx.AsyncClient() as client:
        await asyncio.gather(
            client.get(URL))
if __name__ == '__main__':
    uvloop.run(main())
    with multiprocessing.get_context('spawn').Pool(1) as pool: pool.map(requests.get, [URL])
"""
    status, output, data = _trace(tmp_path, url, code)
    assert status == 0, output
    first, second = data["events"]
    assert (Path(first["caller_file"]).name, first["caller_line"]) == ("job.py", 6)
    assert second["caller_file"].startswith("<library>/requests")  # It was "<string>", line 1


def test_programs_that_uvloop_starts(s3: Any, tmp_path: Path) -> None:
    """`anyio` asks the event loop itself, which gave the program no hooks, or ended it with an error."""
    pytest.importorskip("uvloop")
    url, _ = s3
    for name in ("one", "two"):
        (tmp_path / name).write_text("#!/bin/sh\n", encoding="utf-8")
        (tmp_path / name).chmod(0o755)
    code = f"""
import asyncio, sys, uvloop
CHILD = "import sys; print('buckettrace' in sys.modules)"
class Protocol(asyncio.SubprocessProtocol):
    def __init__(self): self.out = b''; self.ended = asyncio.get_running_loop().create_future()
    def pipe_data_received(self, fd, data): self.out += data
    def process_exited(self): self.ended.set_result(None)
async def by_loop(*command):
    transport, protocol = await asyncio.get_running_loop().subprocess_exec(Protocol, *command)
    await protocol.ended
    transport.close()
    return protocol.out
async def by_asyncio(*command):
    process = await asyncio.create_subprocess_exec(*command, stdout=asyncio.subprocess.PIPE)
    return (await process.communicate())[0]
async def by_shell(command):
    process = await asyncio.create_subprocess_shell(command, stdout=asyncio.subprocess.PIPE)
    return (await process.communicate())[0]
async def main():
    starts = [f(sys.executable, '-c', CHILD) for f in (by_loop, by_asyncio) * 2]
    print({{(await start).strip() for start in starts}}, set(await asyncio.gather(
        by_loop(sys.executable, '-c', CHILD), by_shell(f'{{sys.executable}} -c "{{CHILD}}"'))))
    await asyncio.gather(by_loop({str(tmp_path / "one")!r}), by_asyncio({str(tmp_path / "two")!r}))
uvloop.run(main())
"""
    _, output, data = _trace(tmp_path, url, code)
    assert "{b'True'} {b'True\\n'}" in output
    assert data["unmonitored_programs"] == ["one", "two"]


def test_grpc_channel_of_gcsfs_is_no_gap() -> None:
    """gcsfs asks for the layout of a bucket over gRPC. Real clients and a real server, on this machine."""
    code = """
import concurrent.futures, buckettrace
buckettrace.install_hooks()
from buckettrace import coverage
coverage.is_storage_channel = lambda target: True
import grpc
from google.cloud import storage_control_v2 as control
class Handler(grpc.GenericRpcHandler):
    def service(self, call):
        kind = control.StorageLayout if call.method.endswith('GetStorageLayout') else control.Folder
        return grpc.unary_unary_rpc_method_handler(lambda r, c: kind(name='x'), lambda b: b, lambda m: type(m).serialize(m))
server = grpc.server(concurrent.futures.ThreadPoolExecutor(1))
server.add_generic_rpc_handlers((Handler(),))
port = server.add_insecure_port('127.0.0.1:0'); server.start()
transport = control.StorageControlClient.get_transport_class('grpc')
client = control.StorageControlClient(transport=transport(channel=grpc.insecure_channel(f'127.0.0.1:{port}')))
def gaps(call, name):
    with buckettrace.guard(read_only=True) as session: call(name=name)
    return session.report.unmonitored_native_modules
print(gaps(client.get_storage_layout, 'projects/_/buckets/b/storageLayout'), gaps(client.get_folder, 'projects/_/buckets/b/folders/f'))
server.stop(0)
"""
    pytest.importorskip("google.cloud.storage_control_v2")
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False, timeout=60)
    assert proc.stdout.strip() == "[] ['grpc']", proc.stderr


def test_a_write_from_inside_the_body_of_another_upload_is_checked(tmp_path: Path) -> None:
    """Every pair of clients. httpcore's own connections were skipped below any other request of httpcore."""
    code = """
import asyncio, sys, http.client, httpcore, httpx, requests
from buckettrace import BucketWriteBlockedError
URL = sys.argv[1]
def by_pool(url, body, headers):
    with httpcore.ConnectionPool() as pool: pool.request('PUT', url, headers=headers, content=body)
def by_connection(url, body, headers):
    with httpcore.HTTPConnection(httpcore.URL(url).origin) as one: one.request('PUT', url, headers=headers, content=body)
def by_async(url, body, headers):
    async def chunks():
        for chunk in body: yield chunk
    async def put():
        async with httpcore.AsyncConnectionPool() as pool:
            await pool.request('PUT', url, headers=headers, content=body if type(body) is bytes else chunks())
    asyncio.run(put())
def by_requests(url, body, headers): requests.put(url, data=body, headers=headers)
def by_httpx(url, body, headers): httpx.put(url, content=body, headers=headers)
def by_http(url, body, headers):
    address = httpx.URL(url)
    one = http.client.HTTPConnection(address.host, address.port)
    one.request('PUT', address.path, body, headers); one.getresponse().read(); one.close()
clients = [by_pool, by_connection, by_async, by_httpx, by_requests, by_http]
blocked = 0
def body(inner):
    global blocked
    yield b'a'
    try: inner(URL + '/prod-lake/x', b'b', {'Content-Length': '1'})
    except BucketWriteBlockedError: blocked += 1
    yield b'z'
for outer in clients:
    for inner in clients:
        if (outer, inner) != (by_async, by_async):  # One event loop cannot run inside another
            outer(f'{URL}/scratch/{outer.__name__}-{inner.__name__}', body(inner), {'Content-Length': '2'})
print('blocked', blocked)
"""
    script, trace = tmp_path / "job.py", tmp_path / "trace.json"
    script.write_text(code, encoding="utf-8")
    with _MockStorageServer() as server:
        run = [sys.executable, "-m", "buckettrace.cli", "run", "--deny-write", "s3://prod-*", "--json-out", str(trace)]
        proc = subprocess.run(
            [*run, "--custom-host", urlsplit(server.url).netloc, "--", sys.executable, str(script), server.url],
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        sent = [path for _, path, _ in server.received]
    assert "blocked 35" in proc.stdout, proc.stderr
    assert len(sent) == 35 and all(path.startswith("/scratch/") for path in sent)
    events = json.loads(trace.read_text(encoding="utf-8"))["events"]
    assert sorted(e["key"] for e in events if not e["blocked"]) == sorted(p.removeprefix("/scratch/") for p in sent)
    assert sum(e["blocked"] for e in events) == 35


def test_every_way_to_open_a_filesystem_of_pyarrow_is_guarded(s3: Any, tmp_path: Path) -> None:
    url, client = s3
    client.put_object(Bucket="scratch", Key="move/a", Body=b"1")
    code = """
import fsspec, os
import pyarrow.fs as fs
from buckettrace import BucketWriteBlockedError
SERVER = os.environ['AWS_ENDPOINT_URL'].split('://')[1]
URI = 's3://prod-lake/x?scheme=http&endpoint_override=' + SERVER
def blocked(call):
    try: call()
    except BucketWriteBlockedError: return True
    return False
for name in ('FileSystem', 'S3FileSystem', 'LocalFileSystem', 'SubTreeFileSystem', 'PyFileSystem'):
    opened, path = getattr(fs, name).from_uri(URI)
    print(name, blocked(lambda: opened.open_output_stream(path).close()), isinstance(opened, fs.S3FileSystem))
s3 = fs.S3FileSystem(endpoint_override=SERVER, scheme='http')
print('dots', blocked(lambda: s3.open_output_stream('scratch/../prod-lake/x').close()))
print('subtree', blocked(lambda: fs.SubTreeFileSystem('prod-lake', s3).open_output_stream('x').close()))
print('move', blocked(lambda: s3.move('scratch/move/a', 'prod-lake/x')))
s3.move('scratch/move/a', 'scratch/move/b')
local = fs.PyFileSystem(fs.FSSpecHandler(fsspec.filesystem('memory')))
with local.open_output_stream('/x') as out: out.write(b'1')
print(type(fs.LocalFileSystem()).__name__, isinstance(local, fs.PyFileSystem), isinstance(local, fs.S3FileSystem))
"""
    _, output, data = _trace(tmp_path, url, code)
    lines = output.splitlines()
    for name in ("FileSystem", "S3FileSystem", "LocalFileSystem", "SubTreeFileSystem", "PyFileSystem"):
        assert f"{name} True True" in lines, output
    assert {"dots True", "subtree True", "move True", "LocalFileSystem True False"} <= set(lines), output
    done = [(e["operation"], e["uri"]) for e in data["events"] if not e["blocked"]]
    assert sorted(done) == [("COPY", "s3://scratch/move/b"), ("DELETE", "s3://scratch/move/a")]
    assert _keys(client, "prod-lake") == [] and "move/b" in _keys(client, "scratch")


def test_the_parts_of_pyarrow_below_the_hooks_are_named(s3: Any, tmp_path: Path) -> None:
    status, _, data = _trace(tmp_path, s3[0], "import pyarrow._s3fs", "--read-only")
    assert status == 2 and "pyarrow._s3fs" in data["unmonitored_native_modules"]
    status, _, data = _trace(tmp_path, s3[0], "import pyarrow.parquet, pyarrow.dataset, pyarrow.csv", "--read-only")
    assert status == 0 and data["unmonitored_native_modules"] == []
