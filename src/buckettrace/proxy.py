"""Hardened loopback HTTP endpoint proxy for DuckDB, Polars, PyArrow C++, MinIO, and LocalStack."""

from __future__ import annotations

import hmac
import http.client
import http.server
import ipaddress
import json
import re
import socket
import ssl
import tempfile
import threading
import time
from typing import IO, Any
from urllib.parse import parse_qs, urlsplit, urlunsplit

from buckettrace.hooks import TraceRecorder, _nested_hook_guard
from buckettrace.models import BucketWriteBlockedError, StorageEvent, utc_now_iso
from buckettrace.uri import fold_header_pair, parse_http_storage_request

_MAX_PROXY_BODY_BYTES = 5 * 1024**3  # 5 GiB, the most S3 and GCS XML accept in one request
_BODY_MEMORY_BYTES = 8 * 1024 * 1024  # Larger bodies wait in a temporary file
_BODY_SAMPLE_BYTES = 2 * 1024 * 1024 + 1  # Enough to find object names in batch and form uploads
_MAX_TRAILER_LINES = 64
_MAX_TRAILER_BYTES = 16 * 1024
_STREAM_CHUNK_BYTES = 64 * 1024
_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_AWS_IMDSV2_IPV6 = ipaddress.IPv6Address("fd00:ec2::254")
_ALIBABA_IMDS_IPV4 = ipaddress.IPv4Address("100.100.100.200")
_AZURE_WIRESERVER_IPV4 = ipaddress.IPv4Address("168.63.129.16")
_IPV4_ZERO_NET = ipaddress.IPv4Network("0.0.0.0/8")
_NAT64_WELL_KNOWN_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV4_COMPAT_NET = ipaddress.IPv6Network("::/96")
_IPV4_TRANSLATED_NET = ipaddress.IPv6Network("::ffff:0:0:0/96")
_NON_CANONICAL_NUMERIC_HOST_RE = re.compile(
    r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$", re.IGNORECASE
)
_STRICT_DECIMAL_RE = re.compile(r"^\d+$")
_STRICT_CHUNK_HEX_RE = re.compile(rb"^[0-9a-fA-F]{1,8}$")
_UPLOAD_ID_XML_RE = re.compile(rb"<UploadId>([^<]+)</UploadId>")


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        # Strip any IPv6 zone/scope_id before equality & prefix checks (fixes fd00:ec2::254%eth0 & ::1%lo0)
        ip = ipaddress.IPv6Address(int(ip))
        if ip.ipv4_mapped is not None and _is_forbidden_ip(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and _is_forbidden_ip(ip.sixtofour):
            return True
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            if _is_forbidden_ip(server_ip) or _is_forbidden_ip(client_ip):
                return True
        if ip in _IPV4_TRANSLATED_NET:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if _is_forbidden_ip(embedded):
                return True
        if ip in _NAT64_WELL_KNOWN_NET:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if _is_forbidden_ip(embedded):
                return True
        if ip in _NAT64_LOCAL_NET:
            # Check all RFC 6052 /48, /56, /64, /96 & contiguous /48 embedded IPv4 offsets
            b = ip.packed
            candidates = (
                b[12:16],
                b[9:13],
                b[7:8] + b[9:12],
                b[6:8] + b[9:11],
                b[6:10],
            )
            for raw4 in candidates:
                if _is_forbidden_ip(ipaddress.IPv4Address(raw4)):
                    return True
        if ip in _IPV4_COMPAT_NET and ip != ipaddress.IPv6Address("::1"):
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if _is_forbidden_ip(embedded):
                return True
    elif ip in _IPV4_ZERO_NET:
        return True
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return True
    if ip in {_AWS_IMDSV2_IPV6, _ALIBABA_IMDS_IPV4, _AZURE_WIRESERVER_IPV4}:
        return True
    return False


def _bracket_host(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _resolve_and_validate_upstream_ips(host: str, port: int) -> list[str]:
    """Resolve host and verify every returned IP is non-forbidden; return deduplicated IP list."""
    norm_host = (host or "").strip().lower().rstrip(".")
    if not norm_host:
        raise ValueError("Proxy upstream missing hostname")
    if "%" in norm_host:
        raise ValueError(f"Refusing IPv6 zone identifier in proxy upstream host {norm_host!r}")
    if norm_host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"Refusing to proxy to cloud metadata host {norm_host!r}")

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(norm_host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if _is_forbidden_ip(ip_obj):
            raise ValueError(f"Refusing to proxy to forbidden/metadata IP {norm_host!r}")
        return [str(ip_obj)]

    if _NON_CANONICAL_NUMERIC_HOST_RE.match(norm_host):
        raise ValueError(f"Refusing non-canonical numeric upstream host {norm_host!r}")

    try:
        infos = socket.getaddrinfo(norm_host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Refusing upstream host {norm_host!r}: DNS resolution failed ({exc})") from exc
    if not infos:
        raise ValueError(f"Refusing upstream host {norm_host!r}: DNS returned no addresses")

    validated: list[str] = []
    for _, _, _, _, sockaddr in infos:
        addr_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(addr_str)
        except ValueError:
            continue
        if _is_forbidden_ip(resolved_ip):
            raise ValueError(
                f"Refusing upstream host {norm_host!r}: resolves to forbidden/metadata IP {resolved_ip}"
            )
        ip_s = str(resolved_ip)
        if ip_s not in validated:
            validated.append(ip_s)

    if not validated:
        raise ValueError(f"Refusing upstream host {norm_host!r}: no valid IP addresses resolved")
    return validated


def _resolve_and_validate_upstream_ip(host: str, port: int) -> str:
    """Resolve host and verify every returned IP is non-forbidden; return first pinned IP string."""
    return _resolve_and_validate_upstream_ips(host, port)[0]


def _connect_first_validated(host: str, port: int, timeout: Any) -> socket.socket:
    ips = _resolve_and_validate_upstream_ips(host, port)
    last_err: OSError | None = None
    for pinned_ip in ips:
        try:
            return socket.create_connection((pinned_ip, port), timeout)
        except OSError as exc:
            last_err = exc
    if last_err is not None:
        raise last_err
    raise OSError(f"Could not connect to proxy upstream {host}:{port}")


def validate_upstream_url(upstream: str) -> tuple[str, str, int]:
    """Validate proxy upstream URL and block cloud metadata / DNS-rebinding SSRF targets."""
    parsed = urlsplit(upstream.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Proxy upstream must use http:// or https://, got {upstream!r}")
    if parsed.username or parsed.password:
        raise ValueError("Proxy upstream URL must not contain embedded userinfo credentials")
    if "%" in (parsed.netloc or ""):
        raise ValueError(f"Refusing percent/zone identifier in proxy upstream authority: {upstream!r}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError(f"Proxy upstream missing hostname: {upstream!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    _resolve_and_validate_upstream_ips(host, port)
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError(
            f"Proxy upstream URL must be a bare origin (no path/query/fragment), got {upstream!r}"
        )
    return (parsed.scheme, host, port)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that re-validates and connects directly to a pinned non-SSRF IP."""

    def connect(self) -> None:
        self.sock = _connect_first_validated(self.host, self.port, self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a pinned validated IP while preserving TLS SNI/cert check."""

    def connect(self) -> None:
        raw_sock = _connect_first_validated(self.host, self.port, self.timeout)
        ctx = self._context if getattr(self, "_context", None) is not None else ssl.create_default_context()
        try:
            self.sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


_LOOPBACK_HOST_HDR_RE = re.compile(
    r"^(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?$", re.IGNORECASE
)


def _is_loopback_host_header(raw_host: str) -> bool:
    """Return True if a client Host header strictly targets localhost / 127.0.0.1 / [::1] with valid port."""
    val = (raw_host or "").strip()
    if not val:
        return False
    m = _LOOPBACK_HOST_HDR_RE.fullmatch(val)
    if not m:
        return False
    port_str = m.group(1)
    if port_str is not None:
        port_num = int(port_str)
        if not (1 <= port_num <= 65535):
            return False
    return True


def _host_is_signed(headers: dict[str, str], path: str) -> bool:
    """True when the request signature (AWS SigV4 or Google V4) covers the Host header."""
    signed = ""
    for name, value in headers.items():
        if name.lower() == "authorization":
            match = re.search(r"SignedHeaders=([^,\s]+)", value)
            signed = match.group(1) if match else ""
    if not signed:
        query = parse_qs(urlsplit(path).query)
        for name, values in query.items():
            if name.lower() in {"x-amz-signedheaders", "x-goog-signedheaders"}:
                signed = values[0]
    return "host" in signed.lower().split(";")


class _ProxyServer(http.server.ThreadingHTTPServer):
    request_queue_size = 128  # The default of 5 turns away bursts of parallel connections


class _IPv6ThreadingHTTPServer(_ProxyServer):
    address_family = socket.AF_INET6


class StorageEndpointProxy:
    """Loopback reverse proxy bound strictly to 127.0.0.1 / ::1 for native storage clients."""

    def __init__(
        self,
        upstream_url: str,
        recorder: TraceRecorder,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        trace_nonce: str = "",
    ) -> None:
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError(f"buckettrace proxy must bind to loopback only, got {host!r}")
        self.upstream_scheme, self.upstream_host, self.upstream_port = validate_upstream_url(
            upstream_url
        )
        self.recorder = recorder
        self.trace_nonce = trace_nonce
        self._bind_host = host
        self._server = self._make_server(host, port)
        self.port = int(self._server.server_address[1])
        display_host = _bracket_host("127.0.0.1" if host == "localhost" else host)
        self.endpoint_url = f"http://{display_host}:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.1},
            daemon=True,
            name="buckettrace-proxy",
        )

    def _make_server(self, host: str, port: int) -> http.server.ThreadingHTTPServer:
        proxy = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 30.0

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _copy_body(self, spool: IO[bytes], length: int) -> bool:
                """Move exactly ``length`` bytes from the client to ``spool``."""
                left = length
                while left > 0:
                    piece = self.rfile.read(min(left, _STREAM_CHUNK_BYTES))
                    if not piece:
                        return False
                    spool.write(piece)
                    left -= len(piece)
                return True

            def _read_request_body(self, spool: IO[bytes]) -> tuple[int, int, str]:
                """Read a Content-Length or chunked body into ``spool``: ``(size, status, error)``."""
                te_values = self.headers.get_all("Transfer-Encoding") or []
                cl_values = self.headers.get_all("Content-Length") or []
                if te_values and cl_values:
                    return (0, 400, "Ambiguous Transfer-Encoding and Content-Length")

                if te_values:
                    codings = [
                        c.strip().lower()
                        for val in te_values
                        for c in val.split(",")
                        if c.strip()
                    ]
                    if codings != ["chunked"]:
                        return (0, 400, "Unsupported or malformed Transfer-Encoding")
                    total = 0
                    while True:
                        line = self.rfile.readline(4096)
                        if not line:
                            return (0, 400, "Truncated chunked request body")
                        if not line.endswith(b"\n"):
                            return (0, 400, "Chunk header line exceeds limit")
                        size_str = line.split(b";", 1)[0].strip()
                        if not _STRICT_CHUNK_HEX_RE.fullmatch(size_str):
                            return (0, 400, "Invalid chunk size")
                        chunk_size = int(size_str, 16)
                        if chunk_size == 0:
                            # Drain bounded trailing headers up to blank line
                            trailer_lines = 0
                            trailer_bytes = 0
                            while True:
                                trailer = self.rfile.readline(4096)
                                if not trailer or trailer in {b"\r\n", b"\n"}:
                                    break
                                if not trailer.endswith(b"\n"):
                                    return (0, 400, "Trailer header line exceeds limit")
                                trailer_lines += 1
                                trailer_bytes += len(trailer)
                                if (
                                    trailer_lines > _MAX_TRAILER_LINES
                                    or trailer_bytes > _MAX_TRAILER_BYTES
                                ):
                                    return (0, 400, "Trailer header limit exceeded")
                            break
                        if total + chunk_size > _MAX_PROXY_BODY_BYTES:
                            return (0, 413, "Chunked payload exceeds buckettrace proxy cap")
                        if not self._copy_body(spool, chunk_size):
                            return (0, 400, "Truncated chunk data")
                        if self.rfile.read(2) != b"\r\n":
                            return (0, 400, "Malformed chunk terminator")
                        total += chunk_size
                    return (total, 200, "")

                if not cl_values:
                    return (0, 200, "")
                stripped_cls = [v.strip() for v in cl_values]
                if any(not _STRICT_DECIMAL_RE.fullmatch(v) for v in stripped_cls):
                    return (0, 400, "Invalid Content-Length")
                if len(set(stripped_cls)) > 1:
                    return (0, 400, "Conflicting Content-Length headers")
                content_len = int(stripped_cls[0])
                if content_len > _MAX_PROXY_BODY_BYTES:
                    return (0, 413, "Payload too large for buckettrace proxy")
                if not self._copy_body(spool, content_len):
                    return (0, 400, "Truncated request body")
                return (content_len, 200, "")

            def _normalize_request_path(self) -> str | None:
                raw_path = self.path or ""
                # Reject '#' fragment smuggling (urlsplit strips fragments while upstream receives raw_path)
                if "#" in raw_path:
                    return None
                if raw_path.startswith("/"):
                    return raw_path
                # Absolute-form URI: only allow if authority matches loopback proxy
                if raw_path.lower().startswith(("http://", "https://")):
                    p = urlsplit(raw_path)
                    if (p.hostname or "").lower() not in {"127.0.0.1", "::1", "localhost"}:
                        return None
                    rel = p.path or "/"
                    if p.query:
                        rel += f"?{p.query}"
                    return rel
                return None

            def _through_proxy(self, location: str) -> str:
                """Keep redirects and GCS resumable-upload sessions on the proxy."""
                try:
                    target = urlsplit(location)
                    port = target.port or (443 if target.scheme == "https" else 80)
                except ValueError:
                    return location
                upstream = (proxy.upstream_scheme, proxy.upstream_host, proxy.upstream_port)
                if (target.scheme.lower(), (target.hostname or "").lower(), port) != upstream:
                    return location
                own = urlsplit(proxy.endpoint_url)
                return urlunsplit((own.scheme, own.netloc, target.path, target.query, target.fragment))

            def _handle_any(self) -> None:
                # Close connection after error/proxy to guarantee zero HTTP/1.1 framing desync
                self.close_connection = True
                method = self.command.upper()

                # P0-1 & P2: Enforce single valid loopback Host header (and require Host on HTTP/1.1)
                host_vals = self.headers.get_all("Host") or []
                if self.request_version == "HTTP/1.1" and not host_vals:
                    self.send_error(400, "Missing required Host header for HTTP/1.1")
                    return
                if len(host_vals) > 1 or (
                    len(host_vals) == 1 and not _is_loopback_host_header(host_vals[0])
                ):
                    msg = f"Foreign or duplicate Host header on loopback proxy: {host_vals!r}"
                    proxy.recorder.record(
                        StorageEvent(
                            timestamp=utc_now_iso(),
                            provider="custom",
                            operation="MUTATE_META" if method not in {"GET", "HEAD", "OPTIONS"} else "GET",
                            raw_operation=f"HTTP {method}",
                            uri=f"s3://invalid{self.path or '/'}",
                            bucket="",
                            key="",
                            prefix="s3://",
                            is_mutating=method not in {"GET", "HEAD", "OPTIONS"},
                            blocked=True,
                            block_rule="proxy-foreign-host-header",
                            status_code=403,
                            caller_file="proxy-client",
                            caller_line=0,
                            caller_func=method,
                            hook_source="proxy",
                            error=msg,
                        )
                    )
                    self._send_blocked("s3", msg)
                    return

                req_path = self._normalize_request_path()
                if req_path is None:
                    msg = f"Malformed or foreign-authority request target: {self.path!r}"
                    proxy.recorder.record(
                        StorageEvent(
                            timestamp=utc_now_iso(),
                            provider="custom",
                            operation="MUTATE_META" if method not in {"GET", "HEAD", "OPTIONS"} else "GET",
                            raw_operation=f"HTTP {method}",
                            uri=f"s3://invalid/{self.path or ''}",
                            bucket="",
                            key="",
                            prefix="s3://",
                            is_mutating=method not in {"GET", "HEAD", "OPTIONS"},
                            blocked=True,
                            block_rule="proxy-malformed-target",
                            status_code=403,
                            caller_file="proxy-client",
                            caller_line=0,
                            caller_func=method,
                            hook_source="proxy",
                            error=msg,
                        )
                    )
                    self._send_blocked("s3", msg)
                    return

                spool = tempfile.SpooledTemporaryFile(max_size=_BODY_MEMORY_BYTES)
                try:
                    body_len, read_status, read_err = self._read_request_body(spool)
                    if read_err:
                        self.send_error(read_status, read_err)
                        return
                    spool.seek(0)
                    sample = spool.read(_BODY_SAMPLE_BYTES)
                    spool.seek(0)

                    raw_headers_list = list(self.headers.items())
                    # Detect in-process Python hook deduplication nonce (constant-time) and strip before forwarding
                    already_traced = False
                    filtered_headers_list: list[tuple[str, str]] = []
                    for k, v in raw_headers_list:
                        if k.lower() == "x-buckettrace-traced":
                            if proxy.trace_nonce and hmac.compare_digest(v.strip(), proxy.trace_nonce):
                                already_traced = True
                            continue
                        filtered_headers_list.append((k, v))
                    req_headers: dict[str, str] = {}
                    for k, v in filtered_headers_list:
                        fold_header_pair(req_headers, k, v)

                    up_host_bracketed = _bracket_host(proxy.upstream_host)
                    target_url = f"{proxy.upstream_scheme}://{up_host_bracketed}:{proxy.upstream_port}{req_path}"
                    custom_hosts = set(proxy.recorder.custom_hosts) | {
                        proxy.upstream_host,
                        f"{up_host_bracketed}:{proxy.upstream_port}",
                        f"{proxy.upstream_host}:{proxy.upstream_port}",
                    }
                    # Strip client Host before parsing so client Host can NEVER shadow upstream target_url
                    parse_headers = {k: v for k, v in req_headers.items() if k.lower() != "host"}
                    parsed = parse_http_storage_request(
                        method,
                        target_url,
                        parse_headers,
                        custom_hosts=custom_hosts,
                        body=sample,
                        resumable_uris=proxy.recorder.resumable_map(),
                    )

                    # Fail closed on unclassified mutating HTTP verbs when any write policy is active
                    if parsed is None:
                        pol = proxy.recorder.policy
                        has_guard = pol.read_only or bool(pol.deny_write) or bool(pol.allow_write)
                        if method not in {"GET", "HEAD", "OPTIONS"} and has_guard:
                            msg = (
                                f"buckettrace proxy fail-closed: could not classify mutating {method} {req_path}"
                            )
                            proxy.recorder.record(
                                StorageEvent(
                                    timestamp=utc_now_iso(),
                                    provider="custom",
                                    operation="MUTATE_META",
                                    raw_operation=f"HTTP {method}",
                                    uri=f"s3://unclassified{req_path}",
                                    bucket="",
                                    key="",
                                    prefix="s3://",
                                    is_mutating=True,
                                    blocked=True,
                                    block_rule="proxy-unclassified-mutating",
                                    bytes_prevented=body_len,
                                    status_code=403,
                                    caller_file="proxy-client",
                                    caller_line=0,
                                    caller_func=method,
                                    hook_source="proxy",
                                    error=msg,
                                )
                            )
                            self._send_blocked("s3", msg)
                            return

                    would_block = False
                    block_rule = ""
                    if parsed is not None and not already_traced:
                        try:
                            would_block, block_rule = proxy.recorder.check_policy(
                                parsed,
                                bytes_attempted=body_len if parsed.is_mutating else 0,
                                hook_source="proxy",
                                caller=("proxy-client", 0, method),
                            )
                        except BucketWriteBlockedError as exc:
                            self._send_blocked(parsed.provider, str(exc))
                            return

                    started = time.monotonic()
                    fwd_header_pairs = [
                        (k, v)
                        for k, v in filtered_headers_list
                        if k.lower() not in _HOP_BY_HOP and k.lower() not in {"host", "content-length"}
                    ]
                    default_port = 443 if proxy.upstream_scheme == "https" else 80
                    upstream_netloc = (
                        up_host_bracketed
                        if proxy.upstream_port == default_port
                        else f"{up_host_bracketed}:{proxy.upstream_port}"
                    )
                    # The client signed the address it connected to. Changing a signed Host makes MinIO
                    # and every other server that checks signatures answer SignatureDoesNotMatch.
                    keep_host = bool(host_vals) and _host_is_signed(req_headers, req_path)
                    fwd_header_pairs.insert(0, ("Host", host_vals[0] if keep_host else upstream_netloc))
                    if body_len or method in {"PUT", "POST", "PATCH"}:
                        fwd_header_pairs.append(("Content-Length", str(body_len)))

                    conn_cls = (
                        _PinnedHTTPSConnection
                        if proxy.upstream_scheme == "https"
                        else _PinnedHTTPConnection
                    )
                    conn = conn_cls(proxy.upstream_host, proxy.upstream_port, timeout=300)
                    status_code = 502
                    resp_bytes_count = 0
                    xml_sniff = bytearray()
                    resp_headers_list: list[tuple[str, str]] = []
                    err_msg = ""
                    try:
                        with _nested_hook_guard():
                            conn.putrequest(method, req_path, skip_host=True, skip_accept_encoding=True)
                            for hk, hv in fwd_header_pairs:
                                conn.putheader(hk, hv)
                            conn.endheaders()
                            if body_len:
                                conn.send(spool)
                            resp = conn.getresponse()
                            status_code = resp.status
                            resp_headers_list = [
                                (k, self._through_proxy(v) if k.lower() == "location" else v)
                                for k, v in resp.getheaders()
                                if k.lower() not in _HOP_BY_HOP
                            ]
                            self.send_response(status_code)
                            for k, v in resp_headers_list:
                                self.send_header(k, v)
                            self.send_header("Connection", "close")
                            self.end_headers()
                            if method != "HEAD":
                                while True:
                                    chunk = resp.read(_STREAM_CHUNK_BYTES)
                                    if not chunk:
                                        break
                                    resp_bytes_count += len(chunk)
                                    if len(xml_sniff) < 4096:
                                        xml_sniff.extend(chunk[: 4096 - len(xml_sniff)])
                                    self.wfile.write(chunk)
                    except Exception as exc:
                        err_msg = f"{type(exc).__name__}: {exc}"
                        payload = json.dumps({"error": f"Upstream proxy error: {exc}"}).encode("utf-8")
                        try:
                            self.send_response(502)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Content-Length", str(len(payload)))
                            self.send_header("Connection", "close")
                            self.end_headers()
                            if method != "HEAD":
                                self.wfile.write(payload)
                        except OSError:
                            pass
                    finally:
                        conn.close()
                finally:
                    spool.close()

                if parsed is not None and not already_traced:
                    upload_id = parsed.upload_id
                    resp_bucket_region = ""
                    for k, v in resp_headers_list:
                        kl = k.lower()
                        if not upload_id and kl == "location" and "upload_id=" in v:
                            upload_id = parse_qs(urlsplit(v).query).get("upload_id", [""])[0]
                        elif kl == "x-amz-bucket-region" and v.strip():
                            cand_reg = v.strip().lower()
                            if re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,63}", cand_reg):
                                resp_bucket_region = cand_reg
                    if not upload_id and parsed.operation == "MPU_INIT" and xml_sniff:
                        m_uid = _UPLOAD_ID_XML_RE.search(bytes(xml_sniff))
                        if m_uid:
                            upload_id = m_uid.group(1).decode("utf-8", errors="ignore")
                    op = parsed.operation
                    raw_op = parsed.raw_operation
                    if (
                        parsed.provider == "gcs"
                        and op == "MPU_UPLOAD"
                        and upload_id
                        and status_code in {200, 201}
                    ):
                        op = "MPU_COMPLETE"
                        raw_op = "GCS resumable.complete"
                    if op == "MPU_INIT" and upload_id and parsed.uri:
                        proxy.recorder.register_resumable(upload_id, parsed.uri)

                    cached_region = proxy.recorder.get_bucket_region(
                        parsed.provider, parsed.bucket
                    )
                    eff_region = (
                        resp_bucket_region
                        or cached_region
                        or ("" if parsed.region == "local" else parsed.region)
                        or parsed.region
                    )
                    if resp_bucket_region and parsed.bucket:
                        proxy.recorder.record_bucket_region(
                            parsed.provider, parsed.bucket, resp_bucket_region
                        )
                    elif not cached_region and eff_region and eff_region != "local" and parsed.bucket:
                        proxy.recorder.record_bucket_region(
                            parsed.provider, parsed.bucket, eff_region
                        )

                    proxy.recorder.record(
                        StorageEvent(
                            timestamp=utc_now_iso(),
                            provider=parsed.provider,
                            operation=op,
                            raw_operation=raw_op,
                            uri=parsed.uri,
                            bucket=parsed.bucket,
                            key=parsed.key,
                            prefix=parsed.prefix,
                            is_mutating=parsed.is_mutating,
                            blocked=False,
                            would_block=would_block,
                            block_rule=block_rule,
                            bytes_read=resp_bytes_count if op in {"GET", "GET_RANGE"} else 0,
                            bytes_written=body_len if parsed.is_mutating else 0,
                            status_code=status_code,
                            duration_ms=round((time.monotonic() - started) * 1000.0, 2),
                            caller_file="proxy-client",
                            caller_line=0,
                            caller_func=method,
                            hook_source="proxy",
                            region=eff_region,
                            upload_id=upload_id,
                            version_id=parsed.version_id,
                            error=err_msg,
                        )
                    )

            def _send_blocked(self, provider: str, message: str) -> None:
                if provider == "gcs":
                    payload = json.dumps(
                        {"error": {"code": 403, "message": message}}
                    ).encode("utf-8")
                    ctype = "application/json"
                else:
                    escaped = (
                        message.replace("&", "&amp;")
                        .replace("<", "&lt;")
                        .replace(">", "&gt;")
                    )
                    payload = (
                        f'<?xml version="1.0" encoding="UTF-8"?>'
                        f"<Error><Code>AccessDenied</Code><Message>{escaped}</Message></Error>"
                    ).encode("utf-8")
                    ctype = "application/xml"
                self.send_response(403)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command.upper() != "HEAD":
                    self.wfile.write(payload)

            do_GET = _handle_any
            do_HEAD = _handle_any
            do_PUT = _handle_any
            do_POST = _handle_any
            do_DELETE = _handle_any
            do_PATCH = _handle_any
            do_OPTIONS = _handle_any

        server_cls = _IPv6ThreadingHTTPServer if ":" in host else _ProxyServer
        return server_cls((host, port), _Handler)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)
