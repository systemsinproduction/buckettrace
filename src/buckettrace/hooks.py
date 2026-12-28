"""In-process Python SDK & HTTP transport hooks with async-safe ContextVar deduplication."""

from __future__ import annotations

import contextvars
import http.client
import importlib.abc
import importlib.machinery
import os
import re
import sys
import sysconfig
import threading
import time
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import parse_qs, parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from buckettrace.analyzer import analyze_events
from buckettrace.models import (
    BucketBudgetExceededError,
    BucketWriteBlockedError,
    StorageEvent,
    TraceReport,
    detect_native_storage_modules,
    utc_now_iso,
)
from buckettrace.policy import BudgetConfig, PolicyConfig, PolicyEngine
from buckettrace.uri import (
    ParsedStorageRequest,
    classify_botocore_operation,
    parse_http_storage_request,
)

__version__ = "0.1.0"

_PACKAGE_DIR = str(Path(__file__).resolve().parent)

_SKIP_PATH_FRAGMENTS = (
    "/site-packages/",
    "/dist-packages/",
    "/botocore/",
    "/boto3/",
    "/aiobotocore/",
    "/urllib3/",
    "/httpx/",
    "/httpcore/",
    "/anyio/",
    "/h11/",
    "/aiohttp/",
    "/s3fs/",
    "/gcsfs/",
    "/fsspec/",
    "/google/cloud/",
    "/google/auth/",
    "/_pytest/",
    "/pluggy/",
    "/importlib/",
    "/IPython/",
    "/ipykernel/",
    "/traitlets/",
)
_STDLIB_PREFIXES = tuple(
    str(Path(p).resolve()).rstrip(os.sep) + os.sep
    for p in {
        os.path.dirname(os.__file__),
        os.path.dirname(http.client.__file__),
        sysconfig.get_path("stdlib") or "",
        sysconfig.get_path("platstdlib") or "",
    }
    if p
)

# ContextVar isolates concurrent asyncio Tasks on the same thread while preserving
# nested call deduplication (e.g., aiobotocore -> aiohttp, botocore -> urllib3 -> http.client).
_HOOK_DEPTH: contextvars.ContextVar[int] = contextvars.ContextVar(
    "buckettrace_hook_depth", default=0
)
_HOOK_LAYER: contextvars.ContextVar[str] = contextvars.ContextVar(
    "buckettrace_hook_layer", default=""
)
_SDK_VALIDATED_TARGET: contextvars.ContextVar[tuple[frozenset[str], bool] | None] = (
    contextvars.ContextVar("buckettrace_sdk_validated_target", default=None)
)
_AIOHTTP_FIRST_URL: contextvars.ContextVar[
    tuple[str, str, int, str, tuple[tuple[str, str], ...]] | None
] = contextvars.ContextVar("buckettrace_aiohttp_first_url", default=None)


def _depth_get() -> int:
    return _HOOK_DEPTH.get()


def _canonical_url_key(url: str) -> tuple[str, str, int, str, tuple[tuple[str, str], ...]]:
    p = urlsplit(url)
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower().rstrip(".")
    port = p.port or (443 if scheme == "https" else 80)
    q = tuple(sorted(parse_qsl(p.query, keep_blank_values=True)))
    return (scheme, host, port, p.path or "/", q)


def _matches_validated_sdk_target(parsed: ParsedStorageRequest | None) -> bool:
    """Return True only when an inner HTTP hop matches BOTH URI(s) AND mutating class of SDK call."""
    validated = _SDK_VALIDATED_TARGET.get()
    if validated is None or parsed is None:
        return False
    allowed_uris, sdk_is_mutating = validated
    # A read-only SDK call can NEVER waive a mutating inner hop on the same URI!
    if parsed.is_mutating and not sdk_is_mutating:
        return False
    return set(parsed.effective_targets()).issubset(allowed_uris)


def _pop_header_all_ci(hdrs_obj: Any, target_lower: str) -> None:
    """Remove all occurrences of a header (handling CIMultiDict.popall and dict/httpx.Headers)."""
    if hdrs_obj is None:
        return
    if hasattr(hdrs_obj, "popall"):
        try:
            hdrs_obj.popall(target_lower, None)
            hdrs_obj.popall("X-Buckettrace-Traced", None)
            return
        except (TypeError, KeyError):
            pass
    if hasattr(hdrs_obj, "keys") and hasattr(hdrs_obj, "pop"):
        for k in list(hdrs_obj.keys()):
            if _decode_header_part(k).lower() == target_lower:
                try:
                    hdrs_obj.pop(k, None)
                except (TypeError, KeyError):
                    continue


def _effective_custom_hosts(recorders: list[TraceRecorder], full_url: str) -> set[str]:
    hosts = _union_custom_hosts(recorders)
    if _is_proxy_target(full_url):
        p = urlsplit(full_url)
        if p.netloc:
            hosts.add(p.netloc.lower())
        if p.hostname:
            hosts.add(p.hostname.lower().rstrip("."))
    return hosts


@contextmanager
def _nested_hook_guard(
    layer: str = "other",
    *,
    sdk_targets: tuple[frozenset[str], bool] | frozenset[str] | None = None,
) -> Iterator[None]:
    depth_token = _HOOK_DEPTH.set(_HOOK_DEPTH.get() + 1)
    layer_token = _HOOK_LAYER.set(layer)
    norm_sdk: tuple[frozenset[str], bool] | None = None
    if layer == "sdk" and sdk_targets is not None:
        if isinstance(sdk_targets, tuple):
            norm_sdk = sdk_targets
        else:
            norm_sdk = (sdk_targets, True)
    sdk_token = _SDK_VALIDATED_TARGET.set(norm_sdk) if layer == "sdk" else None
    try:
        yield
    finally:
        if sdk_token is not None:
            _SDK_VALIDATED_TARGET.reset(sdk_token)
        _HOOK_LAYER.reset(layer_token)
        _HOOK_DEPTH.reset(depth_token)


def _format_netloc(scheme: str, host: str, port: int | None) -> str:
    h = host.strip()
    if ":" in h and not h.startswith("["):
        h = f"[{h}]"
    default_port = 443 if scheme == "https" else 80
    if port and port != default_port:
        return f"{h}:{port}"
    return h


def _decode_header_part(val: Any) -> str:
    if isinstance(val, (bytes, bytearray)):
        return val.decode("latin-1")
    return str(val)


def _normalize_headers(headers: Any, base: Any = None) -> dict[str, str]:
    out: dict[str, str] = {}
    for src in (base, headers):
        if src is None:
            continue
        if isinstance(src, Mapping):
            for k, v in src.items():
                out[_decode_header_part(k)] = _decode_header_part(v)
        elif hasattr(src, "items"):
            try:
                for k, v in src.items():
                    out[_decode_header_part(k)] = _decode_header_part(v)
            except (AttributeError, TypeError, ValueError):
                continue
        elif isinstance(src, Iterable) and not isinstance(src, (str, bytes, bytearray)):
            for item in src:
                if isinstance(item, tuple) and len(item) == 2:
                    out[_decode_header_part(item[0])] = _decode_header_part(item[1])
    return out


def _with_proxy_nonce_headers(raw_headers: Any, normalized: dict[str, str]) -> dict[Any, Any]:
    """Copy headers without corrupting bytes keys/values, adding X-Buckettrace-Traced."""
    if isinstance(raw_headers, Mapping):
        out: dict[Any, Any] = dict(raw_headers)
    else:
        out = dict(normalized)
    out["X-Buckettrace-Traced"] = os.environ["BUCKETTRACE_TRACE_NONCE"]
    return out


def _strip_proxy_nonce_headers(raw_headers: Any) -> Any:
    """Remove any X-Buckettrace-Traced header before sending unvalidated/non-storage hops."""
    if not isinstance(raw_headers, Mapping):
        return raw_headers if raw_headers is not None else {}
    has_nonce = any(_decode_header_part(k).lower() == "x-buckettrace-traced" for k in raw_headers)
    if not has_nonce:
        return raw_headers
    return {
        k: v
        for k, v in raw_headers.items()
        if _decode_header_part(k).lower() != "x-buckettrace-traced"
    }


def _append_query_params(url: str, params: Any) -> str:
    if not params:
        return url
    try:
        extra = urlencode(params, doseq=True) if not isinstance(params, str) else params
    except Exception:
        return url
    if not extra:
        return url
    parts = urlsplit(url)
    query = f"{parts.query}&{extra}" if parts.query else extra
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _is_proxy_target(full_url: str) -> bool:
    proxy_url = os.environ.get("BUCKETTRACE_PROXY_URL", "").strip()
    nonce = os.environ.get("BUCKETTRACE_TRACE_NONCE", "").strip()
    if not proxy_url or not nonce:
        return False
    p_target = urlsplit(full_url)
    p_proxy = urlsplit(proxy_url)
    return (
        p_target.scheme.lower() == p_proxy.scheme.lower()
        and (p_target.hostname or "").lower() == (p_proxy.hostname or "").lower()
        and (p_target.port or 80) == (p_proxy.port or 80)
    )


def find_user_caller() -> tuple[str, int, str]:
    """Walk the Python call stack and return the first user-code ``(file, line, func)``."""
    cwd = ""
    try:
        cwd = str(Path(os.getcwd()).resolve())
    except OSError:
        cwd = ""

    frame = sys._getframe(1)
    fallback: tuple[str, int, str] = ("<unknown>", 0, "")
    while frame is not None:
        code = frame.f_code
        filename = code.co_filename or ""
        if filename:
            if filename.startswith("<"):
                # Interactive Jupyter / IPython / `python -c` user code frames
                if (
                    filename.startswith("<ipython-input-")
                    or filename in {"<notebook-cell>", "<string>", "<stdin>"}
                ):
                    return (filename, frame.f_lineno, code.co_name)
                frame = frame.f_back
                continue
            norm = filename.replace("\\", "/")
            is_internal = any(frag in norm for frag in _SKIP_PATH_FRAGMENTS)
            try:
                resolved = str(Path(filename).resolve())
            except OSError:
                resolved = filename
            if resolved == _PACKAGE_DIR or resolved.startswith(_PACKAGE_DIR + os.sep):
                is_internal = True
            if not is_internal and _STDLIB_PREFIXES:
                if resolved.startswith(_STDLIB_PREFIXES):
                    is_internal = True
            if not is_internal:
                display = filename
                if cwd and (resolved == cwd or resolved.startswith(cwd + os.sep)):
                    try:
                        display = os.path.relpath(resolved, cwd)
                    except ValueError:
                        display = os.path.basename(filename)
                else:
                    display = os.path.basename(filename)
                return (display, frame.f_lineno, code.co_name)
            if fallback[0] == "<unknown>" and not (
                resolved == _PACKAGE_DIR or resolved.startswith(_PACKAGE_DIR + os.sep)
            ):
                fallback = (os.path.basename(filename), frame.f_lineno, code.co_name)
        frame = frame.f_back
    return fallback


def _estimate_body_size(body: Any, headers: dict[str, str] | None = None) -> int:
    """Safely estimate outgoing request payload byte size without consuming streams."""
    if headers:
        for k, v in headers.items():
            if k.lower() == "content-length":
                try:
                    val = int(str(v).strip())
                    if val >= 0:
                        return val
                except ValueError:
                    pass
    if body is None:
        return 0
    if isinstance(body, (bytes, bytearray, memoryview)):
        return len(body)
    if isinstance(body, str):
        return len(body.encode("utf-8"))
    if hasattr(body, "tell") and hasattr(body, "seek"):
        try:
            pos = body.tell()
            body.seek(0, os.SEEK_END)
            end = body.tell()
            body.seek(pos)
            return max(0, int(end - pos))
        except Exception:
            return 0
    return 0


def _extract_content_length(headers: Any) -> int:
    if not headers:
        return 0
    try:
        raw = headers.get("Content-Length") or headers.get("content-length")
        if raw is not None:
            return max(0, int(str(raw).strip()))
    except (ValueError, AttributeError):
        pass
    return 0


_BUCKET_REGION_HDR_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")


def _extract_location_upload_id(headers: Any) -> str:
    if not headers:
        return ""
    try:
        loc = headers.get("Location") or headers.get("location")
        if loc and "upload_id=" in str(loc):
            return parse_qs(urlsplit(str(loc)).query).get("upload_id", [""])[0]
    except (AttributeError, TypeError, ValueError):
        return ""
    return ""


def _extract_bucket_region_header(headers: Any) -> str:
    """Extract AWS S3 ``x-amz-bucket-region`` header from any HTTP response headers object."""
    if not headers:
        return ""
    raw: Any = None
    if hasattr(headers, "get"):
        try:
            raw = headers.get("x-amz-bucket-region") or headers.get("X-Amz-Bucket-Region")
        except (TypeError, AttributeError):
            raw = None
    if raw is None:
        items: Any = None
        if hasattr(headers, "items"):
            try:
                items = headers.items()
            except (TypeError, AttributeError):
                items = None
        elif isinstance(headers, (list, tuple)):
            items = headers
        if items is not None:
            for item in items:
                if isinstance(item, (list, tuple)) and len(item) == 2:
                    if _decode_header_part(item[0]).lower() == "x-amz-bucket-region":
                        raw = item[1]
                        break
    if raw is None:
        return ""
    val = _decode_header_part(raw).strip().lower()
    return val if _BUCKET_REGION_HDR_RE.fullmatch(val) else ""


class TraceRecorder:
    """Thread-safe collector and fail-closed policy enforcer for storage events."""

    def __init__(
        self,
        policy: PolicyConfig,
        *,
        command: list[str] | None = None,
    ) -> None:
        self.policy = policy
        self.engine = PolicyEngine(policy)
        self.command = list(command or [])
        self.custom_hosts: set[str] = set(policy.custom_hosts)
        self.started_at = time.monotonic()
        self._lock = threading.Lock()
        self._events: list[StorageEvent] = []
        self._resumable_uris: dict[str, str] = {}
        self._observed_bucket_regions: dict[tuple[str, str], str] = {}
        self._extra_native_modules: set[str] = set()

    def add_custom_host(self, host_or_url: str) -> None:
        raw = host_or_url.strip()
        if not raw:
            return
        if "://" in raw:
            p = urlsplit(raw)
            if p.netloc:
                self.custom_hosts.add(p.netloc.lower())
            if p.hostname:
                self.custom_hosts.add(p.hostname.lower().rstrip("."))
        else:
            self.custom_hosts.add(raw.lower().rstrip("."))

    def record_bucket_region(self, provider: str, bucket: str, region: str) -> None:
        if provider and bucket and region:
            with self._lock:
                self._observed_bucket_regions[(provider, bucket.lower())] = region.strip().lower()

    def get_bucket_region(self, provider: str, bucket: str) -> str:
        if not provider or not bucket:
            return ""
        with self._lock:
            return self._observed_bucket_regions.get((provider, bucket.lower()), "")

    def add_native_modules(self, modules: Iterable[str]) -> None:
        with self._lock:
            for mod in modules:
                m = str(mod).strip()
                if m:
                    self._extra_native_modules.add(m)

    def register_resumable(self, upload_id: str, uri: str) -> None:
        if upload_id and uri:
            with self._lock:
                self._resumable_uris[upload_id] = uri

    def resumable_map(self) -> dict[str, str]:
        with self._lock:
            return dict(self._resumable_uris)

    def clear_events(self) -> None:
        with self._lock:
            self._events.clear()

    def record(self, event: StorageEvent) -> None:
        with self._lock:
            if event.bucket and event.region:
                self._observed_bucket_regions[(event.provider, event.bucket.lower())] = (
                    event.region.strip().lower()
                )
            self._events.append(event)

    def events(self) -> list[StorageEvent]:
        with self._lock:
            return list(self._events)

    def evaluate(
        self,
        parsed: ParsedStorageRequest,
    ) -> tuple[bool, bool, str]:
        """Evaluate policy without side effects.

        Returns ``(should_block_enforce, would_block_audit, matched_rule)``.
        """
        decision = self.engine.evaluate_write(
            parsed.uri,
            parsed.is_mutating,
            target_uris=parsed.effective_targets(),
            key_unknown=parsed.key_unknown,
        )
        if decision.allowed:
            return (False, False, "")
        if self.policy.mode == "enforce":
            return (True, False, decision.matched_rule)
        return (False, True, decision.matched_rule)

    def check_policy(
        self,
        parsed: ParsedStorageRequest,
        *,
        bytes_attempted: int,
        hook_source: str,
        caller: tuple[str, int, str] | None = None,
    ) -> tuple[bool, str]:
        """Evaluate write policy BEFORE sending network bytes on a single recorder."""
        should_block, would_block, rule = self.evaluate(parsed)
        if not should_block:
            return (would_block, rule)

        cfile, cline, cfunc = caller or find_user_caller()
        caller_str = f"{cfile}:{cline}" + (f" ({cfunc})" if cfunc else "")
        self.record(
            StorageEvent(
                timestamp=utc_now_iso(),
                provider=parsed.provider,
                operation=parsed.operation,
                raw_operation=parsed.raw_operation,
                uri=parsed.uri,
                bucket=parsed.bucket,
                key=parsed.key,
                prefix=parsed.prefix,
                is_mutating=True,
                blocked=True,
                would_block=False,
                block_rule=rule,
                bytes_prevented=bytes_attempted,
                status_code=403,
                caller_file=cfile,
                caller_line=cline,
                caller_func=cfunc,
                hook_source=hook_source,
                region=parsed.region,
                upload_id=parsed.upload_id,
                version_id=parsed.version_id,
                error=f"Blocked by {rule}",
            )
        )
        raise BucketWriteBlockedError(
            uri=parsed.uri,
            operation=parsed.operation,
            rule=rule,
            caller=caller_str,
            bytes_attempted=bytes_attempted,
        )

    def build_report(self, *, child_exit_code: int = 0) -> TraceReport:
        elapsed = max(0.0, time.monotonic() - self.started_at)
        proxy_active = bool(os.environ.get("BUCKETTRACE_PROXY_URL", "").strip())
        native_mods: list[str] = []
        if not self.policy.allow_native_untraced and not proxy_active:
            with self._lock:
                extra = set(self._extra_native_modules)
            native_mods = sorted(set(detect_native_storage_modules()) | extra)
        return analyze_events(
            self.events(),
            policy=self.policy,
            command=self.command,
            duration_seconds=elapsed,
            child_exit_code=child_exit_code,
            tool_version=__version__,
            unmonitored_native_modules=native_mods,
        )


_GLOBAL_LOCK = threading.Lock()
_RECORDER_STACK: list[TraceRecorder] = []
_PATCHED_TARGETS: set[str] = set()
_ORIGINALS: dict[str, Any] = {}
_IMPORT_FINDER: _LateHookFinder | None = None
_FORK_HANDLER_REGISTERED = False

_WATCHED_MODULES = frozenset(
    {
        "botocore.client",
        "aiobotocore.client",
        "urllib3.connectionpool",
        "httpx",
        "aiohttp.client",
        "aiohttp.client_reqrep",
    }
)


def _after_fork_child() -> None:
    """Reinitialize locks and drop parent events in forked children to prevent deadlocks & duplicates."""
    global _GLOBAL_LOCK
    _GLOBAL_LOCK = threading.Lock()
    for rec in list(_RECORDER_STACK):
        rec._lock = threading.Lock()
        rec._events.clear()


def _active_recorders() -> list[TraceRecorder]:
    with _GLOBAL_LOCK:
        return list(_RECORDER_STACK)


def _union_custom_hosts(recorders: list[TraceRecorder]) -> set[str]:
    hosts: set[str] = set()
    for r in recorders:
        hosts.update(r.custom_hosts)
    return hosts


def _union_resumable_uris(recorders: list[TraceRecorder]) -> dict[str, str]:
    merged: dict[str, str] = {}
    for r in recorders:
        merged.update(r.resumable_map())
    return merged


def _check_all_recorders(
    recorders: list[TraceRecorder],
    parsed: ParsedStorageRequest,
    *,
    bytes_attempted: int,
    hook_source: str,
    caller: tuple[str, int, str],
) -> dict[int, tuple[bool, str]]:
    """Enforce policy across ALL nested recorders so inner guards can never disable outer guards."""
    blocking_rule = ""
    per_rec_audit: dict[int, tuple[bool, str]] = {}
    for rec in recorders:
        should_block, would_block, rule = rec.evaluate(parsed)
        if should_block and not blocking_rule:
            blocking_rule = rule
        per_rec_audit[id(rec)] = (would_block, rule)

    if blocking_rule:
        cfile, cline, cfunc = caller
        caller_str = f"{cfile}:{cline}" + (f" ({cfunc})" if cfunc else "")
        ev = StorageEvent(
            timestamp=utc_now_iso(),
            provider=parsed.provider,
            operation=parsed.operation,
            raw_operation=parsed.raw_operation,
            uri=parsed.uri,
            bucket=parsed.bucket,
            key=parsed.key,
            prefix=parsed.prefix,
            is_mutating=True,
            blocked=True,
            would_block=False,
            block_rule=blocking_rule,
            bytes_prevented=bytes_attempted,
            status_code=403,
            caller_file=cfile,
            caller_line=cline,
            caller_func=cfunc,
            hook_source=hook_source,
            region=parsed.region,
            upload_id=parsed.upload_id,
            version_id=parsed.version_id,
            error=f"Blocked by {blocking_rule}",
        )
        for rec in recorders:
            rec.record(ev)
        raise BucketWriteBlockedError(
            uri=parsed.uri,
            operation=parsed.operation,
            rule=blocking_rule,
            caller=caller_str,
            bytes_attempted=bytes_attempted,
        )

    return per_rec_audit


def _record_on_all(
    recorders: list[TraceRecorder],
    per_rec_audit: dict[int, tuple[bool, str]],
    *,
    parsed: ParsedStorageRequest,
    operation_override: str | None = None,
    raw_operation_override: str | None = None,
    bytes_read: int,
    bytes_written: int,
    status_code: int | None,
    duration_ms: float,
    caller: tuple[str, int, str],
    hook_source: str,
    upload_id: str,
    region_override: str = "",
    error: str = "",
) -> None:
    cfile, cline, cfunc = caller
    op = operation_override or parsed.operation
    raw_op = raw_operation_override or parsed.raw_operation
    ts = utc_now_iso()
    for rec in recorders:
        if op == "MPU_INIT" and upload_id and parsed.uri:
            rec.register_resumable(upload_id, parsed.uri)
        cached_region = rec.get_bucket_region(parsed.provider, parsed.bucket)
        eff_region = (
            region_override
            or cached_region
            or ("" if parsed.region == "local" else parsed.region)
            or parsed.region
        )
        if region_override and parsed.bucket:
            rec.record_bucket_region(parsed.provider, parsed.bucket, region_override)
        elif not cached_region and eff_region and eff_region != "local" and parsed.bucket:
            rec.record_bucket_region(parsed.provider, parsed.bucket, eff_region)
        wb, br = per_rec_audit.get(id(rec), (False, ""))
        rec.record(
            StorageEvent(
                timestamp=ts,
                provider=parsed.provider,
                operation=op,
                raw_operation=raw_op,
                uri=parsed.uri,
                bucket=parsed.bucket,
                key=parsed.key,
                prefix=parsed.prefix,
                is_mutating=parsed.is_mutating,
                blocked=False,
                would_block=wb,
                block_rule=br,
                bytes_read=bytes_read,
                bytes_written=bytes_written,
                status_code=status_code,
                duration_ms=round(duration_ms, 2),
                caller_file=cfile,
                caller_line=cline,
                caller_func=cfunc,
                hook_source=hook_source,
                region=eff_region,
                upload_id=upload_id,
                version_id=parsed.version_id,
                error=error,
            )
        )


def _finalize_gcs_resumable_op(
    parsed: ParsedStorageRequest, status_code: int | None
) -> tuple[str | None, str | None]:
    if (
        parsed.provider == "gcs"
        and parsed.operation == "MPU_UPLOAD"
        and parsed.upload_id
        and status_code in {200, 201}
    ):
        return ("MPU_COMPLETE", "GCS resumable.complete")
    return (None, None)


class _LateHookLoader(importlib.abc.Loader):
    """Wraps a real loader so watched SDKs are hooked immediately upon first import."""

    def __init__(self, wrapped: importlib.abc.Loader) -> None:
        self._wrapped = wrapped

    def __getattr__(self, name: str) -> Any:
        return getattr(self._wrapped, name)

    def create_module(self, spec: importlib.machinery.ModuleSpec) -> Any:
        if hasattr(self._wrapped, "create_module"):
            return self._wrapped.create_module(spec)
        return None

    def exec_module(self, module: Any) -> None:
        self._wrapped.exec_module(module)
        _patch_loaded_module(module.__name__)


class _LateHookFinder(importlib.abc.MetaPathFinder):
    """Zero-overhead meta_path observer for the 5 optional cloud SDK modules."""

    def __init__(self) -> None:
        self._in_find = threading.local()

    def find_spec(
        self,
        fullname: str,
        path: Any,
        target: Any = None,
    ) -> importlib.machinery.ModuleSpec | None:
        if fullname not in _WATCHED_MODULES:
            return None
        if getattr(self._in_find, "busy", False):
            return None
        self._in_find.busy = True
        try:
            for finder in sys.meta_path:
                if finder is self:
                    continue
                if hasattr(finder, "find_spec"):
                    spec = finder.find_spec(fullname, path, target)
                    if spec is not None and spec.loader is not None:
                        spec.loader = _LateHookLoader(spec.loader)
                        return spec
        finally:
            self._in_find.busy = False
        return None


def _patch_http_client() -> None:
    if "http.client" in _PATCHED_TARGETS:
        return
    orig_request = http.client.HTTPConnection.request
    orig_putrequest = http.client.HTTPConnection.putrequest
    orig_putheader = http.client.HTTPConnection.putheader
    orig_endheaders = http.client.HTTPConnection.endheaders
    orig_getresponse = http.client.HTTPConnection.getresponse

    _ORIGINALS["http.client.request"] = orig_request
    _ORIGINALS["http.client.putrequest"] = orig_putrequest
    _ORIGINALS["http.client.putheader"] = orig_putheader
    _ORIGINALS["http.client.endheaders"] = orig_endheaders
    _ORIGINALS["http.client.getresponse"] = orig_getresponse

    def _build_conn_url(conn: http.client.HTTPConnection, url: str) -> str:
        if url.lower().startswith(("http://", "https://")):
            return url
        scheme = "https" if isinstance(conn, http.client.HTTPSConnection) else "http"
        netloc = _format_netloc(scheme, getattr(conn, "host", ""), getattr(conn, "port", None))
        rel = url if url.startswith("/") else f"/{url}"
        return f"{scheme}://{netloc}{rel}"

    def wrapped_request(
        self: http.client.HTTPConnection,
        method: str,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        *,
        encode_chunked: bool = False,
    ) -> Any:
        recorders = _active_recorders()
        if not recorders:
            return orig_request(
                self, method, url, body=body, headers=headers or {}, encode_chunked=encode_chunked
            )

        hdrs = _normalize_headers(headers)
        full_url = _build_conn_url(self, url)
        parsed: ParsedStorageRequest | None = None
        hook_src = "http.client"
        if _depth_get() > 0:
            if _HOOK_LAYER.get() == "sdk":
                # P0-3: Verify inner hop targets the exact SDK-validated URI before skipping or tagging proxy nonce!
                inner_parsed = parse_http_storage_request(
                    method,
                    full_url,
                    hdrs,
                    custom_hosts=_effective_custom_hosts(recorders, full_url),
                    body=body,
                    resumable_uris=_union_resumable_uris(recorders),
                )
                if _matches_validated_sdk_target(inner_parsed):
                    send_hdrs = (
                        _with_proxy_nonce_headers(headers, hdrs)
                        if _is_proxy_target(full_url)
                        else (headers if headers is not None else {})
                    )
                    with _nested_hook_guard("http.client"):
                        return orig_request(
                            self,
                            method,
                            url,
                            body=body,
                            headers=send_hdrs,
                            encode_chunked=encode_chunked,
                        )
                if inner_parsed is None:
                    clean_hdrs = _strip_proxy_nonce_headers(headers)
                    with _nested_hook_guard("http.client"):
                        return orig_request(
                            self,
                            method,
                            url,
                            body=body,
                            headers=clean_hdrs,
                            encode_chunked=encode_chunked,
                        )
                # Mismatched storage target (e.g. redirect under SDK): fall through to full enforce + record!
                parsed = inner_parsed
                hook_src = "http.client-redirect"
            else:
                if _is_proxy_target(full_url):
                    send_hdrs = _with_proxy_nonce_headers(headers, hdrs)
                else:
                    send_hdrs = headers if headers is not None else {}
                with _nested_hook_guard("http.client"):
                    return orig_request(
                        self,
                        method,
                        url,
                        body=body,
                        headers=send_hdrs,
                        encode_chunked=encode_chunked,
                    )

        if parsed is None:
            parsed = parse_http_storage_request(
                method,
                full_url,
                hdrs,
                custom_hosts=_effective_custom_hosts(recorders, full_url),
                body=body,
                resumable_uris=_union_resumable_uris(recorders),
            )
        if parsed is None:
            with _nested_hook_guard("http.client"):
                return orig_request(
                    self,
                    method,
                    url,
                    body=body,
                    headers=_strip_proxy_nonce_headers(headers),
                    encode_chunked=encode_chunked,
                )

        caller = find_user_caller()
        bytes_out = _estimate_body_size(body, hdrs) if parsed.is_mutating else 0
        per_rec_audit = _check_all_recorders(
            recorders,
            parsed,
            bytes_attempted=bytes_out,
            hook_source=hook_src,
            caller=caller,
        )

        if _is_proxy_target(full_url):
            send_headers: Any = _with_proxy_nonce_headers(headers, hdrs)
        else:
            send_headers = headers if headers is not None else {}

        started = time.monotonic()
        pending = {
            "recorders": recorders,
            "per_rec_audit": per_rec_audit,
            "parsed": parsed,
            "caller": caller,
            "bytes_out": bytes_out,
            "started": started,
            "hook_source": hook_src,
        }
        setattr(self, "_buckettrace_pending", pending)
        try:
            with _nested_hook_guard("http.client"):
                return orig_request(
                    self,
                    method,
                    url,
                    body=body,
                    headers=send_headers,
                    encode_chunked=encode_chunked,
                )
        except Exception:
            setattr(self, "_buckettrace_pending", None)
            raise

    def wrapped_putrequest(
        self: http.client.HTTPConnection,
        method: str,
        url: str,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        recorders = _active_recorders()
        in_sdk_layer = _depth_get() > 0 and _HOOK_LAYER.get() == "sdk"
        if not recorders or (_depth_get() > 0 and not in_sdk_layer):
            return orig_putrequest(self, method, url, *args, **kwargs)
        # Defer full evaluation until endheaders() so Host/Content-Length headers & body are visible,
        # while buffering request line so zero mutating bytes can be flushed if denied.
        setattr(
            self,
            "_buckettrace_raw_put",
            {
                "method": method,
                "url": url,
                "args": args,
                "kwargs": kwargs,
                "headers": [],
                "recorders": recorders,
                "caller": find_user_caller(),
                "sdk_layer": in_sdk_layer,
            },
        )
        return None

    def wrapped_putheader(
        self: http.client.HTTPConnection, header: str, *values: Any
    ) -> Any:
        raw_put = getattr(self, "_buckettrace_raw_put", None)
        if raw_put is not None and (_depth_get() == 0 or _HOOK_LAYER.get() == "sdk"):
            raw_put["headers"].append((header, values))
            return None
        return orig_putheader(self, header, *values)

    def wrapped_endheaders(
        self: http.client.HTTPConnection,
        message_body: Any = None,
        *,
        encode_chunked: bool = False,
    ) -> Any:
        raw_put = getattr(self, "_buckettrace_raw_put", None)
        if raw_put is None or (_depth_get() > 0 and _HOOK_LAYER.get() != "sdk"):
            return orig_endheaders(self, message_body=message_body, encode_chunked=encode_chunked)

        setattr(self, "_buckettrace_raw_put", None)
        recorders: list[TraceRecorder] = raw_put["recorders"]
        hdrs: dict[str, str] = {}
        for hname, hvals in raw_put["headers"]:
            hdrs[_decode_header_part(hname)] = ", ".join(_decode_header_part(v) for v in hvals)
        full_url = _build_conn_url(self, raw_put["url"])
        parsed = parse_http_storage_request(
            raw_put["method"],
            full_url,
            hdrs,
            custom_hosts=_effective_custom_hosts(recorders, full_url),
            body=message_body,
            resumable_uris=_union_resumable_uris(recorders),
        )
        if raw_put.get("sdk_layer"):
            if _matches_validated_sdk_target(parsed):
                if _is_proxy_target(full_url):
                    raw_put["headers"].append(
                        ("X-Buckettrace-Traced", (os.environ["BUCKETTRACE_TRACE_NONCE"],))
                    )
            elif parsed is None:
                raw_put["headers"] = [
                    (hn, hv)
                    for hn, hv in raw_put["headers"]
                    if _decode_header_part(hn).lower() != "x-buckettrace-traced"
                ]
            else:
                bytes_out = _estimate_body_size(message_body, hdrs) if parsed.is_mutating else 0
                per_rec_audit = _check_all_recorders(
                    recorders,
                    parsed,
                    bytes_attempted=bytes_out,
                    hook_source="http.client-redirect",
                    caller=raw_put["caller"],
                )
                setattr(
                    self,
                    "_buckettrace_pending",
                    {
                        "recorders": recorders,
                        "per_rec_audit": per_rec_audit,
                        "parsed": parsed,
                        "caller": raw_put["caller"],
                        "bytes_out": bytes_out,
                        "started": time.monotonic(),
                        "hook_source": "http.client-redirect",
                    },
                )
                if _is_proxy_target(full_url):
                    raw_put["headers"].append(
                        ("X-Buckettrace-Traced", (os.environ["BUCKETTRACE_TRACE_NONCE"],))
                    )
        elif parsed is not None:
            bytes_out = _estimate_body_size(message_body, hdrs) if parsed.is_mutating else 0
            per_rec_audit = _check_all_recorders(
                recorders,
                parsed,
                bytes_attempted=bytes_out,
                hook_source="http.client",
                caller=raw_put["caller"],
            )
            setattr(
                self,
                "_buckettrace_pending",
                {
                    "recorders": recorders,
                    "per_rec_audit": per_rec_audit,
                    "parsed": parsed,
                    "caller": raw_put["caller"],
                    "bytes_out": bytes_out,
                    "started": time.monotonic(),
                    "hook_source": "http.client",
                },
            )
            if _is_proxy_target(full_url):
                raw_put["headers"].append(
                    ("X-Buckettrace-Traced", (os.environ["BUCKETTRACE_TRACE_NONCE"],))
                )

        try:
            with _nested_hook_guard("http.client"):
                orig_putrequest(
                    self,
                    raw_put["method"],
                    raw_put["url"],
                    *raw_put["args"],
                    **raw_put["kwargs"],
                )
                for hname, hvals in raw_put["headers"]:
                    orig_putheader(self, hname, *hvals)
                return orig_endheaders(
                    self, message_body=message_body, encode_chunked=encode_chunked
                )
        except Exception:
            setattr(self, "_buckettrace_pending", None)
            raise

    def wrapped_getresponse(self: http.client.HTTPConnection) -> http.client.HTTPResponse:
        pending = getattr(self, "_buckettrace_pending", None)
        if pending is not None:
            setattr(self, "_buckettrace_pending", None)
        err_msg = ""
        resp: http.client.HTTPResponse | None = None
        try:
            with _nested_hook_guard("http.client"):
                resp = orig_getresponse(self)
            return resp
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            if pending is not None:
                parsed: ParsedStorageRequest = pending["parsed"]
                elapsed_ms = (time.monotonic() - pending["started"]) * 1000.0
                status_code = resp.status if resp is not None else None
                resp_headers = resp.headers if resp is not None else None
                bytes_in = (
                    _extract_content_length(resp_headers)
                    if resp is not None and parsed.operation in {"GET", "GET_RANGE"}
                    else 0
                )
                upload_id = parsed.upload_id or _extract_location_upload_id(resp_headers)
                resp_region = _extract_bucket_region_header(resp_headers)
                op_ov, raw_ov = _finalize_gcs_resumable_op(parsed, status_code)
                _record_on_all(
                    pending["recorders"],
                    pending["per_rec_audit"],
                    parsed=parsed,
                    operation_override=op_ov,
                    raw_operation_override=raw_ov,
                    bytes_read=bytes_in,
                    bytes_written=pending["bytes_out"],
                    status_code=status_code,
                    duration_ms=elapsed_ms,
                    caller=pending["caller"],
                    hook_source=pending.get("hook_source", "http.client"),
                    upload_id=upload_id,
                    region_override=resp_region,
                    error=err_msg,
                )

    http.client.HTTPConnection.request = wrapped_request  # type: ignore[method-assign]
    http.client.HTTPConnection.putrequest = wrapped_putrequest  # type: ignore[method-assign]
    http.client.HTTPConnection.putheader = wrapped_putheader  # type: ignore[method-assign]
    http.client.HTTPConnection.endheaders = wrapped_endheaders  # type: ignore[method-assign]
    http.client.HTTPConnection.getresponse = wrapped_getresponse  # type: ignore[method-assign]
    _PATCHED_TARGETS.add("http.client")


def _patch_urllib3() -> None:
    if "urllib3.connectionpool" in _PATCHED_TARGETS:
        return
    mod = sys.modules.get("urllib3.connectionpool")
    if mod is None or not hasattr(mod, "HTTPConnectionPool"):
        return
    pool_cls = mod.HTTPConnectionPool
    orig_urlopen = pool_cls.urlopen
    _ORIGINALS["urllib3.urlopen"] = orig_urlopen

    def wrapped_urlopen(
        self: Any,
        method: str,
        url: str,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        recorders = _active_recorders()
        if not recorders:
            return orig_urlopen(self, method, url, *args, **kwargs)

        body = args[0] if len(args) >= 1 else kwargs.get("body")
        headers = args[1] if len(args) >= 2 else kwargs.get("headers")

        scheme = getattr(self, "scheme", "http")
        host = getattr(self, "host", "")
        port = getattr(self, "port", None)
        if url.lower().startswith(("http://", "https://")):
            full_url = url
        else:
            netloc = _format_netloc(scheme, host, port)
            rel = url if url.startswith("/") else f"/{url}"
            full_url = f"{scheme}://{netloc}{rel}"

        merged_hdrs = _normalize_headers(headers, base=getattr(self, "headers", None))

        def _call_orig(*, allow_proxy_nonce: bool = True, strip_nonce: bool = False) -> Any:
            if allow_proxy_nonce and _is_proxy_target(full_url):
                send_hdrs = _with_proxy_nonce_headers(headers, merged_hdrs)
                if len(args) >= 2:
                    fwd_args = (args[0], send_hdrs, *args[2:])
                    return orig_urlopen(self, method, url, *fwd_args, **kwargs)
                fwd_kwargs = dict(kwargs)
                fwd_kwargs["headers"] = send_hdrs
                return orig_urlopen(self, method, url, *args, **fwd_kwargs)
            if strip_nonce and headers is not None:
                clean_hdrs = _strip_proxy_nonce_headers(headers)
                if clean_hdrs is not headers:
                    if len(args) >= 2:
                        fwd_args = (args[0], clean_hdrs, *args[2:])
                        return orig_urlopen(self, method, url, *fwd_args, **kwargs)
                    fwd_kwargs = dict(kwargs)
                    fwd_kwargs["headers"] = clean_hdrs
                    return orig_urlopen(self, method, url, *args, **fwd_kwargs)
            return orig_urlopen(self, method, url, *args, **kwargs)

        eff_hosts = _effective_custom_hosts(recorders, full_url)
        parsed = parse_http_storage_request(
            method,
            full_url,
            merged_hdrs,
            custom_hosts=eff_hosts,
            body=body,
            resumable_uris=_union_resumable_uris(recorders),
        )

        # Suppress only when outer SDK already validated THIS exact target URI.
        # Redirect hops (307/308) targeting a different bucket/key are ALWAYS re-enforced!
        if _depth_get() > 0:
            layer = _HOOK_LAYER.get()
            if layer == "sdk":
                if _matches_validated_sdk_target(parsed):
                    return _call_orig(allow_proxy_nonce=True)
                if parsed is None:
                    return _call_orig(allow_proxy_nonce=False, strip_nonce=True)
            elif layer != "urllib3":
                return _call_orig(allow_proxy_nonce=True)

        if parsed is None:
            return _call_orig(allow_proxy_nonce=False, strip_nonce=True)

        caller = find_user_caller()
        bytes_out = _estimate_body_size(body, merged_hdrs) if parsed.is_mutating else 0
        per_rec_audit = _check_all_recorders(
            recorders,
            parsed,
            bytes_attempted=bytes_out,
            hook_source="urllib3",
            caller=caller,
        )

        started = time.monotonic()
        status_code: int | None = None
        bytes_in = 0
        err_msg = ""
        upload_id = parsed.upload_id
        resp_region = ""
        blocked_downstream = False
        try:
            with _nested_hook_guard("urllib3"):
                resp = _call_orig(allow_proxy_nonce=True)
            status_code = getattr(resp, "status", None)
            resp_headers = getattr(resp, "headers", None)
            resp_region = _extract_bucket_region_header(resp_headers)
            if parsed.operation in {"GET", "GET_RANGE"}:
                bytes_in = _extract_content_length(resp_headers)
                # Inspect cached private _body only — NEVER access resp.data (drains streams / OOMs).
                cached_body = getattr(resp, "_body", None)
                if bytes_in == 0 and isinstance(cached_body, (bytes, bytearray)):
                    bytes_in = len(cached_body)
            if not upload_id:
                upload_id = _extract_location_upload_id(resp_headers)
            return resp
        except BucketWriteBlockedError:
            blocked_downstream = True
            raise
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            if not blocked_downstream:
                op_ov, raw_ov = _finalize_gcs_resumable_op(parsed, status_code)
                _record_on_all(
                    recorders,
                    per_rec_audit,
                    parsed=parsed,
                    operation_override=op_ov,
                    raw_operation_override=raw_ov,
                    bytes_read=bytes_in,
                    bytes_written=bytes_out,
                    status_code=status_code,
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    caller=caller,
                    hook_source="urllib3",
                    upload_id=upload_id,
                    region_override=resp_region,
                    error=err_msg,
                )

    pool_cls.urlopen = wrapped_urlopen
    _PATCHED_TARGETS.add("urllib3.connectionpool")


def _patch_botocore() -> None:
    if "botocore.client" in _PATCHED_TARGETS:
        return
    mod = sys.modules.get("botocore.client")
    if mod is None or not hasattr(mod, "BaseClient"):
        return
    base_cls = mod.BaseClient
    orig_call = base_cls._make_api_call
    _ORIGINALS["botocore._make_api_call"] = orig_call

    def wrapped_make_api_call(self: Any, operation_name: str, api_params: dict[str, Any]) -> Any:
        recorders = _active_recorders()
        if not recorders or _depth_get() > 0:
            return orig_call(self, operation_name, api_params)
        svc = getattr(getattr(self, "_service_model", None), "service_name", "")
        if svc != "s3":
            return orig_call(self, operation_name, api_params)

        endpoint_url = str(getattr(getattr(self, "_endpoint", None), "host", "") or "")
        region = str(getattr(getattr(self, "meta", None), "region_name", "") or "")
        parsed = classify_botocore_operation(
            operation_name,
            api_params,
            endpoint_url=endpoint_url,
            region=region,
        )
        caller = find_user_caller()
        bytes_out = _estimate_body_size(api_params.get("Body")) if parsed.is_mutating else 0
        per_rec_audit = _check_all_recorders(
            recorders,
            parsed,
            bytes_attempted=bytes_out,
            hook_source="botocore",
            caller=caller,
        )
        started = time.monotonic()
        status_code: int | None = None
        bytes_in = 0
        upload_id = parsed.upload_id
        resp_region = ""
        err_msg = ""
        blocked_downstream = False
        try:
            with _nested_hook_guard(
                "sdk", sdk_targets=(frozenset(parsed.effective_targets()), parsed.is_mutating)
            ):
                resp = orig_call(self, operation_name, api_params)
            if isinstance(resp, dict):
                meta = resp.get("ResponseMetadata") or {}
                status_code = meta.get("HTTPStatusCode")
                resp_region = _extract_bucket_region_header(meta.get("HTTPHeaders"))
                if parsed.operation in {"GET", "GET_RANGE"}:
                    bytes_in = int(resp.get("ContentLength") or 0)
                if not upload_id and resp.get("UploadId"):
                    upload_id = str(resp["UploadId"])
            return resp
        except BucketWriteBlockedError:
            blocked_downstream = True
            raise
        except Exception as exc:
            err_resp = getattr(exc, "response", None)
            if isinstance(err_resp, dict):
                err_meta = err_resp.get("ResponseMetadata") or {}
                if status_code is None:
                    status_code = err_meta.get("HTTPStatusCode")
                resp_region = _extract_bucket_region_header(err_meta.get("HTTPHeaders"))
            err_msg = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            if not blocked_downstream:
                _record_on_all(
                    recorders,
                    per_rec_audit,
                    parsed=parsed,
                    bytes_read=bytes_in,
                    bytes_written=bytes_out,
                    status_code=status_code,
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    caller=caller,
                    hook_source="botocore",
                    upload_id=upload_id,
                    region_override=resp_region,
                    error=err_msg,
                )

    base_cls._make_api_call = wrapped_make_api_call
    _PATCHED_TARGETS.add("botocore.client")


def _patch_aiobotocore() -> None:
    if "aiobotocore.client" in _PATCHED_TARGETS:
        return
    mod = sys.modules.get("aiobotocore.client")
    if mod is None or not hasattr(mod, "AioBaseClient"):
        return
    base_cls = mod.AioBaseClient
    orig_call = base_cls._make_api_call
    _ORIGINALS["aiobotocore._make_api_call"] = orig_call

    async def wrapped_aio_call(self: Any, operation_name: str, api_params: dict[str, Any]) -> Any:
        recorders = _active_recorders()
        if not recorders or _depth_get() > 0:
            return await orig_call(self, operation_name, api_params)
        svc = getattr(getattr(self, "_service_model", None), "service_name", "")
        if svc != "s3":
            return await orig_call(self, operation_name, api_params)

        endpoint_url = str(getattr(getattr(self, "_endpoint", None), "host", "") or "")
        region = str(getattr(getattr(self, "meta", None), "region_name", "") or "")
        parsed = classify_botocore_operation(
            operation_name,
            api_params,
            endpoint_url=endpoint_url,
            region=region,
        )
        caller = find_user_caller()
        bytes_out = _estimate_body_size(api_params.get("Body")) if parsed.is_mutating else 0
        per_rec_audit = _check_all_recorders(
            recorders,
            parsed,
            bytes_attempted=bytes_out,
            hook_source="aiobotocore",
            caller=caller,
        )
        started = time.monotonic()
        status_code: int | None = None
        bytes_in = 0
        upload_id = parsed.upload_id
        resp_region = ""
        err_msg = ""
        blocked_downstream = False
        try:
            with _nested_hook_guard(
                "sdk", sdk_targets=(frozenset(parsed.effective_targets()), parsed.is_mutating)
            ):
                resp = await orig_call(self, operation_name, api_params)
            if isinstance(resp, dict):
                meta = resp.get("ResponseMetadata") or {}
                status_code = meta.get("HTTPStatusCode")
                resp_region = _extract_bucket_region_header(meta.get("HTTPHeaders"))
                if parsed.operation in {"GET", "GET_RANGE"}:
                    bytes_in = int(resp.get("ContentLength") or 0)
                if not upload_id and resp.get("UploadId"):
                    upload_id = str(resp["UploadId"])
            return resp
        except BucketWriteBlockedError:
            blocked_downstream = True
            raise
        except Exception as exc:
            err_resp = getattr(exc, "response", None)
            if isinstance(err_resp, dict):
                err_meta = err_resp.get("ResponseMetadata") or {}
                if status_code is None:
                    status_code = err_meta.get("HTTPStatusCode")
                resp_region = _extract_bucket_region_header(err_meta.get("HTTPHeaders"))
            err_msg = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            if not blocked_downstream:
                _record_on_all(
                    recorders,
                    per_rec_audit,
                    parsed=parsed,
                    bytes_read=bytes_in,
                    bytes_written=bytes_out,
                    status_code=status_code,
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    caller=caller,
                    hook_source="aiobotocore",
                    upload_id=upload_id,
                    region_override=resp_region,
                    error=err_msg,
                )

    base_cls._make_api_call = wrapped_aio_call
    _PATCHED_TARGETS.add("aiobotocore.client")


def _safe_httpx_body(request: Any) -> Any:
    """Safely read buffered httpx request bytes without triggering RequestNotRead on streams."""
    return getattr(request, "_content", None)


def _patch_httpx() -> None:
    if "httpx" in _PATCHED_TARGETS:
        return
    mod = sys.modules.get("httpx")
    if mod is None or not hasattr(mod, "Client"):
        return

    # Hook _send_single_request when available so EVERY 307/308 redirect hop is intercepted.
    # Fall back to .send only for lightweight mocks that do not implement _send_single_request.
    sync_attr = (
        "_send_single_request" if hasattr(mod.Client, "_send_single_request") else "send"
    )
    orig_send = getattr(mod.Client, sync_attr)
    _ORIGINALS[f"httpx.Client.{sync_attr}"] = orig_send

    def wrapped_send(self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
        recorders = _active_recorders()
        if not recorders or _depth_get() > 0:
            return orig_send(self, request, *args, **kwargs)
        hdrs = _normalize_headers(getattr(request, "headers", None))
        body = _safe_httpx_body(request)
        full_url = str(request.url)
        parsed = parse_http_storage_request(
            str(request.method),
            full_url,
            hdrs,
            custom_hosts=_effective_custom_hosts(recorders, full_url),
            body=body,
            resumable_uris=_union_resumable_uris(recorders),
        )
        if parsed is None:
            _pop_header_all_ci(getattr(request, "headers", None), "x-buckettrace-traced")
            return orig_send(self, request, *args, **kwargs)

        caller = find_user_caller()
        bytes_out = _estimate_body_size(body, hdrs) if parsed.is_mutating else 0
        per_rec_audit = _check_all_recorders(
            recorders, parsed, bytes_attempted=bytes_out, hook_source="httpx", caller=caller
        )
        if _is_proxy_target(full_url):
            request.headers["X-Buckettrace-Traced"] = os.environ["BUCKETTRACE_TRACE_NONCE"]

        started = time.monotonic()
        status_code: int | None = None
        bytes_in = 0
        upload_id = parsed.upload_id
        resp_region = ""
        err_msg = ""
        blocked_downstream = False
        try:
            with _nested_hook_guard("httpx"):
                resp = orig_send(self, request, *args, **kwargs)
            status_code = getattr(resp, "status_code", None)
            resp_headers = getattr(resp, "headers", None)
            resp_region = _extract_bucket_region_header(resp_headers)
            if parsed.operation in {"GET", "GET_RANGE"}:
                bytes_in = _extract_content_length(resp_headers)
            if not upload_id:
                upload_id = _extract_location_upload_id(resp_headers)
            return resp
        except BucketWriteBlockedError:
            blocked_downstream = True
            raise
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            if not blocked_downstream:
                op_ov, raw_ov = _finalize_gcs_resumable_op(parsed, status_code)
                _record_on_all(
                    recorders,
                    per_rec_audit,
                    parsed=parsed,
                    operation_override=op_ov,
                    raw_operation_override=raw_ov,
                    bytes_read=bytes_in,
                    bytes_written=bytes_out,
                    status_code=status_code,
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    caller=caller,
                    hook_source="httpx",
                    upload_id=upload_id,
                    region_override=resp_region,
                    error=err_msg,
                )

    setattr(mod.Client, sync_attr, wrapped_send)

    # Patch httpx.AsyncClient as well (uses httpcore directly, never http.client!)
    if hasattr(mod, "AsyncClient"):
        async_attr = (
            "_send_single_request"
            if hasattr(mod.AsyncClient, "_send_single_request")
            else "send"
        )
        orig_async_send = getattr(mod.AsyncClient, async_attr)
        _ORIGINALS[f"httpx.AsyncClient.{async_attr}"] = orig_async_send

        async def wrapped_async_send(self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
            recorders = _active_recorders()
            if not recorders or _depth_get() > 0:
                return await orig_async_send(self, request, *args, **kwargs)
            hdrs = _normalize_headers(getattr(request, "headers", None))
            body = _safe_httpx_body(request)
            full_url = str(request.url)
            parsed = parse_http_storage_request(
                str(request.method),
                full_url,
                hdrs,
                custom_hosts=_effective_custom_hosts(recorders, full_url),
                body=body,
                resumable_uris=_union_resumable_uris(recorders),
            )
            if parsed is None:
                _pop_header_all_ci(getattr(request, "headers", None), "x-buckettrace-traced")
                return await orig_async_send(self, request, *args, **kwargs)

            caller = find_user_caller()
            bytes_out = _estimate_body_size(body, hdrs) if parsed.is_mutating else 0
            per_rec_audit = _check_all_recorders(
                recorders,
                parsed,
                bytes_attempted=bytes_out,
                hook_source="httpx-async",
                caller=caller,
            )
            if _is_proxy_target(full_url):
                request.headers["X-Buckettrace-Traced"] = os.environ["BUCKETTRACE_TRACE_NONCE"]

            started = time.monotonic()
            status_code: int | None = None
            bytes_in = 0
            upload_id = parsed.upload_id
            resp_region = ""
            err_msg = ""
            blocked_downstream = False
            try:
                with _nested_hook_guard("httpx"):
                    resp = await orig_async_send(self, request, *args, **kwargs)
                status_code = getattr(resp, "status_code", None)
                resp_headers = getattr(resp, "headers", None)
                resp_region = _extract_bucket_region_header(resp_headers)
                if parsed.operation in {"GET", "GET_RANGE"}:
                    bytes_in = _extract_content_length(resp_headers)
                if not upload_id:
                    upload_id = _extract_location_upload_id(resp_headers)
                return resp
            except BucketWriteBlockedError:
                blocked_downstream = True
                raise
            except Exception as exc:
                err_msg = f"{type(exc).__name__}: {exc}"
                raise
            finally:
                if not blocked_downstream:
                    op_ov, raw_ov = _finalize_gcs_resumable_op(parsed, status_code)
                    _record_on_all(
                        recorders,
                        per_rec_audit,
                        parsed=parsed,
                        operation_override=op_ov,
                        raw_operation_override=raw_ov,
                        bytes_read=bytes_in,
                        bytes_written=bytes_out,
                        status_code=status_code,
                        duration_ms=(time.monotonic() - started) * 1000.0,
                        caller=caller,
                        hook_source="httpx-async",
                        upload_id=upload_id,
                        region_override=resp_region,
                        error=err_msg,
                    )

        setattr(mod.AsyncClient, async_attr, wrapped_async_send)

    _PATCHED_TARGETS.add("httpx")


def _patch_aiohttp() -> None:
    if "aiohttp.client" in _PATCHED_TARGETS:
        return
    mod = sys.modules.get("aiohttp.client")
    if mod is None or not hasattr(mod, "ClientSession"):
        return
    orig_req = mod.ClientSession._request
    _ORIGINALS["aiohttp._request"] = orig_req

    async def wrapped_aiohttp_req(
        self: Any, method: str, str_or_url: Any, *args: Any, **kwargs: Any
    ) -> Any:
        recorders = _active_recorders()
        if not recorders:
            return await orig_req(self, method, str_or_url, *args, **kwargs)

        raw_url = str(str_or_url)
        base_url = getattr(self, "_base_url", None)
        if base_url and not raw_url.lower().startswith(("http://", "https://")):
            raw_url = urljoin(str(base_url), raw_url)
        full_url = _append_query_params(raw_url, kwargs.get("params"))

        hdrs = _normalize_headers(
            kwargs.get("headers"), base=getattr(self, "_default_headers", None)
        )
        if _depth_get() > 0:
            if _HOOK_LAYER.get() == "sdk":
                inner_parsed = parse_http_storage_request(
                    method,
                    full_url,
                    hdrs,
                    custom_hosts=_effective_custom_hosts(recorders, full_url),
                    body=kwargs.get("data"),
                    resumable_uris=_union_resumable_uris(recorders),
                )
                if _matches_validated_sdk_target(inner_parsed):
                    if _is_proxy_target(full_url):
                        req_hdrs = _with_proxy_nonce_headers(kwargs.get("headers"), hdrs)
                        kwargs = dict(kwargs)
                        kwargs["headers"] = req_hdrs
                    return await orig_req(self, method, str_or_url, *args, **kwargs)
                # Fall through to enforce if inner target differs from validated SDK target
            else:
                if _is_proxy_target(full_url):
                    req_hdrs = _with_proxy_nonce_headers(kwargs.get("headers"), hdrs)
                    kwargs = dict(kwargs)
                    kwargs["headers"] = req_hdrs
                return await orig_req(self, method, str_or_url, *args, **kwargs)
        body = kwargs.get("data")
        if body is None and "json" in kwargs and kwargs["json"] is not None:
            import json as _json

            try:
                body = _json.dumps(kwargs["json"]).encode("utf-8")
            except Exception:
                body = None

        parsed = parse_http_storage_request(
            method,
            full_url,
            hdrs,
            custom_hosts=_effective_custom_hosts(recorders, full_url),
            body=body,
            resumable_uris=_union_resumable_uris(recorders),
        )
        if parsed is None:
            if "headers" in kwargs and kwargs["headers"] is not None:
                clean_h = _strip_proxy_nonce_headers(kwargs["headers"])
                if clean_h is not kwargs["headers"]:
                    kwargs = dict(kwargs)
                    kwargs["headers"] = clean_h
            return await orig_req(self, method, str_or_url, *args, **kwargs)

        caller = find_user_caller()
        bytes_out = _estimate_body_size(body, hdrs) if parsed.is_mutating else 0
        per_rec_audit = _check_all_recorders(
            recorders, parsed, bytes_attempted=bytes_out, hook_source="aiohttp", caller=caller
        )
        if _is_proxy_target(full_url):
            req_hdrs = _with_proxy_nonce_headers(kwargs.get("headers"), hdrs)
            kwargs = dict(kwargs)
            kwargs["headers"] = req_hdrs

        started = time.monotonic()
        status_code: int | None = None
        bytes_in = 0
        upload_id = parsed.upload_id
        resp_region = ""
        err_msg = ""
        blocked_downstream = False
        first_url_tok = _AIOHTTP_FIRST_URL.set(_canonical_url_key(full_url))
        try:
            with _nested_hook_guard("aiohttp"):
                resp = await orig_req(self, method, str_or_url, *args, **kwargs)
            status_code = getattr(resp, "status", None)
            resp_headers = getattr(resp, "headers", None)
            resp_region = _extract_bucket_region_header(resp_headers)
            if parsed.operation in {"GET", "GET_RANGE"}:
                bytes_in = _extract_content_length(resp_headers)
            if not upload_id:
                upload_id = _extract_location_upload_id(resp_headers)
            return resp
        except BucketWriteBlockedError:
            blocked_downstream = True
            raise
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            _AIOHTTP_FIRST_URL.reset(first_url_tok)
            if not blocked_downstream:
                op_ov, raw_ov = _finalize_gcs_resumable_op(parsed, status_code)
                _record_on_all(
                    recorders,
                    per_rec_audit,
                    parsed=parsed,
                    operation_override=op_ov,
                    raw_operation_override=raw_ov,
                    bytes_read=bytes_in,
                    bytes_written=bytes_out,
                    status_code=status_code,
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    caller=caller,
                    hook_source="aiohttp",
                    upload_id=upload_id,
                    region_override=resp_region,
                    error=err_msg,
                )

    mod.ClientSession._request = wrapped_aiohttp_req
    _PATCHED_TARGETS.add("aiohttp.client")
    if "aiohttp.client_reqrep" in sys.modules:
        _patch_aiohttp_reqrep()


def _patch_aiohttp_reqrep() -> None:
    """Enforce write guards on 307/308 redirect hops inside aiohttp.ClientSession._request."""
    if "aiohttp.client_reqrep" in _PATCHED_TARGETS:
        return
    mod = sys.modules.get("aiohttp.client_reqrep")
    if mod is None or not hasattr(mod, "ClientRequest"):
        return
    orig_send = mod.ClientRequest.send
    _ORIGINALS["aiohttp.ClientRequest.send"] = orig_send

    async def wrapped_req_send(self: Any, conn: Any) -> Any:
        recorders = _active_recorders()
        if not recorders:
            return await orig_send(self, conn)
        full_url = str(getattr(self, "url", ""))
        hdrs = _normalize_headers(getattr(self, "headers", None))
        raw_body = getattr(self, "body", None)
        body = getattr(raw_body, "_value", raw_body)
        parsed = parse_http_storage_request(
            str(getattr(self, "method", "GET")),
            full_url,
            hdrs,
            custom_hosts=_effective_custom_hosts(recorders, full_url),
            body=body,
            resumable_uris=_union_resumable_uris(recorders),
        )
        # Skip hop 1 ONLY if already validated for THIS exact target URI & mutating class.
        if _depth_get() > 0:
            layer = _HOOK_LAYER.get()
            if layer == "sdk":
                if _matches_validated_sdk_target(parsed):
                    return await orig_send(self, conn)
                _pop_header_all_ci(getattr(self, "headers", None), "x-buckettrace-traced")
                if parsed is None:
                    return await orig_send(self, conn)
            elif layer == "aiohttp":
                if _AIOHTTP_FIRST_URL.get() == _canonical_url_key(full_url):
                    _AIOHTTP_FIRST_URL.set(None)
                    return await orig_send(self, conn)
                _pop_header_all_ci(getattr(self, "headers", None), "x-buckettrace-traced")
            else:
                return await orig_send(self, conn)

        if parsed is None:
            _pop_header_all_ci(getattr(self, "headers", None), "x-buckettrace-traced")
            return await orig_send(self, conn)

        caller = find_user_caller()
        bytes_out = _estimate_body_size(body, hdrs) if parsed.is_mutating else 0
        per_rec_audit = _check_all_recorders(
            recorders,
            parsed,
            bytes_attempted=bytes_out,
            hook_source="aiohttp-redirect",
            caller=caller,
        )
        started = time.monotonic()
        status_code: int | None = None
        bytes_in = 0
        resp_region = ""
        err_msg = ""
        try:
            resp = await orig_send(self, conn)
            status_code = getattr(resp, "status", None)
            resp_headers = getattr(resp, "headers", None)
            resp_region = _extract_bucket_region_header(resp_headers)
            if parsed.operation in {"GET", "GET_RANGE"}:
                bytes_in = _extract_content_length(resp_headers)
            return resp
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            op_ov, raw_ov = _finalize_gcs_resumable_op(parsed, status_code)
            _record_on_all(
                recorders,
                per_rec_audit,
                parsed=parsed,
                operation_override=op_ov,
                raw_operation_override=raw_ov,
                bytes_read=bytes_in,
                bytes_written=bytes_out,
                status_code=status_code,
                duration_ms=(time.monotonic() - started) * 1000.0,
                caller=caller,
                hook_source="aiohttp-redirect",
                upload_id=parsed.upload_id,
                region_override=resp_region,
                error=err_msg,
            )

    mod.ClientRequest.send = wrapped_req_send
    _PATCHED_TARGETS.add("aiohttp.client_reqrep")


def _patch_loaded_module(name: str) -> None:
    if name == "botocore.client":
        _patch_botocore()
    elif name == "aiobotocore.client":
        _patch_aiobotocore()
    elif name == "urllib3.connectionpool":
        _patch_urllib3()
    elif name == "httpx":
        _patch_httpx()
    elif name == "aiohttp.client":
        _patch_aiohttp()
    elif name == "aiohttp.client_reqrep":
        _patch_aiohttp_reqrep()


def _ensure_hooks_installed() -> None:
    global _IMPORT_FINDER, _FORK_HANDLER_REGISTERED
    _patch_http_client()
    for mod_name in list(_WATCHED_MODULES):
        if mod_name in sys.modules:
            _patch_loaded_module(mod_name)
    if _IMPORT_FINDER is None:
        _IMPORT_FINDER = _LateHookFinder()
        sys.meta_path.insert(0, _IMPORT_FINDER)
    if not _FORK_HANDLER_REGISTERED and hasattr(os, "register_at_fork"):
        os.register_at_fork(after_in_child=_after_fork_child)
        _FORK_HANDLER_REGISTERED = True


class GuardSession:
    """Idempotent context manager / controller for tracing & enforcing rules in Python & notebooks."""

    def __init__(
        self,
        policy: PolicyConfig,
        *,
        command: list[str] | None = None,
        raise_on_budget: bool = False,
    ) -> None:
        self.policy = policy
        self.recorder = TraceRecorder(policy, command=command or ["python-guard"])
        self.raise_on_budget = raise_on_budget
        self._report: TraceReport | None = None
        self._active = False

    @property
    def report(self) -> TraceReport:
        if self._report is None:
            return self.recorder.build_report()
        return self._report

    def start(self) -> GuardSession:
        """Start intercepting calls (idempotent)."""
        with _GLOBAL_LOCK:
            if not self._active:
                _ensure_hooks_installed()
                _RECORDER_STACK.append(self.recorder)
                self._active = True
        return self

    def stop(self, *, child_exit_code: int = 0) -> TraceReport:
        """Stop intercepting calls and freeze the report (truly idempotent)."""
        with _GLOBAL_LOCK:
            if not self._active and self._report is not None:
                return self._report
            if self._active:
                if self.recorder in _RECORDER_STACK:
                    _RECORDER_STACK.remove(self.recorder)
                self._active = False
        self._report = self.recorder.build_report(child_exit_code=child_exit_code)
        return self._report

    def __enter__(self) -> GuardSession:
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        rep = self.stop(child_exit_code=1 if exc_type else 0)
        if exc_type is None and self.raise_on_budget and rep.budget_violations:
            raise BucketBudgetExceededError(rep.budget_violations)


def guard(
    *,
    deny_write: list[str] | None = None,
    allow_write: list[str] | None = None,
    read_only: bool = False,
    mode: str = "enforce",
    compute_region: str = "",
    bucket_regions: dict[str, str] | None = None,
    custom_hosts: list[str] | None = None,
    allow_native_untraced: bool = False,
    runs_per_month: int = 30,
    workers: int = 1,
    max_list: int | None = None,
    max_head: int | None = None,
    max_get: int | None = None,
    max_put: int | None = None,
    max_delete: int | None = None,
    max_total: int | None = None,
    max_amplification: float | None = None,
    max_cost_usd: float | None = None,
    max_bytes_read: int | None = None,
    max_bytes_written: int | None = None,
    pricing_overrides: dict[str, dict[str, float]] | None = None,
    raise_on_budget: bool = True,
) -> GuardSession:
    """Convenient Python & Jupyter context manager to trace, block writes, and enforce budgets."""
    policy = PolicyConfig(
        mode=mode,
        read_only=read_only,
        deny_write=list(deny_write or []),
        allow_write=list(allow_write or []),
        compute_region=compute_region,
        custom_hosts=list(custom_hosts or []),
        allow_native_untraced=allow_native_untraced,
        bucket_regions=dict(bucket_regions or {}),
        runs_per_month=runs_per_month,
        workers=workers,
        budgets=BudgetConfig(
            max_list=max_list,
            max_head=max_head,
            max_get=max_get,
            max_put=max_put,
            max_delete=max_delete,
            max_total=max_total,
            max_amplification=max_amplification,
            max_cost_usd=max_cost_usd,
            max_bytes_read=max_bytes_read,
            max_bytes_written=max_bytes_written,
        ),
        pricing_overrides=dict(pricing_overrides or {}),
    )
    return GuardSession(policy, raise_on_budget=raise_on_budget)
