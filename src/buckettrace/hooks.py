"""In-process Python SDK & HTTP transport hooks with async-safe ContextVar deduplication."""

from __future__ import annotations

import contextvars
import copy
import functools
import itertools
import os
import re
import sys
import threading
import time
import weakref
from collections.abc import Callable, Iterable, Mapping
from contextlib import contextmanager
from dataclasses import asdict
from typing import Any, Iterator
from urllib.parse import parse_qs, parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit

from buckettrace import arrow, callers, coverage
from buckettrace.callers import Caller, find_user_caller
from buckettrace.children import CHILD_GUARDS
from buckettrace.journal import (
    FORKED,
    STILL_RUNNING,
    CollectedTraces,
    Journal,
    NamedProgram,
    StartedChild,
    collect_traces,
    is_running,
    mark_lost,
    named_programs,
    read_traces,
    still_running,
)
from buckettrace.models import (
    NATIVE_STORAGE_MODULES,
    PYARROW_INTERNALS,
    BucketBudgetExceededError,
    BucketWriteBlockedError,
    StorageEvent,
    TraceReport,
    detect_native_storage_modules,
    utc_now_iso,
)
from buckettrace.policy import BudgetConfig, PolicyConfig, PolicyEngine
from buckettrace.processes import Launch
from buckettrace.uri import (
    ParsedStorageRequest,
    access_point_name,
    classify_botocore_operation,
    describe_native_write,
    fold_header_pair,
    normalize_custom_host,
    parse_http_storage_request,
)

__version__ = "0.2.0"

# ContextVar isolates concurrent asyncio Tasks on the same thread while preserving
# nested call deduplication (e.g., aiobotocore -> aiohttp, botocore -> urllib3 -> http.client).
_HOOK_DEPTH: contextvars.ContextVar[int] = contextvars.ContextVar(
    "buckettrace_hook_depth", default=0
)
_HOOK_LAYER: contextvars.ContextVar[str] = contextvars.ContextVar(
    "buckettrace_hook_layer", default=""
)
# What httpcore is sending right now, see ``_is_passed_on``
_HTTPCORE_REQUEST: contextvars.ContextVar[Any] = contextvars.ContextVar("buckettrace_httpcore", default=None)
_APPROVED: contextvars.ContextVar[_Approval | None] = contextvars.ContextVar(
    "buckettrace_approved", default=None
)


def _reset(var: contextvars.ContextVar[Any], token: contextvars.Token[Any]) -> None:
    """Undo a ``set``. A coroutine dropped with its event loop ends in another context: nothing to undo."""
    try:
        var.reset(token)
    except ValueError:
        return


def _depth_get() -> int:
    return _HOOK_DEPTH.get()


def _canonical_url_key(url: str) -> tuple[str, int, str, tuple[tuple[str, str], ...]]:
    """The same for all spellings of a URL, because clients rewrite escapes such as ``%3D`` on the way."""
    p = urlsplit(url)
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower().rstrip(".")
    port = p.port or (443 if scheme == "https" else 80)
    q = tuple(sorted(parse_qsl(p.query, keep_blank_values=True)))
    return (host, port, unquote(p.path) or "/", q)


class _Approval:
    """A request that one hook has checked and will record, for the hooks below it to let through.

    An SDK call may lead to several requests for the same objects: each one after the first is a retry.
    A single HTTP request passes once. Whatever comes after it, such as a redirect or a request made
    by the generator of its body, is a request of its own.
    """

    __slots__ = (
        "targets", "mutating", "method", "url", "host", "path", "buckets", "above", "passed", "answer", "followed",
    )  # fmt: skip

    def __init__(
        self,
        targets: frozenset[str],
        mutating: bool,
        *,
        method: str = "",
        url: str = "",
        endpoint: str = "",
        buckets: Iterable[str] = (),
        above: _Approval | None = None,
    ) -> None:
        self.targets = targets
        self.mutating = mutating
        self.method = method.upper()
        self.url = _canonical_url_key(url) if url else None
        # For the call of an SDK: its endpoint, which need not be a known storage host, and the names of its
        # bucket, which may stand in front of that host
        self.host = urlsplit(endpoint).netloc.lower()
        self.path = urlsplit(endpoint).path.rstrip("/")
        self.buckets = frozenset(b.lower() for b in buckets if b)
        self.above = above  # The approval of the hook that this one was handed down from
        self.passed = 0  # How many requests went out with it
        self.answer: tuple[int, Any] | None = None  # Status and headers, when a hook below has seen them
        self.followed = False  # Another request came after it, such as a redirect or a retry

    @property
    def sdk_call(self) -> _Approval | None:
        """The approval of the SDK call that led here, if there is one."""
        here: _Approval | None = self
        while here is not None and not here.host:
            here = here.above
        return here

    def answered(self, status: int, headers: Any) -> None:
        if self.above is not None:
            self.above.answer = (status, headers)

    def without_endpoint_path(self, url: str) -> str:
        """``http://gateway/s3/bucket/key`` -> ``http://gateway/bucket/key`` for the endpoint ``http://gateway/s3``."""
        parts = urlsplit(url)
        if not self.path or not parts.path.startswith(f"{self.path}/"):
            return url
        if not f".{parts.netloc.lower()}".endswith(f".{self.host}"):
            return url
        return urlunsplit(parts._replace(path=parts.path[len(self.path) :]))

    def never_left(self) -> None:
        """Take back what the hook above has counted: there was no connection, or no turn in the pool."""
        if self.above is not None:
            self.above.passed -= 1

    def is_this(self, method: str, url: str) -> bool:
        """True for the approved HTTP request itself, whose body the lower hook may not see yet."""
        if self.url is None or self.passed or method.upper() != self.method:
            return False
        if _canonical_url_key(url) != self.url:
            return False
        self.passed += 1
        return True

    def covers(self, parsed: ParsedStorageRequest) -> bool:
        """True when a request touches nothing but the approved objects, and only reads if it may only read."""
        if self.url is not None and self.passed:
            return False
        if parsed.is_mutating and not self.mutating:
            return False
        if not set(parsed.effective_targets()) <= self.targets:
            return False
        self.passed += 1
        return True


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
    approval: _Approval | None = None,
) -> Iterator[None]:
    """Mark that ``layer`` is sending the approved request, which it checks and records itself.

    Inner hooks skip only that request on its way down. The layer ``other`` belongs to buckettrace's
    proxy and switches the hooks off.
    """
    if approval is None and sdk_targets is not None:
        targets, mutating = sdk_targets if isinstance(sdk_targets, tuple) else (sdk_targets, True)
        approval = _Approval(targets, mutating)
    depth_token = _HOOK_DEPTH.set(_HOOK_DEPTH.get() + 1)
    layer_token = _HOOK_LAYER.set(layer)
    approval_token = _APPROVED.set(approval)
    try:
        yield
    finally:
        _reset(_APPROVED, approval_token)
        _reset(_HOOK_LAYER, layer_token)
        _reset(_HOOK_DEPTH, depth_token)


@contextmanager
def _handed_down(layer: str, approval: _Approval) -> Iterator[None]:
    """Send a request that a hook above has checked and records."""
    try:
        with _nested_hook_guard(layer, approval=approval):
            yield
    except BucketWriteBlockedError:
        raise  # Of a request that this one led to, such as the target of a redirect
    except BaseException:
        if not approval.passed:
            approval.never_left()
        raise


def _hooks_off() -> bool:
    return _HOOK_DEPTH.get() > 0 and _HOOK_LAYER.get() == "other"


def _retries_of(response: Any) -> int:
    """How many extra requests botocore made before this answer."""
    if not isinstance(response, dict):
        return 0
    retries = (response.get("ResponseMetadata") or {}).get("RetryAttempts")
    return retries if isinstance(retries, int) and retries > 0 else 0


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
    """Normalize headers from Mapping, bytes/str, or iterable of (k, v) tuples.

    ``base`` holds the defaults of a session, which a header of the request replaces.
    """
    out: dict[str, str] = {}
    for src in (base, headers):
        if hasattr(src, "items"):
            try:
                pairs = list(src.items())
            except (AttributeError, TypeError, ValueError):
                continue
        elif isinstance(src, Iterable) and not isinstance(src, (str, bytes, bytearray)):
            pairs = [item for item in src if isinstance(item, tuple) and len(item) == 2]
        else:
            continue
        found: dict[str, str] = {}
        for name, value in pairs:
            fold_header_pair(found, _decode_header_part(name), _decode_header_part(value))
        out.update(found)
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
        journal: Journal | None = None,
    ) -> None:
        self.policy = policy
        self.engine = PolicyEngine(policy)
        self.journal = journal
        # Where forked copies of this process write their part of the trace
        self.fork_trace_dir = str(journal.directory) if journal is not None else ""
        self.command = list(command or [])
        self.custom_hosts: set[str] = set(policy.custom_hosts)
        self.started_at = time.monotonic()
        self._lock = threading.RLock()  # Reentrant: a signal handler may make a storage call
        self._events: list[StorageEvent] = []
        self._resumable_uris: dict[str, str] = {}
        self._observed_bucket_regions: dict[tuple[str, str], str] = {}
        self._extra_native_modules: set[str] = set()
        self._programs: dict[str, str] = {}
        self._uncounted: set[str] = set()
        self._expected: list[StartedChild] = []
        self._named: list[NamedProgram] = []
        self._watched: weakref.WeakSet[Any] = weakref.WeakSet()  # Popen objects of started programs
        self._transports: list[Any] = []  # What an event loop has instead
        self.damaged = False  # A trace that should be part of this one was lost

    def add_custom_host(self, host_or_url: str) -> None:
        if host_or_url.strip():
            self.custom_hosts.add(normalize_custom_host(host_or_url))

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
        fresh: list[str] = []
        with self._lock:
            for mod in modules:
                m = str(mod).strip()
                if m and m not in self._extra_native_modules:
                    self._extra_native_modules.add(m)
                    fresh.append(m)
        if self.journal is not None:
            for m in fresh:
                self.journal.write("native", module=m)

    def add_program(self, name: str, caller: str) -> None:
        """Remember a program that ran without hooks, and the line that started it."""
        with self._lock:
            known = name in self._programs
            self._programs.setdefault(name, caller)
        if self.journal is not None and not known:
            self.journal.write("program", name=name, caller=caller)

    def add_uncounted(self, source: str) -> None:
        """Remember a client whose writes are checked but whose requests cannot be counted."""
        with self._lock:
            known = source in self._uncounted
            self._uncounted.add(source)
        if self.journal is not None and not known:
            self.journal.write("uncounted", source=source)

    def expect_child(self, child: StartedChild) -> None:
        """Remember a Python child that has to report in; if it does not, it ran without hooks."""
        with self._lock:
            self._expected.append(child)
        if self.journal is not None:
            self.journal.write("child", child=asdict(child))

    def expect_program(self, program: NamedProgram) -> None:
        """Remember a program without a known process id that has to report in under its name."""
        with self._lock:
            self._named.append(program)
        if self.journal is not None:
            self.journal.write("named", program=asdict(program))

    def child_ended(self, pid: int) -> None:
        """Our own program ended this child."""
        now = time.time()
        with self._lock:
            known: list[StartedChild | NamedProgram] = [c for c in self._expected if c.pid == pid]
            known += [p for p in self._named if p.shell_pid == pid]
            known = [one for one in known if not one.ended]
            for one in known:
                one.ended = now
        if known and self.journal is not None:
            self.journal.write("ended", pid=pid, at=now)

    def watch(self, child: Any) -> None:
        """Keep an eye on a started program, which may go on after this process has ended."""
        if hasattr(child, "poll"):
            self._watched.add(child)
            return
        with self._lock:  # Those of uvloop allow no weak references, so forget them once they have ended
            self._transports = [t for t in self._transports if t.get_returncode() is None]
            self._transports.append(child)

    def running_children(self) -> list[int]:
        """Process ids of started programs that still run, a shell in the background for example."""
        # subprocess keeps those that nobody holds on to in ``_active`` until they end
        abandoned = getattr(sys.modules.get("subprocess"), "_active", None) or []
        watched = set(self._watched)
        pids = {c.pid for c in (*watched, *abandoned) if c.poll() is None}
        # A loop that is closed learns no more about the end of its programs
        open_ones = [t.get_pid() for t in self._transports if t.get_returncode() is None]
        return sorted(pids | {pid for pid in open_ones if pid and is_running(pid)})

    def own_traces(self) -> CollectedTraces:
        """What this process itself expects of its children."""
        with self._lock:
            return CollectedTraces(
                expected=list(self._expected),
                named=list(self._named),
                running=self.running_children(),
            )

    def continue_after_fork(self) -> None:
        """Start an empty trace of its own in a forked child; the parent keeps what it has."""
        self._lock = threading.RLock()
        self._events = []
        self._programs = {}
        self._uncounted = set()
        self._expected = []
        self._named = []
        self._watched = weakref.WeakSet()
        self._transports = []
        self.journal = None
        if self.fork_trace_dir:
            try:
                self.journal = Journal(self.fork_trace_dir, role=FORKED)
            except FileNotFoundError:
                self.journal = None  # The guard has ended and removed its directory
            except OSError:
                mark_lost(self.fork_trace_dir)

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

    def record(self, event: StorageEvent, *, number: int | None = None) -> None:
        """Keep an event. ``number`` links it to the line that ``sent`` wrote before the request went out."""
        with self._lock:
            if event.bucket and event.region:
                self._observed_bucket_regions[(event.provider, event.bucket.lower())] = (
                    event.region.strip().lower()
                )
            if self.journal is None:
                self._events.append(event)
        if self.journal is not None:
            self.journal.event(event, number)  # On disk; a second copy would only cost memory

    def sent(self, event: StorageEvent, number: int) -> None:
        """Note a request that goes out now, in case the process is killed before the answer comes."""
        if self.journal is not None:
            self.journal.write("sent", n=number, event=event.to_dict())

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
            deny_only_uris=parsed.deny_only_uris,
            bucket_hidden=parsed.bucket_hidden,
            whole_tree=parsed.whole_tree,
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

    def build_report(
        self, *, child_exit_code: int = 0, traces: CollectedTraces | None = None
    ) -> TraceReport:
        """Combine this process's calls with the traces of its children."""
        from buckettrace.analyzer import analyze_events  # Only the process that reports needs it

        elapsed = max(0.0, time.monotonic() - self.started_at)
        others = traces if traces is not None else self.own_traces()
        with self._lock:
            events = list(self._events)
            native = set(self._extra_native_modules) | others.native_modules
            programs = {**others.programs, **self._programs}
            uncounted = self._uncounted | others.uncounted
        native.update(detect_native_storage_modules())
        if others.events:
            events = sorted([*events, *others.events], key=lambda e: e.timestamp)
        for name, caller in others.silent_programs().items():
            programs.setdefault(name, caller)
        proxy_url = os.environ.get("BUCKETTRACE_PROXY_URL", "").strip()
        is_damaged = bool(others.errors or self.damaged)
        return analyze_events(
            events,
            policy=self.policy,
            command=self.command,
            duration_seconds=elapsed,
            child_exit_code=child_exit_code,
            tool_version=__version__,
            instrumented=not is_damaged,
            damaged=is_damaged,
            unmonitored_native_modules=native,
            unmonitored_programs=programs,
            uncounted_clients=uncounted,
            proxy_upstream=os.environ.get("BUCKETTRACE_PROXY_UPSTREAM", "") or proxy_url,
        )


_GLOBAL_LOCK = threading.RLock()
_RECORDER_STACK: list[TraceRecorder] = []
_PATCHED_TARGETS: set[str] = set()
_ORIGINALS: dict[str, Any] = {}
_IMPORT_FINDER: _LateHookFinder | None = None
_FORK_HANDLER_REGISTERED = False

_OPEN_CLIENTS = coverage.OpenClients()


def _after_fork_child() -> None:
    """Give a forked child fresh locks and its own trace, so its calls reach the parent's report."""
    global _GLOBAL_LOCK
    _GLOBAL_LOCK = threading.RLock()
    CHILD_GUARDS.check_fork()
    _OPEN_CALLS.clear()  # They belong to the parent
    for rec in list(_RECORDER_STACK):
        rec.continue_after_fork()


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


def _make_event(
    rec: TraceRecorder,
    audit: dict[int, tuple[bool, str]],
    parsed: ParsedStorageRequest,
    caller: Caller,
    hook_source: str,
    *,
    operation: str = "",
    raw_operation: str = "",
    region: str = "",
    upload_id: str = "",
    duration_ms: float = 0.0,
    bytes_read: int = 0,
    bytes_written: int = 0,
    status_code: int | None = None,
    error: str = "",
) -> StorageEvent:
    would_block, rule = audit.get(id(rec), (False, ""))
    return StorageEvent(
        timestamp=utc_now_iso(),
        provider=parsed.provider,
        operation=operation or parsed.operation,
        raw_operation=raw_operation or parsed.raw_operation,
        uri=parsed.uri,
        bucket=parsed.bucket,
        key=parsed.key,
        prefix=parsed.prefix,
        is_mutating=parsed.is_mutating,
        blocked=False,
        would_block=would_block,
        block_rule=rule,
        bytes_read=bytes_read,
        bytes_written=bytes_written,
        status_code=status_code,
        duration_ms=round(duration_ms, 2),
        caller_file=caller[0],
        caller_line=caller[1],
        caller_func=caller[2],
        hook_source=hook_source,
        region=region or parsed.region,
        upload_id=upload_id,
        version_id=parsed.version_id,
        error=error,
    )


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
    caller: Caller,
    hook_source: str,
    upload_id: str,
    region_override: str = "",
    error: str = "",
    number: int | None = None,
) -> None:
    for rec in recorders:
        if (operation_override or parsed.operation) == "MPU_INIT" and upload_id and parsed.uri:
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
        event = _make_event(
            rec,
            per_rec_audit,
            parsed,
            caller,
            hook_source,
            operation=operation_override or "",
            raw_operation=raw_operation_override or "",
            region=eff_region,
            upload_id=upload_id,
            duration_ms=duration_ms,
            bytes_read=bytes_read,
            bytes_written=bytes_written,
            status_code=status_code,
            error=error,
        )
        rec.record(event, number=number)


def _record_retries(
    recorders: list[TraceRecorder],
    per_rec_audit: dict[int, tuple[bool, str]],
    parsed: ParsedStorageRequest,
    retries: int,
    caller: Caller,
    hook_source: str,
) -> None:
    """Record the failed attempts botocore made before its final answer; each one is billed."""
    for _ in range(retries):
        _record_on_all(
            recorders,
            per_rec_audit,
            parsed=parsed,
            bytes_read=0,
            bytes_written=0,
            status_code=None,
            duration_ms=0.0,
            caller=caller,
            hook_source=hook_source,
            upload_id="",
            error="retried by botocore",
        )


class _Call:
    """A request that was checked and is on its way. ``finish`` records it, once."""

    def __init__(
        self,
        recorders: list[TraceRecorder],
        audit: dict[int, tuple[bool, str]],
        parsed: ParsedStorageRequest,
        caller: Caller,
        bytes_out: int,
        source: str,
        approval: _Approval,
    ) -> None:
        self.recorders = recorders
        self.audit = audit
        self.parsed = parsed
        self.caller = caller
        self.bytes_out = bytes_out
        self.source = source
        self.watched = source in _WATCHED_BELOW  # A hook below notices when the request really goes out
        self.approval = approval
        self.started = time.monotonic()
        self.number = next(_CALL_NUMBERS)
        _OPEN_CALLS[self.number] = self
        for rec in recorders:
            if rec.journal is not None:
                event = _make_event(
                    rec, audit, parsed, caller, source, bytes_written=bytes_out, upload_id=parsed.upload_id,
                    error="the process ended before the answer came",
                )  # fmt: skip
                rec.sent(event, self.number)
        if len(_OPEN_CALLS) > _MAX_OPEN_CALLS:  # A service that never reads its answers
            for oldest in list(_OPEN_CALLS.values())[: _MAX_OPEN_CALLS // 2]:
                oldest.finish(error=_NO_ANSWER)

    @contextmanager
    def on_its_way(self, layer: str) -> Iterator[None]:
        """Send it, and record it if that fails. The caller records the answer with ``finish``."""
        try:
            with _nested_hook_guard(layer, approval=self.approval):
                yield
        except BucketWriteBlockedError:
            if self.approval.passed:  # Only what it led to was blocked, such as the target of a redirect
                self.finish(error="led to a blocked write")
            else:
                self.drop()
            raise
        except BaseException as exc:
            self.fail(exc)
            raise

    def drop(self) -> None:
        """Forget a request that never went out."""
        if _OPEN_CALLS.pop(self.number, None) is not None:
            for rec in self.recorders:
                if rec.journal is not None:
                    rec.journal.write("unsent", n=self.number)

    def fail(self, exc: BaseException) -> None:
        error = f"{type(exc).__name__}: {exc}"
        answer = getattr(exc, "response", None)
        # botocore's ClientError carries the answer of the server, but maybe to another call that came first
        answered = isinstance(answer, dict) and getattr(exc, "operation_name", "") == self.parsed.raw_operation
        if self.watched and not self.approval.passed and not answered:
            self.drop()  # Refused by the SDK for a missing parameter, cancelled, or without a connection
        elif isinstance(answer, dict):
            self.finish_api(answer, error=error)
        else:
            self.finish(error=error)

    def finish_api(self, answer: Any, *, error: str = "") -> None:
        """Record what an SDK returned."""
        if not isinstance(answer, dict):
            self.finish(error=error)
            return
        meta = answer.get("ResponseMetadata") or {}
        reads = self.parsed.operation in {"GET", "GET_RANGE"}
        self.finish(
            meta.get("HTTPStatusCode"),
            meta.get("HTTPHeaders"),
            error=error,
            bytes_read=int(answer.get("ContentLength") or 0) if reads else 0,
            upload_id=str(answer.get("UploadId") or ""),
            retries=_retries_of(answer),
        )

    def finish(
        self,
        status: int | None = None,
        headers: Any = None,
        *,
        error: str = "",
        bytes_read: int | None = None,
        upload_id: str = "",
        retries: int = 0,
    ) -> None:
        if _OPEN_CALLS.pop(self.number, None) is None:
            return  # Already in a report that could not wait for the answer
        parsed = self.parsed
        approval = self.approval
        if approval.followed and approval.passed and not approval.host:
            # What the library returned is the answer to a later request, which has its own record
            status, headers = approval.answer or (None, None)
            bytes_read = None
            error = error or ("" if status else "sent again, because no answer came")
        if isinstance(headers, (list, tuple)):
            headers = _normalize_headers(headers)
        op_ov, raw_ov = (None, None) if self.approval.host else _finalize_gcs_resumable_op(parsed, status)
        if bytes_read is None:
            reads = parsed.operation in {"GET", "GET_RANGE"}
            bytes_read = _extract_content_length(headers) if reads else 0
        # Every attempt that went out is billed. The hooks below know their number, unless a mock answered.
        extra = self.approval.passed - 1 if self.approval.passed > 0 else retries
        _record_retries(self.recorders, self.audit, parsed, extra, self.caller, self.source)
        _record_on_all(
            self.recorders,
            self.audit,
            parsed=parsed,
            operation_override=op_ov,
            raw_operation_override=raw_ov,
            bytes_read=bytes_read,
            bytes_written=self.bytes_out,
            status_code=status,
            duration_ms=(time.monotonic() - self.started) * 1000.0,
            caller=self.caller,
            hook_source=self.source,
            upload_id=parsed.upload_id or upload_id or _extract_location_upload_id(headers),
            region_override=_extract_bucket_region_header(headers),
            error=error,
            number=self.number,
        )


# Libraries whose requests pass a second hook when they really go out
_WATCHED_BELOW = frozenset({"botocore", "aiobotocore", "urllib3", "httpx", "httpx-async", "httpcore", "aiohttp"})
# Sent, but nobody has read the answer yet
_OPEN_CALLS: dict[int, _Call] = {}
_CALL_NUMBERS = itertools.count(1)
_MAX_OPEN_CALLS = 10_000
_NO_ANSWER = "no answer was read"


def _record_open_calls(recorder: TraceRecorder) -> None:
    """Record requests that are still open when a report is due: they have reached the server."""
    for call in list(_OPEN_CALLS.values()):
        if recorder in call.recorders:
            call.finish(error=_NO_ANSWER)


def _start_call(
    method: str, full_url: str, hdrs: dict[str, str], body: Any, source: str, caller: Caller | None = None
) -> _Call | _Approval | None:
    """Check one HTTP request before it goes out.

    Returns None when it has nothing to do with storage, and an approval to hand down when an outer
    hook has checked it and records it. Raises ``BucketWriteBlockedError``.
    """
    approval = _APPROVED.get()
    if approval is not None and approval.is_this(method, full_url):
        return _Approval(approval.targets, approval.mutating, method=method, url=full_url, above=approval)
    recorders = _active_recorders()
    hosts = _effective_custom_hosts(recorders, full_url)
    sdk_call = approval.sdk_call if approval is not None else None
    if sdk_call is not None:
        hosts.add(sdk_call.host)
    parsed = parse_http_storage_request(
        method,
        sdk_call.without_endpoint_path(full_url) if sdk_call is not None else full_url,
        hdrs,
        custom_hosts=hosts,
        body=body,
        resumable_uris=_union_resumable_uris(recorders),
        buckets=sdk_call.buckets if sdk_call is not None else (),
    )
    if parsed is None:
        return None
    targets = frozenset(parsed.effective_targets())
    # An HTTP library may send the request of an SDK again on its own, when an old connection has died
    for known in dict.fromkeys((approval, sdk_call)):
        if known is not None and known.covers(parsed):
            return _Approval(targets, parsed.is_mutating, method=method, url=full_url, above=known)
    if approval is not None:
        approval.followed = True
    where = caller or find_user_caller()
    bytes_out = _estimate_body_size(body, hdrs) if parsed.is_mutating else 0
    audit = _check_all_recorders(
        recorders, parsed, bytes_attempted=bytes_out, hook_source=source, caller=where
    )
    own = _Approval(targets, parsed.is_mutating, method=method, url=full_url)
    return _Call(recorders, audit, parsed, where, bytes_out, source, own)


def _start_api_call(client: Any, operation: str, params: dict[str, Any], source: str) -> _Call | None:
    """Check one call of a botocore client. Returns None when it has nothing to do with storage."""
    recorders = _active_recorders()
    service = getattr(getattr(client, "_service_model", None), "service_name", "")
    if not recorders or _hooks_off() or service != "s3":
        return None
    endpoint = str(getattr(getattr(client, "_endpoint", None), "host", "") or "")
    region = str(getattr(getattr(client, "meta", None), "region_name", "") or "")
    parsed = classify_botocore_operation(operation, params, endpoint_url=endpoint, region=region)
    caller = find_user_caller()
    bytes_out = _estimate_body_size(params.get("Body")) if parsed.is_mutating else 0
    audit = _check_all_recorders(
        recorders, parsed, bytes_attempted=bytes_out, hook_source=source, caller=caller
    )
    bucket = str(params.get("Bucket") or "")
    access_point = access_point_name(bucket)
    also = [t.replace(parsed.bucket, access_point, 1) for t in parsed.effective_targets() if access_point]
    approval = _Approval(
        frozenset({*parsed.effective_targets(), *also}),
        parsed.is_mutating,
        endpoint=endpoint if urlsplit(endpoint).netloc else "https://s3",
        buckets=(bucket, access_point),
    )
    return _Call(recorders, audit, parsed, caller, bytes_out, source, approval)


def _hook(owner: Any, name: str, replacement: Any) -> None:
    """Put a hook in place, and mark it so that it is not hooked once more after a reload."""
    replacement._buckettrace_hook = True
    setattr(owner, name, replacement)


def _is_hooked(owner: Any, name: str) -> bool:
    return bool(getattr(getattr(owner, name, None), "_buckettrace_hook", False))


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


class _LateHookLoader:
    """Wraps a real loader so watched SDKs are hooked immediately upon first import."""

    def __init__(self, wrapped: Any) -> None:
        self._wrapped = wrapped

    def __getattr__(self, name: str) -> Any:
        return getattr(self._wrapped, name)

    def create_module(self, spec: Any) -> Any:
        if hasattr(self._wrapped, "create_module"):
            return self._wrapped.create_module(spec)
        return None

    def exec_module(self, module: Any) -> None:
        self._wrapped.exec_module(module)
        # Leave no trace of this wrapper on the module itself
        spec = getattr(module, "__spec__", None)
        if spec is not None and spec.loader is self:
            spec.loader = self._wrapped
        if getattr(module, "__loader__", None) is self:
            module.__loader__ = self._wrapped
        _PATCHED_TARGETS.discard(module.__name__)  # After importlib.reload everything in it is new
        _patch_loaded_module(module.__name__)


class _LateHookFinder:
    """meta_path observer that acts only on the modules in ``_MODULE_PATCHES`` and native engines."""

    def __init__(self) -> None:
        self._in_find = threading.local()

    def find_spec(
        self,
        fullname: str,
        path: Any,
        target: Any = None,
    ) -> Any:
        if fullname not in _MODULE_PATCHES and fullname not in _NATIVE_MODULES:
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
    # `http.client` is not an attribute of `http` yet while its import is still running
    client = sys.modules["http.client"]
    if _is_hooked(client.HTTPConnection, "request"):
        return

    orig_request = client.HTTPConnection.request
    orig_putrequest = client.HTTPConnection.putrequest
    orig_putheader = client.HTTPConnection.putheader
    orig_endheaders = client.HTTPConnection.endheaders
    orig_getresponse = client.HTTPConnection.getresponse
    orig_close = client.HTTPConnection.close

    _ORIGINALS["http.client.request"] = orig_request
    _ORIGINALS["http.client.putrequest"] = orig_putrequest
    _ORIGINALS["http.client.putheader"] = orig_putheader
    _ORIGINALS["http.client.endheaders"] = orig_endheaders
    _ORIGINALS["http.client.getresponse"] = orig_getresponse
    _ORIGINALS["http.client.close"] = orig_close

    def _is_https(conn: Any) -> bool:
        # The class that urllib3 and botocore use is no subclass of http.client.HTTPSConnection
        return isinstance(conn, client.HTTPSConnection) or getattr(conn, "default_port", 80) == 443

    def _build_conn_url(conn: Any, url: str) -> str:
        if url.lower().startswith(("http://", "https://")):
            return url
        scheme = "https" if _is_https(conn) else "http"
        # Behind set_tunnel(), conn.host is only the proxy on the way to the real host
        host = getattr(conn, "_tunnel_host", None) or getattr(conn, "host", "")
        port = (
            getattr(conn, "_tunnel_port", None)
            if getattr(conn, "_tunnel_host", None)
            else getattr(conn, "port", None)
        )
        rel = url if url.startswith("/") else f"/{url}"
        return f"{scheme}://{_format_netloc(scheme, host, port)}{rel}"

    @contextmanager
    def _sending(conn: Any) -> Iterator[None]:
        """Let this connection's own inner calls through; every other connection stays checked."""
        setattr(conn, "_buckettrace_sending", True)
        try:
            with _nested_hook_guard("http.client"):
                yield
        finally:
            setattr(conn, "_buckettrace_sending", False)

    def _skip(conn: Any) -> bool:
        return not _hooks_active() or _hooks_off() or getattr(conn, "_buckettrace_sending", False)

    def _unread(conn: Any) -> _Call | None:
        """Take the request whose answer nobody has asked for yet off the connection."""
        call: _Call | None = getattr(conn, "_buckettrace_pending", None)
        if call is not None:
            setattr(conn, "_buckettrace_pending", None)
        return call

    def _judge(
        conn: Any, method: str, full_url: str, hdrs: dict[str, str], body: Any, caller: Caller | None
    ) -> str:
        """Check one request. Returns ``foreign``, ``same`` (an outer hook records it), or ``own``."""
        setattr(conn, "_buckettrace_approval", None)
        call = _start_call(method, full_url, hdrs, body, "http.client", caller)
        if call is None:
            return "foreign"
        if isinstance(call, _Approval):
            setattr(conn, "_buckettrace_approval", call)
            return "same"
        setattr(conn, "_buckettrace_earlier", getattr(conn, "_buckettrace_pending", None))
        setattr(conn, "_buckettrace_pending", call)
        return "own"

    def _went_out(conn: Any, exc: BaseException) -> bool:
        """False when there was no connection, or a bad header stopped the request before its first byte."""
        sock = getattr(conn, "sock", None)
        if isinstance(exc, client.CannotSendRequest):
            return False  # The answer to the request before it is still waiting
        if sock is None or getattr(conn, "_HTTPConnection__state", "Request-sent") != "Request-sent":
            return False
        return not _is_https(conn) or hasattr(sock, "getpeercert")

    def _failed(conn: Any, exc: BaseException) -> None:
        """A server may answer and hang up before it has the whole body. It has got the request then."""
        went_out = _went_out(conn, exc)
        call = _unread(conn)
        if call is not None and went_out:
            call.finish(error=f"{type(exc).__name__}: {exc}")
        elif call is not None:
            call.drop()
        if isinstance(exc, client.CannotSendRequest):
            setattr(conn, "_buckettrace_pending", getattr(conn, "_buckettrace_earlier", None))
        approval: _Approval | None = getattr(conn, "_buckettrace_approval", None)
        if approval is not None and not went_out:
            approval.never_left()

    def _check_waiting_request(conn: Any, body: Any) -> None:
        lines = [bytes(line).decode("latin-1") for line in getattr(conn, "_buffer", ())]
        words = lines[0].split(" ") if lines else []
        if len(words) == 3:
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ": " in line:
                    hk, hv = line.split(": ", 1)
                    fold_header_pair(headers, hk, hv)
            try:
                _judge(conn, words[0], _build_conn_url(conn, words[1]), headers, body, None)
            except BucketWriteBlockedError:
                conn._buffer.clear()  # Else it would go out in front of the next request
                raise

    def wrapped_request(
        self: Any,
        method: str,
        url: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        *,
        encode_chunked: bool = False,
    ) -> Any:
        if _skip(self):
            return orig_request(
                self, method, url, body=body, headers=headers or {}, encode_chunked=encode_chunked
            )
        hdrs = _normalize_headers(headers)
        full_url = _build_conn_url(self, url)
        kind = _judge(self, method, full_url, hdrs, body, None)
        if kind == "foreign":
            send_headers: Any = _strip_proxy_nonce_headers(headers)
        elif _is_proxy_target(full_url):
            send_headers = _with_proxy_nonce_headers(headers, hdrs)
        else:
            send_headers = headers if headers is not None else {}
        try:
            with _sending(self):
                return orig_request(
                    self,
                    method,
                    url,
                    body=body,
                    headers=send_headers,
                    encode_chunked=encode_chunked,
                )
        except BaseException as exc:
            _failed(self, exc)
            raise

    def wrapped_putrequest(
        self: Any,
        method: str,
        url: str,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        if _skip(self):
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
                "caller": find_user_caller(),
            },
        )
        return None

    def wrapped_putheader(
        self: Any, header: str, *values: Any
    ) -> Any:
        raw_put = getattr(self, "_buckettrace_raw_put", None)
        if raw_put is not None:
            raw_put["headers"].append((header, values))
            return None
        return orig_putheader(self, header, *values)

    def wrapped_endheaders(
        self: Any,
        message_body: Any = None,
        *,
        encode_chunked: bool = False,
    ) -> Any:
        raw_put = getattr(self, "_buckettrace_raw_put", None)
        if raw_put is None and not _skip(self):
            _check_waiting_request(self, message_body)  # Prepared before the guard started
        if raw_put is None:
            return orig_endheaders(self, message_body=message_body, encode_chunked=encode_chunked)

        setattr(self, "_buckettrace_raw_put", None)
        hdrs: dict[str, str] = {}
        for hname, hvals in raw_put["headers"]:
            fold_header_pair(hdrs, _decode_header_part(hname), ", ".join(_decode_header_part(v) for v in hvals))
        full_url = _build_conn_url(self, raw_put["url"])
        kind = _judge(self, raw_put["method"], full_url, hdrs, message_body, raw_put["caller"])
        if kind == "foreign":
            raw_put["headers"] = [
                (hn, hv)
                for hn, hv in raw_put["headers"]
                if _decode_header_part(hn).lower() != "x-buckettrace-traced"
            ]
        elif _is_proxy_target(full_url) and "x-buckettrace-traced" not in {h.lower() for h in hdrs}:
            raw_put["headers"].append(
                ("X-Buckettrace-Traced", (os.environ["BUCKETTRACE_TRACE_NONCE"],))
            )
        try:
            with _sending(self):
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
        except BaseException as exc:
            _failed(self, exc)
            raise

    def wrapped_getresponse(self: Any) -> Any:
        call = _unread(self)
        try:
            with _nested_hook_guard("http.client"):
                resp = orig_getresponse(self)
        except Exception as exc:
            if call is not None:
                call.finish(error=f"{type(exc).__name__}: {exc}")
            raise
        if call is not None:
            call.finish(resp.status, resp.headers)
        approval: _Approval | None = getattr(self, "_buckettrace_approval", None)
        if approval is not None:
            approval.answered(resp.status, resp.headers)
        return resp

    def wrapped_close(self: Any) -> Any:
        if not getattr(self, "_buckettrace_sending", False):
            call = _unread(self)
            if call is not None:
                call.finish(error=_NO_ANSWER)
        return orig_close(self)

    _hook(client.HTTPConnection, "request", wrapped_request)
    _hook(client.HTTPConnection, "putrequest", wrapped_putrequest)
    _hook(client.HTTPConnection, "putheader", wrapped_putheader)
    _hook(client.HTTPConnection, "endheaders", wrapped_endheaders)
    _hook(client.HTTPConnection, "getresponse", wrapped_getresponse)
    _hook(client.HTTPConnection, "close", wrapped_close)
    _PATCHED_TARGETS.add("http.client")


def _patch_urllib3() -> None:
    if "urllib3.connectionpool" in _PATCHED_TARGETS:
        return
    mod = sys.modules.get("urllib3.connectionpool")
    if mod is None or not hasattr(mod, "HTTPConnectionPool"):
        return
    pool_cls = mod.HTTPConnectionPool
    _PATCHED_TARGETS.add("urllib3.connectionpool")
    if _is_hooked(pool_cls, "urlopen"):
        return
    orig_urlopen = pool_cls.urlopen
    _ORIGINALS["urllib3.urlopen"] = orig_urlopen

    def wrapped_urlopen(self: Any, method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        if not _hooks_active() or _hooks_off():
            return orig_urlopen(self, method, url, *args, **kwargs)

        body = args[0] if len(args) >= 1 else kwargs.get("body")
        headers = args[1] if len(args) >= 2 else kwargs.get("headers")
        scheme = getattr(self, "scheme", "http")
        if url.lower().startswith(("http://", "https://")):
            full_url = url
        else:
            netloc = _format_netloc(scheme, getattr(self, "host", ""), getattr(self, "port", None))
            full_url = f"{scheme}://{netloc}{url if url.startswith('/') else f'/{url}'}"
        merged_hdrs = _normalize_headers(headers, base=getattr(self, "headers", None))

        def send(new_headers: Any) -> Any:
            if new_headers is headers:
                return orig_urlopen(self, method, url, *args, **kwargs)
            if len(args) >= 2:
                return orig_urlopen(self, method, url, args[0], new_headers, *args[2:], **kwargs)
            return orig_urlopen(self, method, url, *args, **{**kwargs, "headers": new_headers})

        call = _start_call(method, full_url, merged_hdrs, body, "urllib3")
        if call is None:
            return send(_strip_proxy_nonce_headers(headers) if headers is not None else None)
        if _is_proxy_target(full_url):
            headers_out = _with_proxy_nonce_headers(headers, merged_hdrs)
        else:
            headers_out = headers
        if isinstance(call, _Approval):
            with _handed_down("urllib3", call):
                return send(headers_out)
        with call.on_its_way("urllib3"):
            resp = send(headers_out)
        resp_headers = getattr(resp, "headers", None)
        bytes_read = None
        if call.parsed.operation in {"GET", "GET_RANGE"}:
            # Look at the buffered body only. Reading resp.data would drain a stream.
            cached = getattr(resp, "_body", None)
            size = len(cached) if isinstance(cached, (bytes, bytearray)) else 0
            bytes_read = _extract_content_length(resp_headers) or size
        call.finish(getattr(resp, "status", None), resp_headers, bytes_read=bytes_read)
        return resp

    _hook(pool_cls, "urlopen", wrapped_urlopen)


def _patch_botocore() -> None:
    if "botocore.client" in _PATCHED_TARGETS:
        return
    mod = sys.modules.get("botocore.client")
    if mod is None or not hasattr(mod, "BaseClient"):
        return
    base_cls = mod.BaseClient
    _PATCHED_TARGETS.add("botocore.client")
    if _is_hooked(base_cls, "_make_api_call"):
        return
    orig_call = base_cls._make_api_call
    _ORIGINALS["botocore._make_api_call"] = orig_call

    def wrapped_make_api_call(self: Any, operation_name: str, api_params: dict[str, Any]) -> Any:
        call = _start_api_call(self, operation_name, api_params, "botocore")
        if call is None:
            return orig_call(self, operation_name, api_params)
        with call.on_its_way("sdk"):
            resp = orig_call(self, operation_name, api_params)
        call.finish_api(resp)
        return resp

    _hook(base_cls, "_make_api_call", wrapped_make_api_call)


def _patch_aiobotocore() -> None:
    if "aiobotocore.client" in _PATCHED_TARGETS:
        return
    mod = sys.modules.get("aiobotocore.client")
    if mod is None or not hasattr(mod, "AioBaseClient"):
        return
    base_cls = mod.AioBaseClient
    _PATCHED_TARGETS.add("aiobotocore.client")
    if _is_hooked(base_cls, "_make_api_call"):
        return
    orig_call = base_cls._make_api_call
    _ORIGINALS["aiobotocore._make_api_call"] = orig_call

    async def wrapped_aio_call(self: Any, operation_name: str, api_params: dict[str, Any]) -> Any:
        call = _start_api_call(self, operation_name, api_params, "aiobotocore")
        if call is None:
            return await orig_call(self, operation_name, api_params)
        with call.on_its_way("sdk"):
            resp = await orig_call(self, operation_name, api_params)
        call.finish_api(resp)
        return resp

    _hook(base_cls, "_make_api_call", wrapped_aio_call)


def _patch_httpx(name: str = "httpx") -> None:
    if name in _PATCHED_TARGETS:
        return
    mod = sys.modules.get(name)
    if mod is None or not hasattr(mod, "Client"):
        return
    _PATCHED_TARGETS.add(name)

    def start(client: Any, request: Any, source: str) -> _Call | _Approval | None:
        full_url = str(request.url)
        # Only what is buffered: a stream would refuse to be read here
        body = getattr(request, "_content", None)
        fields = getattr(getattr(request, "stream", None), "fields", None)  # A form with files
        if body is None and fields:
            body = _form_body((getattr(f, "name", ""), getattr(f, "value", None)) for f in fields)
        hdrs = _normalize_headers(getattr(request, "headers", None))
        call = _start_call(str(request.method), full_url, hdrs, body, source)
        if call is None:
            _pop_header_all_ci(getattr(request, "headers", None), "x-buckettrace-traced")
        else:
            if isinstance(call, _Call):
                # Nobody tells when a transport of another kind sends something
                transport = getattr(client, "_transport_for_url", lambda _: None)(request.url)
                standard = tuple(getattr(mod, n) for n in ("HTTPTransport", "AsyncHTTPTransport") if hasattr(mod, n))
                call.watched = isinstance(transport, standard)
            if _is_proxy_target(full_url):
                request.headers["X-Buckettrace-Traced"] = os.environ["BUCKETTRACE_TRACE_NONCE"]
        return call

    # _send_single_request sees every hop of a redirect. Lightweight mocks have only ``send``.
    sync_attr = "_send_single_request" if hasattr(mod.Client, "_send_single_request") else "send"
    if not _is_hooked(mod.Client, sync_attr):
        orig_send = getattr(mod.Client, sync_attr)
        _ORIGINALS[f"{name}.Client.{sync_attr}"] = orig_send

        def wrapped_send(self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
            call = start(self, request, "httpx") if _hooks_active() and not _hooks_off() else None
            if call is None:
                return orig_send(self, request, *args, **kwargs)
            if isinstance(call, _Approval):
                with _handed_down("httpx", call):
                    return orig_send(self, request, *args, **kwargs)
            with call.on_its_way("httpx"):
                resp = orig_send(self, request, *args, **kwargs)
            call.finish(getattr(resp, "status_code", None), getattr(resp, "headers", None))
            return resp

        _hook(mod.Client, sync_attr, wrapped_send)

    if not hasattr(mod, "AsyncClient"):
        return
    async_attr = "_send_single_request" if hasattr(mod.AsyncClient, "_send_single_request") else "send"
    if _is_hooked(mod.AsyncClient, async_attr):
        return
    orig_async_send = getattr(mod.AsyncClient, async_attr)
    _ORIGINALS[f"{name}.AsyncClient.{async_attr}"] = orig_async_send

    async def wrapped_async_send(self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
        call = start(self, request, "httpx-async") if _hooks_active() and not _hooks_off() else None
        if call is None:
            return await orig_async_send(self, request, *args, **kwargs)
        if isinstance(call, _Approval):
            with _handed_down("httpx", call):
                return await orig_async_send(self, request, *args, **kwargs)
        with call.on_its_way("httpx"):
            resp = await orig_async_send(self, request, *args, **kwargs)
        call.finish(getattr(resp, "status_code", None), getattr(resp, "headers", None))
        return resp

    _hook(mod.AsyncClient, async_attr, wrapped_async_send)


def _form_body(fields: Iterable[tuple[Any, Any]]) -> bytes | None:
    """The part of a form upload that names the object, before the form is turned into bytes."""
    for name, value in fields:
        if str(name) == "key" and isinstance(value, (str, bytes)):
            text = value.decode("utf-8", "replace") if isinstance(value, bytes) else value
            return f'Content-Disposition: form-data; name="key"\r\n\r\n{text}\r\n'.encode()
    return None


def _aiohttp_body(kwargs: dict[str, Any]) -> Any:
    data = kwargs.get("data")
    if data is not None:
        fields = getattr(data, "_fields", None)  # aiohttp.FormData
        if isinstance(fields, list):
            return _form_body((options.get("name"), value) for options, _, value in fields)
        return _form_body(data.items()) or data if isinstance(data, Mapping) else data
    if kwargs.get("json") is None:
        return None
    import json

    try:
        return json.dumps(kwargs["json"]).encode("utf-8")
    except (TypeError, ValueError):
        return None


def _patch_aiohttp() -> None:
    if "aiohttp.client" in _PATCHED_TARGETS:
        return
    mod = sys.modules.get("aiohttp.client")
    if mod is None or not hasattr(mod, "ClientSession"):
        return
    _PATCHED_TARGETS.add("aiohttp.client")
    if "aiohttp.client_reqrep" in sys.modules:
        _patch_aiohttp_reqrep()
    if _is_hooked(mod.ClientSession, "_request"):
        return
    orig_req = mod.ClientSession._request
    _ORIGINALS["aiohttp._request"] = orig_req

    async def wrapped_aiohttp_req(
        self: Any, method: str, str_or_url: Any, *args: Any, **kwargs: Any
    ) -> Any:
        if not _hooks_active() or _hooks_off():
            return await orig_req(self, method, str_or_url, *args, **kwargs)
        raw_url = str(str_or_url)
        base_url = getattr(self, "_base_url", None)
        if base_url and not raw_url.lower().startswith(("http://", "https://")):
            rooted = raw_url.startswith("/") and not raw_url.startswith("//")  # urljoin would drop empty parts
            start = "{0.scheme}://{0.netloc}".format(urlsplit(str(base_url)))
            raw_url = start + raw_url if rooted else urljoin(str(base_url), raw_url)
        full_url = _append_query_params(raw_url, kwargs.get("params"))
        hdrs = _normalize_headers(
            kwargs.get("headers"), base=getattr(self, "_default_headers", None)
        )
        call = _start_call(method, full_url, hdrs, _aiohttp_body(kwargs), "aiohttp")
        if call is None:
            if kwargs.get("headers") is not None:
                kwargs = {**kwargs, "headers": _strip_proxy_nonce_headers(kwargs["headers"])}
            # The hook on single requests must not take this one for a storage request on its way
            with _nested_hook_guard("aiohttp-foreign"):
                return await orig_req(self, method, str_or_url, *args, **kwargs)
        if _is_proxy_target(full_url):
            kwargs = {**kwargs, "headers": _with_proxy_nonce_headers(kwargs.get("headers"), hdrs)}
        if isinstance(call, _Approval):
            with _handed_down("aiohttp", call):
                return await orig_req(self, method, str_or_url, *args, **kwargs)
        with call.on_its_way("aiohttp"):
            resp = await orig_req(self, method, str_or_url, *args, **kwargs)
        call.finish(getattr(resp, "status", None), getattr(resp, "headers", None))
        return resp

    _hook(mod.ClientSession, "_request", wrapped_aiohttp_req)


def _patch_aiohttp_reqrep() -> None:
    """Check the later hops of a redirect, which ``ClientSession._request`` follows on its own."""
    if "aiohttp.client_reqrep" in _PATCHED_TARGETS:
        return
    mod = sys.modules.get("aiohttp.client_reqrep")
    if mod is None or not hasattr(mod, "ClientRequest"):
        return
    _PATCHED_TARGETS.add("aiohttp.client_reqrep")
    if _is_hooked(mod.ClientRequest, "send"):
        return
    orig_send = mod.ClientRequest.send
    _ORIGINALS["aiohttp.ClientRequest.send"] = orig_send

    async def wrapped_req_send(self: Any, conn: Any) -> Any:
        method = str(getattr(self, "method", "GET"))
        if not _hooks_active() or _hooks_off() or method == "CONNECT":  # Asks a proxy for the way
            return await orig_send(self, conn)
        approval = _APPROVED.get()
        if _HOOK_LAYER.get() == "aiohttp" and approval is not None and not approval.passed:
            approval.passed += 1  # The first request of the session call, which was checked there
            first = await orig_send(self, conn)
            _when_answered(first, lambda: setattr(approval, "answer", (first.status, first.headers)), None)
            return first
        own_headers = getattr(self, "headers", None)
        full_url = str(getattr(self, "url", ""))
        raw_body = getattr(self, "body", None)
        _pop_header_all_ci(own_headers, "x-buckettrace-traced")
        call = _start_call(
            method,
            full_url,
            _normalize_headers(own_headers),
            getattr(raw_body, "_value", raw_body),
            "aiohttp-redirect",
        )
        if own_headers is not None and call is not None and _is_proxy_target(full_url):
            own_headers["X-Buckettrace-Traced"] = os.environ["BUCKETTRACE_TRACE_NONCE"]
        if not isinstance(call, _Call):
            return await orig_send(self, conn)
        try:
            resp = await orig_send(self, conn)
        except BaseException as exc:
            call.fail(exc)
            raise
        _when_answered(
            resp, lambda: call.finish(getattr(resp, "status", None), getattr(resp, "headers", None)), call.fail
        )
        return resp

    _hook(mod.ClientRequest, "send", wrapped_req_send)


def _when_answered(resp: Any, done: Callable[[], Any], failed: Callable[[BaseException], Any] | None) -> None:
    """Status and headers of an aiohttp response come later, and it would remember an early look at them."""
    orig_start = getattr(resp, "start", None)
    if orig_start is None:
        done()
        return

    async def start(*args: Any, **kwargs: Any) -> Any:
        try:
            started = await orig_start(*args, **kwargs)
        except BaseException as exc:
            if failed is not None:
                failed(exc)
            raise
        done()
        return started

    resp.start = start


def _patch_httpcore(name: str = "httpcore") -> None:
    """The transport below httpx, which some programs use directly."""
    mod = sys.modules[name]

    def start(request: Any, *, is_async: bool) -> _Call | _Approval | None:
        if not _hooks_active() or _hooks_off() or _is_passed_on(request):
            return None
        scheme, host = request.url.scheme.decode("ascii"), request.url.host.decode("ascii")
        target = request.url.target.decode("ascii")
        full_url = f"{scheme}://{_format_netloc(scheme, host, request.url.port)}{target}"
        if target.lower().startswith(("http://", "https://")):
            full_url = target  # aiobotocore gives the whole address, to keep the path as it is
        stream = getattr(request, "stream", None)
        body = getattr(stream, "_content", None)  # Set when the body is no stream
        call = _start_call(
            request.method.decode("ascii"), full_url, _normalize_headers(request.headers), body, "httpcore"
        )
        if call is None:
            return None
        if _is_proxy_target(full_url):
            nonce = os.environ["BUCKETTRACE_TRACE_NONCE"].encode("ascii")
            request.headers = [
                *((k, v) for k, v in request.headers if k.lower() != b"x-buckettrace-traced"),
                (b"X-Buckettrace-Traced", nonce),
            ]
        _count_departures(request, call.approval if isinstance(call, _Call) else call, is_async=is_async)
        return call

    @contextmanager
    def on_its_way(call: _Call | _Approval, request: Any) -> Iterator[None]:
        token = _HTTPCORE_REQUEST.set(request)
        sending = _handed_down("httpcore", call) if isinstance(call, _Approval) else call.on_its_way("httpcore")
        try:
            with sending:
                yield
        finally:
            _reset(_HTTPCORE_REQUEST, token)

    def finish(call: _Call | _Approval, response: Any) -> None:
        (call.answered if isinstance(call, _Approval) else call.finish)(response.status, response.headers)

    def hook(cls: Any) -> None:
        orig = cls.handle_request

        @functools.wraps(orig)
        def handle_request(self: Any, request: Any) -> Any:
            call = start(request, is_async=False)
            if call is None:
                return orig(self, request)
            with on_its_way(call, request):
                response = orig(self, request)
            finish(call, response)
            return response

        _hook(cls, "handle_request", handle_request)

    def hook_async(cls: Any) -> None:
        orig = cls.handle_async_request

        @functools.wraps(orig)
        async def handle_async_request(self: Any, request: Any) -> Any:
            call = start(request, is_async=True)
            if call is None:
                return await orig(self, request)
            with on_its_way(call, request):
                response = await orig(self, request)
            finish(call, response)
            return response

        _hook(cls, "handle_async_request", handle_async_request)

    # A program may open a single connection without a pool around it
    for cls in (mod.ConnectionPool, mod.HTTPConnection):
        if not _is_hooked(cls, "handle_request"):
            hook(cls)
    for cls in (mod.AsyncConnectionPool, mod.AsyncHTTPConnection):
        if not _is_hooked(cls, "handle_async_request"):
            hook_async(cls)


def _is_passed_on(request: Any) -> bool:
    """True when a pool of httpcore gives the request that it was asked to send to one of its connections.

    That is the same request, or one made from it for a company proxy, which keeps its ``extensions``.
    Another request may start in between, when the body is read from a generator.
    """
    current = _HTTPCORE_REQUEST.get()
    return current is not None and request.extensions is current.extensions


def _count_departures(request: Any, approval: _Approval, *, is_async: bool) -> None:
    """Let httpcore say when the request really goes out, which it does not without a connection."""
    extensions = getattr(request, "extensions", None)
    if not isinstance(extensions, Mapping):
        return
    of_the_user = extensions.get("trace")

    def note(name: str, info: Any) -> None:
        if name.endswith(".send_request_headers.started") and info["request"].method != b"CONNECT":
            approval.passed += 1

    def trace(name: str, info: Any) -> None:
        note(name, info)
        if of_the_user is not None:
            of_the_user(name, info)

    async def async_trace(name: str, info: Any) -> None:
        note(name, info)
        if of_the_user is not None:
            await of_the_user(name, info)

    own = copy.copy(extensions)  # Keeps the class, which matters to aiobotocore
    own["trace"] = async_trace if is_async else trace  # type: ignore[index]
    request.extensions = own


def _never_connected(error: Any) -> bool:
    """True when a client of tornado that is not its own gave up before it had a connection."""
    import socket  # Loaded by tornado already, but not needed in every process
    import ssl

    if type(error).__name__ == "CurlError":
        return getattr(error, "errno", 0) in {5, 6, 7, 35}  # No proxy, no address, no connection, no TLS
    return isinstance(error, (ConnectionRefusedError, socket.gaierror, ssl.SSLCertVerificationError)) or (
        "Timeout while connecting" in str(error) or "Timeout in request queue" in str(error)
    )


# The calls of tornado by request, and by the first request of a redirect
_TORNADO_CALLS: weakref.WeakKeyDictionary[Any, _Call] = weakref.WeakKeyDictionary()


def _patch_tornado_connection() -> None:
    """Notice when tornado's own client has a connection, and the status of every answer."""
    cls = sys.modules["tornado.simple_httpclient"]._HTTPConnection
    orig_connection, orig_headers = cls._create_connection, cls.headers_received

    def call_of(conn: Any) -> _Call | None:
        return _TORNADO_CALLS.get(getattr(conn.request, "request", conn.request))

    @functools.wraps(orig_connection)
    def _create_connection(self: Any, *args: Any, **kwargs: Any) -> Any:
        call = call_of(self)
        if call is not None:
            call.approval.passed += 1
        return orig_connection(self, *args, **kwargs)

    @functools.wraps(orig_headers)
    def headers_received(self: Any, first_line: Any, headers: Any) -> Any:
        call = call_of(self)
        if call is not None:
            call.approval.answer = (getattr(first_line, "code", None) or 0, headers)
        return orig_headers(self, first_line, headers)

    cls._create_connection, cls.headers_received = _create_connection, headers_received


def _patch_tornado() -> None:
    """Tornado has its own HTTP client. Redirects come back through ``fetch``."""
    mod = sys.modules["tornado.httpclient"]
    if _is_hooked(mod.AsyncHTTPClient, "fetch"):
        return
    orig = mod.AsyncHTTPClient.fetch

    @functools.wraps(orig)
    def fetch(self: Any, request: Any, raise_error: bool = True, **kwargs: Any) -> Any:
        if not _hooks_active() or _hooks_off():
            return orig(self, request, raise_error, **kwargs)
        if not isinstance(request, mod.HTTPRequest):
            request, kwargs = mod.HTTPRequest(url=request, **kwargs), {}
        first = getattr(request, "original_request", None)
        first = getattr(first, "request", first)
        before = _TORNADO_CALLS.pop(first, None) if first is not None else None
        if before is not None:  # Its answer was the redirect that leads here
            before.finish(*(before.approval.answer or (None, None)))
        try:
            call = _start_call(
                request.method, request.url, _normalize_headers(request.headers), request.body, "tornado"
            )
        except BucketWriteBlockedError as exc:
            if raise_error:
                raise
            # A redirect: the first request waits for this answer and would never end otherwise
            answer = sys.modules["tornado.concurrent"].Future()
            answer.set_result(mod.HTTPResponse(request, 599, error=exc, request_time=0.0))
            return answer
        if call is not None and _is_proxy_target(request.url):
            request.headers["X-Buckettrace-Traced"] = os.environ["BUCKETTRACE_TRACE_NONCE"]
        if not isinstance(call, _Call):
            return orig(self, request, raise_error, **kwargs)
        _TORNADO_CALLS[request] = call
        if first is not None:
            _TORNADO_CALLS[first] = call
        simple = getattr(sys.modules.get("tornado.simple_httpclient"), "SimpleAsyncHTTPClient", None)
        call.watched = simple is not None and isinstance(self, simple)
        try:
            future = orig(self, request, raise_error, **kwargs)
        except BaseException as exc:
            call.fail(exc)
            raise

        def answered(done: Any) -> None:
            if done.cancelled():
                call.finish(error="cancelled")
                return
            error = done.exception()
            answer = getattr(error, "response", None) if error is not None else done.result()
            error = error or getattr(answer, "error", None)
            if error and (not call.approval.passed if call.watched else _never_connected(error)):
                call.drop()
                return
            call.finish(
                getattr(answer, "code", None),
                getattr(answer, "headers", None),
                error=f"{type(error).__name__}: {error}" if error is not None else "",
            )

        future.add_done_callback(answered)
        return future

    _hook(mod.AsyncHTTPClient, "fetch", fetch)


def _hooks_active() -> bool:
    return bool(_RECORDER_STACK)


def _note_native_client(label: str, client: Any) -> None:
    _OPEN_CLIENTS.add(label, client)
    for rec in _active_recorders():
        rec.add_native_modules([label])


def _note_grpc_call() -> None:
    for rec in _active_recorders():
        rec.add_native_modules([coverage.GRPC_LABEL])


def _note_uncounted(label: str) -> None:
    for rec in _active_recorders():
        rec.add_uncounted(label)


def _note_launch(
    launch: Launch, pid: int | None, *, is_copy: bool = False, since: float = 0.0
) -> None:
    if launch.inert:
        return
    cfile, cline, _ = find_user_caller()
    where = f"{cfile}:{cline}"
    for rec in _active_recorders():
        for name in launch.gaps:
            rec.add_program(name, where)
        if launch.program and not pid:
            rec.expect_program(NamedProgram(launch.program, where))
        if launch.expect_label and pid:
            child = StartedChild(
                pid, launch.expect_label, where, is_copy=is_copy, since=since, program=launch.program
            )
            rec.expect_child(child)
        for program in named_programs(launch, where, pid or 0):
            rec.expect_program(program)


def _watch_child(child: Any) -> None:
    for rec in _active_recorders():
        rec.watch(child)


def _note_ended(pid: int) -> None:
    for rec in _active_recorders():
        rec.child_ended(pid)


def _check_native_write(
    operation: str,
    provider: str,
    bucket: str,
    key: str,
    *,
    endpoint: str,
    fallback_caller: Caller | None,
    tree: bool,
) -> Any:
    """Ask the guards about a write from pyarrow's C++ client; returns a callback for its outcome."""
    recorders = _active_recorders()
    if not recorders:
        return lambda error: None
    parsed = describe_native_write(provider, operation, bucket, key, endpoint=endpoint, tree=tree)
    caller = find_user_caller()
    if fallback_caller is not None and caller[0].startswith("<") and caller[0][1:8] in {"library", "unknown"}:
        caller = fallback_caller
    audit = _check_all_recorders(
        recorders, parsed, bytes_attempted=0, hook_source="pyarrow", caller=caller
    )
    started = time.monotonic()
    counted_by_proxy = arrow.goes_through_proxy(endpoint, provider)

    def finished(error: str) -> None:
        if counted_by_proxy:
            return
        _record_on_all(
            recorders,
            audit,
            parsed=parsed,
            bytes_read=0,
            bytes_written=0,
            status_code=None,
            duration_ms=(time.monotonic() - started) * 1000.0,
            caller=caller,
            hook_source="pyarrow",
            upload_id="",
            error=error,
        )

    return finished


def _patch_pyarrow() -> None:
    arrow.install(
        sys.modules["pyarrow.fs"], _check_native_write, _note_uncounted, _note_native_client
    )


_MODULE_PATCHES: dict[str, Any] = {
    "http.client": _patch_http_client,
    "botocore.client": _patch_botocore,
    "aiobotocore.client": _patch_aiobotocore,
    "urllib3.connectionpool": _patch_urllib3,
    "httpx": _patch_httpx,
    "httpx2": lambda: _patch_httpx("httpx2"),  # Pydantic's fork, which aiobotocore prefers
    "httpcore": _patch_httpcore,
    "httpcore2": lambda: _patch_httpcore("httpcore2"),
    "tornado.httpclient": _patch_tornado,
    "tornado.simple_httpclient": _patch_tornado_connection,
    "aiohttp.client": _patch_aiohttp,
    "aiohttp.client_reqrep": _patch_aiohttp_reqrep,
    "pyarrow.fs": _patch_pyarrow,
    "_interpreters": lambda: coverage.patch_interpreters(_hooks_active, _note_launch),
    "grpc": lambda: coverage.patch_grpc(sys.modules["grpc"], _note_grpc_call),
    "grpc.aio": lambda: coverage.patch_grpc(sys.modules["grpc.aio"], _note_grpc_call),
    "awscrt.s3": lambda: coverage.patch_awscrt_s3(sys.modules["awscrt.s3"], _note_native_client),
    "subprocess": lambda: coverage.patch_subprocess(
        sys.modules["subprocess"], _hooks_active, _note_launch, _note_ended, _watch_child
    ),
    "multiprocessing.process": lambda: coverage.patch_multiprocessing(
        sys.modules["multiprocessing.process"], _hooks_active, _note_launch, _note_ended
    ),
    "multiprocess.process": lambda: coverage.patch_multiprocessing(
        sys.modules["multiprocess.process"], _hooks_active, _note_launch, _note_ended
    ),
    "asyncio.subprocess": lambda: coverage.patch_asyncio_subprocess(
        sys.modules["asyncio.subprocess"], _hooks_active, _note_launch
    ),
    "concurrent.futures.thread": lambda: callers.patch_thread_pool(
        sys.modules["concurrent.futures.thread"], _hooks_active
    ),
    "concurrent.interpreters": lambda: coverage.patch_interpreters(_hooks_active, _note_launch),
    "concurrent.futures.interpreter": lambda: coverage.patch_interpreters(
        _hooks_active, _note_launch
    ),
    "asyncio.tasks": lambda: callers.patch_asyncio_tasks(
        sys.modules["asyncio.tasks"], _hooks_active
    ),
    "asyncio.threads": lambda: callers.patch_to_thread(
        sys.modules["asyncio.threads"], _hooks_active
    ),
    "threading": lambda: callers.patch_threads(sys.modules["threading"], _hooks_active),
    "asyncio.base_events": lambda: callers.patch_event_loop(
        sys.modules["asyncio.base_events"].BaseEventLoop, _hooks_active
    ),
    "uvloop": lambda: _patch_native_event_loop("uvloop"),
    "winloop": lambda: _patch_native_event_loop("winloop"),
    "rloop": lambda: _patch_native_event_loop("rloop"),
}


def _patch_native_event_loop(name: str) -> None:
    loop = getattr(sys.modules[name], "Loop", None)
    callers.patch_event_loop(loop, _hooks_active)
    if loop is not None:
        coverage.patch_loop_subprocess(loop, _hooks_active, _note_launch, _watch_child)


_NATIVE_MODULES = frozenset(NATIVE_STORAGE_MODULES)
# These patch functions keep their own record, because tests replace the modules behind them
_SELF_TRACKED = frozenset(
    {
        "http.client",
        "botocore.client",
        "aiobotocore.client",
        "urllib3.connectionpool",
        "httpx",
        "httpx2",
        "aiohttp.client",
        "aiohttp.client_reqrep",
    }
)


def _patch_loaded_module(name: str) -> None:
    if name in _NATIVE_MODULES:
        for rec in _active_recorders():
            rec.add_native_modules([name])
        return
    patch = _MODULE_PATCHES[name]
    if name not in _SELF_TRACKED:
        if name in _PATCHED_TARGETS:
            return
        _PATCHED_TARGETS.add(name)
    try:
        patch()
    except AttributeError as exc:
        # A release that moved what the hook needs. The program must still run, and the report must say so.
        label = f"{name} (version not supported: {exc})"
        _OPEN_CLIENTS.add_untracked(label)
        for rec in _active_recorders():
            rec.add_native_modules([label])


def forget_module(name: str) -> None:
    """The next import of ``name`` loads another file, which needs its own hooks."""
    _PATCHED_TARGETS.discard(name)


def _ensure_hooks_installed() -> None:
    global _IMPORT_FINDER, _FORK_HANDLER_REGISTERED
    first_time = _IMPORT_FINDER is None
    if first_time and any(m in sys.modules for m in ("pyarrow.fs", *PYARROW_INTERNALS)):
        # A filesystem opened before this point talks to the cloud unseen, and cannot be found again
        _OPEN_CLIENTS.add_untracked("pyarrow.fs (imported before the guard)")
    for mod_name in list(_MODULE_PATCHES):
        if mod_name in sys.modules:
            _patch_loaded_module(mod_name)
    if _IMPORT_FINDER is None:
        coverage.patch_os(_hooks_active, _note_launch, _note_ended)
        coverage.find_open_clients(_note_native_client)
        _IMPORT_FINDER = _LateHookFinder()
        sys.meta_path.insert(0, _IMPORT_FINDER)
    if not _FORK_HANDLER_REGISTERED and hasattr(os, "register_at_fork"):
        os.register_at_fork(after_in_child=_after_fork_child)
        _FORK_HANDLER_REGISTERED = True


def install_hooks() -> None:
    """Install the hooks without starting a guard; they do nothing until one starts.

    Call this at the top of a script that imports pyarrow or opens storage clients before its first
    ``guard()`` block, so that those clients are known by then.
    """
    with _GLOBAL_LOCK:
        _ensure_hooks_installed()


def _restart_forkserver() -> None:
    """Stop multiprocessing's idle fork server, which would hand out children with old guards."""
    module = sys.modules.get("multiprocessing.forkserver")
    server = getattr(module, "_forkserver", None)
    if server is None or getattr(server, "_forkserver_pid", None) is None:
        return
    from multiprocessing import active_children, parent_process

    if parent_process() is not None:
        return  # The server belongs to the parent
    if not active_children():  # Workers of a running pool still need their server
        server._stop()


# Guards handed down by a parent process, newest last
INHERITED_SESSIONS: list[GuardSession] = []


def start_inherited_guards(layers: list[dict[str, Any]], *, command: list[str]) -> None:
    """Turn on, in a child process, the guards its parent was running under."""
    CHILD_GUARDS.remember_inherited()
    for layer in layers:
        session = GuardSession(
            PolicyConfig.from_dict(layer["policy"]),
            command=command,
            kind=str(layer.get("kind", "run")),
            journal=Journal(layer["trace_dir"]),
        )
        session.start()
        INHERITED_SESSIONS.append(session)


def finish_inherited_guards() -> None:
    """Write the last lines of this process's traces at interpreter exit."""
    native = detect_native_storage_modules()
    for session in INHERITED_SESSIONS:
        session.recorder.add_native_modules(native)
        _record_open_calls(session.recorder)
        if session.recorder.journal is not None:
            for pid in session.recorder.running_children():
                session.recorder.journal.write("running", pid=pid)
            session.recorder.journal.close()


class GuardSession:
    """Idempotent context manager / controller for tracing & enforcing rules in Python & notebooks."""

    def __init__(
        self,
        policy: PolicyConfig,
        *,
        command: list[str] | None = None,
        raise_on_budget: bool = False,
        kind: str = "guard",
        journal: Journal | None = None,
    ) -> None:
        self.policy = policy
        self.kind = kind
        self.recorder = TraceRecorder(policy, command=command or ["python-guard"], journal=journal)
        self.raise_on_budget = raise_on_budget
        self._report: TraceReport | None = None
        self._active = False
        self._inherited = journal is not None
        self._child_guard: tuple[str, str] | None = None
        self._owner_pid = os.getpid()

    @property
    def child_trace_dir(self) -> str:
        """Where the children of this guard write their traces."""
        return self._child_guard[1] if self._child_guard is not None else ""

    @property
    def inherited_trace_dir(self) -> str:
        """Where a guard that a parent process handed down writes its trace."""
        journal = self.recorder.journal
        return str(journal.directory) if self._inherited and journal is not None else ""

    @property
    def report(self) -> TraceReport:
        if self._report is None:
            traces = None
            if self._child_guard is not None and self._owner_pid == os.getpid():
                traces = read_traces(self._child_guard[1])
                own = self.recorder.own_traces()
                traces.expected.extend(own.expected)
                traces.named.extend(own.named)
                traces.running.extend(own.running)
            return self.recorder.build_report(traces=traces)
        return self._report

    def start(self) -> GuardSession:
        """Start intercepting calls (idempotent)."""
        if self._active:
            return self
        if not self._inherited:
            self._child_guard = CHILD_GUARDS.add(self.policy, kind=self.kind)
            self.recorder.fork_trace_dir = self._child_guard[1]
        with _GLOBAL_LOCK:
            _ensure_hooks_installed()
            _RECORDER_STACK.append(self.recorder)
            self._active = True
        self.recorder.add_native_modules(_OPEN_CLIENTS.labels())
        if not self._inherited:
            if coverage.workers_already_running():
                self.recorder.add_program("a worker process started before the guard", "")
            _restart_forkserver()
        return self

    def checkpoint(self, *, child_exit_code: int = 0) -> TraceReport:
        """Report on everything so far, children included, and keep the guard on."""
        _record_open_calls(self.recorder)
        traces: CollectedTraces | None = None
        if self._child_guard is not None and self._owner_pid == os.getpid():
            traces = collect_traces(self._child_guard[1], own=self.recorder.own_traces())
        return self.recorder.build_report(child_exit_code=child_exit_code, traces=traces)

    def stop(self, *, child_exit_code: int = 0) -> TraceReport:
        """Stop intercepting calls and freeze the report (truly idempotent)."""
        with _GLOBAL_LOCK:
            if not self._active and self._report is not None:
                return self._report
            if self._active:
                if self.recorder in _RECORDER_STACK:
                    _RECORDER_STACK.remove(self.recorder)
                self._active = False
        _record_open_calls(self.recorder)
        traces: CollectedTraces | None = None
        if self._child_guard is not None and self._owner_pid == os.getpid():
            guard_id, trace_dir = self._child_guard
            CHILD_GUARDS.remove(guard_id)
            traces = collect_traces(trace_dir, own=self.recorder.own_traces())
            if still_running(traces, patience=0.3):
                # What it does from now on is guarded, but nobody will read about it any more
                traces.programs[STILL_RUNNING] = ""
            CHILD_GUARDS.discard(trace_dir)
            self._child_guard = None
            _restart_forkserver()
        self._report = self.recorder.build_report(child_exit_code=child_exit_code, traces=traces)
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
    allow_untraced: list[str] | None = None,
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
        allow_untraced=list(allow_untraced or []),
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
