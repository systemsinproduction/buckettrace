"""Core data models, exceptions, and atomic I/O utilities for buckettrace."""

from __future__ import annotations

import os
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Engines with their own HTTPS client in C++ or Rust. Having one loaded is enough to doubt a run.
# pyarrow, gRPC, and awscrt are not listed: hooks.py can tell when those really open a storage client.
NATIVE_STORAGE_MODULES: tuple[str, ...] = (
    "polars",
    "duckdb",
    "deltalake",
    "pycurl",
    "obstore",
    "opendal",
    "s3torchconnectorclient",
    "datafusion",
    "daft",
    "lance",
    "kvikio",
    "tensorstore",
    "tensorflow",
    "chdb",
    "icechunk",
    "tiledb",
    # GDAL reads and writes s3:// and gs:// itself (/vsis3/, /vsigs/)
    "osgeo",
    "rasterio",
    "fiona",
    "pyogrio",
)


# The parts of pyarrow below ``pyarrow.fs``, where the hooks are
PYARROW_INTERNALS = ("pyarrow._azurefs", "pyarrow._fs", "pyarrow._gcsfs", "pyarrow._hdfs", "pyarrow._s3fs")


def detect_native_storage_modules() -> list[str]:
    """Return sorted list of loaded C++/Rust storage engines that bypass Python HTTP hooks."""
    unhooked = PYARROW_INTERNALS if "pyarrow.fs" not in sys.modules else ()
    return sorted(mod for mod in (*NATIVE_STORAGE_MODULES, *unhooked) if mod in sys.modules)


def is_native_client(label: str) -> bool:
    """Tell the label of a native engine or of an unsupported library from the name of a program."""
    name, _, note = label.strip().lower().partition(" (")
    known = {*(mod.lower() for mod in NATIVE_STORAGE_MODULES), "awscrt", "awscrt.s3", "grpc", "grpc.aio"}
    return name in known or name.partition(".")[0] == "pyarrow" or note.startswith("version not supported:")


class BucketTraceError(Exception):
    """Base error for buckettrace."""


class BucketWriteBlockedError(BucketTraceError):
    """Raised in enforce mode when a mutating object-storage call is blocked."""

    def __init__(
        self,
        *,
        uri: str,
        operation: str,
        rule: str,
        caller: str = "",
        bytes_attempted: int = 0,
    ) -> None:
        self.uri = uri
        self.operation = operation
        self.rule = rule
        self.caller = caller
        self.bytes_attempted = bytes_attempted
        loc = f" at {caller}" if caller else ""
        msg = (
            f"buckettrace BLOCKED mutating call {operation} -> {uri} "
            f"(matched rule: {rule}){loc}"
        )
        super().__init__(msg)

    def __reduce__(self) -> Any:
        # Worker pools send exceptions to the parent as pickles; one that cannot be read back hangs them
        return (_rebuild_blocked, (self.uri, self.operation, self.rule, self.caller, self.bytes_attempted))


def _rebuild_blocked(
    uri: str, operation: str, rule: str, caller: str, bytes_attempted: int
) -> BucketWriteBlockedError:
    return BucketWriteBlockedError(
        uri=uri, operation=operation, rule=rule, caller=caller, bytes_attempted=bytes_attempted
    )


class BucketBudgetExceededError(BucketTraceError):
    """Raised when trace totals exceed configured CI/test budgets."""

    def __init__(self, violations: list[BudgetViolation]) -> None:
        self.violations = violations
        summary = "; ".join(v.message for v in violations)
        super().__init__(f"buckettrace budget exceeded: {summary}")

    def __reduce__(self) -> Any:
        return (type(self), (self.violations,))


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def atomic_write_text(path: Path, content: str, *, mode: int | None = None) -> None:
    """Atomically write UTF-8 text to disk using fsync + os.replace."""
    import tempfile

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".bt-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        if mode is not None:
            os.chmod(tmp_path, mode)
        with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


@dataclass(frozen=True)
class StorageEvent:
    """Single observed or blocked object-storage API call."""

    timestamp: str
    provider: str  # "s3" | "gcs" | "r2" | "custom"
    operation: str  # LIST | HEAD | GET | GET_RANGE | PUT | COPY | DELETE | MPU_INIT | MPU_UPLOAD | MPU_COMPLETE | MPU_ABORT | MUTATE_META
    raw_operation: str  # e.g., ListObjectsV2, HeadObject, PutObject, HTTP PUT
    uri: str  # Canonical normalized URI, e.g. gs://prod-lake/events/part-0.parquet
    bucket: str
    key: str
    prefix: str  # Bucket + first 1-2 path segments for rollup
    is_mutating: bool
    blocked: bool = False
    would_block: bool = False  # True in audit mode when rule matched
    block_rule: str = ""
    bytes_read: int = 0
    bytes_written: int = 0
    bytes_prevented: int = 0
    status_code: int | None = None
    duration_ms: float = 0.0
    caller_file: str = ""
    caller_line: int = 0
    caller_func: str = ""
    hook_source: str = ""  # "botocore" | "urllib3" | "http.client" | "aiohttp" | "httpx" | "proxy" | "demo"
    region: str = ""
    upload_id: str = ""  # Tracks multipart upload lifecycle
    version_id: str = ""  # S3 ?versionId= or GCS ?generation=
    error: str = ""

    @property
    def caller(self) -> str:
        if not self.caller_file:
            return "<unknown>"
        loc = f"{self.caller_file}:{self.caller_line}"
        if self.caller_func:
            return f"{loc} ({self.caller_func})"
        return loc

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> StorageEvent:
        return cls(
            timestamp=str(raw.get("timestamp", "")),
            provider=str(raw.get("provider", "custom")),
            operation=str(raw.get("operation", "GET")),
            raw_operation=str(raw.get("raw_operation", "")),
            uri=str(raw.get("uri", "")),
            bucket=str(raw.get("bucket", "")),
            key=str(raw.get("key", "")),
            prefix=str(raw.get("prefix", "")),
            is_mutating=bool(raw.get("is_mutating", False)),
            blocked=bool(raw.get("blocked", False)),
            would_block=bool(raw.get("would_block", False)),
            block_rule=str(raw.get("block_rule", "")),
            bytes_read=int(raw.get("bytes_read", 0)),
            bytes_written=int(raw.get("bytes_written", 0)),
            bytes_prevented=int(raw.get("bytes_prevented", 0)),
            status_code=int(raw["status_code"]) if raw.get("status_code") is not None else None,
            duration_ms=float(raw.get("duration_ms", 0.0)),
            caller_file=str(raw.get("caller_file", "")),
            caller_line=int(raw.get("caller_line", 0)),
            caller_func=str(raw.get("caller_func", "")),
            hook_source=str(raw.get("hook_source", "")),
            region=str(raw.get("region", "")),
            upload_id=str(raw.get("upload_id", "")),
            version_id=str(raw.get("version_id", "")),
            error=str(raw.get("error", "")),
        )


@dataclass(frozen=True)
class AntiPattern:
    """Auto-detected storage cost, performance, or safety anti-pattern."""

    code: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    title: str
    detail: str
    fix_hint: str
    target: str = ""
    caller: str = ""
    metric_value: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PrefixStats:
    """Aggregated call & byte counters for one bucket/prefix."""

    prefix: str
    provider: str
    bucket: str
    list_calls: int = 0
    head_calls: int = 0
    get_calls: int = 0
    get_range_calls: int = 0
    put_calls: int = 0
    delete_calls: int = 0
    other_mutating_calls: int = 0
    blocked_calls: int = 0
    would_block_calls: int = 0
    bytes_read: int = 0
    bytes_written: int = 0
    bytes_prevented: int = 0
    est_cost_usd: float = 0.0

    @property
    def total_calls(self) -> int:
        return (
            self.list_calls
            + self.head_calls
            + self.get_calls
            + self.get_range_calls
            + self.put_calls
            + self.delete_calls
            + self.other_mutating_calls
        )

    @property
    def mutating_calls(self) -> int:
        return self.put_calls + self.delete_calls + self.other_mutating_calls

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["total_calls"] = self.total_calls
        d["mutating_calls"] = self.mutating_calls
        return d


@dataclass(frozen=True)
class CallerStats:
    """Aggregated call statistics attributed to a single user code call site."""

    caller: str
    caller_file: str
    caller_line: int
    caller_func: str
    total_calls: int
    list_calls: int
    head_calls: int
    get_calls: int
    mutating_calls: int
    blocked_calls: int
    bytes_read: int
    bytes_written: int
    est_cost_usd: float
    top_prefix: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CostBreakdown:
    """Per-run and projected monthly cloud storage cost estimate."""

    class_a_calls: int
    class_b_calls: int
    free_calls: int
    class_a_cost_usd: float
    class_b_cost_usd: float
    egress_warning_bytes: int
    egress_est_cost_usd: float
    total_run_cost_usd: float
    runs_per_month: int
    workers: int
    projected_monthly_cost_usd: float
    cross_region_buckets: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BudgetViolation:
    """A failed CI/policy budget threshold."""

    metric: str
    actual: float
    limit: float
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ZeroWriteReceipt:
    """Deterministic SHA-256 integrity receipt (checksum) of zero protected writes during a run."""

    schema_version: int
    generated_at: str
    command: list[str]
    mode: str
    read_only: bool
    deny_write: list[str]
    allow_write: list[str]
    total_calls: int
    mutating_calls_allowed: int
    mutating_calls_blocked: int
    mutating_calls_would_block: int
    bytes_written_allowed: int
    bytes_prevented: int
    protected_write_calls_succeeded: int
    verified_zero_protected_writes: bool
    sha256: str
    instrumented: bool = True
    unmonitored_native_modules: list[str] = field(default_factory=list)
    # Programs that ran outside the hooks (curl, aws, make, ...) and Python started without them
    unmonitored_programs: list[str] = field(default_factory=list)
    # Names from --allow-untraced / --allow-native-untraced that really occurred
    acknowledged_untraced: list[str] = field(default_factory=list)
    # Clients whose writes were checked but whose requests could not be counted
    uncounted_clients: list[str] = field(default_factory=list)
    proxy_upstream: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TraceReport:
    """Complete structured report produced by a buckettrace run."""

    schema_version: int
    tool_version: str
    generated_at: str
    command: list[str]
    duration_seconds: float
    child_exit_code: int
    mode: str  # "enforce" | "audit"
    read_only: bool
    deny_write: list[str]
    allow_write: list[str]
    compute_region: str
    total_calls: int
    list_calls: int
    head_calls: int
    get_calls: int
    get_range_calls: int
    put_calls: int
    delete_calls: int
    other_mutating_calls: int
    blocked_calls: int
    would_block_calls: int
    bytes_read: int
    bytes_written: int
    bytes_prevented: int
    amplification_ratio: float
    cost: CostBreakdown
    prefixes: list[PrefixStats]
    callers: list[CallerStats]
    anti_patterns: list[AntiPattern]
    budget_violations: list[BudgetViolation]
    receipt: ZeroWriteReceipt
    events: list[StorageEvent]
    instrumented: bool = True
    damaged: bool = False
    unmonitored_native_modules: list[str] = field(default_factory=list)
    unmonitored_programs: list[str] = field(default_factory=list)
    acknowledged_untraced: list[str] = field(default_factory=list)
    uncounted_clients: list[str] = field(default_factory=list)
    program_callers: dict[str, str] = field(default_factory=dict)  # program -> line that started it
    proxy_upstream: str = ""
    allow_native_untraced: bool = False
    allow_untraced: list[str] = field(default_factory=list)
    bucket_regions: dict[str, str] = field(default_factory=dict)
    budgets: dict[str, Any] = field(default_factory=dict)
    pricing_overrides: dict[str, dict[str, float]] = field(default_factory=dict)
    custom_hosts: list[str] = field(default_factory=list)

    @property
    def unseen(self) -> list[str]:
        """Everything that could have written to storage without being checked."""
        return [*self.unmonitored_native_modules, *self.unmonitored_programs]

    @property
    def incomplete(self) -> bool:
        """True when the trace is known to miss calls, so a zero in it proves nothing."""
        return bool(self.damaged or self.unseen or self.uncounted_clients)

    @property
    def write_guard_unproven(self) -> bool:
        """Write rules were enforced, but something ran outside them."""
        return self.mode == "enforce" and self._has_write_rules and bool(self.unseen)

    @property
    def audit_unproven(self) -> bool:
        """The same for a run that only looks for writes the rules would block."""
        return self.mode == "audit" and self._has_write_rules and bool(self.unseen)

    @property
    def _has_write_rules(self) -> bool:
        return self.read_only or bool(self.deny_write) or bool(self.allow_write)

    @property
    def status(self) -> str:
        if self.blocked_calls > 0:
            return "BLOCKED"
        if self.would_block_calls > 0:
            return "AUDIT_VIOLATION"
        if self.budget_violations:
            return "BUDGET_EXCEEDED"
        if self.incomplete:
            return "INCOMPLETE"
        if any(a.severity in {"CRITICAL", "HIGH"} for a in self.anti_patterns):
            return "WARNING"
        return "CLEAN"

    def to_dict(self, *, include_events: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {
            "schema_version": self.schema_version,
            "tool_version": self.tool_version,
            "generated_at": self.generated_at,
            "command": self.command,
            "duration_seconds": round(self.duration_seconds, 4),
            "child_exit_code": self.child_exit_code,
            "status": self.status,
            "mode": self.mode,
            "read_only": self.read_only,
            "deny_write": self.deny_write,
            "allow_write": self.allow_write,
            "compute_region": self.compute_region,
            "instrumented": self.instrumented,
            "damaged": self.damaged,
            "unmonitored_native_modules": list(self.unmonitored_native_modules),
            "unmonitored_programs": list(self.unmonitored_programs),
            "program_callers": dict(self.program_callers),
            "acknowledged_untraced": list(self.acknowledged_untraced),
            "uncounted_clients": list(self.uncounted_clients),
            "proxy_upstream": self.proxy_upstream,
            "policy": {
                "budgets": self.budgets,
                "pricing_overrides": self.pricing_overrides,
                "custom_hosts": self.custom_hosts,
                "bucket_regions": dict(self.bucket_regions),
                "allow_native_untraced": self.allow_native_untraced,
                "allow_untraced": list(self.allow_untraced),
            },
            "summary": {
                "total_calls": self.total_calls,
                "list_calls": self.list_calls,
                "head_calls": self.head_calls,
                "get_calls": self.get_calls,
                "get_range_calls": self.get_range_calls,
                "put_calls": self.put_calls,
                "delete_calls": self.delete_calls,
                "other_mutating_calls": self.other_mutating_calls,
                "blocked_calls": self.blocked_calls,
                "would_block_calls": self.would_block_calls,
                "bytes_read": self.bytes_read,
                "bytes_written": self.bytes_written,
                "bytes_prevented": self.bytes_prevented,
                "amplification_ratio": round(self.amplification_ratio, 4),
            },
            "cost": self.cost.to_dict(),
            "prefixes": [p.to_dict() for p in self.prefixes],
            "callers": [c.to_dict() for c in self.callers],
            "anti_patterns": [a.to_dict() for a in self.anti_patterns],
            "budget_violations": [b.to_dict() for b in self.budget_violations],
            "receipt": self.receipt.to_dict(),
        }
        if include_events:
            data["events"] = [e.to_dict() for e in self.events]
        return data

    def _repr_html_(self) -> str:
        """Rich inline HTML summary card for Jupyter Notebook / VS Code / Colab."""
        from buckettrace.reports import render_jupyter_html

        return render_jupyter_html(self)
