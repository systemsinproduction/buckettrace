"""Fail-closed write-guard policy engine, TOML config loader, and CI budget evaluator."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from buckettrace.models import BudgetViolation
from buckettrace.uri import normalize_custom_host, normalize_pattern

VALID_MODES = frozenset({"enforce", "audit"})
ALLOWED_ROOT_KEYS = frozenset(
    {"schema_version", "guard", "budgets", "projection", "pricing", "bucket_regions"}
)
ALLOWED_GUARD_KEYS = frozenset(
    {
        "mode",
        "read_only",
        "deny_write",
        "allow_write",
        "compute_region",
        "custom_hosts",
        "allow_native_untraced",
        "allow_untraced",
    }
)
ALLOWED_BUCKET_REGION_SCHEMES = frozenset({"s3", "gs", "r2", "custom"})
_REGION_VALUE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
ALLOWED_BUDGET_KEYS = frozenset(
    {
        "max_list",
        "max_head",
        "max_get",
        "max_put",
        "max_delete",
        "max_total",
        "max_amplification",
        "max_cost_usd",
        "max_bytes_read",
        "max_bytes_written",
    }
)
ALLOWED_PROJECTION_KEYS = frozenset({"runs_per_month", "workers"})
ALLOWED_PRICING_PROVIDERS = frozenset({"s3", "gcs", "r2", "custom"})
ALLOWED_PRICING_FIELDS = frozenset({"class_a_per_1k", "class_b_per_1k", "egress_per_gb"})


def _require_int(value: Any, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Config field {name!r} must be an integer, got {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"Config field {name!r} must be >= {minimum}, got {value}")
    return value


def _require_float(value: Any, name: str, *, minimum: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Config field {name!r} must be a finite number, got {type(value).__name__}")
    out = float(value)
    if not math.isfinite(out):
        raise ValueError(f"Config field {name!r} must be finite (not NaN/Inf), got {value!r}")
    if out < minimum:
        raise ValueError(f"Config field {name!r} must be >= {minimum}, got {out}")
    return out


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"Config field {name!r} must be a boolean, got {type(value).__name__}")
    return value


def _require_str(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Config field {name!r} must be a string, got {type(value).__name__}")
    return value


def _require_str_list(value: Any, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"Config field {name!r} must be a list of strings")
    return list(value)


def normalize_bucket_region_key(raw_key: str) -> str:
    """Validate and canonicalize a bucket key like ``gs://prod-lake`` or ``s3://archive/``."""
    if not isinstance(raw_key, str):
        raise ValueError(f"bucket_regions key must be a string, got {type(raw_key).__name__}")
    cleaned = raw_key.strip().rstrip("/").lower()
    if "://" not in cleaned:
        raise ValueError(
            f"Invalid bucket_regions key {raw_key!r}: expected scheme://bucket (e.g. 'gs://prod-lake')"
        )
    scheme, bucket = cleaned.split("://", 1)
    if scheme not in ALLOWED_BUCKET_REGION_SCHEMES:
        raise ValueError(
            f"Unsupported scheme {scheme!r} in bucket_regions key {raw_key!r}; "
            f"expected one of {sorted(ALLOWED_BUCKET_REGION_SCHEMES)}"
        )
    if (
        not bucket
        or "/" in bucket
        or "\\" in bucket
        or "*" in bucket
        or "?" in bucket
        or ".." in bucket
        or any(ch.isspace() or ord(ch) < 32 for ch in bucket)
    ):
        raise ValueError(
            f"Invalid bucket name in bucket_regions key {raw_key!r}: must be a single bucket without path or wildcards"
        )
    return f"{scheme}://{bucket}"


def normalize_region_value(raw_val: str, *, field_name: str = "bucket_regions") -> str:
    """Validate and normalize a cloud region string (e.g. ``europe-west1``, ``eu-west-1``)."""
    if not isinstance(raw_val, str):
        raise ValueError(f"{field_name} value must be a string, got {type(raw_val).__name__}")
    val = raw_val.strip().lower()
    if not _REGION_VALUE_RE.fullmatch(val):
        raise ValueError(f"Invalid region value {raw_val!r} in {field_name}")
    return val


def parse_bucket_region_spec(spec: str) -> tuple[str, str]:
    """Parse CLI/magic/pytest ``--bucket-region URI=REGION`` spec (fail-closed)."""
    if not isinstance(spec, str) or "=" not in spec:
        raise ValueError(
            f"Invalid --bucket-region value {spec!r}: expected 'scheme://bucket=region' (e.g. 'gs://prod-lake=europe-west1')"
        )
    raw_k, raw_v = spec.split("=", 1)
    return (
        normalize_bucket_region_key(raw_k),
        normalize_region_value(raw_v, field_name="--bucket-region"),
    )


@dataclass
class BudgetConfig:
    """Optional fail-closed thresholds evaluated at end of run."""

    max_list: int | None = None
    max_head: int | None = None
    max_get: int | None = None
    max_put: int | None = None
    max_delete: int | None = None
    max_total: int | None = None
    max_amplification: float | None = None
    max_cost_usd: float | None = None
    max_bytes_read: int | None = None
    max_bytes_written: int | None = None

    def __post_init__(self) -> None:
        for int_name in (
            "max_list",
            "max_head",
            "max_get",
            "max_put",
            "max_delete",
            "max_total",
            "max_bytes_read",
            "max_bytes_written",
        ):
            val = getattr(self, int_name)
            if val is not None:
                setattr(self, int_name, _require_int(val, f"budgets.{int_name}", minimum=0))
        for flt_name in ("max_amplification", "max_cost_usd"):
            val = getattr(self, flt_name)
            if val is not None:
                setattr(self, flt_name, _require_float(val, f"budgets.{flt_name}", minimum=0.0))

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_list": self.max_list,
            "max_head": self.max_head,
            "max_get": self.max_get,
            "max_put": self.max_put,
            "max_delete": self.max_delete,
            "max_total": self.max_total,
            "max_amplification": self.max_amplification,
            "max_cost_usd": self.max_cost_usd,
            "max_bytes_read": self.max_bytes_read,
            "max_bytes_written": self.max_bytes_written,
        }


@dataclass
class PolicyConfig:
    """Complete runtime configuration for buckettrace."""

    mode: str = "enforce"  # "enforce" | "audit"
    read_only: bool = False
    deny_write: list[str] = field(default_factory=list)
    allow_write: list[str] = field(default_factory=list)
    compute_region: str = ""
    custom_hosts: list[str] = field(default_factory=list)
    allow_native_untraced: bool = False
    # Programs and native engines the user vouches for, e.g. ["duckdb", "make"]
    allow_untraced: list[str] = field(default_factory=list)
    bucket_regions: dict[str, str] = field(default_factory=dict)
    runs_per_month: int = 30
    workers: int = 1
    budgets: BudgetConfig = field(default_factory=BudgetConfig)
    pricing_overrides: dict[str, dict[str, float]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.mode not in VALID_MODES:
            raise ValueError(f"Invalid mode {self.mode!r}; expected one of {sorted(VALID_MODES)}")
        _require_bool(self.read_only, "read_only")
        _require_str_list(self.deny_write, "deny_write")
        _require_str_list(self.allow_write, "allow_write")
        self.deny_write = [normalize_pattern(p) for p in self.deny_write]
        self.allow_write = [normalize_pattern(p) for p in self.allow_write]
        self.custom_hosts = [normalize_custom_host(h) for h in self.custom_hosts if h.strip()]
        _require_bool(self.allow_native_untraced, "allow_native_untraced")
        _require_str_list(self.allow_untraced, "allow_untraced")
        self.allow_untraced = [n.strip().lower() for n in self.allow_untraced if n.strip()]
        if not isinstance(self.bucket_regions, dict):
            raise ValueError("bucket_regions must be a mapping of 'scheme://bucket' -> 'region'")
        validated_regions: dict[str, str] = {}
        for rk, rv in (self.bucket_regions or {}).items():
            nk = normalize_bucket_region_key(rk)
            nv = normalize_region_value(rv, field_name=f"bucket_regions[{rk!r}]")
            validated_regions[nk] = nv
        self.bucket_regions = validated_regions
        _require_int(self.runs_per_month, "runs_per_month", minimum=1)
        _require_int(self.workers, "workers", minimum=1)
        # Validate any programmatically supplied pricing overrides
        validated_pricing: dict[str, dict[str, float]] = {}
        for prov, rates in (self.pricing_overrides or {}).items():
            if prov not in ALLOWED_PRICING_PROVIDERS:
                raise ValueError(f"Unknown pricing provider {prov!r}")
            if not isinstance(rates, dict):
                raise ValueError(f"Pricing overrides for {prov!r} must be a dict")
            unknown_fields = set(rates) - ALLOWED_PRICING_FIELDS
            if unknown_fields:
                raise ValueError(
                    f"Unknown pricing override field(s) for {prov!r}: {sorted(unknown_fields)}"
                )
            validated_pricing[prov] = {
                k: _require_float(v, f"pricing.{prov}.{k}", minimum=0.0)
                for k, v in rates.items()
            }
        self.pricing_overrides = validated_pricing

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "read_only": self.read_only,
            "deny_write": list(self.deny_write),
            "allow_write": list(self.allow_write),
            "compute_region": self.compute_region,
            "custom_hosts": list(self.custom_hosts),
            "allow_native_untraced": self.allow_native_untraced,
            "allow_untraced": list(self.allow_untraced),
            "bucket_regions": dict(self.bucket_regions),
            "runs_per_month": self.runs_per_month,
            "workers": self.workers,
            "budgets": self.budgets.to_dict(),
            "pricing_overrides": self.pricing_overrides,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PolicyConfig:
        budgets_raw = raw.get("budgets") or {}
        budgets = BudgetConfig(
            max_list=budgets_raw.get("max_list"),
            max_head=budgets_raw.get("max_head"),
            max_get=budgets_raw.get("max_get"),
            max_put=budgets_raw.get("max_put"),
            max_delete=budgets_raw.get("max_delete"),
            max_total=budgets_raw.get("max_total"),
            max_amplification=budgets_raw.get("max_amplification"),
            max_cost_usd=budgets_raw.get("max_cost_usd"),
            max_bytes_read=budgets_raw.get("max_bytes_read"),
            max_bytes_written=budgets_raw.get("max_bytes_written"),
        )
        return cls(
            mode=str(raw.get("mode", "enforce")),
            read_only=bool(raw.get("read_only", False)),
            deny_write=list(raw.get("deny_write") or []),
            allow_write=list(raw.get("allow_write") or []),
            compute_region=str(raw.get("compute_region", "")),
            custom_hosts=list(raw.get("custom_hosts") or []),
            allow_native_untraced=bool(raw.get("allow_native_untraced", False)),
            allow_untraced=list(raw.get("allow_untraced") or []),
            bucket_regions=dict(raw.get("bucket_regions") or {}),
            runs_per_month=int(raw.get("runs_per_month", 30)),
            workers=int(raw.get("workers", 1)),
            budgets=budgets,
            pricing_overrides=dict(raw.get("pricing_overrides") or {}),
        )


def load_policy_toml(path: Path) -> PolicyConfig:
    """Strictly load and validate a `.buckettrace.toml` config file (fail-closed)."""
    import tomllib

    with path.open("rb") as fh:
        data = tomllib.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid TOML config in {path}: root must be a table")

    unknown_root = set(data.keys()) - ALLOWED_ROOT_KEYS
    if unknown_root:
        raise ValueError(f"Unknown top-level keys in {path}: {sorted(unknown_root)}")

    if "schema_version" in data:
        sv = _require_int(data["schema_version"], "schema_version", minimum=1)
        if sv != 1:
            raise ValueError(f"Unsupported schema_version {sv} in {path}; expected 1")

    guard = data.get("guard", {})
    if not isinstance(guard, dict):
        raise ValueError("[guard] must be a TOML table")
    unknown_guard = set(guard.keys()) - ALLOWED_GUARD_KEYS
    if unknown_guard:
        raise ValueError(f"Unknown keys under [guard]: {sorted(unknown_guard)}")

    budgets_tbl = data.get("budgets", {})
    if not isinstance(budgets_tbl, dict):
        raise ValueError("[budgets] must be a TOML table")
    unknown_budgets = set(budgets_tbl.keys()) - ALLOWED_BUDGET_KEYS
    if unknown_budgets:
        raise ValueError(f"Unknown keys under [budgets]: {sorted(unknown_budgets)}")

    proj_tbl = data.get("projection", {})
    if not isinstance(proj_tbl, dict):
        raise ValueError("[projection] must be a TOML table")
    unknown_proj = set(proj_tbl.keys()) - ALLOWED_PROJECTION_KEYS
    if unknown_proj:
        raise ValueError(f"Unknown keys under [projection]: {sorted(unknown_proj)}")

    pricing_tbl = data.get("pricing", {})
    if not isinstance(pricing_tbl, dict):
        raise ValueError("[pricing] must be a TOML table")
    unknown_providers = set(pricing_tbl.keys()) - ALLOWED_PRICING_PROVIDERS
    if unknown_providers:
        raise ValueError(f"Unknown providers under [pricing]: {sorted(unknown_providers)}")
    pricing_overrides: dict[str, dict[str, float]] = {}
    for prov, rates in pricing_tbl.items():
        if not isinstance(rates, dict):
            raise ValueError(f"[pricing.{prov}] must be a TOML table")
        unknown_fields = set(rates.keys()) - ALLOWED_PRICING_FIELDS
        if unknown_fields:
            raise ValueError(f"Unknown keys under [pricing.{prov}]: {sorted(unknown_fields)}")
        pricing_overrides[prov] = {
            k: _require_float(v, f"pricing.{prov}.{k}", minimum=0.0)
            for k, v in rates.items()
        }

    bucket_regions_tbl = data.get("bucket_regions", {})
    if not isinstance(bucket_regions_tbl, dict):
        raise ValueError("[bucket_regions] must be a TOML table")
    bucket_regions: dict[str, str] = {}
    for rk, rv in bucket_regions_tbl.items():
        nk = normalize_bucket_region_key(rk)
        nv = normalize_region_value(rv, field_name=f"bucket_regions[{rk!r}]")
        bucket_regions[nk] = nv

    budgets = BudgetConfig(
        max_list=_require_int(budgets_tbl["max_list"], "budgets.max_list") if "max_list" in budgets_tbl else None,
        max_head=_require_int(budgets_tbl["max_head"], "budgets.max_head") if "max_head" in budgets_tbl else None,
        max_get=_require_int(budgets_tbl["max_get"], "budgets.max_get") if "max_get" in budgets_tbl else None,
        max_put=_require_int(budgets_tbl["max_put"], "budgets.max_put") if "max_put" in budgets_tbl else None,
        max_delete=_require_int(budgets_tbl["max_delete"], "budgets.max_delete") if "max_delete" in budgets_tbl else None,
        max_total=_require_int(budgets_tbl["max_total"], "budgets.max_total") if "max_total" in budgets_tbl else None,
        max_amplification=(
            _require_float(budgets_tbl["max_amplification"], "budgets.max_amplification")
            if "max_amplification" in budgets_tbl
            else None
        ),
        max_cost_usd=(
            _require_float(budgets_tbl["max_cost_usd"], "budgets.max_cost_usd")
            if "max_cost_usd" in budgets_tbl
            else None
        ),
        max_bytes_read=(
            _require_int(budgets_tbl["max_bytes_read"], "budgets.max_bytes_read")
            if "max_bytes_read" in budgets_tbl
            else None
        ),
        max_bytes_written=(
            _require_int(budgets_tbl["max_bytes_written"], "budgets.max_bytes_written")
            if "max_bytes_written" in budgets_tbl
            else None
        ),
    )

    return PolicyConfig(
        mode=_require_str(guard["mode"], "guard.mode") if "mode" in guard else "enforce",
        read_only=_require_bool(guard["read_only"], "guard.read_only") if "read_only" in guard else False,
        deny_write=_require_str_list(guard["deny_write"], "guard.deny_write") if "deny_write" in guard else [],
        allow_write=_require_str_list(guard["allow_write"], "guard.allow_write") if "allow_write" in guard else [],
        compute_region=(
            _require_str(guard["compute_region"], "guard.compute_region")
            if "compute_region" in guard
            else ""
        ),
        custom_hosts=(
            _require_str_list(guard["custom_hosts"], "guard.custom_hosts")
            if "custom_hosts" in guard
            else []
        ),
        allow_native_untraced=(
            _require_bool(guard["allow_native_untraced"], "guard.allow_native_untraced")
            if "allow_native_untraced" in guard
            else False
        ),
        allow_untraced=(
            _require_str_list(guard["allow_untraced"], "guard.allow_untraced")
            if "allow_untraced" in guard
            else []
        ),
        bucket_regions=bucket_regions,
        runs_per_month=(
            _require_int(proj_tbl["runs_per_month"], "projection.runs_per_month", minimum=1)
            if "runs_per_month" in proj_tbl
            else 30
        ),
        workers=(
            _require_int(proj_tbl["workers"], "projection.workers", minimum=1)
            if "workers" in proj_tbl
            else 1
        ),
        budgets=budgets,
        pricing_overrides=pricing_overrides,
    )


def _split_uri_parts(value: str) -> tuple[str, str, str | None]:
    """Split ``scheme://bucket[/key]`` into ``(scheme, bucket, key_or_None)``; the key keeps its case."""
    if "://" not in value:
        return ("", "", None)
    scheme, rest = value.split("://", 1)
    if "/" in rest:
        bucket, key = rest.split("/", 1)
        return (scheme.lower(), bucket.lower(), key)
    return (scheme.lower(), rest.lower(), None)


def _glob_to_regex(pat: str, *, allow_slash: bool, ignore_case: bool = False) -> re.Pattern[str]:
    """Compile a simple glob pattern where ``*`` never crosses ``/`` when ``allow_slash=False``."""
    star = ".*" if allow_slash else "[^/]*"
    qmark = "." if allow_slash else "[^/]"
    parts: list[str] = []
    for ch in pat:
        if ch == "*":
            parts.append(star)
        elif ch == "?":
            parts.append(qmark)
        else:
            parts.append(re.escape(ch))
    # DOTALL: an object key may contain a line break, and `*` has to match that too
    return re.compile("".join(parts), re.DOTALL | (re.IGNORECASE if ignore_case else 0))


def _bucket_matches(bucket: str, bucket_pat: str) -> bool:
    return bool(_glob_to_regex(bucket_pat, allow_slash=False).fullmatch(bucket))


def _pattern_matches(uri: str, pattern: str, *, ignore_case: bool = False) -> bool:
    """Match a canonical URI against a normalized glob pattern without crossing the bucket boundary.

    Object keys are case-sensitive in S3, GCS, and R2. Deny rules ignore case anyway and allow rules
    respect it, so a rule written in the wrong case blocks too much instead of too little.
    """
    u_scheme, u_bucket, u_key = _split_uri_parts(uri)
    p_scheme, p_bucket, p_key = _split_uri_parts(pattern)
    if not u_scheme or u_scheme != p_scheme:
        return False
    if not u_bucket or not _bucket_matches(u_bucket, p_bucket):
        return False
    # Bucket-only pattern (e.g. "gs://prod-*") matches bucket root and all keys inside it
    if p_key is None or p_key == "":
        return True
    eff_key = u_key or ""
    if _glob_to_regex(p_key, allow_slash=True, ignore_case=ignore_case).fullmatch(eff_key):
        return True
    if p_key.endswith("/"):
        folder = _glob_to_regex(f"{p_key}*", allow_slash=True, ignore_case=ignore_case)
        return bool(folder.fullmatch(eff_key))
    return False


def _pattern_applies_to_bucket(uri: str, pattern: str) -> bool:
    """Return True if ``pattern`` targets the same scheme & bucket (for key_unknown fail-closed checks)."""
    u_scheme, u_bucket, _ = _split_uri_parts(uri)
    p_scheme, p_bucket, _ = _split_uri_parts(pattern)
    if not u_scheme or u_scheme != p_scheme:
        return False
    if not u_bucket:
        return True  # Unknown bucket (e.g. unreadable batch request) -> fail closed!
    return _bucket_matches(u_bucket, p_bucket)


def _split_tree(uri: str, pattern: str) -> tuple[str, str] | None:
    """``(folder, key pattern)`` when both name the same bucket, else ``None``."""
    if not _pattern_applies_to_bucket(uri, pattern):
        return None
    _, _, key = _split_uri_parts(uri)
    _, _, p_key = _split_uri_parts(pattern)
    folder = f"{key.rstrip('/')}/" if key else ""
    return (folder, p_key or "*")


def _pattern_touches_tree(uri: str, pattern: str) -> bool:
    """True if any key under the folder ``uri`` could match ``pattern`` (used for deny rules)."""
    parts = _split_tree(uri, pattern)
    if parts is None:
        return False
    folder, p_key = parts[0].lower(), parts[1].lower()
    fixed = re.split(r"[*?]", p_key, maxsplit=1)[0]
    return fixed.startswith(folder) or folder.startswith(fixed)


def _pattern_covers_tree(uri: str, pattern: str) -> bool:
    """True if every key under the folder ``uri`` matches ``pattern`` (used for allow rules)."""
    parts = _split_tree(uri, pattern)
    if parts is None or not _split_uri_parts(uri)[1]:
        return False
    folder, p_key = parts
    if p_key.endswith("/"):
        p_key += "*"
    if not p_key.endswith("*"):
        return False
    if p_key == "*":
        return True
    # The part before the last star has to match the folder itself or a folder above it
    head = _glob_to_regex(p_key[:-1], allow_slash=True)
    return any(head.fullmatch(folder[:end]) for end in range(len(folder) + 1))


@dataclass(frozen=True)
class WriteDecision:
    """Result of evaluating a mutating storage call against policy."""

    allowed: bool
    matched_rule: str = ""


class PolicyEngine:
    """Fail-closed write evaluator.

    Precedence:
    1. ``read_only=True`` -> DENY all mutating operations.
    2. Explicit ``deny_write`` match on ANY target URI (or bucket when ``key_unknown=True``) -> DENY.
    3. Non-empty ``allow_write`` -> ALLOW only if EVERY target URI matches at least one allow pattern
       (and fail closed when ``key_unknown=True`` unless an allow rule covers the entire bucket).
    4. Deny rules exist and the real bucket is hidden behind an access point -> DENY, unless an
       ``allow_write`` rule names that access point.
    5. Otherwise -> ALLOW.
    """

    def __init__(self, config: PolicyConfig) -> None:
        self.config = config

    def evaluate_write(
        self,
        canonical_uri: str,
        is_mutating: bool,
        *,
        target_uris: tuple[str, ...] = (),
        key_unknown: bool = False,
        deny_only_uris: tuple[str, ...] = (),
        bucket_hidden: bool = False,
        whole_tree: bool = False,
    ) -> WriteDecision:
        """``deny_only_uris`` are other names of the same objects, checked against deny rules only."""
        if not is_mutating:
            return WriteDecision(allowed=True)
        if self.config.read_only:
            return WriteDecision(allowed=False, matched_rule="--read-only")

        uris = target_uris if target_uris else (canonical_uri,)

        # 1. Deny always wins over allow
        for uri in (*uris, *deny_only_uris):
            for pat in self.config.deny_write:
                if _pattern_matches(uri, pat, ignore_case=True):
                    return WriteDecision(allowed=False, matched_rule=f"--deny-write {pat}")
                if whole_tree and _pattern_touches_tree(uri, pat):
                    return WriteDecision(
                        allowed=False, matched_rule=f"--deny-write {pat} (reaches the whole folder or bucket)"
                    )
                if key_unknown and _pattern_applies_to_bucket(uri, pat):
                    return WriteDecision(
                        allowed=False,
                        matched_rule=f"--deny-write {pat} (unresolvable object key)",
                    )

        # 2. Strict allowlist: EVERY target URI must match an allow rule
        if self.config.allow_write:
            matched: list[list[str]] = []  # For each URI the rules that allow it
            for uri in uris:
                rules: list[str] = []
                for pat in self.config.allow_write:
                    if key_unknown:
                        # Only bucket-wide allow (e.g. gs://scratch/* or gs://scratch) permits unknown keys
                        _, _, p_key = _split_uri_parts(pat)
                        if p_key in {None, "", "*"} and _pattern_applies_to_bucket(uri, pat):
                            u_scheme, u_bucket, _ = _split_uri_parts(uri)
                            if u_bucket:
                                rules.append(pat)
                    elif whole_tree:
                        if _pattern_covers_tree(uri, pat):
                            rules.append(pat)
                    elif _pattern_matches(uri, pat):
                        rules.append(pat)
                if not rules:
                    allowed_list = ", ".join(self.config.allow_write)
                    suffix = " (unresolvable object key)" if key_unknown else ""
                    return WriteDecision(
                        allowed=False,
                        matched_rule=f"outside --allow-write ({allowed_list}){suffix}",
                    )
                matched.append(rules)
            # `s3://*` says nothing about the bucket behind an access point. A rule with its name does.
            names_it = all(any(not set("*?") & set(_split_uri_parts(r)[1] or "") for r in rules) for rules in matched)
            if names_it or not (self.config.deny_write and bucket_hidden):
                return WriteDecision(allowed=True, matched_rule=f"--allow-write {matched[0][0]}")

        # 3. An access point does not reveal its bucket, so deny rules cannot be checked against it
        if self.config.deny_write and bucket_hidden:
            _, bucket, _ = _split_uri_parts(uris[0])
            return WriteDecision(
                allowed=False,
                matched_rule=(
                    f"--deny-write rules cannot be checked for access point {bucket}; "
                    "name it in --allow-write to permit it"
                ),
            )

        return WriteDecision(allowed=True)


def evaluate_budgets(
    *,
    budgets: BudgetConfig,
    list_calls: int,
    head_calls: int,
    get_calls: int,
    put_calls: int,
    delete_calls: int,
    total_calls: int,
    amplification_ratio: float,
    total_cost_usd: float,
    bytes_read: int,
    bytes_written: int,
) -> list[BudgetViolation]:
    """Check trace totals against configured CI budget thresholds."""
    violations: list[BudgetViolation] = []
    if budgets.max_list is not None and list_calls > budgets.max_list:
        violations.append(
            BudgetViolation(
                metric="max_list",
                actual=float(list_calls),
                limit=float(budgets.max_list),
                message=f"LIST calls ({list_calls:,}) exceeded max_list ({budgets.max_list:,})",
            )
        )
    if budgets.max_head is not None and head_calls > budgets.max_head:
        violations.append(
            BudgetViolation(
                metric="max_head",
                actual=float(head_calls),
                limit=float(budgets.max_head),
                message=f"HEAD calls ({head_calls:,}) exceeded max_head ({budgets.max_head:,})",
            )
        )
    if budgets.max_get is not None and get_calls > budgets.max_get:
        violations.append(
            BudgetViolation(
                metric="max_get",
                actual=float(get_calls),
                limit=float(budgets.max_get),
                message=f"GET calls ({get_calls:,}) exceeded max_get ({budgets.max_get:,})",
            )
        )
    if budgets.max_put is not None and put_calls > budgets.max_put:
        violations.append(
            BudgetViolation(
                metric="max_put",
                actual=float(put_calls),
                limit=float(budgets.max_put),
                message=f"Write/PUT calls ({put_calls:,}) exceeded max_put ({budgets.max_put:,})",
            )
        )
    if budgets.max_delete is not None and delete_calls > budgets.max_delete:
        violations.append(
            BudgetViolation(
                metric="max_delete",
                actual=float(delete_calls),
                limit=float(budgets.max_delete),
                message=f"DELETE calls ({delete_calls:,}) exceeded max_delete ({budgets.max_delete:,})",
            )
        )
    if budgets.max_total is not None and total_calls > budgets.max_total:
        violations.append(
            BudgetViolation(
                metric="max_total",
                actual=float(total_calls),
                limit=float(budgets.max_total),
                message=f"Total calls ({total_calls:,}) exceeded max_total ({budgets.max_total:,})",
            )
        )
    if budgets.max_amplification is not None and amplification_ratio > budgets.max_amplification:
        violations.append(
            BudgetViolation(
                metric="max_amplification",
                actual=round(amplification_ratio, 2),
                limit=float(budgets.max_amplification),
                message=(
                    f"Amplification ratio ({amplification_ratio:.1f}x) exceeded "
                    f"max_amplification ({budgets.max_amplification}x)"
                ),
            )
        )
    if budgets.max_cost_usd is not None and total_cost_usd > budgets.max_cost_usd:
        violations.append(
            BudgetViolation(
                metric="max_cost_usd",
                actual=round(total_cost_usd, 6),
                limit=float(budgets.max_cost_usd),
                message=(
                    f"Estimated run cost (${total_cost_usd:.4f}) exceeded "
                    f"max_cost_usd (${budgets.max_cost_usd:.4f})"
                ),
            )
        )
    if budgets.max_bytes_read is not None and bytes_read > budgets.max_bytes_read:
        violations.append(
            BudgetViolation(
                metric="max_bytes_read",
                actual=float(bytes_read),
                limit=float(budgets.max_bytes_read),
                message=f"Bytes read ({bytes_read:,}) exceeded max_bytes_read ({budgets.max_bytes_read:,})",
            )
        )
    if budgets.max_bytes_written is not None and bytes_written > budgets.max_bytes_written:
        violations.append(
            BudgetViolation(
                metric="max_bytes_written",
                actual=float(bytes_written),
                limit=float(budgets.max_bytes_written),
                message=(
                    f"Bytes written ({bytes_written:,}) exceeded "
                    f"max_bytes_written ({budgets.max_bytes_written:,})"
                ),
            )
        )
    return violations
