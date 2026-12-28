"""Offline object-storage rate cards and cost calculation for S3, GCS, and Cloudflare R2."""

from __future__ import annotations

from dataclasses import dataclass
import re

from buckettrace.models import CostBreakdown, StorageEvent
from buckettrace.uri import CANONICAL_SCHEME

_INTRA_CLOUD_EGRESS_PER_GB = 0.02
_AWS_REGION_RE = re.compile(
    r"^(?:us|eu|ap|sa|ca|me|af|il|mx|cn|eusc)-(?:gov-|iso[a-z]*-|de-)?(?:north|south|east|west|central|northeast|northwest|southeast|southwest)-\d$"
)
_GCP_REGION_RE = re.compile(
    r"^(?:us|northamerica|southamerica|europe|asia|australia|me|africa)-[a-z]+\d+$"
)


def _infer_region_cloud(region: str) -> str:
    r = (region or "").strip().lower()
    if _AWS_REGION_RE.match(r):
        return "s3"
    if _GCP_REGION_RE.match(r):
        return "gcs"
    return ""


@dataclass(frozen=True)
class ProviderRateCard:
    """Published standard-tier request and cross-cloud / internet egress pricing (USD).

    Note: ``egress_per_gb`` models cross-cloud / internet egress (S3: $0.09/GB decimal,
    GCS: $0.08/GiB). Intra-cloud cross-region transfers automatically use $0.02/GB (S3)
    or $0.02/GiB (GCS) unless ``egress_per_gb`` is explicitly overridden in ``[pricing.<provider>]``.
    """

    class_a_per_1k: float  # LIST, PUT, COPY, POST, MPU_INIT/UPLOAD/COMPLETE, GCS patch/compose
    class_b_per_1k: float  # GET, GET_RANGE, HEAD
    egress_per_gb: float  # Cross-cloud / internet egress rate (overridable)


DEFAULT_RATE_CARDS: dict[str, ProviderRateCard] = {
    "s3": ProviderRateCard(class_a_per_1k=0.005, class_b_per_1k=0.0004, egress_per_gb=0.09),
    "gcs": ProviderRateCard(class_a_per_1k=0.005, class_b_per_1k=0.0004, egress_per_gb=0.08),
    "r2": ProviderRateCard(class_a_per_1k=0.0045, class_b_per_1k=0.00036, egress_per_gb=0.0),
    "custom": ProviderRateCard(class_a_per_1k=0.005, class_b_per_1k=0.0004, egress_per_gb=0.0),
}

CLASS_A_OPS = frozenset(
    {"LIST", "PUT", "COPY", "MPU_INIT", "MPU_UPLOAD", "MPU_COMPLETE", "MUTATE_META"}
)
CLASS_B_OPS = frozenset({"GET", "GET_RANGE", "HEAD"})
FREE_OPS = frozenset({"DELETE", "MPU_ABORT"})


def resolve_rate_card(
    provider: str, overrides: dict[str, dict[str, float]] | None = None
) -> ProviderRateCard:
    """Return effective rate card for a provider, applying any config overrides."""
    base = DEFAULT_RATE_CARDS.get(provider, DEFAULT_RATE_CARDS["custom"])
    ov = (overrides or {}).get(provider)
    if not ov:
        return base
    return ProviderRateCard(
        class_a_per_1k=float(ov.get("class_a_per_1k", base.class_a_per_1k)),
        class_b_per_1k=float(ov.get("class_b_per_1k", base.class_b_per_1k)),
        egress_per_gb=float(ov.get("egress_per_gb", base.egress_per_gb)),
    )


def event_request_cost(
    event: StorageEvent, overrides: dict[str, dict[str, float]] | None = None
) -> tuple[str, float]:
    """Return ``(billing_class, api_cost_usd)`` for a single non-blocked event."""
    if event.blocked:
        return ("blocked", 0.0)
    card = resolve_rate_card(event.provider, overrides)
    if event.operation in CLASS_A_OPS:
        return ("A", card.class_a_per_1k / 1000.0)
    if event.operation in CLASS_B_OPS:
        return ("B", card.class_b_per_1k / 1000.0)
    if event.operation in FREE_OPS:
        return ("free", 0.0)
    return ("A", card.class_a_per_1k / 1000.0)


def is_cross_region(compute_region: str, event: StorageEvent) -> bool:
    if not compute_region or not event.region or event.region in {"auto", "local"}:
        return False
    return compute_region.strip().lower() != event.region.strip().lower()


def event_egress_cost(
    event: StorageEvent,
    *,
    compute_region: str = "",
    overrides: dict[str, dict[str, float]] | None = None,
) -> float:
    """Return estimated cross-region / cross-cloud egress cost (USD) for a single event."""
    if event.blocked or event.bytes_read <= 0 or not is_cross_region(compute_region, event):
        return 0.0
    card = resolve_rate_card(event.provider, overrides)
    has_override = bool((overrides or {}).get(event.provider, {}).get("egress_per_gb") is not None)
    if has_override or card.egress_per_gb == 0.0:
        rate = card.egress_per_gb
    else:
        compute_cloud = _infer_region_cloud(compute_region)
        rate = _INTRA_CLOUD_EGRESS_PER_GB if (compute_cloud and compute_cloud == event.provider) else card.egress_per_gb
    # AWS S3 bills egress per decimal GB (1e9 bytes); GCS bills per binary GiB (1024^3 bytes).
    divisor = 1_000_000_000.0 if event.provider == "s3" else float(1024**3)
    return (event.bytes_read / divisor) * rate


def event_total_cost(
    event: StorageEvent,
    *,
    compute_region: str = "",
    overrides: dict[str, dict[str, float]] | None = None,
) -> float:
    """Return combined API request + cross-region egress cost (USD) for one event."""
    _, api_usd = event_request_cost(event, overrides)
    return api_usd + event_egress_cost(event, compute_region=compute_region, overrides=overrides)


def calculate_cost_breakdown(
    events: list[StorageEvent],
    *,
    compute_region: str = "",
    runs_per_month: int = 30,
    workers: int = 1,
    overrides: dict[str, dict[str, float]] | None = None,
) -> CostBreakdown:
    """Compute per-run API + cross-region egress cost and monthly projection."""
    class_a_calls = 0
    class_b_calls = 0
    free_calls = 0
    class_a_cost = 0.0
    class_b_cost = 0.0
    egress_bytes = 0
    egress_cost = 0.0
    cross_region_buckets: set[str] = set()

    for ev in events:
        if ev.blocked:
            continue
        bclass, usd = event_request_cost(ev, overrides)
        if bclass == "A":
            class_a_calls += 1
            class_a_cost += usd
        elif bclass == "B":
            class_b_calls += 1
            class_b_cost += usd
        else:
            free_calls += 1

        ev_egress = event_egress_cost(ev, compute_region=compute_region, overrides=overrides)
        if ev.bytes_read > 0 and is_cross_region(compute_region, ev):
            egress_bytes += ev.bytes_read
            egress_cost += ev_egress
            if ev.bucket:
                scheme = CANONICAL_SCHEME.get(ev.provider, "s3")
                cross_region_buckets.add(f"{scheme}://{ev.bucket} ({ev.region})")

    # Preserve 8-decimal precision on per-run costs so single-call workloads still project
    # accurately at high monthly/worker scale without early 6-decimal zero-rounding.
    class_a_r = round(class_a_cost, 8)
    class_b_r = round(class_b_cost, 8)
    egress_r = round(egress_cost, 8)
    total_run = round(class_a_r + class_b_r + egress_r, 8)
    monthly = total_run * max(1, runs_per_month) * max(1, workers)
    return CostBreakdown(
        class_a_calls=class_a_calls,
        class_b_calls=class_b_calls,
        free_calls=free_calls,
        class_a_cost_usd=class_a_r,
        class_b_cost_usd=class_b_r,
        egress_warning_bytes=egress_bytes,
        egress_est_cost_usd=egress_r,
        total_run_cost_usd=total_run,
        runs_per_month=runs_per_month,
        workers=workers,
        projected_monthly_cost_usd=round(monthly, 4),
        cross_region_buckets=sorted(cross_region_buckets),
    )
