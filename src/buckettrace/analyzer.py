"""Trace aggregation, 6-pattern anti-pattern detection, Zero-Write receipts, and baseline diffing."""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

from buckettrace.models import (
    AntiPattern,
    BudgetViolation,
    CallerStats,
    PrefixStats,
    StorageEvent,
    TraceReport,
    ZeroWriteReceipt,
    utc_now_iso,
)
from buckettrace.policy import PolicyConfig, evaluate_budgets
from buckettrace.processes import is_python_gap
from buckettrace.pricing import calculate_cost_breakdown, event_total_cost, is_cross_region
from buckettrace.uri import CANONICAL_SCHEME

SMALL_FILE_BYTES = 1 * 1024 * 1024  # 1 MiB
RECEIPT_SCHEMA_VERSION = 2
DATA_TRANSFER_OPS = frozenset({"GET", "GET_RANGE", "PUT", "COPY", "MPU_UPLOAD"})
WRITE_COUNT_OPS = frozenset({"PUT", "COPY", "MPU_UPLOAD", "MPU_COMPLETE", "MUTATE_META"})


def _write_succeeded(ev: StorageEvent) -> bool:
    if ev.blocked or ev.error:
        return False
    if ev.status_code is not None and ev.status_code >= 400:
        return False
    return True


@dataclass(frozen=True)
class Coverage:
    """What a trace could not see, after taking the user's ``--allow-untraced`` names into account."""

    native: tuple[str, ...] = ()
    programs: tuple[str, ...] = ()
    acknowledged: tuple[str, ...] = ()
    uncounted: tuple[str, ...] = ()
    proxy_upstream: str = ""


def _clean_names(names: Iterable[str] | None) -> list[str]:
    return sorted({str(n).strip() for n in (names or ()) if str(n).strip()})


def assess_coverage(
    policy: PolicyConfig,
    *,
    native: Iterable[str] | None = None,
    programs: Iterable[str] | None = None,
    uncounted: Iterable[str] | None = None,
    proxy_upstream: str = "",
) -> Coverage:
    """Split what stayed unseen into open questions and names the user vouched for."""
    if proxy_upstream:
        # Native clients and programs were pointed at the proxy, which checks and counts them.
        # A client known to have gone elsewhere is still reported as uncounted.
        # So is Python without hooks: nothing says that it uses the proxy.
        programs = [n for n in (programs or ()) if is_python_gap(n)]
        native = ()
    vouched = set(policy.allow_untraced)
    acknowledged: list[str] = []
    open_native: list[str] = []
    open_programs: list[str] = []
    for name in _clean_names(native):
        # A library whose hooks failed is no native engine: what it does was meant to be checked
        native_engine = "(version not supported:" not in name
        accepted = (policy.allow_native_untraced and native_engine) or name.lower() in vouched
        (acknowledged if accepted else open_native).append(name)
    for name in _clean_names(programs):
        (acknowledged if name.lower() in vouched else open_programs).append(name)
    return Coverage(
        native=tuple(open_native),
        programs=tuple(open_programs),
        acknowledged=tuple(sorted(acknowledged)),
        uncounted=tuple(_clean_names(uncounted)),
        proxy_upstream=proxy_upstream,
    )


def build_zero_write_receipt(
    *,
    command: list[str],
    policy: PolicyConfig,
    events: list[StorageEvent],
    generated_at: str,
    instrumented: bool = True,
    coverage: Coverage | None = None,
) -> ZeroWriteReceipt:
    """Create a deterministic SHA-256 integrity receipt (checksum) of zero protected writes."""
    cov = coverage or Coverage()
    mutating_allowed = 0
    mutating_blocked = 0
    mutating_would_block = 0
    bytes_written_allowed = 0
    bytes_prevented = 0
    protected_succeeded = 0

    for ev in events:
        if not ev.is_mutating:
            continue
        if ev.blocked:
            mutating_blocked += 1
            bytes_prevented += ev.bytes_prevented
        elif ev.would_block:
            mutating_would_block += 1
            protected_succeeded += 1
            if _write_succeeded(ev):
                bytes_written_allowed += ev.bytes_written
        else:
            mutating_allowed += 1
            if _write_succeeded(ev):
                bytes_written_allowed += ev.bytes_written

    has_guard = policy.read_only or bool(policy.deny_write) or bool(policy.allow_write)
    verified = (
        policy.mode == "enforce"
        and has_guard
        and bool(instrumented)
        and not cov.native
        and not cov.programs
        and protected_succeeded == 0
        and mutating_would_block == 0
    )

    payload = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "generated_at": generated_at,
        "command": list(command),
        "mode": policy.mode,
        "read_only": policy.read_only,
        "deny_write": list(policy.deny_write),
        "allow_write": list(policy.allow_write),
        "instrumented": bool(instrumented),
        "unmonitored_native_modules": list(cov.native),
        "unmonitored_programs": list(cov.programs),
        "acknowledged_untraced": list(cov.acknowledged),
        "uncounted_clients": list(cov.uncounted),
        "proxy_upstream": cov.proxy_upstream,
        "total_calls": len(events),
        "mutating_calls_allowed": mutating_allowed,
        "mutating_calls_blocked": mutating_blocked,
        "mutating_calls_would_block": mutating_would_block,
        "bytes_written_allowed": bytes_written_allowed,
        "bytes_prevented": bytes_prevented,
        "protected_write_calls_succeeded": protected_succeeded,
        "verified_zero_protected_writes": verified,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return ZeroWriteReceipt(sha256=digest, **payload)


def detect_anti_patterns(
    events: list[StorageEvent],
    prefixes: list[PrefixStats],
    callers: list[CallerStats],
    *,
    compute_region: str = "",
) -> list[AntiPattern]:
    """Detect 6 classic cloud object-storage cost/reliability anti-patterns plus cross-region egress."""
    patterns: list[AntiPattern] = []
    executed = [e for e in events if not e.blocked]

    # Pre-count data transfer ops per prefix (including MPU_UPLOAD & COPY)
    data_ops_by_prefix: Counter[str] = Counter(
        e.prefix for e in executed if e.operation in DATA_TRANSFER_OPS
    )

    # 1. Request Amplification Storm: high (LIST + HEAD) per data transfer op
    for pref in prefixes:
        meta_calls = pref.list_calls + pref.head_calls
        data_calls = data_ops_by_prefix[pref.prefix]
        # Avoid duplicate noise on pure-HEAD existence loops with 0 data reads (covered by N_PLUS_ONE_HEAD)
        if data_calls == 0 and pref.list_calls == 0 and pref.head_calls >= 25:
            continue
        if meta_calls >= 50:
            ratio = meta_calls / max(1, data_calls)
            if ratio >= 10.0:
                sev = "CRITICAL" if ratio >= 100.0 else "HIGH"
                top_caller = _top_caller_for_prefix(executed, pref.prefix, {"LIST", "HEAD"})
                title = (
                    f"Metadata request amplification ({meta_calls:,} meta / 0 data ops)"
                    if data_calls == 0
                    else f"Metadata request amplification ({ratio:,.1f}x)"
                )
                patterns.append(
                    AntiPattern(
                        code="REQUEST_AMPLIFICATION",
                        severity=sev,
                        title=title,
                        detail=(
                            f"{meta_calls:,} metadata calls ({pref.list_calls:,} LIST + {pref.head_calls:,} HEAD) "
                            f"for {data_calls:,} data transfer call(s) on {pref.prefix}."
                        ),
                        fix_hint=(
                            "Pass explicit file paths or a Parquet _metadata manifest instead of broad directory globs; "
                            "enable s3fs/gcsfs directory listing cache."
                        ),
                        target=pref.prefix,
                        caller=top_caller,
                        metric_value=round(ratio, 2),
                    )
                )

    # 2. N+1 HEAD Existence-Check Loop
    head_by_caller: dict[str, list[StorageEvent]] = defaultdict(list)
    for ev in executed:
        if ev.operation == "HEAD":
            head_by_caller[ev.caller].append(ev)
    for caller, evs in head_by_caller.items():
        if len(evs) >= 25:
            unique_keys = len({e.uri for e in evs})
            top_pref = Counter(e.prefix for e in evs).most_common(1)[0][0]
            patterns.append(
                AntiPattern(
                    code="N_PLUS_ONE_HEAD",
                    severity="HIGH" if len(evs) >= 100 else "MEDIUM",
                    title=f"N+1 HEAD existence-check loop ({len(evs):,} HEAD calls)",
                    detail=(
                        f"Call site {caller} issued {len(evs):,} individual HEAD requests across "
                        f"{unique_keys:,} keys under {top_pref}."
                    ),
                    fix_hint=(
                        "Replace per-key exists()/head_object() checks in a loop with a single paginated "
                        "ListObjectsV2 / list_blobs(prefix=...) call and lookup in a Python set."
                    ),
                    target=top_pref,
                    caller=caller,
                    metric_value=float(len(evs)),
                )
            )

    # 3. Duplicate Reads of the Exact Same Object (keyed by URI + version/generation)
    reads_by_uri_ver: dict[tuple[str, str], list[StorageEvent]] = defaultdict(list)
    for ev in executed:
        if ev.operation == "GET":
            reads_by_uri_ver[(ev.uri, ev.version_id)].append(ev)
    for (uri, ver_id), evs in reads_by_uri_ver.items():
        if len(evs) >= 3:
            redundant_bytes = sum(e.bytes_read for e in evs[1:])
            top_caller = Counter(e.caller for e in evs).most_common(1)[0][0]
            label_uri = f"{uri} (version={ver_id})" if ver_id else uri
            patterns.append(
                AntiPattern(
                    code="DUPLICATE_OBJECT_READ",
                    severity="HIGH" if len(evs) >= 10 or redundant_bytes >= 50 * 1024 * 1024 else "MEDIUM",
                    title=f"Same object downloaded {len(evs)} times",
                    detail=(
                        f"{label_uri} was fetched {len(evs)} times in one run "
                        f"({redundant_bytes / (1024 * 1024):.1f} MiB redundant download)."
                    ),
                    fix_hint="Download once to local temp storage or cache the parsed object/DataFrame in memory.",
                    target=uri,
                    caller=top_caller,
                    metric_value=float(len(evs)),
                )
            )

    # 4. Small-File Write Explosion (successful PUTs with known non-zero size < 1 MiB)
    puts_by_prefix: dict[str, list[StorageEvent]] = defaultdict(list)
    for ev in executed:
        if ev.operation == "PUT" and _write_succeeded(ev):
            puts_by_prefix[ev.prefix].append(ev)
    for pref_uri, evs in puts_by_prefix.items():
        small = [e for e in evs if 0 < e.bytes_written < SMALL_FILE_BYTES]
        if len(small) >= 50:
            avg_kb = (sum(e.bytes_written for e in small) / max(1, len(small))) / 1024.0
            top_caller = Counter(e.caller for e in small).most_common(1)[0][0]
            patterns.append(
                AntiPattern(
                    code="SMALL_FILE_EXPLOSION",
                    severity="HIGH" if len(small) >= 200 else "MEDIUM",
                    title=f"Small-file write explosion ({len(small):,} tiny PUTs)",
                    detail=(
                        f"Wrote {len(small):,} files under 1 MiB (avg {avg_kb:.1f} KiB) to {pref_uri}. "
                        "Tiny files inflate Class A write bills and create metadata storms for every downstream reader."
                    ),
                    fix_hint="Coalesce/repartition output into 64-256 MiB Parquet chunks before writing.",
                    target=pref_uri,
                    caller=top_caller,
                    metric_value=float(len(small)),
                )
            )

    # 5. Deep Unbounded LIST Pagination
    list_by_prefix: dict[str, list[StorageEvent]] = defaultdict(list)
    for ev in executed:
        if ev.operation == "LIST":
            list_by_prefix[ev.prefix].append(ev)
    for pref_uri, evs in list_by_prefix.items():
        if len(evs) >= 10:
            top_caller = Counter(e.caller for e in evs).most_common(1)[0][0]
            patterns.append(
                AntiPattern(
                    code="DEEP_LIST_SCAN",
                    severity="HIGH" if len(evs) >= 50 else "MEDIUM",
                    title=f"Repeated/paginated LIST scan ({len(evs):,} LIST calls)",
                    detail=(
                        f"{len(evs):,} LIST calls issued against {pref_uri}. Each page of 1,000 keys incurs a Class A charge."
                    ),
                    fix_hint="Narrow the prefix to a date/partition path (e.g. dt=YYYY-MM-DD/) or use S3/GCS inventory manifests.",
                    target=pref_uri,
                    caller=top_caller,
                    metric_value=float(len(evs)),
                )
            )

    # 6. Orphaned Multipart Upload Leak (multiset matching; never closes unrelated named uploads)
    named_mpu_started: dict[tuple[str, str], list[StorageEvent]] = defaultdict(list)
    unnamed_mpu_started: dict[str, list[StorageEvent]] = defaultdict(list)
    for ev in executed:
        if ev.operation == "MPU_INIT" and _write_succeeded(ev):
            if ev.upload_id:
                named_mpu_started[(ev.uri, ev.upload_id)].append(ev)
            else:
                unnamed_mpu_started[ev.uri].append(ev)
        elif ev.operation in {"MPU_COMPLETE", "MPU_ABORT"} and _write_succeeded(ev):
            if ev.upload_id:
                if named_mpu_started[(ev.uri, ev.upload_id)]:
                    named_mpu_started[(ev.uri, ev.upload_id)].pop(0)
                elif unnamed_mpu_started[ev.uri]:
                    # Match one HTTP MPU_INIT whose response XML <UploadId> was not extracted
                    unnamed_mpu_started[ev.uri].pop(0)
            else:
                # Empty upload_id closes ONLY one unnamed init — never closes unrelated named uploads!
                if unnamed_mpu_started[ev.uri]:
                    unnamed_mpu_started[ev.uri].pop(0)
    orphans = [ev for lst in named_mpu_started.values() for ev in lst] + [
        ev for lst in unnamed_mpu_started.values() for ev in lst
    ]
    if orphans:
        sample = orphans[0]
        patterns.append(
            AntiPattern(
                code="ORPHANED_MULTIPART_UPLOAD",
                severity="HIGH",
                title=f"Orphaned multipart upload detected ({len(orphans)} unclosed)",
                detail=(
                    f"{len(orphans)} multipart upload(s) started (e.g. {sample.uri}) without a matching "
                    "CompleteMultipartUpload or AbortMultipartUpload. Unclosed parts silently accrue storage charges forever."
                ),
                fix_hint="Wrap multipart uploads in try/except calling abort_multipart_upload() AND set a 7-day bucket lifecycle rule.",
                target=sample.uri,
                caller=sample.caller,
                metric_value=float(len(orphans)),
            )
        )

    # 7. Cross-Region Egress Warning
    if compute_region:
        cross_bytes: dict[str, int] = defaultdict(int)
        cross_callers: dict[str, Counter[str]] = defaultdict(Counter)
        for ev in executed:
            if ev.bytes_read > 0 and is_cross_region(compute_region, ev):
                scheme = CANONICAL_SCHEME.get(ev.provider, "s3")
                tgt = f"{scheme}://{ev.bucket} ({ev.region})"
                cross_bytes[tgt] += ev.bytes_read
                cross_callers[tgt][ev.caller] += 1
        for target, nbytes in sorted(cross_bytes.items()):
            top_cross_caller = (
                cross_callers[target].most_common(1)[0][0] if cross_callers[target] else ""
            )
            patterns.append(
                AntiPattern(
                    code="CROSS_REGION_EGRESS",
                    severity="MEDIUM" if nbytes < 100 * 1024 * 1024 else "HIGH",
                    title=f"Cross-region read from {target}",
                    detail=(
                        f"Compute region is {compute_region}, but {nbytes / (1024 * 1024):.1f} MiB was read from {target}. "
                        "Cross-region reads incur per-GB network transfer fees."
                    ),
                    fix_hint="Co-locate compute in the bucket's region or replicate read-heavy reference datasets locally.",
                    target=target,
                    caller=top_cross_caller,
                    metric_value=round(nbytes / (1024 * 1024), 2),
                )
            )

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    patterns.sort(key=lambda p: (sev_rank.get(p.severity, 9), -p.metric_value, p.code))
    return patterns


def _top_caller_for_prefix(
    events: list[StorageEvent], prefix: str, ops: set[str]
) -> str:
    counts = Counter(e.caller for e in events if e.prefix == prefix and e.operation in ops)
    if not counts:
        return ""
    return counts.most_common(1)[0][0]


def analyze_events(
    events: list[StorageEvent],
    *,
    policy: PolicyConfig,
    command: list[str],
    duration_seconds: float,
    child_exit_code: int,
    tool_version: str,
    generated_at: str | None = None,
    instrumented: bool = True,
    damaged: bool = False,
    unmonitored_native_modules: Sequence[str] | None = None,
    unmonitored_programs: Mapping[str, str] | None = None,
    uncounted_clients: Iterable[str] | None = None,
    proxy_upstream: str = "",
) -> TraceReport:
    """Aggregate raw events into a full TraceReport with costs, anti-patterns, receipt, and budgets.

    ``unmonitored_programs`` maps each program that ran outside the hooks to the line that started it.
    """
    ts = generated_at or utc_now_iso()

    # Backfill missing/local bucket regions from observed x-amz-bucket-region headers or [bucket_regions] config
    observed_regions: dict[tuple[str, str], str] = {}
    for ev in events:
        reg_l = (ev.region or "").strip().lower()
        if ev.bucket and reg_l and reg_l != "local":
            observed_regions.setdefault((ev.provider, ev.bucket.lower()), reg_l)

    if observed_regions or policy.bucket_regions:
        resolved_events: list[StorageEvent] = []
        for ev in events:
            cur_reg = (ev.region or "").strip().lower()
            if (cur_reg and cur_reg != "local") or not ev.bucket:
                resolved_events.append(ev)
                continue
            bkt_l = ev.bucket.lower()
            scheme = CANONICAL_SCHEME.get(ev.provider, "s3")
            found_region = (
                observed_regions.get((ev.provider, bkt_l))
                or (
                    policy.bucket_regions.get(f"custom://{bkt_l}")
                    if ev.provider == "custom"
                    else None
                )
                or policy.bucket_regions.get(f"{scheme}://{bkt_l}")
                or ""
            )
            resolved_events.append(replace(ev, region=found_region) if found_region else ev)
        events = resolved_events

    program_callers = {k: v for k, v in (unmonitored_programs or {}).items() if k.strip()}
    coverage = assess_coverage(
        policy,
        native=unmonitored_native_modules,
        programs=program_callers,
        uncounted=uncounted_clients,
        proxy_upstream=proxy_upstream,
    )

    list_calls = head_calls = get_calls = get_range_calls = 0
    put_calls = delete_calls = other_mutating_calls = 0
    write_budget_calls = 0
    data_transfer_total = 0
    blocked_calls = would_block_calls = 0
    bytes_read = bytes_written = bytes_prevented = 0

    prefix_buckets: dict[str, dict[str, Any]] = {}
    caller_buckets: dict[str, dict[str, Any]] = {}

    for ev in events:
        ev_cost = event_total_cost(
            ev,
            compute_region=policy.compute_region,
            overrides=policy.pricing_overrides,
        )
        ev_bytes_written = ev.bytes_written if _write_succeeded(ev) else 0

        if ev.blocked:
            blocked_calls += 1
            bytes_prevented += ev.bytes_prevented
        else:
            if ev.would_block:
                would_block_calls += 1
            bytes_read += ev.bytes_read
            bytes_written += ev_bytes_written
            if ev.operation in DATA_TRANSFER_OPS:
                data_transfer_total += 1
            if ev.operation in WRITE_COUNT_OPS:
                write_budget_calls += 1

            if ev.operation == "LIST":
                list_calls += 1
            elif ev.operation == "HEAD":
                head_calls += 1
            elif ev.operation == "GET":
                get_calls += 1
            elif ev.operation == "GET_RANGE":
                get_range_calls += 1
            elif ev.operation == "PUT":
                put_calls += 1
            elif ev.operation == "DELETE":
                delete_calls += 1
            elif ev.is_mutating:
                other_mutating_calls += 1

        p = prefix_buckets.setdefault(
            ev.prefix,
            {
                "prefix": ev.prefix,
                "provider": ev.provider,
                "bucket": ev.bucket,
                "list_calls": 0,
                "head_calls": 0,
                "get_calls": 0,
                "get_range_calls": 0,
                "put_calls": 0,
                "delete_calls": 0,
                "other_mutating_calls": 0,
                "blocked_calls": 0,
                "would_block_calls": 0,
                "bytes_read": 0,
                "bytes_written": 0,
                "bytes_prevented": 0,
                "est_cost_usd": 0.0,
            },
        )
        if ev.blocked:
            p["blocked_calls"] += 1
            p["bytes_prevented"] += ev.bytes_prevented
        else:
            if ev.would_block:
                p["would_block_calls"] += 1
            p["bytes_read"] += ev.bytes_read
            p["bytes_written"] += ev_bytes_written
            p["est_cost_usd"] += ev_cost
            if ev.operation == "LIST":
                p["list_calls"] += 1
            elif ev.operation == "HEAD":
                p["head_calls"] += 1
            elif ev.operation == "GET":
                p["get_calls"] += 1
            elif ev.operation == "GET_RANGE":
                p["get_range_calls"] += 1
            elif ev.operation == "PUT":
                p["put_calls"] += 1
            elif ev.operation == "DELETE":
                p["delete_calls"] += 1
            elif ev.is_mutating:
                p["other_mutating_calls"] += 1

        ckey = ev.caller
        c = caller_buckets.setdefault(
            ckey,
            {
                "caller": ckey,
                "caller_file": ev.caller_file,
                "caller_line": ev.caller_line,
                "caller_func": ev.caller_func,
                "total_calls": 0,
                "list_calls": 0,
                "head_calls": 0,
                "get_calls": 0,
                "mutating_calls": 0,
                "blocked_calls": 0,
                "bytes_read": 0,
                "bytes_written": 0,
                "est_cost_usd": 0.0,
                "prefix_counts": Counter(),
            },
        )
        c["total_calls"] += 1
        c["prefix_counts"][ev.prefix] += 1
        if ev.blocked:
            c["blocked_calls"] += 1
        else:
            c["bytes_read"] += ev.bytes_read
            c["bytes_written"] += ev_bytes_written
            c["est_cost_usd"] += ev_cost
            if ev.operation == "LIST":
                c["list_calls"] += 1
            elif ev.operation == "HEAD":
                c["head_calls"] += 1
            elif ev.operation in {"GET", "GET_RANGE"}:
                c["get_calls"] += 1
            elif ev.is_mutating:
                c["mutating_calls"] += 1

    prefixes = [
        PrefixStats(**{**row, "est_cost_usd": round(row["est_cost_usd"], 8)})
        for row in prefix_buckets.values()
    ]
    prefixes.sort(key=lambda x: (-x.blocked_calls, -x.total_calls, x.prefix))

    callers: list[CallerStats] = []
    for row in caller_buckets.values():
        top_pref = row["prefix_counts"].most_common(1)[0][0] if row["prefix_counts"] else ""
        callers.append(
            CallerStats(
                caller=row["caller"],
                caller_file=row["caller_file"],
                caller_line=row["caller_line"],
                caller_func=row["caller_func"],
                total_calls=row["total_calls"],
                list_calls=row["list_calls"],
                head_calls=row["head_calls"],
                get_calls=row["get_calls"],
                mutating_calls=row["mutating_calls"],
                blocked_calls=row["blocked_calls"],
                bytes_read=row["bytes_read"],
                bytes_written=row["bytes_written"],
                est_cost_usd=round(row["est_cost_usd"], 8),
                top_prefix=top_pref,
            )
        )
    callers.sort(key=lambda x: (-x.blocked_calls, -x.total_calls, x.caller))

    executed_total = (
        list_calls
        + head_calls
        + get_calls
        + get_range_calls
        + put_calls
        + delete_calls
        + other_mutating_calls
    )
    meta_total = list_calls + head_calls
    amplification_ratio = (meta_total / max(1, data_transfer_total)) if meta_total > 0 else 0.0

    cost = calculate_cost_breakdown(
        events,
        compute_region=policy.compute_region,
        runs_per_month=policy.runs_per_month,
        workers=policy.workers,
        overrides=policy.pricing_overrides,
    )

    anti_patterns = detect_anti_patterns(
        events, prefixes, callers, compute_region=policy.compute_region
    )

    budget_violations = evaluate_budgets(
        budgets=policy.budgets,
        list_calls=list_calls,
        head_calls=head_calls,
        get_calls=get_calls + get_range_calls,
        put_calls=write_budget_calls,
        delete_calls=delete_calls,
        total_calls=executed_total,
        amplification_ratio=amplification_ratio,
        total_cost_usd=cost.total_run_cost_usd,
        bytes_read=bytes_read,
        bytes_written=bytes_written,
    )
    unseen = [*coverage.native, *coverage.programs, *coverage.uncounted]
    limits = [name for name, limit in policy.budgets.to_dict().items() if limit is not None]
    if damaged and limits:
        budget_violations.append(
            BudgetViolation(
                metric="coverage",
                actual=1.0,
                limit=0.0,
                message=f"{', '.join(limits)} cannot be checked: trace data was damaged or lost",
            )
        )
    elif unseen and limits:
        # A budget that passes because calls were missed is worse than no budget
        budget_violations.append(
            BudgetViolation(
                metric="coverage",
                actual=float(len(unseen)),
                limit=0.0,
                message=(
                    f"{', '.join(limits)} cannot be checked: calls made by {', '.join(unseen)} "
                    "were not counted"
                ),
            )
        )

    receipt = build_zero_write_receipt(
        command=command,
        policy=policy,
        events=events,
        generated_at=ts,
        instrumented=instrumented,
        coverage=coverage,
    )

    return TraceReport(
        schema_version=1,
        tool_version=tool_version,
        generated_at=ts,
        command=list(command),
        duration_seconds=duration_seconds,
        child_exit_code=child_exit_code,
        mode=policy.mode,
        read_only=policy.read_only,
        deny_write=list(policy.deny_write),
        allow_write=list(policy.allow_write),
        compute_region=policy.compute_region,
        total_calls=executed_total,
        list_calls=list_calls,
        head_calls=head_calls,
        get_calls=get_calls,
        get_range_calls=get_range_calls,
        put_calls=put_calls,
        delete_calls=delete_calls,
        other_mutating_calls=other_mutating_calls,
        blocked_calls=blocked_calls,
        would_block_calls=would_block_calls,
        bytes_read=bytes_read,
        bytes_written=bytes_written,
        bytes_prevented=bytes_prevented,
        amplification_ratio=amplification_ratio,
        cost=cost,
        prefixes=prefixes,
        callers=callers,
        anti_patterns=anti_patterns,
        budget_violations=budget_violations,
        receipt=receipt,
        events=events,
        instrumented=bool(instrumented) and not bool(damaged),
        damaged=bool(damaged),
        unmonitored_native_modules=list(coverage.native),
        unmonitored_programs=list(coverage.programs),
        acknowledged_untraced=list(coverage.acknowledged),
        uncounted_clients=list(coverage.uncounted),
        program_callers={k: program_callers[k] for k in coverage.programs},
        proxy_upstream=proxy_upstream,
        allow_untraced=list(policy.allow_untraced),
        allow_native_untraced=policy.allow_native_untraced,
        bucket_regions=dict(policy.bucket_regions),
        budgets=policy.budgets.to_dict(),
        pricing_overrides={k: dict(v) for k, v in policy.pricing_overrides.items()},
        custom_hosts=list(policy.custom_hosts),
    )


def _safe_int(val: Any, name: str) -> int:
    if val is None:
        return 0
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Expected integer for {name!r}, got {val!r}")
    return val


def _safe_finite_float(val: Any, name: str) -> float:
    import math

    if val is None:
        return 0.0
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Expected finite number for {name!r}, got {val!r}")
    out = float(val)
    if not math.isfinite(out):
        raise ValueError(f"Expected finite number for {name!r}, got {val!r}")
    return out


def diff_report_dicts(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    max_pct_increase: float | None = None,
    max_cost_delta_usd: float | None = None,
) -> dict[str, Any]:
    """Compare a current trace JSON dict against a baseline trace JSON dict for CI gating."""
    b_sum = baseline.get("summary")
    c_sum = current.get("summary")
    b_cost = baseline.get("cost")
    c_cost = current.get("cost")
    if b_sum is None:
        b_sum = {}
    if c_sum is None:
        c_sum = {}
    if b_cost is None:
        b_cost = {}
    if c_cost is None:
        c_cost = {}
    if not all(isinstance(x, dict) for x in (b_sum, c_sum, b_cost, c_cost)):
        raise ValueError("Trace JSON summary/cost sections must be JSON objects")

    metrics = [
        ("total_calls", "Total calls"),
        ("list_calls", "LIST calls"),
        ("head_calls", "HEAD calls"),
        ("get_calls", "GET calls"),
        ("get_range_calls", "GET (Range) calls"),
        ("put_calls", "PUT calls"),
        ("delete_calls", "DELETE calls"),
        ("other_mutating_calls", "Other mutating"),
        ("blocked_calls", "Blocked calls"),
        ("would_block_calls", "Audit violations"),
        ("bytes_read", "Bytes read"),
        ("bytes_written", "Bytes written"),
    ]
    rows: list[dict[str, Any]] = []
    regressions: list[str] = []

    for key, label in metrics:
        bv = _safe_int(b_sum.get(key, 0), f"baseline.summary.{key}")
        cv = _safe_int(c_sum.get(key, 0), f"current.summary.{key}")
        delta = cv - bv
        pct: float | None
        if bv > 0:
            pct = round((delta / bv) * 100.0, 2)
        elif cv > 0:
            pct = None  # Infinite relative increase (0 -> N)
        else:
            pct = 0.0
        rows.append(
            {
                "metric": key,
                "label": label,
                "baseline": bv,
                "current": cv,
                "delta": delta,
                "pct_change": pct,
            }
        )
        if max_pct_increase is not None and delta > 0:
            if key in {"total_calls", "list_calls", "head_calls", "put_calls", "delete_calls", "bytes_read"}:
                if pct is None:
                    regressions.append(
                        f"{label} jumped from 0 to {cv:,} (new calls exceed +{max_pct_increase:.1f}% limit)"
                    )
                elif pct > max_pct_increase:
                    regressions.append(
                        f"{label} jumped +{pct:.1f}% ({bv:,} -> {cv:,}), exceeding +{max_pct_increase:.1f}% limit"
                    )

    b_amp = _safe_finite_float(b_sum.get("amplification_ratio", 0.0), "baseline.summary.amplification_ratio")
    c_amp = _safe_finite_float(c_sum.get("amplification_ratio", 0.0), "current.summary.amplification_ratio")

    b_run_cost = _safe_finite_float(b_cost.get("total_run_cost_usd", 0.0), "baseline.cost.total_run_cost_usd")
    c_run_cost = _safe_finite_float(c_cost.get("total_run_cost_usd", 0.0), "current.cost.total_run_cost_usd")
    cost_delta = round(c_run_cost - b_run_cost, 8)
    b_mo_cost = _safe_finite_float(b_cost.get("projected_monthly_cost_usd", 0.0), "baseline.cost.projected_monthly_cost_usd")
    c_mo_cost = _safe_finite_float(c_cost.get("projected_monthly_cost_usd", 0.0), "current.cost.projected_monthly_cost_usd")
    mo_delta = round(c_mo_cost - b_mo_cost, 4)

    if max_cost_delta_usd is not None and cost_delta > max_cost_delta_usd:
        if 0 < abs(cost_delta) < 1e-5 or 0 < max_cost_delta_usd < 1e-5:
            fmt_prec = 8
        elif 0 < abs(cost_delta) < 0.001 or 0 < max_cost_delta_usd < 0.001:
            fmt_prec = 6
        else:
            fmt_prec = 4
        regressions.append(
            f"Per-run cost increased +${cost_delta:.{fmt_prec}f} "
            f"(${b_run_cost:.{fmt_prec}f} -> ${c_run_cost:.{fmt_prec}f}), "
            f"exceeding +${max_cost_delta_usd:.{fmt_prec}f} limit"
        )

    blocked_c = _safe_int(c_sum.get("blocked_calls", 0), "current.summary.blocked_calls")
    would_block_c = _safe_int(c_sum.get("would_block_calls", 0), "current.summary.would_block_calls")
    if blocked_c > 0:
        regressions.append(f"{blocked_c} write call(s) were BLOCKED by policy")
    if would_block_c > 0:
        regressions.append(f"{would_block_c} audit-mode write violation(s) occurred")
    c_budget_viols = current.get("budget_violations")
    if c_budget_viols is not None:
        if not isinstance(c_budget_viols, list):
            raise ValueError("current.budget_violations must be a JSON list")
        if c_budget_viols:
            regressions.append(f"{len(c_budget_viols)} CI budget violation(s) failed in current run")

    missed = sorted(
        {
            str(name)
            for key in ("unmonitored_native_modules", "unmonitored_programs", "uncounted_clients")
            for name in (current.get(key) or [])
        }
    )
    c_rec: Any = current.get("receipt") if isinstance(current.get("receipt"), dict) else {}
    reasons = []
    if missed:
        reasons.append(f"The current trace misses calls made by {', '.join(missed)}, so real numbers are higher")
    if current.get("instrumented") is not True or c_rec.get("instrumented") is False or current.get("damaged"):
        reasons.append("The current trace is uninstrumented or damaged")
    incomplete = "; ".join(reasons)
    if incomplete and (max_pct_increase is not None or max_cost_delta_usd is not None):
        regressions.append(f"{incomplete}; the limits cannot be checked")

    b_prefixes = {
        str(p["prefix"]): p
        for p in (baseline.get("prefixes") or [])
        if isinstance(p, dict) and isinstance(p.get("prefix"), str)
    }
    c_prefixes = {
        str(p["prefix"]): p
        for p in (current.get("prefixes") or [])
        if isinstance(p, dict) and isinstance(p.get("prefix"), str)
    }
    new_prefixes = sorted(set(c_prefixes.keys()) - set(b_prefixes.keys()))

    return {
        "regressed": bool(regressions),
        "regressions": regressions,
        "incomplete": incomplete,
        "metrics": rows,
        "cost_delta_run_usd": cost_delta,
        "cost_delta_monthly_usd": mo_delta,
        "baseline_monthly_usd": b_mo_cost,
        "current_monthly_usd": c_mo_cost,
        "baseline_amplification": b_amp,
        "current_amplification": c_amp,
        "new_prefixes": new_prefixes,
    }
