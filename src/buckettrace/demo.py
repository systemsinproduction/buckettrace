"""Zero-credential 3-second offline demo simulating real cloud object-storage failures."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from buckettrace.analyzer import analyze_events
from buckettrace.hooks import __version__
from buckettrace.models import StorageEvent, TraceReport
from buckettrace.policy import BudgetConfig, PolicyConfig
from buckettrace.uri import build_canonical_uri, compute_prefix


def build_demo_report(*, runs_per_month: int = 720, workers: int = 12) -> TraceReport:
    """Build a deterministic, realistic offline demo trace showcasing every buckettrace capability.

    Simulates a monthly/hourly data pipeline running in ``us-central1`` with:
      1. A BLOCKED accidental overwrite of ``gs://prod-warehouse/customers/2026-12/part-000.parquet``
      2. A 2,520-call metadata request amplification storm (120 LIST + 2,400 HEAD for 1 GET) on ``gs://prod-lake/geo_events/``
      3. An N+1 HEAD existence-check loop (140 HEAD calls) in ``pipeline/utils.py:39``
      4. Redundant cross-region downloads (6x) of ``s3://prod-ref-eu/postal_codes.parquet``
      5. A small-file write explosion (180 tiny Parquet parts) to ``gs://scratch-dev/tiles/``
      6. An orphaned multipart upload (1 part uploaded, unclosed) to ``s3://scratch-dev/archive/run-debug.tar.gz``
    """
    base_time = datetime(2026, 12, 27, 9, 0, 0, tzinfo=timezone.utc)
    policy = PolicyConfig(
        mode="enforce",
        read_only=False,
        deny_write=["gs://prod-*", "s3://prod-*"],
        allow_write=["gs://scratch-dev/*", "s3://scratch-dev/*"],
        compute_region="us-central1",
        runs_per_month=runs_per_month,
        workers=workers,
        budgets=BudgetConfig(
            max_list=50,
            max_head=500,
            max_amplification=25.0,
        ),
    )

    events: list[StorageEvent] = []
    step = 0

    def add(
        *,
        provider: str,
        operation: str,
        raw_op: str,
        bucket: str,
        key: str,
        is_mutating: bool = False,
        blocked: bool = False,
        block_rule: str = "",
        bytes_read: int = 0,
        bytes_written: int = 0,
        bytes_prevented: int = 0,
        status_code: int = 200,
        caller_file: str = "pipeline/ingest.py",
        caller_line: int = 84,
        caller_func: str = "load_partitions",
        region: str = "us-central1",
        upload_id: str = "",
    ) -> None:
        nonlocal step
        step += 1
        ts = (base_time + timedelta(milliseconds=step * 2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        events.append(
            StorageEvent(
                timestamp=ts,
                provider=provider,
                operation=operation,
                raw_operation=raw_op,
                uri=build_canonical_uri(provider, bucket, key),
                bucket=bucket,
                key=key,
                prefix=compute_prefix(provider, bucket, key),
                is_mutating=is_mutating,
                blocked=blocked,
                block_rule=block_rule,
                bytes_read=bytes_read,
                bytes_written=bytes_written,
                bytes_prevented=bytes_prevented,
                status_code=status_code,
                duration_ms=14.2,
                caller_file=caller_file,
                caller_line=caller_line,
                caller_func=caller_func,
                hook_source="demo",
                region=region,
                upload_id=upload_id,
                error=f"Blocked by {block_rule}" if blocked else "",
            )
        )

    # 1. Request amplification storm: 120 paginated LIST + 2,400 HEAD across gs://prod-lake/geo_events/
    for page in range(120):
        add(
            provider="gcs",
            operation="LIST",
            raw_op="GCS objects.list",
            bucket="prod-lake",
            key=f"geo_events/dt=2026-12/page-{page:03d}/",
            caller_file="pipeline/ingest.py",
            caller_line=84,
            caller_func="load_partitions",
        )
    for idx in range(2400):
        add(
            provider="gcs",
            operation="HEAD",
            raw_op="GCS objects.get(metadata)",
            bucket="prod-lake",
            key=f"geo_events/dt=2026-12/part-{idx:05d}.parquet",
            caller_file="pipeline/ingest.py",
            caller_line=84,
            caller_func="load_partitions",
        )
    # Only 1 actual data read after 2,520 metadata calls!
    add(
        provider="gcs",
        operation="GET",
        raw_op="GCS objects.get(media)",
        bucket="prod-lake",
        key="geo_events/dt=2026-12/part-00000.parquet",
        bytes_read=64 * 1024 * 1024,
        caller_file="pipeline/ingest.py",
        caller_line=91,
        caller_func="load_partitions",
    )

    # 2. N+1 HEAD existence loop in helper utility
    for idx in range(140):
        add(
            provider="gcs",
            operation="HEAD",
            raw_op="GCS objects.get(metadata)",
            bucket="prod-lake",
            key=f"checkpoints/batch-{idx:03d}.done",
            caller_file="pipeline/utils.py",
            caller_line=39,
            caller_func="ensure_partition_exists",
        )

    # 3. Duplicate cross-region download (6x) of a reference Parquet file from AWS eu-west-1
    for _ in range(6):
        add(
            provider="s3",
            operation="GET",
            raw_op="GetObject",
            bucket="prod-ref-eu",
            key="lookup/postal_codes.parquet",
            bytes_read=18_500_000,
            caller_file="pipeline/enrich.py",
            caller_line=61,
            caller_func="load_lookup_table",
            region="eu-west-1",
        )

    # 4. Small-file write explosion to allowed scratch bucket (180 tiny 38 KiB files)
    for idx in range(180):
        add(
            provider="gcs",
            operation="PUT",
            raw_op="GCS objects.insert",
            bucket="scratch-dev",
            key=f"tiles/region-a/tile-{idx:04d}.parquet",
            is_mutating=True,
            bytes_written=38_912,
            caller_file="pipeline/export.py",
            caller_line=211,
            caller_func="write_scratch_tiles",
        )

    # 5. Orphaned multipart upload (started, 1 part uploaded, never completed or aborted)
    add(
        provider="s3",
        operation="MPU_INIT",
        raw_op="CreateMultipartUpload",
        bucket="scratch-dev",
        key="archive/run-debug.tar.gz",
        is_mutating=True,
        caller_file="pipeline/archive.py",
        caller_line=97,
        caller_func="upload_debug_bundle",
        region="us-central1",
        upload_id="mpu-demo-8841a",
    )
    add(
        provider="s3",
        operation="MPU_UPLOAD",
        raw_op="UploadPart",
        bucket="scratch-dev",
        key="archive/run-debug.tar.gz",
        is_mutating=True,
        bytes_written=10 * 1024 * 1024,
        caller_file="pipeline/archive.py",
        caller_line=103,
        caller_func="upload_debug_bundle",
        region="us-central1",
        upload_id="mpu-demo-8841a",
    )

    # 6. BLOCKED accidental write to production bucket!
    add(
        provider="gcs",
        operation="PUT",
        raw_op="GCS objects.insert",
        bucket="prod-warehouse",
        key="customers/2026-12/part-000.parquet",
        is_mutating=True,
        blocked=True,
        block_rule="--deny-write gs://prod-*",
        bytes_prevented=50_541_363,
        status_code=403,
        caller_file="pipeline/export.py",
        caller_line=142,
        caller_func="write_partition",
    )

    return analyze_events(
        events,
        policy=policy,
        command=[
            "buckettrace",
            "run",
            "--deny-write",
            "gs://prod-*",
            "--deny-write",
            "s3://prod-*",
            "--allow-write",
            "gs://scratch-dev/*",
            "--allow-write",
            "s3://scratch-dev/*",
            "--compute-region",
            "us-central1",
            "--",
            "python",
            "pipeline/run_monthly.py",
        ],
        duration_seconds=4.18,
        child_exit_code=1,
        tool_version=__version__,
        generated_at="2026-12-27T09:00:05.000000Z",
    )
