"""Tests for URI parsing, traversal-safe normalization, and fail-closed policy/TOML config."""

from __future__ import annotations

from pathlib import Path

import pytest

from buckettrace.policy import PolicyConfig, PolicyEngine, load_policy_toml
from buckettrace.uri import (
    build_canonical_uri,
    classify_botocore_operation,
    normalize_key,
    normalize_pattern,
    parse_http_storage_request,
)


def test_normalize_key_blocks_dot_dot_traversal() -> None:
    assert normalize_key("scratch/../prod/secret.parquet") == "prod/secret.parquet"
    assert normalize_key("a/b/../../prod/file.csv") == "prod/file.csv"
    assert normalize_key("../../../etc/passwd") == "etc/passwd"
    assert normalize_key("dir//sub///file.parquet") == "dir/sub/file.parquet"


def test_allow_write_cannot_be_bypassed_by_path_traversal() -> None:
    cfg = PolicyConfig(allow_write=["gs://lake/scratch/*"])
    engine = PolicyEngine(cfg)

    ok_uri = build_canonical_uri("gcs", "lake", "scratch/run1/part.parquet")
    assert engine.evaluate_write(ok_uri, is_mutating=True).allowed is True

    # Traversal attempt resolves to gs://lake/prod/users.parquet -> MUST BE DENIED
    attack_uri = build_canonical_uri("gcs", "lake", "scratch/../prod/users.parquet")
    assert attack_uri == "gs://lake/prod/users.parquet"
    decision = engine.evaluate_write(attack_uri, is_mutating=True)
    assert decision.allowed is False
    assert "outside --allow-write" in decision.matched_rule


def test_policy_precedence_read_only_and_deny_over_allow() -> None:
    # Deny always wins over allow
    cfg = PolicyConfig(
        allow_write=["s3://company-*/*"],
        deny_write=["s3://company-prod/*"],
    )
    engine = PolicyEngine(cfg)
    assert engine.evaluate_write("s3://company-dev/file.parquet", True).allowed is True
    assert engine.evaluate_write("s3://company-prod/file.parquet", True).allowed is False
    # Reads are always allowed
    assert engine.evaluate_write("s3://company-prod/file.parquet", False).allowed is True

    # read_only blocks every write even if allow_write is set
    ro = PolicyConfig(read_only=True, allow_write=["s3://scratch/*"])
    ro_engine = PolicyEngine(ro)
    res = ro_engine.evaluate_write("s3://scratch/ok.parquet", True)
    assert res.allowed is False
    assert res.matched_rule == "--read-only"


def test_parse_s3_gcs_r2_http_urls() -> None:
    # S3 virtual-hosted GET range
    r1 = parse_http_storage_request(
        "GET",
        "https://prod-lake.s3.eu-west-1.amazonaws.com/events/part-0.parquet",
        {"Range": "bytes=0-4095"},
    )
    assert r1 is not None
    assert r1.provider == "s3"
    assert r1.bucket == "prod-lake"
    assert r1.operation == "GET_RANGE"
    assert r1.region == "eu-west-1"
    assert r1.is_mutating is False

    # S3 path-style ListObjectsV2
    r2 = parse_http_storage_request(
        "GET",
        "https://s3.us-east-1.amazonaws.com/my-bucket?list-type=2&prefix=raw/2026/",
    )
    assert r2 is not None
    assert r2.operation == "LIST"
    assert r2.uri == "s3://my-bucket/raw/2026/"

    # GCS JSON upload API
    r3 = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/upload/storage/v1/b/prod-warehouse/o?uploadType=media&name=sales%2Fjan.parquet",
    )
    assert r3 is not None
    assert r3.provider == "gcs"
    assert r3.operation == "PUT"
    assert r3.is_mutating is True
    assert r3.uri == "gs://prod-warehouse/sales/jan.parquet"

    # GCS rewriteTo targets destination bucket!
    r4 = parse_http_storage_request(
        "POST",
        "https://storage.googleapis.com/storage/v1/b/src-bkt/o/a.csv/rewriteTo/b/prod-dst/o/b.csv",
    )
    assert r4 is not None
    assert r4.provider == "gcs"
    assert r4.operation == "COPY"
    assert r4.is_mutating is True
    assert r4.uri == "gs://prod-dst/b.csv"

    # Cloudflare R2
    r5 = parse_http_storage_request(
        "PUT",
        "https://abcdef0123456789abcdef01.r2.cloudflarestorage.com/assets/logo.png",
    )
    assert r5 is not None
    assert r5.provider == "r2"
    assert r5.operation == "PUT"
    assert r5.is_mutating is True
    assert r5.uri == "r2://assets/logo.png"

    # Non-storage URL returns None
    assert parse_http_storage_request("GET", "https://api.github.com/repos/foo/bar") is None


def test_botocore_classification_including_unknown_op_fails_closed() -> None:
    p1 = classify_botocore_operation(
        "GetObject", {"Bucket": "bkt", "Key": "a/b.parquet", "Range": "bytes=0-10"}, region="us-east-1"
    )
    assert p1.operation == "GET_RANGE"
    assert p1.is_mutating is False

    # Unknown mutating op fails closed as mutating
    p2 = classify_botocore_operation("WriteObjectLock", {"Bucket": "bkt", "Key": "a/b"})
    assert p2.is_mutating is True


def test_load_policy_toml_valid_and_fail_closed(tmp_path: Path) -> None:
    good = tmp_path / "good.toml"
    good.write_text(
        """
schema_version = 1

[guard]
mode = "enforce"
deny_write = ["gs://prod-*"]
allow_write = ["gs://scratch/*"]
compute_region = "us-central1"

[projection]
runs_per_month = 720
workers = 4

[budgets]
max_list = 25
max_head = 100
max_amplification = 15.0
max_cost_usd = 0.05

[pricing.s3]
class_a_per_1k = 0.004
""",
        encoding="utf-8",
    )
    cfg = load_policy_toml(good)
    assert cfg.runs_per_month == 720
    assert cfg.budgets.max_head == 100
    assert cfg.pricing_overrides["s3"]["class_a_per_1k"] == 0.004

    # Unknown top-level key fails closed
    bad_key = tmp_path / "bad_key.toml"
    bad_key.write_text("schema_version = 1\ntypo_section = true\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown top-level keys"):
        load_policy_toml(bad_key)

    # Boolean masquerading as int fails closed (schema_version = true)
    bad_bool = tmp_path / "bad_bool.toml"
    bad_bool.write_text("schema_version = true\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must be an integer"):
        load_policy_toml(bad_bool)

    # Traversal in pattern fails closed
    with pytest.raises(ValueError, match="Path traversal"):
        normalize_pattern("s3://lake/scratch/../prod/*")
