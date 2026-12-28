"""Canonical object-storage URI parsing, traversal-safe normalization, and HTTP/SDK op mapping."""

from __future__ import annotations

import json
import posixpath
import re
# Parses local SDK-generated S3 Delete XML bodies only (no external network DTDs).
import xml.etree.ElementTree as ET  # nosec B405
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlsplit

PROVIDER_SCHEMES = {
    "s3": "s3",
    "s3a": "s3",
    "s3n": "s3",
    "gs": "gcs",
    "gcs": "gcs",
    "r2": "r2",
    "custom": "custom",
}

CANONICAL_SCHEME = {
    "s3": "s3",
    "gcs": "gs",
    "r2": "r2",
    "custom": "s3",
}

MUTATING_OPS = frozenset(
    {
        "PUT",
        "COPY",
        "DELETE",
        "MPU_INIT",
        "MPU_UPLOAD",
        "MPU_COMPLETE",
        "MPU_ABORT",
        "MUTATE_META",
    }
)

BOTOCORE_OP_MAP: dict[str, tuple[str, bool]] = {
    # Read / list / metadata ops
    "ListObjects": ("LIST", False),
    "ListObjectsV2": ("LIST", False),
    "ListObjectVersions": ("LIST", False),
    "ListMultipartUploads": ("LIST", False),
    "ListParts": ("LIST", False),
    "ListBuckets": ("LIST", False),
    "HeadObject": ("HEAD", False),
    "HeadBucket": ("HEAD", False),
    "GetObjectAttributes": ("HEAD", False),
    "GetObjectTagging": ("HEAD", False),
    "GetObjectAcl": ("HEAD", False),
    "GetBucketLocation": ("HEAD", False),
    "GetBucketAcl": ("HEAD", False),
    "GetBucketPolicy": ("HEAD", False),
    "GetBucketVersioning": ("HEAD", False),
    "GetObject": ("GET", False),
    "SelectObjectContent": ("GET", False),
    # Mutating ops
    "PutObject": ("PUT", True),
    "CopyObject": ("COPY", True),
    "DeleteObject": ("DELETE", True),
    "DeleteObjects": ("DELETE", True),
    "CreateMultipartUpload": ("MPU_INIT", True),
    "UploadPart": ("MPU_UPLOAD", True),
    "UploadPartCopy": ("MPU_UPLOAD", True),
    "CompleteMultipartUpload": ("MPU_COMPLETE", True),
    "AbortMultipartUpload": ("MPU_ABORT", True),
    "PutObjectTagging": ("MUTATE_META", True),
    "DeleteObjectTagging": ("MUTATE_META", True),
    "PutObjectAcl": ("MUTATE_META", True),
    "PutObjectLegalHold": ("MUTATE_META", True),
    "PutObjectRetention": ("MUTATE_META", True),
    "RestoreObject": ("MUTATE_META", True),
    "CreateBucket": ("MUTATE_META", True),
    "DeleteBucket": ("DELETE", True),
    "PutBucketPolicy": ("MUTATE_META", True),
    "DeleteBucketPolicy": ("DELETE", True),
    "PutBucketLifecycleConfiguration": ("MUTATE_META", True),
    "PutBucketVersioning": ("MUTATE_META", True),
}

_AWS_SUFFIX = (
    r"(?:amazonaws\.com(?:\.cn)?|amazonaws\.eu|"
    r"c2s\.ic\.gov|sc2s\.sgov\.gov|cloud\.adc-e\.uk|csp\.hci\.ic\.gov)"
)
_AWS_REGION = r"(?:[a-z]{2,6}(?:-[a-z]+)+-\d)"

_S3_VHOST_RE = re.compile(
    rf"^(?P<bucket>[a-z0-9][a-z0-9.\-]{{1,61}}[a-z0-9])\."
    rf"s3(?:(?:-fips|-accesspoint(?:-fips)?|-object-lambda(?:-fips)?)?(?:[.\-](?:dualstack\.)?(?P<region>{_AWS_REGION}))?)"
    rf"\.{_AWS_SUFFIX}$",
    re.IGNORECASE,
)
_S3_OUTPOSTS_RE = re.compile(
    rf"^(?P<bucket>[a-z0-9][a-z0-9.\-]{{1,250}}[a-z0-9])\."
    rf"s3-outposts\.(?P<region>{_AWS_REGION})\.{_AWS_SUFFIX}$",
    re.IGNORECASE,
)
_S3_MRAP_RE = re.compile(
    rf"^(?P<bucket>[a-z0-9][a-z0-9.\-]{{1,61}}[a-z0-9])\."
    rf"mrap\.accesspoint\.s3-global\.{_AWS_SUFFIX}$",
    re.IGNORECASE,
)
_S3_CONTROL_RE = re.compile(
    rf"^(?:(?P<account>[a-z0-9][a-z0-9.\-]{{1,61}}[a-z0-9])\.)?"
    rf"s3-control(?:-fips)?(?:[.\-](?:dualstack\.)?(?P<region>{_AWS_REGION}))?"
    rf"\.{_AWS_SUFFIX}$",
    re.IGNORECASE,
)
_S3_EXPRESS_RE = re.compile(
    rf"^(?P<bucket>[a-z0-9][a-z0-9.\-]{{1,61}}[a-z0-9])\."
    rf"s3express-[a-z0-9\-]+\.(?P<region>{_AWS_REGION})\.{_AWS_SUFFIX}$",
    re.IGNORECASE,
)
_S3_PATH_RE = re.compile(
    rf"^s3(?:(?:-fips|-accesspoint(?:-fips)?|-object-lambda(?:-fips)?|-outposts)?(?:[.\-](?:dualstack\.)?(?P<region>{_AWS_REGION}))?)"
    rf"\.{_AWS_SUFFIX}$",
    re.IGNORECASE,
)
_S3_ACCEL_RE = re.compile(
    rf"^(?P<bucket>[a-z0-9][a-z0-9.\-]{{1,61}}[a-z0-9])\.s3-accelerate(?:\.dualstack)?\.{_AWS_SUFFIX}$",
    re.IGNORECASE,
)
_AWS_BOTOCORE_HOST_SUFFIXES = (
    ".amazonaws.com",
    ".amazonaws.com.cn",
    ".amazonaws.eu",
    ".c2s.ic.gov",
    ".sc2s.sgov.gov",
    ".cloud.adc-e.uk",
    ".csp.hci.ic.gov",
)
_R2_HOST_RE = re.compile(
    r"^(?:(?P<bucket>[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.)?"
    r"(?P<account>[a-f0-9]{16,64})\.(?:eu\.|fedramp\.)?r2\.cloudflarestorage\.com$",
    re.IGNORECASE,
)
_GCS_VHOST_RE = re.compile(
    r"^(?P<bucket>[a-z0-9][a-z0-9._\-]{1,220}[a-z0-9])\.storage\.googleapis\.com$",
    re.IGNORECASE,
)
_GCS_REGIONAL_RE = re.compile(
    r"^storage\.(?P<region>[a-z0-9\-]+)\.rep\.googleapis\.com$",
    re.IGNORECASE,
)
_GCS_HOSTS = frozenset(
    {
        "storage.googleapis.com",
        "storage.mtls.googleapis.com",
        "www.googleapis.com",
        "storage.cloud.google.com",
    }
)

_BUCKET_META_QUERY_KEYS = frozenset(
    {"location", "acl", "policy", "versioning", "tagging", "lifecycle", "cors", "encryption", "logging"}
)
_MAX_BODY_INSPECT_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class ParsedStorageRequest:
    """Normalized representation of an object-storage HTTP/SDK target."""

    provider: str  # "s3" | "gcs" | "r2" | "custom"
    bucket: str
    key: str
    uri: str  # Canonical normalized URI, e.g. s3://bucket/path/file.parquet
    prefix: str  # Canonical rollup prefix, e.g. s3://bucket/path/
    operation: str
    raw_operation: str
    is_mutating: bool
    region: str = ""
    upload_id: str = ""
    version_id: str = ""
    target_uris: tuple[str, ...] = ()  # All target URIs (e.g. DeleteObjects multi-key or raw+norm traversal)
    key_unknown: bool = False  # True when bucket is known (or batch) but object key could not be resolved

    def effective_targets(self) -> tuple[str, ...]:
        if self.target_uris:
            return self.target_uris
        return (self.uri,)


def _normalize_host(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


def _extract_host_from_header(hdrs: dict[str, str]) -> str:
    raw = (hdrs.get("host") or "").strip()
    if not raw:
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        if end != -1:
            return _normalize_host(raw[1:end])
    return _normalize_host(raw.split(":", 1)[0])


_ENC_SLASH_SENTINEL = "\x00BT_ENC_SLASH\x00"


def _decode_preserving_encoded_slash(seg: str) -> str:
    """Percent-decode a single URL path segment while preserving %2F/%2f inside object segments."""
    if "%" not in seg:
        return seg
    masked = re.sub(r"%2[fF]", _ENC_SLASH_SENTINEL, seg)
    return unquote(masked).replace(_ENC_SLASH_SENTINEL, "%2F")


def _decode_encoded_slashes_only(seg: str) -> str:
    """Decode ONLY %2F/%2f into '/' on an already percent-decoded GCS object segment."""
    return re.sub(r"%2[fF]", "/", seg or "")


def _sanitize_gcs_bucket(raw_seg: str) -> tuple[str, bool, list[str]]:
    """Validate a normalized GCS bucket segment; fail closed on '/', '\\', '%2f', '%5c', or '..'.

    Returns ``(clean_bucket_lower, is_invalid, extra_bucket_targets)``.
    """
    seg = raw_seg or ""
    if not seg:
        return ("", True, [])
    has_suspicious = (
        "/" in seg
        or "\\" in seg
        or ".." in seg
        or bool(re.search(r"%2[fF]|%5[cC]", seg))
    )
    if not has_suspicious:
        return (seg.lower(), False, [])

    # Extract both raw and collapsed candidate buckets for defense-in-depth policy checks
    targets: list[str] = []
    # Decode slashes/backslashes (including doubly-encoded %252f -> %2f -> /) purely to discover all hidden targets
    unfolded = re.sub(r"%25(?:2[fF]|5[cC])|%2[fF]|%5[cC]", "/", seg.replace("\\", "/"))
    raw_parts = [p for p in unfolded.split("/") if p]
    if raw_parts and raw_parts[0] not in {".", ".."}:
        targets.append(f"gs://{raw_parts[0].lower()}/")
    collapsed = posixpath.normpath("/" + unfolded.lstrip("/")).lstrip("/")
    col_parts = [p for p in collapsed.split("/") if p]
    if col_parts and col_parts[0] not in {".", ".."}:
        u_col = f"gs://{col_parts[0].lower()}/"
        if u_col not in targets:
            targets.append(u_col)
    for part in raw_parts:
        if part not in {".", ".."}:
            u_seg = f"gs://{part.lower()}/"
            if u_seg not in targets:
                targets.append(u_seg)
    return ("", True, targets)


def _normalize_http_route_path(raw_path: str) -> tuple[str, bool]:
    """Decode non-slash percent escapes and resolve '.'/'..' segments on HTTP route paths.

    Normalizes literal '\\' and percent-encoded '%5c'/'%5C' into '/' BEFORE splitting
    segments. Preserves '%2F' within a single segment (so GCS encoded object names remain
    intact) while normalizing '%73torage' -> 'storage', '/./storage/' -> '/storage/', and
    '/storage/v1/b/scratch/../prod/o/x' -> '/storage/v1/b/prod/o/x'.
    """
    cleaned = re.sub(r"%5[cC]", "/", (raw_path or "/").replace("\\", "/"))
    trailing_slash = cleaned.endswith("/") and cleaned.strip("/") != ""
    had_dotdot = False
    stack: list[str] = []
    for raw_seg in cleaned.split("/"):
        if not raw_seg:
            continue
        seg = _decode_preserving_encoded_slash(raw_seg)
        if seg == ".":
            continue
        if seg == "..":
            had_dotdot = True
            if stack:
                stack.pop()
            continue
        stack.append(seg)
    norm = "/" + "/".join(stack)
    if trailing_slash and stack and not norm.endswith("/"):
        norm += "/"
    return (norm, had_dotdot)


def _normalize_decoded_key(decoded: str) -> str:
    """Normalize an already percent-decoded object key while collapsing '..' segments."""
    cleaned = (decoded or "").replace("\\", "/")
    trailing_slash = cleaned.endswith("/") and cleaned.strip("/") != ""
    stripped = cleaned.lstrip("/")
    if not stripped:
        return ""
    normed = posixpath.normpath("/" + stripped).lstrip("/")
    if normed == ".":
        return ""
    if trailing_slash and not normed.endswith("/"):
        normed += "/"
    return normed


def normalize_key(key: str) -> str:
    """Normalize an object key while eliminating '..' traversal segments.

    Ensures a path like ``scratch/../prod/file`` resolves to ``prod/file``
    BEFORE allow/deny policy evaluation.
    """
    return _normalize_decoded_key(unquote(key or ""))


def _raw_uncollapsed_uri(
    provider: str, bucket: str, raw_key: str, *, already_decoded: bool = False
) -> str:
    scheme = CANONICAL_SCHEME.get(provider, "s3")
    b = (bucket if already_decoded else unquote(bucket or "")).strip().lower()
    raw_dec = raw_key if already_decoded else unquote(raw_key or "")
    k = re.sub(r"/+", "/", raw_dec.replace("\\", "/").lstrip("/"))
    if not b:
        return f"{scheme}://"
    if not k:
        return f"{scheme}://{b}/"
    return f"{scheme}://{b}/{k}"


def _build_traversal_safe_targets(
    provider: str, raw_bucket: str, raw_key: str, *, already_decoded: bool = False
) -> tuple[str, str, str, tuple[str, ...]]:
    """Return ``(bucket, norm_key, canonical_uri, target_uris)`` defending both raw & normalized paths."""
    b = (raw_bucket if already_decoded else unquote(raw_bucket or "")).strip().lower()
    dec_key = raw_key if already_decoded else unquote(raw_key or "")
    norm_k = _normalize_decoded_key(dec_key)
    canonical = build_canonical_uri(provider, b, norm_k, already_decoded=True)
    targets: list[str] = [canonical]
    raw_dec = dec_key.replace("\\", "/")
    if ".." in raw_dec.split("/"):
        raw_uri = _raw_uncollapsed_uri(provider, b, dec_key, already_decoded=True)
        if raw_uri != canonical:
            targets.append(raw_uri)
    return (b, norm_k, canonical, tuple(targets))


def _split_path_style(raw_path: str) -> tuple[str, str, list[tuple[str, str]]]:
    """Decode & normalize a path-style URL path ONCE BEFORE extracting ``(bucket, key)``.

    Also returns any raw-before-collapse ``(raw_bucket, raw_key)`` pair when ``..``
    was present so defense-in-depth policy checks evaluate BOTH raw and normalized targets.
    """
    decoded = unquote(raw_path or "/").replace("\\", "/")
    trailing_slash = decoded.endswith("/") and decoded.strip("/") != ""
    collapsed = posixpath.normpath("/" + decoded.lstrip("/"))
    if collapsed == "/":
        norm_bucket, norm_key = "", ""
    else:
        stripped = collapsed.lstrip("/")
        if trailing_slash and not stripped.endswith("/"):
            stripped += "/"
        parts = stripped.split("/", 1)
        norm_bucket = parts[0] if parts else ""
        norm_key = parts[1] if len(parts) > 1 else ""

    extras: list[tuple[str, str]] = []
    segs = [s for s in decoded.split("/") if s]
    if ".." in segs:
        raw_parts = decoded.lstrip("/").split("/", 1)
        rb = raw_parts[0] if raw_parts else ""
        rk = raw_parts[1] if len(raw_parts) > 1 else ""
        if rb and rb not in {".", ".."}:
            extras.append((rb, rk))
    return (norm_bucket, norm_key, extras)


def build_canonical_uri(
    provider: str, bucket: str, key: str = "", *, already_decoded: bool = False
) -> str:
    """Return canonical URI like ``s3://bucket/key`` or ``gs://bucket/key``."""
    scheme = CANONICAL_SCHEME.get(provider, "s3")
    b = (bucket if already_decoded else unquote(bucket or "")).strip().lower()
    k = _normalize_decoded_key(key) if already_decoded else normalize_key(key)
    if not b:
        return f"{scheme}://"
    if not k:
        return f"{scheme}://{b}/"
    return f"{scheme}://{b}/{k}"


def compute_prefix(
    provider: str,
    bucket: str,
    key: str,
    *,
    depth: int = 2,
    is_prefix: bool = False,
    already_decoded: bool = False,
) -> str:
    """Compute a readable rollup prefix (bucket + up to ``depth`` folder segments)."""
    scheme = CANONICAL_SCHEME.get(provider, "s3")
    b = (bucket if already_decoded else unquote(bucket or "")).strip().lower()
    k = _normalize_decoded_key(key) if already_decoded else normalize_key(key)
    if not b:
        return f"{scheme}://"
    if not k:
        return f"{scheme}://{b}/"
    parts = [p for p in k.split("/") if p]
    if not parts:
        return f"{scheme}://{b}/"
    is_dir = is_prefix or k.endswith("/")
    folder_parts = parts if is_dir else parts[:-1]
    if not folder_parts:
        return f"{scheme}://{b}/"
    kept = folder_parts[:depth]
    return f"{scheme}://{b}/{'/'.join(kept)}/"


def normalize_pattern(pattern: str) -> str:
    """Normalize and validate a user-supplied glob pattern (``gs://prod-*``, ``s3://lake/scratch/*``)."""
    raw = pattern.strip()
    if "://" not in raw:
        raise ValueError(
            f"Invalid storage pattern {pattern!r}: must start with s3://, gs://, or r2://"
        )
    scheme_raw, rest = raw.split("://", 1)
    provider = PROVIDER_SCHEMES.get(scheme_raw.lower())
    if not provider:
        raise ValueError(
            f"Unsupported scheme {scheme_raw!r} in pattern {pattern!r} "
            "(expected s3://, gs://, or r2://)"
        )
    scheme = CANONICAL_SCHEME[provider]
    if "/" in rest:
        bucket_pat, key_pat = rest.split("/", 1)
        bucket_pat = bucket_pat.strip().lower()
        if not bucket_pat:
            raise ValueError(f"Empty bucket in storage pattern {pattern!r}")
        if ".." in key_pat.split("/"):
            raise ValueError(f"Path traversal '..' is not allowed in pattern {pattern!r}")
        cleaned_key = re.sub(r"/+", "/", key_pat.lstrip("/"))
        return f"{scheme}://{bucket_pat}/{cleaned_key}"
    bucket_pat = rest.strip().lower()
    if not bucket_pat:
        raise ValueError(f"Empty bucket in storage pattern {pattern!r}")
    return f"{scheme}://{bucket_pat}"


def _body_to_bytes(body: object) -> bytes | None:
    if body is None:
        return None
    if isinstance(body, (bytes, bytearray, memoryview)):
        raw = bytes(body)
        return raw if len(raw) <= _MAX_BODY_INSPECT_BYTES else None
    if isinstance(body, str):
        raw = body.encode("utf-8", errors="ignore")
        return raw if len(raw) <= _MAX_BODY_INSPECT_BYTES else None
    return None


def _extract_s3_delete_xml_keys(body: object) -> list[str] | None:
    """Extract all <Key> elements from an S3 POST /?delete XML body."""
    raw = _body_to_bytes(body)
    if not raw:
        return None
    try:
        # Local SDK-generated S3 Delete XML only.
        root = ET.fromstring(raw)  # nosec B314
    except ET.ParseError:
        return None
    keys: list[str] = []
    for elem in root.iter():
        tag = elem.tag.split("}", 1)[-1]
        if tag == "Key" and elem.text:
            keys.append(elem.text)
    return keys if keys else None


def _body_head_bytes(body: object, *, limit: int = 16384) -> bytes | None:
    """Safely return up to the first ``limit`` bytes of an in-memory request body."""
    if body is None:
        return None
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body[:limit])
    if isinstance(body, str):
        return body[:limit].encode("utf-8", errors="ignore")
    return None


def _extract_gcs_object_name_from_body(body: object, hdrs: dict[str, str]) -> str:
    """Extract GCS object ``name`` from JSON or multipart/related upload bodies (any size)."""
    head = _body_head_bytes(body, limit=16384)
    if not head:
        return ""
    ctype = (hdrs.get("content-type") or "").lower()
    if "application/json" in ctype or head.lstrip().startswith(b"{"):
        try:
            obj = json.loads(head.decode("utf-8", errors="strict"))
            if isinstance(obj, dict) and isinstance(obj.get("name"), str):
                return obj["name"]
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            obj = None
    if "multipart/" in ctype or b'"name"' in head:
        m = re.search(rb'"name"\s*:\s*"((?:\\.|[^"\\])*)"', head)
        if m:
            try:
                return str(json.loads(b'"' + m.group(1) + b'"'))
            except Exception:
                return m.group(1).decode("utf-8", errors="ignore")
    return ""


def _extract_s3_post_form_keys(body: object) -> list[str]:
    """Extract ALL multipart/form-data ``name=\"key\"`` fields across up to 2 MiB of body."""
    head = _body_head_bytes(body, limit=_MAX_BODY_INSPECT_BYTES)
    if not head:
        return []
    keys: list[str] = []
    pattern = re.compile(
        rb'Content-Disposition\s*:\s*form-data\s*;[^\r\n]*\bname\s*=\s*(?:"key"|\'key\'|key\b)[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n([^\r\n]+)',
        re.IGNORECASE,
    )
    for m in pattern.finditer(head):
        val = m.group(1).decode("utf-8", errors="ignore").strip()
        if val and val not in keys:
            keys.append(val)
    return keys


def _extract_gcs_batch_targets(body: object, hdrs: dict[str, str]) -> tuple[list[tuple[str, str, bool]], bool]:
    """Inspect a GCS /batch/storage/v1 multipart body for ALL sub-requests (fail-closed).

    Returns ``(parsed_targets, any_key_unknown_or_unparsed)``.
    """
    raw = _body_to_bytes(body)
    if not raw:
        return ([], True)

    # Split multipart/mixed parts by RFC 2046 boundary (supports quoted boundaries with ';')
    ctype = hdrs.get("content-type") or ""
    b_match = re.search(r'boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))', ctype, re.IGNORECASE)
    if b_match:
        boundary = b_match.group(1) or b_match.group(2) or ""
        delim = b"--" + boundary.encode("ascii", errors="ignore")
        raw_parts = [
            p for p in raw.split(delim)[1:] if p.strip() and not p.lstrip().startswith(b"--")
        ]
    else:
        raw_parts = [raw]

    found: list[tuple[str, str, bool]] = []
    any_unknown = not bool(raw_parts)
    req_line_re = re.compile(
        rb"(?m)^([A-Z]{3,10})\s+(https?://[^\s]+|/[^\s]+)(?:\s+HTTP/\d(?:\.\d)?)?\s*\r?$"
    )

    for part in raw_parts:
        matches = list(req_line_re.finditer(part))
        if not matches:
            # Unparseable batch part -> fail closed!
            any_unknown = True
            found.append(("MUTATE_META", "gs://", True))
            continue
        for idx, m in enumerate(matches):
            sub_method = m.group(1).decode("ascii", errors="ignore").upper()
            sub_target = m.group(2).decode("utf-8", errors="ignore")
            seg_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(part)
            sub_chunk = part[m.end() : seg_end]
            # Separate sub-headers and sub-body on blank line
            sep_match = re.search(rb"\r?\n\r?\n", sub_chunk)
            sub_hdrs: dict[str, str] = {}
            sub_body: bytes | None = None
            if sep_match:
                hdr_blob = sub_chunk[: sep_match.start()].decode("utf-8", errors="ignore")
                for hline in hdr_blob.splitlines():
                    if ":" in hline:
                        hk, hv = hline.split(":", 1)
                        sub_hdrs[hk.strip().lower()] = hv.strip()
                sub_body = sub_chunk[sep_match.end() :]

            if sub_target.lower().startswith(("http://", "https://")):
                sp = urlsplit(sub_target)
                sub_host = _normalize_host(sp.hostname or "storage.googleapis.com")
                sub_path = sp.path or "/"
                sub_qs = parse_qs(sp.query, keep_blank_values=True)
            else:
                sp = urlsplit(sub_target)
                sub_host = "storage.googleapis.com"
                sub_path = sp.path or "/"
                sub_qs = parse_qs(sp.query, keep_blank_values=True)

            parsed = _parse_gcs_http(
                sub_method, sub_host, sub_path, sub_qs, sub_hdrs, body=sub_body
            )
            if parsed is not None:
                if parsed.key_unknown:
                    any_unknown = True
                for u in parsed.effective_targets():
                    found.append((parsed.operation, u, parsed.is_mutating))
            else:
                is_mut = sub_method not in {"GET", "HEAD", "OPTIONS"}
                if is_mut:
                    any_unknown = True
                found.append(("MUTATE_META" if is_mut else "GET", "gs://", is_mut))
    return (found, any_unknown)


def classify_botocore_operation(
    operation_name: str,
    api_params: dict[str, object] | None = None,
    *,
    endpoint_url: str = "",
    region: str = "",
) -> ParsedStorageRequest:
    """Convert a botocore S3 API call into a canonical ParsedStorageRequest."""
    params = api_params or {}
    provider = "s3"
    if endpoint_url:
        host = _normalize_host(urlsplit(endpoint_url).hostname or "")
        if host.endswith(".r2.cloudflarestorage.com"):
            provider = "r2"
        elif host.endswith(".googleapis.com"):
            provider = "gcs"
        elif host and not any(host.endswith(suf) for suf in _AWS_BOTOCORE_HOST_SUFFIXES):
            provider = "custom"

    raw_bucket = str(params.get("Bucket") or "")
    raw_key = str(params.get("Key") or params.get("Prefix") or "")
    extra_targets: list[str] = []
    key_unknown = False

    if operation_name == "DeleteObjects":
        delete_spec = params.get("Delete")
        if isinstance(delete_spec, dict) and isinstance(delete_spec.get("Objects"), list):
            keys = [
                str(item["Key"])
                for item in delete_spec["Objects"]
                if isinstance(item, dict) and item.get("Key")
            ]
            if keys:
                raw_key = keys[0]
                for k in keys:
                    _, _, _, tlist = _build_traversal_safe_targets(provider, raw_bucket, k)
                    for u in tlist:
                        if u not in extra_targets:
                            extra_targets.append(u)
            else:
                key_unknown = True
        else:
            key_unknown = True

    op, is_mutating = BOTOCORE_OP_MAP.get(operation_name, ("MUTATE_META", True))
    if operation_name == "GetObject" and params.get("Range"):
        op = "GET_RANGE"
    if operation_name not in BOTOCORE_OP_MAP:
        lowered = operation_name.lower()
        if lowered.startswith(("get", "head", "list", "describe")):
            op = "HEAD" if lowered.startswith("head") else ("LIST" if lowered.startswith("list") else "GET")
            is_mutating = False
        else:
            op = "MUTATE_META"
            is_mutating = True

    bucket, norm_key, uri, base_targets = _build_traversal_safe_targets(provider, raw_bucket, raw_key)
    all_targets = list(base_targets)
    for u in extra_targets:
        if u not in all_targets:
            all_targets.append(u)

    upload_id = str(params.get("UploadId") or "")
    version_id = str(params.get("VersionId") or "")
    prefix = compute_prefix(provider, bucket, norm_key, is_prefix=(op == "LIST"), already_decoded=True)
    return ParsedStorageRequest(
        provider=provider,
        bucket=bucket,
        key=norm_key,
        uri=uri,
        prefix=prefix,
        operation=op,
        raw_operation=operation_name,
        is_mutating=is_mutating,
        region=region,
        upload_id=upload_id,
        version_id=version_id,
        target_uris=tuple(all_targets),
        key_unknown=key_unknown,
    )


def _parse_s3_control_request(
    method: str,
    path: str,
    region: str,
    qs: dict[str, list[str]],
    hdrs: dict[str, str],
) -> ParsedStorageRequest:
    """Classify AWS S3 Control / S3 Control FIPS API calls fail-closed."""
    norm_route, _ = _normalize_http_route_path(path)
    m_bkt = re.search(r"/(?:bucket|accesspoint)/([^/]+)", norm_route)
    bucket = unquote(m_bkt.group(1)).lower() if m_bkt else ""
    is_mut = method not in {"GET", "HEAD", "OPTIONS"}
    if method == "DELETE":
        op = "DELETE"
    elif is_mut:
        op = "MUTATE_META"
    else:
        op = "LIST" if not bucket else "HEAD"
    uri = build_canonical_uri("s3", bucket, "", already_decoded=True)
    return ParsedStorageRequest(
        provider="s3",
        bucket=bucket,
        key="",
        uri=uri,
        prefix=compute_prefix("s3", bucket, "", already_decoded=True),
        operation=op,
        raw_operation=f"S3Control {method}",
        is_mutating=is_mut,
        region=region,
        key_unknown=is_mut and not bool(bucket),
    )


def parse_http_storage_request(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    *,
    custom_hosts: set[str] | None = None,
    body: object = None,
    resumable_uris: dict[str, str] | None = None,
) -> ParsedStorageRequest | None:
    """Parse an HTTP(S) request targeting S3, GCS, R2, or a custom S3/GCS endpoint.

    Returns ``None`` if neither URL host nor Host header targets an object-storage endpoint.
    """
    parsed = urlsplit(url)
    url_host = _normalize_host(parsed.hostname or "")
    hdrs = {k.lower(): str(v) for k, v in (headers or {}).items()}
    hdr_host = _extract_host_from_header(hdrs)
    netloc = parsed.netloc.lower()
    qs = parse_qs(parsed.query, keep_blank_values=True)
    m = method.upper()
    path = parsed.path or "/"

    # Try URL hostname first; if unrecognized (e.g. direct IP connection with Host header), try Host header.
    candidates: list[tuple[str, str]] = []
    if url_host:
        candidates.append((url_host, netloc))
    if hdr_host and hdr_host != url_host:
        candidates.append((hdr_host, hdr_host))

    norm_custom = {h.strip().lower().rstrip(".") for h in (custom_hosts or set()) if h.strip()}

    # Pass 1: Match authoritative cloud endpoints (GCS, R2, S3) across URL host AND Host header
    # BEFORE falling back to custom_hosts, so direct-IP + spoofed cloud Host header is always caught.
    for host, _ in candidates:
        # 1. Google Cloud Storage (JSON, Upload, Download, Batch, XML, Regional, mTLS)
        if host in _GCS_HOSTS or _GCS_VHOST_RE.match(host) or _GCS_REGIONAL_RE.match(host):
            res = _parse_gcs_http(
                m, host, path, qs, hdrs, body=body, resumable_uris=resumable_uris
            )
            if res is not None:
                return res

        # 2. Cloudflare R2
        r2_match = _R2_HOST_RE.match(host)
        if r2_match:
            bucket = r2_match.group("bucket") or ""
            if bucket:
                return _classify_s3_rest(
                    "r2", bucket, path.lstrip("/"), m, qs, hdrs, region="auto", body=body
                )
            nb, nk, extras = _split_path_style(path)
            return _classify_s3_rest(
                "r2",
                nb,
                nk,
                m,
                qs,
                hdrs,
                region="auto",
                body=body,
                extra_raw_pairs=extras,
                already_decoded=True,
            )

        # 3. AWS S3 virtual-hosted-style, Outposts, MRAP, Express One Zone, Accelerate, Control
        v_match = _S3_VHOST_RE.match(host)
        if v_match:
            return _classify_s3_rest(
                "s3",
                v_match.group("bucket"),
                path.lstrip("/"),
                m,
                qs,
                hdrs,
                region=v_match.group("region") or "",
                body=body,
            )
        out_match = _S3_OUTPOSTS_RE.match(host)
        if out_match:
            return _classify_s3_rest(
                "s3",
                out_match.group("bucket"),
                path.lstrip("/"),
                m,
                qs,
                hdrs,
                region=out_match.group("region") or "",
                body=body,
            )
        mrap_match = _S3_MRAP_RE.match(host)
        if mrap_match:
            return _classify_s3_rest(
                "s3",
                mrap_match.group("bucket"),
                path.lstrip("/"),
                m,
                qs,
                hdrs,
                region="global",
                body=body,
            )
        ex_match = _S3_EXPRESS_RE.match(host)
        if ex_match:
            return _classify_s3_rest(
                "s3",
                ex_match.group("bucket"),
                path.lstrip("/"),
                m,
                qs,
                hdrs,
                region=ex_match.group("region") or "",
                body=body,
            )
        acc_match = _S3_ACCEL_RE.match(host)
        if acc_match:
            return _classify_s3_rest(
                "s3", acc_match.group("bucket"), path.lstrip("/"), m, qs, hdrs, region="", body=body
            )
        ctrl_match = _S3_CONTROL_RE.match(host)
        if ctrl_match:
            return _parse_s3_control_request(
                m, path, ctrl_match.group("region") or "", qs, hdrs
            )

        # 4. AWS S3 path-style
        p_match = _S3_PATH_RE.match(host)
        if p_match:
            nb, nk, extras = _split_path_style(path)
            return _classify_s3_rest(
                "s3",
                nb,
                nk,
                m,
                qs,
                hdrs,
                region=p_match.group("region") or "",
                body=body,
                extra_raw_pairs=extras,
                already_decoded=True,
            )

    # Pass 2: Custom S3/GCS endpoint (MinIO, LocalStack, fake-gcs-server, buckettrace proxy)
    for host, eff_netloc in candidates:
        if norm_custom and (host in norm_custom or eff_netloc in norm_custom):
            norm_route, _ = _normalize_http_route_path(path)
            is_gcs_route = norm_route == "/storage/v1/b" or norm_route.startswith(
                (
                    "/storage/v1/b/",
                    "/upload/storage/v1/b/",
                    "/download/storage/v1/b/",
                    "/batch/storage",
                )
            )
            if is_gcs_route:
                gcs_res = _parse_gcs_http(
                    m, host, path, qs, hdrs, body=body, resumable_uris=resumable_uris
                )
                if gcs_res is not None:
                    return gcs_res
            nb, nk, extras = _split_path_style(path)
            return _classify_s3_rest(
                "custom",
                nb,
                nk,
                m,
                qs,
                hdrs,
                region="local",
                body=body,
                extra_raw_pairs=extras,
                already_decoded=True,
            )

    return None


def _parse_gcs_http(
    method: str,
    host: str,
    path: str,
    qs: dict[str, list[str]],
    hdrs: dict[str, str],
    *,
    body: object = None,
    resumable_uris: dict[str, str] | None = None,
) -> ParsedStorageRequest | None:
    """Parse Google Cloud Storage JSON, Upload, Download, Batch, and XML REST endpoints."""
    reg_match = _GCS_REGIONAL_RE.match(host)
    region = reg_match.group("region") if reg_match else ""

    # Virtual-hosted XML API: <bucket>.storage.googleapis.com/<key>
    vhost = _GCS_VHOST_RE.match(host)
    if vhost:
        return _classify_s3_rest(
            "gcs", vhost.group("bucket"), path.lstrip("/"), method, qs, hdrs, region=region, body=body
        )

    norm_route, had_dotdot = _normalize_http_route_path(path)

    # Extract ALL raw pre-collapse bucket segments (/b/<seg>) when '..' appeared in the GCS route
    raw_dotdot_targets: list[str] = []
    if had_dotdot:
        raw_collapsed = re.sub(
            r"/+", "/", re.sub(r"%5[cC]", "/", (path or "/").replace("\\", "/"))
        )
        for raw_bkt_m in re.finditer(r"/b/([^/]+)", raw_collapsed):
            rb_raw = _decode_preserving_encoded_slash(raw_bkt_m.group(1))
            rb_clean, rb_bad, rb_extras = _sanitize_gcs_bucket(rb_raw)
            if rb_clean and f"gs://{rb_clean}/" not in raw_dotdot_targets:
                raw_dotdot_targets.append(f"gs://{rb_clean}/")
            for u_ex in rb_extras:
                if u_ex not in raw_dotdot_targets:
                    raw_dotdot_targets.append(u_ex)

    # GCS Batch API: /batch/storage/v1 (or traversed route containing /batch/storage) -> fail-closed
    if norm_route.startswith("/batch/storage") or "/batch/storage" in norm_route:
        sub_targets, any_unknown = _extract_gcs_batch_targets(body, hdrs)
        mut_uris = [u for _, u, is_mut in sub_targets if is_mut]
        for ru in raw_dotdot_targets:
            if ru not in mut_uris:
                mut_uris.append(ru)
        is_mut = bool(mut_uris) or any_unknown or not sub_targets
        first_uri = mut_uris[0] if mut_uris else (sub_targets[0][1] if sub_targets else "gs://")
        sp_first = urlsplit(first_uri) if "://" in first_uri else None
        bkt = sp_first.netloc if sp_first else ""
        key = sp_first.path.lstrip("/") if sp_first else ""
        return ParsedStorageRequest(
            provider="gcs",
            bucket=bkt,
            key=normalize_key(key),
            uri=first_uri,
            prefix=compute_prefix("gcs", bkt, key),
            operation="MUTATE_META" if is_mut else "GET",
            raw_operation="GCS batch",
            is_mutating=is_mut,
            region=region,
            target_uris=tuple(mut_uris or [first_uri]),
            key_unknown=any_unknown or not bool(sub_targets),
        )

    # GCS Bucket collection endpoint: /storage/v1/b (list or create bucket)
    if norm_route.rstrip("/") == "/storage/v1/b":
        is_mut = method not in {"GET", "HEAD"}
        bkt_name = ""
        if is_mut:
            bkt_name = _extract_gcs_object_name_from_body(body, hdrs)
        return ParsedStorageRequest(
            provider="gcs",
            bucket=bkt_name.lower(),
            key="",
            uri=build_canonical_uri("gcs", bkt_name, ""),
            prefix=compute_prefix("gcs", bkt_name, ""),
            operation="MUTATE_META" if is_mut else "LIST",
            raw_operation="GCS buckets.insert" if is_mut else "GCS buckets.list",
            is_mutating=is_mut,
            region=region,
            key_unknown=is_mut and not bool(bkt_name),
        )

    # JSON / Upload / Download API: /(upload/|download/)?storage/v1/b/<bucket>(/<rest>)?
    json_match = re.match(
        r"^/(?P<ep_prefix>(?:upload|download)/)?storage/v1/b/(?P<bucket>[^/]+)(?P<rest>/.*)?$",
        norm_route,
    )
    if json_match:
        bucket, bucket_invalid, bucket_extra_uris = _sanitize_gcs_bucket(json_match.group("bucket"))
        ep_prefix = json_match.group("ep_prefix") or ""
        is_upload_ep = ep_prefix == "upload/"
        is_download_ep = ep_prefix == "download/"
        rest = json_match.group("rest") or ""

        # Bucket-level sub-resources (/iam, /acl, /notificationConfigs, or bucket itself)
        if not rest or rest == "/" or not (rest == "/o" or rest.startswith("/o/")):
            is_mut = method not in {"GET", "HEAD"}
            op = (
                "DELETE"
                if method == "DELETE"
                else ("MUTATE_META" if is_mut else "HEAD")
            )
            uri_bkt = build_canonical_uri("gcs", bucket, "", already_decoded=True)
            targets_bkt = [uri_bkt]
            for u in bucket_extra_uris + raw_dotdot_targets:
                if u not in targets_bkt:
                    targets_bkt.append(u)
            return ParsedStorageRequest(
                provider="gcs",
                bucket=bucket,
                key="",
                uri=uri_bkt,
                prefix=compute_prefix("gcs", bucket, "", already_decoded=True),
                operation=op,
                raw_operation=f"GCS bucket.{method.lower()}",
                is_mutating=is_mut,
                region=region,
                target_uris=tuple(targets_bkt),
                key_unknown=bucket_invalid,
            )

        raw_obj = rest[3:] if rest.startswith("/o/") else ""
        obj_key = ""
        sub_action = ""
        extra_gcs_targets: list[tuple[str, str]] = []
        extra_raw_uris: list[str] = list(bucket_extra_uris)
        sub_action_unknown = bucket_invalid

        if raw_obj:
            if method == "POST" and (raw_obj.startswith("moveTo/") or "/moveTo/" in raw_obj):
                sub_action = "moveTo"
                if raw_obj.startswith("moveTo/"):
                    sub_action_unknown = True
                    mv_m = re.match(r"^moveTo/o(?:/(?P<do>.*))?$", raw_obj)
                    obj_key = _decode_encoded_slashes_only(mv_m.group("do") or "") if mv_m else ""
                else:
                    mv_match = re.match(r"^(?P<src>.+?)/moveTo/o(?:/(?P<do>.*))?$", raw_obj)
                    if mv_match:
                        src_key = _decode_encoded_slashes_only(mv_match.group("src") or "")
                        dst_key = _decode_encoded_slashes_only(mv_match.group("do") or "")
                        obj_key = dst_key
                        if src_key and bucket:
                            extra_gcs_targets.append((bucket, src_key))
                        if not src_key or not dst_key:
                            sub_action_unknown = True
                    else:
                        sub_action_unknown = True
            elif method == "POST" and (raw_obj.startswith("rewriteTo/") or "/rewriteTo/" in raw_obj):
                sub_action = "rewrite"
                if raw_obj.startswith("rewriteTo/"):
                    sub_action_unknown = True
                dst_match = re.search(r"(?:^|/)rewriteTo/b/(?P<db>[^/]+)/o(?:/(?P<do>.*))?$", raw_obj)
                if dst_match:
                    dst_bkt, dst_bad, dst_extras = _sanitize_gcs_bucket(dst_match.group("db"))
                    bucket = dst_bkt
                    extra_raw_uris.extend(dst_extras)
                    obj_key = _decode_encoded_slashes_only(dst_match.group("do") or "")
                    if dst_bad or not obj_key:
                        sub_action_unknown = True
                else:
                    sub_action_unknown = True
            elif method == "POST" and (raw_obj.startswith("copyTo/") or "/copyTo/" in raw_obj):
                sub_action = "copy"
                if raw_obj.startswith("copyTo/"):
                    sub_action_unknown = True
                dst_match = re.search(r"(?:^|/)copyTo/b/(?P<db>[^/]+)/o(?:/(?P<do>.*))?$", raw_obj)
                if dst_match:
                    dst_bkt, dst_bad, dst_extras = _sanitize_gcs_bucket(dst_match.group("db"))
                    bucket = dst_bkt
                    extra_raw_uris.extend(dst_extras)
                    obj_key = _decode_encoded_slashes_only(dst_match.group("do") or "")
                    if dst_bad or not obj_key:
                        sub_action_unknown = True
                else:
                    sub_action_unknown = True
            elif method == "POST" and (raw_obj == "compose" or raw_obj.endswith("/compose")):
                sub_action = "compose"
                obj_key = (
                    ""
                    if raw_obj == "compose"
                    else _decode_encoded_slashes_only(raw_obj[: -len("/compose")])
                )
                if not obj_key:
                    sub_action_unknown = True
            else:
                obj_key = _decode_encoded_slashes_only(raw_obj)

        upload_id = qs.get("upload_id", [""])[0]
        version_id = qs.get("generation", [""])[0]
        qs_names = [v for v in qs.get("name", []) if v]
        qs_name = qs_names[0] if qs_names else ""
        body_name = (
            _extract_gcs_object_name_from_body(body, hdrs)
            if method in {"POST", "PUT", "PATCH"}
            else ""
        )

        if not obj_key and qs_name:
            obj_key = qs_name
        if not obj_key and upload_id and resumable_uris and upload_id in resumable_uris:
            cached = resumable_uris[upload_id]
            p_cached = urlsplit(cached)
            if p_cached.netloc and not bucket_invalid:
                bucket = p_cached.netloc
            obj_key = p_cached.path.lstrip("/")
        if not obj_key and body_name:
            obj_key = body_name
        if not obj_key and "prefix" in qs and qs["prefix"]:
            obj_key = qs["prefix"][0]

        # Defense-in-depth: enforce ALL ?name= values AND JSON/multipart body "name"!
        if bucket:
            if body_name and body_name != obj_key:
                extra_gcs_targets.append((bucket, body_name))
            for qn in qs_names:
                if qn != obj_key:
                    extra_gcs_targets.append((bucket, qn))

        is_objects_collection = rest == "/o" or is_upload_ep
        key_unknown = sub_action_unknown

        if sub_action == "moveTo":
            op, raw_op, mut = "COPY", "GCS moveTo", True
        elif sub_action in {"rewrite", "copy"}:
            op, raw_op, mut = "COPY", f"GCS {sub_action}", True
        elif sub_action == "compose":
            op, raw_op, mut = "PUT", "GCS compose", True
        elif method == "GET":
            if is_objects_collection and not raw_obj:
                op, raw_op, mut = "LIST", "GCS objects.list", False
            elif qs.get("alt", [""])[0] == "media" or is_download_ep:
                if "range" in hdrs:
                    op, raw_op, mut = "GET_RANGE", "GCS objects.get(range)", False
                else:
                    op, raw_op, mut = "GET", "GCS objects.get(media)", False
            else:
                op, raw_op, mut = "HEAD", "GCS objects.get(metadata)", False
        elif method == "HEAD":
            op, raw_op, mut = "HEAD", "GCS HEAD", False
        elif method == "POST":
            if qs.get("uploadType", [""])[0] == "resumable" and not upload_id:
                op, raw_op, mut = "MPU_INIT", "GCS resumable.init", True
            else:
                op, raw_op, mut = "PUT", "GCS objects.insert", True
            if not obj_key:
                key_unknown = True
        elif method == "PUT":
            if upload_id:
                op, raw_op, mut = "MPU_UPLOAD", "GCS resumable.chunk", True
            else:
                op, raw_op, mut = "PUT", "GCS PUT", True
            if not obj_key:
                key_unknown = True
        elif method == "DELETE":
            op, raw_op, mut = "DELETE", "GCS objects.delete", True
        elif method == "PATCH":
            op, raw_op, mut = "MUTATE_META", "GCS objects.patch", True
        else:
            op, raw_op, mut = "MUTATE_META", f"GCS {method}", True

        bkt_norm, key_norm, uri, base_targets = _build_traversal_safe_targets(
            "gcs", bucket, obj_key, already_decoded=True
        )
        all_targets = list(base_targets)
        for eb, ek in extra_gcs_targets:
            _, _, _, et = _build_traversal_safe_targets("gcs", eb, ek, already_decoded=True)
            for u in et:
                if u not in all_targets:
                    all_targets.append(u)
        for ru in extra_raw_uris + raw_dotdot_targets:
            if ru not in all_targets:
                all_targets.append(ru)
            if obj_key and ru.endswith("/") and ru != "gs://":
                cand_with_key = ru + _normalize_decoded_key(obj_key)
                if cand_with_key not in all_targets:
                    all_targets.append(cand_with_key)

        return ParsedStorageRequest(
            provider="gcs",
            bucket=bkt_norm,
            key=key_norm,
            uri=uri,
            prefix=compute_prefix(
                "gcs", bkt_norm, key_norm, is_prefix=(op == "LIST"), already_decoded=True
            ),
            operation=op,
            raw_operation=raw_op,
            is_mutating=mut,
            region=region,
            upload_id=upload_id,
            version_id=version_id,
            target_uris=tuple(all_targets),
            key_unknown=key_unknown,
        )

    # Path-style GCS XML API (storage.googleapis.com/<bucket>/<key>)
    if host in {"storage.googleapis.com", "storage.mtls.googleapis.com", "storage.cloud.google.com"} or reg_match:
        if norm_route.startswith(("/storage/", "/upload/", "/download/", "/batch/")):
            # Fail closed on unrecognized mutating GCS API paths (e.g. /storage/v1/../...)
            if method not in {"GET", "HEAD", "OPTIONS"}:
                return ParsedStorageRequest(
                    provider="gcs",
                    bucket="",
                    key="",
                    uri="gs://",
                    prefix="gs://",
                    operation="MUTATE_META",
                    raw_operation=f"GCS {method}",
                    is_mutating=True,
                    region=region,
                    target_uris=tuple(["gs://"] + raw_dotdot_targets),
                    key_unknown=True,
                )
            return None
        nb, nk, extras = _split_path_style(path)
        if not nb:
            return None
        return _classify_s3_rest(
            "gcs",
            nb,
            nk,
            method,
            qs,
            hdrs,
            region=region,
            body=body,
            extra_raw_pairs=extras,
            already_decoded=True,
        )

    return None


def _classify_s3_rest(
    provider: str,
    bucket: str,
    key: str,
    method: str,
    qs: dict[str, list[str]],
    hdrs: dict[str, str],
    *,
    region: str,
    body: object = None,
    extra_raw_pairs: list[tuple[str, str]] | None = None,
    already_decoded: bool = False,
) -> ParsedStorageRequest:
    """Classify S3/R2/GCS-XML REST verbs and query parameters."""
    upload_id = qs.get("uploadId", [""])[0]
    version_id = qs.get("versionId", [""])[0] or qs.get("generation", [""])[0]
    prefix_param = qs.get("prefix", [""])[0]
    effective_key = key if key else prefix_param
    effective_decoded = already_decoded if key else True
    key_unknown = False
    extra_keys: list[str] = []

    if method == "HEAD":
        op, raw_op, mut = "HEAD", "HeadObject" if key else "HeadBucket", False
    elif method == "GET":
        if upload_id:
            op, raw_op, mut = "LIST", "ListParts", False
        elif not key and (set(qs.keys()) & _BUCKET_META_QUERY_KEYS):
            op, raw_op, mut = "HEAD", "GetBucketMetadata", False
        elif not key or "list-type" in qs or "delimiter" in qs or "prefix" in qs or "uploads" in qs:
            op, raw_op, mut = "LIST", "ListObjectsV2" if "list-type" in qs else "ListObjects", False
        elif set(qs.keys()) & {"tagging", "acl", "attributes", "location"}:
            op, raw_op, mut = "HEAD", "GetObjectMetadata", False
        elif "range" in hdrs:
            op, raw_op, mut = "GET_RANGE", "GetObject(Range)", False
        else:
            op, raw_op, mut = "GET", "GetObject", False
    elif method == "PUT":
        if "x-amz-copy-source" in hdrs or "x-goog-copy-source" in hdrs:
            op, raw_op, mut = "COPY", "CopyObject", True
        elif upload_id and "partNumber" in qs:
            op, raw_op, mut = "MPU_UPLOAD", "UploadPart", True
        elif set(qs.keys()) & _BUCKET_META_QUERY_KEYS:
            op, raw_op, mut = "MUTATE_META", "PutMetadata", True
        else:
            op, raw_op, mut = "PUT", "PutObject", True
    elif method == "POST":
        if "uploads" in qs:
            op, raw_op, mut = "MPU_INIT", "CreateMultipartUpload", True
        elif upload_id:
            op, raw_op, mut = "MPU_COMPLETE", "CompleteMultipartUpload", True
        elif "delete" in qs:
            op, raw_op, mut = "DELETE", "DeleteObjects", True
            parsed_keys = _extract_s3_delete_xml_keys(body)
            if parsed_keys:
                extra_keys = parsed_keys
                effective_key = parsed_keys[0]
                effective_decoded = True
            else:
                key_unknown = True
        else:
            op, raw_op, mut = "PUT", "PostObject", True
            if not effective_key:
                form_keys = _extract_s3_post_form_keys(body)
                if form_keys:
                    extra_keys = form_keys
                    effective_key = form_keys[0]
                    effective_decoded = True
                else:
                    key_unknown = True
    elif method == "DELETE":
        if upload_id:
            op, raw_op, mut = "MPU_ABORT", "AbortMultipartUpload", True
        else:
            op, raw_op, mut = "DELETE", "DeleteObject", True
    elif method == "PATCH":
        op, raw_op, mut = "MUTATE_META", "PatchObject", True
    else:
        op, raw_op, mut = "MUTATE_META", f"HTTP {method}", True

    bkt_norm, key_norm, uri, base_targets = _build_traversal_safe_targets(
        provider,
        bucket if already_decoded else unquote(bucket or ""),
        effective_key if effective_decoded else unquote(effective_key or ""),
        already_decoded=True,
    )
    all_targets = list(base_targets)
    for rb, rk in extra_raw_pairs or []:
        raw_u = _raw_uncollapsed_uri(provider, rb, rk, already_decoded=True)
        if raw_u not in all_targets:
            all_targets.append(raw_u)
    for ek in extra_keys:
        _, _, _, dt = _build_traversal_safe_targets(provider, bkt_norm, ek, already_decoded=True)
        for u in dt:
            if u not in all_targets:
                all_targets.append(u)

    return ParsedStorageRequest(
        provider=provider,
        bucket=bkt_norm,
        key=key_norm,
        uri=uri,
        prefix=compute_prefix(
            provider, bkt_norm, key_norm, is_prefix=(op == "LIST"), already_decoded=True
        ),
        operation=op,
        raw_operation=raw_op,
        is_mutating=mut,
        region=region,
        upload_id=upload_id,
        version_id=version_id,
        target_uris=tuple(all_targets),
        key_unknown=key_unknown,
    )
