"""Canonical object-storage URI parsing, traversal-safe normalization, and HTTP/SDK op mapping."""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Collection
from dataclasses import dataclass, replace
from typing import Any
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
    "CreateSession": ("HEAD", False),  # S3 Express: fetches temporary credentials for a bucket
    "GetObjectTagging": ("HEAD", False),
    "GetObjectAcl": ("HEAD", False),
    "GetBucketLocation": ("HEAD", False),
    "GetBucketAcl": ("HEAD", False),
    "GetBucketPolicy": ("HEAD", False),
    "GetBucketVersioning": ("HEAD", False),
    "GetObject": ("GET", False),
    "SelectObjectContent": ("GET", False),
    "WriteGetObjectResponse": ("GET", False),  # Object Lambda: answers the caller, not a bucket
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
    rf"^(?P<bucket>[a-z0-9][a-z0-9._\-]{{1,253}}[a-z0-9])\."  # Old buckets may contain "_"
    rf"s3(?:(?:-fips|-accesspoint(?:-fips)?|-object-lambda(?:-fips)?)?(?:[.\-](?:dualstack\.)?(?P<region>{_AWS_REGION}))?|-external-1)"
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
    rf"^s3(?:(?:-fips|-accesspoint(?:-fips)?|-object-lambda(?:-fips)?|-outposts)?(?:[.\-](?:dualstack\.)?(?P<region>{_AWS_REGION}))?|-external-1)"
    rf"\.{_AWS_SUFFIX}$",
    re.IGNORECASE,
)
_S3_ACCEL_RE = re.compile(
    rf"^(?P<bucket>[a-z0-9][a-z0-9.\-]{{1,61}}[a-z0-9])\.s3-accelerate(?:\.dualstack)?\.{_AWS_SUFFIX}$",
    re.IGNORECASE,
)
# PrivateLink: bucket.vpce-<id>.s3.<region>.vpce.amazonaws.com/<bucket>/<key>, or <bucket>.bucket.vpce-...
_S3_VPCE_RE = re.compile(
    rf"^(?:(?P<bucket>[a-z0-9][a-z0-9.\-]{{1,61}}[a-z0-9])\.)?(?P<kind>bucket|accesspoint|control)\.vpce-[a-z0-9\-]+\."
    rf"s3\.(?P<region>{_AWS_REGION})\.vpce\.{_AWS_SUFFIX}$",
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
    r"^(?P<bucket>[a-z0-9][a-z0-9._\-]{1,220}[a-z0-9])\.(?:storage|commondatastorage)\.googleapis\.com$",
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
        "commondatastorage.googleapis.com",  # The first name of the service, still answered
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
    deny_only_uris: tuple[str, ...] = ()  # The same objects under s3://, for R2 and GCS reached over the S3 API
    whole_tree: bool = False  # True when everything under the key is affected (recursive delete)
    bucket_hidden: bool = False  # True for access points, whose name says nothing about the bucket

    def effective_targets(self) -> tuple[str, ...]:
        if self.target_uris:
            return self.target_uris
        return (self.uri,)


def _s3_names(provider: str, uris: tuple[str, ...]) -> tuple[str, ...]:
    """``r2://b/k`` -> ``s3://b/k``: with an S3 client, people write their deny rules as ``s3://``."""
    if provider not in {"r2", "gcs"}:
        return ()
    return tuple(f"s3://{u.split('://', 1)[1]}" for u in uris if "://" in u)


def _is_access_point(bucket: str) -> bool:
    b = bucket.lower()
    return b.startswith("arn:") or b.endswith(("-s3alias", "--ol-s3"))


def _normalize_host(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


def _host_header(hdrs: dict[str, str]) -> tuple[str, str]:
    """The name in the ``Host`` header, without and with its port."""
    raw = (hdrs.get("host") or "").strip().lower()
    name, port = _split_port(raw)
    host = _normalize_host(name.strip("[]"))
    return (host, f"{f'[{host}]' if ':' in host else host}:{port}" if port else host)


_ENC_SLASH_SENTINEL = "\x00BT_ENC_SLASH\x00"


# ``%2F`` with any number of extra encoding rounds: %2F, %252F, %25252F, ...
_ANY_ENC_SLASH_RE = re.compile(r"%((?:25)*)(2[fF])")


def _decode_preserving_encoded_slash(seg: str) -> str:
    """Percent-decode one URL path segment, but keep an encoded slash as ``%2F``.

    A literal ``%2F`` in the name (sent as ``%252F``) stays ``%252F``, so that the last step,
    ``_decode_encoded_slashes_only``, can tell the two apart.
    """
    if "%" not in seg:
        return seg
    masked = unquote(re.sub(r"%2[fF]", _ENC_SLASH_SENTINEL, seg))
    literal = _ANY_ENC_SLASH_RE.sub(r"%25\1\2", masked)
    return literal.replace(_ENC_SLASH_SENTINEL, "%2F")


def _decode_encoded_slashes_only(seg: str) -> str:
    """Undo what ``_decode_preserving_encoded_slash`` kept back on a GCS object segment."""
    return _ANY_ENC_SLASH_RE.sub(lambda m: f"%{m[1][2:]}{m[2]}" if m[1] else "/", seg or "")


def _split_canonical(uri: str) -> tuple[str, str]:
    """``gs://bucket/key`` -> ``(bucket, key)``. A URL parser would cut the key at ``?`` or ``#``."""
    bucket, _, key = uri.partition("://")[2].partition("/")
    return (bucket, key)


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
        or bool(re.search(r"%(?:25)*(?:2[fF]|5[cC])", seg))
    )
    if not has_suspicious:
        return (seg.lower(), False, [])

    # Extract both raw and collapsed candidate buckets for defense-in-depth policy checks
    targets: list[str] = []
    # Decode slashes/backslashes (including doubly-encoded %252f -> %2f -> /) purely to discover all hidden targets
    unfolded = re.sub(r"%(?:25)*(?:2[fF]|5[cC])", "/", seg.replace("\\", "/"))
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


def _exact_uri(provider: str, bucket: str, key: str) -> str:
    """The URI of an object under exactly this name, nothing cleaned up."""
    return f"{CANONICAL_SCHEME.get(provider, 's3')}://{bucket}/{key}" if bucket else (
        f"{CANONICAL_SCHEME.get(provider, 's3')}://"
    )


def _has_dot_segments(key: str) -> bool:
    return any(seg in {".", ".."} for seg in key.replace("\\", "/").split("/"))


def _build_traversal_safe_targets(
    provider: str, raw_bucket: str, raw_key: str, *, already_decoded: bool = False
) -> tuple[str, str, str, tuple[str, ...]]:
    """Return ``(bucket, key, uri, target_uris)``.

    An object store takes ``/a``, ``a//b``, and ``a/../b`` as they are, while people and some servers
    clean such names up. Rules have to agree with both readings, so both are targets.
    """
    b = (raw_bucket if already_decoded else unquote(raw_bucket or "")).strip().lower()
    exact_key = raw_key if already_decoded else unquote(raw_key or "")
    clean_key = _normalize_decoded_key(exact_key)
    exact, clean = _exact_uri(provider, b, exact_key), _exact_uri(provider, b, clean_key)
    if _has_dot_segments(exact_key):
        return (b, clean_key, clean, (clean, exact))
    return (b, exact_key, exact, (exact,) if exact == clean else (exact, clean))


def _split_path_style(raw_path: str) -> tuple[str, str, list[tuple[str, str]]]:
    """Decode a path-style URL path ONCE and split it into ``(bucket, key)``.

    With ``..`` in it, a server may read another bucket out of the path than the one it starts with.
    The third value then holds the names as they were written.
    """
    plain = unquote(raw_path or "/").lstrip("/")
    if "\\" in plain.partition("/")[0]:
        plain = plain.replace("\\", "/").lstrip("/")
    bucket, _, key = plain.partition("/")
    if not _has_dot_segments(plain):
        return (bucket, key, [])
    slashes = plain.replace("\\", "/")
    collapsed = posixpath.normpath("/" + slashes).lstrip("/")
    if slashes.endswith("/") and collapsed:
        collapsed += "/"
    clean_bucket, _, clean_key = collapsed.partition("/")
    return (clean_bucket, clean_key, [(bucket, key)] if bucket not in {"", ".", ".."} else [])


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
    # Parses local SDK-generated S3 Delete XML bodies only (no external network DTDs).
    import xml.etree.ElementTree as ET  # nosec B405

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
    # The server puts the name of the uploaded file there, without its folder
    file = re.search(rb'\bfilename\s*=\s*"([^"\r\n]+)"', head)
    if file is None:
        return keys
    name = re.split(r"[\\/]", file.group(1).decode("utf-8", errors="ignore"))[-1]
    return [key.replace(_FILE_NAME, name) for key in keys]


_FILE_NAME = "${filename}"  # In the key of a form, as in "uploads/${filename}"
_HEADERS_WITH_A_PATH = frozenset({"x-amz-rename-source", "x-amz-copy-source", "x-goog-copy-source"})


def fold_header_pair(hdrs: dict[str, str], key: str, value: str) -> None:
    """Add a header. One that comes twice keeps both values, because servers may go by either of them."""
    name = key.strip().lower()
    if name in hdrs:
        value = f"{hdrs[name]}{chr(0) if name in _HEADERS_WITH_A_PATH else ', '}{value}"
    if name:
        hdrs[name] = value


def _extract_gcs_batch_targets(
    body: object, hdrs: dict[str, str]
) -> tuple[list[tuple[str, str, bool]], bool, bool]:
    """Inspect a GCS /batch/storage/v1 multipart body for ALL sub-requests (fail-closed).

    Returns ``(parsed_targets, any_key_unknown_or_unparsed, any_whole_tree)``.
    """
    raw = _body_to_bytes(body)
    if not raw:
        return ([], True, False)

    req_line_re = re.compile(
        rb"(?m)^([A-Z]{3,10})\s+(https?://[^\s]+|/[^\s]+)(?:\s+HTTP/\d(?:\.\d)?)?\s*\r?$"
    )

    # Split multipart/mixed parts by RFC 2046 boundary (supports quoted boundaries with ';')
    ctype = hdrs.get("content-type") or ""
    found_names = re.findall(r'boundary\s*=\s*(?:"([^"]+)"|([^;,\s]+))', ctype, re.IGNORECASE)
    boundaries = {quoted or plain for quoted, plain in found_names}
    if len(boundaries) > 1:
        return ([], True, True)  # Nobody knows by which of them the server goes
    raw_parts = [raw]
    if boundaries:
        before, *chunks = raw.split(b"--" + boundaries.pop().encode("ascii", errors="ignore"))
        raw_parts = [c for c in chunks if c.strip() and not c.lstrip().startswith(b"--")]
        if any(req_line_re.search(c) for c in (before, *chunks) if c not in raw_parts):
            return ([], True, True)  # A request where none belongs

    found: list[tuple[str, str, bool]] = []
    any_unknown = not bool(raw_parts)
    any_whole_tree = False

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

            for reading in _with_and_without_fragment(sub_target):
                sp = urlsplit(reading)
                is_absolute = reading.lower().startswith(("http://", "https://"))
                sub_host = _normalize_host(is_absolute and sp.hostname or "storage.googleapis.com")
                sub_qs = parse_qs(sp.query, keep_blank_values=True)
                parsed = _parse_gcs_http(sub_method, sub_host, sp.path or "/", sub_qs, sub_hdrs, body=sub_body)
                if parsed is not None:
                    any_unknown = any_unknown or parsed.key_unknown
                    any_whole_tree = any_whole_tree or parsed.whole_tree
                    for u in parsed.effective_targets():
                        found.append((parsed.operation, u, parsed.is_mutating))
                else:
                    is_mut = sub_method not in {"GET", "HEAD", "OPTIONS"}
                    any_unknown = any_unknown or is_mut
                    found.append(("MUTATE_META" if is_mut else "GET", "gs://", is_mut))
    return (found, any_unknown, any_whole_tree)


def _rename_source(header: str, bucket: str) -> tuple[str, str]:
    """The key in ``x-amz-rename-source``, and the whole text if it starts with the name of the bucket.

    That name may as well be a folder in the bucket, so rules against writing look at both.
    """
    source = unquote(header).lstrip("/")
    if bucket and source.lower().startswith(f"{bucket.lower()}/"):
        return (source[len(bucket) + 1 :], source)
    return (source, "")


def classify_botocore_operation(
    operation_name: str,
    api_params: dict[str, object] | None = None,
    *,
    endpoint_url: str = "",
    region: str = "",
) -> ParsedStorageRequest:
    """Convert a botocore S3 API call into a canonical ParsedStorageRequest.

    The parameters are the real names. A key such as ``ts=00%3A00`` (Spark and Hive partitions)
    contains a percent sign, so nothing here may be decoded.
    """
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
    op, is_mutating = BOTOCORE_OP_MAP.get(operation_name, ("MUTATE_META", True))
    raw_key = str(params.get("Key") or ("" if is_mutating else params.get("Prefix")) or "")
    extra_targets: list[str] = []
    only_denied: tuple[str, ...] = ()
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
                    _, _, _, tlist = _build_traversal_safe_targets(
                        provider, raw_bucket, k, already_decoded=True
                    )
                    for u in tlist:
                        if u not in extra_targets:
                            extra_targets.append(u)
            else:
                key_unknown = True
        else:
            key_unknown = True

    if operation_name == "RenameObject":
        # The source disappears, so it counts as written too
        source, or_else = _rename_source(str(params.get("RenameSource") or ""), raw_bucket)
        extra_targets = list(_build_traversal_safe_targets(provider, raw_bucket, source, already_decoded=True)[3])
        only_denied = (_exact_uri(provider, raw_bucket, or_else),) if or_else else ()
    # Lifecycle rules, policies, or deleting the bucket reach every object in it
    whole_tree = is_mutating and not raw_key and not key_unknown and operation_name != "CreateBucket"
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
            whole_tree = not raw_key and not key_unknown

    bucket, norm_key, uri, base_targets = _build_traversal_safe_targets(
        provider, raw_bucket, raw_key, already_decoded=True
    )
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
        deny_only_uris=(*_s3_names(provider, tuple(all_targets)), *only_denied),
        bucket_hidden=_is_access_point(bucket),
        whole_tree=whole_tree,
    )


_ACCESS_POINT_ARN_RE = re.compile(
    r"arn:[^:]*:s3(?:-object-lambda|-outposts)?:[^:]*:(?P<account>\d*):"
    r"(?:outpost[/:](?P<outpost>[^/:]+)[/:])?accesspoint[/:](?P<name>[^/:]+)"
)


def access_point_name(bucket: str) -> str:
    """What an SDK writes into the host name for the access point with the ARN ``bucket``, or ``""``."""
    found = _ACCESS_POINT_ARN_RE.fullmatch(bucket)
    if found is None:
        return ""
    if found["name"].endswith(".mrap"):
        return found["name"].removesuffix(".mrap").lower()
    return f"{found['name']}-{found['account']}{'.' if found['outpost'] else ''}{found['outpost'] or ''}".lower()


def describe_native_write(
    provider: str, operation: str, bucket: str, key: str, *, endpoint: str = "", tree: bool = False
) -> ParsedStorageRequest:
    """Describe a write that a native client is about to make, from its bucket and key.

    ``tree`` marks deletes that remove everything under ``key``, whatever the objects are called.
    """
    names = {"PUT": "PutObject", "COPY": "CopyObject", "DELETE": "DeleteObject"}
    # pyarrow sends `scratch/../prod/x` as it is, and a server may read it as `prod/x`
    elsewhere: tuple[str, ...] = ()
    if _has_dot_segments(f"{bucket}/{key}"):
        other_bucket, other_key, _ = _split_path_style(f"{bucket}/{key}")
        elsewhere = _build_traversal_safe_targets(provider, other_bucket, other_key, already_decoded=True)[3]
        elsewhere = elsewhere if other_bucket else (f"{CANONICAL_SCHEME.get(provider, 's3')}://",)
    lost = bool(elsewhere) and elsewhere[0].endswith("://")
    if provider == "s3":
        url = endpoint if "://" in endpoint or not endpoint else f"https://{endpoint}"
        parsed = classify_botocore_operation(
            names[operation], {"Bucket": bucket, "Key": key}, endpoint_url=url
        )
        uris = tuple(dict.fromkeys((*parsed.effective_targets(), *elsewhere)))
        return replace(
            parsed,
            raw_operation=f"pyarrow {operation}",
            target_uris=uris,
            deny_only_uris=_s3_names(parsed.provider, uris),
            key_unknown=parsed.key_unknown or lost,
            whole_tree=tree,
        )
    b, norm_key, uri, targets = _build_traversal_safe_targets(provider, bucket, key, already_decoded=True)
    uris = tuple(dict.fromkeys((*targets, *elsewhere)))
    return ParsedStorageRequest(
        provider=provider,
        bucket=b,
        key=norm_key,
        uri=uri,
        prefix=compute_prefix(provider, b, norm_key, already_decoded=True),
        operation=operation,
        raw_operation=f"pyarrow {operation}",
        is_mutating=True,
        target_uris=uris,
        key_unknown=not b or lost,
        whole_tree=tree,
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
    m_bkt = re.search(r"/(?P<kind>bucket|accesspoint)/(?P<name>[^/]+)", norm_route)
    bucket = unquote(m_bkt.group("name")).lower() if m_bkt else ""
    is_ap = bool(m_bkt and m_bkt.group("kind") == "accesspoint")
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
        bucket_hidden=is_ap,
        whole_tree=is_mut,
    )


def parse_http_storage_request(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    *,
    custom_hosts: set[str] | None = None,
    body: object = None,
    resumable_uris: dict[str, str] | None = None,
    buckets: Collection[str] = (),
) -> ParsedStorageRequest | None:
    """Parse an HTTP(S) request targeting S3, GCS, R2, or a custom S3/GCS endpoint.

    ``buckets`` are the names an SDK was given for this request, if one sends it. Returns ``None`` if
    neither URL host nor Host header targets an object-storage endpoint.
    """
    readings = _with_and_without_fragment(url)
    if len(readings) > 1:
        options: dict[str, Any] = dict(
            custom_hosts=custom_hosts, body=body, resumable_uris=resumable_uris, buckets=buckets
        )
        found = [parse_http_storage_request(method, one, headers, **options) for one in readings]
        return _agree([one for one in found if one is not None])
    parsed = urlsplit(url)
    url_host = _normalize_host(parsed.hostname or "")
    hdrs: dict[str, str] = {}
    for k, v in (headers or {}).items():
        fold_header_pair(hdrs, str(k), str(v))
    netloc = parsed.netloc.lower()
    qs = parse_qs(parsed.query, keep_blank_values=True)
    m = method.upper()
    path = parsed.path or "/"

    # A server goes by the Host header, and the connection by the address. They differ when somebody
    # connects to an address of the server itself, so the rules have to agree with both.
    candidates = {url_host: netloc} if url_host else {}
    for one_header in (hdrs.get("host") or "").split(","):  # More than one when it was sent twice
        hdr_host, hdr_netloc = _host_header({"host": one_header.strip()})
        if hdr_host:
            candidates.setdefault(hdr_host, hdr_netloc)
    norm_custom = {h.strip().lower().rstrip(".") for h in (custom_hosts or set()) if h.strip()}
    default_port = "443" if parsed.scheme.lower() == "https" else "80"

    def in_the_cloud(host: str) -> ParsedStorageRequest | None:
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
                    "r2", bucket, path.removeprefix("/"), m, qs, hdrs, region="auto", body=body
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
        vpce = _S3_VPCE_RE.match(host)
        if vpce and vpce.group("kind").lower() == "control":
            return _parse_s3_control_request(m, path, vpce.group("region"), qs, hdrs)
        if vpce and vpce.group("bucket"):
            return _classify_s3_rest(
                "s3",
                vpce.group("bucket"),
                path.removeprefix("/"),
                m,
                qs,
                hdrs,
                region=vpce.group("region"),
                body=body,
                bucket_hidden=vpce.group("kind").lower() == "accesspoint",
            )
        if vpce:
            nb, nk, extras = _split_path_style(path)
            return _classify_s3_rest(
                "s3",
                nb,
                nk,
                m,
                qs,
                hdrs,
                region=vpce.group("region"),
                body=body,
                extra_raw_pairs=extras,
                already_decoded=True,
                bucket_hidden=vpce.group("kind").lower() == "accesspoint",
            )
        v_match = _S3_VHOST_RE.match(host)
        if v_match and ".s3-object-lambda" in host and (m, path) == ("POST", "/WriteGetObjectResponse"):
            return classify_botocore_operation("WriteGetObjectResponse", region=v_match.group("region") or "")
        if v_match:
            v_region = v_match.group("region") or ("us-east-1" if ".s3-external-1." in host else "")
            return _classify_s3_rest(
                "s3",
                v_match.group("bucket"),
                path.removeprefix("/"),
                m,
                qs,
                hdrs,
                region=v_region,
                body=body,
                bucket_hidden=".s3-accesspoint" in host or ".s3-object-lambda" in host,
            )
        out_match = _S3_OUTPOSTS_RE.match(host)
        if out_match:
            return _classify_s3_rest(
                "s3",
                out_match.group("bucket"),
                path.removeprefix("/"),
                m,
                qs,
                hdrs,
                region=out_match.group("region") or "",
                body=body,
                bucket_hidden=True,
            )
        mrap_match = _S3_MRAP_RE.match(host)
        if mrap_match:
            return _classify_s3_rest(
                "s3",
                mrap_match.group("bucket"),
                path.removeprefix("/"),
                m,
                qs,
                hdrs,
                region="global",
                body=body,
                bucket_hidden=True,
            )
        ex_match = _S3_EXPRESS_RE.match(host)
        if ex_match:
            return _classify_s3_rest(
                "s3",
                ex_match.group("bucket"),
                path.removeprefix("/"),
                m,
                qs,
                hdrs,
                region=ex_match.group("region") or "",
                body=body,
            )
        acc_match = _S3_ACCEL_RE.match(host)
        if acc_match:
            return _classify_s3_rest(
                "s3", acc_match.group("bucket"), path.removeprefix("/"), m, qs, hdrs, region="", body=body
            )
        ctrl_match = _S3_CONTROL_RE.match(host)
        if ctrl_match:
            return _parse_s3_control_request(
                m, path, ctrl_match.group("region") or "", qs, hdrs
            )

        # 4. AWS S3 path-style
        p_match = _S3_PATH_RE.match(host)
        if p_match:
            p_region = p_match.group("region") or ("us-east-1" if host.startswith("s3-external-1.") else "")
            nb, nk, extras = _split_path_style(path)
            return _classify_s3_rest(
                "s3",
                nb,
                nk,
                m,
                qs,
                hdrs,
                region=p_region,
                body=body,
                extra_raw_pairs=extras,
                already_decoded=True,
            )
        return None

    def on_a_custom_host(host: str, eff_netloc: str) -> ParsedStorageRequest | None:
        # MinIO, LocalStack, fake-gcs-server, buckettrace proxy
        port = _split_port(eff_netloc.rpartition("@")[2])[1] or default_port
        with_port = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        if not norm_custom & {host, f"[{host}]", eff_netloc, with_port}:
            names = _buckets_in_custom_host(host, port, norm_custom, buckets)
            if names:
                others = [
                    (name, unquote(path.removeprefix("/"))) if name else _split_path_style(path)[:2]
                    for name in names[1:]
                ]
                in_path = names[0] == ""
                nb, nk, extras = _split_path_style(path) if in_path else (names[0], path.removeprefix("/"), [])
                return _classify_s3_rest(
                    "custom",
                    nb,
                    nk,
                    m,
                    qs,
                    hdrs,
                    region="local",
                    body=body,
                    extra_raw_pairs=[*extras, *others],
                    already_decoded=in_path,
                )
        else:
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

    # Well-known hosts first: their readings know the provider and the region
    in_cloud = {host: one for host in candidates if (one := in_the_cloud(host)) is not None}
    elsewhere = {host: port for host, port in candidates.items() if host not in in_cloud and norm_custom}
    on_custom = [one for host, port in elsewhere.items() if (one := on_a_custom_host(host, port)) is not None]
    return _agree([*in_cloud.values(), *on_custom])


def _with_and_without_fragment(url: str) -> tuple[str, ...]:
    """Most clients leave out ``#`` and what follows it. ``http.client`` sends it, as a part of the name."""
    return (url.partition("#")[0], url.replace("#", "%23")) if "#" in url else (url,)


# Some servers put a service name in front of their domain, as in bucket.s3.us-west-004.example.com
_SERVICE_NAME_RE = re.compile(r"(?:^|\.)s3(?P<rest>[.-][a-z0-9.-]+)?$")
_CUSTOM_HOST_RE = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?|\[[0-9a-f:.]+\])(?::\d{1,5})?")


def normalize_custom_host(host_or_url: str) -> str:
    """``http://minio.internal:9000/`` -> ``minio.internal:9000``, as people copy it from an endpoint."""
    text = host_or_url.strip().lower()
    if "://" in text:
        text = urlsplit(text).netloc.rpartition("@")[2] + urlsplit(text).path
    text = text.removesuffix("/").removeprefix("*.")
    name, colon, port = text.rpartition(":") if re.search(r":\d+$", text) else (text, "", "")
    text = f"{name.rstrip('.')}{colon}{port}"
    if _CUSTOM_HOST_RE.fullmatch(text) is None:
        raise ValueError(
            f"custom host {host_or_url!r} is not understood. Give the name of the server and, if it has "
            "one, its port, such as minio.internal or 127.0.0.1:9000"
        )
    return text


def _agree(found: list[ParsedStorageRequest]) -> ParsedStorageRequest | None:
    """One request for all readings of it, which touches whatever one of them touches."""
    if len(found) < 2 or all(one == found[0] for one in found):
        return found[0] if found else None
    return replace(
        found[0],
        target_uris=tuple(dict.fromkeys(uri for one in found for uri in one.effective_targets())),
        deny_only_uris=tuple(dict.fromkeys(uri for one in found for uri in one.deny_only_uris)),
        is_mutating=any(one.is_mutating for one in found),
        key_unknown=any(one.key_unknown for one in found),
        whole_tree=any(one.whole_tree for one in found),
        bucket_hidden=any(one.bucket_hidden for one in found),
    )


def _split_port(netloc: str) -> tuple[str, str]:
    name, colon, port = netloc.rpartition(":")
    return (name, port) if colon and not port.endswith("]") else (netloc, "")


def _buckets_in_custom_host(host: str, port: str, custom_hosts: set[str], buckets: Collection[str]) -> list[str]:
    """``prod-lake.minio.internal`` -> ``prod-lake`` when ``minio.internal`` is a known storage host.

    ``data.s3.minio.internal`` may mean the bucket ``data.s3`` or, with a service name, the bucket ``data``.
    Both are returned then, the likely one first, and ``""`` for a bucket that stands in the path.
    ``buckets`` are the names an SDK was given, which settle it.
    """
    for known in sorted(custom_hosts, key=len, reverse=True):
        known_host, known_port = _split_port(known)
        if not known_host or not host.endswith(f".{known_host}") or known_port not in {"", port}:
            continue
        name = host[: -len(known_host) - 1]
        found = _SERVICE_NAME_RE.search(name)
        if found is None:
            return [name]
        without_service = name[: found.start()]
        for given in (name, without_service):
            if given in buckets:
                return [given]
        if buckets and not without_service:
            return [""]
        # `s3-prod` looks like a bucket, and `s3` or `s3.dc1` like a service
        is_label = not (found["rest"] or "").startswith("-") or re.search(r"-\d+$", name)
        return [without_service, name] if is_label else [name, without_service]
    return []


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
            "gcs", vhost.group("bucket"), path.removeprefix("/"), method, qs, hdrs, region=region, body=body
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
        sub_targets, any_unknown, any_whole_tree = _extract_gcs_batch_targets(body, hdrs)
        mut_uris = [u for _, u, is_mut in sub_targets if is_mut]
        for ru in raw_dotdot_targets:
            if ru not in mut_uris:
                mut_uris.append(ru)
        is_mut = bool(mut_uris) or any_unknown or not sub_targets
        first_uri = mut_uris[0] if mut_uris else (sub_targets[0][1] if sub_targets else "gs://")
        bkt, key = _split_canonical(first_uri)
        return ParsedStorageRequest(
            provider="gcs",
            bucket=bkt,
            key=key,
            uri=first_uri,
            prefix=compute_prefix("gcs", bkt, key, already_decoded=True),
            operation="MUTATE_META" if is_mut else "GET",
            raw_operation="GCS batch",
            is_mutating=is_mut,
            region=region,
            target_uris=tuple(mut_uris or [first_uri]),
            key_unknown=any_unknown or not bool(sub_targets),
            whole_tree=any_whole_tree,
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
            uri=build_canonical_uri("gcs", bkt_name, "", already_decoded=True),
            prefix=compute_prefix("gcs", bkt_name, "", already_decoded=True),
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
                whole_tree=is_mut,  # Bucket settings, folder renames, and managed-folder deletes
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
            cached_bucket, obj_key = _split_canonical(resumable_uris[upload_id])
            if cached_bucket and not bucket_invalid:
                bucket = cached_bucket
        if not obj_key and body_name:
            obj_key = body_name
        if method == "GET" and not obj_key and "prefix" in qs and qs["prefix"]:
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
    if host in {"storage.googleapis.com", "storage.mtls.googleapis.com", "storage.cloud.google.com", "commondatastorage.googleapis.com"} or reg_match:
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
    bucket_hidden: bool = False,
) -> ParsedStorageRequest:
    """Classify S3/R2/GCS-XML REST verbs and query parameters."""
    upload_id = qs.get("uploadId", [""])[0]
    version_id = qs.get("versionId", [""])[0] or qs.get("generation", [""])[0]
    prefix_param = qs.get("prefix", [""])[0] if method == "GET" else ""
    effective_key = key if key else prefix_param
    effective_decoded = already_decoded if key else True
    key_unknown = False
    extra_keys: list[str] = []

    if method == "HEAD":
        op, raw_op, mut = "HEAD", "HeadObject" if key else "HeadBucket", False
    elif method == "GET":
        if "session" in qs and not key:
            op, raw_op, mut = "HEAD", "CreateSession", False
        elif upload_id:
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
        elif "select" in qs and key:
            op, raw_op, mut = "GET", "SelectObjectContent", False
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
                    key_unknown = any(_FILE_NAME in key for key in form_keys)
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
        raw_u = _exact_uri(provider, rb.strip().lower(), rk)
        if raw_u not in all_targets:
            all_targets.append(raw_u)
    if mut and not bkt_norm:
        key_unknown = True
    only_denied: tuple[str, ...] = ()
    rename_source = hdrs.get("x-amz-rename-source", "")
    if "renameObject" in qs and rename_source:
        sources = [_rename_source(one, bkt_norm) for one in rename_source.split(chr(0))]
        key_unknown = key_unknown or len(sources) > 1
        extra_keys += [source for source, _ in sources]
        only_denied = tuple(_exact_uri(provider, bkt_norm, or_else) for _, or_else in sources if or_else)
    # PUT on a bucket without any sub-resource creates it; everything else reaches all its objects
    creates_bucket = method == "PUT" and not qs
    whole_tree = mut and not effective_key and not key_unknown and not creates_bucket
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
        deny_only_uris=(*(_s3_names(provider, tuple(all_targets)) if provider == "r2" else ()), *only_denied),
        bucket_hidden=bucket_hidden or (provider == "s3" and _is_access_point(bkt_norm)),
        whole_tree=whole_tree,
    )
