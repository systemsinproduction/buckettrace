# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `0.1.x` | No. Its write guard and receipts have known gaps, see the changelog. |

## Security Invariants & Threat Model

`buckettrace` is designed for fail-closed CI and single-user local data-engineering environments (preventing accidental production writes and hidden API bills in trusted developer/CI code; cloud IAM and bucket policies remain the authoritative security boundary against hostile or untrusted code):

1. **Zero third-party runtime dependencies:** Uses Python `>=3.11` stdlib only.
2. **Zero telemetry & zero network egress:** `buckettrace` never phones home; generated HTML reports embed all CSS/JS inline with a strict `Content-Security-Policy` (`default-src 'none'`).
3. **Traversal-safe & redirect-safe write guard:** Object keys and GCS/S3 routes are normalized (`..` and `//` resolved inside the bucket boundary, URLs decoded exactly once) prior to evaluating `--deny-write` and `--allow-write` rules, and `307`/`308` redirect hops are re-evaluated before leaving the host. Deny rules ignore letter case, match keys with line breaks, and block writes through access points, whose names do not reveal the bucket.
4. **Loopback-only proxy & SSRF defense:** `StorageEndpointProxy` binds exclusively to `127.0.0.1`/`::1`, rejects foreign `Host` headers, pins resolved IPs per socket to eliminate DNS rebinding, enforces strict HTTP/1.1 framing, and refuses cloud metadata upstream hosts (`169.254.169.254`, `168.63.129.16`, `100.100.100.200`, `fd00:ec2::254`, `64:ff9b::/96`, `metadata.google.internal`). Because loopback `127.0.0.1` is shared among local processes on the same host, `--proxy-upstream` is intended for single-user dev machines and isolated CI runners.
5. **Deterministic SHA-256 integrity receipts:** Receipts verify that every Python process loaded the hooks, that buckettrace noticed no program or native engine outside its checks, `enforce` mode, active write guards, and zero protected writes via an unkeyed SHA-256 checksum. They list every exception accepted with `--allow-untraced`; pair receipts with CI artifact provenance/signing and cloud IAM for adversarial audit environments.
6. **What cannot be prevented:** programs such as `curl` or `aws`, Python whose `PYTHONPATH` a Makefile or script replaced, native engines such as DuckDB and Polars, Python started with `-I`, `-E`, or `-S`, and worker processes that were running before the guard can write without being checked. buckettrace detects them, marks the run `INCOMPLETE`, and exits `2` when write rules are on, but only after they ran. Python code that opens network sockets itself instead of using a supported HTTP client is not detected, and code that sets out to avoid detection can do so.
7. **Trace files:** each process writes its calls to a private temporary directory (`0600` files), which is deleted when the guard ends, unless a service that the run started still needs it. A trace that is damaged or cannot be written makes the run fail.
8. **Fail-closed configuration parsing:** Unknown TOML keys, invalid types, and malformed patterns are rejected with non-zero exit codes.

## Reporting a Vulnerability

Please report security issues privately to **hello@systemsinproduction.dev** with reproduction steps. We will acknowledge reports within 48 hours and coordinate a fix before public disclosure.
