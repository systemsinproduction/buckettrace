# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Security Invariants & Threat Model

`buckettrace` is designed for fail-closed CI and single-user local data-engineering environments (preventing accidental production writes and hidden API bills in trusted developer/CI code; cloud IAM and bucket policies remain the authoritative security boundary against hostile or untrusted code):

1. **Zero third-party runtime dependencies:** Uses Python `>=3.11` stdlib only.
2. **Zero telemetry & zero network egress:** `buckettrace` never phones home; generated HTML reports embed all CSS/JS inline with a strict `Content-Security-Policy` (`default-src 'none'`).
3. **Traversal-safe & redirect-safe write guard:** Object keys and GCS/S3 routes are normalized (`..`, `//`, and `%`-encoding resolved inside the bucket boundary) prior to evaluating `--deny-write` and `--allow-write` rules, and `307`/`308` redirect hops are re-evaluated before leaving the host.
4. **Loopback-only proxy & SSRF defense:** `StorageEndpointProxy` binds exclusively to `127.0.0.1`/`::1`, rejects foreign `Host` headers, pins resolved IPs per socket to eliminate DNS rebinding, enforces strict HTTP/1.1 framing, and refuses cloud metadata upstream hosts (`169.254.169.254`, `168.63.129.16`, `100.100.100.200`, `fd00:ec2::254`, `64:ff9b::/96`, `metadata.google.internal`). Because loopback `127.0.0.1` is shared among local processes on the same host, `--proxy-upstream` is intended for single-user dev machines and isolated CI runners.
5. **Deterministic SHA-256 integrity receipts:** Receipts verify instrumentation (`init`/`trace` handshake), `enforce` mode, active write guards, and zero protected writes via an unkeyed SHA-256 checksum; pair receipts with CI artifact provenance/signing and cloud IAM for adversarial audit environments.
6. **Fail-closed configuration parsing:** Unknown TOML keys, invalid types, and malformed patterns are rejected with non-zero exit codes.

## Reporting a Vulnerability

Please report security issues privately to **hello@systemsinproduction.dev** with reproduction steps. We will acknowledge reports within 48 hours and coordinate a fix before public disclosure.
