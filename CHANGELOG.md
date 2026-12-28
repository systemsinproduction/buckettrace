# Changelog

All notable changes to `buckettrace` will be documented in this file.

## [0.1.0] - 2026-12-27

### Added
- Zero-dependency Python CLI (`buckettrace run`, `report`, `diff`, `verify-receipt`, `validate`, `demo`).
- Fail-closed write guards (`--read-only`, `--deny-write`, `--allow-write`, `--mode enforce|audit`) with traversal-safe URI normalization.
- Multi-layer in-process hooks (`botocore`/`boto3`, `aiobotocore`/`s3fs`, `urllib3`/`requests`/`google-cloud-storage`, `httpx`, `aiohttp`, `http.client`) with nested-call deduplication and exact `file:line` call-site attribution.
- Multi-process trace collection via `BUCKETTRACE_TRACE_DIR` so wrapped commands spawning child Python processes preserve every event.
- Hardened loopback endpoint proxy (`--proxy-upstream`) for MinIO, LocalStack, `fake-gcs-server`, DuckDB, Polars, and non-Python binaries.
- Built-in offline pricing rate cards for AWS S3, GCS, and Cloudflare R2 with monthly `runs_per_month × workers` projection, automatic AWS `x-amz-bucket-region` response header capture, explicit `[bucket_regions]` / `--bucket-region` mapping for global GCS & legacy S3 endpoints, and cross-region egress warnings.
- Automatic detection of unmonitored C++/Rust native storage modules (`polars`, `duckdb`, `pyarrow.fs`, `deltalake`, `awscrt`, `pycurl`, `grpc`) without `--proxy-upstream`, downgrading receipts honestly to `PARTIAL COVERAGE (NATIVE ENGINE DETECTED)` (with opt-in `--allow-native-untraced`).
- 6 automatic anti-pattern detectors: Request Amplification Storm, N+1 `HEAD` Loop, Duplicate Object Read, Small-File Write Explosion, Deep Unbounded `LIST` Pagination, and Orphaned Multipart Upload Leak.
- Deterministic SHA-256 Zero-Write Integrity Receipt (`buckettrace verify-receipt`) with canonical `unmonitored_native_modules` coverage field and documented `actions/attest-build-provenance` CI signing workflow.
- Baseline regression diffing (`buckettrace diff`) for CI PR gates.
- Built-in `pytest11` plugin (`pytest --buckettrace`).
- Zero-dependency IPython / Jupyter Notebook extension (`%load_ext buckettrace`, `%%buckettrace` cell magic, `%buckettrace start/status/stop`, and `TraceReport._repr_html_()`).
- Zero-egress, CSP-hardened interactive HTML report with live Scale Cost Simulator sliders, Markdown download, and print/PDF styling.
- Reusable GitHub Action (`action.yml`).
