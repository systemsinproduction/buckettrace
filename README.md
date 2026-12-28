# buckettrace

**`strace` for AWS S3, Google Cloud Storage, and Cloudflare R2.**

Catch hidden `LIST`/`HEAD` API request storms and cross-region egress bills in `pytest` & CI before they hit your invoice, and enforce fail-closed local/notebook prefix write-guards with exact `file:line` call sites — **with zero runtime dependencies, zero servers, and zero telemetry.**

- **Interactive Browser Demo (zero egress):** [systemsinproduction.github.io/buckettrace](https://systemsinproduction.github.io/buckettrace/)
- **License:** Apache-2.0 · **Python:** `>=3.11` · **Runtime dependencies:** `0` (pure Python stdlib)

![buckettrace interactive HTML report with Scale Cost Simulator and blocked-write details](https://raw.githubusercontent.com/systemsinproduction/buckettrace/v0.1.0/docs/assets/buckettrace-report.png)

---

## Why buckettrace?

Two production failures happen quietly whenever Python data, ML, or platform code talks to cloud object storage:

1. **Read-Only API Request Storms (That IAM Cannot Stop):** A read-only IAM role happily allows `pd.read_parquet("gs://my-lake/events/")`, `s3fs`, or a `boto3` existence-check loop to fire **thousands of `LIST`/`HEAD` calls** for a single job — exiting `0` in CI and showing up 30 days later as a surprise Class A/B cloud bill.
2. **Accidental Prefix Overwrites in Shared Buckets:** Running a backfill, shadow rebuild, or exploratory notebook cell where you need write access to `gs://lake/scratch/*` while keeping `gs://lake/prod/*` untouched — and attaching a deterministic verification receipt to your PR proving zero protected writes occurred.

### How `buckettrace` Complements IAM & Billing Alerts

| Control | Blocks Prod Writes | Stops Read-Only `LIST`/`HEAD` Cost Storms | Exact `file:line` Call Site | `pytest` / PR Diff Gate | Feedback Speed |
| --- | --- | --- | --- | --- | --- |
| **Cloud Billing Alerts** | No | No (tells you after) | No | No | Hours–30 days |
| **IAM / Bucket Policies** | **Yes (authoritative)** | **No** (reads are allowed) | No | No | Runtime `403` |
| **CloudTrail / Access Logs** | No | Post-facto only | No | No | Minutes–hours + log cost |
| **`buckettrace`** | Local/CI seatbelt (`file:line`) | **Yes** (amplification + budgets) | **Yes** | **Yes** (`pytest` + `diff`) | **0 ms (pre-wire)** |

### Transport Compatibility Matrix

| Transport / Library | Coverage Mode | What You Get |
| --- | --- | --- |
| **`boto3`, `botocore`, `aiobotocore`, `s3fs`, `gcsfs`, `google-cloud-storage`, `pandas` (via `s3fs`/`gcsfs`), `requests`, `urllib3`, `httpx`, `aiohttp`, `urllib.request`** | **Full HTTPS in-process (`0` setup)** | Zero-config HTTPS interception, pre-wire write blocking, exact `file:line` & `<notebook-cell>` attribution, automatic AWS `x-amz-bucket-region` capture. |
| **DuckDB, Polars, PyArrow C++, Spark, Go, Node, `aws` CLI** *(local/custom endpoints)* | **Loopback proxy (`--proxy-upstream`)** | Full write blocking & tracing against MinIO, LocalStack, `fake-gcs-server`, or custom S3/GCS endpoints via `AWS_ENDPOINT_URL` / `STORAGE_EMULATOR_HOST`. |
| **`polars` Rust `object_store`, `duckdb httpfs`, `pyarrow.fs`, `deltalake`, `awscrt`, `pycurl`, `grpc`** *(direct cloud HTTPS)* | **Honest partial-coverage detection** | C++/Rust HTTPS calls bypass Python hooks without TLS MITM. `buckettrace` auto-detects loaded native engines and marks receipts **`PARTIAL COVERAGE (NATIVE ENGINE DETECTED)`** (never false-green). **Tip:** pass an `s3fs`/`gcsfs` filesystem (e.g., `pq.read_table(..., filesystem=s3fs.S3FileSystem())`) for full zero-MITM tracing, or route emulator tests through `--proxy-upstream`. |

---

## Real-World Example: Catching a Read-Only `HEAD` Storm IAM Lets Through

A read-only IAM role exits `0` on this 10-line `boto3` loop — even though running it hourly across 20 workers generates millions of unnecessary `HEAD` calls:

```python
# check_partitions.py — valid under a read-only IAM role, silently expensive at scale
import boto3

s3 = boto3.client("s3", region_name="us-east-1")
for day in range(1, 366):
    try:
        s3.head_object(Bucket="prod-lake", Key=f"events/day={day:03d}/part-000.parquet")
    except s3.exceptions.ClientError:
        pass
```

Run it unmodified under `buckettrace`:

```bash
buckettrace run --read-only --max-head 50 --runs-per-month 720 --workers 20 -- python check_partitions.py
# -> FAIL: HEAD calls (365) exceeded max_head (50)
# -> [HIGH] N+1 HEAD existence-check loop (365 HEAD calls) at check_partitions.py:7 (<module>)
# -> Fix: Replace per-key head_object() checks with a single paginated ListObjectsV2 call.
```

---

## Works Everywhere You Run Python (CLI, Scripts, Jupyter, `pytest`)

### 1. Command Line — Zero Code Changes

Wrap any existing script or CLI command:

```bash
pip install buckettrace

buckettrace run \
  --deny-write "gs://prod-*" --deny-write "s3://prod-*" \
  --allow-write "gs://scratch-dev/*" --allow-write "s3://scratch-dev/*" \
  --compute-region us-central1 \
  --runs-per-month 720 --workers 12 \
  --max-list 50 --max-head 500 \
  --html-out trace.html \
  --receipt-out receipt.json \
  -- python pipeline/run_monthly.py
```

![buckettrace terminal output showing blocked production write, cost breakdown, and anti-patterns](https://raw.githubusercontent.com/systemsinproduction/buckettrace/v0.1.0/docs/assets/buckettrace-cli.png)

### 2. Jupyter Notebooks / VS Code Notebooks / Google Colab

Load the built-in zero-dependency IPython extension to guard individual cells or your entire notebook session — and see a rich inline summary card right under the cell:

```python
%load_ext buckettrace
```

```python
%%buckettrace --deny-write gs://prod-* --max-list 50 --max-head 500 --runs-per-month 720 --workers 12
df = pd.read_parquet("gs://prod-lake/geo_events/dt=2026-12/")
df.to_parquet("gs://prod-warehouse/customers/2026-12/part-000.parquet")  # BLOCKED before wire!
```

Or guard all subsequent cells across an exploratory notebook:

```python
%buckettrace start --read-only
# ... run exploratory cells safely; any accidental write/delete is blocked locally ...
%buckettrace status
%buckettrace stop
```

![buckettrace inline Jupyter Notebook summary card rendered directly under a cell](https://raw.githubusercontent.com/systemsinproduction/buckettrace/v0.1.0/docs/assets/buckettrace-notebook.png)

### 3. Inside Any Python File (`buckettrace.guard`)

```python
import buckettrace

with buckettrace.guard(
    allow_write=["gs://scratch-dev/*"],
    max_list=50,
    max_head=500,
    max_amplification=25.0,
) as session:
    run_my_pipeline()

print(session.report.cost.projected_monthly_cost_usd)
assert session.report.receipt.verified_zero_protected_writes
```

*(Evaluating `session.report` in a Jupyter cell renders the rich inline HTML card automatically via `_repr_html_()`.)*

### 4. Built-In `pytest` Plugin (Auto-Registered)

```bash
pytest --buckettrace \
  --buckettrace-deny-write "s3://prod-*" \
  --buckettrace-max-list 20 \
  --buckettrace-max-head 200 \
  --buckettrace-html storage-report.html
```

---

## Try It in 3 Seconds (Zero Cloud Credentials)

```bash
pip install buckettrace
buckettrace demo --open
```

`buckettrace demo` runs a deterministic offline simulation (`2,849` calls, `1` blocked `48.2 MiB` production overwrite, `8` detected anti-patterns across all 7 categories, `$0.0125/run -> $108.16/mo` at `720 runs/mo × 12 workers`) and opens an interactive zero-egress HTML report with a live **Scale Cost Simulator** slider, **Download Markdown**, **Print / PDF**, and a SHA-256 **Zero-Write Integrity Receipt**.

---

## Key Capabilities

| Capability | How It Works |
| --- | --- |
| **Fail-Closed Write Guard** | `--read-only`, `--deny-write "gs://prod-*"`, and strict allowlist `--allow-write "gs://scratch/*"`. Collapses `..` traversal & `%`-encoding before matching, never lets `*` cross `/` bucket boundaries, enforces `307`/`308` redirect hops across all HTTP/SDK clients, checks every key in multi-key `DeleteObjects`, `PostObject`, & GCS `moveTo`/multipart/resumable/batch bodies, and preserves outer guards across nested `guard()` scopes. |
| **Zero-Code Python Hooks** | Async-safe (`ContextVar`) hooks for `botocore`/`boto3`, `aiobotocore`/`s3fs`, `urllib3`/`requests`/`google-cloud-storage`, `httpx` (sync & `AsyncClient`), `aiohttp`, and stdlib `http.client` (`request` + `putrequest`) across child processes — with exact `file:line` and `<notebook-cell>` call-site attribution. |
| **Loopback Proxy (`--proxy-upstream`)** | For **DuckDB, Polars, PyArrow C++, Spark, Go, or Node** talking to MinIO / LocalStack / `fake-gcs-server` / custom S3 endpoints — starts a `127.0.0.1` proxy, sets `AWS_ENDPOINT_URL` & `STORAGE_EMULATOR_HOST`, deduplicates Python SDK calls via per-run nonce, rejects foreign `Host` headers, pins resolved IPs per socket against DNS rebinding, and blocks cloud-metadata SSRF (`169.254.169.254`, `168.63.129.16`, `fd00:ec2::254`, `64:ff9b::/96`, `metadata.google.internal`). |
| **6 Auto-Detected Anti-Patterns + Egress** | Request Amplification Storms, N+1 `HEAD` loops, Duplicate Object Reads (version-aware), Small-File Write Explosions, Deep Unbounded `LIST` Pagination, Orphaned Multipart Uploads, and Cross-Region Egress warnings. |
| **Full Cost & Scale Projection** | Built-in offline AWS S3, GCS, and Cloudflare R2 Class A / Class B / egress rate cards (`$0.02/GB` S3 / `$0.02/GiB` GCS intra-cloud cross-region; `$0.09/GB` S3 / `$0.08/GiB` GCS cross-cloud; overridable via `.buckettrace.toml`), automatic AWS `x-amz-bucket-region` header capture + `[bucket_regions]` / `--bucket-region` mapping for GCS & legacy S3, and a live interactive HTML Scale Cost Simulator. |
| **Zero-Write Integrity Receipt** | Deterministic SHA-256 checksum (`buckettrace verify-receipt receipt.json`) recording instrumentation proof, `enforce` mode, active write guards, loaded native-engine check (`unmonitored_native_modules`), and `0` protected writes during a shadow/backfill run (pair with GitHub's `actions/attest-build-provenance` for Sigstore/OIDC cryptographic signing). |
| **CI Budgets & Baseline Diff** | `buckettrace diff main-trace.json pr-trace.json --max-pct-increase 25` catches storage cost & call-count regressions before merge. |

---

## Configuration (`.buckettrace.toml`)

Validated fail-closed (rejects unknown keys, booleans-as-ints, `NaN`/`Inf`, and traversal patterns) via `buckettrace validate .buckettrace.toml`:

```toml
schema_version = 1

[guard]
mode = "enforce" # or "audit"
read_only = false
deny_write = ["gs://prod-*", "s3://prod-*"]
allow_write = ["gs://scratch-dev/*", "s3://scratch-dev/*"]
compute_region = "us-central1"
# allow_native_untraced = false # set true only if polars/duckdb/pyarrow.fs are used strictly on local files

# Optional explicit bucket regions for standard global GCS URLs (storage.googleapis.com)
# or legacy S3 endpoints. AWS S3 `x-amz-bucket-region` headers are also captured automatically.
[bucket_regions]
"gs://prod-lake" = "europe-west1"
"s3://legacy-archive" = "eu-west-1"

[projection]
runs_per_month = 720
workers = 12

[budgets]
max_list = 50
max_head = 500
max_amplification = 25.0
max_cost_usd = 0.10
```

You can also pass bucket regions on the CLI without a config file: `--bucket-region gs://prod-lake=europe-west1`.

---

## GitHub Actions

```yaml
- name: Run pipeline under buckettrace write guard & budget gate
  uses: systemsinproduction/buckettrace@v0.1.0
  with:
    command: "pytest tests/integration/"
    deny-write: "gs://prod-*,s3://prod-*"
    compute-region: "us-central1"
    bucket-regions: "gs://prod-lake=europe-west1"
    max-list: "50"
    max-head: "500"
    runs-per-month: "720"
    html-out: "buckettrace-report.html"
    receipt-out: "zero-write-receipt.json"

# Optional: cryptographically sign the receipt via Sigstore / GitHub OIDC provenance
- name: Attest Zero-Write Integrity Receipt
  uses: actions/attest-build-provenance@v2
  with:
    subject-path: "zero-write-receipt.json"
```

---

## Honest Coverage Notes

- **Python clients (`boto3`, `botocore`, `s3fs`, `gcsfs`, `google-cloud-storage`, `requests`, `urllib3`, `httpx`, `aiohttp`, `urllib.request`):** Intercepted in-process over standard HTTPS with zero certificates and full `file:line` stack traces.
- **Native/non-Python transports (`polars`, `duckdb`, `pyarrow.fs`, `deltalake`, `awscrt`, `pycurl`, `grpc`, non-Python binaries):** Bypass Python's HTTP stack when hitting cloud HTTPS directly. Without `--proxy-upstream`, `buckettrace` auto-detects these modules in `sys.modules`, warns explicitly, and records `unmonitored_native_modules` so the receipt honestly reports **`PARTIAL COVERAGE (NATIVE ENGINE DETECTED)`** rather than `ZERO-WRITE VERIFIED` (pass `--allow-native-untraced` if those libraries are only operating on local files, pass an `s3fs`/`gcsfs` filesystem object for pure-Python HTTPS tracing, or use `--proxy-upstream` for MinIO/LocalStack/`fake-gcs-server`).
- **Cross-region egress detection:** Automatically resolves bucket regions from `boto3` `region_name`, regional S3/GCS hostnames, AWS `x-amz-bucket-region` response headers (including legacy `s3.amazonaws.com` and `s3-accelerate` with zero extra API calls), and explicit `[bucket_regions]` / `--bucket-region` mappings for global `storage.googleapis.com` buckets.
- **Pricing estimates:** Computed offline from published standard-tier list rates (S3 decimal GB, GCS binary GiB; `$0.02/GB` S3 / `$0.02/GiB` GCS intra-cloud cross-region, `$0.09/GB` S3 / `$0.08/GiB` GCS cross-cloud); override `[pricing.<provider>]` in `.buckettrace.toml` for custom enterprise rates.
- **Threat model & receipts:** In-process Python hooks prevent accidental writes in trusted developer and CI code; cloud IAM and bucket policies remain the authoritative security boundary against untrusted/malicious code. Receipts are deterministic unkeyed SHA-256 integrity checksums — pair with GitHub's `actions/attest-build-provenance` (shown above) for OIDC/Sigstore cryptographic provenance bound to your commit SHA and workflow.

---

## Security & Privacy

- **Zero runtime dependencies** (`dependencies = []` — pure Python `>=3.11` stdlib).
- **Zero telemetry, zero phone-home, zero external fonts/CDNs** in generated HTML reports.
- **Atomic writes** (`fsync` + `os.replace`) for all trace, receipt, and report outputs.
- **Loopback-only proxy** (`127.0.0.1` / `::1`) with strict cloud-metadata & DNS-rebinding SSRF defense.

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.
