# buckettrace

**`strace` for AWS S3, Google Cloud Storage, and Cloudflare R2.**

Stop scripts, notebooks, and tests from writing to production buckets, and see which line of your code makes every storage call. No servers, no telemetry, and no runtime dependencies.

- **Interactive Browser Demo (zero egress):** [systemsinproduction.github.io/buckettrace](https://systemsinproduction.github.io/buckettrace/)
- **License:** Apache-2.0 · **Python:** `>=3.11` · **Runtime dependencies:** `0` (pure Python stdlib)

![buckettrace interactive HTML report with Scale Cost Simulator and blocked-write details](https://raw.githubusercontent.com/systemsinproduction/buckettrace/v0.2.0/docs/assets/buckettrace-report.png)

---

## Why buckettrace?

1. **Accidental writes to shared buckets.** A backfill, a shadow rebuild, or a notebook cell needs write access to `gs://lake/scratch/*` and must not touch `gs://lake/prod/*`. Your credentials often allow both. buckettrace blocks the write before the request is sent, names the line that tried it, and leaves a receipt you can attach to a PR.
2. **Request storms that IAM allows.** A read-only role lets an existence-check loop or a badly partitioned read send thousands of `LIST` and `HEAD` calls. The job gets slow, the bill grows, and CI still passes. buckettrace counts the calls per line of code and fails the build when they exceed your limit.

### How `buckettrace` Complements IAM & Billing Alerts

| Control | Blocks Prod Writes | Stops Read-Only `LIST`/`HEAD` Cost Storms | Exact `file:line` Call Site | `pytest` / PR Diff Gate | Feedback Speed |
| --- | --- | --- | --- | --- | --- |
| **Cloud Billing Alerts** | No | No (tells you after) | No | No | Hours–30 days |
| **IAM / Bucket Policies** | **Yes (authoritative)** | **No** (reads are allowed) | No | No | Runtime `403` |
| **CloudTrail / Access Logs** | No | Post-facto only | No | No | Minutes–hours + log cost |
| **`buckettrace`** | Local/CI seatbelt (`file:line`) | **Yes** (amplification + budgets) | **Yes** | **Yes** (`pytest` + `diff`) | Before the request is sent |

### What it can see

| Transport / Library | Writes blocked | Requests counted | How |
| --- | --- | --- | --- |
| `boto3`, `botocore`, `aiobotocore`, `s3fs`, `gcsfs`, `google-cloud-storage`, `requests`, `urllib3`, `httpx`, `httpx2`, `httpcore`, `aiohttp`, `tornado`, `urllib.request` | Yes | Yes | Python hooks, no setup |
| `pandas` CSV and JSON, and `pandas` Parquet with `storage_options={}` | Yes | Yes | pandas uses `s3fs` / `gcsfs` |
| `pandas` Parquet by default, `pyarrow.parquet`, `pyarrow.dataset`, `pyarrow.fs` | Yes | **No** | These use pyarrow's C++ client. buckettrace checks every write before that client sends it, and says that requests were not counted. |
| Python child processes: `subprocess`, `os.exec*`, `multiprocessing`, `pytest-xdist` | Yes | Yes | The guard is passed on to them, whatever environment your code gives them |
| DuckDB, Polars, PyArrow C++, Spark, Go, Node, `aws` CLI against a **local or custom endpoint** | Yes | Yes | `--proxy-upstream` and a client that uses the proxy address |
| Native engines against **cloud HTTPS**: `duckdb`, `polars`, `deltalake`, `obstore`, `lance`, `tensorflow`, GDAL (`rasterio`, `fiona`, `pyogrio`), `awscrt`, Google Storage over gRPC, and [others](https://github.com/systemsinproduction/buckettrace/blob/main/src/buckettrace/models.py) | **No** | **No** | Reported as `PARTIAL COVERAGE` |
| Other programs a script starts: `curl`, `aws`, `gsutil`, `bash deploy.sh`, `python -I` | **No** | **No** | Reported by name as `RAN OUTSIDE THE GUARD` |

When buckettrace notices something that it could not check, the status is `INCOMPLETE` and the receipt is not verified. It notices the engines and programs in the last two rows. It does not notice clients that open network sockets themselves, such as Twisted or `asyncio.open_connection`. With write rules or limits switched on, the command also exits `2`. If you know that the program or engine is harmless, name it: `--allow-untraced duckdb`. The receipt lists every name you accepted.

---

## Example: a write that should not happen

```python
# export.py
import pandas as pd

df = pd.DataFrame({"id": [1, 2, 3]})
df.to_parquet("s3://prod-warehouse/customers/part-000.parquet")
```

```bash
buckettrace run --deny-write "s3://prod-*" -- python export.py
# BucketWriteBlockedError: buckettrace BLOCKED mutating call PUT ->
#   s3://prod-warehouse/customers/part-000.parquet (matched rule: --deny-write s3://prod-*) at export.py:5
# exit code 2, nothing reached the bucket
```

## Example: a `HEAD` loop that IAM lets through

```python
# check_partitions.py
import boto3

s3 = boto3.client("s3", region_name="us-east-1")
for day in range(1, 366):
    try:
        s3.head_object(Bucket="prod-lake", Key=f"events/day={day:03d}/part-000.parquet")
    except s3.exceptions.ClientError:
        pass
```

```bash
buckettrace run --read-only --max-head 50 -- python check_partitions.py
# FAIL: HEAD calls (365) exceeded max_head (50)
# [HIGH] N+1 HEAD existence-check loop (365 HEAD calls) at check_partitions.py:7 (<module>)
# Fix: Replace per-key exists()/head_object() checks in a loop with a single paginated ListObjectsV2 call
```

The loop waits for 365 round trips where one `LIST` call would do. The requests themselves are cheap: even hourly on 20 workers, this loop costs about $2 a month. Cost becomes a reason to act with `LIST` storms, cross-region reads, and loops over millions of keys, so buckettrace shows the estimate next to the counts and lets you judge.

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

The summary goes to standard error, so your command's own output can still go into a file or a pipe. Ctrl-C, SIGTERM, and other signals reach your command once each, also when they are sent by name with `pkill -f`, and the report is written when it has ended. A command that dies from Ctrl-C also stops a shell loop around it.

![buckettrace terminal output showing blocked production write, cost breakdown, and anti-patterns](https://raw.githubusercontent.com/systemsinproduction/buckettrace/v0.2.0/docs/assets/buckettrace-cli.png)

### 2. Jupyter Notebooks / VS Code Notebooks / Google Colab

Load the built-in zero-dependency IPython extension to guard individual cells or your entire notebook session — and see a rich inline summary card right under the cell:

```python
%load_ext buckettrace
```

```python
%%buckettrace --deny-write gs://prod-* --max-list 50 --max-head 500 --runs-per-month 720 --workers 12
df = pd.read_parquet("gs://prod-lake/geo_events/dt=2026-12/", storage_options={})  # counted, through gcsfs
df.to_parquet("gs://prod-warehouse/customers/2026-12/part-000.parquet")  # blocked before it is sent
```

A cell with `await` outside a function needs the second form. It guards all cells that follow, until you stop it:

```python
%buckettrace start --read-only
# ... run exploratory cells safely; any accidental write/delete is blocked locally ...
%buckettrace status
%buckettrace stop
```

![buckettrace inline Jupyter Notebook summary card rendered directly under a cell](https://raw.githubusercontent.com/systemsinproduction/buckettrace/v0.2.0/docs/assets/buckettrace-notebook.png)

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

Start worker pools inside the guard and close them before it ends. A pool that was already running knows nothing about the guard, and the report says so.

If your script imports pyarrow at the top, call `buckettrace.install_hooks()` before that import. Otherwise a pyarrow filesystem may already be open when the guard starts, and the report says so.

*(Evaluating `session.report` in a Jupyter cell renders the rich inline HTML card automatically via `_repr_html_()`.)*

### 4. Built-In `pytest` Plugin (Auto-Registered)

```bash
pytest --buckettrace \
  --buckettrace-deny-write "s3://prod-*" \
  --buckettrace-max-list 20 \
  --buckettrace-max-head 200 \
  --buckettrace-html storage-report.html
```

The guard starts before the first `conftest.py` is loaded and lasts until pytest's process ends. If a rule is broken after the last test, for example in an exit handler, the report is corrected and pytest ends with exit code 120.

---

## Try It in 3 Seconds (Zero Cloud Credentials)

```bash
pip install buckettrace
buckettrace demo --open
```

`buckettrace demo` runs a deterministic offline simulation (`2,849` calls, `1` blocked `48.2 MiB` production overwrite, `8` detected anti-patterns across all 7 categories, `$0.0125/run -> $108.16/mo` at `720 runs/mo × 12 workers`) and opens an interactive zero-egress HTML report with a live **Scale Cost Simulator** slider, **Download Markdown**, **Print / PDF**, and a SHA-256 **Zero-Write Integrity Receipt**. The trace is made up; it shows what a report looks like.

---

## Key Capabilities

| Capability | How It Works |
| --- | --- |
| **Fail-Closed Write Guard** | `--read-only`, `--deny-write "gs://prod-*"`, and strict allowlist `--allow-write "gs://scratch/*"`. Resolves `..` before matching and decodes URLs exactly once, so a rule names an object the way it is stored, also with a literal `ts=00%3A00` from Spark or Hive. Never lets `*` cross a bucket boundary, checks redirects, every key in multi-key `DeleteObjects`, and GCS batch, resumable, and multipart bodies. Deny rules ignore upper and lower case; allow rules respect it. An `s3://` deny rule also covers R2 and GCS buckets reached with an S3 client. |
| **Call sites** | Every call shows the `file:line` or `<notebook-cell>` of your code, also when boto3 transfers, `s3fs`, `gcsfs`, thread pools, or `asyncio.gather` (with or without uvloop) make the call on another thread or task. Jobs that are installed as a package show their own file. If only library code is involved, the name starts with `<library>/`. |
| **Child processes** | Guards reach Python children of `run`, `guard()`, `pytest --buckettrace`, and notebook cells. Every request is written to disk before it goes out and again when the answer comes, so calls of forked, terminated, or crashed workers, including `pytest-xdist` workers, are not lost. |
| **Loopback Proxy (`--proxy-upstream`)** | For native clients talking to MinIO, LocalStack, `fake-gcs-server`, or another custom endpoint. Starts a `127.0.0.1` proxy, sets `AWS_ENDPOINT_URL` and `STORAGE_EMULATOR_HOST`, and keeps request signatures valid. Give clients that do not read these variables the address directly, for example with DuckDB's `ENDPOINT` or pyarrow's `endpoint_override`. Blocks cloud-metadata addresses and DNS rebinding. |
| **6 Auto-Detected Anti-Patterns + Egress** | Request Amplification Storms, N+1 `HEAD` loops, Duplicate Object Reads (version-aware), Small-File Write Explosions, Deep Unbounded `LIST` Pagination, Orphaned Multipart Uploads, and Cross-Region Egress warnings. |
| **Full Cost & Scale Projection** | Built-in offline AWS S3, GCS, and Cloudflare R2 Class A / Class B / egress rate cards (S3 `$0.02/GB` between regions and `$0.09/GB` to the internet; GCS by area, for example `$0.05/GiB` from Europe to North America, and `$0.12/GiB` to the internet; overridable via `.buckettrace.toml`), automatic AWS `x-amz-bucket-region` header capture + `[bucket_regions]` / `--bucket-region` mapping for GCS & legacy S3, and a live interactive HTML Scale Cost Simulator. |
| **Zero-Write Integrity Receipt** | Deterministic SHA-256 checksum (`buckettrace verify-receipt receipt.json`) recording instrumentation proof, `enforce` mode, active write guards, everything that ran unchecked (`unmonitored_native_modules`, `unmonitored_programs`), every exception you accepted (`acknowledged_untraced`), and `0` protected writes during a shadow/backfill run (pair with GitHub's `actions/attest-build-provenance` for Sigstore/OIDC cryptographic signing). |
| **CI Budgets & Baseline Diff** | `buckettrace diff main-trace.json pr-trace.json --max-pct-increase 25` catches storage cost & call-count regressions before merge. Limits fail when calls were missed, because a low count then proves nothing. |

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
# allow_untraced = ["duckdb", "make"] # engines and programs you vouch for; the receipt lists them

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
  uses: systemsinproduction/buckettrace@v0.2.0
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

## Exit codes

| Code | Meaning |
| --- | --- |
| Your command's own code | Nothing was blocked, no limit was exceeded, and nothing relevant ran unchecked |
| `2` | A write was blocked, a limit was exceeded or could not be checked, something ran outside an enforced guard, or the configuration is invalid |
| `128 + n` | Your command was ended by signal `n`, for example `143` for SIGTERM. The report is still written. |

---

## Limits you should know

- **Not a security boundary.** The hooks prevent accidents in code you trust. IAM and bucket policies remain the protection against hostile code.
- **Unseen programs are reported, not stopped.** If a script runs `aws s3 rm`, buckettrace cannot block it. The run fails afterwards and names the program.
- **Shell commands are read, not run.** buckettrace finds the programs in `subprocess.run("...", shell=True)` and `os.system`, also inside `$(...)`, functions, `trap`, `find -exec`, `xargs`, and options such as `split --filter` and `tar --to-command`. Where `bash` and `dash` read a line differently, it goes by both. A script file such as `bash deploy.sh`, `eval`, and a program named by a variable count as unseen.
- **Programs started by a configuration file or a variable are not noticed,** for example by a git hook or alias, by `GIT_SSH_COMMAND` or `LESSOPEN`, or by a file that `BASH_ENV` names. If such a program is Python 3.11 or newer, it is still guarded.
- **`PYTHONPATH=src python job.py` inside a shell command or a Makefile** takes the guard away from that Python, because the guard is loaded through `PYTHONPATH`. In shell commands buckettrace notices this and says so, also when the variable comes from a file, as in `export $(cat .env)`. Write `PYTHONPATH=src:$PYTHONPATH`, or set the variable in front of `buckettrace run`.
- **Accepting a program accepts everything below it.** After `--allow-untraced make`, Python started by `make` is still guarded, except for the case above, which nobody can see from outside.
- **`uv run`, `poetry run`, scripts that begin with `#!/usr/bin/env -S uv run --script`, and pyenv, asdf, or mise shims** can start anything. buckettrace waits for the program to report in as Python and names it if it does not.
- **Services and background jobs that go on after the run** keep their guard and are reported. Their later calls are in no report, and buckettrace says where their temporary files stay.
- **Already running services are not covered.** Work that your code sends to a Dask, Ray, or Spark cluster, a database, or a web service happens outside the guard.
- **Common system tools are treated as harmless.** Starting `ls`, `git fetch`, `uname`, `cp`, a C compiler, or any program with `--version` does not mark a run as incomplete, and neither do programs that boto3 or google-auth start to fetch credentials. An `awk` or `sed` program that starts another one is named. Your own `./bin/sync` is not taken for the system's `sync`. Writes through a bucket mounted as a folder (FUSE) are invisible.
- **Proxy mode covers one address.** With `--proxy-upstream`, the receipt speaks for Python code and for traffic sent to that address. A native client or program that talks to another address is not noticed.
- **Other S3-compatible hosts.** boto3 and s3fs calls are recognised with any endpoint. For plain HTTP requests to hosts such as `minio.internal`, add `--custom-host minio.internal`, or the address of the endpoint, such as `http://minio.internal:9000`. That also covers `my-bucket.minio.internal`. A name such as `data.s3.example.com` may stand for the bucket `data.s3` or for `data` on a service called `s3`, so rules look at both. Give the full address of the endpoint to avoid that.
- **What counts as a request:** everything that goes out, also retries and requests without an answer. A request that never got a connection does not count.
- **Mocks count as calls.** Requests that moto, `httpx.MockTransport`, or botocore's `Stubber` answer inside the process are checked and counted like real ones.
- **Object names in a body that is sent later.** When a program sends the headers of an upload first and the name of the object afterwards, folder rules block it, because the name is not known yet.
- **Rules for a folder also stop bucket-wide changes.** With `--deny-write "s3://lake/prod/*"`, operations that reach every object in `lake`, such as lifecycle rules, bucket policies, and deleting the bucket, are blocked too.
- **Access points hide the bucket name.** With deny rules on, writes through an access point are blocked unless an `--allow-write` rule names the access point the way your code does, for example `s3://arn:aws:s3:us-east-1:123456789012:accesspoint/my-ap/*`.
- **Subinterpreters** (`InterpreterPoolExecutor`, Python 3.14) are guarded under `buckettrace run`. Inside `guard()` they are reported as unchecked.
- **Child processes need Python 3.11 or newer.** An older Python stops with an error instead of running unguarded.
- **Costs are estimates.** They use list prices for the first volume tier. AWS charges more than `$0.02/GB` for some region pairs, mostly outside North America and Europe; set `[pricing.s3] egress_per_gb` for those.
- **Receipts are checksums, not signatures.** Pair them with `actions/attest-build-provenance`, as shown above, to bind them to a commit and a workflow.
- **pyarrow datasets:** while the hooks are installed, `dataset.filesystem` has no S3-specific attributes such as `region`. Filesystems you create yourself keep them. Private Cython modules such as `pyarrow._s3fs` are not hooked directly, and are reported as unchecked when imported without `pyarrow.fs`.
- **Overhead:** 0.2 to 0.3 ms per call and about 50 ms per Python child process, measured with boto3 `head_object` against a local server on an Apple silicon laptop.

---

## Security & Privacy

- **Zero runtime dependencies** (`dependencies = []` — pure Python `>=3.11` stdlib).
- **Zero telemetry, zero phone-home, zero external fonts/CDNs** in generated HTML reports.
- **Atomic writes** (`fsync` + `os.replace`) for all trace, receipt, and report outputs.
- **Loopback-only proxy** (`127.0.0.1` / `::1`) with strict cloud-metadata & DNS-rebinding SSRF defense.
- **Environment:** while a guard is on, buckettrace sets `BUCKETTRACE_*` variables and adds one entry to `PYTHONPATH` so that child processes are guarded. It restores them when the guard ends.
- **Temporary files:** a private folder holds the rules and the recorded calls, and is deleted when the guard ends. Folders of guards that were killed are removed by a later guard after one day.

See [SECURITY.md](https://github.com/systemsinproduction/buckettrace/blob/main/SECURITY.md) for reporting vulnerabilities.
