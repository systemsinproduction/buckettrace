# Changelog

All notable changes to `buckettrace` will be documented in this file.

## [0.2.0] - 2026-12-30

**Upgrade if you rely on the write guard or on receipts.** 0.1.0 could let protected writes through and still report `VERIFIED`. Receipts written by 0.1.0 are now rejected by `verify-receipt`.

### Fixed
- **pandas and pyarrow writes were not blocked.** `df.to_parquet("s3://prod-...")` uses pyarrow's own C++ client, which the hooks could not see. The file reached the bucket and the run reported `CLEAN` with 0 calls. Writes, copies, moves, and deletes through `pyarrow.fs` are now checked before they are sent.
- **Receipts said `VERIFIED` although a child process had written to a protected bucket.** `guard()`, `pytest --buckettrace`, and the notebook magics now pass their rules on to Python children. Programs such as `curl` or `aws`, and Python started with `-I`, `-E`, or `-S`, are named in the report, and the receipt is not verified.
- **`--proxy-upstream` failed with MinIO and every other server that checks signatures** (`SignatureDoesNotMatch`), because the proxy replaced the signed `Host` header. Upload sessions and redirects now also stay on the proxy.
- **Call sites pointed into libraries** for `s3fs`, `gcsfs`, pandas CSV, boto3 `upload_file` / `download_file`, thread pools, and `asyncio.gather`, also with uvloop. They now show your own line. Jupyter cells appear as `<notebook-cell>`.
- **Calls of forked and terminated workers were lost,** so limits passed that had been exceeded, and runs with `multiprocessing` failed with exit code 2 on Linux and macOS `fork`. Every call is now written to disk at once.
- **Runs that only imported `google-cloud-storage`, `gcsfs`, `pyarrow.parquet`, or `awscrt` could never be verified.** These count only when they open a storage client that bypasses the hooks.
- **Requests made while another upload was streaming were not checked or counted,** for example a boto3 write inside a generator that produces the body of a `requests`, `httpx`, `aiohttp`, or `urllib` upload.
- **pytest: `conftest.py` files ran before the guard started,** and `pytest_unconfigure` hooks and exit handlers after it had stopped.
- **A blocked write inside `multiprocessing.Pool` made `Pool.map` wait forever,** because the error could not be sent to the parent process.
- **aiohttp crashed when a download was redirected to a storage host** (`'NoneType' object has no attribute 'getall'`), as many data portals do with presigned URLs.
- **Object names with a literal percent sign,** such as `ts=00%3A00` from Spark and Hive, were decoded once too often for boto3. Rules for them did not match on custom endpoints, and their calls were counted twice.
- **Folder rules blocked allowed requests that name their objects in the body** (`delete_objects`, presigned form uploads) with urllib3 2, and without such rules they were counted twice.
- **aiohttp and gcsfs requests counted twice** when the path contained `=`, `,`, a space, or other characters that aiohttp writes differently, as in `day=001/`.
- **Protected writes passed when `--custom-host` was given as a URL,** as in `--custom-host http://minio.internal:9000`. It matched nothing, and the receipt still said `VERIFIED`. URLs, a slash at the end, and default ports now work, and a name that cannot match is refused.
- **Protected writes could pass in plain HTTP requests** with a `prefix` in the query, which was taken for the name of the object, or with a `#` in the address.
- S3 access points named by their ARN were counted twice, and an `--allow-write` rule with that ARN did not allow the write.
- Uploads with `urllib` or `http.client` that the server refused before it had the whole body were missing from the report.
- Requests that never got a connection were counted as calls.
- With automatic retries of `requests` and `urllib3`, the bytes of an object were counted once for every attempt, and failed attempts were shown as successful.
- Python that a shell command left in the background (`nohup python job.py &`) failed at start, because the guard's files were already deleted.
- Requests still on their way when the program ended or a worker was killed were missing, and so were the attempts of botocore when no answer ever came.
- Requests to `my-bucket.minio.internal` were not seen with `--custom-host minio.internal`.
- `select_object_content` was blocked as a write.
- Python 2.7 and 3.6 child processes printed an error and ran without a guard. They now stop, like all versions before 3.11.
- Calls of a `pytest-xdist` worker that crashed were lost.
- `buckettrace run -- pytest -W error` failed before the first test.
- A program with its own `token.py`, `copy.py`, or another file named like a standard module got the standard one.
- `--proxy-upstream` failed when `HTTP_PROXY` was set.
- `http.client` requests whose answer is never read were not recorded, and calls after `importlib.reload(http.client)` were not checked.
- Closing an event loop with an unfinished aiohttp request printed `ValueError: <Token ...> was created in a different Context`.
- `http.client` connections behind `set_tunnel()` were checked against the proxy's host name instead of the real one.
- Retries that botocore makes on its own are counted.
- Ctrl-C and SIGTERM killed the wrapped command without letting it clean up, and no report was written. SIGHUP, SIGQUIT, SIGUSR1, and SIGUSR2 now reach the command as well, each exactly once. Ctrl-C stops a shell loop around `buckettrace run`.
- `buckettrace run -- ./job.sh` failed for scripts without a `#!` line, which shells run themselves.
- `buckettrace run -- python load.py <(gunzip -c data.gz)` failed, because files that the shell had opened were closed.
- When buckettrace itself was killed, the command went on without it.
- The proxy answered `503` when more than 8 requests were open, and refused bodies over 128 MiB (now 5 GiB). It tried only the first address of a host name, so `localhost` failed when the server listened on the other one.
- Empty `PYTHONPATH` entries, which stand for the current folder, were dropped.
- Deny rules with a path missed keys containing a line break.
- Deny rules with a path did not stop bucket-wide operations such as lifecycle rules, also inside a GCS batch request, S3 `RenameObject` away from a protected folder, and GCS folder renames.
- `s3://` deny rules did not cover R2 and GCS buckets reached with an S3 client.
- Writes through S3 access points were allowed although deny rules could not be checked against them.
- S3 PrivateLink (VPC endpoint) hosts, S3 bucket names with an underscore, `s3-external-1.amazonaws.com`, and `commondatastorage.googleapis.com` were not recognised in plain HTTP requests.
- GCS prices: `$0.12/GiB` to the internet (was `$0.08`, the price above 150 TiB), and Google's price per pair of areas between regions (was `$0.02` everywhere). Reads from the multi-regions `us`, `eu`, and `asia` cost nothing extra within the same area.
- The summary failed on consoles that cannot show every character of the command.

### Changed
- `buckettrace run` and `pytest --buckettrace` now fail (exit 2 / session failure) when write rules or limits are on and something ran that could not be checked. 0.1.0 only printed a warning. Accept known cases by name with `--allow-untraced`.
- The summary of `buckettrace run` goes to standard error. It used to end up in the command's own output, for example in `run -- python export.py > out.csv`.
- New status `INCOMPLETE` for traces that miss calls. Limits that cannot be judged fail instead of passing, also in `buckettrace diff`.
- Object keys are compared with letter case in allow rules and without it in deny rules, so a mistake blocks too much rather than too little. 0.1.0 ignored case in both.
- `--fail-on-audit` also fails when something ran that could not be checked.
- `buckettrace report` refuses traces from 0.1.0 and traces without their events, and `verify-receipt` refuses receipts whose numbers contradict their rules.
- Receipt schema 2, with `unmonitored_programs`, `acknowledged_untraced`, `uncounted_clients`, and `proxy_upstream`.
- The hooks add 0.2 to 0.3 ms per call, down from about 1.3 ms.
- A command that is ended by a signal gives the usual shell exit code (`128 + n`).

### Added
- `httpcore`, `tornado.httpclient`, and `httpx2`, the fork of `httpx` that `aiobotocore` prefers, are checked and counted.
- `--allow-untraced NAME` (CLI, config, pytest, notebooks, GitHub Action) to accept one engine or program. The receipt lists it.
- `buckettrace.install_hooks()` for scripts that import pyarrow before their first `guard()`.
- Detection of `obstore`, `opendal`, `s3torchconnectorclient`, `datafusion`, `daft`, `lance`, `kvikio`, `tensorstore`, `tensorflow`, `chdb`, `icechunk`, `tiledb`, and GDAL (`osgeo`, `rasterio`, `fiona`, `pyogrio`).
- Tests that run the documented examples with real boto3, s3fs, gcsfs, pandas, and pyarrow against a local S3 server, and over HTTPS under the real host names of AWS and Google. The earlier `real-sdk-compat` CI job installed these packages but no test used them.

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
