"""Render publication-grade screenshots of the HTML report, CLI output, and Jupyter inline card."""

from __future__ import annotations

import html
import shutil
import subprocess
import tempfile
from pathlib import Path

from buckettrace import __version__
from buckettrace.analyzer import analyze_events
from buckettrace.demo import build_demo_report
from buckettrace.models import StorageEvent, TraceReport
from buckettrace.policy import BudgetConfig, PolicyConfig
from buckettrace.reports import render_html_report, render_jupyter_html, render_terminal_summary


def _build_notebook_demo_report() -> TraceReport:
    """Build an authentic Jupyter notebook report whose flags & <notebook-cell> callers match In [2]."""
    ts = "2026-12-27T09:14:00Z"
    events: list[StorageEvent] = []
    # Cell line 2: pd.read_parquet("gs://prod-lake/geo_events/dt=2026-12/", storage_options={}) -> broad LIST + N+1 HEAD + GET
    for i in range(64):
        events.append(
            StorageEvent(
                timestamp=ts,
                provider="gcs",
                operation="LIST",
                raw_operation="GCS objects.list",
                uri="gs://prod-lake/geo_events/dt=2026-12/",
                bucket="prod-lake",
                key="geo_events/dt=2026-12/",
                prefix="gs://prod-lake/geo_events/",
                is_mutating=False,
                status_code=200,
                caller_file="<notebook-cell>",
                caller_line=2,
                caller_func="<module>",
                hook_source="urllib3",
            )
        )
    for i in range(620):
        events.append(
            StorageEvent(
                timestamp=ts,
                provider="gcs",
                operation="HEAD",
                raw_operation="GCS objects.get(metadata)",
                uri=f"gs://prod-lake/geo_events/dt=2026-12/part-{i:04d}.parquet",
                bucket="prod-lake",
                key=f"geo_events/dt=2026-12/part-{i:04d}.parquet",
                prefix="gs://prod-lake/geo_events/",
                is_mutating=False,
                status_code=200,
                caller_file="<notebook-cell>",
                caller_line=2,
                caller_func="<module>",
                hook_source="urllib3",
            )
        )
    for i in range(48):
        events.append(
            StorageEvent(
                timestamp=ts,
                provider="gcs",
                operation="GET",
                raw_operation="GCS objects.get(media)",
                uri=f"gs://prod-lake/geo_events/dt=2026-12/part-{i:04d}.parquet",
                bucket="prod-lake",
                key=f"geo_events/dt=2026-12/part-{i:04d}.parquet",
                prefix="gs://prod-lake/geo_events/",
                is_mutating=False,
                bytes_read=1_450_000,
                status_code=200,
                caller_file="<notebook-cell>",
                caller_line=2,
                caller_func="<module>",
                hook_source="urllib3",
            )
        )
    # Cell line 4: accidental df.to_parquet("gs://prod-warehouse/...") -> BLOCKED before leaving notebook!
    events.append(
        StorageEvent(
            timestamp=ts,
            provider="gcs",
            operation="PUT",
            raw_operation="GCS objects.insert",
            uri="gs://prod-warehouse/customers/2026-12/part-000.parquet",
            bucket="prod-warehouse",
            key="customers/2026-12/part-000.parquet",
            prefix="gs://prod-warehouse/customers/",
            is_mutating=True,
            blocked=True,
            block_rule="--deny-write gs://prod-*",
            bytes_prevented=50_541_363,
            status_code=403,
            caller_file="<notebook-cell>",
            caller_line=4,
            caller_func="<module>",
            hook_source="urllib3",
            error="Blocked by --deny-write gs://prod-*",
        )
    )
    policy = PolicyConfig(
        mode="enforce",
        deny_write=["gs://prod-*"],
        runs_per_month=720,
        workers=12,
        budgets=BudgetConfig(max_list=50, max_head=500),
    )
    return analyze_events(
        events,
        policy=policy,
        command=["%%buckettrace", "--deny-write", "gs://prod-*", "--max-list", "50", "--max-head", "500", "--runs-per-month", "720", "--workers", "12"],
        duration_seconds=1.84,
        child_exit_code=1,
        tool_version=__version__,
        generated_at=ts,
        instrumented=True,
    )


def _find_chrome() -> str:
    candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        shutil.which("google-chrome") or "",
        shutil.which("chromium") or "",
    ]
    for path in candidates:
        if path and Path(path).is_file():
            return path
    raise RuntimeError("Google Chrome / Chromium not found for screenshot rendering")


def _capture(chrome: str, html_file: Path, png_out: Path, width: int, height: int) -> None:
    png_out.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--hide-scrollbars",
        "--force-device-scale-factor=2",
        f"--window-size={width},{height}",
        f"--screenshot={png_out}",
        html_file.resolve().as_uri(),
    ]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _render_cli_html(cli_text: str) -> str:
    esc = html.escape(cli_text)
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
  body {{ margin: 0; background: #fffcf0; padding: 22px; font-family: ui-monospace, 'SF Mono', Menlo, monospace; }}
  .win {{ background: #171615; color: #f2f0e5; border-radius: 10px; overflow: hidden;
          border: 1px solid #343331; box-shadow: 0 18px 40px -12px rgba(16,15,15,0.28); }}
  .bar {{ background: #242321; padding: 10px 14px; display: flex; align-items: center; gap: 7px;
          border-bottom: 1px solid #343331; font-size: 12px; color: #9c9a92; }}
  .dot {{ width: 10px; height: 10px; border-radius: 50%; display: inline-block; }}
  .d1 {{ background: #af3029; }} .d2 {{ background: #ad8301; }} .d3 {{ background: #66800b; }}
  .title {{ margin-left: 8px; }}
  pre {{ margin: 0; padding: 16px 18px; font-size: 11.8px; line-height: 1.42; white-space: pre-wrap; color: #f2f0e5; }}
</style></head><body>
  <div class="win">
    <div class="bar"><span class="dot d1"></span><span class="dot d2"></span><span class="dot d3"></span>
      <span class="title">zsh — buckettrace run --deny-write "gs://prod-*" -- python pipeline/run_monthly.py</span></div>
    <pre>$ buckettrace demo

{esc}</pre>
  </div>
</body></html>"""


def _render_notebook_html(jupyter_card: str) -> str:
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
  body {{ margin: 0; background: #f2f0e5; padding: 24px;
          font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #100f0f; }}
  .nb {{ max-width: 1020px; margin: 0 auto; background: #fffcf0; border: 1px solid #dad8ce;
         border-radius: 8px; padding: 20px 24px; box-shadow: 0 14px 32px -12px rgba(16,15,15,0.14); }}
  .nb-hdr {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #e6e4d9;
             padding-bottom: 10px; margin-bottom: 16px; font-family: ui-monospace, Menlo, monospace; font-size: 12px; color: #6f6e69; }}
  .cell {{ display: grid; grid-template-columns: 62px 1fr; gap: 10px; margin-bottom: 14px; align-items: start; }}
  .prompt {{ font-family: ui-monospace, Menlo, monospace; font-size: 12px; color: #6f6e69; text-align: right; padding-top: 8px; }}
  .code {{ background: #f2f0e5; border: 1px solid #dad8ce; border-left: 3px solid #af3029; border-radius: 4px;
           padding: 10px 12px; font-family: ui-monospace, Menlo, monospace; font-size: 12.5px; line-height: 1.5; white-space: pre; }}
  .kw {{ color: #af3029; font-weight: 600; }}
  .cm {{ color: #6f6e69; }}
  .out {{ padding-top: 2px; }}
</style></head><body>
  <div class="nb">
    <div class="nb-hdr"><span>monthly_geo_audit.ipynb · JupyterLab</span><span>Python 3.12 · buckettrace extension</span></div>
    <div class="cell">
      <div class="prompt">In [1]:</div>
      <div class="code"><span class="kw">%load_ext</span> buckettrace</div>
    </div>
    <div class="cell">
      <div class="prompt">In [2]:</div>
      <div class="code"><span class="kw">%%buckettrace</span> --deny-write gs://prod-* --max-list 50 --max-head 500 --runs-per-month 720 --workers 12
df = pd.read_parquet("gs://prod-lake/geo_events/dt=2026-12/", storage_options={{}})
<span class="cm"># Guard stops accidental prod write before a single byte leaves the notebook:</span>
df.to_parquet("gs://prod-warehouse/customers/2026-12/part-000.parquet", storage_options={{}})</div>
    </div>
    <div class="cell">
      <div class="prompt">Out [2]:</div>
      <div class="out">{jupyter_card}</div>
    </div>
  </div>
</body></html>"""


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    assets_dir = repo_root / "docs" / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    chrome = _find_chrome()

    report = build_demo_report(runs_per_month=720, workers=12)
    docs_index = repo_root / "docs" / "index.html"
    if not docs_index.is_file():
        docs_index.write_text(render_html_report(report), encoding="utf-8")

    # 1. Interactive Flexoki HTML Report screenshot (above-the-fold + full Scale Cost Simulator)
    _capture(chrome, docs_index, assets_dir / "buckettrace-report.png", width=1360, height=1220)

    with tempfile.TemporaryDirectory(prefix="bt-shots-") as tmp:
        tmp_path = Path(tmp)

        # 2. Terminal CLI screenshot (compact full summary including Zero-Write Receipt, zero clipping)
        full_cli = render_terminal_summary(report).splitlines()
        ap_count = len(report.anti_patterns)
        ap_idx = next((i for i, line in enumerate(full_cli) if line.startswith("Anti-Patterns Detected")), -1)
        cs_idx = next((i for i, line in enumerate(full_cli) if line.startswith("Top Call Sites:")), -1)
        if ap_idx != -1 and cs_idx != -1 and ap_count > 2:
            trimmed = full_cli[: ap_idx + 9] + [f"  ... (+{ap_count - 2} more anti-patterns in HTML report)", ""] + full_cli[cs_idx:]
            cli_text = "\n".join(trimmed)
        else:
            cli_text = "\n".join(full_cli)
        cli_html = tmp_path / "cli.html"
        cli_html.write_text(_render_cli_html(cli_text), encoding="utf-8")
        _capture(chrome, cli_html, assets_dir / "buckettrace-cli.png", width=1060, height=970)

        # 3. Jupyter Notebook inline HTML card screenshot (100% matching cell flags & <notebook-cell> callers)
        nb_report = _build_notebook_demo_report()
        nb_html = tmp_path / "notebook.html"
        nb_html.write_text(_render_notebook_html(render_jupyter_html(nb_report)), encoding="utf-8")
        _capture(chrome, nb_html, assets_dir / "buckettrace-notebook.png", width=1100, height=700)

    for p in sorted(assets_dir.glob("*.png")):
        print(f"Generated {p} ({p.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
