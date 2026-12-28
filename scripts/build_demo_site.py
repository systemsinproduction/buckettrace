"""Generate the live zero-egress interactive demo report at docs/index.html."""

from __future__ import annotations

from pathlib import Path

from buckettrace.demo import build_demo_report
from buckettrace.models import atomic_write_text
from buckettrace.reports import render_html_report


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    docs_index = repo_root / "docs" / "index.html"
    report = build_demo_report(runs_per_month=720, workers=12)
    html = render_html_report(
        report,
        title="buckettrace — Interactive Live Demo (Zero-Egress Storage X-Ray & Write Guard)",
    )
    atomic_write_text(docs_index, html)
    print(f"Wrote {docs_index} ({len(html):,} bytes)")


if __name__ == "__main__":
    main()
