"""Terminal, Markdown (PR comment), Jupyter inline HTML, and Flexoki editorial HTML renderers."""

from __future__ import annotations

import html
import json
import shlex
import sys
from collections.abc import Callable
from typing import Any

from buckettrace.models import StorageEvent, TraceReport


def _sanitize_text(text: str) -> str:
    """Replace lone UTF-16 surrogates (e.g. from POSIX surrogateescape argv) so UTF-8 encode never crashes."""
    return text.encode("utf-8", errors="replace").decode("utf-8")


def _console_safe(text: str, stream: Any = None) -> str:
    """Gracefully downgrade punctuation and unencodable characters on non-UTF-8 consoles (e.g. cp1252/ASCII)."""
    clean = _sanitize_text(text)
    enc = getattr(stream or sys.stdout, "encoding", None) or "utf-8"
    try:
        clean.encode(enc)
        return clean
    except (UnicodeEncodeError, LookupError):
        downgraded = (
            clean.replace("—", "-")
            .replace("·", "|")
            .replace("→", "->")
            .replace("×", "x")
        )
        try:
            return downgraded.encode(enc, errors="backslashreplace").decode(enc)
        except LookupError:
            return downgraded.encode("ascii", errors="backslashreplace").decode("ascii")


def _has_write_guard(receipt: Any) -> bool:
    return bool(receipt.read_only or receipt.deny_write or receipt.allow_write)


def _receipt_status_info(receipt: Any) -> tuple[str, str, str]:
    """Return ``(short_badge, detail_text, css_cls)`` across all honest receipt states."""
    if receipt.protected_write_calls_succeeded > 0:
        return (
            "PROTECTED WRITE OCCURRED",
            f"NOT VERIFIED ({receipt.protected_write_calls_succeeded} protected write(s) succeeded)",
            "blocked",
        )
    if not _has_write_guard(receipt):
        return ("NO WRITE GUARD CONFIGURED", "NO WRITE GUARD CONFIGURED", "neutral")
    if receipt.mode == "audit":
        return ("AUDIT MODE (NOT ENFORCED)", "AUDIT MODE (writes not blocked)", "warn")
    programs = list(receipt.unmonitored_programs)
    if programs:
        return (
            "UNVERIFIED (RAN OUTSIDE THE GUARD)",
            f"UNVERIFIED (ran outside the guard: {', '.join(programs)})",
            "warn",
        )
    native_mods = list(receipt.unmonitored_native_modules)
    if native_mods:
        mods_str = ", ".join(native_mods)
        return (
            "PARTIAL COVERAGE (NATIVE ENGINE DETECTED)",
            f"PARTIAL COVERAGE (native engine(s) detected: {mods_str}; C++/Rust HTTPS bypasses Python hooks)",
            "warn",
        )
    if not receipt.instrumented:
        return (
            "UNVERIFIED (UNINSTRUMENTED)",
            "UNVERIFIED (no instrumented Python process, or a damaged trace)",
            "warn",
        )
    if receipt.verified_zero_protected_writes:
        scope = f"; native clients checked through {receipt.proxy_upstream}" if receipt.proxy_upstream else ""
        return ("ZERO-WRITE VERIFIED", f"VERIFIED (0 protected writes succeeded{scope})", "good")
    return ("NOT VERIFIED", "NOT VERIFIED", "blocked")


def allow_hint(names: list[str]) -> str:
    """Command-line flags that accept exactly these names."""
    # A name such as `-f2` would be taken for an option of its own without the equals sign
    return " ".join(
        f"--allow-untraced{'=' if n.startswith('-') else ' '}{shlex.quote(n)}" for n in names
    )


def coverage_notes(report: TraceReport, *, name: Callable[[str], str] = str) -> list[str]:
    """Plain sentences about everything this trace could not see.

    ``name`` formats values that come from the traced program, so each renderer can escape them.
    """
    notes: list[str] = []
    if report.unmonitored_programs:
        named: list[str] = []
        for program in report.unmonitored_programs:
            where = report.program_callers.get(program, "")
            if where and where != "the command itself":
                where = f"started at {name(where)}"
            named.append(f"{name(program)} ({where})" if where else name(program))
        notes.append(
            f"Ran outside the guard: {', '.join(named)}. Its storage calls are not checked or counted."
        )
        if any(p.startswith(("a worker", "a child")) for p in report.unmonitored_programs):
            notes.append(
                "Start worker pools inside the guard, and wait for child processes or close the pool "
                "before it ends."
            )
    if report.unmonitored_native_modules:
        mods_str = ", ".join(name(m) for m in report.unmonitored_native_modules)
        notes.append(
            f"Native storage engine(s) detected ({mods_str}) without --proxy-upstream "
            "— C++/Rust HTTPS calls bypass Python HTTP hooks."
        )
        if any("imported before the guard" in m for m in report.unmonitored_native_modules):
            notes.append(
                "To have pyarrow checked, call buckettrace.install_hooks() before the first import of pyarrow."
            )
    if report.uncounted_clients:
        clients = ", ".join(name(c) for c in report.uncounted_clients)
        notes.append(
            f"Requests not counted: {clients}. "
            "Its writes are checked, but call counts and costs are too low."
        )
        if any(c.startswith("pyarrow") for c in report.uncounted_clients):
            notes.append(
                "To count pandas parquet calls, pass storage_options={} so that pandas uses s3fs or gcsfs."
            )
    return notes


def format_bytes(num_bytes: int) -> str:
    n = float(max(0, num_bytes))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024.0 or unit == "TiB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TiB"


def _event_size(event: StorageEvent) -> str:
    size = event.bytes_prevented if event.blocked else event.bytes_written
    # pyarrow opens a file before it knows how much it will write
    return "size unknown" if event.hook_source == "pyarrow" and size == 0 else format_bytes(size)


def format_usd(amount: float) -> str:
    if amount == 0:
        return "$0.00"
    if 0 < amount < 0.0001:
        return "<$0.0001"
    if amount < 0.10:
        return f"${amount:.4f}"
    if amount < 1000:
        return f"${amount:.2f}"
    return f"${amount:,.2f}"


def _format_signed_usd_delta(delta: float, *, min_decimals: int = 4) -> str:
    if delta == 0:
        return f"+0.{'0' * min_decimals}"
    if 0 < abs(delta) < 1e-5:
        return f"{delta:+.8f}"
    if 0 < abs(delta) < 0.0001:
        return f"{delta:+.6f}"
    return f"{delta:+.{min_decimals}f}"


def _md_code(text: str) -> str:
    escaped = (
        str(text)
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("`", "'")
        .replace("|", "\\|")
    )
    return f"`{escaped}`"


def _md_text(text: str) -> str:
    return (
        str(text)
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("|", "\\|")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def render_terminal_summary(report: TraceReport, *, stream: Any = None) -> str:
    """Render a crisp, scannable plain-text terminal summary."""
    lines: list[str] = []
    cmd_str = " ".join(report.command) if report.command else "(python)"
    lines.append(
        f"buckettrace v{report.tool_version} — {report.status} "
        f"({report.duration_seconds:.2f}s · mode={report.mode})"
    )
    lines.append(f"Command : {cmd_str}")
    lines.append("-" * 88)

    blocked_events = [e for e in report.events if e.blocked or e.would_block]
    if blocked_events:
        heading = (
            "BLOCKED WRITES (prevented before leaving host)"
            if report.blocked_calls
            else "AUDIT VIOLATIONS (would have been blocked)"
        )
        lines.append(f"!! {heading} ({len(blocked_events)})")
        for ev in blocked_events[:10]:
            tag = "BLOCKED" if ev.blocked else "WOULD-BLOCK"
            sz = _event_size(ev)
            lines.append(
                f"   [{tag}] {ev.operation} -> {ev.uri} ({sz}) | rule: {ev.block_rule}"
            )
            lines.append(f"            caller: {ev.caller}")
        if len(blocked_events) > 10:
            lines.append(f"   ... and {len(blocked_events) - 10} more")
        lines.append("-" * 88)

    lines.append(
        f"{'Bucket / Prefix':<38} {'LIST':>6} {'HEAD':>7} {'GET':>6} {'PUT':>6} {'DEL':>5} {'BLK':>4} {'Cost':>10}"
    )
    lines.append("-" * 88)
    if not report.prefixes:
        lines.append(
            "  (no calls observed; see the warnings below)"
            if report.incomplete
            else "  (no object-storage calls observed)"
        )
    else:
        for p in report.prefixes[:15]:
            pref = p.prefix if len(p.prefix) <= 38 else ("..." + p.prefix[-35:])
            gets = p.get_calls + p.get_range_calls
            puts = p.put_calls + p.other_mutating_calls
            lines.append(
                f"{pref:<38} {p.list_calls:>6,} {p.head_calls:>7,} {gets:>6,} "
                f"{puts:>6,} {p.delete_calls:>5,} {p.blocked_calls:>4,} "
                f"{format_usd(p.est_cost_usd):>10}"
            )
    lines.append("-" * 88)

    c = report.cost
    lines.append(
        f"Totals  : {report.total_calls:,} calls "
        f"(Class A={c.class_a_calls:,}, Class B={c.class_b_calls:,}, Free={c.free_calls:,}) · "
        f"Read {format_bytes(report.bytes_read)} · Written {format_bytes(report.bytes_written)}"
    )
    if report.bytes_prevented > 0:
        lines.append(
            f"Prevented: {format_bytes(report.bytes_prevented)} blocked from mutating protected buckets"
        )
    lines.append(
        f"Est Cost: {format_usd(c.total_run_cost_usd)}/run  ->  "
        f"{format_usd(c.projected_monthly_cost_usd)}/mo "
        f"(at {c.runs_per_month:,} runs/mo x {c.workers:,} worker(s))"
    )
    if c.egress_warning_bytes > 0:
        lines.append(
            f"Egress  : {format_bytes(c.egress_warning_bytes)} cross-region read "
            f"(~{format_usd(c.egress_est_cost_usd)}/run) from {', '.join(c.cross_region_buckets)}"
        )

    if report.anti_patterns:
        lines.append("")
        lines.append(f"Anti-Patterns Detected ({len(report.anti_patterns)}):")
        for ap in report.anti_patterns[:10]:
            lines.append(f"  [{ap.severity}] {ap.title}")
            lines.append(f"    Detail : {ap.detail}")
            if ap.caller:
                lines.append(f"    Caller : {ap.caller}")
            lines.append(f"    Fix    : {ap.fix_hint}")

    if report.callers:
        lines.append("")
        lines.append("Top Call Sites:")
        for idx, cs in enumerate(report.callers[:6], start=1):
            blk_str = f" BLK:{cs.blocked_calls:,}" if cs.blocked_calls else ""
            call_word = "call" if cs.total_calls == 1 else "calls"
            lines.append(
                f"  {idx}. {cs.caller:<44} {cs.total_calls:>7,} {call_word:<5} "
                f"(L:{cs.list_calls:,} H:{cs.head_calls:,} G:{cs.get_calls:,} W:{cs.mutating_calls:,}{blk_str}) "
                f"{format_usd(cs.est_cost_usd)}"
            )

    if report.budget_violations:
        lines.append("")
        lines.append(f"Budget Violations ({len(report.budget_violations)}):")
        for v in report.budget_violations:
            lines.append(f"  FAIL: {v.message}")

    notes = coverage_notes(report)
    if notes:
        lines.append("")
        lines.extend(f"WARNING : {note}" for note in notes)
    if report.acknowledged_untraced:
        lines.append("")
        lines.append(f"Accepted without a check: {', '.join(report.acknowledged_untraced)}")

    r = report.receipt
    _, receipt_status, _ = _receipt_status_info(r)
    lines.append("")
    lines.append(f"Zero-Write Receipt: {receipt_status} · sha256:{r.sha256[:16]}...")
    return _console_safe("\n".join(lines), stream=stream)


def render_markdown_report(report: TraceReport) -> str:
    """Render a sticky GitHub PR comment / Markdown audit summary."""
    c = report.cost
    r = report.receipt
    mut_total = report.put_calls + report.other_mutating_calls
    lines: list[str] = [
        "<!-- buckettrace-pr-comment -->",
        f"## buckettrace Report — `{report.status}`",
        "",
        (
            f"**Calls:** `{report.total_calls:,}` "
            f"(LIST `{report.list_calls:,}` · HEAD `{report.head_calls:,}` · "
            f"GET `{report.get_calls + report.get_range_calls:,}` · "
            f"PUT/Mutate `{mut_total:,}` · DEL `{report.delete_calls:,}`)  "
        ),
        (
            f"**Blocked Writes:** `{report.blocked_calls:,}` "
            f"(`{format_bytes(report.bytes_prevented)}` prevented) · "
            f"**Est. Cost:** `{format_usd(c.total_run_cost_usd)}/run` → "
            f"**`{format_usd(c.projected_monthly_cost_usd)}/mo`** "
            f"(`{c.runs_per_month:,}` runs/mo × `{c.workers:,}` workers)"
        ),
        "",
    ]

    for note in coverage_notes(report, name=_md_code):
        lines.append(f"> **Warning — Partial Coverage:** {note}")
        lines.append("")

    blocked_events = [e for e in report.events if e.blocked or e.would_block]
    if blocked_events:
        lines.append("### Blocked / Violating Writes")
        lines.append("")
        lines.append("| Mode | Op | Target URI | Bytes | Rule | Caller |")
        lines.append("| --- | --- | --- | ---: | --- | --- |")
        for ev in blocked_events[:20]:
            tag = "BLOCKED" if ev.blocked else "AUDIT"
            sz = _event_size(ev)
            lines.append(
                f"| `{tag}` | `{ev.operation}` | {_md_code(ev.uri)} | {sz} | "
                f"{_md_code(ev.block_rule)} | {_md_code(ev.caller)} |"
            )
        lines.append("")

    if report.budget_violations:
        lines.append("### Budget Violations")
        lines.append("")
        for v in report.budget_violations:
            lines.append(f"- **FAIL:** {_md_text(v.message)}")
        lines.append("")

    if report.anti_patterns:
        lines.append("### Detected Storage Anti-Patterns")
        lines.append("")
        for ap in report.anti_patterns[:12]:
            loc = f" ({_md_code(ap.caller)})" if ap.caller else ""
            lines.append(
                f"- **`{ap.severity}` {_md_text(ap.title)}**{loc}: "
                f"{_md_text(ap.detail)} *Fix:* {_md_text(ap.fix_hint)}"
            )
        lines.append("")

    if report.prefixes:
        lines.append("### Bucket & Prefix Breakdown")
        lines.append("")
        lines.append("| Prefix | LIST | HEAD | GET | PUT/Mutate | DEL | Blocked | Est. Cost |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for p in report.prefixes[:20]:
            gets = p.get_calls + p.get_range_calls
            muts = p.put_calls + p.other_mutating_calls
            lines.append(
                f"| {_md_code(p.prefix)} | {p.list_calls:,} | {p.head_calls:,} | {gets:,} | "
                f"{muts:,} | {p.delete_calls:,} | {p.blocked_calls:,} | {format_usd(p.est_cost_usd)} |"
            )
        lines.append("")

    receipt_badge, _, _ = _receipt_status_info(r)
    receipt_json = json.dumps(r.to_dict(), indent=2, allow_nan=False).replace("````", "` ` ` `")
    lines.extend(
        [
            "<details>",
            f"<summary>Zero-Write Integrity Receipt (SHA-256 checksum) — <strong>{receipt_badge}</strong> (<code>sha256:{r.sha256[:16]}</code>)</summary>",
            "",
            "````json",
            receipt_json,
            "````",
            "</details>",
            "",
        ]
    )
    return "\n".join(lines)


def render_diff_terminal(diff: dict[str, Any]) -> str:
    """Render a baseline vs current trace diff for terminal output."""
    status = "REGRESSED" if diff["regressed"] else "OK"
    lines = [
        f"buckettrace diff — {status}",
        "-" * 74,
        f"{'Metric':<20} {'Baseline':>14} {'Current':>14} {'Delta':>12} {'Change':>10}",
        "-" * 74,
    ]
    for row in diff["metrics"]:
        pct_str = f"{row['pct_change']:+.1f}%" if row["pct_change"] is not None else "NEW"
        lines.append(
            f"{row['label']:<20} {row['baseline']:>14,} {row['current']:>14,} "
            f"{row['delta']:>+12,} {pct_str:>10}"
        )
    lines.append("-" * 74)
    run_delta_str = _format_signed_usd_delta(float(diff["cost_delta_run_usd"]), min_decimals=4)
    mo_delta_str = _format_signed_usd_delta(float(diff["cost_delta_monthly_usd"]), min_decimals=2)
    lines.append(
        f"Cost Delta : {run_delta_str} USD/run  "
        f"({mo_delta_str} USD/mo: "
        f"{format_usd(diff['baseline_monthly_usd'])} -> {format_usd(diff['current_monthly_usd'])})"
    )
    if diff["new_prefixes"]:
        lines.append(f"New Prefixes: {', '.join(diff['new_prefixes'][:8])}")
    if diff["incomplete"]:
        lines.append(f"WARNING    : {diff['incomplete']}")
    if diff["regressions"]:
        lines.append("")
        lines.append("Regressions:")
        for msg in diff["regressions"]:
            lines.append(f"  FAIL: {msg}")
    return _console_safe("\n".join(lines))


def render_diff_markdown(diff: dict[str, Any]) -> str:
    """Render a baseline vs current diff in Markdown for PR comments."""
    status = "REGRESSED" if diff["regressed"] else "OK"
    lines = [
        "<!-- buckettrace-diff-comment -->",
        f"## buckettrace Storage Diff — `{status}`",
        "",
        "| Metric | Baseline | Current | Delta | Change |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for row in diff["metrics"]:
        pct_str = f"{row['pct_change']:+.1f}%" if row["pct_change"] is not None else "NEW"
        lines.append(
            f"| {_md_text(row['label'])} | {row['baseline']:,} | {row['current']:,} | "
            f"{row['delta']:+,} | {pct_str} |"
        )
    lines.append("")
    run_delta_str = _format_signed_usd_delta(float(diff["cost_delta_run_usd"]), min_decimals=4)
    mo_delta_str = _format_signed_usd_delta(float(diff["cost_delta_monthly_usd"]), min_decimals=2)
    lines.append(
        f"**Cost Delta:** `{run_delta_str} USD/run` · "
        f"**Projected Monthly Cost:** `{format_usd(diff['baseline_monthly_usd'])}` → "
        f"`{format_usd(diff['current_monthly_usd'])}` (`{mo_delta_str} USD/mo`)"
    )
    if diff["incomplete"]:
        lines.append("")
        lines.append(f"> **Warning:** {_md_text(diff['incomplete'])}")
    if diff["regressions"]:
        lines.append("")
        lines.append("### Regressions")
        for msg in diff["regressions"]:
            lines.append(f"- **FAIL:** {_md_text(msg)}")
    lines.append("")
    return "\n".join(lines)


def render_jupyter_html(report: TraceReport) -> str:
    """Compact self-contained Flexoki warm-paper HTML card for Jupyter / VS Code / Colab output."""
    is_fail = report.status in {"BLOCKED", "BUDGET_EXCEEDED", "AUDIT_VIOLATION"}
    is_warn = report.status in {"WARNING", "INCOMPLETE"}
    accent = "#af3029" if is_fail else ("#7c5900" if is_warn else "#4f6a08")
    accent_bg = (
        "rgba(175,48,41,0.09)"
        if is_fail
        else ("rgba(173,131,1,0.14)" if is_warn else "rgba(102,128,11,0.11)")
    )
    c = report.cost
    r = report.receipt

    blocked_html = ""
    blocked_evs = [e for e in report.events if e.blocked or e.would_block]
    if blocked_evs:
        items = "".join(
            f"<div style='margin-top:6px;padding:7px 10px;background:rgba(175,48,41,0.08);"
            f"border-left:3px solid #af3029;border-radius:0 4px 4px 0;font-size:12px;'>"
            f"<strong style='color:#af3029;font-family:ui-monospace,Menlo,monospace;'>"
            f"{'BLOCKED' if e.blocked else 'AUDIT'} {html.escape(e.operation)}</strong> "
            f"<code style='background:#f2f0e5;padding:1px 4px;border-radius:3px;color:#100f0f;'>"
            f"{html.escape(e.uri)}</code> "
            f"({_event_size(e)}) · "
            f"<span style='color:#403e3c;'>rule: {html.escape(e.block_rule)} · {html.escape(e.caller)}</span>"
            f"</div>"
            for e in blocked_evs[:5]
        )
        blocked_html = f"<div style='margin-top:10px;'>{items}</div>"

    viol_html = ""
    if report.budget_violations:
        v_items = "".join(
            f"<li style='color:#af3029;margin:2px 0;'>{html.escape(v.message)}</li>"
            for v in report.budget_violations
        )
        viol_html = (
            "<div style='margin-top:10px;padding:8px 10px;background:#faf5ea;"
            "border:1px solid rgba(175,48,41,0.35);border-radius:4px;font-size:12.5px;'>"
            "<strong style='color:#af3029;'>Budget Violations</strong>"
            f"<ul style='margin:4px 0 0 18px;padding:0;'>{v_items}</ul></div>"
        )

    ap_html = ""
    if report.anti_patterns:
        ap_items = "".join(
            f"<div style='margin-top:5px;font-size:12.5px;color:#100f0f;'>"
            f"<span style='font-family:ui-monospace,Menlo,monospace;font-size:10.5px;padding:1px 6px;"
            f"border-radius:999px;background:{'#af3029' if a.severity == 'CRITICAL' else 'rgba(173,131,1,0.16)'};"
            f"color:{'#fffcf0' if a.severity == 'CRITICAL' else '#7c5900'};margin-right:6px;'>"
            f"{html.escape(a.severity)}</span>"
            f"<strong>{html.escape(a.title)}</strong> "
            f"<span style='color:#62615c;font-family:ui-monospace,Menlo,monospace;font-size:11px;'>"
            f"{html.escape(a.caller)}</span></div>"
            for a in report.anti_patterns[:4]
        )
        ap_html = (
            f"<div style='margin-top:10px;padding-top:9px;border-top:1px solid #e6e4d9;'>"
            f"<div style='font-family:ui-monospace,Menlo,monospace;font-size:10.5px;"
            f"text-transform:uppercase;letter-spacing:0.06em;color:#62615c;'>"
            f"Top Anti-Patterns ({len(report.anti_patterns)})</div>{ap_items}</div>"
        )

    native_html = "".join(
        "<div style='margin-top:10px;padding:7px 10px;background:rgba(173,131,1,0.12);"
        "border-left:3px solid #7c5900;border-radius:0 4px 4px 0;font-size:12px;color:#403e3c;'>"
        f"<strong style='color:#7c5900;'>Partial Coverage:</strong> {note}</div>"
        for note in coverage_notes(report, name=lambda n: f"<code>{html.escape(n)}</code>")
    )
    if report.acknowledged_untraced:
        ack_items = ", ".join(f"<code>{html.escape(n)}</code>" for n in report.acknowledged_untraced)
        native_html += (
            "<div style='margin-top:8px;padding:6px 10px;background:#f2f0e5;"
            "border-left:3px solid #62615c;border-radius:0 4px 4px 0;font-size:12px;color:#403e3c;'>"
            f"Accepted without a check: {ack_items}.</div>"
        )

    short_badge, _, badge_cls = _receipt_status_info(r)
    color_map = {"good": "#4f6a08", "neutral": "#62615c", "warn": "#7c5900", "blocked": "#af3029"}
    receipt_tag = f"<span style='color:{color_map.get(badge_cls, '#af3029')};'>{html.escape(short_badge)}</span>"

    return (
        "<div style=\"background:#fffcf0;color:#100f0f;border:1px solid #dad8ce;"
        "border-top:2px solid #100f0f;border-radius:5px;padding:14px 16px;"
        "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;"
        "max-width:980px;line-height:1.45;\">"
        "<div style='display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;'>"
        "<div style=\"font-family:'Iowan Old Style',Georgia,serif;font-size:18px;font-weight:600;\">"
        "bucket<span style='color:#af3029;'>trace</span> "
        "<span style='font-family:ui-monospace,Menlo,monospace;font-size:11px;color:#62615c;"
        f"font-weight:400;'>· mode={html.escape(report.mode)} · {report.duration_seconds:.2f}s</span></div>"
        f"<div style='font-family:ui-monospace,Menlo,monospace;font-size:11.5px;font-weight:600;"
        f"padding:3px 10px;border-radius:999px;background:{accent_bg};color:{accent};"
        f"border:1px solid {accent};'>{html.escape(report.status)}</div>"
        "</div>"
        "<div style='display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-top:12px;'>"
        f"<div style='border-top:2px solid #100f0f;padding-top:6px;'>"
        "<div style='font-family:ui-monospace,Menlo,monospace;font-size:10px;text-transform:uppercase;color:#62615c;'>Calls</div>"
        f"<div style=\"font-family:'Iowan Old Style',Georgia,serif;font-size:20px;font-weight:600;\">{report.total_calls:,}</div>"
        f"<div style='font-family:ui-monospace,Menlo,monospace;font-size:10.5px;color:#62615c;'>L:{report.list_calls:,} H:{report.head_calls:,}</div></div>"
        f"<div style='border-top:2px solid {'#af3029' if report.blocked_calls else '#4f6a08'};padding-top:6px;'>"
        "<div style='font-family:ui-monospace,Menlo,monospace;font-size:10px;text-transform:uppercase;color:#62615c;'>Blocked</div>"
        f"<div style=\"font-family:'Iowan Old Style',Georgia,serif;font-size:20px;font-weight:600;color:{'#af3029' if report.blocked_calls else '#4f6a08'};\">{report.blocked_calls:,}</div>"
        f"<div style='font-family:ui-monospace,Menlo,monospace;font-size:10.5px;color:#62615c;'>{format_bytes(report.bytes_prevented)} saved</div></div>"
        f"<div style='border-top:2px solid {'#7c5900' if report.amplification_ratio >= 10 else '#100f0f'};padding-top:6px;'>"
        "<div style='font-family:ui-monospace,Menlo,monospace;font-size:10px;text-transform:uppercase;color:#62615c;'>Amplification</div>"
        f"<div style=\"font-family:'Iowan Old Style',Georgia,serif;font-size:20px;font-weight:600;\">{report.amplification_ratio:,.1f}x</div>"
        "<div style='font-family:ui-monospace,Menlo,monospace;font-size:10.5px;color:#62615c;'>meta / data</div></div>"
        "<div style='border-top:2px solid #100f0f;padding-top:6px;'>"
        "<div style='font-family:ui-monospace,Menlo,monospace;font-size:10px;text-transform:uppercase;color:#62615c;'>Est. Cost / Run</div>"
        f"<div style=\"font-family:'Iowan Old Style',Georgia,serif;font-size:20px;font-weight:600;\">{format_usd(c.total_run_cost_usd)}</div>"
        f"<div style='font-family:ui-monospace,Menlo,monospace;font-size:10.5px;color:#62615c;'>{format_usd(c.projected_monthly_cost_usd)}/mo</div></div>"
        "<div style='border-top:2px solid #100f0f;padding-top:6px;'>"
        "<div style='font-family:ui-monospace,Menlo,monospace;font-size:10px;text-transform:uppercase;color:#62615c;'>Transfer</div>"
        f"<div style=\"font-family:'Iowan Old Style',Georgia,serif;font-size:20px;font-weight:600;\">{format_bytes(report.bytes_read + report.bytes_written)}</div>"
        f"<div style='font-family:ui-monospace,Menlo,monospace;font-size:10.5px;color:#62615c;'>R:{format_bytes(report.bytes_read)}</div></div>"
        "</div>"
        f"{blocked_html}{viol_html}{native_html}{ap_html}"
        "<div style='margin-top:10px;padding-top:8px;border-top:1px solid #e6e4d9;"
        "font-family:ui-monospace,Menlo,monospace;font-size:11px;color:#62615c;"
        "display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;'>"
        f"<span>Receipt: {receipt_tag} · sha256:{html.escape(r.sha256[:16])}</span>"
        "<span>buckettrace · zero-egress · Apache-2.0</span></div></div>"
    )


def _safe_json_for_script(data: dict[str, Any]) -> str:
    """Serialize JSON safely for inline HTML <script type='application/json'> embedding."""
    raw = json.dumps(data, separators=(",", ":"), allow_nan=False)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_html_report(report: TraceReport, *, title: str | None = None) -> str:
    """Render a zero-egress, CSP-hardened interactive HTML report in the Flexoki editorial design system."""
    page_title = html.escape(title or f"buckettrace · Storage X-Ray & Write Guard ({report.status})")

    # Stratify raw events for snappy rendering while preserving ALL blocked events and every op type
    max_events_in_ui = 400
    blocked_evs = [e for e in report.events if e.blocked or e.would_block]
    other_evs = [e for e in report.events if not (e.blocked or e.would_block)]
    if len(blocked_evs) + len(other_evs) <= max_events_in_ui:
        ui_events = blocked_evs + other_evs
    else:
        budget = max(0, max_events_in_ui - len(blocked_evs))
        by_op: dict[str, list[Any]] = {}
        for ev in other_evs:
            by_op.setdefault(ev.operation, []).append(ev)
        sampled: list[Any] = []
        per_op = max(10, budget // max(1, len(by_op)))
        for ev_list in by_op.values():
            sampled.extend(ev_list[:per_op])
        sampled.sort(key=lambda e: e.timestamp)
        ui_events = blocked_evs + sampled[:budget]

    payload = report.to_dict(include_events=False)
    payload["events"] = [e.to_dict() for e in ui_events]
    payload["events_total_count"] = len(report.events)
    payload["events_truncated"] = len(report.events) > len(ui_events)
    payload["markdown_report"] = render_markdown_report(report)

    json_blob = _safe_json_for_script(payload)

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src 'none'; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'" />
  <title>{page_title}</title>
  <link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='6' fill='%23fffcf0' stroke='%23af3029' stroke-width='2'/><path d='M9 9 H23 M9 16 H20 M9 23 H17' fill='none' stroke='%23af3029' stroke-width='2.6' stroke-linecap='round'/></svg>" />
  <style>
    :root {{
      --paper: #fffcf0;
      --paper-2: #f2f0e5;
      --line: #e6e4d9;
      --line-2: #dad8ce;
      --muted: #62615c;
      --ink-2: #403e3c;
      --ink: #100f0f;
      --accent: #af3029;
      --accent-wash: rgba(175, 48, 41, 0.09);
      --accent-line: rgba(175, 48, 41, 0.36);
      --accent-fill: #f9eee2;
      --warn: #7c5900;
      --warn-wash: rgba(173, 131, 1, 0.14);
      --good: #4f6a08;
      --good-wash: rgba(102, 128, 11, 0.11);
      --serif: 'Iowan Old Style', 'Palatino Linotype', 'Book Antiqua', Georgia, serif;
      --sans: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      --mono: ui-monospace, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace;
    }}
    * {{ box-sizing: border-box; }}
    html, body {{ overflow-x: hidden; }}
    body {{
      margin: 0; background: var(--paper); color: var(--ink);
      font-family: var(--serif); font-size: 17px; line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }}
    .wrap {{ width: 100%; max-width: 100%; margin: 0 auto; padding: 0 clamp(14px, 2.2vw, 32px); }}
    .topbar-inner > *, .hero > *, .summary-head > * {{ min-width: 0; max-width: 100%; }}
    .meta, .brand, .sub, .summary-verdict {{ overflow-wrap: anywhere; }}

    .topbar {{ border-bottom: 1px solid var(--line-2); padding: 13px 0; }}
    .topbar-inner {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }}
    .brand {{ font-family: var(--serif); font-size: 20px; font-weight: 600; letter-spacing: -0.015em; }}
    .brand em {{ font-style: normal; color: var(--accent); }}
    .meta {{ font-family: var(--mono); font-size: 11.5px; color: var(--muted); display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }}

    .hero {{ padding: clamp(18px, 2.4vw, 28px) 0 14px; display: flex; justify-content: space-between; align-items: flex-start; gap: 18px; flex-wrap: nowrap; }}
    .hero-left {{ flex: 1; min-width: 0; }}
    .hero-badges {{ display: flex; flex-direction: column; align-items: flex-end; gap: 7px; flex-shrink: 0; padding-top: 18px; }}
    .kicker {{ font-family: var(--mono); font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); margin: 0 0 7px; }}
    h1 {{ font-family: var(--serif); font-size: clamp(1.75rem, 3.2vw, 2.65rem); font-weight: 500; line-height: 1.08; letter-spacing: -0.02em; margin: 0 0 8px; }}
    h1 em {{ font-style: normal; color: var(--accent); }}
    .sub {{ font-family: var(--sans); font-size: 14.5px; color: var(--ink-2); margin: 0 0 9px; max-width: 88ch; }}
    .cmd-pill {{
      font-family: var(--mono); font-size: 11.5px; color: var(--ink);
      background: var(--paper-2); border: 1px solid var(--line-2);
      border-radius: 4px; padding: 5px 10px; display: inline-block; max-width: 100%;
      overflow-wrap: anywhere; word-break: normal;
    }}
    button:focus-visible, .tab:focus-visible, .select-trigger:focus-visible,
    .menu-item:focus-visible, .pg-btn:focus-visible, input:focus-visible {{
      outline: 2px solid var(--accent); outline-offset: 2px;
    }}

    .gate-badge {{ font-family: var(--mono); font-size: 12.5px; font-weight: 500; padding: 8px 14px; border-radius: 5px; border: 1px solid; white-space: nowrap; }}
    .gate-badge.fail {{ background: var(--accent-wash); color: var(--accent); border-color: var(--accent-line); }}
    .gate-badge.warn {{ background: var(--warn-wash); color: var(--warn); border-color: rgba(138,100,0,0.35); }}
    .gate-badge.pass {{ background: var(--good-wash); color: var(--good); border-color: rgba(79,106,8,0.35); }}

    .kpis {{ display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 0 20px; margin: 14px 0 18px; }}
    @media (max-width: 1020px) {{ .kpis {{ grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 4px 16px; }} }}
    @media (max-width: 540px) {{ .kpis {{ grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 4px 12px; }} }}
    .kpi {{ border-top: 2px solid var(--ink); padding: 10px 0 12px; }}
    .kpi.alert {{ border-top-color: var(--accent); }}
    .kpi.warn {{ border-top-color: var(--warn); }}
    .kpi.good {{ border-top-color: var(--good); }}
    .kpi .k {{ font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }}
    .kpi .v {{ font-family: var(--serif); font-size: clamp(1.65rem, 2.3vw, 2.1rem); font-weight: 600; line-height: 1.1; margin: 4px 0 3px; font-variant-numeric: tabular-nums; }}
    .kpi.alert .v {{ color: var(--accent); }}
    .kpi.warn .v {{ color: var(--warn); }}
    .kpi.good .v {{ color: var(--good); }}
    .kpi .n {{ font-family: var(--mono); font-size: 11px; color: var(--muted); }}

    .summary-card {{
      background: var(--paper-2); border: 1px solid var(--line-2); border-left: 3px solid var(--ink);
      border-radius: 0 5px 5px 0; padding: 13px 16px; margin: 0 0 18px; font-family: var(--sans);
    }}
    .summary-card.fail {{ border-left-color: var(--accent); background: #faf5ea; }}
    .summary-card.pass {{ border-left-color: var(--good); background: #f6f7ec; }}
    .summary-head {{ display: flex; justify-content: space-between; align-items: baseline; gap: 12px; flex-wrap: wrap; margin-bottom: 6px; }}
    .summary-title {{ font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }}
    .summary-verdict {{ font-size: 14px; color: var(--ink); margin: 0; line-height: 1.5; }}

    .sec {{ margin-top: 26px; border-top: 1px solid var(--ink); padding-top: 14px; }}
    .sec-head {{ display: flex; justify-content: space-between; align-items: baseline; gap: 12px; flex-wrap: wrap; margin-bottom: 12px; }}
    .sec h2 {{ font-family: var(--serif); font-size: 1.4rem; font-weight: 520; margin: 0; }}
    .sec-note {{ font-family: var(--sans); font-size: 13.5px; color: var(--ink-2); margin: -4px 0 12px; }}

    .well {{
      background: var(--paper-2); border: 1px solid var(--line-2); border-radius: 5px; padding: 15px 16px;
    }}
    .sim-grid {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 18px; align-items: end; }}
    @media (max-width: 860px) {{ .sim-grid {{ grid-template-columns: 1fr; }} }}
    .slider-box label {{
      display: flex; justify-content: space-between; font-family: var(--mono);
      font-size: 11.5px; color: var(--ink-2); margin-bottom: 7px;
    }}
    .slider-box input[type="range"] {{ width: 100%; accent-color: var(--accent); cursor: pointer; }}
    .sim-out {{ border-left: 3px solid var(--accent); padding-left: 14px; }}
    .sim-out .lbl {{ font-family: var(--mono); font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
    .sim-out .big {{ font-family: var(--serif); font-size: clamp(1.75rem, 2.5vw, 2.2rem); font-weight: 600; color: var(--ink); line-height: 1.1; margin: 4px 0; }}
    .sim-out .brk {{ font-family: var(--mono); font-size: 11.5px; color: var(--ink-2); }}
    .presets {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 13px; padding-top: 11px; border-top: 1px solid var(--line); }}

    .btn {{
      height: 34px; font-family: var(--mono); font-size: 11.5px; padding: 0 12px; border-radius: 4px;
      border: 1px solid var(--accent); background: var(--accent); color: var(--paper);
      cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 6px; white-space: nowrap;
    }}
    .btn:hover {{ opacity: 0.9; }}
    .btn.ghost {{ background: var(--paper); color: var(--ink); border-color: var(--line-2); }}
    .btn.ghost:hover {{ border-color: var(--ink); }}
    .btn.sm {{ height: 29px; padding: 0 10px; font-size: 11px; }}
    .btn:disabled {{ opacity: 0.42; cursor: not-allowed; }}

    .finding-list {{ display: flex; flex-direction: column; gap: 10px; }}
    .fbox {{
      background: var(--paper); border: 1px solid var(--line-2); border-left: 3px solid var(--ink);
      border-radius: 0 5px 5px 0; padding: 12px 14px; font-family: var(--sans); font-size: 13.5px;
    }}
    .fbox.critical, .fbox.blocked {{ border-left-color: var(--accent); background: #faf5ea; }}
    .fbox.high {{ border-left-color: var(--warn); }}
    .fbox-top {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 5px; font-weight: 600; }}
    .fbox-meta {{ font-family: var(--mono); font-size: 11.5px; color: var(--muted); margin-top: 5px; overflow-wrap: anywhere; }}
    .fbox-fix {{ font-size: 13px; color: var(--ink-2); margin-top: 6px; padding-top: 6px; border-top: 1px solid var(--line); }}

    .pill {{ display: inline-flex; align-items: center; font-family: var(--mono); font-size: 10.5px; font-weight: 500; padding: 2.5px 8px; border-radius: 999px; white-space: nowrap; }}
    .pill.critical, .pill.blocked {{ background: var(--accent); color: var(--paper); }}
    .pill.high, .pill.audit {{ background: var(--accent-wash); color: var(--accent); }}
    .pill.medium, .pill.warn {{ background: var(--warn-wash); color: var(--warn); }}
    .pill.good {{ background: var(--good-wash); color: var(--good); }}
    .pill.neutral {{ background: var(--paper-2); color: var(--ink-2); border: 1px solid var(--line); }}

    .toolbar {{
      display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;
      margin: 0 0 12px; padding: 10px 13px; background: var(--paper-2);
      border: 1px solid var(--line-2); border-radius: 5px;
    }}
    .tabs {{ display: flex; gap: 6px; flex-wrap: wrap; }}
    .tab {{
      font-family: var(--mono); font-size: 11.5px; padding: 5px 10px; border-radius: 999px;
      border: 1px solid var(--line-2); background: var(--paper); color: var(--ink-2); cursor: pointer;
    }}
    .tab:hover {{ border-color: var(--ink); color: var(--ink); }}
    .tab.active {{ border-color: var(--accent); background: var(--accent-wash); color: var(--accent); font-weight: 500; }}
    .search {{
      height: 34px; width: 320px; max-width: 100%; background: var(--paper);
      border: 1px solid var(--line-2); border-radius: 4px; padding: 0 10px;
      font-family: var(--sans); font-size: 13.5px; color: var(--ink);
    }}
    .search:focus {{ outline: 2px solid var(--accent-line); border-color: var(--accent); }}

    .tbl-wrap {{ border: 1px solid var(--line-2); border-radius: 5px; background: var(--paper); overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-family: var(--sans); font-size: 13.5px; }}
    th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }}
    th {{
      font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.06em; text-transform: uppercase;
      color: var(--muted); background: var(--paper-2); font-weight: 500; white-space: nowrap;
    }}
    tr:last-child td {{ border-bottom: 0; }}
    tr:hover td {{ background: rgba(242, 240, 229, 0.45); }}
    .num {{ text-align: right; font-family: var(--mono); font-variant-numeric: tabular-nums; white-space: nowrap; }}
    .mono {{ font-family: var(--mono); font-size: 11.5px; word-break: break-word; }}
    code {{
      font-family: var(--mono); font-size: 11.5px; background: var(--paper-2);
      border: 1px solid var(--line); padding: 1px 5px; border-radius: 3px; color: var(--ink); word-break: break-word;
    }}

    /* Editorial accessible custom dropdown */
    .pselect {{ position: relative; width: 92px; }}
    .select-trigger {{
      width: 100%; height: 30px; display: inline-flex; align-items: center; justify-content: space-between; gap: 6px;
      background: var(--paper); border: 1px solid var(--line-2); border-radius: 4px; padding: 0 8px;
      font-family: var(--mono); font-size: 11.5px; color: var(--ink); cursor: pointer;
    }}
    .select-trigger:hover {{ border-color: var(--ink); }}
    .pselect-menu {{
      display: none; position: absolute; left: 0; right: 0; bottom: calc(100% + 4px); z-index: 160;
      background: var(--paper); border: 1px solid var(--line-2); border-radius: 5px;
      box-shadow: 0 12px 24px -6px rgba(16, 15, 15, 0.16); padding: 3px;
    }}
    .pselect-menu.open {{ display: block; }}
    .menu-item {{
      width: 100%; border: 0; background: transparent; padding: 6px 8px; border-radius: 3px;
      font-family: var(--mono); font-size: 11.5px; color: var(--ink); text-align: left; cursor: pointer; display: block;
    }}
    .menu-item:hover {{ background: var(--accent-wash); }}
    .menu-item[aria-selected='true'] {{ color: var(--accent); font-weight: 600; }}

    .pager {{
      display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;
      margin-top: 10px; padding: 9px 13px; background: var(--paper-2);
      border: 1px solid var(--line-2); border-radius: 5px; font-family: var(--mono); font-size: 11.5px; color: var(--muted);
    }}
    .pager-right {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
    .pg-btn {{
      min-width: 30px; height: 30px; padding: 0 9px; border-radius: 4px;
      border: 1px solid var(--line-2); background: var(--paper); color: var(--ink);
      font-family: var(--mono); font-size: 11.5px; cursor: pointer;
    }}
    .pg-btn:hover:not(:disabled) {{ border-color: var(--ink); }}
    .pg-btn:disabled {{ opacity: 0.4; cursor: not-allowed; }}

    .cards-view {{ display: none; flex-direction: column; gap: 8px; }}
    .ecard {{
      background: var(--paper); border: 1px solid var(--line-2); border-left: 3px solid var(--ink);
      border-radius: 0 5px 5px 0; padding: 10px 12px; font-family: var(--sans); font-size: 13px;
    }}
    .ecard.blocked {{ border-left-color: var(--accent); background: #faf5ea; }}

    pre.receipt {{
      background: var(--paper-2); border: 1px solid var(--line-2); border-radius: 5px;
      padding: 12px 14px; font-family: var(--mono); font-size: 11.5px; overflow-x: auto; margin: 0; color: var(--ink);
    }}
    footer {{
      margin: 34px 0 28px; padding-top: 14px; border-top: 1px solid var(--line-2);
      font-family: var(--mono); font-size: 11.5px; color: var(--muted);
      display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px;
    }}
    .hidden {{ display: none; }}

    .empty-cell {{ text-align: center; color: var(--muted); font-style: italic; padding: 18px 12px; }}
    .sim-out .brk {{ font-family: var(--mono); font-size: 11.5px; color: var(--ink-2); display: flex; flex-wrap: wrap; gap: 2px 10px; }}
    .sim-out .brk span {{ white-space: nowrap; }}

    @media screen and (max-width: 900px) {{
      .search {{ width: 100%; }}
      .hero {{ flex-wrap: wrap; }}
      .hero-badges {{ align-items: flex-start; width: 100%; padding-top: 0; }}
      .gate-badge {{ width: 100%; text-align: center; }}
      .desktop-tbl {{ display: none; }}
      .cards-view {{ display: flex; }}
    }}
    @media print {{
      * {{ print-color-adjust: exact; -webkit-print-color-adjust: exact; }}
      .topbar-actions, .presets, .toolbar, .pager, #copy-md-btn {{ display: none !important; }}
      body {{ background: #fff; font-size: 13px; }}
      thead {{ display: table-header-group; }}
      tr, .fbox, .kpi, .summary-card {{ break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <div class="topbar">
    <div class="wrap topbar-inner">
      <div class="brand">bucket<em>trace</em></div>
      <div class="meta">
        <span id="meta-ver"></span>
        <span>·</span>
        <span id="meta-mode"></span>
        <span>·</span>
        <span id="meta-dur"></span>
        <span class="topbar-actions" style="display:inline-flex;gap:6px;margin-left:6px;">
          <button class="btn ghost sm" id="dl-md-btn" type="button">Download Markdown</button>
          <button class="btn ghost sm" id="print-btn" type="button">Print / PDF</button>
        </span>
      </div>
    </div>
  </div>

  <div class="wrap">
    <div class="hero">
      <div class="hero-left">
        <p class="kicker">Object-Storage X-Ray · Write Guard · Cost Projection</p>
        <h1 id="hero-h1">Storage trace <em>report</em></h1>
        <p class="sub" id="hero-sub"></p>
        <div class="cmd-pill" id="hero-cmd"></div>
      </div>
      <div class="hero-badges" id="hero-badges"></div>
    </div>

    <div class="kpis" id="kpis"></div>

    <div class="summary-card" id="summary-card">
      <div class="summary-head">
        <span class="summary-title">Executive Verdict</span>
        <span class="mono" id="summary-receipt-tag"></span>
      </div>
      <p class="summary-verdict" id="summary-verdict"></p>
    </div>

    <div class="sec hidden" id="sec-blocked">
      <div class="sec-head">
        <h2>Blocked &amp; Violating Writes</h2>
        <span class="pill blocked" id="blocked-pill"></span>
      </div>
      <p class="sec-note">Intercepted locally before any mutating bytes reached protected buckets.</p>
      <div class="finding-list" id="blocked-list"></div>
    </div>

    <div class="sec hidden" id="sec-budgets">
      <div class="sec-head">
        <h2>CI Budget Violations</h2>
        <span class="pill blocked" id="budget-pill"></span>
      </div>
      <div class="finding-list" id="budget-list"></div>
    </div>

    <div class="sec" id="sec-sim">
      <div class="sec-head">
        <h2>Scale Cost Simulator</h2>
        <span class="pill neutral">Interactive · Client-Side Only</span>
      </div>
      <p class="sec-note">Drag monthly cadence and parallel worker count to see how this single run scales on your cloud bill.</p>
      <div class="well">
        <div class="sim-grid">
          <div class="slider-box">
            <label for="sl-runs"><span>Runs per month</span><span id="sl-runs-val"></span></label>
            <input id="sl-runs" type="range" min="1" max="2160" value="30" />
          </div>
          <div class="slider-box">
            <label for="sl-workers"><span>Parallel workers</span><span id="sl-workers-val"></span></label>
            <input id="sl-workers" type="range" min="1" max="100" value="1" />
          </div>
          <div class="sim-out">
            <div class="lbl">Projected Monthly Storage Bill</div>
            <div class="big" id="sim-monthly">$0.00</div>
            <div class="brk" id="sim-breakdown"></div>
          </div>
        </div>
        <div class="presets">
          <button class="btn ghost sm" type="button" data-runs="30" data-workers="1">Daily × 1</button>
          <button class="btn ghost sm" type="button" data-runs="720" data-workers="1">Hourly × 1</button>
          <button class="btn ghost sm" type="button" data-runs="720" data-workers="12">Hourly × 12 workers</button>
          <button class="btn ghost sm" type="button" data-runs="720" data-workers="50">Hourly × 50 workers</button>
          <button class="btn ghost sm" type="button" data-runs="2160" data-workers="10">Every 20m × 10</button>
        </div>
      </div>
    </div>

    <div class="sec" id="sec-antipatterns">
      <div class="sec-head">
        <h2>Detected Anti-Patterns &amp; Root Causes</h2>
        <span class="pill warn" id="ap-pill"></span>
      </div>
      <div class="finding-list" id="ap-list"></div>
    </div>

    <div class="sec" id="sec-callers">
      <div class="sec-head">
        <h2>Top Offending Call Sites</h2>
        <span class="pill neutral" id="caller-pill"></span>
      </div>
      <div class="tbl-wrap">
        <table>
          <thead>
            <tr>
              <th>User Code Call Site</th>
              <th>Primary Prefix</th>
              <th class="num">Total</th>
              <th class="num">LIST</th>
              <th class="num">HEAD</th>
              <th class="num">GET</th>
              <th class="num">Write</th>
              <th class="num">Blocked</th>
              <th class="num">Est. Cost</th>
            </tr>
          </thead>
          <tbody id="caller-tbody"></tbody>
        </table>
      </div>
    </div>

    <div class="sec" id="sec-prefixes">
      <div class="sec-head">
        <h2>Bucket &amp; Prefix Breakdown</h2>
        <span class="pill neutral" id="prefix-pill"></span>
      </div>
      <div class="tbl-wrap">
        <table>
          <thead>
            <tr>
              <th>Prefix</th>
              <th>Provider</th>
              <th class="num">LIST</th>
              <th class="num">HEAD</th>
              <th class="num">GET</th>
              <th class="num">PUT / Mut</th>
              <th class="num">DEL</th>
              <th class="num">Blocked</th>
              <th class="num">Read</th>
              <th class="num">Written</th>
              <th class="num">Est. Cost</th>
            </tr>
          </thead>
          <tbody id="prefix-tbody"></tbody>
        </table>
      </div>
    </div>

    <div class="sec" id="sec-events">
      <div class="sec-head">
        <h2>Event Timeline</h2>
        <span class="pill neutral" id="event-pill"></span>
      </div>
      <div class="toolbar">
        <div class="tabs" id="op-tabs" role="tablist" aria-label="Filter events by operation">
          <button class="tab active" type="button" role="tab" aria-selected="true" tabindex="0" data-op="ALL">All</button>
          <button class="tab" type="button" role="tab" aria-selected="false" tabindex="-1" data-op="BLOCKED">Blocked</button>
          <button class="tab" type="button" role="tab" aria-selected="false" tabindex="-1" data-op="LIST">LIST</button>
          <button class="tab" type="button" role="tab" aria-selected="false" tabindex="-1" data-op="HEAD">HEAD</button>
          <button class="tab" type="button" role="tab" aria-selected="false" tabindex="-1" data-op="GET">GET</button>
          <button class="tab" type="button" role="tab" aria-selected="false" tabindex="-1" data-op="PUT">PUT / MPU</button>
          <button class="tab" type="button" role="tab" aria-selected="false" tabindex="-1" data-op="DELETE">DELETE</button>
        </div>
        <input class="search" id="ev-search" type="search" aria-label="Filter events by URI, bucket, rule, or call site" placeholder="Filter by URI, bucket, rule, or file:line..." />
      </div>
      <div class="tbl-wrap desktop-tbl">
        <table>
          <thead>
            <tr>
              <th>Op</th>
              <th>Target URI</th>
              <th>Status</th>
              <th class="num">Bytes</th>
              <th>Caller</th>
              <th>Hook</th>
            </tr>
          </thead>
          <tbody id="event-tbody"></tbody>
        </table>
      </div>
      <div class="cards-view" id="event-cards"></div>
      <div class="pager">
        <span id="ev-page-info"></span>
        <div class="pager-right">
          <span>Rows:</span>
          <div class="pselect" id="psize-select">
            <button class="select-trigger" id="psize-btn" type="button" aria-label="Rows per page" aria-haspopup="listbox" aria-expanded="false" aria-controls="psize-menu">
              <span id="psize-val">25</span><span aria-hidden="true">▾</span>
            </button>
            <div class="pselect-menu" id="psize-menu" role="listbox" aria-label="Rows per page">
              <button class="menu-item" type="button" role="option" data-size="15">15</button>
              <button class="menu-item" type="button" role="option" data-size="25" aria-selected="true">25</button>
              <button class="menu-item" type="button" role="option" data-size="50">50</button>
              <button class="menu-item" type="button" role="option" data-size="100">100</button>
            </div>
          </div>
          <button class="pg-btn" id="ev-prev" type="button">Prev</button>
          <button class="pg-btn" id="ev-next" type="button">Next</button>
        </div>
      </div>
    </div>

    <div class="sec" id="sec-receipt">
      <div class="sec-head">
        <h2>Zero-Write Integrity Receipt</h2>
        <button class="btn ghost sm" id="copy-md-btn" type="button">Copy Markdown for PR</button>
      </div>
      <p class="sec-note">Deterministic SHA-256 checksum (pair with CI artifact provenance or cloud IAM for adversarial threat models). Verify offline with <code>buckettrace verify-receipt receipt.json</code>.</p>
      <pre class="receipt" id="receipt-json"></pre>
    </div>

    <footer>
      <span>Generated offline by buckettrace · Systems in Production</span>
      <span>Apache-2.0 · Zero runtime dependencies · Zero telemetry · Zero external requests</span>
    </footer>
  </div>

  <script id="bt-data" type="application/json">{json_blob}</script>
  <script>
  (function() {{
    const data = JSON.parse(document.getElementById("bt-data").textContent);
    const s = data.summary || {{}};
    const c = data.cost || {{}};
    const r = data.receipt || {{}};

    function fmtBytes(b) {{
      let n = Math.max(0, Number(b) || 0);
      const units = ["B", "KiB", "MiB", "GiB", "TiB"];
      for (let i = 0; i < units.length; i++) {{
        if (n < 1024 || i === units.length - 1) {{
          return i === 0 ? Math.round(n) + " B" : n.toFixed(1) + " " + units[i];
        }}
        n /= 1024;
      }}
      return n.toFixed(1) + " TiB";
    }}

    function fmtUsd(x) {{
      const n = Number(x) || 0;
      if (n === 0) return "$0.00";
      if (n > 0 && n < 0.0001) return "<$0.0001";
      if (n < 0.10) return "$" + n.toFixed(4);
      if (n < 1000) return "$" + n.toFixed(2);
      return "$" + n.toLocaleString("en-US", {{ minimumFractionDigits: 2, maximumFractionDigits: 2 }});
    }}

    function el(tag, cls, text) {{
      const node = document.createElement(tag);
      if (cls) node.className = cls;
      if (text !== undefined) node.textContent = String(text);
      return node;
    }}

    // Topbar & Hero
    document.getElementById("meta-ver").textContent = "v" + (data.tool_version || "?");
    document.getElementById("meta-mode").textContent = "mode=" + (data.mode || "enforce");
    document.getElementById("meta-dur").textContent = (Number(data.duration_seconds || 0)).toFixed(2) + "s";

    const h1 = document.getElementById("hero-h1");
    h1.textContent = "Storage trace ";
    h1.appendChild(el("em", "", data.status || "CLEAN"));
    document.getElementById("hero-sub").textContent =
      "Every S3, GCS, and Cloudflare R2 call attributed to user code, priced at scale, and checked against fail-closed write guards.";
    document.getElementById("hero-cmd").textContent =
      (data.command && data.command.length) ? data.command.join(" ") : "python";

    function plural(n, one, many) {{
      return Number(n).toLocaleString() + " " + (Number(n) === 1 ? one : many);
    }}

    const hasWriteGuard = Boolean(
      r.read_only || (r.deny_write && r.deny_write.length) || (r.allow_write && r.allow_write.length)
    );
    const isInstrumented = r.instrumented === true;
    const nativeMods = Array.isArray(r.unmonitored_native_modules)
      ? r.unmonitored_native_modules
      : (Array.isArray(data.unmonitored_native_modules) ? data.unmonitored_native_modules : []);
    const programs = Array.isArray(r.unmonitored_programs) ? r.unmonitored_programs : [];
    const uncounted = Array.isArray(r.uncounted_clients) ? r.uncounted_clients : [];
    const accepted = Array.isArray(r.acknowledged_untraced) ? r.acknowledged_untraced : [];
    const sawEverything = isInstrumented && nativeMods.length === 0 && programs.length === 0 && uncounted.length === 0;

    const heroBadges = document.getElementById("hero-badges");
    const isFail = ["BLOCKED", "BUDGET_EXCEEDED", "AUDIT_VIOLATION"].includes(data.status);
    const gateCls = isFail ? "fail" : (["WARNING", "INCOMPLETE"].includes(data.status) ? "warn" : "pass");
    heroBadges.appendChild(el("div", "gate-badge " + gateCls,
      isFail ? ("GATE FAIL · " + data.status) : ("GATE " + data.status)));
    let receiptCls = "blocked";
    let receiptText = "PROTECTED WRITE OCCURRED";
    if ((r.protected_write_calls_succeeded || 0) > 0) {{
      receiptCls = "blocked";
      receiptText = "PROTECTED WRITE OCCURRED";
    }} else if (!hasWriteGuard) {{
      receiptCls = "neutral";
      receiptText = "NO WRITE GUARD CONFIGURED";
    }} else if (r.mode === "audit") {{
      receiptCls = "warn";
      receiptText = "AUDIT MODE (NOT ENFORCED)";
    }} else if (programs.length > 0) {{
      receiptCls = "warn";
      receiptText = "UNVERIFIED (RAN OUTSIDE THE GUARD)";
    }} else if (nativeMods.length > 0) {{
      receiptCls = "warn";
      receiptText = "PARTIAL COVERAGE (NATIVE ENGINE DETECTED)";
    }} else if (!isInstrumented) {{
      receiptCls = "warn";
      receiptText = "UNVERIFIED (UNINSTRUMENTED)";
    }} else if (r.verified_zero_protected_writes) {{
      receiptCls = "good";
      receiptText = "ZERO-WRITE VERIFIED";
    }} else {{
      receiptCls = "blocked";
      receiptText = "NOT VERIFIED";
    }}
    heroBadges.appendChild(el("span", "pill " + receiptCls, receiptText));

    // Top-ruled KPIs (6 columns, Flexoki editorial)
    const kpiWrap = document.getElementById("kpis");
    const ampStr = Number(s.amplification_ratio || 0).toLocaleString("en-US", {{ minimumFractionDigits: 1, maximumFractionDigits: 1 }}) + "x";
    const violCount = (data.budget_violations || []).length;
    const costSub = "A:" + fmtUsd(c.class_a_cost_usd) + " · B:" + fmtUsd(c.class_b_cost_usd) +
      ((Number(c.egress_est_cost_usd) || 0) > 0 ? (" · E:" + fmtUsd(c.egress_est_cost_usd)) : "");
    const kpis = [
      {{ k: "Executed Calls", v: (s.total_calls || 0).toLocaleString(), n: "L:" + (s.list_calls || 0).toLocaleString() + " · H:" + (s.head_calls || 0).toLocaleString(), cls: "" }},
      {{ k: "Blocked Writes", v: (s.blocked_calls || 0).toLocaleString(), n: fmtBytes(s.bytes_prevented || 0) + " prevented", cls: (s.blocked_calls || 0) > 0 ? "alert" : "good" }},
      {{ k: "Amplification", v: ampStr, n: "metadata / data ops", cls: (s.amplification_ratio || 0) >= 10 ? "warn" : "" }},
      {{ k: "Est. Cost / Run", v: fmtUsd(c.total_run_cost_usd), n: costSub, cls: "" }},
      {{ k: "Monthly Scale", v: fmtUsd(c.projected_monthly_cost_usd), n: (c.runs_per_month || 30).toLocaleString() + " runs × " + (c.workers || 1) + "w", cls: (c.projected_monthly_cost_usd || 0) >= 50 ? "warn" : "" }},
      {{ k: "Anti-Patterns", v: String((data.anti_patterns || []).length), n: plural(violCount, "budget violation", "budget violations"), cls: violCount > 0 ? "alert" : ((data.anti_patterns || []).length > 0 ? "warn" : "good") }},
    ];
    kpis.forEach(item => {{
      const box = el("div", "kpi " + item.cls);
      box.appendChild(el("div", "k", item.k));
      box.appendChild(el("div", "v", item.v));
      box.appendChild(el("div", "n", item.n));
      kpiWrap.appendChild(box);
    }});

    // Executive summary strip
    const sumCard = document.getElementById("summary-card");
    if (isFail) {{
      sumCard.classList.add("fail");
    }} else if (sawEverything) {{
      sumCard.classList.add("pass");
    }}
    document.getElementById("summary-receipt-tag").textContent = "sha256:" + String(r.sha256 || "").slice(0, 16);
    const verdictParts = [];
    if ((s.blocked_calls || 0) > 0) {{
      verdictParts.push(plural(s.blocked_calls, "protected write attempt", "protected write attempts") + " (" + fmtBytes(s.bytes_prevented) + ") blocked locally before leaving the host.");
    }} else if ((s.would_block_calls || 0) > 0) {{
      verdictParts.push(plural(s.would_block_calls, "protected write", "protected writes") + " succeeded in audit mode and would have been blocked in enforce mode.");
    }} else if (!hasWriteGuard) {{
      verdictParts.push("No write guard was configured for this trace.");
    }} else if (r.mode === "audit") {{
      verdictParts.push("Audit mode was active; write rules were evaluated without blocking.");
    }} else if (sawEverything) {{
      verdictParts.push("Zero writes escaped protected buckets.");
    }}
    if (hasWriteGuard && r.mode === "enforce" && !isInstrumented) {{
      verdictParts.push("Warning: no instrumented Python process flushed trace events (or a child exited without flushing); zero-write enforcement could not be verified.");
    }}
    if (programs.length > 0) {{
      const pCallers = (data.program_callers && typeof data.program_callers === "object") ? data.program_callers : {{}};
      const pLabels = programs.map(p => {{
        const w = pCallers[p];
        if (w && w !== "the command itself") return p + " (started at " + w + ")";
        if (w) return p + " (" + w + ")";
        return p;
      }});
      verdictParts.push("Ran outside the guard: " + pLabels.join(", ") + ". Its storage calls are not checked or counted.");
    }}
    if (uncounted.length > 0) {{
      verdictParts.push("Requests not counted: " + uncounted.join(", ") + ". Its writes are checked, but call counts and costs are too low.");
    }}
    if (accepted.length > 0) {{
      verdictParts.push("Accepted without a check: " + accepted.join(", ") + ".");
    }}
    if (nativeMods.length > 0) {{
      verdictParts.push("Native storage engine(s) detected (" + nativeMods.join(", ") + ") without --proxy-upstream — C++/Rust HTTPS calls bypass Python HTTP hooks.");
    }}
    if (violCount > 0) {{
      verdictParts.push(plural(violCount, "CI budget limit", "CI budget limits") + " failed.");
    }}
    verdictParts.push("Observed " + plural(s.total_calls || 0, "storage call", "storage calls") + " transferring " + fmtBytes((s.bytes_read || 0) + (s.bytes_written || 0)) + " (" + fmtUsd(c.total_run_cost_usd) + "/run, projected " + fmtUsd(c.projected_monthly_cost_usd) + "/mo).");
    document.getElementById("summary-verdict").textContent = verdictParts.join(" ");

    // Blocked calls panel
    const blockedEvents = (data.events || []).filter(e => e.blocked || e.would_block);
    if (blockedEvents.length > 0) {{
      document.getElementById("sec-blocked").classList.remove("hidden");
      document.getElementById("blocked-pill").textContent = blockedEvents.length + " intercepted";
      const list = document.getElementById("blocked-list");
      blockedEvents.forEach(ev => {{
        const box = el("div", "fbox blocked");
        const top = el("div", "fbox-top");
        top.appendChild(el("span", "pill " + (ev.blocked ? "blocked" : "audit"), ev.blocked ? "BLOCKED" : "AUDIT VIOLATION"));
        top.appendChild(el("code", "", ev.operation + " -> " + ev.uri));
        box.appendChild(top);
        const bytes = ev.blocked ? ev.bytes_prevented : ev.bytes_written;
        const sz = (ev.hook_source === "pyarrow" && !bytes) ? "size unknown" : fmtBytes(bytes);
        const loc = ev.caller_file ? (ev.caller_file + ":" + ev.caller_line + (ev.caller_func ? " (" + ev.caller_func + ")" : "")) : "<unknown>";
        box.appendChild(el("div", "fbox-meta", "Rule: " + ev.block_rule + "  ·  Payload prevented: " + sz + "  ·  Call site: " + loc));
        list.appendChild(box);
      }});
    }}

    // Budget violations panel (always rendered when present)
    const viols = data.budget_violations || [];
    if (viols.length > 0) {{
      document.getElementById("sec-budgets").classList.remove("hidden");
      document.getElementById("budget-pill").textContent = viols.length + " failed";
      const vlist = document.getElementById("budget-list");
      viols.forEach(v => {{
        const box = el("div", "fbox critical");
        const top = el("div", "fbox-top");
        top.appendChild(el("span", "pill blocked", v.metric));
        top.appendChild(el("span", "", v.message));
        box.appendChild(top);
        vlist.appendChild(box);
      }});
    }}

    // Interactive Scale Cost Simulator (dynamically raises slider max if configured higher)
    const slRuns = document.getElementById("sl-runs");
    const slWorkers = document.getElementById("sl-workers");
    const initRuns = Math.max(1, Number(c.runs_per_month) || 30);
    const initWorkers = Math.max(1, Number(c.workers) || 1);
    if (initRuns > Number(slRuns.max)) slRuns.max = String(initRuns);
    if (initWorkers > Number(slWorkers.max)) slWorkers.max = String(initWorkers);
    slRuns.value = String(initRuns);
    slWorkers.value = String(initWorkers);

    function updateSim() {{
      const runs = Number(slRuns.value);
      const workers = Number(slWorkers.value);
      document.getElementById("sl-runs-val").textContent = runs.toLocaleString() + " / mo";
      document.getElementById("sl-workers-val").textContent = workers.toLocaleString() + "x";
      const mult = runs * workers;
      const totalMo = (c.total_run_cost_usd || 0) * mult;
      const clsA = (c.class_a_cost_usd || 0) * mult;
      const clsB = (c.class_b_cost_usd || 0) * mult;
      const eg = (c.egress_est_cost_usd || 0) * mult;
      document.getElementById("sim-monthly").textContent = fmtUsd(totalMo) + " / mo";
      const brk = document.getElementById("sim-breakdown");
      brk.textContent = "";
      brk.appendChild(el("span", "", "Class A: " + fmtUsd(clsA)));
      brk.appendChild(el("span", "", "· Class B: " + fmtUsd(clsB)));
      brk.appendChild(el("span", "", "· Cross-Region Egress: " + fmtUsd(eg)));
    }}
    slRuns.addEventListener("input", updateSim);
    slWorkers.addEventListener("input", updateSim);
    document.querySelectorAll(".presets button").forEach(btn => {{
      btn.addEventListener("click", () => {{
        const rVal = Number(btn.getAttribute("data-runs"));
        const wVal = Number(btn.getAttribute("data-workers"));
        if (rVal > Number(slRuns.max)) slRuns.max = String(rVal);
        if (wVal > Number(slWorkers.max)) slWorkers.max = String(wVal);
        slRuns.value = String(rVal);
        slWorkers.value = String(wVal);
        updateSim();
      }});
    }});
    updateSim();

    // Anti-patterns
    const aps = data.anti_patterns || [];
    document.getElementById("ap-pill").textContent = aps.length + " detected";
    const apList = document.getElementById("ap-list");
    if (aps.length === 0) {{
      apList.appendChild(el("p", "sec-note", "No storage anti-patterns detected in this run."));
    }} else {{
      aps.forEach(ap => {{
        const sev = String(ap.severity || "MEDIUM").toLowerCase();
        const box = el("div", "fbox " + sev);
        const top = el("div", "fbox-top");
        top.appendChild(el("span", "pill " + sev, ap.severity));
        top.appendChild(el("span", "", ap.title));
        box.appendChild(top);
        box.appendChild(el("div", "", ap.detail));
        if (ap.caller || ap.target) {{
          box.appendChild(el("div", "fbox-meta", (ap.caller ? "Caller: " + ap.caller + "  ·  " : "") + "Target: " + ap.target));
        }}
        box.appendChild(el("div", "fbox-fix", "Fix: " + ap.fix_hint));
        apList.appendChild(box);
      }});
    }}

    // Callers table
    const callers = data.callers || [];
    document.getElementById("caller-pill").textContent = callers.length > 30
      ? ("showing top 30 of " + plural(callers.length, "call site", "call sites"))
      : plural(callers.length, "call site", "call sites");
    const callerTbody = document.getElementById("caller-tbody");
    if (callers.length === 0) {{
      const tr = el("tr");
      const td = el("td", "empty-cell", "No object-storage calls recorded in this run.");
      td.colSpan = 9;
      tr.appendChild(td);
      callerTbody.appendChild(tr);
    }} else {{
      callers.slice(0, 30).forEach(cs => {{
        const tr = el("tr");
        tr.appendChild(el("td", "mono", cs.caller));
        tr.appendChild(el("td", "mono", cs.top_prefix));
        tr.appendChild(el("td", "num", cs.total_calls.toLocaleString()));
        tr.appendChild(el("td", "num", cs.list_calls.toLocaleString()));
        tr.appendChild(el("td", "num", cs.head_calls.toLocaleString()));
        tr.appendChild(el("td", "num", cs.get_calls.toLocaleString()));
        tr.appendChild(el("td", "num", cs.mutating_calls.toLocaleString()));
        tr.appendChild(el("td", "num", cs.blocked_calls.toLocaleString()));
        tr.appendChild(el("td", "num", fmtUsd(cs.est_cost_usd)));
        callerTbody.appendChild(tr);
      }});
    }}

    // Prefixes table
    const prefixes = data.prefixes || [];
    document.getElementById("prefix-pill").textContent = plural(prefixes.length, "prefix", "prefixes");
    const prefTbody = document.getElementById("prefix-tbody");
    if (prefixes.length === 0) {{
      const tr = el("tr");
      const td = el("td", "empty-cell", "No buckets or prefixes contacted in this run.");
      td.colSpan = 11;
      tr.appendChild(td);
      prefTbody.appendChild(tr);
    }} else {{
      prefixes.forEach(p => {{
        const tr = el("tr");
        tr.appendChild(el("td", "mono", p.prefix));
        tr.appendChild(el("td", "mono", p.provider.toUpperCase()));
        tr.appendChild(el("td", "num", p.list_calls.toLocaleString()));
        tr.appendChild(el("td", "num", p.head_calls.toLocaleString()));
        tr.appendChild(el("td", "num", (p.get_calls + p.get_range_calls).toLocaleString()));
        tr.appendChild(el("td", "num", (p.put_calls + p.other_mutating_calls).toLocaleString()));
        tr.appendChild(el("td", "num", p.delete_calls.toLocaleString()));
        tr.appendChild(el("td", "num", p.blocked_calls.toLocaleString()));
        tr.appendChild(el("td", "num", fmtBytes(p.bytes_read)));
        tr.appendChild(el("td", "num", fmtBytes(p.bytes_written)));
        tr.appendChild(el("td", "num", fmtUsd(p.est_cost_usd)));
        prefTbody.appendChild(tr);
      }});
    }}

    // Paginated Event Timeline (tabs + search + custom editorial dropdown + mobile cards)
    const allEvents = data.events || [];
    document.getElementById("event-pill").textContent = data.events_truncated
      ? ("showing " + allEvents.length.toLocaleString() + " of " + plural(data.events_total_count, "event", "events"))
      : plural(allEvents.length, "event", "events");

    let activeOp = "ALL";
    let curPage = 1;
    let pageSize = 25;
    const evSearch = document.getElementById("ev-search");

    function filteredEvents() {{
      const q = (evSearch.value || "").trim().toLowerCase();
      return allEvents.filter(e => {{
        if (activeOp === "BLOCKED" && !(e.blocked || e.would_block)) return false;
        else if (activeOp === "GET" && e.operation !== "GET" && e.operation !== "GET_RANGE") return false;
        else if (activeOp === "PUT" && !["PUT", "COPY", "MPU_INIT", "MPU_UPLOAD", "MPU_COMPLETE", "MPU_ABORT", "MUTATE_META"].includes(e.operation)) return false;
        else if (!["ALL", "BLOCKED", "GET", "PUT"].includes(activeOp) && e.operation !== activeOp) return false;
        if (!q) return true;
        const hay = (e.uri + " " + e.operation + " " + e.block_rule + " " + e.caller_file + ":" + e.caller_line + " " + e.caller_func).toLowerCase();
        return hay.indexOf(q) !== -1;
      }});
    }}

    function renderEvents() {{
      const rows = filteredEvents();
      const totalPages = Math.max(1, Math.ceil(rows.length / pageSize));
      if (curPage > totalPages) curPage = totalPages;
      const start = (curPage - 1) * pageSize;
      const slice = rows.slice(start, start + pageSize);

      const tbody = document.getElementById("event-tbody");
      const cards = document.getElementById("event-cards");
      tbody.textContent = "";
      cards.textContent = "";

      if (slice.length === 0) {{
        const tr = el("tr");
        const td = el("td", "empty-cell", "No events match the current filter.");
        td.colSpan = 6;
        tr.appendChild(td);
        tbody.appendChild(tr);
        cards.appendChild(el("div", "ecard", "No events match the current filter."));
      }}

      slice.forEach(e => {{
        let st = (e.status_code !== null && e.status_code !== undefined) ? String(e.status_code) : "OK";
        let pillCls = "neutral";
        if (e.blocked) {{
          st = "BLOCKED (403)";
          pillCls = "blocked";
        }} else if (e.would_block) {{
          st = "AUDIT VIOLATION";
          pillCls = "audit";
        }} else if (e.error) {{
          st = (e.status_code !== null && e.status_code !== undefined) ? (e.status_code + " ERROR") : "ERROR";
          pillCls = "high";
        }} else if (e.status_code !== null && e.status_code !== undefined && e.status_code >= 400) {{
          pillCls = "warn";
        }}
        const writeFailed = Boolean(e.is_mutating && (e.error || (e.status_code !== null && e.status_code !== undefined && e.status_code >= 400)));
        const b = e.blocked ? e.bytes_prevented : (writeFailed ? 0 : (e.bytes_written || e.bytes_read || 0));
        const bStr = (e.hook_source === "pyarrow" && !b) ? "size unknown" : fmtBytes(b);
        const loc = e.caller_file ? (e.caller_file + ":" + e.caller_line + (e.caller_func ? " (" + e.caller_func + ")" : "")) : "<unknown>";

        const tr = el("tr");
        tr.appendChild(el("td", "mono", e.operation));
        tr.appendChild(el("td", "mono", e.uri));
        const stTd = el("td");
        const stPill = el("span", "pill " + pillCls, st);
        if (e.error) stPill.title = e.error;
        stTd.appendChild(stPill);
        tr.appendChild(stTd);
        tr.appendChild(el("td", "num", bStr));
        tr.appendChild(el("td", "mono", loc));
        tr.appendChild(el("td", "mono", e.hook_source || ""));
        tbody.appendChild(tr);

        const card = el("div", "ecard" + (e.blocked ? " blocked" : ""));
        const top = el("div", "fbox-top");
        top.appendChild(el("span", "pill " + pillCls, e.operation + " · " + st));
        top.appendChild(el("span", "mono", bStr));
        card.appendChild(top);
        card.appendChild(el("div", "mono", e.uri));
        card.appendChild(el("div", "fbox-meta", loc + (e.hook_source ? " · " + e.hook_source : "")));
        cards.appendChild(card);
      }});

      document.getElementById("ev-page-info").textContent =
        "Page " + curPage + " of " + totalPages + " (" + rows.length.toLocaleString() + " matching)";
      document.getElementById("ev-prev").disabled = curPage <= 1;
      document.getElementById("ev-next").disabled = curPage >= totalPages;
    }}

    const opTabs = Array.from(document.querySelectorAll("#op-tabs .tab"));
    function activateTab(tab, focusTab) {{
      opTabs.forEach(t => {{
        const isOn = t === tab;
        t.classList.toggle("active", isOn);
        t.setAttribute("aria-selected", isOn ? "true" : "false");
        t.setAttribute("tabindex", isOn ? "0" : "-1");
      }});
      if (focusTab) tab.focus();
      activeOp = tab.getAttribute("data-op") || "ALL";
      curPage = 1;
      renderEvents();
    }}
    opTabs.forEach((tab, idx) => {{
      tab.addEventListener("click", () => activateTab(tab, false));
      tab.addEventListener("keydown", e => {{
        if (e.key === "ArrowRight") {{ e.preventDefault(); activateTab(opTabs[(idx + 1) % opTabs.length], true); }}
        else if (e.key === "ArrowLeft") {{ e.preventDefault(); activateTab(opTabs[(idx - 1 + opTabs.length) % opTabs.length], true); }}
        else if (e.key === "Home") {{ e.preventDefault(); activateTab(opTabs[0], true); }}
        else if (e.key === "End") {{ e.preventDefault(); activateTab(opTabs[opTabs.length - 1], true); }}
      }});
    }});
    evSearch.addEventListener("input", () => {{ curPage = 1; renderEvents(); }});
    document.getElementById("ev-prev").addEventListener("click", () => {{ if (curPage > 1) {{ curPage--; renderEvents(); }} }});
    document.getElementById("ev-next").addEventListener("click", () => {{ curPage++; renderEvents(); }});

    // Accessible keyboard-navigable custom page-size dropdown
    const psizeBtn = document.getElementById("psize-btn");
    const psizeMenu = document.getElementById("psize-menu");
    const psizeOpts = Array.from(psizeMenu.querySelectorAll(".menu-item"));
    function closePsize(restoreFocus) {{
      psizeMenu.classList.remove("open");
      psizeBtn.setAttribute("aria-expanded", "false");
      if (restoreFocus) psizeBtn.focus();
    }}
    function openPsize(focusSelected) {{
      psizeMenu.classList.add("open");
      psizeBtn.setAttribute("aria-expanded", "true");
      if (focusSelected) {{
        const sel = psizeOpts.find(o => o.getAttribute("aria-selected") === "true") || psizeOpts[0];
        if (sel) sel.focus();
      }}
    }}
    function choosePsize(opt, restoreFocus) {{
      pageSize = Number(opt.getAttribute("data-size") || 25);
      document.getElementById("psize-val").textContent = String(pageSize);
      psizeOpts.forEach(o => o.removeAttribute("aria-selected"));
      opt.setAttribute("aria-selected", "true");
      closePsize(restoreFocus);
      curPage = 1;
      renderEvents();
    }}
    psizeBtn.addEventListener("click", () => {{
      if (psizeMenu.classList.contains("open")) closePsize(false);
      else openPsize(false);
    }});
    psizeBtn.addEventListener("keydown", e => {{
      if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) {{
        e.preventDefault();
        openPsize(true);
      }} else if (e.key === "Escape") {{
        closePsize(true);
      }}
    }});
    psizeOpts.forEach((opt, idx) => {{
      opt.addEventListener("click", () => choosePsize(opt, true));
      opt.addEventListener("keydown", e => {{
        if (e.key === "ArrowDown") {{ e.preventDefault(); psizeOpts[(idx + 1) % psizeOpts.length].focus(); }}
        else if (e.key === "ArrowUp") {{ e.preventDefault(); psizeOpts[(idx - 1 + psizeOpts.length) % psizeOpts.length].focus(); }}
        else if (e.key === "Home") {{ e.preventDefault(); psizeOpts[0].focus(); }}
        else if (e.key === "End") {{ e.preventDefault(); psizeOpts[psizeOpts.length - 1].focus(); }}
        else if (e.key === "Escape") {{ e.preventDefault(); closePsize(true); }}
        else if (e.key === "Enter" || e.key === " ") {{ e.preventDefault(); choosePsize(opt, true); }}
      }});
    }});
    document.addEventListener("click", e => {{
      if (!document.getElementById("psize-select").contains(e.target)) {{
        closePsize(false);
      }}
    }});
    renderEvents();

    // Receipt + Downloads + Print
    document.getElementById("receipt-json").textContent = JSON.stringify(r, null, 2);
    document.getElementById("print-btn").addEventListener("click", () => window.print());
    document.getElementById("dl-md-btn").addEventListener("click", () => {{
      const blob = new Blob([data.markdown_report || ""], {{ type: "text/markdown;charset=utf-8" }});
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "buckettrace-report.md";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }});
    document.getElementById("copy-md-btn").addEventListener("click", async () => {{
      const btn = document.getElementById("copy-md-btn");
      const mdText = data.markdown_report || "";
      let copied = false;
      try {{
        if (navigator.clipboard && navigator.clipboard.writeText) {{
          await navigator.clipboard.writeText(mdText);
          copied = true;
        }}
      }} catch (_err) {{
        copied = false;
      }}
      if (!copied) {{
        try {{
          const ta = document.createElement("textarea");
          ta.value = mdText;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.focus();
          ta.select();
          copied = Boolean(document.execCommand("copy"));
          ta.remove();
        }} catch (_err2) {{
          copied = false;
        }}
      }}
      btn.textContent = copied ? "Copied!" : "Copy failed";
      setTimeout(() => {{ btn.textContent = "Copy Markdown for PR"; }}, 1800);
    }});
  }})();
  </script>
</body>
</html>
"""
