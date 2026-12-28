"""Terminal, JSON, Markdown, and zero-CDN standalone HTML report renderers.

The HTML renderer emits dark-mode markup with inline SVG charts, a strict
Content-Security-Policy (``default-src 'none'; connect-src 'none'``), zero
external network references (no CDNs, fonts, scripts, or remote images), and
explicit HTML-escaping for every interpolated value.
"""

from __future__ import annotations

import html
import json
from typing import Any, Dict, List, Optional, Sequence, Tuple

CSP_POLICY = (
    "default-src 'none'; "
    "img-src 'self' data:; "
    "style-src 'unsafe-inline'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "connect-src 'none'"
)


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _badge_class(label: str) -> str:
    return "badge-native" if "NATIVE" in label else "badge-backport"


def _fmt_num(value: Optional[float], decimals: int = 1, suffix: str = "") -> str:
    if value is None:
        return "n/a"
    return f"{value:,.{decimals}f}{suffix}"


# ---------------------------------------------------------------------------
# JSON & Terminal & Markdown
# ---------------------------------------------------------------------------


def render_json(report: Dict[str, Any]) -> str:
    """Serialize report to strict RFC-8259 JSON (rejecting NaN/Infinity)."""
    return json.dumps(report, indent=2, allow_nan=False) + "\n"


def render_terminal(report: Dict[str, Any]) -> str:
    """Render an ASCII-safe executive summary suitable for any terminal encoding."""
    probe = report["probe"]
    b = report["benchmarks"]
    v = report["verification"]

    lines: List[str] = [
        "=" * 72,
        f"Claude's Python 3.14 Showcase  (schema: {report['schema']}, profile: {report['profile']})",
        f"Measured on: {probe['implementation']} {probe['python_version']} ({probe['pointer_bits']}-bit) | {probe['platform']}",
        f"CPUs: {probe['cpu_count']} | SQLite: {probe['sqlite_version']} | GIL: {probe['gil_status']}",
        f"Capabilities: {probe['native_count']} [NATIVE] / {probe['backport_count']} [COMPAT BACKPORT]",
        "=" * 72,
    ]

    conc = b["concurrency"]
    lines.append(f"\n1. {conc['label']} {conc['title']}")
    for m in conc["modes"]:
        if m["available"]:
            lines.append(
                f"   - {m['display_name']:<24} {m['wall_ms']:>8.2f} ms | "
                f"{m['speedup_vs_single']:>5.2f}x | checksum={m['checksum']} ({'OK' if m['verified'] else 'FAIL'})"
            )
        else:
            lines.append(f"   - {m['display_name']:<24} UNAVAILABLE ({m.get('error', 'blocked')})")
    lines.append(f"   Note: {conc['interpretation']}")

    tstr = b["tstrings"]
    tp = tstr["throughput"]
    lines.append(f"\n2. {tstr['label']} {tstr['title']}")
    lines.append(
        f"   - Security checks: {'ALL PASS' if tstr['all_checks_passed'] else 'FAIL'} "
        f"({len(tstr['html_cases'])} HTML + {len(tstr['sql_cases'])} SQL)"
    )
    lines.append(
        f"   - Throughput ({tp['iterations']} iters): "
        f"render_html={tp['render_html_ops_per_sec']:,.0f} ops/s | "
        f"render_sql={tp['render_sql_ops_per_sec']:,.0f} ops/s"
    )

    dm = b["data_models"]
    lines.append(f"\n3. {dm['label']} {dm['title']} (N={dm['record_count']:,})")
    for item in dm["models"]:
        if item["available"]:
            lines.append(
                f"   - {item['display_name']:<24} {item['bytes_per_record']:>7.2f} B/rec | "
                f"{item['savings_vs_dict_pct']:>5.1f}% vs dict | {item['wall_ms']:>7.2f} ms"
            )
        else:
            lines.append(f"   - {item['display_name']:<24} SKIPPED ({item['label']}: Python 3.10+)")

    sq = b["sqlite_wal"]
    lines.append(f"\n4. {sq['label']} {sq['title']} (SQLite {sq['sqlite_version']}, {sq['txn_count']} txns)")
    for cfg in sq["configs"]:
        lines.append(
            f"   - {cfg['display_name']:<24} {cfg['txns_per_sec']:>8.1f} txn/s | "
            f"{cfg['write_ms']:>7.2f} ms | integrity={cfg['integrity_check']}"
        )

    ac = b["annotations_compression"]
    ann = ac["annotations"]
    comp = ac["compression"]
    lines.append(f"\n5. {ac['label']} {ac['title']}")
    lines.append(f"   - PEP 649 annotations: {ann['label']} {ann['note']}")
    lines.append(f"   - PEP 784 compression: {comp['label']} payload={comp['payload_bytes']:,} B")
    for c in comp["codecs"]:
        if c["available"]:
            sha_flag = "SHA256 OK" if c["sha256_verified"] else "SHA256 FAIL"
            lines.append(
                f"     * {c['codec']:<6} ({c['level']:<8}) {c['ratio']:>5.2f}x ({c['savings_pct']:>4.1f}% saved) | "
                f"{c['compress_mb_s']:>6.1f} MB/s cmp | {sha_flag}"
            )
        else:
            lines.append(f"     * {c['codec']:<6} {c['label']} unavailable on Python {probe['python_version']}")

    all_ok = all(v.values())
    lines.extend(
        [
            "",
            "-" * 72,
            f"Verification Gate: {'PASS' if all_ok else 'FAIL'} | Total elapsed: {report['total_runtime_ms']:.1f} ms",
            f"Checks: {v}",
            "=" * 72,
        ]
    )
    return "\n".join(lines) + "\n"


def render_markdown(report: Dict[str, Any]) -> str:
    """Render a clean GitHub-Flavored Markdown benchmark summary."""
    probe = report["probe"]
    b = report["benchmarks"]
    v = report["verification"]

    lines: List[str] = [
        "# Python 3.14 Showcase — Measured Benchmark Report",
        "",
        f"> **Measured on:** `{probe['implementation']} {probe['python_version']}` "
        f"({probe['pointer_bits']}-bit, `{probe['platform']}`, {probe['cpu_count']} CPUs)  ",
        f"> **GIL Status:** `{probe['gil_status']}` | **SQLite:** `{probe['sqlite_version']}` | "
        f"**Profile:** `{report['profile']}` | **Timestamp:** `{report['generated_at_utc']}`",
        "",
        f"Runtime summary: **{probe['native_count']} `[NATIVE]`** / **{probe['backport_count']} `[COMPAT BACKPORT]`** "
        f"capabilities detected. Verification gate: **{'PASS' if all(v.values()) else 'FAIL'}**.",
        "",
        "## Runtime Capability Matrix",
        "",
        "| Mode | PEP | Capability | Target | Detail |",
        "| --- | --- | --- | --- | --- |",
    ]
    for cap in probe["capabilities"]:
        lines.append(
            f"| `{cap['label']}` | {cap['pep']} | {cap['title']} | {cap['target_version']} | {cap['detail']} |"
        )

    conc = b["concurrency"]
    lines.extend(
        [
            "",
            f"## 1. {conc['title']} `{conc['label']}`",
            "",
            "| Executor | Wall Time (ms) | Speedup vs Single | Efficiency | Checksum |",
            "| --- | ---: | ---: | ---: | --- |",
        ]
    )
    for m in conc["modes"]:
        if m["available"]:
            lines.append(
                f"| {m['display_name']} | {m['wall_ms']:.2f} | {m['speedup_vs_single']:.2f}x | "
                f"{m['efficiency_pct']:.1f}% | `{m['checksum']}` ({'OK' if m['verified'] else 'FAIL'}) |"
            )
        else:
            lines.append(f"| {m['display_name']} | n/a | n/a | n/a | Unavailable |")
    lines.extend(["", f"> {conc['interpretation']}"])

    tstr = b["tstrings"]
    lines.extend(
        [
            "",
            f"## 2. {tstr['title']} `{tstr['label']}`",
            "",
            f"- Security checks passed: **{tstr['all_checks_passed']}**",
            f"- `render_html` throughput: **{tstr['throughput']['render_html_ops_per_sec']:,.0f} ops/s**",
            f"- `render_sql` throughput: **{tstr['throughput']['render_sql_ops_per_sec']:,.0f} ops/s**",
        ]
    )

    dm = b["data_models"]
    lines.extend(
        [
            "",
            f"## 3. {dm['title']} `{dm['label']}` (N={dm['record_count']:,})",
            "",
            "| Model | Mode | Bytes / Record | Savings vs `dict` | Wall Time (ms) |",
            "| --- | --- | ---: | ---: | ---: |",
        ]
    )
    for item in dm["models"]:
        if item["available"]:
            lines.append(
                f"| {item['display_name']} | `{item['label']}` | {item['bytes_per_record']:.2f} | "
                f"{item['savings_vs_dict_pct']:.1f}% | {item['wall_ms']:.2f} |"
            )
        else:
            lines.append(f"| {item['display_name']} | `{item['label']}` | n/a | n/a | Skipped (3.10+) |")

    sq = b["sqlite_wal"]
    lines.extend(
        [
            "",
            f"## 4. {sq['title']} `{sq['label']}`",
            "",
            "| Config | Write ms | Txns/sec | Read ms | Pre-Checkpoint Bytes | Integrity |",
            "| --- | ---: | ---: | ---: | ---: | --- |",
        ]
    )
    for cfg in sq["configs"]:
        lines.append(
            f"| {cfg['display_name']} | {cfg['write_ms']:.2f} | {cfg['txns_per_sec']:,.1f} | "
            f"{cfg['read_ms']:.2f} | {cfg['db_bytes_pre_checkpoint']:,} | `{cfg['integrity_check']}` |"
        )

    ac = b["annotations_compression"]
    comp = ac["compression"]
    lines.extend(
        [
            "",
            f"## 5. {ac['title']} `{ac['label']}`",
            "",
            f"- **PEP 649 Annotations** `{ac['annotations']['label']}`: {ac['annotations']['note']}",
            f"- **Payload:** `{comp['payload_bytes']:,}` bytes (`sha256:{comp['payload_sha256'][:16]}...`)",
            "",
            "| Codec | Level | Mode | Ratio | Savings | Compress MB/s | Decompress MB/s | SHA-256 |",
            "| --- | --- | --- | ---: | ---: | ---: | ---: | --- |",
        ]
    )
    for c in comp["codecs"]:
        if c["available"]:
            lines.append(
                f"| {c['codec']} | {c['level']} | `{c['label']}` | {c['ratio']:.2f}x | "
                f"{c['savings_pct']:.1f}% | {c['compress_mb_s']:.1f} | {c['decompress_mb_s']:.1f} | "
                f"{'OK' if c['sha256_verified'] else 'FAIL'} |"
            )
        else:
            lines.append(f"| {c['codec']} | — | `{c['label']}` | n/a | n/a | n/a | n/a | Requires 3.14+ |")

    lines.extend(
        [
            "",
            "---",
            f"Reproduce locally: `python -m py314_showcase run {'--quick' if report['profile'] == 'quick' else ''}`".replace(" `", "`"),
        ]
    )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Inline Accessible SVG Chart Generators (Zero JS / Zero External Assets)
# ---------------------------------------------------------------------------


def _svg_horizontal_bars(
    *,
    title: str,
    subtitle: str,
    rows: Sequence[Tuple[str, Optional[float], str, str, Optional[str]]],
    unit_max: Optional[float] = None,
    reference_value: Optional[float] = None,
    reference_label: str = "",
) -> str:
    """Build a crisp, accessible dark-mode inline SVG horizontal bar chart.

    Each row is ``(label, value_or_none, right_text, color_hex, na_text)``.
    """
    width = 680
    label_x = 188
    bar_x = 198
    bar_max_w = 310
    row_h = 38
    top_pad = 48
    height = top_pad + (len(rows) * row_h) + 22

    numeric_vals = [val for _, val, _, _, _ in rows if val is not None and val >= 0]
    if reference_value is not None:
        numeric_vals.append(reference_value)
    max_val = unit_max if unit_max is not None else (max(numeric_vals) * 1.12 if numeric_vals else 1.0)
    if max_val <= 0:
        max_val = 1.0

    parts: List[str] = [
        f'<svg class="chart-svg" viewBox="0 0 {width} {height}" width="100%" '
        f'role="img" aria-label="{_esc(title)}">',
        f"<title>{_esc(title)}</title>",
        f"<desc>{_esc(subtitle)}</desc>",
        f'<text x="14" y="21" fill="#e2e8f0" font-size="13" font-weight="600">{_esc(title)}</text>',
        f'<text x="14" y="36" fill="#94a3b8" font-size="10.5">{_esc(subtitle)}</text>',
    ]

    if reference_value is not None and 0 <= reference_value <= max_val:
        rx = bar_x + (reference_value / max_val) * bar_max_w
        parts.append(
            f'<line x1="{rx:.1f}" y1="{top_pad - 6}" x2="{rx:.1f}" y2="{height - 16}" '
            'stroke="#64748b" stroke-width="1" stroke-dasharray="4 3"/>'
        )
        if reference_label:
            parts.append(
                f'<text x="{rx:.1f}" y="{height - 4}" text-anchor="middle" fill="#94a3b8" '
                f'font-size="9.5">{_esc(reference_label)}</text>'
            )

    for idx, (label, val, right_text, color, na_text) in enumerate(rows):
        cy = top_pad + idx * row_h
        bar_y = cy + 8
        bar_h = 20
        text_y = cy + 22
        parts.append(
            f'<text x="{label_x}" y="{text_y}" text-anchor="end" fill="#cbd5e1" '
            f'font-size="11.5" font-family="ui-monospace, SFMono-Regular, Consolas, monospace">'
            f"{_esc(label)}</text>"
        )
        parts.append(
            f'<rect x="{bar_x}" y="{bar_y}" width="{bar_max_w}" height="{bar_h}" rx="4" fill="#1e293b"/>'
        )
        if val is None:
            parts.append(
                f'<rect x="{bar_x}" y="{bar_y}" width="84" height="{bar_h}" rx="4" '
                'fill="none" stroke="#475569" stroke-dasharray="3 3"/>'
            )
            parts.append(
                f'<text x="{bar_x + 42}" y="{bar_y + 13.5}" text-anchor="middle" fill="#94a3b8" '
                f'font-size="9.5">{_esc(na_text or "N/A")}</text>'
            )
        else:
            clamped = max(0.0, min(val, max_val))
            bw = max(2.0, (clamped / max_val) * bar_max_w)
            parts.append(
                f'<rect x="{bar_x}" y="{bar_y}" width="{bw:.1f}" height="{bar_h}" rx="4" fill="{_esc(color)}"/>'
            )
        parts.append(
            f'<text x="{bar_x + bar_max_w + 10}" y="{text_y}" fill="#e2e8f0" '
            f'font-size="11" font-family="ui-monospace, SFMono-Regular, Consolas, monospace">'
            f"{_esc(right_text)}</text>"
        )

    parts.append("</svg>")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Standalone Zero-CDN Dark-Mode HTML Report
# ---------------------------------------------------------------------------


def render_html(report: Dict[str, Any]) -> str:
    """Render a standalone zero-CDN dark-mode HTML report with inline SVG charts."""
    probe = report["probe"]
    b = report["benchmarks"]
    v = report["verification"]
    conc = b["concurrency"]
    tstr = b["tstrings"]
    dm = b["data_models"]
    sq = b["sqlite_wal"]
    ac = b["annotations_compression"]
    comp = ac["compression"]
    ann = ac["annotations"]

    all_pass = all(v.values())

    # Chart 1: Concurrency Speedup
    conc_rows: List[Tuple[str, Optional[float], str, str, Optional[str]]] = []
    for m in conc["modes"]:
        if m["executor"] == "single_thread":
            col = "#64748b"
        elif m["executor"] == "thread_pool":
            col = "#38bdf8" if not conc["gil_enabled"] else "#f59e0b"
        else:
            col = "#10b981"
        if m["available"]:
            conc_rows.append(
                (
                    m["display_name"],
                    float(m["speedup_vs_single"]),
                    f"{m['speedup_vs_single']:.2f}x ({m['wall_ms']:.0f} ms)",
                    col,
                    None,
                )
            )
        else:
            conc_rows.append((m["display_name"], None, "blocked in env", col, "UNAVAILABLE"))
    conc_svg = _svg_horizontal_bars(
        title="Concurrency Speedup vs Single-Thread",
        subtitle=f"Higher is faster | Pure-Python CPU loop ({conc['tasks']} tasks x {conc['iterations_per_task']:,} iters)",
        rows=conc_rows,
        reference_value=1.0,
        reference_label="1.0x baseline",
    )

    # Chart 2: Data Model Bytes/Record
    dm_palette = {
        "dict": "#f43f5e",
        "plain_class": "#fb923c",
        "dataclass": "#f59e0b",
        "slots_class": "#10b981",
        "dataclass_slots": "#34d399",
        "namedtuple": "#38bdf8",
    }
    dm_rows: List[Tuple[str, Optional[float], str, str, Optional[str]]] = []
    for item in dm["models"]:
        col = dm_palette.get(item["model"], "#38bdf8")
        if item["available"]:
            dm_rows.append(
                (
                    item["display_name"],
                    float(item["bytes_per_record"]),
                    f"{item['bytes_per_record']:.1f} B/rec ({item['savings_vs_dict_pct']:+.1f}%)"
                    if item["model"] != "dict"
                    else f"{item['bytes_per_record']:.1f} B/rec (baseline)",
                    col,
                    None,
                )
            )
        else:
            dm_rows.append((item["display_name"], None, "Python 3.10+", col, "SKIPPED 3.9"))
    dm_svg = _svg_horizontal_bars(
        title="Retained Memory per Structured Record (tracemalloc)",
        subtitle=f"Lower is better | N={dm['record_count']:,} records (shared 5-field pool)",
        rows=dm_rows,
    )

    # Chart 3: SQLite Throughput
    sq_palette = {
        "delete_full": "#f59e0b",
        "wal_full": "#38bdf8",
        "wal_normal": "#10b981",
    }
    sq_rows: List[Tuple[str, Optional[float], str, str, Optional[str]]] = [
        (
            cfg["display_name"],
            float(cfg["txns_per_sec"]),
            f"{cfg['txns_per_sec']:,.0f} txn/s ({cfg['write_ms']:.0f} ms)",
            sq_palette.get(cfg["config_id"], "#38bdf8"),
            None,
        )
        for cfg in sq["configs"]
    ]
    sq_svg = _svg_horizontal_bars(
        title="SQLite Committed Write Throughput",
        subtitle=f"Higher is faster | SQLite {sq['sqlite_version']} | {sq['txn_count']} individual transactions",
        rows=sq_rows,
    )

    # Chart 4: Compression Ratio
    comp_palette = {"zlib": "#38bdf8", "bz2": "#a78bfa", "lzma": "#10b981", "zstd": "#2dd4bf"}
    comp_rows: List[Tuple[str, Optional[float], str, str, Optional[str]]] = []
    for c in comp["codecs"]:
        col = comp_palette.get(c["codec"], "#38bdf8")
        if c["available"]:
            comp_rows.append(
                (
                    f"{c['codec']} ({c['level']})",
                    float(c["ratio"]),
                    f"{c['ratio']:.2f}x | {c['compress_mb_s']:.1f} MB/s",
                    col,
                    None,
                )
            )
        else:
            comp_rows.append(("zstd (PEP 784)", None, "Python 3.14+", col, "UNAVAILABLE"))
    comp_svg = _svg_horizontal_bars(
        title="Compression Ratio (Raw / Compressed)",
        subtitle=f"Higher is smaller | {comp['payload_bytes']:,} B JSON-lines telemetry | SHA-256 verified",
        rows=comp_rows,
    )

    # Capability table rows.
    cap_rows_html = []
    for cap in probe["capabilities"]:
        cap_rows_html.append(
            "<tr>"
            f'<td><span class="badge {_badge_class(cap["label"])}">{_esc(cap["label"])}</span></td>'
            f'<td class="mono">{_esc(cap["pep"])}</td>'
            f"<td>{_esc(cap['title'])}</td>"
            f'<td class="mono muted">{_esc(cap["target_version"])}</td>'
            f'<td class="small muted">{_esc(cap["detail"])}</td>'
            "</tr>"
        )

    # t-string HTML / SQL adversarial tables.
    tstr_rows_html = []
    for item in tstr["html_cases"]:
        status_cls = "ok" if item["safe"] else "fail"
        tstr_rows_html.append(
            "<tr>"
            f'<td><span class="pill {status_cls}">{"PASS" if item["safe"] else "FAIL"}</span></td>'
            f'<td class="mono small">HTML/{_esc(item["case"])}</td>'
            f'<td class="mono small">{_esc(item["payload"])}</td>'
            f'<td class="mono small wrap">{_esc(item["output"])}</td>'
            "</tr>"
        )
    for item in tstr["sql_cases"]:
        status_cls = "ok" if item["safe"] else "fail"
        detail = item.get("sql") or item.get("output", "")
        if item.get("params"):
            detail = f"{detail}  |  params={item['params']}  |  rows={item.get('rows_returned')}"
        tstr_rows_html.append(
            "<tr>"
            f'<td><span class="pill {status_cls}">{"PASS" if item["safe"] else "FAIL"}</span></td>'
            f'<td class="mono small">SQL/{_esc(item["case"])}</td>'
            f'<td class="mono small">{_esc(item["payload"])}</td>'
            f'<td class="mono small wrap">{_esc(detail)}</td>'
            "</tr>"
        )

    # SQLite detail rows.
    sqlite_rows_html = []
    for cfg in sq["configs"]:
        sqlite_rows_html.append(
            "<tr>"
            f'<td class="mono">{_esc(cfg["display_name"])}</td>'
            f'<td class="mono num">{_fmt_num(cfg["write_ms"], 2)}</td>'
            f'<td class="mono num">{_fmt_num(cfg["txns_per_sec"], 1)}</td>'
            f'<td class="mono num">{_fmt_num(cfg["reads_per_sec"], 0)}</td>'
            f'<td class="mono num">{cfg["db_bytes_pre_checkpoint"]:,}</td>'
            f'<td><span class="pill {"ok" if cfg["integrity_ok"] else "fail"}">{_esc(cfg["integrity_check"])}</span></td>'
            f'<td class="small muted">{_esc(cfg["durability_note"])}</td>'
            "</tr>"
        )

    # Compression detail rows.
    comp_rows_html = []
    for c in comp["codecs"]:
        if c["available"]:
            comp_rows_html.append(
                "<tr>"
                f'<td class="mono">{_esc(c["codec"])} <span class="muted">({_esc(c["level"])})</span></td>'
                f'<td><span class="badge {_badge_class(c["label"])}">{_esc(c["label"])}</span></td>'
                f'<td class="mono num">{c["compressed_bytes"]:,}</td>'
                f'<td class="mono num">{_fmt_num(c["ratio"], 2, "x")}</td>'
                f'<td class="mono num">{_fmt_num(c["savings_pct"], 1, "%")}</td>'
                f'<td class="mono num">{_fmt_num(c["compress_mb_s"], 1)}</td>'
                f'<td class="mono num">{_fmt_num(c["decompress_mb_s"], 1)}</td>'
                f'<td><span class="pill {"ok" if c["sha256_verified"] else "fail"}">'
                f'{"SHA-256 OK" if c["sha256_verified"] else "FAIL"}</span></td>'
                "</tr>"
            )
        else:
            comp_rows_html.append(
                "<tr>"
                f'<td class="mono">{_esc(c["codec"])}</td>'
                f'<td><span class="badge {_badge_class(c["label"])}">{_esc(c["label"])}</span></td>'
                f'<td colspan="6" class="small muted">{_esc(c.get("note", "Unavailable"))}</td>'
                "</tr>"
            )

    verif_items = "".join(
        f'<div class="verif-item"><span class="pill {"ok" if ok else "fail"}">'
        f'{"PASS" if ok else "FAIL"}</span><span class="mono small">{_esc(k)}</span></div>'
        for k, ok in v.items()
    )

    ann_sample = ann.get("pep649_forwardref_format") or ann.get("pep563_module_annotations")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{CSP_POLICY}">
<meta name="color-scheme" content="dark">
<title>Python 3.14 Showcase Report — {_esc(probe['implementation'])} {_esc(probe['python_version'])}</title>
<style>
  :root {{
    --bg: #070b14;
    --panel: #0f172a;
    --panel-2: #111c33;
    --border: #1e293b;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --native-bg: rgba(16, 185, 129, 0.14);
    --native-fg: #34d399;
    --native-bd: rgba(52, 211, 153, 0.4);
    --back-bg: rgba(245, 158, 11, 0.14);
    --back-fg: #fbbf24;
    --back-bd: rgba(251, 191, 36, 0.4);
    --fail-bg: rgba(244, 63, 94, 0.16);
    --fail-fg: #fb7185;
    --accent: #38bdf8;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
    --sans: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: radial-gradient(circle at 12% 0%, #10203a 0%, var(--bg) 42%);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.5;
  }}
  .wrap-page {{ max-width: 1120px; margin: 0 auto; padding: 28px 20px 56px; }}
  header.hero {{
    background: linear-gradient(135deg, #0f172a 0%, #0b192c 60%, #132238 100%);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 26px 28px;
    margin-bottom: 22px;
  }}
  .eyebrow {{
    font-family: var(--mono);
    font-size: 12px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--accent);
    margin: 0 0 8px;
  }}
  h1 {{ margin: 0 0 10px; font-size: clamp(22px, 3vw, 30px); letter-spacing: -0.02em; }}
  .hero-sub {{ margin: 0 0 16px; color: var(--muted); font-size: 14px; }}
  .runtime-stamp {{
    display: inline-flex; flex-wrap: wrap; gap: 10px; align-items: center;
    padding: 10px 14px; border-radius: 10px; background: rgba(7, 11, 20, 0.72);
    border: 1px solid #26354d; font-family: var(--mono); font-size: 12.5px;
  }}
  .kpi-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
    gap: 14px; margin-bottom: 22px;
  }}
  .kpi {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px;
  }}
  .kpi-label {{ font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
  .kpi-value {{ font-family: var(--mono); font-size: 24px; font-weight: 700; margin-top: 4px; }}
  .kpi-note {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  section.card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
    padding: 22px 24px; margin-bottom: 20px;
  }}
  .sec-head {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 10px; margin-bottom: 14px; border-bottom: 1px solid var(--border); padding-bottom: 12px;
  }}
  h2 {{ margin: 0; font-size: 18px; }}
  .badge {{
    display: inline-block; padding: 3px 9px; border-radius: 999px; font-family: var(--mono);
    font-size: 11px; font-weight: 600; white-space: nowrap;
  }}
  .badge-native {{ background: var(--native-bg); color: var(--native-fg); border: 1px solid var(--native-bd); }}
  .badge-backport {{ background: var(--back-bg); color: var(--back-fg); border: 1px solid var(--back-bd); }}
  .pill {{
    display: inline-block; padding: 2px 8px; border-radius: 6px; font-family: var(--mono);
    font-size: 11px; font-weight: 700;
  }}
  .pill.ok {{ background: var(--native-bg); color: var(--native-fg); }}
  .pill.fail {{ background: var(--fail-bg); color: var(--fail-fg); }}
  .chart-box {{
    background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px;
    padding: 12px 10px; margin-bottom: 14px;
  }}
  .chart-svg {{ display: block; height: auto; }}
  .note {{
    margin: 10px 0 0; padding: 11px 14px; border-left: 3px solid var(--accent);
    background: rgba(56, 189, 248, 0.08); border-radius: 0 8px 8px 0;
    color: #cbd5e1; font-size: 13px;
  }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.05em; }}
  .mono {{ font-family: var(--mono); }}
  .small {{ font-size: 12px; }}
  .muted {{ color: var(--muted); }}
  .num {{ text-align: right; white-space: nowrap; }}
  .wrap {{ word-break: break-word; max-width: 420px; }}
  .verif-grid {{ display: flex; flex-wrap: wrap; gap: 10px; margin-top: 10px; }}
  .verif-item {{
    display: inline-flex; align-items: center; gap: 7px; padding: 6px 10px;
    background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px;
  }}
  footer {{
    margin-top: 26px; padding-top: 16px; border-top: 1px solid var(--border);
    color: var(--muted); font-size: 12.5px; display: flex; flex-wrap: wrap;
    justify-content: space-between; gap: 12px;
  }}
  @media print {{
    body {{ background: #fff; color: #0f172a; }}
    .card, header.hero, .kpi {{ border-color: #cbd5e1; background: #fff; }}
  }}
</style>
</head>
<body>
<div class="wrap-page">
  <header class="hero">
    <p class="eyebrow">ablevens76 &bull; py314_showcase v{_esc(report['tool_version'])} &bull; schema {_esc(report['schema'])}</p>
    <h1>Python 3.14-Readiness &amp; Modern Stdlib Showcase</h1>
    <p class="hero-sub">
      Zero-dependency, scientifically honest benchmark suite with live runtime capability detection.
      Every feature explicitly reports <strong>[NATIVE]</strong> vs <strong>[COMPAT BACKPORT]</strong> &mdash; never faking Python 3.14 APIs on older interpreters.
    </p>
    <div class="runtime-stamp">
      <span><strong>Measured on:</strong> {_esc(probe['implementation'])} {_esc(probe['python_version'])} ({probe['pointer_bits']}-bit)</span>
      <span>&bull;</span>
      <span>{_esc(probe['platform'])}</span>
      <span>&bull;</span>
      <span>{probe['cpu_count']} CPUs</span>
      <span>&bull;</span>
      <span>GIL: {_esc(probe['gil_status'])}</span>
      <span>&bull;</span>
      <span>profile: {_esc(report['profile'])}</span>
    </div>
  </header>

  <div class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Verification Gate</div>
      <div class="kpi-value" style="color: {'#34d399' if all_pass else '#fb7185'}">{'ALL PASS' if all_pass else 'CHECK'}</div>
      <div class="kpi-note">{sum(1 for ok in v.values() if ok)}/{len(v)} integrity checks passed</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Native Capabilities</div>
      <div class="kpi-value" style="color: #34d399">{probe['native_count']}</div>
      <div class="kpi-note">out of {len(probe['capabilities'])} probed features</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Compat Backports</div>
      <div class="kpi-value" style="color: #fbbf24">{probe['backport_count']}</div>
      <div class="kpi-note">honestly labeled fallback paths</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Total Suite Time</div>
      <div class="kpi-value">{_fmt_num(report['total_runtime_ms'] / 1000.0, 2, 's')}</div>
      <div class="kpi-note">{_esc(report['generated_at_utc'])}</div>
    </div>
  </div>

  <section class="card">
    <div class="sec-head">
      <h2>Runtime Capability Probe</h2>
      <span class="mono small muted">SQLite {_esc(probe['sqlite_version'])} &bull; Py_GIL_DISABLED={int(probe['free_threaded_build'])}</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Mode</th><th>PEP</th><th>Capability</th><th>Target</th><th>Observed Detail</th></tr></thead>
        <tbody>{''.join(cap_rows_html)}</tbody>
      </table>
    </div>
    <div class="verif-grid">{verif_items}</div>
  </section>

  <section class="card">
    <div class="sec-head">
      <h2>1. {_esc(conc['title'])}</h2>
      <span class="badge {_badge_class(conc['label'])}">{_esc(conc['label'])}</span>
    </div>
    <div class="chart-box">{conc_svg}</div>
    <p class="note">{_esc(conc['interpretation'])} {_esc(conc['spawn_overhead_note'])}</p>
  </section>

  <section class="card">
    <div class="sec-head">
      <h2>2. {_esc(tstr['title'])}</h2>
      <span class="badge {_badge_class(tstr['label'])}">{_esc(tstr['label'])}</span>
    </div>
    <p class="small muted" style="margin-top:0">
      {_esc(tstr['note'])} &bull;
      Micro-benchmark ({tstr['throughput']['iterations']:,} iters):
      <span class="mono">render_html {_fmt_num(tstr['throughput']['render_html_ops_per_sec'], 0)} ops/s</span>,
      <span class="mono">render_sql {_fmt_num(tstr['throughput']['render_sql_ops_per_sec'], 0)} ops/s</span>.
    </p>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Status</th><th>Case</th><th>Adversarial Payload</th><th>Output / Proof</th></tr></thead>
        <tbody>{''.join(tstr_rows_html)}</tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <div class="sec-head">
      <h2>3. {_esc(dm['title'])}</h2>
      <span class="badge {_badge_class(dm['label'])}">{_esc(dm['label'])}</span>
    </div>
    <div class="chart-box">{dm_svg}</div>
    <p class="note">{_esc(dm['methodology'])}</p>
  </section>

  <section class="card">
    <div class="sec-head">
      <h2>4. {_esc(sq['title'])}</h2>
      <span class="badge {_badge_class(sq['label'])}">{_esc(sq['label'])}</span>
    </div>
    <div class="chart-box">{sq_svg}</div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Mode</th><th class="num">Write ms</th><th class="num">Txns/s</th><th class="num">Reads/s</th><th class="num">DB Bytes</th><th>Integrity</th><th>Durability Trade-off</th></tr></thead>
        <tbody>{''.join(sqlite_rows_html)}</tbody>
      </table>
    </div>
    <p class="note">{_esc(sq['methodology'])} Temp directory cleaned: <span class="mono">{_esc(sq['temp_dir_cleaned'])}</span>.</p>
  </section>

  <section class="card">
    <div class="sec-head">
      <h2>5. {_esc(ac['title'])}</h2>
      <span class="badge {_badge_class(ac['label'])}">{_esc(ac['label'])}</span>
    </div>
    <p class="note" style="margin-top:0; margin-bottom:14px">
      <strong>PEP 649 Deferred Annotations</strong>
      <span class="badge {_badge_class(ann['label'])}" style="margin-left:6px">{_esc(ann['label'])}</span>:
      {_esc(ann['note'])}
      Sample annotations: <span class="mono small">{_esc(ann_sample)}</span>
    </p>
    <div class="chart-box">{comp_svg}</div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Codec</th><th>Mode</th><th class="num">Bytes</th><th class="num">Ratio</th><th class="num">Saved</th><th class="num">Cmp MB/s</th><th class="num">Dec MB/s</th><th>Verify</th></tr></thead>
        <tbody>{''.join(comp_rows_html)}</tbody>
      </table>
    </div>
  </section>

  <footer>
    <span>Standalone zero-CDN HTML report &bull; CSP: <span class="mono">default-src 'none'; connect-src 'none'</span></span>
    <span>MIT &bull; Aaron Blevens (ablevens76) &amp; Google Antigravity</span>
  </footer>
</div>
</body>
</html>
"""
