"""Report generation: report.json, report.md, and zero-CDN inline SVG dashboard.html."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from incident_radar.models import (
    DetectorEvaluation,
    IncidentReport,
    MetricAlert,
    MetricWindow,
    PipelineStats,
)

SEVERITY_COLORS = {
    "CRITICAL": "#b91c1c",
    "HIGH": "#c2410c",
    "MEDIUM": "#a16207",
}

DOMAIN_BAND_COLORS = {
    "iam_kms_s3": "#fee2e2",
    "lambda_compute": "#fef3c7",
    "api_cost": "#dbeafe",
}


def _render_svg_chart(
    *,
    title: str,
    unit: str,
    windows: list[MetricWindow],
    values: list[float],
    stroke: str,
    incidents: list[IncidentReport],
    alerted_windows: set[int],
) -> str:
    width, height = 640, 210
    pad_left, pad_right, pad_top, pad_bottom = 58, 18, 28, 30
    plot_w = width - pad_left - pad_right
    plot_h = height - pad_top - pad_bottom

    n = max(1, len(values))
    max_val = max(values) if values else 1.0
    if max_val <= 0.0:
        max_val = 1.0
    y_max = max_val * 1.15

    def x_pos(idx: int) -> float:
        if n == 1:
            return pad_left + plot_w / 2.0
        return pad_left + (idx / (n - 1)) * plot_w

    def y_pos(val: float) -> float:
        return pad_top + plot_h - (val / y_max) * plot_h

    idx_to_pos = {w.window_index: i for i, w in enumerate(windows)}
    bands: list[str] = []
    for inc in incidents:
        if inc.start_window not in idx_to_pos or inc.end_window not in idx_to_pos:
            continue
        x1 = x_pos(idx_to_pos[inc.start_window]) - (plot_w / max(n, 2)) * 0.4
        x2 = x_pos(idx_to_pos[inc.end_window]) + (plot_w / max(n, 2)) * 0.4
        x1 = max(pad_left, x1)
        x2 = min(pad_left + plot_w, x2)
        color = DOMAIN_BAND_COLORS.get(inc.domain, "#f3f4f6")
        bands.append(
            f'<rect x="{x1:.1f}" y="{pad_top}" width="{max(2.0, x2 - x1):.1f}" '
            f'height="{plot_h}" fill="{color}" opacity="0.72">'
            f"<title>{html.escape(inc.incident_id)}: {html.escape(inc.scenario)}</title></rect>"
        )

    grid_lines: list[str] = []
    for step in range(4):
        frac = step / 3.0
        y = pad_top + plot_h - frac * plot_h
        label_val = y_max * frac
        label = f"${label_val:.3f}" if unit == "usd" else f"{label_val:.1f}"
        if unit == "ratio":
            label = f"{label_val * 100:.0f}%"
        grid_lines.append(
            f'<line x1="{pad_left}" y1="{y:.1f}" x2="{pad_left + plot_w}" y2="{y:.1f}" '
            f'stroke="#e2e8f0" stroke-width="1" />'
            f'<text x="{pad_left - 8}" y="{y + 4:.1f}" text-anchor="end" '
            f'font-size="10" fill="#64748b">{html.escape(label)}</text>'
        )

    points = " ".join(f"{x_pos(i):.1f},{y_pos(v):.1f}" for i, v in enumerate(values))
    dots: list[str] = []
    for i, (w, val) in enumerate(zip(windows, values, strict=True)):
        if w.window_index in alerted_windows and val > 0:
            dots.append(
                f'<circle cx="{x_pos(i):.1f}" cy="{y_pos(val):.1f}" r="3.2" '
                f'fill="#dc2626" stroke="#ffffff" stroke-width="1">'
                f"<title>w{w.window_index} ({html.escape(w.window_start)}): {val}</title></circle>"
            )

    x_ticks = [0, n // 4, n // 2, (3 * n) // 4, n - 1]
    x_labels: list[str] = []
    seen: set[int] = set()
    for pos in x_ticks:
        if pos in seen or pos >= len(windows):
            continue
        seen.add(pos)
        w = windows[pos]
        hhmm = w.window_start[11:16]
        x_labels.append(
            f'<text x="{x_pos(pos):.1f}" y="{height - 10}" text-anchor="middle" '
            f'font-size="10" fill="#64748b">w{w.window_index} ({html.escape(hhmm)})</text>'
        )

    return (
        f'<div class="chart-card">'
        f'<svg viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="{html.escape(title)}">'
        f'<text x="{pad_left}" y="17" font-size="12" font-weight="600" fill="#0f172a">'
        f"{html.escape(title)}</text>"
        f"{''.join(bands)}"
        f"{''.join(grid_lines)}"
        f'<line x1="{pad_left}" y1="{pad_top + plot_h}" '
        f'x2="{pad_left + plot_w}" y2="{pad_top + plot_h}" stroke="#94a3b8" stroke-width="1"/>'
        f'<polyline fill="none" stroke="{stroke}" stroke-width="2" points="{points}" />'
        f"{''.join(dots)}"
        f"{''.join(x_labels)}"
        f"</svg></div>"
    )


def _escape_md(value: object) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    return (
        text.replace("|", "\\|")
        .replace("`", "\\`")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _build_markdown(
    metadata: dict[str, Any],
    stats: PipelineStats,
    evaluation: DetectorEvaluation,
    incidents: list[IncidentReport],
) -> str:
    lines: list[str] = [
        "# AWS Incident Radar — Detection & RCA Report",
        "",
        f"- **Run mode**: `{metadata.get('mode', 'synthetic')}`",
        f"- **Seed**: `{metadata.get('seed')}`",
        f"- **Windows**: `{stats.gold_windows}` (5-minute buckets)",
        f"- **Events processed**: `{stats.bronze_total}` "
        f"(Bronze inserted: `{stats.bronze_inserted}`)",
        f"- **SQLite DB**: `{stats.db_path}` (`{stats.db_size_bytes:,}` bytes)",
        f"- **Runtime**: `{metadata.get('runtime_ms', 0):.1f}` ms",
        "",
        "## Offline Detector Evaluation (Post-Warmup)",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Evaluated windows | {evaluation.evaluated_windows} "
        f"(warmup skipped: {evaluation.warmup_windows}) |",
        f"| TP / FP / FN / TN | {evaluation.tp} / {evaluation.fp} / "
        f"{evaluation.fn} / {evaluation.tn} |",
        f"| Precision | {evaluation.precision:.4f} |",
        f"| Recall | {evaluation.recall:.4f} |",
        f"| F1 Score | {evaluation.f1:.4f} |",
        f"| False Positive Rate (FPR) | {evaluation.fpr:.4f} |",
        "",
        f"## Correlated Incidents ({len(incidents)})",
        "",
    ]

    if not incidents:
        lines.append("No anomalous incident episodes were detected in this run.")
        lines.append("")
        return "\n".join(lines)

    for inc in incidents:
        lines.extend(
            [
                f"### {inc.incident_id}: {inc.title}",
                "",
                f"- **Severity**: `{inc.severity}` | **Scenario**: `{inc.scenario}` "
                f"| **Domain**: `{inc.domain}`",
                f"- **Window Range**: `w{inc.start_window}`–`w{inc.end_window}` "
                f"({inc.start_time} to {inc.end_time}, {inc.duration_minutes} min)",
                f"- **Triggered Metrics**: {', '.join(f'`{m}`' for m in inc.triggered_metrics)}",
                f"- **Peak Signals**: `{json.dumps(inc.peak_signals, sort_keys=True)}`",
                f"- **Runbook**: `{inc.runbook_path}`",
                "",
                f"**Root Cause Summary**: {_escape_md(inc.root_cause_summary)}",
                "",
                "**Remediation Steps**:",
                "",
            ]
        )
        for step_num, step in enumerate(inc.remediation_steps, start=1):
            lines.append(f"{step_num}. {step}")

        if inc.iam_kms_policy_snippet:
            lines.extend(
                [
                    "",
                    "**Least-Privilege Remediation Policy Snippet**:",
                    "",
                    "```json",
                    json.dumps(inc.iam_kms_policy_snippet, indent=2),
                    "```",
                ]
            )

        if inc.evidence_events:
            lines.extend(
                [
                    "",
                    "**Sample Silver Evidence Events**:",
                    "",
                    "| Event ID | Window | Service | Error Code | Status | "
                    "Latency (ms) | Resource |",
                    "| --- | ---: | --- | --- | ---: | ---: | --- |",
                ]
            )
            for ev in inc.evidence_events:
                lines.append(
                    f"| `{_escape_md(ev['event_id'])}` | w{ev['window_index']} | "
                    f"`{_escape_md(ev['source_service'])}` | "
                    f"`{_escape_md(ev['error_code'])}` | {ev['status_code']} | "
                    f"{ev['latency_ms']} | `{_escape_md(ev['resource_arn'])}` |"
                )
        lines.append("")

    return "\n".join(lines)


def _build_html(
    metadata: dict[str, Any],
    stats: PipelineStats,
    windows: list[MetricWindow],
    evaluation: DetectorEvaluation,
    incidents: list[IncidentReport],
) -> str:
    alerted_set = set(evaluation.alerted_windows)
    charts = "".join(
        [
            _render_svg_chart(
                title="Error Rate per 5-Minute Window",
                unit="ratio",
                windows=windows,
                values=[w.error_rate for w in windows],
                stroke="#dc2626",
                incidents=incidents,
                alerted_windows=alerted_set,
            ),
            _render_svg_chart(
                title="P95 Latency (ms) per 5-Minute Window",
                unit="ms",
                windows=windows,
                values=[w.p95_latency_ms for w in windows],
                stroke="#d97706",
                incidents=incidents,
                alerted_windows=alerted_set,
            ),
            _render_svg_chart(
                title="AccessDenied + Throttle + Timeout Event Counts",
                unit="count",
                windows=windows,
                values=[
                    float(w.access_denied_count + w.throttle_count + w.timeout_count)
                    for w in windows
                ],
                stroke="#7c3aed",
                incidents=incidents,
                alerted_windows=alerted_set,
            ),
            _render_svg_chart(
                title="Estimated AWS Cost (USD) per 5-Minute Window",
                unit="usd",
                windows=windows,
                values=[w.estimated_cost_usd for w in windows],
                stroke="#0284c7",
                incidents=incidents,
                alerted_windows=alerted_set,
            ),
        ]
    )

    incident_cards: list[str] = []
    if not incidents:
        incident_cards.append(
            '<div class="inc-card empty">No anomalous incidents detected in this run.</div>'
        )
    else:
        for inc in incidents:
            badge_bg = SEVERITY_COLORS.get(inc.severity, "#334155")
            metrics_html = " ".join(
                f'<span class="pill">{html.escape(m)}</span>' for m in inc.triggered_metrics
            )
            steps_html = "".join(f"<li>{html.escape(step)}</li>" for step in inc.remediation_steps)
            policy_html = ""
            if inc.iam_kms_policy_snippet:
                policy_json = json.dumps(inc.iam_kms_policy_snippet, indent=2)
                policy_html = f"<pre>{html.escape(policy_json)}</pre>"

            evidence_rows = "".join(
                "<tr>"
                f"<td><code>{html.escape(str(ev['event_id']))}</code></td>"
                f"<td>w{html.escape(str(ev['window_index']))}</td>"
                f"<td>{html.escape(str(ev['source_service']))}</td>"
                f"<td><code>{html.escape(str(ev['error_code']))}</code></td>"
                f"<td>{html.escape(str(ev['status_code']))}</td>"
                f"<td>{html.escape(str(ev['latency_ms']))}</td>"
                "</tr>"
                for ev in inc.evidence_events
            )
            evidence_html = ""
            if evidence_rows:
                evidence_html = (
                    "<h4>Silver Evidence Sample</h4>"
                    "<table><thead><tr><th>Event ID</th><th>Window</th><th>Service</th>"
                    "<th>Error Code</th><th>Status</th><th>Latency (ms)</th></tr></thead>"
                    f"<tbody>{evidence_rows}</tbody></table>"
                )

            incident_cards.append(
                f'<article class="inc-card">'
                f'<div class="inc-header">'
                f'<span class="badge" style="background:{badge_bg}">'
                f"{html.escape(inc.severity)}</span>"
                f"<h3>{html.escape(inc.incident_id)} &mdash; {html.escape(inc.title)}</h3>"
                f"</div>"
                f'<p class="meta">Scenario: <code>{html.escape(inc.scenario)}</code> | '
                f"Window: <code>w{inc.start_window}&ndash;w{inc.end_window}</code> "
                f"({inc.duration_minutes} min) | "
                f"Runbook: <code>{html.escape(inc.runbook_path)}</code></p>"
                f'<p class="pills">{metrics_html}</p>'
                f"<p>{html.escape(inc.root_cause_summary)}</p>"
                f"<h4>Remediation Steps</h4><ol>{steps_html}</ol>"
                f"{policy_html}"
                f"{evidence_html}"
                f"</article>"
            )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AWS Incident Radar Dashboard</title>
<style>
  :root {{
    color-scheme: light;
    --bg: #f8fafc;
    --card: #ffffff;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #475569;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }}
  .container {{ max-width: 1360px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 12px;
    margin-bottom: 20px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }}
  h1 {{ margin: 0; font-size: 1.6rem; }}
  .subtitle {{ color: var(--muted); font-size: 0.9rem; }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }}
  .kpi {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }}
  .kpi .label {{ font-size: 0.78rem; color: var(--muted); text-transform: uppercase; }}
  .kpi .value {{ font-size: 1.45rem; font-weight: 700; margin-top: 4px; }}
  .chart-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(460px, 1fr));
    gap: 14px;
    margin-bottom: 24px;
  }}
  .chart-card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 10px;
  }}
  .chart-card svg {{ width: 100%; height: auto; display: block; }}
  .inc-card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px 20px;
    margin-bottom: 16px;
  }}
  .inc-header {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
  .inc-header h3 {{ margin: 0; font-size: 1.1rem; }}
  .badge {{
    color: #ffffff;
    font-size: 0.75rem;
    font-weight: 700;
    padding: 2px 8px;
    border-radius: 999px;
  }}
  .meta {{ color: var(--muted); font-size: 0.88rem; margin: 8px 0; }}
  .pills {{ display: flex; flex-wrap: wrap; gap: 6px; margin: 8px 0; }}
  .pill {{
    background: #eff6ff;
    color: #1d4ed8;
    border: 1px solid #bfdbfe;
    border-radius: 6px;
    font-size: 0.78rem;
    padding: 2px 7px;
  }}
  pre {{
    background: #0f172a;
    color: #e2e8f0;
    padding: 12px 14px;
    border-radius: 8px;
    overflow-x: auto;
    font-size: 0.82rem;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.84rem; margin-top: 8px; }}
  th, td {{ border: 1px solid var(--border); padding: 6px 8px; text-align: left; }}
  th {{ background: #f1f5f9; }}
  code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.85em;
  }}
  footer {{ margin-top: 20px; color: var(--muted); font-size: 0.8rem; text-align: center; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>AWS Incident Radar</h1>
      <div class="subtitle">
        Offline SQLite Medallion + Rolling Z-score / EWMA Report (zero external CDN)
      </div>
    </div>
    <div class="subtitle">
      Mode: {html.escape(str(metadata.get("mode", "synthetic")))} |
      Seed: {html.escape(str(metadata.get("seed")))} |
      Runtime: {metadata.get("runtime_ms", 0):.1f} ms
    </div>
  </header>

  <section class="kpi-grid">
    <div class="kpi">
      <div class="label">Bronze Events</div>
      <div class="value">{stats.bronze_total:,}</div>
    </div>
    <div class="kpi">
      <div class="label">Gold Windows</div>
      <div class="value">{stats.gold_windows}</div>
    </div>
    <div class="kpi">
      <div class="label">Incidents</div>
      <div class="value">{len(incidents)}</div>
    </div>
    <div class="kpi">
      <div class="label">Precision</div>
      <div class="value">{evaluation.precision:.3f}</div>
    </div>
    <div class="kpi">
      <div class="label">Recall</div>
      <div class="value">{evaluation.recall:.3f}</div>
    </div>
    <div class="kpi">
      <div class="label">F1 Score</div>
      <div class="value">{evaluation.f1:.3f}</div>
    </div>
    <div class="kpi">
      <div class="label">FPR</div>
      <div class="value">{evaluation.fpr:.3f}</div>
    </div>
    <div class="kpi">
      <div class="label">TP / FP / FN / TN</div>
      <div class="value">{evaluation.tp}/{evaluation.fp}/{evaluation.fn}/{evaluation.tn}</div>
    </div>
  </section>

  <h2>Telemetry Time Series</h2>
  <section class="chart-grid">{charts}</section>

  <h2>Correlated Incident Reports</h2>
  <section>{"".join(incident_cards)}</section>

  <footer>
    Generated locally by aws-incident-radar using Python standard library only.
    Self-contained inline SVG dashboard.
  </footer>
</div>
</body>
</html>
"""


def write_reports(
    output_dir: Path,
    metadata: dict[str, Any],
    stats: PipelineStats,
    windows: list[MetricWindow],
    alerts: list[MetricAlert],
    evaluation: DetectorEvaluation,
    incidents: list[IncidentReport],
) -> dict[str, Path]:
    """Write report.json, report.md, and dashboard.html into ``output_dir``."""
    output_dir.mkdir(parents=True, exist_ok=True)

    json_path = output_dir / "report.json"
    md_path = output_dir / "report.md"
    html_path = output_dir / "dashboard.html"

    payload = {
        "metadata": metadata,
        "pipeline_stats": stats.to_dict(),
        "evaluation": evaluation.to_dict(),
        "incidents": [inc.to_dict() for inc in incidents],
        "alerts": [alert.to_dict() for alert in alerts],
        "windows": [w.to_dict() for w in windows],
    }
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(_build_markdown(metadata, stats, evaluation, incidents), encoding="utf-8")
    html_path.write_text(
        _build_html(metadata, stats, windows, evaluation, incidents),
        encoding="utf-8",
    )

    return {
        "json": json_path,
        "markdown": md_path,
        "html": html_path,
    }
