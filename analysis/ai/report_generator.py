"""Investigation report generation in JSON, HTML, and Markdown formats."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4


def generate_report_html(report_data: Dict[str, Any]) -> str:
    """Generate self-contained, print-ready, cyber-themed HTML report."""
    title = html.escape(report_data.get("title", "Forensic Investigation Report"))
    case_id = html.escape(str(report_data.get("case_id", "")))
    run_id = html.escape(str(report_data.get("run_id", "")))
    score = report_data.get("risk_score", 0)
    sev = html.escape(report_data.get("risk_severity", "info").upper())
    exec_summary = html.escape(report_data.get("executive_summary", "")).replace("\n", "<br/>")
    tech_summary = html.escape(report_data.get("summary", "")).replace("\n", "<br/>")
    created_at = html.escape(report_data.get("created_at", ""))
    ai_insights = report_data.get("ai_insights", {})
    model_name = html.escape(ai_insights.get("model_used", "deterministic_reasoner/1.0"))
    is_llm = ai_insights.get("is_llm_generated", False)

    # Color scheme
    color = "#22d3ee"
    if sev == "CRITICAL":
        color = "#f43f5e"
    elif sev == "HIGH":
        color = "#fb923c"
    elif sev == "MEDIUM":
        color = "#facc15"
    elif sev == "LOW":
        color = "#4ade80"

    # ATT&CK techniques table rows
    attack_techniques = report_data.get("attack_matrix", {}).get("techniques", [])
    attack_rows = ""
    for t in attack_techniques:
        attack_rows += f"""
        <tr>
          <td><code class="tag-code">{html.escape(t.get('technique_id', ''))}</code></td>
          <td><strong>{html.escape(t.get('technique_name', ''))}</strong></td>
          <td><span class="badge-tactic">{html.escape(t.get('tactic', ''))}</span></td>
          <td>{int(t.get('confidence', 0) * 100)}%</td>
          <td><small>{html.escape(t.get('analyst_rationale', ''))}</small></td>
        </tr>
        """
    if not attack_rows:
        attack_rows = "<tr><td colspan='5' class='empty-row'>No MITRE ATT&CK techniques triggered.</td></tr>"

    # IOCs table rows
    iocs = report_data.get("ioc_summary", {}).get("items", [])
    ioc_rows = ""
    for i in iocs:
        enrich = i.get("enrichment", {})
        verdict = enrich.get("verdict", "unknown").upper()
        verdict_cls = "badge-malicious" if verdict == "MALICIOUS" else "badge-clean" if verdict == "CLEAN" else "badge-unknown"
        ioc_rows += f"""
        <tr>
          <td><span class="badge-kind">{html.escape(i.get('kind', '').upper())}</span></td>
          <td><code class="tag-code">{html.escape(i.get('canonical_value', ''))}</code></td>
          <td><span class="badge-source">{html.escape(i.get('source_kind', ''))}</span></td>
          <td><span class="{verdict_cls}">{verdict}</span></td>
          <td>{html.escape(enrich.get('threat_family') or '—')}</td>
        </tr>
        """
    if not ioc_rows:
        ioc_rows = "<tr><td colspan='5' class='empty-row'>No extracted indicators of compromise.</td></tr>"

    # Limitations
    limitations = report_data.get("limitations", [])
    lim_items = "".join(f"<li>{html.escape(l)}</li>" for l in limitations)

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>{title} — GARUD-AI</title>
  <style>
    :root {{
      --bg: #030a16;
      --card-bg: #09172c;
      --border: #1a365d;
      --text: #e2eaf5;
      --muted: #8ca3c0;
      --accent: {color};
    }}
    * {{ box-sizing: border-box; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.6;
      margin: 0;
      padding: 30px;
    }}
    .report-container {{ max-width: 1000px; margin: 0 auto; }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 2px solid var(--border);
      padding-bottom: 20px;
      margin-bottom: 25px;
    }}
    .brand {{ font-size: 24px; font-weight: 800; letter-spacing: .08em; color: #fff; }}
    .brand span {{ color: #22d3ee; }}
    .meta-line {{ font-size: 13px; color: var(--muted); }}
    .score-card {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 25px;
    }}
    .score-gauge {{
      display: flex;
      align-items: center;
      gap: 18px;
    }}
    .score-number {{
      font-size: 48px;
      font-weight: 900;
      color: var(--accent);
      line-height: 1;
    }}
    .score-details h3 {{ margin: 0 0 5px; font-size: 18px; }}
    .score-details span {{
      background: var(--accent);
      color: #000;
      font-weight: 800;
      font-size: 11px;
      padding: 4px 10px;
      border-radius: 4px;
      text-transform: uppercase;
    }}
    .section {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 22px;
      margin-bottom: 22px;
    }}
    .section h2 {{
      margin-top: 0;
      font-size: 18px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 10px;
      color: #fff;
    }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
    th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #142742; }}
    th {{ background: #0c1e38; color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .08em; }}
    .tag-code {{ font-family: monospace; font-size: 12px; color: #7dd3fc; background: #071526; padding: 2px 6px; border-radius: 4px; word-break: break-all; }}
    .badge-tactic {{ background: #163654; color: #bde4ff; padding: 2px 7px; border-radius: 4px; font-size: 11px; }}
    .badge-kind {{ background: #223249; color: #cbd5e1; padding: 2px 6px; border-radius: 4px; font-size: 10px; }}
    .badge-source {{ background: #172554; color: #93c5fd; padding: 2px 6px; border-radius: 4px; font-size: 11px; }}
    .badge-malicious {{ background: #5a1a24; color: #fda4af; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 11px; }}
    .badge-clean {{ background: #143e33; color: #86efac; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 11px; }}
    .badge-unknown {{ background: #334155; color: #94a3b8; padding: 2px 8px; border-radius: 4px; font-size: 11px; }}
    .empty-row {{ text-align: center; color: var(--muted); font-style: italic; padding: 18px; }}
    .engine-tag {{ font-size: 11px; color: var(--muted); display: block; margin-top: 10px; }}
    ul {{ padding-left: 20px; color: #facc15; font-size: 13px; line-height: 1.7; }}
    @media print {{
      body {{ background: #fff; color: #000; padding: 10px; }}
      .section, .score-card {{ background: #fff; border-color: #ccc; color: #000; box-shadow: none; }}
      .brand {{ color: #000; }}
      th {{ background: #f0f0f0; color: #333; }}
      .tag-code {{ color: #000; background: #eee; }}
    }}
  </style>
</head>
<body>
  <div class="report-container">
    <header class="header">
      <div>
        <div class="brand">◈ GARUD<span>-AI</span></div>
        <div class="meta-line">Mobile Threat Forensics & Digital Twin Replay</div>
      </div>
      <div style="text-align: right;">
        <strong>{title}</strong>
        <div class="meta-line">Generated: {created_at}</div>
        <div class="meta-line">Case: {case_id[:8]} · Run: {run_id[:8]}</div>
      </div>
    </header>

    <div class="score-card">
      <div class="score-gauge">
        <div class="score-number">{score}</div>
        <div class="score-details">
          <h3>Calculated Security Risk</h3>
          <span>{sev} SEVERITY</span>
        </div>
      </div>
      <div style="text-align: right; font-size: 13px; color: var(--muted);">
        <div>Deterministic Risk Assessment</div>
        <div>Engine: <strong>{model_name}</strong> ({'Local LLM' if is_llm else 'Deterministic Engine'})</div>
      </div>
    </div>

    <div class="section">
      <h2>Executive Summary</h2>
      <p>{exec_summary}</p>
    </div>

    <div class="section">
      <h2>Technical Assessment</h2>
      <p>{tech_summary}</p>
    </div>

    <div class="section">
      <h2>MITRE ATT&CK® Mobile Techniques ({len(attack_techniques)})</h2>
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Technique Name</th>
            <th>Tactic</th>
            <th>Confidence</th>
            <th>Forensic Rationale</th>
          </tr>
        </thead>
        <tbody>
          {attack_rows}
        </tbody>
      </table>
    </div>

    <div class="section">
      <h2>Indicators of Compromise & Threat Intelligence ({len(iocs)})</h2>
      <table>
        <thead>
          <tr>
            <th>Kind</th>
            <th>Canonical Indicator</th>
            <th>Source</th>
            <th>Feed Verdict</th>
            <th>Threat Family</th>
          </tr>
        </thead>
        <tbody>
          {ioc_rows}
        </tbody>
      </table>
    </div>

    <div class="section">
      <h2>Investigation Limitations & Scope</h2>
      <ul>
        {lim_items}
      </ul>
      <span class="engine-tag">This report was synthesized from verified static findings, layout graphs, and threat feeds. Telemetry requiring a live external runner is documented as unobserved.</span>
    </div>
  </div>
</body>
</html>
"""
    return html_content


def generate_report_markdown(report_data: Dict[str, Any]) -> str:
    """Generate clean GitHub Flavored Markdown report."""
    title = report_data.get("title", "Forensic Investigation Report")
    case_id = report_data.get("case_id", "")
    run_id = report_data.get("run_id", "")
    score = report_data.get("risk_score", 0)
    sev = report_data.get("risk_severity", "info").upper()
    exec_summary = report_data.get("executive_summary", "")
    tech_summary = report_data.get("summary", "")
    created_at = report_data.get("created_at", "")
    attack_techniques = report_data.get("attack_matrix", {}).get("techniques", [])
    iocs = report_data.get("ioc_summary", {}).get("items", [])
    limitations = report_data.get("limitations", [])

    md = [
        f"# {title}",
        f"**GARUD-AI Mobile Threat Forensic Report**  ",
        f"- **Case ID:** `{case_id}`",
        f"- **Run ID:** `{run_id}`",
        f"- **Generated:** `{created_at}`",
        f"- **Risk Score:** **{score}/100** ({sev})",
        "",
        "## Executive Summary",
        exec_summary,
        "",
        "## Technical Assessment",
        tech_summary,
        "",
        "## MITRE ATT&CK Mobile Techniques",
        "| ID | Technique | Tactic | Confidence | Rationale |",
        "|---|---|---|---|---|",
    ]
    for t in attack_techniques:
        md.append(f"| `{t.get('technique_id')}` | **{t.get('technique_name')}** | {t.get('tactic')} | {int(t.get('confidence', 0) * 100)}% | {t.get('analyst_rationale')} |")
    if not attack_techniques:
        md.append("| — | None triggered | — | — | — |")

    md.extend([
        "",
        "## Indicators of Compromise & Threat Intelligence",
        "| Kind | Indicator | Source | Feed Verdict | Family |",
        "|---|---|---|---|---|",
    ])
    for i in iocs:
        enrich = i.get("enrichment", {})
        verdict = enrich.get("verdict", "unknown").upper()
        fam = enrich.get("threat_family") or "—"
        md.append(f"| `{i.get('kind')}` | `{i.get('canonical_value')}` | {i.get('source_kind')} | **{verdict}** | {fam} |")
    if not iocs:
        md.append("| — | None extracted | — | — | — |")

    md.extend([
        "",
        "## Scope and Limitations",
    ])
    for l in limitations:
        md.append(f"- {l}")

    return "\n".join(md)

