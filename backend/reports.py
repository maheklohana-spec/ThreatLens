"""Report generation: a self-contained, printable HTML report per scan.

A PDF library (reportlab/weasyprint) is deliberately not used to keep the
dependency footprint minimal; the HTML report is print-to-PDF ready.
The report always reflects the stored scan; nothing is hardcoded.
"""
from __future__ import annotations

import html
from typing import Any

_LIMITATIONS = [
    "This score is a deterministic heuristic aggregation of provider "
    "reputations, not a trained ML model or calibrated probability.",
    "Coverage depends on what VirusTotal and AbuseIPDB have observed; "
    "an indicator with no reports is not proven safe.",
    "Provider data reflects passive reputation only; no active probing "
    "of the indicator was performed.",
    "If a provider was unavailable, its evidence is missing rather than "
    "favorable.",
]


def _esc(v: Any) -> str:
    return html.escape(str(v if v is not None else "N/A"))


def build_html_report(scan: dict[str, Any]) -> str:
    res = scan.get("result") or {}
    indicator = _esc(scan.get("indicator"))
    itype = _esc(scan.get("indicator_type"))
    mode = _esc(scan.get("mode"))
    ts = _esc(scan.get("analyzed_at"))
    risk = _esc(scan.get("risk_level"))
    status = _esc(scan.get("analysis_status"))
    score = scan.get("threat_score")
    score_txt = _esc(f"{score}/100") if score is not None else "N/A (UNKNOWN)"

    provider_rows = []
    for name, st in (res.get("provider_status") or {}).items():
        provider_rows.append(
            f"<tr><td>{_esc(name)}</td><td>{_esc(st)}</td></tr>"
        )

    evidence_rows = "".join(
        f"<tr><td>{_esc(e.get('source'))}</td><td>{_esc(e.get('detail'))}</td></tr>"
        for e in (res.get("evidence") or [])
    ) or "<tr><td colspan='2'>No usable evidence recorded.</td></tr>"

    meta = res.get("metadata") or {}
    meta_rows = "".join(
        f"<tr><td>{_esc(k)}</td><td>{_esc(v)}</td></tr>"
        for k, v in [
            ("Country", meta.get("country")),
            ("ISP / Owner", meta.get("isp")),
            ("ASN", meta.get("asn")),
            ("VirusTotal detections", meta.get("detections")),
            ("Total engine verdicts", meta.get("total_engines")),
            ("AbuseIPDB confidence", meta.get("abuse_confidence")),
            ("AbuseIPDB total reports", meta.get("report_count")),
            ("Tags / labels", ", ".join(meta.get("tags") or []) or None),
        ]
    )

    dna_rows = "".join(
        f"<tr><td>{_esc(d['code'])}</td><td>{_esc(d['label'])}</td>"
        f"<td>{_esc(d['status'])}</td><td>{_esc(d.get('basis') or '-')}</td></tr>"
        for d in (res.get("threat_dna") or [])
    )

    actions = "".join(
        f"<li>{_esc(a)}</li>" for a in (res.get("recommended_actions") or [])
    ) or "<li>No recommendations available.</li>"

    demo_banner = (
        f"<p class='demo'>DEMO MODE: this scan used synthetic fixture data. "
        "It is not real intelligence.</p>"
        if mode == "demo" else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ThreatLens Report - {indicator}</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; color: #1a2233;
         margin: 40px auto; max-width: 900px; background: #fff; }}
  h1 {{ font-size: 22px; margin: 0 0 4px; }}
  h2 {{ font-size: 15px; margin: 28px 0 8px; color: #234; border-bottom: 1px solid #d7dce3; padding-bottom: 4px; }}
  .sub {{ color: #5a6674; font-size: 12px; }}
  .meta {{ display: flex; gap: 24px; margin: 12px 0 4px; font-size: 13px; }}
  .meta b {{ color: #10233f; }}
  .risk {{ display: inline-block; padding: 3px 10px; border-radius: 3px;
          font-weight: 600; font-size: 12px; color: #fff;
          background: { _risk_color(scan.get('risk_level')) }; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 12px; margin-top: 6px; }}
  th, td {{ border: 1px solid #d7dce3; padding: 5px 8px; text-align: left; }}
  th {{ background: #f2f5f8; }}
  .demo {{ background: #fff3cd; border: 1px solid #d4a017; padding: 8px 10px;
          border-radius: 3px; font-size: 12px; }}
  .note {{ font-size: 12px; color: #444c57; }}
  ul {{ font-size: 12px; margin-top: 4px; }}
</style>
</head>
<body>
<h1>ThreatLens Threat Intelligence Report</h1>
<p class="sub">Generated {ts}</p>
{demo_banner}
<h2>Indicator</h2>
<div class="meta">
  <div><b>Indicator:</b> <code>{indicator}</code></div>
  <div><b>Type:</b> {itype}</div>
  <div><b>Mode:</b> {mode}</div>
</div>

<h2>Risk Assessment</h2>
<table>
<tr><th>Threat Score</th><th>Risk Classification</th><th>Analysis Status</th></tr>
<tr><td>{score_txt}</td><td><span class="risk">{risk}</span></td><td>{status}</td></tr>
</table>
<p class="note">{_esc(res.get('scoring_explanation') or '')}</p>

<h2>Provider Results</h2>
<table><tr><th>Provider</th><th>Status</th></tr>{''.join(provider_rows)}</table>

<h2>Supporting Evidence</h2>
<table><tr><th>Source</th><th>Evidence</th></tr>{evidence_rows}</table>

<h2>Indicator Metadata</h2>
<table><tr><th>Field</th><th>Value</th></tr>{meta_rows}</table>

<h2>Threat DNA (evidence-backed classifications)</h2>
<table><tr><th>Code</th><th>Classification</th><th>Status</th><th>Basis</th></tr>{dna_rows}</table>
<p class="note">Classifications are shown only when provider evidence supports them;
"Not Observed" means no supporting evidence in available data, not proof of absence.</p>

<h2>Recommended Defensive Actions</h2>
<ul>{actions}</ul>

<h2>Known Limitations</h2>
<ul>{''.join(f'<li>{_esc(x)}</li>' for x in _LIMITATIONS)}</ul>
</body>
</html>"""


def _risk_color(level: str | None) -> str:
    return {
        "CRITICAL": "#a4262c",
        "HIGH": "#d83b01",
        "MEDIUM": "#986f0b",
        "LOW": "#107c10",
    }.get(level or "", "#5a6674")
