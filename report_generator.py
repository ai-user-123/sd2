"""
report_generator.py
---------------------
Builds a single, self-contained HTML report summarizing SAST + DAST results
across one or more scanned applications.
"""

from __future__ import annotations

import datetime
import html
from typing import Dict, List

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SEVERITY_COLOR = {
    "Critical": "#7f1d1d", "High": "#b91c1c", "Medium": "#b45309",
    "Low": "#1d4ed8", "Info": "#6b7280",
}

CSS = """
body { font-family: -apple-system, Segoe UI, Roboto, Arial, sans-serif; margin: 0; background:#0b0f14; color:#e5e7eb; }
header { padding: 24px 32px; background:#111827; border-bottom:1px solid #1f2937; }
h1 { margin:0; font-size:22px; }
.sub { color:#9ca3af; font-size:13px; margin-top:4px; }
.container { padding: 24px 32px; }
.app-card { background:#111827; border:1px solid #1f2937; border-radius:10px; margin-bottom:22px; overflow:hidden; }
.app-head { padding:14px 18px; display:flex; justify-content:space-between; align-items:center; background:#0f172a; }
.app-head h2 { margin:0; font-size:17px; }
.badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; color:white; margin-left:6px;}
table { width:100%; border-collapse: collapse; font-size:13px; }
th, td { text-align:left; padding:8px 10px; border-bottom:1px solid #1f2937; vertical-align:top; }
th { color:#9ca3af; font-weight:600; background:#0f172a; position:sticky; top:0; }
.code { font-family: SFMono-Regular, Consolas, Menlo, monospace; background:#0a0e13; padding:6px 8px; border-radius:6px; display:block; white-space:pre-wrap; word-break:break-all; font-size:12px; color:#a5f3fc;}
.counts span { margin-right:10px; font-size:12px; }
.section-title { margin:18px 0 6px; font-size:14px; color:#9ca3af; text-transform:uppercase; letter-spacing:.04em; }
footer { padding:20px 32px; color:#6b7280; font-size:12px; }
.disclaimer { background:#1f2937; border-left:4px solid #f59e0b; padding:12px 16px; margin: 0 32px 20px; border-radius:6px; font-size:13px; color:#fbbf24;}
"""


def _sev_badge(sev: str) -> str:
    color = SEVERITY_COLOR.get(sev, "#6b7280")
    return f'<span class="badge" style="background:{color}">{html.escape(sev)}</span>'


def _count_by_severity(findings: List[dict]) -> Dict[str, int]:
    out = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        out[f.get("severity", "Info")] = out.get(f.get("severity", "Info"), 0) + 1
    return out


def _sast_table(findings: List[dict]) -> str:
    if not findings:
        return "<p>No SAST findings.</p>"
    rows = []
    for f in sorted(findings, key=lambda x: SEVERITY_ORDER.index(x.get("severity", "Info"))):
        rows.append(f"""<tr>
            <td>{_sev_badge(f['severity'])}</td>
            <td>{html.escape(f['title'])}<br><span style="color:#9ca3af">{html.escape(f['cwe'])}</span></td>
            <td>{html.escape(f['file'])}:{f['line']}</td>
            <td><span class="code">{html.escape(f['code'])}</span></td>
            <td>{html.escape(f['description'])}</td>
            <td>{html.escape(f['recommendation'])}</td>
        </tr>""")
    return f"""<table>
        <tr><th>Severity</th><th>Issue / CWE</th><th>Location</th><th>Code</th><th>Why it matters</th><th>Fix</th></tr>
        {''.join(rows)}
    </table>"""


def _dast_table(findings: List[dict]) -> str:
    if not findings:
        return "<p>No DAST findings.</p>"
    rows = []
    for f in sorted(findings, key=lambda x: SEVERITY_ORDER.index(x.get("severity", "Info"))):
        rows.append(f"""<tr>
            <td>{_sev_badge(f['severity'])}</td>
            <td>{html.escape(f['title'])}<br><span style="color:#9ca3af">{html.escape(f['cwe'])}</span></td>
            <td>{html.escape(f['url'])}</td>
            <td><span class="code">{html.escape(f['poc_request'])}</span></td>
            <td><span class="code">{html.escape(f['poc_response_snippet'])}</span></td>
            <td>{html.escape(f['evidence'])}</td>
            <td>{html.escape(f['recommendation'])}</td>
        </tr>""")
    return f"""<table>
        <tr><th>Severity</th><th>Issue / CWE</th><th>Target</th><th>PoC Request</th><th>PoC Response</th><th>Evidence</th><th>Fix</th></tr>
        {''.join(rows)}
    </table>"""


def build_report(app_results: Dict[str, Dict[str, list]], out_path: str = "security_report.html") -> str:
    """
    app_results: { app_name: {"sast": [dict,...], "dast": [dict,...]} }
    """
    generated = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cards = []
    total_counts = {s: 0 for s in SEVERITY_ORDER}

    for app_name, results in app_results.items():
        sast = results.get("sast", [])
        dast = results.get("dast", [])
        counts = _count_by_severity(sast + dast)
        for s in SEVERITY_ORDER:
            total_counts[s] += counts[s]
        counts_html = " ".join(
            f'<span>{_sev_badge(s)} {counts[s]}</span>' for s in SEVERITY_ORDER if counts[s]
        ) or '<span style="color:#9ca3af">No findings</span>'

        cards.append(f"""
        <div class="app-card">
          <div class="app-head">
            <h2>{html.escape(app_name)}</h2>
            <div class="counts">{counts_html}</div>
          </div>
          <div style="padding:16px 18px">
            <div class="section-title">Static Analysis (SAST) — {len(sast)} findings</div>
            {_sast_table(sast)}
            <div class="section-title">Dynamic Analysis / Exploitation PoC (DAST) — {len(dast)} findings</div>
            {_dast_table(dast)}
          </div>
        </div>""")

    overall_counts_html = " ".join(
        f'<span>{_sev_badge(s)} {total_counts[s]}</span>' for s in SEVERITY_ORDER if total_counts[s]
    ) or "None"

    html_doc = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>C++ Web Application Security Report</title>
<style>{CSS}</style></head>
<body>
<header>
  <h1>SAST + DAST Security Assessment Report</h1>
  <div class="sub">Generated {generated} &middot; {len(app_results)} application(s) scanned &middot; Totals: {overall_counts_html}</div>
</header>
<div class="disclaimer">
  Educational / authorized-testing use only. All dynamic tests were run against locally hosted
  instances of open-source applications under the tester's own control. No production systems,
  third-party infrastructure, or systems without explicit authorization were scanned.
</div>
<div class="container">
  {''.join(cards)}
</div>
<footer>Generated by the in-house SAST/DAST educational toolkit (no OWASP ZAP / Burp / sqlmap dependency).</footer>
</body></html>"""

    with open(out_path, "w") as f:
        f.write(html_doc)
    return out_path
