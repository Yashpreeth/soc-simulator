"""Pentest report generation (HTML / Markdown / JSON)."""
from __future__ import annotations

import html
import json
import time

from ..models import SEVERITY_ORDER

SEV_COLOR = {"critical": "#b3261e", "high": "#d9480f", "medium": "#b7791f", "low": "#2b6cb0", "info": "#5f6b7a"}


def _sorted(findings):
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), -(f.get("cvss") or 0), f["title"]))


def to_json(scan: dict, findings: list[dict]) -> str:
    return json.dumps({"scan": {k: v for k, v in scan.items() if k != "findings"}, "findings": _sorted(findings)}, indent=2, default=str)


def to_markdown(scan: dict, findings: list[dict]) -> str:
    s = scan.get("summary", {})
    out = [f"# Vulnerability Assessment Report - {scan['target']}", "",
           f"*Scan ID:* `{scan['id']}`  ", f"*Date:* {time.strftime('%Y-%m-%d %H:%M', time.localtime(scan['ts']))}  ",
           f"*Overall risk:* **{s.get('rating', '?')}** ({s.get('score', 0)}/100)", "", "## Summary", "",
           "| Severity | Count |", "|---|---|"]
    out += [f"| {k.title()} | {v} |" for k, v in s.get("by_severity", {}).items()]
    out += ["", "## Findings", ""]
    for i, f in enumerate(_sorted(findings), 1):
        out += [f"### {i}. [{f['severity'].upper()}] {f['title']}", "",
                f"- **Target:** {f['target']}{':' + str(f['port']) if f.get('port') and '://' not in f['target'] else ''}",
                f"- **CVSS:** {f.get('cvss') or 'n/a'}  **CVE:** {', '.join(f.get('cve') or []) or 'n/a'}",
                f"- **Category:** {f['category']}", "", f["description"], "", "**Evidence**", "", "```", f["evidence"], "```", "",
                f"**Remediation:** {f['remediation']}", ""]
    return "\n".join(out)


def to_html(scan: dict, findings: list[dict]) -> str:
    e = lambda x: html.escape(str(x if x is not None else ""))
    s = scan.get("summary", {})
    fs = _sorted(findings)
    counts = s.get("by_severity", {})
    bars = "".join(
        f'<div class="bar"><span class="lbl">{k.title()}</span><span class="fill" style="width:{min(100, v * 8)}%;background:{SEV_COLOR[k]}"></span><b>{v}</b></div>'
        for k, v in counts.items())
    services = "".join(
        f"<tr><td>{e(h['ip'])}</td><td>{sv['port']}</td><td>{e(sv['service'])}</td><td><code>{e(sv['banner'][:90])}</code></td></tr>"
        for h in scan.get("hosts", []) for sv in h["services"])
    rows = "".join(
        f'<tr><td>{i}</td><td><span class="sev" style="background:{SEV_COLOR[f["severity"]]}">{f["severity"].upper()}</span></td>'
        f'<td><a href="#f{i}">{e(f["title"])}</a></td><td>{e(f["target"])}{":" + str(f["port"]) if f.get("port") and "://" not in f["target"] else ""}</td><td>{e(f.get("cvss") or "-")}</td></tr>'
        for i, f in enumerate(fs, 1))
    details = "".join(
        f'<section class="finding" id="f{i}"><h3><span class="sev" style="background:{SEV_COLOR[f["severity"]]}">{f["severity"].upper()}</span> {i}. {e(f["title"])}</h3>'
        f'<table class="meta"><tr><th>Target</th><td>{e(f["target"])}{":" + str(f["port"]) if f.get("port") and "://" not in f["target"] else ""}</td><th>CVSS</th><td>{e(f.get("cvss") or "n/a")}</td></tr>'
        f'<tr><th>Category</th><td>{e(f["category"])}</td><th>CVE</th><td>{e(", ".join(f.get("cve") or []) or "n/a")}</td></tr></table>'
        f'<h4>Description</h4><p>{e(f["description"])}</p><h4>Evidence</h4><pre>{e(f["evidence"])}</pre>'
        f'<h4>Remediation</h4><p>{e(f["remediation"])}</p></section>'
        for i, f in enumerate(fs, 1))
    crit_high = counts.get("critical", 0) + counts.get("high", 0)
    exec_summary = (f"The assessment of <b>{e(scan['target'])}</b> identified <b>{len(fs)}</b> findings, "
                    f"<b>{crit_high}</b> of which are rated critical or high. Overall risk is rated "
                    f"<b>{e(s.get('rating'))}</b>. " +
                    ("Critical/high issues should be remediated before the next release and re-tested. "
                     if crit_high else "No critical or high issues were found; address medium/low items in normal maintenance."))
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>VAPT Report - {e(scan['target'])}</title>
<style>
body{{font:14px/1.55 -apple-system,Segoe UI,Roboto,sans-serif;color:#1d2430;max-width:1000px;margin:40px auto;padding:0 24px}}
h1{{font-size:26px;margin-bottom:4px}} h2{{border-bottom:2px solid #e3e7ee;padding-bottom:6px;margin-top:36px}}
.muted{{color:#5f6b7a}} table{{border-collapse:collapse;width:100%;margin:12px 0}} th,td{{text-align:left;padding:7px 9px;border-bottom:1px solid #e3e7ee;vertical-align:top}}
th{{background:#f5f7fa;font-weight:600}} .sev{{color:#fff;border-radius:4px;padding:1px 7px;font-size:11px;font-weight:700;letter-spacing:.03em}}
.risk{{display:inline-block;font-size:20px;font-weight:700;padding:8px 16px;border-radius:6px;background:#f5f7fa;border:1px solid #e3e7ee}}
.bar{{display:flex;align-items:center;gap:10px;margin:5px 0}} .bar .lbl{{width:80px}} .bar .fill{{height:14px;border-radius:3px;min-width:2px}}
pre{{background:#0f1720;color:#d6e2ef;padding:12px;border-radius:6px;overflow:auto;white-space:pre-wrap;font-size:12px}}
.finding{{border:1px solid #e3e7ee;border-radius:8px;padding:4px 18px 10px;margin:18px 0;page-break-inside:avoid}}
.meta th{{width:90px}} code{{font-size:12px}} a{{color:#2b6cb0}}
</style></head><body>
<h1>Vulnerability Assessment &amp; Penetration Test Report</h1>
<div class="muted">Target: <b>{e(scan['target'])}</b> &middot; Scan {e(scan['id'])} &middot; {time.strftime('%Y-%m-%d %H:%M', time.localtime(scan['ts']))} &middot; Profile: {e(scan.get('profile'))}</div>
<h2>1. Executive summary</h2><p>{exec_summary}</p><div class="risk">Overall risk: {e(s.get('rating'))} &middot; {e(s.get('score'))}/100</div>
<div style="margin-top:16px">{bars}</div>
<h2>2. Scope &amp; methodology</h2>
<p>Testing was limited to the authorised scope. Methodology follows PTES and the OWASP Web Security Testing Guide:
host discovery, TCP service enumeration and banner analysis, version-to-CVE correlation, service misconfiguration checks
(authentication, encryption), TLS configuration review, web passive analysis (headers, cookies, CORS, methods), content discovery,
and safe active probes for injection (SQLi, XSS, command injection, path traversal) and open redirect. No denial-of-service or
destructive payloads were used. Version-based findings are potential and should be confirmed against vendor patch levels.</p>
<h2>3. Attack surface</h2><table><tr><th>Host</th><th>Port</th><th>Service</th><th>Banner</th></tr>{services or '<tr><td colspan=4 class="muted">Web-only assessment</td></tr>'}</table>
<h2>4. Findings overview</h2><table><tr><th>#</th><th>Severity</th><th>Finding</th><th>Location</th><th>CVSS</th></tr>{rows}</table>
<h2>5. Detailed findings</h2>{details or '<p>No findings.</p>'}
<h2>6. Scan log</h2><pre>{e(chr(10).join(scan.get('log', [])))}</pre>
<p class="muted">Generated by SOC Simulator VAPT module. Automated testing does not replace manual verification and business-logic testing.</p>
</body></html>"""
