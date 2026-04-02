#!/usr/bin/env python3
"""
Bug Bounty Pipeline v4.0 - Report Generator
Generates: Markdown, JSON, HTML Dashboard
"""

import os
import sys
import json
import argparse
import datetime
from pathlib import Path

# ── Argument Parsing ──────────────────────────────────────────
parser = argparse.ArgumentParser(description="Bug Bounty Report Generator")
parser.add_argument("--target", required=True, help="Target domain")
parser.add_argument("--output", required=True, help="Output directory")
args = parser.parse_args()

TARGET = args.target
OUTDIR = Path(args.output)
REPORTS = OUTDIR / "reports"
REPORTS.mkdir(parents=True, exist_ok=True)

NOW = datetime.datetime.now()
DATE_STR = NOW.strftime("%Y-%m-%d %H:%M:%S")
SAFE_DATE = NOW.strftime("%Y%m%d_%H%M%S")

print(f"[+] Generating reports for {TARGET}")

# ── Data Collection ───────────────────────────────────────────
def read_file_lines(path: Path) -> list:
    """Read file lines, return empty list if not exists."""
    try:
        if path.exists() and path.stat().st_size > 0:
            return [l.strip() for l in path.read_text(errors='ignore').splitlines() if l.strip()]
    except Exception:
        pass
    return []

def count_file_lines(path: Path) -> int:
    return len(read_file_lines(path))

def read_json_file(path: Path) -> list:
    results = []
    try:
        if path.exists():
            with open(path, 'r', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            results.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
    except Exception:
        pass
    return results

# ── Gather Stats ──────────────────────────────────────────────
subdomains_file   = OUTDIR / "subdomains" / "subdomains.txt"
alive_file        = OUTDIR / "subdomains" / "alive.txt"
urls_file         = OUTDIR / "urls" / "all_urls.txt"
param_urls_file   = OUTDIR / "urls" / "param_urls.txt"
params_file       = OUTDIR / "parameters" / "params.txt"
js_file           = OUTDIR / "urls" / "js_urls.txt"
endpoints_file    = OUTDIR / "js" / "endpoints" / "all_endpoints.txt"
secrets_file      = OUTDIR / "js" / "secrets" / "potential_secrets.txt"
nuclei_cve_file   = OUTDIR / "vulnerabilities" / "cve" / "nuclei_cve.txt"
nuclei_cve_json   = OUTDIR / "vulnerabilities" / "cve" / "nuclei_cve.json"
misconfig_file    = OUTDIR / "vulnerabilities" / "misconfig" / "nuclei_misconfig.txt"
xss_file          = OUTDIR / "vulnerabilities" / "xss" / "dalfox_results.txt"
redirect_file     = OUTDIR / "vulnerabilities" / "open_redirect" / "potential_redirects.txt"
tech_file         = OUTDIR / "subdomains" / "technologies.txt"

stats = {
    "target": TARGET,
    "scan_date": DATE_STR,
    "subdomains_total": count_file_lines(subdomains_file),
    "alive_hosts": count_file_lines(alive_file),
    "total_urls": count_file_lines(urls_file),
    "param_urls": count_file_lines(param_urls_file),
    "unique_params": count_file_lines(params_file),
    "js_files": count_file_lines(js_file),
    "js_endpoints": count_file_lines(endpoints_file),
    "vulnerabilities": {
        "cve": count_file_lines(nuclei_cve_file),
        "misconfig": count_file_lines(misconfig_file),
        "xss": count_file_lines(xss_file),
        "sqli": len(list((OUTDIR / "vulnerabilities" / "sqli").glob("*/"))),
        "open_redirect": len([l for l in read_file_lines(redirect_file) if l.startswith("[CANDIDATE]")]),
    }
}

total_vulns = sum(stats["vulnerabilities"].values())
stats["total_vulnerabilities"] = total_vulns

# Nuclei CVE details
nuclei_findings = read_json_file(nuclei_cve_json)

# Technologies
tech_lines = read_file_lines(tech_file)

# XSS findings
xss_findings = read_file_lines(xss_file)

# Secrets
secrets_content = secrets_file.read_text(errors='ignore') if secrets_file.exists() else ""
has_secrets = "[" in secrets_content and len(secrets_content) > 100

print(f"[+] Stats collected: {stats['subdomains_total']} subdomains, {stats['total_vulnerabilities']} potential vulns")

# ─────────────────────────────────────────────────────────────
# 1. JSON Report
# ─────────────────────────────────────────────────────────────
json_report = {
    "meta": {
        "tool": "Bug Bounty Pipeline v4.0",
        "target": TARGET,
        "scan_date": DATE_STR,
        "report_file": f"report_{SAFE_DATE}.json"
    },
    "statistics": stats,
    "findings": {
        "nuclei": nuclei_findings[:50],  # limit size
        "xss": xss_findings[:50],
        "technologies": tech_lines[:100],
    }
}

json_path = REPORTS / f"findings_{SAFE_DATE}.json"
with open(json_path, 'w') as f:
    json.dump(json_report, f, indent=2, default=str)
print(f"[+] JSON report: {json_path}")

# ─────────────────────────────────────────────────────────────
# 2. Markdown Report
# ─────────────────────────────────────────────────────────────
def severity_emoji(sev: str) -> str:
    mapping = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "🔵"}
    return mapping.get(sev.lower(), "⚪")

md_lines = [
    f"# Bug Bounty Report: {TARGET}",
    f"",
    f"**Generated:** {DATE_STR}  ",
    f"**Pipeline:** Bug Bounty Automation v4.0  ",
    f"",
    f"---",
    f"",
    f"## 📊 Executive Summary",
    f"",
    f"| Metric | Count |",
    f"|--------|-------|",
    f"| Subdomains Discovered | {stats['subdomains_total']} |",
    f"| Alive Hosts | {stats['alive_hosts']} |",
    f"| URLs Collected | {stats['total_urls']} |",
    f"| Parameterized URLs | {stats['param_urls']} |",
    f"| JS Files | {stats['js_files']} |",
    f"| **Total Potential Vulnerabilities** | **{total_vulns}** |",
    f"",
    f"---",
    f"",
    f"## 🎯 Vulnerability Summary",
    f"",
    f"| Type | Count | Severity |",
    f"|------|-------|----------|",
    f"| CVEs (nuclei) | {stats['vulnerabilities']['cve']} | HIGH/CRITICAL |",
    f"| Misconfigurations | {stats['vulnerabilities']['misconfig']} | MEDIUM/HIGH |",
    f"| XSS (dalfox) | {stats['vulnerabilities']['xss']} | MEDIUM/HIGH |",
    f"| SQLi candidates | {stats['vulnerabilities']['sqli']} | HIGH/CRITICAL |",
    f"| Open Redirect candidates | {stats['vulnerabilities']['open_redirect']} | LOW/MEDIUM |",
    f"",
    f"---",
    f"",
    f"## 🌐 Subdomain Discovery",
    f"",
    f"- **Total subdomains:** {stats['subdomains_total']}",
    f"- **Alive hosts:** {stats['alive_hosts']}",
    f"- **Files:** `subdomains/subdomains.txt`, `subdomains/alive.txt`",
    f"",
]

# Technologies
if tech_lines:
    md_lines += [
        f"## 🔧 Technologies Detected",
        f"",
        f"```",
    ]
    for line in tech_lines[:20]:
        md_lines.append(line)
    md_lines += ["```", ""]

# Nuclei findings
md_lines += [
    f"## 🔍 CVE & Security Findings (Nuclei)",
    f"",
]
if nuclei_findings:
    for finding in nuclei_findings[:20]:
        name = finding.get("template-id", finding.get("info", {}).get("name", "Unknown"))
        severity = finding.get("info", {}).get("severity", "unknown")
        host = finding.get("host", finding.get("url", "unknown"))
        matched = finding.get("matched-at", "")
        emoji = severity_emoji(severity)
        md_lines.append(f"- {emoji} **[{severity.upper()}]** `{name}` → {host}")
        if matched:
            md_lines.append(f"  - Matched: `{matched}`")
    if len(nuclei_findings) > 20:
        md_lines.append(f"  - *...and {len(nuclei_findings) - 20} more. See findings JSON.*")
elif count_file_lines(nuclei_cve_file) > 0:
    md_lines += [
        f"*See `vulnerabilities/cve/nuclei_cve.txt` for {stats['vulnerabilities']['cve']} findings*",
    ]
else:
    md_lines.append("*No CVEs found or nuclei not available.*")

md_lines.append("")

# XSS
md_lines += [f"## 💉 XSS Findings (Dalfox)", f""]
if xss_findings:
    for finding in xss_findings[:10]:
        md_lines.append(f"- `{finding[:200]}`")
    if len(xss_findings) > 10:
        md_lines.append(f"  - *...and {len(xss_findings) - 10} more findings*")
else:
    md_lines.append("*No XSS found or dalfox not available.*")
md_lines.append("")

# Secrets
if has_secrets:
    md_lines += [
        f"## ⚠️ JavaScript Secrets (VERIFY MANUALLY)",
        f"",
        f"> **WARNING:** Review these carefully. Many may be false positives.",
        f"",
        f"*See `js/secrets/potential_secrets.txt`*",
        f"",
    ]

# Recommendations
md_lines += [
    f"---",
    f"",
    f"## 📋 Recommendations",
    f"",
    f"1. **Verify all findings manually** before reporting",
    f"2. **CVEs**: Check if target version is actually vulnerable",
    f"3. **XSS**: Confirm execution in browser; check for CSP bypass",
    f"4. **SQLi**: Manually confirm injection points before automated exploitation",
    f"5. **Open Redirects**: Test redirect payloads manually",
    f"6. **Secrets**: Validate if credentials/keys are active",
    f"7. **Scope**: Ensure all findings are within authorized scope",
    f"",
    f"---",
    f"",
    f"## 📁 Output Structure",
    f"",
    f"```",
    f"bounty_{TARGET}/",
    f"├── subdomains/      # Subdomain lists",
    f"├── urls/            # URL collections",
    f"├── parameters/      # Extracted parameters",
    f"├── js/              # JS files + analysis",
    f"├── vulnerabilities/ # Scan results",
    f"│   ├── cve/",
    f"│   ├── xss/",
    f"│   ├── sqli/",
    f"│   ├── open_redirect/",
    f"│   └── misconfig/",
    f"├── reports/         # ← You are here",
    f"├── screenshots/     # gowitness screenshots",
    f"└── logs/            # Phase logs",
    f"```",
    f"",
    f"---",
    f"*Generated by Bug Bounty Pipeline v4.0*",
]

md_path = REPORTS / f"SUMMARY_{SAFE_DATE}.md"
with open(md_path, 'w') as f:
    f.write('\n'.join(md_lines))
print(f"[+] Markdown report: {md_path}")

# ─────────────────────────────────────────────────────────────
# 3. HTML Dashboard
# ─────────────────────────────────────────────────────────────
vuln = stats["vulnerabilities"]
total_v = total_vulns

html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Bug Bounty Report - {TARGET}</title>
<style>
  :root {{
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #c9d1d9; --muted: #8b949e;
    --green: #3fb950; --red: #f85149; --yellow: #d29922;
    --blue: #58a6ff; --orange: #ff7b00; --purple: #bc8cff;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; padding: 20px; }}
  .header {{ text-align: center; padding: 40px 20px; border-bottom: 1px solid var(--border); margin-bottom: 30px; }}
  .header h1 {{ font-size: 2.2em; color: var(--blue); }}
  .header p {{ color: var(--muted); margin-top: 8px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 30px; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 20px; text-align: center; }}
  .card .number {{ font-size: 2.5em; font-weight: bold; }}
  .card .label {{ color: var(--muted); margin-top: 6px; font-size: 0.9em; }}
  .card.green {{ border-color: var(--green); }} .card.green .number {{ color: var(--green); }}
  .card.red {{ border-color: var(--red); }} .card.red .number {{ color: var(--red); }}
  .card.yellow {{ border-color: var(--yellow); }} .card.yellow .number {{ color: var(--yellow); }}
  .card.blue {{ border-color: var(--blue); }} .card.blue .number {{ color: var(--blue); }}
  .card.orange {{ border-color: var(--orange); }} .card.orange .number {{ color: var(--orange); }}
  .section {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 20px; overflow: hidden; }}
  .section-header {{ padding: 15px 20px; border-bottom: 1px solid var(--border); font-weight: 600; font-size: 1.1em; }}
  .section-body {{ padding: 20px; }}
  .progress-bar {{ background: var(--border); border-radius: 4px; height: 8px; margin-top: 8px; }}
  .progress-fill {{ height: 100%; border-radius: 4px; transition: width 1s; }}
  .vuln-row {{ display: flex; justify-content: space-between; align-items: center; padding: 10px 0; border-bottom: 1px solid var(--border); }}
  .vuln-row:last-child {{ border-bottom: none; }}
  .badge {{ padding: 3px 8px; border-radius: 4px; font-size: 0.75em; font-weight: 600; }}
  .badge.critical {{ background: #2d1a1a; color: var(--red); }}
  .badge.high {{ background: #2d2010; color: var(--orange); }}
  .badge.medium {{ background: #2d2a10; color: var(--yellow); }}
  .badge.low {{ background: #10201a; color: var(--green); }}
  .footer {{ text-align: center; color: var(--muted); padding: 20px; margin-top: 20px; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ text-align: left; padding: 10px; border-bottom: 1px solid var(--border); font-size: 0.9em; }}
  th {{ color: var(--muted); font-weight: 500; }}
  code {{ background: #1f2937; padding: 2px 6px; border-radius: 3px; font-size: 0.85em; color: #79c0ff; }}
</style>
</head>
<body>
<div class="header">
  <h1>🎯 Bug Bounty Report</h1>
  <h2 style="color: var(--text); margin-top:10px;">{TARGET}</h2>
  <p>Generated: {DATE_STR} | Bug Bounty Pipeline v4.0</p>
</div>

<div class="grid">
  <div class="card blue"><div class="number">{stats['subdomains_total']}</div><div class="label">Subdomains</div></div>
  <div class="card green"><div class="number">{stats['alive_hosts']}</div><div class="label">Alive Hosts</div></div>
  <div class="card blue"><div class="number">{stats['total_urls']:,}</div><div class="label">URLs Found</div></div>
  <div class="card yellow"><div class="number">{stats['param_urls']}</div><div class="label">Param URLs</div></div>
  <div class="card orange"><div class="number">{stats['js_files']}</div><div class="label">JS Files</div></div>
  <div class="card red"><div class="number">{total_v}</div><div class="label">Potential Vulns</div></div>
</div>

<div class="section">
  <div class="section-header">🔍 Vulnerability Breakdown</div>
  <div class="section-body">
    <div class="vuln-row">
      <span>CVEs (Nuclei)</span>
      <div style="display:flex;align-items:center;gap:10px;">
        <span class="badge critical">{vuln['cve']} findings</span>
      </div>
    </div>
    <div class="vuln-row">
      <span>Misconfigurations</span>
      <span class="badge high">{vuln['misconfig']} findings</span>
    </div>
    <div class="vuln-row">
      <span>XSS (Dalfox)</span>
      <span class="badge high">{vuln['xss']} findings</span>
    </div>
    <div class="vuln-row">
      <span>SQL Injection (SQLmap)</span>
      <span class="badge critical">{vuln['sqli']} scan dirs</span>
    </div>
    <div class="vuln-row">
      <span>Open Redirect Candidates</span>
      <span class="badge medium">{vuln['open_redirect']} candidates</span>
    </div>
  </div>
</div>

<div class="section">
  <div class="section-header">📈 Recon Statistics</div>
  <div class="section-body">
    <table>
      <tr><th>Phase</th><th>Result</th><th>Files</th></tr>
      <tr><td>Phase 1: Subdomains</td><td>{stats['subdomains_total']} found</td><td><code>subdomains/subdomains.txt</code></td></tr>
      <tr><td>Phase 2: Alive Hosts</td><td>{stats['alive_hosts']} alive</td><td><code>subdomains/alive.txt</code></td></tr>
      <tr><td>Phase 3: URL Discovery</td><td>{stats['total_urls']:,} URLs</td><td><code>urls/all_urls.txt</code></td></tr>
      <tr><td>Phase 4: Parameters</td><td>{stats['unique_params']} params</td><td><code>parameters/params.txt</code></td></tr>
      <tr><td>Phase 5: JS Analysis</td><td>{stats['js_endpoints']} endpoints</td><td><code>js/endpoints/all_endpoints.txt</code></td></tr>
      <tr><td>Phase 6: Vuln Scan</td><td>{total_v} potential findings</td><td><code>vulnerabilities/</code></td></tr>
    </table>
  </div>
</div>

<div class="section">
  <div class="section-header">📁 Output Files</div>
  <div class="section-body">
    <table>
      <tr><th>File</th><th>Description</th></tr>
      <tr><td><code>subdomains/subdomains.txt</code></td><td>All discovered subdomains</td></tr>
      <tr><td><code>subdomains/alive.txt</code></td><td>Live hosts with HTTP response</td></tr>
      <tr><td><code>urls/all_urls.txt</code></td><td>All URLs collected</td></tr>
      <tr><td><code>vulnerabilities/cve/nuclei_cve.txt</code></td><td>Nuclei CVE results</td></tr>
      <tr><td><code>vulnerabilities/xss/dalfox_results.txt</code></td><td>XSS findings</td></tr>
      <tr><td><code>js/secrets/potential_secrets.txt</code></td><td>Possible exposed secrets</td></tr>
      <tr><td><code>screenshots/</code></td><td>Website screenshots</td></tr>
      <tr><td><code>reports/SUMMARY_*.md</code></td><td>This report (Markdown)</td></tr>
    </table>
  </div>
</div>

<div class="footer">
  <p>⚠️ For authorized security testing only. Always verify findings before reporting.</p>
  <p style="margin-top:8px;">Bug Bounty Pipeline v4.0 | {DATE_STR}</p>
</div>
</body>
</html>"""

html_path = REPORTS / f"dashboard_{SAFE_DATE}.html"
with open(html_path, 'w') as f:
    f.write(html_content)
print(f"[+] HTML dashboard: {html_path}")

# ── Create index.html (always latest) ────────────────────────
index_path = REPORTS / "index.html"
with open(index_path, 'w') as f:
    f.write(html_content)

# ── Symlink latest report ─────────────────────────────────────
latest_md = REPORTS / "LATEST_REPORT.md"
try:
    if latest_md.exists(): latest_md.unlink()
    latest_md.symlink_to(md_path.name)
except Exception:
    import shutil
    shutil.copy(md_path, latest_md)

print(f"\n[✓] Reports saved to: {REPORTS}")
print(f"    - JSON:     {json_path.name}")
print(f"    - Markdown: {md_path.name}")
print(f"    - HTML:     {html_path.name}")
print(f"    - Index:    {index_path}")
