#!/usr/bin/env bash
# ============================================================
# Phase 6: Vulnerability Scanning
# ============================================================

set -uo pipefail

TARGET="${TARGET:-}"
OUTPUT_DIR="${OUTPUT_DIR:-./bounty_output}"
THREADS="${THREADS:-10}"
RATE_LIMIT="${RATE_LIMIT:-50}"

if [ -z "$TARGET" ]; then echo "[!] TARGET not set"; exit 1; fi

LOG="$OUTPUT_DIR/logs/phase6.log"
VULNDIR="$OUTPUT_DIR/vulnerabilities"
URLDIR="$OUTPUT_DIR/urls"
PARAMDIR="$OUTPUT_DIR/parameters"
SUBDIR="$OUTPUT_DIR/subdomains"
mkdir -p \
    "$VULNDIR/xss" \
    "$VULNDIR/sqli" \
    "$VULNDIR/cve" \
    "$VULNDIR/open_redirect" \
    "$VULNDIR/misconfig" \
    "$OUTPUT_DIR/logs"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
log_info()  { echo -e "${GREEN}[+]${NC} $1" | tee -a "$LOG"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LOG"; }
log_error() { echo -e "${RED}[-]${NC} $1" | tee -a "$LOG"; }

log_info "Phase 6: Vulnerability Scanning for $TARGET"

ALIVE_FILE="$SUBDIR/alive.txt"
PARAM_URLS="$URLDIR/param_urls.txt"
INJECT_URLS="$PARAMDIR/injectable_urls.txt"

# Safety check - make sure we only scan our target
validate_scope() {
    local url="$1"
    if echo "$url" | grep -qF "$TARGET"; then
        return 0
    fi
    return 1
}

# ── 1. Nuclei - CVE & Misconfiguration Scanning ──────────────
if command -v nuclei &>/dev/null; then
    log_info "Running nuclei (CVE + misconfig)..."

    if [ -f "$ALIVE_FILE" ] && [ -s "$ALIVE_FILE" ]; then
        # Update templates silently
        nuclei -update-templates -silent 2>>"$LOG" || true

        # Scan for CVEs
        nuclei \
            -l "$ALIVE_FILE" \
            -tags cve \
            -severity medium,high,critical \
            -rate-limit 150 \
            -timeout 30 \
            -bulk-size 25 \
            -c "$THREADS" \
            -silent \
            -o "$VULNDIR/cve/nuclei_cve.txt" \
            -json-export "$VULNDIR/cve/nuclei_cve.json" \
            2>>"$LOG" || true

        CVE_COUNT=$(wc -l < "$VULNDIR/cve/nuclei_cve.txt" 2>/dev/null || echo 0)
        log_info "nuclei CVE: $CVE_COUNT findings"

        # Scan for misconfigurations
        nuclei \
            -l "$ALIVE_FILE" \
            -tags misconfig,exposure,default-login,takeover \
            -severity low,medium,high,critical \
            -rate-limit 150 \
            -timeout 30 \
            -bulk-size 25 \
            -c "$THREADS" \
            -silent \
            -o "$VULNDIR/misconfig/nuclei_misconfig.txt" \
            -json-export "$VULNDIR/misconfig/nuclei_misconfig.json" \
            2>>"$LOG" || true

        MISCONFIG_COUNT=$(wc -l < "$VULNDIR/misconfig/nuclei_misconfig.txt" 2>/dev/null || echo 0)
        log_info "nuclei misconfig: $MISCONFIG_COUNT findings"

        # Exposed paths / sensitive files
        nuclei \
            -l "$ALIVE_FILE" \
            -tags tech,panel,files,config \
            -severity info,low,medium,high,critical \
            -rate-limit 100 \
            -timeout 30 \
            -bulk-size 25 \
            -c "$THREADS" \
            -silent \
            -o "$VULNDIR/misconfig/nuclei_exposure.txt" \
            2>>"$LOG" || true

        log_info "nuclei exposure scan complete"
    else
        log_warn "No alive hosts for nuclei scan"
    fi
else
    log_warn "nuclei not found - skipping CVE scan"
fi

# ── 2. Dalfox - XSS Scanning ─────────────────────────────────
if command -v dalfox &>/dev/null; then
    log_info "Running dalfox (XSS scanning)..."

    if [ -f "$PARAM_URLS" ] && [ -s "$PARAM_URLS" ]; then
        # Limit to 500 URLs for safety
        head -500 "$PARAM_URLS" > /tmp/dalfox_input.txt

        dalfox \
            file /tmp/dalfox_input.txt \
            --skip-bav \
            --no-spinner \
            --silence \
            --timeout "$((RATE_LIMIT * 10))" \
            --worker "$THREADS" \
            --output "$VULNDIR/xss/dalfox_results.txt" \
            2>>"$LOG" || true

        rm -f /tmp/dalfox_input.txt
        XSS_COUNT=$(wc -l < "$VULNDIR/xss/dalfox_results.txt" 2>/dev/null || echo 0)
        log_info "dalfox XSS: $XSS_COUNT potential findings"
    else
        log_warn "No parameterized URLs for XSS scanning"
    fi
else
    log_warn "dalfox not found - skipping XSS scan"
fi

# ── 3. SQLmap - SQL Injection ─────────────────────────────────
if command -v sqlmap &>/dev/null; then
    log_info "Running sqlmap (SQLi scanning)..."

    if [ -f "$PARAM_URLS" ] && [ -s "$PARAM_URLS" ]; then
        SQLMAP_OUT="$VULNDIR/sqli"

        # Use a limited set of URLs
        head -50 "$PARAM_URLS" | while IFS= read -r url || [[ -n "$url" ]]; do
            [ -z "$url" ] && continue
            validate_scope "$url" || continue

            SAFE_NAME=$(echo "$url" | md5sum | cut -d' ' -f1)
            sqlmap \
                -u "$url" \
                --level=1 \
                --risk=1 \
                --batch \
                --random-agent \
                --timeout=30 \
                --output-dir="$SQLMAP_OUT/$SAFE_NAME" \
                --forms \
                --crawl=2 \
                --skip-waf \
                -q \
                2>>"$LOG" || true

            sleep "0.$(printf '%03d' "${RATE_LIMIT:-50}")"
        done

        log_info "sqlmap scanning complete → $SQLMAP_OUT"
    else
        log_warn "No parameterized URLs for SQLi scanning"
    fi
else
    log_warn "sqlmap not found - installing via pip..."
    python3 -m pip install sqlmap --quiet 2>>"$LOG" || \
    python3 -m pip install sqlmap --break-system-packages --quiet 2>>"$LOG" || \
        log_error "Could not install sqlmap"
fi

# ── 4. Open Redirect Detection ────────────────────────────────
log_info "Scanning for open redirects..."
python3 - << 'PYEOF' 2>>"$LOG"
import os
import re
import urllib.request
import urllib.error
from urllib.parse import urlparse, parse_qs, urlencode

outdir = os.environ.get('OUTPUT_DIR', './bounty_output')
param_urls_file = f"{outdir}/urls/param_urls.txt"
out_file = f"{outdir}/vulnerabilities/open_redirect/potential_redirects.txt"

# Redirect-related parameter names
REDIRECT_PARAMS = [
    'redirect', 'redirect_uri', 'redirect_url', 'next', 'url',
    'return', 'return_url', 'returnTo', 'goto', 'dest', 'destination',
    'forward', 'continue', 'success', 'failure', 'callback', 'link',
    'target', 'rurl', 'redir', 'location', 'back', 'ref'
]

REDIRECT_PAYLOADS = [
    'https://evil.com',
    '//evil.com',
    '/\\evil.com',
    'https://evil.com%2F@legitimate.com',
]

findings = []

try:
    with open(param_urls_file, 'r', errors='ignore') as f:
        urls = [line.strip() for line in f if line.strip()]

    candidate_count = 0
    for url in urls[:1000]:  # Limit scope
        try:
            parsed = urlparse(url)
            qs = parse_qs(parsed.query)
            for param, values in qs.items():
                if param.lower() in REDIRECT_PARAMS:
                    # Flag as candidate without making requests
                    findings.append(f"[CANDIDATE] {url}")
                    candidate_count += 1
                    break
        except Exception:
            continue

    os.makedirs(os.path.dirname(out_file), exist_ok=True)
    with open(out_file, 'w') as f:
        f.write("# Open Redirect Candidates\n")
        f.write("# Verify manually with redirect payloads\n")
        f.write("# Test with: https://evil.com, //evil.com, etc.\n\n")
        f.write('\n'.join(findings) + '\n')

    print(f"[+] {candidate_count} open redirect candidates flagged")
except Exception as e:
    print(f"[!] Open redirect scan error: {e}")
PYEOF

OR_COUNT=$(wc -l < "$VULNDIR/open_redirect/potential_redirects.txt" 2>/dev/null || echo 0)
log_info "Open redirect candidates: $OR_COUNT"

# ── Summary ───────────────────────────────────────────────────
CVE_TOTAL=$(wc -l < "$VULNDIR/cve/nuclei_cve.txt" 2>/dev/null || echo 0)
XSS_TOTAL=$(wc -l < "$VULNDIR/xss/dalfox_results.txt" 2>/dev/null || echo 0)
SQLI_TOTAL=$(find "$VULNDIR/sqli" -name "*.txt" 2>/dev/null | wc -l || echo 0)
MISCONFIG_TOTAL=$(wc -l < "$VULNDIR/misconfig/nuclei_misconfig.txt" 2>/dev/null || echo 0)

log_info "=== Vulnerability Scan Summary ==="
log_info "CVE findings:         $CVE_TOTAL"
log_info "XSS findings:         $XSS_TOTAL"
log_info "SQLi scan dirs:       $SQLI_TOTAL"
log_info "Misconfig findings:   $MISCONFIG_TOTAL"
log_info "Open redirect cands:  $OR_COUNT"

{
    echo "VULN_CVE=$CVE_TOTAL"
    echo "VULN_XSS=$XSS_TOTAL"
    echo "VULN_SQLI=$SQLI_TOTAL"
    echo "VULN_MISCONFIG=$MISCONFIG_TOTAL"
    echo "VULN_REDIRECT=$OR_COUNT"
} >> "$OUTPUT_DIR/logs/status.txt"

log_info "Phase 6 complete"
