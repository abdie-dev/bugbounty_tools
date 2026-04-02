#!/usr/bin/env bash
# ============================================================
# Phase 4: Parameter Extraction
# ============================================================

set -uo pipefail

TARGET="${TARGET:-}"
OUTPUT_DIR="${OUTPUT_DIR:-./bounty_output}"
THREADS="${THREADS:-20}"
RATE_LIMIT="${RATE_LIMIT:-50}"

if [ -z "$TARGET" ]; then echo "[!] TARGET not set"; exit 1; fi

LOG="$OUTPUT_DIR/logs/phase4.log"
PARAMDIR="$OUTPUT_DIR/parameters"
URLDIR="$OUTPUT_DIR/urls"
mkdir -p "$PARAMDIR" "$OUTPUT_DIR/logs"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
log_info()  { echo -e "${GREEN}[+]${NC} $1" | tee -a "$LOG"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LOG"; }

log_info "Phase 4: Parameter Extraction for $TARGET"

INPUT="$URLDIR/all_urls.txt"
PARAM_URLS="$URLDIR/param_urls.txt"

if [ ! -f "$INPUT" ] || [ ! -s "$INPUT" ]; then
    log_warn "No URLs from Phase 3. Exiting phase 4."
    exit 0
fi

# ── Extract URLs with parameters ─────────────────────────────
log_info "Extracting parameterized URLs..."
grep '\?' "$INPUT" 2>/dev/null | sort -u > "$PARAM_URLS" || true
PARAM_URL_COUNT=$(wc -l < "$PARAM_URLS" 2>/dev/null || echo 0)
log_info "$PARAM_URL_COUNT parameterized URLs found"

# ── Extract unique parameter names ───────────────────────────
log_info "Extracting unique parameter names..."
python3 - << 'PYEOF' 2>>"$LOG" || true
import sys, os
from urllib.parse import urlparse, parse_qs

outdir = os.environ.get('OUTPUT_DIR', './bounty_output')
param_urls_file = f"{outdir}/urls/param_urls.txt"
params_file = f"{outdir}/parameters/params.txt"
params_with_urls_file = f"{outdir}/parameters/params_with_urls.txt"

params = set()
params_map = {}

try:
    with open(param_urls_file, 'r', errors='ignore') as f:
        for line in f:
            url = line.strip()
            if not url:
                continue
            try:
                parsed = urlparse(url)
                qs = parse_qs(parsed.query)
                for param in qs.keys():
                    params.add(param)
                    if param not in params_map:
                        params_map[param] = []
                    params_map[param].append(url)
            except Exception:
                continue

    with open(params_file, 'w') as f:
        f.write('\n'.join(sorted(params)) + '\n')

    with open(params_with_urls_file, 'w') as f:
        for param, urls in sorted(params_map.items()):
            f.write(f"\n## {param}\n")
            for url in urls[:5]:  # limit to 5 examples per param
                f.write(f"  {url}\n")

    print(f"[+] {len(params)} unique parameters extracted")
except Exception as e:
    print(f"[!] Error: {e}")
PYEOF

PARAMS_COUNT=$(wc -l < "$PARAMDIR/params.txt" 2>/dev/null || echo 0)
log_info "$PARAMS_COUNT unique parameter names extracted"

# ── paramspider (optional) ────────────────────────────────────
if command -v paramspider &>/dev/null; then
    log_info "Running paramspider..."
    paramspider -d "$TARGET" \
        -o "$PARAMDIR/paramspider_output" \
        2>>"$LOG" || true
    # Merge paramspider results
    find "$PARAMDIR/paramspider_output" -name "*.txt" \
        -exec cat {} \; 2>/dev/null | \
        sort -u >> "$PARAM_URLS" || true
    sort -u "$PARAM_URLS" -o "$PARAM_URLS"
    log_info "paramspider complete"
else
    log_warn "paramspider not found - skipping (optional)"
fi

# ── ffuf for hidden parameters (optional) ─────────────────────
if command -v ffuf &>/dev/null; then
    log_info "Running ffuf parameter fuzzing on top endpoints..."
    # Use a small wordlist to avoid long scans
    WORDLIST_URL="https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/burp-parameter-names.txt"
    WORDLIST="/tmp/params_wordlist.txt"

    if [ ! -f "$WORDLIST" ]; then
        curl -fsSL --max-time 30 "$WORDLIST_URL" -o "$WORDLIST" 2>>"$LOG" || \
            echo -e "id\nuser\npage\nquery\nsearch\ntoken\nkey\ntype\naction\nredirect\nurl\ncallback\nnext\nreturn\nfile\npath" > "$WORDLIST"
    fi

    # Pick top 5 endpoints to fuzz
    head -5 "$URLDIR/endpoint_urls.txt" 2>/dev/null | while IFS= read -r url || [[ -n "$url" ]]; do
        [ -z "$url" ] && continue
        BASE_URL="${url%%\?*}"
        SAFE_NAME=$(echo "$BASE_URL" | tr '/:.' '_' | tr -cd '[:alnum:]_')
        ffuf \
            -u "${BASE_URL}?FUZZ=test123" \
            -w "$WORDLIST" \
            -mc 200,301,302,403 \
            -t 20 \
            -timeout 10 \
            -o "$PARAMDIR/ffuf_${SAFE_NAME}.json" \
            -of json \
            -s \
            2>>"$LOG" || true
    done
    log_info "ffuf parameter discovery complete"
else
    log_warn "ffuf not found - skipping (optional)"
fi

# ── Create injectable URLs (for Phase 6) ─────────────────────
log_info "Preparing injection-ready URLs..."
python3 - << 'PYEOF' 2>>"$LOG" || true
import os
from urllib.parse import urlparse, parse_qs, urlencode

outdir = os.environ.get('OUTPUT_DIR', './bounty_output')
param_urls_file = f"{outdir}/urls/param_urls.txt"
inject_file = f"{outdir}/parameters/injectable_urls.txt"

inject_urls = []

try:
    with open(param_urls_file, 'r', errors='ignore') as f:
        for line in f:
            url = line.strip()
            if not url:
                continue
            try:
                parsed = urlparse(url)
                qs = parse_qs(parsed.query)
                for param in qs.keys():
                    # Create URL with FUZZ marker for each param
                    new_qs = dict(qs)
                    new_qs[param] = ['FUZZ']
                    new_query = urlencode({k: v[0] for k, v in new_qs.items()})
                    fuzz_url = parsed._replace(query=new_query).geturl()
                    inject_urls.append(fuzz_url)
            except Exception:
                continue

    inject_urls = sorted(set(inject_urls))
    with open(inject_file, 'w') as f:
        f.write('\n'.join(inject_urls) + '\n')
    print(f"[+] {len(inject_urls)} injectable URLs created")
except Exception as e:
    print(f"[!] Error creating injectable URLs: {e}")
PYEOF

INJECT_COUNT=$(wc -l < "$PARAMDIR/injectable_urls.txt" 2>/dev/null || echo 0)
log_info "Phase 4 complete: $PARAMS_COUNT params, $INJECT_COUNT injectable URLs"
echo "PARAM_COUNT=$PARAMS_COUNT" >> "$OUTPUT_DIR/logs/status.txt"
