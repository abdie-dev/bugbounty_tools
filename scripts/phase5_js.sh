#!/usr/bin/env bash
# ============================================================
# Phase 5: JavaScript Analysis
# ============================================================

set -uo pipefail

TARGET="${TARGET:-}"
OUTPUT_DIR="${OUTPUT_DIR:-./bounty_output}"
THREADS="${THREADS:-10}"
RATE_LIMIT="${RATE_LIMIT:-50}"

if [ -z "$TARGET" ]; then echo "[!] TARGET not set"; exit 1; fi

LOG="$OUTPUT_DIR/logs/phase5.log"
JSDIR="$OUTPUT_DIR/js"
URLDIR="$OUTPUT_DIR/urls"
mkdir -p "$JSDIR/downloaded" "$JSDIR/endpoints" "$JSDIR/secrets" "$OUTPUT_DIR/logs"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
log_info()  { echo -e "${GREEN}[+]${NC} $1" | tee -a "$LOG"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LOG"; }

log_info "Phase 5: JavaScript Analysis for $TARGET"

JS_URLS="$URLDIR/js_urls.txt"

if [ ! -f "$JS_URLS" ] || [ ! -s "$JS_URLS" ]; then
    log_warn "No JS files found from Phase 3. Extracting from all_urls.txt..."
    grep -iE '\.js(\?|$)' "$URLDIR/all_urls.txt" 2>/dev/null | sort -u > "$JS_URLS" || true
fi

JS_COUNT=$(wc -l < "$JS_URLS" 2>/dev/null || echo 0)
log_info "$JS_COUNT JS files to analyze"

if [ "$JS_COUNT" -eq 0 ]; then
    log_warn "No JS files to analyze. Skipping phase 5."
    exit 0
fi

# ── Download JS files ─────────────────────────────────────────
log_info "Downloading JS files..."
DOWNLOAD_COUNT=0
MAX_DOWNLOAD=200  # Safety cap

while IFS= read -r url || [[ -n "$url" ]]; do
    [ -z "$url" ] && continue
    [ "$DOWNLOAD_COUNT" -ge "$MAX_DOWNLOAD" ] && break

    # Create safe filename
    SAFE_NAME=$(echo "$url" | md5sum | cut -d' ' -f1).js
    OUTFILE="$JSDIR/downloaded/$SAFE_NAME"

    if [ ! -f "$OUTFILE" ]; then
        curl -fsSL \
            --max-time 15 \
            --connect-timeout 5 \
            -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36" \
            -H "Accept: */*" \
            -o "$OUTFILE" \
            "$url" \
            2>>"$LOG" || true

        if [ -s "$OUTFILE" ]; then
            echo "$url" >> "$JSDIR/downloaded_list.txt"
            DOWNLOAD_COUNT=$((DOWNLOAD_COUNT + 1))
        else
            rm -f "$OUTFILE"
        fi
    fi

    sleep "0.$(printf '%03d' "${RATE_LIMIT:-50}")"
done < "$JS_URLS"

log_info "Downloaded $DOWNLOAD_COUNT JS files"

# ── Extract endpoints from JS ─────────────────────────────────
log_info "Extracting endpoints from JS files..."
python3 - << 'PYEOF' 2>>"$LOG"
import os
import re
import json

outdir = os.environ.get('OUTPUT_DIR', './bounty_output')
jsdir = f"{outdir}/js/downloaded"
endpoint_file = f"{outdir}/js/endpoints/all_endpoints.txt"
secret_file = f"{outdir}/js/secrets/potential_secrets.txt"

# Patterns for endpoint extraction
ENDPOINT_PATTERNS = [
    r'(?:"|\'|`)((?:/[a-zA-Z0-9_\-./{}:?=&%]+)+)(?:"|\'|`)',
    r'(?:url|URL|path|PATH|endpoint|api)\s*[:=]\s*["\']([^"\']+)["\']',
    r'(?:fetch|axios\.get|axios\.post|ajax|http\.get|http\.post)\(["\']([^"\']+)["\']',
    r'(?:href|action|src)\s*=\s*["\']([^"\']+)["\']',
]

# Patterns for secrets
SECRET_PATTERNS = {
    'AWS Key': r'AKIA[0-9A-Z]{16}',
    'AWS Secret': r'["\']?aws[_-]?secret["\']?\s*[:=]\s*["\']([A-Za-z0-9/+]{40})["\']',
    'Generic API Key': r'(?:api[_-]?key|apikey|api_token|auth[_-]?token)\s*[:=]\s*["\']([A-Za-z0-9\-_]{20,})["\']',
    'JWT': r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+',
    'Google API': r'AIza[0-9A-Za-z\-_]{35}',
    'Stripe Key': r'(?:sk|pk)_(?:test|live)_[0-9a-zA-Z]{24}',
    'Slack Token': r'xox[baprs]-[0-9a-zA-Z\-]+',
    'Github Token': r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}',
    'Password in Code': r'(?:password|passwd|pwd)\s*[:=]\s*["\']([^"\']{8,})["\']',
    'Private Key': r'-----BEGIN (?:RSA|EC|DSA|OPENSSH) PRIVATE KEY-----',
    'Bearer Token': r'[Bb]earer\s+[A-Za-z0-9\-._~+/]+=*',
}

endpoints = set()
secrets = []
processed = 0
errors = 0

if not os.path.exists(jsdir):
    print("[!] JS download directory not found")
    exit(0)

for fname in os.listdir(jsdir):
    fpath = os.path.join(jsdir, fname)
    if not os.path.isfile(fpath):
        continue
    try:
        with open(fpath, 'r', errors='ignore') as f:
            content = f.read()

        # Extract endpoints
        for pattern in ENDPOINT_PATTERNS:
            matches = re.findall(pattern, content)
            for m in matches:
                if len(m) > 3 and not m.startswith('//') and '.' not in m.split('/')[-1].split('?')[0]:
                    endpoints.add(m)
                elif m.startswith('/api/') or m.startswith('/v1/') or m.startswith('/v2/'):
                    endpoints.add(m)

        # Search for secrets
        for secret_type, pattern in SECRET_PATTERNS.items():
            matches = re.findall(pattern, content)
            for match in matches:
                val = match if isinstance(match, str) else match[0] if match else ""
                if val and len(val) > 5:
                    secrets.append({
                        "type": secret_type,
                        "value": val[:100] + ("..." if len(val) > 100 else ""),
                        "file": fname
                    })

        processed += 1
    except Exception as e:
        errors += 1

# Save endpoints
os.makedirs(os.path.dirname(endpoint_file), exist_ok=True)
with open(endpoint_file, 'w') as f:
    f.write('\n'.join(sorted(endpoints)) + '\n')

# Save secrets
os.makedirs(os.path.dirname(secret_file), exist_ok=True)
with open(secret_file, 'w') as f:
    if secrets:
        f.write("# Potential Secrets Found in JavaScript Files\n")
        f.write("# VERIFY MANUALLY - May contain false positives\n\n")
        for s in secrets:
            f.write(f"[{s['type']}] in {s['file']}:\n  {s['value']}\n\n")
    else:
        f.write("# No obvious secrets found\n")

print(f"[+] Processed {processed} JS files ({errors} errors)")
print(f"[+] {len(endpoints)} unique endpoints extracted")
print(f"[+] {len(secrets)} potential secrets found")
PYEOF

ENDPOINT_COUNT=$(wc -l < "$JSDIR/endpoints/all_endpoints.txt" 2>/dev/null || echo 0)
SECRET_COUNT=$(grep -c '^\[' "$JSDIR/secrets/potential_secrets.txt" 2>/dev/null || echo 0)

log_info "Endpoints extracted: $ENDPOINT_COUNT"
log_info "Potential secrets: $SECRET_COUNT (verify manually!)"

if [ "$SECRET_COUNT" -gt 0 ]; then
    log_warn "⚠ POSSIBLE SECRETS FOUND: $JSDIR/secrets/potential_secrets.txt"
    log_warn "Review manually before reporting!"
fi

log_info "Phase 5 complete"
echo "JS_ENDPOINTS=$ENDPOINT_COUNT" >> "$OUTPUT_DIR/logs/status.txt"
echo "JS_SECRETS=$SECRET_COUNT" >> "$OUTPUT_DIR/logs/status.txt"
