#!/usr/bin/env bash
# ============================================================
# Phase 2: HTTP Probing with httpx
# ============================================================

set -uo pipefail

TARGET="${TARGET:-}"
OUTPUT_DIR="${OUTPUT_DIR:-./bounty_output}"
THREADS="${THREADS:-100}"
RATE_LIMIT="${RATE_LIMIT:-50}"

if [ -z "$TARGET" ]; then
    echo "[!] TARGET not set"
    exit 1
fi

LOG="$OUTPUT_DIR/logs/phase2.log"
SUBDIR="$OUTPUT_DIR/subdomains"
mkdir -p "$SUBDIR" "$OUTPUT_DIR/logs"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
log_info()  { echo -e "${GREEN}[+]${NC} $1" | tee -a "$LOG"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LOG"; }
log_error() { echo -e "${RED}[-]${NC} $1" | tee -a "$LOG"; }

log_info "Phase 2: HTTP Probing for $TARGET"

INPUT="$SUBDIR/subdomains.txt"

if [ ! -f "$INPUT" ] || [ ! -s "$INPUT" ]; then
    log_warn "No subdomains found from Phase 1. Creating single-target file."
    echo "$TARGET" > "$INPUT"
fi

TOTAL_INPUT=$(wc -l < "$INPUT")
log_info "Probing $TOTAL_INPUT hosts..."

# ── httpx probing ─────────────────────────────────────────────
if command -v httpx &>/dev/null; then
    log_info "Running httpx with full fingerprinting..."
    httpx \
        -l "$INPUT" \
        -threads "$THREADS" \
        -timeout 10 \
        -retries 2 \
        -status-code \
        -title \
        -tech-detect \
        -content-length \
        -follow-redirects \
        -random-agent \
        -o "$SUBDIR/alive_full.txt" \
        -json \
        -silent \
        2>>"$LOG" || true

    # Extract just URLs (alive hosts)
    if [ -f "$SUBDIR/alive_full.txt" ]; then
        # Parse JSON output to get URLs
        python3 - << 'PYEOF' 2>>"$LOG" || true
import json, sys, os

outdir = os.environ.get('OUTPUT_DIR', './bounty_output')
infile = f"{outdir}/subdomains/alive_full.txt"
urls_file = f"{outdir}/subdomains/alive.txt"
tech_file = f"{outdir}/subdomains/technologies.txt"

urls = []
techs = []

try:
    with open(infile, 'r') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                url = data.get('url', '')
                if url:
                    urls.append(url)
                tech = data.get('tech', [])
                title = data.get('title', '')
                status = data.get('status_code', '')
                if url and tech:
                    techs.append(f"{url} | {status} | {title} | {', '.join(tech)}")
            except json.JSONDecodeError:
                # Non-JSON line, treat as plain URL
                if line.startswith('http'):
                    urls.append(line)

    with open(urls_file, 'w') as f:
        f.write('\n'.join(sorted(set(urls))) + '\n')

    with open(tech_file, 'w') as f:
        f.write('\n'.join(techs) + '\n')

    print(f"[+] Found {len(urls)} alive hosts")
except Exception as e:
    print(f"[!] Parser error: {e}")
    # Fallback: use alive_full.txt as alive.txt
    import shutil
    shutil.copy(infile, urls_file)
PYEOF
    else
        log_warn "httpx produced no output"
        # Fallback: use input as alive.txt
        cp "$INPUT" "$SUBDIR/alive.txt"
    fi

    ALIVE=$(wc -l < "$SUBDIR/alive.txt" 2>/dev/null || echo 0)
    log_info "httpx: $ALIVE alive hosts found"

else
    log_warn "httpx not found! Falling back to curl-based probing..."

    > "$SUBDIR/alive.txt"
    while IFS= read -r host || [[ -n "$host" ]]; do
        [ -z "$host" ] && continue
        for proto in https http; do
            url="${proto}://${host}"
            STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
                --max-time 10 --connect-timeout 5 \
                -L --max-redirs 3 \
                "$url" 2>/dev/null || true)
            if [[ "$STATUS" =~ ^[2345] ]]; then
                echo "$url" >> "$SUBDIR/alive.txt"
                break
            fi
        done
        sleep "0.0${RATE_LIMIT:-50}"
    done < "$INPUT"

    ALIVE=$(wc -l < "$SUBDIR/alive.txt" 2>/dev/null || echo 0)
    log_info "curl fallback: $ALIVE alive hosts"
fi

# ── Port scan with naabu (optional) ──────────────────────────
if command -v naabu &>/dev/null; then
    log_info "Running naabu port scan on alive hosts..."
    # Extract hostnames from alive URLs
    grep -oP '(?<=://)([^/]+)' "$SUBDIR/alive.txt" 2>/dev/null | \
        sort -u > "$SUBDIR/alive_hosts_only.txt" || true

    if [ -s "$SUBDIR/alive_hosts_only.txt" ]; then
        naabu \
            -l "$SUBDIR/alive_hosts_only.txt" \
            -p "80,443,8080,8443,8000,8888,3000,4000,5000,9000,9090" \
            -timeout 10 \
            -silent \
            -o "$SUBDIR/open_ports.txt" \
            2>>"$LOG" || true
        log_info "naabu: open ports saved to $SUBDIR/open_ports.txt"
    fi
else
    log_warn "naabu not found - skipping port scan (optional)"
fi

ALIVE_FINAL=$(wc -l < "$SUBDIR/alive.txt" 2>/dev/null || echo 0)
log_info "Phase 2 complete: $ALIVE_FINAL alive hosts → $SUBDIR/alive.txt"
echo "ALIVE_COUNT=$ALIVE_FINAL" >> "$OUTPUT_DIR/logs/status.txt"
