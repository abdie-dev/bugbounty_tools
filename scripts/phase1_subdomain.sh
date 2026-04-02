#!/usr/bin/env bash
# ============================================================
# Phase 1: Subdomain Discovery
# ============================================================

set -uo pipefail

TARGET="${TARGET:-}"
OUTPUT_DIR="${OUTPUT_DIR:-./bounty_output}"
THREADS="${THREADS:-20}"

if [ -z "$TARGET" ]; then
    echo "[!] TARGET not set"
    exit 1
fi

LOG="$OUTPUT_DIR/logs/phase1.log"
SUBDIR="$OUTPUT_DIR/subdomains"
mkdir -p "$SUBDIR" "$OUTPUT_DIR/logs"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
log_info()  { echo -e "${GREEN}[+]${NC} $1" | tee -a "$LOG"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LOG"; }
log_error() { echo -e "${RED}[-]${NC} $1" | tee -a "$LOG"; }

log_info "Phase 1: Subdomain Discovery for $TARGET"

TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT

# ── assetfinder ───────────────────────────────────────────────
if command -v assetfinder &>/dev/null; then
    log_info "Running assetfinder..."
    assetfinder --subs-only "$TARGET" \
        2>>"$LOG" \
        > "$TEMP_DIR/assetfinder.txt" || true
    COUNT=$(wc -l < "$TEMP_DIR/assetfinder.txt" 2>/dev/null || echo 0)
    log_info "assetfinder: $COUNT results"
else
    log_warn "assetfinder not found - skipping"
    touch "$TEMP_DIR/assetfinder.txt"
fi

# ── subfinder ─────────────────────────────────────────────────
if command -v subfinder &>/dev/null; then
    log_info "Running subfinder..."
    subfinder -d "$TARGET" -silent \
        -t "$THREADS" \
        -timeout 30 \
        -o "$TEMP_DIR/subfinder.txt" \
        2>>"$LOG" || true
    COUNT=$(wc -l < "$TEMP_DIR/subfinder.txt" 2>/dev/null || echo 0)
    log_info "subfinder: $COUNT results"
else
    log_warn "subfinder not found - skipping"
    touch "$TEMP_DIR/subfinder.txt"
fi

# ── crt.sh ────────────────────────────────────────────────────
log_info "Querying crt.sh..."
curl -fsSL --max-time 30 \
    "https://crt.sh/?q=%25.$TARGET&output=json" \
    2>>"$LOG" | \
    python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    names = set()
    for entry in data:
        for name in entry.get('name_value', '').split('\n'):
            name = name.strip().lstrip('*.')
            if name and '.' in name:
                names.add(name.lower())
    print('\n'.join(sorted(names)))
except Exception as e:
    pass
" > "$TEMP_DIR/crtsh.txt" 2>>"$LOG" || true
COUNT=$(wc -l < "$TEMP_DIR/crtsh.txt" 2>/dev/null || echo 0)
log_info "crt.sh: $COUNT results"

# ── chaos (optional) ──────────────────────────────────────────
if command -v chaos &>/dev/null && [ -n "${CHAOS_KEY:-}" ]; then
    log_info "Running chaos..."
    chaos -d "$TARGET" -key "$CHAOS_KEY" -silent \
        2>>"$LOG" \
        > "$TEMP_DIR/chaos.txt" || true
    COUNT=$(wc -l < "$TEMP_DIR/chaos.txt" 2>/dev/null || echo 0)
    log_info "chaos: $COUNT results"
else
    log_warn "chaos skipped (not found or CHAOS_KEY not set)"
    touch "$TEMP_DIR/chaos.txt"
fi

# ── amass (optional) ──────────────────────────────────────────
if command -v amass &>/dev/null; then
    log_info "Running amass (passive)..."
    timeout 120 amass enum -passive -d "$TARGET" \
        -o "$TEMP_DIR/amass.txt" \
        2>>"$LOG" || true
    COUNT=$(wc -l < "$TEMP_DIR/amass.txt" 2>/dev/null || echo 0)
    log_info "amass: $COUNT results"
else
    log_warn "amass not found - skipping (optional)"
    touch "$TEMP_DIR/amass.txt"
fi

# ── Merge & Deduplicate ───────────────────────────────────────
log_info "Merging and deduplicating results..."

cat \
    "$TEMP_DIR/assetfinder.txt" \
    "$TEMP_DIR/subfinder.txt" \
    "$TEMP_DIR/crtsh.txt" \
    "$TEMP_DIR/chaos.txt" \
    "$TEMP_DIR/amass.txt" \
    2>/dev/null | \
    grep -v '^\s*$' | \
    grep -v '^\*' | \
    tr '[:upper:]' '[:lower:]' | \
    grep -E "^[a-zA-Z0-9._-]+\.$TARGET$" | \
    sort -u \
    > "$SUBDIR/subdomains.txt" || true

# Also include the main target
echo "$TARGET" >> "$SUBDIR/subdomains.txt"
sort -u "$SUBDIR/subdomains.txt" -o "$SUBDIR/subdomains.txt"

TOTAL=$(wc -l < "$SUBDIR/subdomains.txt" 2>/dev/null || echo 0)
log_info "Phase 1 complete: $TOTAL unique subdomains → $SUBDIR/subdomains.txt"

# Save per-tool results
cp "$TEMP_DIR/assetfinder.txt" "$SUBDIR/assetfinder_raw.txt"
cp "$TEMP_DIR/subfinder.txt"   "$SUBDIR/subfinder_raw.txt"
cp "$TEMP_DIR/crtsh.txt"       "$SUBDIR/crtsh_raw.txt"

echo "SUBDOMAIN_COUNT=$TOTAL" >> "$OUTPUT_DIR/logs/status.txt"
