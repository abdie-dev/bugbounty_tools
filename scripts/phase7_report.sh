#!/usr/bin/env bash
# ============================================================
# Phase 7: Report Generation (wrapper)
# ============================================================

set -uo pipefail

TARGET="${TARGET:-}"
OUTPUT_DIR="${OUTPUT_DIR:-./bounty_output}"

if [ -z "$TARGET" ]; then echo "[!] TARGET not set"; exit 1; fi

LOG="$OUTPUT_DIR/logs/phase7.log"
mkdir -p "$OUTPUT_DIR/reports" "$OUTPUT_DIR/logs"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log_info() { echo -e "${GREEN}[+]${NC} $1" | tee -a "$LOG"; }
log_warn() { echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LOG"; }

log_info "Phase 7: Report Generation"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT_PY="$SCRIPT_DIR/phase7_report.py"

# ── Screenshots with gowitness ────────────────────────────────
if command -v gowitness &>/dev/null; then
    log_info "Taking screenshots with gowitness..."
    ALIVE_FILE="$OUTPUT_DIR/subdomains/alive.txt"
    SHOT_DIR="$OUTPUT_DIR/screenshots"

    if [ -f "$ALIVE_FILE" ] && [ -s "$ALIVE_FILE" ]; then
        gowitness scan file \
            -f "$ALIVE_FILE" \
            --screenshot-path "$SHOT_DIR" \
            --threads 5 \
            --timeout 30 \
            2>>"$LOG" || \
        # Fallback for older gowitness versions
        gowitness file \
            -f "$ALIVE_FILE" \
            --destination "$SHOT_DIR" \
            --threads 5 \
            --timeout 30 \
            2>>"$LOG" || true

        SHOT_COUNT=$(find "$SHOT_DIR" -name "*.png" 2>/dev/null | wc -l || echo 0)
        log_info "Screenshots taken: $SHOT_COUNT"
    else
        log_warn "No alive hosts for screenshots"
    fi
else
    log_warn "gowitness not found - skipping screenshots"
fi

# ── Run Python report generator ───────────────────────────────
if [ -f "$REPORT_PY" ]; then
    log_info "Generating reports with Python..."
    python3 "$REPORT_PY" \
        --target "$TARGET" \
        --output "$OUTPUT_DIR" \
        2>&1 | tee -a "$LOG" || true
else
    log_warn "phase7_report.py not found at $REPORT_PY"
fi

log_info "Phase 7 complete → $OUTPUT_DIR/reports/"
