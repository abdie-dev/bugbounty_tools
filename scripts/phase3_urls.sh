#!/usr/bin/env bash
# ============================================================
# Phase 3: URL Discovery
# ============================================================

set -uo pipefail

TARGET="${TARGET:-}"
OUTPUT_DIR="${OUTPUT_DIR:-./bounty_output}"
THREADS="${THREADS:-20}"
RATE_LIMIT="${RATE_LIMIT:-50}"
MAX_URLS="${MAX_URLS:-10000}"

if [ -z "$TARGET" ]; then echo "[!] TARGET not set"; exit 1; fi

LOG="$OUTPUT_DIR/logs/phase3.log"
URLDIR="$OUTPUT_DIR/urls"
SUBDIR="$OUTPUT_DIR/subdomains"
mkdir -p "$URLDIR" "$OUTPUT_DIR/logs"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
log_info()  { echo -e "${GREEN}[+]${NC} $1" | tee -a "$LOG"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LOG"; }

log_info "Phase 3: URL Discovery for $TARGET"

INPUT="${SUBDIR}/alive.txt"
if [ ! -f "$INPUT" ] || [ ! -s "$INPUT" ]; then
    log_warn "No alive hosts from Phase 2. Using subdomains directly."
    INPUT="${SUBDIR}/subdomains.txt"
fi

TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT

# Extract hostnames (for gau/wayback which need bare domains)
grep -oP '(?<=://)([^/]+)' "$INPUT" 2>/dev/null | \
    sort -u > "$TEMP_DIR/hosts.txt" || \
    cat "$INPUT" | sed 's|https\?://||' | sort -u > "$TEMP_DIR/hosts.txt"

# Add bare target always
echo "$TARGET" >> "$TEMP_DIR/hosts.txt"
sort -u "$TEMP_DIR/hosts.txt" -o "$TEMP_DIR/hosts.txt"

TOTAL_HOSTS=$(wc -l < "$TEMP_DIR/hosts.txt")
log_info "Processing $TOTAL_HOSTS hosts for URL discovery"

# ── gau ───────────────────────────────────────────────────────
if command -v gau &>/dev/null; then
    log_info "Running gau (GetAllUrls)..."
    cat "$TEMP_DIR/hosts.txt" | \
        gau \
            --threads "$THREADS" \
            --timeout 30 \
            --retries 3 \
            --blacklist "png,jpg,gif,svg,ico,woff,woff2,ttf,eot,css,zip,gz,tar,pdf,mp4,mp3" \
            2>>"$LOG" \
        > "$TEMP_DIR/gau.txt" || true
    COUNT=$(wc -l < "$TEMP_DIR/gau.txt" 2>/dev/null || echo 0)
    log_info "gau: $COUNT URLs"
else
    log_warn "gau not found - skipping"
    touch "$TEMP_DIR/gau.txt"
fi

# ── waybackurls ───────────────────────────────────────────────
if command -v waybackurls &>/dev/null; then
    log_info "Running waybackurls..."
    cat "$TEMP_DIR/hosts.txt" | \
        waybackurls \
        2>>"$LOG" \
        > "$TEMP_DIR/wayback.txt" || true
    COUNT=$(wc -l < "$TEMP_DIR/wayback.txt" 2>/dev/null || echo 0)
    log_info "waybackurls: $COUNT URLs"
else
    log_warn "waybackurls not found - using curl fallback for Wayback Machine"
    > "$TEMP_DIR/wayback.txt"
    while IFS= read -r host || [[ -n "$host" ]]; do
        [ -z "$host" ] && continue
        curl -fsSL --max-time 30 \
            "http://web.archive.org/cdx/search/cdx?url=*.${host}/*&output=text&fl=original&collapse=urlkey&limit=1000" \
            2>>"$LOG" >> "$TEMP_DIR/wayback.txt" || true
    done < "$TEMP_DIR/hosts.txt"
    COUNT=$(wc -l < "$TEMP_DIR/wayback.txt" 2>/dev/null || echo 0)
    log_info "wayback curl: $COUNT URLs"
fi

# ── katana ────────────────────────────────────────────────────
if command -v katana &>/dev/null; then
    log_info "Running katana crawler..."
    katana \
        -list "$INPUT" \
        -depth 3 \
        -js-crawl \
        -timeout 30 \
        -parallelism "$THREADS" \
        -silent \
        -o "$TEMP_DIR/katana.txt" \
        2>>"$LOG" || true
    COUNT=$(wc -l < "$TEMP_DIR/katana.txt" 2>/dev/null || echo 0)
    log_info "katana: $COUNT URLs"
else
    log_warn "katana not found - skipping"
    touch "$TEMP_DIR/katana.txt"
fi

# ── gospider ──────────────────────────────────────────────────
if command -v gospider &>/dev/null; then
    log_info "Running gospider..."
    gospider \
        -S "$INPUT" \
        -t "$THREADS" \
        -d 3 \
        --timeout 30 \
        --no-redirect \
        -q \
        2>>"$LOG" | \
        grep -oP 'https?://[^\s"]+' \
        > "$TEMP_DIR/gospider.txt" || true
    COUNT=$(wc -l < "$TEMP_DIR/gospider.txt" 2>/dev/null || echo 0)
    log_info "gospider: $COUNT URLs"
else
    log_warn "gospider not found - skipping"
    touch "$TEMP_DIR/gospider.txt"
fi

# ── Merge All URLs ────────────────────────────────────────────
log_info "Merging and deduplicating all URLs..."

cat \
    "$TEMP_DIR/gau.txt" \
    "$TEMP_DIR/wayback.txt" \
    "$TEMP_DIR/katana.txt" \
    "$TEMP_DIR/gospider.txt" \
    2>/dev/null | \
    grep -oP 'https?://[^\s"<>]+' | \
    grep -v -E '\.(png|jpg|gif|svg|ico|woff|woff2|ttf|eot|css|zip|gz|tar|pdf|mp4|mp3|avi|mov)(\?.*)?$' | \
    sort -u | \
    head -n "$MAX_URLS" \
    > "$URLDIR/all_urls.txt" || true

TOTAL=$(wc -l < "$URLDIR/all_urls.txt" 2>/dev/null || echo 0)
log_info "Total unique URLs: $TOTAL → $URLDIR/all_urls.txt"

# Save sub-categorized URL files
grep -E "\.js(\?|$)" "$URLDIR/all_urls.txt" 2>/dev/null | sort -u > "$URLDIR/js_urls.txt" || true
grep -E "\?" "$URLDIR/all_urls.txt" 2>/dev/null | sort -u > "$URLDIR/param_urls.txt" || true
grep -E "\.(php|asp|aspx|jsp|cgi|do|action)" "$URLDIR/all_urls.txt" 2>/dev/null | sort -u > "$URLDIR/endpoint_urls.txt" || true

JS_COUNT=$(wc -l < "$URLDIR/js_urls.txt" 2>/dev/null || echo 0)
PARAM_COUNT=$(wc -l < "$URLDIR/param_urls.txt" 2>/dev/null || echo 0)

log_info "JS files: $JS_COUNT | Parameterized URLs: $PARAM_COUNT"
log_info "Phase 3 complete: $TOTAL total URLs"
echo "URL_COUNT=$TOTAL" >> "$OUTPUT_DIR/logs/status.txt"
