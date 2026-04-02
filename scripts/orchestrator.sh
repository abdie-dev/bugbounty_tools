#!/usr/bin/env bash
# ============================================================
# Bug Bounty Pipeline v4.0 - Main Orchestrator
# ============================================================

set -uo pipefail

# ── Colors ───────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# ── Banner ───────────────────────────────────────────────────
banner() {
    echo -e "${CYAN}${BOLD}"
    cat << 'EOF'
╔══════════════════════════════════════════════════════════════════╗
║           BUG BOUNTY AUTOMATION PIPELINE v4.0                   ║
║           Automated Recon & Vulnerability Scanner               ║
╚══════════════════════════════════════════════════════════════════╝
EOF
    echo -e "${NC}"
}

# ── Usage ────────────────────────────────────────────────────
usage() {
    echo -e "${BOLD}Usage:${NC} $0 [OPTIONS] <target>"
    echo ""
    echo -e "${BOLD}OPTIONS:${NC}"
    echo "  -t TARGET     Target domain (e.g., example.com)"
    echo "  -o OUTDIR     Output directory (default: ./bounty_TARGET)"
    echo "  -p PHASES     Comma-separated phases to run (default: all)"
    echo "                Example: -p 1,2,3  or  -p 1-4  or  -p all"
    echo "  -r RATE       Rate limit ms (default: 50)"
    echo "  -T THREADS    Parallel threads (default: 20)"
    echo "  -s            Skip dependency check"
    echo "  -h            Show this help"
    echo ""
    echo -e "${BOLD}EXAMPLES:${NC}"
    echo "  $0 example.com"
    echo "  $0 -t example.com -p 1,2,3"
    echo "  $0 -t example.com -o /tmp/results -r 100"
    echo ""
    exit 0
}

# ── Argument Parsing ─────────────────────────────────────────
TARGET=""
OUTPUT_DIR=""
PHASES="all"
RATE_LIMIT="${RATE_LIMIT:-50}"
THREADS="${THREADS:-20}"
SKIP_DEPS=false

while getopts "t:o:p:r:T:sh" opt; do
    case $opt in
        t) TARGET="$OPTARG" ;;
        o) OUTPUT_DIR="$OPTARG" ;;
        p) PHASES="$OPTARG" ;;
        r) RATE_LIMIT="$OPTARG" ;;
        T) THREADS="$OPTARG" ;;
        s) SKIP_DEPS=true ;;
        h) usage ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))

# Positional argument fallback
if [ -z "$TARGET" ] && [ $# -gt 0 ]; then
    TARGET="$1"
fi

# Validate target
if [ -z "${TARGET:-}" ]; then
    echo -e "${RED}[!] Error: No target specified${NC}"
    usage
fi

# Strip http/https from target
TARGET=$(echo "$TARGET" | sed 's|https\?://||' | sed 's|/.*||')

# ── Setup Directories ─────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="${OUTPUT_DIR:-./bounty_${TARGET}}"

DIRS=(
    "$OUTPUT_DIR/targets"
    "$OUTPUT_DIR/subdomains"
    "$OUTPUT_DIR/urls"
    "$OUTPUT_DIR/parameters"
    "$OUTPUT_DIR/js"
    "$OUTPUT_DIR/vulnerabilities/xss"
    "$OUTPUT_DIR/vulnerabilities/sqli"
    "$OUTPUT_DIR/vulnerabilities/cve"
    "$OUTPUT_DIR/vulnerabilities/open_redirect"
    "$OUTPUT_DIR/vulnerabilities/misconfig"
    "$OUTPUT_DIR/reports"
    "$OUTPUT_DIR/logs"
    "$OUTPUT_DIR/screenshots"
)

for dir in "${DIRS[@]}"; do
    mkdir -p "$dir"
done

# ── Logging Setup ─────────────────────────────────────────────
MAIN_LOG="$OUTPUT_DIR/logs/orchestrator.log"
START_TIME=$(date +%s)
START_DATE=$(date '+%Y-%m-%d %H:%M:%S')

log_info()    { echo -e "${GREEN}[+]${NC} $(date '+%H:%M:%S') $1" | tee -a "$MAIN_LOG"; }
log_warn()    { echo -e "${YELLOW}[!]${NC} $(date '+%H:%M:%S') $1" | tee -a "$MAIN_LOG"; }
log_error()   { echo -e "${RED}[-]${NC} $(date '+%H:%M:%S') $1" | tee -a "$MAIN_LOG"; }
log_phase()   { echo -e "\n${BLUE}${BOLD}[*]${NC} $(date '+%H:%M:%S') ═══ $1 ═══\n" | tee -a "$MAIN_LOG"; }
log_success() { echo -e "${GREEN}${BOLD}[✓]${NC} $(date '+%H:%M:%S') $1" | tee -a "$MAIN_LOG"; }

# ── Export Shared Variables ───────────────────────────────────
export TARGET OUTPUT_DIR RATE_LIMIT THREADS MAIN_LOG
export PATH="$PATH:$(go env GOPATH 2>/dev/null || echo "$HOME/go")/bin"

# ── Phase Control ─────────────────────────────────────────────
should_run_phase() {
    local phase_num="$1"
    if [ "$PHASES" = "all" ]; then
        return 0
    fi
    # Handle range: 1-4
    if echo "$PHASES" | grep -qE '^[0-9]+-[0-9]+$'; then
        local start end
        start=$(echo "$PHASES" | cut -d'-' -f1)
        end=$(echo "$PHASES" | cut -d'-' -f2)
        if [ "$phase_num" -ge "$start" ] && [ "$phase_num" -le "$end" ]; then
            return 0
        fi
        return 1
    fi
    # Handle comma list: 1,2,3
    echo ",$PHASES," | grep -q ",$phase_num," && return 0
    return 1
}

# ── Run Phase ─────────────────────────────────────────────────
run_phase() {
    local phase_num="$1"
    local phase_name="$2"
    local script="$3"

    if ! should_run_phase "$phase_num"; then
        log_warn "Skipping Phase $phase_num ($phase_name) - not in selected phases"
        return 0
    fi

    log_phase "PHASE $phase_num: $phase_name"

    local phase_log="$OUTPUT_DIR/logs/phase${phase_num}.log"
    local phase_start=$(date +%s)

    if [ ! -f "$script" ]; then
        log_error "Script not found: $script"
        return 1
    fi

    chmod +x "$script"

    if bash "$script" 2>&1 | tee -a "$phase_log" | tail -5; then
        local phase_end=$(date +%s)
        local elapsed=$((phase_end - phase_start))
        log_success "Phase $phase_num completed in ${elapsed}s"
        echo "PHASE_${phase_num}_STATUS=SUCCESS" >> "$OUTPUT_DIR/logs/status.txt"
    else
        local exit_code=$?
        log_warn "Phase $phase_num encountered errors (exit: $exit_code) - continuing pipeline"
        echo "PHASE_${phase_num}_STATUS=PARTIAL_ERROR" >> "$OUTPUT_DIR/logs/status.txt"
    fi
}

# ── Dependency Check ──────────────────────────────────────────
check_deps() {
    if [ "$SKIP_DEPS" = true ]; then
        log_warn "Skipping dependency check (-s flag)"
        return 0
    fi

    log_info "Checking critical dependencies..."
    local missing=()
    local required=(curl jq python3)

    for tool in "${required[@]}"; do
        if ! command -v "$tool" &>/dev/null; then
            missing+=("$tool")
        fi
    done

    if [ ${#missing[@]} -gt 0 ]; then
        log_error "Missing critical tools: ${missing[*]}"
        log_error "Run: bash scripts/install_deps.sh"
        exit 1
    fi

    log_info "Core dependencies OK"
}

# ── Summary Report ────────────────────────────────────────────
generate_summary() {
    local end_time=$(date +%s)
    local total_time=$((end_time - START_TIME))
    local hours=$((total_time / 3600))
    local minutes=$(( (total_time % 3600) / 60 ))
    local seconds=$((total_time % 60))

    echo -e "\n${CYAN}${BOLD}"
    echo "╔═══════════════════════════════════════════════════════╗"
    echo "║              PIPELINE EXECUTION SUMMARY               ║"
    echo "╚═══════════════════════════════════════════════════════╝"
    echo -e "${NC}"

    echo -e "  ${BOLD}Target:${NC}        $TARGET"
    echo -e "  ${BOLD}Output:${NC}        $OUTPUT_DIR"
    echo -e "  ${BOLD}Started:${NC}       $START_DATE"
    echo -e "  ${BOLD}Duration:${NC}      ${hours}h ${minutes}m ${seconds}s"
    echo ""

    # Count results
    local subdomain_count=0
    local url_count=0
    local vuln_count=0

    [ -f "$OUTPUT_DIR/subdomains/subdomains.txt" ] && \
        subdomain_count=$(wc -l < "$OUTPUT_DIR/subdomains/subdomains.txt" 2>/dev/null || echo 0)
    [ -f "$OUTPUT_DIR/urls/all_urls.txt" ] && \
        url_count=$(wc -l < "$OUTPUT_DIR/urls/all_urls.txt" 2>/dev/null || echo 0)
    [ -d "$OUTPUT_DIR/vulnerabilities" ] && \
        vuln_count=$(find "$OUTPUT_DIR/vulnerabilities" -name "*.txt" -exec wc -l {} + 2>/dev/null | tail -1 | awk '{print $1}' || echo 0)

    echo -e "  ${BOLD}Results:${NC}"
    echo -e "    Subdomains found:    ${GREEN}$subdomain_count${NC}"
    echo -e "    URLs discovered:     ${GREEN}$url_count${NC}"
    echo -e "    Potential vulns:     ${RED}$vuln_count${NC}"
    echo ""
    echo -e "  ${BOLD}Reports:${NC}       $OUTPUT_DIR/reports/"
    echo -e "  ${BOLD}Full logs:${NC}     $OUTPUT_DIR/logs/"
    echo ""

    # Phase status
    if [ -f "$OUTPUT_DIR/logs/status.txt" ]; then
        echo -e "  ${BOLD}Phase Status:${NC}"
        while IFS='=' read -r key value; do
            local phase_label="${key/PHASE_/Phase }"
            phase_label="${phase_label/_STATUS/}"
            if [ "$value" = "SUCCESS" ]; then
                echo -e "    ${GREEN}✓${NC} $phase_label: $value"
            else
                echo -e "    ${YELLOW}!${NC} $phase_label: $value"
            fi
        done < "$OUTPUT_DIR/logs/status.txt"
    fi

    echo ""
    log_info "Pipeline complete! Results: $OUTPUT_DIR"
}

# ── Main Pipeline ─────────────────────────────────────────────
main() {
    banner
    check_deps

    log_info "Starting Bug Bounty Pipeline v4.0"
    log_info "Target: $TARGET"
    log_info "Output: $OUTPUT_DIR"
    log_info "Phases: $PHASES"
    log_info "Rate:   ${RATE_LIMIT}ms | Threads: $THREADS"

    # Save target
    echo "$TARGET" > "$OUTPUT_DIR/targets/target.txt"

    # Trap for clean exit
    trap 'log_warn "Pipeline interrupted by user"; generate_summary; exit 1' INT TERM

    # ── Run Phases ────────────────────────────────────────────
    run_phase 1 "Subdomain Discovery"  "$SCRIPT_DIR/phase1_subdomain.sh"
    run_phase 2 "HTTP Probing"         "$SCRIPT_DIR/phase2_probing.sh"
    run_phase 3 "URL Discovery"        "$SCRIPT_DIR/phase3_urls.sh"
    run_phase 4 "Parameter Extraction" "$SCRIPT_DIR/phase4_params.sh"
    run_phase 5 "JavaScript Analysis"  "$SCRIPT_DIR/phase5_js.sh"
    run_phase 6 "Vulnerability Scan"   "$SCRIPT_DIR/phase6_scan.sh"
    run_phase 7 "Report Generation"    "$SCRIPT_DIR/phase7_report.sh"

    generate_summary
}

main "$@"
