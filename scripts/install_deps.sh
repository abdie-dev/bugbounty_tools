#!/usr/bin/env bash
# ============================================================
# Bug Bounty Pipeline v4.0 - Dependency Installer
# Compatible: Ubuntu 22.04+, ParrotOS, Kali Linux
# ============================================================

set -uo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

LOGFILE="./logs/install.log"
mkdir -p ./logs

log_info()    { echo -e "${GREEN}[+]${NC} $1" | tee -a "$LOGFILE"; }
log_warn()    { echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LOGFILE"; }
log_error()   { echo -e "${RED}[-]${NC} $1" | tee -a "$LOGFILE"; }
log_section() { echo -e "\n${BLUE}[*]${NC} === $1 ===" | tee -a "$LOGFILE"; }

INSTALL_ERRORS=0

# ── Check OS ────────────────────────────────────────────────
detect_os() {
    if [ -f /etc/os-release ]; then
        source /etc/os-release
        OS="${ID:-unknown}"
        OS_LIKE="${ID_LIKE:-}"
    else
        OS="unknown"
    fi
    log_info "Detected OS: $OS"
}

# ── Check Go ────────────────────────────────────────────────
check_go() {
    log_section "Checking Go Installation"
    if command -v go &>/dev/null; then
        GO_VER=$(go version | awk '{print $3}')
        log_info "Go already installed: $GO_VER"
        return 0
    fi

    log_warn "Go not found. Installing Go 1.22..."
    GO_URL="https://go.dev/dl/go1.22.4.linux-amd64.tar.gz"
    TMP_DIR=$(mktemp -d)

    if curl -fsSL --max-time 120 "$GO_URL" -o "$TMP_DIR/go.tar.gz" 2>>"$LOGFILE"; then
        sudo rm -rf /usr/local/go
        sudo tar -C /usr/local -xzf "$TMP_DIR/go.tar.gz" 2>>"$LOGFILE"
        export PATH="$PATH:/usr/local/go/bin"
        echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
        echo 'export PATH=$PATH:$(go env GOPATH)/bin' >> ~/.bashrc
        export PATH="$PATH:$(go env GOPATH)/bin"
        log_info "Go installed successfully"
    else
        log_error "Failed to install Go. Please install manually: https://go.dev/dl/"
        INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
    fi
    rm -rf "$TMP_DIR"
}

# ── Install APT packages ─────────────────────────────────────
install_apt_deps() {
    log_section "Installing APT Dependencies"
    APT_PACKAGES=(
        curl wget git jq python3 python3-pip
        libpcap-dev nmap chromium-browser
        parallel build-essential
    )

    sudo apt-get update -qq 2>>"$LOGFILE" || true
    for pkg in "${APT_PACKAGES[@]}"; do
        if dpkg -l "$pkg" &>/dev/null; then
            log_info "$pkg already installed"
        else
            log_info "Installing $pkg..."
            sudo apt-get install -y -qq "$pkg" 2>>"$LOGFILE" || {
                log_warn "Could not install $pkg - trying alternative"
                # Try chromium as fallback for chromium-browser
                if [ "$pkg" = "chromium-browser" ]; then
                    sudo apt-get install -y -qq chromium 2>>"$LOGFILE" || log_warn "chromium not available"
                fi
            }
        fi
    done
}

# ── Install Go tool ──────────────────────────────────────────
install_go_tool() {
    local name="$1"
    local pkg="$2"
    local bin="${3:-$name}"

    if command -v "$bin" &>/dev/null; then
        log_info "$name already installed: $(command -v "$bin")"
        return 0
    fi

    log_info "Installing $name..."
    if go install "$pkg" 2>>"$LOGFILE"; then
        if command -v "$bin" &>/dev/null; then
            log_info "$name installed successfully"
        else
            log_warn "$name binary not in PATH. Add GOPATH/bin to PATH."
            log_warn "Run: export PATH=\$PATH:\$(go env GOPATH)/bin"
        fi
    else
        log_error "Failed to install $name"
        INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
    fi
}

# ── Install Go Tools ─────────────────────────────────────────
install_go_tools() {
    log_section "Installing Go-based Security Tools"
    export PATH="$PATH:$(go env GOPATH 2>/dev/null || echo "$HOME/go")/bin"

    # Required tools
    install_go_tool "assetfinder"  "github.com/tomnomnom/assetfinder@latest"      "assetfinder"
    install_go_tool "subfinder"    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" "subfinder"
    install_go_tool "httpx"        "github.com/projectdiscovery/httpx/cmd/httpx@latest"  "httpx"
    install_go_tool "gau"          "github.com/lc/gau/v2/cmd/gau@latest"          "gau"
    install_go_tool "waybackurls"  "github.com/tomnomnom/waybackurls@latest"      "waybackurls"
    install_go_tool "katana"       "github.com/projectdiscovery/katana/cmd/katana@latest" "katana"
    install_go_tool "nuclei"       "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" "nuclei"
    install_go_tool "dalfox"       "github.com/hahwul/dalfox/v2@latest"           "dalfox"
    install_go_tool "gospider"     "github.com/jaeles-project/gospider@latest"    "gospider"
    install_go_tool "naabu"        "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest" "naabu"
    install_go_tool "gowitness"    "github.com/sensepost/gowitness@latest"        "gowitness"

    # Optional tools
    log_section "Installing Optional Tools"
    install_go_tool "amass"        "github.com/owasp-amass/amass/v4/...@master"   "amass" || true
    install_go_tool "chaos"        "github.com/projectdiscovery/chaos-client/cmd/chaos@latest" "chaos" || true
    install_go_tool "ffuf"         "github.com/ffuf/ffuf/v2@latest"               "ffuf" || true
}

# ── Install Python Tools ─────────────────────────────────────
install_python_tools() {
    log_section "Installing Python-based Tools"

    # Upgrade pip
    python3 -m pip install --upgrade pip --quiet 2>>"$LOGFILE" || true

    PYTHON_PACKAGES=(
        sqlmap
        pyyaml
        requests
        jinja2
        colorama
    )

    for pkg in "${PYTHON_PACKAGES[@]}"; do
        log_info "Installing Python package: $pkg"
        python3 -m pip install "$pkg" --quiet 2>>"$LOGFILE" || {
            log_warn "pip install $pkg failed, trying with --break-system-packages"
            python3 -m pip install "$pkg" --break-system-packages --quiet 2>>"$LOGFILE" || \
                log_error "Could not install $pkg"
        }
    done

    # paramspider (optional)
    if ! command -v paramspider &>/dev/null; then
        log_info "Installing paramspider..."
        TMP_PS=$(mktemp -d)
        git clone --quiet https://github.com/devanshbatham/ParamSpider "$TMP_PS/paramspider" 2>>"$LOGFILE" && \
            cd "$TMP_PS/paramspider" && \
            python3 -m pip install . --quiet 2>>"$LOGFILE" && \
            cd - >/dev/null || log_warn "paramspider install failed (optional)"
        rm -rf "$TMP_PS"
    else
        log_info "paramspider already installed"
    fi
}

# ── Update Nuclei Templates ──────────────────────────────────
update_nuclei_templates() {
    log_section "Updating Nuclei Templates"
    if command -v nuclei &>/dev/null; then
        log_info "Updating nuclei templates..."
        nuclei -update-templates 2>>"$LOGFILE" || log_warn "nuclei template update failed"
    else
        log_warn "nuclei not found, skipping template update"
    fi
}

# ── Verify Installations ─────────────────────────────────────
verify_tools() {
    log_section "Verifying Tool Installations"
    export PATH="$PATH:$(go env GOPATH 2>/dev/null || echo "$HOME/go")/bin"

    REQUIRED_TOOLS=(assetfinder subfinder httpx gau waybackurls katana nuclei dalfox gospider gowitness jq curl python3)
    OPTIONAL_TOOLS=(amass chaos ffuf paramspider naabu sqlmap)

    echo "" | tee -a "$LOGFILE"
    log_info "=== REQUIRED TOOLS ==="
    ALL_OK=true
    for tool in "${REQUIRED_TOOLS[@]}"; do
        if command -v "$tool" &>/dev/null; then
            echo -e "  ${GREEN}✓${NC} $tool"
        else
            echo -e "  ${RED}✗${NC} $tool (MISSING)"
            ALL_OK=false
        fi
    done

    echo "" | tee -a "$LOGFILE"
    log_info "=== OPTIONAL TOOLS ==="
    for tool in "${OPTIONAL_TOOLS[@]}"; do
        if command -v "$tool" &>/dev/null; then
            echo -e "  ${GREEN}✓${NC} $tool"
        else
            echo -e "  ${YELLOW}~${NC} $tool (not installed - optional)"
        fi
    done

    echo ""
    if [ "$ALL_OK" = true ]; then
        log_info "All required tools are installed!"
    else
        log_warn "Some required tools are missing. Check logs: $LOGFILE"
    fi
}

# ── PATH Setup ───────────────────────────────────────────────
setup_path() {
    log_section "Configuring PATH"
    GOPATH_BIN="$(go env GOPATH 2>/dev/null || echo "$HOME/go")/bin"

    for rc_file in ~/.bashrc ~/.zshrc; do
        if [ -f "$rc_file" ]; then
            if ! grep -q "GOPATH.*bin" "$rc_file" 2>/dev/null; then
                echo "export PATH=\$PATH:$GOPATH_BIN" >> "$rc_file"
                log_info "Added GOPATH/bin to $rc_file"
            fi
        fi
    done

    export PATH="$PATH:$GOPATH_BIN"
}

# ── Main ─────────────────────────────────────────────────────
main() {
    echo -e "${BLUE}"
    echo "╔════════════════════════════════════════════╗"
    echo "║   Bug Bounty Pipeline v4.0 - Installer    ║"
    echo "╚════════════════════════════════════════════╝"
    echo -e "${NC}"

    detect_os
    check_go
    setup_path
    install_apt_deps
    install_go_tools
    install_python_tools
    update_nuclei_templates
    verify_tools

    echo ""
    if [ "$INSTALL_ERRORS" -eq 0 ]; then
        log_info "Installation complete with no errors!"
    else
        log_warn "Installation complete with $INSTALL_ERRORS error(s). Check $LOGFILE"
    fi

    echo ""
    log_info "Run: source ~/.bashrc && ./orchestrator.sh <target>"
    echo ""
}

main "$@"
