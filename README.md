# 🎯 Bug Bounty Automation Pipeline v4.0

**Automated recon & vulnerability scanning pipeline for authorized bug bounty hunting.**

---

## ⚡ Quick Start

### 1. Install Dependencies

```bash
# Linux (ParrotOS / Kali / Ubuntu)
bash scripts/install_deps.sh
source ~/.bashrc

# Verify tools
assetfinder --version && subfinder -version && httpx -version
```

### 2. Run the Pipeline

```bash
# Full pipeline (all 7 phases)
bash scripts/orchestrator.sh example.com

# Specific phases only
bash scripts/orchestrator.sh -t example.com -p 1,2,3

# Phase range
bash scripts/orchestrator.sh -t example.com -p 1-4

# Custom output directory
bash scripts/orchestrator.sh -t example.com -o /tmp/results

# Custom rate limit (ms)
bash scripts/orchestrator.sh -t example.com -r 100
```

---

## 🏗️ Pipeline Architecture

```
Phase 1: Subdomain Discovery
   assetfinder + subfinder + crt.sh → sort -u → subdomains.txt

Phase 2: HTTP Probing
   httpx → alive.txt (status + title + tech + content-length)

Phase 3: URL Discovery
   gau + waybackurls + katana + gospider → all_urls.txt

Phase 4: Parameter Extraction
   grep '?' → param_urls.txt + params.txt + injectable_urls.txt

Phase 5: JavaScript Analysis
   download JS → extract endpoints + secrets

Phase 6: Vulnerability Scanning
   nuclei (CVE) + dalfox (XSS) + sqlmap (SQLi) + open redirect

Phase 7: Report Generation
   Markdown + JSON + HTML Dashboard + screenshots
```

---

## 📦 Output Structure

```
bounty_<target>/
├── targets/               # Target info
├── subdomains/
│   ├── subdomains.txt     # All discovered subdomains
│   ├── alive.txt          # Live HTTP hosts
│   ├── alive_full.txt     # Full httpx JSON output
│   └── technologies.txt   # Detected tech stack
├── urls/
│   ├── all_urls.txt       # All collected URLs
│   ├── param_urls.txt     # URLs with parameters
│   ├── js_urls.txt        # JavaScript file URLs
│   └── endpoint_urls.txt  # Dynamic endpoint URLs
├── parameters/
│   ├── params.txt         # Unique parameter names
│   ├── injectable_urls.txt # FUZZ-marked URLs
│   └── params_with_urls.txt
├── js/
│   ├── downloaded/        # Downloaded JS files
│   ├── endpoints/         # Extracted API endpoints
│   └── secrets/           # Potential credentials (VERIFY!)
├── vulnerabilities/
│   ├── cve/               # Nuclei CVE findings
│   ├── xss/               # Dalfox XSS results
│   ├── sqli/              # SQLmap output dirs
│   ├── open_redirect/     # Redirect candidates
│   └── misconfig/         # Misconfiguration findings
├── reports/
│   ├── index.html         # HTML Dashboard (open in browser!)
│   ├── SUMMARY_*.md       # Markdown report
│   ├── findings_*.json    # JSON report
│   └── LATEST_REPORT.md   # Symlink to latest
├── screenshots/           # gowitness screenshots
└── logs/
    ├── orchestrator.log   # Main log
    ├── phase1.log         # Phase-specific logs
    ├── phase2.log
    └── status.txt         # Machine-readable status
```

---

## 🔧 Options

| Flag | Description | Default |
|------|-------------|---------|
| `-t TARGET` | Target domain | (required) |
| `-o OUTDIR` | Output directory | `./bounty_TARGET` |
| `-p PHASES` | Phases to run | `all` |
| `-r RATE` | Rate limit (ms) | `50` |
| `-T THREADS` | Parallel threads | `20` |
| `-s` | Skip dependency check | false |

---

## 🛠️ Required Tools

| Tool | Install | Required? |
|------|---------|-----------|
| assetfinder | `go install github.com/tomnomnom/assetfinder@latest` | ✅ |
| subfinder | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` | ✅ |
| httpx | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` | ✅ |
| gau | `go install github.com/lc/gau/v2/cmd/gau@latest` | ✅ |
| waybackurls | `go install github.com/tomnomnom/waybackurls@latest` | ✅ |
| katana | `go install github.com/projectdiscovery/katana/cmd/katana@latest` | ✅ |
| nuclei | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` | ✅ |
| dalfox | `go install github.com/hahwul/dalfox/v2@latest` | ✅ |
| gospider | `go install github.com/jaeles-project/gospider@latest` | ✅ |
| gowitness | `go install github.com/sensepost/gowitness@latest` | ✅ |
| sqlmap | `pip3 install sqlmap` | ✅ |
| naabu | `go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest` | optional |
| amass | `go install github.com/owasp-amass/amass/v4/...@master` | optional |
| chaos | `go install github.com/projectdiscovery/chaos-client/cmd/chaos@latest` | optional |
| ffuf | `go install github.com/ffuf/ffuf/v2@latest` | optional |
| paramspider | `pip3 install paramspider` | optional |

---

## 💻 Platform Support

| Platform | Status | Notes |
|----------|--------|-------|
| **ParrotOS** | ✅ Full | Recommended |
| **Kali Linux** | ✅ Full | Fully compatible |
| **Ubuntu 22.04+** | ✅ Full | All tools available |
| **Windows 11 (WSL2)** | ✅ Full | Install Ubuntu WSL2 (see below) |

### Windows 11 Setup (WSL2)

```powershell
# 1. Open PowerShell as Administrator
wsl --install -d Ubuntu-22.04

# 2. Set WSL2 as default
wsl --set-default-version 2

# 3. Open Ubuntu from Start Menu, then:
sudo apt update && sudo apt upgrade -y

# 4. Navigate to your pipeline (files accessible at /mnt/c/Users/...)
cd /mnt/c/Users/YourName/Downloads/bugbounty-pipeline

# 5. Run install
bash scripts/install_deps.sh

# 6. Run pipeline
bash scripts/orchestrator.sh example.com

# View HTML report: open in Windows browser
explorer.exe bounty_example.com/reports/index.html
```

---

## ⚙️ Configuration

Edit `config/config.yaml` to customize:

```yaml
pipeline:
  rate_limit: 50      # ms between requests
  threads: 20         # parallel threads
  timeout: 30         # seconds per request

nuclei:
  severity: "medium,high,critical"

httpx:
  threads: 100
  timeout: 10
```

---

## ⚠️ Legal Disclaimer

> This tool is for **authorized security testing only**.
> Always obtain written permission before scanning.
> The authors assume no liability for misuse.
> Never test against systems you don't own or have explicit permission to test.

---

## 📊 Example Output

```
╔═══════════════════════════════════════════════════════╗
║              PIPELINE EXECUTION SUMMARY               ║
╚═══════════════════════════════════════════════════════╝

  Target:        example.com
  Duration:      0h 45m 23s

  Results:
    Subdomains found:    247
    URLs discovered:     8,431
    Potential vulns:     12

  Phase Status:
    ✓ Phase 1: SUCCESS
    ✓ Phase 2: SUCCESS
    ✓ Phase 3: SUCCESS
    ✓ Phase 4: SUCCESS
    ✓ Phase 5: SUCCESS
    ✓ Phase 6: SUCCESS
    ✓ Phase 7: SUCCESS
```
