#!/bin/bash
# RASTT Installer — Kali / Ubuntu / Parrot Linux

set -e
CYAN='\033[96m'; GREEN='\033[92m'; YELLOW='\033[93m'; RED='\033[91m'
BOLD='\033[1m'; RESET='\033[0m'

echo -e "${CYAN}${BOLD}"
cat << 'BANNER'
██████╗  █████╗ ███████╗████████╗████████╗
██╔══██╗██╔══██╗██╔════╝╚══██╔══╝╚══██╔══╝
██████╔╝███████║███████╗   ██║      ██║   
██╔══██╗██╔══██║╚════██║   ██║      ██║   
██║  ██║██║  ██║███████║   ██║      ██║   
╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝   ╚═╝      ╚═╝   
BANNER
echo -e "${RESET}${YELLOW}  RASTT Installer${RESET}"

RASTT_DIR="$(cd "$(dirname "$0")" && pwd)"
echo -e "${CYAN}[*]${RESET} RASTT directory: $RASTT_DIR"

# Python dependency
echo -e "${CYAN}[*]${RESET} Installing Python dependencies..."
pip3 install requests --break-system-packages 2>/dev/null || pip3 install requests

# Make executable
chmod +x "$RASTT_DIR/rastt.py"

# Create global launcher
echo -e "${CYAN}[*]${RESET} Creating /usr/local/bin/rastt launcher..."
sudo tee /usr/local/bin/rastt > /dev/null << EOF
#!/bin/bash
python3 "$RASTT_DIR/rastt.py" "\$@"
EOF
sudo chmod +x /usr/local/bin/rastt

echo ""
echo -e "${GREEN}[+]${RESET} ${BOLD}RASTT installed!${RESET}"
echo ""
echo -e "  ${BOLD}Usage:${RESET}"
echo -e "  ${CYAN}rastt${RESET}                       Interactive menu"
echo -e "  ${CYAN}rastt -t example.com${RESET}        Target mode"
echo -e "  ${CYAN}rastt --payloads xss${RESET}        Show XSS payloads"
echo -e "  ${CYAN}rastt --payloads sqli${RESET}       Show SQLi payloads"
echo -e "  ${CYAN}rastt --payloads traversal${RESET}  Show path traversal"
echo -e "  ${CYAN}rastt --payloads ssrf${RESET}       Show SSRF payloads"
echo -e "  ${CYAN}rastt --payloads xxe${RESET}        Show XXE payloads"
echo -e "  ${CYAN}rastt --report${RESET}              Write a bug report"
echo -e "  ${CYAN}rastt --check-tools${RESET}         Check installed tools"
echo -e "  ${CYAN}rastt -t example.com --recon${RESET} Run full recon"
echo ""
echo -e "${YELLOW}[!]${RESET} Only test targets you have written authorization for."
echo ""

# Optional tool install
read -p "Install recommended bug bounty tools? (apt + Go tools) [y/N] " INSTALL_TOOLS
if [[ "$INSTALL_TOOLS" =~ ^[Yy]$ ]]; then
    echo -e "${CYAN}[*]${RESET} Installing apt tools..."
    sudo apt-get update -qq
    sudo apt-get install -y nmap gobuster ffuf sqlmap hydra john nikto theHarvester whatweb curl wget git 2>/dev/null || true
    # dirsearch via pip
    pip3 install dirsearch --break-system-packages 2>/dev/null || true

    echo ""
    if command -v go &>/dev/null; then
        echo -e "${CYAN}[*]${RESET} Installing Go-based tools..."
        GO_TOOLS=(
            "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
            "github.com/projectdiscovery/httpx/cmd/httpx@latest"
            "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
            "github.com/hahwul/dalfox/v2@latest"
            "github.com/tomnomnom/waybackurls@latest"
            "github.com/lc/gau/v2/cmd/gau@latest"
            "github.com/tomnomnom/assetfinder@latest"
            "github.com/sensepost/gowitness@latest"
        )
        for TOOL in "${GO_TOOLS[@]}"; do
            NAME=$(echo "$TOOL" | awk -F'/' '{print $NF}' | sed 's/@.*//')
            echo -ne "  Installing $NAME... "
            go install "$TOOL" 2>/dev/null && echo -e "${GREEN}done${RESET}" || echo -e "${RED}failed${RESET}"
        done
        echo ""
        echo -e "${YELLOW}[!]${RESET} Add Go binaries to PATH if not already:"
        echo -e "  echo 'export PATH=\$PATH:\$HOME/go/bin' >> ~/.bashrc && source ~/.bashrc"
    else
        echo -e "${YELLOW}[!]${RESET} Go not found. Install from https://go.dev/dl/ for Go tools."
    fi
fi

echo ""
echo -e "${GREEN}${BOLD}Done! Run: rastt${RESET}"
