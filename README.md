# RASTT — Recon And Security Testing Tool

```
██████╗  █████╗ ███████╗████████╗████████╗
██╔══██╗██╔══██╗██╔════╝╚══██╔══╝╚══██╔══╝
██████╔╝███████║███████╗   ██║      ██║   
██╔══██╗██╔══██║╚════██║   ██║      ██║   
██║  ██║██║  ██║███████║   ██║      ██║   
╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝   ╚═╝      ╚═╝   
```

**Bug Bounty CLI Assistant — v1.0 | Linux (Kali/Ubuntu/Parrot)**

---

## ⚠ Legal Notice

**Only test targets you have explicit written authorization for.**
This tool is built for authorized bug bounty programs (HackerOne, Bugcrowd, Intigriti, etc.)
and signed penetration testing engagements. Unauthorized testing is illegal.

---

## Install

```bash
git clone <your-repo> ~/rastt   # or copy the folder
cd ~/rastt
chmod +x install.sh
./install.sh
```

The installer:
- Installs Python `requests` dependency
- Creates `/usr/local/bin/rastt` launcher
- Optionally installs common bug bounty tools (apt + Go)

**Requirements:** Python 3.8+, Linux

---

## Usage

```bash
rastt                          # Interactive mode
rastt -t example.com           # Jump straight to menu for target
rastt -t example.com --recon   # Run full recon immediately
rastt --payloads xss           # Dump XSS payloads
rastt --payloads sqli          # Dump SQLi payloads
rastt --payloads traversal     # Path traversal payloads
rastt --payloads ssrf          # SSRF payloads
rastt --payloads xxe           # XXE payloads
rastt --report                 # Launch report writer
rastt --check-tools            # Check which tools are installed
rastt -t example.com --outdir /tmp/test   # Custom output dir
```

---

## Menu Overview

```
── RECON ───────────────────────────────────
[1]  Full Recon  (Passive + Active + Subdomain Takeover)
[2]  Passive Recon only
[3]  Active Recon only

── PAYLOADS ────────────────────────────────
[4]  XSS Payloads
[5]  SQL Injection Payloads
[6]  Path Traversal Payloads
[7]  SSRF Payloads
[8]  XXE Payloads
[9]  Save payload category to wordlist file

── EXPLOIT METHODOLOGY ─────────────────────
[10] XSS Testing
[11] SQL Injection Testing
[12] IDOR Testing
[13] Authentication & Broken Auth Testing
[14] BOLA / API Auth Testing
[15] Source Code Analysis

── SESSIONS & REPORTS ──────────────────────
[16] Account Manager (create attacker + victim accounts)
[17] Write Bug Bounty Report
[18] Check installed tools
```

---

## Features

### Recon
| Feature | Tools |
|---|---|
| WHOIS / DNS | whois, dig |
| Subdomain enum | subfinder, amass, assetfinder |
| Live host check | httpx |
| Directory brute | dirsearch, gobuster, ffuf, feroxbuster |
| Parameter discovery | arjun, paramspider, ffuf |
| Port scanning | nmap (top1000, all ports, UDP, vuln scripts) |
| Wayback/GAU URLs | waybackurls, gau |
| Email/OSINT | theHarvester |
| Screenshots | gowitness, aquatone |
| Subdomain takeover | subjack, nuclei takeover templates |
| Google dorks | Auto-generated and saved to file |

### Payload Generator
| Type | Details |
|---|---|
| XSS | Basic, Stored (OOB callbacks), DOM-based, WAF bypass, Polyglot |
| SQLi | Error-based (MySQL/MSSQL/PostgreSQL), Boolean blind, Time-based, UNION, WAF bypass + sqlmap commands |
| Path Traversal | Linux, Windows, URL-encoded, null byte variants |
| SSRF | Cloud metadata, internal IP, alternative protocols |
| XXE | File read, OOB/SSRF via XXE |
| Open Redirect | Common parameter names + encoded variants |

All payload categories can be saved to wordlist files for use with ffuf/Burp.

### Exploit Methodology
Each module provides:
- **Manual checklist** covering all test cases
- **Exact tool commands** pre-filled with your target
- **Optional live execution** (where safe to do so)

| Module | Covers |
|---|---|
| XSS | All contexts, dalfox/XSStrike/kxss automation |
| SQLi | All types, sqlmap command generator |
| IDOR | Full two-account methodology, ffuf enumeration |
| Auth | Brute force, password reset, JWT attacks, sessions |
| BOLA/API | GraphQL introspection, API versioning, mass assignment |
| Source code | grep patterns, semgrep, bandit, trufflehog |

### Account Manager
- Creates attacker (Account A) + victim (Account B) accounts
- Optional auto-registration via HTTP POST to target API
- Captures session tokens and user IDs automatically
- Saves to `accounts.json` for session management

### Report Writer
- Guided interactive report creation
- Templates for: XSS, SQLi, IDOR, Path Traversal, Subdomain Takeover, Broken Auth, SSRF, Custom
- Auto-fills impact & remediation from templates
- CVSS severity guidance built-in
- Outputs: **Markdown** + **Plain text** + **JSON data**

---

## Session Output Structure

```
~/rastt_sessions/example_com_20250423_1430/
├── session.json
├── whois.txt
├── dns.txt
├── subdomains_passive.txt
├── live_subdomains.txt
├── nmap_top.txt
├── dirsearch.txt
├── dorks.txt
├── screenshots/
├── xss/
├── sqli/
├── idor/
├── accounts/
│   └── accounts.json
└── reports/
    ├── 20250423_1430_XSS_in_example_com.md
    └── 20250423_1430_XSS_in_example_com.txt
```

---

## Install Tools Manually

```bash
# APT
sudo apt install nmap gobuster ffuf sqlmap hydra john nikto theHarvester whatweb

# Go tools
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/hahwul/dalfox/v2@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/sensepost/gowitness@latest

# Add to PATH
echo 'export PATH=$PATH:$HOME/go/bin' >> ~/.bashrc && source ~/.bashrc

# Python
pip3 install arjun paramspider semgrep bandit --break-system-packages
```

---

## File Structure

```
rastt/
├── rastt.py              ← Entry point
├── install.sh            ← Installer
├── requirements.txt
├── README.md
└── modules/
    ├── __init__.py
    ├── cli.py            ← Menu & routing
    ├── colors.py         ← Display utilities
    ├── recon.py          ← Passive + active recon
    ├── payloads.py       ← All payload collections
    ├── exploit.py        ← Testing methodology
    ├── accounts.py       ← Account manager
    └── report.py         ← Report writer
```

---

*Built for ethical bug bounty hunters. Always test responsibly.*
