<div align="center">

```
██████╗  █████╗ ███████╗████████╗████████╗
██╔══██╗██╔══██╗██╔════╝╚══██╔══╝╚══██╔══╝
██████╔╝███████║███████╗   ██║      ██║
██╔══██╗██╔══██║╚════██║   ██║      ██║
██║  ██║██║  ██║███████║   ██║      ██║
╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝   ╚═╝      ╚═╝
```

# RASTT — Recon And Security Testing Tool

**A Python CLI bug bounty assistant built for real-world hunters**

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Kali%20%7C%20Parrot%20%7C%20Ubuntu-orange?style=flat-square&logo=linux&logoColor=white)
![Version](https://img.shields.io/badge/Version-1.2-blueviolet?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Made by](https://img.shields.io/badge/Made%20by-rastthack-red?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)

*Built and maintained by [rastthack](https://github.com/rastthack)*

</div>

---

## Why I Built This

Honestly, I was tired of it. Every time I started a new target I was jumping between 6 terminals, copy-pasting payloads from old notes, forgetting whether I already ran subfinder or not, and spending more time organizing stuff than actually hunting.

So I built RASTT. It's my personal bug bounty workflow turned into a CLI tool. It doesn't auto-exploit anything — I hate tools that do stuff without you understanding what's happening. Instead it guides you through every phase, uses whatever tools you already have installed on your system, keeps everything in organized session folders, and even helps you write the final report.

It's opinionated because it's built the way *I* hunt. But the structure is clean enough that you can add your own stuff to it.

---

## ⚠️ Read This First

> **RASTT is for authorized security testing only.**
>
> Every time you start a session, RASTT forces you to confirm that the target is in scope on a bug bounty platform (HackerOne, Bugcrowd, Intigriti, etc.) or that you have a signed authorization. It won't proceed without that confirmation.
>
> Testing systems without permission is illegal everywhere. I built this for ethical hunting and I take zero responsibility for misuse.

---

## Features

| Module | What It Does |
|---|---|
| 🔍 **Passive Recon** | WHOIS, DNS enum, crt.sh, subfinder, amass, waybackurls, GAU, theHarvester, Google dorks |
| 🎯 **Active Recon** | nmap port scan, dir bruting (dirsearch/gobuster/ffuf), param discovery (arjun/paramspider), vhost fuzzing, screenshots |
| 🌐 **Subdomain Takeover** | subjack, nuclei takeover templates, CNAME record checker |
| 💉 **XSS Testing** | Payload generator + dalfox/kxss/nuclei + authenticated session support |
| 🗄️ **SQL Injection** | Full payload suite (MySQL/MSSQL/PostgreSQL) + interactive sqlmap launcher |
| 🔓 **IDOR Testing** | Two-account login method — real HTTP cross-account checks with curl/requests |
| 🔑 **Auth Testing** | Hydra brute force, JWT attacks, password reset analysis, session management |
| 🌀 **BOLA / API** | GraphQL introspection, API endpoint discovery, version confusion, mass assignment |
| 🔎 **Source Code Scan** | grep patterns, semgrep, bandit, trufflehog for secrets and vulns |
| 👤 **Account Manager** | HTTP auto-registration, token capture, dual-account session setup |
| 📝 **Report Writer** | Guided structured report → Markdown + plain text output with CVSS guidance |
| 🛠️ **Tool Detection** | Scans your PATH — uses anything already installed, never re-downloads |

---

## Installation

### Requirements

- Python 3.8 or higher
- Linux (Kali Linux, Parrot OS, or Ubuntu recommended)
- `pip3` for Python dependencies
- `go` for Go-based tools (optional but recommended)

### Clone & Install

```bash
git clone https://github.com/rastthack/rastt.git
cd rastt
chmod +x install.sh
./install.sh
```

The installer handles everything:

- Installs the `requests` Python library
- Creates a global `rastt` command at `/usr/local/bin/rastt`
- Optionally installs common bug bounty tools (apt packages + Go binaries)

### Manual Install

If you prefer to do it yourself:

```bash
git clone https://github.com/rastthack/rastt.git
cd rastt
pip3 install requests --break-system-packages
chmod +x rastt.py

# Create a launcher manually
echo "alias rastt='python3 $(pwd)/rastt.py'" >> ~/.bashrc
source ~/.bashrc
```

---

## Quick Start

```bash
# Just run it — it'll ask for the target
rastt

# Or give it a target directly
rastt -t example.com
```

That's it. The menu opens and you pick what you want to do.

---

## All Commands

```bash
rastt                             # Interactive mode, prompts for target
rastt -t <domain>                 # Set target, jump straight to menu
rastt -t <domain> --recon         # Run full recon pipeline immediately
rastt --payloads xss              # Dump XSS payloads to terminal
rastt --payloads sqli             # Dump SQLi payloads to terminal
rastt --payloads traversal        # Dump path traversal payloads
rastt --payloads ssrf             # Dump SSRF payloads
rastt --payloads xxe              # Dump XXE payloads
rastt --report                    # Launch report writer standalone
rastt --check-tools               # See installed vs missing tools
rastt --outdir /path/to/dir       # Use a custom output directory
rastt -h / --help                 # Full help reference page
```

---

## Full Engagement Workflow

This is my actual process, step by step.

### Phase 1 — Start the Session

```bash
rastt -t target.com
```

RASTT validates the domain (it actually rejects garbage input and flags — so `rastt --help` typed as a target gets rejected properly), asks for authorization confirmation, and opens the menu.

---

### Phase 2 — Recon

Select `[1] Full Recon` from the menu. This runs three phases back to back.

#### 2A — Passive Recon

Everything that doesn't directly touch the server:

- WHOIS lookup and full DNS enumeration (A, MX, NS, TXT records + zone transfer attempt)
- Certificate transparency via crt.sh — great for finding hidden subdomains
- Subdomain enumeration using subfinder, amass, and assetfinder — results merged and deduplicated into one clean list
- Wayback Machine and GAU for historical URLs — find old endpoints that still work
- theHarvester for email addresses and OSINT
- Auto-generated Google dork list saved to file so you can paste directly into Google

#### 2B — Active Recon

Direct interaction with the target:

- httpx to probe which subdomains are actually alive right now
- nmap top-1000 ports with service version detection and vuln scripts (option to run full 65535 port scan too)
- Directory/file bruting — uses dirsearch, gobuster, ffuf, or feroxbuster, whichever is installed
- Parameter discovery with paramspider and arjun — finds hidden GET/POST parameters
- Virtual host fuzzing with ffuf to find hidden subdomains not in DNS
- gowitness or aquatone screenshots of every live host — useful for quick triage

#### 2C — Subdomain Takeover Check

- Runs subjack and nuclei takeover templates against the full subdomain list
- Does CNAME record checks — looks for records pointing to AWS S3, GitHub Pages, Heroku, Fastly, Azure, Zendesk, etc. that haven't been claimed

> All output is automatically saved to `~/rastt_sessions/target_com_TIMESTAMP/`

---

### Phase 3 — Set Up Test Accounts

Select `[16] Account Manager`.

For vulnerability testing (especially IDOR and auth) you need two accounts. RASTT handles this by:

1. Asking for **Account A** credentials (your attacker account)
2. Asking for **Account B** credentials (your victim account)
3. Optionally attempting HTTP auto-registration if you provide the `/api/auth/register` endpoint
4. Automatically capturing session tokens, cookies, and user IDs from the responses
5. Saving everything to `accounts/accounts.json` for the session

If the accounts already exist, just paste in the credentials. The auto-registration is just a time-saver.

---

### Phase 4 — Vulnerability Testing

#### IDOR — `[12]`

This module is the thing I spent the most time on. The two-account flow works like this:

1. You provide credentials for Account A (attacker) and Account B (victim)
2. RASTT logs both accounts in via HTTP POST to the login endpoint you specify
3. You list the API endpoints where object IDs appear — like `/api/user/{id}/profile`, `/api/orders/{id}`, `/api/files/{id}/download`
4. RASTT runs cross-account GET, POST, PUT requests automatically — using Account A's session token to access Account B's resource IDs
5. It flags any 200 responses where the victim's data (email address or user ID) appears in the response body
6. Then runs the reverse check — Account B's token trying to access Account A's data
7. All results get saved to `idor/idor_results.txt`

It won't catch every IDOR — nothing replaces manual Burp testing — but it handles the boring repetitive part automatically.

#### XSS — `[10]`

You can run this with or without authentication. If you choose authenticated mode:

1. RASTT logs in with your test account
2. Passes the `Authorization: Bearer` header (or cookie) automatically to dalfox, kxss, and nuclei
3. This is important for testing XSS in areas that are behind login

Also runs kxss on wayback URL parameters and nuclei XSS templates against the target.

#### SQLi — `[11]`

Interactive sqlmap launcher. You enter the URL with parameter, set level and risk, add cookies if needed, and pick tamper scripts. RASTT builds the command and runs it. Also shows the full manual payload reference if you want to test in Burp Repeater yourself.

#### Auth Testing — `[13]`

- Hydra brute force with guided setup (asks for login path, field names, failure string, wordlist)
- JWT attack commands — alg:none, RS256→HS256 confusion, HS256 secret cracking
- Password reset testing checklist — Host header injection, token reuse, expiry checks
- Session management checklist — cookie flags, fixation, logout invalidation

#### BOLA / API — `[14]`

- Tests GraphQL introspection (if it's enabled, that's already a finding)
- Runs ffuf against API endpoint wordlists to discover undocumented endpoints
- Nuclei API exposure templates
- Checklist for version confusion, mass assignment, method switching

#### Source Code Analysis — `[15]`

Point it at a local directory and it will:

- Grep for hardcoded passwords, API keys, sensitive comments, SQL concatenation, eval() calls, weak crypto usage, shell execution
- Run semgrep with the auto config
- Run bandit for Python security issues
- Run trufflehog for credential scanning

---

### Phase 5 — Write the Report

Select `[17] Report Writer`.

It asks you everything in order:

- Target and program name
- Vulnerability type — picks from XSS, SQLi, IDOR, Path Traversal, Subdomain Takeover, Broken Auth, SSRF, or Custom
- Severity with CVSS guidance printed right there so you pick the right level
- Affected endpoint and parameter
- A summary paragraph
- Steps to reproduce (numbered, one at a time)
- Proof of concept payload or description
- Impact — auto-filled from templates for known vuln types, you can override
- Remediation — same, template + override option
- HTTP request/response snippets
- Screenshot file paths
- References — OWASP and CWE auto-populated

Outputs a proper `.md` file for HackerOne/Bugcrowd, a `.txt` version, and raw `report_data.json`.

---

## Payload Reference

Quick access to payloads without opening a session:

```bash
rastt --payloads xss
rastt --payloads sqli
```

| Type | What's Included |
|---|---|
| `xss` | Basic/Reflected, Stored (OOB callbacks), DOM-based, WAF Bypass, Polyglot |
| `sqli` | Error-based (MySQL/MSSQL/PostgreSQL), Boolean Blind, Time-based, UNION-based, WAF Bypass + sqlmap commands |
| `traversal` | Linux targets, Windows targets, URL-encoded, double-encoded, null byte suffix variants |
| `ssrf` | AWS/GCP/Azure metadata, 127.0.0.1 variants, IPv6, dict/gopher/file protocol payloads |
| `xxe` | File read via entity, OOB exfil via external DTD, SSRF via XXE |

You can also save any category as a wordlist file from inside the menu (`[9]`) for use with ffuf or Burp Intruder.

---

## Tool Detection

RASTT uses `shutil.which()` to scan your entire PATH before running anything. If a tool is installed, it uses it. If it's not, it skips it and shows you the install command. Nothing gets re-downloaded.

```bash
rastt --check-tools
```

This shows a table of every supported tool — ✓ installed with full path, or ✗ missing with the install command.

### Tools RASTT Supports

```
Recon:     nmap  subfinder  amass  httpx  dnsx  assetfinder
           waybackurls  gau  theHarvester  gowitness  aquatone  dig  whois

Dir/Param: gobuster  ffuf  dirsearch  feroxbuster  arjun  paramspider

Exploits:  sqlmap  dalfox  nuclei  nikto  kxss  XSStrike  subjack

Auth:      hydra  medusa  john  hashcat  jwt_tool

Secrets:   trufflehog  gitleaks  semgrep  bandit
```

### Install Everything

```bash
# APT packages
sudo apt install nmap gobuster ffuf sqlmap hydra john nikto theHarvester whatweb dirsearch seclists

# Go tools (requires Go: https://go.dev/dl/)
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/hahwul/dalfox/v2@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/sensepost/gowitness@latest
go install github.com/haccer/subjack@latest
go install github.com/Emoe/kxss@latest

# Python tools
pip3 install arjun paramspider semgrep bandit --break-system-packages

# Add Go bin to PATH
echo 'export PATH=$PATH:$HOME/go/bin' >> ~/.bashrc && source ~/.bashrc
```

---

## Session Output Structure

Every target gets its own folder automatically:

```
~/rastt_sessions/
└── target_com_20250423_1430/
    │
    ├── session.json                    # Target + start time metadata
    │
    ├── whois.txt                       # WHOIS data
    ├── dns_any.txt / dns_a.txt         # DNS records
    ├── crt_sh_subdomains.txt           # Certificate transparency subs
    ├── subfinder.txt                   # Subfinder output
    ├── amass_passive.txt               # Amass passive enum
    ├── assetfinder.txt                 # Assetfinder output
    ├── all_subdomains.txt              # Merged + deduped subdomain list
    ├── live_subdomains.txt             # httpx-verified live hosts
    ├── wayback_urls.txt                # Wayback Machine URLs
    ├── gau_urls.txt                    # GAU historical URLs
    ├── nmap_top1000.txt                # Port scan results
    ├── nmap_vuln.txt                   # Nmap vuln script output
    ├── dirsearch.txt                   # Directory brute results
    ├── arjun.json                      # Parameter discovery
    ├── paramspider.txt                 # Paramspider output
    ├── dorks.txt                       # Generated Google dorks
    ├── takeover_subjack.txt            # Subdomain takeover results
    ├── cname_records.txt               # CNAME record analysis
    │
    ├── screenshots/                    # gowitness/aquatone screenshots
    │
    ├── xss/
    │   ├── dalfox.txt
    │   ├── kxss.txt
    │   └── nuclei_xss.txt
    │
    ├── sqli/
    │   └── sqlmap/
    │
    ├── idor/
    │   ├── idor_sessions.json          # Account A + B tokens
    │   └── idor_results.txt            # Cross-account test results
    │
    ├── auth/
    │   └── hydra.txt
    │
    ├── source/
    │   ├── source_scan.txt
    │   ├── semgrep.txt
    │   └── trufflehog.json
    │
    ├── accounts/
    │   └── accounts.json               # Test credentials + captured tokens
    │
    └── reports/
        ├── 20250423_1430_XSS_in_target_com.md
        ├── 20250423_1430_XSS_in_target_com.txt
        └── report_data.json
```

---

## Project Structure

```
rastt/
├── rastt.py              # Entry point
├── install.sh            # Setup script
├── requirements.txt      # pip dependencies
├── README.md
└── modules/
    ├── __init__.py
    ├── cli.py            # Menu system, argument parsing, --help page
    ├── colors.py         # Terminal color utilities
    ├── utils.py          # Input validation, tool detection, HTTP login helpers
    ├── recon.py          # Passive + active recon pipeline
    ├── payloads.py       # All payload collections
    ├── exploit.py        # Vulnerability testing methodology
    ├── accounts.py       # Account creation and session management
    └── report.py         # Report writer
```

---

## Roadmap

Things I want to add:

- [ ] Nuclei custom template runner from inside the menu
- [ ] CSRF detection module
- [ ] HTTP request smuggling (CL.TE / TE.CL) checks
- [ ] Auto scope validation — import scope JSON from HackerOne/Bugcrowd
- [ ] CVE lookup for service versions found by nmap
- [ ] HTML report with embedded screenshots
- [ ] Built-in JWT decoder and claim inspector
- [ ] Burp Suite project file export

---

## Contributing

PRs are welcome. If you find a bug, open an issue and include the full terminal output. If you want to add a module or payload category, fork it, follow the same structure as existing modules, and send a PR.

For major changes open an issue first so we can discuss it.

---

## Disclaimer

This tool is provided for **educational purposes and authorized security testing only**. I'm not responsible for how you use it. Only test systems you have explicit permission to test.

---

## Author

Made by **rastthack**

> *"The best recon is the one you actually ran."*

---

<div align="center">

If RASTT helped you find a bug — drop a ⭐ on the repo, it means a lot.

</div>
