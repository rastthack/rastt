"""RASTT - Main CLI (v1.1 — validated input, fixed domain prompt)"""

import argparse, os, sys, re
from datetime import datetime
from modules.colors import C, banner, section, success, info, warn, error, prompt
from modules.utils  import validate_domain, prompt_domain, tool_installed, INSTALL_HINTS


def session_dir(target: str) -> str:
    safe = re.sub(r'[^a-zA-Z0-9_\-]', '_', target)
    ts   = datetime.now().strftime("%Y%m%d_%H%M")
    return os.path.expanduser(f"~/rastt_sessions/{safe}_{ts}")


def confirm_auth(target: str) -> None:
    print(f"""
{C.RED}{C.BOLD}  ╔══════════════════════════════════════════╗
  ║      ⚠  AUTHORIZATION REQUIRED  ⚠      ║
  ╚══════════════════════════════════════════╝{C.RESET}

  Target: {C.YELLOW}{target}{C.RESET}

  {C.BOLD}Confirm ALL of the following before continuing:{C.RESET}
  {C.CYAN}1.{C.RESET} This domain is in an active bug bounty program scope
  {C.CYAN}2.{C.RESET} You have explicit written authorization to test it
  {C.CYAN}3.{C.RESET} You will NOT exfiltrate or store real user data
  {C.CYAN}4.{C.RESET} You will follow responsible disclosure guidelines
""")
    while True:
        ans = prompt("Type 'yes' to confirm all of the above (or 'no' to exit)").strip().lower()
        if ans in ("yes", "y"):
            success("Authorization confirmed.\n")
            return
        elif ans in ("no", "n", "q", "quit", "exit"):
            warn("Not confirmed. Exiting.")
            sys.exit(0)
        else:
            warn("Please type 'yes' or 'no'.")


def check_tools() -> None:
    import shutil
    section("INSTALLED TOOL CHECK")
    groups = {
        "Recon":       ["nmap","subfinder","amass","httpx","dnsx","assetfinder",
                        "waybackurls","gau","theHarvester","gowitness","dig","whois","curl"],
        "Dir/Param":   ["gobuster","ffuf","dirsearch","feroxbuster","arjun","paramspider"],
        "Exploits":    ["sqlmap","dalfox","nuclei","nikto","kxss"],
        "Auth/Crack":  ["hydra","medusa","john","hashcat"],
        "Secrets":     ["trufflehog","gitleaks","semgrep","bandit"],
        "Misc":        ["python3","go","git","wget","jq"],
    }
    installed_count = 0
    missing_count   = 0
    for grp, tools in groups.items():
        print(f"\n  {C.BOLD}{C.YELLOW}[ {grp} ]{C.RESET}")
        for t in tools:
            full_path = shutil.which(t)
            if full_path:
                print(f"    {C.GREEN}✓{C.RESET}  {t:<22} {C.DIM}{full_path}{C.RESET}")
                installed_count += 1
            else:
                hint = INSTALL_HINTS.get(t, "")
                print(f"    {C.RED}✗{C.RESET}  {t:<22} {C.DIM}not found in PATH{C.RESET}")
                if hint:
                    print(f"        {C.DIM}→ {hint}{C.RESET}")
                missing_count += 1
    print(f"\n  {C.GREEN}Installed: {installed_count}{C.RESET}  |  {C.RED}Missing: {missing_count}{C.RESET}")
    print(f"  {C.DIM}RASTT uses any tool already on your system — no re-downloading needed.{C.RESET}")


def menu(target: str, outdir: str) -> None:
    from modules.recon    import run_recon, passive_recon, active_recon
    from modules.exploit  import test_xss, test_sqli, test_idor, test_auth, test_bola, analyze_source
    from modules.payloads import (show_xss_payloads, show_sqli_payloads, show_traversal_payloads,
                                   show_ssrf_payloads, show_xxe_payloads, save_payloads)
    from modules.accounts import create_accounts
    from modules.report   import write_report

    while True:
        section(f"MAIN MENU  ▸  {target}")
        print(f"""
  {C.BOLD}── RECON ───────────────────────────────────{C.RESET}
  {C.CYAN}[1]{C.RESET}   Full Recon  (Passive + Active + Subdomain Takeover)
  {C.CYAN}[2]{C.RESET}   Passive Recon only
  {C.CYAN}[3]{C.RESET}   Active Recon only

  {C.BOLD}── PAYLOADS ────────────────────────────────{C.RESET}
  {C.CYAN}[4]{C.RESET}   XSS Payloads         (Basic, Stored, DOM, WAF Bypass, Polyglot)
  {C.CYAN}[5]{C.RESET}   SQL Injection Payloads (Error, Blind, Time, UNION, WAF Bypass)
  {C.CYAN}[6]{C.RESET}   Path Traversal Payloads
  {C.CYAN}[7]{C.RESET}   SSRF Payloads
  {C.CYAN}[8]{C.RESET}   XXE Payloads
  {C.CYAN}[9]{C.RESET}   Save payload category → wordlist file

  {C.BOLD}── EXPLOIT METHODOLOGY ─────────────────────{C.RESET}
  {C.CYAN}[10]{C.RESET}  XSS Testing          (checklist + auth session + dalfox)
  {C.CYAN}[11]{C.RESET}  SQL Injection Testing (checklist + sqlmap)
  {C.CYAN}[12]{C.RESET}  IDOR Testing          (two-account login + automated checks)
  {C.CYAN}[13]{C.RESET}  Authentication Testing (brute force, JWT, sessions)
  {C.CYAN}[14]{C.RESET}  BOLA / API Auth Testing
  {C.CYAN}[15]{C.RESET}  Source Code Analysis

  {C.BOLD}── SESSIONS & REPORTS ──────────────────────{C.RESET}
  {C.CYAN}[16]{C.RESET}  Account Manager      (create attacker + victim accounts)
  {C.CYAN}[17]{C.RESET}  Write Bug Report      (guided → Markdown + Text)
  {C.CYAN}[18]{C.RESET}  Check installed tools

  {C.CYAN}[0]{C.RESET}   Exit
""")
        choice = prompt("Select option [0-18]").strip()

        if   choice == "1":   run_recon(target, outdir)
        elif choice == "2":   passive_recon(target, outdir)
        elif choice == "3":   active_recon(target, outdir)
        elif choice == "4":   show_xss_payloads()
        elif choice == "5":   show_sqli_payloads()
        elif choice == "6":   show_traversal_payloads()
        elif choice == "7":   show_ssrf_payloads()
        elif choice == "8":   show_xxe_payloads()
        elif choice == "9":
            cats = "xss_basic  xss_stored  xss_waf  sqli_basic  sqli_time  sqli_union  sqli_waf  traversal  ssrf  open_redirect"
            info(f"Categories: {cats}")
            cat = prompt("Category name").strip()
            if not cat:
                warn("No category entered — cancelled.")
            else:
                dest = prompt(f"Output file [{outdir}/{cat}.txt]").strip() or f"{outdir}/{cat}.txt"
                os.makedirs(outdir, exist_ok=True)
                save_payloads(cat, dest)
        elif choice == "10":  test_xss(target,  f"{outdir}/xss")
        elif choice == "11":  test_sqli(target,  f"{outdir}/sqli")
        elif choice == "12":  test_idor(target,  f"{outdir}/idor")
        elif choice == "13":  test_auth(target,  f"{outdir}/auth")
        elif choice == "14":  test_bola(target,  f"{outdir}/bola")
        elif choice == "15":
            src = prompt("Source code directory (leave blank to skip)").strip() or None
            analyze_source(src, f"{outdir}/source")
        elif choice == "16":  create_accounts(target, f"{outdir}/accounts")
        elif choice == "17":  write_report(f"{outdir}/reports")
        elif choice == "18":  check_tools()
        elif choice == "0":
            print(f"\n  {C.GREEN}Session directory: {outdir}{C.RESET}")
            print(f"  {C.DIM}Good hunting. Report responsibly.{C.RESET}\n")
            sys.exit(0)
        else:
            warn(f"Invalid option '{choice}' — please choose 0–18.")


def show_help() -> None:
    """Print the full RASTT help reference page."""
    banner()
    print(f"""{C.CYAN}{C.BOLD}
  ╔══════════════════════════════════════════════════════════════╗
  ║                   RASTT  COMMAND REFERENCE                   ║
  ║           Recon And Security Testing Tool  v1.1              ║
  ╚══════════════════════════════════════════════════════════════╝
{C.RESET}
{C.BOLD}  USAGE{C.RESET}
      rastt [OPTIONS]

{C.BOLD}  ── FLAGS & OPTIONS ────────────────────────────────────────────{C.RESET}

  {C.CYAN}-t, --target  <domain>{C.RESET}
        Specify the target domain directly (skips the interactive prompt).
        The domain is validated — flags or invalid strings are rejected.

        {C.DIM}Example:  rastt -t example.com
                  rastt -t sub.target.io{C.RESET}

  {C.CYAN}--recon{C.RESET}
        Combined with -t, starts a full recon pipeline immediately
        (Passive + Active + Subdomain Takeover) without entering the menu.
        All results are saved to ~/rastt_sessions/<target>_<timestamp>/

        {C.DIM}Example:  rastt -t example.com --recon{C.RESET}

  {C.CYAN}--payloads  <type>{C.RESET}
        Instantly dump a payload list to the terminal. No target needed.
        Useful for quickly grabbing payloads to paste into Burp Suite.

        {C.YELLOW}Types available:{C.RESET}
          {C.GREEN}xss{C.RESET}          Basic, Stored, DOM, WAF Bypass, Polyglot
          {C.GREEN}sqli{C.RESET}         Error-based, Blind Boolean, Time-based, UNION, WAF Bypass
          {C.GREEN}traversal{C.RESET}    Linux/Windows targets, URL-encoded, Null byte variants
          {C.GREEN}ssrf{C.RESET}         Cloud metadata, Internal IP, Protocol variants
          {C.GREEN}xxe{C.RESET}          File read, OOB/SSRF via XML External Entity

        {C.DIM}Example:  rastt --payloads xss
                  rastt --payloads sqli
                  rastt --payloads traversal{C.RESET}

  {C.CYAN}--report{C.RESET}
        Launch the interactive bug bounty report writer. Guides you through
        severity, steps to reproduce, impact, remediation. Outputs both
        a Markdown (.md) and plain text (.txt) report.

        {C.DIM}Example:  rastt --report
                  rastt -t example.com --report  (saves inside session dir){C.RESET}

  {C.CYAN}--check-tools{C.RESET}
        Scan your local PATH and show which tools are installed vs missing.
        For missing tools, shows the exact install command.
        RASTT automatically uses any tool already on your system.

        {C.DIM}Example:  rastt --check-tools{C.RESET}

  {C.CYAN}--outdir  <path>{C.RESET}
        Override the default session output directory.

        {C.DIM}Example:  rastt -t example.com --outdir /tmp/mytest{C.RESET}

  {C.CYAN}-h, --help{C.RESET}
        Show this help page.

{C.BOLD}  ── INTERACTIVE MENU (18 modules) ──────────────────────────────{C.RESET}

  When launched with just a target, RASTT opens a numbered menu.
  Type the number and press Enter to run any module.

  {C.BOLD}RECON{C.RESET}
  {C.CYAN}[1]{C.RESET}  Full Recon         Runs modules 2 + 3 + subdomain takeover in sequence
  {C.CYAN}[2]{C.RESET}  Passive Recon      WHOIS, DNS, crt.sh, subfinder, amass, waybackurls,
                         GAU, assetfinder, theHarvester, Google dorks
  {C.CYAN}[3]{C.RESET}  Active Recon       httpx live probe, nmap port scan, dirsearch/gobuster/
                         ffuf dir brute, paramspider/arjun param discovery,
                         vhost fuzzing, gowitness screenshots

  {C.BOLD}PAYLOAD GENERATOR{C.RESET}
  {C.CYAN}[4]{C.RESET}  XSS Payloads       Basic/reflected, stored (OOB callbacks), DOM-based,
                         WAF bypass, polyglot — ready to paste into Burp
  {C.CYAN}[5]{C.RESET}  SQLi Payloads      Error-based (MySQL/MSSQL/PostgreSQL), boolean blind,
                         time-based blind, UNION-based, WAF bypass + sqlmap commands
  {C.CYAN}[6]{C.RESET}  Path Traversal     Linux targets, Windows targets, URL-encoded variants,
                         double-encoded, null byte suffixes
  {C.CYAN}[7]{C.RESET}  SSRF Payloads      AWS/GCP/Azure metadata, 127.0.0.1 variants,
                         dict/gopher/file protocol payloads
  {C.CYAN}[8]{C.RESET}  XXE Payloads       File read via entity, OOB exfil via DTD, SSRF via XXE
  {C.CYAN}[9]{C.RESET}  Save to File       Save any payload category as a wordlist file
                         (for use with ffuf, Burp Intruder, etc.)

  {C.BOLD}EXPLOIT METHODOLOGY{C.RESET}
  {C.CYAN}[10]{C.RESET} XSS Testing        Manual checklist + optional authenticated session
                         (login first, then run dalfox/kxss/nuclei with your token)
  {C.CYAN}[11]{C.RESET} SQLi Testing       Manual checklist + interactive sqlmap launcher
                         (set level, risk, cookie, tamper scripts)
  {C.CYAN}[12]{C.RESET} IDOR Testing       Two-account method — enter credentials for Account A
                         (attacker) and Account B (victim), RASTT logs both in,
                         then runs automated cross-account HTTP checks with curl/requests
  {C.CYAN}[13]{C.RESET} Auth Testing       Brute force (hydra), password reset flaws,
                         JWT attacks (alg:none, RS256→HS256, secret crack), session mgmt
  {C.CYAN}[14]{C.RESET} BOLA/API Testing   GraphQL introspection, API endpoint discovery,
                         version confusion (/v1/ vs /v2/), mass assignment
  {C.CYAN}[15]{C.RESET} Source Code        Grep patterns for secrets/hardcoded creds,
                         runs semgrep, bandit, trufflehog on local source paths

  {C.BOLD}SESSIONS & REPORTS{C.RESET}
  {C.CYAN}[16]{C.RESET} Account Manager    Create attacker + victim accounts via HTTP,
                         captures tokens/user IDs, saves to accounts.json
  {C.CYAN}[17]{C.RESET} Report Writer      Guided template for XSS, SQLi, IDOR, Path Traversal,
                         Subdomain Takeover, Broken Auth, SSRF, Custom.
                         Auto-fills impact + remediation. Outputs .md + .txt
  {C.CYAN}[18]{C.RESET} Check Tools        Same as rastt --check-tools

{C.BOLD}  ── WORKFLOW EXAMPLES ───────────────────────────────────────────{C.RESET}

  {C.YELLOW}# Start a full bug bounty engagement:{C.RESET}
  rastt -t target.com
    → [1] Full Recon        (discover all attack surface)
    → [16] Account Manager  (create two test accounts)
    → [12] IDOR Testing     (login both accounts, run checks)
    → [10] XSS Testing      (authenticated scan with your session)
    → [17] Write Report     (generate .md report when done)

  {C.YELLOW}# Quick payload grab during Burp testing:{C.RESET}
  rastt --payloads sqli        → paste time-based payloads into Burp Repeater
  rastt --payloads traversal   → save to file, load in Burp Intruder

  {C.YELLOW}# Recon only (no menu):{C.RESET}
  rastt -t target.com --recon

  {C.YELLOW}# Write a report without targeting anything:{C.RESET}
  rastt --report

  {C.YELLOW}# Check what tools are installed on your system:{C.RESET}
  rastt --check-tools

{C.BOLD}  ── SESSION OUTPUT STRUCTURE ────────────────────────────────────{C.RESET}

  {C.DIM}~/rastt_sessions/target_com_20250423_1430/
  ├── session.json            target + timestamp metadata
  ├── whois.txt / dns_*.txt   passive recon output
  ├── all_subdomains.txt      merged deduplicated subdomains
  ├── live_subdomains.txt     httpx-verified live hosts
  ├── nmap_top1000.txt        port scan results
  ├── dirsearch.txt           directory brute output
  ├── screenshots/            gowitness/aquatone screenshots
  ├── xss/                    dalfox, kxss, nuclei XSS output
  ├── sqli/                   sqlmap output
  ├── idor/                   cross-account test results
  ├── accounts/accounts.json  test account credentials + tokens
  └── reports/                .md and .txt bug bounty reports{C.RESET}

{C.BOLD}  ── SUPPORTED TOOLS (auto-detected from PATH) ──────────────────{C.RESET}

  {C.DIM}Recon:    nmap subfinder amass httpx dnsx assetfinder waybackurls
            gau theHarvester gowitness aquatone dig whois curl
  Dir:      dirsearch gobuster ffuf feroxbuster
  Params:   arjun paramspider
  Exploits: sqlmap dalfox nuclei nikto kxss
  Auth:     hydra medusa john hashcat jwt_tool
  Secrets:  trufflehog gitleaks semgrep bandit
  All tools are used if installed — nothing is re-downloaded.{C.RESET}

{C.RED}  ⚠  Always test only targets you have explicit written authorization for.{C.RESET}
    """)


def main() -> None:
    # ── Intercept -h / --help before argparse strips the banner ────────────
    if "-h" in sys.argv or "--help" in sys.argv:
        show_help()
        sys.exit(0)

    banner()

    parser = argparse.ArgumentParser(
        description="RASTT — Recon And Security Testing Tool",
        add_help=False,          # we handle help ourselves above
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-h", "--help",
                        action="store_true",
                        help="Show this help message and exit")
    parser.add_argument("-t", "--target",
                        help="Target domain (e.g. example.com)")
    parser.add_argument("--recon",
                        action="store_true",
                        help="Run full recon immediately after target validation")
    parser.add_argument("--payloads",
                        metavar="TYPE",
                        choices=["xss","sqli","traversal","ssrf","xxe"],
                        help="Dump payloads: xss | sqli | traversal | ssrf | xxe")
    parser.add_argument("--report",
                        action="store_true",
                        help="Launch report writer")
    parser.add_argument("--check-tools",
                        action="store_true",
                        help="Check tool availability")
    parser.add_argument("--outdir",
                        help="Custom output directory")
    args = parser.parse_args()

    # ── Non-target commands (no domain needed) ──────────────────────────────
    if args.check_tools:
        check_tools()
        sys.exit(0)

    if args.payloads:
        from modules.payloads import (show_xss_payloads, show_sqli_payloads,
                                       show_traversal_payloads, show_ssrf_payloads,
                                       show_xxe_payloads)
        {
            "xss":       show_xss_payloads,
            "sqli":      show_sqli_payloads,
            "traversal": show_traversal_payloads,
            "ssrf":      show_ssrf_payloads,
            "xxe":       show_xxe_payloads,
        }[args.payloads]()
        sys.exit(0)

    if args.report and not args.target:
        from modules.report import write_report
        write_report(args.outdir or os.path.expanduser("~/rastt_sessions/reports"))
        sys.exit(0)

    # ── Resolve + validate target ────────────────────────────────────────────
    if args.target:
        target = validate_domain(args.target)
        if not target:
            error(f"Invalid target supplied: '{args.target}'")
            info("Supply a real domain, e.g.  rastt -t example.com")
            sys.exit(1)
    else:
        # Interactive loop — rejects flags, garbage, empty strings
        target = prompt_domain()

    confirm_auth(target)

    outdir = args.outdir or session_dir(target)
    os.makedirs(outdir, exist_ok=True)
    info(f"Session directory: {outdir}\n")

    if args.recon:
        from modules.recon import run_recon
        run_recon(target, outdir)
        sys.exit(0)

    if args.report:
        from modules.report import write_report
        write_report(f"{outdir}/reports")
        sys.exit(0)

    menu(target, outdir)
