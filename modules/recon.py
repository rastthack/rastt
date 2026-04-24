"""
RASTT - Recon Module (v1.1)
Uses whatever recon tools are locally installed — no forced downloads.
Each task checks shutil.which() before running.
"""

import os, json
from datetime import datetime
from modules.colors  import C, section, success, info, warn, cmd, prompt
from modules.utils   import require_tool, run_cmd, prompt_url, validate_domain


# ─────────────────────────────────────────────────────────────────────────────
# PASSIVE RECON
# ─────────────────────────────────────────────────────────────────────────────

def passive_recon(target: str, outdir: str) -> None:
    section("PHASE 1A — PASSIVE RECON")
    os.makedirs(outdir, exist_ok=True)

    # ── WHOIS ────────────────────────────────────────────────────────────────
    if require_tool("whois"):
        run_cmd(f"whois {target}", outfile=f"{outdir}/whois.txt")
    else:
        cmd(f"whois {target}")

    # ── DNS records ──────────────────────────────────────────────────────────
    if require_tool("dig"):
        run_cmd(f"dig ANY {target} +noall +answer", outfile=f"{outdir}/dns_any.txt")
        run_cmd(f"dig A {target} +short",           outfile=f"{outdir}/dns_a.txt")
        run_cmd(f"dig MX {target} +short",          outfile=f"{outdir}/dns_mx.txt")
        run_cmd(f"dig NS {target} +short",          outfile=f"{outdir}/dns_ns.txt")
        run_cmd(f"dig TXT {target} +short",         outfile=f"{outdir}/dns_txt.txt")
        # Zone transfer attempt (rarely works but worth trying)
        servers_out = run_cmd(f"dig NS {target} +short")
        for ns in servers_out.strip().splitlines():
            ns = ns.strip().rstrip(".")
            if ns:
                run_cmd(f"dig @{ns} {target} AXFR", outfile=f"{outdir}/zone_transfer_{ns}.txt")
    else:
        warn("dig not found — skipping DNS enum (install: apt install dnsutils)")

    # ── Certificate transparency ──────────────────────────────────────────────
    if require_tool("curl"):
        run_cmd(
            f"curl -s 'https://crt.sh/?q=%.{target}&output=json' "
            f"| python3 -c \"import sys,json; data=json.load(sys.stdin); "
            f"[print(e.get('name_value','')) for e in data]\" 2>/dev/null | sort -u",
            outfile=f"{outdir}/crt_sh_subdomains.txt"
        )

    # ── Subfinder ─────────────────────────────────────────────────────────────
    if require_tool("subfinder"):
        run_cmd(f"subfinder -d {target} -silent -o {outdir}/subfinder.txt")
    else:
        cmd(f"subfinder -d {target} -silent")

    # ── Amass (passive only, no brute) ────────────────────────────────────────
    if require_tool("amass"):
        run_cmd(f"amass enum -passive -d {target} -o {outdir}/amass_passive.txt", timeout=180)
    else:
        cmd(f"amass enum -passive -d {target}")

    # ── Assetfinder ───────────────────────────────────────────────────────────
    if require_tool("assetfinder"):
        run_cmd(f"assetfinder --subs-only {target}", outfile=f"{outdir}/assetfinder.txt")
    else:
        cmd(f"assetfinder --subs-only {target}")

    # ── Wayback URLs ─────────────────────────────────────────────────────────
    if require_tool("waybackurls"):
        run_cmd(f"echo {target} | waybackurls", outfile=f"{outdir}/wayback_urls.txt")
    else:
        cmd(f"echo {target} | waybackurls")

    # ── GAU ──────────────────────────────────────────────────────────────────
    if require_tool("gau"):
        run_cmd(f"gau {target} --o {outdir}/gau_urls.txt")
    else:
        cmd(f"gau {target}")

    # ── theHarvester ─────────────────────────────────────────────────────────
    harvester = require_tool("theHarvester") or require_tool("theharvester")
    if harvester:
        tool_name = "theHarvester" if require_tool("theHarvester") else "theharvester"
        run_cmd(
            f"{tool_name} -d {target} -b google,bing,crtsh,certspotter -f {outdir}/harvester",
            timeout=120
        )
    else:
        cmd(f"theHarvester -d {target} -b google,bing,crtsh")

    # ── Merge & dedupe all subdomains ─────────────────────────────────────────
    _merge_subdomains(target, outdir)

    # ── Google Dorks ─────────────────────────────────────────────────────────
    _print_dorks(target, outdir)


def _merge_subdomains(target: str, outdir: str) -> None:
    """Merge all subdomain files into one deduped list."""
    sources = [
        f"{outdir}/subfinder.txt",
        f"{outdir}/amass_passive.txt",
        f"{outdir}/assetfinder.txt",
        f"{outdir}/crt_sh_subdomains.txt",
    ]
    all_subs = set()
    for src in sources:
        if os.path.exists(src):
            with open(src) as f:
                for line in f:
                    line = line.strip().lower()
                    if line and target in line:
                        all_subs.add(line)
    if all_subs:
        merged = f"{outdir}/all_subdomains.txt"
        with open(merged, "w") as f:
            f.write("\n".join(sorted(all_subs)))
        success(f"Merged {len(all_subs)} unique subdomains → {merged}")
    else:
        info("No subdomains collected yet (tools may not be installed).")


def _print_dorks(target: str, outdir: str) -> None:
    section("Google Dork Suggestions")
    dorks = [
        f"site:{target}",
        f"site:{target} inurl:admin",
        f"site:{target} inurl:login",
        f"site:{target} inurl:register",
        f"site:{target} inurl:api",
        f"site:{target} inurl:debug",
        f"site:{target} inurl:test",
        f"site:{target} inurl:dev",
        f"site:{target} filetype:pdf",
        f"site:{target} filetype:sql",
        f"site:{target} filetype:env",
        f"site:{target} filetype:log",
        f"site:{target} filetype:bak",
        f"site:{target} intext:\"password\"",
        f"site:{target} intext:\"api_key\"",
        f"\"@{target}\" intext:password",
        f"site:github.com \"{target}\" password",
        f"site:github.com \"{target}\" secret",
        f"site:pastebin.com \"{target}\"",
        f"site:trello.com \"{target}\"",
    ]
    for d in dorks:
        print(f"  {C.CYAN}→{C.RESET} {d}")
    with open(f"{outdir}/dorks.txt", "w") as f:
        f.write("\n".join(dorks))
    success(f"Dorks saved → {outdir}/dorks.txt")


# ─────────────────────────────────────────────────────────────────────────────
# ACTIVE RECON
# ─────────────────────────────────────────────────────────────────────────────

def active_recon(target: str, outdir: str) -> None:
    section("PHASE 1B — ACTIVE RECON")
    os.makedirs(outdir, exist_ok=True)

    # ── Live subdomain probe ──────────────────────────────────────────────────
    subs_file = f"{outdir}/all_subdomains.txt"
    live_file = f"{outdir}/live_subdomains.txt"

    if not os.path.exists(subs_file):
        warn("No subdomain list found — run Passive Recon first, or create all_subdomains.txt manually.")
    else:
        if require_tool("httpx"):
            run_cmd(f"httpx -l {subs_file} -silent -o {live_file} -threads 50 -timeout 10")
        elif require_tool("httprobe"):
            run_cmd(f"cat {subs_file} | httprobe > {live_file}")
        else:
            warn("httpx/httprobe not found — cannot probe live subdomains automatically.")
            cmd(f"httpx -l {subs_file} -silent -o {live_file}")

    # ── Port scanning ─────────────────────────────────────────────────────────
    section("Port Scanning")
    if require_tool("nmap"):
        run_cmd(f"nmap -sC -sV -T4 --top-ports 1000 {target} -oN {outdir}/nmap_top1000.txt",
                timeout=300)
        # Ask before running slow full scan
        do_full = prompt("Run full port scan (all 65535 ports — slow)? [y/N]").strip().lower()
        if do_full == "y":
            run_cmd(f"nmap -p- -T4 {target} -oN {outdir}/nmap_allports.txt", timeout=600)
        run_cmd(f"nmap --script vuln -T4 {target} -oN {outdir}/nmap_vuln.txt", timeout=300)
    else:
        warn("nmap not installed — showing commands only.")
        cmd(f"nmap -sC -sV -T4 --top-ports 1000 {target} -oN {outdir}/nmap_top1000.txt")
        cmd(f"nmap -p- -T4 {target} -oN {outdir}/nmap_allports.txt")
        cmd(f"nmap --script vuln {target} -oN {outdir}/nmap_vuln.txt")

    # ── Directory & file bruteforce ───────────────────────────────────────────
    section("Directory & File Bruteforcing")
    base_url = f"https://{target}"

    # Common wordlist locations on Kali/Parrot
    wordlists = [
        "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
        "/usr/share/wordlists/dirb/common.txt",
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "/opt/SecLists/Discovery/Web-Content/common.txt",
    ]
    dir_wl = next((w for w in wordlists if os.path.exists(w)), None)

    if require_tool("dirsearch"):
        run_cmd(
            f"dirsearch -u {base_url} -e php,asp,aspx,html,js,txt,bak,zip,json,xml,env "
            f"--output={outdir}/dirsearch.txt --format=plain --quiet",
            timeout=300
        )
    elif require_tool("gobuster") and dir_wl:
        run_cmd(
            f"gobuster dir -u {base_url} -w {dir_wl} -t 50 "
            f"-x php,html,js,txt,bak -o {outdir}/gobuster.txt -q",
            timeout=300
        )
    elif require_tool("ffuf") and dir_wl:
        run_cmd(
            f"ffuf -u {base_url}/FUZZ -w {dir_wl} -t 50 "
            f"-o {outdir}/ffuf_dir.json -of json -s",
            timeout=300
        )
    elif require_tool("feroxbuster"):
        run_cmd(
            f"feroxbuster -u {base_url} -o {outdir}/ferox.txt -q",
            timeout=300
        )
    else:
        warn("No directory bruteforce tool found (dirsearch/gobuster/ffuf/feroxbuster).")
        if dir_wl:
            cmd(f"gobuster dir -u {base_url} -w {dir_wl} -o {outdir}/gobuster.txt")
        else:
            cmd(f"gobuster dir -u {base_url} -w /usr/share/wordlists/dirb/common.txt -o {outdir}/gobuster.txt")
            warn("Wordlist not found either — install seclists: apt install seclists")

    # ── Parameter discovery ───────────────────────────────────────────────────
    section("Parameter Discovery")

    if require_tool("paramspider"):
        run_cmd(f"paramspider -d {target} -o {outdir}/paramspider.txt", timeout=120)
    else:
        cmd(f"paramspider -d {target} -o {outdir}/paramspider.txt")
        warn("paramspider not found — install: pip3 install paramspider --break-system-packages")

    if require_tool("arjun"):
        run_cmd(f"arjun -u {base_url} -oJ {outdir}/arjun.json -t 10", timeout=120)
    else:
        cmd(f"arjun -u {base_url} -oJ {outdir}/arjun.json")
        warn("arjun not found — install: pip3 install arjun --break-system-packages")

    # ffuf param fuzzing if wordlist exists
    param_wl = "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt"
    if require_tool("ffuf") and os.path.exists(param_wl):
        run_cmd(
            f"ffuf -u '{base_url}/?FUZZ=test' -w {param_wl} -fs 0 -s "
            f"-o {outdir}/ffuf_params.json -of json",
            timeout=120
        )

    # ── Virtual host discovery ────────────────────────────────────────────────
    section("Virtual Host / Subdomain Brute-force")
    sub_wl_candidates = [
        "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
        "/usr/share/seclists/Discovery/DNS/bitquark-subdomains-top100000.txt",
        "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
        "/opt/SecLists/Discovery/DNS/subdomains-top1million-5000.txt",
    ]
    sub_wl = next((w for w in sub_wl_candidates if os.path.exists(w)), None)

    if require_tool("ffuf") and sub_wl:
        run_cmd(
            f"ffuf -u https://{target} -H 'Host: FUZZ.{target}' "
            f"-w {sub_wl} -fs 0 -s -o {outdir}/ffuf_vhosts.json -of json",
            timeout=180
        )
    else:
        cmd(f"ffuf -u https://{target} -H 'Host: FUZZ.{target}' -w subdomains.txt -fs 0")
        if not sub_wl:
            warn("SecLists not installed: apt install seclists")

    # ── Screenshots ───────────────────────────────────────────────────────────
    section("Screenshots of Live Hosts")
    os.makedirs(f"{outdir}/screenshots", exist_ok=True)

    if require_tool("gowitness") and os.path.exists(live_file):
        run_cmd(
            f"gowitness file -f {live_file} -P {outdir}/screenshots/ --no-db",
            timeout=180
        )
    elif require_tool("aquatone") and os.path.exists(live_file):
        run_cmd(
            f"cat {live_file} | aquatone -out {outdir}/aquatone/ -silent",
            timeout=180
        )
    else:
        cmd(f"gowitness file -f {live_file} -P {outdir}/screenshots/ --no-db")


# ─────────────────────────────────────────────────────────────────────────────
# SUBDOMAIN TAKEOVER
# ─────────────────────────────────────────────────────────────────────────────

def subdomain_takeover(target: str, outdir: str) -> None:
    section("PHASE 1C — SUBDOMAIN TAKEOVER CHECK")
    live_file = f"{outdir}/live_subdomains.txt"
    all_file  = f"{outdir}/all_subdomains.txt"
    input_file = live_file if os.path.exists(live_file) else all_file

    if not os.path.exists(input_file):
        warn("No subdomain list found. Run recon first.")
        return

    if require_tool("subjack"):
        run_cmd(
            f"subjack -w {input_file} -t 100 -timeout 30 -ssl -o {outdir}/takeover_subjack.txt",
            timeout=300
        )
    else:
        cmd(f"subjack -w {input_file} -t 100 -ssl -o {outdir}/takeover_subjack.txt")

    nuclei_templates_paths = [
        os.path.expanduser("~/nuclei-templates/takeovers/"),
        os.path.expanduser("~/.local/share/nuclei-templates/takeovers/"),
        "/usr/share/nuclei-templates/takeovers/",
    ]
    nuclei_tpl = next((p for p in nuclei_templates_paths if os.path.isdir(p)), None)

    if require_tool("nuclei"):
        if nuclei_tpl:
            run_cmd(
                f"nuclei -l {input_file} -t {nuclei_tpl} -o {outdir}/takeover_nuclei.txt -silent",
                timeout=300
            )
        else:
            info("Downloading nuclei templates first...")
            run_cmd("nuclei -update-templates", timeout=120)
            run_cmd(
                f"nuclei -l {input_file} -tags takeover -o {outdir}/takeover_nuclei.txt -silent",
                timeout=300
            )
    else:
        cmd(f"nuclei -l {input_file} -tags takeover -o {outdir}/takeover_nuclei.txt")

    # Manual CNAME check with dig
    if require_tool("dig") and os.path.exists(input_file):
        info("Checking CNAME records for dangling entries...")
        cname_file = f"{outdir}/cname_records.txt"
        with open(input_file) as f:
            subs = [l.strip() for l in f if l.strip()]
        with open(cname_file, "w") as cf:
            for sub in subs[:100]:   # limit to 100 to avoid flooding
                out = run_cmd(f"dig CNAME {sub} +short", timeout=10)
                if out.strip():
                    cf.write(f"{sub} → {out.strip()}\n")
                    info(f"CNAME: {sub} → {out.strip()}")
        success(f"CNAME records → {cname_file}")

    # List of commonly takeover-able services
    print(f"""
  {C.BOLD}Common dangling CNAME targets to check:{C.RESET}
  {C.CYAN}→{C.RESET} *.s3.amazonaws.com       (AWS S3 — unclaimed bucket)
  {C.CYAN}→{C.RESET} *.github.io              (GitHub Pages)
  {C.CYAN}→{C.RESET} *.herokuapp.com          (Heroku)
  {C.CYAN}→{C.RESET} *.fastly.net             (Fastly)
  {C.CYAN}→{C.RESET} *.azurewebsites.net      (Azure)
  {C.CYAN}→{C.RESET} *.shopify.com            (Shopify)
  {C.CYAN}→{C.RESET} *.zendesk.com            (Zendesk)
  {C.CYAN}→{C.RESET} *.ghost.io               (Ghost)
  {C.CYAN}→{C.RESET} *.surge.sh               (Surge)
  {C.CYAN}→{C.RESET} *.readme.io              (Readme)
""")


# ─────────────────────────────────────────────────────────────────────────────
# FULL PIPELINE
# ─────────────────────────────────────────────────────────────────────────────

def run_recon(target: str, outdir: str) -> None:
    os.makedirs(outdir, exist_ok=True)
    os.makedirs(f"{outdir}/screenshots", exist_ok=True)

    with open(f"{outdir}/session.json", "w") as f:
        json.dump({
            "target":  target,
            "started": datetime.now().isoformat(),
            "outdir":  outdir,
        }, f, indent=2)

    print(f"\n  {C.GREEN}Target:{C.RESET} {target}")
    print(f"  {C.GREEN}Output:{C.RESET} {outdir}\n")

    passive_recon(target, outdir)
    active_recon(target, outdir)
    subdomain_takeover(target, outdir)

    success(f"\nFull recon complete → {outdir}")
