"""
RASTT - Utility functions
  • validate_domain()   — reject garbage/flags as domain names
  • tool_installed()    — check local PATH for any tool
  • find_tool()         — locate tool, warn if missing, return path or None
  • get_credentials()   — interactively collect + validate login credentials
  • do_login()          — attempt HTTP login, return session token/cookies
  • run_cmd()           — run a shell command, return output
"""

import re, subprocess, sys, os, shutil
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from modules.colors import C, info, warn, error, success, prompt, section

# ─────────────────────────────────────────
# INPUT VALIDATION
# ─────────────────────────────────────────

# Regex: valid hostname/domain (e.g. example.com  sub.example.co.uk  192.168.1.1)
_DOMAIN_RE = re.compile(
    r'^(?:[a-zA-Z0-9]'           # first char alphanumeric
    r'(?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+'  # labels
    r'[a-zA-Z]{2,}$'             # TLD
    r'|'
    r'^(?:\d{1,3}\.){3}\d{1,3}$' # IPv4
)

_BAD_PREFIXES = ("-", "--", "/")   # looks like a CLI flag
_MAX_DOMAIN_LEN = 253


def validate_domain(raw: str) -> str:
    """
    Clean and validate a domain string.
    Returns the cleaned domain string on success.
    Prints an error and returns '' on failure.
    """
    if not raw or not raw.strip():
        error("Domain cannot be empty.")
        return ""

    d = raw.strip().lower()
    # Strip protocol if the user typed it
    d = re.sub(r'^https?://', '', d)
    # Strip trailing slash / path
    d = d.split('/')[0].strip()

    if len(d) > _MAX_DOMAIN_LEN:
        error(f"Domain too long ({len(d)} chars).")
        return ""

    for prefix in _BAD_PREFIXES:
        if d.startswith(prefix):
            error(f"'{raw.strip()}' looks like a flag/option, not a domain.")
            return ""

    if ' ' in d or '\t' in d:
        error("Domain must not contain spaces.")
        return ""

    if not _DOMAIN_RE.match(d):
        error(f"'{d}' is not a valid domain or IP address.")
        info("Examples of valid targets: example.com  sub.target.io  192.168.1.1")
        return ""

    return d


def prompt_domain(msg: str = "Target domain (e.g. example.com)") -> str:
    """Prompt for a domain, keep asking until valid input received."""
    while True:
        raw = prompt(msg).strip()
        if raw.lower() in ("q", "quit", "exit"):
            warn("Cancelled.")
            sys.exit(0)
        cleaned = validate_domain(raw)
        if cleaned:
            return cleaned
        warn("Try again (or type 'q' to quit).")


def validate_url(raw: str) -> str:
    """Validate a full URL. Returns cleaned URL or ''."""
    if not raw or not raw.strip():
        error("URL cannot be empty.")
        return ""
    u = raw.strip()
    if not re.match(r'^https?://', u):
        u = "https://" + u
    if not re.match(r'^https?://[^\s/$.?#].[^\s]*$', u):
        error(f"'{raw.strip()}' doesn't look like a valid URL.")
        return ""
    return u


def prompt_url(msg: str = "Full URL") -> str:
    while True:
        raw = prompt(msg).strip()
        if raw.lower() in ("q", "quit", "exit", ""):
            return ""
        cleaned = validate_url(raw)
        if cleaned:
            return cleaned
        warn("Try again (or leave blank to skip).")


def validate_email(raw: str) -> str:
    s = raw.strip()
    if not s:
        return ""
    if not re.match(r'^[^\s@]+@[^\s@]+\.[^\s@]+$', s):
        error(f"'{s}' doesn't look like a valid email.")
        return ""
    return s


def prompt_email(msg: str = "Email address") -> str:
    while True:
        raw = prompt(msg).strip()
        if not raw:
            return raw   # allow blank (caller decides)
        cleaned = validate_email(raw)
        if cleaned:
            return cleaned
        warn("Try again.")


def validate_nonempty(raw: str, field: str = "value") -> str:
    s = raw.strip()
    if not s:
        error(f"{field} cannot be empty.")
        return ""
    return s


# ─────────────────────────────────────────
# TOOL DETECTION  (uses local PATH)
# ─────────────────────────────────────────

def tool_installed(name: str) -> bool:
    """Return True if `name` is found anywhere in the current PATH."""
    return shutil.which(name) is not None


def tool_path(name: str) -> str | None:
    """Return full path of `name` if installed, else None."""
    return shutil.which(name)


def find_tool(name: str, install_hint: str = "") -> str | None:
    """
    Look for `name` in PATH.
    If found, return its path and print a success line.
    If not found, print a warning with install_hint and return None.
    """
    p = shutil.which(name)
    if p:
        info(f"Using {name} → {p}")
        return p
    else:
        hint = f"  Install: {install_hint}" if install_hint else ""
        warn(f"{name} not found in PATH — skipping.{hint}")
        return None


# Common install hints
INSTALL_HINTS = {
    "nmap":          "sudo apt install nmap",
    "subfinder":     "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "amass":         "go install github.com/owasp-amass/amass/v4/...@master",
    "httpx":         "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "dnsx":          "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    "assetfinder":   "go install github.com/tomnomnom/assetfinder@latest",
    "waybackurls":   "go install github.com/tomnomnom/waybackurls@latest",
    "gau":           "go install github.com/lc/gau/v2/cmd/gau@latest",
    "theHarvester":  "sudo apt install theharvester",
    "gowitness":     "go install github.com/sensepost/gowitness@latest",
    "gobuster":      "sudo apt install gobuster",
    "ffuf":          "sudo apt install ffuf  OR  go install github.com/ffuf/ffuf/v2@latest",
    "dirsearch":     "pip3 install dirsearch --break-system-packages",
    "feroxbuster":   "curl -sL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh | bash",
    "arjun":         "pip3 install arjun --break-system-packages",
    "paramspider":   "pip3 install paramspider --break-system-packages",
    "sqlmap":        "sudo apt install sqlmap",
    "dalfox":        "go install github.com/hahwul/dalfox/v2@latest",
    "nuclei":        "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "nikto":         "sudo apt install nikto",
    "hydra":         "sudo apt install hydra",
    "medusa":        "sudo apt install medusa",
    "john":          "sudo apt install john",
    "hashcat":       "sudo apt install hashcat",
    "trufflehog":    "go install github.com/trufflesecurity/trufflehog/v3@latest",
    "gitleaks":      "go install github.com/zricethezav/gitleaks/v8@latest",
    "semgrep":       "pip3 install semgrep --break-system-packages",
    "bandit":        "pip3 install bandit --break-system-packages",
    "subjack":       "go install github.com/haccer/subjack@latest",
    "aquatone":      "go install github.com/michenriksen/aquatone@latest",
    "kxss":          "go install github.com/Emoe/kxss@latest",
}


def require_tool(name: str) -> str | None:
    hint = INSTALL_HINTS.get(name, "")
    return find_tool(name, hint)


# ─────────────────────────────────────────
# CREDENTIAL COLLECTION & LOGIN
# ─────────────────────────────────────────

def get_credentials(label: str = "account") -> dict:
    """
    Interactively collect validated email + password for a test account.
    Returns {"email": ..., "password": ...} or exits if user cancels.
    """
    section(f"Credentials — {label.upper()}")
    print(f"  {C.DIM}These credentials are used only to authenticate during testing.{C.RESET}\n")

    while True:
        email = prompt_email(f"Email for {label}")
        if not email:
            retry = prompt("Email is required. Try again? [Y/n]").strip().lower()
            if retry == "n":
                return {}
            continue
        break

    while True:
        password = prompt(f"Password for {label}").strip()
        if not password:
            retry = prompt("Password is required. Try again? [Y/n]").strip().lower()
            if retry == "n":
                return {}
            continue
        break

    success(f"{label.capitalize()} credentials collected.")
    return {"email": email, "password": password}


def do_login(base_url: str, login_endpoint: str, email: str, password: str,
             extra_fields: dict = None) -> dict:
    """
    Attempt HTTP login. Returns dict with:
      {"success": bool, "session": requests.Session, "token": str,
       "cookies": dict, "user_id": str, "headers": dict}
    """
    result = {"success": False, "session": None, "token": "", "cookies": {}, "user_id": "", "headers": {}}

    if not login_endpoint.startswith("http"):
        url = base_url.rstrip("/") + "/" + login_endpoint.lstrip("/")
    else:
        url = login_endpoint

    payload = {"email": email, "password": password}
    if extra_fields:
        payload.update(extra_fields)

    session = requests.Session()
    session.verify = False

    info(f"Attempting login → POST {url}")
    try:
        resp = session.post(url, json=payload, timeout=15)
        info(f"Status: {resp.status_code}")

        result["session"]  = session
        result["cookies"]  = dict(resp.cookies)

        if resp.status_code in [200, 201]:
            # Try JSON token extraction
            try:
                rj = resp.json()
                for key in ["token","access_token","jwt","auth_token","id_token","bearer"]:
                    if key in rj:
                        result["token"] = rj[key]
                        break
                # Nested user object
                if not result["token"] and isinstance(rj.get("user"), dict):
                    for key in ["token","access_token"]:
                        if key in rj["user"]:
                            result["token"] = rj["user"][key]
                            break
                # User ID
                for key in ["id","user_id","userId","_id","uid"]:
                    if key in rj:
                        result["user_id"] = str(rj[key])
                        break
                    if isinstance(rj.get("user"), dict) and key in rj["user"]:
                        result["user_id"] = str(rj["user"][key])
                        break
            except Exception:
                pass

            # Try cookie-based session
            if not result["token"] and result["cookies"]:
                for ck in ["session","sessionid","PHPSESSID","JSESSIONID","token","auth"]:
                    if ck in result["cookies"]:
                        result["token"] = result["cookies"][ck]
                        break

            if result["token"] or result["cookies"]:
                result["success"] = True
                success(f"Login successful! Token: {result['token'][:40]}..." if result["token"] else "Login successful via cookie!")
                if result["user_id"]:
                    success(f"User ID: {result['user_id']}")
            else:
                warn("Login returned 200 but no token/cookie detected. Manual inspection needed.")
                result["success"] = True  # Server accepted it
        else:
            warn(f"Login returned {resp.status_code} — check credentials or endpoint.")

    except requests.exceptions.ConnectionError:
        error(f"Cannot connect to {url} — is the target reachable?")
    except requests.exceptions.Timeout:
        error("Login request timed out.")
    except Exception as e:
        error(f"Login error: {e}")

    return result


def build_auth_headers(login_result: dict) -> dict:
    """Build Authorization header from login result."""
    headers = {}
    if login_result.get("token"):
        tok = login_result["token"]
        # Detect JWT vs plain token
        if tok.count(".") == 2:
            headers["Authorization"] = f"Bearer {tok}"
        else:
            headers["Authorization"] = f"Token {tok}"
    return headers


# ─────────────────────────────────────────
# COMMAND RUNNER
# ─────────────────────────────────────────

def run_cmd(cmd_str: str, outfile: str = None, timeout: int = 300) -> str:
    """Run a shell command. Optionally save output to file. Returns combined stdout+stderr."""
    info(f"$ {cmd_str}")
    try:
        r = subprocess.run(cmd_str, shell=True, capture_output=True, text=True, timeout=timeout)
        out = r.stdout + r.stderr
        if outfile:
            os.makedirs(os.path.dirname(os.path.abspath(outfile)), exist_ok=True)
            with open(outfile, "w") as f:
                f.write(out)
            if out.strip():
                success(f"Output saved → {outfile}")
        return out
    except subprocess.TimeoutExpired:
        warn(f"Command timed out after {timeout}s")
        return ""
    except Exception as e:
        error(f"Command error: {e}")
        return ""
