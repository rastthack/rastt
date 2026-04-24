"""RASTT - Account manager for dual-account testing"""

import json, os, random, string
from datetime import datetime
from modules.colors import C, section, success, info, warn, error, prompt


def random_string(n=8):
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=n))


def save_accounts(accounts, outdir):
    os.makedirs(outdir, exist_ok=True)
    path = f"{outdir}/accounts.json"
    with open(path, "w") as f:
        json.dump(accounts, f, indent=2)
    success(f"Accounts saved → {path}")
    warn("Delete this file after your testing session!")


def create_accounts(target, outdir):
    section("ACCOUNT MANAGER")
    print(f"""
  {C.BOLD}This sets up two test accounts for IDOR / auth testing:{C.RESET}
  {C.CYAN}→{C.RESET} Account A: Attacker (your testing account)
  {C.CYAN}→{C.RESET} Account B: Victim (for cross-account access tests)
""")
    accounts = []

    for role in ["attacker", "victim"]:
        print(f"\n  {C.BOLD}{C.YELLOW}─── {role.upper()} Account ───{C.RESET}")
        use_own = prompt(f"Use your own email for {role}? [y/N]").strip().lower()

        if use_own == "y":
            email = prompt("Email").strip()
            password = prompt("Password").strip()
        else:
            suggested = f"rastt_{role[:3]}_{random_string(5)}@mailinator.com"
            email = prompt(f"Email [{suggested}]").strip() or suggested
            password = prompt("Password [press enter to auto-generate]").strip()
            if not password:
                password = random_string(10) + "!A1"
                success(f"Generated: {password}")

        account = {
            "role": role, "email": email, "password": password,
            "target": target, "created_at": datetime.now().isoformat(),
            "session_token": "", "cookie": "", "user_id": "",
        }

        # Try auto-registration
        try_reg = prompt("Attempt auto-registration via HTTP? [y/N]").strip().lower()
        if try_reg == "y":
            reg_endpoint = prompt("Registration endpoint (e.g. /api/auth/register)").strip()
            if reg_endpoint:
                full_url = f"https://{target}{reg_endpoint}" if not reg_endpoint.startswith("http") else reg_endpoint
                payload = {"email": email, "password": password}
                extra = prompt("Extra fields? (key:value,key2:value2 or blank)").strip()
                if extra:
                    for pair in extra.split(","):
                        if ":" in pair:
                            k, v = pair.split(":", 1)
                            payload[k.strip()] = v.strip()
                try:
                    import requests
                    info(f"POST {full_url}")
                    resp = requests.post(full_url, json=payload, timeout=15, verify=False)
                    info(f"Status: {resp.status_code}")
                    print(f"  {C.DIM}{resp.text[:400]}{C.RESET}")
                    if resp.status_code in [200, 201]:
                        success("Registration OK!")
                        try:
                            rj = resp.json()
                            for k in ["token", "access_token", "jwt", "auth_token"]:
                                if k in rj:
                                    account["session_token"] = rj[k]
                                    success(f"Token captured: {rj[k][:30]}...")
                                    break
                            for k in ["id", "user_id", "userId", "_id"]:
                                if k in rj:
                                    account["user_id"] = str(rj[k])
                                    success(f"User ID: {rj[k]}")
                                    break
                                if "user" in rj and isinstance(rj.get("user"), dict):
                                    if k in rj["user"]:
                                        account["user_id"] = str(rj["user"][k])
                                        break
                        except Exception:
                            pass
                    else:
                        warn(f"Got {resp.status_code}")
                except Exception as e:
                    error(f"Request failed: {e}")

        if not account["session_token"]:
            tok = prompt("Manually paste session token (or skip)").strip()
            if tok: account["session_token"] = tok
        uid = prompt("User ID if known (or skip)").strip()
        if uid: account["user_id"] = uid

        accounts.append(account)
        success(f"{role.capitalize()} account configured!")

    save_accounts(accounts, outdir)
    section("ACCOUNT SUMMARY")
    for acc in accounts:
        print(f"\n  {C.BOLD}{C.YELLOW}[{acc['role'].upper()}]{C.RESET}")
        print(f"  Email:    {acc['email']}")
        print(f"  Password: {acc['password']}")
        print(f"  User ID:  {acc['user_id'] or 'unknown'}")
        tok = acc['session_token']
        print(f"  Token:    {(tok[:40]+'...') if len(tok) > 40 else (tok or 'not captured')}")
    print(f"""
  {C.BOLD}Next steps:{C.RESET}
  {C.CYAN}→{C.RESET} Log both accounts into Burp Suite
  {C.CYAN}→{C.RESET} Set up Burp session macros for each token
  {C.CYAN}→{C.RESET} Use IDOR module to test cross-account access
""")
    return accounts


def load_accounts(outdir):
    path = f"{outdir}/accounts.json"
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return []
