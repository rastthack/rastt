"""RASTT - Bug bounty report writer"""

import os, json
from datetime import datetime
from modules.colors import C, section, success, info, prompt

SEVERITY_GUIDE = {
    "Critical": "9.0–10.0 | RCE, auth bypass, full data dump",
    "High":     "7.0–8.9  | SQLi with data, stored XSS, account takeover",
    "Medium":   "4.0–6.9  | Reflected XSS, IDOR limited scope, open redirect",
    "Low":      "0.1–3.9  | Info disclosure, self-XSS, clickjacking",
    "Info":     "0.0      | No direct impact, informational",
}

TEMPLATES = {
    "XSS": {
        "vuln_type": "Cross-Site Scripting (XSS)", "cwe": "CWE-79",
        "impact": "An attacker can execute arbitrary JavaScript in a victim's browser context, steal session cookies, perform actions on their behalf, redirect to phishing pages, or capture keystrokes.",
        "remediation": "Encode all user-supplied data on output using context-aware encoding (HTML, JavaScript, URL). Implement a strict Content-Security-Policy. Use templating engines with auto-escaping enabled. Never insert user input directly into innerHTML or document.write.",
        "refs": ["https://owasp.org/www-community/attacks/xss/", "https://cwe.mitre.org/data/definitions/79.html"],
    },
    "SQLi": {
        "vuln_type": "SQL Injection", "cwe": "CWE-89",
        "impact": "An attacker can read, modify, or delete database contents, bypass authentication, and in some configurations execute operating system commands or exfiltrate the entire database.",
        "remediation": "Use parameterized queries (prepared statements) exclusively. Never construct SQL via string concatenation. Apply input validation and least-privilege DB accounts. Consider a WAF as defense-in-depth.",
        "refs": ["https://owasp.org/www-community/attacks/SQL_Injection", "https://cwe.mitre.org/data/definitions/89.html"],
    },
    "IDOR": {
        "vuln_type": "Insecure Direct Object Reference (IDOR)", "cwe": "CWE-284",
        "impact": "An attacker can access, modify, or delete data belonging to other users, leading to unauthorized disclosure, account takeover, or privilege escalation without needing additional credentials.",
        "remediation": "Implement server-side authorization on every object access. Verify the authenticated user owns or has permission to access the requested object. Use indirect reference maps where appropriate.",
        "refs": ["https://owasp.org/www-project-web-security-testing-guide/", "https://cwe.mitre.org/data/definitions/284.html"],
    },
    "Path Traversal": {
        "vuln_type": "Path Traversal", "cwe": "CWE-22",
        "impact": "An attacker can read arbitrary files on the server including configuration files, credentials, SSH keys, and application source code.",
        "remediation": "Validate and sanitize all file paths. Resolve canonical paths and verify they fall within the expected base directory before opening. Use a whitelist of allowed filenames.",
        "refs": ["https://owasp.org/www-community/attacks/Path_Traversal", "https://cwe.mitre.org/data/definitions/22.html"],
    },
    "Subdomain Takeover": {
        "vuln_type": "Subdomain Takeover", "cwe": "CWE-116",
        "impact": "An attacker can host malicious content on a legitimate subdomain, enabling phishing, session cookie theft, CSP bypass, and abuse of same-origin trust.",
        "remediation": "Remove DNS CNAME records pointing to decommissioned third-party services. Audit DNS records whenever a service is retired. Implement a process for proactive DNS hygiene.",
        "refs": ["https://github.com/EdOverflow/can-i-take-over-xyz", "https://owasp.org/www-project-web-security-testing-guide/"],
    },
    "Broken Auth": {
        "vuln_type": "Broken Authentication", "cwe": "CWE-287",
        "impact": "An attacker can compromise user accounts, bypass login, access privileged functionality, or impersonate other users including administrators.",
        "remediation": "Enforce MFA. Implement rate limiting and account lockout. Use long, random session tokens. Invalidate all sessions on password change and logout. Hash passwords with bcrypt/argon2.",
        "refs": ["https://owasp.org/www-project-top-ten/2017/A2_2017-Broken_Authentication"],
    },
    "SSRF": {
        "vuln_type": "Server-Side Request Forgery (SSRF)", "cwe": "CWE-918",
        "impact": "An attacker can make the server issue requests to internal services, cloud metadata endpoints, or other infrastructure, potentially retrieving credentials or pivoting into internal networks.",
        "remediation": "Validate and whitelist permitted URLs. Block requests to private IP ranges at the network level. Avoid user-controlled URLs in server-side HTTP requests.",
        "refs": ["https://owasp.org/www-community/attacks/Server_Side_Request_Forgery", "https://cwe.mitre.org/data/definitions/918.html"],
    },
    "Custom": {
        "vuln_type": "", "cwe": "", "impact": "", "remediation": "", "refs": [],
    },
}


def collect():
    section("SMART REPORT WRITER")
    info("Answer each question — press Enter to accept defaults.\n")
    d = {}
    d["target"]   = prompt("Target domain/URL").strip()
    d["program"]  = prompt("Bug bounty program (e.g. HackerOne - Acme)").strip()
    d["date"]     = datetime.now().strftime("%Y-%m-%d")

    print(f"\n  {C.BOLD}Vulnerability type:{C.RESET}")
    keys = list(TEMPLATES.keys())
    for i, k in enumerate(keys, 1):
        print(f"  {C.CYAN}[{i}]{C.RESET} {k}")
    sel = prompt("Select number").strip()
    try:
        vkey = keys[int(sel) - 1]
    except (ValueError, IndexError):
        vkey = "Custom"
    tpl = TEMPLATES[vkey]

    if vkey == "Custom":
        d["vuln_type"] = prompt("Vulnerability name").strip()
        d["cwe"]       = prompt("CWE (e.g. CWE-79)").strip()
    else:
        d["vuln_type"] = tpl["vuln_type"]
        d["cwe"]       = tpl["cwe"]

    suggested_title = f"{d['vuln_type']} in {d['target']}"
    d["title"]     = prompt(f"Title [{suggested_title}]").strip() or suggested_title

    print(f"\n  {C.BOLD}Severity:{C.RESET}")
    sevs = list(SEVERITY_GUIDE.keys())
    for i, s in enumerate(sevs, 1):
        col = {"Critical":C.RED,"High":C.YELLOW,"Medium":C.CYAN,"Low":C.GREEN,"Info":C.WHITE}.get(s,"")
        print(f"  {C.CYAN}[{i}]{C.RESET} {col}{s}{C.RESET} — {SEVERITY_GUIDE[s]}")
    sev_sel = prompt("Severity").strip()
    try:
        d["severity"] = sevs[int(sev_sel) - 1]
    except (ValueError, IndexError):
        d["severity"] = "Medium"
    d["cvss"] = prompt("CVSS score (e.g. 8.1 or leave blank)").strip() or "N/A"

    d["endpoint"]  = prompt("Affected endpoint/URL").strip()
    d["parameter"] = prompt("Vulnerable parameter (if any)").strip()
    d["summary"]   = prompt("2-3 sentence summary").strip()

    print(f"\n  {C.BOLD}Steps to reproduce{C.RESET} (type 'done' or leave blank to finish):")
    steps = []
    i = 1
    while True:
        s = prompt(f"  Step {i}").strip()
        if not s or s.lower() == "done":
            break
        steps.append(s)
        i += 1
    d["steps"] = steps
    d["poc"]  = prompt("Proof of concept (payload / description)").strip()

    if tpl.get("impact"):
        use = prompt("Use template impact? [Y/n]").strip().lower()
        d["impact"] = tpl["impact"] if use != "n" else prompt("Describe impact").strip()
    else:
        d["impact"] = prompt("Describe impact").strip()

    if tpl.get("remediation"):
        use = prompt("Use template remediation? [Y/n]").strip().lower()
        d["remediation"] = tpl["remediation"] if use != "n" else prompt("Remediation").strip()
    else:
        d["remediation"] = prompt("Remediation").strip()

    d["http_request"]  = prompt("Key HTTP request (or skip)").strip()
    d["http_response"] = prompt("Key HTTP response snippet (or skip)").strip()
    d["screenshots"]   = prompt("Screenshot paths comma-separated (or skip)").strip()

    refs = list(tpl.get("refs", []))
    extra = prompt("Extra references (URLs comma-separated or skip)").strip()
    if extra:
        refs += [r.strip() for r in extra.split(",")]
    d["references"] = refs
    return d


def render_md(d):
    sev_emoji = {"Critical":"🔴","High":"🟠","Medium":"🟡","Low":"🟢","Info":"⚪"}.get(d["severity"],"⚪")
    steps_md  = "\n".join(f"{i+1}. {s}" for i, s in enumerate(d.get("steps", [])))
    refs_md   = "\n".join(f"- {r}" for r in d.get("references", []))
    req_md    = f"**HTTP Request:**\n```http\n{d['http_request']}\n```\n" if d.get("http_request") else ""
    resp_md   = f"**HTTP Response:**\n```http\n{d['http_response']}\n```\n" if d.get("http_response") else ""
    shots_md  = ""
    if d.get("screenshots"):
        for f in d["screenshots"].split(","):
            if f.strip():
                shots_md += f"![Screenshot]({f.strip()})\n"

    return f"""# {d['title']}

| Field | Value |
|---|---|
| **Program** | {d['program']} |
| **Target** | {d['target']} |
| **Date** | {d['date']} |
| **Severity** | {sev_emoji} {d['severity']} |
| **CVSS** | {d['cvss']} |
| **Type** | {d['vuln_type']} |
| **CWE** | {d['cwe']} |
| **Endpoint** | `{d['endpoint']}` |
| **Parameter** | `{d['parameter']}` |

---

## Summary

{d['summary']}

---

## Steps to Reproduce

{steps_md}

---

## Proof of Concept

```
{d['poc']}
```

{req_md}
{resp_md}
{shots_md}

---

## Impact

{d['impact']}

---

## Remediation

{d['remediation']}

---

## References

{refs_md}

---
*Report generated by RASTT — {d['date']}*
"""


def render_txt(d):
    steps = "\n".join(f"   {i+1}. {s}" for i, s in enumerate(d.get("steps", [])))
    refs  = "\n".join(f"   - {r}" for r in d.get("references", []))
    return f"""
{'='*60}
  RASTT — VULNERABILITY REPORT
{'='*60}
  TITLE     : {d['title']}
  PROGRAM   : {d['program']}
  TARGET    : {d['target']}
  DATE      : {d['date']}
  SEVERITY  : {d['severity']}  (CVSS: {d['cvss']})
  TYPE      : {d['vuln_type']}  ({d['cwe']})
  ENDPOINT  : {d['endpoint']}
  PARAMETER : {d['parameter']}
{'─'*60}
  SUMMARY
{'─'*60}
  {d['summary']}

{'─'*60}
  STEPS TO REPRODUCE
{'─'*60}
{steps}

{'─'*60}
  PROOF OF CONCEPT
{'─'*60}
  {d['poc']}

  HTTP Request:
  {d.get('http_request','N/A')}

{'─'*60}
  IMPACT
{'─'*60}
  {d['impact']}

{'─'*60}
  REMEDIATION
{'─'*60}
  {d['remediation']}

{'─'*60}
  REFERENCES
{'─'*60}
{refs}
{'='*60}
"""


def write_report(outdir):
    os.makedirs(outdir, exist_ok=True)
    d = collect()
    with open(f"{outdir}/report_data.json", "w") as f:
        json.dump(d, f, indent=2)
    safe = d.get("title","report").replace(" ","_").replace("/","-")[:50]
    ts   = datetime.now().strftime("%Y%m%d_%H%M")
    md_path  = f"{outdir}/{ts}_{safe}.md"
    txt_path = f"{outdir}/{ts}_{safe}.txt"
    with open(md_path,  "w") as f: f.write(render_md(d))
    with open(txt_path, "w") as f: f.write(render_txt(d))
    section("REPORT SAVED")
    success(f"Markdown   → {md_path}")
    success(f"Plain text → {txt_path}")
    preview = render_txt(d)
    print(preview[:600] + "\n  ..." if len(preview) > 600 else preview)
    return md_path, txt_path
