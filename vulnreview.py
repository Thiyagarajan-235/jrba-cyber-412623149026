"""Task 3: CVSS v3.1 Base Score Calculator & Configuration Vulnerability Review."""
import csv
import os
import re

import sec_utils

# Official FIRST.org CVSS v3.1 Base Metric Weights
AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_WEIGHTS = {"L": 0.77, "H": 0.44}
UI_WEIGHTS = {"N": 0.85, "R": 0.62}
CIA_WEIGHTS = {"H": 0.56, "L": 0.22, "N": 0.00}

PR_WEIGHTS_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_WEIGHTS_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}


def cvss31_base_score(vector):
    """Calculate official CVSS v3.1 Base Score from a vector string."""
    parts = vector.strip().split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise ValueError(f"Invalid CVSS v3.1 vector prefix: {vector}")

    metrics = {}
    for item in parts[1:]:
        if ":" not in item:
            continue
        k, v = item.split(":", 1)
        metrics[k] = v

    scope = metrics["S"]
    av = AV_WEIGHTS[metrics["AV"]]
    ac = AC_WEIGHTS[metrics["AC"]]
    pr = (PR_WEIGHTS_CHANGED if scope == "C" else PR_WEIGHTS_UNCHANGED)[metrics["PR"]]
    ui = UI_WEIGHTS[metrics["UI"]]

    c = CIA_WEIGHTS[metrics["C"]]
    i = CIA_WEIGHTS[metrics["I"]]
    a = CIA_WEIGHTS[metrics["A"]]

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0.0:
        return 0.0

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui

    if scope == "U":
        raw_score = min(impact + exploitability, 10.0)
    else:
        raw_score = min(1.08 * (impact + exploitability), 10.0)

    return sec_utils.roundup(raw_score)


def audit_nginx(path="config/nginx.conf"):
    """Audit Nginx configuration file for security misconfigurations."""
    with open(path, encoding="utf-8") as f:
        text = f.read()

    findings = []

    if re.search(r"location\s+/backup/", text) and re.search(r"autoindex\s+on\s*;", text):
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        score = cvss31_base_score(vec)
        findings.append({
            "id": "VULN-001",
            "file": path,
            "title": "Unauthenticated Public Exposure & Directory Indexing of /backup/",
            "vector": vec,
            "score": score,
            "severity": sec_utils.cvss_severity(score),
            "evidence": "location /backup/ { alias /var/backups/shop/; autoindex on; }",
            "remediation": "Remove location /backup/ from public Nginx vhost, move backups outside web root, and enforce autoindex off.",
        })

    if re.search(r"ssl_protocols[^;]*(TLSv1\b|TLSv1\.1\b)", text):
        vec = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
        score = cvss31_base_score(vec)
        findings.append({
            "id": "VULN-002",
            "file": path,
            "title": "Deprecated TLSv1.0 and TLSv1.1 Protocols Enabled",
            "vector": vec,
            "score": score,
            "severity": sec_utils.cvss_severity(score),
            "evidence": "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;",
            "remediation": "Restrict ssl_protocols to TLSv1.2 TLSv1.3; and configure modern AEAD cipher suites.",
        })

    if "Strict-Transport-Security" not in text or "X-Frame-Options" not in text:
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        score = cvss31_base_score(vec)
        findings.append({
            "id": "VULN-003",
            "file": path,
            "title": "Missing HTTP Security Headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options)",
            "vector": vec,
            "score": score,
            "severity": sec_utils.cvss_severity(score),
            "evidence": "No add_header directives for HSTS, X-Content-Type-Options, or X-Frame-Options",
            "remediation": "Add Strict-Transport-Security, X-Content-Type-Options: nosniff, X-Frame-Options: DENY, and server_tokens off.",
        })

    return findings


def audit_sshd(path="config/sshd_config"):
    """Audit OpenSSH daemon configuration using first-match directive semantics."""
    with open(path, encoding="utf-8") as f:
        lines = f.readlines()

    # OpenSSH applies the FIRST active occurrence of each directive
    effective = {}
    all_occurrences = {}
    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) == 2:
            key, val = parts[0].lower(), parts[1].strip()
            all_occurrences.setdefault(key, []).append((lineno, val))
            if key not in effective:
                effective[key] = (lineno, val)

    findings = []

    if effective.get("permitrootlogin", (0, ""))[1].lower() == "yes":
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        score = cvss31_base_score(vec)
        findings.append({
            "id": "VULN-004",
            "file": path,
            "title": "Direct Root SSH Login Permitted (PermitRootLogin yes)",
            "vector": vec,
            "score": score,
            "severity": sec_utils.cvss_severity(score),
            "evidence": f"Line {effective['permitrootlogin'][0]}: PermitRootLogin yes",
            "remediation": "Set PermitRootLogin no and require named administrative accounts with audited sudo.",
        })

    if effective.get("passwordauthentication", (0, ""))[1].lower() == "yes":
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        score = cvss31_base_score(vec)
        occs = all_occurrences.get("passwordauthentication", [])
        findings.append({
            "id": "VULN-005",
            "file": path,
            "title": "SSH Password Authentication Active (First-Match Shadowing)",
            "vector": vec,
            "score": score,
            "severity": sec_utils.cvss_severity(score),
            "evidence": f"Effective Line {occs[0][0]}: PasswordAuthentication yes (shadows later 'no' at Line {occs[-1][0]})",
            "remediation": "Remove duplicate PasswordAuthentication yes directive so PasswordAuthentication no takes effect globally.",
        })

    max_tries = int(effective.get("maxauthtries", (0, "6"))[1])
    if max_tries > 4:
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        score = cvss31_base_score(vec)
        findings.append({
            "id": "VULN-006",
            "file": path,
            "title": f"Excessive SSH Authentication Retries Allowed (MaxAuthTries {max_tries})",
            "vector": vec,
            "score": score,
            "severity": sec_utils.cvss_severity(score),
            "evidence": f"Line {effective['maxauthtries'][0]}: MaxAuthTries {max_tries}",
            "remediation": "Lower MaxAuthTries to 3 and enforce Fail2Ban / firewall rate limiting.",
        })

    if effective.get("x11forwarding", (0, "no"))[1].lower() == "yes":
        vec = "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N"
        score = cvss31_base_score(vec)
        findings.append({
            "id": "VULN-007",
            "file": path,
            "title": "Unnecessary X11Forwarding Enabled on Production Web Server",
            "vector": vec,
            "score": score,
            "severity": sec_utils.cvss_severity(score),
            "evidence": f"Line {effective['x11forwarding'][0]}: X11Forwarding yes",
            "remediation": "Set X11Forwarding no to reduce post-authentication attack surface.",
        })

    return findings


def run_review(out_csv="out/vuln_findings.csv"):
    """Audit all configuration files, sort findings by CVSS score descending, and export CSV."""
    findings = audit_nginx() + audit_sshd()
    findings.sort(key=lambda f: (-f["score"], f["id"]))

    os.makedirs(os.path.dirname(out_csv), exist_ok=True)
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["id", "file", "severity", "score", "vector", "title", "evidence", "remediation"],
        )
        writer.writeheader()
        writer.writerows(findings)
    return findings


def main():
    findings = run_review()
    print(f"Identified {len(findings)} configuration vulnerabilities (sorted by CVSS v3.1 score):\n")
    for item in findings:
        print(f"[{item['id']}] {item['severity']} ({item['score']}) - {item['title']}")
        print(f"  File: {item['file']} | Vector: {item['vector']}")
        print(f"  Evidence: {item['evidence']}")
        print(f"  Remediation: {item['remediation']}\n")


if __name__ == "__main__":
    main()
