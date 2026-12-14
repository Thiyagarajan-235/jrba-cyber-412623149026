# Configuration Vulnerability Review & CVSS v3.1 Assessment: `pharm-web01`

**Scope:** `config/nginx.conf` (`/etc/nginx/sites-enabled/shop.conf`), `config/sshd_config` (`/etc/ssh/sshd_config`)  
**Scoring Engine:** `vulnreview.py` (FIRST.org CVSS v3.1 Base Score Specification)  
**Artifacts Generated:** `out/vuln_findings.csv`

---

## 1. Executive Summary & Risk Prioritization

An automated and manual security review of Sembaruthi Pharmacy's production web server (`pharm-web01`) identified **7 configuration vulnerabilities** (2 Critical, 1 High, 4 Medium). Two of these misconfigurations directly enabled the November 17–18, 2026 intrusion:
1. **SSH First-Match Shadowing (`VULN-005`):** An active `PasswordAuthentication yes` directive on Line 8 shadowed the intended `PasswordAuthentication no` directive on Line 15, leaving SSH password authentication enabled for external brute-force compromise (`203[.]0[.]113[.]45`).
2. **Public Backup Directory Indexing (`VULN-001`):** An exposed `/backup/` Nginx location with `autoindex on;` allowed unauthenticated external download of `shop_db_2026-11-15.sql.gz` (`203[.]0[.]113[.]77`).

| ID | Severity | CVSS v3.1 | File | Finding |
| :--- | :--- | :---: | :--- | :--- |
| `VULN-004` | **Critical** | `9.8` | `config/sshd_config` | Direct Root SSH Login Permitted (`PermitRootLogin yes`) |
| `VULN-005` | **Critical** | `9.8` | `config/sshd_config` | SSH Password Authentication Active (First-Match Directive Shadowing) |
| `VULN-001` | **High** | `7.5` | `config/nginx.conf` | Unauthenticated Public Exposure & Directory Indexing of `/backup/` |
| `VULN-003` | **Medium** | `6.1` | `config/nginx.conf` | Missing HTTP Security Headers (`HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `CSP`) |
| `VULN-002` | **Medium** | `5.9` | `config/nginx.conf` | Deprecated `TLSv1.0` and `TLSv1.1` Protocols Enabled |
| `VULN-006` | **Medium** | `5.3` | `config/sshd_config` | Excessive SSH Authentication Retries (`MaxAuthTries 10`) |
| `VULN-007` | **Medium** | `4.2` | `config/sshd_config` | Unnecessary `X11Forwarding yes` Enabled on Production Server |

---

## 2. Detailed Findings & Remediation Plan

### [VULN-004] Direct Root SSH Login Permitted (`PermitRootLogin yes`) — Critical (9.8)
* **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
* **Evidence (`config/sshd_config`, Line 6):** `PermitRootLogin yes`
* **Impact:** Exposes the privileged `root` account directly to network brute-force and credential stuffing attacks, bypassing user-level accountability.
* **Remediation:** Set `PermitRootLogin no` and require administrators to authenticate as named non-root users with audited `sudo` privileges.

### [VULN-005] SSH Password Authentication Active via First-Match Shadowing — Critical (9.8)
* **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
* **Evidence (`config/sshd_config`, Line 8 & Line 15):** Line 8 sets `PasswordAuthentication yes`, which overrides the subsequent `PasswordAuthentication no` on Line 15 because OpenSSH evaluates directives using **first-match wins** semantics.
* **Impact:** Allowed external attacker `203[.]0[.]113[.]45` to brute-force the `backup` account and authenticate interactively using the rogue `support` account password.
* **Remediation:** Delete Line 8 (`PasswordAuthentication yes`), retain a single `PasswordAuthentication no` directive, and validate effective configuration with `sshd -T | grep -i passwordauthentication`.

### [VULN-001] Unauthenticated Public Exposure & Directory Indexing of `/backup/` — High (7.5)
* **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
* **Evidence (`config/nginx.conf`, Lines 19–22):** `location /backup/ { alias /var/backups/shop/; autoindex on; }`
* **Impact:** Any unauthenticated internet client can list and download compressed SQL database backups containing customer PII, password hashes, and order records.
* **Remediation:** Remove the `location /backup/` block immediately, store backups exclusively on an isolated internal backup host (`10[.]20[.]0[.]40`), and enforce `autoindex off;` globally.

### [VULN-003] Missing HTTP Security Headers — Medium (6.1)
* **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`
* **Evidence (`config/nginx.conf`):** No `add_header` directives for `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, or `Content-Security-Policy`, and `server_tokens off;` is absent.
* **Impact:** Increases exposure to SSL stripping, clickjacking, MIME-sniffing, and reflected XSS exploitation (`/search?q=`).
* **Remediation:** Add `server_tokens off;` and configure `Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`, `X-Content-Type-Options "nosniff" always;`, and `X-Frame-Options "DENY" always;`.

### [VULN-002] Deprecated `TLSv1.0` and `TLSv1.1` Protocols Enabled — Medium (5.9)
* **Vector:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`
* **Evidence (`config/nginx.conf`, Line 8):** `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;`
* **Impact:** Permits legacy protocol downgrade negotiation vulnerable to BEAST/POODLE-class weaknesses and fails modern PCI-DSS / healthcare transport security baselines.
* **Remediation:** Update directive to `ssl_protocols TLSv1.2 TLSv1.3;` and enforce strong AEAD cipher suites (`ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256`).

### [VULN-006] Excessive SSH Authentication Retries Allowed (`MaxAuthTries 10`) — Medium (5.3)
* **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
* **Evidence (`config/sshd_config`, Line 10):** `MaxAuthTries 10`
* **Impact:** Allows 10 password guesses per TCP connection before disconnecting, accelerating online brute-force throughput.
* **Remediation:** Set `MaxAuthTries 3` and deploy Fail2Ban / firewall rate limiting on TCP port 22.

### [VULN-007] Unnecessary `X11Forwarding` Enabled — Medium (4.2)
* **Vector:** `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N`
* **Evidence (`config/sshd_config`, Line 11):** `X11Forwarding yes`
* **Impact:** Unneeded GUI forwarding increases post-authentication attack surface on a headless production web server.
* **Remediation:** Set `X11Forwarding no` and `AllowTcpForwarding no`.

---

## 3. Hardened Configuration Snippets

### Hardened `/etc/ssh/sshd_config`
```text
Port 22
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
AllowTcpForwarding no
UsePAM yes
ClientAliveInterval 300
ClientAliveCountMax 2
AllowUsers arul backup@10.20.0.40
Subsystem sftp /usr/lib/openssh/sftp-server