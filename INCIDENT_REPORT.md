# Incident Triage Report: Sembaruthi Pharmacy (`pharm-web01`)

**Incident Window:** November 17–18, 2026 (IST / +0530)  
**Affected Host:** `pharm-web01` (`shop[.]sembaruthi[.]example`)  
**Severity:** Critical (Confirmed Data Exfiltration, Account Compromise & Persistence)  
**Artifacts Generated:** `out/timeline.csv` (534 events), `out/iocs.csv` (64 IOCs)

---

## 1. Executive Summary

Between November 17 and November 18, 2026, Sembaruthi Pharmacy's e-commerce web and application server (`pharm-web01`) suffered a multi-stage intrusion involving web application reconnaissance, unauthenticated database backup exfiltration, distributed web credential stuffing, SSH brute-force compromise of the `backup` service account, creation of a rogue local user (`support`), and staging of production application configuration files.

---

## 2. Attack Timeline & Technical Findings

| Timestamp (IST) | Source | Attacker IP (Defanged) | Account | Action / Evidence |
| :--- | :--- | :--- | :--- | :--- |
| `2026-11-17 22:14:02` – `22:15:18` | `access.log` | `203[.]0[.]113[.]77` | — | Automated web vulnerability scan: probed `/.env`, `/.git/config`, `/phpmyadmin/`, SQL injection (`UNION SELECT` -> HTTP 500), path traversal (`/etc/passwd` -> HTTP 400), and XSS (`/search?q=<script>...` -> HTTP 200). |
| `2026-11-17 22:15:22` | `access.log` | `203[.]0[.]113[.]77` | — | Discovered exposed directory index `GET /backup/` (HTTP 200). |
| `2026-11-17 22:19:31` | `access.log` | `203[.]0[.]113[.]77` | — | **Data Exfiltration:** Downloaded full database backup `GET /backup/shop_db_2026-11-15.sql.gz` (HTTP 200). |
| `2026-11-17` – `2026-11-18` | `access.log` | `198[.]51[.]100[.]50`–`59`+ | — | **Credential Stuffing:** Distributed automated `POST /login` bursts (25 requests per IP; 559 HTTP 401 failures, 467 HTTP 200 responses). |
| `2026-11-18` (prior to `02:19`) | `auth.log` | `203[.]0[.]113[.]45` | `root`, `backup`, `admin` | **SSH Brute Force:** 41 failed SSH login attempts from `203[.]0[.]113[.]45` (part of 162 total failed SSH attempts across logs). |
| `2026-11-18 02:19:07` | `auth.log` | `203[.]0[.]113[.]45` | `backup` | **Initial SSH Compromise:** Accepted SSH password login for `backup` from `203[.]0[.]113[.]45` port `41822`. |
| `2026-11-18 02:21:40` | `auth.log` | `203[.]0[.]113[.]45` | `backup` -> `root` | **Persistence:** Executed `sudo /usr/sbin/useradd -m -s /bin/bash support` (`UID=1007`). |
| `2026-11-18 02:22:05` | `auth.log` | `203[.]0[.]113[.]45` | `backup` -> `root` | **Persistence:** Executed `sudo /usr/bin/passwd support` to set backdoor password. |
| `2026-11-18 02:24:10` | `auth.log` | `203[.]0[.]113[.]45` | `backup` -> `root` | **Collection / Staging:** Archived sensitive web config via `sudo /usr/bin/tar czf /tmp/.c.tgz /var/www/shop/config`. |
| `2026-11-18 02:47:30` | `auth.log` | `203[.]0[.]113[.]45` | `support` | **Backdoor Access:** Logged in via SSH password as `support` from `203[.]0[.]113[.]45` port `41990`. |

---

## 3. Benign Activity Filtered Out (False Positives)

* **Internal Staff Typo (`10[.]20[.]0[.]31`):** Staff user `priya` recorded 8 failed SSH password attempts starting at `2026-11-17 09:02:11` from internal RFC 1918 host `10[.]20[.]0[.]31` before authenticating cleanly at `09:06:36`.
* **Scheduled Internal Backup (`10[.]20[.]0[.]40`):** Legitimate `backup` SSH public-key session at `2026-11-17 01:00:08` from internal backup server `10[.]20[.]0[.]40`.
* **Authorized Maintenance (`arul`):** `sudo /usr/bin/systemctl restart nginx` at `2026-11-18 10:05:12` by administrator `arul` on `pts/0`.
* **System Cron Jobs:** Routine hourly `CRON` sessions for `root(uid=0)`.

---

## 4. Indicators of Compromise (Defanged)

* **Malicious IPs:**
  * `203[.]0[.]113[.]45` — SSH brute-force source, `backup` account compromise, privilege escalation, and `support` backdoor login.
  * `203[.]0[.]113[.]77` — Web vulnerability scanner, SQLi/XSS/traversal attacker, and downloader of `/backup/shop_db_2026-11-15.sql.gz`.
  * `198[.]51[.]100[.]23`, `198[.]51[.]100[.]9` — External SSH brute-force sources (24 and 14 failed attempts).
  * `198[.]51[.]100[.]50` through `198[.]51[.]100[.]59` (and related `/24` sources) — Distributed `POST /login` credential-stuffing nodes.
* **Compromised / Rogue Accounts:**
  * `backup` (compromised via SSH password authentication; should be key-only).
  * `support` (`UID=1007`, unauthorized local backdoor account).
* **Malicious File & Web Paths:**
  * `/tmp/.c.tgz` (staged archive of `/var/www/shop/config`).
  * `/backup/shop_db_2026-11-15.sql.gz` (exfiltrated database dump).

---

## 5. Containment, Eradication & Remediation Actions

1. **Immediate Containment (0–2 Hours):**
   * Block `203[.]0[.]113[.]45`, `203[.]0[.]113[.]77`, and the `198[.]51[.]100[.]0/24` credential-stuffing IPs at the perimeter firewall/WAF.
   * Lock and delete the unauthorized `support` account (`userdel -r support`), terminate active SSH sessions for `backup` and `support`, and inspect `/tmp/.c.tgz` before securely removing it.
2. **Credential & Secret Rotation (2–6 Hours):**
   * Because `/backup/shop_db_2026-11-15.sql.gz` and `/var/www/shop/config` were exposed, immediately rotate all database credentials, API keys, session signing secrets, and customer password hashes (force password resets for accounts with `200` responses during the `POST /login` stuffing window).
   * Disable SSH password authentication (`PasswordAuthentication no` in `/etc/ssh/sshd_config`) and restrict `backup` to SSH key authentication from `10[.]20[.]0[.]40` only, removing its `sudo` privileges.
3. **Application & Web Hardening (6–24 Hours):**
   * Remove `/backup/` from the public web root (`/var/www/shop`) and disable Nginx directory indexing (`autoindex off;`).
   * Parameterize SQL queries on `/product?id=` to eliminate SQL injection, HTML-escape search output on `/search?q=` to fix reflected XSS, and deploy rate limiting / CAPTCHA on `POST /login`.
