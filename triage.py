"""Task 1: Log Analysis & Incident Triage for Sembaruthi Pharmacy."""
import csv
import os
import re
from collections import Counter, defaultdict
from datetime import datetime
from urllib.parse import unquote

import sec_utils

AUTH_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\[:]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
)
SUDO_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>[^;]+)\s*;\s*USER=(?P<runas>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
USERADD_RE = re.compile(
    r"new user:\s*name=(?P<user>[^,]+),\s*UID=(?P<uid>\d+)"
)

ACCESS_RE = re.compile(
    r'^(?P<ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]+"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+)\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"'
)

ATTACK_PATTERNS = re.compile(
    r"(\.\./|%2e%2e|union\s+select|or\s+1=1|information_schema|<script|%3cscript|"
    r"/\.env|/\.git|/wp-admin|/wp-login|/phpmyadmin|/admin|/backup|/config|"
    r";\s*(?:cat|id|whoami|uname|wget|curl)|\|\s*(?:cat|id|whoami|sh|bash))",
    re.IGNORECASE,
)


def load_auth(path="data/auth.log", year=2026):
    """Parse syslog auth.log entries into structured dictionaries."""
    events = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\r\n")
            m = AUTH_RE.match(line)
            if not m:
                continue
            ts = sec_utils.parse_syslog_ts(m.group("ts"), year)
            proc = m.group("proc").strip()
            msg = m.group("msg")

            event_type = "other"
            user = ""
            ip = ""
            detail = msg

            if proc == "sshd":
                fm = FAILED_RE.search(msg)
                am = ACCEPTED_RE.search(msg)
                if fm:
                    event_type = "failed"
                    user = fm.group("user")
                    ip = fm.group("ip")
                    detail = f"Failed SSH password for {user} from {ip} port {fm.group('port')}"
                elif am:
                    event_type = "accepted"
                    user = am.group("user")
                    ip = am.group("ip")
                    detail = f"Accepted SSH {am.group('method')} for {user} from {ip} port {am.group('port')}"
            elif proc == "sudo":
                sm = SUDO_RE.match(msg)
                if sm:
                    event_type = "sudo"
                    user = sm.group("user")
                    detail = f"sudo as {sm.group('runas')}: {sm.group('cmd').strip()}"
            elif proc == "useradd":
                um = USERADD_RE.search(msg)
                if um:
                    event_type = "useradd"
                    user = um.group("user")
                    detail = f"New local account created: {user} (UID={um.group('uid')})"

            events.append({
                "ts": ts,
                "source": "auth.log",
                "proc": proc,
                "event": event_type,
                "user": user,
                "ip": ip,
                "detail": detail,
                "raw": line,
            })
    return events


def load_access(path="data/access.log"):
    """Parse Nginx combined access.log entries into structured dictionaries."""
    events = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\r\n")
            m = ACCESS_RE.match(line)
            if not m:
                continue
            # Strip timezone offset (+0530) so timestamps align cleanly on IST local wall time
            ts_str = m.group("ts").split()[0]
            ts = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S")
            path_raw = m.group("path")
            decoded_path = unquote(path_raw)
            status = int(m.group("status"))
            is_suspicious = bool(
                ATTACK_PATTERNS.search(decoded_path)
                or ATTACK_PATTERNS.search(m.group("ua"))
                or any(tool in m.group("ua").lower() for tool in ("sqlmap", "nikto", "gobuster", "dirb", "wfuzz", "hydra", "curl/", "python-requests"))
            )
            events.append({
                "ts": ts,
                "source": "access.log",
                "ip": m.group("ip"),
                "method": m.group("method"),
                "path": path_raw,
                "decoded_path": decoded_path,
                "status": status,
                "bytes": int(m.group("bytes")),
                "referer": m.group("referer"),
                "ua": m.group("ua"),
                "suspicious": is_suspicious,
                "raw": line,
            })
    return events


def is_external_ip(ip):
    """Return True if ip is non-empty and not in RFC 1918 private space."""
    if not ip:
        return False
    return not sec_utils.is_private_ip(ip)


def build_timeline(auth_events, access_events):
    """Build chronological list of security-relevant events across auth and access logs."""
    timeline = []

    for e in auth_events:
        if e["event"] in ("failed", "accepted", "sudo", "useradd"):
            # Include all failed, sudo, useradd, plus external or anomalous accepted logins
            if e["event"] != "accepted" or is_external_ip(e["ip"]) or e["user"] in ("backup", "support", "root"):
                timeline.append({
                    "timestamp": e["ts"].isoformat(sep=" "),
                    "source": e["source"],
                    "ip": e["ip"],
                    "user": e["user"],
                    "event": e["event"],
                    "detail": e["detail"],
                })

    # Track web credential stuffing / brute-force POST /login bursts
    login_failures_by_ip = Counter(
        e["ip"] for e in access_events if e["method"] == "POST" and "/login" in e["path"] and e["status"] in (401, 403, 200)
    )

    for e in access_events:
        if e["suspicious"] or (e["method"] == "POST" and "/login" in e["path"] and login_failures_by_ip[e["ip"]] >= 10):
            ev_label = "web_attack" if e["suspicious"] else "web_login_attempt"
            timeline.append({
                "timestamp": e["ts"].isoformat(sep=" "),
                "source": e["source"],
                "ip": e["ip"],
                "user": "",
                "event": ev_label,
                "detail": f"{e['method']} {e['path']} -> HTTP {e['status']} ({e['bytes']}B) UA={e['ua'][:60]}",
            })

    timeline.sort(key=lambda row: row["timestamp"])
    return timeline


def extract_iocs(auth_events, access_events):
    """Extract and defang Indicators of Compromise (IPs, malicious URLs/paths, rogue users)."""
    iocs = {}

    def record(ioc_type, value, ts_str, context):
        key = (ioc_type, value)
        if key not in iocs:
            iocs[key] = {
                "type": ioc_type,
                "value": value,
                "defanged": sec_utils.defang(value) if ioc_type in ("ip", "url", "domain") else value,
                "first_seen": ts_str,
                "last_seen": ts_str,
                "count": 0,
                "context": context,
            }
        entry = iocs[key]
        entry["count"] += 1
        if ts_str < entry["first_seen"]:
            entry["first_seen"] = ts_str
        if ts_str > entry["last_seen"]:
            entry["last_seen"] = ts_str

    for e in auth_events:
        ts_str = e["ts"].isoformat(sep=" ")
        if e["event"] in ("failed", "accepted") and is_external_ip(e["ip"]):
            record("ip", e["ip"], ts_str, f"External SSH {e['event']} activity targeting {e['user']}")
        if e["event"] == "useradd":
            record("account", e["user"], ts_str, "Unauthorized local user created via sudo useradd")
        if e["event"] == "sudo" and "/tmp/.c.tgz" in e["detail"]:
            record("file_path", "/tmp/.c.tgz", ts_str, "Staged archive of /var/www/shop/config")

    login_post_counts = Counter(
        e["ip"] for e in access_events if e["method"] == "POST" and "/login" in e["path"]
    )
    for e in access_events:
        ts_str = e["ts"].isoformat(sep=" ")
        if e["suspicious"] or login_post_counts[e["ip"]] >= 10:
            ctx = "Web attack / probing activity" if e["suspicious"] else "Automated web login credential stuffing"
            record("ip", e["ip"], ts_str, ctx)
            if e["suspicious"]:
                record("url_path", e["path"], ts_str, f"Suspicious HTTP {e['status']} request from {sec_utils.defang(e['ip'])}")

    return sorted(iocs.values(), key=lambda r: (r["type"], -r["count"], r["value"]))


def write_outputs(timeline, iocs, out_dir="out"):
    """Write timeline.csv and iocs.csv to out/."""
    os.makedirs(out_dir, exist_ok=True)

    timeline_path = os.path.join(out_dir, "timeline.csv")
    with open(timeline_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["timestamp", "source", "ip", "user", "event", "detail"])
        writer.writeheader()
        writer.writerows(timeline)

    iocs_path = os.path.join(out_dir, "iocs.csv")
    with open(iocs_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["type", "value", "defanged", "first_seen", "last_seen", "count", "context"]
        )
        writer.writeheader()
        writer.writerows(iocs)


def main():
    auth_events = load_auth()
    access_events = load_access()
    timeline = build_timeline(auth_events, access_events)
    iocs = extract_iocs(auth_events, access_events)
    write_outputs(timeline, iocs)

    print(f"Loaded {len(auth_events)} auth.log events and {len(access_events)} access.log events.")
    print(f"Auth summary: {Counter(e['event'] for e in auth_events)}")

    failed_by_ip = Counter(e["ip"] for e in auth_events if e["event"] == "failed")
    print("Top SSH failed IPs:", failed_by_ip.most_common(10))

    failed_by_user = Counter(e["user"] for e in auth_events if e["event"] == "failed")
    print("Top SSH failed users:", failed_by_user.most_common(10))

    print("\nExternal SSH Accepted Logins:")
    for e in auth_events:
        if e["event"] == "accepted" and is_external_ip(e["ip"]):
            print(f"  {e['ts']} | user={e['user']} | ip={e['ip']} | {e['detail']}")

    print("\nSudo & Useradd Events:")
    for e in auth_events:
        if e["event"] in ("sudo", "useradd"):
            print(f"  {e['ts']} | {e['event']} | user={e['user']} | {e['detail']}")

    sus_web = [e for e in access_events if e["suspicious"]]
    print(f"\nSuspicious Web Requests ({len(sus_web)} total):")
    print("  By IP:", Counter(e["ip"] for e in sus_web).most_common(10))
    for e in sus_web[:15]:
        print(f"  {e['ts']} | {e['ip']} | {e['method']} {e['path']} -> {e['status']}")

    login_posts = [e for e in access_events if e["method"] == "POST" and "/login" in e["path"]]
    print(f"\nPOST /login requests ({len(login_posts)} total):")
    print("  By IP:", Counter(e["ip"] for e in login_posts).most_common(10))
    print("  By Status:", Counter(e["status"] for e in login_posts))

    print(f"\nWrote {len(timeline)} rows to out/timeline.csv and {len(iocs)} rows to out/iocs.csv.")


if __name__ == "__main__":
    main()