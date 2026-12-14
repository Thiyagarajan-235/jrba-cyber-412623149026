"""Task 2A: Detection Engineering & Evaluation against Ground Truth."""
import csv
import os
from collections import defaultdict
from datetime import timedelta

import sec_utils
import triage

RULES_TEXT = """# Sembaruthi Pharmacy Detection Rules (Suricata / SIEM Logic)
# Format: RULE_ID | ACTIVITY | LOG_SOURCE | CONDITION | THRESHOLD | WINDOW

RULE-001 | brute_force | auth.log | external_ip AND event == "failed" | >= 10 failed logins | 10m
RULE-002 | password_spray | auth.log | external_ip AND event == "failed" | >= 5 distinct users | 15m
RULE-003 | credential_stuffing | access.log | external_ip AND method == "POST" AND path == "/login" AND status == 401 | >= 10 failed POSTs | 10m
RULE-004 | web_attack | access.log | external_ip AND suspicious_uri_or_payload | >= 3 attack probes | 10m
"""


def write_rules_file(path="rules/sembaruthi.rules"):
    """Write detection rules definition file."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(RULES_TEXT)


def load_ground_truth(path="data/ground_truth.csv"):
    """Load labeled ground truth (ip, activity) pairs."""
    truth = {}
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            truth[(row["ip"].strip(), row["activity"].strip())] = row["confirmed_by"].strip()
    return truth


def _max_in_window(timestamps, window_minutes):
    """Return maximum number of sorted timestamps falling within window_minutes."""
    if not timestamps:
        return 0
    ts_sorted = sorted(timestamps)
    window = timedelta(minutes=window_minutes)
    best = 1
    left = 0
    for right in range(len(ts_sorted)):
        while ts_sorted[right] - ts_sorted[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def run_detections(auth_events, access_events):
    """Evaluate all 4 detection rules and return list of alert dicts."""
    alerts = []

    # Group failed SSH logins by external IP
    failed_by_ip = defaultdict(list)
    for e in auth_events:
        if e["event"] == "failed" and e["ip"] and not sec_utils.is_private_ip(e["ip"]):
            failed_by_ip[e["ip"]].append(e)

    for ip, evs in sorted(failed_by_ip.items()):
        users = {e["user"] for e in evs if e["user"]}
        burst_10m = _max_in_window([e["ts"] for e in evs], 10)
        burst_15m = _max_in_window([e["ts"] for e in evs], 15)

        # RULE-002: Password spray (many distinct users targeted from one IP)
        if len(users) >= 5 and burst_15m >= 8:
            alerts.append({
                "rule_id": "RULE-002",
                "ip": ip,
                "activity": "password_spray",
                "count": len(evs),
                "detail": f"{len(evs)} failed SSH logins across {len(users)} distinct users",
            })
        # RULE-001: Single/few-target SSH brute force burst
        elif burst_10m >= 10:
            alerts.append({
                "rule_id": "RULE-001",
                "ip": ip,
                "activity": "brute_force",
                "count": len(evs),
                "detail": f"{len(evs)} failed SSH logins (peak {burst_10m} in 10m) targeting {sorted(users)}",
            })

    # RULE-003: Web POST /login credential stuffing
    login_401_by_ip = defaultdict(list)
    login_all_by_ip = defaultdict(list)
    for e in access_events:
        if e["method"] == "POST" and "/login" in e["path"] and not sec_utils.is_private_ip(e["ip"]):
            login_all_by_ip[e["ip"]].append(e)
            if e["status"] == 401:
                login_401_by_ip[e["ip"]].append(e)

    for ip, evs_401 in sorted(login_401_by_ip.items()):
        burst_10m = _max_in_window([e["ts"] for e in evs_401], 10)
        total_posts = len(login_all_by_ip[ip])
        if burst_10m >= 10:
            alerts.append({
                "rule_id": "RULE-003",
                "ip": ip,
                "activity": "credential_stuffing",
                "count": total_posts,
                "detail": f"{total_posts} POST /login requests ({len(evs_401)} HTTP 401)",
            })

    # RULE-004: Web vulnerability scanning / SQLi / LFI / XSS / backup download
    # RULE-004: Web vulnerability scanning / SQLi / LFI / XSS / backup download
    sus_web_by_ip = defaultdict(list)
    for e in access_events:
        if e["suspicious"] and "/login" not in e["path"] and not sec_utils.is_private_ip(e["ip"]):
            sus_web_by_ip[e["ip"]].append(e)

    for ip, evs in sorted(sus_web_by_ip.items()):
        burst_10m = _max_in_window([e["ts"] for e in evs], 10)
        if burst_10m >= 3:
            alerts.append({
                "rule_id": "RULE-004",
                "ip": ip,
                "activity": "web_attack",
                "count": len(evs),
                "detail": f"{len(evs)} malicious web probes/exploits detected",
            })

    return alerts


def evaluate(alerts, ground_truth, out_path="out/detection_eval.csv"):
    """Compare alerts against ground_truth.csv and write out/detection_eval.csv."""
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    detected_map = {(a["ip"], a["activity"]): a for a in alerts}
    all_keys = sorted(set(ground_truth.keys()) | set(detected_map.keys()))

    rows = []
    tp = fp = fn = 0
    for ip, activity in all_keys:
        in_truth = (ip, activity) in ground_truth
        in_det = (ip, activity) in detected_map
        if in_truth and in_det:
            status = "TP"
            tp += 1
        elif in_det and not in_truth:
            status = "FP"
            fp += 1
        else:
            status = "FN"
            fn += 1

        alert = detected_map.get((ip, activity), {})
        rows.append({
            "ip": ip,
            "defanged_ip": sec_utils.defang(ip),
            "activity": activity,
            "rule_id": alert.get("rule_id", ""),
            "status": status,
            "event_count": alert.get("count", 0),
            "confirmed_by": ground_truth.get((ip, activity), ""),
            "detail": alert.get("detail", "Missed by detection rules"),
        })

    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["ip", "defanged_ip", "activity", "rule_id", "status", "event_count", "confirmed_by", "detail"],
        )
        writer.writeheader()
        writer.writerows(rows)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1, "rows": rows}


def main():
    write_rules_file()
    auth_events = triage.load_auth()
    access_events = triage.load_access()
    ground_truth = load_ground_truth()
    alerts = run_detections(auth_events, access_events)
    metrics = evaluate(alerts, ground_truth)

    print(f"Generated {len(alerts)} detection alerts across 4 rules.")
    for a in alerts:
        print(f"  [{a['rule_id']}] {a['ip']} -> {a['activity']} ({a['detail']})")
    print(
        f"\nEvaluation vs ground_truth.csv: TP={metrics['tp']}, FP={metrics['fp']}, FN={metrics['fn']} | "
        f"Precision={metrics['precision']:.2%}, Recall={metrics['recall']:.2%}, F1={metrics['f1']:.2%}"
    )


if __name__ == "__main__":
    main()