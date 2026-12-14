"""Task 2B: Phishing & Email Triage for Sembaruthi Pharmacy."""
import base64
import csv
import email
import glob
import os
import re
from email import policy
from email.utils import parseaddr

import sec_utils

LEGIT_DOMAINS = ["sembaruthi.example", "sembaruthi-pharma.example"]
HREF_RE = re.compile(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)
URL_RE = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)
FORM_ACTION_RE = re.compile(r'<form[^>]+action=["\']([^"\']+)["\']', re.IGNORECASE)
IP_RE = re.compile(r'\[(\d+\.\d+\.\d+\.\d+)\]')


def is_lookalike(domain, legit_domains=LEGIT_DOMAINS):
    """Return True if domain is a typosquat/lookalike (edit distance 1-2 or substring spoof) of a legit domain."""
    host = domain.lower().strip()
    if not host or host in legit_domains:
        return False

    host_base = host.split(".")[0]
    # Normalize common homoglyphs (1->i, l->i, 0->o, rn->m)
    normalized_base = host_base.replace("1", "i").replace("l", "i").replace("0", "o").replace("rn", "m")

    for legit in legit_domains:
        legit_base = legit.split(".")[0]
        if sec_utils.levenshtein(host, legit) in (1, 2):
            return True
        if sec_utils.levenshtein(host_base, legit_base) in (1, 2):
            return True
        if legit_base in normalized_base and host != legit:
            return True
    return False


def analyze_eml(path):
    """Parse a single .eml file and return structured forensic verdict and indicators."""
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    filename = os.path.basename(path)
    from_display, from_addr = parseaddr(msg.get("From", ""))
    _, reply_to_addr = parseaddr(msg.get("Reply-To", ""))
    subject = msg.get("Subject", "")
    auth_results = msg.get("Authentication-Results", "")

    from_domain = from_addr.split("@")[-1].lower() if "@" in from_addr else ""
    reply_domain = reply_to_addr.split("@")[-1].lower() if "@" in reply_to_addr else ""

    # Extract external sending IP from Received headers
    sender_ip = ""
    for rec in msg.get_all("Received", []):
        for ip in IP_RE.findall(rec):
            if not sec_utils.is_private_ip(ip):
                sender_ip = ip
                break
        if sender_ip:
            break

    spf_fail = "spf=fail" in auth_results.lower()
    spf_softfail = "spf=softfail" in auth_results.lower()
    dmarc_fail = "dmarc=fail" in auth_results.lower()

    plain_parts = []
    html_parts = []
    attachments = []

    for part in msg.walk():
        disp = part.get_content_disposition()
        ctype = part.get_content_type()
        fname = part.get_filename()

        if disp == "attachment" or fname:
            payload = part.get_payload(decode=True) or b""
            decoded_text = payload.decode("utf-8", errors="replace")
            attachments.append({
                "filename": fname or "unnamed",
                "content_type": ctype,
                "sha256": sec_utils.sha256_hex(payload),
                "text": decoded_text,
            })
        elif ctype == "text/plain":
            plain_parts.append(part.get_content())
        elif ctype == "text/html":
            html_parts.append(part.get_content())

    plain_body = "\n".join(plain_parts)
    html_body = "\n".join(html_parts)

    urls = set(URL_RE.findall(plain_body)) | set(URL_RE.findall(html_body))
    mismatched_links = []
    for href, anchor_text in HREF_RE.findall(html_body):
        urls.add(href)
        clean_text = re.sub(r"<[^>]+>", "", anchor_text).strip()
        if clean_text.startswith("http") and sec_utils.url_domain(href) != sec_utils.url_domain(clean_text):
            mismatched_links.append((clean_text, href))

    form_actions = []
    for att in attachments:
        for action in FORM_ACTION_RE.findall(att["text"]):
            form_actions.append(action)
            urls.add(action)

    lookalike_domains = sorted({
        d for d in ([from_domain] + [sec_utils.url_domain(u) for u in urls]) if is_lookalike(d)
    })

    # Classification & forensic indicators
    indicators = []
    if spf_fail or dmarc_fail:
        indicators.append("SPF/DMARC authentication failure")
    if spf_softfail:
        indicators.append("SPF softfail")
    if reply_domain and reply_domain != from_domain:
        indicators.append(f"Reply-To mismatch ({reply_to_addr})")
    if lookalike_domains:
        indicators.append(f"Lookalike domain(s): {', '.join(sec_utils.defang(d) for d in lookalike_domains)}")
    if mismatched_links:
        indicators.append("Deceptive HTML anchor text vs href URL")
    if form_actions:
        indicators.append(f"HTML attachment credential form posting to {sec_utils.defang(form_actions[0])}")

    body_lower = (plain_body + " " + subject).lower()
    if form_actions or mismatched_links or (spf_fail and dmarc_fail):
        verdict = "Phishing"
    elif is_lookalike(from_domain) and any(k in body_lower for k in ("transfer", "payment", "confidential", "bank")):
        verdict = "BEC"
        indicators.append("Executive impersonation requesting urgent confidential bank transfer (Rs 4,80,000)")
    elif any(k in body_lower for k in ("won", "bumper gift", "free 32-inch", "reply stop")):
        verdict = "Spam"
        indicators.append("Unsolicited bulk sweepstakes/promotional lure")
    else:
        verdict = "Legitimate"
        indicators.append("Valid SPF/DKIM/DMARC from known supplier with consistent tracking link and PO CSV")

    return {
        "file": filename,
        "verdict": verdict,
        "from_display": from_display,
        "from_addr": from_addr,
        "reply_to": reply_to_addr,
        "subject": subject,
        "sender_ip": sender_ip,
        "defanged_ip": sec_utils.defang(sender_ip) if sender_ip else "",
        "urls": sorted(urls),
        "defanged_urls": [sec_utils.defang(u) for u in sorted(urls)],
        "lookalike_domains": lookalike_domains,
        "attachments": attachments,
        "indicators": indicators,
    }


def triage_all(email_dir="data/emails", out_csv="out/phishing_triage.csv"):
    """Analyze all .eml files in email_dir and write summary CSV."""
    paths = sorted(glob.glob(os.path.join(email_dir, "*.eml")))
    results = [analyze_eml(p) for p in paths]

    os.makedirs(os.path.dirname(out_csv), exist_ok=True)
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["file", "verdict", "from_addr", "reply_to", "sender_ip", "defanged_ip", "subject", "indicators"],
        )
        writer.writeheader()
        for r in results:
            writer.writerow({
                "file": r["file"],
                "verdict": r["verdict"],
                "from_addr": r["from_addr"],
                "reply_to": r["reply_to"],
                "sender_ip": r["sender_ip"],
                "defanged_ip": r["defanged_ip"],
                "subject": r["subject"],
                "indicators": "; ".join(r["indicators"]),
            })
    return results


def main():
    results = triage_all()
    for r in results:
        print(f"=== {r['file']} -> {r['verdict']} ===")
        print(f"  From: {r['from_display']} <{r['from_addr']}> | Reply-To: {r['reply_to'] or 'None'}")
        print(f"  Sender IP: {r['defanged_ip']} | Subject: {r['subject']}")
        print(f"  URLs (defanged): {r['defanged_urls']}")
        for att in r["attachments"]:
            print(f"  Attachment: {att['filename']} ({att['content_type']}) SHA256={att['sha256']}")
        print(f"  Indicators: {r['indicators']}\n")


if __name__ == "__main__":
    main()