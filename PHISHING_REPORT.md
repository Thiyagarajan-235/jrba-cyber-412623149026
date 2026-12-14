# Phishing & Email Triage Report: Sembaruthi Pharmacy

**Scope:** `data/emails/mail1.eml` – `mail4.eml`  
**Triage Engine:** `phishing.py` (Automated Header, Auth, Lookalike Domain & Attachment Analysis)  
**Artifacts Generated:** `out/phishing_triage.csv`

---

## 1. Executive Summary Table

| Email | Verdict | Sender (Defanged) | Origin IP (Defanged) | Key Forensic Findings |
| :--- | :--- | :--- | :--- | :--- |
| `mail1.eml` | **Phishing** | `accounts@sembaruthi-pharma[.]example` | `203[.]0[.]113[.]45` | Spoofed internal sender (`spf=fail`, `dkim=none`, `dmarc=fail`); `Reply-To` points to `sembaruthi[.]accounts@freemail[.]example`; deceptive `<a href>` link and `Invoice_4471.html` attachment form submit credentials to `hxxp://sembaruth1-portal[.]example/collect[.]php`. Correlates directly with SSH attacker IP `203[.]0[.]113[.]45`. |
| `mail2.eml` | **Legitimate** | `orders@medilink-distributors[.]example` | `192[.]0[.]2[.]25` | Valid `spf=pass`, `dkim=pass`, `dmarc=pass` from verified distributor; consistent tracking URL (`hxxps://medilink-distributors[.]example/track/8812`) and benign `PO_8812.csv` order attachment. |
| `mail3.eml` | **Spam** | `promo@gift-bonanza[.]example` | `198[.]51[.]100[.]140` | Unsolicited bulk promotional/sweepstakes lure (`Diwali bumper gift - a free 32-inch TV`) with `spf=softfail`, `dmarc=none`, and opt-out footer (`reply STOP`). No brand impersonation or credential harvesting. |
| `mail4.eml` | **BEC** | `arul[.]selvam@sembaruthl[.]example` | `203[.]0[.]113[.]88` | Executive impersonation of Managing Director Arul Selvam from typosquatted domain `sembaruthl[.]example` (`l` replacing `i`, Levenshtein distance 1); urgent confidential wire transfer demand (`Rs 4,80,000`) claiming unavailability for phone verification. |

---

## 2. Detailed Case Breakdown & Indicators of Compromise (Defanged)

### Case 1: `mail1.eml` — Credential Harvesting Phishing (`Phishing`)
* **Target:** `priya[.]k@sembaruthi[.]example`
* **Authentication:** `spf=fail` (`203[.]0[.]113[.]45`), `dkim=none`, `dmarc=fail` (`header.from=sembaruthi-pharma[.]example`).
* **Deception Mechanics:**
  * Urgent pretext claiming Supplier GST invoice `4471` is overdue and the account will be suspended today.
  * Anchor text displays `hxxps://portal[.]sembaruthi[.]example/invoices`, masking the real destination `hxxp://sembaruth1-portal[.]example/login[.]php?u=priya[.]k`.
  * Attached `Invoice_4471.html` (SHA-256: `33c7bc0b47a7dbbccfa15c00d59928adb6132c5643a628dce6cf7dd68876730a`) renders a fake supplier login page posting `email` and `pass` to `hxxp://sembaruth1-portal[.]example/collect[.]php`.
* **Threat Attribution Link:** Sent from `203[.]0[.]113[.]45`, the same external IP responsible for the SSH brute-force compromise of `backup` on `pharm-web01`.

### Case 2: `mail2.eml` — Routine Supplier Purchase Order (`Legitimate`)
* **Target:** `purchase@sembaruthi[.]example`
* **Authentication:** `spf=pass`, `dkim=pass`, `dmarc=pass` (`medilink-distributors[.]example`, IP `192[.]0[.]2[.]25`).
* **Attachment:** `PO_8812.csv` (SHA-256: `96af0b6acee5986cd84e18cdbb577de54c9768f3691cd56d6c8395950ebe3eff`) containing standard pharmacy line items (Paracetamol, ORS, Vitamin C). No action required.

### Case 3: `mail3.eml` — Promotional Sweepstakes (`Spam`)
* **Target:** `store1@sembaruthi[.]example`
* **Authentication:** `spf=softfail` (`198[.]51[.]100[.]140`), `dkim=pass`, `dmarc=none`.
* **Indicators:** `hxxp://gift-bonanza[.]example/claim?id=5521`. Block sender domain at the spam gateway.

### Case 4: `mail4.eml` — Executive Wire Fraud (`BEC`)
* **Target:** `accounts@sembaruthi[.]example`
* **Spoofed Domain:** `sembaruthl[.]example` (homoglyph substitution of lowercase `l` for `i` in `sembaruthi[.]example`), hosted on `203[.]0[.]113[.]88` with attacker-controlled SPF/DKIM/DMARC records.
* **Indicators:** Requests urgent, confidential transfer of `Rs 4,80,000` while claiming to be in a bank meeting and unreachable by phone.

---

## 3. Recommended Email & Domain Defenses

1. **Enforce Strict DMARC (`p=reject`):** Publish `v=DMARC1; p=reject; rua=...` on both `sembaruthi[.]example` and `sembaruthi-pharma[.]example` so spoofed messages like `mail1.eml` are rejected at the MX gateway.
2. **Block Malicious IOCs & HTML Attachments:** Block sender IPs `203[.]0[.]113[.]45`, `203[.]0[.]113[.]88`, and domains `sembaruth1-portal[.]example` and `sembaruthl[.]example`. Quarantine inbound `.html`/`.htm` email attachments by default.
3. **External Sender Banners & Out-of-Band Payment Verification:** Prepend an `[EXTERNAL]` warning banner to emails from outside domains and require dual-channel phone verification (using a known directory number, never a number in the email) for any payment or supplier bank detail change.
