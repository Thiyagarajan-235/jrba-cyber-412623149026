# jrba-cyber-412623149026

# Security Operations & Engineering Assessment

Comprehensive security engineering repository covering log triage, detection engineering, phishing analysis, vulnerability configuration review, and security utility debugging.

## Repository Structure

```text
├── config/
│   ├── nginx.conf              # Nginx configuration audited in Task 3
│   └── sshd_config             # OpenSSH daemon configuration audited in Task 3
├── data/
│   ├── access.log              # Web access logs for pharm-web01
│   ├── auth.log                # Authentication logs for pharm-web01
│   ├── ground_truth.csv        # Labeled alert ground truth for detection evaluation
│   └── emails/                 # Sample email files (mail1.eml – mail4.eml)
├── out/
│   ├── iocs.csv                # 64 extracted and defanged Indicators of Compromise
│   └── timeline.csv            # 534 reconstructed intrusion timeline events
├── rules/
│   └── sembaruthi.rules        # Time-windowed detection rules (RULE-001 to RULE-004)
├── tests/
│   └── test_sec.py             # Unit and boundary tests for security utilities
├── triage.py                   # Log parser, timeline reconstructor, and IOC extractor
├── detections.py               # Detection rule engine and ground-truth evaluator
├── phishing.py                 # EML header, link, lookalike domain, and attachment analyzer
├── vulnreview.py               # CVSS v3.1 base score calculator and config auditor
├── sec_utils.py                # Core security helper utilities (defang, entropy, CVSS, IP)
├── INCIDENT_REPORT.md          # Task 1: pharm-web01 intrusion analysis and containment report
├── PHISHING_REPORT.md          # Task 2: Email classification and artifact analysis report
├── VULN_REVIEW.md              # Task 3: Configuration audit findings and remediation snippets
├── BUGS.md                     # Task 4: Root-cause analysis of 6 defects in sec_utils.py
└── AI_Log.xlsx                 # Log of AI prompts, outputs, and human verification steps