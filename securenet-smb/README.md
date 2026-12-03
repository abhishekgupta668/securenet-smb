# SecureNet-SMB - Small Business Network Defense Platform

Capstone project: design and defend the network of a fictional 25-person retail business
(*BrightMart Retail*) by combining **threat mapping, system hardening, encryption, web
vulnerability testing and incident response**, with **logged evidence** and a **structured
defense report**.

> All data, hosts and IPs are fictional. Attacker IPs use documentation ranges
> (203.0.113.0/24, 198.51.100.0/24). The web scanner works on **localhost only**.

## Modules

| # | Module | File | What it demonstrates |
|---|--------|------|----------------------|
| 1 | Threat mapping | `securenet/threat_mapping.py` | STRIDE threats per asset, likelihood x impact risk score |
| 2 | System hardening | `securenet/hardening.py` | 16 CIS-style checks on sshd, password policy, firewall; auto-remediation |
| 3 | Encryption | `securenet/crypto_tools.py` | PBKDF2 + Fernet file encryption, salted password hashes, SHA-256 integrity manifest |
| 4 | Web vulnerability testing | `securenet/web_scanner.py`, `demo_app.py` | Headers, cookies, exposed paths, XSS reflection, SQL error disclosure - before/after |
| 5 | Incident response | `securenet/incident_response.py` | Brute-force and spraying detection, compromise indicator, containment, playbook |
| - | Evidence logging | `securenet/logger.py` | Hash-chained JSONL log; tampering is detectable |

## Requirements
* Python 3.9+
* `pip install -r requirements.txt` (only `cryptography`)

## Execution steps
```bash
git clone https://github.com/<your-username>/securenet-smb.git
cd securenet-smb
python3 -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python3 samples/generate_auth_log.py    # (optional) regenerate the sample SSH log
python3 run_all.py                      # runs all 5 modules, writes logs/ and reports/
python3 -m unittest discover -s tests -v   # 7 automated tests
```
Run the demo web app manually (optional):
`python3 -m securenet.demo_app vulnerable 8081` and `python3 -m securenet.demo_app hardened 8082`.

## Repository layout
```
securenet/        source code (one file per module)
config/           network asset inventory (JSON)
samples/          weak/hardened configs, fictional data, sample auth.log
tests/            unit tests
docs/             architecture notes
logs/             sample evidence log (evidence.jsonl) and console output
reports/          generated reports: threat map, audits, scan, incidents, summary
run_all.py        orchestrator
```

## Sample results (from `logs/sample_run_output.txt`)
* **Threat model:** 17 threats over 8 assets -> 6 Critical, 2 High, 8 Medium, 1 Low.
* **Hardening:** SSH 29% -> 100%, password policy 0% -> 100%, firewall 0% -> 100%.
* **Encryption:** round-trip OK; wrong passphrase and 1-bit-tampered ciphertext both rejected;
  manifest detects a modified file.
* **Web:** vulnerable app 8 findings (41 risk points) -> hardened app 0 findings.
* **Incidents:** INC-2026-001 brute force with successful login (Critical, account `backup`);
  INC-2026-002 password spraying (High). Evidence log: 34 entries, hash chain intact.

## Limitations and future work
Simulated environment (no live network capture); Fernet uses AES-128 (AES-256-GCM could be
added); detection is rule-based; next steps: fail2ban integration, TLS checks, SIEM export.
