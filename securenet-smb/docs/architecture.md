# Architecture

```mermaid
flowchart LR
    I[Internet] --> FW[Edge Firewall]
    FW --> DMZ[DMZ: Web Shop + SSH Bastion]
    FW --> LAN[LAN: Workstations, File Server, Backup NAS]
    FW --> POS[POS segment]
    FW --> G[Guest Wi-Fi - isolated]
```

## Defense-in-depth layers

| Layer | Control | Module |
|---|---|---|
| Identify | Asset inventory, STRIDE threat model, risk ranking | `threat_mapping.py` |
| Protect (systems) | CIS-style audit of SSH, password policy, firewall + auto-remediation | `hardening.py` |
| Protect (data) | Authenticated encryption, salted password hashing, integrity manifest | `crypto_tools.py` |
| Detect (app) | Localhost-only web vulnerability tester | `web_scanner.py` |
| Detect/Respond | Auth-log analytics, containment, NIST playbook | `incident_response.py` |
| Evidence | Hash-chained, tamper-evident JSONL log used by every module | `logger.py` |

## Design decisions
* **Safe by design:** the scanner only accepts loopback targets; containment is *simulated*
  (blocklist + recommended commands) and never executes firewall changes.
* **Standard library first:** only `cryptography` is required (for Fernet/PBKDF2).
* **Evidence first:** every finding, audit, encryption and incident event is logged with a hash chain.
* **Before/after:** each module demonstrates a weak state and the hardened state with a measurable score.
