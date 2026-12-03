"""Module 1 - Threat mapping (STRIDE + likelihood x impact risk scoring)."""
import json
from pathlib import Path

from .logger import EvidenceLogger

# (STRIDE category, threat description, likelihood modifier)
THREATS = {
    "firewall":    [("Tampering", "Default credentials / rule base altered", 0),
                    ("Denial of Service", "WAN flooding exhausts the link", 0)],
    "web_server":  [("Tampering", "Injection or defacement of the web app", 0),
                    ("Information Disclosure", "Verbose errors, exposed backup files", 0),
                    ("Spoofing", "Session hijacking via weak cookies", -1)],
    "file_server": [("Information Disclosure", "Ransomware / data theft over SMB", 0),
                    ("Elevation of Privilege", "Over-permissive shares", 0)],
    "ssh_server":  [("Spoofing", "Brute force / credential stuffing against SSH", 1),
                    ("Elevation of Privilege", "Root login enabled", 0)],
    "workstation": [("Spoofing", "Phishing leads to credential theft", 1),
                    ("Tampering", "Malware via unpatched software", 0)],
    "pos":         [("Information Disclosure", "Card data skimming (RAM scraper)", 0),
                    ("Repudiation", "No audit trail for transactions", -1)],
    "wifi_ap":     [("Spoofing", "Evil-twin access point", 0),
                    ("Elevation of Privilege", "Guest users pivot into LAN", 0)],
    "backup":      [("Tampering", "Backups encrypted or deleted by attacker", 0),
                    ("Information Disclosure", "Unencrypted backup media stolen", 0)],
}

MITIGATION = {
    "Spoofing": "MFA, key-based auth, rate limiting, lockout",
    "Tampering": "Hardening baseline, patching, integrity monitoring",
    "Repudiation": "Centralised tamper-evident logging",
    "Information Disclosure": "Encryption at rest/in transit, least privilege",
    "Denial of Service": "Rate limiting, upstream filtering, redundancy",
    "Elevation of Privilege": "Least privilege, network segmentation",
}


def rating(score: int) -> str:
    return ("Critical" if score >= 20 else "High" if score >= 12
            else "Medium" if score >= 6 else "Low")


def run(config="config/network_assets.json", out="reports/threat_map.json"):
    log = EvidenceLogger("threat_mapping")
    data = json.loads(Path(config).read_text())
    log.log("threat_model_started", assets=len(data["assets"]))
    rows = []
    for a in data["assets"]:
        for stride, desc, mod in THREATS.get(a["type"], []):
            likelihood = max(1, min(5, a["exposure"] + mod))
            score = likelihood * a["criticality"]
            rows.append({"asset": a["name"], "zone": a["zone"], "stride": stride,
                         "threat": desc, "likelihood": likelihood,
                         "impact": a["criticality"], "risk": score,
                         "rating": rating(score), "mitigation": MITIGATION[stride]})
    rows.sort(key=lambda r: r["risk"], reverse=True)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(rows, indent=2))
    summary = {r: sum(1 for x in rows if x["rating"] == r)
               for r in ("Critical", "High", "Medium", "Low")}
    log.log("threat_model_completed", threats=len(rows), **summary)
    return rows, summary
