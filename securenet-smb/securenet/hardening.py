"""Module 2 - System hardening auditor (CIS-style checks) with auto-remediation."""
import re
from pathlib import Path

from .logger import EvidenceLogger

WEIGHT = {"Critical": 5, "High": 4, "Medium": 2, "Low": 1}


def _kv(path, sep=None):
    out = {}
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(sep, 1) if sep else line.split(None, 1)
        if len(parts) == 2:
            out[parts[0].strip()] = parts[1].strip()
    return out


def _int(v, default=10**6):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


# (id, severity, description, predicate(config_dict) -> bool)
SSHD_RULES = [
    ("SSH-1", "Critical", "Empty passwords are not permitted", lambda c: c.get("PermitEmptyPasswords", "no").lower() == "no"),
    ("SSH-2", "High", "Root login is disabled", lambda c: c.get("PermitRootLogin", "yes").lower() == "no"),
    ("SSH-3", "High", "Password authentication disabled (keys only)", lambda c: c.get("PasswordAuthentication", "yes").lower() == "no"),
    ("SSH-4", "Medium", "MaxAuthTries <= 4", lambda c: _int(c.get("MaxAuthTries")) <= 4),
    ("SSH-5", "Low", "LoginGraceTime <= 60 seconds", lambda c: _int(c.get("LoginGraceTime"), 120) <= 60),
    ("SSH-6", "Low", "X11 forwarding disabled", lambda c: c.get("X11Forwarding", "yes").lower() == "no"),
]

PASSWORD_RULES = [
    ("PWD-1", "High", "Minimum length >= 12", lambda c: _int(c.get("min_length"), 0) >= 12),
    ("PWD-2", "High", "Account lockout after <= 5 failures", lambda c: 0 < _int(c.get("lockout_threshold")) <= 5),
    ("PWD-3", "Critical", "MFA required for admin accounts", lambda c: c.get("require_mfa", "false").lower() == "true"),
    ("PWD-4", "Medium", "Maximum password age <= 90 days", lambda c: _int(c.get("max_age_days")) <= 90),
    ("PWD-5", "Medium", "Complexity enforced", lambda c: c.get("complexity", "false").lower() == "true"),
    ("PWD-6", "Low", "Password history >= 5", lambda c: _int(c.get("history"), 0) >= 5),
]

ADMIN_PORTS = {"22", "23", "3389", "445", "139"}


def _firewall_cfg(path):
    cfg = {"policy": {}, "allow": [], "logging": "off"}
    for line in Path(path).read_text().splitlines():
        t = line.split("#")[0].split()
        if not t:
            continue
        if t[0] == "POLICY" and len(t) == 3:
            cfg["policy"][t[1].lower()] = t[2].upper()
        elif t[0] == "ALLOW" and len(t) == 4:
            cfg["allow"].append({"proto": t[1], "src": t[2], "port": t[3]})
        elif t[0] == "LOGGING":
            cfg["logging"] = t[1].lower()
    return cfg


FIREWALL_RULES = [
    ("FW-1", "Critical", "Default inbound policy is DENY", lambda c: c["policy"].get("inbound") == "DENY"),
    ("FW-2", "Critical", "No ALLOW-any rule on all ports", lambda c: not any(r["port"] == "*" for r in c["allow"])),
    ("FW-3", "High", "Admin ports not open to the internet",
     lambda c: not any(r["src"] == "any" and r["port"] in ADMIN_PORTS for r in c["allow"])),
    ("FW-4", "Medium", "Default outbound policy is DENY (egress filtering)", lambda c: c["policy"].get("outbound") == "DENY"),
    ("FW-5", "Medium", "Firewall logging enabled", lambda c: c["logging"] == "on"),
]

TARGETS = {
    "sshd": (SSHD_RULES, lambda p: _kv(p)),
    "password_policy": (PASSWORD_RULES, lambda p: _kv(p, "=")),
    "firewall": (FIREWALL_RULES, _firewall_cfg),
}


def audit(kind: str, path: str):
    rules, loader = TARGETS[kind]
    cfg = loader(path)
    results = [{"id": i, "severity": s, "check": d, "passed": bool(fn(cfg))} for i, s, d, fn in rules]
    total = sum(WEIGHT[r["severity"]] for r in results)
    got = sum(WEIGHT[r["severity"]] for r in results if r["passed"])
    return {"kind": kind, "file": path, "results": results, "score": round(100 * got / total)}


def run(pairs):
    """pairs: list of (label, kind, path). Returns list of audit dicts."""
    log = EvidenceLogger("hardening")
    out = []
    for label, kind, path in pairs:
        res = audit(kind, path)
        res["label"] = label
        failed = [r["id"] for r in res["results"] if not r["passed"]]
        log.log("hardening_audit", "WARNING" if failed else "INFO",
                label=label, file=path, score=res["score"], failed=failed)
        out.append(res)
    return out


def remediate_sshd(src: str, dst: str):
    """Write a hardened copy of an sshd_config (never edits the original)."""
    wanted = {"PermitEmptyPasswords": "no", "PermitRootLogin": "no",
              "PasswordAuthentication": "no", "MaxAuthTries": "3",
              "LoginGraceTime": "30", "X11Forwarding": "no"}
    seen, lines = set(), []
    for line in Path(src).read_text().splitlines():
        t = line.split()
        if t and not line.strip().startswith("#") and t[0] in wanted:
            lines.append(f"{t[0]} {wanted[t[0]]}")
            seen.add(t[0])
        else:
            lines.append(line)
    lines += [f"{k} {v}" for k, v in wanted.items() if k not in seen]
    Path(dst).write_text("\n".join(lines) + "\n")
    EvidenceLogger("hardening").log("sshd_remediated", source=src, output=dst)
