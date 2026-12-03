"""Module 5 - Incident detection and response (log analysis + NIST-style playbook)."""
import re
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from .logger import EvidenceLogger

FAILED = re.compile(r"^(\w{3}\s+\d+ [\d:]{8}) \S+ sshd\[\d+\]: Failed password for (?:invalid user )?(\S+) from (\S+) port")
ACCEPT = re.compile(r"^(\w{3}\s+\d+ [\d:]{8}) \S+ sshd\[\d+\]: Accepted \S+ for (\S+) from (\S+) port")
THRESHOLD, WINDOW, SPRAY_USERS = 5, timedelta(minutes=5), 5


def _ts(s, year):
    return datetime.strptime(f"{year} {s}", "%Y %b %d %H:%M:%S")


def parse(path, year=2026):
    fails, accepts = defaultdict(list), defaultdict(list)
    for line in Path(path).read_text().splitlines():
        m = FAILED.match(line)
        if m:
            fails[m.group(3)].append((_ts(m.group(1), year), m.group(2)))
            continue
        m = ACCEPT.match(line)
        if m:
            accepts[m.group(3)].append((_ts(m.group(1), year), m.group(2)))
    return fails, accepts


def detect(path, year=2026):
    log = EvidenceLogger("incident_response")
    fails, accepts = parse(path, year)
    incidents = []
    for ip, ev in fails.items():
        ev.sort()
        burst = max((sum(1 for t, _ in ev if s <= t <= s + WINDOW) for s, _ in ev), default=0)
        users = sorted({u for _, u in ev})
        kinds = []
        spray = len(users) >= SPRAY_USERS and len(ev) / len(users) <= 1.5   # many users, ~1 try each
        if spray:
            kinds.append("Password spraying / user enumeration")
        elif burst >= THRESHOLD:
            kinds.append("Brute force")
        if not kinds:
            continue
        success = [(t, u) for t, u in accepts.get(ip, []) if t >= ev[0][0]]
        severity = "Critical" if success else "High"
        inc = {"source_ip": ip, "types": kinds, "failed_attempts": len(ev), "peak_5min": burst,
               "usernames": users, "first_seen": ev[0][0].isoformat(), "last_seen": ev[-1][0].isoformat(),
               "successful_login_after_failures": bool(success),
               "compromised_account": success[0][1] if success else None,
               "severity": severity}
        incidents.append(inc)
        log.log("incident_detected", "CRITICAL" if success else "WARNING", **{("incident_severity" if k == "severity" else k): v for k, v in inc.items() if k != "usernames"})
    incidents.sort(key=lambda i: (i["severity"] != "Critical", -i["failed_attempts"]))
    for n, inc in enumerate(incidents, 1):
        inc["id"] = f"INC-2026-{n:03d}"
    return incidents


def respond(incidents, blocklist="reports/blocklist.txt", report="reports/incident_report.md"):
    """Simulated containment: writes a blocklist + recommended commands. Nothing is executed."""
    log = EvidenceLogger("incident_response")
    Path(blocklist).parent.mkdir(parents=True, exist_ok=True)
    ips = [i["source_ip"] for i in incidents]
    Path(blocklist).write_text("\n".join(ips) + "\n")
    for ip in ips:
        log.log("containment_simulated", ip=ip, action="added to blocklist")

    md = ["# Incident Response Report", "", f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}", ""]
    for i in incidents:
        md += [f"## {i['id']} - {', '.join(i['types'])} from {i['source_ip']} ({i['severity']})", "",
               f"- Failed attempts: {i['failed_attempts']} (peak {i['peak_5min']} in 5 min)",
               f"- Accounts targeted: {', '.join(i['usernames'])}",
               f"- Window: {i['first_seen']} to {i['last_seen']}",
               f"- Successful login after failures: **{'YES - account ' + i['compromised_account'] if i['successful_login_after_failures'] else 'No'}**", ""]
    md += ["## Playbook (NIST SP 800-61 phases)", "",
           "| Phase | Action taken / recommended |", "|---|---|",
           "| Preparation | Central evidence log, auth log forwarding, response contacts defined |",
           "| Detection & Analysis | Threshold rules (>=5 failures in 5 min, >=5 usernames per IP) |",
           "| Containment | Block attacker IPs (blocklist.txt); disable compromised account; isolate bastion if needed |",
           "| Eradication | Rotate credentials, remove unknown keys/cron jobs, enforce key-only SSH + MFA |",
           "| Recovery | Restore from verified backup, monitor 72h, re-enable access gradually |",
           "| Lessons learned | Apply hardening baseline, add rate limiting (fail2ban), review log retention |", "",
           "## Recommended commands (review before running)", "", "```"]
    md += [f"sudo ufw deny from {ip}" for ip in ips]
    md += ["sudo passwd -l <compromised_account>", "```", ""]
    Path(report).write_text("\n".join(md))
    log.log("incident_report_written", report=report, incidents=len(incidents))
    return report
