"""Module 4 - Web vulnerability tester (passive/low-impact checks, localhost only).

The scanner refuses to run against anything except loopback addresses, so it can only
be used on the bundled demo app or on your own lab machine.
"""
import re
import urllib.error
import urllib.request
from urllib.parse import quote, urlparse

from .logger import EvidenceLogger

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
SEC_HEADERS = ["Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"]
SENSITIVE_PATHS = ["/backup.zip", "/config.bak", "/admin"]
SQL_ERR = re.compile(r"sqlite|syntax error|unrecognized token|sql", re.I)
MARKER = "<b>snprobe</b>"


def _get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "SecureNet-Scanner/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.headers, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode(errors="replace")


def scan(base_url: str, label: str = "target"):
    host = urlparse(base_url).hostname
    if host not in ALLOWED_HOSTS:
        raise PermissionError(f"Refusing to scan {host}: only localhost targets are allowed")
    log = EvidenceLogger("web_scanner")
    base = base_url.rstrip("/")
    findings = []

    def add(fid, sev, title, detail):
        findings.append({"id": fid, "severity": sev, "title": title, "detail": detail})
        log.log("finding", "WARNING", target=label, id=fid, finding_severity=sev, title=title)

    log.log("scan_started", target=base, label=label)
    status, headers, _ = _get(base + "/")

    missing = [h for h in SEC_HEADERS if h not in headers]
    if missing:
        add("WEB-1", "Medium", "Missing security headers", ", ".join(missing))

    banner = headers.get("Server", "")
    if re.search(r"\d+\.\d+", banner):
        add("WEB-2", "Low", "Server banner discloses version", banner)

    cookie = headers.get("Set-Cookie", "")
    if cookie and ("HttpOnly" not in cookie or "SameSite" not in cookie):
        add("WEB-3", "Medium", "Session cookie missing HttpOnly/SameSite", cookie)

    for path in SENSITIVE_PATHS:
        code, _, _ = _get(base + path)
        if code == 200:
            add("WEB-4", "High", "Sensitive path publicly accessible", path)

    _, _, body = _get(base + "/search?q=" + quote(MARKER))
    if MARKER in body:
        add("WEB-5", "High", "Reflected input not encoded (XSS indicator)", "/search?q= reflects HTML unescaped")

    code, _, body = _get(base + "/item?id=" + quote("1'"))
    if SQL_ERR.search(body):
        add("WEB-6", "Critical", "SQL error disclosure (injection indicator)", body.strip()[:120])

    weight = {"Critical": 10, "High": 6, "Medium": 3, "Low": 1}
    risk = sum(weight[f["severity"]] for f in findings)
    log.log("scan_completed", target=base, label=label, findings=len(findings), risk_points=risk)
    return {"label": label, "target": base, "findings": findings, "risk_points": risk}
