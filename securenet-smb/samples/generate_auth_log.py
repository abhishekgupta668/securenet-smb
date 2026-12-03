"""Generates a deterministic fictional sshd auth.log (documentation IP ranges only)."""
from datetime import datetime, timedelta

HOST = "bastion01"
t0 = datetime(2026, 11, 14, 2, 10, 0)
lines, pid = [], 4100


def add(ts, msg):
    global pid
    pid += 1
    lines.append(f"{ts.strftime('%b %d %H:%M:%S')} {HOST} sshd[{pid}]: {msg}")


# Normal activity
add(datetime(2026, 11, 14, 1, 5, 12), "Accepted publickey for alice from 192.168.1.20 port 51122 ssh2")
add(datetime(2026, 11, 14, 1, 40, 3), "Failed password for alice from 192.168.1.20 port 51140 ssh2")
add(datetime(2026, 11, 14, 1, 40, 9), "Accepted password for alice from 192.168.1.20 port 51141 ssh2")

# Attack 1: brute force from 203.0.113.45, ends in a successful login
users = ["root", "admin", "root", "ubuntu", "root", "backup", "admin", "root", "test", "root", "backup", "backup"]
ts = t0
for i, u in enumerate(users):
    ts += timedelta(seconds=7)
    valid = "" if u in ("ubuntu", "test") else ""
    inv = "invalid user " if u in ("ubuntu", "test") else ""
    add(ts, f"Failed password for {inv}{u} from 203.0.113.45 port {40000 + i} ssh2")
ts += timedelta(seconds=11)
add(ts, "Accepted password for backup from 203.0.113.45 port 40020 ssh2")

# Attack 2: password spraying from 198.51.100.23 (one try per user)
ts = datetime(2026, 11, 14, 3, 2, 0)
for i, u in enumerate(["alice", "bob", "carol", "dave", "erin", "frank", "admin"]):
    ts += timedelta(seconds=40)
    add(ts, f"Failed password for {u} from 198.51.100.23 port {52000 + i} ssh2")

lines.sort(key=lambda s: datetime.strptime("2026 " + s[:15], "%Y %b %d %H:%M:%S"))
open("samples/auth.log", "w").write("\n".join(lines) + "\n")
print(f"wrote samples/auth.log ({len(lines)} lines)")
