"""Tamper-evident evidence logger.

Every event is written as one JSON line. Each entry stores the SHA-256 hash of the
previous entry (hash chain), so editing or deleting an old line is detectable with
`EvidenceLogger.verify()`.
"""
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_LOG = os.environ.get("SECURENET_LOG", "logs/evidence.jsonl")
GENESIS = "0" * 64


def _digest(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class EvidenceLogger:
    def __init__(self, module: str, path: str = DEFAULT_LOG):
        self.module = module
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        last = GENESIS
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    def log(self, event: str, severity: str = "INFO", **details) -> dict:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "module": self.module,
            "severity": severity,
            "event": event,
            "details": details,
            "prev_hash": self._last_hash(),
        }
        entry["hash"] = _digest(entry)
        with self.path.open("a") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    @staticmethod
    def verify(path: str = DEFAULT_LOG):
        """Return (ok, entries_checked, message)."""
        prev, count = GENESIS, 0
        for i, line in enumerate(Path(path).read_text().splitlines(), 1):
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry["prev_hash"] != prev:
                return False, count, f"chain broken at line {i} (prev_hash mismatch)"
            if _digest(entry) != entry["hash"]:
                return False, count, f"entry modified at line {i} (hash mismatch)"
            prev, count = entry["hash"], count + 1
        return True, count, "hash chain intact"
