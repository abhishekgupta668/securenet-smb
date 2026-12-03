import json, os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["SECURENET_LOG"] = os.path.join(tempfile.mkdtemp(), "test.jsonl")

from securenet import crypto_tools as ct, hardening, incident_response as ir, web_scanner, demo_app
from securenet.logger import EvidenceLogger

ROOT = Path(__file__).resolve().parents[1]
S = ROOT / "samples"


class Logger(unittest.TestCase):
    def test_chain_detects_tampering(self):
        p = os.path.join(tempfile.mkdtemp(), "e.jsonl")
        lg = EvidenceLogger("t", p)
        for i in range(3):
            lg.log("e", n=i)
        self.assertTrue(EvidenceLogger.verify(p)[0])
        txt = Path(p).read_text().replace('"n": 1', '"n": 9')
        Path(p).write_text(txt)
        self.assertFalse(EvidenceLogger.verify(p)[0])


class Hardening(unittest.TestCase):
    def test_weak_vs_hardened(self):
        for kind, weak, good in [("sshd", "sshd_config_weak", "sshd_config_hardened"),
                                 ("password_policy", "password_policy_weak.conf", "password_policy_hardened.conf"),
                                 ("firewall", "firewall_weak.rules", "firewall_hardened.rules")]:
            self.assertLess(hardening.audit(kind, str(S / weak))["score"], 50)
            self.assertEqual(hardening.audit(kind, str(S / good))["score"], 100)

    def test_remediation(self):
        out = os.path.join(tempfile.mkdtemp(), "sshd")
        hardening.remediate_sshd(str(S / "sshd_config_weak"), out)
        self.assertEqual(hardening.audit("sshd", out)["score"], 100)


class Crypto(unittest.TestCase):
    def test_roundtrip_and_tamper(self):
        d = tempfile.mkdtemp()
        enc, dec = os.path.join(d, "a.enc"), os.path.join(d, "a.txt")
        ct.encrypt_file(S / "customer_records.csv", enc, "pw-123")
        ct.decrypt_file(enc, dec, "pw-123")
        self.assertEqual(Path(dec).read_bytes(), (S / "customer_records.csv").read_bytes())
        with self.assertRaises(Exception):
            ct.decrypt_file(enc, dec, "wrong")

    def test_password_hash(self):
        h = ct.hash_password("s3cret!")
        self.assertTrue(ct.verify_password("s3cret!", h))
        self.assertFalse(ct.verify_password("other", h))
        self.assertNotEqual(h, ct.hash_password("s3cret!"))   # unique salt


class Web(unittest.TestCase):
    def test_scanner_before_after_and_guard(self):
        a, b = demo_app.start("vulnerable", 8091), demo_app.start("hardened", 8092)
        try:
            bad = web_scanner.scan("http://127.0.0.1:8091")
            good = web_scanner.scan("http://127.0.0.1:8092")
        finally:
            a.shutdown(); b.shutdown()
        self.assertGreaterEqual(len(bad["findings"]), 5)
        self.assertEqual(good["findings"], [])
        with self.assertRaises(PermissionError):
            web_scanner.scan("http://example.com")


class Incident(unittest.TestCase):
    def test_detects_both_attacks(self):
        inc = ir.detect(str(S / "auth.log"))
        self.assertEqual(len(inc), 2)
        self.assertEqual(inc[0]["source_ip"], "203.0.113.45")
        self.assertEqual(inc[0]["severity"], "Critical")
        self.assertNotIn("192.168.1.20", [i["source_ip"] for i in inc])


if __name__ == "__main__":
    unittest.main(verbosity=2)
