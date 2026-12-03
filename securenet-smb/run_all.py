#!/usr/bin/env python3
"""SecureNet-SMB orchestrator: runs every module, writes evidence logs and reports.

Usage:  python3 run_all.py
"""
import json
import time
from pathlib import Path

from securenet import crypto_tools as ct
from securenet import demo_app, hardening, incident_response as ir, threat_mapping, web_scanner
from securenet.logger import EvidenceLogger

DEMO_PASSPHRASE = "Demo-Passphrase-ChangeMe!"   # demo only - never hard-code real secrets
LINE = "=" * 64


def banner(t):
    print(f"\n{LINE}\n {t}\n{LINE}")


def main():
    Path("reports").mkdir(exist_ok=True)
    Path("logs/evidence.jsonl").unlink(missing_ok=True)
    core = EvidenceLogger("orchestrator")
    core.log("run_started", platform="SecureNet-SMB v1.0.0")
    summary = {}

    # 1. Threat mapping
    banner("MODULE 1: THREAT MAPPING (STRIDE + risk scoring)")
    rows, counts = threat_mapping.run()
    for r in rows[:6]:
        print(f" [{r['rating']:<8}] risk={r['risk']:>2}  {r['asset']:<24} {r['stride']}: {r['threat']}")
    print(f" ... {len(rows)} threats total -> {counts}")
    summary["threats"] = {"total": len(rows), **counts}

    # 2. Hardening
    banner("MODULE 2: SYSTEM HARDENING AUDIT (before vs after)")
    pairs = [("SSH (before)", "sshd", "samples/sshd_config_weak"),
             ("SSH (after)", "sshd", "samples/sshd_config_hardened"),
             ("Password policy (before)", "password_policy", "samples/password_policy_weak.conf"),
             ("Password policy (after)", "password_policy", "samples/password_policy_hardened.conf"),
             ("Firewall (before)", "firewall", "samples/firewall_weak.rules"),
             ("Firewall (after)", "firewall", "samples/firewall_hardened.rules")]
    audits = hardening.run(pairs)
    for a in audits:
        fails = [r["id"] for r in a["results"] if not r["passed"]]
        print(f" {a['label']:<26} score={a['score']:>3}%  failed={fails or '-'}")
    hardening.remediate_sshd("samples/sshd_config_weak", "reports/sshd_config_auto_remediated")
    auto = hardening.audit("sshd", "reports/sshd_config_auto_remediated")
    print(f" Auto-remediated sshd_config re-audited: {auto['score']}%")
    summary["hardening"] = [{"label": a["label"], "score": a["score"],
                             "failed": [r["id"] for r in a["results"] if not r["passed"]]} for a in audits]
    summary["hardening_auto_remediation_score"] = auto["score"]
    Path("reports/hardening_audit.json").write_text(json.dumps(audits, indent=2))

    # 3. Encryption
    banner("MODULE 3: ENCRYPTION & INTEGRITY")
    src, enc, dec = "samples/customer_records.csv", "reports/customer_records.csv.enc", "reports/customer_records.decrypted.csv"
    ct.encrypt_file(src, enc, DEMO_PASSPHRASE)
    print(f" Encrypted  {src} -> {enc} ({Path(enc).stat().st_size} bytes)")
    print(f" Ciphertext starts with: {Path(enc).read_bytes()[:22]!r}")
    ct.decrypt_file(enc, dec, DEMO_PASSPHRASE)
    roundtrip = Path(src).read_bytes() == Path(dec).read_bytes()
    print(f" Round-trip decrypt matches original: {roundtrip}")
    try:
        ct.decrypt_file(enc, "reports/should_not_exist", "wrong-passphrase")
        wrong = "decrypted (BAD)"
    except Exception:
        wrong = "rejected"
    print(f" Wrong passphrase: {wrong}")
    blob = bytearray(Path(enc).read_bytes()); blob[-5] ^= 0x01
    Path("reports/tampered.enc").write_bytes(bytes(blob))
    try:
        ct.decrypt_file("reports/tampered.enc", "reports/should_not_exist", DEMO_PASSPHRASE)
        tamper = "decrypted (BAD)"
    except Exception:
        tamper = "rejected"
    print(f" Tampered ciphertext (1 bit flipped): {tamper}")
    stored = ct.hash_password("Correct-Horse-9!")
    print(f" Password hash stored as: {stored[:42]}...")
    print(f" verify(correct)={ct.verify_password('Correct-Horse-9!', stored)}  verify(wrong)={ct.verify_password('guess', stored)}")
    manifest = ct.build_manifest("samples")
    print(f" Integrity manifest built for {len(manifest)} files")
    Path("samples/customer_records.csv").write_text(Path(src).read_text() + "1004,Injected Row,evil@example.com,9999\n")
    modified = ct.verify_manifest()
    print(f" After simulated tampering, modified files detected: {modified}")
    Path("samples/customer_records.csv").write_text(Path(dec).read_text())   # restore original
    for tmp in ("reports/tampered.enc", "reports/should_not_exist"):
        Path(tmp).unlink(missing_ok=True)
    summary["encryption"] = {"roundtrip": roundtrip, "wrong_passphrase": wrong,
                             "tamper_detected": tamper, "integrity_violations_found": modified}

    # 4. Web testing
    banner("MODULE 4: WEB VULNERABILITY TESTING (localhost demo app)")
    s1, s2 = demo_app.start("vulnerable", 8081), demo_app.start("hardened", 8082)
    time.sleep(0.3)
    before = web_scanner.scan("http://127.0.0.1:8081", "demo-app BEFORE")
    after = web_scanner.scan("http://127.0.0.1:8082", "demo-app AFTER")
    for res in (before, after):
        print(f" {res['label']}: {len(res['findings'])} findings, risk points={res['risk_points']}")
        for f in res["findings"]:
            print(f"    {f['id']} [{f['severity']:<8}] {f['title']}")
    s1.shutdown(); s2.shutdown()
    Path("reports/web_scan.json").write_text(json.dumps([before, after], indent=2))
    summary["web"] = {"before": before["risk_points"], "after": after["risk_points"],
                      "findings_before": len(before["findings"]), "findings_after": len(after["findings"])}
    try:
        web_scanner.scan("http://example.com", "external")
    except PermissionError as e:
        print(f" Safety guard test: {e}")

    # 5. Incident response
    banner("MODULE 5: INCIDENT DETECTION & RESPONSE")
    incidents = ir.detect("samples/auth.log")
    for i in incidents:
        print(f" {i['id']} [{i['severity']}] {', '.join(i['types'])} from {i['source_ip']}: "
              f"{i['failed_attempts']} failures, compromised={i['compromised_account']}")
    report = ir.respond(incidents)
    print(f" Blocklist -> reports/blocklist.txt ; report -> {report}")
    Path("reports/incidents.json").write_text(json.dumps(incidents, indent=2))
    summary["incidents"] = [{"id": i["id"], "ip": i["source_ip"], "severity": i["severity"]} for i in incidents]

    # Evidence integrity
    banner("EVIDENCE LOG INTEGRITY")
    core.log("run_completed", modules=5)
    ok, n, msg = EvidenceLogger.verify()
    print(f" logs/evidence.jsonl: {n} entries, {msg} (ok={ok})")
    summary["evidence_log"] = {"entries": n, "intact": ok}
    Path("reports/summary.json").write_text(json.dumps(summary, indent=2))
    print("\nDone. See reports/ and logs/.")


if __name__ == "__main__":
    main()
