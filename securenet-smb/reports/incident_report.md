# Incident Response Report

Generated: 2026-12-03 04:25

## INC-2026-001 - Brute force from 203.0.113.45 (Critical)

- Failed attempts: 12 (peak 12 in 5 min)
- Accounts targeted: admin, backup, root, test, ubuntu
- Window: 2026-11-14T02:10:07 to 2026-11-14T02:11:24
- Successful login after failures: **YES - account backup**

## INC-2026-002 - Password spraying / user enumeration from 198.51.100.23 (High)

- Failed attempts: 7 (peak 7 in 5 min)
- Accounts targeted: admin, alice, bob, carol, dave, erin, frank
- Window: 2026-11-14T03:02:40 to 2026-11-14T03:06:40
- Successful login after failures: **No**

## Playbook (NIST SP 800-61 phases)

| Phase | Action taken / recommended |
|---|---|
| Preparation | Central evidence log, auth log forwarding, response contacts defined |
| Detection & Analysis | Threshold rules (>=5 failures in 5 min, >=5 usernames per IP) |
| Containment | Block attacker IPs (blocklist.txt); disable compromised account; isolate bastion if needed |
| Eradication | Rotate credentials, remove unknown keys/cron jobs, enforce key-only SSH + MFA |
| Recovery | Restore from verified backup, monitor 72h, re-enable access gradually |
| Lessons learned | Apply hardening baseline, add rate limiting (fail2ban), review log retention |

## Recommended commands (review before running)

```
sudo ufw deny from 203.0.113.45
sudo ufw deny from 198.51.100.23
sudo passwd -l <compromised_account>
```
