# Response playbooks (NIST SP 800-61 rev. 3)

Each playbook follows the same structure: **Trigger → Triage (Detection & Analysis) → Containment → Eradication & Recovery → Post-incident**, with tenant-specific actions because the two customers bought different service tiers:

| Tenant | Tier | MSSP may contain? | Out-of-hours |
|---|---|---|---|
| Lotus Retail (`lotus`) | Premium | Yes - host isolation via Elastic Defend **after customer approval** (P1: approval by phone, recorded in the case) | 24/7 |
| Mekong Logistics (`mekong`) | Standard | No - notify and advise; customer's DevOps acts | P1 only |

| Playbook | Typical alerts (Sigma rules) |
|---|---|
| [PB-01 Phishing / malicious document](PB-01-phishing-malicious-document.md) | Office spawns script interpreter, encoded PowerShell, certutil download |
| [PB-02 Credential theft & Kerberos attacks](PB-02-credential-access.md) | Kerberoasting, AS-REP roasting, LSASS access, Mimikatz |
| [PB-03 Privileged account / persistence](PB-03-privilege-persistence.md) | Privileged group change, net user /add, Run key, log cleared |
| [PB-04 Ransomware precursor](PB-04-ransomware-precursor.md) | Shadow copy deletion, AMSI bypass + any of the above |
| [PB-05 Web application attack](PB-05-web-application-attack.md) | SQLi, path traversal, scanner UA, web app spawns shell, reverse shell |

Templates: [shift handover](shift-handover-template.md) · [customer notification](customer-notification-template.md) · monthly report: [tenants/_template-monthly-report.md](../tenants/_template-monthly-report.md)

## Severity → SLA (from [docs/tenants.md](../docs/tenants.md))
| Priority | Triage done | Customer notified |
|---|---|---|
| P1 Critical | 15 min | Phone now, written summary within 1 h |
| P2 High | 30 min | Email/chat within 1 h |
| P3 Medium | 4 h | Daily summary |
| P4 Low | 1 business day | Monthly report |

Default mapping: rule `critical` → P1, `high` → P2, `medium` → P3, `low` → P4. The analyst may raise or lower it with a reason written in the case.
