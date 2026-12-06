# PB-04 Ransomware precursor

**ATT&CK:** T1490, T1685, T1486 · **Default priority:** **P1 always** - minutes matter

## 1. Trigger
`Shadow Copies Deleted`, `PowerShell AMSI Bypass Attempt...`, or any two of PB-01/02/03 alerts on the same host within 1 hour

## 2. Triage (15-minute SLA - keep it short)
- [ ] Confirm the command and the account; is it the customer's backup software? (only accepted with a ticket)
- [ ] Look for mass file modification / rename (Elastic Defend file events) and new unknown processes on the same host
- [ ] Check other hosts of the same tenant for the same parent process or hash

## 3. Containment (do not wait for full analysis)
| Lotus (Premium) | Mekong (Standard) |
|---|---|
| Phone the customer, get approval, **isolate every affected host**; disable the account used | Phone the DevOps lead immediately, recommend disconnecting the host |

## 4. Eradication & Recovery
- [ ] Identify initial access (PB-01 / PB-02 / PB-05) before reconnecting anything
- [ ] Restore from offline backups; verify backups were not touched

## 5. Post-incident
- [ ] Full incident report with timeline (P1 → written summary within 1 h, full report within 5 days)
- [ ] Lessons learned meeting with the customer
