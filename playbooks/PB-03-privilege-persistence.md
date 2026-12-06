# PB-03 Privileged account changes & persistence

**ATT&CK:** T1098, T1136, T1547.001, T1685.005 · **Default priority:** P2; **P1** for Domain Admins / Enterprise Admins changes or Security log cleared

## 1. Trigger
`Member Added To Privileged Domain Group`, `Account Created Or Added To Admin Group Via Net Command`, `Run Key Persistence...`, `Security Event Log Cleared`

## 2. Triage
- [ ] Who made the change (`SubjectUserName`), from which host, at what time? Is there a **change ticket** from the customer? (call/email the customer contact - Premium: phone for P1)
- [ ] For Run keys: hash the referenced file, check signer, MISP/VirusTotal, first-seen time on the host
- [ ] Log cleared: what happened right before? (look in the other SIEM - Splunk keeps a copy even if the host log is gone)

## 3. Containment
- [ ] Unapproved admin change → customer removes the member and disables the actor account (Lotus: MSSP can prepare the exact commands)
- [ ] Malicious Run key → isolate host (Lotus, approval), remove value + binary

## 4. Eradication & Recovery / 5. Post-incident
- [ ] Review all privileged group memberships against the customer's approved list
- [ ] Recommend tiered admin model and alerts on every privileged group change (already deployed)
