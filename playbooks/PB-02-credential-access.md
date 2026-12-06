# PB-02 Credential theft & Kerberos attacks

**ATT&CK:** T1558.003, T1558.004, T1003.001, T1003.006 · **Tenant scope:** `lotus` · **Default priority:** P2; **P1** if Mimikatz/LSASS access succeeded or a Domain Admin hash may be exposed

## 1. Trigger
`Kerberoasting - RC4 Service Ticket...`, `AS-REP Roasting...`, `Suspicious Process Access To LSASS Memory`, `Mimikatz Command Line Arguments`

## 2. Triage
- [ ] Which account requested the ticket (`TargetUserName`) and from which IP (`IpAddress`)? Is that IP a workstation of that user, or the ATTACK zone / unknown?
- [ ] Volume: one SPN or many in a short time? (`stats count_distinct(winlog.event_data.ServiceName) by source.ip`)
- [ ] Which service accounts were targeted - are they privileged, is their password weak/old?
- [ ] LSASS access: source process, signer, path; was a dump file written (`file.path` like `*.dmp`)?
- [ ] Follow-up activity from the same account/IP in the next hours: 4624 logons (type 3/10) to other hosts, new services, admin shares

## 3. Containment (Lotus, Premium)
- [ ] P1: isolate the source host (approval), reset the **targeted service account passwords** (25+ random chars), reset krbtgt twice if a Domain Admin is suspected compromised (customer decision)
- [ ] Disable the account that ran the attack until cleared

## 4. Eradication & Recovery
- [ ] Remove the tool / dump file, find how it got there (PB-01?)
- [ ] Fix root causes from AD assessment: enforce AES for service accounts, remove `DoesNotRequirePreAuth`, gMSA for services

## 5. Post-incident
- [ ] Report lists every exposed credential and its reset status
- [ ] Hunting query added to `detections/esql/` if a gap was found
