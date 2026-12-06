# PB-01 Phishing / malicious document

**ATT&CK:** T1566.001, T1204.002, T1059.001, T1105 · **Tenant scope:** mostly `lotus` · **Default priority:** P2 (P1 if a second host or a privileged account is involved)

## 1. Trigger
- `Office Application Spawns Script Interpreter`, `PowerShell Launched With Encoded Command`, `Certutil Used To Download A File`
- User report forwarded by the customer

## 2. Triage (Detection & Analysis)
- [ ] Open the alert in Space `mssp-soc`; read the AI triage note, **verify each evidence item yourself**
- [ ] Process tree (Elastic → Analyze event): parent Office app → child → grandchildren; any network connection?
- [ ] Decode the payload: `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<b64>'))`
- [ ] Extract IOCs: URLs, domains, IPs, file hashes → search MISP and both SIEMs:
  - ES|QL: `from logs-*-lotus | where to_lower(url.original) like "*<domain>*" or destination.ip == "<ip>" | stats count() by host.name`
  - SPL: `index=lotus_* "<domain>" OR "<ip>" | stats count by host`
- [ ] Scope: same sender / same attachment hash on other hosts? Same IOC at the **other tenant** (shared campaign)?
- [ ] Decide: true positive / benign (e.g. approved Finance macro listed in `tenants/lotus-retail/rules.yml`) → document why

## 3. Containment
| | Lotus (Premium) | Mekong (Standard) |
|---|---|---|
| Host | Request approval → **Isolate host** (Elastic Defend response action) | Notify DevOps lead with host + evidence |
| Account | Ask customer IT to disable/reset the user (`Disable-ADAccount`) | Advise password reset |
| Network | Block IOC domain/IP on the firewall (customer change) | Same, as recommendation |
| Intel | Add IOCs to MISP event, tag `tlp:amber`, tenant tag | Same |

## 4. Eradication & Recovery
- [ ] Remove persistence (check PB-03 indicators: Run keys, scheduled tasks, services)
- [ ] Delete the document from mailboxes (customer), re-image if a payload executed
- [ ] Release isolation only after a clean scan + customer confirmation

## 5. Post-incident
- [ ] Incident report (reports/), timeline, ATT&CK mapping
- [ ] Missed signal? → new Sigma rule + samples (Phase 5 flow)
- [ ] Recommend to customer: block Office child processes (ASR rule), macro policy via GPO
