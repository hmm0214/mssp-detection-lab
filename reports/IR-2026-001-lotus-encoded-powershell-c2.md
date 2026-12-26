# IR-2026-001 — Lotus Retail — Encoded PowerShell and C2 beaconing on a workstation

| | |
|---|---|
| **Incident ID** | IR-2026-001 |
| **Customer (tenant)** | Lotus Retail (`lotus`) |
| **Affected asset** | LR-WS01 (10.21.10.21) — corporate Windows 11 workstation, `lotus.internal` |
| **Priority** | **P1** (confirmed C2 indicator match on an endpoint) |
| **Status** | Closed — contained, eradicated, recovered |
| **Detected** | 2026-12-26 14:12 (local) by SIEM alert |
| **Classification** | True positive — command execution and attempted C2 (lab validation incident) |
| **Analyst** | SOC Tier 2 |
| **SIEMs** | Elastic Security (space `mssp-soc`) and Splunk (role `lotus`) |

## 1. Executive summary

A corporate workstation at Lotus Retail ran an encoded PowerShell command and then issued a DNS
lookup for `c2-mssp-lab.test`, a domain held in the SOC's MISP threat-intelligence database as a
known command-and-control indicator (TLP:AMBER, MISP event 1). The lookup triggered indicator-match
rules in both SIEMs within one polling interval. The activity was preceded earlier the same day by a
password-spray attempt against Active Directory from the same host, indicating a likely credential
compromise leading to code execution. Containment isolated the host before any confirmed data
movement; the firewall had already blocked the outbound connection attempt to the ATTACK zone, so the
beacon never completed. No evidence of lateral movement or domain-admin compromise was found.

## 2. Timeline (local time)

| Time | Event | Source |
|---|---|---|
| 13:41 | Password-spray attempt: 10 domain accounts tried from 10.21.10.21 in a short window | Splunk `Password Spraying` saved search, Windows Security 4625/4768 |
| 14:08 | Encoded PowerShell process created on LR-WS01 (`-EncodedCommand`, >12 base64 chars) | Sysmon Event ID 1 + Script Block Logging (4104) |
| 14:12 | DNS query for `c2-mssp-lab.test` from 10.21.10.21 | Elastic Defend network event + Sysmon DNS (22) |
| 14:12 | **Indicator-match alert** fires in both SIEMs (MISP event 1, TLP:AMBER) | Elastic `threat_match` (7 alerts, risk 73) · Splunk `ti_dns` (1 alert) |
| 14:16 | Outbound connection to the C2 host blocked at the perimeter | FW02 (OPNsense) tenant-isolation rule |
| 14:25 | Tier 2 triage begins; host scoped for containment | SOC |
| 14:40 | LR-WS01 network-isolated; affected account disabled and reset | SOC + customer IT |
| 15:30 | Eradication complete; monitoring for recurrence | SOC |

## 3. Detection and evidence

**Threat-intelligence match (primary).** The DNS lookup matched a MISP indicator. Enrichment carried
on the alert: `threat.indicator.type: domain-name`, `threat.feed.name: MISP`,
`threat.indicator.marking.tlp: amber`, and a reference link to MISP event 1.

- Elastic (Indicator Match rule `MSSP TI — DNS to known-bad domain`):
  ```
  dns.question.name : *   THREAT  threat.indicator.type : "domain-name"
  mapping: dns.question.name  ==  threat.indicator.name
  index: logs-endpoint.events.network-* , logs-windows.sysmon_operational-*
  ```
- Splunk (`ti_dns` indicator match against the `misp_iocs` lookup):
  ```
  index=lotus_sysmon EventCode=22
  | lookup misp_iocs ioc AS query OUTPUT misp_event, tlp, category
  | where isnotnull(misp_event)
  ```

**Execution.** The encoded PowerShell command was caught by the Sigma rule
`proc_creation_win_powershell_encoded_command` (hardened to require ≥12 base64 characters after the
flag, so benign short `-enc` usage does not alarm). Script Block Logging (4104) captured the decoded
content for analysis.

**Credential access (preceding).** The earlier password spray — 10 distinct accounts from a single
internal host in a short window — was flagged by the hand-written `Password Spraying` rule.

## 4. Impact and scope

- **Confirmed:** code execution on one workstation and an attempted C2 callback that the perimeter
  blocked. One domain account showed anomalous authentication activity.
- **Not observed:** completed C2 session, lateral movement, access to domain controllers, or data
  exfiltration. Tenant isolation held — no Lotus activity appeared under any other customer's view.
- **Blast radius:** single host (LR-WS01) and one user account.

## 5. Containment, eradication, recovery

Followed [PB-02 credential access](../playbooks/PB-02-credential-access.md) and
[PB-03 privilege/persistence](../playbooks/PB-03-privilege-persistence.md).

- **Contain:** network-isolate LR-WS01; disable and reset the affected account; invalidate active
  sessions (Kerberos TGT); keep the C2 domain on a watchlist in both SIEMs.
- **Eradicate:** review autoruns, scheduled tasks and services on the host for persistence; remove the
  dropped script; confirm no secondary payload. Reimage decided as the safe default.
- **Recover:** rejoin the reimaged host to the domain; restore the user with a new credential and MFA
  where available; monitor the account and host for 7 days.

## 6. Root cause

A workstation account with a weak/guessable password allowed credential access via spraying; the
foothold was then used to run an encoded PowerShell stager that attempted to reach external
infrastructure. The incident was caught because (a) the password-spray pattern is a detection, and
(b) the C2 domain was already an IOC in MISP, so the DNS lookup matched on the first query.

## 7. MITRE ATT&CK

| Tactic | Technique |
|---|---|
| Credential Access (TA0006) | T1110.003 Password Spraying |
| Execution (TA0002) | T1059.001 PowerShell · T1027 Obfuscated/encoded command |
| Command and Control (TA0011) | T1071.004 Application Layer Protocol: DNS |

## 8. SLA adherence

P1 target: analyst contact within 15 minutes, containment within 1 hour. Alert at 14:12, triage at
14:25 (13 min), containment at 14:40 (28 min) — **within SLA**.

## 9. Recommendations

- Enforce a stronger password policy and lockout threshold for Lotus workstation accounts; prioritise
  MFA for interactive logon.
- Constrain PowerShell (Constrained Language Mode / AppLocker) on standard workstations.
- Keep ingesting DNS from endpoints into both SIEMs — the C2 was caught at the DNS layer before the
  connection, which is the cheapest place to stop it.
