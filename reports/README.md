# Incident reports

Worked incident reports from the lab, one per customer, following the NIST SP 800-61 cycle
(detection → analysis → containment → eradication & recovery → post-incident). Each is a
validation incident: the attack was executed against lab systems from the ATTACK zone and the
reports reconstruct the case from the alerts that actually fired in Elastic and Splunk.

| Report | Customer | Scenario | Priority | ATT&CK |
|---|---|---|---|---|
| [IR-2026-001](IR-2026-001-lotus-encoded-powershell-c2.md) | Lotus Retail | Encoded PowerShell execution and DNS beaconing to a MISP-flagged C2 domain on a workstation | P1 | TA0006, TA0002, TA0011 |
| [IR-2026-002](IR-2026-002-mekong-web-application-attack.md) | Mekong Logistics | Automated web-application attack (content discovery, SQL injection, path traversal) against the customer portal | P2 | TA0043, TA0001 |

Templates used by the SOC: shift handover and customer notification live in
[../playbooks](../playbooks); the monthly customer report template is in
[../tenants/_template-monthly-report.md](../tenants/_template-monthly-report.md).
