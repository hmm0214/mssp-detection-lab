# IR-2026-002 — Mekong Logistics — Web-application attack on the customer portal

| | |
|---|---|
| **Incident ID** | IR-2026-002 |
| **Customer (tenant)** | Mekong Logistics (`mekong`) |
| **Affected asset** | MK-WEB01 (10.22.10.10) — Ubuntu, Docker, customer portal (OWASP Juice Shop) behind nginx |
| **Priority** | **P2** (injection attempts with no confirmed compromise) |
| **Status** | Closed — contained, no compromise confirmed |
| **Detected** | 2026-12-21 10:03 (local) by SIEM alert |
| **Classification** | True positive — automated web attack, unsuccessful (lab validation incident) |
| **Analyst** | SOC Tier 1 → Tier 2 |
| **SIEMs** | Splunk (role `mekong`, index `mekong_web`) and Elastic (space `mekong`) |

## 1. Executive summary

The internet-facing portal for Mekong Logistics was targeted by an automated web-application attack
from a single source in the ATTACK zone. The activity began with content discovery (directory and
file brute force), followed by SQL-injection and path-traversal attempts, with a scanner User-Agent
(`sqlmap`) on many requests. Detections fired in the SIEM across all three stages. Analysis of
response codes and sizes showed the injection attempts did not return data and no web process spawned
a shell, so the attack was unsuccessful. The source IP was recommended for blocking and the customer
was advised to rate-limit the endpoint.

## 2. Timeline (local time)

| Time | Event | Source |
|---|---|---|
| 10:01 | Content discovery: ~55 unique paths requested in a short burst, many returning 404 | nginx access log → `mekong_web` |
| 10:03 | Scanner User-Agent (`sqlmap`) seen on requests to the portal | Splunk `Known Attack Tool User-Agent` |
| 10:03 | SQL-injection patterns in query strings (`' OR 1=1`, `UNION SELECT`) | Splunk `SQL Injection Patterns` |
| 10:04 | Path-traversal attempts (`../../etc/passwd`) | Splunk `Path Traversal Attempt` |
| 10:06 | Tier 1 confirms a single source IP and escalates to Tier 2 | SOC |
| 10:12 | Tier 2 confirms no successful injection (status/size analysis); no process spawn on host | SOC |
| 10:20 | Customer notified; source IP recommended for block | SOC + customer |

## 3. Detection and evidence

Rules that fired (from `detections/`): `Known Attack Tool User-Agent`, `SQL Injection Patterns`,
`Path Traversal Attempt`, plus the hand-written `Web Content Discovery / Path Scan` rule that counts
distinct paths per source over a short window.

**Did the injection succeed?** The key triage query looks at response codes and sizes for the
attacker IP — 200s with large bodies on injection URLs would indicate data exposure:

- SPL:
  ```
  index=mekong_web clientip=<attacker_ip>
  | stats count avg(bytes) by uri_path status
  | sort - count
  ```
- ES|QL:
  ```
  from logs-*-mekong
  | where source.ip == "<attacker_ip>"
  | stats count() by url.path, http.response.status_code
  | sort count() desc
  ```

Result: injection URLs returned 404/500 with small bodies — no successful data retrieval. A follow-up
check for process activity on MK-WEB01 (shell, `curl`/`wget`, new files in the container) right after
the requests found none, ruling out web-shell or reverse-shell execution.

## 4. Impact and scope

- **Confirmed:** reconnaissance and injection attempts against one portal from one external source.
- **Not observed:** successful SQL injection, file read via traversal, web shell, reverse shell, or
  any process execution on the host. Tenant isolation held — none of this traffic appeared in the
  Lotus Retail view.
- **Blast radius:** single web asset (MK-WEB01); no backend data confirmed exposed.

## 5. Containment, eradication, recovery

Followed [PB-05 web application attack](../playbooks/PB-05-web-application-attack.md).

- **Contain:** recommend blocking the source IP at the perimeter; apply a rate-limit rule to the
  portal; keep the scanner User-Agent and source on a watchlist.
- **Eradicate:** no artefacts on the host to remove (attack unsuccessful). Confirm the container image
  is from a clean build.
- **Recover:** advise the customer to patch any endpoints flagged by the scan, add a WAF rule for the
  injection and traversal patterns, and redeploy from the clean image if any doubt remains.

## 6. Root cause

An internet-reachable web application was probed by a commodity scanner. The attack failed because the
portal did not return data for the injection attempts and the host ran no attacker code. The incident
was caught early because the SOC detects each stage (discovery, tool User-Agent, injection,
traversal) independently, so the scan was visible before any single request could succeed.

## 7. MITRE ATT&CK

| Tactic | Technique |
|---|---|
| Reconnaissance (TA0043) | T1595.002 Active Scanning: Vulnerability Scanning · T1595.003 Wordlist Scanning |
| Initial Access (TA0001) | T1190 Exploit Public-Facing Application (attempted) |

## 8. SLA adherence

P2 target: analyst contact within 1 hour, customer notification within the same window. Alert at
10:03, Tier 2 confirmation at 10:12 (9 min), customer notified at 10:20 — **within SLA**.

## 9. Recommendations

- Put the portal behind a WAF with managed rules for injection and traversal; enable rate-limiting.
- Alert on content-discovery bursts (distinct-path count per source) as an early-warning signal — it
  preceded the injection attempts here by two minutes.
- Keep web-process telemetry (Sysmon for Linux) on MK-WEB01 so a successful exploit that spawns a
  shell is caught even if a request slips past the web-layer rules.
