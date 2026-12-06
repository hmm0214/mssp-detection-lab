# PB-05 Web application attack

**ATT&CK:** T1190, T1595.002, T1505.003, T1059.004 · **Tenant scope:** `mekong` · **Default priority:** P3 for scans, P2 for injection attempts, **P1** if a web app spawns a shell or a reverse shell is seen

## 1. Trigger
`Known Attack Tool User-Agent`, `SQL Injection Patterns...`, `Path Traversal Attempt...`, `Web Application Process Spawns Shell`, `Linux Reverse Shell Command Line`

## 2. Triage
- [ ] Source IP: internal (ATTACK zone in the lab) or Internet? AbuseIPDB/MISP reputation
- [ ] Did the attack **succeed**? Look at status codes and response sizes for the attacker IP:
  - ES|QL: `from logs-*-mekong | where source.ip == "<ip>" | stats count() by url.path, http.response.status_code | sort count() desc`
  - SPL: `index=mekong_web clientip=<ip> | stats count avg(bytes) by uri_path status`
  - 200 with large bodies on injection URLs = likely data exposure; 500s = errors (possible injection point)
- [ ] Any process activity on MK-WEB01 right after (shell, curl/wget, new files in the container)?

## 3. Containment (Mekong, Standard - notify & advise)
- [ ] Scan only: P3, include in daily summary, recommend rate-limit / WAF rule
- [ ] Injection with 200 responses: P2 email/chat within 1 h, recommend blocking the IP and taking the vulnerable endpoint offline
- [ ] Shell / reverse shell: P1 phone, recommend stopping the container (`docker compose stop juiceshop`) and preserving it for forensics (`docker commit`, `docker export`)

## 4. Eradication & Recovery
- [ ] Customer patches the vulnerable endpoint, rotates DB and app secrets, redeploys from a clean image

## 5. Post-incident
- [ ] Report: exploited URL, data possibly exposed, timeline
- [ ] New detection if the exploit was not caught by existing rules
