# MSSP SOC Lab — Detection Engineering & AI-assisted Triage

[![Detection CI](https://github.com/hmm0214/mssp-detection-lab/actions/workflows/detections-ci.yml/badge.svg)](https://github.com/hmm0214/mssp-detection-lab/actions/workflows/detections-ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A self-built **Managed Security Service Provider (MSSP)** lab: one SOC team monitors two fictional customers with an EDR, two SIEMs and threat intelligence. Detections are managed as code with CI tests, and a local LLM drafts alert triage that a human analyst has to verify.

> **Live and verified (Phases 1–4):** a two-tenant SOC with isolated network segments, Active Directory and a web stack; Elastic Security + Elastic Defend EDR **and** Splunk Enterprise both running the same detections for both tenants; and MISP threat intelligence feeding indicator-match rules in both SIEMs — the full detection path checked end to end (see [Verified end to end](#verified-end-to-end)). Building next: broader attack→detection validation, an AI-triage accuracy report and SLA metrics (see [Roadmap](#roadmap)).

## At a glance

| | |
|---|---|
| Detections | **19 Sigma rules** (Windows/AD, Linux, web) + platform-native ES\|QL/SPL rules, **21 ATT&CK techniques** |
| Tests | Every rule has positive **and** negative sample events; CI fails if a rule has no samples or matches a negative |
| Targets | Each rule is built into a tenant-scoped **Kibana ES\|QL rule** and a **Splunk scheduled alert** |
| AI triage | Local LLM with JSON-schema output, grounding check against the alert, evaluation harness (precision/recall, hallucination rate) |
| Process | 5 NIST SP 800-61 playbooks with per-tenant containment rules, SLA P1–P4, handover and report templates |

## Verified end to end

Every phase is validated with a real attack, not only a passing unit test:

- **Tenant isolation** — 10/10 automated checks pass; a viewer scoped to one customer sees zero events from the other, confirmed in both SIEMs and in firewall logs.
- **Same detections in both SIEMs** — 19 Sigma rules (+ native ES\|QL/SPL) run as Kibana rules and 21 Splunk alerts across 21 ATT&CK techniques; encoded PowerShell, SQL injection, path traversal, content discovery and password spraying all fired on replay.
- **Threat intelligence** — 18,981 IOCs pulled from MISP feeds into both SIEMs; a DNS lookup to a known-bad C2 domain from a Windows endpoint raised enriched indicator-match alerts (TLP, source MISP event) in Elastic **and** Splunk.
- **EDR** — Elastic Defend on every endpoint; malware, network and process alerts verified.

Companion to my first lab, [wazuh-soc-lab](https://github.com/hmm0214/wazuh-soc-lab) (Wazuh, AD, OPNsense/Suricata, SOAR, AWS CloudTrail).

## Scope

| Capability | Where it is in this lab |
|---|---|
| SIEM operations (Splunk, Elastic) | Elastic Security **and** Splunk Enterprise, same data in both, SPL + ES\|QL |
| EDR / XDR | Elastic Defend on every endpoint |
| Threat Intelligence | MISP feeds → indicator-match rules in both SIEMs |
| MSSP / multi-customer operations | 2 tenants, separated Kibana Spaces & Splunk indexes, per-customer SLA and monthly report |
| Detection engineering, Sigma, ATT&CK | Sigma rules → CI lint + unit tests + conversion → automatic deployment |
| Detection-as-Code | GitHub Actions pipeline, ATT&CK coverage layer generated on every commit |
| AI in the SOC (verdict review) | Local LLM triage assistant with a grounding check; evaluation harness scores precision/recall and hallucination rate against analyst-labelled alerts |
| IR process (NIST SP 800-61) | Playbooks, shift handover, incident reports per tenant |

## Architecture

```mermaid
flowchart TB
    subgraph HOST["💻 Host (Windows)"]
        OLL["Ollama LLM (GPU)<br/>ai-triage service"]
        RUN["GitHub self-hosted runner"]
    end

    FW["FW02 — OPNsense<br/>tenant isolation"]

    subgraph SOC["MSSP SOC 10.20.30.0/24"]
        ELK["SOC-ELK01<br/>Elasticsearch · Kibana · Fleet"]
        SVC["SOC-SVC01<br/>Splunk · MISP"]
    end

    subgraph A["Customer A — Lotus Retail 10.21.10.0/24"]
        DC["LR-DC01<br/>AD lotus.internal"]
        WS["LR-WS01<br/>Win 11 · Elastic Defend · Sysmon"]
    end

    subgraph B["Customer B — Mekong Logistics 10.22.10.0/24"]
        WEB["MK-WEB01<br/>Ubuntu · Docker · Juice Shop · nginx"]
    end

    subgraph ATK["ATTACK 10.20.40.0/24"]
        KALI["KALI02"]
    end

    FW --- SOC & A & B & ATK
    DC & WS & WEB -. Elastic Agent / UF .-> ELK & SVC
    SVC -- IOCs --> ELK
    ELK -- alerts --> OLL
    RUN -- deploy rules --> ELK & SVC
```

Full addressing: [docs/ip-plan.md](docs/ip-plan.md) · Customers: [docs/tenants.md](docs/tenants.md)

## Detection-as-Code pipeline

```mermaid
flowchart LR
    R["Sigma rule<br/>+ sample logs"] --> PR["Pull request"]
    PR --> C1["sigma check"] --> C2["metadata lint"] --> C3["unit tests<br/>(SQLite replay)"] --> C4["convert<br/>ES|QL · Lucene · SPL"]
    C4 --> L["ATT&CK layer"]
    C4 --> D["deploy to Elastic + Splunk<br/>(self-hosted runner)"]
    D --> V["Atomic Red Team<br/>validation"]
```

Workflows: [detections-ci.yml](.github/workflows/detections-ci.yml) · [deploy-detections.yml](.github/workflows/deploy-detections.yml) · Rules: [detections/sigma](detections/sigma) · Tests: [tests/samples](tests/samples) · Build: [pipeline/](pipeline)

Engineering notes from building it:
- **Case sensitivity.** Sigma matching is case-insensitive; ES|QL is not. A rule written for `-enco` silently missed `-EncodedCommand` in Elastic while the offline test passed. The build step now rewrites every string comparison with `to_lower()`, covered by self-tests.
- **Field mappings vs. real data.** The stock `ecs_windows` pipeline maps `ServiceName` to `service.name`, but Kerberos event 4769 keeps it in `winlog.event_data.ServiceName`. Lab-specific pySigma pipelines fix this and add tenant index scoping for Splunk.
- **ATT&CK v20.** Defense Evasion was split into *Stealth* and *Defense Impairment* (e.g. T1070.001 → T1685.005); `sigma check` in CI caught the outdated tags.

## Tech stack

| Area | Tools |
|---|---|
| SIEM | Elastic Security 9.x (Basic), Splunk Enterprise (developer license) |
| EDR | Elastic Defend, Sysmon |
| Threat intel | MISP (CIRCL OSINT, Botvrij.eu feeds) |
| Detection engineering | Sigma, pySigma, GitHub Actions, ATT&CK Navigator |
| Adversary emulation | Atomic Red Team, Kali Linux, OWASP Juice Shop |
| AI | Ollama (local LLM), Python triage service, evaluation harness |
| Network | OPNsense, tenant-isolated segments |
| Process | NIST SP 800-61, SLA tiers, shift handover, monthly customer reports |

Everything runs locally at zero cloud cost.

## Roadmap

| # | Phase | Deliverable | Status |
|---|---|---|---|
| 0 | Foundations & MSSP design | IP plan, tenant profiles, SLA, log-source matrix | ✅ [ip-plan](docs/ip-plan.md) · [tenants](docs/tenants.md) |
| 1 | [Network + tenants](docs/phase-01-network-tenants.md) | OPNsense, AD for Lotus Retail, web stack for Mekong Logistics | ✅ built from CLI, 10/10 checks incl. tenant isolation |
| 2 | [Elastic Security + EDR](docs/phase-02-elastic-edr.md) | Fleet, Elastic Defend, per-tenant Spaces | ✅ 4 agents, 19 lab rules live, EDR/web/malware alerts verified, tenant isolation checked |
| 3 | [Splunk](docs/phase-03-splunk.md) | Per-tenant indexes, SPL dashboards & alerts | ✅ UF on all hosts, 5 tenant indexes, 21 alerts live, SOC dashboard, spray/web/isolation verified |
| 4 | [Threat intelligence](docs/phase-04-threat-intel.md) | MISP → indicator-match in both SIEMs | ✅ MISP + CIRCL/Botvrij feeds (18.9k IOCs), lab IOC event; Splunk lookup + 3 SPL rules, Elastic `logs-ti_misp` + 2 threat_match rules; DNS-to-C2 match verified end to end in both |
| 5 | Detection-as-Code | CI/CD pipeline, 25+ tested rules | 🟡 pipeline + 19 Sigma + native rules deployed to both SIEMs; CI hardening pending |
| 6 | Adversary emulation & validation | Attack → detection matrix per tenant | ⬜ |
| 7 | AI-assisted triage | LLM triage service + accuracy report | 🟡 [service](ai-triage) built & unit-tested, evaluation pending |
| 8 | MSSP operations | Playbooks, SLA metrics, monthly reports | 🟡 [playbooks](playbooks) written |
| 9 | Capstone | Multi-tenant incident, two incident reports | 🟡 two per-tenant incident reports written ([reports](reports)); multi-tenant capstone pending |
| 10 | Portfolio | Write-ups, metrics, polished repo | ⬜ |

## Repository layout

```
.github/workflows/  Detection CI/CD
docs/               Build guides per phase (Vietnamese), IP plan, tenants
detections/sigma/   Source of truth for detections (Sigma)
detections/esql|spl Platform-native rules that Sigma cannot express
tests/samples/      Positive / negative sample events per rule
pipeline/           Lint, unit-test, ATT&CK layer scripts
ai-triage/          LLM triage assistant + evaluation
tenants/            Per-customer config, SLA, reports
playbooks/          NIST 800-61 response playbooks
configs/            Elastic, Splunk, MISP, OPNsense, Sysmon configs
reports/            Incident and validation reports
scripts/            Lab build scripts
```

## Disclaimer

Customer names are fictional. All attacks run only against systems I own, inside an isolated lab network. Credentials in this repo are lab-only.
