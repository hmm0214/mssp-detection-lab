# MSSP SOC Lab: Elastic Security · Splunk · MISP Threat Intel · Detection-as-Code

**TL;DR.** A multi-tenant **Managed Security Service Provider (MSSP)** network built from scripts: an OPNsense firewall isolates two fictional customers — one on Active Directory, one on a Dockerised web stack — while a single SOC team monitors both. The same Sigma-based detections run in **two SIEMs at once** (Elastic Security and Splunk Enterprise), Elastic Defend provides EDR, and a self-hosted **MISP** feeds indicator-match rules into both platforms. A local LLM drafts alert triage that a human analyst has to verify. Detections are managed as code with CI tests, and tenant isolation is enforced at the network, SIEM and RBAC layers and verified.

**6 lab VMs + an attack host · 4 network zones · 2 customers · 2 SIEMs running one ruleset · 26 Sigma rules + native ES|QL/SPL · positive & negative samples per rule · 26 ATT&CK techniques · ~18,900 MISP IOCs · DNS→C2 match verified end to end · 5 NIST SP 800-61 playbooks · 2 worked incident reports · detection-as-code CI · adversary emulation: 19/22 steps detected in both SIEMs · zero cloud cost**

## At a glance

| Area | Summary |
|---|---|
| **Environment** | 6 VMs across SOC, Lotus Retail, Mekong Logistics and ATTACK zones behind an OPNsense firewall; a Windows AD domain (`lotus.internal`) for one customer and a Docker/nginx web stack for the other. Every host is built unattended from [scripts/](scripts/). [IP plan](docs/ip-plan.md) · [Customers](docs/tenants.md) |
| **Two SIEMs, one ruleset** | Elastic Security and Splunk Enterprise ingest the same telemetry for both customers; every detection is built into a tenant-scoped Kibana rule **and** a Splunk alert. [Elastic + EDR](docs/phase-02-elastic-edr.md) · [Splunk](docs/phase-03-splunk.md) |
| **Tenant isolation** | Separate network segments, Kibana Spaces and Splunk indexes/roles; 10/10 automated checks confirm a viewer scoped to one customer sees nothing from the other, in both SIEMs and the firewall logs. |
| **Detection engineering** | [26 Sigma rules](detections/sigma/) with positive **and** negative [sample events](tests/samples/), converted to ES\|QL/SPL and deployed to both SIEMs across 26 ATT&CK techniques; an [ATT&CK coverage layer](attack-navigator/) is regenerated on every commit. See the [detection-as-code guide](docs/phase-05-detection-as-code.md). [detections/](detections/) |
| **Adversary emulation** | A [purple-team harness](emulation/) replays 22 ATT&CK-mapped actions across both tenants, then re-runs each deployed rule to prove it fires; **19/22 steps detected in both SIEMs**, every gap explained. [Validation matrix](reports/validation-matrix.md) · [guide](docs/phase-06-emulation-validation.md) |
| **Threat intelligence** | [MISP](docs/phase-04-threat-intel.md) (CIRCL OSINT and Botvrij.eu feeds) supplies ~18,900 IOCs to both SIEMs; indicator-match rules alert on a DNS lookup to a known-bad C2 domain, enriched with the MISP event and TLP. |
| **AI triage** | A local LLM drafts a verdict with JSON-schema output and a grounding check; an [evaluation harness](ai-triage/) scores precision/recall and hallucination rate against analyst-labelled alerts. |
| **Process** | 5 NIST SP 800-61 [playbooks](playbooks/) with per-tenant containment and SLA P1–P4, shift-handover and customer-notification templates, and worked [incident reports](reports/). |

Companion to my first lab, [wazuh-soc-lab](https://github.com/hmm0214/wazuh-soc-lab) (Wazuh, AD, OPNsense/Suricata, SOAR, AWS CloudTrail).

## Screenshots

| | |
|---|---|
| ![Kibana Security alerts for both customers: threat-intel DNS, encoded PowerShell, malware prevention and a web attack-tool alert](docs/img/ui-kibana-alerts.png) | ![Splunk: the deployed threat-intel rule run over all time, showing the DNS lookup to a known-bad C2 domain enriched with the MISP event and TLP](docs/img/ui-splunk-ti-search.png) |
| Elastic Security — alerts for both customers (high severity, risk 73) | Splunk — the same DNS→C2 match, enriched from the MISP lookup |
| ![MISP event holding the lab indicators: a C2 domain, an attacker IP and two file hashes, published with TLP:AMBER](docs/img/ui-misp-event.png) | ![Splunk MSSP SOC Overview dashboard: per-tenant ingest and a password-spray signal](docs/img/ui-splunk-dashboard.png) |
| MISP — the indicators both SIEMs match against (TLP:AMBER) | Splunk — cross-tenant SOC overview dashboard |

Screenshots are captured by [scripts/capture-screenshots.py](scripts/capture-screenshots.py) (headless Chrome over the DevTools protocol); run it with the matching VM up. The pages show lab IPs and account names, never passwords.

## Highlights

**1. The same detections running in two SIEMs** · [detections/](detections/sigma/)
One Sigma rule set is the source of truth. The build step converts each rule into an Elastic ES\|QL/Lucene rule **and** a Splunk SPL alert, each scoped to the right customer, so Lotus Retail and Mekong Logistics see only their own data. Encoded PowerShell, SQL injection, path traversal, content discovery and password spraying were all replayed from the ATTACK zone and fired in both platforms.

**2. Threat-intel match verified end to end** · [reports/IR-2026-001](reports/IR-2026-001-lotus-encoded-powershell-c2.md)
MISP feeds plus a lab IOC event give ~18,900 indicators in each SIEM. A DNS lookup to `c2-mssp-lab.test` from a workstation matched on the first query and raised enriched indicator-match alerts (MISP event, TLP:AMBER) in Elastic and Splunk. Because the indicators are indexed inside each SIEM, the rules keep matching even when MISP itself is offline.

**3. Tenant isolation at three layers**
Network segments on OPNsense, Kibana Spaces and Splunk indexes, and per-customer roles. A Splunk gotcha surfaced here: `srchIndexesAllowed` is cumulative across imported roles and the stock `user` role carries `*`, so a customer role that imports `user` would leak every tenant — the customer roles list their capabilities explicitly instead.

**4. Detection-as-Code** · [.github/workflows/detections-ci.yml](.github/workflows/detections-ci.yml)
Every rule carries positive and negative sample events; CI lints metadata, replays the samples (a rule that matches a negative event, or has no samples, fails the build), converts to each platform and regenerates the ATT&CK layer. Deployment to the live SIEMs runs from a self-hosted runner, gated behind a repository variable so it never fires by accident.

**5. AI triage that has to stay grounded** · [ai-triage/](ai-triage/)
A local LLM drafts the verdict, but a guard forces `needs_review` whenever the model cites a field or value that is absent from the alert, so a hallucinated justification can never auto-close a case. The evaluation harness reports precision, recall, hallucination rate and analyst-time saved against a human-labelled set.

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

Least privilege between zones: each customer reaches only the SOC collectors (Elastic Agent / Splunk forwarder); the two customers cannot reach each other, and neither can reach the ATTACK zone — confirmed in the firewall logs by the isolation checks. The SOC administers both customers; the ATTACK zone stands in for an external, assumed-breach attacker. Full addressing and the per-zone rule matrix: [docs/ip-plan.md](docs/ip-plan.md) · customers and SLA: [docs/tenants.md](docs/tenants.md)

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
- **Case sensitivity.** Sigma matching is case-insensitive; ES\|QL is not. A rule written for `-enco` silently missed `-EncodedCommand` in Elastic while the offline test passed. The build step now rewrites every string comparison with `to_lower()`, covered by self-tests.
- **Field mappings vs. real data.** The stock `ecs_windows` pipeline maps `ServiceName` to `service.name`, but Kerberos event 4769 keeps it in `winlog.event_data.ServiceName`. Lab-specific pySigma pipelines fix this and add tenant index scoping for Splunk.
- **ATT&CK v20.** Defense Evasion was split into *Stealth* and *Defense Impairment* (e.g. T1070.001 → T1685.005); `sigma check` in CI caught the outdated tags.

## Tech stack (in use)

| Area | Tools |
|---|---|
| SIEM | Elastic Security 9.x (Basic), Splunk Enterprise (developer license) |
| EDR | Elastic Defend, Sysmon (Windows and Linux) |
| Threat intel | MISP (CIRCL OSINT, Botvrij.eu feeds), indicator-match rules in both SIEMs |
| Detection engineering | Sigma, pySigma, custom conversion pipelines, GitHub Actions, ATT&CK Navigator layers |
| Identity & web targets | Active Directory, Group Policy, OWASP Juice Shop behind nginx |
| AI | Ollama (local LLM), Python triage service, evaluation harness |
| Network | OPNsense, tenant-isolated segments |
| Adversary emulation | Kali Linux (Atomic Red Team planned for Phase 6 validation) |
| Process | NIST SP 800-61, SLA tiers, shift handover, monthly customer reports |

Everything runs locally at zero cloud cost.

## Automation (infrastructure as code)

| Script | What it does |
|---|---|
| [scripts/setup-vmnets-lab2.ps1](scripts/setup-vmnets-lab2.ps1) | Creates the isolated VMware networks for the four zones |
| [scripts/fw02-build-config.py](scripts/fw02-build-config.py) · [scripts/fw02.py](scripts/fw02.py) | Turns a stock OPNsense `config.xml` into the segmented lab firewall (zones, aliases, rule matrix) and restores it over the API |
| [scripts/build-ubuntu-seed.py](scripts/build-ubuntu-seed.py) · [scripts/ubuntu-clone-init.sh](scripts/ubuntu-clone-init.sh) | Unattended Ubuntu autoinstall for the SOC and web hosts (cloud-init seed) |
| [scripts/build-win-iso.py](scripts/build-win-iso.py) | Zero-touch Windows Server (AD) and Windows 11 workstation builds |
| [scripts/ad-populate.ps1](scripts/ad-populate.ps1) | 54 users, OUs and groups plus deliberate, ATT&CK-mapped AD weaknesses |
| [scripts/elastic-setup.py](scripts/elastic-setup.py) · [scripts/enroll-windows.py](scripts/enroll-windows.py) · [scripts/enroll-linux.py](scripts/enroll-linux.py) | Elastic + Fleet bring-up, per-tenant Spaces/roles, and agent enrolment |
| [scripts/win-edr-setup.ps1](scripts/win-edr-setup.ps1) | Elastic Defend, Sysmon and PowerShell logging on the endpoints |
| [scripts/splunk-setup.py](scripts/splunk-setup.py) · [scripts/install-splunk-uf.py](scripts/install-splunk-uf.py) · [scripts/win-splunk-uf.ps1](scripts/win-splunk-uf.ps1) | Splunk Enterprise, per-tenant indexes/roles, and universal forwarders on every host |
| [scripts/misp-setup.py](scripts/misp-setup.py) | Deploys MISP (Docker), enables the feeds and seeds the lab IOC event |
| [pipeline/build_rules.py](pipeline/build_rules.py) · [pipeline/test_rules.py](pipeline/test_rules.py) · [pipeline/lint_metadata.py](pipeline/lint_metadata.py) | Convert Sigma to ES\|QL/SPL, replay positive/negative samples, lint rule metadata |
| [pipeline/deploy_elastic.py](pipeline/deploy_elastic.py) · [pipeline/deploy_splunk.py](pipeline/deploy_splunk.py) | Deploy the built rules to each SIEM from the CI runner |
| [pipeline/misp_to_elastic.py](pipeline/misp_to_elastic.py) · [pipeline/misp_to_splunk.py](pipeline/misp_to_splunk.py) | Pull MISP IOCs into an Elastic data stream and a Splunk lookup for indicator matching |
| [pipeline/attack_layer.py](pipeline/attack_layer.py) | Generates the ATT&CK Navigator coverage layer from the rule set |
| [scripts/verify-phase1.py](scripts/verify-phase1.py) | Checks the network build, including tenant isolation, from the firewall logs |

## Repository layout

```
.github/workflows/  Detection CI/CD
docs/               Build guides per phase (Vietnamese), IP plan, tenants
detections/sigma/   Source of truth for detections (Sigma)
detections/esql|spl Platform-native rules that Sigma cannot express
tests/samples/      Positive / negative sample events per rule
pipeline/           Lint, unit-test, conversion and ATT&CK layer scripts
ai-triage/          LLM triage assistant + evaluation harness
tenants/            Per-customer config, SLA, monthly report template
playbooks/          NIST 800-61 response playbooks and templates
reports/            Worked incident reports (English)
configs/            Elastic, Splunk, MISP, OPNsense, Sysmon configs
scripts/            Lab build and deployment automation
```

Build guides per phase are written in Vietnamese; this README and the incident reports are in English.

## Disclaimer

Customer names are fictional. All attacks run only against systems I own, inside an isolated lab network. Credentials in this repo are lab-only.
