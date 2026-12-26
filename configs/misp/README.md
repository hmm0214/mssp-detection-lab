# MISP (threat intelligence) on SOC-SVC01

MISP runs from the upstream [MISP/misp-docker](https://github.com/MISP/misp-docker) compose (prebuilt
ghcr.io images), on SOC-SVC01 next to Splunk, reached at `https://10.20.30.20:8443`.

- Upstream commit pinned at deploy: `666eac10a727027e204b8ea6de7f27ce1cb34f30` (2026-12-25).
- `template.env` from that repo supplies image tags and defaults; `scripts/misp-setup.py` merges the
  lab's overrides into `/opt/misp/.env` (see [.env.example](.env.example)). The compose file and
  images are third-party and are **not** vendored here — they are cloned/pulled on the box.
- Host port map: `8443 -> nginx 8443` (HTTPS), `8080 -> nginx 8080` (HTTP). Splunk keeps 8000/8089/9997.

## Deploy

```
python scripts/misp-setup.py deploy     # clone, render .env, compose pull + up, wait healthy
python scripts/misp-setup.py feeds       # load default feeds, enable CIRCL OSINT + abuse.ch, warninglists
python scripts/misp-setup.py labevent    # create the deterministic "lab IOC" event for E2E tests
python scripts/misp-setup.py status
```

## How the intel reaches the two SIEMs

- **Splunk** pulls IOCs from the MISP REST API into a CSV lookup on a schedule
  (`pipeline/misp_to_splunk.py` -> `misp_iocs.csv`); scheduled SPL alerts join live data against it with
  `| lookup`. IOCs older than the aging window are dropped by the pull job.
- **Elastic** uses the native *Threat Intel - MISP* integration to pull indicators into
  `logs-ti_misp.*`, and the prebuilt **Indicator Match** rules correlate them with endpoint/network data.

## Lab IOC event (deterministic test)

The E2E test does not depend on external feeds. `labevent` creates one published event holding a C2
domain (`c2-mssp-lab.test`), an attacker IP (KALI02, `10.20.40.80`) and the EICAR file hash. Touching
the domain from LR-WS01 (a DNS query) raises an indicator-match alert in both SIEMs.

## IOC aging

Feed-sourced indicators lose value over time (a URL used by a campaign months ago is likely dead).
The Splunk pull job keeps only indicators seen within the aging window (default 90 days) so stale
IOCs stop generating matches; MISP itself keeps the full history.
