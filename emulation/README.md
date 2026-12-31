# Adversary emulation & detection validation

A small purple-team harness: run known-bad actions against the two tenants, then prove each one is
actually detected in **both** SIEMs. It closes the loop on the detections in [`../detections/`](../detections/) —
a rule only counts once an emulated attack makes it fire.

## Pieces

| File | Role |
|---|---|
| [`plan.yml`](plan.yml) | The emulation plan: one entry per action — ATT&CK technique, tenant, platform, command, and the detection rule that must fire. 22 enabled steps across 20 techniques, 2 tenants. |
| [`run_emulation.py`](run_emulation.py) | Runs the plan against the lab (Windows over WinRM, Linux over SSH, web over HTTP) and writes a timestamped run log to `runs/`. Never starts a VM; prints the VM stage it needs. |
| [`../pipeline/validate_detections.py`](../pipeline/validate_detections.py) | For each executed step, re-runs the deployed detection over the run window in Elastic (ES\|QL) and Splunk (SPL) and writes [`../reports/validation-matrix.md`](../reports/) plus an ATT&CK "tested" layer (`../attack-navigator/tested.json`). |

## Safety

Every command is lab-safe. Download, transfer and reverse-shell steps trigger on the process command
line, so they fire even when the attacker sink is unreachable — no live payload runs, nothing is
exfiltrated. Persistence steps (`schtasks`, `Run` key, local account) carry a `cleanup` that runs after
the step. Steps needing tooling the lab image doesn't ship (real LSASS dump, Office macro, web shell)
are present but `enabled: false`.

## Run

```bash
# 1. boot the tenant's VM stage (see run_emulation.py output for the exact set)
python emulation/run_emulation.py --tenant lotus      # Windows/AD on LR-WS01
python emulation/run_emulation.py --tenant mekong     # web + Linux on MK-WEB01

# 2. validate every emulated attack was detected, in both SIEMs
python pipeline/validate_detections.py                # newest run log -> matrix + tested layer
```

`--dry-run` prints the plan and writes a run log without touching a host. Compare the generated
`tested.json` layer with `coverage.json` (what has a rule) to see tested vs merely-covered techniques.
