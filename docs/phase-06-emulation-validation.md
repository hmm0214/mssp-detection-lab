# Phase 6 — Adversary emulation & detection validation

Phase 5 built detections and tested them against sample logs. Phase 6 closes the loop against the
running lab: it runs known-bad actions on the two tenants and proves each one actually fires a rule in
**both** SIEMs. A detection only counts once an emulated attack lights it up.

## The harness

Three small pieces in [`../emulation/`](../emulation/) and [`../pipeline/`](../pipeline/):

| Piece | Role |
|---|---|
| [`emulation/plan.yml`](../emulation/plan.yml) | One entry per action: ATT&CK technique, tenant, platform, command, and the rule that must fire. 22 enabled steps across 20 techniques, both tenants. |
| [`emulation/run_emulation.py`](../emulation/run_emulation.py) | Runs the plan — Windows over WinRM, Linux over SSH, web over HTTP — and writes a timestamped run log. |
| [`pipeline/validate_detections.py`](../pipeline/validate_detections.py) | For each executed step, re-runs the deployed detection over the run window in Elastic (ES\|QL) and Splunk (SPL), then writes the validation matrix and an ATT&CK "tested" layer. |

Re-running each rule's own query over the run window is deterministic — it does not wait for the
5-minute rule schedule, and it answers exactly what matters: *did this telemetry, through this rule,
produce a hit?*

## Two tenant scenarios

- **Lotus Retail (Windows / AD)** — 15 steps on the workstation: encoded PowerShell, WMIC process
  call, scheduled-task and Run-key persistence, bitsadmin/certutil/regsvr32 download-and-execute,
  a SharpHound collection command line, shadow-copy deletion, local-account creation, a Mimikatz
  command line, an AMSI-bypass script block, Kerberoasting, a privileged-group change, and a Security
  log wipe.
- **Mekong Logistics (web / Linux)** — 7 steps against the web host: SQL injection, path traversal,
  a scanner User-Agent, OS command injection, a `curl | bash` download-exec, a `/dev/tcp` reverse
  shell, and a read of `/etc/shadow`.

## Safe by construction

Every command is lab-safe. Download, transfer and reverse-shell steps fire on the process command
line, so they trigger even though the attacker sink is unreachable — no live payload runs, nothing
leaves the host. Reverse-shell and pipe-to-shell commands are bounded by `timeout`. Persistence steps
carry a `cleanup` that runs immediately after. Steps that need tooling the lab image does not ship
(a real LSASS dump, an Office macro, a web shell) are present but disabled.

## Results

Full table: [`reports/validation-matrix.md`](../reports/validation-matrix.md).

**19 of 22** emulated steps were detected in **both** SIEMs; Elastic and Splunk agree on every single
row — the clearest possible evidence that one Sigma rule set, built to two platforms, behaves
identically on each. All 7 web/Linux steps and 12 of 15 Windows steps fired in both.

### Coverage-gap analysis (3 steps not detected)

The value of validation is telling a real gap from an environment limit:

| Technique | Step | Why no alert | Rule status |
|---|---|---|---|
| T1047 | WMIC process call create | `wmic.exe` has been removed from recent Windows 11 builds, so the technique cannot be performed through that binary on this endpoint; only the `cmd.exe` wrapper is logged. | Valid — still applies to hosts that ship `wmic.exe` (e.g. servers). |
| T1558.003 | Kerberoasting (RC4) | The WinRM network logon cannot mint the service ticket, so no 4769 with RC4 is generated. | Valid — needs an interactive/cached logon or a dedicated tool (e.g. Rubeus) and a registered SPN. |
| T1098 | Privileged-group change | The domain account and rights needed to change *Domain Admins* were not provisioned, so no 4728 is generated. | Valid — needs the AD state set up first. |

None of the three is a broken rule: each is either an OS reality or missing lab state. That distinction
— "the detection is wrong" versus "the attack was never actually performed" — is the whole point of
running the emulation rather than trusting sample tests alone.

## Tested vs covered

Two ATT&CK Navigator layers now exist and are meant to be compared:

- [`attack-navigator/coverage.json`](../attack-navigator/coverage.json) — **26 techniques** that have a rule.
- [`attack-navigator/tested.json`](../attack-navigator/tested.json) — **20 techniques** exercised by this
  run, **17** of them confirmed detected in both SIEMs (red = emulated but missed).

The difference between the two layers is the honest map of the lab: what is merely covered on paper
versus what has been proven end to end.

## Running it (RAM-staged)

The lab does not fit all SIEMs plus both tenants' endpoints in memory at once, so the run is staged:

1. **Lotus** — bring up the AD workstation with Elastic live; Splunk's forwarder queues. Run the
   Windows steps. Validate Elastic.
2. Swap Elastic for Splunk; the forwarder drains its queue into the indexer. Validate Splunk (results
   merge into the same matrix via the harness state file).
3. **Mekong** — bring up the web host with both SIEMs live. Run the web/Linux steps. Validate both.

```bash
python emulation/run_emulation.py --tenant lotus     # then validate_detections.py --siem elastic / --siem splunk
python emulation/run_emulation.py --tenant mekong     # then validate_detections.py --siem both
```

## Result

A repeatable purple-team loop: 22 emulated actions across 20 ATT&CK techniques and two tenants, 19
detected in both SIEMs, with every gap explained. Re-running it after any rule change re-proves the
detections and re-draws the tested-vs-covered map.
