"""Run the Phase 6 adversary-emulation plan against the lab and record a timestamped run log.

usage:
  python emulation/run_emulation.py --dry-run                 # print what would run, touch nothing
  python emulation/run_emulation.py --tenant lotus            # Windows/AD steps on LR-WS01
  python emulation/run_emulation.py --tenant mekong           # web + Linux steps on MK-WEB01
  python emulation/run_emulation.py --only lotus-wmic-process-create lotus-schtasks-persistence

Windows steps run over WinRM via scripts/labps.py; Linux steps over SSH via scripts/labssh.py;
web steps are plain HTTP requests from this host (override with --http-from <ssh-host>).

This script never starts or stops a VM. It prints the VM stage it needs and continues even if a
host is unreachable (that step is recorded as not-executed), so a partial run still yields a log.
The run log (emulation/runs/<timestamp>.json) feeds pipeline/validate_detections.py, which checks
each expected rule actually fired in Elastic and Splunk within the run window.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts"))

try:
    import yaml
except ImportError:
    sys.exit("PyYAML required (use the project .venv): .venv/Scripts/python.exe emulation/run_emulation.py ...")


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_plan(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


# ---- executors -------------------------------------------------------------

def run_windows(host: str, command: str) -> tuple[int | None, str]:
    """Execute a command on a Windows host via cmd.exe (so the child process keeps the
    attacker-style command line the Sigma rules match)."""
    import labps  # scripts/labps.py
    # single-quoted here-string keeps the command literal (quotes, &, etc. untouched)
    ps = "$__c = @'\n" + command + "\n'@\n& cmd.exe /c $__c"
    client = labps.client(host)
    out, streams, had_errors = client.execute_ps(ps)
    text = (out or "")
    for e in streams.error:
        text += f"\nERROR: {e}"
    return (1 if had_errors else 0), text.strip()[:500]


def run_linux(host: str, command: str) -> tuple[int | None, str]:
    import labssh  # scripts/labssh.py
    client = labssh.connect(host)
    try:
        _in, out, err = client.exec_command(command, timeout=60)
        text = out.read().decode(errors="replace") + err.read().decode(errors="replace")
        rc = out.channel.recv_exit_status()
    finally:
        client.close()
    return rc, text.strip()[:500]


def run_http(web_host: str, command: str, http_from: str) -> tuple[int | None, str]:
    # command: "GET <path>" optionally with " | User-Agent: <ua>"
    spec = command[4:] if command.upper().startswith("GET ") else command
    ua = "Mozilla/5.0 (LabEmu)"
    if " | User-Agent: " in spec:
        spec, ua = spec.split(" | User-Agent: ", 1)
    url = f"http://{web_host}{spec.strip()}"
    if http_from != "host":
        # run curl on a lab Linux host instead of from the laptop
        import labssh
        client = labssh.connect(http_from)
        try:
            curl = f"curl -s -o /dev/null -w '%{{http_code}}' -A '{ua}' --max-time 15 \"{url}\""
            _in, out, err = client.exec_command(curl, timeout=30)
            text = out.read().decode(errors="replace") + err.read().decode(errors="replace")
            rc = out.channel.recv_exit_status()
        finally:
            client.close()
        return rc, f"{url}\nHTTP {text.strip()}"[:500]
    req = urllib.request.Request(url, headers={"User-Agent": ua})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 (lab target)
            return 0, f"{url}\nHTTP {resp.status}"
    except urllib.error.HTTPError as e:
        return 0, f"{url}\nHTTP {e.code}"  # 4xx/5xx still means the request reached the server
    except Exception as e:  # noqa: BLE001
        return None, f"{url}\n{type(e).__name__}: {e}"[:500]


# ---- orchestration ---------------------------------------------------------

STAGE = {
    "lotus": "Stage A (Lotus): FW02 + SOC-ELK01 + SOC-SVC01 + LR-DC01 + LR-WS01",
    "mekong": "Stage B (Mekong): FW02 + SOC-ELK01 + SOC-SVC01 + MK-WEB01",
}


def main() -> int:
    ap = argparse.ArgumentParser(description="Run the Phase 6 emulation plan.")
    ap.add_argument("--plan", default=os.path.join(REPO, "emulation", "plan.yml"))
    ap.add_argument("--tenant", choices=["lotus", "mekong", "all"], default="all")
    ap.add_argument("--only", nargs="*", help="run just these step ids")
    ap.add_argument("--include-disabled", action="store_true", help="also run steps marked enabled:false")
    ap.add_argument("--http-from", default="host", help="'host' (default) or a lab ssh host for web steps")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--out", default=None, help="run-log path (default emulation/runs/<ts>.json)")
    args = ap.parse_args()

    plan = load_plan(args.plan)
    tenants = plan["tenants"]
    steps = plan["steps"]

    def selected(s: dict) -> bool:
        if args.only:
            return s["id"] in args.only
        if not s.get("enabled", True) and not args.include_disabled:
            return False
        return args.tenant == "all" or s["tenant"] == args.tenant

    chosen = [s for s in steps if selected(s)]
    if not chosen:
        sys.exit("no steps selected")

    stages = sorted({STAGE[s["tenant"]] for s in chosen})
    print(f"# Emulation plan: {len(chosen)} step(s)")
    print("# VM stage(s) needed to generate telemetry:")
    for st in stages:
        print(f"#   {st}")
    print("# (this script does not start VMs; boot order FW02 -> ELK01 -> DC01/WEB01 -> WS01)\n")

    run = {"plan": os.path.relpath(args.plan, REPO), "started": now(), "http_from": args.http_from,
           "dry_run": args.dry_run, "steps": []}

    for s in chosen:
        tcfg = tenants[s["tenant"]]
        techs = s["technique"] if isinstance(s["technique"], list) else [s["technique"]]
        rec = {"id": s["id"], "technique": techs, "tenant": s["tenant"], "platform": s["platform"],
               "expected_rule": s["expected_rule"], "command": s["command"], "reliability": s.get("reliability")}
        label = f"[{s['tenant']}] {s['id']} ({'/'.join(techs)}) -> {s['expected_rule']}"
        if args.dry_run:
            print(f"DRY  {label}\n     {s['command']}")
            rec["started"] = rec["finished"] = now()
            rec["rc"] = None
            rec["output"] = "(dry-run)"
            run["steps"].append(rec)
            continue

        rec["started"] = now()
        try:
            if s["platform"] == "windows":
                rc, out = run_windows(tcfg["windows_host"], s["command"])
            elif s["platform"] == "linux":
                rc, out = run_linux(tcfg["web_host"], s["command"])
            elif s["platform"] == "web":
                rc, out = run_http(tcfg["web_host"], s["command"], args.http_from)
            else:
                rc, out = None, f"unknown platform {s['platform']}"
        except Exception as e:  # noqa: BLE001 — a dead host must not abort the run
            rc, out = None, f"{type(e).__name__}: {e}"[:500]
        rec["finished"] = now()
        rec["rc"] = rc
        rec["output"] = out
        status = "ok " if rc == 0 else ("RUN" if rc else "ERR")
        print(f"{status}  {label}")
        if out:
            print("     " + out.replace("\n", "\n     "))
        run["steps"].append(rec)

        # best-effort cleanup (persistence artifacts etc.)
        if not args.dry_run and s.get("cleanup") and s["platform"] == "windows" and rc == 0:
            try:
                run_windows(tcfg["windows_host"], s["cleanup"])
            except Exception:  # noqa: BLE001
                pass

    run["finished"] = now()
    out_path = args.out or os.path.join(REPO, "emulation", "runs", f"{run['started'].replace(':', '').replace('-', '')}.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(run, fh, indent=2)
    executed = sum(1 for r in run["steps"] if r["rc"] is not None)
    print(f"\n# run log -> {os.path.relpath(out_path, REPO)}  ({executed}/{len(run['steps'])} executed)")
    print("# next: python pipeline/validate_detections.py --run " + os.path.relpath(out_path, REPO))
    return 0


if __name__ == "__main__":
    sys.exit(main())
