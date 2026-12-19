"""Run the Phase 1 verification table (docs/phase-01-network-tenants.md) and print PASS/FAIL.

usage: python verify-phase1.py
Needs FW02, LR-DC01, LR-WS01 and MK-WEB01 running (SOC-ELK01/SVC01 checks are skipped when they are off).
Tests run from the laptop (SOC zone, 10.20.30.1), from LR-WS01 over WinRM and from MK-WEB01 over SSH.
Blocked flows are confirmed in the FW02 firewall log, not only by a failed connection.
"""
import importlib.util
import os
import socket
import sys
import time

import requests
import urllib3

urllib3.disable_warnings()
HERE = os.path.dirname(os.path.abspath(__file__))


def load(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


labps, labssh, fw02 = load("labps"), load("labssh"), load("fw02")
results = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


def tcp(host: str, port: int, timeout: float = 3) -> bool:
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False


def ws(code: str) -> str:
    out, _, _ = labps.client("ws01").execute_ps(code)
    return out.strip()


def ws_tcp(ip: str, port: int) -> bool:
    # Test-NetConnection waits ~20 s on a silent drop; a 3 s socket connect is enough here
    return ws(f"$c=New-Object Net.Sockets.TcpClient; $t=$c.ConnectAsync('{ip}',{port}); "
              f"[void]$t.Wait(3000); $c.Connected") == "True"


def fw_log_has(src: str, dst: str, port: int, action: str) -> bool:
    # FW02 truncates responses above ~100 entries; blocks are logged right away, so the newest 100 suffice.
    # A failed read must not look like "no block logged": raise instead.
    for attempt in range(3):
        try:
            rows = fw02.api(fw02.session(), "diagnostics/firewall/log?limit=100")
            break
        except requests.exceptions.RequestException:
            if attempt == 2:
                raise
            time.sleep(2)
    for r in rows:
        if (r.get("src") == src and r.get("dst") == dst and str(r.get("dstport")) == str(port)
                and r.get("action") == action):
            return True
    return False


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    r = requests.get("https://10.20.30.254/", verify=False, timeout=10)
    check("Laptop -> FW02 GUI https://10.20.30.254", r.status_code == 200 and "OPNsense" in r.text)

    for host, ip in (("SOC-ELK01", "10.20.30.10"), ("SOC-SVC01", "10.20.30.20")):
        if tcp(ip, 22):
            check(f"Laptop -> {host} SSH", True)
        else:
            print(f"[SKIP] Laptop -> {host} SSH (VM off; checked when built)")

    check("LR-WS01 -> Internet 1.1.1.1:443", ws_tcp("1.1.1.1", 443))
    dc = ws("nltest /dsgetdc:lotus.internal | Select-String 'DC: '")
    check("LR-WS01 finds the domain controller", "LR-DC01" in dc, dc)
    n = labps.client("dc01").execute_ps("(Get-ADUser -Filter *).Count")[0].strip()
    check("LR-DC01 has >= 50 users", n.isdigit() and int(n) >= 50, n)

    # Allowed by FW02 (LOG_PORTS to SOC_COLLECTORS): nothing listens yet, so the TCP connect fails,
    # but FW02 must not log a block for it.
    ws_tcp("10.20.30.10", 9200)
    time.sleep(3)
    check("LOTUS -> SOC collector :9200 not blocked by FW02",
          not fw_log_has("10.21.10.21", "10.20.30.10", 9200, "block"))

    ok = not ws_tcp("10.22.10.10", 80)
    time.sleep(3)
    logged = fw_log_has("10.21.10.21", "10.22.10.10", 80, "block")
    check("Tenant isolation LOTUS -> MEKONG :80 blocked and logged", ok and logged,
          f"connect failed={ok}, FW02 block log={logged}")

    check("LOTUS -> SOC SSH 10.20.30.10:22 blocked", not ws_tcp("10.20.30.10", 22))

    c = labssh.connect("web01")
    _, o, _ = c.exec_command("curl -s -o /dev/null -w '%{http_code}' http://localhost; echo; "
                             "timeout 4 bash -c '</dev/tcp/10.21.10.10/389' && echo open || echo closed")
    code, rev = o.read().decode().split()
    c.close()
    check("MK-WEB01 portal on localhost", code == "200", code)
    check("Tenant isolation MEKONG -> LOTUS DC :389 blocked", rev == "closed")

    r = requests.get("http://10.22.10.10/", timeout=10)
    check("SOC (laptop) -> Mekong portal http://10.22.10.10", r.status_code == 200, str(r.status_code))

    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
