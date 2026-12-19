"""Run PowerShell on a lab 2 Windows host over WinRM (HTTP 5985, NTLM + message encryption).

usage: python labps.py HOST "powershell code"        HOST = dc01 | ws01 | an IP   (LR-DC01, LR-WS01)
       python labps.py HOST -f script.ps1
       python labps.py HOST --put LOCAL REMOTE        copy a file to the host
Credentials: LOTUS\Administrator, password from ../.env (LR_DOMAIN_ADMIN_PASSWORD).
Adapted from lab 1 (wazuh-soc-lab) scripts/labps.py.
Scripts get $LabCred (same account) for second-hop access to other hosts.
The laptop reaches 10.21.10.0/24 via FW02 (persistent route 10.20.0.0/14 -> 10.20.30.254).
"""
import os
import sys

from pypsrp.client import Client

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOSTS = {"dc01": "10.21.10.10", "ws01": "10.21.10.21"}


def env() -> dict:
    out = {}
    for line in open(os.path.join(REPO, ".env"), encoding="utf-8"):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


def client(host: str) -> Client:
    return Client(HOSTS.get(host.lower(), host), username="LOTUS\\Administrator",
                  password=env()["LR_DOMAIN_ADMIN_PASSWORD"], ssl=False, auth="ntlm",
                  encryption="always", operation_timeout=170, read_timeout=180)


def main() -> int:
    host, args = sys.argv[1], sys.argv[2:]
    c = client(host)
    if args[0] == "--put":
        c.copy(args[1], args[2])
        print("copied", args[1], "->", args[2])
        return 0
    code = open(args[1], encoding="utf-8-sig").read() if args[0] == "-f" else " ".join(args)
    # $LabCred: LOTUS\Administrator credential for second-hop access (WinRM/NTLM
    # cannot reuse the logon to reach a third machine).
    pw = env()["LR_DOMAIN_ADMIN_PASSWORD"].replace("'", "''")
    code = ("$LabUser = 'LOTUS' + [char]92 + 'Administrator'\n"
            f"$LabPass = ConvertTo-SecureString '{pw}' -AsPlainText -Force\n"
            "$LabCred = New-Object System.Management.Automation.PSCredential($LabUser, $LabPass)\n") + code
    out, streams, had_errors = c.execute_ps(code)
    if out:
        print(out)
    for e in streams.error:
        print("ERROR:", e, file=sys.stderr)
    return 1 if had_errors else 0


if __name__ == "__main__":
    sys.exit(main())
