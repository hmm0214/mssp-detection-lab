"""Run a command on a lab 2 Linux host over SSH, with credentials from ../.env.

usage: python labssh.py HOST "command"          HOST = elk01 | svc01 | web01 | an IP
       python labssh.py HOST -f script.sh       (runs the script with sudo bash)
       python labssh.py HOST --put LOCAL REMOTE
The lab user has passwordless sudo (set by the autoinstall), so no password is ever sent to sudo.
Adapted from lab 1 (wazuh-soc-lab) scripts/labssh.py.
"""
import os
import sys

import paramiko

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOSTS = {"elk01": "10.20.30.10", "svc01": "10.20.30.20", "web01": "10.22.10.10"}


def env() -> dict:
    out = {}
    for line in open(os.path.join(REPO, ".env"), encoding="utf-8"):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


def connect(host: str) -> paramiko.SSHClient:
    e = env()
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOSTS.get(host.lower(), host), username=e["LAB_LINUX_USER"], password=e["LAB_LINUX_PASSWORD"],
              timeout=15, allow_agent=False, look_for_keys=False)
    return c


def run(c: paramiko.SSHClient, cmd: str, stdin_data: str | None = None) -> int:
    i, o, err = c.exec_command(cmd, get_pty=False, timeout=3600)
    if stdin_data is not None:
        i.write(stdin_data)
        i.channel.shutdown_write()
    for line in iter(o.readline, ""):
        sys.stdout.write(line)
    sys.stdout.write(err.read().decode(errors="replace"))
    return o.channel.recv_exit_status()


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    host, args = sys.argv[1], sys.argv[2:]
    c = connect(host)
    try:
        if args[0] == "--put":
            sftp = c.open_sftp()
            sftp.put(args[1], args[2])
            sftp.close()
            print("copied", args[1], "->", args[2])
            return 0
        if args[0] == "-f":
            script = open(args[1], encoding="utf-8").read().replace("\r\n", "\n")
            return run(c, "sudo bash -s", script)
        return run(c, args[0])
    finally:
        c.close()


if __name__ == "__main__":
    sys.exit(main())
