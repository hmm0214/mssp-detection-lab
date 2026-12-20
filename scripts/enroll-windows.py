"""Install Sysmon + Elastic Agent on a Lotus Retail Windows host and enroll it in policy lotus-windows.

    python scripts/enroll-windows.py dc01|ws01

Copies the lab CA, the pinned Sysmon config and a fresh copy of the enrollment token to C:\\soclab\\edr,
then runs scripts/win-edr-setup.ps1 there over WinRM. The token never reaches the console.
"""
import importlib.util
import os
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable


def load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, "scripts", file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def labps(*args: str) -> None:
    subprocess.run([PY, os.path.join(REPO, "scripts", "labps.py"), *args], check=True)


def main() -> int:
    host = sys.argv[1] if len(sys.argv) > 1 else ""
    if host not in ("dc01", "ws01"):
        print(__doc__)
        return 1
    es = load("elastic_setup", "elastic-setup.py")
    policy = es.find_policy("lotus-windows")
    keys = es.kb("GET", "/api/fleet/enrollment_api_keys", params={"perPage": 100})["items"]
    token = next(k for k in keys if k["policy_id"] == policy["id"] and k["active"])["api_key"]

    labps(host, "New-Item -ItemType Directory -Force C:\\soclab\\edr | Out-Null")
    labps(host, "--put", os.path.join(REPO, "configs", "elastic", "ca.crt"), "C:\\soclab\\edr\\ca.crt")
    labps(host, "--put", os.path.join(REPO, "configs", "sysmon", "sysmonconfig.xml"), "C:\\soclab\\edr\\sysmonconfig.xml")
    fd, tmp = tempfile.mkstemp(suffix=".txt")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(token)
        labps(host, "--put", tmp, "C:\\soclab\\edr\\token.txt")
    finally:
        os.remove(tmp)
    labps(host, "-f", os.path.join(REPO, "scripts", "win-edr-setup.ps1"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
