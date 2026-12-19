"""Build the cloud-init NoCloud seed ISO (label CIDATA) for a lab 2 Ubuntu autoinstall.

usage: python build-ubuntu-seed.py NAME [OUT.iso]      NAME = SOC-ELK01 | SOC-SVC01 | MK-WEB01
Default OUT: ~/Downloads/soclab-iso/lab2/<name>-seed.iso (outside the repo: it holds the password hash).
Attach it as the VM's second CD (python lab2vm.py iso NAME 1 OUT.iso); the installer picks it up.
Needs pycdlib and openssl (Git Bash ships it). Adapted from lab 1 (wazuh-soc-lab) scripts/build-web01-seed.py.
"""
import io
import os
import subprocess
import sys

import pycdlib

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTDIR = os.path.join(os.path.expanduser("~"), "Downloads", "soclab-iso", "lab2")
BASE_PKGS = ["open-vm-tools", "curl", "jq", "ca-certificates", "docker.io", "docker-compose-v2"]

# name: MAC (matches lab2vm.py), interface name, address, gateway, extra packages, extra late-commands
HOSTS = {
    "SOC-ELK01": ("00:50:56:3b:10:00", "soc0", "10.20.30.10/24", "10.20.30.254", [],
                  # Elasticsearch refuses to start with the default mmap count
                  ["echo 'vm.max_map_count=262144' > /target/etc/sysctl.d/99-elastic.conf"]),
    "SOC-SVC01": ("00:50:56:3b:20:00", "soc0", "10.20.30.20/24", "10.20.30.254", [], []),
    "MK-WEB01": ("00:50:56:3b:40:00", "cust0", "10.22.10.10/24", "10.22.10.254",
                 ["auditd", "audispd-plugins"],
                 ["curtin in-target -- systemctl enable auditd",
                  "mkdir -p /target/var/log/mekong-nginx /target/opt/mekong"]),
}


def env() -> dict:
    out = {}
    for line in open(os.path.join(REPO, ".env"), encoding="utf-8"):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


def main(name: str, dst: str) -> None:
    mac, ifname, addr, gw, pkgs, late = HOSTS[name]
    e = env()
    h = subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=e["LAB_LINUX_PASSWORD"],
                       capture_output=True, text=True, check=True).stdout.strip()
    assert h.startswith("$6$")
    host = name.lower()
    extra = "\n".join(f"    - {c}" for c in late)
    ud = open(os.path.join(REPO, "configs", "ubuntu", "user-data.tpl"), encoding="utf-8").read().replace("\r\n", "\n")
    for k, v in {"__HOSTNAME__": host, "__USER__": e["LAB_LINUX_USER"], "__PASSWORD_HASH__": h,
                 "__MAC__": mac, "__IFNAME__": ifname, "__ADDRESS__": addr, "__GATEWAY__": gw,
                 "__PACKAGES__": ", ".join(BASE_PKGS + pkgs), "__EXTRA_LATE__": extra}.items():
        ud = ud.replace(k, v)
    body = ud.split("autoinstall:", 1)[1]
    assert "__" not in body, "unfilled placeholder"
    files = {"user-data": ud.encode(), "meta-data": f"instance-id: {host}\nlocal-hostname: {host}\n".encode()}
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="cidata")
    for fname, data in files.items():
        iso.add_fp(io.BytesIO(data), len(data), "/" + fname.upper().replace("-", "_") + ".;1",
                   rr_name=fname, joliet_path="/" + fname)
    iso.write(dst)
    iso.close()
    print("wrote", dst)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in HOSTS:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else
         os.path.join(OUTDIR, sys.argv[1].lower() + "-seed.iso"))
