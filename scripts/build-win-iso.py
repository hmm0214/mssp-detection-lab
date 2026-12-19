"""Build the unattended-install config ISO for a lab 2 Windows VM.

usage: python build-win-iso.py LR-DC01|LR-WS01 [OUT.iso]
Default OUT: ~/Downloads/soclab-iso/lab2/<name>-config.iso (outside the repo: it holds passwords).
Attach it as the VM's second CD (python lab2vm.py iso NAME 1 OUT.iso). Windows Setup finds
autounattend.xml on any CD; FirstLogonCommands then run <CD>:\\soclab\\stage1.ps1.
Needs pycdlib. Passwords come from ../.env; VMware Tools from VMware Workstation's windows.iso.
Adapted from lab 1 (wazuh-soc-lab) scripts/build-dc01-iso.py and build-ws01-iso.py.
"""
import io
import os
import sys

import pycdlib

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_ISO = r"C:\Program Files\VMware\VMware Workstation\windows.iso"
OUTDIR = os.path.join(os.path.expanduser("~"), "Downloads", "soclab-iso", "lab2")

# name: (config folder, {placeholder: .env key}, extra files for the ISO's \soclab folder)
VMS = {
    "LR-DC01": ("lr-dc01", {"__ADMIN_PASSWORD__": "LR_DOMAIN_ADMIN_PASSWORD",
                            "__DSRM_PASSWORD__": "LR_DSRM_PASSWORD"},
                [("ADPOP.PS1", "ad-populate.ps1", os.path.join(REPO, "scripts", "ad-populate.ps1"))]),
    "LR-WS01": ("lr-ws01", {"__LOCAL_ADMIN_PASSWORD__": "LR_LOCAL_ADMIN_PASSWORD",
                            "__DOMAIN_ADMIN_PASSWORD__": "LR_DOMAIN_ADMIN_PASSWORD"}, []),
}


def env() -> dict:
    out = {}
    for line in open(os.path.join(REPO, ".env"), encoding="utf-8"):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


def fill(text: str, values: dict, e: dict, ps: bool) -> str:
    for ph, key in values.items():
        v = e[key]
        if ps:  # inside single-quoted PowerShell strings
            v = v.replace("'", "''")
        else:   # inside XML
            v = v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        text = text.replace(ph, v)
    return text


def main(name: str, dst: str) -> None:
    folder, values, extra = VMS[name]
    e = env()
    cfg = os.path.join(REPO, "configs", folder)
    unattend = fill(open(os.path.join(cfg, "autounattend.xml"), encoding="utf-8").read(), values, e, False)
    stage1 = fill(open(os.path.join(cfg, "stage1.ps1"), encoding="utf-8-sig").read(), values, e, True)
    body = unattend.split("-->", 1)[1]
    assert not any(ph in body or ph in stage1 for ph in values), "unfilled placeholder"

    tools = pycdlib.PyCdlib()
    tools.open(TOOLS_ISO)
    buf = io.BytesIO()
    tools.get_file_from_iso_fp(buf, iso_path="/SETUP.EXE;1")
    tools.close()

    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    iso = pycdlib.PyCdlib()
    iso.new(joliet=3, vol_ident=name.replace("-", "_") + "_CFG")
    iso.add_directory("/SOCLAB", joliet_path="/soclab")
    files = [
        ("/AUTOUNAT.XML;1", "/autounattend.xml", unattend.encode("utf-8")),
        ("/SOCLAB/STAGE1.PS1;1", "/soclab/stage1.ps1", stage1.encode("utf-8-sig")),
        ("/SOCLAB/VMTOOLS.EXE;1", "/soclab/vmtools-setup.exe", buf.getvalue()),
    ] + [(f"/SOCLAB/{i};1", f"/soclab/{j}", open(p, "rb").read()) for i, j, p in extra]
    for iso_path, joliet_path, data in files:
        iso.add_fp(io.BytesIO(data), len(data), iso_path, joliet_path=joliet_path)
    iso.write(dst)
    iso.close()
    print("wrote", dst, os.path.getsize(dst), "bytes")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in VMS:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else
         os.path.join(OUTDIR, sys.argv[1].lower() + "-config.iso"))
