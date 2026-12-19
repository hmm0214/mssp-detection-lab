"""Create and drive lab 2 VMs from the command line (no VMware GUI needed).

usage: python lab2vm.py create NAME            write the .vmx + an empty thin disk
       python lab2vm.py start|stop|suspend|reset NAME
       python lab2vm.py snapshot NAME "label"
       python lab2vm.py list                     running VMs (vmrun)
       python lab2vm.py iso NAME SLOT PATH|none  attach/detach a CD image (SLOT 0 or 1), VM must be off
       python lab2vm.py shot NAME OUT.png        screenshot over VNC
       python lab2vm.py type NAME "text"         type text over VNC
       python lab2vm.py key NAME enter [tab ...] press keys over VNC (vncdotool key names)

Layout follows docs/ip-plan.md. VMs live in Documents/Virtual Machines/LAB2/<NAME>.
Settings copy what worked for lab 1 (wazuh-soc-lab): SATA disk, BIOS boot, e1000 (FreeBSD) / e1000e (Windows) /
vmxnet3 (Ubuntu), VNC on 127.0.0.1 only. MACs use 00:50:56:3B:xx:xx (lab 1 (wazuh-soc-lab) uses ...:3A:...).
"""
import os
import subprocess
import sys
import time

VMW = r"C:\Program Files\VMware\VMware Workstation"
VMRUN = os.path.join(VMW, "vmrun.exe")
VDISK = os.path.join(VMW, "vmware-vdiskmanager.exe")
ROOT = os.path.join(os.path.expanduser("~"), "Documents", "Virtual Machines", "LAB2")
DL = os.path.join(os.path.expanduser("~"), "Downloads")
ISO = {
    "opnsense": os.path.join(DL, "soclab-iso", "OPNsense-26.7-dvd-amd64.iso"),
    "ubuntu": os.path.join(DL, "ubuntu-24.04.5-live-server-amd64.iso"),
    "ws2022": os.path.join(DL, "soclab-iso", "WinServer2022-Eval.iso"),
    "win11": os.path.join(DL, "26300.9457.260913-1737.26h2_ge_release_svc_refresh_"
                              "CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso"),
}
SEEDS = os.path.join(DL, "soclab-iso", "lab2")  # generated config ISOs (contain secrets: never in the repo)

# name: guestOS, vCPU, RAM MB, disk GB, NIC model, [networks], VNC port, install ISO key
VMS = {
    "FW02": ("freebsd14-64", 1, 1536, 16, "e1000",
             ["nat", "VMnet14", "VMnet15", "VMnet16", "VMnet17"], 5950, "opnsense"),
    "SOC-ELK01": ("ubuntu-64", 4, 8192, 80, "vmxnet3", ["VMnet14"], 5951, "ubuntu"),
    "SOC-SVC01": ("ubuntu-64", 2, 5120, 50, "vmxnet3", ["VMnet14"], 5952, "ubuntu"),
    "LR-DC01": ("windows2019srvNext-64", 2, 3072, 60, "e1000e", ["VMnet15"], 5953, "ws2022"),
    "LR-WS01": ("windows11-64", 2, 4096, 64, "e1000e", ["VMnet15"], 5954, "win11"),
    "MK-WEB01": ("ubuntu-64", 2, 2048, 25, "vmxnet3", ["VMnet16"], 5955, "ubuntu"),
}
MAC_ID = {"FW02": 0x00, "SOC-ELK01": 0x10, "SOC-SVC01": 0x20, "LR-DC01": 0x30, "LR-WS01": 0x31,
          "MK-WEB01": 0x40}


def vmx_path(name: str) -> str:
    return os.path.join(ROOT, name, name + ".vmx")


def vmrun(*args: str, check: bool = True) -> str:
    r = subprocess.run([VMRUN, "-T", "ws", *args], capture_output=True, text=True)
    out = (r.stdout + r.stderr).strip()
    if check and r.returncode != 0:
        raise SystemExit(f"vmrun {' '.join(args[:1])} failed: {out}")
    return out


def create(name: str) -> None:
    guest, cpu, mem, disk, nic, nets, vnc, iso = VMS[name]
    d = os.path.join(ROOT, name)
    if os.path.exists(vmx_path(name)):
        raise SystemExit(f"{vmx_path(name)} exists - refusing to overwrite")
    os.makedirs(d, exist_ok=True)
    vmdk = os.path.join(d, name + ".vmdk")
    subprocess.run([VDISK, "-c", "-s", f"{disk}GB", "-a", "lsilogic", "-t", "0", vmdk], check=True,
                   capture_output=True)
    lines = [
        '.encoding = "UTF-8"', 'config.version = "8"', 'virtualHW.version = "22"',
        f'displayName = "{name}"', f'guestOS = "{guest}"', f'numvcpus = "{cpu}"', f'memsize = "{mem}"',
        'sata0.present = "TRUE"',
        'sata0:0.present = "TRUE"', 'sata0:0.deviceType = "cdrom-image"',
        f'sata0:0.fileName = "{ISO[iso]}"', 'sata0:0.startConnected = "TRUE"',
        'sata0:1.present = "TRUE"', 'sata0:1.deviceType = "cdrom-image"',
        'sata0:1.fileName = ""', 'sata0:1.startConnected = "FALSE"',
        'sata0:2.present = "TRUE"', f'sata0:2.fileName = "{name}.vmdk"',
        'bios.bootOrder = "hdd,cdrom"',
        'usb.present = "FALSE"', 'sound.present = "FALSE"', 'floppy0.present = "FALSE"',
        'tools.syncTime = "TRUE"', 'rtc.diffFromUTC = "0"' if guest.startswith(("ubuntu", "freebsd")) else '',
        'pciBridge0.present = "TRUE"', 'pciBridge4.present = "TRUE"',
        'pciBridge4.virtualDev = "pcieRootPort"', 'pciBridge4.functions = "8"',
        'pciBridge5.present = "TRUE"', 'pciBridge5.virtualDev = "pcieRootPort"', 'pciBridge5.functions = "8"',
        'RemoteDisplay.vnc.enabled = "TRUE"', f'RemoteDisplay.vnc.port = "{vnc}"',
        'RemoteDisplay.vnc.ip = "127.0.0.1"',
    ]
    for i, net in enumerate(nets):
        mac = f"00:50:56:3B:{MAC_ID[name]:02X}:{i:02X}"
        lines += [f'ethernet{i}.present = "TRUE"', f'ethernet{i}.virtualDev = "{nic}"',
                  f'ethernet{i}.addressType = "static"', f'ethernet{i}.address = "{mac}"']
        if net == "nat":
            lines.append(f'ethernet{i}.connectionType = "nat"')
        else:
            lines += [f'ethernet{i}.connectionType = "custom"', f'ethernet{i}.vnet = "{net}"']
    with open(vmx_path(name), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(x for x in lines if x) + "\n")
    print("created", vmx_path(name))


def set_iso(name: str, slot: str, path: str) -> None:
    p = vmx_path(name)
    lines = open(p, encoding="utf-8").read().splitlines()
    key = f"sata0:{slot}"
    path = "" if path == "none" else os.path.abspath(path)
    out = []
    for ln in lines:
        if ln.startswith(f"{key}.fileName"):
            ln = f'{key}.fileName = "{path}"'
        elif ln.startswith(f"{key}.startConnected"):
            ln = f'{key}.startConnected = "{"TRUE" if path else "FALSE"}"'
        out.append(ln)
    open(p, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
    print(f"{name} {key} -> {path or '(empty)'}")


# US layout: characters that need Shift, and the key that produces them.
# VMware's VNC server maps keysyms to scancodes without adding Shift, so "A" or "!" sent as a
# plain keysym arrives as "a" / "1". Hold Shift explicitly instead.
SHIFTED = dict(zip('~!@#$%^&*()_+{}|:"<>?', "`1234567890-=[]\\;',./"))


def type_text(c, text: str, delay: float = 0.05) -> None:
    for ch in text:
        base = ch.lower() if ch.isupper() else SHIFTED.get(ch)
        if base is None:
            c.keyPress(ch)
        else:
            c.keyDown("shift")
            c.keyPress(base)
            c.keyUp("shift")
        time.sleep(delay)


def vnc(name: str):
    from vncdotool import api
    return api.connect(f"127.0.0.1::{VMS[name][6]}", password=None)


def main() -> int:
    a = sys.argv[1:]
    if not a:
        print(__doc__)
        return 2
    cmd = a[0]
    if cmd == "list":
        print(vmrun("list"))
    elif cmd == "create":
        create(a[1])
    elif cmd == "start":
        print(vmrun("start", vmx_path(a[1]), "nogui") or f"{a[1]} started")
    elif cmd in ("stop", "reset"):
        print(vmrun(cmd, vmx_path(a[1]), "soft", check=False) or f"{a[1]} {cmd}")
    elif cmd == "suspend":
        print(vmrun("suspend", vmx_path(a[1]), "soft", check=False) or f"{a[1]} suspended")
    elif cmd == "snapshot":
        print(vmrun("snapshot", vmx_path(a[1]), a[2]) or f"snapshot '{a[2]}' taken")
    elif cmd == "iso":
        set_iso(a[1], a[2], a[3])
    elif cmd == "shot":
        c = vnc(a[1])
        c.captureScreen(a[2])
        c.disconnect()
        print("saved", a[2])
    elif cmd == "type":
        c = vnc(a[1])
        type_text(c, a[2])
        c.disconnect()
    elif cmd == "key":
        c = vnc(a[1])
        for k in a[2:]:
            c.keyPress(k)
            time.sleep(0.15)
        c.disconnect()
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        if "vncdotool.api" in sys.modules:
            sys.modules["vncdotool.api"].shutdown()  # stop the Twisted reactor thread
    sys.exit(rc)
