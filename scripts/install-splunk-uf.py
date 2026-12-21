"""Install the Splunk Universal Forwarder on a customer host.

    python scripts/install-splunk-uf.py dc01|ws01     # Lotus Retail, Windows (scripts/win-splunk-uf.ps1)
    python scripts/install-splunk-uf.py web01         # Mekong Logistics, Linux, plus Sysmon for Linux

Inputs and outputs come from configs/splunk/. The UF's local admin password is generated per run and
not kept: nobody manages the forwarders through their own port, only through these files.
"""
import importlib.util
import os
import secrets
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
UF_DEB = ("https://download.splunk.com/products/universalforwarder/releases/10.9.0.3/linux/"
          "splunkforwarder-10.9.0.3-ea9017c935fa-linux-amd64.deb")


def cfg(*parts: str) -> str:
    return os.path.join(REPO, "configs", *parts)


def labps(*args: str) -> None:
    subprocess.run([PY, os.path.join(REPO, "scripts", "labps.py"), *args], check=True)


def windows(host: str) -> None:
    labps(host, "New-Item -ItemType Directory -Force C:\\soclab\\splunk | Out-Null")
    labps(host, "--put", cfg("splunk", "inputs-uf-lotus-windows.conf"), "C:\\soclab\\splunk\\inputs.conf")
    labps(host, "--put", cfg("splunk", "outputs-uf.conf"), "C:\\soclab\\splunk\\outputs.conf")
    fd, tmp = tempfile.mkstemp(suffix=".txt")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(16))
        labps(host, "--put", tmp, "C:\\soclab\\splunk\\uf-admin.txt")
    finally:
        os.remove(tmp)
    labps(host, "-f", os.path.join(REPO, "scripts", "win-splunk-uf.ps1"))


def linux(host: str) -> None:
    spec = importlib.util.spec_from_file_location("labssh", os.path.join(REPO, "scripts", "labssh.py"))
    ssh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ssh)
    c = ssh.connect(host)

    def run(cmd: str) -> str:
        _, out, err = c.exec_command(cmd, timeout=1200)
        code = out.channel.recv_exit_status()
        text = (out.read() + err.read()).decode(errors="replace")
        if code != 0:
            raise SystemExit(f"failed ({code}): {cmd[:80]}\n{text[-800:]}")
        return text

    d = "/opt/mssp-install"
    run(f"sudo mkdir -p {d} && sudo chown $USER: {d}")
    sftp = c.open_sftp()
    for src, dst in [(cfg("splunk", "inputs-uf-mekong-linux.conf"), "inputs.conf"),
                     (cfg("splunk", "outputs-uf.conf"), "outputs.conf"),
                     (cfg("mk-web01", "sysmon-linux.xml"), "sysmon-linux.xml"),
                     (cfg("mk-web01", "rsyslog-sysmon.conf"), "30-sysmon.conf")]:
        sftp.put(src, f"{d}/{dst}")
    sftp.close()

    # Sysmon for Linux -> rsyslog -> /var/log/sysmon.log
    print(run(
        f"set -e; cd {d}; "
        "if ! command -v sysmon >/dev/null; then "
        "  curl -sSLO https://packages.microsoft.com/config/ubuntu/24.04/packages-microsoft-prod.deb; "
        "  sudo dpkg -i packages-microsoft-prod.deb >/dev/null; sudo apt-get -qq update; "
        "  sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y sysmonforlinux >/dev/null; "
        "  sudo sysmon -accepteula -i sysmon-linux.xml >/dev/null || true; "  # first start can race the unit; checked below
        "else sudo sysmon -c sysmon-linux.xml >/dev/null; fi; "
        "sudo install -m 644 30-sysmon.conf /etc/rsyslog.d/30-sysmon.conf; "
        "printf '/var/log/sysmon.log {\\n  daily\\n  rotate 7\\n  compress\\n  missingok\\n  notifempty\\n"
        "  postrotate\\n    /usr/lib/rsyslog/rsyslog-rotate\\n  endscript\\n}\\n' | sudo tee /etc/logrotate.d/sysmon >/dev/null; "
        "sudo systemctl restart rsyslog; sudo systemctl restart sysmon; sleep 3; echo \"sysmon: $(systemctl is-active sysmon)\""))

    pw = secrets.token_urlsafe(16)
    out = run(
        f"set -e; cd {d}; "
        "if [ ! -x /opt/splunkforwarder/bin/splunk ]; then "
        f"  curl -sSL -o uf.deb {UF_DEB}; sudo dpkg -i uf.deb >/dev/null; rm -f uf.deb; "
        f"  printf '[user_info]\\nUSERNAME = admin\\nPASSWORD = {pw}\\n' | sudo tee /opt/splunkforwarder/etc/system/local/user-seed.conf >/dev/null; "
        "fi; "
        # UF 10 runs as the unprivileged user splunkfwd; it reads logs through group adm
        "sudo chown -R splunkfwd:splunkfwd /opt/splunkforwarder; "
        "sudo usermod -aG adm splunkfwd; "
        "sudo sed -i 's/^log_group = .*/log_group = adm/' /etc/audit/auditd.conf; "
        "sudo chgrp adm /var/log/audit /var/log/audit/audit.log; sudo chmod g+rx /var/log/audit; sudo chmod g+r /var/log/audit/audit.log; "
        # the first run (license acceptance, user seed) must happen outside systemd, or the unit exits with 10
        "if [ ! -f /opt/splunkforwarder/var/log/splunk/splunkd.log ]; then "
        "  sudo -u splunkfwd /opt/splunkforwarder/bin/splunk start --accept-license --answer-yes --no-prompt >/dev/null; "
        "  sudo -u splunkfwd /opt/splunkforwarder/bin/splunk stop >/dev/null; "
        "fi; "
        "if ! grep -q 'User=splunkfwd' /etc/systemd/system/SplunkForwarder.service 2>/dev/null; then "
        "  sudo systemctl stop SplunkForwarder 2>/dev/null || true; sudo /opt/splunkforwarder/bin/splunk disable boot-start >/dev/null 2>&1 || true; "
        "  sudo /opt/splunkforwarder/bin/splunk enable boot-start -user splunkfwd -systemd-managed 1 --accept-license --answer-yes --no-prompt >/dev/null; "
        "fi; "
        "sudo install -D -o splunkfwd -g splunkfwd -m 644 inputs.conf /opt/splunkforwarder/etc/apps/mssp_mekong_inputs/local/inputs.conf; "
        "sudo install -D -o splunkfwd -g splunkfwd -m 644 outputs.conf /opt/splunkforwarder/etc/system/local/outputs.conf; "
        "sudo systemctl restart SplunkForwarder; sleep 5; echo \"splunk uf: $(systemctl is-active SplunkForwarder)\"")
    print(out.replace(pw, "***"))


if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else ""
    if h in ("dc01", "ws01"):
        windows(h)
    elif h == "web01":
        linux(h)
    else:
        print(__doc__)
        sys.exit(1)
