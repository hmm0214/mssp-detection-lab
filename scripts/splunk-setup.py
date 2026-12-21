"""Phase 3: Splunk Enterprise on SOC-SVC01, configured from configs/splunk/.

    python scripts/splunk-setup.py install    # .deb install, admin from .env, license, receiving 9997, HTTPS web
    python scripts/splunk-setup.py apps       # mssp_indexes, mssp_roles, mssp_extractions apps (+ restart)
    python scripts/splunk-setup.py users      # tenant test users + API token for rule deployment -> .env
    python scripts/splunk-setup.py tls        # lab CA + certificate for 8089/8000, CA -> configs/splunk/ca.crt
    python scripts/splunk-setup.py status

Idempotent. Passwords and the token live in .env (SPLUNK_ADMIN_PASSWORD, SPLUNK_USER_*_PASSWORD, SPLUNK_TOKEN).
The license file is secrets/splunk-developer.lic (gitignored).
Until the `tls` step has run, splunkd uses its default self-signed certificate and REST calls skip
verification; afterwards they verify against the lab CA in configs/splunk/ca.crt.
"""
from __future__ import annotations

import importlib.util
import os
import re
import secrets
import sys
import time
from pathlib import Path

import requests
import urllib3

ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = ROOT / ".env"
HOST = "10.20.30.20"
MGMT = f"https://{HOST}:8089"
DEB = "/opt/splunk-install/splunk.deb"
SPLUNK = "/opt/splunk/bin/splunk"
APPS = {
    "mssp_indexes": {"indexes.conf": "indexes.conf"},
    "mssp_roles": {"authorize.conf": "roles-authorize.conf"},
    "mssp_extractions": {"props.conf": "props.conf", "transforms.conf": "transforms.conf"},
}
USERS = {"analyst1": "mssp_analyst", "lotus_viewer": "customer_lotus", "mekong_viewer": "customer_mekong"}

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def env() -> dict:
    out = {}
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def env_set(key: str, value: str) -> None:
    text = ENV_FILE.read_text(encoding="utf-8")
    if re.search(rf"^{key}=", text, re.M):
        text = re.sub(rf"^{key}=.*$", lambda _: f"{key}={value}", text, flags=re.M)
    else:
        text = text.rstrip("\n") + f"\n{key}={value}\n"
    ENV_FILE.write_text(text, encoding="utf-8")


def new_password() -> str:
    return secrets.token_urlsafe(15).replace("-", "x").replace("_", "y")


def ssh():
    spec = importlib.util.spec_from_file_location("labssh", ROOT / "scripts" / "labssh.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.connect("svc01")


def run(c, cmd: str, secret: str | None = None, check: bool = True, timeout: int = 900) -> str:
    _, out, err = c.exec_command(cmd, timeout=timeout)
    code = out.channel.recv_exit_status()
    text = (out.read() + err.read()).decode(errors="replace")
    if secret:
        text = text.replace(secret, "***")
    if check and code != 0:
        raise SystemExit(f"remote command failed ({code}): {text[-800:]}")
    return text


def put_text(c, path: str, text: str) -> None:
    sftp = c.open_sftp()
    tmp = f"/tmp/{os.path.basename(path)}.{secrets.token_hex(4)}"
    with sftp.file(tmp, "w") as f:
        f.write(text)
    sftp.close()
    run(c, f"sudo install -o splunk -g splunk -m 600 -D {tmp} {path} && rm -f {tmp}")


def rest(method: str, path: str, ok=(200, 201), **kw):
    e = env()
    ca = ROOT / "configs" / "splunk" / "ca.crt"
    r = requests.request(method, MGMT + path, auth=("admin", e["SPLUNK_ADMIN_PASSWORD"]),
                         verify=str(ca) if ca.exists() else False,
                         timeout=60, params={"output_mode": "json", **kw.pop("params", {})}, **kw)
    if r.status_code not in ok:
        raise SystemExit(f"{method} {path} -> {r.status_code}: {r.text[:500]}")
    return r.json() if r.text else {}


def wait_rest(seconds: int = 300) -> None:
    end = time.time() + seconds
    while time.time() < end:
        try:
            rest("GET", "/services/server/info")
            return
        except (requests.RequestException, SystemExit):
            time.sleep(5)
    raise SystemExit("splunkd did not come up")


def step_install() -> None:
    e = env()
    pw = e.get("SPLUNK_ADMIN_PASSWORD") or new_password()
    if not e.get("SPLUNK_ADMIN_PASSWORD"):
        env_set("SPLUNK_ADMIN_PASSWORD", pw)
    c = ssh()
    if "installed" not in run(c, "test -x /opt/splunk/bin/splunk && echo installed || true"):
        run(c, f"sudo dpkg -i {DEB} >/dev/null")
        put_text(c, "/opt/splunk/etc/system/local/user-seed.conf", f"[user_info]\nUSERNAME = admin\nPASSWORD = {pw}\n")
        put_text(c, "/opt/splunk/etc/system/local/web.conf", "[settings]\nenableSplunkWebSSL = true\n")
        run(c, f"sudo -u splunk {SPLUNK} start --accept-license --answer-yes --no-prompt", secret=pw)
        print("splunk: installed and started")
    else:
        print("splunk: already installed")
    if "Splunkd.service" not in run(c, "systemctl list-unit-files Splunkd.service --no-legend || true"):
        # boot-start must be enabled by root while splunkd (running as splunk) is stopped
        run(c, f"sudo -u splunk {SPLUNK} stop >/dev/null; "
               f"sudo {SPLUNK} enable boot-start -user splunk -systemd-managed 1 --accept-license --answer-yes --no-prompt >/dev/null; "
               "sudo systemctl start Splunkd")
        print("splunk: systemd unit Splunkd enabled")
    wait_rest()
    lic = (ROOT / "secrets" / "splunk-developer.lic").read_text(encoding="utf-8")
    have = rest("GET", "/services/licenser/licenses")["entry"]
    if not any(x["content"].get("type") == "enterprise" for x in have):
        put_text(c, "/opt/splunk-install/developer.lic", lic)
        rest("POST", "/services/licenser/licenses", data={"name": "/opt/splunk-install/developer.lic"})
        run(c, "sudo rm -f /opt/splunk-install/developer.lic")
        print("license: developer license added (restart needed)")
        restart(c)
    else:
        print("license: enterprise license present")
    if not rest("GET", "/services/data/inputs/tcp/cooked", params={"search": "9997"})["entry"]:
        rest("POST", "/services/data/inputs/tcp/cooked", data={"name": "9997"})
    print("receiving: 9997")
    rest("POST", "/services/admin/token-auth/tokens_auth", data={"disabled": "false"})


def restart(c) -> None:
    run(c, "sudo systemctl restart Splunkd")
    time.sleep(10)
    wait_rest()


def step_apps() -> None:
    c = ssh()
    for app, files in APPS.items():
        for dest, src in files.items():
            text = (ROOT / "configs" / "splunk" / src).read_text(encoding="utf-8")
            put_text(c, f"/opt/splunk/etc/apps/{app}/local/{dest}", text)
        put_text(c, f"/opt/splunk/etc/apps/{app}/default/app.conf",
                 f"[install]\nstate = enabled\n\n[ui]\nis_visible = false\nlabel = {app}\n\n[package]\nid = {app}\n")
        print("app", app, "->", ", ".join(files))
    # make the extractions visible in every app (search, dashboards)
    put_text(c, "/opt/splunk/etc/apps/mssp_extractions/metadata/local.meta", "[]\nexport = system\n")
    # SOC overview dashboard: a view in the search app, readable by every role
    dash = (ROOT / "configs" / "splunk" / "dashboard-soc-overview.xml").read_text(encoding="utf-8")
    put_text(c, "/opt/splunk/etc/apps/search/local/data/ui/views/mssp_soc_overview.xml", dash)
    put_text(c, "/opt/splunk/etc/apps/search/metadata/local.meta",
             "[views/mssp_soc_overview]\naccess = read : [ * ], write : [ admin ]\nexport = system\n")
    print("dashboard -> search/mssp_soc_overview")
    restart(c)
    idx = [x["name"] for x in rest("GET", "/services/data/indexes", params={"count": 0})["entry"]]
    print("tenant indexes:", sorted(i for i in idx if i.startswith(("lotus_", "mekong_", "mssp_"))))


def step_users() -> None:
    e = env()
    for user, role in USERS.items():
        key = f"SPLUNK_USER_{user.upper()}_PASSWORD"
        pw = e.get(key) or new_password()
        exists = rest("GET", f"/services/authentication/users/{user}", ok=(200, 404)).get("entry")
        if exists:
            rest("POST", f"/services/authentication/users/{user}", data={"roles": role})
        else:
            rest("POST", "/services/authentication/users", data={"name": user, "password": pw, "roles": role})
        if not e.get(key):
            env_set(key, pw)
        print("user", user, "->", role)
    if not e.get("SPLUNK_TOKEN"):
        r = rest("POST", "/services/authorization/tokens",
                 data={"name": "admin", "audience": "ci-detection-deployer", "expires_on": "+365d"})
        env_set("SPLUNK_TOKEN", r["entry"][0]["content"]["token"])
        env_set("SPLUNK_URL", MGMT)
        print("token: created -> .env SPLUNK_TOKEN")
    else:
        print("token: in .env")


def step_tls() -> None:
    """Lab CA + certificate for SOC-SVC01 (IP SAN), used by splunkd (8089) and Splunk Web (8000).
    The CA certificate is copied to configs/splunk/ca.crt (gitignored) for SPLUNK_CA."""
    c = ssh()
    d = "/opt/splunk/etc/auth/mssp"
    if "present" not in run(c, f"sudo test -f {d}/server.pem && echo present || true"):
        script = (
            "set -e\n"
            f"mkdir -p {d}\ncd {d}\n"
            "openssl req -x509 -newkey rsa:3072 -nodes -days 1825 -subj '/CN=mssp-lab-splunk-ca' -keyout ca.key -out ca.crt 2>/dev/null\n"
            "openssl req -newkey rsa:2048 -nodes -subj '/CN=soc-svc01' -keyout server.key -out server.csr 2>/dev/null\n"
            "printf 'subjectAltName=IP:10.20.30.20,DNS:soc-svc01,DNS:localhost,IP:127.0.0.1\\nextendedKeyUsage=serverAuth\\n' > ext.cnf\n"
            "openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 825 -extfile ext.cnf -out server.crt 2>/dev/null\n"
            "cat server.crt server.key ca.crt > server.pem\n"
            "chown -R splunk:splunk . && chmod 600 ca.key server.key server.pem\n")
        put_text(c, "/opt/splunk-install/mkcert.sh", script)
        run(c, "sudo bash /opt/splunk-install/mkcert.sh && sudo rm -f /opt/splunk-install/mkcert.sh")
        print("tls: lab CA and server certificate created")
    put_text(c, "/opt/splunk/etc/system/local/server.conf.mssp",
             f"[sslConfig]\nserverCert = {d}/server.pem\nsslRootCAPath = {d}/ca.crt\n")
    run(c, "sudo sh -c 'cd /opt/splunk/etc/system/local; "
           "grep -q \"^serverCert = /opt/splunk/etc/auth/mssp\" server.conf || cat server.conf.mssp >> server.conf; "
           "rm -f server.conf.mssp'")
    put_text(c, "/opt/splunk/etc/system/local/web.conf",
             f"[settings]\nenableSplunkWebSSL = true\nserverCert = {d}/server.crt\nprivKeyPath = {d}/server.key\n")
    sftp = c.open_sftp()
    run(c, f"sudo cp {d}/ca.crt /tmp/mssp-splunk-ca.crt && sudo chmod 644 /tmp/mssp-splunk-ca.crt")
    sftp.get("/tmp/mssp-splunk-ca.crt", str(ROOT / "configs" / "splunk" / "ca.crt"))
    sftp.close()
    restart(c)
    r = requests.get(MGMT + "/services/server/info", auth=("admin", env()["SPLUNK_ADMIN_PASSWORD"]),
                     verify=str(ROOT / "configs" / "splunk" / "ca.crt"), params={"output_mode": "json"}, timeout=30)
    print("tls: 8089 verified with lab CA ->", r.status_code)
    env_set("SPLUNK_CA", "configs/splunk/ca.crt")


def step_status() -> None:
    info = rest("GET", "/services/server/info")["entry"][0]["content"]
    print("splunk", info["version"], "license", info.get("activeLicenseGroup"), "server", info["serverName"])
    r = rest("POST", "/services/search/jobs/export", params={"output_mode": "json"},
             data={"search": "| tstats count where index=lotus_* OR index=mekong_* OR index=mssp_* by index, sourcetype, host",
                   "earliest_time": "-24h"})
    print(r if isinstance(r, dict) else r)


if __name__ == "__main__":
    step = sys.argv[1] if len(sys.argv) > 1 else ""
    {"install": step_install, "apps": step_apps, "users": step_users, "tls": step_tls}.get(step, lambda: print(__doc__))()
