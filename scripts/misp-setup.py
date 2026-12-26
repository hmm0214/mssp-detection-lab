#!/usr/bin/env python3
"""Deploy and configure MISP (threat intel) on SOC-SVC01, and seed a deterministic lab IOC event.

MISP runs from the upstream MISP/misp-docker compose (prebuilt ghcr images) on SOC-SVC01, next to
Splunk. It is reached at https://10.20.30.20:8443. Secrets live in the laptop .env (MISP_* keys) and
are rendered into /opt/misp/.env on the box; .env is gitignored, configs/misp/.env.example is the
public template.

usage:
    python scripts/misp-setup.py deploy     # clone misp-docker, render .env, compose up, wait healthy
    python scripts/misp-setup.py feeds       # load default feeds, enable CIRCL OSINT + abuse.ch, warninglists
    python scripts/misp-setup.py labevent    # create the "lab IOC" event used for end-to-end tests
    python scripts/misp-setup.py status      # containers + API reachability + IOC counts

The lab IOC event is what the E2E test relies on (external feeds are a bonus, not required): it holds
a domain, an IP (KALI02) and a file hash that an analyst can trigger from LR-WS01.
"""
import json
import os
import pathlib
import sys
import time
import urllib3

import paramiko
import requests

urllib3.disable_warnings()
ROOT = pathlib.Path(__file__).resolve().parent.parent
BOX = "10.20.30.20"
MISP_DIR = "/opt/misp"
MISP_REPO = "https://github.com/MISP/misp-docker.git"

# Deterministic lab IOCs (RFC 2606 / lab ranges, safe to publish). The E2E test triggers these.
LAB_DOMAIN = "c2-mssp-lab.test"
LAB_IP = "10.20.40.80"              # KALI02 on the ATTACK segment
LAB_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"  # EICAR test file
LAB_MD5 = "44d88612fea8a8f36de82e1278abb02f"                                     # EICAR test file
LAB_EVENT_INFO = "LAB IOC - MSSP detection-lab end-to-end test indicators"


def env() -> dict:
    e = {}
    p = ROOT / ".env"
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            e[k.strip()] = v.strip()
    return e


def ssh() -> paramiko.SSHClient:
    e = env()
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(BOX, username=e.get("LAB_LINUX_USER", "labadmin"),
              password=e["LAB_LINUX_PASSWORD"], timeout=20)
    return c


def run(c, cmd: str, check: bool = True, timeout: int = 1200) -> str:
    _, out, err = c.exec_command(cmd, timeout=timeout)
    rc = out.channel.recv_exit_status()
    o = out.read().decode(errors="replace")
    e = err.read().decode(errors="replace")
    if check and rc != 0:
        raise SystemExit(f"remote failed ({rc}): {cmd}\n{e[-800:]}")
    return o + e


def put_text(c, path: str, text: str) -> None:
    sftp = c.open_sftp()
    with sftp.file(path, "w") as f:
        f.write(text)
    sftp.close()


# ----- MISP REST helpers -----
def api():
    e = env()
    base = e["MISP_BASE_URL"]
    h = {"Authorization": e["MISP_ADMIN_KEY"], "Accept": "application/json",
         "Content-Type": "application/json"}
    return base, h


def mreq(method: str, path: str, **kw):
    base, h = api()
    kw.setdefault("headers", h)
    kw.setdefault("verify", False)
    kw.setdefault("timeout", 120)
    return requests.request(method, base + path, **kw)


def render_box_env() -> str:
    """Merge our overrides into the upstream template.env, keeping its defaults for image tags etc."""
    e = env()
    ov = {
        "BASE_URL": e["MISP_BASE_URL"], "NGINX_HTTP_PORT": "8080", "NGINX_HTTPS_PORT": "8443",
        "DISABLE_IPV6": "true", "TZ": "Asia/Ho_Chi_Minh",
        "ADMIN_EMAIL": e["MISP_ADMIN_EMAIL"], "ADMIN_PASSWORD": e["MISP_ADMIN_PASSWORD"],
        "ADMIN_KEY": e["MISP_ADMIN_KEY"], "AUTOGEN_ADMIN_KEY": "false",
        "GPG_PASSPHRASE": e["MISP_GPG_PASSPHRASE"],
        "MYSQL_PASSWORD": e["MISP_MYSQL_PASSWORD"], "MYSQL_ROOT_PASSWORD": e["MISP_MYSQL_ROOT_PASSWORD"],
    }
    return json.dumps(ov)  # consumed by the box-side python in step_deploy


def step_deploy() -> None:
    c = ssh()
    run(c, f"sudo mkdir -p {MISP_DIR} && sudo chown $(whoami): {MISP_DIR}")
    if "true" not in run(c, f"test -d {MISP_DIR}/.git && echo true || echo false"):
        run(c, f"git clone --depth 1 {MISP_REPO} {MISP_DIR}")
    put_text(c, f"{MISP_DIR}/.misp-ov.json", render_box_env())
    merge = (
        "import json,re,pathlib,os\n"
        "ov=json.load(open('.misp-ov.json'))\n"
        "base=pathlib.Path('template.env').read_text().splitlines()\n"
        "out=[];seen=set()\n"
        "for line in base:\n"
        "    m=re.match(r'^([A-Z_]+)=',line)\n"
        "    if m and m.group(1) in ov: out.append(f\"{m.group(1)}={ov[m.group(1)]}\");seen.add(m.group(1))\n"
        "    else: out.append(line)\n"
        "out+=[f'{k}={v}' for k,v in ov.items() if k not in seen]\n"
        "pathlib.Path('.env').write_text('\\n'.join(out)+'\\n')\n"
        "os.remove('.misp-ov.json')\n"
        "print('env merged', len(out), 'lines')\n")
    put_text(c, f"{MISP_DIR}/merge_env.py", merge)
    print(run(c, f"cd {MISP_DIR} && python3 merge_env.py && rm -f merge_env.py").strip())
    # misp-nginx needs ssl/cert.pem + ssl/key.pem when BASE_URL is https (new SSL logic); self-sign it.
    if "present" not in run(c, f"test -f {MISP_DIR}/ssl/cert.pem && echo present || true"):
        run(c, f"cd {MISP_DIR} && sudo sh -c 'cd ssl && openssl req -x509 -newkey rsa:2048 -nodes "
               "-days 1825 -subj /CN=soc-svc01 "
               "-addext subjectAltName=IP:10.20.30.20,DNS:soc-svc01,DNS:localhost,IP:127.0.0.1 "
               "-keyout key.pem -out cert.pem 2>/dev/null && chmod 644 cert.pem key.pem'")
        print("ssl: self-signed certificate created in ssl/")
    run(c, f"cd {MISP_DIR} && docker compose config >/dev/null")
    print("compose: config valid; pulling images (may take minutes)...")
    run(c, f"cd {MISP_DIR} && docker compose pull", timeout=2400)
    run(c, f"cd {MISP_DIR} && docker compose up -d", timeout=1200)
    wait_healthy(c)


def wait_healthy(c) -> None:
    print("waiting for misp-core to become healthy...")
    for i in range(60):
        s = run(c, "docker inspect -f '{{.State.Health.Status}}' misp-core 2>/dev/null || echo none",
                check=False).strip()
        if s == "healthy":
            print(f"misp-core healthy after ~{i*15}s")
            return
        time.sleep(15)
    raise SystemExit("misp-core did not become healthy in time; check 'docker compose logs misp-core'")


def wait_api() -> None:
    for _ in range(40):
        try:
            r = mreq("GET", "/servers/getVersion")
            if r.status_code == 200:
                print("MISP API:", r.json().get("version"))
                return
        except Exception:
            pass
        time.sleep(10)
    raise SystemExit("MISP API not reachable")


# ----- feeds + warninglists -----
NO_AUTH_FEEDS = ["CIRCL OSINT Feed", "The Botvrij.eu Data"]


def step_feeds() -> None:
    wait_api()
    r = mreq("POST", "/feeds/loadDefaultFeeds", data="{}")
    print("loadDefaultFeeds:", r.status_code)
    feeds = mreq("GET", "/feeds/index").json()
    by_name = {f["Feed"]["name"]: f["Feed"] for f in feeds}
    enabled = 0
    for name in NO_AUTH_FEEDS:
        f = by_name.get(name)
        if not f:
            print("  feed not found:", name)
            continue
        fid = f["id"]
        mreq("POST", f"/feeds/edit/{fid}",
             data=json.dumps({"Feed": {"enabled": True, "caching_enabled": True}}))
        enabled += 1
        print(f"  enabled feed [{fid}] {name}")
    # abuse.ch feeds need an Auth-Key header now; add them with the key from .env (best effort).
    add_abusech_feeds(by_name)
    # cache all enabled feeds (correlation without importing every event)
    jr = mreq("POST", "/feeds/cacheFeeds/all", data="{}")
    print("cacheFeeds/all:", jr.status_code, "(runs as a background job)")
    print(f"feeds enabled: {enabled} no-auth + abuse.ch (if key valid)")


ABUSECH_FEEDS = [
    ("ThreatFox IOCs", "https://threatfox.abuse.ch/export/json/recent/", "misp"),
    ("URLhaus Malware URLs", "https://urlhaus.abuse.ch/downloads/misp/", "misp"),
]


def add_abusech_feeds(by_name) -> None:
    key = env().get("ABUSECH_AUTH_KEY", "")
    if not key:
        print("  ABUSECH_AUTH_KEY not set; skipping abuse.ch feeds")
        return
    for name, url, fmt in ABUSECH_FEEDS:
        if name in by_name:
            fid = by_name[name]["id"]
            mreq("POST", f"/feeds/edit/{fid}",
                 data=json.dumps({"Feed": {"enabled": True, "caching_enabled": True,
                                           "headers": f"Auth-Key: {key}"}}))
            print(f"  enabled abuse.ch feed [{fid}] {name}")


# ----- lab IOC event -----
def step_labevent() -> None:
    wait_api()
    # avoid duplicates: remove an existing lab event with the same info
    idx = mreq("POST", "/events/index",
               data=json.dumps({"eventinfo": LAB_EVENT_INFO})).json()
    for ev in idx if isinstance(idx, list) else []:
        mreq("DELETE", f"/events/delete/{ev['id']}")
    attrs = [
        {"type": "domain", "value": LAB_DOMAIN, "category": "Network activity",
         "to_ids": True, "comment": "lab C2 domain (DNS trigger)"},
        {"type": "ip-dst", "value": LAB_IP, "category": "Network activity",
         "to_ids": True, "comment": "KALI02 attack host"},
        {"type": "sha256", "value": LAB_SHA256, "category": "Payload delivery",
         "to_ids": True, "comment": "EICAR test file"},
        {"type": "md5", "value": LAB_MD5, "category": "Payload delivery",
         "to_ids": True, "comment": "EICAR test file"},
    ]
    event = {"Event": {"info": LAB_EVENT_INFO, "distribution": "0", "threat_level_id": "2",
                       "analysis": "2", "Attribute": attrs,
                       "Tag": [{"name": "tlp:amber"}, {"name": "mssp-soc-lab:lab-ioc"}]}}
    r = mreq("POST", "/events/add", data=json.dumps(event))
    if r.status_code not in (200, 201):
        raise SystemExit(f"event add failed {r.status_code}: {r.text[:400]}")
    eid = r.json()["Event"]["id"]
    # publish so it is exportable to feeds/consumers (no email)
    mreq("POST", f"/events/publish/{eid}")
    print(f"lab IOC event created and published: id={eid}, {len(attrs)} attributes")
    print(f"  domain={LAB_DOMAIN} ip={LAB_IP} sha256={LAB_SHA256[:16]}...")


def step_status() -> None:
    c = ssh()
    print(run(c, f"cd {MISP_DIR} && docker compose ps --format '{{{{.Name}}}}\\t{{{{.State}}}}\\t{{{{.Status}}}}' 2>/dev/null",
              check=False).strip() or "(no containers)")
    try:
        v = mreq("GET", "/servers/getVersion")
        print("API version:", v.json().get("version"))
        attrs = mreq("GET", "/attributes/count")
        print("attributes (incl. feeds cached):", attrs.text.strip()[:40])
    except Exception as ex:
        print("API not reachable:", ex)


CMDS = {"deploy": step_deploy, "feeds": step_feeds, "labevent": step_labevent, "status": step_status}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in CMDS:
        print(__doc__)
        raise SystemExit(2)
    CMDS[sys.argv[1]]()
