#!/usr/bin/env python3
"""Pull IOCs from MISP into a Splunk CSV lookup (misp_iocs) used by indicator-match SPL alerts.

Flow: MISP REST (/attributes/restSearch, to_ids only, within the aging window) -> one row per
indicator -> /opt/splunk/etc/apps/mssp_intel/lookups/misp_iocs.csv on SOC-SVC01, with a lookup
definition so `| lookup misp_iocs indicator AS <field> OUTPUT ...` resolves. Run on a schedule
(cron on the box, or the CI runner) to keep intel fresh; stale indicators drop out of the window.

usage: python pipeline/misp_to_splunk.py [--aging-days 90]

Reads MISP_BASE_URL / MISP_ADMIN_KEY and LAB_LINUX_* from .env.
"""
import argparse
import csv
import io
import pathlib
import sys
import urllib3

import paramiko
import requests

urllib3.disable_warnings()
ROOT = pathlib.Path(__file__).resolve().parent.parent
BOX = "10.20.30.20"
APP = "/opt/splunk/etc/apps/mssp_intel"
# MISP attribute types we turn into lookup rows, mapped to a simple ioc_type for SPL.
TYPE_MAP = {
    "ip-dst": "ip", "ip-src": "ip", "domain": "domain", "hostname": "domain",
    "md5": "md5", "sha1": "sha1", "sha256": "sha256",
}


def env() -> dict:
    e = {}
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            e[k.strip()] = v.strip()
    return e


def fetch_iocs(aging_days: int) -> list[dict]:
    e = env()
    body = {
        "returnFormat": "json", "to_ids": 1, "deleted": 0, "published": 1,
        "type": {"OR": list(TYPE_MAP)}, "last": f"{aging_days}d",
        "includeEventTags": 1,
        # Warninglist enforcement is left OFF here on purpose: the lab IOCs use a private IP
        # (KALI02 10.20.40.80) that the RFC 1918 warninglist would drop. In production, turn this on
        # (enforceWarninglist: 1) to filter benign infra (Google/Cloudflare DNS, CDNs...).
        "enforceWarninglist": 0,
    }
    r = requests.post(e["MISP_BASE_URL"] + "/attributes/restSearch",
                      headers={"Authorization": e["MISP_ADMIN_KEY"], "Accept": "application/json",
                               "Content-Type": "application/json"},
                      json=body, verify=False, timeout=180)
    r.raise_for_status()
    attrs = r.json().get("response", {}).get("Attribute", [])
    rows, seen = [], set()
    for a in attrs:
        t = TYPE_MAP.get(a.get("type"))
        val = (a.get("value") or "").strip().lower()
        if not t or not val or (t, val) in seen:
            continue
        seen.add((t, val))
        tags = ",".join(sorted(tg.get("name", "") for tg in a.get("Tag", []) if tg.get("name")))
        rows.append({
            "indicator": val, "ioc_type": t,
            "misp_event": a.get("event_id", ""),
            "category": a.get("category", ""),
            "comment": (a.get("comment") or "").replace("\n", " ")[:120],
            "tags": tags, "first_seen": a.get("timestamp", ""),
        })
    return rows


def to_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    cols = ["indicator", "ioc_type", "misp_event", "category", "comment", "tags", "first_seen"]
    w = csv.DictWriter(buf, fieldnames=cols)
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue()


def ssh():
    e = env()
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(BOX, username=e.get("LAB_LINUX_USER", "labadmin"),
              password=e["LAB_LINUX_PASSWORD"], timeout=20)
    return c


def run(c, cmd, check=True):
    _, out, err = c.exec_command(cmd, timeout=300)
    rc = out.channel.recv_exit_status()
    o, er = out.read().decode(), err.read().decode()
    if check and rc:
        raise SystemExit(f"remote failed ({rc}): {cmd}\n{er[-500:]}")
    return o + er


def deploy(csv_text: str) -> None:
    c = ssh()
    transforms = (
        "[misp_iocs]\n"
        "filename = misp_iocs.csv\n"
        "case_sensitive_match = false\n"
        "max_matches = 1\n")
    meta = "[]\nexport = system\naccess = read : [ * ]\n"
    appconf = "[install]\nstate = enabled\n\n[ui]\nis_visible = false\nlabel = mssp_intel\n\n[package]\nid = mssp_intel\n"
    # write via a temp path, then sudo-install owned by splunk
    sftp = c.open_sftp()
    for rel, text in [("lookups/misp_iocs.csv", csv_text),
                      ("local/transforms.conf", transforms),
                      ("metadata/local.meta", meta),
                      ("default/app.conf", appconf)]:
        tmp = f"/tmp/mssp_intel_{rel.replace('/', '_')}"
        with sftp.file(tmp, "w") as f:
            f.write(text)
        run(c, f"sudo install -D -o splunk -g splunk -m 644 {tmp} {APP}/{rel} && rm -f {tmp}")
    sftp.close()
    # reload lookups + transforms without a full restart
    run(c, "sudo -u splunk /opt/splunk/bin/splunk _internal call /services/admin/transforms-lookup/_reload "
           "-auth-via-token 2>/dev/null || true", check=False)
    run(c, "sudo systemctl kill -s HUP Splunkd 2>/dev/null || true", check=False)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--aging-days", type=int, default=90)
    a = ap.parse_args()
    rows = fetch_iocs(a.aging_days)
    by_type = {}
    for r in rows:
        by_type[r["ioc_type"]] = by_type.get(r["ioc_type"], 0) + 1
    print(f"MISP IOCs within {a.aging_days}d: {len(rows)} ({by_type})")
    deploy(to_csv(rows))
    print(f"deployed lookup misp_iocs.csv -> {APP}/lookups (Splunk)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
