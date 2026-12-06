"""Deploy build/splunk/*.json as scheduled alerts (saved searches) through the Splunk REST API.

Environment:
    SPLUNK_URL    management endpoint, e.g. https://10.20.30.20:8089
    SPLUNK_TOKEN  authentication token (Settings -> Tokens)
    SPLUNK_APP    app that owns the searches (default: search)
    SPLUNK_CA     path to the CA certificate (optional; Splunk's default cert is self-signed)

Usage:
    python pipeline/deploy_splunk.py --dry-run
    python pipeline/deploy_splunk.py
"""
from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build" / "splunk"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    searches = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(BUILD.glob("*.json"))]
    if not searches:
        print("No packages in build/splunk - run pipeline/build_rules.py first")
        return 1
    if args.dry_run:
        for s in searches:
            print(f"[dry-run] upsert saved search: {s['name']}")
        return 0

    base = f"{os.environ['SPLUNK_URL'].rstrip('/')}/servicesNS/nobody/{os.environ.get('SPLUNK_APP', 'search')}/saved/searches"
    headers = {"Authorization": f"Bearer {os.environ['SPLUNK_TOKEN']}"}
    ca = os.environ.get("SPLUNK_CA")
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()

    def call(method: str, url: str, params: dict | None = None) -> int:
        data = urllib.parse.urlencode({**(params or {}), "output_mode": "json"}).encode() if params is not None else None
        if method == "GET":
            url += "?output_mode=json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    failed = 0
    for s in searches:
        item = f"{base}/{urllib.parse.quote(s['name'], safe='')}"
        params = {k: str(v) for k, v in s.items() if k != "name"}
        if call("GET", item) == 200:
            status, action = call("POST", item, params), "update"
        else:
            status, action = call("POST", base, {"name": s["name"], **params}), "create"
        ok = status in (200, 201)
        failed += not ok
        print(f"[{'ok' if ok else 'FAIL'}] {action} {s['name']}" + ("" if ok else f" -> HTTP {status}"))

    print(f"{len(searches) - failed}/{len(searches)} saved searches deployed to Splunk")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
