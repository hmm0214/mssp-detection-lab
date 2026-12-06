"""Deploy build/elastic/*.json to the Kibana Detection Engine (create or update by rule_id).

Environment:
    KIBANA_URL      e.g. https://10.20.30.10:5601
    KIBANA_API_KEY  base64 API key (Stack Management -> API keys), role needs Security: All
    KIBANA_SPACE    Space that runs the rules (default: mssp-soc)
    KIBANA_CA       path to the CA certificate of the lab stack (optional)

Usage:
    python pipeline/deploy_elastic.py --dry-run
    python pipeline/deploy_elastic.py [--prune]   # --prune deletes lab rules no longer in Git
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
BUILD = ROOT / "build" / "elastic"
TAG = "mssp-soc-lab"


class Kibana:
    def __init__(self, url: str, api_key: str, space: str, ca: str | None):
        self.base = f"{url.rstrip('/')}/s/{space}" if space != "default" else url.rstrip("/")
        self.headers = {
            "Authorization": f"ApiKey {api_key}",
            "kbn-xsrf": "true",
            "elastic-api-version": "2023-10-31",
            "Content-Type": "application/json",
        }
        self.ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=self.headers)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--prune", action="store_true")
    args = ap.parse_args()

    rules = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(BUILD.glob("*.json"))]
    if not rules:
        print("No packages in build/elastic - run pipeline/build_rules.py first")
        return 1

    if args.dry_run:
        for r in rules:
            print(f"[dry-run] upsert {r['rule_id']}  {r['name']}")
        return 0

    kb = Kibana(os.environ["KIBANA_URL"], os.environ["KIBANA_API_KEY"],
                os.environ.get("KIBANA_SPACE", "mssp-soc"), os.environ.get("KIBANA_CA"))
    failed = 0
    for r in rules:
        q = urllib.parse.urlencode({"rule_id": r["rule_id"]})
        status, _ = kb.call("GET", f"/api/detection_engine/rules?{q}")
        method = "PUT" if status == 200 else "POST"
        status, resp = kb.call(method, "/api/detection_engine/rules", r)
        ok = status in (200, 201)
        failed += not ok
        print(f"[{'ok' if ok else 'FAIL'}] {method} {r['name']}" + ("" if ok else f" -> {status} {resp}"))

    if args.prune:
        wanted = {r["rule_id"] for r in rules}
        q = urllib.parse.urlencode({"filter": f'alert.attributes.tags:"{TAG}"', "per_page": 1000})
        _, found = kb.call("GET", f"/api/detection_engine/rules/_find?{q}")
        for r in found.get("data", []):
            if r["rule_id"] not in wanted:
                q = urllib.parse.urlencode({"rule_id": r["rule_id"]})
                status, _ = kb.call("DELETE", f"/api/detection_engine/rules?{q}")
                print(f"[{'deleted' if status == 200 else 'FAIL'}] {r['name']}")

    print(f"{len(rules) - failed}/{len(rules)} rules deployed to Kibana")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
