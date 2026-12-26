#!/usr/bin/env python3
"""Pull IOCs from MISP into an Elasticsearch threat-intel data stream and upsert the
Indicator Match rules that use it.

Flow: MISP REST (/attributes/restSearch, to_ids only, within the aging window) -> one ECS
`threat.indicator.*` document per indicator -> data stream `logs-ti_misp-mssp` on SOC-ELK01
(index template `logs-ti_misp` created on first run). Then the threat_match rules in
detections/elastic/*.json are upserted into the Kibana Security space so they match live
endpoint/Sysmon events against the feed. This is the Elastic twin of misp_to_splunk.py; the
lab is air-gapped from the Elastic Package Registry, so we fill `logs-ti_misp-*` ourselves
instead of using the Fleet ti_misp integration.

usage: python pipeline/misp_to_elastic.py [--aging-days 90] [--no-rules]

Reads MISP_BASE_URL / MISP_ADMIN_KEY, ELASTIC_PASSWORD, KIBANA_URL (ES url derived as :9200,
override with ELASTIC_URL) and KIBANA_SPACE (default mssp-soc) from .env.
"""
import argparse
import json
import pathlib
import urllib.parse

import requests
import urllib3

urllib3.disable_warnings()
ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_STREAM = "logs-ti_misp-mssp"
TEMPLATE = "logs-ti_misp"
RULES_DIR = ROOT / "detections" / "elastic"

# MISP attribute type -> (STIX-ish indicator type for ECS, field that carries the value).
TYPE_MAP = {
    "ip-dst": ("ipv4-addr", "ip"), "ip-src": ("ipv4-addr", "ip"),
    "domain": ("domain-name", "domain"), "hostname": ("domain-name", "domain"),
    "md5": ("file", "md5"), "sha1": ("file", "sha1"), "sha256": ("file", "sha256"),
}


def env() -> dict:
    e = {}
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            e[k.strip()] = v.strip()
    return e


def es_base(e: dict) -> str:
    return e.get("ELASTIC_URL") or e["KIBANA_URL"].replace(":5601", ":9200").rstrip("/")


def es(e: dict):
    s = requests.Session()
    s.auth = ("elastic", e["ELASTIC_PASSWORD"])
    s.verify = e.get("ELASTIC_CA", False)
    s.headers.update({"Content-Type": "application/json"})
    return s


def fetch_iocs(e: dict, aging_days: int) -> list[dict]:
    body = {
        "returnFormat": "json", "to_ids": 1, "deleted": 0, "published": 1,
        "type": {"OR": list(TYPE_MAP)}, "last": f"{aging_days}d", "includeEventTags": 1,
        # Warninglist enforcement OFF on purpose: the lab IOCs use a private IP (KALI02
        # 10.20.40.80) that the RFC 1918 warninglist would drop. Turn on in production.
        "enforceWarninglist": 0,
    }
    r = requests.post(e["MISP_BASE_URL"].rstrip("/") + "/attributes/restSearch",
                      headers={"Authorization": e["MISP_ADMIN_KEY"], "Accept": "application/json",
                               "Content-Type": "application/json"},
                      json=body, verify=False, timeout=180)
    r.raise_for_status()
    attrs = r.json().get("response", {}).get("Attribute", [])
    docs, seen = [], set()
    for a in attrs:
        mapped = TYPE_MAP.get(a.get("type"))
        val = (a.get("value") or "").strip()
        if not mapped or not val:
            continue
        stix, carrier = mapped
        key = (stix, val.lower())
        if key in seen:
            continue
        seen.add(key)
        tags = sorted(tg.get("name", "") for tg in a.get("Tag", []) if tg.get("name"))
        tlp = next((t.split("tlp:", 1)[1] for t in tags if t.startswith("tlp:")), "")
        ind = {"type": stix, "name": val, "provider": "MISP",
               "marking": {"tlp": tlp} if tlp else {},
               "reference": f'{e["MISP_BASE_URL"].rstrip("/")}/events/view/{a.get("event_id","")}'}
        if carrier == "ip":
            ind["ip"] = val
        elif carrier == "domain":
            ind["url"] = {"domain": val.lower()}
            ind["name"] = val.lower()
        else:  # md5 / sha1 / sha256
            ind["file"] = {"hash": {carrier: val.lower()}}
        docs.append({
            "@timestamp": "now",  # replaced below with ingest pipeline-free ISO time
            "event": {"kind": "enrichment", "category": ["threat"], "type": ["indicator"],
                      "dataset": "ti_misp.threat"},
            "threat": {"feed": {"name": "MISP"}, "indicator": ind},
            "misp": {"event_id": str(a.get("event_id", "")), "category": a.get("category", ""),
                     "comment": (a.get("comment") or "").replace("\n", " ")[:200],
                     "tags": tags},
        })
    return docs


MAPPING = {
    "properties": {
        "@timestamp": {"type": "date"},
        "event": {"properties": {"kind": {"type": "keyword"}, "category": {"type": "keyword"},
                                 "type": {"type": "keyword"}, "dataset": {"type": "keyword"}}},
        "threat": {"properties": {
            "feed": {"properties": {"name": {"type": "keyword"}}},
            "indicator": {"properties": {
                "type": {"type": "keyword"}, "name": {"type": "keyword"}, "ip": {"type": "ip"},
                "provider": {"type": "keyword"}, "reference": {"type": "keyword"},
                "marking": {"properties": {"tlp": {"type": "keyword"}}},
                "url": {"properties": {"domain": {"type": "keyword"}}},
                "file": {"properties": {"hash": {"properties": {
                    "md5": {"type": "keyword"}, "sha1": {"type": "keyword"},
                    "sha256": {"type": "keyword"}}}}},
            }},
        }},
        "misp": {"properties": {"event_id": {"type": "keyword"}, "category": {"type": "keyword"},
                                "comment": {"type": "keyword"}, "tags": {"type": "keyword"}}},
    }
}


def ensure_template(s, base: str) -> None:
    body = {
        "index_patterns": [f"{TEMPLATE}-*"],
        "priority": 500,
        "data_stream": {},
        "template": {"settings": {"number_of_replicas": 0}, "mappings": MAPPING},
        "_meta": {"managed_by": "misp_to_elastic.py", "description": "MSSP MISP threat intel"},
    }
    r = s.put(f"{base}/_index_template/{TEMPLATE}", data=json.dumps(body), timeout=30)
    r.raise_for_status()


def reindex(s, base: str, docs: list[dict]) -> int:
    import datetime
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    # Fresh snapshot each run: delete and recreate the data stream, like the Splunk lookup rewrite.
    s.delete(f"{base}/_data_stream/{DATA_STREAM}", timeout=30)
    s.put(f"{base}/_data_stream/{DATA_STREAM}", timeout=30)
    lines = []
    for d in docs:
        d["@timestamp"] = now
        lines.append(json.dumps({"create": {"_index": DATA_STREAM}}))
        lines.append(json.dumps(d))
    payload = "\n".join(lines) + "\n"
    r = s.post(f"{base}/_bulk?refresh=true", data=payload,
               headers={"Content-Type": "application/x-ndjson"}, timeout=60)
    r.raise_for_status()
    body = r.json()
    if body.get("errors"):
        first = next((i for i in body["items"] if list(i.values())[0].get("error")), None)
        raise SystemExit(f"bulk index errors, e.g. {first}")
    return len(docs)


def deploy_rules(e: dict) -> None:
    space = e.get("KIBANA_SPACE", "mssp-soc")
    base = e["KIBANA_URL"].rstrip("/")
    base = base if space == "default" else f"{base}/s/{space}"
    s = requests.Session()
    s.auth = ("elastic", e["ELASTIC_PASSWORD"])
    s.verify = e.get("KIBANA_CA", False)
    s.headers.update({"kbn-xsrf": "true", "elastic-api-version": "2023-10-31",
                      "Content-Type": "application/json"})
    for p in sorted(RULES_DIR.glob("*.json")):
        rule = json.loads(p.read_text(encoding="utf-8"))
        q = urllib.parse.urlencode({"rule_id": rule["rule_id"]})
        exists = s.get(f"{base}/api/detection_engine/rules?{q}", timeout=30).status_code == 200
        method = s.put if exists else s.post
        r = method(f"{base}/api/detection_engine/rules", data=json.dumps(rule), timeout=30)
        ok = r.status_code in (200, 201)
        print(f"[{'ok' if ok else 'FAIL'}] {'PUT' if exists else 'POST'} {rule['name']}"
              + ("" if ok else f" -> {r.status_code} {r.text[:200]}"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--aging-days", type=int, default=90)
    ap.add_argument("--no-rules", action="store_true", help="only refresh IOCs, skip rule upsert")
    a = ap.parse_args()
    e = env()
    docs = fetch_iocs(e, a.aging_days)
    by_type: dict[str, int] = {}
    for d in docs:
        t = d["threat"]["indicator"]["type"]
        by_type[t] = by_type.get(t, 0) + 1
    print(f"MISP IOCs within {a.aging_days}d: {len(docs)} ({by_type})")
    base = es_base(e)
    s = es(e)
    ensure_template(s, base)
    n = reindex(s, base, docs)
    print(f"indexed {n} indicators -> data stream {DATA_STREAM} (Elasticsearch)")
    if not a.no_rules:
        deploy_rules(e)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
