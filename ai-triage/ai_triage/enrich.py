"""Enrichment: MISP (lab threat intel), AbuseIPDB and VirusTotal. Each source is optional.

Results are facts the LLM may cite; they are passed in a separate "enrichment" block so
the guard can tell alert evidence from enrichment evidence.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from .config import Settings
from .http import HttpError, request

PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not any(ip in n for n in PRIVATE_NETS)


def observables(alert: dict) -> dict[str, list[str]]:
    ips = {alert.get(k) for k in ("source.ip", "destination.ip")} - {None}
    hashes = {alert.get(k) for k in ("process.hash.sha256", "file.hash.sha256")} - {None}
    domains = {alert.get("dns.question.name")} - {None}
    return {"ip": sorted(map(str, ips)), "sha256": sorted(map(str, hashes)), "domain": sorted(map(str, domains))}


def misp_lookup(s: Settings, value: str) -> list[dict]:
    body = {"returnFormat": "json", "value": value, "limit": 5, "enforceWarninglist": True}
    res = request("POST", f"{s.misp_url.rstrip('/')}/attributes/restSearch", body,
                  {"Authorization": s.misp_key, "Accept": "application/json"}, s.misp_ca, timeout=20)
    hits = res.get("response", {}).get("Attribute", [])
    return [{"event": h.get("Event", {}).get("info"), "type": h.get("type"),
             "tags": [t.get("name") for t in h.get("Tag", [])]} for h in hits]


def abuseipdb(s: Settings, ip: str) -> dict:
    res = request("GET", f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
                  headers={"Key": s.abuseipdb_key, "Accept": "application/json"}, timeout=20)
    d = res.get("data", {})
    return {"abuse_confidence": d.get("abuseConfidenceScore"), "reports": d.get("totalReports"),
            "country": d.get("countryCode")}


def virustotal_hash(s: Settings, sha256: str) -> dict:
    try:
        res = request("GET", f"https://www.virustotal.com/api/v3/files/{sha256}",
                      headers={"x-apikey": s.virustotal_key}, timeout=20)
    except HttpError as e:
        if e.status == 404:
            return {"known": False}
        raise
    stats = res.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {"known": True, "malicious": stats.get("malicious"), "undetected": stats.get("undetected")}


def enrich(s: Settings, alert: dict) -> dict[str, Any]:
    obs = observables(alert)
    out: dict[str, Any] = {}
    for kind, values in obs.items():
        for v in values:
            entry: dict[str, Any] = {}
            try:
                if s.misp_url and s.misp_key:
                    entry["misp"] = misp_lookup(s, v)
                if kind == "ip" and s.abuseipdb_key and _is_public_ip(v):
                    entry["abuseipdb"] = abuseipdb(s, v)
                if kind == "sha256" and s.virustotal_key:
                    entry["virustotal"] = virustotal_hash(s, v)
            except (HttpError, OSError) as e:  # enrichment must never block triage
                entry["error"] = str(e)[:120]
            if entry:
                out[f"{kind}:{v}"] = entry
    return out
