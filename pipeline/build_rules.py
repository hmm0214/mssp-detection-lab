"""Build deployable rule packages from the Sigma rules.

For every rule in detections/sigma/** writes:
    build/elastic/<name>.json    Kibana Detection Engine payload (type: esql)
    build/splunk/<name>.json     Splunk saved-search parameters (scheduled alert)

Tenant scoping (MSSP): Windows rules belong to Lotus Retail, Linux/web rules to Mekong Logistics.
    Elastic: ES|QL source becomes logs-*-<tenant> (data stream namespace = tenant code)
    Splunk:  pipeline/pipelines/splunk_lab.yml adds index=lotus_* / mekong_*
Override per tenant in tenants/<tenant>/rules.yml (disable a rule, change severity).

Case sensitivity: Sigma string matching is case-insensitive, ES|QL is not. caseless_esql()
wraps every string comparison in to_lower() and lowercases the literal, so
"-EncodedCommand" is caught by a rule written with "-enco".
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import yaml
from sigma.collection import SigmaCollection
from sigma.data import mitre_attack
from sigma.plugins import InstalledSigmaPlugins
from sigma.processing.pipeline import ProcessingPipeline

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "detections" / "sigma"
BUILD = ROOT / "build"
PIPES = ROOT / "pipeline" / "pipelines"

PLUGINS = InstalledSigmaPlugins.autodiscover()
SEVERITY = {"informational": ("low", 21), "low": ("low", 21), "medium": ("medium", 47),
            "high": ("high", 73), "critical": ("critical", 99)}
SPLUNK_SEVERITY = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
TECHNIQUE = re.compile(r"^t\d{4}(\.\d{3})?$")

# An ES|QL field name, not preceded by another name character
_FIELD = r"(?<![\w.@-])[A-Za-z_@][\w.@-]*"
# A double-quoted ES|QL string literal with backslash escapes
_STR = r'"(?:[^"\\]|\\.)*"'


def _caseless_regex(literal: str) -> str:
    """Rewrite an ES|QL rlike pattern literal so that it matches both cases by itself.

    `to_lower(field) rlike "..."` is unreliable in Elasticsearch 9.6: a pattern containing an
    uppercase letter is folded to false, and an all-lowercase one is pushed down to Lucene as a
    case-insensitive regexp whose flag covers literal letters but not ranges ([a-z] never
    matches "B"). So the field is left as is and the pattern spells out both cases: letters
    become [xX] and every [...] class lists both cases. Escapes are copied verbatim; inside the
    ES|QL literal a regex escape such as \\d is written as two backslashes plus the character.
    """
    p, out, i, n = literal, [], 0, len(literal)

    def escape_len(k: int) -> int:
        return 3 if p[k + 1] == "\\" and k + 2 < n else 2

    def both(c: str) -> list[str]:
        return [c.lower(), c.upper()] if c.lower() != c.upper() else [c]

    while i < n:
        ch = p[i]
        if ch == "\\" and i + 1 < n:
            k = escape_len(i)
            out.append(p[i:i + k]); i += k
        elif ch == "[":
            j, body = i + 1, []
            while j < n and p[j] != "]":
                if p[j] == "\\" and j + 1 < n:
                    k = escape_len(j)
                    body.append(p[j:j + k]); j += k
                elif j + 2 < n and p[j + 1] == "-" and p[j].isalpha() and p[j + 2].isalpha():
                    lo, hi = p[j].lower(), p[j + 2].lower()
                    body += [f"{lo}-{hi}", f"{lo.upper()}-{hi.upper()}"]; j += 3
                else:
                    body += both(p[j]); j += 1
            out.append("[" + "".join(dict.fromkeys(body)) + "]"); i = j + 1
        else:
            alts = both(ch)
            out.append(f"[{''.join(alts)}]" if len(alts) == 2 else ch); i += 1
    return "".join(out)


def caseless_esql(query: str) -> str:
    """Make string comparisons in a pySigma ES|QL query case-insensitive (Sigma semantics)."""
    query = re.sub(rf"(ends_with|starts_with)\(({_FIELD}), ({_STR})\)",
                   lambda m: f"{m[1]}(to_lower({m[2]}), {m[3].lower()})", query)
    query = re.sub(rf"({_FIELD}) rlike ({_STR})",
                   lambda m: f"{m[1]} rlike {_caseless_regex(m[2])}", query)
    query = re.sub(rf"({_FIELD}) like ({_STR})",
                   lambda m: f"to_lower({m[1]}) like {m[2].lower()}", query)
    query = re.sub(rf"({_FIELD})==({_STR})",
                   lambda m: f"to_lower({m[1]})=={m[2].lower()}", query)
    query = re.sub(rf"({_FIELD}) in \(((?:{_STR}(?:, )?)+)\)",
                   lambda m: f"to_lower({m[1]}) in ({m[2].lower()})", query)
    return query


def custom(name: str) -> ProcessingPipeline:
    return ProcessingPipeline.from_yaml((PIPES / name).read_text(encoding="utf-8"))


def tenant_of(product: str | None) -> str:
    return "lotus" if product == "windows" else "mekong"


def load_overrides() -> dict[str, dict]:
    """tenants/<t>/rules.yml -> {tenant: {rule_id: {enabled, severity}}}"""
    out: dict[str, dict] = {}
    for f in (ROOT / "tenants").glob("*/rules.yml"):
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        out[data.get("tenant", f.parent.name)] = {str(k): v for k, v in (data.get("overrides") or {}).items()}
    return out


def threat_block(tags: list[str]) -> list[dict]:
    """Kibana `threat` array from Sigma ATT&CK tags (ATT&CK data from pySigma)."""
    tactic_ids = {name: tid for tid, name in mitre_attack.mitre_attack_tactics.items()}
    techniques = [t.upper() for t in tags if TECHNIQUE.match(t)]
    tactics = [t for t in tags if t in tactic_ids]
    if not tactics:  # derive tactics from the techniques
        for tech in techniques:
            for tac in mitre_attack.mitre_attack_techniques_tactics_mapping.get(tech, []):
                if tac not in tactics:
                    tactics.append(tac)
    block = []
    for tac in tactics:
        techs = []
        for tech in techniques:
            if tac not in mitre_attack.mitre_attack_techniques_tactics_mapping.get(tech, [tac]):
                continue
            parent, _, sub = tech.partition(".")
            entry = {"id": parent, "name": mitre_attack.mitre_attack_techniques.get(parent, parent),
                     "reference": f"https://attack.mitre.org/techniques/{parent}/"}
            if sub:
                entry["subtechnique"] = [{"id": tech, "name": mitre_attack.mitre_attack_techniques.get(tech, tech),
                                          "reference": f"https://attack.mitre.org/techniques/{parent}/{sub}/"}]
            techs.append(entry)
        tid = tactic_ids[tac]
        block.append({"framework": "MITRE ATT&CK",
                      "tactic": {"id": tid, "name": tac.replace("-", " ").title(),
                                 "reference": f"https://attack.mitre.org/tactics/{tid}/"},
                      "technique": techs})
    return block


def build() -> int:
    shutil.rmtree(BUILD, ignore_errors=True)
    (BUILD / "elastic").mkdir(parents=True)
    (BUILD / "splunk").mkdir(parents=True)
    overrides = load_overrides()
    count = 0

    for f in sorted(RULES.rglob("*.yml")):
        raw = yaml.safe_load(f.read_text(encoding="utf-8"))
        product = (raw.get("logsource") or {}).get("product")
        tenant = tenant_of(product)
        ov = overrides.get(tenant, {}).get(str(raw["id"]), {})
        if ov.get("enabled") is False:
            print(f"[skip] {f.stem}: disabled for tenant {tenant}")
            continue
        level = ov.get("severity", raw.get("level", "medium"))
        tags = [str(t).removeprefix("attack.") for t in raw.get("tags", []) if str(t).startswith("attack.")]

        if product == "windows":
            es_pipe = custom("elastic_lab_windows.yml") + PLUGINS.pipelines["ecs_windows"]()
            spl_pipe = PLUGINS.pipelines["splunk_windows"]() + custom("splunk_lab.yml")
        else:
            es_pipe = custom("elastic_lab.yml")
            spl_pipe = custom("splunk_lab.yml")

        text = f.read_text(encoding="utf-8")
        esql = PLUGINS.backends["esql"](es_pipe).convert(SigmaCollection.from_yaml(text))
        spl = PLUGINS.backends["splunk"](spl_pipe).convert(SigmaCollection.from_yaml(text))
        query = caseless_esql(re.sub(r"^from \*", f"from logs-*-{tenant}", esql[0]))

        sev, risk = SEVERITY[level]
        kibana = {
            "rule_id": str(raw["id"]),
            "name": f"[{tenant}] {raw['title']}",
            "description": raw["description"].strip(),
            "type": "esql",
            "language": "esql",
            "query": query,
            "severity": sev,
            "risk_score": risk,
            "interval": "5m",
            "from": "now-6m",
            "enabled": True,
            "tags": ["mssp-soc-lab", f"tenant:{tenant}", "source:sigma"] + [f"attack.{t}" for t in tags],
            "threat": threat_block(tags),
            "false_positives": [str(x) for x in raw.get("falsepositives", [])],
            "references": raw.get("references", []),
            "author": [raw.get("author", "mssp-soc-lab")],
            "license": "DRL-1.1",
        }
        splunk = {
            "name": f"MSSP - {tenant} - {raw['title']}",
            "search": spl[0],
            "description": f"{raw['description'].strip()} (Sigma id {raw['id']})",
            "is_scheduled": 1,
            "cron_schedule": "*/5 * * * *",
            "dispatch.earliest_time": "-6m",
            "dispatch.latest_time": "now",
            "alert_type": "number of events",
            "alert_comparator": "greater than",
            "alert_threshold": "0",
            "alert.track": 1,
            "alert.severity": SPLUNK_SEVERITY[level],
            "alert.suppress": 0,
        }
        (BUILD / "elastic" / f"{f.stem}.json").write_text(json.dumps(kibana, indent=2), encoding="utf-8")
        (BUILD / "splunk" / f"{f.stem}.json").write_text(json.dumps(splunk, indent=2), encoding="utf-8")
        count += 1

    native = build_native_spl()
    print(f"{count} rule package(s) -> {BUILD.relative_to(ROOT)}/elastic, {BUILD.relative_to(ROOT)}/splunk"
          f" (+{native} native SPL)")
    return 0


NATIVE_SPL = ROOT / "detections" / "spl"
_HEADER = re.compile(r'^`comment\("(?P<title>[^.(]+?)(?: \((?P<tech>T\d{4}(?:\.\d{3})?)\))?\. (?P<rest>.*)"\)`\s*$')


def build_native_spl() -> int:
    """detections/spl/*.spl -> build/splunk/native_<name>.json

    Rules Sigma cannot express (aggregations such as distinct users per source). The first line is
    `comment("<Title> (Txxxx). <description>")`; the tenant comes from the index the search reads.
    """
    n = 0
    for f in sorted(NATIVE_SPL.glob("*.spl")):
        lines = f.read_text(encoding="utf-8").strip().splitlines()
        m = _HEADER.match(lines[0])
        if not m:
            raise SystemExit(f"{f.name}: first line must be `comment(\"Title (Txxxx). description\")`")
        search = "\n".join(lines[1:]).strip()
        tenant = re.search(r"index=(lotus|mekong)_", search)
        if not tenant:
            raise SystemExit(f"{f.name}: search must read a tenant index (lotus_* or mekong_*)")
        title = m["title"].strip()
        package = {
            "name": f"MSSP - {tenant[1]} - {title}",
            "search": search,
            "description": f"{m['rest'].strip()} Technique {m['tech'] or 'n/a'}. (native SPL: detections/spl/{f.name})",
            "is_scheduled": 1,
            "cron_schedule": "*/5 * * * *",
            "dispatch.earliest_time": "-10m",
            "dispatch.latest_time": "now",
            "alert_type": "number of events",
            "alert_comparator": "greater than",
            "alert_threshold": "0",
            "alert.track": 1,
            "alert.severity": 4,
            "alert.suppress": 0,
        }
        (BUILD / "splunk" / f"native_{f.stem}.json").write_text(json.dumps(package, indent=2), encoding="utf-8")
        n += 1
    return n


if __name__ == "__main__":
    raise SystemExit(build())
