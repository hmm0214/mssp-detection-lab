"""Generate an ATT&CK Navigator layer from the technique tags of all Sigma rules.

Output: attack-navigator/coverage.json  (open it at https://mitre-attack.github.io/attack-navigator/)
Score = number of rules covering the technique.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "detections" / "sigma"
OUT = ROOT / "attack-navigator" / "coverage.json"
TECHNIQUE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")


def main() -> None:
    coverage: dict[str, list[str]] = defaultdict(list)
    for f in sorted(RULES.rglob("*.yml")):
        rule = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        for tag in rule.get("tags", []):
            m = TECHNIQUE.match(str(tag))
            if m:
                coverage[m.group(1).upper()].append(rule.get("title", f.stem))

    layer = {
        "name": "mssp-soc-lab detection coverage",
        "domain": "enterprise-attack",
        "description": "Auto-generated from detections/sigma by pipeline/attack_layer.py",
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "gradient": {"colors": ["#d6e9ff", "#1f6feb"], "minValue": 0, "maxValue": 3},
        "techniques": [
            {"techniqueID": tid, "score": len(titles), "comment": "; ".join(titles)}
            for tid, titles in sorted(coverage.items())
        ],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(layer, indent=2), encoding="utf-8")
    print(f"{len(coverage)} technique(s) covered -> {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
