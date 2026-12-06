"""House-style checks on top of `sigma check`, so every rule is triage-ready.

Each rule must have: id, title, description, status, level, author, date,
at least one ATT&CK technique tag (attack.tNNNN), and a falsepositives list.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "detections" / "sigma"
REQUIRED = ["id", "title", "description", "status", "level", "author", "date", "falsepositives"]
TECHNIQUE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")


def main() -> int:
    problems = []
    ids: dict[str, Path] = {}
    files = sorted(RULES.rglob("*.yml"))
    for f in files:
        rule = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        rel = f.relative_to(ROOT)
        for key in REQUIRED:
            if not rule.get(key):
                problems.append(f"{rel}: missing '{key}'")
        if not any(TECHNIQUE.match(str(t)) for t in rule.get("tags", [])):
            problems.append(f"{rel}: no ATT&CK technique tag (attack.tNNNN)")
        rid = str(rule.get("id", ""))
        if rid in ids:
            problems.append(f"{rel}: duplicate id {rid} (also in {ids[rid]})")
        ids[rid] = rel
        if f.stem != f.stem.lower() or " " in f.stem:
            problems.append(f"{rel}: file name must be lowercase_with_underscores")

    for p in problems:
        print(f"[FAIL] {p}")
    print(f"{len(files)} rule(s) checked, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
