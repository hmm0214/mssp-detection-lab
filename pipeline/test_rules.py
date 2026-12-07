"""Unit-test Sigma rules against sample events, offline (no SIEM needed).

For every rule detections/sigma/**/<name>.yml, looks for
    tests/samples/<name>/match.json     events the rule MUST fire on
    tests/samples/<name>/nomatch.json   events the rule must NOT fire on
Each file is a JSON array of flat events using Sigma field names (Image, CommandLine...).

The rule is converted with the pySigma SQLite backend, the events are loaded into an
in-memory SQLite table, and the query is executed - the same idea as Zircolite.

Exit code 1 if any test fails, or (with --strict) if a rule has no samples.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "detections" / "sigma"
SAMPLES = ROOT / "tests" / "samples"


def run_query(query: str, events: list[dict]) -> int:
    """Load events into table `logs` and return how many rows the query selects."""
    if not events:
        return 0
    columns = sorted({k for e in events for k in e})
    db = sqlite3.connect(":memory:")
    # SQLite has no built-in REGEXP; Sigma `|re` rules convert to `field REGEXP 'pattern'`.
    # search() = match anywhere, like Splunk `regex`; Lucene's full-string match is covered by the .* in the rule.
    db.create_function("REGEXP", 2, lambda pattern, value: value is not None and re.search(pattern, value) is not None)
    db.execute(f"CREATE TABLE logs ({', '.join(f'[{c}] TEXT' for c in columns)})")
    db.executemany(
        f"INSERT INTO logs VALUES ({', '.join('?' for _ in columns)})",
        [[None if e.get(c) is None else str(e.get(c)) for c in columns] for e in events],
    )
    try:
        return len(db.execute(query).fetchall())
    except sqlite3.OperationalError as exc:
        # A field the rule needs is absent from every sample event
        if "no such column" in str(exc):
            return 0
        raise
    finally:
        db.close()


def load(path: Path) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true", help="fail when a rule has no samples")
    args = ap.parse_args()

    backend = sqliteBackend()
    failures, missing, passed = [], [], 0

    for rule_file in sorted(RULES.rglob("*.yml")):
        name = rule_file.stem
        sample_dir = SAMPLES / name
        if not sample_dir.is_dir():
            missing.append(name)
            continue

        queries = backend.convert(SigmaCollection.from_yaml(rule_file.read_text(encoding="utf-8")))
        match, nomatch = load(sample_dir / "match.json"), load(sample_dir / "nomatch.json")
        hits_match = sum(run_query(q, match) for q in queries)
        hits_nomatch = sum(run_query(q, nomatch) for q in queries)

        ok = hits_match == len(match) and hits_nomatch == 0 and match
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {name}: matched {hits_match}/{len(match)} positives, "
              f"{hits_nomatch}/{len(nomatch)} false positives")
        if ok:
            passed += 1
        else:
            failures.append(name)

    for name in missing:
        print(f"[WARN] {name}: no samples in tests/samples/{name}/")

    print(f"\n{passed} passed, {len(failures)} failed, {len(missing)} without samples")
    if failures or (args.strict and missing):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
