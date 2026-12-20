"""Self-tests for the pipeline helpers (run in CI before building)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_rules import caseless_esql  # noqa: E402

CASES = [
    ('from logs-*-lotus | where process.command_line like "* -Enco*"',
     'from logs-*-lotus | where to_lower(process.command_line) like "* -enco*"'),
    ('where ends_with(process.executable, "\\\\PowerShell.exe")',
     'where ends_with(to_lower(process.executable), "\\\\powershell.exe")'),
    ('where winlog.channel=="Security" and event.code=="4769"',
     'where to_lower(winlog.channel)=="security" and to_lower(event.code)=="4769"'),
    ('where group.name in ("Domain Admins", "Administrators")',
     'where to_lower(group.name) in ("domain admins", "administrators")'),
    ('where url.query like "*say \\"Hi\\"*"',
     'where to_lower(url.query) like "*say \\"hi\\"*"'),
    # rlike: the pattern itself is made caseless (to_lower + rlike is unreliable in ES 9.6)
    ('where process.command_line rlike ".*[ ][\\\\-/]Enc[ ]+[A-Za-z0-9+/]{12,}.*"',
     'where process.command_line rlike ".*[ ][\\\\-/][eE][nN][cC][ ]+[a-zA-Z0-9+/]{12,}.*"'),
    ('where a rlike "\\\\d+x"', 'where a rlike "\\\\d+[xX]"'),
    # metadata clause and index pattern must not be touched
    ('from logs-*-mekong metadata _id, _index, _version | where a=="B"',
     'from logs-*-mekong metadata _id, _index, _version | where to_lower(a)=="b"'),
]


def main() -> int:
    bad = 0
    for given, expected in CASES:
        got = caseless_esql(given)
        if got != expected:
            bad += 1
            print(f"[FAIL] caseless_esql\n  given:    {given}\n  expected: {expected}\n  got:      {got}")
    print(f"{len(CASES) - bad}/{len(CASES)} self-tests passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
