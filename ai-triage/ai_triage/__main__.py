"""CLI.

    python -m ai_triage run [--loop 60] [--limit 20] [--save-jsonl data/results.jsonl]
        Triage open alerts from Elasticsearch, store results, tag alerts ai:*.
    python -m ai_triage file <alert.json> [--no-enrich]
        Triage one alert from a JSON file (Kibana alert _source or a flat dict); prints the result.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .alerts import AlertStore, compact
from .config import Settings
from .enrich import enrich
from .guard import check
from .llm import LLM, Ollama, ask


def triage_one(llm: LLM, s: Settings, alert_source: dict, do_enrich: bool = True) -> dict:
    alert = compact(alert_source)  # works for nested and dotted-key documents
    enrichment = enrich(s, alert) if do_enrich else {}
    raw, secs = ask(llm, alert, enrichment)
    result = check(raw, alert, enrichment)
    result.update({
        "llm_seconds": secs,
        "model": getattr(llm, "model", "unknown"),
        "tenant": alert.get("data_stream.namespace"),
        "rule": alert.get("kibana.alert.rule.name"),
        "triaged_at": datetime.now(timezone.utc).isoformat(),
        "enrichment": enrichment,
    })
    return result


def cmd_run(a: argparse.Namespace, s: Settings) -> int:
    llm, store = Ollama(s), AlertStore(s)
    out = Path(a.save_jsonl) if a.save_jsonl else None
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
    while True:
        n = 0
        for index, alert_id, src in store.open_untriaged(a.limit):
            result = triage_one(llm, s, src)
            result["alert_id"] = alert_id
            store.save_result(index, alert_id, result)
            if out:
                with out.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(result, default=str) + "\n")
            n += 1
            print(f"[{result['verdict']:<13}] {result.get('tenant')} | {result.get('rule')} "
                  f"({result['llm_seconds']} s, {len(result['hallucinations'])} hallucination(s))")
        if not a.loop:
            print(f"{n} alert(s) triaged")
            return 0
        time.sleep(a.loop)


def cmd_file(a: argparse.Namespace, s: Settings) -> int:
    src = json.loads(Path(a.path).read_text(encoding="utf-8"))
    print(json.dumps(triage_one(Ollama(s), s, src, not a.no_enrich), indent=2, ensure_ascii=False, default=str))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ai_triage")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--loop", type=int, default=0, help="poll every N seconds (0 = once)")
    r.add_argument("--limit", type=int, default=20)
    r.add_argument("--save-jsonl")
    f = sub.add_parser("file")
    f.add_argument("path")
    f.add_argument("--no-enrich", action="store_true")
    a = ap.parse_args(argv)
    s = Settings()
    return cmd_run(a, s) if a.cmd == "run" else cmd_file(a, s)


if __name__ == "__main__":
    sys.exit(main())
