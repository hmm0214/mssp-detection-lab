"""Guardrails on model output: schema validation and hallucination detection.

An evidence item is a hallucination when the field it cites does not exist in the alert
(or enrichment), or the quoted value does not appear in that field. Any hallucination
downgrades the verdict to needs_review, so a human always looks at it.
"""
from __future__ import annotations

import json
from typing import Any

from .llm import VERDICTS


def _values(v: Any) -> list[str]:
    if isinstance(v, list):
        return [str(x) for x in v]
    if isinstance(v, (dict,)):
        return [json.dumps(v, default=str)]
    return [str(v)]


def _value_present(quoted: str, actual: Any) -> bool:
    q = quoted.strip().lower()
    return bool(q) and any(q in a.lower() for a in _values(actual))


def _flat_enrichment(enrichment: dict) -> dict[str, Any]:
    """Enrichment is cited as e.g. field 'ip:1.2.3.4.abuseipdb.abuse_confidence'."""
    out: dict[str, Any] = {}

    def walk(prefix: str, v: Any) -> None:
        if isinstance(v, dict):
            for k, x in v.items():
                walk(f"{prefix}.{k}" if prefix else k, x)
        else:
            out[prefix] = v
    walk("", enrichment)
    return out


def check(raw: str, alert: dict, enrichment: dict) -> dict[str, Any]:
    """Parse and validate model output. Returns the result dict with guard metadata added."""
    try:
        res = json.loads(raw)
    except json.JSONDecodeError:
        return {"valid": False, "verdict": "needs_review", "guard_errors": ["output is not JSON"],
                "hallucinations": [], "raw": raw[:2000]}

    errors: list[str] = []
    for key in ("summary", "verdict", "confidence", "evidence", "next_steps"):
        if key not in res:
            errors.append(f"missing '{key}'")
    if res.get("verdict") not in VERDICTS:
        errors.append(f"invalid verdict {res.get('verdict')!r}")
    conf = res.get("confidence")
    if not isinstance(conf, (int, float)) or not 0 <= conf <= 1:
        errors.append("confidence must be a number 0-1")
    if not isinstance(res.get("evidence"), list) or not res.get("evidence"):
        errors.append("evidence must be a non-empty list")

    flat_enr = _flat_enrichment(enrichment)
    hallucinations = []
    for ev in res.get("evidence") or []:
        if not isinstance(ev, dict):
            hallucinations.append({"evidence": ev, "reason": "not an object"})
            continue
        src = alert if ev.get("source") == "alert" else flat_enr
        field, value = str(ev.get("field", "")), str(ev.get("value", ""))
        if field not in src:
            hallucinations.append({"evidence": ev, "reason": f"field '{field}' not in {ev.get('source')}"})
        elif not _value_present(value, src[field]):
            hallucinations.append({"evidence": ev, "reason": f"value not found in '{field}'"})

    valid = not errors
    verdict = res.get("verdict") if valid else "needs_review"
    if hallucinations:
        verdict = "needs_review"
    return {**res, "model_verdict": res.get("verdict"), "verdict": verdict, "valid": valid,
            "guard_errors": errors, "hallucinations": hallucinations}
