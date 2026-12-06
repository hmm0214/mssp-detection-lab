"""Offline tests (no Ollama, no Elasticsearch):  python -m unittest discover -s tests -v"""
from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ai_triage.__main__ import triage_one  # noqa: E402
from ai_triage.alerts import compact  # noqa: E402
from ai_triage.config import Settings  # noqa: E402
from ai_triage.evaluate import load_labels, load_results, metrics  # noqa: E402
from ai_triage.guard import check  # noqa: E402

SAMPLE = json.loads((Path(__file__).parent / "sample_alert.json").read_text(encoding="utf-8"))
ALERT = compact(SAMPLE)


def answer(**over) -> str:
    base = {
        "summary": "Tenant lotus: Word started hidden encoded PowerShell on LR-WS01 as an.nguyen.",
        "verdict": "true_positive",
        "confidence": 0.85,
        "evidence": [
            {"source": "alert", "field": "process.parent.executable", "value": "WINWORD.EXE",
             "why": "Office spawning PowerShell is typical of a malicious macro"},
            {"source": "alert", "field": "process.command_line", "value": "-W Hidden -enc",
             "why": "hidden window and encoded command"},
        ],
        "next_steps": ["Isolate LR-WS01 (premium tier, after approval)", "Decode the base64 payload"],
    }
    base.update(over)
    return json.dumps(base)


class FakeLLM:
    model = "fake"

    def __init__(self, raw: str):
        self.raw = raw
        self.prompts: list[str] = []

    def complete(self, system: str, user: str, schema: dict) -> str:
        self.prompts.append(user)
        return self.raw


class CompactTests(unittest.TestCase):
    def test_flattens_and_drops_unlisted_fields(self):
        self.assertEqual(ALERT["host.name"], "LR-WS01")
        self.assertEqual(ALERT["data_stream.namespace"], "lotus")
        self.assertNotIn("agent.id", ALERT)


class GuardTests(unittest.TestCase):
    def test_valid_answer_keeps_verdict(self):
        r = check(answer(), ALERT, {})
        self.assertTrue(r["valid"])
        self.assertEqual(r["verdict"], "true_positive")
        self.assertEqual(r["hallucinations"], [])

    def test_invented_field_is_hallucination(self):
        ev = [{"source": "alert", "field": "process.hash.sha256", "value": "deadbeef", "why": "x"}]
        r = check(answer(evidence=ev), ALERT, {})
        self.assertEqual(r["verdict"], "needs_review")
        self.assertEqual(r["model_verdict"], "true_positive")
        self.assertEqual(len(r["hallucinations"]), 1)

    def test_wrong_value_is_hallucination(self):
        ev = [{"source": "alert", "field": "host.name", "value": "LR-DC01", "why": "x"}]
        r = check(answer(evidence=ev), ALERT, {})
        self.assertEqual(r["verdict"], "needs_review")
        self.assertIn("value not found", r["hallucinations"][0]["reason"])

    def test_enrichment_evidence_checked_against_enrichment(self):
        enr = {"ip:203.0.113.7": {"abuseipdb": {"abuse_confidence": 100}}}
        ev = [{"source": "enrichment", "field": "ip:203.0.113.7.abuseipdb.abuse_confidence", "value": "100", "why": "x"}]
        self.assertEqual(check(answer(evidence=ev), ALERT, enr)["hallucinations"], [])

    def test_not_json(self):
        r = check("The alert looks bad.", ALERT, {})
        self.assertFalse(r["valid"])
        self.assertEqual(r["verdict"], "needs_review")

    def test_schema_errors(self):
        r = check(answer(verdict="malicious", confidence=7), ALERT, {})
        self.assertFalse(r["valid"])
        self.assertEqual(r["verdict"], "needs_review")
        self.assertEqual(len(r["guard_errors"]), 2)


class PipelineTests(unittest.TestCase):
    def test_triage_one_with_fake_llm(self):
        llm = FakeLLM(answer())
        r = triage_one(llm, Settings(), SAMPLE, do_enrich=False)
        self.assertEqual(r["verdict"], "true_positive")
        self.assertEqual(r["tenant"], "lotus")
        self.assertNotIn("not-sent-to-the-llm", llm.prompts[0])   # data minimisation
        self.assertIn("WINWORD.EXE", llm.prompts[0])


class EvaluateTests(unittest.TestCase):
    def test_metrics(self):
        rows = [("a1", "true_positive", "true_positive"), ("a2", "true_positive", "benign"),
                ("a3", "benign", "true_positive"), ("a4", "benign", "benign"),
                ("a5", "needs_review", "true_positive")]
        with tempfile.TemporaryDirectory() as d:
            res, lab = Path(d, "r.jsonl"), Path(d, "l.csv")
            res.write_text("".join(json.dumps({"alert_id": i, "verdict": p, "valid": True,
                                               "hallucinations": [], "llm_seconds": 2.0}) + "\n"
                                   for i, p, _ in rows), encoding="utf-8")
            with lab.open("w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["alert_id", "label", "analyst_minutes"])
                w.writerows([(i, t, 6) for i, _, t in rows])
            m = metrics(load_results(res), load_labels(lab))
        self.assertEqual((m["tp"], m["fp"], m["fn"], m["tn"], m["needs_review"]), (1, 1, 1, 1, 1))
        self.assertAlmostEqual(m["precision"], 0.5)
        self.assertAlmostEqual(m["recall"], 0.5)
        self.assertAlmostEqual(m["coverage"], 0.8)
        self.assertEqual(m["median_analyst_minutes"], 6.0)


if __name__ == "__main__":
    unittest.main()
