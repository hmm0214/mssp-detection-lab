"""Compare AI verdicts with analyst labels and write a markdown report.

    python -m ai_triage.evaluate --results data/results.jsonl --labels labels/labels.csv \
        --out ../reports/ai-triage-evaluation.md

labels.csv columns: alert_id,label,analyst_minutes      (label: true_positive | benign)
results.jsonl: one triage result per line (written by `python -m ai_triage run --save-jsonl`)
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
from pathlib import Path


def load_results(path: Path) -> dict[str, dict]:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            out[r["alert_id"]] = r
    return out


def load_labels(path: Path) -> dict[str, dict]:
    with path.open(encoding="utf-8", newline="") as f:
        return {row["alert_id"]: row for row in csv.DictReader(f)}


def metrics(results: dict[str, dict], labels: dict[str, dict]) -> dict:
    ids = sorted(set(results) & set(labels))
    tp = fp = fn = tn = review = 0
    halluc = invalid = 0
    for i in ids:
        pred, truth = results[i]["verdict"], labels[i]["label"]
        halluc += bool(results[i].get("hallucinations"))
        invalid += not results[i].get("valid", True)
        if pred == "needs_review":
            review += 1
            continue
        if pred == "true_positive":
            tp += truth == "true_positive"
            fp += truth != "true_positive"
        else:
            fn += truth == "true_positive"
            tn += truth != "true_positive"
    decided = tp + fp + fn + tn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    secs = [results[i]["llm_seconds"] for i in ids if "llm_seconds" in results[i]]
    mins = [float(labels[i]["analyst_minutes"]) for i in ids if labels[i].get("analyst_minutes")]
    return {
        "n": len(ids), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "needs_review": review,
        "precision": precision, "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "accuracy_decided": (tp + tn) / decided if decided else 0.0,
        "coverage": decided / len(ids) if ids else 0.0,
        "missed_true_positives": fn,
        "hallucination_rate": halluc / len(ids) if ids else 0.0,
        "invalid_rate": invalid / len(ids) if ids else 0.0,
        "median_llm_seconds": statistics.median(secs) if secs else None,
        "median_analyst_minutes": statistics.median(mins) if mins else None,
    }


def report(m: dict, model: str) -> str:
    pct = lambda x: f"{x * 100:.1f}%"  # noqa: E731
    return f"""# AI triage evaluation

Model: `{model}` · Alerts labelled by a human analyst: **{m['n']}**

| Metric | Value | Meaning |
|---|---|---|
| Precision (true_positive) | {pct(m['precision'])} | When AI says "malicious", how often it is right |
| Recall (true_positive) | {pct(m['recall'])} | Share of real attacks the AI flagged |
| F1 | {m['f1']:.2f} | |
| Accuracy on decided alerts | {pct(m['accuracy_decided'])} | Excludes needs_review |
| Coverage | {pct(m['coverage'])} | Share of alerts the AI decided instead of "needs_review" |
| **Missed true positives** | **{m['missed_true_positives']}** | Attacks the AI called benign - the dangerous error |
| Hallucination rate | {pct(m['hallucination_rate'])} | Alerts where AI cited a field/value that does not exist |
| Invalid output rate | {pct(m['invalid_rate'])} | Output failed schema validation |
| Median LLM time | {m['median_llm_seconds']} s | |
| Median analyst time (manual) | {m['median_analyst_minutes']} min | |

Confusion matrix (decided alerts only):

| | Label: true_positive | Label: benign |
|---|---|---|
| AI: true_positive | {m['tp']} | {m['fp']} |
| AI: benign | {m['fn']} | {m['tn']} |

AI answered needs_review for {m['needs_review']} alert(s).

## Examples where the AI was wrong
_Add 3 examples by hand: the alert, what the AI said, why it was wrong, what to change in the prompt._
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True, type=Path)
    ap.add_argument("--labels", required=True, type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--model", default="(see results)")
    a = ap.parse_args()
    m = metrics(load_results(a.results), load_labels(a.labels))
    text = report(m, a.model)
    if a.out:
        a.out.write_text(text, encoding="utf-8")
        print(f"report -> {a.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
