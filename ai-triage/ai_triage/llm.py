"""Prompt + Ollama call. The model must answer with JSON that matches RESULT_SCHEMA."""
from __future__ import annotations

import json
import time
from typing import Any, Protocol

from .config import Settings
from .http import request

VERDICTS = ["true_positive", "benign", "needs_review"]

RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "verdict": {"type": "string", "enum": VERDICTS},
        "confidence": {"type": "number"},
        "evidence": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "source": {"type": "string", "enum": ["alert", "enrichment"]},
                    "field": {"type": "string"},
                    "value": {"type": "string"},
                    "why": {"type": "string"},
                },
                "required": ["source", "field", "value", "why"],
            },
        },
        "next_steps": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "verdict", "confidence", "evidence", "next_steps"],
}

SYSTEM_PROMPT = """You are a Tier-1 SOC analyst assistant at an MSSP. You triage ONE security alert.

Rules:
- Use only the facts in ALERT and ENRICHMENT. Never invent hosts, users, IPs, hashes or events.
- Every evidence item must quote a field name and its exact value from ALERT or ENRICHMENT.
- verdict: "true_positive" if the activity is malicious or clearly attacker behaviour,
  "benign" if it is explained by normal administration, "needs_review" if the facts are not enough.
  Prefer "needs_review" over guessing.
- confidence: 0.0-1.0, how sure you are of the verdict.
- next_steps: 2-4 concrete investigation or containment steps for a human analyst.
  You do not take actions yourself.
- The tenant (data_stream.namespace) is the customer; mention it in the summary.
Answer with JSON only."""


class LLM(Protocol):
    def complete(self, system: str, user: str, schema: dict) -> str: ...


class Ollama:
    def __init__(self, s: Settings):
        self.url = s.ollama_url.rstrip("/") + "/api/chat"
        self.model = s.model

    def complete(self, system: str, user: str, schema: dict) -> str:
        body = {
            "model": self.model,
            "stream": False,
            "format": schema,                        # Ollama structured outputs
            "options": {"temperature": 0.1, "num_ctx": 8192},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        res = request("POST", self.url, body, timeout=300)
        return res["message"]["content"]


def build_prompt(alert: dict, enrichment: dict) -> str:
    return ("ALERT:\n" + json.dumps(alert, indent=1, ensure_ascii=False, default=str)[:6000] +
            "\n\nENRICHMENT:\n" + json.dumps(enrichment, indent=1, ensure_ascii=False, default=str)[:3000])


def ask(llm: LLM, alert: dict, enrichment: dict) -> tuple[str, float]:
    """Return (raw model output, seconds taken)."""
    t0 = time.perf_counter()
    raw = llm.complete(SYSTEM_PROMPT, build_prompt(alert, enrichment), RESULT_SCHEMA)
    return raw, round(time.perf_counter() - t0, 2)
