"""Settings from environment variables (see ../.env.example). Secrets never live in code."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


@dataclass(frozen=True)
class Settings:
    # Elasticsearch (alerts are read from the Security alerts index of the SOC Space)
    es_url: str = field(default_factory=lambda: _env("ES_URL", "https://10.20.30.10:9200"))
    es_api_key: str = field(default_factory=lambda: _env("ES_API_KEY"))
    es_ca: str = field(default_factory=lambda: _env("ES_CA"))
    alerts_index: str = field(default_factory=lambda: _env("ALERTS_INDEX", ".alerts-security.alerts-mssp-soc"))
    results_index: str = field(default_factory=lambda: _env("RESULTS_INDEX", "mssp-ai-triage"))
    # Local LLM
    ollama_url: str = field(default_factory=lambda: _env("OLLAMA_URL", "http://127.0.0.1:11434"))
    model: str = field(default_factory=lambda: _env("OLLAMA_MODEL", "qwen2.5:7b-instruct"))
    # Enrichment (all optional; skipped when empty)
    misp_url: str = field(default_factory=lambda: _env("MISP_URL"))
    misp_key: str = field(default_factory=lambda: _env("MISP_KEY"))
    misp_ca: str = field(default_factory=lambda: _env("MISP_CA"))
    abuseipdb_key: str = field(default_factory=lambda: _env("ABUSEIPDB_KEY"))
    virustotal_key: str = field(default_factory=lambda: _env("VT_KEY"))
