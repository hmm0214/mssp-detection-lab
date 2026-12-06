"""Read alerts from Elasticsearch, write triage results back.

Results go to their own index (mssp-ai-triage) and the alert only gets a tag
(ai:true_positive / ai:benign / ai:needs_review), so the original alert is never modified otherwise.
"""
from __future__ import annotations

from typing import Any, Iterator

from .config import Settings
from .http import request

# Fields the LLM may see. Everything else is dropped (less noise, less data exposure).
ALERT_FIELDS = [
    "@timestamp", "kibana.alert.rule.name", "kibana.alert.rule.description", "kibana.alert.severity",
    "kibana.alert.risk_score", "kibana.alert.rule.threat", "kibana.alert.rule.tags",
    "host.name", "host.os.type", "user.name", "user.domain",
    "process.executable", "process.command_line", "process.parent.executable", "process.pe.original_file_name",
    "process.hash.sha256", "event.code", "event.action", "event.category",
    "source.ip", "destination.ip", "destination.port", "url.original", "url.path", "url.query",
    "user_agent.original", "http.response.status_code", "file.path", "file.hash.sha256",
    "registry.path", "registry.data.strings", "dns.question.name",
    "winlog.event_data.TargetUserName", "winlog.event_data.ServiceName",
    "winlog.event_data.TicketEncryptionType", "winlog.event_data.MemberName",
    "data_stream.namespace",
]


def flatten(doc: Any, prefix: str = "") -> dict[str, Any]:
    """{"a": {"b": 1}} -> {"a.b": 1}; lists of scalars are kept as lists."""
    out: dict[str, Any] = {}
    if isinstance(doc, dict):
        for k, v in doc.items():
            key = f"{prefix}.{k}" if prefix else k
            if isinstance(v, dict):
                out.update(flatten(v, key))
            else:
                out[key] = v
    return out


def compact(alert_source: dict) -> dict[str, Any]:
    flat = flatten(alert_source)
    return {k: flat[k] for k in ALERT_FIELDS if flat.get(k) not in (None, "", [])}


class AlertStore:
    def __init__(self, s: Settings):
        self.s = s
        self.headers = {"Authorization": f"ApiKey {s.es_api_key}"}

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        return request(method, f"{self.s.es_url.rstrip('/')}/{path.lstrip('/')}", body,
                       self.headers, self.s.es_ca)

    def open_untriaged(self, size: int = 20) -> Iterator[tuple[str, str, dict]]:
        """Yield (index, id, _source) of open alerts that have no ai:* tag yet, oldest first."""
        query = {
            "size": size,
            "sort": [{"@timestamp": "asc"}],
            "query": {"bool": {
                "filter": [{"term": {"kibana.alert.workflow_status": "open"}}],
                "must_not": [{"prefix": {"kibana.alert.workflow_tags": "ai:"}}],
            }},
        }
        res = self._call("POST", f"{self.s.alerts_index}/_search", query)
        for hit in res.get("hits", {}).get("hits", []):
            yield hit["_index"], hit["_id"], hit["_source"]

    def save_result(self, alert_index: str, alert_id: str, result: dict) -> None:
        self._call("POST", f"{self.s.results_index}/_doc", {"alert_index": alert_index, "alert_id": alert_id, **result})
        tag = f"ai:{result['verdict']}" if result.get("valid") else "ai:needs_review"
        self._call("POST", f"{alert_index}/_update/{alert_id}?refresh=true",
                   {"script": {"lang": "painless",
                               "source": "if (ctx._source['kibana.alert.workflow_tags'] == null) "
                                         "{ ctx._source['kibana.alert.workflow_tags'] = []; } "
                                         "ctx._source['kibana.alert.workflow_tags'].add(params.t)",
                               "params": {"t": tag}}})
