# ai-triage — LLM-assisted alert triage (human in the loop)

A local LLM (Ollama, on the lab host's GPU) drafts a triage for every new alert in the
`mssp-soc` Space. A human analyst reviews **every** verdict; the measured accuracy is the point
of the exercise, not automation.

```mermaid
flowchart LR
    A["Open alert<br/>(Elastic)"] --> C["compact()<br/>allow-listed fields only"]
    C --> E["enrich()<br/>MISP · AbuseIPDB · VirusTotal"]
    E --> L["Ollama<br/>JSON schema output"]
    L --> G["guard.check()<br/>schema + hallucination check"]
    G --> R["mssp-ai-triage index<br/>+ tag ai:verdict on alert"]
    R --> H["Analyst review<br/>labels.csv"] --> V["evaluate.py<br/>precision / recall / hallucinations"]
```

## Guardrails
- **No actions.** The service never closes, assigns or responds to alerts — it only adds a tag and a result document.
- **Data minimisation.** Only allow-listed fields (`alerts.ALERT_FIELDS`) reach the model; the model runs locally, so no customer data leaves the lab.
- **Grounding check.** Every evidence item must cite a field and value that exist in the alert or the enrichment. Any invented field/value ⇒ verdict forced to `needs_review`.
- **Schema check.** Invalid JSON, unknown verdicts or out-of-range confidence ⇒ `needs_review`.

## Usage
```powershell
cd ai-triage
# offline unit tests (no Ollama / Elasticsearch needed)
python -m unittest discover -s tests -v

# one alert from a file (needs Ollama running)
ollama pull qwen2.5:7b-instruct
python -m ai_triage file tests\sample_alert.json --no-enrich

# live: triage open alerts every 60 s and keep a JSONL log for evaluation
python -m ai_triage run --loop 60 --save-jsonl data\results.jsonl

# evaluation after labelling (labels\labels.csv, see labels.template.csv)
python -m ai_triage.evaluate --results data\results.jsonl --labels labels\labels.csv --out ..\reports\ai-triage-evaluation.md --model qwen2.5:7b-instruct
```
Configuration: environment variables, see [.env.example](.env.example).
