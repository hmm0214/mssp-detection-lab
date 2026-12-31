"""Validate that emulated attacks are actually detected, in both SIEMs.

Reads an emulation run log (emulation/runs/<ts>.json from emulation/run_emulation.py), and for every
executed step re-runs the matching built detection over the run's time window:
  * Elastic : the rule's ES|QL query via the Elasticsearch _query API
  * Splunk  : the saved search's SPL via a oneshot search job
A step counts as detected in a SIEM when that query returns >= 1 row for the window. Re-running the
detection logic over the window is deterministic (no waiting for the 5-minute rule schedule).

Outputs:
  * reports/validation-matrix.md        technique x tenant x SIEM coverage table
  * attack-navigator/tested.json        ATT&CK layer: tested & detected vs tested-but-missed

usage:
  python pipeline/validate_detections.py                      # newest run log
  python pipeline/validate_detections.py --run emulation/runs/<ts>.json

Env (from .env or the environment): KIBANA_URL, ELASTIC_PASSWORD (superuser 'elastic'),
optional ELASTIC_URL (default = KIBANA host :9200) and ELASTIC_CA; SPLUNK_URL, SPLUNK_TOKEN,
optional SPLUNK_CA.
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import json
import os
import ssl
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAD_BEFORE = 120    # seconds before the first step
PAD_AFTER = 600     # seconds after the last step (covers clock skew + ingest lag)


def dotenv() -> dict:
    env = dict(os.environ)
    path = os.path.join(ROOT, ".env")
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env.setdefault(k, v)
    return env


def ssl_ctx(ca: str | None) -> ssl.SSLContext:
    if ca and os.path.exists(ca):
        return ssl.create_default_context(cafile=ca)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_json(url: str, headers: dict, data: bytes | None, ctx: ssl.SSLContext, method="POST") -> dict:
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:
        body = resp.read().decode("utf-8", "replace")
    return json.loads(body) if body.strip() else {}


# ---- SIEM queries ----------------------------------------------------------

def esql_hits(env: dict, ctx: ssl.SSLContext, query: str, start: str, end: str) -> int | None:
    """Run the rule's ES|QL narrowed to [start, end]; return matching row count (None on error)."""
    es_url = env.get("ELASTIC_URL")
    if not es_url:
        es_url = env["KIBANA_URL"].replace(":5601", ":9200")
    window = f'| where @timestamp >= "{start}"::datetime and @timestamp <= "{end}"::datetime '
    cut = query.find("|")
    q = query if cut < 0 else (query[:cut].rstrip() + " " + window + query[cut:])
    import base64
    basic = base64.b64encode(f"elastic:{env['ELASTIC_PASSWORD']}".encode()).decode()
    headers = {"Authorization": f"Basic {basic}", "Content-Type": "application/json"}
    try:
        res = http_json(es_url.rstrip("/") + "/_query", headers,
                        json.dumps({"query": q}).encode(), ssl_ctx(env.get("ELASTIC_CA")))
        return len(res.get("values", []))
    except Exception as e:  # noqa: BLE001
        print(f"    ES|QL error: {type(e).__name__}: {str(e)[:160]}")
        return None


def splunk_hits(env: dict, ctx: ssl.SSLContext, spl: str, e_start: int, e_end: int) -> int | None:
    search = spl if spl.lstrip().startswith(("|", "search")) else "search " + spl
    data = urllib.parse.urlencode({
        "search": search, "earliest_time": str(e_start), "latest_time": str(e_end),
        "exec_mode": "oneshot", "output_mode": "json", "count": "0",
    }).encode()
    headers = {"Authorization": f"Bearer {env['SPLUNK_TOKEN']}", "Content-Type": "application/x-www-form-urlencoded"}
    try:
        res = http_json(env["SPLUNK_URL"].rstrip("/") + "/services/search/jobs", headers, data, ctx)
        return len(res.get("results", []))
    except Exception as e:  # noqa: BLE001
        print(f"    Splunk error: {type(e).__name__}: {str(e)[:160]}")
        return None


# ---- helpers ---------------------------------------------------------------

def load_pkg(kind: str, rule: str) -> dict | None:
    path = os.path.join(ROOT, "build", kind, rule + ".json")
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else None


def parse_ts(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def newest_run() -> str:
    runs = sorted(glob.glob(os.path.join(ROOT, "emulation", "runs", "*.json")))
    if not runs:
        raise SystemExit("no run log found; run emulation/run_emulation.py first")
    return runs[-1]


# ---- main ------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="Validate emulated attacks are detected in both SIEMs.")
    ap.add_argument("--run", default=None, help="run log (default: newest in emulation/runs/)")
    ap.add_argument("--siem", choices=["both", "elastic", "splunk"], default="both",
                    help="which SIEM(s) to query this pass (for RAM-staged runs; results merge into state)")
    ap.add_argument("--reset", action="store_true", help="clear merged state before this pass")
    ap.add_argument("--matrix", default=os.path.join(ROOT, "reports", "validation-matrix.md"))
    ap.add_argument("--layer", default=os.path.join(ROOT, "attack-navigator", "tested.json"))
    ap.add_argument("--state", default=os.path.join(ROOT, "reports", ".validation-state.json"))
    args = ap.parse_args()

    run_path = args.run or newest_run()
    run = json.load(open(run_path, encoding="utf-8"))
    env = dotenv()

    starts = [parse_ts(s["started"]) for s in run["steps"] if s.get("started")]
    ends = [parse_ts(s["finished"]) for s in run["steps"] if s.get("finished")]
    if not starts:
        raise SystemExit("run log has no timestamps")
    w_start = min(starts) - dt.timedelta(seconds=PAD_BEFORE)
    w_end = max(ends) + dt.timedelta(seconds=PAD_AFTER)
    iso_start, iso_end = w_start.strftime("%Y-%m-%dT%H:%M:%SZ"), w_end.strftime("%Y-%m-%dT%H:%M:%SZ")
    ep_start, ep_end = int(w_start.timestamp()), int(w_end.timestamp())
    print(f"run: {os.path.relpath(run_path, ROOT)}   window: {iso_start} .. {iso_end}   siem: {args.siem}\n")

    # merged state keyed by step id, so results from RAM-staged passes accumulate into one matrix
    state = {"steps": {}}
    if not args.reset and os.path.exists(args.state):
        state = json.load(open(args.state, encoding="utf-8"))

    ctx = ssl_ctx(env.get("SPLUNK_CA"))
    for s in run["steps"]:
        executed = s.get("rc") is not None and not run.get("dry_run")
        e_pkg, s_pkg = load_pkg("elastic", s["expected_rule"]), load_pkg("splunk", s["expected_rule"])
        prev = state["steps"].get(s["id"], {})
        rec = {"id": s["id"], "technique": s["technique"], "tenant": s["tenant"], "reliability": s.get("reliability"),
               "expected_rule": s["expected_rule"], "executed": executed or prev.get("executed", False),
               "e_hit": prev.get("e_hit"), "s_hit": prev.get("s_hit")}
        if executed:
            print(f"check {s['id']} -> {s['expected_rule']}")
            if e_pkg and args.siem in ("both", "elastic"):
                rec["e_hit"] = esql_hits(env, ctx, e_pkg["query"], iso_start, iso_end)
            if s_pkg and args.siem in ("both", "splunk"):
                rec["s_hit"] = splunk_hits(env, ctx, s_pkg["search"], ep_start, ep_end)
        state["steps"][s["id"]] = rec

    os.makedirs(os.path.dirname(args.state), exist_ok=True)
    json.dump(state, open(args.state, "w", encoding="utf-8"), indent=2)

    steps = list(state["steps"].values())
    write_matrix(args.matrix, iso_start, iso_end, steps)
    write_layer(args.layer, steps)

    ex = [r for r in steps if r["executed"]]
    det = sum(1 for r in ex if r["e_hit"] or r["s_hit"])
    both = sum(1 for r in ex if r["e_hit"] and r["s_hit"])
    print(f"\nexecuted {len(ex)}/{len(steps)} step(s); detected in >=1 SIEM {det}/{len(ex)}; in both {both}/{len(ex)}")
    print(f"matrix -> {os.path.relpath(args.matrix, ROOT)}   layer -> {os.path.relpath(args.layer, ROOT)}")
    return 0


def cell(hit, executed) -> str:
    if not executed:
        return "— not run"
    if hit is None:
        return "⚠ error"
    return "✅" if hit else "❌"


def write_matrix(path, start, end, steps) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    ex = [r for r in steps if r["executed"]]
    det = [r for r in ex if r["e_hit"] or r["s_hit"]]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# Detection validation matrix\n\n")
        fh.write(f"Emulation window `{start}` .. `{end}`\n\n")
        fh.write(f"**{len(det)}/{len(ex)}** executed steps detected in at least one SIEM; ")
        fh.write(f"**{sum(1 for r in ex if r['e_hit'] and r['s_hit'])}/{len(ex)}** in both. ")
        fh.write("Each cell re-runs the deployed detection over the emulation window.\n\n")
        fh.write("| Technique | Tenant | Emulated step | Reliability | Elastic | Splunk | Rule |\n")
        fh.write("|---|---|---|---|:--:|:--:|---|\n")
        for r in steps:
            techs = "/".join(r["technique"] if isinstance(r["technique"], list) else [r["technique"]])
            fh.write(f"| {techs} | {r['tenant']} | {r['id']} | {r.get('reliability','')} | "
                     f"{cell(r['e_hit'], r['executed'])} | {cell(r['s_hit'], r['executed'])} | "
                     f"`{r['expected_rule']}` |\n")
        fh.write("\n✅ detected · ❌ not detected · ⚠ query error · — step not run (host offline)\n")


def write_layer(path, steps) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tech: dict[str, dict] = {}
    for r in steps:
        if not r["executed"]:
            continue
        score = (1 if r["e_hit"] else 0) + (1 if r["s_hit"] else 0)
        for t in (r["technique"] if isinstance(r["technique"], list) else [r["technique"]]):
            if score > tech.get(t, {"score": -1})["score"]:
                tech[t] = {"score": score, "step": r["id"], "e": r["e_hit"], "s": r["s_hit"]}
    label = {2: "detected in both SIEMs", 1: "detected in one SIEM", 0: "emulated but NOT detected (gap)"}
    layer = {
        "name": "mssp-soc-lab detection validation (tested)",
        "domain": "enterprise-attack",
        "description": "Auto-generated by pipeline/validate_detections.py from an emulation run.",
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "gradient": {"colors": ["#ff6b6b", "#ffd93d", "#2ecc71"], "minValue": 0, "maxValue": 2},
        "techniques": [
            {"techniqueID": t, "score": d["score"],
             "comment": f"{d['step']}: {label[d['score']]} (Elastic={'y' if d['e'] else 'n'}, Splunk={'y' if d['s'] else 'n'})"}
            for t, d in sorted(tech.items())
        ],
    }
    json.dump(layer, open(path, "w", encoding="utf-8"), indent=2)


if __name__ == "__main__":
    raise SystemExit(main())
