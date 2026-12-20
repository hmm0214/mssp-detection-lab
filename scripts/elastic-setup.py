"""Phase 2 configuration of Elastic Security through the Kibana / Elasticsearch APIs.

Idempotent: every step looks up what exists before creating it.

    python scripts/elastic-setup.py fleet       # Fleet Server host, ES output with CA, fleet-server policy, service token
    python scripts/elastic-setup.py policies    # lotus-windows / mekong-linux agent policies + integrations
    python scripts/elastic-setup.py tenants     # Spaces, roles, test users (configs/elastic/spaces-and-roles.md)
    python scripts/elastic-setup.py apikeys     # API keys for CI deploy and AI triage -> .env
    python scripts/elastic-setup.py enroll-token POLICY

Reads ELASTIC_PASSWORD from .env; trusts configs/elastic/ca.crt.
"""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = ROOT / ".env"
CA = str(ROOT / "configs" / "elastic" / "ca.crt")
SOC_IP = "10.20.30.10"
ES = f"https://{SOC_IP}:9200"
KB = f"https://{SOC_IP}:5601"
FLEET_URL = f"https://{SOC_IP}:8220"


def env() -> dict:
    out = {}
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def env_set(key: str, value: str) -> None:
    text = ENV_FILE.read_text(encoding="utf-8")
    if re.search(rf"^{key}=", text, re.M):
        text = re.sub(rf"^{key}=.*$", lambda _: f"{key}={value}", text, flags=re.M)
    else:
        text = text.rstrip("\n") + f"\n{key}={value}\n"
    ENV_FILE.write_text(text, encoding="utf-8")


E = env()
S = requests.Session()
S.auth = ("elastic", E["ELASTIC_PASSWORD"])
S.verify = CA
S.headers.update({"kbn-xsrf": "true", "Content-Type": "application/json", "elastic-api-version": "2023-10-31"})


def kb(method: str, path: str, ok=(200,), **kw):
    r = S.request(method, KB + path, timeout=120, **kw)
    if r.status_code not in ok:
        raise SystemExit(f"{method} {path} -> {r.status_code}: {r.text[:600]}")
    return r.json() if r.text else {}


def es(method: str, path: str, ok=(200,), **kw):
    r = S.request(method, ES + path, timeout=60, **kw)
    if r.status_code not in ok:
        raise SystemExit(f"{method} {path} -> {r.status_code}: {r.text[:600]}")
    return r.json() if r.text else {}


def ca_fingerprint() -> str:
    pem = Path(CA).read_text()
    der = base64.b64decode("".join(l for l in pem.splitlines() if "-----" not in l))
    return hashlib.sha256(der).hexdigest().upper()


def find_policy(name: str):
    items = kb("GET", "/api/fleet/agent_policies", params={"kuery": f'ingest-agent-policies.name:"{name}"', "perPage": 100})["items"]
    return next((p for p in items if p["name"] == name), None)


def ensure_policy(name: str, namespace: str, description: str, **extra) -> str:
    p = find_policy(name)
    if p:
        print(f"policy {name}: exists ({p['id']})")
        return p["id"]
    body = {"name": name, "namespace": namespace, "description": description, "monitoring_enabled": ["logs", "metrics"], **extra}
    p = kb("POST", "/api/fleet/agent_policies", params={"sys_monitoring": "true"}, json=body)["item"]
    print(f"policy {name}: created ({p['id']}, namespace {namespace})")
    return p["id"]


def pkg_version(name: str) -> str:
    return kb("GET", f"/api/fleet/epm/packages/{name}")["item"]["version"]


def existing_package_policies(policy_id: str) -> dict:
    items = kb("GET", "/api/fleet/package_policies", params={"perPage": 1000})["items"]
    return {pp["name"]: pp for pp in items if policy_id in (pp.get("policy_ids") or [pp.get("policy_id")])}


def ensure_pkg_policy(policy_id: str, name: str, package: str, namespace: str, inputs: dict | None = None, vars_: dict | None = None):
    have = existing_package_policies(policy_id)
    if name in have:
        print(f"  integration {name}: exists")
        return have[name]
    body = {"name": name, "namespace": namespace, "policy_ids": [policy_id],
            "package": {"name": package, "version": pkg_version(package)}}
    if inputs is not None:
        body["inputs"] = inputs
    if vars_ is not None:
        body["vars"] = vars_
    pp = kb("POST", "/api/fleet/package_policies", params={"format": "simplified"}, json=body)["item"]
    print(f"  integration {name}: created ({package} {body['package']['version']})")
    return pp


def ensure_defend(policy_id: str, name: str, namespace: str):
    """Elastic Defend takes its preset through the legacy input format."""
    have = existing_package_policies(policy_id)
    if name in have:
        print(f"  integration {name}: exists")
        return
    body = {
        "name": name, "namespace": namespace, "policy_ids": [policy_id], "enabled": True,
        "package": {"name": "endpoint", "version": pkg_version("endpoint")},
        "inputs": [{"type": "ENDPOINT_INTEGRATION_CONFIG", "enabled": True, "streams": [],
                    "config": {"_config": {"value": {"type": "endpoint", "endpointConfig": {"preset": "EDRComplete"}}}}}],
    }
    kb("POST", "/api/fleet/package_policies", json=body)
    print(f"  integration {name}: created (Elastic Defend, Complete EDR)")


# ---------------------------------------------------------------- steps

def step_fleet():
    kb("POST", "/api/fleet/setup")
    hosts = kb("GET", "/api/fleet/fleet_server_hosts")["items"]
    if not any(FLEET_URL in h["host_urls"] for h in hosts):
        kb("POST", "/api/fleet/fleet_server_hosts", json={"name": "soc-elk01", "host_urls": [FLEET_URL], "is_default": True})
    print("fleet server host:", FLEET_URL)

    ca_pem = Path(CA).read_text().strip()
    outputs = kb("GET", "/api/fleet/outputs")["items"]
    default = next(o for o in outputs if o.get("is_default"))
    yaml = "ssl.certificate_authorities:\n  - |\n" + "\n".join("    " + l for l in ca_pem.splitlines())
    kb("PUT", f"/api/fleet/outputs/{default['id']}", json={
        "name": default["name"], "type": "elasticsearch", "hosts": [ES],
        "ca_trusted_fingerprint": ca_fingerprint(), "config_yaml": yaml,
        "is_default": True, "is_default_monitoring": True})
    print("default output:", ES, "(CA pinned)")

    ensure_policy("fleet-server-policy", "mssp", "Fleet Server on SOC-ELK01", has_fleet_server=True)
    if not E.get("FLEET_SERVICE_TOKEN"):
        tok = kb("POST", "/api/fleet/service_tokens", json={})["value"]
        env_set("FLEET_SERVICE_TOKEN", tok)
        print("service token: created -> .env FLEET_SERVICE_TOKEN")
    else:
        print("service token: in .env")


def step_policies():
    lotus = ensure_policy("lotus-windows", "lotus", "Lotus Retail Windows endpoints (LR-DC01, LR-WS01)")
    ensure_pkg_policy(lotus, "lotus-system", "system", "lotus")
    ensure_pkg_policy(lotus, "lotus-windows", "windows", "lotus")
    ensure_defend(lotus, "lotus-defend", "lotus")

    mekong = ensure_policy("mekong-linux", "mekong", "Mekong Logistics Linux web server (MK-WEB01)")
    ensure_pkg_policy(mekong, "mekong-system", "system", "mekong")
    ensure_pkg_policy(mekong, "mekong-nginx", "nginx", "mekong", inputs={
        "nginx-logfile": {"enabled": True, "streams": {
            "nginx.access": {"enabled": True, "vars": {"paths": ["/var/log/mekong-nginx/access.log*"]}},
            "nginx.error": {"enabled": True, "vars": {"paths": ["/var/log/mekong-nginx/error.log*"]}}}},
        "nginx-nginx/metrics": {"enabled": False}})
    ensure_pkg_policy(mekong, "mekong-auditd", "auditd", "mekong")
    ensure_defend(mekong, "mekong-defend", "mekong")


SPACES = [
    ("mssp-soc", "MSSP SOC", "All tenants; detection rules run here"),
    ("lotus", "Lotus Retail", "Customer view: Lotus Retail data only"),
    ("mekong", "Mekong Logistics", "Customer view: Mekong Logistics data only"),
]


def step_tenants():
    have = {s["id"] for s in kb("GET", "/api/spaces/space")}
    for sid, name, desc in SPACES:
        if sid not in have:
            kb("POST", "/api/spaces/space", json={"id": sid, "name": name, "description": desc})
            print("space", sid, "created")
        else:
            print("space", sid, "exists")

    roles = {
        "mssp_analyst": {
            "elasticsearch": {"indices": [{"names": ["logs-*", ".alerts-security.alerts-mssp-soc", ".lists*", ".items*",
                                                     ".internal.alerts-security.alerts-mssp-soc-*"],
                                           "privileges": ["read", "view_index_metadata"]}]},
            "kibana": [{"spaces": ["mssp-soc"], "base": [],
                        "feature": {"siemV5": ["all"], "securitySolutionCasesV3": ["all"], "securitySolutionRulesV1": ["all"],
                                    "securitySolutionAlertsV1": ["all"], "discover_v2": ["all"], "dashboard_v2": ["all"],
                                    "actions": ["read"], "fleetv2": ["read"]}}]},
        "customer_lotus": {
            "elasticsearch": {"indices": [{"names": ["logs-*-lotus"], "privileges": ["read", "view_index_metadata"]}]},
            "kibana": [{"spaces": ["lotus"], "base": [], "feature": {"discover_v2": ["read"], "dashboard_v2": ["read"]}}]},
        "customer_mekong": {
            "elasticsearch": {"indices": [{"names": ["logs-*-mekong"], "privileges": ["read", "view_index_metadata"]}]},
            "kibana": [{"spaces": ["mekong"], "base": [], "feature": {"discover_v2": ["read"], "dashboard_v2": ["read"]}}]},
        "detection_deployer": {
            "elasticsearch": {"indices": [{"names": ["logs-*", ".alerts-security*", ".lists*", ".items*"],
                                           "privileges": ["read", "view_index_metadata"]}]},
            "kibana": [{"spaces": ["mssp-soc"], "base": [],
                        "feature": {"siemV5": ["all"], "securitySolutionRulesV1": ["all"], "actions": ["read"]}}]},
    }
    for name, body in roles.items():
        kb("PUT", f"/api/security/role/{name}", ok=(200, 204), json=body)
        print("role", name, "set")

    users = {"analyst1": "mssp_analyst", "lotus_viewer": "customer_lotus", "mekong_viewer": "customer_mekong"}
    for user, role in users.items():
        key = f"ELASTIC_USER_{user.upper()}_PASSWORD"
        pw = E.get(key) or secrets.token_urlsafe(15).replace("-", "x").replace("_", "y")
        es("PUT", f"/_security/user/{user}", json={"password": pw, "roles": [role], "full_name": f"Lab {role}"})
        if not E.get(key):
            env_set(key, pw)
        print("user", user, "->", role)


def step_apikeys():
    if not E.get("KIBANA_API_KEY"):
        r = es("POST", "/_security/api_key", json={"name": "ci-detection-deployer", "role_descriptors": {
            "deployer": {"applications": [{"application": "kibana-.kibana",
                                           "privileges": ["feature_siemV5.all", "feature_securitySolutionRulesV1.all", "feature_actions.read"],
                                           "resources": ["space:mssp-soc"]}],
                         "indices": [{"names": ["logs-*", ".alerts-security*", ".lists*", ".items*"], "privileges": ["read", "view_index_metadata"]}]}}})
        env_set("KIBANA_API_KEY", r["encoded"])
        print("api key ci-detection-deployer -> .env KIBANA_API_KEY")
    else:
        print("api key KIBANA_API_KEY: in .env")
    if not E.get("ES_TRIAGE_API_KEY"):
        r = es("POST", "/_security/api_key", json={"name": "ai-triage", "role_descriptors": {
            "triage": {"indices": [{"names": [".alerts-security.alerts-mssp-soc", ".internal.alerts-security.alerts-mssp-soc-*"], "privileges": ["read"]},
                                   {"names": ["mssp-ai-triage"], "privileges": ["create_index", "create_doc", "index", "read", "write"]}]}}})
        env_set("ES_TRIAGE_API_KEY", r["encoded"])
        print("api key ai-triage -> .env ES_TRIAGE_API_KEY")
    else:
        print("api key ES_TRIAGE_API_KEY: in .env")


def step_enroll_token(policy_name: str):
    p = find_policy(policy_name)
    if not p:
        raise SystemExit(f"no policy {policy_name}")
    keys = kb("GET", "/api/fleet/enrollment_api_keys", params={"perPage": 100})["items"]
    k = next((k for k in keys if k["policy_id"] == p["id"] and k["active"]), None)
    print(k["api_key"])


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    {"fleet": step_fleet, "policies": step_policies, "tenants": step_tenants, "apikeys": step_apikeys}.get(
        cmd, lambda: step_enroll_token(sys.argv[2]) if cmd == "enroll-token" else print(__doc__))()
