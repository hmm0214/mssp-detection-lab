# Kibana Spaces & roles (tenant isolation)

Created in Phase 2 (Stack Management → Spaces / Roles). Kept here as the source of truth.

| Space | Who | Data it can read |
|---|---|---|
| `mssp-soc` | MSSP analysts (you) | `logs-*-lotus`, `logs-*-mekong`, `logs-*-mssp`, alerts of all tenants. Detection rules run here. |
| `lotus` | Lotus Retail customer view | `logs-*-lotus` only |
| `mekong` | Mekong Logistics customer view | `logs-*-mekong` only |

| Role | Elasticsearch index privileges | Kibana |
|---|---|---|
| `mssp_analyst` | `read`, `view_index_metadata` on `logs-*`, `.alerts-security.alerts-mssp-soc`, `.lists*`, `.items*` | Space `mssp-soc`: Security All, Discover All, Dashboards All, Cases All |
| `customer_lotus` | `read` on `logs-*-lotus` | Space `lotus`: Discover Read, Dashboards Read |
| `customer_mekong` | `read` on `logs-*-mekong` | Space `mekong`: Discover Read, Dashboards Read |
| `detection_deployer` (API key for CI) | — | Space `mssp-soc`: Security → Rules All |

Test: log in as a `customer_mekong` user and search `logs-*-lotus` → **0 hits / permission error**.
