# Phase 4 — Threat intelligence (MISP → indicator match)

**Mục tiêu:** dựng một nguồn threat intel riêng của MSSP bằng MISP, lấy IOC từ các feed OSINT cộng với một sự kiện IOC tự tạo cho lab, rồi đẩy cùng tập chỉ dấu đó vào **cả hai SIEM** để chúng tự đối chiếu log sống với IOC. Khi một endpoint chạm tới chỉ dấu đã biết là xấu, cả Splunk lẫn Elastic đều bắn alert đã kèm sẵn ngữ cảnh MISP (event id, TLP, tag feed).


**Máy:** SOC-SVC01 (10.20.30.20, MISP cạnh Splunk) và SOC-ELK01 (10.20.30.10, Elastic). **Cần trước:** Phase 2 (Elastic + Fleet + Defend) và Phase 3 (Splunk + UF). **RAM:** MISP nâng SOC-SVC01 lên 8 GB.

> Thiết kế air-gap: lab không dựa vào Elastic Package Registry. Thay vì dùng Fleet integration `ti_misp` (cần tải package từ EPR và một agent chạy polling), một pipeline tự kéo IOC từ MISP và ghi thẳng vào data stream `logs-ti_misp-*` theo chuẩn ECS. Cách này đối xứng với lookup bên Splunk và chủ động hoàn toàn.

---

## Bước 1 — MISP trên SOC-SVC01

Dùng upstream [`MISP/misp-docker`](https://github.com/MISP/misp-docker) (image ghcr dựng sẵn), đặt cạnh Splunk ở cổng **8443** để không đụng Splunk Web (8000).

- `.env` dựng bằng cách **ghép override vào `template.env`** của upstream (giữ `CORE_TAG`/`MODULES_TAG` và các image tag mặc định — nếu đưa `.env` tối giản thì compose báo thiếu biến).
- Vì `BASE_URL` là `https://…`, nginx của MISP **bắt buộc** có `ssl/cert.pem` + `ssl/key.pem`, nếu không container nginx sẽ restart-loop. Script tạo self-signed cert (SAN gồm IP 10.20.30.20, DNS soc-svc01, localhost).
- `docker compose pull` + `up -d`, chờ `misp-core` healthy, rồi lấy admin API key.

```bash
python scripts/misp-setup.py deploy    # clone upstream (pin commit), cert, compose up, chờ healthy
python scripts/misp-setup.py status     # kiểm API, in phiên bản MISP
```

## Bước 2 — Feed và sự kiện IOC của lab

```bash
python scripts/misp-setup.py feeds      # nạp feed mặc định, bật CIRCL OSINT + Botvrij.eu, cache
python scripts/misp-setup.py labevent   # tạo 1 event đã publish với IOC của lab
```

- **Feed OSINT:** bật `CIRCL OSINT Feed` và `The Botvrij.eu Data`, rồi `cacheFeeds`. Sau khi cache xong, MISP có ~18.9k attribute `to_ids` trong cửa sổ 90 ngày (domain, IP, hash).
- **Sự kiện lab** (distribution=0, tag `tlp:amber` + `mssp-soc-lab:lab-ioc`) chứa IOC điều khiển được để kiểm chứng:

  | Type | Value | Vai trò |
  |---|---|---|
  | domain | `c2-mssp-lab.test` | tên miền C2 giả định |
  | ip-dst | `10.20.40.80` | host vùng ATTACK |
  | sha256 / md5 | EICAR | file test chuẩn |

## Bước 3 — Đưa IOC vào Splunk (lookup + SPL)

[`pipeline/misp_to_splunk.py`](../pipeline/misp_to_splunk.py) gọi `/attributes/restSearch` (chỉ `to_ids`, trong cửa sổ aging) → một hàng cho mỗi chỉ dấu → ghi CSV lookup `misp_iocs` trong app `mssp_intel` trên SOC-SVC01, kèm `transforms.conf` để `| lookup misp_iocs indicator AS <field> …` phân giải được.

Ba rule SPL indicator-match (deploy cùng bộ saved search) nối log sống với lookup:

| Rule | Nguồn | Khớp |
|---|---|---|
| [ti_dns_ioc_match](../detections/spl/ti_dns_ioc_match.spl) | Sysmon EventCode 22 (DNS) | `QueryName` ∈ IOC domain |
| [ti_network_ioc_match](../detections/spl/ti_network_ioc_match.spl) | Sysmon EventCode 3 (network) | `DestinationIp` ∈ IOC ip |
| [ti_web_ioc_match](../detections/spl/ti_web_ioc_match.spl) | log web tenant Mekong | `clientip` ∈ IOC ip |

> **Warninglist để TẮT** (`enforceWarninglist: 0`) khi kéo: IOC của lab dùng IP riêng (RFC 1918) mà warninglist mặc định sẽ loại bỏ. Môi trường thật thì bật lại để lọc hạ tầng lành tính (DNS Google/Cloudflare, CDN…).

## Bước 4 — Đưa IOC vào Elastic (data stream + threat_match)

[`pipeline/misp_to_elastic.py`](../pipeline/misp_to_elastic.py) kéo cùng tập IOC, ánh xạ sang ECS `threat.indicator.*` (type STIX: `domain-name`/`ipv4-addr`/`file`, kèm `marking.tlp`, `provider`, `reference` trỏ về event MISP) và bulk-index vào data stream **`logs-ti_misp-mssp`** (index template `logs-ti_misp` tự tạo lần đầu, mapping `threat.indicator.ip` kiểu `ip`…). Mỗi lần chạy xóa và dựng lại data stream để chụp ảnh tươi, giống cách ghi đè lookup bên Splunk.

Hai rule Indicator Match (`threat_match`) deploy vào space `mssp-soc`:

| Rule | Nguồn | Mapping |
|---|---|---|
| [ti_dns_indicator_match](../detections/elastic/ti_dns_indicator_match.json) | `logs-endpoint.events.network-*`, `logs-windows.sysmon_operational-*` | `dns.question.name` ↔ `threat.indicator.name` (lọc `threat.indicator.type:"domain-name"`) |
| [ti_network_indicator_match](../detections/elastic/ti_network_indicator_match.json) | như trên | `destination.ip` / `source.ip` ↔ `threat.indicator.ip` (lọc `ipv4-addr`) |

`threat_indicator_path` để mặc định `threat.indicator`, nên mỗi alert tự đính kèm chỉ dấu đã khớp.

```bash
python pipeline/misp_to_elastic.py            # pull → logs-ti_misp-mssp + upsert 2 rule
python pipeline/misp_to_elastic.py --no-rules # chỉ làm tươi IOC (chạy định kỳ)
```

## Kiểm chứng (end-to-end, cả hai SIEM)

Từ LR-WS01, phân giải domain xấu: `Resolve-DnsName c2-mssp-lab.test`. Query không phân giải được (zone không tồn tại) nhưng **sự kiện DNS vẫn được ghi** — đó là thứ cần.

- **Splunk:** Sysmon Event 22 → UF → index `lotus_sysmon` → `| lookup misp_iocs` → saved search *Threat Intel - DNS Query To Known-Bad Domain* bắn alert, kèm `misp_event`, `tags=tlp:amber,mssp-soc-lab:lab-ioc`.
- **Elastic:** Elastic Defend ghi `endpoint.events.network` (và Sysmon ghi `windows.sysmon_operational`) với `dns.question.name=c2-mssp-lab.test` → rule *DNS Query To Known-Bad Domain (MISP)* sinh alert **severity high (risk 73)**, enrichment khớp chỉ dấu `c2-mssp-lab.test` (type `domain-name`, `tlp:amber`, provider MISP, link tới event 1).

Rule network không khớp trong bài kiểm chứng này vì FW02 chặn LOTUS→ATTACK nên không có kết nối tới `10.20.40.80` — đúng với tenant isolation; DNS là chỉ dấu đáng tin ở tầng endpoint.

## Kết quả

| Hạng mục | Giá trị |
|---|---|
| MISP | misp-docker trên SOC-SVC01:8443, API 3.0.x, 2 feed OSINT + event lab |
| IOC trong cửa sổ 90 ngày | ~18.9k `to_ids` (5.0k domain, 2.1k IP, 11.8k hash) |
| Splunk | lookup `misp_iocs` + 3 rule SPL indicator-match |
| Elastic | data stream `logs-ti_misp-mssp` + 2 rule `threat_match` (space `mssp-soc`) |
| Kiểm chứng | DNS tới C2 giả: alert ở **cả hai** SIEM, kèm ngữ cảnh MISP |

**File liên quan:** [scripts/misp-setup.py](../scripts/misp-setup.py) · [pipeline/misp_to_splunk.py](../pipeline/misp_to_splunk.py) · [pipeline/misp_to_elastic.py](../pipeline/misp_to_elastic.py) · [detections/spl](../detections/spl) · [detections/elastic](../detections/elastic) · [configs/misp](../configs/misp)
