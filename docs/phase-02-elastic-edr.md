# Phase 2 — Elastic Security + EDR (Elastic Defend)

**Mục tiêu:** SIEM + EDR chạy thật cho cả 2 khách hàng, dữ liệu tách theo tenant.
**Máy:** SOC-ELK01 (10.20.30.10). **Cần trước:** Phase 1 xong. **RAM:** profile Core (~16 GB); tắt các VM không thuộc lab trước khi bật.

---

## Bước 1 — Dựng Elasticsearch + Kibana (Docker Compose)

Trên SOC-ELK01 (SSH từ Windows: `ssh labadmin@10.20.30.10`):
```bash
sudo mkdir -p /opt/elastic && sudo chown labadmin: /opt/elastic && cd /opt/elastic
# copy 2 file từ repo: configs/elastic/docker-compose.yml và configs/elastic/.env.example
cp .env.example .env
for k in KIBANA_ENCRYPTION_KEY KIBANA_REPORTING_KEY KIBANA_SECURITY_KEY; do
  sed -i "s/^$k=.*/$k=$(openssl rand -hex 32)/" .env
done
nano .env          # đặt ELASTIC_PASSWORD, KIBANA_PASSWORD, kiểm tra STACK_VERSION là bản 9.x mới nhất
docker compose up -d
docker compose logs -f setup      # chờ dòng "All done!" rồi Ctrl+C
docker compose ps                 # es01, kibana: healthy
```
Mở `https://10.20.30.10:5601` từ Windows (bỏ qua cảnh báo chứng chỉ tự ký) → đăng nhập `elastic`.

Lấy CA để các script trên host tin chứng chỉ của lab:
```bash
docker compose cp es01:/usr/share/elasticsearch/config/certs/ca/ca.crt ./ca.crt
```
Copy `ca.crt` về Windows: `scp labadmin@10.20.30.10:/opt/elastic/ca.crt <repo>\configs\elastic\ca.crt` (file `.crt` công khai, không phải bí mật, nhưng không cần commit).

Kiểm tra license: **Stack Management → License management** = **Basic**.

> Vì sao 3 khóa `KIBANA_*_KEY`? Detection rule, Alerting, Cases và Fleet lưu dữ liệu mã hóa — thiếu khóa thì Security app báo lỗi "API integration key required".

## Bước 2 — Fleet Server
1. Kibana → **Management → Fleet → Add Fleet Server** → *Quick start* → Fleet Server host `https://10.20.30.10:8220`.
2. Kibana sinh lệnh cài Elastic Agent cho Linux → chạy trên chính SOC-ELK01 (agent chạy trên host, không trong Docker).
   Thêm `--fleet-server-es-ca=/opt/elastic/ca.crt` vào lệnh nếu Kibana chưa tự đưa vào.
3. **Fleet → Settings → Outputs**: sửa output mặc định thành `https://10.20.30.10:9200`, dán nội dung CA vào *Elasticsearch CA trusted fingerprint* hoặc *Advanced YAML* (`ssl.certificate_authorities`).
4. Fleet hiện Fleet Server **Healthy**.

## Bước 3 — Agent policy theo tenant
**Fleet → Agent policies → Create**. Quan trọng nhất: **Advanced options → Default namespace** = mã tenant. Namespace quyết định tên data stream (`logs-<dataset>-<namespace>`), từ đó quyết định ai được đọc dữ liệu.

| Policy | Namespace | Integrations |
|---|---|---|
| `lotus-windows` | `lotus` | System · Windows (bật Sysmon Operational + PowerShell Operational) · **Elastic Defend** (preset *Complete EDR*) |
| `mekong-linux` | `mekong` | System · Nginx (log path `/var/log/mekong-nginx/access.log`, `error.log`) · Auditd Logs · Elastic Defend (preset *Complete EDR*) |

## Bước 4 — Sysmon trên máy Lotus
Trên LR-DC01 và LR-WS01 (PowerShell Admin):
```powershell
Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile $env:TEMP\Sysmon.zip
Expand-Archive $env:TEMP\Sysmon.zip C:\Tools\Sysmon -Force
# sysmon-modular publishes merged configs as release assets (no longer on master)
Invoke-WebRequest https://github.com/olafhartong/sysmon-modular/releases/download/configs-a45dedb13a43/sysmonconfig.xml -OutFile C:\Tools\Sysmon\sysmonconfig.xml
C:\Tools\Sysmon\Sysmon64.exe -accepteula -i C:\Tools\Sysmon\sysmonconfig.xml
```
Lưu bản config đã dùng vào `configs/sysmon/` (ghi rõ phiên bản/commit). Bật **PowerShell Script Block Logging** bằng GPO trên LR-DC01: *Computer Configuration → Administrative Templates → Windows Components → Windows PowerShell → Turn on PowerShell Script Block Logging*.

## Bước 5 — Enroll agent
**Fleet → Add agent** → chọn policy → copy lệnh:
- LR-DC01, LR-WS01: lệnh Windows (PowerShell Admin), policy `lotus-windows`
- MK-WEB01: lệnh Linux, policy `mekong-linux`

Thêm `--certificate-authorities=<đường dẫn ca.crt>` (copy `ca.crt` lên máy trước). Firewall FW02 đã mở 8220/9200 từ zone khách hàng tới SOC (Phase 1). Fleet → Agents: cả 3 **Healthy**.

## Bước 6 — Spaces, role, user (tenant isolation)
Làm theo bảng trong [configs/elastic/spaces-and-roles.md](../configs/elastic/spaces-and-roles.md): 3 Space, 4 role, mỗi role 1 user thử.
Tạo **API key** cho CI (role `detection_deployer`) và cho AI triage (đọc `.alerts-security.alerts-mssp-soc`, ghi `mssp-ai-triage`) — lưu vào `.env`, không commit.

## Bước 7 — Detection rules
1. Space `mssp-soc` → **Security → Rules → Add Elastic rules** → cài prebuilt rules, bật nhóm *Windows*, *Linux*, *Endpoint* (bắt đầu ~50 rule, đừng bật hết — sẽ ồn).
2. Deploy rule của chính lab (19 rule Sigma đã chuyển sẵn sang ES|QL):
   ```powershell
   cd <repo>
   .\.venv\Scripts\python pipeline\build_rules.py
   $env:KIBANA_URL="https://10.20.30.10:5601"; $env:KIBANA_API_KEY="<key>"; $env:KIBANA_CA="configs\elastic\ca.crt"
   .\.venv\Scripts\python pipeline\deploy_elastic.py
   ```
   Rule xuất hiện với tên `[lotus] …` / `[mekong] …`, tag `mssp-soc-lab`.

---

## ✅ Kiểm chứng
| Kiểm tra | Cách làm | Kết quả mong đợi |
|---|---|---|
| Fleet | Fleet → Agents | 4 agent (Fleet Server + 3) Healthy |
| Data stream đúng namespace | Discover, ES\|QL: `from logs-*-lotus \| stats count() by data_stream.dataset` | Có `system.security`, `windows.sysmon_operational`, `endpoint.events.*` |
| EDR telemetry | LR-WS01: `powershell -enc dwBoAG8AYQBtAGkA` | Alert `[lotus] PowerShell Launched With Encoded Command` trong 5–6 phút |
| Không phân biệt hoa thường | LR-WS01: `powershell -EncodedCommand dwBoAG8AYQBtAGkA` | Vẫn ra alert (nhờ `to_lower()` trong build) |
| Malware prevention | Tải file test EICAR trên LR-WS01 | Elastic Defend chặn + alert *Malware Prevention Alert* |
| Tenant isolation | Đăng nhập user `customer_mekong`, Discover `logs-*-lotus` | Không có dữ liệu |
| Web log | Kali/host: `curl "http://10.22.10.10/rest/products/search?q=x'))--"` | Alert `[mekong] SQL Injection Patterns…` |

## 📦 Deliverable
- [ ] Ảnh: Fleet healthy, alert EDR, alert SQLi, user customer_mekong không thấy dữ liệu lotus
- [ ] `configs/sysmon/` (config đã dùng), export agent policy (Fleet → policy → *Download policy*) vào `configs/elastic/`
- [ ] Lab journal + README: Phase 2 ✅

## Lỗi thường gặp
- **es01 restart liên tục** → thiếu `vm.max_map_count` (Phase 1 Bước 4) hoặc RAM VM < 6 GB.
- **Agent "Unhealthy: certificate signed by unknown authority"** → thiếu `--certificate-authorities` hoặc output Fleet chưa có CA.
- **Không có `logs-*-lotus`** → quên đổi *Default namespace* của policy; sửa rồi chờ vài phút.
- **Rule ES\|QL báo lỗi field không tồn tại** → field chưa có dữ liệu nào trong data stream; chạy hoạt động sinh log trước, hoặc so tên field thật trong Discover với `pipeline/pipelines/*.yml` rồi sửa mapping.

---

## Kết quả triển khai (2026-12-20) ✅

Dựng toàn bộ bằng script, không thao tác tay trong Kibana:

| Bước | Công cụ |
|---|---|
| Elasticsearch + Kibana 9.6.0 (TLS, Basic) | `configs/elastic/docker-compose.yml` trên SOC-ELK01 `/opt/elastic` |
| Fleet Server (cert riêng ký bằng CA của lab), output ES có CA | `scripts/elastic-setup.py fleet` |
| Policy `lotus-windows` (System, Windows, Elastic Defend *Complete EDR*) và `mekong-linux` (System, Nginx, Auditd, Elastic Defend) | `scripts/elastic-setup.py policies` |
| Space `mssp-soc` / `lotus` / `mekong`, 4 role, 3 user thử, API key cho CI và AI triage | `scripts/elastic-setup.py tenants`, `apikeys` |
| Sysmon (sysmon-modular, [configs/sysmon](../configs/sysmon)) + Elastic Agent trên LR-DC01, LR-WS01 | `scripts/enroll-windows.py dc01\|ws01` → `scripts/win-edr-setup.ps1` |
| GPO `LAB-PowerShell-Logging` (Script Block Logging, event 4104) | `configs/lr-dc01/gpo-powershell-logging.ps1` |
| Elastic Agent trên MK-WEB01 | `scripts/enroll-linux.py web01 mekong-linux` |
| 2410 prebuilt rule (tắt) + rule *Endpoint Security (Elastic Defend)* bật; 19 rule của lab | Detection Engine API, `pipeline/deploy_elastic.py` |

### Kiểm chứng
| Kiểm tra | Kết quả |
|---|---|
| Fleet | 4 agent online: soc-elk01 (Fleet Server), LR-DC01, LR-WS01, mk-web01 |
| Data stream đúng namespace | `logs-*-lotus`: system.security, windows.sysmon_operational, windows.powershell_operational, endpoint.events.*; `logs-*-mekong`: nginx.access, auditd.log, system.auth, endpoint.events.* |
| Defend policy | `lotus-defend` applied = success trên cả 2 máy Windows; Microsoft Defender tự chuyển Passive |
| PowerShell `-enc` và `-EncodedCommand` | Alert `[lotus] PowerShell Launched With Encoded Command` ×2 |
| Malware prevention (EICAR) | File bị cách ly khi chạy; *Malware Prevention Alert* ×2 |
| Web attack vào MK-WEB01 | `[mekong] SQL Injection Patterns…`, `[mekong] Path Traversal Attempt…`, `[mekong] Known Attack Tool User-Agent` |
| Tenant isolation | `mekong_viewer`: `logs-*-lotus` = 0 bản ghi, `logs-*-mekong` = 12 851; chỉ thấy Space `mekong` |
| Rule execution | 19/19 rule của lab chạy `succeeded` |

### Lệch so với hướng dẫn và lỗi gặp
| Vấn đề | Xử lý |
|---|---|
| Image 9.6.1 chưa có trên registry dù artifacts API đã liệt kê | Dùng 9.6.0 |
| sysmon-modular không còn `sysmonconfig.xml` trên `master` | Lấy từ release `configs-a45dedb13a43`, kiểm SHA-256 |
| Sysmon64/elastic-agent ghi banner ra stderr → WinRM báo lỗi khi `ErrorActionPreference=Stop` | Chạy qua `cmd /c … 2>&1`, xét exit code |
| Rule encoded PowerShell không bao giờ ra alert dù test offline đạt | ES 9.6 xử lý `to_lower(field) rlike "..."` sai: pattern có chữ hoa bị gập thành false, pattern chữ thường được đẩy xuống Lucene ở chế độ không phân biệt hoa thường nhưng khoảng `[a-z]` không áp dụng → `dwB…` không khớp. `build_rules.py` giờ để nguyên field và viết regex tự không phân biệt hoa thường (`[eE]`, `[a-zA-Z]`); thêm self-test |
| MK-WEB01 treo kernel (rcu stall) sau khi resume | Reset cứng (`vmrun reset … hard`), container tự lên lại |
