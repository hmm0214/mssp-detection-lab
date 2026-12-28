# Phase 5 — Detection-as-Code

Mọi rule phát hiện nằm trong Git. Mỗi thay đổi đi qua một pull request, được kiểm tra cú pháp,
test với log mẫu và chuyển đổi sang cả hai SIEM (Elastic + Splunk) bằng CI trước khi được chấp nhận.
Việc đưa rule lên SIEM thật chạy từ một self-hosted runner, có cổng chặn bằng biến repo.

## Nguồn sự thật: Sigma

- **26 rule Sigma** ở [detections/sigma/](../detections/sigma/) chia theo nền tảng: `windows/`, `linux/`,
  `web/`. Mỗi rule có đủ `id`, `title`, `description`, `level`, danh sách `falsepositives` và ít nhất một
  tag kỹ thuật ATT&CK.
- Những gì Sigma không biểu diễn được viết thẳng bằng ngôn ngữ nền tảng: [detections/esql/](../detections/esql/)
  (ES|QL) và [detections/spl/](../detections/spl/) (SPL) — ví dụ password spraying (gộp theo cửa sổ thời gian)
  và các rule đối chiếu threat-intel.

## Pipeline CI

[`.github/workflows/detections-ci.yml`](../.github/workflows/detections-ci.yml) chạy ở mỗi push/PR chạm vào
`detections/`, `tests/`, `pipeline/` hay `tenants/`:

| Bước | Việc |
|---|---|
| `sigma check` | Cú pháp Sigma + chất lượng; bắt cả tag ATT&CK sai |
| [lint_metadata.py](../pipeline/lint_metadata.py) | Bắt buộc trường bắt buộc, id duy nhất, tên file chuẩn, có tag kỹ thuật |
| [selftest.py](../pipeline/selftest.py) | Kiểm pipeline chuyển đổi (ví dụ: so khớp chuỗi phải không phân biệt hoa thường trên ES\|QL) |
| [test_rules.py](../pipeline/test_rules.py) `--strict` | Test từng rule với log mẫu; rule thiếu mẫu làm CI đỏ |
| [build_rules.py](../pipeline/build_rules.py) | Sinh gói rule Kibana ES\|QL + Splunk saved search, scope theo tenant |
| deploy `--dry-run` | In kế hoạch upsert/prune cho cả hai SIEM mà không thay đổi gì |
| [attack_layer.py](../pipeline/attack_layer.py) | Sinh layer ATT&CK Navigator (`attack-navigator/coverage.json`) |
| ai-triage tests | Unit test offline của dịch vụ triage (LLM giả, không mạng) |

## Test offline

Mỗi rule `detections/sigma/**/<name>.yml` có một thư mục [tests/samples/](../tests/samples/)`<name>/` với:

- `match.json` — các event rule **phải** báo động.
- `nomatch.json` — các event rule **không được** báo động.

`test_rules.py` chuyển rule bằng pySigma (backend SQLite), nạp event mẫu vào một bảng SQLite trong bộ nhớ
rồi chạy truy vấn — cùng ý tưởng với Zircolite. Một rule khớp nhầm event lành, hoặc không có mẫu, làm hỏng
build (`--strict`). Nhờ vậy, mỗi rule luôn kèm bằng chứng nó bắt đúng cái cần bắt và bỏ qua cái không cần.

## Build theo tenant

`build_rules.py` sinh, cho mỗi rule, một Kibana ES|QL rule và một Splunk saved search, mỗi cái gắn đúng
phạm vi khách hàng (data stream namespace của Elastic, tiền tố index của Splunk). Override cho từng khách
nằm ở [tenants/](../tenants/)`<tenant>/rules.yml` (bật/tắt, đổi `severity`). Pipeline field-mapping riêng của
lab (ở `pipeline/pipelines/`) sửa những chỗ mapping chuẩn không khớp dữ liệu thật.

## Deploy có cổng chặn

[deploy_elastic.py](../pipeline/deploy_elastic.py) và [deploy_splunk.py](../pipeline/deploy_splunk.py) upsert
rule qua API (Kibana Detection Engine, Splunk REST) và prune rule cũ, dùng id Sigma làm khóa cố định.
Workflow [deploy-detections.yml](../.github/workflows/deploy-detections.yml) chạy chúng trên self-hosted
runner, chỉ khi biến repo `LAB_RUNNER_ENABLED=true`; khóa API/token nằm ở GitHub Secrets, không trong repo.

## Ba điểm kỹ thuật đáng ghi

1. **ES|QL phân biệt hoa thường, Sigma thì không.** Rule viết cho `-enco` bỏ lọt `-EncodedCommand` trên
   Elastic dù test offline vẫn qua. `build_rules.py` bọc mọi phép so khớp chuỗi bằng `to_lower()`, có self-test.
2. **Mapping chuẩn không khớp dữ liệu thật.** `ecs_windows` map `ServiceName` → `service.name`, nhưng sự kiện
   Kerberos 4769 giữ nó ở `winlog.event_data.ServiceName`. Pipeline riêng của lab sửa chỗ này và thêm scope
   index theo tenant cho Splunk.
3. **ATT&CK đổi theo phiên bản.** Ở ATT&CK v20, Defense Evasion tách thành *Stealth* và *Defense Impairment*
   (ví dụ T1562/T1070.001 → T1685/T1685.005); `sigma check` trong CI bắt được tag cũ.

## Kết quả

- 26 rule Sigma (Windows, Linux, web) + rule native ES|QL/SPL, mỗi rule có log mẫu dương và âm.
- Mỗi rule được build thành một Kibana ES|QL rule và một Splunk saved search, scope theo tenant.
- `attack-navigator/coverage.json` phủ **26 kỹ thuật ATT&CK**, sinh lại ở mỗi commit.
- CI xanh ở mỗi push; deploy lên SIEM thật chạy từ runner, có cổng chặn.
