# Phase 3 — Splunk Enterprise (second SIEM)

**Mục tiêu:** cùng dữ liệu của cả 2 khách hàng được thu vào Splunk song song với Elastic, tách theo tenant, với cùng bộ rule (Sigma) cộng thêm rule SPL viết tay. Mục đích: minh họa vận hành đa-SIEM của một MSSP và so sánh SPL với ES|QL trên cùng một tập log.


**Máy:** SOC-SVC01 (10.20.30.20). **Cần trước:** Phase 1 (mạng, tenant) và các host đã dựng ở Phase 2. **RAM:** SOC-SVC01 4 GB; các host khách đã chạy sẵn.

> Không dùng add-on Splunkbase (Splunk Add-on for Microsoft Windows, Sysmon TA…) vì tải add-on cần đăng nhập Splunkbase. Thay vào đó một app `mssp_extractions` tự trích field từ XML lúc tìm kiếm — xem Bước 2.

---

## Bước 1 — Splunk Enterprise trên SOC-SVC01

Cài từ gói `.deb` (không dùng Docker để có boot-start systemd thật như môi trường production nhỏ):

```bash
sudo dpkg -i splunk-*.deb
# user-seed.conf đặt mật khẩu admin trước lần khởi động đầu (không hỏi tương tác)
sudo -u splunk /opt/splunk/bin/splunk start --accept-license --no-prompt
# boot-start bằng systemd, chạy dưới user splunk (không phải root)
sudo /opt/splunk/bin/splunk enable boot-start -user splunk -systemd-managed 1
sudo systemctl start Splunkd
```

Script `scripts/splunk-setup.py install` làm toàn bộ việc này qua SSH, rồi:
- **License:** tải file developer license lên `/opt/splunk-install/`, `POST /services/licenser/licenses` với `name=<đường dẫn>`, xóa file, restart. (Thêm license qua REST phải trỏ tới file trên máy, không gửi nội dung trong payload.)
- **Nhận log:** bật cổng `9997` (receiving) để Universal Forwarder đẩy dữ liệu vào.
- **Token auth:** bật để pipeline CI deploy rule qua REST bằng Bearer token thay cho mật khẩu.

| Lệnh | Việc |
|---|---|
| `python scripts/splunk-setup.py install` | dpkg, mật khẩu admin, boot-start systemd (user `splunk`), license, receiving 9997, token auth |
| `python scripts/splunk-setup.py apps` | cài 3 app (index, role, extraction) + dashboard, restart |
| `python scripts/splunk-setup.py users` | tạo user tenant + token CI (lưu `.env`) |
| `python scripts/splunk-setup.py tls` | CA phòng lab + chứng chỉ cho splunkd (8089) và Splunk Web (8000) |

## Bước 2 — Index, trích xuất field, role (app đóng gói)

Ba app cài vào `/opt/splunk/etc/apps`, cấu hình trong [configs/splunk](../configs/splunk):

**`mssp_indexes`** — 5 index tách theo tenant và loại nguồn: `lotus_win`, `lotus_sysmon`, `mekong_web`, `mekong_linux`, `mssp_net`.

**`mssp_extractions`** — trích field từ XML lúc tìm kiếm, thay cho add-on. Universal Forwarder đẩy Windows Event Log ở dạng XML (`renderXml = true`); `transforms.conf` dùng regex biến mỗi `<Data Name='X'>v</Data>` thành field `X`, `<EventID>` thành `EventCode`, cùng `Computer`/`Channel`. Nhờ vậy rule Sigma dựa trên `EventID`/tên field chạy được mà không cần TA. Metadata `export = system` để mọi app, mọi dashboard dùng được các field này.

- Windows sourcetype được đặt cố định `XmlWinEventLog` (nếu để Splunk tự suy ra thành `XmlWinEventLog:<channel>` thì props không khớp). Source vẫn là `WinEventLog:Security` / `WinEventLog:Microsoft-Windows-Sysmon/Operational`, đúng như `logsource` của rule Sigma — không phải viết lại rule.
- Sysmon for Linux ghi XML với dấu nháy kép, Windows dùng nháy đơn; regex nhận cả hai (`['"]`).

**`mssp_roles`** — tách tenant bằng index (chi tiết ở Bước 4).

## Bước 3 — Universal Forwarder trên các host khách

| Host | Cài | Nguồn vào Splunk |
|---|---|---|
| LR-DC01, LR-WS01 (Windows) | UF qua MSI, app `mssp_lotus_inputs` | Security, System, PowerShell/Operational, Sysmon/Operational (XML) |
| MK-WEB01 (Ubuntu) | UF qua `.deb` + Sysmon for Linux | nginx access, `/var/log/audit`, `/var/log/secure`, `/var/log/sysmon.log` |

Script `scripts/install-splunk-uf.py` cài UF và nguồn cho từng host. Vài điểm vận hành:
- **UF 10 chạy bằng user không đặc quyền `splunkfwd`.** Để đọc được `/var/log/audit`, đặt `log_group = adm` cho auditd và cho `splunkfwd` vào nhóm `adm`. Lần khởi động đầu phải chạy ngoài systemd với `--accept-license` (nếu không unit thoát mã 10), rồi mới `enable boot-start -user splunkfwd`.
- **Sysmon for Linux** (gói `sysmonforlinux` từ packages.microsoft.com) ghi qua rsyslog ra `/var/log/sysmon.log`, thu với sourcetype `sysmon:linux` — cho log tiến trình Linux tương đương Sysmon trên Windows.
- Cổng `9997` (UF → indexer) ở lab này là plaintext trong phân đoạn SOC; đây là giới hạn đã biết, production nên bật TLS cho cả 9997.

## Bước 4 — Tách tenant, user, deploy rule

**Tách tenant bằng index + role.** `srchIndexesAllowed` trong Splunk **cộng dồn** qua các role kế thừa: role mặc định `user` cho `srchIndexesAllowed = *`, nên một role khách nếu `importRoles = user` sẽ thừa hưởng `*` và thấy được cả tenant khác. Vì vậy hai role khách **không kế thừa `user`** mà liệt kê thẳng các capability tìm kiếm cần dùng, và giới hạn `srchIndexesAllowed` về đúng một tenant. Role `mssp_analyst` (SOC thấy mọi tenant) vẫn kế thừa `user`.

| Role | Index được tìm | User |
|---|---|---|
| `mssp_analyst` | `lotus_*;mekong_*;mssp_*` | analyst1 |
| `customer_lotus` | `lotus_*` | lotus_viewer |
| `customer_mekong` | `mekong_*` | mekong_viewer |

**Deploy rule.** Cùng nguồn Sigma như Elastic, `pipeline/build_rules.py` dựng mỗi rule thành một saved-search alert của Splunk; `pipeline/deploy_splunk.py` đẩy lên qua REST bằng token, xác minh chứng chỉ 8089 bằng CA phòng lab (`SPLUNK_CA`). Ngoài 19 rule Sigma còn 2 rule SPL viết tay cho thứ Sigma khó diễn đạt (đếm distinct theo nguồn):

- **Password Spraying** (T1110.003): một nguồn thất bại đăng nhập với ≥ 8 tài khoản khác nhau trong 10 phút — [detections/spl/password_spraying.spl](../detections/spl/password_spraying.spl).
- **Content Discovery** (T1595.003): một client truy vấn ≥ 20 đường dẫn khác nhau trong thời gian ngắn (dò thư mục / scanner), bất kể HTTP status — portal Mekong là SPA nên trả 200 cho cả path không tồn tại — [detections/spl/web_path_scan.spl](../detections/spl/web_path_scan.spl).

## Bước 5 — Dashboard SOC overview

[configs/splunk/dashboard-soc-overview.xml](../configs/splunk/dashboard-soc-overview.xml): events theo index 60 phút, ingest theo tenant/nguồn, alert đã kích hoạt 24h, tín hiệu đăng nhập thất bại theo nguồn (spray), tín hiệu request web, top tiến trình Windows/Linux. Cài vào app `search`, mọi role đọc được (analyst thấy cả hai tenant; viewer chỉ thấy số của tenant mình nhờ ràng buộc index).

---

## Kết quả triển khai

| Kiểm tra | Kết quả |
|---|---|
| Splunk 10.9.0.3 chạy bằng user `splunk` dưới systemd unit `Splunkd`; developer license, KV store ready, receiving 9997 | ✅ |
| 5 index tenant: lotus_win, lotus_sysmon, mekong_web, mekong_linux, mssp_net | ✅ |
| UF trên LR-DC01, LR-WS01 (service Running) và MK-WEB01 (active, user `splunkfwd`, đọc được audit.log + sysmon.log) | ✅ |
| Dữ liệu vào đủ 4 index có nguồn: Sysmon XML, Security/System/PowerShell, nginx, linux_audit/secure/sysmon:linux | ✅ |
| Trích field: EventCode (Sysmon 1/11/13…, Security 4624/4634/4672/4769/4776), Image, Computer, Channel | ✅ |
| 21 saved-search alert (19 Sigma + 2 SPL viết tay), đều scheduled, không cái nào disabled | ✅ |
| TLS: splunkd 8089 và Splunk Web 8000 dùng chứng chỉ ký bởi CA phòng lab; REST của pipeline xác minh bằng CA | ✅ |
| SOC overview dashboard — analyst1 và cả 2 viewer đều đọc được view | ✅ |

### Kiểm chứng phát hiện (chạy tấn công trong lab)

| Tấn công (chỉ vào máy trong lab) | Phát hiện |
|---|---|
| `powershell -enc` và `-EncodedCommand` trên LR-WS01 | Alert *PowerShell Launched With Encoded Command* |
| SQL injection, path traversal, User-Agent `sqlmap/…` tới MK-WEB01 | Alert *SQL Injection Patterns…*, *Path Traversal Attempt…*, *Known Attack Tool User-Agent* |
| Dò ~50 đường dẫn từ một client tới portal Mekong | Rule SPL *Content Discovery* → 1 nguồn, 55 path |
| Password spraying từ LR-WS01 vào DC (10 tài khoản, mật khẩu sai) | Rule SPL *Password Spraying* → 1 nguồn 10.21.10.21, 10 user thất bại |
| 5 alert tự kích hoạt theo lịch trong 24h | PowerShell encoded, Content Discovery, Known Attack Tool UA, Path Traversal, SQL Injection |
| Tách tenant: `mekong_viewer` tìm `index=lotus_*` | 0 bản ghi (mekong_* = 9 795); `lotus_viewer` tìm `index=mekong_*` = 0 |

## Lệch so với hướng dẫn và lỗi gặp

| Vấn đề | Xử lý |
|---|---|
| Không dùng add-on Splunkbase (tải cần đăng nhập) | App `mssp_extractions` tự trích field từ XML lúc tìm kiếm |
| Windows sourcetype tự thành `XmlWinEventLog:<channel>`, lệch props | Đặt cố định `sourcetype = XmlWinEventLog` trong inputs của UF |
| `splunk stop` chạy bằng root bị từ chối; UF 10 dùng user `splunkfwd` | Khởi động đầu bằng đúng user, `enable boot-start -user <user>`, tắt unit trước lần chạy đầu |
| Tạo token trả 503 "KVStore is not ready" (KV store khởi động chậm sau restart) | Chờ `/services/kvstore/status` = ready rồi mới gọi |
| `srchIndexesAllowed` cộng dồn: role khách kế thừa `user` (=`*`) thấy cả tenant khác | Role khách không kế thừa `user`, liệt kê capability tường minh, giới hạn index |
| Portal Mekong (SPA) trả 200 cho path không tồn tại → rule dựa 404 không khớp | Rule content-discovery đếm số đường dẫn distinct, không phụ thuộc status |
| Thêm license qua REST với payload thất bại | Tải file license lên máy rồi `POST name=<đường dẫn>` |
