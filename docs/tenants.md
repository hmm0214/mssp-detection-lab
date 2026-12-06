# Hồ sơ khách hàng (tenant)

Hai công ty **hư cấu**, được MSSP giám sát 24/7. Mỗi khách hàng có hạ tầng, rủi ro và SLA khác nhau, để luyện cách một MSSP thật xử lý nhiều khách cùng lúc.

## Khách hàng A — Lotus Retail
| Mục | Nội dung |
|---|---|
| Ngành | Bán lẻ, ~50 nhân viên văn phòng + chuỗi cửa hàng |
| Hạ tầng trong lab | AD `lotus.internal` (LR-DC01), máy trạm Windows 11 (LR-WS01, LR-WS02) |
| Tài sản quan trọng | Domain Controller, tài khoản Domain Admin, dữ liệu phòng Finance |
| Rủi ro chính | Phishing → mã độc, đánh cắp credential, lateral movement, ransomware |
| Log source | Windows Security, Sysmon, PowerShell 4104, Elastic Defend, DNS của DC |
| Gói dịch vụ | **Premium**: giám sát 24/7, MSSP được phép cô lập máy (host isolation) sau khi khách xác nhận |
| Liên hệ khẩn | IT Manager (giả lập) — gọi điện với sự cố P1 |
| Code tenant | `lotus` (dùng trong tên index, Space, tag) |

## Khách hàng B — Mekong Logistics
| Mục | Nội dung |
|---|---|
| Ngành | Vận tải, có cổng web tra cứu đơn hàng cho khách |
| Hạ tầng trong lab | Ubuntu + Docker (MK-WEB01): nginx reverse proxy → OWASP Juice Shop |
| Tài sản quan trọng | Web app công khai, database khách hàng |
| Rủi ro chính | Web exploit (SQLi, XSS, path traversal), brute-force đăng nhập, webshell, container escape |
| Log source | nginx access/error, auditd, journald, Docker, Elastic Agent (Linux) |
| Gói dịch vụ | **Standard**: giám sát 8x5 + alert P1 ngoài giờ, chỉ thông báo, khách tự xử lý |
| Liên hệ khẩn | DevOps lead (giả lập) — email/chat |
| Code tenant | `mekong` |

## SLA (Service Level Agreement)
| Mức | Ví dụ | Thời gian phản hồi (triage xong) | Thông báo khách |
|---|---|---|---|
| **P1 – Critical** | Ransomware, Domain Admin bị chiếm, webshell | 15 phút | Gọi điện ngay + báo cáo sơ bộ trong 1 giờ |
| **P2 – High** | Mã độc trên 1 máy, credential dumping, SQLi thành công | 30 phút | Email/chat trong 1 giờ |
| **P3 – Medium** | Brute-force thất bại, scan từ Internet | 4 giờ | Tổng hợp trong báo cáo ngày |
| **P4 – Low** | Vi phạm chính sách, thông tin | 1 ngày làm việc | Báo cáo tháng |

Standard (Mekong) ngoài giờ chỉ đảm bảo SLA cho P1.

## Ma trận log source → SIEM
| Log | Tenant | Agent | Elastic | Splunk |
|---|---|---|---|---|
| Windows Security / System | lotus | Elastic Agent + Splunk UF | `logs-system.*` (namespace `lotus`) | `index=lotus_win` |
| Sysmon | lotus | Elastic Agent + Splunk UF | `logs-windows.sysmon_operational-lotus` | `index=lotus_sysmon` |
| Elastic Defend | lotus | Elastic Agent | `logs-endpoint.*-lotus` | — |
| nginx | mekong | Elastic Agent + Splunk UF | `logs-nginx.*-mekong` | `index=mekong_web` |
| auditd / journald | mekong | Elastic Agent | `logs-auditd*-mekong` | `index=mekong_linux` |
| OPNsense firewall | MSSP | syslog | `logs-pfsense.*-mssp` | `index=mssp_net` |

**Namespace** của Elastic data stream = code tenant → một Space chỉ thấy dữ liệu của tenant đó.
