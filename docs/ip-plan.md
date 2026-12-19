# IP plan & quy ước đặt tên — Lab 2 (MSSP)

## Quy ước chung
| Mục | Giá trị |
|---|---|
| Gateway mọi subnet | `.254` (FW02 — OPNsense). `.1` là card ảo của máy host |
| Domain khách hàng A | `lotus.internal`, NetBIOS `LOTUS` |
| Tiền tố hostname | `SOC-` (MSSP), `LR-` (Lotus Retail), `MK-` (Mekong Logistics) |
| Tránh trùng lab 1 (wazuh-soc-lab) | Lab 1 dùng VMnet10–13 và `10.10.x.0/24` → lab 2 dùng **VMnet14–17** và `10.2x.x.0/24`, nên chạy được độc lập |

## Mạng ảo VMware
Tạo tự động bằng [scripts/setup-vmnets-lab2.ps1](../scripts/setup-vmnets-lab2.ps1) (chạy PowerShell **Run as administrator**; thêm `-WhatIf` để xem trước).

| VMnet | Zone | Subnet | Loại | Host adapter | DHCP VMware |
|---|---|---|---|---|---|
| VMnet8 | WAN | NAT mặc định | NAT | có | có |
| VMnet14 | MSSP-SOC | 10.20.30.0/24 | Host-only | **bật** (host = `10.20.30.1`) | tắt |
| VMnet15 | CUST-A Lotus Retail | 10.21.10.0/24 | Host-only | tắt | tắt |
| VMnet16 | CUST-B Mekong Logistics | 10.22.10.0/24 | Host-only | tắt | tắt |
| VMnet17 | ATTACK | 10.20.40.0/24 | Host-only | tắt | tắt |

## Máy ảo
Thư mục VM gợi ý: `Documents\Virtual Machines\LAB2\`. Disk luôn để **thin** (không tick *Allocate all disk space now*).

| Hostname | Zone | IP | OS | vCPU | RAM | Disk | Phase |
|---|---|---|---|---|---|---|---|
| FW02 | tất cả | WAN DHCP · `.254` mỗi zone | OPNsense 26.7 | 1 | 1.5 GB | 16 GB | 1 |
| SOC-ELK01 | SOC | 10.20.30.10 | Ubuntu Server 24.04 + Docker | 4 | 8 GB | 80 GB | 1–2 |
| SOC-SVC01 | SOC | 10.20.30.20 | Ubuntu Server 24.04 (Splunk + MISP) | 2 | 5 GB | 50 GB | 1, 3–4 |
| LR-DC01 | CUST-A | 10.21.10.10 | Windows Server 2022 Eval | 2 | 3 GB | 60 GB | 1 |
| LR-WS01 | CUST-A | 10.21.10.21 | Windows 11 Enterprise Eval | 2 | 3 GB | 64 GB | 1 |
| LR-WS02 | CUST-A | 10.21.10.22 | Windows 11 (tùy chọn, linked clone) | 2 | 3 GB | 64 GB | 6+ |
| MK-WEB01 | CUST-B | 10.22.10.10 | Ubuntu Server 24.04 + Docker | 2 | 2 GB | 25 GB | 1 |
| KALI02 | ATTACK | 10.20.40.10 | Kali Linux (VMware pre-built) | 2 | 2 GB | 40 GB | 6 |
| *Host Windows* | SOC | 10.20.30.1 | Ollama, ai-triage, GitHub runner | — | — | — | 5, 7 |

**Cách dựng:** mỗi VM cài thẳng từ ISO bằng cấu hình không cần thao tác (autounattend / Ubuntu autoinstall), xem [phase-01](phase-01-network-tenants.md). Template + *linked clone* chỉ cân nhắc khi thêm máy cùng loại (LR-WS02).

## Ước tính tài nguyên (máy 32 GB RAM)
| Profile | VM bật | RAM |
|---|---|---|
| Core | FW02, SOC-ELK01, LR-DC01, LR-WS01 | ~16 GB |
| Full SOC | Core + SOC-SVC01 + MK-WEB01 | ~23 GB |
| Attack | Full SOC + KALI02 | ~25 GB |

- **Không chạy cùng lúc với lab 1 (wazuh-soc-lab).** Tắt (hoặc suspend) toàn bộ VM lab 1 trước khi bật lab 2.
- Ollama dùng VRAM của RTX A3000 (6 GB) + ~2 GB RAM host. Khi chạy Phase 7 nên dùng profile Core.
- Disk thực tế: ~85–100 GB nhờ thin disk. Kiểm tra dung lượng trống trước mỗi phase.

## Ma trận firewall (FW02)
| Từ \ Đến | SOC | CUST-A | CUST-B | ATTACK | Internet |
|---|---|---|---|---|---|
| SOC | — | ✅ (quản trị, IR) | ✅ | ❌ | ✅ |
| CUST-A | Chỉ cổng thu log* | — | ❌ (tenant isolation) | ❌ | ✅ |
| CUST-B | Chỉ cổng thu log* | ❌ | — | ❌ | ✅ |
| ATTACK | ❌ | ✅ *(assume breach)* | ✅ (HTTP/HTTPS) | — | ✅ |

\*Cổng thu log: Elasticsearch `9200`, Fleet Server `8220`, Splunk forwarder `9997`, Splunk deployment server `8089`.

> **Tenant isolation** là yêu cầu cốt lõi của MSSP: khách hàng A không bao giờ thấy mạng hay dữ liệu của khách hàng B. Thể hiện ở 3 tầng: firewall (bảng trên), Kibana Spaces + role (Phase 2), Splunk index + role (Phase 3).
