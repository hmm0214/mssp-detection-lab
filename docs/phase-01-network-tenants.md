# Phase 1 — Mạng + hạ tầng 2 khách hàng

**Mục tiêu:** dựng firewall tách 4 zone, AD `lotus.internal` cho khách hàng A, web portal cho khách hàng B, và 2 máy chủ SOC sẵn sàng cho Phase 2.
**Tham chiếu:** [ip-plan.md](ip-plan.md) · [tenants.md](tenants.md)
**Trước khi bắt đầu:** tắt các VM khác trên host để đủ RAM (xem [ip-plan.md](ip-plan.md)).

## Kết quả triển khai (2026-12-19) ✅

Toàn bộ Phase 1 dựng bằng dòng lệnh, không thao tác GUI VMware: `.vmx` + đĩa thin do [scripts/lab2vm.py](../scripts/lab2vm.py) tạo, VM chạy `nogui`, màn hình điều khiển qua VNC (chỉ nghe 127.0.0.1).

| Máy | Zone / IP | Cách dựng | Snapshot |
|---|---|---|---|
| FW02 (OPNsense 26.7) | WAN NAT · SOC/LOTUS/MEKONG/ATTACK `.254` | Cài qua VNC; cấu hình sinh bằng [fw02-build-config.py](../scripts/fw02-build-config.py), nạp bằng [fw02.py](../scripts/fw02.py) | `FW02 - phase1 verified` |
| SOC-ELK01 | SOC 10.20.30.10 | Ubuntu autoinstall ([user-data.tpl](../configs/ubuntu/user-data.tpl) + [build-ubuntu-seed.py](../scripts/build-ubuntu-seed.py)) | `SOC-ELK01 - phase1 base` |
| SOC-SVC01 | SOC 10.20.30.20 | Ubuntu autoinstall | `SOC-SVC01 - phase1 base` |
| MK-WEB01 | MEKONG 10.22.10.10 | Ubuntu autoinstall + docker compose (Juice Shop sau nginx) | `MK-WEB01 - portal up` |
| LR-DC01 | LOTUS 10.21.10.10 | Windows Server 2022 không cần thao tác ([configs/lr-dc01](../configs/lr-dc01)), promote `lotus.internal`, 54 user + 5 điểm yếu | `LR-DC01 - promoted + populated` |
| LR-WS01 | LOTUS 10.21.10.21 | Windows 11 không TPM ([configs/lr-ws01](../configs/lr-ws01)), tự join domain vào `OU=Workstations,OU=Corp` | `LR-WS01 - domain joined` |

Cấu hình firewall đã làm sạch: [configs/opnsense/fw02-phase1.xml](../configs/opnsense/fw02-phase1.xml). Máy quản trị (10.20.30.1) có route `10.20.0.0/14 → 10.20.30.254` để quản lý các zone khách hàng qua FW02 ([labps.py](../scripts/labps.py) WinRM, [labssh.py](../scripts/labssh.py) SSH; WinRM trên máy Lotus chỉ mở cho 10.20.30.0/24).

### Kiểm chứng
[scripts/verify-phase1.py](../scripts/verify-phase1.py) chạy bảng kiểm chứng cuối trang: **10/10 PASS**. Luồng bị chặn được xác nhận bằng log FW02, không chỉ bằng kết nối thất bại.

| Kiểm tra | Kết quả |
|---|---|
| Máy quản trị → GUI FW02 | PASS |
| LR-WS01 → Internet 443 | PASS |
| LR-WS01 tìm thấy DC (`nltest`) | PASS (`LR-DC01.lotus.internal`) |
| LR-DC01 có ≥ 50 user | PASS (57) |
| LOTUS → collector SOC :9200 không bị chặn | PASS |
| **Tenant isolation LOTUS → MEKONG :80** | PASS: bị chặn, có dòng block trong log FW02 |
| LOTUS → SSH SOC | PASS (bị chặn) |
| Portal Mekong trên MK-WEB01 | PASS (200) |
| **Tenant isolation MEKONG → LOTUS DC :389** | PASS (bị chặn) |
| SOC → portal Mekong | PASS (200) |

Log nginx của MK-WEB01 ghi đúng IP nguồn thật của client (`10.20.30.1`); chỉ request từ chính máy (localhost qua docker-proxy) mới hiện IP gateway Docker.

### Khác với thiết kế ban đầu
- **Không dùng template + linked clone.** Mỗi VM cài thẳng từ ISO bằng cấu hình không cần thao tác: với 3 máy Ubuntu và 2 máy Windows khác loại, template tiết kiệm ít đĩa mà thêm rủi ro clone (machine-id, SID). Template Win11 sẽ cân nhắc khi thêm LR-WS02.
- FW02 cài với 3 GB RAM (trình cài OPNsense yêu cầu), chạy ở 1,5 GB.
- Chưa bật DHCP trên FW02: mọi máy dùng IP tĩnh.
- `vm.max_map_count` không cần đặt: Ubuntu 24.04 mặc định 1048576 (Elasticsearch cần ≥ 262144).

### Lỗi gặp & cách xử lý
| Lỗi | Nguyên nhân | Cách xử lý |
|---|---|---|
| VMnet14–17 tạo ra nhưng không có subnet | `$nets[14]` trên `[ordered]` dictionary là chỉ số **vị trí**, trả về `$null` | Duyệt `GetEnumerator()` trong [setup-vmnets-lab2.ps1](../scripts/setup-vmnets-lab2.ps1) |
| Đăng nhập web FW02 sai mật khẩu, console vẫn vào được | VNC của VMware gửi keysym không kèm Shift: chữ hoa và `!@#%` thành chữ thường/số, sai giống nhau ở cả lúc đặt và lúc nhập | `type_text()` giữ Shift; đặt lại mật khẩu root (console mục 3) |
| Nạp config báo "CSRF token not found" (lúc được lúc không) | Token ngẫu nhiên có `-`/`_`, regex dự phòng chỉ nhận chữ-số | Regex nhận `[A-Za-z0-9_-]` |
| Tải config/log FW02 bị cụt | Phản hồi chunked lớn bị cắt | Tải lại tới khi parse được; đọc log tối đa 100 dòng |
| Không thấy dòng block trong log | Log ngập lượt pass mặc định của chính firewall (DNS/NTP), 100 dòng chỉ vài giây | `nologdefaultpass`: vẫn log mọi lượt chặn, bỏ log pass mặc định |
| Ubuntu autoinstall dừng | Thiếu tham số `autoinstall` trên kernel → hỏi "Continue with autoinstall?" | Gõ `yes` qua VNC |

---

## Bước 1 — Tạo mạng ảo VMnet14–17

PowerShell **Run as administrator** (đóng Virtual Network Editor nếu đang mở):
```powershell
cd <repo>\scripts
Set-ExecutionPolicy -Scope Process Bypass
.\setup-vmnets-lab2.ps1 -WhatIf     # xem trước sẽ tạo gì
.\setup-vmnets-lab2.ps1             # tạo thật
ipconfig | findstr /C:"VMnet14" /C:"10.20.30.1"
```
Phải thấy *VMware Network Adapter VMnet14* với IP `10.20.30.1`. Mở **Edit → Virtual Network Editor** kiểm tra: VMnet14–17 là Host-only, **DHCP tắt**, chỉ VMnet14 có host adapter.

> Làm bằng tay (nếu script lỗi): giống lab 1 (wazuh-soc-lab) Phase 1 Bước 1, thay số VMnet và subnet theo [ip-plan.md](ip-plan.md).

## Bước 2 — FW02 (OPNsense)

### 2.1 Tạo VM
New VM → Custom → Guest OS **Other → FreeBSD 14 64-bit** → tên `FW02`, thư mục `Documents\Virtual Machines\LAB2\FW02` → 1 vCPU, 1.5 GB RAM, 16 GB disk → ISO `Downloads\soclab-iso\OPNsense-26.7-dvd-amd64.iso`.

Thêm đủ 5 card mạng, **đúng thứ tự**:

| Card | Network | OPNsense | Vai trò |
|---|---|---|---|
| 1 | NAT (VMnet8) | em0 | WAN |
| 2 | Custom VMnet14 | em1 | LAN → đổi tên **SOC** |
| 3 | Custom VMnet15 | em2 | OPT1 → **LOTUS** |
| 4 | Custom VMnet16 | em3 | OPT2 → **MEKONG** |
| 5 | Custom VMnet17 | em4 | OPT3 → **ATTACK** |

### 2.2 Cài đặt
Các bước cài:
1. Boot → `installer` / `opnsense` → Install UFS → đặt mật khẩu root → Reboot, gỡ ISO.
2. Console: **1) Assign interfaces** — WAN `em0`, LAN `em1`, optional `em2 em3 em4`. **2) Set interface IP** — LAN `10.20.30.254/24`, không DHCP, không IPv6.
3. Trình duyệt Windows: `https://10.20.30.254` → wizard: hostname `fw02`, domain `mssp.internal`, DNS `1.1.1.1`; WAN **bỏ tick Block RFC1918**.

### 2.3 Interfaces
| Interface | Description | IPv4 |
|---|---|---|
| LAN | `SOC` | 10.20.30.254/24 |
| OPT1 | `LOTUS` | 10.21.10.254/24 |
| OPT2 | `MEKONG` | 10.22.10.254/24 |
| OPT3 | `ATTACK` | 10.20.40.254/24 |

DHCP (Services → Dnsmasq DNS & DHCP hoặc ISC DHCPv4): bật cho LOTUS, MEKONG, ATTACK, dải `.100–.200`. LOTUS dùng DNS `10.21.10.10` (LR-DC01).

### 2.4 Aliases
**Firewall → Aliases:**
| Alias | Type | Nội dung |
|---|---|---|
| `RFC1918` | Network | `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16` |
| `SOC_COLLECTORS` | Host | `10.20.30.10, 10.20.30.20` |
| `LOG_PORTS` | Port | `9200, 8220, 9997, 8089` |
| `WEB_PORTS` | Port | `80, 443` |

### 2.5 Rules (đọc từ trên xuống)
*LOTUS*
1. Pass TCP → `SOC_COLLECTORS` port `LOG_PORTS`
2. Pass any → `RFC1918` **Invert** (Internet)
3. *(mặc định chặn còn lại — gồm cả MEKONG và SOC)*

*MEKONG*
1. Pass TCP → `SOC_COLLECTORS` port `LOG_PORTS`
2. Pass any → `RFC1918` Invert

*SOC* (LAN)
1. **Block** any → `ATTACK net` (đặt trên cùng)
2. Giữ rule mặc định *allow LAN to any*

*ATTACK*
1. Block → `SOC net`
2. Pass TCP → `MEKONG net` port `WEB_PORTS`
3. Pass any → `LOTUS net` *(assume breach — attacker đã vào mạng khách hàng A)*
4. Pass any → `RFC1918` Invert

> ✍️ Lab journal: vì sao LOTUS → MEKONG bị chặn dù cả hai đều là "khách hàng của mình"? (Tenant isolation: sự cố của khách này không được lan sang khách khác; cũng là yêu cầu hợp đồng/pháp lý của MSSP.)

Snapshot **FW02 – zones+rules**. Backup config (**System → Configuration → Backups**) → `configs/opnsense/fw02-phase1.xml` (xóa dòng hash mật khẩu trước khi commit).

## Bước 3 — Tạo 3 VM template

Ý tưởng: cài OS **một lần**, "generalize" để xóa danh tính máy, rồi tạo **linked clone** cho từng máy thật. Linked clone chỉ lưu phần khác biệt → tiết kiệm hàng chục GB.

> ⚠️ Linked clone chỉ tạo được khi template **đã tắt** và **có snapshot**. Không bao giờ xóa/sửa template sau khi đã clone (clone sẽ hỏng). Muốn cập nhật template → tạo snapshot mới, clone từ snapshot mới.

### 3.1 TPL-UBUNTU2404
1. New VM → Ubuntu 64-bit → 2 vCPU, 2 GB, 25 GB (thin) → ISO `ubuntu-24.04.5-live-server-amd64.iso` → NIC **NAT** (để tải gói khi cài).
2. Cài Ubuntu Server: user `labadmin`, tick **Install OpenSSH server**, không chọn snap nào.
3. Sau khi boot:
   ```bash
   sudo apt update && sudo apt -y full-upgrade
   sudo apt -y install open-vm-tools curl jq ca-certificates docker.io docker-compose-v2
   sudo usermod -aG docker labadmin
   sudo apt clean && sudo shutdown now
   ```
4. Snapshot **base-2026-12**. Đổi NIC về *Custom VMnet14* (clone sẽ đổi lại tùy zone).

### 3.2 TPL-WS2022
1. New VM → Windows Server 2022 → 2 vCPU, 3 GB, 60 GB → ISO `WinServer2022-Eval.iso` → NIC **NAT**.
2. Cài **Standard Evaluation (Desktop Experience)**, đặt mật khẩu Administrator. Cài **VMware Tools** → reboot.
3. (Tùy chọn) Windows Update một lượt.
4. Generalize — CMD Admin:
   ```cmd
   C:\Windows\System32\Sysprep\sysprep.exe /generalize /oobe /shutdown
   ```
5. Máy tự tắt → snapshot **sysprepped-2026-12**.

### 3.3 TPL-WIN11 (không dùng TPM để clone được)
VMware bắt buộc **mã hóa VM** nếu thêm TPM ảo, và VM mã hóa không tạo linked clone được (giống `WIN11-ENDPT01` của lab 1 (wazuh-soc-lab)). Trong lab ta **bỏ qua kiểm tra TPM** của bộ cài — chỉ làm vậy với VM lab.

1. New VM → Windows 11 x64 → khi VMware hỏi mã hóa/TPM, **không** thêm TPM → 2 vCPU, 4 GB (lúc cài), 64 GB → ISO `26300…CLIENTENTERPRISEEVAL…iso` → **ngắt mạng** (bỏ tick *Connected* ở NIC) để setup không đòi tài khoản Microsoft.
2. Màn hình cài đầu tiên báo *This PC can't run Windows 11* → bấm **Shift+F10** → gõ `regedit`:
   - Tạo key `HKEY_LOCAL_MACHINE\SYSTEM\Setup\LabConfig`
   - Trong đó tạo 3 giá trị DWORD = `1`: `BypassTPMCheck`, `BypassSecureBootCheck`, `BypassRAMCheck`
   - Đóng regedit, bấm Back rồi Next lại.
3. Cài bản **Windows 11 Enterprise Evaluation**. Ở bước tài khoản chọn **Sign-in options → Domain join instead** → tạo user local `labadmin`.
4. Cài VMware Tools → reboot. Không cài thêm app nào.
5. Generalize:
   ```cmd
   C:\Windows\System32\Sysprep\sysprep.exe /generalize /oobe /shutdown
   ```
   Nếu báo lỗi *package … was installed for a user but not provisioned* → mở `C:\Windows\System32\Sysprep\Panther\setupact.log`, tìm tên package, chạy PowerShell Admin: `Get-AppxPackage <tên> | Remove-AppxPackage`, rồi chạy lại sysprep.
6. Giảm RAM về 3 GB, snapshot **sysprepped-2026-12**.

### 3.4 Tạo linked clone
Chuột phải template → **Manage → Clone** → *An existing snapshot* (chọn snapshot ở trên) → **Create a linked clone** → đặt tên & thư mục theo bảng:

| Clone | Từ template | NIC sau khi clone |
|---|---|---|
| SOC-ELK01 | TPL-UBUNTU2404 | VMnet14 · sửa RAM **8 GB**, 4 vCPU, mở rộng disk lên **80 GB** |
| SOC-SVC01 | TPL-UBUNTU2404 | VMnet14 · RAM **5 GB**, disk **50 GB** |
| MK-WEB01 | TPL-UBUNTU2404 | VMnet16 · giữ 2 GB |
| LR-DC01 | TPL-WS2022 | VMnet15 · 3 GB |
| LR-WS01 | TPL-WIN11 | VMnet15 · 3 GB |

> Mở rộng disk của linked clone: VM Settings → Hard Disk → **Expand** (VM phải tắt). Sau đó trong Ubuntu: `sudo growpart /dev/sda 3 && sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv` (kiểm tra tên bằng `lsblk` trước).

## Bước 4 — Máy chủ SOC (chuẩn bị cho Phase 2–4)

Copy [scripts/ubuntu-clone-init.sh](../scripts/ubuntu-clone-init.sh) vào VM (dán nội dung qua `nano`, hoặc tạm bật NAT rồi `git clone` repo). Trên **SOC-ELK01**:
```bash
sudo bash ubuntu-clone-init.sh SOC-ELK01 10.20.30.10/24 10.20.30.254 1.1.1.1
# Elasticsearch cần tham số kernel này
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-elastic.conf && sudo sysctl --system
docker run --rm hello-world
```
Trên **SOC-SVC01**:
```bash
sudo bash ubuntu-clone-init.sh SOC-SVC01 10.20.30.20/24 10.20.30.254 1.1.1.1
docker run --rm hello-world
```
Từ Windows kiểm tra: `ssh labadmin@10.20.30.10` và `ssh labadmin@10.20.30.20` vào được (host có card VMnet14). Từ giờ quản trị 2 máy này bằng SSH trong VS Code/Terminal cho tiện.

Snapshot cả hai: **… – phase1 base**.

## Bước 5 — Khách hàng A: LR-DC01 (AD `lotus.internal`)

Bật LR-DC01 → hoàn tất OOBE (chọn ngôn ngữ, đặt mật khẩu Administrator). PowerShell Admin:
```powershell
Get-NetAdapter     # tên card, thường "Ethernet0"
New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress 10.21.10.10 -PrefixLength 24 -DefaultGateway 10.21.10.254
Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ServerAddresses 1.1.1.1
Rename-Computer -NewName LR-DC01 -Restart
```
Sau reboot:
```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName "lotus.internal" -DomainNetbiosName "LOTUS" -InstallDns -Force
```
Sau khi tự reboot, đăng nhập `LOTUS\Administrator`:
```powershell
Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ServerAddresses 127.0.0.1
Add-DnsServerForwarder -IPAddress 1.1.1.1, 8.8.8.8
Resolve-DnsName google.com
```
Snapshot **LR-DC01 – promoted**.

Tạo user/phòng ban + điểm yếu cố ý: copy [scripts/ad-populate.ps1](../scripts/ad-populate.ps1) vào LR-DC01 (kéo-thả qua VMware Tools):
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\ad-populate.ps1 -Seed 2026      # seed khác lab 1 (wazuh-soc-lab) → bộ tên khác
```
Script tạo OU `Corp`, ~50 user ở 6 phòng ban bán lẻ (IT, HR, Finance, StoreOps, Warehouse, Ecommerce) và 5 điểm yếu cố ý (Kerberoasting, AS-REP roasting, Domain Admin yếu, mật khẩu trong description, password spraying). Mật khẩu ở `lab-credentials.csv` — **không commit** (đã có trong `.gitignore`).

Snapshot **LR-DC01 – populated**.

## Bước 6 — Khách hàng A: LR-WS01

Bật LR-WS01 → OOBE → tạo user local `labadmin`. PowerShell Admin:
```powershell
New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress 10.21.10.21 -PrefixLength 24 -DefaultGateway 10.21.10.254
Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ServerAddresses 10.21.10.10
Rename-Computer -NewName LR-WS01 -Restart
```
Sau reboot:
```powershell
Add-Computer -DomainName lotus.internal -Credential LOTUS\Administrator `
  -OUPath "OU=Workstations,OU=Corp,DC=lotus,DC=internal" -Restart
```
Đăng nhập bằng một user trong `lab-credentials.csv` (dạng `LOTUS\ten.ho`). Snapshot **LR-WS01 – domain joined**.

## Bước 7 — Khách hàng B: MK-WEB01

```bash
sudo bash ubuntu-clone-init.sh MK-WEB01 10.22.10.10/24 10.22.10.254 1.1.1.1
sudo apt -y install auditd
sudo mkdir -p /var/log/mekong-nginx /opt/mekong
```
Copy 2 file [docker-compose.yml](../tenants/mekong-logistics/web-stack/docker-compose.yml) và [nginx.conf](../tenants/mekong-logistics/web-stack/nginx.conf) vào `/opt/mekong`, rồi:
```bash
cd /opt/mekong && sudo docker compose up -d
curl -sI http://localhost | head -1         # HTTP/1.1 200 OK
tail -2 /var/log/mekong-nginx/access.log   # có dòng log của request vừa rồi
```
Snapshot **MK-WEB01 – portal up**.

---

## ✅ Kiểm chứng Phase 1
| Kiểm tra | Lệnh / cách | Kết quả mong đợi |
|---|---|---|
| Host vào GUI firewall | Trình duyệt: `https://10.20.30.254` | Trang login OPNsense |
| SSH vào máy SOC | `ssh labadmin@10.20.30.10` | Vào được |
| LR-WS01 ra Internet | `Test-NetConnection 1.1.1.1 -Port 443` | `TcpTestSucceeded : True` |
| Domain hoạt động | Trên LR-WS01: `nltest /dsgetdc:lotus.internal` | Trả về `LR-DC01` |
| User đã tạo | Trên LR-DC01: `(Get-ADUser -Filter *).Count` | ≥ 50 |
| Lotus → collector được phép | LR-WS01: `Test-NetConnection 10.20.30.10 -Port 9200` | Firewall cho qua (*TcpTestSucceeded* False là bình thường vì chưa cài Elasticsearch, nhưng **không** thấy dòng block trong log FW02) |
| **Tenant isolation** | LR-WS01: `Test-NetConnection 10.22.10.10 -Port 80` | **Thất bại**; FW02 Live View có dòng block LOTUS → MEKONG |
| Lotus không vào SSH SOC | LR-WS01: `Test-NetConnection 10.20.30.10 -Port 22` | Thất bại |
| Web portal | MK-WEB01: `curl -sI http://localhost` | `200 OK` |
| Từ SOC xem web khách B | Trình duyệt Windows: `http://10.22.10.10` | Trang Juice Shop (SOC được vào mọi zone khách hàng) |

## 📦 Deliverable cho repo
- [ ] Ảnh chụp: Virtual Network Editor, OPNsense Interfaces + Rules (4 tab), cây linked clone trong VMware, ADUC với OU `Corp`
- [ ] Ảnh FW02 Live View với dòng **block LOTUS → MEKONG** (bằng chứng tenant isolation — rất đáng đưa vào README)
- [ ] `configs/opnsense/fw02-phase1.xml` (đã làm sạch)
- [ ] Lab journal: lỗi gặp và cách sửa
- [ ] README: Phase 1 ✅

## Lỗi thường gặp
- **Clone Ubuntu trùng IP/hostname với template** → chưa chạy `ubuntu-clone-init.sh`.
- **Hai máy Ubuntu nhận cùng IP DHCP** → do trùng `machine-id`; script đã xử lý, chạy lại nếu cần.
- **Sysprep Win11 lỗi Appx** → xem Bước 3.3 mục 5.
- **LR-WS01 không join domain** → DNS phải là `10.21.10.10`; kiểm tra `nslookup lotus.internal`.
- **Không vào được `https://10.20.30.254`** → card 2 của FW02 phải là VMnet14; `ipconfig` phải có `10.20.30.1`.
- **Linked clone báo lỗi "parent disk modified"** → template đã bị bật/sửa sau khi clone. Revert template về snapshot gốc.
