# Phụ lục Kỹ thuật Hệ thống & Mạng (M1–M6) — Đồ án OGK

---

## M1 — Sơ đồ luồng gói tin & Kiểm chứng Wireshark

### 1.1. Luồng xử lý 5 bước khi trẻ truy cập một tên miền trên trình duyệt (Dual-Stack IPv4 + IPv6)

```mermaid
flowchart TD
    A["Trình duyệt trên máy trẻ"] --> B["Windows DNS Stub Resolver"]
    B -->|"UDP/TCP 53 → 127.0.0.1:53 & [::1]:53"| C["OGK Dual-Stack Local DNS Proxy (dns_proxy.py)"]
    C --> D["Bước 1: Kiểm tra NT6 Permanent Allowlist\n(tongdai111.vn, moet.gov.vn, olm.vn...)"]
    D -->|"Khớp NT6"| H["Chuyển tiếp Upstream DNS (1.1.1.1)\n+ RAM TTL Cache & NT2 Ring Buffer (maxlen=200)"]
    D -->|"Không thuộc NT6"| E["Bước 2: Kiểm tra DoH Canary & DoH Endpoints"]
    E -->|"Canary (use-application-dns.net, mask.icloud.com)"| E1["Trả NXDOMAIN (tắt DoH / Private Relay)"]
    E -->|"DoH Endpoint (dns.google...)"| G["Trả 0.0.0.0 (A, TTL=5s) / NXDOMAIN+SOA (AAAA)\n+ Ghi blocked_domain (eTLD+1) vào Ring Buffer\n+ Bật hộp thoại giải thích NT4 trên Tray UI"]
    E -->|"Không phải DoH"| F["Bước 3: Tra cứu Custom Allow/Block & 6 nhóm\n(khớp cả tên miền con & CDN đi kèm)"]
    F -->|"Bị chặn"| G
    F -->|"Cho phép"| I["Bước 4: Cưỡng chế SafeSearch\n(Google, Bing, DuckDuckGo, YouTube)"]
    I -->|"Khớp SafeSearch"| F1["Trả CNAME forcesafesearch.google.com / strict.bing.com..."]
    I -->|"Không"| H
```

> **Tối ưu telemetry trực tiếp trong RAM (NT2):** Thay vì gọi định kỳ `subprocess` tới `ipconfig /displaydns` (gây nhiễu OS DNS cache cũ và tốn CPU), `LocalDNSProxy` duy trì một bộ đệm vòng giới hạn (`collections.deque(maxlen=200)`) an toàn đa luồng lưu `(monotonic_ts, etld_plus_1, category, action)` cho các tên miền thực (đã lọc CDN/noise). `ActivityObserver` đọc trực tiếp từ bộ đệm này và chỉ fallback sang `ipconfig /displaydns` khi chạy chế độ non-admin không bind cổng 53.

### 1.2. Hướng dẫn chụp gói tin kiểm chứng bằng Wireshark

1. Mở Wireshark, chọn giao diện **Adapter for loopback traffic capture (`Npcap Loopback Adapter`)**.
2. Nhập bộ lọc:
   ```text
   dns and (ip.addr == 127.0.0.1 or ipv6.addr == ::1)
   ```
3. Thực hiện 4 lệnh kiểm chứng trên PowerShell và chụp màn hình gói tin Query/Response:
   - **Cho phép NT6 (IPv4 & IPv6):** `nslookup tongdai111.vn 127.0.0.1` và `nslookup -type=AAAA tongdai111.vn ::1` → trả về bản ghi thật từ upstream.
   - **Chặn tên miền mô phỏng + subdomain (`A` & `AAAA`):** `nslookup m.blocked-sim-01.example 127.0.0.1` → trả `0.0.0.0` (TTL=5s); truy vấn `AAAA` trả `NXDOMAIN` kèm SOA TTL=5s.
   - **Cưỡng chế SafeSearch:** `nslookup www.google.com 127.0.0.1` → trả `CNAME forcesafesearch.google.com`.
   - **Vô hiệu hóa DoH Canary:** `nslookup use-application-dns.net ::1` → trả `NXDOMAIN`.

---

## M2 — So sánh 4 phương án kỹ thuật chặn Website

| Tiêu chí | (1) Tệp `hosts` | (2) **Dual-Stack Local DNS Proxy (OGK chọn)** | (3) Proxy HTTP(S) MITM | (4) Bộ lọc WFP (Kernel) |
|---|---|---|---|---|
| **Độ chính xác** | Thấp (không hỗ trợ wildcard/subdomain) | **Cao** (chặn tên miền gốc + mọi subdomain + CDN đi kèm trên cả IPv4/IPv6 UDP & TCP, ánh xạ SafeSearch & DoH canary) | Rất cao (lọc đến từng URL/path) | Cao (lọc IP/port/ứng dụng ở tầng kernel) |
| **Khả năng chặn HTTPS** | Có (ở mức tên miền tĩnh) | **Có** (chặn trước khi thiết lập kết nối TLS mà **không phá mã hóa**) | Có nhưng phải cài Root CA giải mã toàn bộ lưu lượng HTTPS | Có (ở tầng TCP/UDP/IP) |
| **Chi phí hiện thực** | Rất thấp | **Vừa phải** (Python + `dnslib`, dễ bảo trì & kiểm thử) | Rất cao (phức tạp chứng chỉ, HSTS, cert pinning lỗi app) | Rất cao (C/C++ driver ký số EV Code Signing) |
| **Khả năng bị vượt** | Dễ nếu dùng DoH/IP | **Khó vượt** khi kết hợp Dual-Stack IPv4/IPv6 + tường lửa `OGK-DNS-Guard-*` (cổng 53, 853, 443 TCP/UDP) + Registry DoH off + tài khoản Non-Admin | Trung bình (bị vượt bởi VPN/app pinning) | Khó bị vượt nhất |
| **Ảnh hưởng hiệu năng** | Không đáng kể | **Rất thấp** (p50 cache hit `0.539 ms`, cache miss chỉ tăng `~0.20 ms`) | Cao (tốn CPU giải mã/mã hóa lại TLS) | Rất thấp |

**Lý do OGK chọn Dual-Stack Local DNS Proxy (`127.0.0.1:53` & `[::1]:53`):**
Phương án này cân bằng tối ưu giữa độ chính xác, hiệu năng và **tôn trọng tuyệt đối nguyên tắc quyền riêng tư NT2**: chặn được tên miền HTTPS/IPv6 mà **không cần phá mã hóa TLS (không MITM)**, tránh việc hệ thống có khả năng đọc nội dung trang web hay URL đầy đủ của trẻ.

---

## M3 — Phân tích 10 đường vòng (Bypass) & Biện pháp đối phó

| # | Đường vòng (Bypass) | Mô tả kỹ thuật | Kết quả thử nghiệm thực tế | Biện pháp đối phó đã hiện thực | Giới hạn & Lý do chấp nhận rủi ro |
|---|---|---|---|---|---|
| 1 | **Đổi DNS thủ công & Rò rỉ IPv6 DNS** | Đổi DNS server sang `8.8.8.8` hoặc để Windows 11 gửi truy vấn `AAAA` thẳng tới IPv6 DNS của router. | **Bị chặn 100%** qua Dual-Stack Proxy `[::1]:53` (UDP/TCP) + luật tường lửa IPv4/IPv6 cổng 53 (`test_dual_stack_ipv6_dns_udp_tcp_aaaa_a_and_doh_canary`). | Cấu hình cả IPv4 (`127.0.0.1`) & IPv6 (`::1`); luật `OGK-DNS-Guard-DNS-{UDP,TCP}53-{v4,v6}` chặn outbound port 53 cho mọi tiến trình ngoài OGK (dùng Windows Firewall SDDL `-LocalUser`); gỡ sạch theo tiền tố `OGK-DNS-Guard-*`. | Nếu trẻ có mật khẩu Admin Windows thì có thể gỡ tường lửa thủ công. |
| 2 | **DNS-over-HTTPS (HTTP/2 & HTTP/3 QUIC)** | Trình duyệt bọc DNS trong HTTPS (TCP 443) hoặc QUIC (UDP 443) tới `1.1.1.1`, `8.8.8.8`, `9.9.9.9` hoặc IPv6 DoH resolver. | **Bị chặn 100%** cả tầng tên miền (canary + 14 DoH endpoints), Registry Policy lẫn tầng IP/port 443 TCP & UDP (`test_dns_firewall_hardening_and_dual_stack_recovery_scripts`). | Trả `NXDOMAIN` cho DoH canary, tắt DoH trên Chrome/Edge/Brave/Cốc Cốc/Firefox qua Registry Policy, và chặn Outbound **TCP & UDP 443** tới 7 IPv4/IPv6 public DoH resolver (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `2606:4700:4700::1111`, `2001:4860:4860::8888`) trong `OGK-DNS-Guard-DoH-*`. | Nếu trình duyệt cấu hình máy chủ DoH tư nhân bằng IP lạ chưa nằm trong danh sách cần bổ sung IP đó. |
| 3 | **DNS-over-TLS (DoT cổng 853)** | Ứng dụng gửi truy vấn DNS mã hóa qua TCP/UDP cổng 853. | **Bị chặn 100%** trên cả IPv4 & IPv6 bởi tường lửa `OGK-DNS-Guard-DoT-{TCP,UDP}853-{v4,v6}`. | Tự động tạo 4 luật chặn outbound TCP/UDP 853 (IPv4 & IPv6) trong cả `launcher.py` và `install_service.ps1`. | Không giải mã lưu lượng TLS ở tầng ứng dụng. |
| 4 | **Tắt Tray UI (NT1 bypass) & Vượt Lock Overlay (`Win+Tab`/`Win+D`)** | Tắt `tray_app.py` qua Task Manager chờ 60s để kích hoạt fail-safe; hoặc bấm `Win+Tab`/`Win+D` né màn hình khóa Tkinter. | **Bị ngăn chặn 100%** (`test_active_tray_watchdog_respawns_and_reports_nt5_tamper`, `test_lock_overlay_focus_guard_bypass_fallback_and_session_unlock_redisplay`). | Active Tray Watchdog (nhịp 3s, >8s tự respawn qua Win32 `CreateProcessAsUser`, ghi `tray_tamper_detected` vào NT5 `audit_logs`, chỉ fail-safe sau 3 lần thất bại liên tiếp giữ NT1); Lock Overlay focus-guard 500ms + fallback `LockWorkStation()` (bảo toàn NT6) và tự hiện lại khi mở khóa phiên. | Không hook chặn `Ctrl+Alt+Del` mức kernel để giữ an toàn khẩn cấp NT6. |
| 5 | **Đổi tên `.exe`, Game tự cập nhật đổi SHA-256 & `javaw.exe`** | Đổi tên file game thành `homework.exe`, game auto-update đổi SHA-256, hoặc chạy Minecraft qua `javaw.exe`. | **Bị chặn 100%** mà không chặn nhầm IDE học tập Java (`test_multi_signal_app_identity_priority_and_parent_process_filtering`). | Multi-Signal App Identity Engine 3 tầng: (1) Authenticode `publisher` + PE `OriginalFilename`/`ProductName` (tự báo hash mới làm giàu `sha256_list`), (2) `sha256`/`sha256_list`, (3) `process_name` + `parent_process_names`. | Ứng dụng không ký số tự biên dịch mới hoàn toàn cần cập nhật rule. |
| 6 | **Đổi múi giờ Windows & Lùi đồng hồ hệ thống** | Đổi múi giờ Windows sang GMT-5 để mở khung giờ buổi tối hoặc lùi giờ 3 tiếng để reset hạn mức. | **Bị vô hiệu hóa 100%** (`test_timezone_anti_tamper_sleep_gap_append_only_ledger_grace_and_group_budgets`). | `timezone_offset_min` (mặc định 420 = GMT+7) ký HMAC trong `Policy`; lịch `7×48` tính từ `trusted_utc + timezone_offset_min`; sổ cái thời gian bất biến `time_ledger` không ghi đè `used_sec`. | Không khóa BIOS/UEFI. |
| 7 | **Chạy script khôi phục / gỡ cài đặt trái phép** | Trẻ bấm nút ngưng hoặc chạy `NGAT_VA_KHOI_PHUC_OGK.bat` để tắt OGK. | **Bị chặn khi sai/thiếu xác thực** (`test_gated_uninstall_online_password_and_offline_totp_fallback`). | Cổng `agent/launcher.py --verify-uninstall` bắt buộc xác thực mật khẩu Phụ huynh trực tuyến (ghi `device_uninstall_verified`) hoặc mã TOTP 6 số RFC 6238 ngoại tuyến lưu DPAPI (CẤM 2). | Giữ cờ Admin UAC tường minh cho lab khi thiết bị chưa ghép đôi. |
| 8 | **VPN / Proxy công cộng** | Cài app VPN tạo đường hầm mã hóa đi qua DNS cục bộ. | Vượt qua DNS Proxy nếu app VPN được phép chạy. | Tài khoản Non-Admin không cài được driver VPN (TAP/Wintun); có thể chặn file thực thi VPN đa tín hiệu trong `app_rules`. | VPN dạng tiện ích trình duyệt vẫn tồn tại nếu không giới hạn extension. |
| 9 | **Truy cập trực tiếp bằng địa chỉ IP** | Gõ `https://1.2.3.4` thay vì tên miền để bỏ qua DNS. | Vượt qua tầng phân giải DNS. | Hầu hết dịch vụ web hiện đại dùng virtual hosting/TLS SNI nên truy cập IP trực tiếp thường lỗi chứng chỉ. | Chấp nhận rủi ro này để tránh can thiệp sâu bằng kernel driver. |
| 10 | **Safe Mode / Khởi động từ USB** | Khởi động Windows Safe Mode hoặc boot hệ điều hành ngoài từ USB. | `OGKAgentService` không chạy trong môi trường đó. | Ghi nhận khoảng thời gian thiết bị mất Heartbeat bất thường trên Dashboard phụ huynh. | **Chủ đích chấp nhận:** Không khóa BIOS/BitLocker cưỡng bức vì đi ngược triết lý *"đồng hành, không phải chống phá"*. |

---

## M4 — Kết quả đo hiệu năng 30 mẫu (Cập nhật sau tối ưu Dual-Stack DNS & Ring Buffer)

- **Cấu hình đo:** Windows 11 (`Windows-11-10.0.26300-SP0`), Python `3.14.8`, script tự động [run_m4_benchmarks.py](../tests/benchmarks/run_m4_benchmarks.py) (xuất kèm [m4_results.csv](../tests/benchmarks/m4_results.csv)).
- **Số mẫu mỗi phép đo:** `N = 30`.

| Chỉ số đo | Đơn vị | N | Min | Mean | p50 | p95 | Max |
|---|---|---:|---:|---:|---:|---:|---:|
| OGK-Agent CPU (Idle) | % | 30 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| OGK-Agent RAM (Idle, full test harness) | MB | 30 | 98.105 | 98.105 | 98.105 | 98.105 | 98.105 |
| OGK-Agent RAM (Peak: scan + 50 DNS) | MB | 30 | 98.516 | 98.809 | 98.812 | 98.954 | 98.988 |
| DNS Latency (Direct Upstream Baseline) | ms | 30 | 2.239 | 2.580 | 2.637 | 2.945 | 2.971 |
| DNS Latency (OGK Proxy — Cache Miss) | ms | 30 | 2.536 | 2.973 | 2.837 | 3.884 | 4.354 |
| DNS Latency (OGK Proxy — Cache Hit) | ms | 30 | 0.246 | 0.536 | 0.539 | 0.778 | 0.827 |
| WebSocket Urgent Command + ACK Latency | ms | 30 | 9.059 | 10.519 | 10.031 | 13.621 | 16.448 |

**Nhận xét:**
- CPU ở trạng thái rảnh đạt **`0.000%`** nhờ cache LRU theo `(path, mtime, size)` cho SHA-256/PE/Authenticode và loại bỏ hoàn toàn việc gọi `subprocess` `ipconfig /displaydns` bằng ring buffer RAM (`maxlen=200`).
- Độ trễ Dual-Stack DNS Proxy ở trạng thái Cache Hit đạt `p50 = 0.539 ms`, `p95 = 0.778 ms`; ở trạng thái Cache Miss chỉ tăng thêm `~0.20 ms` so với truy vấn trực tiếp.
- Độ trễ đẩy lệnh khẩn từ Dashboard phụ huynh qua WebSocket đến lúc Agent xác nhận `ACK` đạt `p50 = 10.031 ms`, `p95 = 13.621 ms` — vượt xa yêu cầu `< 5000 ms`.

---

## M5 — Khả năng chịu lỗi (3 kịch bản)

| Kịch bản sự cố | Hành vi mong đợi | Hành vi thực tế kiểm chứng | Thời gian phục hồi |
|---|---|---|---|
| **1. Mất mạng Internet / LAN** | Agent tiếp tục thực thi chính sách đã lưu trong `cache.db`, đếm giờ bằng `monotonic()` + sổ cái `time_ledger`, xếp sự kiện NT2 kèm `idempotency_key` vào `event_queue`, hỗ trợ khôi phục/gỡ hợp pháp bằng TOTP 6 số ngoại tuyến. | Kiểm chứng trong `test_scenario_4_offline_queue_and_idempotent_batch_sync` và `test_gated_uninstall_online_password_and_offline_totp_fallback`: lưu cục bộ, retry không đếm trùng, TOTP ngoại tuyến hoạt động khi server offline. | Tự động đồng bộ ở nhịp tim kế tiếp (≤ 60 giây). |
| **2. Máy chủ OGK-Server ngừng hoạt động** | Agent không bị treo, tiếp tục áp dụng chính sách cũ trong vòng `OFFLINE_POLICY_GRACE_DAYS = 7` ngày; WebSocket tự thử kết nối lại theo backoff. | Sau 7 ngày mất kết nối liên tục, Agent chuyển sang chế độ **hybrid fail-open có giới hạn**: vẫn chặn `inappropriate` & giữ NT6, nhưng nới lỏng khóa cứng khung giờ để không gián đoạn việc học hợp pháp khi server gia đình hỏng kéo dài. | Ngay khi Server khởi động lại (≤ 60 giây). |
| **3. Tiến trình Agent / Tray UI bị kết thúc bất thường** | Windows SCM tự khởi động lại dịch vụ; Active Tray Watchdog tự mở lại `tray_app.py` trong phiên người dùng và báo NT5 `audit_logs`. | Đã cấu hình `sc.exe failure OGKAgentService reset= 86400 actions= restart/5000/restart/5000/restart/10000` trong `install_service.ps1` và kiểm chứng respawn Tray UI trong `test_active_tray_watchdog_respawns_and_reports_nt5_tamper`. | **5–8 giây** (Service SCM 5s, Tray Watchdog 8s). |

---

## M6 — Đồng bộ thời gian, Khóa múi giờ & Sổ cái bất biến

- **Cơ chế kỹ thuật (`agent/service/timer.py` & `agent/service/cache.py`):**
  1. Mọi khoảng thời gian sử dụng được tính hoàn toàn từ **`time.monotonic()`** (đồng hồ đơn điệu của kernel). Khoảng nhảy bất thường do Windows Sleep/Hibernate ($\Delta t_{\text{mono}} > 900\text{s}$) được tự động loại trừ để không cộng nhầm thời gian máy đang ngủ vào `used_sec`.
  2. Sau mỗi nhịp tim (`POST /api/v1/heartbeat`), Agent lưu cặp mốc `(server_utc_ref, monotonic_ref)` và suy dẫn thời gian địa phương tin cậy theo `timezone_offset_min` đã ký **HMAC-SHA256** trong `Policy` (mặc định `420` phút = GMT+7, bỏ qua hoàn toàn múi giờ Windows):
     $$\text{trusted\_utc} = \text{server\_utc\_ref} + (\text{now\_monotonic} - \text{monotonic\_ref})$$
     $$\text{trusted\_local} = \text{trusted\_utc} + \Delta t(\text{policy.timezone\_offset\_min})$$
  3. Thời gian còn lại trong ngày luôn được suy dẫn động từ **Append-Only Time Ledger** (`cache.db` bảng `time_ledger`, không bao giờ sửa đè `used_sec` khi thưởng/hoàn tác):
     $$\text{remaining\_sec} = \max\Big(0,\; \text{base\_quota\_sec} + \sum_{e \in \text{ledger}_{\text{today}}} e.\text{delta\_sec} - \text{used\_sec}\Big)$$
  4. Khi phát hiện $|\text{local\_wall\_utc} - \text{trusted\_utc}| > 120\text{s}$ (hoặc trên server lệch `> 300s`):
     - Cờ `clock_tamper_detected = True` được bật.
     - Hạn mức ngày **không bị reset/tăng thêm** và ma trận lịch `7×48` vẫn được đánh giá hoàn toàn bằng `trusted_local`.
  5. Khi phụ huynh giảm `base_quota_sec` xuống thấp hơn `used_sec` giữa ngày, bộ đếm luôn cấp **60 giây ân hạn lưu bài** (`in_grace_period = True`) trước khi khóa phiên (F1).
- **Chứng minh thực nghiệm:** Đã kiểm chứng tự động trong `test_monotonic_clock_anti_rollback`, `test_timezone_anti_tamper_sleep_gap_append_only_ledger_grace_and_group_budgets` và `test_enrollment_hmac_policy_heartbeat_ws_idempotency_and_wipe`.
