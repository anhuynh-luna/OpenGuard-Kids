# Chính sách Quyền riêng tư & Dữ liệu Cá nhân — OGK

> **Triết lý thiết kế:** *"Công cụ đồng hành, không phải phần mềm theo dõi lén"* — tuân thủ **Nghị định 13/2023/NĐ-CP** về bảo vệ dữ liệu cá nhân và **Luật Trẻ em 2016**.

---

## Phần 1: Tài liệu dành cho Phụ huynh & Giảng viên

### 1.1. Nguyên tắc Tối thiểu dữ liệu (NT2) & Danh mục Cấm thu thập

OGK **TUYỆT ĐỐI KHÔNG** thu thập, lưu trữ hoặc truyền tải:
- URL đầy đủ, đường dẫn trang (path), tham số tìm kiếm (query string).
- Tiêu đề cửa sổ (window title), nội dung văn bản gõ phím (keylogger), clipboard.
- Ảnh chụp màn hình (screenshot), quay màn hình, camera/micro, nội dung tin nhắn, email hay tệp tài liệu cá nhân (kể cả khi tự khám phá danh sách ứng dụng đã cài, Agent **chỉ** đọc khóa Registry Uninstall hệ thống & Start Menu, tuyệt đối không quét `Documents`, `Desktop`, `Downloads` hay bất kỳ thư mục cá nhân nào).
- Không gửi bất kỳ dữ liệu nào tới máy chủ phân tích hay dịch vụ bên thứ ba (Google Analytics, CDN theo dõi...).

### 1.2. Bảng ánh xạ toàn bộ dữ liệu lưu trữ (12 bảng CSDL Server + Bộ nhớ đệm Agent)

> **Cam kết NT2 bất biến:** Bảng `events` chỉ giữ đúng **7 trường nghiệp vụ cốt lõi** (`ts`, `device_id`, `child_id`, `type`, `subject`, `duration_sec`, `policy_id`) cùng 2 khóa kỹ thuật (`id`, `idempotency_key`) và đúng **9 giá trị `events.type` hợp lệ**. Mọi siêu dữ liệu mới (nhiệm vụ thưởng giờ, ngân sách nhóm, múi giờ, bộ nhớ đệm danh mục ứng dụng, sổ cái thời gian, cảnh báo đóng khay hệ thống) được lưu tách biệt đúng vị trí mà không mở rộng hay vi phạm lược đồ `events`.

| Trường dữ liệu | Bảng / Vị trí lưu trữ | Mục đích sử dụng | Thời hạn lưu | Ai được xem | Cơ sở pháp lý (NĐ 13/2023) |
|---|---|---|---|---|---|
| `id`, `email`, `display_name`, `role`, `created_at` | `users` | Định danh tài khoản phụ huynh/quản trị | Đến khi xóa tài khoản | Chính phụ huynh đó, `admin` | Điều 11 (Đồng ý khi đăng ký) |
| `password_hash`, `totp_secret_enc`, `failed_attempts`, `locked_until` | `users` | Xác thực Argon2id, mã hóa 2FA AES-GCM, chống brute-force (lockout 15p) | Đến khi xóa tài khoản | Chỉ hệ thống xác thực (không trả ra API) | Điều 11, Điều 26 (Biện pháp bảo vệ) |
| `id`, `parent_id`, `name`, `age_group`, `avatar_id`, `child_view_pin_hash`, `created_at` | `children` | Quản lý hồ sơ nhóm tuổi (6–11 / 12–15) & đăng nhập cổng minh bạch `child-view` | Đến khi phụ huynh xóa hồ sơ | Đúng phụ huynh sở hữu & chính trẻ (`child-view`) | Điều 20 (Bảo vệ dữ liệu trẻ em — đồng ý của cha/mẹ) |
| `id`, `child_id`, `parent_id`, `device_name`, `os_version`, `fingerprint_hash`, `status`, `last_seen_at`, `current_policy_version`, `is_revoked` | `devices` | Định danh thiết bị Windows ghép đôi, kiểm tra đồng bộ chính sách & thu hồi | Đến khi gỡ/thu hồi thiết bị | Đúng phụ huynh sở hữu | Điều 20 (Đồng ý lúc Enrollment) |
| `refresh_token_hash`, `policy_hmac_secret_enc` | `devices` | Cấp lại access token thiết bị & ký HMAC toàn vẹn chính sách (mã hóa AES-256-GCM) | Đến khi thu hồi thiết bị | Chỉ hệ thống nội bộ | Điều 26 (Bảo mật kênh truyền & lưu trữ) |
| `recovery_totp_secret` (bản sao DPAPI) | `agent_state` (Agent `cache.db`) | Cho phép phụ huynh xác thực gỡ cài đặt / khôi phục mạng hợp pháp bằng mã TOTP 6 số khi máy chủ ngoại tuyến (CẤM 2) | Đến khi gỡ/hủy ghép đôi thiết bị | Chỉ hệ thống Agent (bảo vệ bằng Windows DPAPI) | Điều 26 & CẤM 2 (Gỡ cài đặt hợp pháp) |
| `consent_at`, `consent_ip` | `devices`, `pairing_codes` | Bằng chứng ghi nhận sự đồng ý của cha/mẹ khi kích hoạt thiết bị | Đến khi xóa thiết bị | Đúng phụ huynh sở hữu | Điều 11 & Điều 20 (Chứng minh sự đồng ý) |
| `code`, `parent_id`, `child_id`, `consent_confirmed`, `expires_at`, `used_at` | `pairing_codes` | Ghép đôi thiết bị bằng mã 8 ký tự một lần (hiệu lực 10 phút) | 10 phút hiệu lực (lưu vết ghép đôi) | Đúng phụ huynh sở hữu | Điều 20 (Ghi nhận đồng ý) |
| `id`, `child_id`, `version`, `weekday_quota_min`, `weekend_quota_min`, `timezone_offset_min`, `group_budgets_json`, `schedule_matrix_json`, `app_rules_json` (gồm metadata đa tín hiệu: `publisher`, `original_filename`, `product_name`, `sha256_list`, `parent_process_names`), `domain_categories_json`, `custom_allow_domains_json`, `custom_block_domains_json`, `enforce_safesearch`, `block_doh`, `pause_until`, `hmac_signature`, `updated_by`, `updated_at` | `policies` | Lưu cấu hình hạn mức, múi giờ chống vượt rào lịch `7×48` (M6), ngân sách độc lập theo nhóm (`education`, `games`, `entertainment`, `social`), luật ứng dụng đa tín hiệu & lọc web | Giữ lịch sử phiên bản đến khi xóa hồ sơ | Phụ huynh sở hữu, Agent của trẻ & hiển thị tóm tắt minh bạch cho trẻ (`child-view`, NT5) | Điều 20 (Thực hiện mục đích bảo vệ trẻ em) |
| `id`, `domain`, `category`, `is_permanent_allow`, `description` | `domain_catalog` | Danh mục phân loại ≥200 tên miền công khai an toàn & danh sách miễn chặn NT6 | Dữ liệu hệ thống tĩnh | Hệ thống, phụ huynh, `admin` | Không chứa dữ liệu cá nhân |
| `id`, `idempotency_key`, `ts`, `device_id`, `child_id`, `type`, `subject` (chỉ tên app / eTLD+1), `duration_sec`, `policy_id` | `events` (Server) & `event_queue` (Agent `cache.db`) | Đếm thời lượng, lập báo cáo minh bạch hai chiều, chống đếm trùng ngoại tuyến | **Tối đa 90 ngày** (tự động xóa bởi `retention_90d.py`) | Đúng phụ huynh sở hữu & chính trẻ (`child-view`, NT5) | Điều 16 & Điều 20 (Tối thiểu dữ liệu, xóa khi hết hạn) |
| `id`, `child_id`, `device_id`, `request_type`, `requested_minutes`, `subject`, `child_note`, `status`, `parent_reply`, `created_at`, `resolved_at` | `child_requests` | Cho phép trẻ xin thêm giờ hoặc báo trang bị chặn nhầm (NT3) | Đến khi phụ huynh bấm "Xóa toàn bộ dữ liệu của con tôi" hoặc xóa hồ sơ | Đúng phụ huynh sở hữu & chính trẻ | Luật Trẻ em 2016 (Quyền tham gia của trẻ) |
| `id`, `child_id`, `parent_id`, `title`, `reward_minutes`, `status` (`open` / `child_done` / `approved`), `created_at`, `completed_at` | `child_tasks` | Nhiệm vụ / việc nhà thưởng thêm giờ do phụ huynh giao và trẻ tự xác nhận hoàn thành (F1 + NT3) | Đến khi phụ huynh xóa nhiệm vụ / xóa hồ sơ | Đúng phụ huynh sở hữu & chính trẻ (`child-view`, NT5) | Luật Trẻ em 2016 & Điều 20 (Đồng hành tích cực) |
| `entry_id`, `date_ordinal`, `delta_sec`, `reason`, `ref_entry_id`, `created_at` | `time_ledger` (Agent `cache.db`) | Sổ cái điều chỉnh thời gian bất biến (Append-Only): cộng giờ thưởng & bù trừ hoàn tác mà không bao giờ sửa đè `used_sec` | Cục bộ theo ngày trên thiết bị (xóa khi gỡ cài đặt) | Chỉ Agent & đối chiếu qua `audit_logs` | Điều 20 & F1 (Tính toàn vẹn bộ đếm thời gian) |
| `display_name`, `process_name`, `publisher`, `original_filename`, `product_name`, `sha256`, `suggested_group`, `icon_b64` (PNG ≤ 32×32, ≤ 4KB) | Bộ nhớ đệm RAM `DEVICE_INSTALLED_APPS` (Server, không lưu dài hạn vào `events`) | Hiển thị thẻ *"Ứng dụng trên máy của con"* chọn 1 chạm 4 trạng thái cho phụ huynh; chỉ đọc từ Windows Uninstall Registry & Start Menu mỗi 30 phút | Chỉ tồn tại trong RAM trong phiên chạy máy chủ; xóa ngay khi bấm *"Xóa toàn bộ dữ liệu"* | Đúng phụ huynh sở hữu | Điều 16 & Điều 20 (Tối thiểu dữ liệu hệ thống, không quét file cá nhân) |
| `id`, `device_id`, `command_type`, `payload_json`, `status`, `created_by`, `created_at`, `acked_at` | `device_commands` | Chuyển lệnh khẩn (`LOCK_NOW`, `UNLOCK_NOW`, `ADD_TIME`, `WIPE_LOCAL_CACHE`, `POLICY_UPDATED`) kèm `entry_id`/`delta_sec` | Đến khi xóa thiết bị | Đúng phụ huynh sở hữu & Agent | Điều 20 |
| `id`, `parent_id`, `child_id`, `actor_name`, `actor_role`, `actor_ip`, `action`, `summary_for_child`, `old_value_json`, `new_value_json`, `created_at` | `audit_logs` | Nhật ký thay đổi luật, duyệt nhiệm vụ, cảnh báo đóng Tray UI (`tray_tamper_detected`), cập nhật SHA-256 ứng dụng & xác nhận gỡ cài đặt (`device_uninstall_verified`) minh bạch hai chiều (NT5) | **Tối đa 90 ngày** (tự động xóa) | Đúng phụ huynh sở hữu & chính trẻ (`child-view`) | Điều 9 & NT5 (Minh bạch xử lý dữ liệu) |
| `session_id` (SHA-256), `user_id`, `child_id`, `role`, `csrf_token`, `expires_at`, `revoked` | `sessions` | Quản lý phiên đăng nhập 12 giờ, chống CSRF và hủy phiên ngay khi đăng xuất | 12 giờ | Chỉ hệ thống xác thực | Điều 26 |

### 1.3. Quyền của Phụ huynh & Cơ chế Xóa dữ liệu

1. **Tự động xóa sau 90 ngày:** Tác vụ nền `server/app/services/retention_90d.py` chạy lúc khởi động máy chủ và định kỳ mỗi 24 giờ để xóa vĩnh viễn mọi bản ghi `events` và `audit_logs` quá 90 ngày.
2. **Xóa toàn bộ dữ liệu bất kỳ lúc nào:** Trong mục *Thiết bị & Nhật ký*, phụ huynh bấm **"Xóa toàn bộ dữ liệu của con tôi"** (`DELETE /api/v1/children/{child_id}/data`). Hệ thống sẽ xóa sạch toàn bộ `events`, `child_requests`, bộ nhớ đệm hoạt động trực tiếp (`LIVE_DEVICE_ACTIVITY`) và bộ nhớ đệm danh mục ứng dụng (`DEVICE_INSTALLED_APPS`) trên máy chủ trong 1 transaction, đồng thời gửi ngay lệnh `WIPE_LOCAL_CACHE` qua WebSocket (kèm cờ `purge_requested` qua Heartbeat) để xóa sạch `event_queue` trong `%ProgramData%\OGK\cache.db` trên máy trẻ.
3. **Gỡ cài đặt hợp pháp (CẤM 2 & F4):** Không ẩn dịch vụ hay khóa gỡ kiểu mã độc. Phụ huynh dừng hoặc gỡ OGK bằng mật khẩu phụ huynh (xác thực trực tuyến qua `POST /api/v1/devices/{device_id}/uninstall-verify`, ghi `device_uninstall_verified` vào `audit_logs`) hoặc mã TOTP 6 số ngoại tuyến khi máy chủ tạm tắt; hệ thống tự động trả DNS IPv4/IPv6 về DHCP, gỡ sạch mọi luật tường lửa `OGK-DNS-Guard-*`, xóa chính sách DoH trình duyệt và dừng dịch vụ sạch sẽ.

---

## Phần 2: Phiên bản dành cho Trẻ em (6–11 tuổi)

### OGK là gì?
- OGK giống như một **chiếc đồng hồ cát thông minh** và người bạn đồng hành giúp em dùng máy tính vui vẻ, cân đối giữa học bài và nghỉ ngơi bảo vệ mắt.
- Biểu tượng lá chắn màu xanh của OGK **luôn hiện rõ ở góc dưới màn hình** để em luôn biết OGK đang bật.

### OGK ghi nhớ những gì về em?
- **Tên ứng dụng em mở** và **danh sách ứng dụng đã cài trên máy** (chỉ tên phần mềm và nhà sản xuất, tuyệt đối không xem bài làm hay thư mục cá nhân của em).
- **Tên trang web chính** (ví dụ: `olm.vn`, `khanacademy.org`) — chỉ tên chính, không lưu bài viết cụ thể.
- **Số phút em dùng máy mỗi ngày** (chia rõ nhóm **Học tập** và **Trò chơi / Giải trí**) để nhắc em nghỉ mắt khi sắp hết giờ.
- **Lời nhắn xin thêm giờ**, báo trang bị chặn nhầm và **các nhiệm vụ thưởng thêm giờ** bố mẹ giao cho em.

### OGK hứa KHÔNG BAO GIỜ làm gì?
- **KHÔNG** đọc tin nhắn, email, bài làm hay mở thư mục tài liệu cá nhân của em.
- **KHÔNG** chụp màn hình hay quay phim màn hình máy tính của em.
- **KHÔNG** ghi lại những chữ em gõ trên bàn phím.
- **KHÔNG** lén lút chạy ẩn sau lưng em và **KHÔNG** gửi thông tin của em ra bên ngoài.

### Em có quyền gì?
- Em được xem **cùng một bảng báo cáo và thanh thời gian giống hệt bố mẹ** trong **Sổ tay OGK của em**.
- Em luôn xem được **Bố mẹ đã thay đổi luật gì** và vào lúc nào.
- Khi làm xong nhiệm vụ bố mẹ giao, em bấm **"Em đã làm xong!"** để nhận thêm phút thưởng.
- Khi hết giờ hoặc gặp trang bị chặn nhầm, em có thể bấm **"Xin bố mẹ thêm giờ"** hoặc **"Em nghĩ trang này bị chặn nhầm"** để trò chuyện cùng bố mẹ.
- Trang **Tổng đài Quốc gia Bảo vệ Trẻ em 111** (`tongdai111.vn`) và cổng trường học **luôn luôn mở 24/7**, không bao giờ bị chặn!
