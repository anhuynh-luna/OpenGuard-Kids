# Khai báo Minh bạch về Sử dụng Công cụ AI (`AI_USAGE.md`)

Nhóm thực hiện đồ án OGK khai báo trung thực và minh bạch việc sử dụng trợ lý AI trong quá trình phát triển sản phẩm theo quy định liêm chính học thuật:

## 1. Công cụ đã sử dụng
- **Trợ lý AI:** Google Antigravity (hỗ trợ sinh mã nguồn mẫu, soạn bộ kiểm thử tự động, rà soát bảo mật và tổ chức tài liệu kỹ thuật).
- **Trợ lý AI:** Claude của Anthropic (rà soát mã, tìm lỗi khi kiểm thử giữa hai máy, giải thích mã nguồn và kiến thức mạng, dọn mã nguồn, soạn và minh họa báo cáo).

## 2. Phạm vi hỗ trợ của AI
- Khởi tạo khung monorepo, cấu hình SQLAlchemy 2.x + SQLite WAL và migration Alembic.
- Hỗ trợ cài đặt các thành phần bảo mật F5 (Argon2id, AES-256-GCM, HMAC-SHA256, CSRF, Anti-IDOR) và giao thức đồng bộ (Enrollment, Heartbeat 60s, WebSocket lệnh khẩn, Idempotency).
- Hỗ trợ xây dựng giao diện nội bộ Jinja2 + HTMX + CSS (không dùng CDN bên thứ ba) cho Phụ huynh và Cổng minh bạch Trẻ em 6–11 tuổi.
- Hỗ trợ viết các module OGK-Agent (Monotonic Timer, SHA-256 App Controller, Local DNS Proxy `dnslib`, Tray UI Tkinter/`pystray`), bộ kiểm thử `pytest` và script đo hiệu năng 30 mẫu M4.
- Hỗ trợ dọn mã không dùng và import thừa trước khi nộp; soạn phần phân tích và thiết kế, vẽ sơ đồ, chụp giao diện từ server chạy dữ liệu demo và bắt gói tin DNS cho báo cáo.
- Nhật ký chi tiết theo từng phiên được nộp kèm (`NhatKy_AI.docx` và thư mục log trò chuyện).

## 3. Phần sinh viên tự kiểm soát, kiểm chứng và chịu trách nhiệm
- Toàn bộ yêu cầu nghiệp vụ, 6 nguyên tắc thiết kế đạo đức (NT1–NT6) và Danh mục cấm tuyệt đối (CẤM 1–4) được kiểm duyệt thủ công bởi nhóm.
- Nhóm đã tự chạy và xác minh thực tế:
  - Migration Alembic (`alembic upgrade head`) và nạp dữ liệu 220 tên miền an toàn (xác minh 0 tên miền người lớn thật).
  - Toàn bộ bộ kiểm thử tự động (`pytest`: ≥ 21 unit tests + ≥ 5 kịch bản integration tests, 0 lỗi).
  - Script đo hiệu năng 30 mẫu M4 (`run_m4_benchmarks.py`) trực tiếp trên máy Windows 11.
- Mọi thành viên trong nhóm đều nắm vững kiến trúc, mã nguồn, luồng gói tin DNS và sẵn sàng giải trình trực tiếp khi bảo vệ vấn đáp.
