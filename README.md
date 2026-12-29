# OGK — Hệ thống Đồng hành An toàn Trực tuyến cho Trẻ em

> **"Công cụ đồng hành, không phải phần mềm theo dõi lén"** — tuân thủ 6 nguyên tắc đạo đức **NT1–NT6**, **Nghị định 13/2023/NĐ-CP** về bảo vệ dữ liệu cá nhân và **Luật Trẻ em 2016**.

---

## 1. Cấu trúc Monorepo

```text
/
├── agent/                     # OGK-Agent trên Windows 10/11 (Service LocalSystem + Tray UI + DNS Proxy)
│   ├── service/               # windows_service.py, enforcer.py, timer.py, app_controller.py, dns_proxy.py, cache.py
│   ├── tray/                  # tray_app.py (pystray), modals.py (Tkinter thân thiện NT1–NT4)
│   ├── shared/                # constants.py (NT6), crypto.py (HMAC/DPAPI/Pinning), ipc.py
│   ├── requirements.txt
│   └── install_service.ps1    # Cài Windows Service, đặt ACL ProgramData\OGK, SCM Recovery
├── server/                    # OGK-Server (FastAPI + SQLAlchemy 2.x + SQLite WAL + Alembic)
│   ├── app/                   # api/, core/, models/, schemas/, services/, main.py
│   ├── alembic/               # DB migrations (0001_initial_ogk_schema)
│   ├── certs/                 # gen_lab_certs.py (sinh Root CA + Server Cert TLS 1.2+)
│   ├── run_tls.py             # Chạy Uvicorn với TLS 1.2+
│   └── requirements.txt
├── dashboard/                 # Giao diện Web nội bộ (không CDN bên thứ ba)
│   ├── templates/             # parent/ (responsive mobile), child/ (6–11 tuổi), partials/ (HTMX)
│   └── static/                # css/ogk.css, js/htmx.min.js, js/schedule-grid.js, js/ogk-charts.js
├── tests/                     # 43 Unit Tests + 6 Integration Scenarios + 30-sample M4 Benchmark
├── docs/                      # BaoCao.docx, PRIVACY.md, THREATMODEL.md, BaoCaoKyThuatMang.md (M1–M6), AI_USAGE.md
└── README.md
```

---

## 2. Hướng dẫn Cài đặt & Chạy thử trong 15 phút (Windows 10/11 sạch)

### Bước 1 — Chuẩn bị Python & Môi trường ảo (3 phút)

Yêu cầu **Python 3.11+** (x64) trên Windows 10/11:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r server\requirements.txt
python -m pip install -r agent\requirements.txt
```

### Bước 2 — Khởi tạo khóa mã hóa `.env`, CSDL SQLite WAL & Dữ liệu mẫu (3 phút)

Sinh khóa `OGK_MASTER_KEY` (32 bytes base64) và `OGK_JWT_SECRET` (không hardcode trong code):

```powershell
python -c "import base64, secrets; print('OGK_MASTER_KEY=' + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()); print('OGK_JWT_SECRET=' + secrets.token_urlsafe(48))" | Out-File -Encoding ascii .env
```

Chạy migration Alembic và nạp **220 tên miền an toàn** chia 6 nhóm + gia đình demo:

```powershell
python -m alembic -c server\alembic.ini upgrade head
python -m server.app.services.seed_demo
```

### Bước 3 — Sinh chứng chỉ TLS 1.2+ phòng lab & Khởi chạy OGK-Server (3 phút)

```powershell
python server\certs\gen_lab_certs.py
python -m server.run_tls
```

- **Chế độ HTTPS (TLS 1.2+):** Mở `https://127.0.0.1:8443/dashboard/login` (hoặc IP LAN trên điện thoại để kiểm tra Dashboard Phụ huynh responsive).
- **Chế độ HTTP cục bộ (chỉ dùng để debug nhanh):**
  ```powershell
  $env:OGK_DEV_HTTP="1"
  python -m uvicorn server.app.main:app --host 127.0.0.1 --port 8000 --reload
  ```

### Bước 4 — Tài khoản Demo Phòng lab

| Vai trò | Đường dẫn | Thông tin đăng nhập |
|---|---|---|
| **Phụ huynh** | `/dashboard/login` (Tab Phụ huynh) | Email: `phuhuynh@ogk.local` · Mật khẩu: `OgkParent#2026!` |
| **Trẻ em (`child-view`)** | `/dashboard/login` (Tab Sổ tay của Em) | Mã hồ sơ: `1` (`Bé Minh`) · Mã PIN: `2468` |

### Bước 5 — Chạy OGK-Agent (Chế độ Debug hoặc Cài Windows Service) (4 phút)

- **Chạy thử không cần quyền Admin (`--console`):**
  ```powershell
  python -m agent.service.windows_service --console --enable-dns --dns-port 5353
  ```
  Mở cửa sổ PowerShell thứ 2 để chạy biểu tượng khay hệ thống (NT1):
  ```powershell
  python -m agent.tray.tray_app
  ```

- **Cài đặt đầy đủ Windows Service (LocalSystem) + ACL `%ProgramData%\OGK` (chạy PowerShell as Administrator):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File agent\install_service.ps1 -ConfigureLocalDNS
  ```

### Bước 6 — Chạy Kiểm thử Tự động & Đo Hiệu năng M4 (2 phút)

```powershell
# Chạy toàn bộ 43 unit tests & 6 integration scenarios
python -m pytest

# Chạy đo 30 mẫu hiệu năng cho Phụ lục M4 (xuất tests/benchmarks/m4_results.md & .csv)
python -m tests.benchmarks.run_m4_benchmarks
```

---

## 3. Gỡ cài đặt sạch sẽ (Hợp pháp — CẤM 2)

1. Nhập mật khẩu phụ huynh trong mục **Cài đặt & Gỡ cài đặt (Phụ huynh)** trên Tray UI (ghi vết vào Audit Log).
2. Chạy PowerShell với quyền Administrator để dừng Service, khôi phục DNS về DHCP và xóa khóa khởi động:
   ```powershell
   powershell -ExecutionPolicy Bypass -File agent\install_service.ps1 -Uninstall -ConfigureLocalDNS
   ```

---

## 4. Tài liệu Hồ sơ Đồ án

- **Chính sách Quyền riêng tư (2 phiên bản — NĐ 13/2023):** [docs/PRIVACY.md](docs/PRIVACY.md)
- **Mô hình Đe dọa STRIDE & OWASP ASVS:** [docs/THREATMODEL.md](docs/THREATMODEL.md)
- **Báo cáo chính (Thành viên, Phân công, 3 phần kỹ thuật):** [docs/BaoCao.docx](docs/BaoCao.docx)
- **Phụ lục Kỹ thuật Hệ thống & Mạng (M1–M6):** [docs/BaoCaoKyThuatMang.md](docs/BaoCaoKyThuatMang.md)
- **Khai báo sử dụng AI minh bạch:** [docs/AI_USAGE.md](docs/AI_USAGE.md)
