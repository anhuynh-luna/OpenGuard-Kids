"""Hằng số dùng chung cho OGK-Agent (Service & Tray UI) — tuân thủ NT1-NT6 & M1-M6."""

from __future__ import annotations

# NT6: Miễn chặn vĩnh viễn phía Agent (không bao giờ bị ghi đè chặn)
NT6_PERMANENT_ALLOWLIST: frozenset[str] = frozenset(
    {
        "tongdai111.vn",        # Tổng đài quốc gia bảo vệ trẻ em 111
        "molisa.gov.vn",        # Bộ LĐTB&XH
        "moet.gov.vn",          # Bộ Giáo dục và Đào tạo
        "chinhphu.vn",          # Cổng thông tin Chính phủ
        "moh.gov.vn",           # Bộ Y tế
        "bocongan.gov.vn",      # Bộ Công an / hỗ trợ khẩn cấp
        "treem.gov.vn",         # Cục Trẻ em
        "canhbaothientai.vn",   # Cảnh báo thiên tai & cứu hộ
        "vnedu.vn",             # Cổng trường học vnEdu
        "smas.edu.vn",          # Cổng trường học SMAS
        "olm.vn",               # Học trực tuyến phổ thông OLM
        "vio.edu.vn",           # VioEdu
        "khanacademy.org",      # Khan Academy
        "vdict.com",            # Từ điển
        "tudien.vn",            # Từ điển tiếng Việt
        "localhost",
        "127.0.0.1",
    }
)

# Ánh xạ cưỡng chế SafeSearch (F2 / M1-M3)
SAFESEARCH_CNAME_MAP: dict[str, str] = {
    "www.google.com": "forcesafesearch.google.com",
    "google.com": "forcesafesearch.google.com",
    "www.google.com.vn": "forcesafesearch.google.com",
    "google.com.vn": "forcesafesearch.google.com",
    "www.bing.com": "strict.bing.com",
    "bing.com": "strict.bing.com",
    "duckduckgo.com": "safe.duckduckgo.com",
    "www.duckduckgo.com": "safe.duckduckgo.com",
    "www.youtube.com": "restrictmoderate.youtube.com",
    "m.youtube.com": "restrictmoderate.youtube.com",
    "youtubei.googleapis.com": "restrictmoderate.youtube.com",
}

# Tên miền Canary báo trình duyệt tắt DoH / Private Relay (trả về NXDOMAIN)
DOH_CANARY_DOMAINS: frozenset[str] = frozenset(
    {
        "use-application-dns.net",
        "_dns.resolver.arpa",
        "mask.icloud.com",
        "mask-h2.icloud.com",
    }
)

# 5+ điểm cuối DoH phổ biến cần chặn khi block_doh=True
DOH_ENDPOINT_DOMAINS: frozenset[str] = frozenset(
    {
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "1dot1dot1dot1.cloudflare-dns.com",
        "chrome.cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "one.one.one.one",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.adguard-dns.com",
        "dns.nextdns.io",
        "doh.cleanbrowsing.org",
        "dns.controld.com",
        "doh.dns.sb",
    }
)

# Địa chỉ IPv4/IPv6 của các máy chủ DoH công khai phổ biến (chặn outbound TCP/UDP 443 khi block_doh=True)
DOH_RESOLVER_IPV4: tuple[str, ...] = (
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
)
DOH_RESOLVER_IPV6: tuple[str, ...] = (
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
)
DOH_RESOLVER_IPS: tuple[str, ...] = DOH_RESOLVER_IPV4 + DOH_RESOLVER_IPV6
DNS_FIREWALL_RULE_PREFIX: str = "OGK-DNS-Guard-"
DNS_TELEMETRY_RING_BUFFER_SIZE: int = 200

# Tiến trình hệ thống cốt lõi & tiến trình nền OGK tuyệt đối không bao giờ tự chặn
SYSTEM_PROTECTED_PROCESSES: frozenset[str] = frozenset(
    {
        "system",
        "system idle process",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "winlogon.exe",
        "explorer.exe",
        "dwm.exe",
        "taskhostw.exe",
        "sihost.exe",
        "ctfmon.exe",
        "fontdrvhost.exe",
        "conhost.exe",
        "openconsole.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "python.exe",
        "pythonw.exe",
        "ogkagentservice.exe",
        "ogktrayui.exe",
    }
)

# Chính sách thời gian, nhịp tim & chống lạm dụng NT1
HEARTBEAT_INTERVAL_SEC: int = 60
APP_INVENTORY_SCAN_INTERVAL_SEC: int = 1800  # Quét danh sách ứng dụng đã cài mỗi 30 phút (NT2)
APP_ICON_MAX_BYTES: int = 4096               # Icon PNG tối đa 32x32, <= 4KB
TRAY_HEARTBEAT_INTERVAL_SEC: int = 3
TRAY_WATCHDOG_RESPAWN_TIMEOUT_SEC: int = 8  # Quá 8s mất nhịp tim Tray UI -> tự động mở lại trong phiên user
TRAY_MAX_CONSECUTIVE_RESPAWN_FAILURES: int = 3  # Thất bại 3 lần liên tiếp -> fail_safe_stopped=True (NT1)
TRAY_HEARTBEAT_TIMEOUT_SEC: int = 60  # NT1 anti-stalkerware: trần 60s không có Tray UI -> dừng thực thi ẩn
OFFLINE_POLICY_GRACE_DAYS: int = 7
IDLE_THRESHOLD_SEC: int = 300         # 5 phút không tương tác -> ngừng đếm giờ
CLOCK_TAMPER_THRESHOLD_SEC: int = 120 # Lệch > 120s so với monotonic -> phát hiện chỉnh giờ M6
GRACE_SAVE_WORK_SEC: int = 60         # 60 giây ân hạn lưu bài trước khi khóa
WARNING_THRESHOLDS_MIN: tuple[int, ...] = (10, 5, 1)

# Kênh IPC nội bộ giữa Service (LocalSystem) và Tray UI (User Session)
IPC_HOST: str = "127.0.0.1"
IPC_PORT: int = 58432
AGENT_PROGRAMDATA_DIR: str = r"C:\ProgramData\OGK"
DEFAULT_UPSTREAM_DNS: tuple[str, int] = ("1.1.1.1", 53)
