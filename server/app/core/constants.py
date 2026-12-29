"""Hằng số cốt lõi của OGK-Server tuân thủ NT1-NT6 và Nghị định 13/2023/NĐ-CP."""

from __future__ import annotations

# NT2: Đúng 9 loại sự kiện hợp lệ
VALID_EVENT_TYPES: tuple[str, ...] = (
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
)

DOMAIN_EVENT_TYPES: frozenset[str] = frozenset({"domain_query", "blocked_domain"})
APP_EVENT_TYPES: frozenset[str] = frozenset({"app_start", "app_stop", "blocked_app"})

# 6 nhóm phân loại tên miền bắt buộc
VALID_DOMAIN_CATEGORIES: tuple[str, ...] = (
    "education",
    "entertainment",
    "social",
    "games",
    "inappropriate",
    "uncategorized",
)

# NT6: Danh sách miễn chặn vĩnh viễn (không bao giờ cho phép ghi đè chặn)
NT6_PERMANENT_ALLOWLIST: frozenset[str] = frozenset(
    {
        "tongdai111.vn",        # Tổng đài quốc gia bảo vệ trẻ em 111
        "moet.gov.vn",          # Bộ Giáo dục và Đào tạo
        "chinhphu.vn",          # Cổng thông tin điện tử Chính phủ
        "moh.gov.vn",           # Bộ Y tế
        "bocongan.gov.vn",      # Bộ Công an / hỗ trợ khẩn cấp
        "treem.gov.vn",         # Cục Trẻ em
        "canhbaothientai.vn",   # Cảnh báo thiên tai & cứu hộ
        "vnedu.vn",             # Cổng thông tin trường học vnEdu
        "smas.edu.vn",          # Cổng quản lý học tập trường học
        "olm.vn",               # Nền tảng học trực tuyến phổ thông
    }
)

# Chính sách mặc định cho trẻ 6-11 tuổi
DEFAULT_WEEKDAY_QUOTA_MIN: int = 90
DEFAULT_WEEKEND_QUOTA_MIN: int = 120
DEFAULT_RETENTION_DAYS: int = 90
OFFLINE_POLICY_GRACE_DAYS: int = 7

# Trạng thái & Vai trò hợp lệ
VALID_USER_ROLES: tuple[str, ...] = ("parent", "admin")
VALID_SESSION_ROLES: tuple[str, ...] = ("parent", "child-view", "admin")
VALID_AGE_GROUPS: tuple[str, ...] = ("6-11", "12-15")
VALID_DEVICE_STATUSES: tuple[str, ...] = ("online", "offline", "locked", "paused")
VALID_REQUEST_TYPES: tuple[str, ...] = ("extra_time", "false_positive")
VALID_REQUEST_STATUSES: tuple[str, ...] = ("pending", "approved", "denied")
VALID_COMMAND_TYPES: tuple[str, ...] = (
    "LOCK_NOW",
    "UNLOCK_NOW",
    "ADD_TIME",
    "WIPE_LOCAL_CACHE",
    "POLICY_UPDATED",
)
VALID_COMMAND_STATUSES: tuple[str, ...] = ("pending", "sent", "acked", "expired")

# Bảng chữ cái Base32 thân thiện cho mã ghép đôi 8 ký tự (loại bỏ 0/O, 1/I/L)
PAIRING_CODE_ALPHABET: str = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
PAIRING_CODE_LENGTH: int = 8
PAIRING_CODE_TTL_MINUTES: int = 10

# Ánh xạ nhóm tên miền phụ trợ / CDN đi kèm dịch vụ để đồng bộ Mở chặn / Chặn giữa Server & Agent
COMPANION_DOMAIN_MAP: dict[str, tuple[str, ...]] = {
    "facebook.com": ("fb.com", "fbcdn.net", "fbsbx.com", "facebook.net", "fb.me"),
    "fb.com": ("facebook.com", "fbcdn.net", "fbsbx.com", "facebook.net"),
    "messenger.com": ("fbcdn.net", "fbsbx.com", "m.me"),
    "instagram.com": ("cdninstagram.com", "fbcdn.net"),
    "tiktok.com": (
        "tiktokv.com",
        "tiktokcdn.com",
        "tiktokcdn-us.com",
        "tiktokcdn-eu.com",
        "byteoversea.com",
        "ibytedtos.com",
        "muscdn.com",
        "ttwstatic.com",
        "tiktokw.us",
        "musical.ly",
    ),
    "zalo.me": ("zaloapp.com", "zadn.vn", "zdn.vn", "zalo.vn", "zalo.com.vn", "zalo.ai", "zing.vn"),
    "x.com": ("twitter.com", "twimg.com", "t.co"),
    "twitter.com": ("x.com", "twimg.com", "t.co"),
    "discord.com": ("discord.gg", "discordapp.com", "discordapp.net", "discord.media"),
    "reddit.com": ("redd.it", "redditstatic.com", "redditmedia.com"),
    "telegram.org": ("t.me", "telegram.me"),
    "roblox.com": ("rbxcdn.com",),
    "youtube.com": ("youtu.be", "ytimg.com", "googlevideo.com", "ggpht.com", "youtube-nocookie.com"),
}

REVERSE_COMPANION_PRIMARY_MAP: dict[str, str] = {
    "fbcdn.net": "facebook.com",
    "fbsbx.com": "facebook.com",
    "facebook.net": "facebook.com",
    "fb.com": "facebook.com",
    "fb.me": "facebook.com",
    "cdninstagram.com": "instagram.com",
    "tiktokv.com": "tiktok.com",
    "tiktokcdn.com": "tiktok.com",
    "tiktokcdn-us.com": "tiktok.com",
    "tiktokcdn-eu.com": "tiktok.com",
    "byteoversea.com": "tiktok.com",
    "ibytedtos.com": "tiktok.com",
    "muscdn.com": "tiktok.com",
    "ttwstatic.com": "tiktok.com",
    "tiktokw.us": "tiktok.com",
    "musical.ly": "tiktok.com",
    "zaloapp.com": "zalo.me",
    "zadn.vn": "zalo.me",
    "zdn.vn": "zalo.me",
    "zalo.vn": "zalo.me",
    "zalo.com.vn": "zalo.me",
    "zalo.ai": "zalo.me",
    "twimg.com": "x.com",
    "t.co": "x.com",
    "discordapp.com": "discord.com",
    "discordapp.net": "discord.com",
    "discord.media": "discord.com",
    "redditstatic.com": "reddit.com",
    "redditmedia.com": "reddit.com",
    "rbxcdn.com": "roblox.com",
    "ytimg.com": "youtube.com",
    "googlevideo.com": "youtube.com",
    "youtu.be": "youtube.com",
    "ggpht.com": "youtube.com",
}

INFRA_NOISE_DOMAINS: frozenset[str] = frozenset(
    {
        "localhost",
        "msftconnecttest.com",
        "msftncsi.com",
        "windowsupdate.com",
        "digicert.com",
        "verisign.com",
        "sectigo.com",
        "letsencrypt.org",
        "lencr.org",
        "pki.goog",
        "gstatic.com",
        "googleapis.com",
        "gvt1.com",
        "gvt2.com",
        "1e100.net",
        "akamaiedge.net",
        "akadns.net",
        "akamaized.net",
        "akamaihd.net",
        "edgekey.net",
        "edgesuite.net",
        "cloudfront.net",
        "cloudflare.com",
        "cloudflare-dns.com",
        "dns.google",
        "one.one.one.one",
        "fastly.net",
        "azureedge.net",
        "trafficmanager.net",
        "msedge.net",
        "windows.com",
        "windows.net",
        "microsoft.com",
        "microsoftonline.com",
        "live.com",
        "office.com",
        "office.net",
    }
)

PROTECTED_APP_NAMES: frozenset[str] = frozenset(
    {
        "system",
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

# Bộ gợi ý Blacklist Ứng dụng phổ biến cho trẻ 6-11 tuổi (Game / Launcher / Chat mạng xã hội)
RECOMMENDED_BLOCK_APPS: tuple[dict[str, str], ...] = (
    {"process_name": "robloxplayerbeta.exe", "label": "Roblox"},
    {"process_name": "steam.exe", "label": "Steam"},
    {"process_name": "epicgameslauncher.exe", "label": "Epic Games"},
    {"process_name": "discord.exe", "label": "Discord"},
    {"process_name": "leagueclient.exe", "label": "League of Legends"},
    {"process_name": "valorant.exe", "label": "Valorant"},
    {"process_name": "minecraft.exe", "label": "Minecraft"},
    {"process_name": "garena.exe", "label": "Garena"},
)
