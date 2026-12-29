"""Cấu hình trung tâm cho OGK-Server."""

from __future__ import annotations

import base64
import secrets
from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Thư mục gốc của server/ và monorepo
SERVER_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = SERVER_DIR.parent
DEFAULT_DB_PATH = SERVER_DIR / "data" / "ogk.db"


def _ephemeral_master_key_b64() -> str:
    """Sinh khóa ngẫu nhiên trong RAM cho phiên dev/test nếu chưa đặt OGK_MASTER_KEY."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def _ephemeral_jwt_secret() -> str:
    """Sinh khóa ký JWT ngẫu nhiên trong RAM nếu chưa đặt OGK_JWT_SECRET."""
    return secrets.token_urlsafe(48)


class Settings(BaseSettings):
    """Cấu hình đọc từ biến môi trường (hoặc file .env), không hardcode bí mật."""

    model_config = SettingsConfigDict(
        env_prefix="OGK_",
        env_file=str(REPO_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "OGK-Server"
    environment: str = "development"
    database_url: str = f"sqlite:///{DEFAULT_DB_PATH.as_posix()}"
    sqlite_busy_timeout_ms: int = 5000

    # Cookie & HTTPS (chỉ tắt Secure khi OGK_DEV_HTTP=1 trong unit test cục bộ)
    dev_http: bool = False
    session_cookie_name: str = "ogk_session"
    session_ttl_seconds: int = 12 * 3600  # 12 giờ cố định theo F5

    # Chống brute-force & xác thực thiết bị
    max_failed_login_attempts: int = 5
    lockout_minutes: int = 15
    device_access_token_ttl_minutes: int = 15

    # Thời hạn lưu dữ liệu theo Nghị định 13/2023/NĐ-CP
    retention_days: int = 90
    offline_policy_grace_days: int = 7

    # Khóa bí mật (nạp từ OGK_MASTER_KEY / OGK_JWT_SECRET; không hardcode)
    master_key: str = Field(default_factory=_ephemeral_master_key_b64)
    jwt_secret: str = Field(default_factory=_ephemeral_jwt_secret)


settings = Settings()
