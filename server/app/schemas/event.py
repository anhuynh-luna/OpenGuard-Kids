"""Pydantic v2 schemas cho sự kiện OGK tuân thủ tuyệt đối NT2 (Tối thiểu dữ liệu)."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from server.app.core.constants import APP_EVENT_TYPES, DOMAIN_EVENT_TYPES

EventTypeLiteral = Literal[
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
]

# Các hậu tố tên miền 2 cấp phổ biến tại Việt Nam & quốc tế để trích eTLD+1 ngoại tuyến
TWO_LEVEL_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "edu.vn",
        "gov.vn",
        "com.vn",
        "net.vn",
        "org.vn",
        "int.vn",
        "ac.vn",
        "biz.vn",
        "info.vn",
        "pro.vn",
        "name.vn",
        "health.vn",
        "co.uk",
        "ac.uk",
        "gov.uk",
        "org.uk",
        "edu.au",
        "com.au",
        "gov.au",
        "co.jp",
        "ne.jp",
        "ac.jp",
        "go.jp",
        "com.sg",
        "edu.sg",
        "gov.sg",
        "mit.edu",
    }
)

_FORBIDDEN_URL_TOKENS = ("://", "/", "?", "#", "@", "\\")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_APP_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")


def extract_etld_plus_one(raw_domain: str) -> str:
    """Chuẩn hóa hostname thành tên miền cấp hai (eTLD+1), từ chối full URL/path/query."""
    value = raw_domain.strip().lower().rstrip(".")
    if not value:
        raise ValueError("NT2: tên miền không được để trống.")
    if any(tok in value for tok in _FORBIDDEN_URL_TOKENS) or any(ch.isspace() for ch in value):
        raise ValueError("NT2: cấm lưu URL đầy đủ, đường dẫn, query string hoặc khoảng trắng.")
    if ":" in value:
        raise ValueError("NT2: không lưu cổng (port) hoặc scheme trong subject tên miền.")

    labels = value.split(".")
    if len(labels) < 2:
        raise ValueError("NT2: tên miền phải có ít nhất 2 nhãn (eTLD+1).")
    if not all(_DOMAIN_LABEL_RE.match(label) for label in labels):
        raise ValueError("NT2: tên miền chứa ký tự không hợp lệ.")

    last_two = ".".join(labels[-2:])
    if last_two in TWO_LEVEL_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def validate_app_subject(raw_app: str) -> str:
    """Chỉ cho phép tên tiến trình/ứng dụng gọn (ví dụ chrome.exe), không lưu path hay tiêu đề cửa sổ."""
    value = raw_app.strip().lower()
    if not value:
        raise ValueError("NT2: tên ứng dụng không được để trống.")
    if any(tok in value for tok in _FORBIDDEN_URL_TOKENS) or any(ch.isspace() for ch in value):
        raise ValueError("NT2: cấm lưu đường dẫn đầy đủ hoặc tiêu đề cửa sổ trong subject ứng dụng.")
    if not _APP_NAME_RE.match(value):
        raise ValueError("NT2: tên ứng dụng chứa ký tự không hợp lệ.")
    return value


class EventIn(BaseModel):
    """Lược đồ đầu vào sự kiện NT2: từ chối mọi trường dư thừa (extra='forbid')."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    idempotency_key: str = Field(..., min_length=8, max_length=64)
    ts: datetime
    device_id: int = Field(..., ge=1)
    child_id: int = Field(..., ge=1)
    type: EventTypeLiteral
    subject: str = Field(..., min_length=1, max_length=255)
    duration_sec: int = Field(default=0, ge=0, le=86400)
    policy_id: int | None = Field(default=None, ge=1)

    @field_validator("ts")
    @classmethod
    def ensure_utc_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def enforce_nt2_subject(self) -> EventIn:
        if self.type in DOMAIN_EVENT_TYPES:
            self.subject = extract_etld_plus_one(self.subject)
        elif self.type in APP_EVENT_TYPES:
            self.subject = validate_app_subject(self.subject)
        else:
            # Các sự kiện hệ thống (quota_warning, locked, unlock_request, override_granted)
            if any(tok in self.subject for tok in _FORBIDDEN_URL_TOKENS):
                raise ValueError("NT2: subject sự kiện hệ thống không được chứa URL hoặc đường dẫn.")
            self.subject = self.subject[:120]
        return self


class EventBatchRequest(BaseModel):
    """Lô đồng bộ ngoại tuyến (tối đa 100 sự kiện/lô)."""

    model_config = ConfigDict(extra="forbid")

    events: list[EventIn] = Field(..., min_length=1, max_length=100)


class EventOut(BaseModel):
    """Lược đồ phản hồi sự kiện NT2."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    idempotency_key: str
    ts: datetime
    device_id: int
    child_id: int
    type: EventTypeLiteral
    subject: str
    duration_sec: int
    policy_id: int | None
