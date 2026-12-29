"""Pydantic v2 schemas cho quản lý trẻ em, thiết bị và ghép đôi (Enrollment)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ChildCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(..., min_length=1, max_length=120)
    age_group: Literal["6-11", "12-15"] = "6-11"
    avatar_id: str = Field(default="avatar_star", max_length=64)
    child_view_pin: str | None = Field(default=None, min_length=4, max_length=16)


class ChildOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    parent_id: int
    name: str
    age_group: str
    avatar_id: str
    created_at: datetime


class DeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    child_id: int
    parent_id: int
    device_name: str
    os_version: str
    is_revoked: bool
    consent_at: datetime
    consent_ip: str
    last_seen_at: datetime | None
    current_policy_version: int
    status: str


class PairingCodeCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    child_id: int = Field(..., ge=1)
    consent_confirmed: bool = Field(
        ...,
        description="Xác nhận đồng ý của cha/mẹ theo Nghị định 13/2023/NĐ-CP",
    )


class PairingCodeResponse(BaseModel):
    code: str
    child_id: int
    consent_confirmed: bool
    expires_at: datetime


class EnrollDeviceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    pairing_code: str = Field(..., min_length=8, max_length=16)
    device_name: str = Field(..., min_length=1, max_length=120)
    os_version: str = Field(..., min_length=1, max_length=120)
    device_fingerprint: str = Field(..., min_length=8, max_length=128)


class EnrollDeviceResponse(BaseModel):
    device_id: int
    child_id: int
    access_token: str
    refresh_token: str
    policy_hmac_key: str
    signed_policy: dict[str, Any]
    recovery_totp_secret: str | None = None


class DeviceRefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_id: int = Field(..., ge=1)
    refresh_token: str = Field(..., min_length=16, max_length=256)


class DeviceRefreshResponse(BaseModel):
    access_token: str
    expires_in_sec: int


class UninstallVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    parent_password: str = Field(..., min_length=1, max_length=128)
    reason: str = Field(default="Gỡ cài đặt hợp pháp theo yêu cầu phụ huynh", max_length=255)
