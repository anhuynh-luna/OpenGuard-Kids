"""Pydantic v2 schemas cho xác thực phụ huynh và chế độ child-view."""

from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field, field_validator


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    email: str = Field(..., min_length=5, max_length=255)
    display_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=10, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        val = value.lower()
        if "@" not in val or "." not in val.split("@")[-1]:
            raise ValueError("Địa chỉ email không hợp lệ.")
        return val


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)
    totp_code: str | None = Field(default=None, max_length=12)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.lower()


class TotpEnableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    secret: str = Field(..., min_length=16, max_length=64)
    code: str = Field(..., min_length=6, max_length=12)


class TotpDisableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    code: str = Field(..., min_length=6, max_length=12)


class ChildViewLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    child_id: int = Field(..., ge=1)
    pin: str = Field(..., min_length=4, max_length=16)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    display_name: str
    role: str
    created_at: datetime


class AuthSessionResponse(BaseModel):
    role: str
    csrf_token: str
    user: UserOut | None = None
    child_id: int | None = None
    child_name: str | None = None
