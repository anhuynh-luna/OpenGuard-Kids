"""Pydantic v2 schemas cho Heartbeat, Lệnh khẩn, Yêu cầu trẻ em (NT3), Báo cáo & Audit Log (NT5)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class InstalledAppItem(BaseModel):
    """Metadata ứng dụng đã cài trên máy trẻ (NT2: chỉ đọc từ Uninstall Registry & Start Menu)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    display_name: str = Field(..., min_length=1, max_length=120)
    process_name: str = Field(..., min_length=1, max_length=120)
    publisher: str | None = Field(default=None, max_length=160)
    original_filename: str | None = Field(default=None, max_length=160)
    product_name: str | None = Field(default=None, max_length=160)
    sha256: str | None = Field(default=None, max_length=64)
    suggested_group: Literal["games", "education", "general"] = "general"
    icon_b64: str | None = Field(default=None, max_length=6000)


class DiscoveredAppHashItem(BaseModel):
    """Báo cáo SHA-256 mới khi Multi-Signal Priority 1 khớp bản cập nhật mới của ứng dụng bị quản lý."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    rule_process_name: str = Field(..., min_length=1, max_length=120)
    process_name: str = Field(..., min_length=1, max_length=120)
    new_sha256: str = Field(..., min_length=64, max_length=64)
    publisher: str = Field(default="", max_length=200)
    original_filename: str = Field(default="", max_length=160)
    product_name: str = Field(default="", max_length=160)


class HeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_version: int = Field(..., ge=0)
    active_seconds_today: int = Field(..., ge=0, le=86400)
    monotonic_uptime_sec: float = Field(..., ge=0)
    local_wall_utc: datetime
    tray_ui_alive: bool = True
    tray_tamper_detected: bool = False
    agent_status: Literal["online", "offline", "locked", "paused"] = "online"
    running_apps: list[str] = Field(default_factory=list, max_length=50)
    running_app_hashes: dict[str, str] = Field(default_factory=dict)
    recent_domains: list[str] = Field(default_factory=list, max_length=50)
    installed_apps: list[InstalledAppItem] | None = Field(default=None, max_length=200)
    installed_apps_digest: str | None = Field(default=None, max_length=64)
    discovered_app_hashes: list[DiscoveredAppHashItem] = Field(default_factory=list, max_length=30)
    group_active_seconds: dict[str, int] = Field(default_factory=dict)


class PendingCommandOut(BaseModel):
    id: int
    command_type: str
    payload: dict[str, Any]
    status: str
    created_at: datetime


class HeartbeatResponse(BaseModel):
    server_utc: datetime
    clock_skew_sec: int
    clock_tamper_suspected: bool
    latest_policy_version: int
    policy_update_required: bool
    pending_commands: list[PendingCommandOut]
    purge_requested: bool


class CommandCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command_type: Literal[
        "LOCK_NOW",
        "UNLOCK_NOW",
        "ADD_TIME",
        "REVOKE_TIME",
        "PAUSE_2H",
        "WIPE_LOCAL_CACHE",
    ]
    minutes: int | None = Field(default=None, ge=1, le=240)
    reason: str | None = Field(default=None, max_length=300)
    grace_seconds: int = Field(default=60, ge=0, le=300)


class CommandOut(BaseModel):
    id: int
    device_id: int
    command_type: str
    payload: dict[str, Any]
    status: str
    delivered_via_ws: bool = False
    created_at: datetime
    acked_at: datetime | None = None


class ChildRequestCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    request_type: Literal["extra_time", "false_positive"]
    requested_minutes: int | None = Field(default=None, ge=1, le=120)
    subject: str | None = Field(default=None, max_length=255)
    child_note: str = Field(default="", max_length=300)


class ChildRequestResolve(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    decision: Literal["approved", "denied"]
    granted_minutes: int | None = Field(default=None, ge=1, le=120)
    parent_reply: str = Field(default="", max_length=300)


class ChildRequestOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    child_id: int
    device_id: int
    request_type: str
    requested_minutes: int | None
    subject: str | None
    child_note: str
    status: str
    parent_reply: str | None
    created_at: datetime
    resolved_at: datetime | None


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    child_id: int | None
    actor_name: str
    actor_role: str
    action: str
    summary_for_child: str
    old_value_json: str | None
    new_value_json: str | None
    created_at: datetime


class TopItemOut(BaseModel):
    subject: str
    count: int
    duration_sec: int


class ReportSummaryOut(BaseModel):
    child_id: int
    child_name: str
    days: int
    total_active_sec: int
    blocked_app_count: int
    blocked_domain_count: int
    top_apps: list[TopItemOut]
    top_domains: list[TopItemOut]


class ChildTaskCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(..., min_length=2, max_length=200)
    reward_minutes: int = Field(default=15, ge=1, le=120)


class ChildTaskOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    child_id: int
    parent_id: int
    title: str
    reward_minutes: int
    status: str
    created_at: datetime
    completed_at: datetime | None = None
