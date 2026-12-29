"""ORM models cho sự kiện NT2, yêu cầu của trẻ NT3, lệnh khẩn và nhật ký minh bạch NT5."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.app.core.db import Base
from server.app.models.identity import utcnow

if TYPE_CHECKING:
    from server.app.models.identity import Child, Device


class Event(Base):
    """Bảng sự kiện tối thiểu hóa dữ liệu (NT2).

    CHỈ CHỨA ĐÚNG 7 trường nghiệp vụ cốt lõi:
      ts, device_id, child_id, type, subject, duration_sec, policy_id
    cùng 2 khóa kỹ thuật: id, idempotency_key.
    Tuyệt đối không thêm URL đầy đủ, tiêu đề cửa sổ, nội dung gõ phím hay ảnh chụp màn hình.
    """

    __tablename__ = "events"
    __table_args__ = (
        CheckConstraint(
            "type IN ("
            "'app_start', 'app_stop', 'domain_query', 'blocked_app', 'blocked_domain', "
            "'quota_warning', 'locked', 'unlock_request', 'override_granted'"
            ")",
            name="ck_events_type",
        ),
        CheckConstraint("duration_sec >= 0", name="ck_events_duration_nonneg"),
        Index("ix_events_child_ts", "child_id", "ts"),
        Index("ix_events_device_ts", "device_id", "ts"),
        Index("ix_events_ts", "ts"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    idempotency_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    device_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("devices.id", ondelete="CASCADE"),
        nullable=False,
    )
    child_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        nullable=False,
    )
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    duration_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    policy_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("policies.id", ondelete="SET NULL"),
        nullable=True,
    )

    device: Mapped[Device] = relationship(back_populates="events")
    child: Mapped[Child] = relationship(back_populates="events")


class ChildRequest(Base):
    """Yêu cầu xin thêm giờ hoặc báo chặn nhầm từ trẻ (NT3 — Trẻ có tiếng nói)."""

    __tablename__ = "child_requests"
    __table_args__ = (
        CheckConstraint(
            "request_type IN ('extra_time', 'false_positive')",
            name="ck_child_requests_type",
        ),
        CheckConstraint(
            "status IN ('pending', 'approved', 'denied')",
            name="ck_child_requests_status",
        ),
        CheckConstraint(
            "requested_minutes IS NULL OR requested_minutes > 0",
            name="ck_child_requests_minutes_pos",
        ),
        Index("ix_child_requests_child_status", "child_id", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    child_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        nullable=False,
    )
    device_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("devices.id", ondelete="CASCADE"),
        nullable=False,
    )
    request_type: Mapped[str] = mapped_column(String(24), nullable=False)
    requested_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    subject: Mapped[str | None] = mapped_column(String(255), nullable=True)
    child_note: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    parent_reply: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    child: Mapped[Child] = relationship(back_populates="requests")
    device: Mapped[Device] = relationship(back_populates="requests")


class DeviceCommand(Base):
    """Lệnh khẩn đẩy xuống OGK-Agent qua WebSocket hoặc fallback Heartbeat."""

    __tablename__ = "device_commands"
    __table_args__ = (
        CheckConstraint(
            "command_type IN ('LOCK_NOW', 'UNLOCK_NOW', 'ADD_TIME', 'WIPE_LOCAL_CACHE', 'POLICY_UPDATED')",
            name="ck_device_commands_type",
        ),
        CheckConstraint(
            "status IN ('pending', 'sent', 'acked', 'expired')",
            name="ck_device_commands_status",
        ),
        Index("ix_device_commands_device_status", "device_id", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("devices.id", ondelete="CASCADE"),
        nullable=False,
    )
    command_type: Mapped[str] = mapped_column(String(32), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    created_by: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    acked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    device: Mapped[Device] = relationship(back_populates="commands")


class AuditLog(Base):
    """Nhật ký thay đổi luật minh bạch hai chiều (NT5 — Trẻ em được quyền xem)."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_parent_child", "parent_id", "child_id"),
        Index("ix_audit_logs_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    parent_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    child_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        nullable=True,
    )
    actor_name: Mapped[str] = mapped_column(String(120), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(24), nullable=False)
    actor_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    summary_for_child: Mapped[str] = mapped_column(String(500), nullable=False)
    old_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    child: Mapped[Child | None] = relationship(back_populates="audit_logs")


class ChildTask(Base):
    """Nhiệm vụ / Việc nhà thưởng thêm giờ do Phụ huynh giao cho Trẻ (F1 Nên có + NT3)."""

    __tablename__ = "child_tasks"
    __table_args__ = (
        CheckConstraint(
            "status IN ('open', 'child_done', 'approved')",
            name="ck_child_tasks_status",
        ),
        CheckConstraint(
            "reward_minutes >= 1 AND reward_minutes <= 120",
            name="ck_child_tasks_reward_range",
        ),
        Index("ix_child_tasks_child_status", "child_id", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    child_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        nullable=False,
    )
    parent_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    reward_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=15)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
