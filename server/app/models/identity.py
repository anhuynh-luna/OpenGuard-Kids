"""ORM models cho danh tính, gia đình, thiết bị, ghép đôi và phiên đăng nhập."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.app.core.db import Base

if TYPE_CHECKING:
    from server.app.models.policy import Policy
    from server.app.models.telemetry import AuditLog, ChildRequest, DeviceCommand, Event


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    """Tài khoản phụ huynh hoặc quản trị viên hệ thống."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('parent', 'admin')", name="ck_users_role"),
        CheckConstraint("failed_attempts >= 0", name="ck_users_failed_attempts_nonneg"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="parent")
    totp_secret_enc: Mapped[str | None] = mapped_column(String(512), nullable=True)
    failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    children: Mapped[list[Child]] = relationship(
        back_populates="parent",
        cascade="all, delete-orphan",
    )
    devices: Mapped[list[Device]] = relationship(
        back_populates="parent",
        cascade="all, delete-orphan",
    )
    sessions: Mapped[list[SessionToken]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )


class Child(Base):
    """Hồ sơ trẻ em (1 phụ huynh : n trẻ em)."""

    __tablename__ = "children"
    __table_args__ = (
        CheckConstraint("age_group IN ('6-11', '12-15')", name="ck_children_age_group"),
        Index("ix_children_parent_id", "parent_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    parent_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    age_group: Mapped[str] = mapped_column(String(10), nullable=False, default="6-11")
    avatar_id: Mapped[str] = mapped_column(String(64), nullable=False, default="avatar_star")
    child_view_pin_hash: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    parent: Mapped[User] = relationship(back_populates="children")
    devices: Mapped[list[Device]] = relationship(
        back_populates="child",
        cascade="all, delete-orphan",
    )
    policies: Mapped[list[Policy]] = relationship(
        back_populates="child",
        cascade="all, delete-orphan",
    )
    events: Mapped[list[Event]] = relationship(
        back_populates="child",
        cascade="all, delete-orphan",
    )
    requests: Mapped[list[ChildRequest]] = relationship(
        back_populates="child",
        cascade="all, delete-orphan",
    )
    audit_logs: Mapped[list[AuditLog]] = relationship(
        back_populates="child",
        cascade="all, delete-orphan",
    )


class Device(Base):
    """Thiết bị Windows được ghép đôi (1 trẻ em : m thiết bị)."""

    __tablename__ = "devices"
    __table_args__ = (
        CheckConstraint(
            "status IN ('online', 'offline', 'locked', 'paused')",
            name="ck_devices_status",
        ),
        CheckConstraint(
            "current_policy_version >= 0",
            name="ck_devices_policy_version_nonneg",
        ),
        Index("ix_devices_parent_child", "parent_id", "child_id"),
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
    device_name: Mapped[str] = mapped_column(String(120), nullable=False)
    os_version: Mapped[str] = mapped_column(String(120), nullable=False)
    fingerprint_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    refresh_token_hash: Mapped[str | None] = mapped_column(String(256), nullable=True)
    policy_hmac_secret_enc: Mapped[str] = mapped_column(String(512), nullable=False)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    consent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consent_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    current_policy_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="offline")

    parent: Mapped[User] = relationship(back_populates="devices")
    child: Mapped[Child] = relationship(back_populates="devices")
    events: Mapped[list[Event]] = relationship(
        back_populates="device",
        cascade="all, delete-orphan",
    )
    commands: Mapped[list[DeviceCommand]] = relationship(
        back_populates="device",
        cascade="all, delete-orphan",
    )
    requests: Mapped[list[ChildRequest]] = relationship(
        back_populates="device",
        cascade="all, delete-orphan",
    )


class PairingCode(Base):
    """Mã ghép đôi 8 ký tự (hiệu lực 10 phút), lưu đồng ý phụ huynh theo NĐ 13/2023."""

    __tablename__ = "pairing_codes"
    __table_args__ = (
        Index("ix_pairing_codes_parent_child", "parent_id", "child_id"),
    )

    code: Mapped[str] = mapped_column(String(16), primary_key=True)
    parent_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    child_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        nullable=False,
    )
    consent_confirmed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    consent_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SessionToken(Base):
    """Phiên đăng nhập web (parent, child-view, admin) kèm CSRF token."""

    __tablename__ = "sessions"
    __table_args__ = (
        CheckConstraint(
            "role IN ('parent', 'child-view', 'admin')",
            name="ck_sessions_role",
        ),
        Index("ix_sessions_user_id", "user_id"),
        Index("ix_sessions_child_id", "child_id"),
    )

    session_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    user_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=True,
    )
    child_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        nullable=True,
    )
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    csrf_token: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    user: Mapped[User | None] = relationship(back_populates="sessions")
