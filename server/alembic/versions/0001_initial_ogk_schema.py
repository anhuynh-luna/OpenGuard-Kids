"""Khởi tạo 11 bảng cốt lõi OGK-Server (SQLite WAL, NT2/NT3/NT5/NT6).

Revision ID: 0001_initial_ogk_schema
Revises:
Create Date: 2026-12-03 22:05:00
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_ogk_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("password_hash", sa.String(length=512), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False, server_default="parent"),
        sa.Column("totp_secret_enc", sa.String(length=512), nullable=True),
        sa.Column("failed_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("role IN ('parent', 'admin')", name="ck_users_role"),
        sa.CheckConstraint("failed_attempts >= 0", name="ck_users_failed_attempts_nonneg"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("email"),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    op.create_table(
        "children",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("parent_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("age_group", sa.String(length=10), nullable=False, server_default="6-11"),
        sa.Column("avatar_id", sa.String(length=64), nullable=False, server_default="avatar_star"),
        sa.Column("child_view_pin_hash", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("age_group IN ('6-11', '12-15')", name="ck_children_age_group"),
        sa.ForeignKeyConstraint(["parent_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_children_parent_id", "children", ["parent_id"], unique=False)

    op.create_table(
        "devices",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("child_id", sa.Integer(), nullable=False),
        sa.Column("parent_id", sa.Integer(), nullable=False),
        sa.Column("device_name", sa.String(length=120), nullable=False),
        sa.Column("os_version", sa.String(length=120), nullable=False),
        sa.Column("fingerprint_hash", sa.String(length=128), nullable=False),
        sa.Column("refresh_token_hash", sa.String(length=256), nullable=True),
        sa.Column("policy_hmac_secret_enc", sa.String(length=512), nullable=False),
        sa.Column("is_revoked", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("consent_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consent_ip", sa.String(length=64), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("current_policy_version", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="offline"),
        sa.CheckConstraint(
            "status IN ('online', 'offline', 'locked', 'paused')",
            name="ck_devices_status",
        ),
        sa.CheckConstraint("current_policy_version >= 0", name="ck_devices_policy_version_nonneg"),
        sa.ForeignKeyConstraint(["child_id"], ["children.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["parent_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("fingerprint_hash"),
    )
    op.create_index("ix_devices_parent_child", "devices", ["parent_id", "child_id"], unique=False)

    op.create_table(
        "pairing_codes",
        sa.Column("code", sa.String(length=16), nullable=False),
        sa.Column("parent_id", sa.Integer(), nullable=False),
        sa.Column("child_id", sa.Integer(), nullable=False),
        sa.Column("consent_confirmed", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("consent_ip", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["child_id"], ["children.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["parent_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("code"),
    )
    op.create_index("ix_pairing_codes_parent_child", "pairing_codes", ["parent_id", "child_id"], unique=False)

    op.create_table(
        "policies",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("child_id", sa.Integer(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("weekday_quota_min", sa.Integer(), nullable=False, server_default="90"),
        sa.Column("weekend_quota_min", sa.Integer(), nullable=False, server_default="120"),
        sa.Column("schedule_matrix_json", sa.Text(), nullable=False),
        sa.Column("app_rules_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("domain_categories_json", sa.Text(), nullable=False),
        sa.Column("custom_allow_domains_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("custom_block_domains_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("enforce_safesearch", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("block_doh", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("pause_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("hmac_signature", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("updated_by", sa.Integer(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("version >= 1", name="ck_policies_version_pos"),
        sa.CheckConstraint("weekday_quota_min >= 0", name="ck_policies_weekday_quota_nonneg"),
        sa.CheckConstraint("weekend_quota_min >= 0", name="ck_policies_weekend_quota_nonneg"),
        sa.ForeignKeyConstraint(["child_id"], ["children.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("child_id", "version", name="uq_policies_child_version"),
    )
    op.create_index("ix_policies_child_id", "policies", ["child_id"], unique=False)

    op.create_table(
        "domain_catalog",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("is_permanent_allow", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("description", sa.String(length=255), nullable=False, server_default=""),
        sa.CheckConstraint(
            "category IN ('education', 'entertainment', 'social', 'games', 'inappropriate', 'uncategorized')",
            name="ck_domain_catalog_category",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("domain"),
    )
    op.create_index("ix_domain_catalog_domain", "domain_catalog", ["domain"], unique=True)
    op.create_index("ix_domain_catalog_category", "domain_catalog", ["category"], unique=False)

    op.create_table(
        "events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("idempotency_key", sa.String(length=64), nullable=False),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("device_id", sa.Integer(), nullable=False),
        sa.Column("child_id", sa.Integer(), nullable=False),
        sa.Column("type", sa.String(length=32), nullable=False),
        sa.Column("subject", sa.String(length=255), nullable=False),
        sa.Column("duration_sec", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("policy_id", sa.Integer(), nullable=True),
        sa.CheckConstraint(
            "type IN ('app_start', 'app_stop', 'domain_query', 'blocked_app', 'blocked_domain', "
            "'quota_warning', 'locked', 'unlock_request', 'override_granted')",
            name="ck_events_type",
        ),
        sa.CheckConstraint("duration_sec >= 0", name="ck_events_duration_nonneg"),
        sa.ForeignKeyConstraint(["child_id"], ["children.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["policy_id"], ["policies.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("idempotency_key"),
    )
    op.create_index("ix_events_child_ts", "events", ["child_id", "ts"], unique=False)
    op.create_index("ix_events_device_ts", "events", ["device_id", "ts"], unique=False)
    op.create_index("ix_events_ts", "events", ["ts"], unique=False)

    op.create_table(
        "child_requests",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("child_id", sa.Integer(), nullable=False),
        sa.Column("device_id", sa.Integer(), nullable=False),
        sa.Column("request_type", sa.String(length=24), nullable=False),
        sa.Column("requested_minutes", sa.Integer(), nullable=True),
        sa.Column("subject", sa.String(length=255), nullable=True),
        sa.Column("child_note", sa.String(length=300), nullable=False, server_default=""),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
        sa.Column("parent_reply", sa.String(length=300), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "request_type IN ('extra_time', 'false_positive')",
            name="ck_child_requests_type",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'denied')",
            name="ck_child_requests_status",
        ),
        sa.CheckConstraint(
            "requested_minutes IS NULL OR requested_minutes > 0",
            name="ck_child_requests_minutes_pos",
        ),
        sa.ForeignKeyConstraint(["child_id"], ["children.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_child_requests_child_status", "child_requests", ["child_id", "status"], unique=False)

    op.create_table(
        "device_commands",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("device_id", sa.Integer(), nullable=False),
        sa.Column("command_type", sa.String(length=32), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "command_type IN ('LOCK_NOW', 'UNLOCK_NOW', 'ADD_TIME', 'WIPE_LOCAL_CACHE', 'POLICY_UPDATED')",
            name="ck_device_commands_type",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'sent', 'acked', 'expired')",
            name="ck_device_commands_status",
        ),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_device_commands_device_status", "device_commands", ["device_id", "status"], unique=False)

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("parent_id", sa.Integer(), nullable=False),
        sa.Column("child_id", sa.Integer(), nullable=True),
        sa.Column("actor_name", sa.String(length=120), nullable=False),
        sa.Column("actor_role", sa.String(length=24), nullable=False),
        sa.Column("actor_ip", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("summary_for_child", sa.String(length=500), nullable=False),
        sa.Column("old_value_json", sa.Text(), nullable=True),
        sa.Column("new_value_json", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["child_id"], ["children.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["parent_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_logs_parent_child", "audit_logs", ["parent_id", "child_id"], unique=False)
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"], unique=False)

    op.create_table(
        "sessions",
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("child_id", sa.Integer(), nullable=True),
        sa.Column("role", sa.String(length=20), nullable=False),
        sa.Column("csrf_token", sa.String(length=128), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.CheckConstraint("role IN ('parent', 'child-view', 'admin')", name="ck_sessions_role"),
        sa.ForeignKeyConstraint(["child_id"], ["children.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("session_id"),
    )
    op.create_index("ix_sessions_user_id", "sessions", ["user_id"], unique=False)
    op.create_index("ix_sessions_child_id", "sessions", ["child_id"], unique=False)


def downgrade() -> None:
    op.drop_table("sessions")
    op.drop_table("audit_logs")
    op.drop_table("device_commands")
    op.drop_table("child_requests")
    op.drop_table("events")
    op.drop_table("domain_catalog")
    op.drop_table("policies")
    op.drop_table("pairing_codes")
    op.drop_table("devices")
    op.drop_table("children")
    op.drop_table("users")
