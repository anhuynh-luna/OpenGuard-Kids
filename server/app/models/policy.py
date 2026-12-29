"""ORM models cho chính sách (Policy) và danh mục phân loại tên miền (DomainCatalog)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.app.core.constants import DEFAULT_WEEKDAY_QUOTA_MIN, DEFAULT_WEEKEND_QUOTA_MIN
from server.app.core.db import Base
from server.app.models.identity import utcnow

if TYPE_CHECKING:
    from server.app.models.identity import Child


def default_schedule_matrix_json() -> str:
    """Lịch mặc định 7x48 (độ phân giải 30 phút): cho phép từ 07:00 đến 21:00 mỗi ngày."""
    day_row = [1 if 14 <= slot < 42 else 0 for slot in range(48)]
    return json.dumps([list(day_row) for _ in range(7)])


def default_domain_categories_json() -> str:
    """Cấu hình mặc định 6 nhóm tên miền cho trẻ 6-11 tuổi (chặn social & inappropriate)."""
    return json.dumps(
        {
            "education": "allow",
            "entertainment": "allow",
            "social": "block",
            "games": "budget",
            "inappropriate": "block",
            "uncategorized": "allow",
        }
    )


def default_group_budgets_json() -> str:
    """Ngân sách mặc định theo nhóm ứng dụng (phút/ngày; 0 = không giới hạn cho Học tập)."""
    return json.dumps(
        {
            "education": 0,
            "games": 45,
            "entertainment": 30,
            "social": 0,
        }
    )


class Policy(Base):
    """Chính sách đồng hành theo từng trẻ, có phiên bản tăng đơn điệu và chữ ký HMAC."""

    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("child_id", "version", name="uq_policies_child_version"),
        CheckConstraint("version >= 1", name="ck_policies_version_pos"),
        CheckConstraint("weekday_quota_min >= 0", name="ck_policies_weekday_quota_nonneg"),
        CheckConstraint("weekend_quota_min >= 0", name="ck_policies_weekend_quota_nonneg"),
        Index("ix_policies_child_id", "child_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    child_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("children.id", ondelete="CASCADE"),
        nullable=False,
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    weekday_quota_min: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=DEFAULT_WEEKDAY_QUOTA_MIN,
    )
    weekend_quota_min: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=DEFAULT_WEEKEND_QUOTA_MIN,
    )
    timezone_offset_min: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=420,
        server_default="420",
    )
    group_budgets_json: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=default_group_budgets_json,
    )
    schedule_matrix_json: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=default_schedule_matrix_json,
    )
    app_rules_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    domain_categories_json: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=default_domain_categories_json,
    )
    custom_allow_domains_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    custom_block_domains_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    enforce_safesearch: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    block_doh: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    pause_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    hmac_signature: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    updated_by: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    child: Mapped[Child] = relationship(back_populates="policies")


class DomainCatalog(Base):
    """Danh mục phân loại tên miền an toàn (tối thiểu 200 mục chia 6 nhóm, không chứa NSFW thật)."""

    __tablename__ = "domain_catalog"
    __table_args__ = (
        CheckConstraint(
            "category IN ('education', 'entertainment', 'social', 'games', 'inappropriate', 'uncategorized')",
            name="ck_domain_catalog_category",
        ),
        Index("ix_domain_catalog_category", "category"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    is_permanent_allow: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
