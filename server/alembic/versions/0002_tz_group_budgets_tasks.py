"""Bổ sung timezone_offset_min, group_budgets_json vào policies và tạo bảng child_tasks (F1 + NT3).

Revision ID: 0002_tz_group_budgets_tasks
Revises: 0001_initial_ogk_schema
Create Date: 2026-12-08 02:06:00
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_tz_group_budgets_tasks"
down_revision: Union[str, None] = "0001_initial_ogk_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("policies") as batch_op:
        batch_op.add_column(
            sa.Column("timezone_offset_min", sa.Integer(), nullable=False, server_default="420")
        )
        batch_op.add_column(
            sa.Column(
                "group_budgets_json",
                sa.Text(),
                nullable=False,
                server_default='{"education": 0, "games": 45, "entertainment": 30, "social": 0}',
            )
        )

    op.create_table(
        "child_tasks",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("child_id", sa.Integer(), nullable=False),
        sa.Column("parent_id", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("reward_minutes", sa.Integer(), nullable=False, server_default="15"),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="open"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("status IN ('open', 'child_done', 'approved')", name="ck_child_tasks_status"),
        sa.CheckConstraint(
            "reward_minutes >= 1 AND reward_minutes <= 120",
            name="ck_child_tasks_reward_range",
        ),
        sa.ForeignKeyConstraint(["child_id"], ["children.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["parent_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_child_tasks_child_status", "child_tasks", ["child_id", "status"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_child_tasks_child_status", table_name="child_tasks")
    op.drop_table("child_tasks")
    with op.batch_alter_table("policies") as batch_op:
        batch_op.drop_column("group_budgets_json")
        batch_op.drop_column("timezone_offset_min")
