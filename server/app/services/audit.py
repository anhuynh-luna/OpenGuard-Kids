"""Dịch vụ ghi Nhật ký thay đổi luật (Audit Log — NT5 minh bạch hai chiều)."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from server.app.models.telemetry import AuditLog


def record_audit_log(
    db: Session,
    *,
    parent_id: int,
    child_id: int | None,
    actor_name: str,
    actor_role: str,
    actor_ip: str,
    action: str,
    summary_for_child: str,
    old_value: Any = None,
    new_value: Any = None,
) -> AuditLog:
    """Thêm bản ghi AuditLog kèm giải thích tiếng Việt dễ hiểu cho trẻ."""
    entry = AuditLog(
        parent_id=parent_id,
        child_id=child_id,
        actor_name=actor_name,
        actor_role=actor_role,
        actor_ip=actor_ip,
        action=action,
        summary_for_child=summary_for_child,
        old_value_json=(
            json.dumps(old_value, ensure_ascii=False) if old_value is not None else None
        ),
        new_value_json=(
            json.dumps(new_value, ensure_ascii=False) if new_value is not None else None
        ),
    )
    db.add(entry)
    return entry
