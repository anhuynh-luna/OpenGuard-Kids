"""Tự động xóa dữ liệu quá hạn 90 ngày theo Nghị định 13/2023/NĐ-CP."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete
from sqlalchemy.orm import Session

from server.app.core.config import settings
from server.app.core.db import SessionLocal
from server.app.models.telemetry import AuditLog, Event


def purge_expired_data(
    db: Session,
    retention_days: int | None = None,
    now_utc: datetime | None = None,
) -> dict[str, int]:
    """Xóa sạch sự kiện và audit log cũ hơn `retention_days` (mặc định 90 ngày)."""
    days = retention_days if retention_days is not None else settings.retention_days
    now = now_utc or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)

    del_events = db.execute(delete(Event).where(Event.ts < cutoff))
    del_audits = db.execute(delete(AuditLog).where(AuditLog.created_at < cutoff))
    db.commit()

    return {
        "deleted_events": int(del_events.rowcount or 0),
        "deleted_audit_logs": int(del_audits.rowcount or 0),
    }


async def retention_background_loop(stop_event: asyncio.Event) -> None:
    """Tác vụ nền chạy lúc khởi động server và lặp lại mỗi 24 giờ."""
    while not stop_event.is_set():
        try:
            with SessionLocal() as db:
                purge_expired_data(db)
        except Exception:
            # Không làm sập server nếu DB chưa migrate khi khởi động lần đầu
            pass

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=24 * 3600)
        except asyncio.TimeoutError:
            continue
