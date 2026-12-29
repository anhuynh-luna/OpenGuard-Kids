"""Router đồng bộ lô sự kiện ngoại tuyến với idempotency_key chống đếm trùng (NT2)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from server.app.core.db import get_db
from server.app.core.deps import get_current_device
from server.app.models.identity import Device
from server.app.models.telemetry import Event
from server.app.schemas.event import EventBatchRequest

router = APIRouter(prefix="/api/v1/events", tags=["events"])


@router.post("/batch")
def ingest_events_batch(
    payload: EventBatchRequest,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    """Nhận tối đa 100 sự kiện NT2/lô, bỏ qua trùng lặp qua UNIQUE(idempotency_key)."""
    for ev in payload.events:
        if ev.device_id != device.id or ev.child_id != device.child_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Không được phép gửi sự kiện thay cho thiết bị hoặc trẻ khác.",
            )

    inserted = 0
    for ev in payload.events:
        stmt = (
            sqlite_insert(Event)
            .values(
                idempotency_key=ev.idempotency_key,
                ts=ev.ts,
                device_id=ev.device_id,
                child_id=ev.child_id,
                type=ev.type,
                subject=ev.subject,
                duration_sec=ev.duration_sec,
                policy_id=ev.policy_id,
            )
            .on_conflict_do_nothing(index_elements=["idempotency_key"])
        )
        res = db.execute(stmt)
        inserted += int(res.rowcount or 0)

    db.commit()
    total = len(payload.events)
    return {
        "received": total,
        "inserted": inserted,
        "duplicates_ignored": total - inserted,
    }
