"""Router báo cáo sử dụng, xuất CSV, nhật ký minh bạch NT5 và xóa toàn bộ dữ liệu (NĐ 13/2023)."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from server.app.api.heartbeat import DEVICE_INSTALLED_APPS, LIVE_DEVICE_ACTIVITY
from server.app.core.db import get_db
from server.app.core.deps import (
    AuthContext,
    get_client_ip,
    get_current_auth,
    get_owned_child,
    require_parent,
)
from server.app.models.identity import Device
from server.app.models.telemetry import AuditLog, ChildRequest, ChildTask, DeviceCommand, Event
from server.app.schemas.protocol import (
    AuditLogOut,
    ChildTaskCreate,
    ChildTaskOut,
    ReportSummaryOut,
    TopItemOut,
)
from server.app.services.audit import record_audit_log
from server.app.services.ws_manager import ws_manager

router = APIRouter(prefix="/api/v1", tags=["reports-audit-privacy"])


@router.get("/reports/{child_id}", response_model=ReportSummaryOut)
def get_child_report(
    child_id: int,
    days: int = Query(default=7, ge=1, le=90),
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> ReportSummaryOut:
    """Báo cáo tổng hợp dùng chung cho phụ huynh và trẻ em (NT5 minh bạch hai chiều)."""
    child = get_owned_child(db, child_id, auth)
    since = datetime.now(timezone.utc) - timedelta(days=days)

    total_active = (
        db.scalar(
            select(func.coalesce(func.sum(Event.duration_sec), 0)).where(
                Event.child_id == child.id,
                Event.ts >= since,
                Event.type.in_(("app_start", "app_stop")),
            )
        )
        or 0
    )

    blocked_app_count = (
        db.scalar(
            select(func.count(Event.id)).where(
                Event.child_id == child.id,
                Event.ts >= since,
                Event.type == "blocked_app",
            )
        )
        or 0
    )

    blocked_domain_count = (
        db.scalar(
            select(func.count(Event.id)).where(
                Event.child_id == child.id,
                Event.ts >= since,
                Event.type == "blocked_domain",
            )
        )
        or 0
    )

    top_app_rows = db.execute(
        select(
            Event.subject,
            func.count(Event.id).label("cnt"),
            func.coalesce(func.sum(Event.duration_sec), 0).label("dur"),
        )
        .where(
            Event.child_id == child.id,
            Event.ts >= since,
            Event.type.in_(("app_start", "app_stop")),
        )
        .group_by(Event.subject)
        .order_by(func.coalesce(func.sum(Event.duration_sec), 0).desc(), func.count(Event.id).desc())
        .limit(10)
    ).all()

    top_domain_rows = db.execute(
        select(
            Event.subject,
            func.count(Event.id).label("cnt"),
            func.coalesce(func.sum(Event.duration_sec), 0).label("dur"),
        )
        .where(
            Event.child_id == child.id,
            Event.ts >= since,
            Event.type.in_(("domain_query", "blocked_domain")),
        )
        .group_by(Event.subject)
        .order_by(func.count(Event.id).desc())
        .limit(10)
    ).all()

    return ReportSummaryOut(
        child_id=child.id,
        child_name=child.name,
        days=days,
        total_active_sec=int(total_active),
        blocked_app_count=int(blocked_app_count),
        blocked_domain_count=int(blocked_domain_count),
        top_apps=[
            TopItemOut(subject=row.subject, count=int(row.cnt), duration_sec=int(row.dur))
            for row in top_app_rows
        ],
        top_domains=[
            TopItemOut(subject=row.subject, count=int(row.cnt), duration_sec=int(row.dur))
            for row in top_domain_rows
        ],
    )


@router.get("/reports/{child_id}/export")
def export_child_report_csv(
    child_id: int,
    days: int = Query(default=7, ge=1, le=90),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> Response:
    """Xuất báo cáo sự kiện NT2 của trẻ ra CSV (chỉ dành cho phụ huynh)."""
    child = get_owned_child(db, child_id, auth)
    since = datetime.now(timezone.utc) - timedelta(days=days)
    rows = db.scalars(
        select(Event)
        .where(Event.child_id == child.id, Event.ts >= since)
        .order_by(Event.ts.desc())
    ).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"])
    for ev in rows:
        writer.writerow(
            [ev.ts.isoformat(), ev.device_id, ev.child_id, ev.type, ev.subject, ev.duration_sec, ev.policy_id]
        )

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="ogk_report_child_{child.id}_{days}d.csv"'
        },
    )


@router.get("/audit/{child_id}", response_model=list[AuditLogOut])
def get_child_audit_log(
    child_id: int,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> list[AuditLogOut]:
    """Nhật ký thay đổi luật (NT5: phụ huynh và chính trẻ em đều xem được)."""
    child = get_owned_child(db, child_id, auth)
    logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.child_id == child.id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(200)
    ).all()
    return [AuditLogOut.model_validate(log) for log in logs]


@router.delete("/children/{child_id}/data")
async def delete_all_child_data(
    child_id: int,
    request: Request,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """'Xóa toàn bộ dữ liệu của con tôi' (Nghị định 13/2023/NĐ-CP).

    - Xóa toàn bộ `events` và `child_requests` trên server trong 1 transaction.
    - Đẩy lệnh `WIPE_LOCAL_CACHE` qua WebSocket (+ fallback Heartbeat `purge_requested=True`)
      tới toàn bộ thiết bị của trẻ.
    """
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)

    del_events = db.execute(delete(Event).where(Event.child_id == child.id))
    del_requests = db.execute(delete(ChildRequest).where(ChildRequest.child_id == child.id))

    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
    ).all()
    wipe_cmds: list[DeviceCommand] = []
    for dev in devices:
        LIVE_DEVICE_ACTIVITY.pop(dev.id, None)
        DEVICE_INSTALLED_APPS.pop(dev.id, None)
        cmd = DeviceCommand(
            device_id=dev.id,
            command_type="WIPE_LOCAL_CACHE",
            payload_json=json.dumps(
                {"reason": "Phụ huynh yêu cầu xóa toàn bộ dữ liệu theo Nghị định 13/2023/NĐ-CP"},
                ensure_ascii=False,
            ),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        wipe_cmds.append(cmd)

    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="child_data_deleted",
        summary_for_child=f"{auth.user.display_name} đã xóa toàn bộ lịch sử hoạt động của em trên máy chủ và thiết bị.",
        new_value={
            "deleted_events": int(del_events.rowcount or 0),
            "deleted_requests": int(del_requests.rowcount or 0),
        },
    )
    db.commit()

    ws_notified = 0
    for cmd in wipe_cmds:
        if await ws_manager.send_command(cmd.device_id, cmd):
            cmd.status = "sent"
            ws_notified += 1
    if ws_notified:
        db.commit()

    return {
        "child_id": child.id,
        "deleted_events": int(del_events.rowcount or 0),
        "deleted_requests": int(del_requests.rowcount or 0),
        "wipe_commands_queued": len(wipe_cmds),
        "ws_notified_devices": ws_notified,
        "status": "wiped",
    }


@router.delete("/audit/{child_id}")
def delete_parent_history_api(
    child_id: int,
    include_resolved_requests: bool = Query(default=True),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Xóa lịch sử nhật ký thao tác của Phụ huynh (AuditLog, lệnh đã xử lý & yêu cầu đã duyệt/từ chối)."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)

    del_audit = db.execute(
        delete(AuditLog).where(
            AuditLog.child_id == child.id,
            AuditLog.parent_id == child.parent_id,
        )
    )

    dev_ids = list(
        db.scalars(select(Device.id).where(Device.child_id == child.id)).all()
    )
    deleted_cmds = 0
    if dev_ids:
        today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        res_cmd = db.execute(
            delete(DeviceCommand).where(
                DeviceCommand.device_id.in_(dev_ids),
                DeviceCommand.status.in_(("acked", "expired")),
                (DeviceCommand.created_at < today_start)
                | DeviceCommand.command_type.notin_(("ADD_TIME", "UNLOCK_NOW")),
            )
        )
        deleted_cmds = int(res_cmd.rowcount or 0)

    deleted_reqs = 0
    if include_resolved_requests:
        res_req = db.execute(
            delete(ChildRequest).where(
                ChildRequest.child_id == child.id,
                ChildRequest.status != "pending",
            )
        )
        deleted_reqs = int(res_req.rowcount or 0)

    db.commit()
    return {
        "child_id": child.id,
        "deleted_audit_logs": int(del_audit.rowcount or 0),
        "deleted_commands": deleted_cmds,
        "deleted_resolved_requests": deleted_reqs,
        "status": "cleared",
    }


# ==============================================================================
# Nhiệm vụ / Việc nhà thưởng thêm giờ (F1 Nice-to-Have + NT3 + NT5)
# ==============================================================================


@router.get("/children/{child_id}/tasks", response_model=list[ChildTaskOut])
def list_child_tasks_api(
    child_id: int,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> list[ChildTaskOut]:
    """Xem danh sách nhiệm vụ thưởng giờ của trẻ (cả Phụ huynh và Trẻ em đều xem được — NT5)."""
    child = get_owned_child(db, child_id, auth)
    rows = db.scalars(
        select(ChildTask)
        .where(ChildTask.child_id == child.id)
        .order_by(ChildTask.created_at.desc(), ChildTask.id.desc())
        .limit(50)
    ).all()
    return [ChildTaskOut.model_validate(t) for t in rows]


@router.post("/children/{child_id}/tasks", response_model=ChildTaskOut, status_code=status.HTTP_201_CREATED)
def create_child_task_api(
    child_id: int,
    payload: ChildTaskCreate,
    request: Request,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> ChildTaskOut:
    """Phụ huynh giao nhiệm vụ / việc nhà thưởng thêm phút cho trẻ."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    task = ChildTask(
        child_id=child.id,
        parent_id=child.parent_id,
        title=payload.title.strip(),
        reward_minutes=int(payload.reward_minutes),
        status="open",
    )
    db.add(task)
    db.flush()
    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="task_created",
        summary_for_child=(
            f"{auth.user.display_name} giao nhiệm vụ mới: \"{task.title}\" "
            f"(hoàn thành được thưởng +{task.reward_minutes} phút)."
        ),
        new_value={"task_id": task.id, "title": task.title, "reward_minutes": task.reward_minutes},
    )
    db.commit()
    db.refresh(task)
    return ChildTaskOut.model_validate(task)


@router.post("/tasks/{task_id}/child-done", response_model=ChildTaskOut)
def mark_child_task_done_api(
    task_id: int,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> ChildTaskOut:
    """Trẻ bấm 'Em đã làm xong!' (hỗ trợ cả phiên child-view lẫn xem trước từ phụ huynh)."""
    task = db.get(ChildTask, task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy nhiệm vụ.")
    child = get_owned_child(db, task.child_id, auth)
    if task.status == "approved":
        return ChildTaskOut.model_validate(task)

    task.status = "child_done"
    actor_name = child.name if auth.role == "child-view" else (auth.user.display_name if auth.user else child.name)
    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=actor_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="task_child_done",
        summary_for_child=f"{child.name} báo đã hoàn thành nhiệm vụ \"{task.title}\" và chờ Bố/Mẹ xác nhận.",
        new_value={"task_id": task.id, "status": "child_done"},
    )
    db.commit()
    db.refresh(task)
    return ChildTaskOut.model_validate(task)


async def approve_child_task_and_reward(
    db: Session,
    task: ChildTask,
    auth: AuthContext,
    actor_ip: str,
) -> tuple[ChildTask, int]:
    """Phụ huynh xác nhận hoàn thành nhiệm vụ -> cộng +{reward_minutes} vào sổ cái, đẩy WS ADD_TIME & ghi NT5."""
    assert auth.user is not None
    child = get_owned_child(db, task.child_id, auth)
    if task.status == "approved":
        return task, 0

    now = datetime.now(timezone.utc)
    task.status = "approved"
    task.completed_at = now
    entry_id = str(uuid.uuid4())
    reward_min = int(task.reward_minutes)
    cmd_payload = {
        "entry_id": entry_id,
        "minutes": reward_min,
        "delta_sec": reward_min * 60,
        "reason": f"Thưởng hoàn thành nhiệm vụ \"{task.title}\" (+{reward_min} phút).",
        "task_id": task.id,
    }

    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
    ).all()
    cmds: list[DeviceCommand] = []
    for dev in devices:
        cmd = DeviceCommand(
            device_id=dev.id,
            command_type="ADD_TIME",
            payload_json=json.dumps(cmd_payload, ensure_ascii=False),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        cmds.append(cmd)

    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=actor_ip,
        action="task_approved",
        summary_for_child=(
            f"{auth.user.display_name} đã xác nhận nhiệm vụ \"{task.title}\" "
            f"và thưởng +{reward_min} phút dùng máy cho em!"
        ),
        old_value={"task_id": task.id, "status": "child_done"},
        new_value={
            "task_id": task.id,
            "status": "approved",
            "reward_minutes": reward_min,
            "delta_sec": reward_min * 60,
            "entry_id": entry_id,
        },
    )
    db.commit()

    ws_pushed = 0
    for cmd in cmds:
        if await ws_manager.send_command(cmd.device_id, cmd):
            cmd.status = "sent"
            ws_pushed += 1
    if ws_pushed:
        db.commit()
    db.refresh(task)
    return task, ws_pushed


@router.post("/tasks/{task_id}/approve", response_model=ChildTaskOut)
async def approve_child_task_api(
    task_id: int,
    request: Request,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> ChildTaskOut:
    """Phụ huynh duyệt 1 chạm nhiệm vụ -> tự động ghi sổ cái +{reward_minutes} & đẩy WS ADD_TIME."""
    task = db.get(ChildTask, task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy nhiệm vụ.")
    approved_task, _ = await approve_child_task_and_reward(db, task, auth, get_client_ip(request))
    return ChildTaskOut.model_validate(approved_task)
