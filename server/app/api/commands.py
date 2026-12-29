"""Router gửi lệnh khẩn từ phụ huynh (LOCK_NOW, UNLOCK_NOW, ADD_TIME, PAUSE_2H) & ACK."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.core.db import get_db
from server.app.core.deps import (
    AuthContext,
    get_client_ip,
    get_current_device,
    get_owned_device,
    require_parent,
)
from server.app.models.identity import Device
from server.app.models.policy import Policy
from server.app.models.telemetry import DeviceCommand
from server.app.schemas.protocol import CommandCreateRequest, CommandOut
from server.app.services.audit import record_audit_log
from server.app.services.ws_manager import ws_manager

router = APIRouter(prefix="/api/v1/devices", tags=["commands"])


@router.post("/{device_id}/commands", response_model=CommandOut, status_code=status.HTTP_201_CREATED)
async def send_device_command(
    device_id: int,
    payload: CommandCreateRequest,
    request: Request,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> CommandOut:
    """Phụ huynh gửi lệnh khẩn xuống máy trẻ (đẩy ngay qua WebSocket < 5s, có fallback Heartbeat)."""
    assert auth.user is not None
    device = get_owned_device(db, device_id, auth)
    if device.is_revoked:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Thiết bị đã bị thu hồi, không thể gửi lệnh.",
        )

    now = datetime.now(timezone.utc)
    cmd_type = payload.command_type
    cmd_payload: dict[str, object] = {}

    if payload.command_type == "PAUSE_2H":
        # Chế độ tạm nghỉ 2 giờ: cập nhật pause_until và mở khóa tạm thời
        pause_until = now + timedelta(hours=2)
        latest = db.scalar(
            select(Policy).where(Policy.child_id == device.child_id).order_by(Policy.version.desc())
        )
        if latest is not None:
            latest.pause_until = pause_until
        cmd_type = "UNLOCK_NOW"
        cmd_payload = {
            "pause_until": pause_until.isoformat(),
            "reason": payload.reason or "Bố/Mẹ tạm dừng giới hạn trong 2 giờ.",
        }
        summary_child = f"{auth.user.display_name} đã bật chế độ tạm nghỉ giới hạn trong 2 giờ."
    elif payload.command_type == "ADD_TIME":
        minutes = payload.minutes or 15
        entry_id = str(uuid.uuid4())
        cmd_payload = {
            "entry_id": entry_id,
            "minutes": minutes,
            "delta_sec": minutes * 60,
            "reason": payload.reason or f"Bố/Mẹ tặng thêm {minutes} phút dùng máy.",
        }
        summary_child = f"{auth.user.display_name} đã thêm {minutes} phút dùng máy cho em."
    elif payload.command_type == "REVOKE_TIME":
        latest = db.scalar(
            select(Policy).where(Policy.child_id == device.child_id).order_by(Policy.version.desc())
        )
        cmd_type = "ADD_TIME"
        entry_id = str(uuid.uuid4())
        if payload.minutes is None:
            if latest is not None:
                latest.pause_until = None
            cmd_payload = {
                "entry_id": entry_id,
                "revoke": True,
                "revoke_all": True,
                "clear_pause": True,
                "reason": payload.reason
                or "Bố/Mẹ đã hoàn tác thời gian cộng thêm và chế độ mở tự do tạm thời.",
            }
            summary_child = (
                f"{auth.user.display_name} đã hoàn tác thời gian cộng thêm và chế độ mở tự do hôm nay."
            )
        else:
            cmd_payload = {
                "entry_id": entry_id,
                "revoke": True,
                "minutes": -int(payload.minutes),
                "delta_sec": -int(payload.minutes) * 60,
                "clear_pause": False,
                "reason": payload.reason
                or f"Bố/Mẹ đã hoàn tác {payload.minutes} phút cộng thêm.",
            }
            summary_child = f"{auth.user.display_name} đã hoàn tác {payload.minutes} phút cộng thêm."
    elif payload.command_type == "LOCK_NOW":
        latest = db.scalar(
            select(Policy).where(Policy.child_id == device.child_id).order_by(Policy.version.desc())
        )
        if latest is not None:
            latest.pause_until = None
        cmd_payload = {
            "reason": payload.reason or "Bố/Mẹ đã tạm khóa máy ngay lúc này.",
            "grace_seconds": payload.grace_seconds,
        }
        summary_child = f"{auth.user.display_name} đã tạm khóa máy tính ({cmd_payload['reason']})."
    elif payload.command_type == "UNLOCK_NOW":
        cmd_payload = {
            "reason": payload.reason or "Bố/Mẹ đã mở khóa máy tính cho em.",
        }
        summary_child = f"{auth.user.display_name} đã mở khóa máy tính cho em."
    else:
        cmd_payload = {"reason": payload.reason or "Yêu cầu xóa bộ nhớ đệm cục bộ."}
        summary_child = f"{auth.user.display_name} đã yêu cầu xóa sạch dữ liệu lưu tạm trên máy."

    cmd = DeviceCommand(
        device_id=device.id,
        command_type=cmd_type,
        payload_json=json.dumps(cmd_payload, ensure_ascii=False),
        status="pending",
        created_by=auth.user.id,
    )
    db.add(cmd)
    record_audit_log(
        db,
        parent_id=device.parent_id,
        child_id=device.child_id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action=f"command_{payload.command_type.lower()}",
        summary_for_child=summary_child,
        new_value={"device_id": device.id, "command_type": cmd_type, "payload": cmd_payload},
    )
    db.commit()
    db.refresh(cmd)

    delivered = await ws_manager.send_command(device.id, cmd)
    if delivered:
        cmd.status = "sent"
        db.commit()
        db.refresh(cmd)

    return CommandOut(
        id=cmd.id,
        device_id=cmd.device_id,
        command_type=cmd.command_type,
        payload=cmd_payload,
        status=cmd.status,
        delivered_via_ws=delivered,
        created_at=cmd.created_at,
        acked_at=cmd.acked_at,
    )


@router.post("/{device_id}/commands/{command_id}/ack")
def ack_command_rest(
    device_id: int,
    command_id: int,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Agent xác nhận đã thực thi lệnh (dùng cho luồng fallback Heartbeat)."""
    if device.id != device_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Thiết bị không khớp.")

    cmd = db.scalar(
        select(DeviceCommand).where(
            DeviceCommand.id == command_id,
            DeviceCommand.device_id == device.id,
        )
    )
    if cmd is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy lệnh.")

    cmd.status = "acked"
    cmd.acked_at = datetime.now(timezone.utc)
    db.commit()
    return {"command_id": cmd.id, "status": cmd.status}
