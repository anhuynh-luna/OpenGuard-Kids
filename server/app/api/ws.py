"""Router WebSocket lệnh khẩn độ trễ < 5 giây (`WSS /api/v1/ws/device/{device_id}`)."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status
from sqlalchemy import select

from server.app.core.db import SessionLocal
from server.app.core.security import decode_device_access_token
from server.app.models.identity import Device
from server.app.models.telemetry import DeviceCommand
from server.app.services.ws_manager import ws_manager

router = APIRouter(tags=["websocket"])


def _extract_ws_token(websocket: WebSocket) -> str | None:
    token = websocket.query_params.get("token")
    if token:
        return token.strip()
    auth_header = websocket.headers.get("authorization")
    if auth_header and auth_header.startswith("Bearer "):
        return auth_header.removeprefix("Bearer ").strip()
    return None


@router.websocket("/api/v1/ws/device/{device_id}")
async def device_ws_endpoint(websocket: WebSocket, device_id: int) -> None:
    """Kênh WebSocket hai chiều giữa OGK-Server và OGK-Agent."""
    token = _extract_ws_token(websocket)
    if not token:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    try:
        claims = decode_device_access_token(token)
    except ValueError:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    if int(claims.get("device_id", -1)) != device_id:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    # Kiểm tra thiết bị tồn tại và chưa bị thu hồi
    db_factory = getattr(websocket.app.state, "session_factory", SessionLocal)
    with db_factory() as db:
        device = db.get(Device, device_id)
        if device is None or device.is_revoked:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        device.status = "online"
        device.last_seen_at = datetime.now(timezone.utc)
        pending_cmds = db.scalars(
            select(DeviceCommand)
            .where(
                DeviceCommand.device_id == device_id,
                DeviceCommand.status == "pending",
            )
            .order_by(DeviceCommand.id.asc())
        ).all()
        db.commit()

    await ws_manager.connect(device_id, websocket)
    try:
        # Đẩy ngay các lệnh đang chờ nếu có
        if pending_cmds:
            with db_factory() as db:
                for cmd_ref in pending_cmds:
                    cmd = db.get(DeviceCommand, cmd_ref.id)
                    if cmd is not None and cmd.status == "pending":
                        if await ws_manager.send_command(device_id, cmd):
                            cmd.status = "sent"
                db.commit()

        while True:
            msg = await websocket.receive_json()
            kind = msg.get("kind")
            if kind == "ack" and msg.get("command_id") is not None:
                cmd_id = int(msg["command_id"])
                with db_factory() as db:
                    cmd = db.scalar(
                        select(DeviceCommand).where(
                            DeviceCommand.id == cmd_id,
                            DeviceCommand.device_id == device_id,
                        )
                    )
                    if cmd is not None:
                        cmd.status = "acked"
                        cmd.acked_at = datetime.now(timezone.utc)
                        db.commit()
                await websocket.send_json({"kind": "ack_confirmed", "command_id": cmd_id})
            elif kind == "ping":
                await websocket.send_json(
                    {"kind": "pong", "server_utc": datetime.now(timezone.utc).isoformat()}
                )
    except WebSocketDisconnect:
        pass
    finally:
        ws_manager.disconnect(device_id, websocket)
