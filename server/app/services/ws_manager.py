"""Trình quản lý kết nối WebSocket cho lệnh khẩn độ trễ < 5 giây."""

from __future__ import annotations

import json
from typing import Any

from fastapi import WebSocket

from server.app.models.telemetry import DeviceCommand


class DeviceConnectionManager:
    """Quản lý kết nối WebSocket đang hoạt động theo `device_id`."""

    def __init__(self) -> None:
        self._connections: dict[int, set[WebSocket]] = {}

    async def connect(self, device_id: int, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections.setdefault(device_id, set()).add(websocket)

    def disconnect(self, device_id: int, websocket: WebSocket) -> None:
        conns = self._connections.get(device_id)
        if not conns:
            return
        conns.discard(websocket)
        if not conns:
            self._connections.pop(device_id, None)

    def is_connected(self, device_id: int) -> bool:
        return bool(self._connections.get(device_id))

    async def send_command(self, device_id: int, cmd: DeviceCommand) -> bool:
        """Đẩy lệnh khẩn ngay lập tức qua WebSocket tới thiết bị. Trả True nếu gửi được."""
        conns = list(self._connections.get(device_id, ()))
        if not conns:
            return False

        frame: dict[str, Any] = {
            "kind": "command",
            "command_id": cmd.id,
            "command_type": cmd.command_type,
            "payload": json.loads(cmd.payload_json or "{}"),
            "created_at": cmd.created_at.isoformat(),
        }

        sent_any = False
        dead: list[WebSocket] = []
        for ws in conns:
            try:
                await ws.send_json(frame)
                sent_any = True
            except Exception:
                dead.append(ws)

        for ws in dead:
            self.disconnect(device_id, ws)
        return sent_any


ws_manager = DeviceConnectionManager()
