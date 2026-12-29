"""Kênh IPC nội bộ 127.0.0.1:58432 giữa OGKAgentService (LocalSystem) và OGKTrayUI (User Session)."""

from __future__ import annotations

import hmac
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

import httpx

from agent.shared.constants import IPC_HOST, IPC_PORT


class IPCServer:
    """HTTP IPC server nhẹ chỉ lắng nghe trên loopback 127.0.0.1, xác thực bằng local bearer token."""

    def __init__(
        self,
        *,
        host: str = IPC_HOST,
        port: int = IPC_PORT,
        token: str | None = None,
        on_status: Callable[[], dict[str, Any]],
        on_tray_heartbeat: Callable[[dict[str, Any]], dict[str, Any]],
        on_child_request: Callable[[dict[str, Any]], dict[str, Any]],
        on_pop_notifications: Callable[[], list[dict[str, Any]]],
        on_uninstall_verify: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> None:
        self.host = host
        self.port = port
        self.token = token or secrets.token_urlsafe(32)
        self._on_status = on_status
        self._on_tray_heartbeat = on_tray_heartbeat
        self._on_child_request = on_child_request
        self._on_pop_notifications = on_pop_notifications
        self._on_uninstall_verify = on_uninstall_verify
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _authorized(self) -> bool:
                provided = self.headers.get("X-OGK-IPC-Token", "")
                return bool(provided) and hmac.compare_digest(provided, parent.token)

            def _send_json(self, code: int, payload: Any) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0:
                    return {}
                raw = self.rfile.read(length)
                return json.loads(raw.decode("utf-8"))

            def do_GET(self) -> None:
                if not self._authorized():
                    self._send_json(401, {"detail": "Unauthorized IPC"})
                    return
                if self.path == "/ipc/status":
                    self._send_json(200, parent._on_status())
                elif self.path == "/ipc/notifications":
                    self._send_json(200, {"notifications": parent._on_pop_notifications()})
                else:
                    self._send_json(404, {"detail": "Not found"})

            def do_POST(self) -> None:
                if not self._authorized():
                    self._send_json(401, {"detail": "Unauthorized IPC"})
                    return
                data = self._read_json()
                if self.path == "/ipc/tray-heartbeat":
                    self._send_json(200, parent._on_tray_heartbeat(data))
                elif self.path == "/ipc/request":
                    self._send_json(200, parent._on_child_request(data))
                elif self.path == "/ipc/uninstall-verify":
                    self._send_json(200, parent._on_uninstall_verify(data))
                else:
                    self._send_json(404, {"detail": "Not found"})

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


class IPCClient:
    """Client IPC phía OGKTrayUI giao tiếp an toàn với OGKAgentService."""

    def __init__(self, token: str, host: str = IPC_HOST, port: int = IPC_PORT) -> None:
        self.base_url = f"http://{host}:{port}"
        self.headers = {"X-OGK-IPC-Token": token}

    def get_status(self) -> dict[str, Any]:
        resp = httpx.get(f"{self.base_url}/ipc/status", headers=self.headers, timeout=3.0)
        resp.raise_for_status()
        return resp.json()

    def send_tray_heartbeat(self, *, idle_seconds: float, tray_visible: bool = True) -> dict[str, Any]:
        resp = httpx.post(
            f"{self.base_url}/ipc/tray-heartbeat",
            headers=self.headers,
            json={"idle_seconds": idle_seconds, "tray_visible": tray_visible},
            timeout=3.0,
        )
        resp.raise_for_status()
        return resp.json()

    def pop_notifications(self) -> list[dict[str, Any]]:
        resp = httpx.get(f"{self.base_url}/ipc/notifications", headers=self.headers, timeout=3.0)
        resp.raise_for_status()
        return resp.json().get("notifications", [])

    def submit_child_request(
        self,
        *,
        request_type: str,
        requested_minutes: int | None = None,
        subject: str | None = None,
        child_note: str = "",
    ) -> dict[str, Any]:
        resp = httpx.post(
            f"{self.base_url}/ipc/request",
            headers=self.headers,
            json={
                "request_type": request_type,
                "requested_minutes": requested_minutes,
                "subject": subject,
                "child_note": child_note,
            },
            timeout=5.0,
        )
        resp.raise_for_status()
        return resp.json()

    def verify_uninstall(self, parent_password: str) -> dict[str, Any]:
        resp = httpx.post(
            f"{self.base_url}/ipc/uninstall-verify",
            headers=self.headers,
            json={"parent_password": parent_password},
            timeout=5.0,
        )
        resp.raise_for_status()
        return resp.json()
