"""OGK Windows Tray UI (Phiên người dùng chuẩn — NT1 luôn hiển thị, không chạy ẩn)."""

from __future__ import annotations

import ctypes
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw
import pystray

from agent.shared.constants import (
    AGENT_PROGRAMDATA_DIR,
    IPC_HOST,
    IPC_PORT,
    TRAY_HEARTBEAT_INTERVAL_SEC,
)
from agent.shared.ipc import IPCClient
from agent.tray import modals


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]


def get_windows_idle_seconds() -> float:
    """Đọc thời gian không thao tác bàn phím/chuột trong phiên user qua Win32 GetLastInputInfo."""
    try:
        info = _LASTINPUTINFO()
        info.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):  # type: ignore[attr-defined]
            tick = ctypes.windll.kernel32.GetTickCount()  # type: ignore[attr-defined]
            elapsed_ms = (tick - info.dwTime) & 0xFFFFFFFF
            return elapsed_ms / 1000.0
    except Exception:
        pass
    return 0.0


def create_shield_icon(*, warning_mode: bool = False) -> Image.Image:
    """Vẽ biểu tượng lá chắn thân thiện (Xanh ngọc bình thường; Cam mật ong khi còn <10 phút)."""
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    fill_color = (245, 158, 11, 255) if warning_mode else (15, 118, 110, 255)
    shield_pts = [(32, 4), (56, 14), (54, 38), (32, 60), (10, 38), (8, 14)]
    draw.polygon(shield_pts, fill=fill_color, outline=(255, 255, 255, 255))
    # Dấu tích an toàn màu trắng ở giữa
    draw.line([(20, 32), (29, 41), (45, 23)], fill=(255, 255, 255, 255), width=5)
    return img


class OGKTrayApp:
    """Biểu tượng khay hệ thống luôn hiển thị (NT1) giao tiếp IPC với OGKAgentService."""

    def __init__(
        self,
        *,
        ipc_token: str,
        server_dashboard_url: str = "https://127.0.0.1:8443/dashboard/child",
        ipc_host: str = IPC_HOST,
        ipc_port: int = IPC_PORT,
        on_emergency_stop=None,
        suppress_lock_toast: bool = False,
        heartbeat_interval_sec: float = TRAY_HEARTBEAT_INTERVAL_SEC,
    ) -> None:
        self.ipc = IPCClient(token=ipc_token, host=ipc_host, port=ipc_port)
        self.server_dashboard_url = server_dashboard_url
        self.remaining_minutes: int = 90
        self.heartbeat_interval_sec: float = max(0.5, float(heartbeat_interval_sec))
        self._stop_event = threading.Event()
        self._icon: pystray.Icon | None = None
        self._on_emergency_stop = on_emergency_stop
        self._suppress_lock_toast = suppress_lock_toast

    def stop(self) -> None:
        self._stop_event.set()
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception:
                pass

    def _trigger_emergency_stop(self) -> None:
        self.stop()
        if self._on_emergency_stop is not None:
            self._on_emergency_stop()

    def _build_menu(self) -> pystray.Menu:
        return pystray.Menu(
            pystray.MenuItem(lambda _: f"Còn lại: {self.remaining_minutes} phút", None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Hôm nay em đã dùng gì?", lambda: webbrowser.open(self.server_dashboard_url)),
            pystray.MenuItem(
                "Ứng dụng này ghi nhận gì về em?",
                lambda: threading.Thread(target=modals.show_what_ogk_records_dialog, daemon=True).start(),
            ),
            pystray.MenuItem(
                "Xin bố mẹ thêm giờ",
                lambda: threading.Thread(
                    target=modals.show_request_extra_time_dialog,
                    kwargs={"on_submit": self._send_extra_time},
                    daemon=True,
                ).start(),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "Ngưng tạm & Ngắt kết nối ngay (khi có lỗi)",
                lambda: self._trigger_emergency_stop(),
            ),
            pystray.MenuItem(
                "Cài đặt & Gỡ cài đặt (Phụ huynh)",
                lambda: threading.Thread(
                    target=modals.show_parent_uninstall_dialog,
                    kwargs={
                        "on_verify": self._verify_uninstall,
                        "on_authorized": self._trigger_emergency_stop,
                    },
                    daemon=True,
                ).start(),
            ),
        )

    def _send_extra_time(self, minutes: int, note: str) -> None:
        try:
            self.ipc.submit_child_request(
                request_type="extra_time",
                requested_minutes=minutes,
                child_note=note,
            )
        except Exception:
            pass

    def _send_false_positive(self, subject: str, note: str) -> None:
        try:
            self.ipc.submit_child_request(
                request_type="false_positive",
                subject=subject,
                child_note=note,
            )
        except Exception:
            pass

    def _verify_uninstall(self, password: str) -> dict[str, Any]:
        try:
            return self.ipc.verify_uninstall(password)
        except Exception as exc:
            return {"authorized": False, "detail": f"Không xác thực được: {exc}"}

    def _handle_notification(self, notif: dict[str, Any]) -> None:
        ntype = notif.get("type")
        if ntype in ("blocked_domain", "blocked_app"):
            threading.Thread(
                target=modals.show_block_explanation_dialog,
                kwargs={
                    "subject": str(notif.get("subject", "")),
                    "reason": str(notif.get("reason", "Tạm dừng theo lịch của Bố/Mẹ.")),
                    "rule_owner": str(notif.get("rule_owner", "Bố/Mẹ (cài đặt trên OGK)")),
                    "on_request_extra_time": self._send_extra_time,
                    "on_report_false_positive": self._send_false_positive,
                },
                daemon=True,
            ).start()
        elif ntype == "quota_warning":
            mins = notif.get("minutes_left", 5)
            threading.Thread(
                target=modals.show_countdown_toast,
                kwargs={
                    "title": f"Còn {mins} phút dùng máy!",
                    "message": str(notif.get("reason", "")),
                    "is_urgent": int(mins) <= 1,
                },
                daemon=True,
            ).start()
        elif ntype == "grace_countdown":
            secs = notif.get("seconds_left", 60)
            threading.Thread(
                target=modals.show_countdown_toast,
                kwargs={
                    "title": f"Ân hạn lưu bài: còn {secs} giây!",
                    "message": str(notif.get("reason", "")),
                    "is_urgent": True,
                    "auto_close_ms": 10000,
                },
                daemon=True,
            ).start()
        elif ntype in ("parent_reply", "info", "locked"):
            if ntype == "locked" and self._suppress_lock_toast:
                return
            threading.Thread(
                target=modals.show_countdown_toast,
                kwargs={
                    "title": str(notif.get("title", "Thông báo từ OGK")),
                    "message": str(notif.get("reason", "")),
                    "is_urgent": ntype == "locked",
                },
                daemon=True,
            ).start()

    def _background_loop(self) -> None:
        last_hb = 0.0
        poll_interval = min(1.0, self.heartbeat_interval_sec)
        while not self._stop_event.is_set():
            now = time.monotonic()
            if now - last_hb >= self.heartbeat_interval_sec:
                last_hb = now
                try:
                    self.ipc.send_tray_heartbeat(
                        idle_seconds=get_windows_idle_seconds(),
                        tray_visible=True,
                    )
                    st = self.ipc.get_status()
                    rem_min = max(0, int(st.get("remaining_seconds", 0)) // 60)
                    self.remaining_minutes = rem_min
                    if self._icon is not None:
                        self._icon.icon = create_shield_icon(warning_mode=(rem_min < 10))
                        self._icon.update_menu()
                except Exception:
                    pass

            try:
                for notif in self.ipc.pop_notifications():
                    self._handle_notification(notif)
            except Exception:
                pass

            self._stop_event.wait(poll_interval)

    def run(self) -> None:
        self._icon = pystray.Icon(
            "OGKTrayUI",
            create_shield_icon(warning_mode=False),
            "OGK — Người bạn đồng hành cùng em",
            menu=self._build_menu(),
        )
        threading.Thread(target=self._background_loop, daemon=True).start()
        threading.Thread(
            target=modals.show_countdown_toast,
            kwargs={
                "title": "Chào em! OGK đã sẵn sàng",
                "message": f"OGK đang đồng hành cùng em. Hôm nay em có {self.remaining_minutes} phút sử dụng máy tính nhé!",
            },
            daemon=True,
        ).start()
        self._icon.run()


def main() -> None:
    token_file = Path(AGENT_PROGRAMDATA_DIR) / "ipc.token"
    token = token_file.read_text(encoding="utf-8").strip() if token_file.exists() else "dev-token"
    app = OGKTrayApp(ipc_token=token)
    app.run()


if __name__ == "__main__":
    main()
