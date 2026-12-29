"""Màn hình khóa toàn màn hình OGK (Phương án 2A — che toàn bộ Desktop kể cả đa màn hình).

- Focus-guard 500ms khi `is_locked=True`: liên tục khôi phục `-topmost`, giành lại focus (`focus_force()`),
  và phủ lại toàn bộ màn hình ảo (virtual multi-monitor).
- Phát hiện hành vi cố tình thu nhỏ, chuyển Virtual Desktop (`Win+Tab`/`Win+D`/`Alt+Tab`) hoặc phá hủy cửa sổ
  bất thường -> kích hoạt dự phòng `LockWorkStation()` (bảo toàn chức năng khẩn cấp của OS theo NT6) và
  tự động hiển thị lại lớp phủ ngay khi mở khóa phiên Windows.
- Luôn hiển thị nổi bật Tổng đài 111 (NT6), lý do khóa & người đặt luật (NT4), và nút 'Xin thêm giờ' (NT3).
"""

from __future__ import annotations

import ctypes
import queue
import sys
import threading
import tkinter as tk
from typing import Any, Callable

BG_DARK = "#0F172A"
BG_CARD = "#FFFFFF"
BRAND_PRIMARY = "#0F766E"
KID_SKY = "#0284C7"
ALERT_CORAL = "#E11D48"
TEXT_MAIN = "#1E293B"
TEXT_MUTED = "#64748B"

FOCUS_GUARD_INTERVAL_MS = 500
DEFAULT_MAX_BYPASS_STRIKES = 3
HOTLINE_111_BANNER_TEXT = (
    "Cần trợ giúp khẩn cấp? Gọi miễn phí 24/7 Tổng đài Quốc gia Bảo vệ Trẻ em 111 (tongdai111.vn)"
)

# Win32 constants for virtual multi-monitor bounds & topmost enforcement
_SM_XVIRTUALSCREEN = 76
_SM_YVIRTUALSCREEN = 77
_SM_CXVIRTUALSCREEN = 78
_SM_CYVIRTUALSCREEN = 79
_HWND_TOPMOST = -1
_SWP_SHOWWINDOW = 0x0040
_GA_ROOT = 2
_DESKTOP_SWITCHDESKTOP = 0x0100


def get_virtual_screen_geometry(root: tk.Tk) -> tuple[int, int, int, int]:
    """Trả về (x, y, width, height) phủ toàn bộ mọi màn hình đang kết nối."""
    if sys.platform == "win32":
        try:
            u32 = ctypes.windll.user32  # type: ignore[attr-defined]
            vx = int(u32.GetSystemMetrics(_SM_XVIRTUALSCREEN))
            vy = int(u32.GetSystemMetrics(_SM_YVIRTUALSCREEN))
            vw = int(u32.GetSystemMetrics(_SM_CXVIRTUALSCREEN))
            vh = int(u32.GetSystemMetrics(_SM_CYVIRTUALSCREEN))
            if vw > 0 and vh > 0:
                return vx, vy, vw, vh
        except Exception:
            pass
    return 0, 0, max(800, root.winfo_screenwidth()), max(600, root.winfo_screenheight())


def _default_lock_workstation() -> None:
    """Khóa phiên Windows chuẩn (NT6: bảo toàn nút/chức năng trợ giúp khẩn cấp của hệ điều hành)."""
    if sys.platform == "win32":
        try:
            ctypes.windll.user32.LockWorkStation()  # type: ignore[attr-defined]
        except Exception:
            pass


def _default_is_workstation_locked() -> bool:
    """Kiểm tra màn hình khóa hệ điều hành Windows có đang hiển thị hay không."""
    if sys.platform != "win32":
        return False
    try:
        u32 = ctypes.windll.user32  # type: ignore[attr-defined]
        hdesk = u32.OpenInputDesktop(0, False, _DESKTOP_SWITCHDESKTOP)
        if not hdesk:
            return True
        u32.CloseDesktop(hdesk)
        return False
    except Exception:
        return False


def _default_get_foreground_hwnd() -> int:
    if sys.platform != "win32":
        return 0
    try:
        return int(ctypes.windll.user32.GetForegroundWindow())  # type: ignore[attr-defined]
    except Exception:
        return 0


def _resolve_root_hwnd(hwnd: int) -> int:
    if sys.platform != "win32" or not hwnd:
        return hwnd
    try:
        root_hwnd = int(ctypes.windll.user32.GetAncestor(hwnd, _GA_ROOT))  # type: ignore[attr-defined]
        return root_hwnd or hwnd
    except Exception:
        return hwnd


class FullscreenLockOverlay:
    """Quản lý cửa sổ khóa toàn màn hình trên luồng chính Tkinter kèm focus-guard 500ms."""

    def __init__(
        self,
        root: tk.Tk,
        *,
        on_request_extra_time: Callable[[int, str], dict[str, Any] | None],
        on_verify_parent_password: Callable[[str], dict[str, Any]],
        on_parent_unlocked: Callable[[], None],
        focus_guard_interval_ms: int = FOCUS_GUARD_INTERVAL_MS,
        max_bypass_strikes: int = DEFAULT_MAX_BYPASS_STRIKES,
        lock_workstation_fn: Callable[[], None] | None = None,
        is_workstation_locked_fn: Callable[[], bool] | None = None,
        get_foreground_hwnd_fn: Callable[[], int] | None = None,
        on_bypass_fallback: Callable[[str], None] | None = None,
    ) -> None:
        self._root = root
        self._on_request_extra_time = on_request_extra_time
        self._on_verify_parent_password = on_verify_parent_password
        self._on_parent_unlocked = on_parent_unlocked

        self.focus_guard_interval_ms: int = max(100, int(focus_guard_interval_ms))
        self.max_bypass_strikes: int = max(1, int(max_bypass_strikes))
        self._lock_workstation_fn: Callable[[], None] = lock_workstation_fn or _default_lock_workstation
        self._is_workstation_locked_fn: Callable[[], bool] = (
            is_workstation_locked_fn or _default_is_workstation_locked
        )
        self._get_foreground_hwnd_fn: Callable[[], int] = (
            get_foreground_hwnd_fn or _default_get_foreground_hwnd
        )
        self._on_bypass_fallback = on_bypass_fallback

        self.is_locked: bool = False
        self.bypass_strikes: int = 0
        self.fallback_lock_count: int = 0
        self.last_bypass_reason: str = ""
        self._current_reason: str = "Bố/Mẹ đã tạm khóa máy tính lúc này."
        self._current_rule_owner: str = "Bố/Mẹ (cài đặt trên OGK)"
        self._closing_intentionally: bool = False
        self._awaiting_session_unlock: bool = False
        self._observed_os_lock: bool = False

        self._win: tk.Toplevel | None = None
        self._reason_lbl: tk.Label | None = None
        self._owner_lbl: tk.Label | None = None
        self._hotline_lbl: tk.Label | None = None
        self._feedback_lbl: tk.Label | None = None
        self._note_entry: tk.Entry | None = None
        self._pwd_entry: tk.Entry | None = None
        self._watchdog_id: str | None = None
        self._bounds: tuple[int, int, int, int] = (0, 0, 1280, 720)

    @property
    def is_visible(self) -> bool:
        if self._win is None:
            return False
        try:
            return bool(self._win.winfo_exists())
        except tk.TclError:
            return False

    def show(
        self,
        reason: str = "Bố/Mẹ đã tạm khóa máy tính lúc này.",
        *,
        rule_owner: str = "Bố/Mẹ (cài đặt trên OGK)",
    ) -> None:
        """Hiển thị (hoặc cập nhật lý do) màn hình khóa toàn màn hình và bật focus-guard 500ms."""
        self.is_locked = True
        self._current_reason = reason
        self._current_rule_owner = rule_owner

        if self.is_visible:
            if self._reason_lbl is not None:
                try:
                    self._reason_lbl.config(text=reason)
                except tk.TclError:
                    pass
            if self._owner_lbl is not None:
                try:
                    self._owner_lbl.config(text=f"Luật do: {rule_owner}")
                except tk.TclError:
                    pass
            self._enforce_topmost_once(steal_focus=False)
            if self._watchdog_id is None:
                self._schedule_watchdog()
            return

        self._create_overlay_window(reason=reason, rule_owner=rule_owner)
        self._schedule_watchdog()

    def _create_overlay_window(self, *, reason: str, rule_owner: str) -> None:
        x, y, w, h = get_virtual_screen_geometry(self._root)
        self._bounds = (x, y, w, h)

        win = tk.Toplevel(self._root)
        win.title("OGK — Máy tính đang tạm khóa")
        win.configure(bg=BG_DARK)
        win.overrideredirect(True)
        win.geometry(f"{w}x{h}+{x}+{y}")
        win.attributes("-topmost", True)
        win.protocol("WM_DELETE_WINDOW", lambda: None)

        # Chặn các phím tắt thoát / chuyển cửa sổ ở tầng Tkinter (Win+Tab/Win+D xử lý bằng focus-guard + fallback)
        for seq in (
            "<Alt-F4>",
            "<Alt-Tab>",
            "<Escape>",
            "<Control-w>",
            "<Control-W>",
            "<Control-q>",
            "<Control-Q>",
            "<Win_L>",
            "<Win_R>",
            "<Super_L>",
            "<Super_R>",
        ):
            try:
                win.bind(seq, lambda _e: "break")
            except tk.TclError:
                pass

        win.bind("<Unmap>", self._on_window_unmap)
        win.bind("<Destroy>", self._on_window_destroy)

        # Căn giữa thẻ thông báo trên màn hình chính
        prim_w = max(800, self._root.winfo_screenwidth())
        prim_h = max(600, self._root.winfo_screenheight())
        card_w = min(580, prim_w - 48)
        center_x = abs(x) + (prim_w // 2)
        center_y = abs(y) + (prim_h // 2)

        card = tk.Frame(
            win,
            bg=BG_CARD,
            padx=30,
            pady=24,
            highlightbackground="#CBD5E1",
            highlightthickness=2,
            width=card_w,
        )
        card.place(x=center_x, y=center_y, anchor="center", width=card_w)

        tk.Label(
            card,
            text="MÁY TÍNH ĐANG TẠM KHÓA",
            font=("Segoe UI", 18, "bold"),
            fg=ALERT_CORAL,
            bg=BG_CARD,
        ).pack(anchor="center", pady=(0, 8))

        # NT4: Hiển thị chính xác lý do khóa & ai đặt ra luật
        reason_lbl = tk.Label(
            card,
            text=reason,
            font=("Segoe UI", 12, "bold"),
            fg=TEXT_MAIN,
            bg="#FFF1F2",
            padx=14,
            pady=10,
            wraplength=card_w - 84,
            justify="center",
        )
        reason_lbl.pack(fill="x", pady=(0, 4))

        owner_lbl = tk.Label(
            card,
            text=f"Luật do: {rule_owner}",
            font=("Segoe UI", 9, "bold"),
            fg=TEXT_MUTED,
            bg=BG_CARD,
        )
        owner_lbl.pack(anchor="center", pady=(0, 8))

        tk.Label(
            card,
            text="Máy sẽ tự động mở lại ngay khi Bố/Mẹ bấm Mở khóa trên máy Phụ huynh.",
            font=("Segoe UI", 10),
            fg=TEXT_MUTED,
            bg=BG_CARD,
            wraplength=card_w - 64,
            justify="center",
        ).pack(anchor="center", pady=(0, 12))

        # NT3: Khu vực Trẻ xin thêm giờ ngay trên màn hình khóa (inline — không bị che khuất)
        req_box = tk.LabelFrame(
            card,
            text=" Em cần dùng máy để làm bài? (NT3) ",
            font=("Segoe UI", 10, "bold"),
            fg=BRAND_PRIMARY,
            bg=BG_CARD,
            padx=12,
            pady=10,
        )
        req_box.pack(fill="x", pady=(0, 10))

        note_entry = tk.Entry(req_box, font=("Segoe UI", 10))
        note_entry.insert(0, "Con xin thêm 15 phút để hoàn thành bài tập ạ")
        note_entry.pack(fill="x", pady=(0, 8))

        def _send_extra_time(_event: Any = None) -> None:
            note = note_entry.get().strip() or "Con xin thêm 15 phút dùng máy"
            self._set_feedback("Đang gửi lời xin thêm giờ tới Bố/Mẹ...", KID_SKY)
            res_q: queue.Queue[tuple[str, str]] = queue.Queue(maxsize=1)

            def _worker() -> None:
                try:
                    self._on_request_extra_time(15, note)
                    res_q.put(("Đã gửi lời xin thêm 15 phút tới Bố/Mẹ! Hãy chờ Bố/Mẹ duyệt nhé.", BRAND_PRIMARY))
                except Exception as exc:
                    res_q.put((f"Chưa gửi được yêu cầu: {exc}", ALERT_CORAL))

            def _poll() -> None:
                try:
                    msg, color = res_q.get_nowait()
                except queue.Empty:
                    try:
                        if self.is_visible:
                            self._root.after(30, _poll)
                    except tk.TclError:
                        pass
                    return
                self._set_feedback(msg, color)

            threading.Thread(target=_worker, daemon=True).start()
            self._root.after(30, _poll)

        note_entry.bind("<Return>", _send_extra_time)
        note_entry.bind("<KP_Enter>", _send_extra_time)

        tk.Button(
            req_box,
            text="Xin thêm giờ (+15 phút)",
            bg=BRAND_PRIMARY,
            fg="#FFFFFF",
            font=("Segoe UI", 10, "bold"),
            pady=8,
            relief="flat",
            command=_send_extra_time,
        ).pack(fill="x")

        # Khu vực 2: Mở khóa trực tiếp bằng mật khẩu Phụ huynh
        pwd_box = tk.LabelFrame(
            card,
            text=" Dành cho Phụ huynh (mở khóa tại chỗ) ",
            font=("Segoe UI", 10, "bold"),
            fg=TEXT_MUTED,
            bg=BG_CARD,
            padx=12,
            pady=10,
        )
        pwd_box.pack(fill="x", pady=(0, 10))

        pwd_row = tk.Frame(pwd_box, bg=BG_CARD)
        pwd_row.pack(fill="x")

        pwd_entry = tk.Entry(pwd_row, font=("Segoe UI", 10), show="*")
        pwd_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        def _try_parent_unlock(_event: Any = None) -> None:
            pwd = pwd_entry.get()
            if not pwd:
                self._set_feedback("Vui lòng nhập mật khẩu Phụ huynh.", ALERT_CORAL)
                return
            self._set_feedback("Đang xác thực mật khẩu Phụ huynh...", KID_SKY)
            res_q: queue.Queue[tuple[bool, str]] = queue.Queue(maxsize=1)

            def _worker() -> None:
                try:
                    res = self._on_verify_parent_password(pwd)
                    if res.get("authorized"):
                        res_q.put((True, ""))
                    else:
                        detail = str(res.get("detail") or "Mật khẩu Phụ huynh không đúng.")
                        res_q.put((False, detail))
                except Exception as exc:
                    res_q.put((False, f"Không xác thực được với máy chủ: {exc}"))

            def _poll() -> None:
                try:
                    ok, detail = res_q.get_nowait()
                except queue.Empty:
                    try:
                        if self.is_visible:
                            self._root.after(30, _poll)
                    except tk.TclError:
                        pass
                    return
                if ok:
                    self._handle_parent_unlock_success()
                else:
                    self._set_feedback(detail, ALERT_CORAL)

            threading.Thread(target=_worker, daemon=True).start()
            self._root.after(30, _poll)

        pwd_entry.bind("<Return>", _try_parent_unlock)
        pwd_entry.bind("<KP_Enter>", _try_parent_unlock)

        tk.Button(
            pwd_row,
            text="Mở khóa",
            bg=KID_SKY,
            fg="#FFFFFF",
            font=("Segoe UI", 10, "bold"),
            padx=14,
            pady=6,
            relief="flat",
            command=_try_parent_unlock,
        ).pack(side="right")

        # NT6: Biểu ngữ Tổng đài Quốc gia Bảo vệ Trẻ em 111 luôn hiển thị nổi bật
        hotline_lbl = tk.Label(
            card,
            text=HOTLINE_111_BANNER_TEXT,
            font=("Segoe UI", 9, "bold"),
            fg="#92400E",
            bg="#FEF3C7",
            padx=12,
            pady=8,
            wraplength=card_w - 84,
            justify="center",
        )
        hotline_lbl.pack(fill="x", pady=(2, 6))

        feedback_lbl = tk.Label(
            card,
            text="",
            font=("Segoe UI", 10, "bold"),
            fg=BRAND_PRIMARY,
            bg=BG_CARD,
            wraplength=card_w - 64,
            justify="center",
        )
        feedback_lbl.pack(anchor="center", pady=(2, 0))

        self._win = win
        self._reason_lbl = reason_lbl
        self._owner_lbl = owner_lbl
        self._hotline_lbl = hotline_lbl
        self._feedback_lbl = feedback_lbl
        self._note_entry = note_entry
        self._pwd_entry = pwd_entry

        win.update_idletasks()
        self._enforce_topmost_once(steal_focus=True)

    def _on_window_unmap(self, event: Any = None) -> None:
        if not self.is_locked or self._closing_intentionally:
            return
        if event is not None and getattr(event, "widget", None) is not self._win:
            return
        self._record_bypass_strike("forced_minimize")
        if self.is_visible:
            self._enforce_topmost_once(steal_focus=True)

    def _on_window_destroy(self, event: Any = None) -> None:
        if not self.is_locked or self._closing_intentionally:
            return
        if event is not None and getattr(event, "widget", None) is not self._win:
            return
        self._win = None
        self._trigger_workstation_lock_fallback("unexpected_destroy")

    def _record_bypass_strike(self, reason: str) -> bool:
        """Ghi nhận 1 lần cố tình vượt lớp phủ; nếu lặp lại >= max_bypass_strikes -> khóa OS LockWorkStation."""
        self.bypass_strikes += 1
        self.last_bypass_reason = reason
        if self.bypass_strikes >= self.max_bypass_strikes:
            self._trigger_workstation_lock_fallback(reason)
            return True
        return False

    def _trigger_workstation_lock_fallback(self, reason: str) -> None:
        """Dự phòng sạch sang LockWorkStation() (bảo toàn NT6) & đánh dấu hiện lại overlay khi mở khóa."""
        self.last_bypass_reason = reason
        self.fallback_lock_count += 1
        self.bypass_strikes = 0
        self._awaiting_session_unlock = True
        self._observed_os_lock = False
        try:
            self._lock_workstation_fn()
        except Exception:
            pass
        if self._on_bypass_fallback is not None:
            try:
                self._on_bypass_fallback(reason)
            except Exception:
                pass

    def _overlay_hwnds(self) -> set[int]:
        if self._win is None:
            return set()
        try:
            hwnd = int(self._win.winfo_id())
        except Exception:
            return set()
        root_hwnd = _resolve_root_hwnd(hwnd)
        return {h for h in (hwnd, root_hwnd) if h}

    def _detect_evasion_on_tick(self) -> str | None:
        """Kiểm tra cửa sổ lớp phủ có bị thu nhỏ, đổi Virtual Desktop (`Win+Tab`/`Win+D`) hay phá hủy không."""
        if not self.is_visible or self._win is None:
            return "unexpected_destroy"

        win = self._win
        try:
            state = str(win.state()).lower()
        except Exception:
            state = "normal"
        if state in ("iconic", "withdrawn"):
            return "forced_minimize"

        try:
            if not win.winfo_viewable():
                return "forced_minimize"
        except Exception:
            pass

        # Kiểm tra mất focus sang cửa sổ khác / Virtual Desktop (Win+Tab, Win+D, Alt+Tab)
        focused = None
        try:
            focused = win.focus_get()
        except Exception:
            focused = None

        fg_hwnd = 0
        try:
            fg_hwnd = int(self._get_foreground_hwnd_fn() or 0)
        except Exception:
            fg_hwnd = 0

        overlay_hwnds = self._overlay_hwnds()
        if fg_hwnd and overlay_hwnds and fg_hwnd not in overlay_hwnds:
            return "desktop_or_focus_switch"
        if focused is None and not fg_hwnd:
            return "desktop_or_focus_switch"

        return None

    def run_focus_guard_tick(self) -> dict[str, Any]:
        """Thực thi 1 chu kỳ focus-guard 500ms (hỗ trợ gọi trực tiếp trong unit test)."""
        if not self.is_locked:
            return {"active": False, "action": "idle"}

        ws_locked = False
        try:
            ws_locked = bool(self._is_workstation_locked_fn())
        except Exception:
            ws_locked = False

        if ws_locked:
            self._observed_os_lock = True
            return {"active": True, "action": "waiting_session_unlock", "ws_locked": True}

        # Phiên Windows vừa được mở khóa lại (hoặc sau fallback) trong khi vẫn `is_locked=True` -> hiện lại overlay!
        if self._awaiting_session_unlock:
            self._awaiting_session_unlock = False
            self._observed_os_lock = False
            self.bypass_strikes = 0
            if not self.is_visible:
                self._create_overlay_window(
                    reason=self._current_reason,
                    rule_owner=self._current_rule_owner,
                )
            else:
                self._enforce_topmost_once(steal_focus=True)
            return {"active": True, "action": "redisplayed_after_unlock", "ws_locked": False}

        evasion = self._detect_evasion_on_tick()
        if evasion == "unexpected_destroy":
            self._trigger_workstation_lock_fallback("unexpected_destroy")
            return {"active": True, "action": "fallback_lock", "reason": "unexpected_destroy"}

        if evasion is not None:
            triggered = self._record_bypass_strike(evasion)
            if not triggered:
                self._enforce_topmost_once(steal_focus=True)
                return {
                    "active": True,
                    "action": "restored_focus",
                    "reason": evasion,
                    "bypass_strikes": self.bypass_strikes,
                }
            return {
                "active": True,
                "action": "fallback_lock",
                "reason": evasion,
                "fallback_lock_count": self.fallback_lock_count,
            }

        # Không có hành vi vượt rào -> reset strike, vẫn duy trì -topmost & phủ đủ màn hình ảo
        self.bypass_strikes = 0
        self._enforce_topmost_once(steal_focus=False)
        return {"active": True, "action": "guarded", "bypass_strikes": 0}

    def _handle_parent_unlock_success(self) -> None:
        self._on_parent_unlocked()
        self.hide()

    def _set_feedback(self, text: str, color: str) -> None:
        if self._feedback_lbl is None:
            return
        try:
            self._feedback_lbl.config(text=text, fg=color)
        except tk.TclError:
            pass

    def _enforce_topmost_once(self, *, steal_focus: bool = False) -> None:
        if not self.is_visible or self._win is None:
            return
        try:
            win = self._win
            # Luôn đo lại khung màn hình ảo để phủ kín mọi màn hình (kể cả khi cắm thêm màn / đổi độ phân giải)
            x, y, w, h = get_virtual_screen_geometry(self._root)
            self._bounds = (x, y, w, h)

            win.deiconify()
            win.geometry(f"{w}x{h}+{x}+{y}")
            win.attributes("-topmost", True)
            win.lift()
            if sys.platform == "win32":
                try:
                    hwnd = _resolve_root_hwnd(int(win.winfo_id()))
                    ctypes.windll.user32.SetWindowPos(  # type: ignore[attr-defined]
                        hwnd,
                        _HWND_TOPMOST,
                        x,
                        y,
                        w,
                        h,
                        _SWP_SHOWWINDOW,
                    )
                except Exception:
                    pass
            focused = win.focus_get()
            typing_inside = focused in (self._note_entry, self._pwd_entry)
            if steal_focus or not typing_inside:
                win.focus_force()
        except tk.TclError:
            pass

    def _watchdog_callback(self) -> None:
        self._watchdog_id = None
        if not self.is_locked:
            return
        self.run_focus_guard_tick()
        self._schedule_watchdog()

    def _schedule_watchdog(self) -> None:
        if not self.is_locked:
            self._watchdog_id = None
            return
        if self._watchdog_id is not None:
            return
        try:
            self._watchdog_id = self._root.after(self.focus_guard_interval_ms, self._watchdog_callback)
        except tk.TclError:
            self._watchdog_id = None

    def hide(self) -> None:
        """Đóng màn hình khóa và trả lại quyền sử dụng Desktop."""
        self.is_locked = False
        self._closing_intentionally = True
        self._awaiting_session_unlock = False
        self._observed_os_lock = False
        self.bypass_strikes = 0

        if self._watchdog_id is not None:
            try:
                self._root.after_cancel(self._watchdog_id)
            except Exception:
                pass
            self._watchdog_id = None
        if self._win is not None:
            try:
                self._win.destroy()
            except Exception:
                pass
            self._win = None
        self._reason_lbl = None
        self._owner_lbl = None
        self._hotline_lbl = None
        self._feedback_lbl = None
        self._note_entry = None
        self._pwd_entry = None
        self._closing_intentionally = False
