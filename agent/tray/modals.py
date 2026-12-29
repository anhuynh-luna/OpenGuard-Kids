"""Các hộp thoại thân thiện trên máy trẻ (Tkinter) — tuân thủ NT1, NT3, NT4, NT6 & F1.

Hỗ trợ an toàn đa luồng (Thread-Safe):
- Khi chạy cùng OGK Child Launcher (`register_main_root(root)`), mọi hộp thoại được mở bằng `tk.Toplevel(root)`
  trên luồng chính Tkinter qua `root.after(0, ...)` — tuyệt đối không tạo nhiều `tk.Tk()` trên các luồng nền.
- Khi chạy độc lập từ tiến trình Tray riêng, vẫn tự tạo cửa sổ `tk.Tk()` tuần tự an toàn.
"""

from __future__ import annotations

import queue
import sys
import threading
import tkinter as tk
from tkinter import messagebox
from typing import Any, Callable

BG_CANVAS = "#F8FAF8"
BG_CARD = "#FFFFFF"
BRAND_PRIMARY = "#0F766E"
KID_SKY = "#0284C7"
KID_SUN = "#F59E0B"
KID_SUN_SOFT = "#FEF3C7"
ALERT_CORAL = "#E11D48"
TEXT_MAIN = "#1E293B"
TEXT_MUTED = "#64748B"

_MAIN_ROOT: tk.Tk | None = None
_STANDALONE_LOCK = threading.Lock()
_ACTIVE_BLOCK_TOPLEVEL: tk.Widget | None = None


def register_main_root(root: tk.Tk | None) -> None:
    """Đăng ký cửa sổ `tk.Tk` chính để mọi hộp thoại con chạy an toàn trên main thread."""
    global _MAIN_ROOT
    _MAIN_ROOT = root


def _dispatch_dialog(builder: Callable[[tk.Tk | tk.Toplevel, bool], None]) -> None:
    """Chạy hàm dựng hộp thoại trên main Tk root (Toplevel) hoặc tạo Tk riêng nếu chạy độc lập."""
    main = _MAIN_ROOT
    if main is not None:
        def _on_main() -> None:
            top: tk.Toplevel | None = None
            try:
                if not main.winfo_exists():
                    return
                top = tk.Toplevel(main)
                builder(top, False)
            except Exception as exc:
                print(f"[OGK UI] Lỗi dựng hộp thoại: {exc}", file=sys.stderr)
                if top is not None:
                    try:
                        top.destroy()
                    except tk.TclError:
                        pass

        try:
            main.after(0, _on_main)
            return
        except Exception:
            pass

    with _STANDALONE_LOCK:
        root = tk.Tk()
        builder(root, True)
        try:
            root.mainloop()
        except tk.TclError:
            pass


def show_block_explanation_dialog(
    *,
    subject: str,
    reason: str,
    rule_owner: str = "Luật do Bố/Mẹ cài đặt trên OGK",
    on_request_extra_time: Callable[[int, str], Any] | None = None,
    on_report_false_positive: Callable[[str, str], Any] | None = None,
) -> None:
    """Hộp thoại giải thích khi chặn App/Web (NT3 + NT4 — tối đa 1 hộp thoại mở cùng lúc)."""

    def _build(win: tk.Tk | tk.Toplevel, _standalone: bool) -> None:
        global _ACTIVE_BLOCK_TOPLEVEL
        if _ACTIVE_BLOCK_TOPLEVEL is not None:
            try:
                if _ACTIVE_BLOCK_TOPLEVEL.winfo_exists():
                    win.destroy()
                    return
            except tk.TclError:
                pass
        _ACTIVE_BLOCK_TOPLEVEL = win

        def _close() -> None:
            global _ACTIVE_BLOCK_TOPLEVEL
            if _ACTIVE_BLOCK_TOPLEVEL is win:
                _ACTIVE_BLOCK_TOPLEVEL = None
            try:
                win.destroy()
            except tk.TclError:
                pass

        win.title("OGK — Thông báo nhẹ nhàng cho em")
        win.configure(bg=BG_CANVAS)
        win.geometry("480x375")
        win.resizable(False, False)
        win.attributes("-topmost", True)
        win.protocol("WM_DELETE_WINDOW", _close)

        card = tk.Frame(win, bg=BG_CARD, padx=20, pady=18, highlightbackground="#E2E8F0", highlightthickness=1)
        card.pack(fill="both", expand=True, padx=16, pady=16)

        tk.Label(
            card,
            text="Trang/Ứng dụng này đang tạm nghỉ một chút nhé!",
            font=("Segoe UI", 13, "bold"),
            fg=BRAND_PRIMARY,
            bg=BG_CARD,
            wraplength=410,
            justify="left",
        ).pack(anchor="w", pady=(0, 10))

        tk.Label(
            card,
            text=f"• Đang tạm dừng: {subject}",
            font=("Segoe UI", 11, "bold"),
            fg=TEXT_MAIN,
            bg=BG_CARD,
            wraplength=410,
            justify="left",
        ).pack(anchor="w", pady=2)

        tk.Label(
            card,
            text=f"• Lý do: {reason}",
            font=("Segoe UI", 10),
            fg=TEXT_MAIN,
            bg=BG_CARD,
            wraplength=410,
            justify="left",
        ).pack(anchor="w", pady=2)

        tk.Label(
            card,
            text=f"• Người đặt luật: {rule_owner}",
            font=("Segoe UI", 10),
            fg=TEXT_MUTED,
            bg=BG_CARD,
            wraplength=410,
            justify="left",
        ).pack(anchor="w", pady=(2, 10))

        tk.Label(card, text="Lời nhắn ngắn gửi Bố/Mẹ (tùy chọn):", font=("Segoe UI", 10), fg=TEXT_MUTED, bg=BG_CARD).pack(anchor="w")
        note_entry = tk.Entry(card, font=("Segoe UI", 11), width=46)
        note_entry.pack(fill="x", pady=(4, 10))

        status_lbl = tk.Label(card, text="", font=("Segoe UI", 10, "bold"), fg=BRAND_PRIMARY, bg=BG_CARD)
        status_lbl.pack(anchor="w", pady=(0, 6))

        btn_row = tk.Frame(card, bg=BG_CARD)
        btn_row.pack(fill="x")

        def _ask_time() -> None:
            msg = note_entry.get().strip() or f"Con xin thêm 15 phút dùng {subject}"
            status_lbl.config(text="Đã gửi lời xin thêm 15 phút tới Bố/Mẹ!", fg=BRAND_PRIMARY)
            if on_request_extra_time is not None:
                threading.Thread(target=on_request_extra_time, args=(15, msg), daemon=True).start()
            win.after(1200, _close)

        def _report_fp() -> None:
            msg = note_entry.get().strip() or f"Em nghĩ {subject} bị chặn nhầm"
            status_lbl.config(text="Đã gửi báo cáo chặn nhầm tới Bố/Mẹ!", fg=KID_SKY)
            if on_report_false_positive is not None:
                threading.Thread(target=on_report_false_positive, args=(subject, msg), daemon=True).start()
            win.after(1200, _close)

        tk.Button(
            btn_row,
            text="Xin bố mẹ thêm giờ (+15p)",
            bg=BRAND_PRIMARY,
            fg="#FFFFFF",
            font=("Segoe UI", 10, "bold"),
            padx=10,
            pady=8,
            relief="flat",
            command=_ask_time,
        ).pack(side="left", expand=True, fill="x", padx=(0, 6))

        tk.Button(
            btn_row,
            text="Em nghĩ bị chặn nhầm",
            bg=KID_SKY,
            fg="#FFFFFF",
            font=("Segoe UI", 10, "bold"),
            padx=10,
            pady=8,
            relief="flat",
            command=_report_fp,
        ).pack(side="left", expand=True, fill="x", padx=(6, 0))

        tk.Button(
            card,
            text="Đã hiểu",
            bg="#E2E8F0",
            fg=TEXT_MAIN,
            font=("Segoe UI", 10),
            pady=6,
            relief="flat",
            command=_close,
        ).pack(fill="x", pady=(10, 0))

    _dispatch_dialog(_build)


def show_request_extra_time_dialog(on_submit: Callable[[int, str], Any] | None = None) -> None:
    """Hộp thoại Xin thêm giờ 15 / 30 phút (NT3)."""

    def _build(win: tk.Tk | tk.Toplevel, _standalone: bool) -> None:
        win.title("OGK — Xin Bố/Mẹ thêm giờ")
        win.configure(bg=BG_CANVAS)
        win.geometry("420x285")
        win.resizable(False, False)
        win.attributes("-topmost", True)

        frame = tk.Frame(win, bg=BG_CARD, padx=20, pady=18)
        frame.pack(fill="both", expand=True, padx=14, pady=14)

        tk.Label(
            frame,
            text="Em muốn xin Bố/Mẹ thêm bao nhiêu phút?",
            font=("Segoe UI", 12, "bold"),
            fg=BRAND_PRIMARY,
            bg=BG_CARD,
        ).pack(anchor="w", pady=(0, 10))

        mins_var = tk.IntVar(master=win, value=15)
        radio_row = tk.Frame(frame, bg=BG_CARD)
        radio_row.pack(anchor="w", pady=(0, 10))
        tk.Radiobutton(radio_row, text="15 phút", variable=mins_var, value=15, bg=BG_CARD, font=("Segoe UI", 11)).pack(side="left", padx=(0, 16))
        tk.Radiobutton(radio_row, text="30 phút", variable=mins_var, value=30, bg=BG_CARD, font=("Segoe UI", 11)).pack(side="left")

        tk.Label(frame, text="Lý do gửi Bố/Mẹ:", font=("Segoe UI", 10), fg=TEXT_MUTED, bg=BG_CARD).pack(anchor="w")
        note = tk.Entry(frame, font=("Segoe UI", 11))
        note.insert(0, "Con sắp làm xong bài học ạ")
        note.pack(fill="x", pady=(4, 10))

        status_lbl = tk.Label(frame, text="", font=("Segoe UI", 10, "bold"), fg=BRAND_PRIMARY, bg=BG_CARD)
        status_lbl.pack(anchor="w", pady=(0, 6))

        def _send(_event: Any = None) -> None:
            mins = int(mins_var.get())
            msg = note.get().strip()
            status_lbl.config(text="Đã gửi yêu cầu tới Bố/Mẹ rồi nhé!")
            if on_submit is not None:
                threading.Thread(target=on_submit, args=(mins, msg), daemon=True).start()
            win.after(1000, win.destroy)

        note.bind("<Return>", _send)
        note.bind("<KP_Enter>", _send)
        win.bind("<Escape>", lambda _e: win.destroy())
        note.focus_set()

        tk.Button(
            frame,
            text="Gửi yêu cầu tới Bố/Mẹ",
            bg=BRAND_PRIMARY,
            fg="#FFFFFF",
            font=("Segoe UI", 11, "bold"),
            pady=8,
            relief="flat",
            command=_send,
        ).pack(fill="x")

    _dispatch_dialog(_build)


def show_what_ogk_records_dialog() -> None:
    """Màn hình 'Ứng dụng này ghi nhận gì về em' bằng tiếng Việt tiểu học (NT1 + NT6)."""

    def _build(win: tk.Tk | tk.Toplevel, _standalone: bool) -> None:
        win.title("OGK — Ứng dụng này ghi nhận gì về em?")
        win.configure(bg=BG_CANVAS)
        win.geometry("540x400")
        win.resizable(False, False)
        win.attributes("-topmost", True)

        frame = tk.Frame(win, bg=BG_CARD, padx=20, pady=18)
        frame.pack(fill="both", expand=True, padx=14, pady=14)

        tk.Label(
            frame,
            text="OGK giống như chiếc đồng hồ cát thông minh giúp em dùng máy cân đối!",
            font=("Segoe UI", 12, "bold"),
            fg=KID_SKY,
            bg=BG_CARD,
            wraplength=470,
            justify="left",
        ).pack(anchor="w", pady=(0, 12))

        tk.Label(
            frame,
            text="OGK CÓ GHI LẠI để giúp em và Bố/Mẹ:\n"
                 "  ✓ Tên ứng dụng em mở và số phút em dùng.\n"
                 "  ✓ Tên trang web chính (ví dụ: olm.vn, khanacademy.org).\n"
                 "  ✓ Lời xin thêm giờ hoặc báo trang bị chặn nhầm.",
            font=("Segoe UI", 10),
            fg=BRAND_PRIMARY,
            bg="#F0FDFA",
            justify="left",
            padx=12,
            pady=10,
        ).pack(fill="x", pady=(0, 10))

        tk.Label(
            frame,
            text="OGK KHÔNG BAO GIỜ XEM LÉN:\n"
                 "  ✗ Không đọc tin nhắn, email hay bài làm của em.\n"
                 "  ✗ Không chụp màn hình hay ghi lại phím em gõ.\n"
                 "  ✗ Không gửi dữ liệu của em ra bên ngoài.",
            font=("Segoe UI", 10),
            fg=ALERT_CORAL,
            bg="#FFF1F2",
            justify="left",
            padx=12,
            pady=10,
        ).pack(fill="x", pady=(0, 10))

        tk.Label(
            frame,
            text="Tổng đài quốc gia bảo vệ trẻ em 111 (tongdai111.vn) luôn mở 24/7, không bao giờ bị chặn.",
            font=("Segoe UI", 10, "bold"),
            fg="#92400E",
            bg=KID_SUN_SOFT,
            padx=10,
            pady=8,
            wraplength=470,
            justify="left",
        ).pack(fill="x", pady=(0, 10))

        tk.Button(frame, text="Em đã hiểu", bg=KID_SKY, fg="#FFFFFF", font=("Segoe UI", 10, "bold"), pady=6, relief="flat", command=win.destroy).pack(fill="x")

    _dispatch_dialog(_build)


def show_countdown_toast(
    *,
    title: str,
    message: str,
    is_urgent: bool = False,
    auto_close_ms: int = 8000,
) -> None:
    """Thông báo góc phải dưới gọn nhẹ cho mốc 10/5/1 phút và 60 giây lưu bài (F1)."""

    def _build(win: tk.Tk | tk.Toplevel, _standalone: bool) -> None:
        win.overrideredirect(True)
        win.attributes("-topmost", True)

        accent = ALERT_CORAL if is_urgent else KID_SUN
        bg = "#FFF1F2" if is_urgent else KID_SUN_SOFT
        w, h = 360, 115
        sw = win.winfo_screenwidth()
        sh = win.winfo_screenheight()
        win.geometry(f"{w}x{h}+{sw - w - 20}+{sh - h - 60}")
        win.configure(bg=accent)

        inner = tk.Frame(win, bg=bg, padx=14, pady=12)
        inner.pack(fill="both", expand=True, padx=2, pady=2)

        tk.Label(inner, text=title, font=("Segoe UI", 11, "bold"), fg=accent, bg=bg, anchor="w").pack(fill="x")
        tk.Label(inner, text=message, font=("Segoe UI", 10), fg=TEXT_MAIN, bg=bg, wraplength=325, justify="left").pack(anchor="w", pady=(4, 0))

        win.after(auto_close_ms, win.destroy)

    _dispatch_dialog(_build)


def _parse_verify_result(result: Any) -> tuple[bool, str]:
    if isinstance(result, dict):
        return bool(result.get("authorized")), str(result.get("detail") or "")
    return bool(result), ""


def show_parent_uninstall_dialog(
    on_verify: Callable[[str], Any] | None = None,
    *,
    on_verify_totp: Callable[[str], Any] | None = None,
    on_authorized: Callable[[], Any] | None = None,
    on_cancel: Callable[[], Any] | None = None,
    title: str = "OGK — Tạm dừng / Gỡ cài đặt (Dành cho Phụ huynh)",
    show_success_popup: bool = True,
) -> None:
    """Hộp thoại xác thực mật khẩu phụ huynh (online) + fallback TOTP 6 số ngoại tuyến (F4 / CẤM 2)."""

    def _build(win: tk.Tk | tk.Toplevel, _standalone: bool) -> None:
        win.title(title)
        win.configure(bg=BG_CANVAS)
        win.resizable(True, False)
        win.attributes("-topmost", True)

        frame = tk.Frame(win, bg=BG_CARD, padx=20, pady=18)
        frame.pack(fill="both", expand=True, padx=14, pady=14)

        tk.Label(
            frame,
            text="Nhập mật khẩu Phụ huynh để xác nhận dừng / gỡ OGK:",
            font=("Segoe UI", 11, "bold"),
            fg=TEXT_MAIN,
            bg=BG_CARD,
            wraplength=410,
            justify="left",
        ).pack(anchor="w", pady=(0, 8))
        pw = tk.Entry(frame, show="*", font=("Segoe UI", 11))
        pw.pack(fill="x", pady=(0, 10))

        totp_entry: tk.Entry | None = None
        if on_verify_totp is not None:
            tk.Label(
                frame,
                text="Hoặc mã TOTP 6 số ngoại tuyến (khi không kết nối được máy Phụ huynh):",
                font=("Segoe UI", 9, "bold"),
                fg=TEXT_MUTED,
                bg=BG_CARD,
                wraplength=410,
                justify="left",
            ).pack(anchor="w", pady=(2, 4))
            totp_entry = tk.Entry(frame, font=("Consolas", 13, "bold"), justify="center")
            totp_entry.pack(fill="x", pady=(0, 10))

        err_lbl = tk.Label(frame, text="", font=("Segoe UI", 9), fg=ALERT_CORAL, bg=BG_CARD, wraplength=410, justify="left")
        err_lbl.pack(anchor="w", pady=(0, 8))

        verifying_state = {"busy": False}

        def _handle_cancel(_event: Any = None) -> None:
            try:
                win.destroy()
            except tk.TclError:
                pass
            if on_cancel is not None:
                on_cancel()

        def _finish_verify(ok: bool, detail: str) -> None:
            verifying_state["busy"] = False
            try:
                if not win.winfo_exists():
                    return
                confirm_btn.config(state="normal", text="Xác nhận tạm dừng / gỡ cài đặt")
            except tk.TclError:
                return
            if ok:
                if show_success_popup:
                    messagebox.showinfo(
                        "OGK",
                        "Đã xác thực phụ huynh thành công! Đang khôi phục mạng & dừng OGK an toàn.",
                        parent=win,
                    )
                try:
                    win.destroy()
                except tk.TclError:
                    pass
                if on_authorized is not None:
                    on_authorized()
            else:
                err_lbl.config(
                    fg=ALERT_CORAL,
                    text=detail or "Mật khẩu Phụ huynh hoặc mã TOTP 6 số chưa đúng. Vui lòng thử lại.",
                )
                win.update_idletasks()
                req_h = max(win.winfo_height(), win.winfo_reqheight() + 12)
                win.geometry(f"{max(460, win.winfo_width())}x{req_h}")

        def _confirm(_event: Any = None) -> None:
            if verifying_state["busy"]:
                return
            pwd_val = pw.get().strip()
            totp_val = totp_entry.get().strip() if totp_entry is not None else ""
            if not pwd_val and not totp_val:
                err_lbl.config(
                    fg=ALERT_CORAL,
                    text="Vui lòng nhập mật khẩu Phụ huynh (hoặc mã TOTP 6 số ngoại tuyến).",
                )
                pw.focus_set()
                return

            verifying_state["busy"] = True
            confirm_btn.config(state="disabled", text="Đang xác thực...")
            err_lbl.config(fg=KID_SKY, text="Đang kiểm tra xác thực Phụ huynh...")
            result_q: queue.Queue[tuple[bool, str]] = queue.Queue(maxsize=1)

            def _worker() -> None:
                ok = False
                detail = ""
                try:
                    if pwd_val and on_verify is not None:
                        ok, detail = _parse_verify_result(on_verify(pwd_val))
                    if not ok and totp_val and on_verify_totp is not None:
                        ok, totp_detail = _parse_verify_result(on_verify_totp(totp_val))
                        if totp_detail:
                            detail = totp_detail
                except Exception as exc:
                    ok = False
                    detail = f"Không xác thực được: {exc}"
                result_q.put((ok, detail))

            def _poll_result() -> None:
                try:
                    if not win.winfo_exists():
                        return
                except tk.TclError:
                    return
                try:
                    ok, detail = result_q.get_nowait()
                except queue.Empty:
                    try:
                        win.after(30, _poll_result)
                    except tk.TclError:
                        pass
                    return
                _finish_verify(ok, detail)

            threading.Thread(target=_worker, daemon=True).start()
            win.after(30, _poll_result)

        confirm_btn = tk.Button(
            frame,
            text="Xác nhận tạm dừng / gỡ cài đặt",
            bg=ALERT_CORAL,
            fg="#FFFFFF",
            font=("Segoe UI", 10, "bold"),
            pady=8,
            relief="flat",
            command=_confirm,
        )
        confirm_btn.pack(fill="x")

        win.protocol("WM_DELETE_WINDOW", _handle_cancel)
        win.bind("<Return>", _confirm)
        win.bind("<KP_Enter>", _confirm)
        win.bind("<Escape>", _handle_cancel)
        pw.bind("<Return>", _confirm)
        pw.bind("<KP_Enter>", _confirm)
        if totp_entry is not None:
            totp_entry.bind("<Return>", _confirm)
            totp_entry.bind("<KP_Enter>", _confirm)

        # Tự tính chiều cao thực theo DPI Windows để không bị che mất nút bấm
        win.update_idletasks()
        min_w = max(460, win.winfo_reqwidth() + 16)
        min_h = max(360 if on_verify_totp is not None else 255, win.winfo_reqheight() + 16)
        win.geometry(f"{min_w}x{min_h}")
        win.minsize(min_w, min_h)
        try:
            win.lift()
            pw.focus_force()
        except tk.TclError:
            pw.focus_set()

    _dispatch_dialog(_build)
