"""Windows Service (LocalSystem, pywin32) cho OGK-Agent + Active Tray Watchdog (NT1) + chế độ --console."""

from __future__ import annotations

import argparse
import ctypes
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

from agent.service.cache import LocalCacheDB
from agent.service.enforcer import OGKAgentEnforcer
from agent.shared.constants import (
    AGENT_PROGRAMDATA_DIR,
    TRAY_MAX_CONSECUTIVE_RESPAWN_FAILURES,
    TRAY_WATCHDOG_RESPAWN_TIMEOUT_SEC,
)

_INVALID_SESSION_ID = 0xFFFFFFFF
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_CREATE_NO_WINDOW = 0x08000000
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _resolve_tray_python_executable(python_exe: str | None = None) -> str:
    """Ưu tiên dùng pythonw.exe cạnh sys.executable để mở Tray UI gọn gàng (vẫn hiển thị icon NT1)."""
    if python_exe:
        return str(python_exe)
    exe_path = Path(sys.executable)
    if exe_path.name.lower() == "python.exe":
        pythonw = exe_path.with_name("pythonw.exe")
        if pythonw.exists():
            return str(pythonw)
    return str(exe_path)


def is_interactive_user_session_active(
    *,
    wts_get_active_session_id: Callable[[], int] | None = None,
) -> bool:
    """Kiểm tra có phiên người dùng Windows tương tác đang hoạt động hay không."""
    if wts_get_active_session_id is not None:
        try:
            sid = int(wts_get_active_session_id())
            return sid not in (_INVALID_SESSION_ID, -1)
        except Exception:
            return False

    if sys.platform != "win32":
        return True

    try:
        import win32ts  # type: ignore[import-untyped]

        sid = int(win32ts.WTSGetActiveConsoleSessionId())
        return sid not in (_INVALID_SESSION_ID, -1)
    except Exception:
        try:
            sid = int(ctypes.windll.kernel32.WTSGetActiveConsoleSessionId())  # type: ignore[attr-defined]
            return sid not in (_INVALID_SESSION_ID, -1)
        except Exception:
            return True


class WindowsSessionTraySpawner:
    """Khởi chạy lại `agent/tray/tray_app.py` trong phiên người dùng tương tác (NT1).

    Sử dụng chuỗi Win32 API chuẩn từ dịch vụ LocalSystem (Session 0 -> Active User Session):
      1. `WTSGetActiveConsoleSessionId`
      2. `WTSQueryUserToken`
      3. `CreateEnvironmentBlock`
      4. `CreateProcessAsUser`

    Hỗ trợ inject các hàm giả lập (mock) để kiểm thử đơn vị mà không cần quyền LocalSystem/Admin.
    """

    def __init__(
        self,
        *,
        python_exe: str | None = None,
        working_dir: str | Path | None = None,
        wts_get_active_session_id: Callable[[], int] | None = None,
        wts_query_user_token: Callable[[int], Any] | None = None,
        create_environment_block: Callable[[Any, bool], Any] | None = None,
        create_process_as_user: Callable[..., Any] | None = None,
        close_handle: Callable[[Any], None] | None = None,
    ) -> None:
        self.python_exe = _resolve_tray_python_executable(python_exe)
        self.working_dir = str(working_dir or _REPO_ROOT)
        self._wts_get_active_session_id = wts_get_active_session_id
        self._wts_query_user_token = wts_query_user_token
        self._create_environment_block = create_environment_block
        self._create_process_as_user = create_process_as_user
        self._close_handle = close_handle

    def build_command_line(self) -> str:
        return f'"{self.python_exe}" -m agent.tray.tray_app'

    def _resolve_win32_apis(
        self,
    ) -> tuple[
        Callable[[], int],
        Callable[[int], Any],
        Callable[[Any, bool], Any],
        Callable[..., Any],
        Callable[[Any], None],
        Any,
    ]:
        wts_get_sid = self._wts_get_active_session_id
        wts_query_token = self._wts_query_user_token
        create_env_block = self._create_environment_block
        create_proc_as_user = self._create_process_as_user
        close_handle = self._close_handle
        startup_info: Any = None

        if any(fn is None for fn in (wts_get_sid, wts_query_token, create_env_block, create_proc_as_user)):
            import win32api  # type: ignore[import-untyped]
            import win32process  # type: ignore[import-untyped]
            import win32profile  # type: ignore[import-untyped]
            import win32ts  # type: ignore[import-untyped]

            if wts_get_sid is None:
                wts_get_sid = win32ts.WTSGetActiveConsoleSessionId
            if wts_query_token is None:
                wts_query_token = win32ts.WTSQueryUserToken
            if create_env_block is None:
                create_env_block = win32profile.CreateEnvironmentBlock
            if create_proc_as_user is None:
                create_proc_as_user = win32process.CreateProcessAsUser
            if close_handle is None:
                close_handle = win32api.CloseHandle

            si = win32process.STARTUPINFO()
            si.lpDesktop = r"winsta0\default"
            startup_info = si
        else:
            if close_handle is None:
                close_handle = lambda _h: None
            startup_info = {"lpDesktop": r"winsta0\default"}

        assert wts_get_sid is not None
        assert wts_query_token is not None
        assert create_env_block is not None
        assert create_proc_as_user is not None
        assert close_handle is not None
        return (
            wts_get_sid,
            wts_query_token,
            create_env_block,
            create_proc_as_user,
            close_handle,
            startup_info,
        )

    def spawn(self) -> bool:
        """Khởi chạy lại Tray UI trong phiên tương tác hiện tại. Trả True nếu tạo tiến trình thành công."""
        user_token: Any = None
        proc_handles: list[Any] = []
        close_handle: Callable[[Any], None] = lambda _h: None

        try:
            (
                wts_get_sid,
                wts_query_token,
                create_env_block,
                create_proc_as_user,
                close_handle,
                startup_info,
            ) = self._resolve_win32_apis()

            session_id = int(wts_get_sid())
            if session_id in (_INVALID_SESSION_ID, -1):
                return False

            user_token = wts_query_token(session_id)
            if not user_token:
                return False

            env_block = create_env_block(user_token, False)
            cmd_line = self.build_command_line()
            creation_flags = _CREATE_UNICODE_ENVIRONMENT | _CREATE_NO_WINDOW

            res = create_proc_as_user(
                user_token,
                None,
                cmd_line,
                None,
                None,
                False,
                creation_flags,
                env_block,
                self.working_dir,
                startup_info,
            )
            if isinstance(res, tuple) and len(res) >= 2:
                proc_handles.extend([res[0], res[1]])
            return True
        except Exception:
            return False
        finally:
            for h in proc_handles:
                if h:
                    try:
                        close_handle(h)
                    except Exception:
                        pass
            if user_token:
                try:
                    close_handle(user_token)
                except Exception:
                    pass


def respawn_tray_in_active_user_session(
    *,
    spawner: WindowsSessionTraySpawner | None = None,
) -> bool:
    """Hàm tiện ích gọi Win32 respawn cho `agent/tray/tray_app.py` trong phiên user đang hoạt động."""
    active_spawner = spawner or WindowsSessionTraySpawner()
    return active_spawner.spawn()


def _spawn_tray_console_mode() -> bool:
    """Khởi chạy lại `tray_app.py` trong chế độ --console (cùng phiên user hiện tại)."""
    try:
        subprocess.Popen(
            [_resolve_tray_python_executable(), "-m", "agent.tray.tray_app"],
            cwd=str(_REPO_ROOT),
        )
        return True
    except Exception:
        return False


def _run_enforcer_loop(
    *,
    db_path: Path,
    enable_dns: bool,
    dns_port: int,
    stop_check: Callable[[], bool],
    tray_respawn_fn: Callable[[], bool] | None = None,
    is_session_active_fn: Callable[[], bool] | None = None,
) -> None:
    cache = LocalCacheDB(db_path=db_path)
    enforcer = OGKAgentEnforcer(
        cache=cache,
        tray_respawn_timeout_sec=TRAY_WATCHDOG_RESPAWN_TIMEOUT_SEC,
        tray_max_respawn_failures=TRAY_MAX_CONSECUTIVE_RESPAWN_FAILURES,
        tray_respawn_fn=tray_respawn_fn or respawn_tray_in_active_user_session,
    )
    token = enforcer.start_background_servers(
        enable_dns_proxy=enable_dns,
        dns_port=dns_port,
    )
    # Lưu local IPC token để OGKTrayUI trong phiên user đọc được
    token_file = db_path.parent / "ipc.token"
    token_file.write_text(token, encoding="utf-8")

    session_check = is_session_active_fn or is_interactive_user_session_active
    tick_count = 0
    try:
        while not stop_check():
            enforcer.step_once(
                interactive_session_active=session_check(),
                scan_apps=(tick_count % 2 == 0),
            )
            tick_count += 1
            time.sleep(1.0)
    finally:
        enforcer.stop_background_servers()
        cache.close()


try:
    import servicemanager  # type: ignore[import-untyped]
    import win32event  # type: ignore[import-untyped]
    import win32service  # type: ignore[import-untyped]
    import win32serviceutil  # type: ignore[import-untyped]

    class OGKAgentService(win32serviceutil.ServiceFramework):
        _svc_name_ = "OGKAgentService"
        _svc_display_name_ = "OGK Companion Safety Agent"
        _svc_description_ = (
            "Dịch vụ đồng hành an toàn trực tuyến cho trẻ em OGK "
            "(tuân thủ minh bạch NT1-NT6, không hoạt động ẩn)."
        )

        def __init__(self, args):
            super().__init__(args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self._stopping = False

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self._stopping = True
            win32event.SetEvent(self.hWaitStop)

        def SvcDoRun(self) -> None:
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            db_path = Path(AGENT_PROGRAMDATA_DIR) / "cache.db"
            _run_enforcer_loop(
                db_path=db_path,
                enable_dns=True,
                dns_port=53,
                stop_check=lambda: self._stopping,
                tray_respawn_fn=respawn_tray_in_active_user_session,
                is_session_active_fn=is_interactive_user_session_active,
            )

except ImportError:
    OGKAgentService = None  # type: ignore[assignment,misc]


def main() -> None:
    if "--console" in sys.argv:
        parser = argparse.ArgumentParser(description="Chạy OGK-Agent ở chế độ --console (debug)")
        parser.add_argument("--console", action="store_true")
        parser.add_argument("--db-path", default="agent_dev_cache.db")
        parser.add_argument("--enable-dns", action="store_true")
        parser.add_argument("--dns-port", type=int, default=5353)
        args = parser.parse_args()

        print(f"[OGK-Agent] Chạy chế độ --console (DB={args.db_path}, DNS={args.enable_dns}:{args.dns_port})")
        stop_flag = False
        try:
            _run_enforcer_loop(
                db_path=Path(args.db_path),
                enable_dns=args.enable_dns,
                dns_port=args.dns_port,
                stop_check=lambda: stop_flag,
                tray_respawn_fn=_spawn_tray_console_mode,
                is_session_active_fn=lambda: True,
            )
        except KeyboardInterrupt:
            print("\n[OGK-Agent] Đã dừng gọn gàng.")
        return

    if OGKAgentService is None:
        print("Lỗi: pywin32 chưa sẵn sàng. Dùng --console để chạy thử nghiệm.")
        sys.exit(1)

    win32serviceutil.HandleCommandLine(OGKAgentService)


if __name__ == "__main__":
    main()
