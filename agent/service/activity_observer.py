"""Thu thập siêu dữ liệu hoạt động tối thiểu (NT2) mà KHÔNG can thiệp mạng hay đọc nội dung.

TUÂN THỦ TUYỆT ĐỐI NT2 & CẤM 1:
- Ứng dụng: CHỈ đọc tên tiến trình (vd: chrome.exe), TUYỆT ĐỐI KHÔNG đọc tiêu đề cửa sổ (window title).
- Tên miền: CHỈ đọc bản ghi DNS cục bộ của Windows (`ipconfig /displaydns`) và rút gọn ngay
  về tên miền cấp hai (eTLD+1, vd: olm.vn, youtube.com) — KHÔNG lưu URL đầy đủ, KHÔNG đọc file lịch sử trình duyệt.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

import psutil

from agent.service.app_controller import compute_file_sha256, inspect_pe_identity
from agent.shared.constants import (
    APP_ICON_MAX_BYTES,
    APP_INVENTORY_SCAN_INTERVAL_SEC,
    SYSTEM_PROTECTED_PROCESSES,
)
from agent.shared.crypto import extract_etld_plus_one

# Loại bỏ tên miền nền kỹ thuật / CDN phụ trợ của hệ điều hành & trình duyệt để báo cáo sạch sẽ, dễ đọc
NOISE_DOMAINS: frozenset[str] = frozenset(
    {
        "localhost",
        "in-addr.arpa",
        "ip6.arpa",
        "resolver.arpa",
        "use-application-dns.net",
        "msftconnecttest.com",
        "msftncsi.com",
        "windowsupdate.com",
        "digicert.com",
        "verisign.com",
        "sectigo.com",
        "letsencrypt.org",
        "lencr.org",
        "pki.goog",
        "gstatic.com",
        "googleapis.com",
        "gvt1.com",
        "gvt2.com",
        "1e100.net",
        "akamaiedge.net",
        "akadns.net",
        "akamaized.net",
        "akamaihd.net",
        "edgekey.net",
        "edgesuite.net",
        "cloudfront.net",
        "cloudflare.com",
        "cloudflare-dns.com",
        "dns.google",
        "one.one.one.one",
        "fastly.net",
        "azureedge.net",
        "trafficmanager.net",
        "msedge.net",
        "windows.com",
        "windows.net",
        "microsoft.com",
        "microsoftonline.com",
        "live.com",
        "office.com",
        "office.net",
        # Các miền CDN phụ trợ (đã quy về trang gốc facebook.com / tiktok.com / zalo.me / youtube.com)
        "fbcdn.net",
        "fbsbx.com",
        "facebook.net",
        "cdninstagram.com",
        "tiktokv.com",
        "tiktokcdn.com",
        "tiktokcdn-us.com",
        "tiktokcdn-eu.com",
        "byteoversea.com",
        "ibytedtos.com",
        "muscdn.com",
        "ttwstatic.com",
        "tiktokw.us",
        "zadn.vn",
        "zdn.vn",
        "zaloapp.com",
        "twimg.com",
        "discordapp.com",
        "discordapp.net",
        "redditstatic.com",
        "redditmedia.com",
        "rbxcdn.com",
        "ytimg.com",
        "googlevideo.com",
        "ggpht.com",
    }
)
_NOISE_DOMAINS = NOISE_DOMAINS

_RECORD_NAME_RE = re.compile(r"Record Name\s*[\.\s]*:\s*([A-Za-z0-9._-]+)", re.IGNORECASE)

_UNINSTALLER_BASENAMES: frozenset[str] = frozenset(
    {
        "unins000.exe",
        "unins001.exe",
        "uninstall.exe",
        "uninst.exe",
        "setup.exe",
        "install.exe",
        "installer.exe",
        "update.exe",
        "updater.exe",
        "msiexec.exe",
        "rundll32.exe",
        "regsvr32.exe",
    }
)

_GAME_KEYWORDS: tuple[str, ...] = (
    "steamlibrary",
    "steamapps",
    "steam",
    "riot games",
    "riotclient",
    "valorant",
    "league of legends",
    "epic games",
    "epicgames",
    "roblox",
    "minecraft",
    "garena",
    "blizzard",
    "battle.net",
    "ubisoft",
    "ea games",
    "ea desktop",
    "origin",
    "genshin",
    "hoyoverse",
    "fortnite",
    "counter-strike",
    "dota",
    "xboxgames",
)

_EDUCATION_KEYWORDS: tuple[str, ...] = (
    "microsoft office",
    "microsoft 365",
    "office",
    "winword",
    "excel",
    "powerpnt",
    "onenote",
    "python",
    "geogebra",
    "jetbrains",
    "pycharm",
    "intellij",
    "webstorm",
    "clion",
    "scratch",
    "visual studio code",
    "vscode",
    "code.exe",
    "anki",
    "duolingo",
    "libreoffice",
    "zoom",
    "ms-teams",
    "teams.exe",
    "canva",
    "bluej",
    "eclipse",
    "matlab",
    "octave",
)


def suggest_app_group(
    display_name: str,
    process_name: str,
    publisher: str | None = None,
    install_path: str | None = None,
) -> str:
    """Phân loại gợi ý nhóm ứng dụng (games / education / general) chỉ từ metadata hệ thống (NT2)."""
    haystack = " ".join(
        part.lower()
        for part in (display_name, process_name, publisher or "", install_path or "")
        if part
    )
    if any(k in haystack for k in _GAME_KEYWORDS):
        return "games"
    if any(k in haystack for k in _EDUCATION_KEYWORDS):
        return "education"
    return "general"


def _extract_exe_path_from_command(raw_cmd: str | None) -> str | None:
    """Trích đường dẫn .exe sạch từ chuỗi DisplayIcon / UninstallString / shortcut target."""
    if not raw_cmd:
        return None
    text = str(raw_cmd).strip()
    if not text:
        return None
    # Bỏ chỉ số icon ",0" hoặc ",-101" ở cuối chuỗi DisplayIcon
    if "," in text and ".exe" in text.lower():
        exe_idx = text.lower().find(".exe")
        text = text[: exe_idx + 4]
    text = text.strip().strip('"').strip("'")
    if text.lower().endswith(".exe") and os.path.isfile(text):
        return text
    # Tìm đoạn đường dẫn kết thúc bằng .exe trong chuỗi có tham số
    m = re.search(r'([A-Za-z]:\\[^"\r\n<>|*?]+?\.exe)', text, re.IGNORECASE)
    if m:
        candidate = m.group(1).strip()
        if os.path.isfile(candidate):
            return candidate
    return None


def extract_app_icon_png_b64(
    exe_path: str | Path | None,
    *,
    max_bytes: int = APP_ICON_MAX_BYTES,
) -> str | None:
    """Trích xuất biểu tượng PNG nhỏ (tối đa 32×32, <= 4KB) của ứng dụng Windows (tùy chọn)."""
    if sys.platform != "win32" or not exe_path:
        return None
    path_str = str(exe_path)
    if not os.path.isfile(path_str):
        return None
    try:
        import win32con  # type: ignore[import-untyped]
        import win32gui  # type: ignore[import-untyped]
        import win32ui  # type: ignore[import-untyped]
        from PIL import Image  # type: ignore[import-untyped]
    except Exception:
        return None

    large_icons: list[int] = []
    small_icons: list[int] = []
    try:
        large_icons, small_icons = win32gui.ExtractIconEx(path_str, 0, 1)
        hicon = (large_icons[0] if large_icons else None) or (small_icons[0] if small_icons else None)
        if not hicon:
            return None
        size = 32
        hdc_screen = win32gui.GetDC(0)
        hdc = win32ui.CreateDCFromHandle(hdc_screen)
        hbmp = win32ui.CreateBitmap()
        hbmp.CreateCompatibleBitmap(hdc, size, size)
        mem_dc = hdc.CreateCompatibleDC()
        mem_dc.SelectObject(hbmp)
        win32gui.DrawIconEx(
            mem_dc.GetHandleOutput(), 0, 0, hicon, size, size, 0, None, win32con.DI_NORMAL
        )
        bmp_info = hbmp.GetInfo()
        bmp_bits = hbmp.GetBitmapBits(True)
        img = Image.frombuffer(
            "RGBA",
            (bmp_info["bmWidth"], bmp_info["bmHeight"]),
            bmp_bits,
            "raw",
            "BGRA",
            0,
            1,
        )
        win32gui.DeleteObject(hbmp.GetHandle())
        mem_dc.DeleteDC()
        hdc.DeleteDC()
        win32gui.ReleaseDC(0, hdc_screen)

        for target_dim in (32, 24, 16):
            resized = img if img.size == (target_dim, target_dim) else img.resize((target_dim, target_dim))
            buf = io.BytesIO()
            resized.save(buf, format="PNG", optimize=True)
            raw_png = buf.getvalue()
            if len(raw_png) <= max_bytes:
                return base64.b64encode(raw_png).decode("ascii")
        return None
    except Exception:
        return None
    finally:
        for h in list(large_icons) + list(small_icons):
            try:
                win32gui.DestroyIcon(h)
            except Exception:
                pass


def compute_inventory_digest(items: list[dict[str, Any]]) -> str:
    """Tính SHA-256 ổn định của danh sách ứng dụng để chỉ gửi lên server khi có thay đổi."""
    canonical = json.dumps(
        sorted(
            (
                {
                    "display_name": str(it.get("display_name") or ""),
                    "process_name": str(it.get("process_name") or "").lower(),
                    "publisher": str(it.get("publisher") or ""),
                    "original_filename": str(it.get("original_filename") or ""),
                    "sha256": str(it.get("sha256") or ""),
                    "suggested_group": str(it.get("suggested_group") or "general"),
                }
                for it in items
            ),
            key=lambda x: (x["process_name"], x["display_name"]),
        ),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def discover_windows_installed_apps(
    *,
    limit: int = 120,
    include_icons: bool = True,
    max_icon_count: int = 40,
) -> list[dict[str, Any]]:
    """Tự động khám phá ứng dụng đã cài đặt trên Windows (TUYỆT ĐỐI tuân thủ NT2):
    - CHỈ đọc Windows Uninstall Registry (HKLM, WOW6432Node, HKCU) và Start Menu shortcuts.
    - KHÔNG BAO GIỜ quét thư mục tài liệu, ảnh, Desktop hay dữ liệu cá nhân của trẻ.
    """
    if sys.platform != "win32":
        return []

    discovered: dict[str, dict[str, Any]] = {}
    icons_extracted = 0

    def _register_candidate(
        *,
        display_name: str,
        exe_path: str | None,
        publisher_hint: str | None = None,
        install_location: str | None = None,
    ) -> None:
        nonlocal icons_extracted
        if len(discovered) >= limit or not exe_path:
            return
        pname = os.path.basename(exe_path).strip().lower()
        if (
            not pname
            or not pname.endswith(".exe")
            or pname in SYSTEM_PROTECTED_PROCESSES
            or pname in _UNINSTALLER_BASENAMES
        ):
            return
        if pname in discovered:
            return
        pe_info = inspect_pe_identity(exe_path)
        clean_name = (
            display_name.strip()
            or (pe_info.product_name or "").strip()
            or pname[:-4].replace("_", " ").replace("-", " ").title()
        )[:120]
        publisher = (pe_info.publisher or publisher_hint or pe_info.company_name or "").strip() or None
        file_sha = compute_file_sha256(exe_path)
        suggested = suggest_app_group(
            clean_name,
            pname,
            publisher=publisher,
            install_path=install_location or exe_path,
        )
        icon_b64: str | None = None
        if include_icons and icons_extracted < max_icon_count:
            icon_b64 = extract_app_icon_png_b64(exe_path, max_bytes=APP_ICON_MAX_BYTES)
            if icon_b64:
                icons_extracted += 1

        discovered[pname] = {
            "display_name": clean_name,
            "process_name": pname,
            "publisher": publisher[:160] if publisher else None,
            "original_filename": (pe_info.original_filename or "").strip()[:160] or None,
            "product_name": (pe_info.product_name or "").strip()[:160] or None,
            "sha256": file_sha,
            "suggested_group": suggested,
            "icon_b64": icon_b64,
        }

    # 1. Quét Windows Uninstall Registry keys (chỉ metadata ứng dụng đã cài)
    try:
        import winreg

        reg_roots = (
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        )
        for hive, subkey_path in reg_roots:
            try:
                with winreg.OpenKey(hive, subkey_path, 0, winreg.KEY_READ) as root_key:
                    sub_count = winreg.QueryInfoKey(root_key)[0]
                    for idx in range(sub_count):
                        if len(discovered) >= limit:
                            break
                        try:
                            sub_name = winreg.EnumKey(root_key, idx)
                            with winreg.OpenKey(root_key, sub_name, 0, winreg.KEY_READ) as app_key:
                                def _q(name: str) -> str:
                                    try:
                                        v, _ = winreg.QueryValueEx(app_key, name)
                                        return str(v or "").strip()
                                    except OSError:
                                        return ""

                                if _q("SystemComponent") == "1" or _q("ParentKeyName"):
                                    continue
                                disp_name = _q("DisplayName")
                                if not disp_name:
                                    continue
                                publisher = _q("Publisher") or None
                                install_loc = _q("InstallLocation") or None
                                exe_path = _extract_exe_path_from_command(_q("DisplayIcon"))
                                if not exe_path and install_loc and os.path.isdir(install_loc):
                                    # Chỉ kiểm tra tệp .exe ở đúng thư mục gốc cài đặt (không đệ quy sâu)
                                    try:
                                        for entry in os.scandir(install_loc):
                                            if entry.is_file() and entry.name.lower().endswith(".exe"):
                                                low = entry.name.lower()
                                                if low not in _UNINSTALLER_BASENAMES and low not in SYSTEM_PROTECTED_PROCESSES:
                                                    exe_path = entry.path
                                                    break
                                    except OSError:
                                        pass
                                _register_candidate(
                                    display_name=disp_name,
                                    exe_path=exe_path,
                                    publisher_hint=publisher,
                                    install_location=install_loc,
                                )
                        except OSError:
                            continue
            except OSError:
                continue
    except Exception:
        pass

    # 2. Quét Start Menu shortcuts (.lnk trong Start Menu hệ thống & người dùng — KHÔNG quét Documents/Desktop)
    start_menu_dirs: list[Path] = []
    for env_key in ("ProgramData", "APPDATA"):
        base = os.environ.get(env_key)
        if base:
            candidate = Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
            if candidate.is_dir():
                start_menu_dirs.append(candidate)

    if start_menu_dirs and len(discovered) < limit:
        com_inited = False
        try:
            import pythoncom  # type: ignore[import-untyped]
            import win32com.client  # type: ignore[import-untyped]

            pythoncom.CoInitialize()
            com_inited = True
            shell = win32com.client.Dispatch("WScript.Shell")
            for root_dir in start_menu_dirs:
                for dirpath, _dirnames, filenames in os.walk(root_dir):
                    if len(discovered) >= limit:
                        break
                    for fname in filenames:
                        if len(discovered) >= limit:
                            break
                        if not fname.lower().endswith(".lnk"):
                            continue
                        low_stem = fname[:-4].lower()
                        if "uninstall" in low_stem or "readme" in low_stem or "help" in low_stem:
                            continue
                        lnk_path = os.path.join(dirpath, fname)
                        try:
                            sc = shell.CreateShortcut(lnk_path)
                            target = _extract_exe_path_from_command(getattr(sc, "Targetpath", ""))
                            if target:
                                _register_candidate(
                                    display_name=fname[:-4],
                                    exe_path=target,
                                    install_location=os.path.dirname(target),
                                )
                        except Exception:
                            continue
        except Exception:
            pass
        finally:
            if com_inited:
                try:
                    import pythoncom  # type: ignore[import-untyped]

                    pythoncom.CoUninitialize()
                except Exception:
                    pass

    return sorted(discovered.values(), key=lambda x: (x["suggested_group"], x["display_name"].lower()))


def get_running_user_apps(limit: int = 25) -> list[str]:
    """Lấy danh sách tên tiến trình người dùng đang chạy (NT2: CHỈ tên .exe, KHÔNG tiêu đề cửa sổ)."""
    names: set[str] = set()
    for proc in psutil.process_iter(["name"]):
        try:
            pname = str(proc.info.get("name") or "").strip().lower()
            if not pname or pname in SYSTEM_PROTECTED_PROCESSES:
                continue
            if not pname.endswith(".exe"):
                continue
            names.add(pname)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return sorted(names)[:limit]


def get_running_user_app_hashes(limit: int = 25) -> dict[str, str]:
    """Ánh xạ tên tiến trình đang chạy -> mã băm SHA-256 (có cache LRU) để phụ huynh chặn chống đổi tên."""
    hashes: dict[str, str] = {}
    for proc in psutil.process_iter(["name", "exe"]):
        try:
            pname = str(proc.info.get("name") or "").strip().lower()
            if not pname or pname in SYSTEM_PROTECTED_PROCESSES or not pname.endswith(".exe"):
                continue
            if pname in hashes:
                continue
            pexe = proc.info.get("exe")
            digest = compute_file_sha256(pexe)
            if digest:
                hashes[pname] = digest
                if len(hashes) >= limit:
                    break
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return hashes


def get_foreground_app_name() -> str | None:
    """Lấy tên file thực thi của cửa sổ đang mở (vd: chrome.exe) — KHÔNG đọc tiêu đề cửa sổ."""
    try:
        hwnd = ctypes.windll.user32.GetForegroundWindow()  # type: ignore[attr-defined]
        if not hwnd:
            return None
        pid = ctypes.c_ulong(0)
        ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))  # type: ignore[attr-defined]
        if not pid.value:
            return None
        name = psutil.Process(pid.value).name().strip().lower()
        if not name or name in SYSTEM_PROTECTED_PROCESSES:
            return None
        return name
    except Exception:
        return None


def parse_displaydns_etld_domains(raw_output: str) -> set[str]:
    """Trích xuất tập tên miền cấp hai (eTLD+1) hợp lệ từ đầu ra `ipconfig /displaydns`."""
    found: set[str] = set()
    for match in _RECORD_NAME_RE.finditer(raw_output):
        host = match.group(1).strip().lower().rstrip(".")
        if not host or "." not in host:
            continue
        if host.endswith(".local") or host.endswith(".arpa") or host.endswith(".lan"):
            continue
        # Bỏ địa chỉ IP thuần
        if all(part.isdigit() for part in host.split(".")):
            continue
        etld = extract_etld_plus_one(host)
        if etld in _NOISE_DOMAINS or "." not in etld:
            continue
        found.add(etld)
    return found


class ActivityObserver:
    """Theo dõi ứng dụng đang dùng và tên miền vừa truy cập (NT2) mà không làm gián đoạn mạng.

    Ưu tiên đọc trực tiếp từ ring buffer trong RAM của `LocalDNSProxy` (không gọi `subprocess`
    tới `ipconfig /displaydns`, loại bỏ nhiễu DNS cache cũ của OS và tối ưu CPU/RAM M4).
    Chỉ fallback sang `ipconfig /displaydns` khi chạy chế độ standard user không bind cổng 53.
    """

    def __init__(
        self,
        *,
        domain_cooldown_sec: float = 120.0,
        dns_proxy: Any | None = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
        inventory_scan_interval_sec: float = APP_INVENTORY_SCAN_INTERVAL_SEC,
        inventory_scanner: Callable[[], list[dict[str, Any]]] | None = None,
    ) -> None:
        self.domain_cooldown_sec = domain_cooldown_sec
        self._dns_proxy = dns_proxy
        self._mono = monotonic_fn
        self.inventory_scan_interval_sec = float(inventory_scan_interval_sec)
        self._inventory_scanner = inventory_scanner or discover_windows_installed_apps
        self._last_seen_domain: dict[str, float] = {}
        self._initialized = False
        self._cached_installed_apps: list[dict[str, Any]] = []
        self._cached_installed_digest: str = ""
        self._last_inventory_scan_mono: float | None = None

    def scan_installed_apps(self, *, force: bool = False) -> tuple[list[dict[str, Any]], str]:
        """Quét danh sách ứng dụng đã cài (khởi động & định kỳ mỗi 30 phút), trả về (apps, sha256_digest)."""
        now = self._mono()
        if (
            not force
            and self._last_inventory_scan_mono is not None
            and (now - self._last_inventory_scan_mono) < self.inventory_scan_interval_sec
        ):
            return list(self._cached_installed_apps), self._cached_installed_digest

        try:
            items = list(self._inventory_scanner() or [])
        except Exception:
            items = list(self._cached_installed_apps)
        digest = compute_inventory_digest(items)
        self._cached_installed_apps = items
        self._cached_installed_digest = digest
        self._last_inventory_scan_mono = now
        return list(items), digest

    def _read_windows_dns_cache(self) -> str:
        try:
            res = subprocess.run(
                ["ipconfig", "/displaydns"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=3,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                check=False,
            )
            return res.stdout or ""
        except Exception:
            return ""

    def get_recent_domains(self, *, limit: int = 25, raw_dns_text: str | None = None) -> list[str]:
        """Đọc danh sách tên miền cấp hai (eTLD+1) gần nhất — ưu tiên trực tiếp từ LocalDNSProxy ring buffer."""
        if self._dns_proxy is not None and raw_dns_text is None:
            if hasattr(self._dns_proxy, "get_recent_domains"):
                raw_doms = self._dns_proxy.get_recent_domains(limit=limit)
            else:
                entries = self._dns_proxy.get_domain_ring_entries(limit=limit)
                raw_doms = [e[1] for e in reversed(entries)]
            cleaned: list[str] = []
            seen: set[str] = set()
            for item in raw_doms:
                etld = extract_etld_plus_one(str(item))
                if not etld or "." not in etld or etld in _NOISE_DOMAINS or etld in seen:
                    continue
                if etld.endswith((".local", ".arpa", ".lan")) or all(p.isdigit() for p in etld.split(".")):
                    continue
                seen.add(etld)
                cleaned.append(etld)
                if len(cleaned) >= limit:
                    break
            return cleaned

        # Fallback chế độ non-admin (không có LocalDNSProxy bind cổng 53)
        text = raw_dns_text if raw_dns_text is not None else self._read_windows_dns_cache()
        return sorted(parse_displaydns_etld_domains(text))[:limit]

    def poll_new_domains(self, raw_dns_text: str | None = None) -> list[str]:
        """Trả về các tên miền eTLD+1 mới truy cập gần đây (chống lặp trong `domain_cooldown_sec`)."""
        now = self._mono()

        # Đường chính: đọc trực tiếp từ ring buffer RAM của LocalDNSProxy (0 subprocess, không nhiễu OS cache cũ)
        if self._dns_proxy is not None and raw_dns_text is None:
            current_domains = self.get_recent_domains(limit=200)
            self._initialized = True
            newly_visited: list[str] = []
            for dom in current_domains:
                prev = self._last_seen_domain.get(dom)
                if prev is None or (now - prev) >= self.domain_cooldown_sec:
                    self._last_seen_domain[dom] = now
                    newly_visited.append(dom)
            return newly_visited

        # Fallback: đọc Windows DNS cache khi chạy chế độ non-admin không có LocalDNSProxy
        text = raw_dns_text if raw_dns_text is not None else self._read_windows_dns_cache()
        current_domains_set = parse_displaydns_etld_domains(text)

        # Lần quét đầu tiên: ghi nhận các tên miền có sẵn từ trước khi bật OGK để tránh báo giả
        if not self._initialized:
            self._initialized = True
            for d in current_domains_set:
                self._last_seen_domain[d] = now
            return []

        newly_visited = []
        for dom in sorted(current_domains_set):
            prev = self._last_seen_domain.get(dom)
            if prev is None or (now - prev) >= self.domain_cooldown_sec:
                self._last_seen_domain[dom] = now
                newly_visited.append(dom)
        return newly_visited
