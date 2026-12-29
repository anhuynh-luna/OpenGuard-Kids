"""Trình khởi chạy 1-chạm trên máy trẻ (OGK Child Launcher).

- Tự đọc địa chỉ máy chủ Phụ huynh từ `ogk_config.json` (được đóng gói sẵn trong file .zip).
- Nhập mã ghép đôi 8 ký tự -> kết nối thật qua REST + WebSocket -> chạy Enforcer + Tray UI.
- Có sẵn nút NGƯNG KHẨN CẤP / NGẮT KẾT NỐI NGAY khi xảy ra sự cố để không bao giờ kẹt máy.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from typing import Any

from agent.service.activity_observer import ActivityObserver, get_foreground_app_name
from agent.service.cache import LocalCacheDB
from agent.service.enforcer import OGKAgentEnforcer
from agent.service.sync_client import AgentSyncClient
from agent.shared.constants import (
    DNS_FIREWALL_RULE_PREFIX,
    DOH_RESOLVER_IPV4,
    DOH_RESOLVER_IPV6,
)
from agent.tray import modals
from agent.tray.lock_overlay import FullscreenLockOverlay
from agent.tray.tray_app import OGKTrayApp, get_windows_idle_seconds

BG_CANVAS = "#F8FAF8"
BG_CARD = "#FFFFFF"
BRAND_PRIMARY = "#0F766E"
KID_SKY = "#0284C7"
KID_SUN = "#F59E0B"
ALERT_CORAL = "#E11D48"
TEXT_MAIN = "#1E293B"
TEXT_MUTED = "#64748B"

APP_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = APP_DIR / "ogk_config.json"
PIN_PATH = APP_DIR / "certs" / "server.pin"
CACHE_PATH = APP_DIR / "ogk_child_cache.db"


def _load_default_config() -> tuple[str, str]:
    """Đọc địa chỉ máy chủ Phụ huynh và dấu vân tay chứng chỉ TLS SHA-256 (Certificate Pinning)."""
    server_url = "http://127.0.0.1:8000"
    cert_pin = ""
    if CONFIG_PATH.exists():
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if data.get("server_url"):
                server_url = str(data["server_url"]).rstrip("/")
            if data.get("cert_sha256"):
                cert_pin = str(data["cert_sha256"]).strip().lower()
        except Exception:
            pass
    if not cert_pin and PIN_PATH.exists():
        try:
            cert_pin = PIN_PATH.read_text(encoding="utf-8").strip().lower()
        except Exception:
            pass
    return server_url, cert_pin


def _detect_network_dns_upstreams() -> list[tuple[str, int]]:
    """Đọc DNS IPv4 thật của card mạng đang hoạt động TRƯỚC khi trỏ về 127.0.0.1."""
    upstreams: list[tuple[str, int]] = []
    try:
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                'Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -notlike "Loopback*" } | ForEach-Object { $_.ServerAddresses }',
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        for line in (res.stdout or "").splitlines():
            ip = line.strip()
            if ip and not ip.startswith(("127.", "0.")) and ":" not in ip and (ip, 53) not in upstreams:
                upstreams.append((ip, 53))
    except Exception:
        pass
    return upstreams


def build_dns_firewall_cleanup_ps_script(prefix: str = DNS_FIREWALL_RULE_PREFIX) -> str:
    """Tạo lệnh PowerShell gỡ toàn bộ luật tường lửa theo tiền tố OGK-DNS-Guard-*."""
    escaped = prefix.replace("'", "''")
    return (
        f"Get-NetFirewallRule -Name '{escaped}*' -ErrorAction SilentlyContinue | "
        f"Remove-NetFirewallRule -ErrorAction SilentlyContinue; "
        f"Get-NetFirewallRule -DisplayName '{escaped}*' -ErrorAction SilentlyContinue | "
        f"Remove-NetFirewallRule -ErrorAction SilentlyContinue"
    )


def build_dns_firewall_ps_script(
    *,
    program_path: str | None = None,
    block_doh: bool = True,
    service_mode: bool = False,
    prefix: str = DNS_FIREWALL_RULE_PREFIX,
) -> str:
    """Tạo kịch bản PowerShell cấu hình tường lửa chống đường vòng DNS/DoT/DoH (M3).

    - Chặn Outbound UDP/TCP 53 (IPv4 & IPv6, trừ loopback 127.0.0.1/::1) cho mọi tiến trình ngoài OGK.
    - Chặn Outbound TCP/UDP 853 (DoT) trên cả IPv4 & IPv6.
    - Khi block_doh=True: chặn Outbound TCP & UDP 443 (chống cả HTTP/2 & HTTP/3 QUIC DoH)
      tới các public DoH resolver IPv4/IPv6 phổ biến, đồng thời vẫn cho phép OGK forward UDP/53.
    """
    exe = (program_path or sys.executable or "python.exe").replace("'", "''")
    pfx = prefix.replace("'", "''")
    # Windows Firewall SDDL cho -LocalUser:
    # - service_mode (LocalSystem): miễn trừ SYSTEM (SY), chặn tất cả user/tiến trình còn lại (WD)
    # - interactive admin launcher: miễn trừ Elevated Administrators (BA) và SYSTEM (SY) để LocalDNSProxy
    #   forward được UDP/53 upstream, đồng thời chặn tiến trình không nâng quyền (trình duyệt/công cụ).
    dns53_local_user = (
        "D:(D;;CC;;;SY)(A;;CC;;;WD)"
        if service_mode
        else "D:(D;;CC;;;BA)(D;;CC;;;SY)(A;;CC;;;WD)"
    )
    ipv4_non_loopback = "@('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255')"
    ipv6_non_loopback = "@('::-::0','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')"
    doh_v4 = "@(" + ",".join(f"'{ip}'" for ip in DOH_RESOLVER_IPV4) + ")"
    doh_v6 = "@(" + ",".join(f"'{ip}'" for ip in DOH_RESOLVER_IPV6) + ")"

    lines = [
        build_dns_firewall_cleanup_ps_script(prefix),
        # Cho phép tiến trình OGK forward DNS upstream (UDP/TCP 53)
        f"New-NetFirewallRule -Name '{pfx}Allow-OGK-UDP53' -DisplayName '{pfx}Allow-OGK-UDP53' -Direction Outbound -Action Allow -Protocol UDP -RemotePort 53 -Program '{exe}' -ErrorAction SilentlyContinue | Out-Null",
        f"New-NetFirewallRule -Name '{pfx}Allow-OGK-TCP53' -DisplayName '{pfx}Allow-OGK-TCP53' -Direction Outbound -Action Allow -Protocol TCP -RemotePort 53 -Program '{exe}' -ErrorAction SilentlyContinue | Out-Null",
        # Chặn Outbound DNS cổng 53 (UDP/TCP) trên cả IPv4 & IPv6 cho tiến trình ngoài OGK
        f"New-NetFirewallRule -Name '{pfx}DNS-UDP53-v4' -DisplayName '{pfx}DNS-UDP53-v4' -Direction Outbound -Action Block -Protocol UDP -RemotePort 53 -RemoteAddress {ipv4_non_loopback} -LocalUser '{dns53_local_user}' -ErrorAction SilentlyContinue | Out-Null",
        f"New-NetFirewallRule -Name '{pfx}DNS-TCP53-v4' -DisplayName '{pfx}DNS-TCP53-v4' -Direction Outbound -Action Block -Protocol TCP -RemotePort 53 -RemoteAddress {ipv4_non_loopback} -LocalUser '{dns53_local_user}' -ErrorAction SilentlyContinue | Out-Null",
        f"New-NetFirewallRule -Name '{pfx}DNS-UDP53-v6' -DisplayName '{pfx}DNS-UDP53-v6' -Direction Outbound -Action Block -Protocol UDP -RemotePort 53 -RemoteAddress {ipv6_non_loopback} -LocalUser '{dns53_local_user}' -ErrorAction SilentlyContinue | Out-Null",
        f"New-NetFirewallRule -Name '{pfx}DNS-TCP53-v6' -DisplayName '{pfx}DNS-TCP53-v6' -Direction Outbound -Action Block -Protocol TCP -RemotePort 53 -RemoteAddress {ipv6_non_loopback} -LocalUser '{dns53_local_user}' -ErrorAction SilentlyContinue | Out-Null",
        # Chặn Outbound DNS-over-TLS (DoT) cổng 853 TCP/UDP trên cả IPv4 & IPv6
        f"New-NetFirewallRule -Name '{pfx}DoT-TCP853-v4' -DisplayName '{pfx}DoT-TCP853-v4' -Direction Outbound -Action Block -Protocol TCP -RemotePort 853 -RemoteAddress {ipv4_non_loopback} -ErrorAction SilentlyContinue | Out-Null",
        f"New-NetFirewallRule -Name '{pfx}DoT-UDP853-v4' -DisplayName '{pfx}DoT-UDP853-v4' -Direction Outbound -Action Block -Protocol UDP -RemotePort 853 -RemoteAddress {ipv4_non_loopback} -ErrorAction SilentlyContinue | Out-Null",
        f"New-NetFirewallRule -Name '{pfx}DoT-TCP853-v6' -DisplayName '{pfx}DoT-TCP853-v6' -Direction Outbound -Action Block -Protocol TCP -RemotePort 853 -RemoteAddress {ipv6_non_loopback} -ErrorAction SilentlyContinue | Out-Null",
        f"New-NetFirewallRule -Name '{pfx}DoT-UDP853-v6' -DisplayName '{pfx}DoT-UDP853-v6' -Direction Outbound -Action Block -Protocol UDP -RemotePort 853 -RemoteAddress {ipv6_non_loopback} -ErrorAction SilentlyContinue | Out-Null",
    ]
    if block_doh:
        # Chặn Outbound TCP & UDP 443 (chống HTTP/2 & HTTP/3 QUIC DoH) tới public DoH resolvers IPv4/IPv6
        lines.extend(
            [
                f"New-NetFirewallRule -Name '{pfx}DoH-TCP443-v4' -DisplayName '{pfx}DoH-TCP443-v4' -Direction Outbound -Action Block -Protocol TCP -RemotePort 443 -RemoteAddress {doh_v4} -ErrorAction SilentlyContinue | Out-Null",
                f"New-NetFirewallRule -Name '{pfx}DoH-UDP443-v4' -DisplayName '{pfx}DoH-UDP443-v4' -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 -RemoteAddress {doh_v4} -ErrorAction SilentlyContinue | Out-Null",
                f"New-NetFirewallRule -Name '{pfx}DoH-TCP443-v6' -DisplayName '{pfx}DoH-TCP443-v6' -Direction Outbound -Action Block -Protocol TCP -RemotePort 443 -RemoteAddress {doh_v6} -ErrorAction SilentlyContinue | Out-Null",
                f"New-NetFirewallRule -Name '{pfx}DoH-UDP443-v6' -DisplayName '{pfx}DoH-UDP443-v6' -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 -RemoteAddress {doh_v6} -ErrorAction SilentlyContinue | Out-Null",
            ]
        )
    return "; ".join(lines)


def _apply_dns_firewall_guards(*, block_doh: bool = True, service_mode: bool = False) -> bool:
    """Áp dụng các luật tường lửa OGK-DNS-Guard-* chống vượt rào DNS/DoT/DoH (M3)."""
    if sys.platform != "win32":
        return False
    try:
        ps_cmd = build_dns_firewall_ps_script(
            program_path=sys.executable,
            block_doh=block_doh,
            service_mode=service_mode,
        )
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            timeout=15,
            check=False,
        )
        return res.returncode == 0
    except Exception:
        return False


def _cleanup_stale_firewall_rules() -> None:
    """Gỡ toàn bộ luật tường lửa OGK-DNS-Guard-* theo tiền tố để khôi phục sạch kết nối mạng."""
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-Command", build_dns_firewall_cleanup_ps_script()],
            capture_output=True,
            timeout=20,
            check=False,
        )
    except Exception:
        pass
    for suffix in ("UDP-53", "TCP-53", "UDP6-53", "TCP6-53", "TCP-853", "UDP-853"):
        try:
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={DNS_FIREWALL_RULE_PREFIX}{suffix}"],
                capture_output=True,
                timeout=3,
                check=False,
            )
        except Exception:
            pass


def _verify_local_dns_works(port: int = 53) -> bool:
    """Kiểm tra 127.0.0.1:53 thật sự phân giải được tên miền giáo dục/NT6 trước khi đổi DNS Windows."""
    import socket
    from dnslib import DNSRecord

    for probe in ("olm.vn", "wikipedia.org", "chinhphu.vn"):
        try:
            q = DNSRecord.question(probe, "A").pack()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2.5)
                s.sendto(q, ("127.0.0.1", port))
                data, _ = s.recvfrom(4096)
            rep = DNSRecord.parse(data)
            if rep.header.rcode == 0 and len(rep.rr) > 0:
                return True
        except Exception:
            continue
    return False


_BROWSER_DOH_KEYS = (
    (r"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode", "off"),
    (r"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode", "off"),
    (r"SOFTWARE\Policies\BraveSoftware\Brave", "DnsOverHttpsMode", "off"),
    (r"SOFTWARE\Policies\CocCoc\Browser", "DnsOverHttpsMode", "off"),
    (r"SOFTWARE\Policies\Vivaldi", "DnsOverHttpsMode", "off"),
    (r"SOFTWARE\Policies\Opera Software\Opera Stable", "DnsOverHttpsMode", "off"),
)


def _apply_browser_doh_off() -> None:
    """Tắt DoH trên Chrome/Edge/Cốc Cốc/Brave/Firefox để trình duyệt không đi vòng qua DNS Proxy 127.0.0.1."""
    if sys.platform != "win32":
        return
    try:
        import winreg

        for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            for path, name, value in _BROWSER_DOH_KEYS:
                try:
                    with winreg.CreateKeyEx(
                        hive, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
                    ) as k:
                        winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)
                except OSError:
                    pass
            # Firefox Enterprise Policy tắt DNS-over-HTTPS
            try:
                with winreg.CreateKeyEx(
                    hive,
                    r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",
                    0,
                    winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY,
                ) as fk:
                    winreg.SetValueEx(fk, "Enabled", 0, winreg.REG_DWORD, 0)
                    winreg.SetValueEx(fk, "Locked", 0, winreg.REG_DWORD, 1)
            except OSError:
                pass
    except OSError:
        pass


def _remove_browser_doh_off() -> None:
    if sys.platform != "win32":
        return
    try:
        import winreg

        for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            for path, name, _ in _BROWSER_DOH_KEYS:
                try:
                    with winreg.OpenKey(
                        hive, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
                    ) as k:
                        winreg.DeleteValue(k, name)
                except OSError:
                    pass
            try:
                with winreg.OpenKey(
                    hive,
                    r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",
                    0,
                    winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY,
                ) as fk:
                    for val_name in ("Enabled", "Locked"):
                        try:
                            winreg.DeleteValue(fk, val_name)
                        except OSError:
                            pass
            except OSError:
                pass
    except OSError:
        pass


def build_set_local_dns_ps_script() -> str:
    """Tạo lệnh PowerShell trỏ cả DNS IPv4 (127.0.0.1) & IPv6 (::1) về LocalDNSProxy."""
    return (
        'Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.InterfaceAlias -notlike "Loopback*" } | '
        'ForEach-Object { '
        'Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses @("127.0.0.1") -ErrorAction SilentlyContinue; '
        'Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses @("::1") -ErrorAction SilentlyContinue '
        '}; ipconfig /flushdns | Out-Null'
    )


def build_restore_dns_ps_script() -> str:
    """Tạo lệnh PowerShell khôi phục cả DNS IPv4 & IPv6 về tự động (DHCP/Router)."""
    return (
        'Get-NetAdapter | Where-Object { $_.InterfaceAlias -notlike "Loopback*" } | '
        'ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue }; '
        'ipconfig /flushdns | Out-Null'
    )


def _set_local_dns_127() -> bool:
    """Trỏ cả DNS IPv4 (127.0.0.1) & IPv6 (::1) của card mạng đang hoạt động về LocalDNSProxy và xóa DNS cache."""
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", build_set_local_dns_ps_script()],
            capture_output=True,
            timeout=8,
            check=False,
        )
        return res.returncode == 0
    except Exception:
        return False


def _stop_ogk_windows_service() -> None:
    """Dừng Windows Service `OGKAgentService` an toàn sau khi đã xác thực Phụ huynh."""
    if sys.platform != "win32":
        return
    try:
        subprocess.run(
            ["sc.exe", "stop", "OGKAgentService"],
            capture_output=True,
            timeout=8,
            check=False,
        )
    except Exception:
        pass


def is_windows_admin() -> bool:
    """Kiểm tra tiến trình hiện tại có đang chạy quyền Administrator (UAC) hay không."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _stop_other_ogk_processes() -> int:
    """Dừng các tiến trình `agent.launcher` / `agent.tray` khác đang chạy sau khi Phụ huynh xác thực hợp pháp."""
    stopped = 0
    try:
        import psutil

        my_pid = os.getpid()
        for proc in psutil.process_iter(["pid", "cmdline"]):
            try:
                pid = int(proc.info.get("pid") or 0)
                if pid <= 0 or pid == my_pid:
                    continue
                cmdline = " ".join(proc.info.get("cmdline") or []).lower()
                if "pytest" in cmdline:
                    continue
                if "agent.launcher" in cmdline or "agent.tray" in cmdline or "tray_app.py" in cmdline:
                    proc.terminate()
                    stopped += 1
            except Exception:
                continue
    except Exception:
        pass
    return stopped


def perform_full_network_recovery(*, stop_other_processes: bool = False) -> dict[str, bool]:
    """Khôi phục sạch toàn bộ cấu hình mạng & dịch vụ sau khi xác thực Phụ huynh (CẤM 2 / F4)."""
    if stop_other_processes:
        _stop_other_ogk_processes()
    _stop_ogk_windows_service()
    _cleanup_stale_firewall_rules()
    _restore_dns_safe()
    _remove_browser_doh_off()
    return {
        "firewall_cleaned": True,
        "dns_restored": True,
        "browser_doh_cleared": True,
        "service_stopped": True,
    }


def verify_and_run_gated_uninstall(
    sync_client: AgentSyncClient,
    *,
    parent_password: str = "",
    totp_code: str = "",
    allow_admin_uac_fallback: bool = False,
    for_time: int | None = None,
    is_admin_fn: Any = None,
    recovery_fn: Any = None,
) -> dict[str, Any]:
    """Cổng xác thực gỡ cài đặt / khôi phục mạng hợp pháp (CẤM 2 & F4):
    1. Ưu tiên xác thực trực tuyến bằng mật khẩu Phụ huynh (`POST /api/v1/devices/{id}/uninstall-verify`,
       ghi `device_uninstall_verified` vào `audit_logs`).
    2. Fallback ngoại tuyến bằng mã TOTP 6 số RFC 6238 lưu DPAPI khi máy chủ không kết nối được.
    3. Lab safety hatch: chỉ chấp nhận quyền Admin UAC khi có cờ tường minh `--allow-admin-uac-fallback`
       và thiết bị chưa ghép đôi hoặc máy chủ ngoại tuyến.
    """
    check_admin = is_admin_fn or is_windows_admin
    run_recovery = recovery_fn or perform_full_network_recovery

    if sync_client.is_enrolled:
        res = sync_client.verify_uninstall_with_fallback(
            parent_password=parent_password,
            totp_code=totp_code,
            for_time=for_time,
        )
        if res.get("authorized"):
            rec = run_recovery()
            return {"authorized": True, "recovered": True, "method": res.get("method", "online_password"), **rec}
        if allow_admin_uac_fallback and res.get("offline") and bool(check_admin()):
            rec = run_recovery()
            return {"authorized": True, "recovered": True, "method": "admin_uac_lab_fallback", **rec}
        return {
            "authorized": False,
            "recovered": False,
            "detail": str(res.get("detail") or "Xác thực phụ huynh thất bại."),
        }

    # Thiết bị chưa ghép đôi: chỉ cho khôi phục mạng nếu có xác thực Admin UAC hợp lệ
    if allow_admin_uac_fallback and bool(check_admin()):
        rec = run_recovery()
        return {"authorized": True, "recovered": True, "method": "admin_uac_unenrolled", **rec}

    return {
        "authorized": False,
        "recovered": False,
        "detail": "Thiết bị chưa ghép đôi hoặc chưa xác thực quyền quản trị để khôi phục mạng.",
    }


def _restore_dns_safe() -> None:
    """Khôi phục cả DNS IPv4 & IPv6 về tự động (DHCP/Router) và xóa DNS cache để mạng luôn hoạt động bình thường."""
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-Command", build_restore_dns_ps_script()],
            capture_output=True,
            timeout=20,
            check=False,
        )
    except Exception:
        pass


class OGKChildLauncherApp:
    """Giao diện trực quan trên máy con: ghép đôi 8 ký tự, theo dõi trạng thái & ngưng khẩn cấp."""

    def __init__(self, *, enable_dns: bool = False) -> None:
        self.enable_dns = enable_dns
        self._dns_active = False
        self.cache = LocalCacheDB(db_path=CACHE_PATH)
        self.enforcer = OGKAgentEnforcer(
            cache=self.cache,
            lock_workstation_fn=self._on_enforcer_lock_changed,
            on_unlock_fn=self._on_enforcer_lock_changed,
        )
        # Thực thi đầy đủ cả khóa thủ công (LOCK_NOW), hết hạn mức ngày & khung lịch tuần 7×48 bằng Fullscreen Lock Overlay
        self.enforcer.auto_os_lock_on_schedule = True
        default_url, default_pin = _load_default_config()
        self.sync_client = AgentSyncClient(
            enforcer=self.enforcer,
            server_url=default_url,
            pinned_cert_sha256=default_pin or None,
        )
        self._running = False
        self._stop_event = threading.Event()
        self._tray_app: OGKTrayApp | None = None

        self.root = tk.Tk()
        self.root.title("OGK — Người bạn đồng hành trên máy của Con")
        self.root.configure(bg=BG_CANVAS)
        self.root.geometry("500x555")
        self.root.resizable(False, False)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close_window)
        modals.register_main_root(self.root)

        self._lock_overlay = FullscreenLockOverlay(
            self.root,
            on_request_extra_time=lambda mins, note: self.sync_client.submit_child_request(
                {"request_type": "extra_time", "requested_minutes": mins, "child_note": note}
            ),
            on_verify_parent_password=lambda pwd: self.sync_client.verify_uninstall(pwd),
            on_parent_unlocked=self.enforcer.unlock_local,
        )

        self.container = tk.Frame(self.root, bg=BG_CANVAS)
        self.container.pack(fill="both", expand=True, padx=18, pady=18)

        if self.sync_client.load_saved_credentials():
            self._start_agent_runtime()
            self._render_running_screen()
            self._sync_lock_overlay()
        else:
            self._render_enroll_screen()

    def _clear_container(self) -> None:
        for w in self.container.winfo_children():
            w.destroy()

    # ------------------------------------------------------------------
    # Màn hình 1: Nhập mã ghép đôi 8 ký tự
    # ------------------------------------------------------------------

    def _render_enroll_screen(self) -> None:
        self._clear_container()
        card = tk.Frame(self.container, bg=BG_CARD, padx=22, pady=20, highlightbackground="#E2E8F0", highlightthickness=1)
        card.pack(fill="both", expand=True)

        tk.Label(
            card,
            text="Kết nối máy của Con với OGK",
            font=("Segoe UI", 16, "bold"),
            fg=BRAND_PRIMARY,
            bg=BG_CARD,
        ).pack(anchor="w")
        tk.Label(
            card,
            text="Nhập địa chỉ máy Phụ huynh và mã ghép đôi 8 ký tự để bắt đầu đồng hành.",
            font=("Segoe UI", 10),
            fg=TEXT_MUTED,
            bg=BG_CARD,
            wraplength=420,
            justify="left",
        ).pack(anchor="w", pady=(4, 16))

        tk.Label(card, text="Địa chỉ máy chủ Phụ huynh (LAN):", font=("Segoe UI", 10, "bold"), fg=TEXT_MAIN, bg=BG_CARD).pack(anchor="w")
        url_entry = tk.Entry(card, font=("Segoe UI", 11))
        url_entry.insert(0, self.sync_client.server_url)
        url_entry.pack(fill="x", pady=(4, 12))

        tk.Label(card, text="Mã ghép đôi 8 ký tự (lấy từ Dashboard Phụ huynh):", font=("Segoe UI", 10, "bold"), fg=TEXT_MAIN, bg=BG_CARD).pack(anchor="w")
        code_entry = tk.Entry(card, font=("Consolas", 18, "bold"), justify="center")
        code_entry.pack(fill="x", pady=(4, 12))

        tk.Label(card, text="Tên thiết bị này:", font=("Segoe UI", 10, "bold"), fg=TEXT_MAIN, bg=BG_CARD).pack(anchor="w")
        name_entry = tk.Entry(card, font=("Segoe UI", 11))
        name_entry.insert(0, platform.node() or "May-Cua-Con")
        name_entry.pack(fill="x", pady=(4, 14))

        err_label = tk.Label(card, text="", font=("Segoe UI", 10), fg=ALERT_CORAL, bg=BG_CARD, wraplength=420, justify="left")
        err_label.pack(anchor="w", pady=(0, 8))

        def _do_connect(_event: Any = None) -> None:
            server_url = url_entry.get().strip().rstrip("/")
            code = code_entry.get().strip().upper()
            dev_name = name_entry.get().strip() or "May-Cua-Con"
            if len(code) < 8:
                err_label.config(text="Vui lòng nhập đủ 8 ký tự của mã ghép đôi.")
                return
            self.sync_client.server_url = server_url
            try:
                self.sync_client.enroll(code, device_name=dev_name)
                self._start_agent_runtime()
                self._render_running_screen()
            except Exception as exc:
                err_label.config(text=f"Không kết nối được: {exc}")

        for entry_widget in (url_entry, code_entry, name_entry):
            entry_widget.bind("<Return>", _do_connect)
            entry_widget.bind("<KP_Enter>", _do_connect)
        code_entry.focus_set()

        tk.Button(
            card,
            text="Kết nối & Bắt đầu đồng hành",
            bg=BRAND_PRIMARY,
            fg="#FFFFFF",
            font=("Segoe UI", 11, "bold"),
            pady=10,
            relief="flat",
            command=_do_connect,
        ).pack(fill="x", pady=(4, 8))

        tk.Button(
            card,
            text="Hủy & Thoát",
            bg="#E2E8F0",
            fg=TEXT_MAIN,
            font=("Segoe UI", 10),
            pady=8,
            relief="flat",
            command=self._emergency_stop_and_exit,
        ).pack(fill="x")

    # ------------------------------------------------------------------
    # Màn hình 2: Đang hoạt động + Các nút Ngưng / Ngắt khẩn cấp
    # ------------------------------------------------------------------

    def _start_agent_runtime(self) -> None:
        if self._running:
            return
        self._running = True
        self._stop_event.clear()

        dns_started = False
        if self.enable_dns:
            try:
                _cleanup_stale_firewall_rules()
                detected_upstreams = _detect_network_dns_upstreams()
                token = self.enforcer.start_background_servers(
                    ipc_port=0,
                    enable_dns_proxy=True,
                    dns_port=53,
                    dns_upstreams=detected_upstreams,
                    on_child_request=self.sync_client.submit_child_request,
                    on_uninstall_verify=lambda d: self.sync_client.verify_uninstall(
                        str(d.get("parent_password", ""))
                    ),
                )
                if _verify_local_dns_works(53):
                    dns_started = _set_local_dns_127()
                    if dns_started:
                        _apply_browser_doh_off()
                        _apply_dns_firewall_guards(
                            block_doh=bool(self.enforcer.policy.get("block_doh", True)),
                            service_mode=False,
                        )
                else:
                    # Không đổi DNS Windows nếu proxy chưa phân giải được upstream (tránh ngắt mạng!)
                    if self.enforcer._dns_proxy is not None:
                        self.enforcer._dns_proxy.stop()
                        self.enforcer._dns_proxy = None
                self._dns_active = dns_started
            except OSError:
                # Nếu không có quyền Admin hoặc port 53 bận -> fallback an toàn không làm mất mạng
                token = self.enforcer.start_background_servers(
                    ipc_port=0,
                    enable_dns_proxy=False,
                    on_child_request=self.sync_client.submit_child_request,
                    on_uninstall_verify=lambda d: self.sync_client.verify_uninstall(
                        str(d.get("parent_password", ""))
                    ),
                )
        else:
            token = self.enforcer.start_background_servers(
                ipc_port=0,
                enable_dns_proxy=False,
                on_child_request=self.sync_client.submit_child_request,
                on_uninstall_verify=lambda d: self.sync_client.verify_uninstall(
                    str(d.get("parent_password", ""))
                ),
            )
        assert self.enforcer._ipc is not None
        ipc_port = self.enforcer._ipc.port

        # Khởi tạo ActivityObserver trước khi start SyncClient để nhịp tim đầu tiên mang theo App Inventory (NT2)
        observer = ActivityObserver(
            domain_cooldown_sec=90.0,
            dns_proxy=self.enforcer._dns_proxy if self._dns_active else None,
        )
        self.sync_client._activity_observer = observer
        self.sync_client.start()

        def _enforcer_loop() -> None:
            ticks = 0
            while not self._stop_event.is_set():
                idle_sec = get_windows_idle_seconds()
                self.enforcer.record_tray_heartbeat(
                    idle_seconds=idle_sec,
                    tray_visible=True,
                )
                self.enforcer.step_once(scan_apps=(ticks % 2 == 0))

                # Mỗi 5 giây: ghi nhận tên ứng dụng đang dùng (NT2 — không đọc tiêu đề cửa sổ)
                if ticks % 5 == 0 and idle_sec < 300:
                    fg_app = get_foreground_app_name()
                    if fg_app:
                        self.enforcer.record_foreground_app_activity(fg_app, 5.0)
                        self.enforcer.cache.enqueue_event(
                            device_id=self.enforcer.device_id,
                            child_id=self.enforcer.child_id,
                            event_type="app_stop",
                            subject=fg_app,
                            duration_sec=5,
                            policy_id=self.enforcer.policy.get("policy_id"),
                        )

                # Chỉ quét DNS cache Windows khi chạy chế độ không bật LocalDNSProxy (tránh trùng lặp với DNS Proxy thật)
                if not self._dns_active and ticks % 10 == 0:
                    for dom in observer.poll_new_domains():
                        decision = self.enforcer.dns_engine.evaluate(dom, self.enforcer.policy)
                        self.enforcer.on_dns_decision(decision)

                ticks += 1
                self._stop_event.wait(1.0)

        threading.Thread(target=_enforcer_loop, daemon=True).start()

        # Chạy Tray UI (NT1: biểu tượng luôn hiển thị ở khay hệ thống)
        self._tray_app = OGKTrayApp(
            ipc_token=token,
            server_dashboard_url=f"{self.sync_client.server_url}/dashboard/child",
            ipc_port=ipc_port,
            on_emergency_stop=lambda: self.root.after(0, self._emergency_stop_and_exit),
            suppress_lock_toast=True,
        )
        threading.Thread(target=self._tray_app.run, daemon=True).start()

    def _render_running_screen(self) -> None:
        self._clear_container()
        card = tk.Frame(self.container, bg=BG_CARD, padx=20, pady=18, highlightbackground="#E2E8F0", highlightthickness=1)
        card.pack(fill="both", expand=True)

        tk.Label(
            card,
            text="OGK đang đồng hành cùng Em!",
            font=("Segoe UI", 16, "bold"),
            fg=BRAND_PRIMARY,
            bg=BG_CARD,
        ).pack(anchor="w")

        self.status_lbl = tk.Label(
            card,
            text="Đang kết nối máy Phụ huynh...",
            font=("Segoe UI", 10, "bold"),
            fg=KID_SKY,
            bg=BG_CARD,
            wraplength=420,
            justify="left",
        )
        self.status_lbl.pack(anchor="w", pady=(6, 2))

        dns_text = (
            "Lọc Web DNS: ĐANG BẬT (127.0.0.1 / ::1)"
            if self._dns_active
            else "Lọc Web DNS: TẮT (mở CHAY_OGK_CO_LOC_WEB_ADMIN.bat để chặn web thật)"
        )
        dns_color = BRAND_PRIMARY if self._dns_active else "#B45309"
        tk.Label(
            card,
            text=dns_text,
            font=("Segoe UI", 9, "bold"),
            fg=dns_color,
            bg=BG_CARD,
            wraplength=420,
            justify="left",
        ).pack(anchor="w", pady=(0, 4))

        self.time_lbl = tk.Label(
            card,
            text="Thời gian còn lại hôm nay: -- phút",
            font=("Segoe UI", 13, "bold"),
            fg=TEXT_MAIN,
            bg="#F0FDFA",
            padx=12,
            pady=10,
        )
        self.time_lbl.pack(fill="x", pady=(8, 12))

        tk.Button(
            card,
            text="Mở Sổ tay OGK của Em (Hôm nay em đã dùng gì?)",
            bg=KID_SKY,
            fg="#FFFFFF",
            font=("Segoe UI", 10, "bold"),
            pady=9,
            relief="flat",
            command=lambda: webbrowser.open(f"{self.sync_client.server_url}/dashboard/child"),
        ).pack(fill="x", pady=4)

        tk.Button(
            card,
            text="Xin Bố/Mẹ thêm giờ (+15 / +30 phút)",
            bg=BRAND_PRIMARY,
            fg="#FFFFFF",
            font=("Segoe UI", 10, "bold"),
            pady=9,
            relief="flat",
                command=lambda: modals.show_request_extra_time_dialog(
                    on_submit=lambda mins, note: self.sync_client.submit_child_request(
                        {"request_type": "extra_time", "requested_minutes": mins, "child_note": note}
                    )
                ),
        ).pack(fill="x", pady=4)

        tk.Button(
            card,
            text="Ứng dụng này ghi nhận gì về em? (NT1)",
            bg="#CCFBF1",
            fg=BRAND_PRIMARY,
            font=("Segoe UI", 10, "bold"),
            pady=8,
            relief="flat",
            command=modals.show_what_ogk_records_dialog,
        ).pack(fill="x", pady=4)

        # Khu vực Tạm dừng / Gỡ cài đặt hợp pháp (CẤM 2 & F4: bắt buộc xác thực Phụ huynh / TOTP ngoại tuyến)
        tk.Label(
            card,
            text="Tạm dừng hoặc gỡ cài đặt (Dành cho Phụ huynh):",
            font=("Segoe UI", 10, "bold"),
            fg=ALERT_CORAL,
            bg=BG_CARD,
        ).pack(anchor="w", pady=(14, 4))

        tk.Button(
            card,
            text="Tạm dừng / Gỡ cài đặt (Cần mật khẩu Phụ huynh)",
            bg=ALERT_CORAL,
            fg="#FFFFFF",
            font=("Segoe UI", 10, "bold"),
            pady=9,
            relief="flat",
            command=self._request_gated_stop,
        ).pack(fill="x", pady=3)

        tk.Button(
            card,
            text="Hủy ghép đôi để nhập mã mới (Cần mật khẩu Phụ huynh)",
            bg="#FEF3C7",
            fg="#92400E",
            font=("Segoe UI", 10, "bold"),
            pady=7,
            relief="flat",
            command=self._reset_pairing,
        ).pack(fill="x", pady=3)

        self._schedule_ui_refresh()

    def _on_enforcer_lock_changed(self) -> None:
        """Nhận tín hiệu khóa/mở khóa từ luồng WebSocket/Heartbeat và đồng bộ sang luồng chính Tk."""
        try:
            self.root.after(0, self._sync_lock_overlay)
        except Exception:
            pass

    def _sync_lock_overlay(self) -> None:
        if self.enforcer.is_locked:
            self._lock_overlay.show(self.enforcer.lock_reason)
        else:
            self._lock_overlay.hide()

    def _schedule_ui_refresh(self) -> None:
        if not self._running:
            return
        self._sync_lock_overlay()
        st = self.enforcer.get_ipc_status()
        rem_min = max(0, int(st.get("remaining_seconds", 0)) // 60)
        ver = st.get("policy_version", 1)
        ws_state = "Đã kết nối trực tiếp (WebSocket)" if self.sync_client.connected_ws else "Đang đồng bộ / ngoại tuyến"
        if self.sync_client.last_error:
            ws_state = f"Cảnh báo: {self.sync_client.last_error}"

        try:
            self.status_lbl.config(text=f"Máy chủ: {self.sync_client.server_url} | {ws_state}")
            self.time_lbl.config(text=f"Còn lại hôm nay: {rem_min} phút  ·  Luật v{ver}")
            self.root.after(500, self._schedule_ui_refresh)
        except tk.TclError:
            pass

    def _stop_runtime(self) -> None:
        self._running = False
        self._stop_event.set()
        self._lock_overlay.hide()
        self.sync_client.stop()
        self.enforcer.emergency_stop()
        if self._tray_app is not None:
            self._tray_app.stop()
            self._tray_app = None

    def _request_gated_stop(self) -> None:
        """Yêu cầu xác thực mật khẩu Phụ huynh (online) hoặc TOTP 6 số ngoại tuyến trước khi dừng & khôi phục mạng."""
        if not self.sync_client.is_enrolled:
            self._emergency_stop_and_exit()
            return
        modals.show_parent_uninstall_dialog(
            on_verify=self.sync_client.verify_uninstall,
            on_verify_totp=self.sync_client.verify_offline_recovery_totp,
            on_authorized=self._emergency_stop_and_exit,
        )

    def _reset_pairing(self) -> None:
        def _do_reset() -> None:
            self._stop_runtime()
            perform_full_network_recovery()
            for key in (
                "device_id",
                "child_id",
                "access_token",
                "refresh_token",
                "policy_hmac_key",
                "recovery_totp_secret",
            ):
                self.cache.set_state(key, "")
            self._render_enroll_screen()

        if not self.sync_client.is_enrolled:
            _do_reset()
            return
        modals.show_parent_uninstall_dialog(
            on_verify=self.sync_client.verify_uninstall,
            on_verify_totp=self.sync_client.verify_offline_recovery_totp,
            on_authorized=_do_reset,
            title="OGK — Xác thực Phụ huynh để hủy ghép đôi",
        )

    def _emergency_stop_and_exit(self) -> None:
        self._stop_runtime()
        perform_full_network_recovery()
        modals.register_main_root(None)
        self.cache.close()
        try:
            self.root.quit()
            self.root.destroy()
        except Exception:
            pass

    def _on_close_window(self) -> None:
        if self.enforcer.is_locked:
            self._sync_lock_overlay()
            return
        if self._running and self.sync_client.is_enrolled:
            self._request_gated_stop()
        else:
            self._emergency_stop_and_exit()

    def run(self) -> None:
        self.root.mainloop()


def _run_cli_verify_uninstall(*, allow_admin_uac_fallback: bool = False) -> int:
    """Chế độ `python -m agent.launcher --verify-uninstall` (gọi từ NGAT_VA_KHOI_PHUC_OGK.bat)."""
    cache = LocalCacheDB(db_path=CACHE_PATH)
    try:
        enforcer = OGKAgentEnforcer(cache=cache, lock_workstation_fn=lambda: None)
        default_url, default_pin = _load_default_config()
        sync_client = AgentSyncClient(
            enforcer=enforcer,
            server_url=default_url,
            pinned_cert_sha256=default_pin or None,
        )
        sync_client.load_saved_credentials()

        result_holder: dict[str, Any] = {"authorized": False}

        root = tk.Tk()
        root.withdraw()
        modals.register_main_root(root)

        def _on_ok() -> None:
            result_holder["authorized"] = True
            perform_full_network_recovery(stop_other_processes=True)
            try:
                root.quit()
            except Exception:
                pass

        def _on_cancel() -> None:
            try:
                root.quit()
            except Exception:
                pass

        if not sync_client.is_enrolled and allow_admin_uac_fallback and is_windows_admin():
            perform_full_network_recovery()
            print("[OGK] Thiết bị chưa ghép đôi — đã khôi phục mạng bằng quyền quản trị UAC.")
            return 0

        modals.show_parent_uninstall_dialog(
            on_verify=sync_client.verify_uninstall,
            on_verify_totp=sync_client.verify_offline_recovery_totp,
            on_authorized=_on_ok,
            on_cancel=_on_cancel,
            title="OGK — Xác thực Phụ huynh để Ngắt & Khôi phục mạng",
        )
        root.mainloop()
        try:
            root.destroy()
        except Exception:
            pass
        return 0 if result_holder["authorized"] else 1
    finally:
        modals.register_main_root(None)
        cache.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="OGK Child Launcher")
    parser.add_argument(
        "--enable-dns",
        action="store_true",
        help="Bật Local DNS Proxy 127.0.0.1:53 để chặn web thật trong trình duyệt (cần quyền Administrator)",
    )
    parser.add_argument(
        "--verify-uninstall",
        action="store_true",
        help="Mở cổng xác thực mật khẩu Phụ huynh / TOTP ngoại tuyến để dừng OGK và khôi phục mạng hợp pháp",
    )
    parser.add_argument(
        "--allow-admin-uac-fallback",
        action="store_true",
        help="Cho phép khôi phục mạng bằng quyền Admin UAC trong phòng lab khi thiết bị chưa ghép đôi/offline",
    )
    args = parser.parse_args()
    if args.verify_uninstall:
        sys.exit(_run_cli_verify_uninstall(allow_admin_uac_fallback=args.allow_admin_uac_fallback))
    app = OGKChildLauncherApp(enable_dns=args.enable_dns)
    app.run()


if __name__ == "__main__":
    main()
