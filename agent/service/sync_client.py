"""Client đồng bộ mạng thực tế cho OGK-Agent: Enroll, Heartbeat 60s, WebSocket lệnh khẩn (<5s), Batch Events & NT3."""

from __future__ import annotations

import asyncio
import hashlib
import json
import platform
import random
import ssl
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
import websockets

from agent.service.activity_observer import (
    ActivityObserver,
    get_running_user_app_hashes,
    get_running_user_apps,
)
from agent.service.enforcer import OGKAgentEnforcer
from agent.shared.constants import HEARTBEAT_INTERVAL_SEC
from agent.shared.crypto import verify_server_url_pin, verify_totp_code


def build_device_fingerprint() -> str:
    """Sinh dấu vân tay ổn định SHA-256 cho máy Windows (MachineGuid/node + tên máy)."""
    raw = f"{platform.node()}-{uuid.getnode()}-{platform.system()}-{platform.machine()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:48]


class AgentSyncClient:
    """Quản lý kết nối thật giữa OGK-Agent (máy con) và OGK-Server (máy phụ huynh)."""

    def __init__(
        self,
        *,
        enforcer: OGKAgentEnforcer,
        server_url: str,
        verify_ssl: bool | str = False,
        pinned_cert_sha256: str | None = None,
        activity_observer: ActivityObserver | None = None,
    ) -> None:
        self.enforcer = enforcer
        self.server_url = server_url.rstrip("/")
        self.verify_ssl = verify_ssl
        saved_pin = enforcer.cache.get_state("pinned_cert_sha256") or ""
        self.pinned_cert_sha256: str = (pinned_cert_sha256 or saved_pin).replace(":", "").strip().lower()

        self.access_token: str = enforcer.cache.get_state("access_token", unprotect_dpapi=True) or ""
        self.refresh_token: str = enforcer.cache.get_state("refresh_token", unprotect_dpapi=True) or ""
        self.connected_ws: bool = False
        self.last_error: str | None = None

        self._stop_event = threading.Event()
        self._hb_thread: threading.Thread | None = None
        self._ws_thread: threading.Thread | None = None
        self._started_mono = time.monotonic()
        self._activity_observer = activity_observer
        self._last_sent_inventory_digest: str = ""

    @property
    def is_enrolled(self) -> bool:
        return bool(self.refresh_token and self.enforcer.cache.get_state("device_id"))

    def load_saved_credentials(self) -> bool:
        dev_id = self.enforcer.cache.get_state("device_id")
        child_id = self.enforcer.cache.get_state("child_id")
        hmac_key = self.enforcer.cache.get_state("policy_hmac_key", unprotect_dpapi=True)
        refresh = self.enforcer.cache.get_state("refresh_token", unprotect_dpapi=True)
        if not (dev_id and child_id and hmac_key and refresh):
            return False
        self.enforcer.device_id = int(dev_id)
        self.enforcer.child_id = int(child_id)
        self.enforcer.policy_hmac_key = hmac_key
        self.refresh_token = refresh
        self.access_token = self.enforcer.cache.get_state("access_token", unprotect_dpapi=True) or ""
        saved_url = self.enforcer.cache.get_state("server_url")
        if saved_url:
            self.server_url = saved_url.rstrip("/")
        saved_pin = self.enforcer.cache.get_state("pinned_cert_sha256")
        if saved_pin and not self.pinned_cert_sha256:
            self.pinned_cert_sha256 = saved_pin.replace(":", "").strip().lower()
        return True

    def _build_httpx_verify(self) -> ssl.SSLContext | bool:
        """Tạo SSLContext ép TLS 1.2+ cho HTTPS và kiểm tra Certificate Pinning SHA-256 (F5)."""
        if not self.server_url.startswith("https://"):
            return self.verify_ssl if isinstance(self.verify_ssl, bool) else True
        if self.pinned_cert_sha256:
            verify_server_url_pin(self.server_url, self.pinned_cert_sha256, timeout=6.0)
        if isinstance(self.verify_ssl, str):
            ctx = ssl.create_default_context(cafile=self.verify_ssl)
        elif self.verify_ssl is True:
            ctx = ssl.create_default_context()
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def enroll(self, pairing_code: str, device_name: str | None = None) -> dict[str, Any]:
        """Ghép đôi máy con bằng mã 8 ký tự lấy từ Dashboard Phụ huynh."""
        payload = {
            "pairing_code": pairing_code.strip().upper(),
            "device_name": device_name or platform.node() or "May-Tinh-Cua-Con",
            "os_version": f"{platform.system()} {platform.release()}",
            "device_fingerprint": build_device_fingerprint(),
        }
        with httpx.Client(verify=self._build_httpx_verify(), timeout=10.0) as client:
            resp = client.post(f"{self.server_url}/api/v1/enroll", json=payload)
            if resp.status_code >= 400:
                detail = resp.json().get("detail", resp.text) if resp.headers.get("content-type", "").startswith("application/json") else resp.text
                raise RuntimeError(str(detail))
            data = resp.json()

        self.enforcer.device_id = int(data["device_id"])
        self.enforcer.child_id = int(data["child_id"])
        self.enforcer.policy_hmac_key = str(data["policy_hmac_key"])
        self.access_token = str(data["access_token"])
        self.refresh_token = str(data["refresh_token"])

        cache = self.enforcer.cache
        cache.set_state("server_url", self.server_url)
        if self.pinned_cert_sha256:
            cache.set_state("pinned_cert_sha256", self.pinned_cert_sha256)
        cache.set_state("device_id", str(self.enforcer.device_id))
        cache.set_state("child_id", str(self.enforcer.child_id))
        cache.set_state("access_token", self.access_token, protect_dpapi=True)
        cache.set_state("refresh_token", self.refresh_token, protect_dpapi=True)
        cache.set_state("policy_hmac_key", self.enforcer.policy_hmac_key, protect_dpapi=True)
        if data.get("recovery_totp_secret"):
            cache.set_state("recovery_totp_secret", str(data["recovery_totp_secret"]), protect_dpapi=True)

        signed = data["signed_policy"]
        self.enforcer.apply_signed_policy(signed["policy"], signed["hmac_signature"])
        self.last_error = None
        return data

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.access_token}"}

    def refresh_access_token(self) -> bool:
        if not self.refresh_token:
            return False
        try:
            with httpx.Client(verify=self._build_httpx_verify(), timeout=8.0) as client:
                resp = client.post(
                    f"{self.server_url}/api/v1/auth/device/refresh",
                    json={
                        "device_id": self.enforcer.device_id,
                        "refresh_token": self.refresh_token,
                    },
                )
            if resp.status_code == 200:
                self.access_token = str(resp.json()["access_token"])
                self.enforcer.cache.set_state("access_token", self.access_token, protect_dpapi=True)
                return True
            if resp.status_code == 401:
                self.last_error = "Thiết bị đã bị phụ huynh ngắt kết nối / thu hồi."
                self.enforcer.tracker.set_manual_lock(False)
                self.stop()
        except Exception as exc:
            self.last_error = f"Không thể làm mới token: {exc}"
        return False

    def _request_with_retry(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        with httpx.Client(verify=self._build_httpx_verify(), timeout=10.0) as client:
            resp = client.request(method, f"{self.server_url}{path}", headers=self._auth_headers(), **kwargs)
            if resp.status_code == 401 and self.refresh_access_token():
                resp = client.request(method, f"{self.server_url}{path}", headers=self._auth_headers(), **kwargs)
            return resp

    def sync_once(self) -> dict[str, Any] | None:
        """Gửi 1 nhịp Heartbeat, đồng bộ sự kiện ngoại tuyến, kéo chính sách mới & xử lý lệnh chờ."""
        if not self.access_token and not self.refresh_access_token():
            return None
        try:
            recent_doms = (
                self.enforcer.get_recent_domains(limit=25)
                if hasattr(self.enforcer, "get_recent_domains")
                else sorted(
                    {
                        e["subject"]
                        for e in self.enforcer.cache.get_unsynced_events(limit=50)
                        if e.get("type") in ("domain_query", "blocked_domain")
                    }
                )[:25]
            )
            tray_tamper = bool(getattr(self.enforcer, "tray_tamper_detected", False))
            discovered_hashes = (
                self.enforcer.peek_discovered_app_hashes(limit=30)
                if hasattr(self.enforcer, "peek_discovered_app_hashes")
                else []
            )
            hb_payload: dict[str, Any] = {
                "policy_version": int(self.enforcer.policy.get("version", 1)),
                "active_seconds_today": int(self.enforcer.tracker.active_seconds_today),
                "monotonic_uptime_sec": round(time.monotonic() - self._started_mono, 2),
                "local_wall_utc": datetime.now(timezone.utc).isoformat(),
                "tray_ui_alive": bool(self.enforcer.tray_visible),
                "tray_tamper_detected": tray_tamper,
                "agent_status": "locked" if self.enforcer.is_locked else "online",
                "running_apps": get_running_user_apps(limit=25),
                "running_app_hashes": get_running_user_app_hashes(limit=25),
                "recent_domains": recent_doms,
                "group_active_seconds": {
                    k: int(v) for k, v in self.enforcer.tracker.group_active_seconds_today.items()
                },
            }
            if discovered_hashes:
                hb_payload["discovered_app_hashes"] = discovered_hashes

            sent_inventory_digest: str | None = None
            if self._activity_observer is not None:
                inv_apps, inv_digest = self._activity_observer.scan_installed_apps(force=False)
                if inv_digest and inv_digest != self._last_sent_inventory_digest:
                    hb_payload["installed_apps"] = inv_apps
                    hb_payload["installed_apps_digest"] = inv_digest
                    sent_inventory_digest = inv_digest

            resp = self._request_with_retry("POST", "/api/v1/heartbeat", json=hb_payload)
            if resp.status_code != 200:
                self.last_error = f"Heartbeat HTTP {resp.status_code}"
                return None

            if tray_tamper and hasattr(self.enforcer, "acknowledge_tray_tamper_reported"):
                self.enforcer.acknowledge_tray_tamper_reported()
            if discovered_hashes and hasattr(self.enforcer, "acknowledge_discovered_app_hashes"):
                self.enforcer.acknowledge_discovered_app_hashes(discovered_hashes)
            if sent_inventory_digest:
                self._last_sent_inventory_digest = sent_inventory_digest

            hb = resp.json()
            self.last_error = None
            if hb.get("server_utc"):
                self.enforcer.tracker.sync_server_clock(datetime.fromisoformat(hb["server_utc"]))

            # Kéo chính sách mới nếu server có phiên bản cao hơn
            if hb.get("policy_update_required"):
                self.pull_latest_policy()

            # Xử lý các lệnh chờ fallback & gửi ACK
            for cmd in hb.get("pending_commands", []):
                if cmd["command_type"] == "POLICY_UPDATED":
                    self.pull_latest_policy()
                else:
                    self.enforcer.handle_command(cmd["command_type"], cmd.get("payload") or {})
                self._request_with_retry(
                    "POST", f"/api/v1/devices/{self.enforcer.device_id}/commands/{cmd['id']}/ack"
                )

            # Đồng bộ lô sự kiện NT2 ngoại tuyến
            unsynced = self.enforcer.cache.get_unsynced_events(limit=100)
            if unsynced:
                b_resp = self._request_with_retry("POST", "/api/v1/events/batch", json={"events": unsynced})
                if b_resp.status_code == 200:
                    self.enforcer.cache.mark_events_synced([e["idempotency_key"] for e in unsynced])

            return hb
        except Exception as exc:
            self.last_error = f"Mất kết nối máy chủ: {exc}"
            return None

    def pull_latest_policy(self) -> bool:
        resp = self._request_with_retry("GET", f"/api/v1/policy/{self.enforcer.device_id}")
        if resp.status_code != 200:
            return False
        signed = resp.json()
        return self.enforcer.apply_signed_policy(signed["policy"], signed["hmac_signature"])

    def submit_child_request(self, data: dict[str, Any]) -> dict[str, Any]:
        """Gửi yêu cầu 'Xin thêm giờ' / 'Báo chặn nhầm' (NT3) trực tiếp lên Dashboard Phụ huynh."""
        try:
            resp = self._request_with_retry("POST", "/api/v1/requests", json=data)
            if resp.status_code in (200, 201):
                return {"sent": True, "request": resp.json()}
        except Exception:
            pass
        # Fallback lưu cục bộ nếu tạm mất mạng
        return self.enforcer._queue_child_request_local(data)

    def verify_uninstall(self, parent_password: str) -> dict[str, Any]:
        try:
            resp = self._request_with_retry(
                "POST",
                f"/api/v1/devices/{self.enforcer.device_id}/uninstall-verify",
                json={"parent_password": parent_password},
            )
            if resp.status_code == 200:
                data = resp.json()
                data.setdefault("method", "online_password")
                return data
            detail = "Mật khẩu phụ huynh không đúng."
            try:
                body = resp.json()
                if isinstance(body, dict) and body.get("detail"):
                    detail = str(body["detail"])
            except Exception:
                pass
            return {"authorized": False, "offline": False, "detail": detail}
        except Exception as exc:
            return {
                "authorized": False,
                "offline": True,
                "detail": f"Không kết nối được máy chủ Phụ huynh ({exc}). Có thể dùng mã TOTP 6 số ngoại tuyến.",
            }

    def verify_offline_recovery_totp(
        self,
        totp_code: str,
        *,
        for_time: int | None = None,
    ) -> dict[str, Any]:
        """Xác thực ngoại tuyến bằng mã TOTP 6 chữ số RFC 6238 lưu bảo vệ bằng Windows DPAPI."""
        secret = self.enforcer.cache.get_state("recovery_totp_secret", unprotect_dpapi=True)
        if not secret:
            return {
                "authorized": False,
                "detail": "Thiết bị chưa có khóa TOTP dự phòng (phụ huynh cần bật 2FA trước khi ghép đôi).",
            }
        if verify_totp_code(secret, totp_code, for_time=for_time):
            return {"authorized": True, "method": "offline_totp"}
        return {"authorized": False, "detail": "Mã TOTP 6 chữ số không đúng hoặc đã hết hạn."}

    def verify_uninstall_with_fallback(
        self,
        *,
        parent_password: str = "",
        totp_code: str = "",
        for_time: int | None = None,
    ) -> dict[str, Any]:
        """Xác thực gỡ cài đặt/khôi phục hợp pháp (CẤM 2): ưu tiên mật khẩu online, fallback TOTP 6 số khi offline."""
        pwd = (parent_password or "").strip()
        code = (totp_code or "").strip().replace(" ", "")

        if pwd:
            online_res = self.verify_uninstall(pwd)
            if online_res.get("authorized"):
                return online_res
            # Nếu server phản hồi online nhưng mật khẩu sai -> từ chối ngay trừ khi có thêm TOTP hợp lệ lúc offline
            if not online_res.get("offline"):
                return online_res
            if code:
                totp_res = self.verify_offline_recovery_totp(code, for_time=for_time)
                if totp_res.get("authorized"):
                    return totp_res
            return online_res

        if code:
            return self.verify_offline_recovery_totp(code, for_time=for_time)

        return {"authorized": False, "detail": "Vui lòng nhập mật khẩu Phụ huynh hoặc mã TOTP 6 số."}

    def _ws_url(self) -> str:
        ws_base = self.server_url.replace("https://", "wss://", 1).replace("http://", "ws://", 1)
        return f"{ws_base}/api/v1/ws/device/{self.enforcer.device_id}?token={self.access_token}"

    def _ws_ssl_context(self, ws_url: str) -> ssl.SSLContext | None:
        if not ws_url.startswith("wss://"):
            return None
        if isinstance(self.verify_ssl, str):
            ctx = ssl.create_default_context(cafile=self.verify_ssl)
        elif self.verify_ssl is True:
            ctx = ssl.create_default_context()
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    async def _ws_loop_async(self) -> None:
        backoff = 1.0
        while not self._stop_event.is_set():
            if not self.access_token:
                await asyncio.sleep(2.0)
                continue
            try:
                ws_url = self._ws_url()
                if ws_url.startswith("wss://") and self.pinned_cert_sha256:
                    verify_server_url_pin(ws_url, self.pinned_cert_sha256, timeout=6.0)
                ssl_ctx = self._ws_ssl_context(ws_url)
                async with websockets.connect(ws_url, ssl=ssl_ctx, open_timeout=8) as ws:
                    self.connected_ws = True
                    self.last_error = None
                    backoff = 1.0
                    while not self._stop_event.is_set():
                        try:
                            raw = await asyncio.wait_for(ws.recv(), timeout=20.0)
                        except asyncio.TimeoutError:
                            await ws.send(json.dumps({"kind": "ping"}))
                            continue
                        msg = json.loads(raw)
                        if msg.get("kind") == "command":
                            cmd_type = str(msg["command_type"])
                            payload = msg.get("payload") or {}
                            if cmd_type == "POLICY_UPDATED":
                                self.pull_latest_policy()
                            else:
                                self.enforcer.handle_command(cmd_type, payload)
                            await ws.send(json.dumps({"kind": "ack", "command_id": msg["command_id"]}))
                            threading.Thread(target=self.sync_once, daemon=True).start()
            except Exception as exc:
                self.connected_ws = False
                self.last_error = f"WebSocket tạm ngắt ({exc})"
                self.refresh_access_token()
                wait_sec = min(30.0, backoff) + random.uniform(0.0, 1.0)
                backoff = min(30.0, backoff * 2.0)
                for _ in range(int(wait_sec * 2)):
                    if self._stop_event.is_set():
                        break
                    await asyncio.sleep(0.5)

    def _hb_loop(self) -> None:
        # Đồng bộ định kỳ mỗi 15 giây để báo cáo ứng dụng/tên miền hiện lên Dashboard gần như tức thời
        while not self._stop_event.is_set():
            self.sync_once()
            self._stop_event.wait(min(15, HEARTBEAT_INTERVAL_SEC))

    def start(self) -> None:
        self._stop_event.clear()
        self._hb_thread = threading.Thread(target=self._hb_loop, daemon=True)
        self._hb_thread.start()
        self._ws_thread = threading.Thread(
            target=lambda: asyncio.run(self._ws_loop_async()),
            daemon=True,
        )
        self._ws_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.connected_ws = False
