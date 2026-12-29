"""Bộ điều phối thực thi trung tâm OGK-Agent (Service): tích hợp Timer, App, DNS, Cache, IPC & NT1 Fail-Safe."""

from __future__ import annotations

import collections
import ctypes
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable

from agent.service.activity_observer import NOISE_DOMAINS
from agent.service.app_controller import AppController, AppDecision
from agent.service.cache import LocalCacheDB
from agent.service.dns_proxy import (
    DNSDecision,
    DNSDecisionEngine,
    LocalDNSProxy,
    canonicalize_service_domain,
)
from agent.service.timer import ScreenTimeTracker, TickResult
from agent.shared.constants import (
    IPC_HOST,
    IPC_PORT,
    NT6_PERMANENT_ALLOWLIST,
    TRAY_HEARTBEAT_TIMEOUT_SEC,
    TRAY_MAX_CONSECUTIVE_RESPAWN_FAILURES,
    TRAY_WATCHDOG_RESPAWN_TIMEOUT_SEC,
)
from agent.shared.crypto import verify_policy_signature
from agent.shared.default_catalog import DEFAULT_DOMAIN_CATALOG
from agent.shared.ipc import IPCServer


def default_policy_dict() -> dict[str, Any]:
    return {
        "policy_id": None,
        "version": 1,
        "weekday_quota_min": 90,
        "weekend_quota_min": 120,
        "timezone_offset_min": 420,
        "group_budgets": {
            "education": 0,
            "games": 45,
            "entertainment": 30,
            "social": 0,
        },
        "schedule_matrix": [[1 if 14 <= s < 42 else 0 for s in range(48)] for _ in range(7)],
        "app_rules": [],
        "domain_categories": {
            "education": "allow",
            "entertainment": "allow",
            "social": "block",
            "games": "budget",
            "inappropriate": "block",
            "uncategorized": "allow",
        },
        "custom_allow_domains": [],
        "custom_block_domains": [],
        "permanent_allow_domains": sorted(NT6_PERMANENT_ALLOWLIST),
        "enforce_safesearch": True,
        "block_doh": True,
        "pause_until": None,
        "offline_policy_grace_days": 7,
    }


class OGKAgentEnforcer:
    """Bộ điều phối chính chạy trong OGKAgentService (LocalSystem) hoặc chế độ --console."""

    def __init__(
        self,
        *,
        cache: LocalCacheDB,
        device_id: int = 1,
        child_id: int = 1,
        policy_hmac_key: str = "",
        domain_catalog: dict[str, str] | None = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
        wall_utc_fn: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        tray_timeout_sec: int = TRAY_HEARTBEAT_TIMEOUT_SEC,
        tray_respawn_timeout_sec: float = TRAY_WATCHDOG_RESPAWN_TIMEOUT_SEC,
        tray_max_respawn_failures: int = TRAY_MAX_CONSECUTIVE_RESPAWN_FAILURES,
        tray_respawn_fn: Callable[[], bool] | None = None,
        lock_workstation_fn: Callable[[], None] | None = None,
        on_unlock_fn: Callable[[], None] | None = None,
    ) -> None:
        self.cache = cache
        self.device_id = device_id
        self.child_id = child_id
        self.policy_hmac_key = policy_hmac_key
        self._mono = monotonic_fn
        self._wall = wall_utc_fn
        self.tray_timeout_sec = tray_timeout_sec
        self.tray_respawn_timeout_sec = float(tray_respawn_timeout_sec)
        self.tray_max_respawn_failures = max(1, int(tray_max_respawn_failures))
        self._tray_respawn_fn = tray_respawn_fn
        self._lock_workstation = lock_workstation_fn or self._default_lock_workstation
        self._on_unlock = on_unlock_fn

        loaded = self.cache.load_policy()
        self.policy: dict[str, Any] = loaded[0] if loaded else default_policy_dict()

        self.tracker = ScreenTimeTracker(
            monotonic_fn=monotonic_fn,
            wall_utc_fn=wall_utc_fn,
            cache=self.cache,
        )
        if self.cache.get_state("manual_locked") == "1":
            saved_reason = self.cache.get_state("manual_lock_reason") or "Bố/Mẹ đã tạm khóa máy tính lúc này."
            self.tracker.set_manual_lock(True, saved_reason)
        self.app_controller = AppController()
        self.dns_engine = DNSDecisionEngine(
            domain_catalog=domain_catalog if domain_catalog is not None else DEFAULT_DOMAIN_CATALOG
        )

        # NT1 Anti-Stalkerware & Active Tray Watchdog state
        self._last_tray_hb_mono: float = self._mono()
        self.tray_visible: bool = True
        self.idle_seconds: float = 0.0
        self.fail_safe_stopped: bool = False
        self.tray_tamper_detected: bool = False
        self.tray_respawn_attempts: int = 0
        self.consecutive_tray_respawn_failures: int = 0
        self._last_tray_respawn_mono: float | None = None
        self._last_tray_respawn_succeeded: bool = False

        self._notifications: collections.deque[dict[str, Any]] = collections.deque(maxlen=50)
        self._notif_lock = threading.Lock()
        self._block_notif_seen: dict[str, float] = {}
        self._discovered_hashes_lock = threading.Lock()
        self._discovered_app_hashes: dict[tuple[str, str], dict[str, str]] = {}
        self._last_tick: TickResult | None = None
        self._was_locked: bool = False
        self.auto_os_lock_on_schedule: bool = True
        self._ipc: IPCServer | None = None
        self._dns_proxy: LocalDNSProxy | None = None

    @staticmethod
    def _default_lock_workstation() -> None:
        """Khóa phiên Windows chuẩn (NT6: không vô hiệu hóa trợ giúp/khẩn cấp của OS)."""
        try:
            ctypes.windll.user32.LockWorkStation()  # type: ignore[attr-defined]
        except Exception:
            pass

    def push_notification(self, notif: dict[str, Any]) -> None:
        with self._notif_lock:
            self._notifications.append(notif)

    def pop_notifications(self) -> list[dict[str, Any]]:
        with self._notif_lock:
            items = list(self._notifications)
            self._notifications.clear()
            return items

    # ------------------------------------------------------------------
    # NT1 Anti-Stalkerware & Active Tray Watchdog
    # ------------------------------------------------------------------

    def record_tray_heartbeat(self, *, idle_seconds: float, tray_visible: bool) -> dict[str, Any]:
        self.idle_seconds = max(0.0, float(idle_seconds))
        self.tray_visible = bool(tray_visible)
        if self.tray_visible:
            self._last_tray_hb_mono = self._mono()
            self.consecutive_tray_respawn_failures = 0
            self._last_tray_respawn_mono = None
            self._last_tray_respawn_succeeded = False
            self.fail_safe_stopped = False
        return {"ok": True, "fail_safe_stopped": self.fail_safe_stopped}

    def acknowledge_tray_tamper_reported(self) -> None:
        """Xóa cờ tray_tamper_detected sau khi đã báo cáo thành công lên OGK-Server qua Heartbeat."""
        self.tray_tamper_detected = False

    def check_tray_transparency(self, *, interactive_session_active: bool = True) -> bool:
        """NT1 Active Tray Watchdog:
        - Nếu Tray UI mất nhịp tim > 8s trong phiên tương tác và có `tray_respawn_fn`:
          tự động mở lại Tray UI trong phiên user và bật cờ `tray_tamper_detected=True` (không tắt thực thi ngay).
        - CHỈ kích hoạt `fail_safe_stopped=True` nếu respawn thất bại 3 lần liên tiếp (hoặc quá ngưỡng trần NT1 60s
          khi không có cơ chế respawn / không có Tray nào kết nối lại được).
        """
        if not interactive_session_active:
            return True

        now = self._mono()
        elapsed_without_tray = now - self._last_tray_hb_mono

        if self.tray_visible and elapsed_without_tray <= self.tray_respawn_timeout_sec:
            self.fail_safe_stopped = False
            return True

        if self._tray_respawn_fn is None:
            if not self.tray_visible or elapsed_without_tray > self.tray_timeout_sec:
                self.fail_safe_stopped = True
                return False
            self.fail_safe_stopped = False
            return True

        # Mất nhịp tim Tray UI > 8s (hoặc tray_visible=False) khi phiên người dùng đang hoạt động
        self.tray_tamper_detected = True
        self.tray_visible = False

        if self.consecutive_tray_respawn_failures >= self.tray_max_respawn_failures:
            self.fail_safe_stopped = True
            return False

        should_attempt_respawn = (
            self._last_tray_respawn_mono is None
            or not self._last_tray_respawn_succeeded
            or (now - self._last_tray_respawn_mono) >= self.tray_respawn_timeout_sec
        )

        if should_attempt_respawn:
            self._last_tray_respawn_mono = now
            self.tray_respawn_attempts += 1
            try:
                spawned = bool(self._tray_respawn_fn())
            except Exception:
                spawned = False

            if spawned:
                self._last_tray_respawn_succeeded = True
                self.consecutive_tray_respawn_failures = 0
                self.fail_safe_stopped = False
                return True

            self._last_tray_respawn_succeeded = False
            self.consecutive_tray_respawn_failures += 1
            if self.consecutive_tray_respawn_failures >= self.tray_max_respawn_failures:
                self.fail_safe_stopped = True
                return False
            self.fail_safe_stopped = False
            return True

        if elapsed_without_tray > self.tray_timeout_sec:
            self.fail_safe_stopped = True
            return False

        self.fail_safe_stopped = False
        return True

    # ------------------------------------------------------------------
    # Policy HMAC Verification & Command Handling
    # ------------------------------------------------------------------

    def apply_signed_policy(self, policy_payload: dict[str, Any], hmac_signature: str) -> bool:
        """Từ chối cập nhật ngay nếu chữ ký HMAC-SHA256 không khớp (F5)."""
        if not verify_policy_signature(policy_payload, hmac_signature, self.policy_hmac_key):
            self.cache.enqueue_event(
                device_id=self.device_id,
                child_id=self.child_id,
                event_type="quota_warning",
                subject="policy_hmac_mismatch",
                duration_sec=0,
                policy_id=self.policy.get("policy_id"),
            )
            return False

        self.policy = dict(policy_payload)
        self.cache.save_policy(self.policy, hmac_signature)
        if self._dns_proxy is not None:
            self._dns_proxy.clear_cache()
            if sys.platform == "win32":
                threading.Thread(
                    target=lambda: subprocess.run(
                        ["ipconfig", "/flushdns"], capture_output=True, timeout=4, check=False
                    ),
                    daemon=True,
                ).start()
        return True

    @property
    def is_locked(self) -> bool:
        """Trạng thái khóa hiện hành (khóa thủ công từ Phụ huynh hoặc hết giờ/ngoài lịch khi bật tự động khóa)."""
        if self.tracker.manual_locked:
            return True
        if self.auto_os_lock_on_schedule and self._last_tick is not None and self._last_tick.should_lock:
            return True
        return False

    @property
    def lock_reason(self) -> str:
        if self.tracker.manual_locked:
            return self.tracker.manual_lock_reason or "Bố/Mẹ đã tạm khóa máy tính lúc này."
        if self._last_tick is not None and self._last_tick.lock_reason:
            return self._last_tick.lock_reason
        return "Bố/Mẹ đã tạm khóa máy tính lúc này."

    def unlock_local(self) -> None:
        """Mở khóa cục bộ (sau khi xác thực mật khẩu Phụ huynh trên màn hình khóa)."""
        self.tracker.grant_temporary_unlock(30)
        self._was_locked = False
        self.cache.set_state("manual_locked", "0")
        self.cache.set_state("manual_lock_reason", "")
        if self._on_unlock is not None:
            try:
                self._on_unlock()
            except Exception:
                pass

    def handle_command(self, command_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Thực thi lệnh khẩn nhận từ WebSocket (<5s) hoặc Heartbeat fallback."""
        if command_type == "LOCK_NOW":
            reason = str(payload.get("reason") or "Bố/Mẹ đã tạm khóa máy tính lúc này.")
            self.tracker.set_manual_lock(True, reason)
            self.cache.set_state("manual_locked", "1")
            self.cache.set_state("manual_lock_reason", reason)
            self.push_notification({"type": "locked", "title": "Máy đang tạm nghỉ", "reason": reason})
            self.cache.enqueue_event(
                device_id=self.device_id,
                child_id=self.child_id,
                event_type="locked",
                subject="manual_lock",
                duration_sec=0,
                policy_id=self.policy.get("policy_id"),
            )
            self._lock_workstation()
            return {"handled": True, "action": "locked"}

        if command_type == "UNLOCK_NOW":
            self.tracker.set_manual_lock(False)
            self._was_locked = False
            self.cache.set_state("manual_locked", "0")
            self.cache.set_state("manual_lock_reason", "")
            pause_iso = payload.get("pause_until")
            if pause_iso:
                try:
                    self.tracker.set_pause_until(datetime.fromisoformat(str(pause_iso)))
                except ValueError:
                    self.tracker.grant_temporary_unlock(30)
            else:
                self.tracker.grant_temporary_unlock(30)
            if self._on_unlock is not None:
                try:
                    self._on_unlock()
                except Exception:
                    pass
            self.push_notification(
                {
                    "type": "info",
                    "title": "Máy đã được mở khóa",
                    "reason": str(payload.get("reason") or "Bố/Mẹ đã mở khóa máy tính cho em."),
                }
            )
            return {"handled": True, "action": "unlocked"}

        if command_type == "ADD_TIME":
            is_revoke = bool(payload.get("revoke")) or bool(payload.get("revoke_all"))
            raw_mins = payload.get("minutes")
            if raw_mins is not None and int(raw_mins) <= 0:
                is_revoke = True

            if is_revoke:
                revoke_all = bool(payload.get("revoke_all")) or raw_mins is None
                target_mins = None if revoke_all else abs(int(raw_mins))
                clear_pause = bool(payload.get("clear_pause", True))
                revoked_mins = self.tracker.revoke_granted_time(
                    target_mins,
                    clear_pause=clear_pause,
                    reason=str(payload.get("reason") or "REVOKE_TIME"),
                    ref_entry_id=payload.get("ref_entry_id"),
                    entry_id=payload.get("entry_id"),
                )
                if clear_pause:
                    self.policy["pause_until"] = None
                msg = str(
                    payload.get("message")
                    or payload.get("reason")
                    or (
                        f"Bố/Mẹ đã hoàn tác {revoked_mins} phút cộng thêm. Máy quay về lịch chuẩn nhé!"
                        if revoked_mins > 0
                        else "Bố/Mẹ đã tắt chế độ mở tự do tạm thời. Máy quay về lịch chuẩn nhé!"
                    )
                )
                self.push_notification(
                    {
                        "type": "parent_reply",
                        "title": "Cập nhật thời gian từ Bố/Mẹ",
                        "reason": msg,
                    }
                )
                self.cache.enqueue_event(
                    device_id=self.device_id,
                    child_id=self.child_id,
                    event_type="quota_warning",
                    subject=f"revoke_{revoked_mins}m" if revoked_mins > 0 else "revoke_pause",
                    duration_sec=0,
                    policy_id=self.policy.get("policy_id"),
                )
                # Đánh giá lại ngay nhịp đếm để đồng bộ trạng thái khóa nếu đã ngoài lịch / hết giờ
                self.step_once(interactive_session_active=False)
                if self._on_unlock is not None:
                    try:
                        self._on_unlock()
                    except Exception:
                        pass
                return {"handled": True, "revoked_minutes": revoked_mins, "cleared_pause": clear_pause}

            mins = int(raw_mins or 15)
            self.tracker.add_extra_minutes(
                mins,
                reason=str(payload.get("reason") or f"ADD_TIME +{mins}m"),
                entry_id=payload.get("entry_id"),
            )
            self._was_locked = False
            self.cache.set_state("manual_locked", "0")
            self.cache.set_state("manual_lock_reason", "")
            if self._on_unlock is not None:
                try:
                    self._on_unlock()
                except Exception:
                    pass
            msg = str(payload.get("message") or payload.get("reason") or f"Bố/Mẹ tặng thêm {mins} phút dùng máy!")
            self.push_notification({"type": "parent_reply", "title": f"Thêm +{mins} phút!", "reason": msg})
            self.cache.enqueue_event(
                device_id=self.device_id,
                child_id=self.child_id,
                event_type="override_granted",
                subject=f"add_{mins}m",
                duration_sec=mins * 60,
                policy_id=self.policy.get("policy_id"),
            )
            return {"handled": True, "added_minutes": mins}

        if command_type == "WIPE_LOCAL_CACHE":
            deleted = self.cache.wipe_all_events()
            return {"handled": True, "wiped_events": deleted}

        return {"handled": True, "command_type": command_type}

    # ------------------------------------------------------------------
    # Chu kỳ thực thi (1s timer + 2s app scan + DNS decision callback)
    # ------------------------------------------------------------------

    def _should_push_block_popup(self, key: str, cooldown_sec: float = 30.0) -> bool:
        if self.is_locked:
            return False
        now = self._mono()
        with self._notif_lock:
            prev = self._block_notif_seen.get(key)
            if prev is not None and (now - prev) < cooldown_sec:
                return False
            self._block_notif_seen[key] = now
            return True

    def on_dns_decision(self, decision: DNSDecision) -> None:
        subject = canonicalize_service_domain(decision.etld_plus_one)
        if decision.action == "BLOCK":
            self.cache.enqueue_event(
                device_id=self.device_id,
                child_id=self.child_id,
                event_type="blocked_domain",
                subject=subject,
                duration_sec=0,
                policy_id=self.policy.get("policy_id"),
            )
            if self._should_push_block_popup(f"dom:{subject}", cooldown_sec=30.0):
                self.push_notification(
                    {
                        "type": "blocked_domain",
                        "subject": subject,
                        "category": decision.category,
                        "reason": decision.reason,
                        "rule_owner": "Bố/Mẹ (cài đặt trên OGK)",
                    }
                )
        elif decision.action in ("ALLOW", "ALLOW_NT6", "SAFESEARCH"):
            if decision.etld_plus_one in NOISE_DOMAINS:
                return
            self.cache.enqueue_event(
                device_id=self.device_id,
                child_id=self.child_id,
                event_type="domain_query",
                subject=subject,
                duration_sec=0,
                policy_id=self.policy.get("policy_id"),
            )

    def record_discovered_app_hash(self, decision: AppDecision) -> None:
        """Ghi nhận SHA-256 mới khi Ưu tiên 1 (publisher + original_filename) khớp bản cập nhật mới."""
        new_sha = (decision.discovered_new_sha256 or "").strip().lower()
        if len(new_sha) != 64:
            return
        rule_proc = (decision.rule_process_name or decision.process_name or "").strip().lower()
        if not rule_proc:
            return
        key = (rule_proc, new_sha)
        entry = {
            "rule_process_name": rule_proc,
            "process_name": decision.process_name,
            "new_sha256": new_sha,
            "publisher": str(decision.publisher or ""),
            "original_filename": str(decision.original_filename or ""),
            "product_name": str(decision.product_name or ""),
        }
        with self._discovered_hashes_lock:
            self._discovered_app_hashes[key] = entry

    def peek_discovered_app_hashes(self, limit: int = 30) -> list[dict[str, str]]:
        """Trả về danh sách SHA-256 mới chờ gửi trong Heartbeat kế tiếp để server làm giàu `sha256_list`."""
        with self._discovered_hashes_lock:
            return list(self._discovered_app_hashes.values())[:limit]

    def acknowledge_discovered_app_hashes(self, reported: list[dict[str, str]]) -> None:
        """Xóa các SHA-256 mới đã được server ghi nhận thành công qua Heartbeat HTTP 200."""
        with self._discovered_hashes_lock:
            for item in reported:
                key = (
                    str(item.get("rule_process_name") or "").strip().lower(),
                    str(item.get("new_sha256") or "").strip().lower(),
                )
                self._discovered_app_hashes.pop(key, None)

    def on_app_blocked(self, decision: AppDecision) -> None:
        self.record_discovered_app_hash(decision)
        self.cache.enqueue_event(
            device_id=self.device_id,
            child_id=self.child_id,
            event_type="blocked_app",
            subject=decision.process_name,
            duration_sec=0,
            policy_id=self.policy.get("policy_id"),
        )
        if self._should_push_block_popup(f"app:{decision.process_name}", cooldown_sec=20.0):
            self.push_notification(
                {
                    "type": "blocked_app",
                    "subject": decision.process_name,
                    "reason": decision.reason,
                    "rule_owner": "Bố/Mẹ (cài đặt trên OGK)",
                }
            )

    def step_once(
        self,
        *,
        screen_locked: bool = False,
        interactive_session_active: bool = True,
        scan_apps: bool = False,
        dry_run_apps: bool = False,
    ) -> TickResult | None:
        """Chạy 1 nhịp kiểm tra. Trả về None nếu cơ chế chống chạy ẩn NT1 kích hoạt."""
        if not self.check_tray_transparency(interactive_session_active=interactive_session_active):
            return None

        tick = self.tracker.tick(
            self.policy,
            idle_seconds=self.idle_seconds,
            screen_locked=screen_locked,
        )
        self._last_tick = tick

        if tick.warning_minutes is not None:
            self.cache.enqueue_event(
                device_id=self.device_id,
                child_id=self.child_id,
                event_type="quota_warning",
                subject=f"warn_{tick.warning_minutes}m",
                duration_sec=0,
                policy_id=self.policy.get("policy_id"),
            )
            self.push_notification(
                {
                    "type": "quota_warning",
                    "minutes_left": tick.warning_minutes,
                    "reason": f"Còn {tick.warning_minutes} phút nữa là đến giờ nghỉ mắt rồi. Em sắp xếp lưu bài nhé!",
                }
            )

        if tick.in_grace_period and tick.grace_remaining_sec in (60, 30, 10):
            self.push_notification(
                {
                    "type": "grace_countdown",
                    "seconds_left": tick.grace_remaining_sec,
                    "reason": f"Hết giờ hôm nay rồi! Em có {tick.grace_remaining_sec} giây để lưu bài làm trước khi máy nghỉ ngơi nhé.",
                }
            )

        if tick.should_lock:
            if not self._was_locked:
                self._was_locked = True
                self.push_notification(
                    {
                        "type": "locked",
                        "title": "Đến giờ nghỉ ngơi rồi!",
                        "reason": tick.lock_reason or "Đã hết thời gian dùng máy.",
                    }
                )
                if self.auto_os_lock_on_schedule:
                    self._lock_workstation()
        else:
            self._was_locked = False

        if scan_apps:
            self.app_controller.scan_and_enforce(
                self.policy,
                on_blocked=self.on_app_blocked,
                dry_run=dry_run_apps,
                group_used_seconds=self.tracker.group_active_seconds_today,
            )

        return tick

    def record_foreground_app_activity(self, process_name: str, seconds: float) -> None:
        """Ghi nhận thời gian sử dụng cho bộ đếm ngân sách nhóm độc lập (F1: education / games / entertainment)."""
        pname = (process_name or "").strip().lower()
        if not pname or seconds <= 0:
            return
        for rule in self.policy.get("app_rules") or []:
            action = str(rule.get("action", "")).lower()
            if action not in ("budget", "allow"):
                continue
            if str(rule.get("process_name", "")).strip().lower() == pname:
                group_key = str(rule.get("group") or (rule.get("label") if action == "budget" else "")).strip().lower()
                if group_key:
                    self.tracker.record_group_activity(group_key, seconds)
                break

    def get_recent_domains(self, limit: int = 25) -> list[str]:
        """Đọc danh sách tên miền eTLD+1 gần nhất (ưu tiên trực tiếp từ LocalDNSProxy RAM ring buffer)."""
        if self._dns_proxy is not None:
            ring_doms = self._dns_proxy.get_recent_domains(limit=limit)
            if ring_doms:
                return ring_doms
        return sorted(
            {
                e["subject"]
                for e in self.cache.get_unsynced_events(limit=50)
                if e.get("type") in ("domain_query", "blocked_domain")
            }
        )[:limit]

    def get_ipc_status(self) -> dict[str, Any]:
        tick = self._last_tick
        return {
            "device_id": self.device_id,
            "child_id": self.child_id,
            "policy_version": self.policy.get("version", 1),
            "active_seconds_today": tick.active_seconds_today if tick else int(self.tracker.active_seconds_today),
            "remaining_seconds": tick.remaining_seconds if tick else 0,
            "fail_safe_stopped": self.fail_safe_stopped,
            "tray_tamper_detected": self.tray_tamper_detected,
            "consecutive_tray_respawn_failures": self.consecutive_tray_respawn_failures,
            "offline_grace_relaxed": tick.offline_grace_relaxed if tick else False,
            "is_locked": self.is_locked,
            "lock_reason": self.lock_reason if self.is_locked else "",
        }

    def _get_runtime_dns_policy(self) -> dict[str, Any]:
        tick = self._last_tick
        games_budget = None
        policy_gb = self.policy.get("group_budgets") or {}
        if isinstance(policy_gb, dict) and policy_gb.get("games") is not None and int(policy_gb["games"]) > 0:
            games_budget = int(policy_gb["games"])
        for rule in self.policy.get("app_rules") or []:
            if str(rule.get("action", "")).lower() == "budget" and rule.get("group_budget_min") is not None:
                group_key = str(rule.get("group") or rule.get("label") or "games").strip().lower()
                if group_key in ("games", "trò chơi"):
                    games_budget = int(rule["group_budget_min"])
                    break
        games_exhausted = self.tracker.is_group_budget_exhausted("games", games_budget)
        if (tick is not None and tick.remaining_seconds <= 0) or games_exhausted:
            return {**self.policy, "_budget_exhausted": True}
        return self.policy

    def start_background_servers(
        self,
        *,
        ipc_host: str = IPC_HOST,
        ipc_port: int = IPC_PORT,
        ipc_token: str | None = None,
        enable_dns_proxy: bool = False,
        dns_port: int = 53,
        dns_upstreams: list[tuple[str, int]] | None = None,
        on_child_request: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        on_uninstall_verify: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> str:
        """Khởi động IPC server (và tùy chọn DNS Proxy cục bộ 127.0.0.1:53). Trả về IPC token."""
        self._ipc = IPCServer(
            host=ipc_host,
            port=ipc_port,
            token=ipc_token,
            on_status=self.get_ipc_status,
            on_tray_heartbeat=lambda d: self.record_tray_heartbeat(
                idle_seconds=float(d.get("idle_seconds", 0.0)),
                tray_visible=bool(d.get("tray_visible", True)),
            ),
            on_child_request=on_child_request or (lambda d: self._queue_child_request_local(d)),
            on_pop_notifications=self.pop_notifications,
            on_uninstall_verify=on_uninstall_verify
            or (lambda d: {"authorized": False, "detail": "Chưa cấu hình máy chủ xác thực."}),
        )
        self._ipc.start()

        if enable_dns_proxy:
            self._dns_proxy = LocalDNSProxy(
                engine=self.dns_engine,
                get_policy=self._get_runtime_dns_policy,
                host="127.0.0.1",
                port=dns_port,
                upstreams=dns_upstreams,
                on_decision=self.on_dns_decision,
            )
            self._dns_proxy.start()

        return self._ipc.token

    def emergency_stop(self) -> None:
        """Ngưng khẩn cấp an toàn khi có lỗi: mở khóa trạng thái cục bộ, tắt DNS proxy & IPC sạch sẽ."""
        self.tracker.set_manual_lock(False)
        self.cache.set_state("manual_locked", "0")
        self.cache.set_state("manual_lock_reason", "")
        self.fail_safe_stopped = True
        if self._on_unlock is not None:
            try:
                self._on_unlock()
            except Exception:
                pass
        self.stop_background_servers()

    def _queue_child_request_local(self, data: dict[str, Any]) -> dict[str, Any]:
        req_type = str(data.get("request_type") or "extra_time")
        subject = str(data.get("subject") or req_type)
        self.cache.enqueue_event(
            device_id=self.device_id,
            child_id=self.child_id,
            event_type="unlock_request",
            subject=subject[:120],
            duration_sec=0,
            policy_id=self.policy.get("policy_id"),
        )
        return {"queued": True, "request_type": req_type}

    def stop_background_servers(self) -> None:
        if self._dns_proxy is not None:
            self._dns_proxy.stop()
            self._dns_proxy = None
        if self._ipc is not None:
            self._ipc.stop()
            self._ipc = None
