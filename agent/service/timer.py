"""Bộ đếm thời gian monotonic clock, chống chỉnh giờ/múi giờ (F1, M6), sổ cái bất biến & lịch 7×48."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from agent.shared.constants import (
    CLOCK_TAMPER_THRESHOLD_SEC,
    GRACE_SAVE_WORK_SEC,
    IDLE_THRESHOLD_SEC,
    OFFLINE_POLICY_GRACE_DAYS,
    WARNING_THRESHOLDS_MIN,
)

DEFAULT_TIMEZONE_OFFSET_MIN: int = 420  # Việt Nam GMT+7
DEFAULT_MAX_SLEEP_GAP_SEC: float = 900.0  # Khoảng nhảy > 15 phút giữa 2 nhịp -> xem là Sleep/Hibernate


@dataclass(frozen=True)
class TimeLedgerEntry:
    """Bản ghi bất biến trong sổ cái điều chỉnh thời gian hằng ngày (Append-Only Time Ledger)."""

    entry_id: str
    date_ordinal: int
    delta_sec: int
    reason: str = ""
    ref_entry_id: str | None = None


@dataclass
class TickResult:
    active_seconds_today: int
    quota_seconds_today: int
    remaining_seconds: int
    warning_minutes: int | None
    in_grace_period: bool
    grace_remaining_sec: int
    should_lock: bool
    lock_reason: str | None
    clock_tamper_detected: bool
    offline_grace_relaxed: bool


def evaluate_schedule_7x48(schedule_matrix: list[list[int]] | None, dt: datetime) -> bool:
    """Kiểm tra ma trận 7×48 (Thứ 2=0 .. Chủ nhật=6, độ phân giải 30 phút). True = cho phép."""
    if not schedule_matrix or len(schedule_matrix) != 7:
        return True
    day_idx = dt.weekday()
    slot_idx = dt.hour * 2 + (dt.minute // 30)
    day_row = schedule_matrix[day_idx]
    if len(day_row) != 48:
        return True
    return int(day_row[slot_idx]) == 1


class ScreenTimeTracker:
    """Bộ đếm thời gian sử dụng thực chống chỉnh đồng hồ & múi giờ + Sổ cái thời gian bất biến."""

    def __init__(
        self,
        *,
        monotonic_fn: Callable[[], float] = time.monotonic,
        wall_utc_fn: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        grace_save_work_sec: int = GRACE_SAVE_WORK_SEC,
        cache: Any | None = None,
        default_tz_offset_min: int = DEFAULT_TIMEZONE_OFFSET_MIN,
        max_sleep_gap_sec: float = DEFAULT_MAX_SLEEP_GAP_SEC,
    ) -> None:
        self._mono = monotonic_fn
        self._wall = wall_utc_fn
        self.grace_save_work_sec = grace_save_work_sec
        self._cache = cache
        self._default_tz_offset_min = int(default_tz_offset_min)
        self.max_sleep_gap_sec = float(max_sleep_gap_sec)

        now_mono = self._mono()
        now_utc = self._wall()
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        else:
            now_utc = now_utc.astimezone(timezone.utc)

        # Mốc tham chiếu chống lùi/chỉnh đồng hồ & múi giờ hệ thống (M6)
        self._server_utc_ref: datetime = now_utc
        self._mono_ref: float = now_mono
        self._last_tick_mono: float = now_mono
        self._last_server_sync_mono: float = now_mono

        self.active_seconds_today: float = 0.0
        self.group_active_seconds_today: dict[str, float] = {}
        self.manual_locked: bool = False
        self.manual_lock_reason: str | None = None
        self.pause_until_utc: datetime | None = None
        self._schedule_override_until_utc: datetime | None = None

        self._current_day_ordinal: int = (
            now_utc + timedelta(minutes=self._default_tz_offset_min)
        ).date().toordinal()
        self._warned_thresholds: set[int] = set()
        self._grace_started_mono: float | None = None
        self.clock_tamper_count: int = 0
        self.sleep_gaps_skipped: int = 0

        # Sổ cái bất biến (Append-Only Time Ledger)
        self._ledger: list[TimeLedgerEntry] = []
        self._ledger_ids: set[str] = set()
        self._load_ledger_for_day(self._current_day_ordinal)

    def _load_ledger_for_day(self, day_ordinal: int) -> None:
        if self._cache is None or not hasattr(self._cache, "get_time_ledger_entries"):
            return
        try:
            rows = self._cache.get_time_ledger_entries(day_ordinal)
            for row in rows:
                eid = str(row["entry_id"])
                if eid in self._ledger_ids:
                    continue
                self._ledger_ids.add(eid)
                self._ledger.append(
                    TimeLedgerEntry(
                        entry_id=eid,
                        date_ordinal=int(row["date_ordinal"]),
                        delta_sec=int(row["delta_sec"]),
                        reason=str(row.get("reason") or ""),
                        ref_entry_id=row.get("ref_entry_id"),
                    )
                )
        except Exception:
            pass

    def _append_ledger(
        self,
        *,
        delta_sec: int,
        reason: str = "",
        entry_id: str | None = None,
        ref_entry_id: str | None = None,
        date_ordinal: int | None = None,
    ) -> TimeLedgerEntry:
        eid = (entry_id or str(uuid.uuid4())).strip()
        day_ord = self._current_day_ordinal if date_ordinal is None else int(date_ordinal)
        if eid in self._ledger_ids:
            for existing in self._ledger:
                if existing.entry_id == eid:
                    return existing
        entry = TimeLedgerEntry(
            entry_id=eid,
            date_ordinal=day_ord,
            delta_sec=int(delta_sec),
            reason=str(reason or "")[:300],
            ref_entry_id=ref_entry_id,
        )
        self._ledger.append(entry)
        self._ledger_ids.add(eid)
        if self._cache is not None and hasattr(self._cache, "append_time_ledger_entry"):
            try:
                self._cache.append_time_ledger_entry(
                    date_ordinal=entry.date_ordinal,
                    delta_sec=entry.delta_sec,
                    reason=entry.reason,
                    entry_id=entry.entry_id,
                    ref_entry_id=entry.ref_entry_id,
                )
            except Exception:
                pass
        return entry

    def get_time_ledger_today(self, date_ordinal: int | None = None) -> list[TimeLedgerEntry]:
        """Trả về bản sao danh sách mục sổ cái điều chỉnh thời gian bất biến của ngày hiện tại."""
        day_ord = self._current_day_ordinal if date_ordinal is None else int(date_ordinal)
        return [e for e in self._ledger if e.date_ordinal == day_ord]

    def adjustments_seconds_today(self, date_ordinal: int | None = None) -> int:
        """Tổng số giây điều chỉnh (thưởng - thu hồi) tính động từ sổ cái bất biến."""
        day_ord = self._current_day_ordinal if date_ordinal is None else int(date_ordinal)
        return sum(e.delta_sec for e in self._ledger if e.date_ordinal == day_ord)

    @property
    def extra_minutes_today(self) -> int:
        """Tương thích ngược: số phút điều chỉnh ròng hôm nay từ Append-Only Time Ledger."""
        return self.adjustments_seconds_today() // 60

    def sync_server_clock(self, server_utc: datetime) -> None:
        """Cập nhật mốc đồng hồ chuẩn từ OGK-Server sau mỗi Heartbeat."""
        if server_utc.tzinfo is None:
            server_utc = server_utc.replace(tzinfo=timezone.utc)
        else:
            server_utc = server_utc.astimezone(timezone.utc)
        now_mono = self._mono()
        self._server_utc_ref = server_utc
        self._mono_ref = now_mono
        self._last_server_sync_mono = now_mono

    def trusted_utc_now(self) -> datetime:
        """Thời gian UTC tin cậy tính từ mốc server + khoảng trôi monotonic."""
        elapsed = max(0.0, self._mono() - self._mono_ref)
        return self._server_utc_ref + timedelta(seconds=elapsed)

    def record_group_activity(self, group: str, seconds: float) -> float:
        """Cộng thời gian sử dụng độc lập cho từng nhóm ứng dụng (F1: vd 'games' vs 'education')."""
        key = (group or "").strip().lower()
        if not key or seconds <= 0 or self.manual_locked:
            return self.group_active_seconds_today.get(key, 0.0)
        self.group_active_seconds_today[key] = self.group_active_seconds_today.get(key, 0.0) + float(seconds)
        return self.group_active_seconds_today[key]

    def get_group_remaining_seconds(self, group: str, budget_min: int | None) -> int | None:
        """Trả về số giây còn lại của nhóm; None nếu nhóm không giới hạn (vd: Học tập / budget <= 0)."""
        if budget_min is None or int(budget_min) <= 0:
            return None
        key = (group or "").strip().lower()
        used = int(self.group_active_seconds_today.get(key, 0.0))
        return max(0, int(budget_min) * 60 - used)

    def is_group_budget_exhausted(self, group: str, budget_min: int | None) -> bool:
        rem = self.get_group_remaining_seconds(group, budget_min)
        return rem is not None and rem <= 0

    def add_extra_minutes(
        self,
        minutes: int,
        *,
        reason: str = "ADD_TIME",
        entry_id: str | None = None,
    ) -> TimeLedgerEntry | None:
        """Ghi thêm mục thưởng dương (+delta_sec) vào sổ cái bất biến; KHÔNG bao giờ ghi đè `used_sec`."""
        if minutes <= 0:
            return None
        entry = self._append_ledger(
            delta_sec=int(minutes) * 60,
            reason=reason,
            entry_id=entry_id,
        )
        self._grace_started_mono = None
        self.manual_locked = False
        self.manual_lock_reason = None
        override_end = self.trusted_utc_now() + timedelta(minutes=minutes)
        if self._schedule_override_until_utc is None or override_end > self._schedule_override_until_utc:
            self._schedule_override_until_utc = override_end
        return entry

    def revoke_granted_time(
        self,
        minutes: int | None = None,
        *,
        clear_pause: bool = True,
        reason: str = "REVOKE_TIME",
        ref_entry_id: str | None = None,
        entry_id: str | None = None,
    ) -> int:
        """Hoàn tác/thu hồi thời gian bằng cách ghi thêm mục bù trừ âm (-delta_sec) tham chiếu `ref_entry_id`.

        TUYỆT ĐỐI KHÔNG xóa mục cũ trong sổ cái và KHÔNG bao giờ sửa đổi `active_seconds_today` (`used_sec`).
        Trả về số phút thực tế đã thu hồi.
        """
        today_entries = self.get_time_ledger_today()
        already_compensated = {e.ref_entry_id for e in today_entries if e.ref_entry_id}
        net_adj_sec = self.adjustments_seconds_today()

        revoked_sec = 0
        target_ref = ref_entry_id

        if target_ref is not None:
            if target_ref not in already_compensated:
                orig = next((e for e in today_entries if e.entry_id == target_ref and e.delta_sec > 0), None)
                if orig is not None:
                    revoked_sec = orig.delta_sec
                    self._append_ledger(
                        delta_sec=-revoked_sec,
                        reason=reason,
                        entry_id=entry_id,
                        ref_entry_id=orig.entry_id,
                    )
        elif minutes is None:
            if net_adj_sec > 0:
                latest_pos = next(
                    (e for e in reversed(today_entries) if e.delta_sec > 0 and e.entry_id not in already_compensated),
                    None,
                )
                revoked_sec = net_adj_sec
                self._append_ledger(
                    delta_sec=-revoked_sec,
                    reason=reason,
                    entry_id=entry_id,
                    ref_entry_id=latest_pos.entry_id if latest_pos else None,
                )
            self._schedule_override_until_utc = None
        else:
            req_sec = max(0, int(minutes)) * 60
            take_sec = min(max(0, net_adj_sec), req_sec)
            if take_sec > 0:
                matched_pos = next(
                    (
                        e
                        for e in reversed(today_entries)
                        if e.delta_sec == take_sec and e.entry_id not in already_compensated
                    ),
                    None,
                ) or next(
                    (e for e in reversed(today_entries) if e.delta_sec > 0 and e.entry_id not in already_compensated),
                    None,
                )
                revoked_sec = take_sec
                self._append_ledger(
                    delta_sec=-revoked_sec,
                    reason=reason,
                    entry_id=entry_id,
                    ref_entry_id=matched_pos.entry_id if matched_pos else None,
                )

        revoked_min = revoked_sec // 60
        if self.adjustments_seconds_today() <= 0:
            self._schedule_override_until_utc = None
        elif revoked_min > 0 and self._schedule_override_until_utc is not None:
            new_end = self._schedule_override_until_utc - timedelta(minutes=revoked_min)
            self._schedule_override_until_utc = (
                new_end if new_end > self.trusted_utc_now() else None
            )

        if clear_pause:
            self.pause_until_utc = None
        return revoked_min

    def set_manual_lock(self, locked: bool, reason: str | None = None) -> None:
        self.manual_locked = locked
        self.manual_lock_reason = reason if locked else None
        if locked:
            self.pause_until_utc = None
            self._schedule_override_until_utc = None
        else:
            self._grace_started_mono = None

    def grant_temporary_unlock(self, minutes: int = 30) -> None:
        """Mở khóa từ Phụ huynh (UNLOCK_NOW / mật khẩu tại chỗ): gỡ khóa thủ công & tạm mở lịch/hạn mức nếu đang hết giờ."""
        self.manual_locked = False
        self.manual_lock_reason = None
        self._grace_started_mono = None
        until = self.trusted_utc_now() + timedelta(minutes=max(1, minutes))
        if self.pause_until_utc is None or until > self.pause_until_utc:
            self.pause_until_utc = until

    def set_pause_until(self, pause_until: datetime | None) -> None:
        if pause_until is not None and pause_until.tzinfo is None:
            pause_until = pause_until.replace(tzinfo=timezone.utc)
        self.pause_until_utc = pause_until
        if pause_until is not None:
            self.manual_locked = False
            self._grace_started_mono = None

    def tick(
        self,
        policy: dict[str, Any],
        *,
        idle_seconds: float = 0.0,
        screen_locked: bool = False,
        local_tz_offset_hours: int | None = None,
    ) -> TickResult:
        """Thực hiện 1 chu kỳ kiểm tra, dùng múi giờ ký HMAC (`policy.timezone_offset_min`) & sổ cái bất biến."""
        now_mono = self._mono()
        raw_delta = max(0.0, now_mono - self._last_tick_mono)
        self._last_tick_mono = now_mono

        # Xử lý khoảng trống Sleep/Hibernate: không cộng nhầm thời gian máy đang ngủ vào used_sec
        if raw_delta > self.max_sleep_gap_sec:
            effective_delta = 0.0
            self.sleep_gaps_skipped += 1
        else:
            effective_delta = raw_delta

        trusted_utc = self.trusted_utc_now()
        local_wall_utc = self._wall()
        if local_wall_utc.tzinfo is None:
            local_wall_utc = local_wall_utc.replace(tzinfo=timezone.utc)
        else:
            local_wall_utc = local_wall_utc.astimezone(timezone.utc)

        # 1. Phát hiện chỉnh/lùi đồng hồ hệ thống (M6)
        clock_skew = abs((local_wall_utc - trusted_utc).total_seconds())
        clock_tamper = clock_skew > CLOCK_TAMPER_THRESHOLD_SEC
        if clock_tamper:
            self.clock_tamper_count += 1

        # 2. Chống vượt rào múi giờ Windows: tính ngày & khung 30 phút TUYỆT ĐỐI từ trusted_utc + policy.timezone_offset_min
        if policy.get("timezone_offset_min") is not None:
            tz_offset_min = int(policy["timezone_offset_min"])
        elif local_tz_offset_hours is not None:
            tz_offset_min = int(local_tz_offset_hours) * 60
        else:
            tz_offset_min = self._default_tz_offset_min

        trusted_local = trusted_utc + timedelta(minutes=tz_offset_min)
        day_ord = trusted_local.date().toordinal()
        if day_ord > self._current_day_ordinal:
            self._current_day_ordinal = day_ord
            self.active_seconds_today = 0.0
            self.group_active_seconds_today.clear()
            self._warned_thresholds.clear()
            self._grace_started_mono = None
            self._load_ledger_for_day(day_ord)

        # 3. Cộng thời gian sử dụng thực (bỏ qua khi idle >= 5 phút, khóa màn hình hoặc vừa thức giấc sleep)
        if not screen_locked and idle_seconds < IDLE_THRESHOLD_SEC and not self.manual_locked:
            self.active_seconds_today += effective_delta

        # 4. Suy dẫn động thời gian còn lại từ Sổ cái bất biến:
        #    remaining_sec = max(0, base_quota_sec + sum(adjustments_today) - used_sec)
        is_weekend = trusted_local.weekday() >= 5
        base_quota_min = int(
            policy.get("weekend_quota_min", 120) if is_weekend else policy.get("weekday_quota_min", 90)
        )
        base_quota_sec = max(0, base_quota_min * 60)
        adjustments_sec = self.adjustments_seconds_today(day_ord)
        quota_seconds = max(0, base_quota_sec + adjustments_sec)
        active_int = int(self.active_seconds_today)
        remaining_sec = max(0, base_quota_sec + adjustments_sec - active_int)
        if remaining_sec > 0:
            self._grace_started_mono = None

        # 5. Kiểm tra chế độ tạm nghỉ 2 giờ của phụ huynh
        pause_until = self.pause_until_utc
        if pause_until is None and policy.get("pause_until"):
            try:
                pause_until = datetime.fromisoformat(str(policy["pause_until"]))
                if pause_until.tzinfo is None:
                    pause_until = pause_until.replace(tzinfo=timezone.utc)
            except ValueError:
                pause_until = None
        is_paused = pause_until is not None and trusted_utc < pause_until

        # 6. Kiểm tra chế độ ngoại tuyến quá 7 ngày (hybrid fail-open cho lịch giờ)
        grace_days = int(policy.get("offline_policy_grace_days", OFFLINE_POLICY_GRACE_DAYS))
        offline_days = (now_mono - self._last_server_sync_mono) / 86400.0
        offline_relaxed = offline_days > grace_days

        # 7. Cảnh báo mốc 10 / 5 / 1 phút
        warning_min: int | None = None
        if not is_paused and remaining_sec > 0:
            for threshold in WARNING_THRESHOLDS_MIN:
                if remaining_sec <= threshold * 60 and threshold not in self._warned_thresholds:
                    self._warned_thresholds.add(threshold)
                    warning_min = threshold
                    break

        # 8. Đánh giá điều kiện khóa (Manual lock / Lịch 7x48 / Hết quota + 60s ân hạn lưu bài)
        should_lock = False
        lock_reason: str | None = None
        in_grace = False
        grace_remaining = 0

        if self.manual_locked:
            should_lock = True
            lock_reason = self.manual_lock_reason or "Bố/Mẹ đã tạm khóa máy tính lúc này."
        elif not is_paused:
            has_sched_override = (
                self._schedule_override_until_utc is not None
                and trusted_utc < self._schedule_override_until_utc
            )
            schedule_allowed = (
                True
                if (offline_relaxed or has_sched_override)
                else evaluate_schedule_7x48(policy.get("schedule_matrix"), trusted_local)
            )
            if not schedule_allowed:
                should_lock = True
                lock_reason = "Bây giờ là khung giờ nghỉ ngơi theo lịch tuần của Bố/Mẹ."
            elif remaining_sec == 0:
                # Kể cả khi phụ huynh giảm hạn mức xuống thấp hơn used_sec giữa ngày -> luôn cho 60s ân hạn lưu bài (F1)
                if self._grace_started_mono is None:
                    self._grace_started_mono = now_mono
                grace_elapsed = now_mono - self._grace_started_mono
                if grace_elapsed < self.grace_save_work_sec:
                    in_grace = True
                    grace_remaining = max(1, int(self.grace_save_work_sec - grace_elapsed))
                else:
                    should_lock = True
                    lock_reason = "Em đã dùng hết thời gian máy tính hôm nay. Hẹn gặp lại ngày mai nhé!"

        return TickResult(
            active_seconds_today=active_int,
            quota_seconds_today=quota_seconds,
            remaining_seconds=remaining_sec,
            warning_minutes=warning_min,
            in_grace_period=in_grace,
            grace_remaining_sec=grace_remaining,
            should_lock=should_lock,
            lock_reason=lock_reason,
            clock_tamper_detected=clock_tamper,
            offline_grace_relaxed=offline_relaxed,
        )
