"""Bộ nhớ đệm SQLite WAL cục bộ (%ProgramData%\\OGK\\cache.db) cho chế độ ngoại tuyến (M5)."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent.shared.constants import AGENT_PROGRAMDATA_DIR
from agent.shared.crypto import dpapi_protect, dpapi_unprotect


class LocalCacheDB:
    """Lưu trữ chính sách đã xác minh HMAC, hàng đợi sự kiện NT2 ngoại tuyến & trạng thái Agent."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        if db_path is None:
            path = Path(AGENT_PROGRAMDATA_DIR) / "cache.db"
        else:
            path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS cached_policy (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    version INTEGER NOT NULL,
                    policy_json TEXT NOT NULL,
                    hmac_signature TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            # NT2: Chỉ lưu đúng 7 trường nghiệp vụ + idempotency_key + synced
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS event_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    ts TEXT NOT NULL,
                    device_id INTEGER NOT NULL,
                    child_id INTEGER NOT NULL,
                    type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    duration_sec INTEGER NOT NULL DEFAULT 0,
                    policy_id INTEGER,
                    synced INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            # Sổ cái điều chỉnh thời gian bất biến (Append-Only Time Ledger — chống ghi đè khi undo/offline)
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS time_ledger (
                    entry_id TEXT PRIMARY KEY,
                    date_ordinal INTEGER NOT NULL,
                    delta_sec INTEGER NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    ref_entry_id TEXT,
                    created_at TEXT NOT NULL
                );
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS ix_time_ledger_date ON time_ledger(date_ordinal);"
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # State & DPAPI-protected secrets
    # ------------------------------------------------------------------

    def set_state(self, key: str, value: str, *, protect_dpapi: bool = False) -> None:
        stored = dpapi_protect(value) if protect_dpapi else value
        with self._lock:
            self._conn.execute(
                "INSERT INTO agent_state(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, stored),
            )
            self._conn.commit()

    def get_state(self, key: str, *, unprotect_dpapi: bool = False) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM agent_state WHERE key = ?", (key,)
            ).fetchone()
        if row is None:
            return None
        val = str(row["value"])
        return dpapi_unprotect(val) if unprotect_dpapi else val

    # ------------------------------------------------------------------
    # Cached Policy
    # ------------------------------------------------------------------

    def save_policy(self, policy: dict[str, Any], hmac_signature: str) -> None:
        version = int(policy.get("version", 1))
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO cached_policy(id, version, policy_json, hmac_signature, updated_at)
                VALUES (1, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    version=excluded.version,
                    policy_json=excluded.policy_json,
                    hmac_signature=excluded.hmac_signature,
                    updated_at=excluded.updated_at
                """,
                (version, json.dumps(policy, ensure_ascii=False), hmac_signature, now_iso),
            )
            self._conn.commit()

    def load_policy(self) -> tuple[dict[str, Any], str] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT policy_json, hmac_signature FROM cached_policy WHERE id = 1"
            ).fetchone()
        if row is None:
            return None
        return json.loads(str(row["policy_json"])), str(row["hmac_signature"])

    # ------------------------------------------------------------------
    # Offline Event Queue (NT2 + Idempotency Key)
    # ------------------------------------------------------------------

    def enqueue_event(
        self,
        *,
        device_id: int,
        child_id: int,
        event_type: str,
        subject: str,
        duration_sec: int = 0,
        policy_id: int | None = None,
        ts_utc: datetime | None = None,
        idempotency_key: str | None = None,
    ) -> str:
        key = idempotency_key or str(uuid.uuid4())
        ts_iso = (ts_utc or datetime.now(timezone.utc)).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO event_queue
                    (idempotency_key, ts, device_id, child_id, type, subject, duration_sec, policy_id, synced)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (key, ts_iso, device_id, child_id, event_type, subject, max(0, int(duration_sec)), policy_id),
            )
            self._conn.commit()
        return key

    def get_unsynced_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT idempotency_key, ts, device_id, child_id, type, subject, duration_sec, policy_id
                FROM event_queue
                WHERE synced = 0
                ORDER BY id ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def mark_events_synced(self, idempotency_keys: list[str]) -> int:
        if not idempotency_keys:
            return 0
        placeholders = ",".join("?" for _ in idempotency_keys)
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE event_queue SET synced = 1 WHERE idempotency_key IN ({placeholders})",
                idempotency_keys,
            )
            self._conn.commit()
            return int(cur.rowcount or 0)

    def wipe_all_events(self) -> int:
        """Xóa sạch hàng đợi sự kiện cục bộ khi nhận lệnh WIPE_LOCAL_CACHE (NĐ 13/2023)."""
        with self._lock:
            cur = self._conn.execute("DELETE FROM event_queue")
            self._conn.commit()
            return int(cur.rowcount or 0)

    def count_events(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM event_queue").fetchone()
        return int(row["cnt"]) if row else 0

    # ------------------------------------------------------------------
    # Append-Only Time Adjustment Ledger (Bất biến, không bao giờ ghi đè used_sec)
    # ------------------------------------------------------------------

    def append_time_ledger_entry(
        self,
        *,
        date_ordinal: int,
        delta_sec: int,
        reason: str = "",
        entry_id: str | None = None,
        ref_entry_id: str | None = None,
        created_at_utc: datetime | None = None,
    ) -> dict[str, Any]:
        eid = (entry_id or str(uuid.uuid4())).strip()
        ts_iso = (created_at_utc or datetime.now(timezone.utc)).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO time_ledger
                    (entry_id, date_ordinal, delta_sec, reason, ref_entry_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (eid, int(date_ordinal), int(delta_sec), str(reason or "")[:300], ref_entry_id, ts_iso),
            )
            self._conn.commit()
        return {
            "entry_id": eid,
            "date_ordinal": int(date_ordinal),
            "delta_sec": int(delta_sec),
            "reason": str(reason or "")[:300],
            "ref_entry_id": ref_entry_id,
            "created_at": ts_iso,
        }

    def get_time_ledger_entries(self, date_ordinal: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT entry_id, date_ordinal, delta_sec, reason, ref_entry_id, created_at
                FROM time_ledger
                WHERE date_ordinal = ?
                ORDER BY rowid ASC
                """,
                (int(date_ordinal),),
            ).fetchall()
        return [dict(r) for r in rows]

    def sum_time_ledger_delta_sec(self, date_ordinal: int) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(delta_sec), 0) AS total FROM time_ledger WHERE date_ordinal = ?",
                (int(date_ordinal),),
            ).fetchone()
        return int(row["total"]) if row else 0
