"""Kiểm thử nghiệm thu Giai đoạn 1 (Gate 1): SQLite WAL, 11 bảng, NT2, NT6, 200+ miền an toàn, Alembic."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from pydantic import ValidationError
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from server.app.core.config import SERVER_DIR
from server.app.core.constants import NT6_PERMANENT_ALLOWLIST, VALID_DOMAIN_CATEGORIES
from server.app.core.db import create_ogk_engine
from server.app.models import Base, Child, Device, DomainCatalog, Event, Policy, User
from server.app.schemas.event import EventIn, extract_etld_plus_one
from server.app.services.seed_demo import run_all_seeds
from server.app.services.seed_domains import SAFE_DOMAIN_CATALOG, seed_domain_catalog


EXPECTED_TABLES = {
    "users",
    "children",
    "devices",
    "pairing_codes",
    "policies",
    "domain_catalog",
    "events",
    "child_requests",
    "device_commands",
    "audit_logs",
    "sessions",
}


def test_sqlite_wal_and_foreign_keys_enabled(tmp_path: Path) -> None:
    db_file = tmp_path / "wal_check.db"
    eng = create_ogk_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        with eng.connect() as conn:
            journal_mode = conn.execute(text("PRAGMA journal_mode;")).scalar_one()
            fk_enabled = conn.execute(text("PRAGMA foreign_keys;")).scalar_one()
        assert str(journal_mode).lower() == "wal"
        assert int(fk_enabled) == 1
    finally:
        eng.dispose()


def test_alembic_upgrade_and_downgrade_roundtrip(tmp_path: Path) -> None:
    db_file = tmp_path / "alembic_roundtrip.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    alembic_cfg = Config(str(SERVER_DIR / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(SERVER_DIR / "alembic"))
    alembic_cfg.cmd_opts = type("CmdOpts", (), {"x": [f"db_url={db_url}"]})()

    command.upgrade(alembic_cfg, "head")

    eng = create_ogk_engine(db_url)
    try:
        tables = set(inspect(eng).get_table_names())
        assert EXPECTED_TABLES.issubset(tables)
    finally:
        eng.dispose()

    command.downgrade(alembic_cfg, "base")

    eng = create_ogk_engine(db_url)
    try:
        tables_after = set(inspect(eng).get_table_names())
        assert EXPECTED_TABLES.isdisjoint(tables_after)
    finally:
        eng.dispose()


def test_event_schema_nt2_minimisation() -> None:
    # Kiểm tra bảng ORM `events` chỉ có đúng 7 trường nghiệp vụ NT2 + 2 khóa kỹ thuật
    columns = set(Event.__table__.columns.keys())
    assert columns == {
        "id",
        "idempotency_key",
        "ts",
        "device_id",
        "child_id",
        "type",
        "subject",
        "duration_sec",
        "policy_id",
    }

    # Chuẩn hóa subdomain -> eTLD+1 (kể cả hậu tố 2 cấp .edu.vn)
    assert extract_etld_plus_one("vi.khanacademy.org") == "khanacademy.org"
    assert extract_etld_plus_one("portal.vio.edu.vn") == "vio.edu.vn"

    valid = EventIn(
        idempotency_key="11111111-2222-3333-4444-555555555555",
        ts=datetime.now(timezone.utc),
        device_id=1,
        child_id=1,
        type="domain_query",
        subject="sub.khanacademy.org",
        duration_sec=15,
        policy_id=1,
    )
    assert valid.subject == "khanacademy.org"

    # Từ chối full URL / path / query string
    with pytest.raises(ValidationError):
        EventIn(
            idempotency_key="11111111-2222-3333-4444-555555555556",
            ts=datetime.now(timezone.utc),
            device_id=1,
            child_id=1,
            type="domain_query",
            subject="https://khanacademy.org/math?q=secret",
            duration_sec=10,
        )

    # Từ chối trường dư thừa (ví dụ window_title / keystrokes)
    with pytest.raises(ValidationError):
        EventIn(
            idempotency_key="11111111-2222-3333-4444-555555555557",
            ts=datetime.now(timezone.utc),
            device_id=1,
            child_id=1,
            type="app_start",
            subject="chrome.exe",
            duration_sec=0,
            window_title="Secret tab",  # type: ignore[call-arg]
        )

    # Từ chối loại sự kiện ngoài 9 loại hợp lệ
    with pytest.raises(ValidationError):
        EventIn(
            idempotency_key="11111111-2222-3333-4444-555555555558",
            ts=datetime.now(timezone.utc),
            device_id=1,
            child_id=1,
            type="screenshot_taken",  # type: ignore[arg-type]
            subject="screen.png",
            duration_sec=0,
        )


def test_seed_catalog_200_plus_safe_domains_and_nt6(tmp_path: Path) -> None:
    assert len(SAFE_DOMAIN_CATALOG) >= 200
    domains = [entry.domain for entry in SAFE_DOMAIN_CATALOG]
    assert len(domains) == len(set(domains)), "Danh mục seed không được có tên miền trùng lặp."

    categories = {entry.category for entry in SAFE_DOMAIN_CATALOG}
    assert categories == set(VALID_DOMAIN_CATEGORIES)

    # CẤM 4: Nhóm inappropriate chỉ được chứa tên miền mô phỏng .example / .test
    inappropriate = [e.domain for e in SAFE_DOMAIN_CATALOG if e.category == "inappropriate"]
    assert len(inappropriate) >= 30
    assert all(d.endswith(".example") or d.endswith(".test") for d in inappropriate)

    # NT6: tongdai111.vn và các cổng bắt buộc phải được đánh dấu is_permanent_allow=True
    permanent = {e.domain for e in SAFE_DOMAIN_CATALOG if e.is_permanent_allow}
    assert NT6_PERMANENT_ALLOWLIST.issubset(permanent)
    assert "tongdai111.vn" in permanent

    # Kiểm tra nạp idempotent vào SQLite WAL
    db_file = tmp_path / "seed_test.db"
    eng = create_ogk_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        Base.metadata.create_all(eng)
        with Session(eng) as db:
            first_count = seed_domain_catalog(db)
            second_count = seed_domain_catalog(db)
            total_in_db = len(db.scalars(select(DomainCatalog)).all())
            assert first_count == len(SAFE_DOMAIN_CATALOG)
            assert second_count == 0
            assert total_in_db >= 200

            # Kiểm tra nạp gia đình demo và tính idempotent
            demo1 = run_all_seeds(db)
            demo2 = run_all_seeds(db)
            assert demo1["parent_id"] == demo2["parent_id"]
            assert demo1["child_id"] == demo2["child_id"]
            assert demo2["inserted_domains"] == 0
    finally:
        eng.dispose()


def test_event_idempotency_key_unique_constraint(tmp_path: Path) -> None:
    db_file = tmp_path / "idempotency_test.db"
    eng = create_ogk_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        Base.metadata.create_all(eng)
        with Session(eng) as db:
            parent = User(email="p@ogk.local", display_name="Parent", password_hash="hash", role="parent")
            db.add(parent)
            db.flush()
            child = Child(parent_id=parent.id, name="Child", age_group="6-11")
            db.add(child)
            db.flush()
            device = Device(
                child_id=child.id,
                parent_id=parent.id,
                device_name="PC-Child",
                os_version="Windows 11",
                fingerprint_hash="fp-abc-123",
                policy_hmac_secret_enc="enc-secret",
                consent_at=datetime.now(timezone.utc),
                consent_ip="127.0.0.1",
            )
            db.add(device)
            policy = Policy(child_id=child.id, version=1)
            db.add(policy)
            db.flush()

            ev1 = Event(
                idempotency_key="dup-key-0001",
                ts=datetime.now(timezone.utc),
                device_id=device.id,
                child_id=child.id,
                type="domain_query",
                subject="olm.vn",
                duration_sec=30,
                policy_id=policy.id,
            )
            db.add(ev1)
            db.commit()

            ev2 = Event(
                idempotency_key="dup-key-0001",
                ts=datetime.now(timezone.utc),
                device_id=device.id,
                child_id=child.id,
                type="domain_query",
                subject="olm.vn",
                duration_sec=30,
                policy_id=policy.id,
            )
            db.add(ev2)
            with pytest.raises(IntegrityError):
                db.commit()
    finally:
        eng.dispose()
