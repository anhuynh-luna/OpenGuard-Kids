"""5 Kịch bản Integration Tests bắt buộc (Gate 6) + Kiểm chứng bộ 60 tên miền chuẩn (0% FP, >=95% block)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from agent.service.cache import LocalCacheDB
from agent.service.dns_proxy import DNSDecisionEngine
from agent.service.enforcer import OGKAgentEnforcer, default_policy_dict
from server.app.core.config import settings
from server.app.core.db import create_ogk_engine, get_db
from server.app.core.rate_limit import rate_limiter
from server.app.main import create_app
from server.app.models import AuditLog, Base, ChildRequest, Event
from server.app.services.seed_domains import SAFE_DOMAIN_CATALOG


@pytest.fixture()
def e2e_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rate_limiter.reset()
    monkeypatch.setattr(settings, "dev_http", True)

    db_file = tmp_path / "e2e_server.db"
    eng = create_ogk_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(eng)
    TestSessionLocal = sessionmaker(
        bind=eng, autocommit=False, autoflush=False, expire_on_commit=False, class_=Session
    )

    app = create_app()
    app.state.session_factory = TestSessionLocal

    def _override_get_db():
        db = TestSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db

    with TestClient(app) as client:
        yield client, TestSessionLocal, tmp_path

    eng.dispose()


def _setup_enrolled_family(client: TestClient, tmp_path: Path):
    """Tạo phụ huynh, trẻ và ghép đôi thành công 1 Agent với LocalCacheDB riêng."""
    assert (
        client.post(
            "/api/v1/auth/register",
            json={
                "email": "e2e_parent@ogk.local",
                "display_name": "Mẹ Hương",
                "password": "StrongE2EPass#2026",
            },
        ).status_code
        == 201
    )
    csrf = client.post(
        "/api/v1/auth/login",
        json={"email": "e2e_parent@ogk.local", "password": "StrongE2EPass#2026"},
    ).json()["csrf_token"]
    p_headers = {"X-CSRF-Token": csrf}

    child_id = client.post(
        "/api/v1/children",
        json={"name": "Bé Khoa", "age_group": "6-11", "child_view_pin": "2468"},
        headers=p_headers,
    ).json()["id"]

    code = client.post(
        "/api/v1/enroll/code",
        json={"child_id": child_id, "consent_confirmed": True},
        headers=p_headers,
    ).json()["code"]

    enroll = client.post(
        "/api/v1/enroll",
        json={
            "pairing_code": code,
            "device_name": "PC-BEKHOA",
            "os_version": "Windows 11 23H2",
            "device_fingerprint": "fp-e2e-bekhoa-001",
        },
    ).json()

    cache = LocalCacheDB(tmp_path / "agent_cache.db")
    enforcer = OGKAgentEnforcer(
        cache=cache,
        device_id=enroll["device_id"],
        child_id=enroll["child_id"],
        policy_hmac_key=enroll["policy_hmac_key"],
        lock_workstation_fn=lambda: None,
    )
    assert enforcer.apply_signed_policy(
        enroll["signed_policy"]["policy"],
        enroll["signed_policy"]["hmac_signature"],
    )
    dev_headers = {"Authorization": f"Bearer {enroll['access_token']}"}
    return {
        "child_id": child_id,
        "device_id": enroll["device_id"],
        "access_token": enroll["access_token"],
        "p_headers": p_headers,
        "dev_headers": dev_headers,
        "cache": cache,
        "enforcer": enforcer,
    }


def test_scenario_1_e2e_enrollment_and_policy_sync(e2e_env) -> None:
    """Scenario 1: Enrollment (NĐ 13/2023) -> tải policy ký HMAC -> phụ huynh đổi luật -> Agent cập nhật."""
    client, _, tmp_path = e2e_env
    ctx = _setup_enrolled_family(client, tmp_path)
    try:
        enforcer: OGKAgentEnforcer = ctx["enforcer"]
        assert enforcer.policy["version"] == 1

        # Phụ huynh cập nhật chính sách lên v2 (60 phút ngày thường)
        r_put = client.put(
            f"/api/v1/children/{ctx['child_id']}/policy",
            json={"weekday_quota_min": 60, "weekend_quota_min": 100},
            headers=ctx["p_headers"],
        )
        assert r_put.status_code == 200
        assert r_put.json()["version"] == 2

        # Agent gửi Heartbeat -> phát hiện có phiên bản mới (latest_policy_version=2)
        hb = client.post(
            "/api/v1/heartbeat",
            json={
                "policy_version": enforcer.policy["version"],
                "active_seconds_today": 10,
                "monotonic_uptime_sec": 60.0,
                "local_wall_utc": datetime.now(timezone.utc).isoformat(),
                "tray_ui_alive": True,
                "agent_status": "online",
            },
            headers=ctx["dev_headers"],
        ).json()
        assert hb["policy_update_required"] is True
        assert hb["latest_policy_version"] == 2

        # Agent kéo chính sách mới, xác minh HMAC & áp dụng vào cache.db
        signed = client.get(
            f"/api/v1/policy/{ctx['device_id']}", headers=ctx["dev_headers"]
        ).json()
        assert enforcer.apply_signed_policy(signed["policy"], signed["hmac_signature"]) is True
        assert enforcer.policy["version"] == 2
        assert enforcer.policy["weekday_quota_min"] == 60
    finally:
        ctx["cache"].close()


def test_scenario_2_quota_3min_warning_grace_and_lock(tmp_path: Path) -> None:
    """Scenario 2: Quota 3 phút -> cảnh báo 1 phút -> hết giờ vào ân hạn 60s -> khóa phiên."""
    mono = [1000.0]
    wall = [datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)]
    locked_called = [0]

    cache = LocalCacheDB(tmp_path / "s2_cache.db")
    try:
        enforcer = OGKAgentEnforcer(
            cache=cache,
            monotonic_fn=lambda: mono[0],
            wall_utc_fn=lambda: wall[0],
            lock_workstation_fn=lambda: locked_called.__setitem__(0, locked_called[0] + 1),
        )
        enforcer.policy["weekday_quota_min"] = 3  # 180s

        # 120s trôi qua -> còn 60s -> cảnh báo 1 phút
        mono[0] += 120.0
        wall[0] += timedelta(seconds=120)
        enforcer.record_tray_heartbeat(idle_seconds=0.0, tray_visible=True)
        t1 = enforcer.step_once()
        assert t1 is not None and t1.remaining_seconds == 60

        # Thêm 60s -> hết quota -> vào ân hạn 60 giây lưu bài
        mono[0] += 60.0
        wall[0] += timedelta(seconds=60)
        enforcer.record_tray_heartbeat(idle_seconds=0.0, tray_visible=True)
        t2 = enforcer.step_once()
        assert t2 is not None and t2.in_grace_period is True
        assert locked_called[0] == 0

        # Thêm 61s -> hết ân hạn -> khóa phiên
        mono[0] += 61.0
        wall[0] += timedelta(seconds=61)
        enforcer.record_tray_heartbeat(idle_seconds=0.0, tray_visible=True)
        t3 = enforcer.step_once()
        assert t3 is not None and t3.should_lock is True
        assert locked_called[0] == 1
    finally:
        cache.close()


def test_scenario_3_child_extra_time_request_and_ws_add_time(e2e_env) -> None:
    """Scenario 3 (NT3): Trẻ xin thêm 15p -> Phụ huynh duyệt -> WS đẩy ADD_TIME <5s -> tăng quota + Audit Log."""
    client, session_factory, tmp_path = e2e_env
    ctx = _setup_enrolled_family(client, tmp_path)
    try:
        enforcer: OGKAgentEnforcer = ctx["enforcer"]
        with client.websocket_connect(
            f"/api/v1/ws/device/{ctx['device_id']}?token={ctx['access_token']}"
        ) as ws_conn:
            # Trẻ gửi yêu cầu xin thêm 15 phút
            req = client.post(
                "/api/v1/requests",
                json={
                    "request_type": "extra_time",
                    "requested_minutes": 15,
                    "child_note": "Con xin thêm 15 phút làm bài trên OLM",
                },
                headers=ctx["dev_headers"],
            )
            assert req.status_code == 201
            req_id = req.json()["id"]

            # Phụ huynh duyệt
            res = client.post(
                f"/api/v1/requests/{req_id}/resolve",
                json={"decision": "approved", "granted_minutes": 15, "parent_reply": "Mẹ đồng ý!"},
                headers=ctx["p_headers"],
            )
            assert res.status_code == 200

            # Agent nhận ngay qua WebSocket & thực thi ADD_TIME
            frame = ws_conn.receive_json()
            assert frame["command_type"] == "ADD_TIME"
            enforcer.handle_command(frame["command_type"], frame["payload"])
            assert enforcer.tracker.extra_minutes_today == 15

            # Agent gửi ACK
            ws_conn.send_json({"kind": "ack", "command_id": frame["command_id"]})
            assert ws_conn.receive_json()["kind"] == "ack_confirmed"

        # Xác nhận Audit Log NT5 đã ghi nhận cho trẻ xem
        with session_factory() as db:
            audits = db.scalars(select(AuditLog).where(AuditLog.child_id == ctx["child_id"])).all()
            assert any("15 phút" in a.summary_for_child for a in audits)
    finally:
        ctx["cache"].close()


def test_scenario_4_offline_queue_and_idempotent_batch_sync(e2e_env) -> None:
    """Scenario 4 (M5): Ngoại tuyến ghi cache.db -> bật lại server -> đồng bộ lô 2 lần không đếm trùng."""
    client, session_factory, tmp_path = e2e_env
    ctx = _setup_enrolled_family(client, tmp_path)
    try:
        cache: LocalCacheDB = ctx["cache"]
        # Giả lập giai đoạn mất mạng: Agent xếp 3 sự kiện vào cache.db cục bộ
        for dom in ("olm.vn", "khanacademy.org", "vio.edu.vn"):
            cache.enqueue_event(
                device_id=ctx["device_id"],
                child_id=ctx["child_id"],
                event_type="domain_query",
                subject=dom,
                duration_sec=20,
            )
        unsynced = cache.get_unsynced_events(limit=100)
        assert len(unsynced) == 3

        # Mạng phục hồi: gửi lô lần 1 (thành công 3/3) và giả lập retry mạng gửi lại lần 2 (0 trùng)
        r1 = client.post("/api/v1/events/batch", json={"events": unsynced}, headers=ctx["dev_headers"])
        r2 = client.post("/api/v1/events/batch", json={"events": unsynced}, headers=ctx["dev_headers"])
        assert r1.status_code == 200 and r1.json()["inserted"] == 3
        assert r2.status_code == 200 and r2.json()["inserted"] == 0
        assert r2.json()["duplicates_ignored"] == 3

        cache.mark_events_synced([e["idempotency_key"] for e in unsynced])
        assert len(cache.get_unsynced_events()) == 0

        with session_factory() as db:
            total = len(db.scalars(select(Event).where(Event.child_id == ctx["child_id"])).all())
            assert total == 3
    finally:
        ctx["cache"].close()


def test_scenario_5_delete_all_child_data_server_and_agent_wipe(e2e_env) -> None:
    """Scenario 5 (NĐ 13/2023): Xóa toàn bộ dữ liệu trên Server + WS đẩy WIPE_LOCAL_CACHE xóa sạch cache.db."""
    client, session_factory, tmp_path = e2e_env
    ctx = _setup_enrolled_family(client, tmp_path)
    try:
        cache: LocalCacheDB = ctx["cache"]
        enforcer: OGKAgentEnforcer = ctx["enforcer"]

        # Tạo dữ liệu trên cả Agent cache.db và Server DB
        cache.enqueue_event(
            device_id=ctx["device_id"],
            child_id=ctx["child_id"],
            event_type="domain_query",
            subject="olm.vn",
            duration_sec=30,
        )
        client.post(
            "/api/v1/events/batch",
            json={"events": cache.get_unsynced_events()},
            headers=ctx["dev_headers"],
        )
        client.post(
            "/api/v1/requests",
            json={"request_type": "extra_time", "requested_minutes": 10, "child_note": "Xin 10p"},
            headers=ctx["dev_headers"],
        )
        assert cache.count_events() == 1

        with client.websocket_connect(
            f"/api/v1/ws/device/{ctx['device_id']}?token={ctx['access_token']}"
        ) as ws_conn:
            r_del = client.delete(f"/api/v1/children/{ctx['child_id']}/data", headers=ctx["p_headers"])
            assert r_del.status_code == 200
            assert r_del.json()["deleted_events"] == 1
            assert r_del.json()["deleted_requests"] == 1

            frame = ws_conn.receive_json()
            assert frame["command_type"] == "WIPE_LOCAL_CACHE"
            enforcer.handle_command(frame["command_type"], frame["payload"])
            assert cache.count_events() == 0

        with session_factory() as db:
            assert len(db.scalars(select(Event).where(Event.child_id == ctx["child_id"])).all()) == 0
            assert len(db.scalars(select(ChildRequest).where(ChildRequest.child_id == ctx["child_id"])).all()) == 0
    finally:
        ctx["cache"].close()


def test_standard_60_domain_accuracy_zero_false_positive_and_high_block_rate() -> None:
    """Kiểm chứng bộ chuẩn 60 tên miền: 0% dương tính giả trên 20 miền giáo dục & >=95% chặn mục tiêu."""
    catalog = {entry.domain: entry.category for entry in SAFE_DOMAIN_CATALOG}
    engine = DNSDecisionEngine(domain_catalog=catalog)
    policy = default_policy_dict()

    # 20 tên miền giáo dục -> BẮT BUỘC 0% false positive
    edu_20 = [e.domain for e in SAFE_DOMAIN_CATALOG if e.category == "education"][:20]
    assert len(edu_20) == 20
    false_positives = [d for d in edu_20 if engine.evaluate(d, policy).action in ("BLOCK", "NXDOMAIN")]
    assert false_positives == [], f"Phát hiện dương tính giả trên miền giáo dục: {false_positives}"

    # Các mục tiêu cần chặn: 8 mạng xã hội + 5 DoH endpoints + 10 blocked-sim-01..10.example
    social_8 = [e.domain for e in SAFE_DOMAIN_CATALOG if e.category == "social"][:8]
    doh_5 = [
        "dns.google",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.quad9.net",
        "doh.opendns.com",
    ]
    sim_10 = [f"blocked-sim-{i:02d}.example" for i in range(1, 11)]
    targets = social_8 + doh_5 + sim_10
    blocked = [d for d in targets if engine.evaluate(d, policy).action in ("BLOCK", "NXDOMAIN")]
    block_rate = len(blocked) / len(targets)
    assert block_rate >= 0.95, f"Tỷ lệ chặn {block_rate:.2%} < 95%"
