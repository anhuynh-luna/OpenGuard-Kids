"""Bộ kiểm thử Giai đoạn 2 (Gate 2): Bảo mật F5 & Giao thức phân tán OGK-Server."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from server.app.core.config import settings
from server.app.core.db import create_ogk_engine, get_db
from server.app.core.rate_limit import rate_limiter
from server.app.core.security import (
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    verify_policy_signature,
)
from server.app.main import create_app
from server.app.models import Base, Event
from server.app.services.retention_90d import purge_expired_data
from server.certs.gen_lab_certs import generate_lab_certificates


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Tạo FastAPI app + SQLite WAL tách biệt cho từng test."""
    rate_limiter.reset()
    monkeypatch.setattr(settings, "dev_http", True)

    db_file = tmp_path / "stage2_test.db"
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
        yield client, TestSessionLocal

    eng.dispose()


def _register_and_login(
    client: TestClient,
    email: str,
    password: str,
    display_name: str = "Phụ huynh A",
) -> tuple[str, dict[str, str]]:
    r_reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "display_name": display_name, "password": password},
    )
    assert r_reg.status_code == 201, r_reg.text

    r_login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r_login.status_code == 200, r_login.text
    csrf = r_login.json()["csrf_token"]
    return csrf, {"X-CSRF-Token": csrf}


def test_argon2id_password_policy_and_lockout(test_env) -> None:
    client, _ = test_env

    # Từ chối mật khẩu < 10 ký tự
    r_short = client.post(
        "/api/v1/auth/register",
        json={"email": "short@ogk.local", "display_name": "Test", "password": "short123"},
    )
    assert r_short.status_code == 422

    # Đăng ký hợp lệ
    r_ok = client.post(
        "/api/v1/auth/register",
        json={
            "email": "parent1@ogk.local",
            "display_name": "Phụ huynh 1",
            "password": "StrongPassword#2026",
        },
    )
    assert r_ok.status_code == 201

    # 4 lần sai -> 401; lần thứ 5 -> 429 khóa 15 phút
    for _ in range(4):
        r_fail = client.post(
            "/api/v1/auth/login",
            json={"email": "parent1@ogk.local", "password": "WrongPassword#123"},
        )
        assert r_fail.status_code == 401

    r_lock = client.post(
        "/api/v1/auth/login",
        json={"email": "parent1@ogk.local", "password": "WrongPassword#123"},
    )
    assert r_lock.status_code == 429

    # Kể cả nhập đúng mật khẩu khi đang bị khóa vẫn trả 429
    r_still_locked = client.post(
        "/api/v1/auth/login",
        json={"email": "parent1@ogk.local", "password": "StrongPassword#2026"},
    )
    assert r_still_locked.status_code == 429


def test_cookie_csrf_protection_and_server_side_logout(test_env) -> None:
    client, _ = test_env
    _, headers = _register_and_login(client, "csrf@ogk.local", "StrongPassword#2026")

    # Cookie phải chứa HttpOnly và SameSite=lax
    r_login = client.post(
        "/api/v1/auth/login",
        json={"email": "csrf@ogk.local", "password": "StrongPassword#2026"},
    )
    set_cookie = r_login.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie
    assert "max-age=43200" in set_cookie
    headers = {"X-CSRF-Token": r_login.json()["csrf_token"]}

    # Thiếu CSRF token khi POST -> 403
    r_no_csrf = client.post("/api/v1/children", json={"name": "Bé Na", "age_group": "6-11"})
    assert r_no_csrf.status_code == 403

    # Sai CSRF token -> 403
    r_bad_csrf = client.post(
        "/api/v1/children",
        json={"name": "Bé Na", "age_group": "6-11"},
        headers={"X-CSRF-Token": "forged-token"},
    )
    assert r_bad_csrf.status_code == 403

    # Đúng CSRF token -> 201
    r_ok = client.post(
        "/api/v1/children",
        json={"name": "Bé Na", "age_group": "6-11"},
        headers=headers,
    )
    assert r_ok.status_code == 201

    # Lưu cookie cũ trước khi đăng xuất để kiểm tra server-side revocation
    old_cookie = client.cookies.get(settings.session_cookie_name)
    r_logout = client.post("/api/v1/auth/logout", headers=headers)
    assert r_logout.status_code == 200

    # Dùng lại cookie cũ sau khi logout -> 401
    client.cookies.set(settings.session_cookie_name, old_cookie or "")
    r_after = client.get("/api/v1/auth/me")
    assert r_after.status_code == 401


def test_aes_gcm_roundtrip_no_hardcoded_key() -> None:
    secret_plain = "super-sensitive-policy-hmac-secret-2026"
    enc1 = encrypt_aes_gcm(secret_plain)
    enc2 = encrypt_aes_gcm(secret_plain)
    assert enc1 != enc2  # Nonce 12 bytes ngẫu nhiên mỗi lần mã hóa
    assert decrypt_aes_gcm(enc1) == secret_plain
    assert decrypt_aes_gcm(enc2) == secret_plain


def test_idor_prevention_and_child_view_readonly(test_env) -> None:
    client, _ = test_env

    # Phụ huynh A tạo trẻ A kèm mã PIN child-view
    _, headers_a = _register_and_login(client, "parent_a@ogk.local", "ParentAPassword#2026", "Mẹ A")
    r_child_a = client.post(
        "/api/v1/children",
        json={"name": "Bé An", "age_group": "6-11", "child_view_pin": "1357"},
        headers=headers_a,
    )
    assert r_child_a.status_code == 201
    child_a_id = r_child_a.json()["id"]

    # Đăng nhập Phụ huynh B (trên cùng client, cookie mới thay thế cookie A)
    _, headers_b = _register_and_login(client, "parent_b@ogk.local", "ParentBPassword#2026", "Bố B")

    # Phụ huynh B cố xem báo cáo, audit, sửa policy hoặc tạo mã ghép cho trẻ của A -> 404
    assert client.get(f"/api/v1/reports/{child_a_id}").status_code == 404
    assert client.get(f"/api/v1/audit/{child_a_id}").status_code == 404
    assert (
        client.put(
            f"/api/v1/children/{child_a_id}/policy",
            json={"weekday_quota_min": 10, "weekend_quota_min": 10},
            headers=headers_b,
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/api/v1/enroll/code",
            json={"child_id": child_a_id, "consent_confirmed": True},
            headers=headers_b,
        ).status_code
        == 404
    )

    # Đăng nhập chế độ child-view cho Bé An
    r_cv = client.post(
        "/api/v1/auth/child-view",
        json={"child_id": child_a_id, "pin": "1357"},
    )
    assert r_cv.status_code == 200
    cv_headers = {"X-CSRF-Token": r_cv.json()["csrf_token"]}

    # child-view xem được báo cáo & audit log của chính mình (NT5)
    assert client.get(f"/api/v1/reports/{child_a_id}").status_code == 200
    assert client.get(f"/api/v1/audit/{child_a_id}").status_code == 200

    # child-view bị chặn 403 khi cố sửa policy hoặc xóa dữ liệu
    assert (
        client.put(
            f"/api/v1/children/{child_a_id}/policy",
            json={"weekday_quota_min": 999, "weekend_quota_min": 999},
            headers=cv_headers,
        ).status_code
        == 403
    )
    assert client.delete(f"/api/v1/children/{child_a_id}/data", headers=cv_headers).status_code == 403


def test_enrollment_hmac_policy_heartbeat_ws_idempotency_and_wipe(test_env) -> None:
    client, session_factory = test_env
    _, headers = _register_and_login(client, "family@ogk.local", "FamilyPass#2026!", "Mẹ Lan")

    child_id = client.post(
        "/api/v1/children",
        json={"name": "Bé Bo", "age_group": "6-11"},
        headers=headers,
    ).json()["id"]

    # Không xác nhận đồng ý NĐ 13/2023 -> 400
    r_no_consent = client.post(
        "/api/v1/enroll/code",
        json={"child_id": child_id, "consent_confirmed": False},
        headers=headers,
    )
    assert r_no_consent.status_code == 400

    # Sinh mã ghép 8 ký tự hợp lệ
    r_code = client.post(
        "/api/v1/enroll/code",
        json={"child_id": child_id, "consent_confirmed": True},
        headers=headers,
    )
    assert r_code.status_code == 201
    code = r_code.json()["code"]
    assert len(code) == 8

    # Agent ghép đôi bằng mã 8 ký tự
    r_enroll = client.post(
        "/api/v1/enroll",
        json={
            "pairing_code": code,
            "device_name": "LAPTOP-BEBO",
            "os_version": "Windows 11 23H2",
            "device_fingerprint": "sha256-machine-guid-bebo-001",
        },
    )
    assert r_enroll.status_code == 201, r_enroll.text
    enroll_data = r_enroll.json()
    device_id = enroll_data["device_id"]
    access_token = enroll_data["access_token"]
    refresh_token = enroll_data["refresh_token"]
    hmac_key = enroll_data["policy_hmac_key"]
    dev_headers = {"Authorization": f"Bearer {access_token}"}

    # Mã ghép chỉ dùng 1 lần -> dùng lại bị từ chối 400
    r_reuse = client.post(
        "/api/v1/enroll",
        json={
            "pairing_code": code,
            "device_name": "OTHER-PC",
            "os_version": "Windows 11",
            "device_fingerprint": "sha256-other",
        },
    )
    assert r_reuse.status_code == 400

    # Xác minh chữ ký HMAC-SHA256 trên chính sách tải về + phát hiện sửa 1 ký tự
    signed = client.get(f"/api/v1/policy/{device_id}", headers=dev_headers).json()
    assert verify_policy_signature(signed["policy"], signed["hmac_signature"], hmac_key) is True
    tampered = dict(signed["policy"])
    tampered["weekday_quota_min"] = 999
    assert verify_policy_signature(tampered, signed["hmac_signature"], hmac_key) is False

    # NT6: Từ chối thêm tongdai111.vn vào danh sách chặn
    r_nt6_block = client.put(
        f"/api/v1/children/{child_id}/policy",
        json={
            "weekday_quota_min": 60,
            "weekend_quota_min": 90,
            "custom_block_domains": ["tongdai111.vn"],
        },
        headers=headers,
    )
    assert r_nt6_block.status_code == 422

    # Đồng bộ lô sự kiện NT2 chống trùng lặp (idempotency_key)
    batch_payload = {
        "events": [
            {
                "idempotency_key": "evt-uuid-0001-aaaa",
                "ts": datetime.now(timezone.utc).isoformat(),
                "device_id": device_id,
                "child_id": child_id,
                "type": "domain_query",
                "subject": "vi.khanacademy.org",
                "duration_sec": 60,
            }
        ]
    }
    r_b1 = client.post("/api/v1/events/batch", json=batch_payload, headers=dev_headers)
    r_b2 = client.post("/api/v1/events/batch", json=batch_payload, headers=dev_headers)
    assert r_b1.status_code == 200 and r_b1.json()["inserted"] == 1
    assert r_b2.status_code == 200 and r_b2.json()["inserted"] == 0
    assert r_b2.json()["duplicates_ignored"] == 1

    # Heartbeat phát hiện lùi đồng hồ 3 giờ (M6)
    skewed_time = datetime.now(timezone.utc) - timedelta(hours=3)
    r_hb = client.post(
        "/api/v1/heartbeat",
        json={
            "policy_version": 1,
            "active_seconds_today": 120,
            "monotonic_uptime_sec": 300.5,
            "local_wall_utc": skewed_time.isoformat(),
            "tray_ui_alive": True,
            "agent_status": "online",
        },
        headers=dev_headers,
    )
    assert r_hb.status_code == 200
    assert r_hb.json()["clock_tamper_suspected"] is True

    # WebSocket nhận lệnh khẩn tức thời (<5s) và gửi ACK
    with client.websocket_connect(f"/api/v1/ws/device/{device_id}?token={access_token}") as ws_conn:
        # Trẻ gửi yêu cầu xin thêm 15 phút (NT3)
        r_req = client.post(
            "/api/v1/requests",
            json={
                "request_type": "extra_time",
                "requested_minutes": 15,
                "child_note": "Con sắp làm xong bài toán trên OLM ạ",
            },
            headers=dev_headers,
        )
        assert r_req.status_code == 201
        req_id = r_req.json()["id"]

        # Phụ huynh duyệt -> tự đẩy lệnh ADD_TIME qua WebSocket
        r_res = client.post(
            f"/api/v1/requests/{req_id}/resolve",
            json={"decision": "approved", "granted_minutes": 15, "parent_reply": "Mẹ đồng ý nhé!"},
            headers=headers,
        )
        assert r_res.status_code == 200

        ws_frame = ws_conn.receive_json()
        assert ws_frame["kind"] == "command"
        assert ws_frame["command_type"] == "ADD_TIME"
        assert ws_frame["payload"]["minutes"] == 15

        ws_conn.send_json({"kind": "ack", "command_id": ws_frame["command_id"]})
        ack_conf = ws_conn.receive_json()
        assert ack_conf["kind"] == "ack_confirmed"
        assert ack_conf["command_id"] == ws_frame["command_id"]

    # Xóa toàn bộ dữ liệu của trẻ (NĐ 13/2023) -> xóa sạch DB + gắn purge_requested trên Heartbeat
    r_wipe = client.delete(f"/api/v1/children/{child_id}/data", headers=headers)
    assert r_wipe.status_code == 200
    assert r_wipe.json()["deleted_events"] == 1
    assert r_wipe.json()["deleted_requests"] == 1
    assert r_wipe.json()["wipe_commands_queued"] == 1

    r_hb2 = client.post(
        "/api/v1/heartbeat",
        json={
            "policy_version": 1,
            "active_seconds_today": 0,
            "monotonic_uptime_sec": 360.0,
            "local_wall_utc": datetime.now(timezone.utc).isoformat(),
            "tray_ui_alive": True,
            "agent_status": "online",
        },
        headers=dev_headers,
    )
    assert r_hb2.status_code == 200
    assert r_hb2.json()["purge_requested"] is True

    # Refresh token hoạt động trước khi thu hồi, và bị 401 sau khi thu hồi thiết bị
    r_ref = client.post(
        "/api/v1/auth/device/refresh",
        json={"device_id": device_id, "refresh_token": refresh_token},
    )
    assert r_ref.status_code == 200

    assert client.delete(f"/api/v1/devices/{device_id}", headers=headers).status_code == 200
    assert client.get(f"/api/v1/policy/{device_id}", headers=dev_headers).status_code == 401
    assert (
        client.post(
            "/api/v1/auth/device/refresh",
            json={"device_id": device_id, "refresh_token": refresh_token},
        ).status_code
        == 401
    )

    # Kiểm tra retention 90 ngày xóa sự kiện ngày thứ 91 và giữ ngày thứ 89
    now = datetime.now(timezone.utc)
    with session_factory() as db:
        db.add(
            Event(
                idempotency_key="ret-old-91",
                ts=now - timedelta(days=91),
                device_id=device_id,
                child_id=child_id,
                type="domain_query",
                subject="olm.vn",
                duration_sec=10,
            )
        )
        db.add(
            Event(
                idempotency_key="ret-keep-89",
                ts=now - timedelta(days=89),
                device_id=device_id,
                child_id=child_id,
                type="domain_query",
                subject="olm.vn",
                duration_sec=10,
            )
        )
        db.commit()

        stats = purge_expired_data(db, retention_days=90, now_utc=now)
        assert stats["deleted_events"] == 1
        remaining_keys = set(db.scalars(select(Event.idempotency_key)).all())
        assert remaining_keys == {"ret-keep-89"}


def test_tls_lab_cert_generator(tmp_path: Path) -> None:
    paths = generate_lab_certificates(tmp_path, lan_ip="192.168.1.50")
    for p in paths.values():
        assert p.exists() and p.stat().st_size > 200
    assert (tmp_path / "server.pin").exists()
    assert len((tmp_path / "server.pin").read_text(encoding="utf-8").strip()) == 64


def test_totp_2fa_full_lifecycle(test_env) -> None:
    """Kiểm thử vòng đời đầy đủ TOTP 2FA (F5 điểm cộng): setup -> enable (AES-GCM) -> login đòi 2FA -> disable."""
    from server.app.core.security import compute_totp_code
    from server.app.models import User

    client, session_factory = test_env
    _, headers = _register_and_login(client, "totp@ogk.local", "StrongTotpPass#2026", "Bố 2FA")

    # 1. Sinh secret Base32
    r_setup = client.post("/api/v1/auth/2fa/setup", headers=headers)
    assert r_setup.status_code == 200
    secret = r_setup.json()["secret"]
    assert "otpauth://totp/" in r_setup.json()["otpauth_uri"]

    # 2. Nhập sai mã 6 số -> từ chối 400
    r_bad = client.post(
        "/api/v1/auth/2fa/enable",
        json={"secret": secret, "code": "000000"},
        headers=headers,
    )
    assert r_bad.status_code == 400

    # 3. Nhập đúng mã TOTP -> kích hoạt & lưu mã hóa AES-256-GCM trong DB
    valid_code = compute_totp_code(secret)
    r_en = client.post(
        "/api/v1/auth/2fa/enable",
        json={"secret": secret, "code": valid_code},
        headers=headers,
    )
    assert r_en.status_code == 200 and r_en.json()["enabled"] is True

    with session_factory() as db:
        u = db.scalar(select(User).where(User.email == "totp@ogk.local"))
        assert u is not None and u.totp_secret_enc is not None
        assert secret not in u.totp_secret_enc  # Đã mã hóa AES-GCM

    # 4. Đăng xuất -> đăng nhập lại thiếu mã TOTP hoặc sai mã đều bị từ chối 401
    client.post("/api/v1/auth/logout", headers=headers)
    r_no_totp = client.post(
        "/api/v1/auth/login",
        json={"email": "totp@ogk.local", "password": "StrongTotpPass#2026"},
    )
    assert r_no_totp.status_code == 401 and "2FA" in r_no_totp.json()["detail"]

    r_ok_totp = client.post(
        "/api/v1/auth/login",
        json={
            "email": "totp@ogk.local",
            "password": "StrongTotpPass#2026",
            "totp_code": compute_totp_code(secret),
        },
    )
    assert r_ok_totp.status_code == 200
    new_headers = {"X-CSRF-Token": r_ok_totp.json()["csrf_token"]}

    # 5. Tắt 2FA -> đăng nhập không cần TOTP hoạt động lại bình thường
    r_dis = client.post(
        "/api/v1/auth/2fa/disable",
        json={"code": compute_totp_code(secret)},
        headers=new_headers,
    )
    assert r_dis.status_code == 200 and r_dis.json()["enabled"] is False
    r_plain = client.post(
        "/api/v1/auth/login",
        json={"email": "totp@ogk.local", "password": "StrongTotpPass#2026"},
    )
    assert r_plain.status_code == 200
