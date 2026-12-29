"""Kiểm thử nghiệm thu Giai đoạn 3 (Gate 3): Dashboard Phụ huynh & Cổng Minh bạch Trẻ em."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from server.app.core.config import REPO_ROOT, settings
from server.app.core.db import create_ogk_engine, get_db
from server.app.core.rate_limit import rate_limiter
from server.app.main import create_app
from server.app.models import Base


@pytest.fixture()
def ui_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rate_limiter.reset()
    monkeypatch.setattr(settings, "dev_http", True)

    db_file = tmp_path / "stage3_ui.db"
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
        yield client

    eng.dispose()


def test_static_assets_and_zero_third_party_cdn(ui_client: TestClient) -> None:
    for asset in (
        "/static/css/ogk.css",
        "/static/js/htmx.min.js",
        "/static/js/schedule-grid.js",
        "/static/js/ogk-charts.js",
    ):
        resp = ui_client.get(asset)
        assert resp.status_code == 200, asset

    # CẤM 3: Tuyệt đối không chèn CDN hay script theo dõi bên thứ ba trong templates
    forbidden_hosts = ("cdn.tailwindcss", "unpkg.com", "cdnjs.cloudflare", "google-analytics", "googletagmanager")
    templates_dir = REPO_ROOT / "dashboard" / "templates"
    for html_file in templates_dir.rglob("*.html"):
        text = html_file.read_text(encoding="utf-8").lower()
        for host in forbidden_hosts:
            assert host not in text, f"Phát hiện CDN bên thứ ba '{host}' trong {html_file}"


def test_parent_dashboard_and_htmx_csrf_flows(ui_client: TestClient) -> None:
    # Chưa đăng nhập -> chuyển hướng về /dashboard/login
    r_unauth = ui_client.get("/dashboard/parent", follow_redirects=False)
    assert r_unauth.status_code == 302
    assert r_unauth.headers["location"] == "/dashboard/login"

    r_login_page = ui_client.get("/dashboard/login")
    assert r_login_page.status_code == 200
    assert "OGK — Đồng hành cùng Con" in r_login_page.text

    # Đăng ký & đăng nhập phụ huynh
    assert (
        ui_client.post(
            "/api/v1/auth/register",
            json={
                "email": "mom@ogk.local",
                "display_name": "Mẹ Hoa",
                "password": "StrongMomPass#2026",
            },
        ).status_code
        == 201
    )
    login_data = ui_client.post(
        "/api/v1/auth/login",
        json={"email": "mom@ogk.local", "password": "StrongMomPass#2026"},
    ).json()
    csrf = login_data["csrf_token"]
    hx_headers = {"X-CSRF-Token": csrf}

    # Tạo hồ sơ trẻ kèm PIN
    child_id = ui_client.post(
        "/api/v1/children",
        json={"name": "Bé Minh", "age_group": "6-11", "child_view_pin": "2468"},
        headers=hx_headers,
    ).json()["id"]

    # Render các trang Dashboard Phụ huynh
    r_ov = ui_client.get(f"/dashboard/parent?child_id={child_id}")
    assert r_ov.status_code == 200
    assert "Bé Minh" in r_ov.text
    assert 'hx-headers=\'{"X-CSRF-Token": "' in r_ov.text
    assert "ogk-bottom-nav" in r_ov.text

    r_sched = ui_client.get(f"/dashboard/parent/schedule?child_id={child_id}")
    assert r_sched.status_code == 200
    assert 'data-day="6" data-slot="47"' in r_sched.text
    assert "tongdai111.vn" in r_sched.text

    r_dev = ui_client.get(f"/dashboard/parent/devices?child_id={child_id}")
    assert r_dev.status_code == 200
    assert "Nghị định 13/2023/NĐ-CP" in r_dev.text
    assert "Xóa toàn bộ dữ liệu của con tôi" in r_dev.text

    # HTMX POST lưu chính sách 7x48 thiếu CSRF -> 403
    matrix = [[1 if 38 <= s < 41 else 0 for s in range(48)] for _ in range(7)]
    r_no_csrf = ui_client.post(
        f"/dashboard/partials/policy/{child_id}",
        data={
            "weekday_quota_min": "60",
            "weekend_quota_min": "90",
            "schedule_matrix_json": json.dumps(matrix),
        },
    )
    assert r_no_csrf.status_code == 403

    # HTMX POST lưu chính sách 7x48 có CSRF -> 200 & tăng version lên v2
    r_save = ui_client.post(
        f"/dashboard/partials/policy/{child_id}",
        data={
            "weekday_quota_min": "60",
            "weekend_quota_min": "90",
            "schedule_matrix_json": json.dumps(matrix),
            "enforce_safesearch": "1",
            "block_doh": "1",
            "note_for_child": "Mẹ chỉnh giờ học buổi tối cho con ngủ sớm nhé!",
        },
        headers=hx_headers,
    )
    assert r_save.status_code == 200
    assert "60p ngày thường / 90p cuối tuần" in r_save.text
    assert "Mã đồng bộ thiết bị #2" in r_save.text

    # HTMX POST sinh mã ghép đôi 8 ký tự
    r_code = ui_client.post(
        "/dashboard/partials/enroll-code",
        data={"child_id": str(child_id), "consent_confirmed": "1"},
        headers=hx_headers,
    )
    assert r_code.status_code == 200
    assert "generated-pairing-code" in r_code.text

    # Tải gói cài đặt 1-chạm cho máy con (.zip)
    r_zip = ui_client.get("/dashboard/download/ogk-may-con.zip")
    assert r_zip.status_code == 200
    assert r_zip.headers["content-type"] == "application/zip"
    assert len(r_zip.content) > 2000


def test_child_transparency_portal_and_rbac(ui_client: TestClient) -> None:
    # Tạo phụ huynh & trẻ
    ui_client.post(
        "/api/v1/auth/register",
        json={
            "email": "dad@ogk.local",
            "display_name": "Bố Nam",
            "password": "StrongDadPass#2026",
        },
    )
    csrf = ui_client.post(
        "/api/v1/auth/login",
        json={"email": "dad@ogk.local", "password": "StrongDadPass#2026"},
    ).json()["csrf_token"]
    child_id = ui_client.post(
        "/api/v1/children",
        json={"name": "Bé An", "age_group": "6-11", "child_view_pin": "1357"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]

    # Đăng nhập chế độ trẻ em (child-view)
    r_cv = ui_client.post(
        "/api/v1/auth/child-view",
        json={"child_id": child_id, "pin": "1357"},
    )
    assert r_cv.status_code == 200

    # Trẻ xem được 3 màn hình sổ tay minh bạch (NT1 & NT5)
    r_today = ui_client.get("/dashboard/child")
    assert r_today.status_code == 200
    assert "Bé An" in r_today.text
    assert "20-20-20" in r_today.text

    r_priv = ui_client.get("/dashboard/child/privacy")
    assert r_priv.status_code == 200
    assert "OGK KHÔNG BAO GIỜ xem lén" in r_priv.text
    assert "tongdai111.vn" in r_priv.text

    r_audit = ui_client.get("/dashboard/child/audit")
    assert r_audit.status_code == 200
    assert "Bố/Mẹ đã tạo hồ sơ đồng hành" in r_audit.text

    # Trẻ bị chặn 403 khi vào trang phụ huynh hoặc xem trẻ khác
    assert ui_client.get("/dashboard/parent").status_code == 403
    assert ui_client.get("/dashboard/parent/schedule").status_code == 403
    assert ui_client.get(f"/dashboard/child?child_id={child_id + 99}").status_code == 403


def test_instant_block_unblock_and_false_positive_resolve_flows(ui_client: TestClient) -> None:
    """Kiểm tra chặn thêm web (chuẩn hóa URL, loại xung đột allowlist), mở chặn 1 chạm và duyệt báo chặn nhầm."""
    assert (
        ui_client.post(
            "/api/v1/auth/register",
            json={
                "email": "parent-rules@ogk.local",
                "display_name": "Bố Khang",
                "password": "StrongRulesPass#2026",
            },
        ).status_code
        == 201
    )
    csrf = ui_client.post(
        "/api/v1/auth/login",
        json={"email": "parent-rules@ogk.local", "password": "StrongRulesPass#2026"},
    ).json()["csrf_token"]
    hx_headers = {"X-CSRF-Token": csrf}

    child_id = ui_client.post(
        "/api/v1/children",
        json={"name": "Bé Bi", "age_group": "12-15", "child_view_pin": "2468"},
        headers=hx_headers,
    ).json()["id"]

    # Tạo mã ghép đôi và ghép thiết bị để kiểm tra cả Signed Policy lẫn yêu cầu false_positive
    code = ui_client.post(
        "/api/v1/enroll/code",
        json={"child_id": child_id, "consent_confirmed": True},
        headers=hx_headers,
    ).json()["code"]
    enroll_data = ui_client.post(
        "/api/v1/enroll",
        json={
            "pairing_code": code,
            "device_name": "May-Be-Bi",
            "os_version": "Windows 11",
            "device_fingerprint": "fp-test-rules-001",
        },
    ).json()
    dev_id = enroll_data["device_id"]
    dev_headers = {"Authorization": f"Bearer {enroll_data['access_token']}"}

    # 1. Chặn thêm web bằng URL đầy đủ -> tự chuẩn hóa về tiktok.com
    r_blk = ui_client.post(
        f"/dashboard/partials/instant-block-domain/{child_id}",
        data={"domain": "https://www.tiktok.com/@channel/video/123?lang=vi", "render_panel": "1"},
        headers=hx_headers,
    )
    assert r_blk.status_code == 200
    assert "tiktok.com" in r_blk.text

    pol1 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert "tiktok.com" in pol1["custom_block_domains"]

    # 2. Cố chặn trang NT6 (bocongan.gov.vn) -> bị từ chối, không lưu vào custom_block_domains
    r_nt6 = ui_client.post(
        f"/dashboard/partials/instant-block-domain/{child_id}",
        data={"domain": "https://www.bocongan.gov.vn/tintuc", "render_panel": "1"},
        headers=hx_headers,
    )
    assert r_nt6.status_code == 200
    assert "NT6" in r_nt6.text
    pol_nt6 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert "bocongan.gov.vn" not in pol_nt6["custom_block_domains"]

    # 3. Mở chặn nhanh 1 chạm -> gỡ tiktok.com khỏi custom_block và thêm vào custom_allow
    r_unblk = ui_client.post(
        f"/dashboard/partials/instant-unblock-domain/{child_id}",
        data={"domain": "https://www.tiktok.com/", "add_to_allow": "1", "render_panel": "1"},
        headers=hx_headers,
    )
    assert r_unblk.status_code == 200
    assert "Đã mở chặn" in r_unblk.text
    pol2 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert "tiktok.com" not in pol2["custom_block_domains"]
    assert "tiktok.com" in pol2["custom_allow_domains"]

    # 4. Chặn lại tiktok.com -> phải tự gỡ khỏi custom_allow để không bị xung đột
    r_reblk = ui_client.post(
        f"/dashboard/partials/instant-block-domain/{child_id}",
        data={"domain": "tiktok.com", "render_panel": "1"},
        headers=hx_headers,
    )
    assert r_reblk.status_code == 200
    pol3 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert "tiktok.com" in pol3["custom_block_domains"]
    assert "tiktok.com" not in pol3["custom_allow_domains"]

    # 5. Trẻ gửi yêu cầu báo chặn nhầm (false_positive) -> Phụ huynh duyệt qua Dashboard HTMX
    req_out = ui_client.post(
        "/api/v1/requests",
        json={
            "request_type": "false_positive",
            "subject": "tiktok.com",
            "child_note": "Em cần xem video hướng dẫn học bài",
        },
        headers=dev_headers,
    ).json()
    req_id = req_out["id"]

    r_res = ui_client.post(
        f"/dashboard/partials/requests/{req_id}/resolve",
        data={"decision": "approved", "parent_reply": "Bố mở lại cho con nhé"},
        headers=hx_headers,
    )
    assert r_res.status_code == 200
    assert "Đã đồng ý" in r_res.text
    assert "Bố mở lại cho con nhé" in r_res.text

    pol4 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert pol4["version"] > pol3["version"]
    assert "tiktok.com" not in pol4["custom_block_domains"]
    assert "tiktok.com" in pol4["custom_allow_domains"]

    # 6. Bỏ khỏi danh sách cho phép riêng
    r_rm = ui_client.post(
        f"/dashboard/partials/remove-allow-domain/{child_id}",
        data={"domain": "tiktok.com"},
        headers=hx_headers,
    )
    assert r_rm.status_code == 200
    pol5 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert "tiktok.com" not in pol5["custom_allow_domains"]

    # 7. Cải tiến 1A: Mở chặn subdomain chat.zalo.me -> lưu miền gốc zalo.me vào custom_allow_domains
    r_zalo = ui_client.post(
        f"/dashboard/partials/instant-unblock-domain/{child_id}",
        data={"domain": "https://chat.zalo.me/", "add_to_allow": "1", "render_panel": "1"},
        headers=hx_headers,
    )
    assert r_zalo.status_code == 200
    pol6 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert "zalo.me" in pol6["custom_allow_domains"]

    # 8. Cải tiến 1B: Bấm nút X (add_to_allow=0) gỡ chặn facebook.com (thuộc nhóm social đang chặn)
    # -> tự động đưa facebook.com vào custom_allow_domains để không bị danh mục social chặn lại
    ui_client.post(
        f"/dashboard/partials/instant-block-domain/{child_id}",
        data={"domain": "facebook.com", "render_panel": "1"},
        headers=hx_headers,
    )
    r_fb_x = ui_client.post(
        f"/dashboard/partials/instant-unblock-domain/{child_id}",
        data={"domain": "facebook.com", "add_to_allow": "0", "render_panel": "1"},
        headers=hx_headers,
    )
    assert r_fb_x.status_code == 200
    assert "tự thêm vào mục Cho phép" in r_fb_x.text
    pol7 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert "facebook.com" not in pol7["custom_block_domains"]
    assert "facebook.com" in pol7["custom_allow_domains"]

    # 9. Gỡ đồng bộ toàn bộ miền CDN phụ trợ (fbcdn.net, fbsbx.com) khi mở chặn facebook.com
    for cdn in ("facebook.com", "fbcdn.net", "fbsbx.com"):
        ui_client.post(
            f"/dashboard/partials/instant-block-domain/{child_id}",
            data={"domain": cdn, "render_panel": "1"},
            headers=hx_headers,
        )
    r_fb_clean = ui_client.post(
        f"/dashboard/partials/instant-unblock-domain/{child_id}",
        data={"domain": "fbcdn.net", "add_to_allow": "1", "render_panel": "1"},
        headers=hx_headers,
    )
    assert r_fb_clean.status_code == 200
    assert 'id="custom_block_domains_text"' in r_fb_clean.text
    assert 'hx-swap-oob="true"' in r_fb_clean.text
    pol8 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert pol8["custom_block_domains"] == []
    assert "facebook.com" in pol8["custom_allow_domains"]

    # 10. Chặn & Mở chặn ứng dụng (.exe) + bảo vệ không cho tự chặn python.exe
    r_py = ui_client.post(
        f"/dashboard/partials/instant-block-app/{child_id}",
        data={"process_name": "python.exe"},
        headers=hx_headers,
    )
    assert r_py.status_code == 400

    r_app_blk = ui_client.post(
        f"/dashboard/partials/instant-block-app/{child_id}",
        data={"process_name": "Discord.exe", "from_live": "1"},
        headers=hx_headers,
    )
    assert r_app_blk.status_code == 200
    pol9 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert any(r["process_name"] == "discord.exe" and r["action"] == "block" for r in pol9["app_rules"])

    r_app_unblk = ui_client.post(
        f"/dashboard/partials/instant-unblock-app/{child_id}",
        data={"process_name": "discord.exe", "from_live": "1"},
        headers=hx_headers,
    )
    assert r_app_unblk.status_code == 200
    pol10 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert not any(r["process_name"] == "discord.exe" for r in pol10["app_rules"])

    # 11. Kiểm tra gói ZIP máy con chứa đầy đủ lock_overlay.py, modals.py & các file .bat hợp lệ
    import io, zipfile
    r_zip = ui_client.get("/dashboard/download/ogk-may-con.zip")
    assert r_zip.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r_zip.content)) as zf:
        names = set(zf.namelist())
        for expected in (
            "OGK-May-Con/agent/launcher.py",
            "OGK-May-Con/agent/tray/lock_overlay.py",
            "OGK-May-Con/agent/tray/modals.py",
            "OGK-May-Con/agent/service/dns_proxy.py",
            "OGK-May-Con/CHAY_OGK_CO_LOC_WEB_ADMIN.bat",
            "OGK-May-Con/CHAY_OGK_MAY_CON.bat",
            "OGK-May-Con/NGAT_VA_KHOI_PHUC_OGK.bat",
            "OGK-May-Con/ogk_config.json",
        ):
            assert expected in names, expected


def test_parent_delete_history_and_undo_granted_time_and_permissions(
    ui_client: TestClient, tmp_path: Path
) -> None:
    """Kiểm chứng đầy đủ:
    - Nút xóa lịch sử của phụ huynh (xóa từng mục, xóa toàn bộ nhật ký, xóa yêu cầu đã xử lý, chống IDOR/RBAC).
    - Nút hoàn tác thời gian đã cấp (+15p -> hoàn tác -15p, tắt mở tự do 2h, thu hồi toàn bộ) đồng bộ tới Agent.
    - Nút hoàn tác yêu cầu đã duyệt (cả xin thêm giờ & báo chặn nhầm web/app).
    - Nút hoàn tác phiên bản luật liên tiếp nhiều bước (v3 -> v2 -> v1) giữ version tăng đơn điệu & chữ ký HMAC.
    """
    from agent.service.cache import LocalCacheDB
    from agent.service.enforcer import OGKAgentEnforcer

    assert (
        ui_client.post(
            "/api/v1/auth/register",
            json={
                "email": "undo-parent@ogk.local",
                "display_name": "Mẹ Mai",
                "password": "StrongUndoPass#2026",
            },
        ).status_code
        == 201
    )
    csrf = ui_client.post(
        "/api/v1/auth/login",
        json={"email": "undo-parent@ogk.local", "password": "StrongUndoPass#2026"},
    ).json()["csrf_token"]
    hx = {"X-CSRF-Token": csrf}

    child_id = ui_client.post(
        "/api/v1/children",
        json={"name": "Bé Hà", "age_group": "6-11", "child_view_pin": "2468"},
        headers=hx,
    ).json()["id"]

    code = ui_client.post(
        "/api/v1/enroll/code",
        json={"child_id": child_id, "consent_confirmed": True},
        headers=hx,
    ).json()["code"]
    enroll = ui_client.post(
        "/api/v1/enroll",
        json={
            "pairing_code": code,
            "device_name": "Laptop-Be-Ha",
            "os_version": "Windows 11",
            "device_fingerprint": "fp-undo-history-001",
        },
    ).json()
    dev_id = enroll["device_id"]
    dev_headers = {"Authorization": f"Bearer {enroll['access_token']}"}

    cache = LocalCacheDB(tmp_path / "undo_agent_cache.db")
    try:
        enforcer = OGKAgentEnforcer(
            cache=cache,
            device_id=dev_id,
            child_id=child_id,
            policy_hmac_key=enroll["policy_hmac_key"],
            lock_workstation_fn=lambda: None,
        )
        assert enforcer.apply_signed_policy(
            enroll["signed_policy"]["policy"],
            enroll["signed_policy"]["hmac_signature"],
        )

        # 1. Cấp +15p hai lần (+30p), bật PAUSE_2H -> tắt PAUSE_2H (giữ +30p) -> hoàn tác -15p -> thu hồi hết
        with ui_client.websocket_connect(
            f"/api/v1/ws/device/{dev_id}?token={enroll['access_token']}"
        ) as ws_conn:
            for _ in range(2):
                r_add = ui_client.post(
                    f"/dashboard/partials/quick-action/{dev_id}",
                    data={"command_type": "ADD_TIME", "minutes": "15"},
                    headers=hx,
                )
                assert r_add.status_code == 200
                f_add = ws_conn.receive_json()
                assert f_add["command_type"] == "ADD_TIME"
                enforcer.handle_command(f_add["command_type"], f_add["payload"])
                ws_conn.send_json({"kind": "ack", "command_id": f_add["command_id"]})
                ws_conn.receive_json()

            assert enforcer.tracker.extra_minutes_today == 30
            r_ov = ui_client.get(f"/dashboard/parent?child_id={child_id}")
            assert r_ov.status_code == 200
            assert "+30 phút" in r_ov.text
            assert "Hoàn tác -15 phút" in r_ov.text

            # Bật Tạm mở tự do 2 giờ
            r_p2h = ui_client.post(
                f"/dashboard/partials/quick-action/{dev_id}",
                data={"command_type": "PAUSE_2H"},
                headers=hx,
            )
            assert r_p2h.status_code == 200
            assert "Đang mở tự do" in r_p2h.text
            f_p2h = ws_conn.receive_json()
            enforcer.handle_command(f_p2h["command_type"], f_p2h["payload"])
            assert enforcer.tracker.pause_until_utc is not None

            # Tắt riêng chế độ mở tự do (mode=pause) -> vẫn giữ nguyên +30 phút thưởng
            r_off_pause = ui_client.post(
                f"/dashboard/partials/revoke-time/{child_id}",
                data={"mode": "pause"},
                headers=hx,
            )
            assert r_off_pause.status_code == 200
            f_off = ws_conn.receive_json()
            enforcer.handle_command(f_off["command_type"], f_off["payload"])
            assert enforcer.tracker.pause_until_utc is None
            assert enforcer.tracker.extra_minutes_today == 30

            # Hoàn tác -15 phút (mode=15) -> còn +15 phút
            r_rev15 = ui_client.post(
                f"/dashboard/partials/revoke-time/{child_id}",
                data={"mode": "15", "minutes": "15"},
                headers=hx,
            )
            assert r_rev15.status_code == 200
            assert "+15 phút" in r_rev15.text
            f_rev15 = ws_conn.receive_json()
            enforcer.handle_command(f_rev15["command_type"], f_rev15["payload"])
            assert enforcer.tracker.extra_minutes_today == 15

            # Thu hồi toàn bộ thời gian đã cấp qua REST API REVOKE_TIME
            r_rev_api = ui_client.post(
                f"/api/v1/devices/{dev_id}/commands",
                json={"command_type": "REVOKE_TIME"},
                headers=hx,
            )
            assert r_rev_api.status_code == 201
            f_rev_all = ws_conn.receive_json()
            enforcer.handle_command(f_rev_all["command_type"], f_rev_all["payload"])
            assert enforcer.tracker.extra_minutes_today == 0

        # 2. Duyệt yêu cầu của con (extra_time & false_positive) rồi bấm Hoàn tác đã cấp
        req_time_id = ui_client.post(
            "/api/v1/requests",
            json={"request_type": "extra_time", "requested_minutes": 20, "child_note": "Xin 20p học Toán"},
            headers=dev_headers,
        ).json()["id"]
        r_ap_time = ui_client.post(
            f"/dashboard/partials/requests/{req_time_id}/resolve",
            data={"decision": "approved", "parent_reply": "Mẹ đồng ý 20p"},
            headers=hx,
        )
        assert r_ap_time.status_code == 200
        assert "Hoàn tác đã cấp" in r_ap_time.text
        assert "+20p đã cấp" in r_ap_time.text

        r_undo_time = ui_client.post(
            f"/dashboard/partials/requests/{req_time_id}/undo",
            headers=hx,
        )
        assert r_undo_time.status_code == 200
        assert "Đã hoàn tác" in r_undo_time.text
        assert "+20p đã cấp" not in r_undo_time.text

        # Báo chặn nhầm trang web -> Duyệt -> Hoàn tác -> Chặn lại
        req_dom_id = ui_client.post(
            "/api/v1/requests",
            json={"request_type": "false_positive", "subject": "tiktok.com", "child_note": "Mở giúp con"},
            headers=dev_headers,
        ).json()["id"]
        ui_client.post(
            f"/dashboard/partials/requests/{req_dom_id}/resolve",
            data={"decision": "approved"},
            headers=hx,
        )
        pol_after_approve = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
        assert "tiktok.com" in pol_after_approve["custom_allow_domains"]

        r_undo_dom = ui_client.post(f"/dashboard/partials/requests/{req_dom_id}/undo", headers=hx)
        assert r_undo_dom.status_code == 200
        pol_after_undo = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()
        assert enforcer.apply_signed_policy(pol_after_undo["policy"], pol_after_undo["hmac_signature"]) is True
        assert "tiktok.com" not in pol_after_undo["policy"]["custom_allow_domains"]
        assert "tiktok.com" in pol_after_undo["policy"]["custom_block_domains"]

        # 3. Hoàn tác phiên bản luật liên tiếp nhiều bước (Multi-step Policy Undo) & Thu hồi tất cả ngoại lệ
        v_base = pol_after_undo["policy"]["version"]
        ui_client.put(
            f"/api/v1/children/{child_id}/policy",
            json={"weekday_quota_min": 65, "weekend_quota_min": 110, "custom_allow_domains": ["zalo.me"]},
            headers=hx,
        )
        ui_client.put(
            f"/api/v1/children/{child_id}/policy",
            json={
                "weekday_quota_min": 45,
                "weekend_quota_min": 80,
                "custom_allow_domains": ["zalo.me", "canva.com"],
            },
            headers=hx,
        )
        # Bước lùi 1: từ 45p quay về 65p
        r_u1 = ui_client.post(
            f"/dashboard/partials/undo-policy/{child_id}",
            data={"from_page": "overview"},
            headers=hx,
        )
        assert r_u1.status_code == 200
        p_u1 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()
        assert enforcer.apply_signed_policy(p_u1["policy"], p_u1["hmac_signature"]) is True
        assert p_u1["policy"]["weekday_quota_min"] == 65
        assert p_u1["policy"]["custom_allow_domains"] == ["zalo.me"]

        # Bước lùi 2 liên tiếp: từ 65p lùi tiếp về bản v_base (90p), KHÔNG bị lặp vòng quay lại 45p!
        r_u2 = ui_client.post(
            f"/dashboard/partials/undo-policy/{child_id}",
            data={"from_page": "overview"},
            headers=hx,
        )
        assert r_u2.status_code == 200
        p_u2 = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()
        assert p_u2["policy"]["version"] > p_u1["policy"]["version"] > v_base
        assert p_u2["policy"]["weekday_quota_min"] == 90

        # Cấp lại quyền mở web + giờ thưởng rồi bấm "Thu hồi tất cả quyền & giờ đã cấp" 1 chạm
        ui_client.post(
            f"/dashboard/partials/instant-unblock-domain/{child_id}",
            data={"domain": "facebook.com", "add_to_allow": "1"},
            headers=hx,
        )
        ui_client.post(
            f"/dashboard/partials/quick-action/{dev_id}",
            data={"command_type": "ADD_TIME", "minutes": "15"},
            headers=hx,
        )
        r_rev_grants = ui_client.post(
            f"/dashboard/partials/revoke-all-grants/{child_id}",
            headers=hx,
        )
        assert r_rev_grants.status_code == 200
        p_clean = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
        assert p_clean["custom_allow_domains"] == []
        assert "Chưa cấp thêm phút nào" in r_rev_grants.text

        # 4. Xóa lịch sử yêu cầu đã xử lý (giữ nguyên yêu cầu pending) & Xóa lịch sử của phụ huynh
        pending_id = ui_client.post(
            "/api/v1/requests",
            json={"request_type": "extra_time", "requested_minutes": 10, "child_note": "Đang chờ duyệt"},
            headers=dev_headers,
        ).json()["id"]
        r_clr_req = ui_client.post(
            f"/dashboard/partials/clear-resolved-requests/{child_id}",
            headers=hx,
        )
        assert r_clr_req.status_code == 200
        remaining_reqs = ui_client.get(f"/api/v1/children/{child_id}/requests", headers=hx).json()
        assert [r["id"] for r in remaining_reqs] == [pending_id]

        # Kiểm tra trang Thiết bị & Nhật ký + xóa 1 dòng nhật ký + xóa toàn bộ lịch sử phụ huynh
        r_dev_page = ui_client.get(f"/dashboard/parent/devices?child_id={child_id}")
        assert r_dev_page.status_code == 200
        assert "Xóa lịch sử của phụ huynh" in r_dev_page.text

        logs_before = ui_client.get(f"/api/v1/audit/{child_id}", headers=hx).json()
        assert len(logs_before) >= 3
        r_del_one = ui_client.post(
            f"/dashboard/partials/delete-audit-log/{logs_before[0]['id']}",
            headers=hx,
        )
        assert r_del_one.status_code == 200
        logs_mid = ui_client.get(f"/api/v1/audit/{child_id}", headers=hx).json()
        assert len(logs_mid) == len(logs_before) - 1

        r_clr_hist = ui_client.post(
            f"/dashboard/partials/clear-parent-history/{child_id}",
            data={"from_page": "devices"},
            headers=hx,
        )
        assert r_clr_hist.status_code == 200
        assert "Lịch sử nhật ký của phụ huynh hiện đang trống" in r_clr_hist.text
        assert ui_client.get(f"/api/v1/audit/{child_id}", headers=hx).json() == []

        # Kiểm tra RBAC & Chống IDOR: tài khoản child-view bị từ chối 403 khi cố xóa lịch sử hay hoàn tác
        r_cv = ui_client.post("/api/v1/auth/child-view", json={"child_id": child_id, "pin": "2468"})
        cv_hx = {"X-CSRF-Token": r_cv.json()["csrf_token"]}
        assert ui_client.delete(f"/api/v1/audit/{child_id}", headers=cv_hx).status_code == 403
        assert ui_client.post(f"/api/v1/children/{child_id}/policy/undo", headers=cv_hx).status_code == 403
    finally:
        cache.close()


def test_app_blacklist_auto_sha256_and_zip_cert_pin(ui_client: TestClient) -> None:
    """Kiểm tra tự động gắn SHA-256 khi bấm Chặn ngay app, áp dụng bộ gợi ý Blacklist App và nhúng cert_sha256 vào ZIP."""
    import io
    import zipfile
    from datetime import datetime, timezone

    assert (
        ui_client.post(
            "/api/v1/auth/register",
            json={
                "email": "appblk@ogk.local",
                "display_name": "Bố Sơn",
                "password": "StrongAppBlkPass#2026",
            },
        ).status_code
        == 201
    )
    csrf = ui_client.post(
        "/api/v1/auth/login",
        json={"email": "appblk@ogk.local", "password": "StrongAppBlkPass#2026"},
    ).json()["csrf_token"]
    hx = {"X-CSRF-Token": csrf}

    child_id = ui_client.post(
        "/api/v1/children",
        json={"name": "Bé Tí", "age_group": "6-11", "child_view_pin": "2468"},
        headers=hx,
    ).json()["id"]
    code = ui_client.post(
        "/api/v1/enroll/code",
        json={"child_id": child_id, "consent_confirmed": True},
        headers=hx,
    ).json()["code"]
    enroll = ui_client.post(
        "/api/v1/enroll",
        json={
            "pairing_code": code,
            "device_name": "PC-Be-Ti",
            "os_version": "Windows 11",
            "device_fingerprint": "fp-app-sha256-001",
        },
    ).json()
    dev_id = enroll["device_id"]
    dev_headers = {"Authorization": f"Bearer {enroll['access_token']}"}

    fake_sha = "a1b2c3d4" * 8
    hb_res = ui_client.post(
        "/api/v1/heartbeat",
        json={
            "policy_version": 1,
            "active_seconds_today": 10,
            "monotonic_uptime_sec": 20.0,
            "local_wall_utc": datetime.now(timezone.utc).isoformat(),
            "tray_ui_alive": True,
            "agent_status": "online",
            "running_apps": ["notepad.exe"],
            "running_app_hashes": {"notepad.exe": fake_sha},
        },
        headers=dev_headers,
    )
    assert hb_res.status_code == 200

    # Phụ huynh bấm Chặn ngay notepad.exe không cần gõ SHA-256 -> server tự đính kèm fake_sha
    r_blk = ui_client.post(
        f"/dashboard/partials/instant-block-app/{child_id}",
        data={"process_name": "notepad.exe", "render_panel": "1"},
        headers=hx,
    )
    assert r_blk.status_code == 200
    assert "SHA-256 ✓" in r_blk.text
    pol = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    matched = [r for r in pol["app_rules"] if r["process_name"] == "notepad.exe"]
    assert len(matched) == 1 and matched[0]["sha256"] == fake_sha

    # Áp dụng 1 chạm bộ gợi ý Blacklist Game & Chat
    r_rec = ui_client.post(
        f"/dashboard/partials/apply-recommended-app-blacklist/{child_id}",
        headers=hx,
    )
    assert r_rec.status_code == 200
    assert "robloxplayerbeta.exe" in r_rec.text
    assert "discord.exe" in r_rec.text

    # Gói ZIP máy con chứa ogk_config.json (kèm cert_sha256 nếu máy chủ có server.crt)
    r_zip = ui_client.get("/dashboard/download/ogk-may-con.zip")
    assert r_zip.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r_zip.content)) as zf:
        cfg = json.loads(zf.read("OGK-May-Con/ogk_config.json").decode("utf-8"))
        assert "server_url" in cfg
        if (REPO_ROOT / "server" / "certs" / "server.crt").exists():
            assert len(cfg.get("cert_sha256", "")) == 64
            assert "OGK-May-Con/certs/server.pin" in zf.namelist()


def test_per_row_audit_log_undo_any_step_and_htmx_oob_runtime(ui_client: TestClient) -> None:
    """Kiểm chứng:
    1. Runtime htmx.min.js hỗ trợ đầy đủ hx-swap-oob (không đẩy khối domain_rules_card vào #global-toast),
       re-bind sự kiện sau outerHTML swap và chống gửi đúp khi nhấn Enter.
    2. Từng dòng trong Nhật ký lịch sử đều có nút '↩ Hoàn tác' kế bên nút '✕ Xóa', cho phép hoàn tác
       bất kỳ bước nào (nhảy về bản cũ bất kỳ, hủy bước mới nhất, hoàn tác chặn web/app, hoàn tác giờ cộng thêm).
    """
    htmx_js = (REPO_ROOT / "dashboard" / "static" / "js" / "htmx.min.js").read_text(encoding="utf-8")
    assert "applyOobSwaps" in htmx_js
    assert 'querySelectorAll("[hx-swap-oob]")' in htmx_js
    assert "__ogkHxBusy" in htmx_js

    assert (
        ui_client.post(
            "/api/v1/auth/register",
            json={
                "email": "row-undo@ogk.local",
                "display_name": "Bố Minh",
                "password": "StrongRowUndo#2026",
            },
        ).status_code
        == 201
    )
    csrf = ui_client.post(
        "/api/v1/auth/login",
        json={"email": "row-undo@ogk.local", "password": "StrongRowUndo#2026"},
    ).json()["csrf_token"]
    hx = {"X-CSRF-Token": csrf}

    child_id = ui_client.post(
        "/api/v1/children",
        json={"name": "Bé Khôi", "age_group": "6-11", "child_view_pin": "2468"},
        headers=hx,
    ).json()["id"]

    code = ui_client.post(
        "/api/v1/enroll/code",
        json={"child_id": child_id, "consent_confirmed": True},
        headers=hx,
    ).json()["code"]
    enroll = ui_client.post(
        "/api/v1/enroll",
        json={
            "pairing_code": code,
            "device_name": "PC-Be-Khoi",
            "os_version": "Windows 11",
            "device_fingerprint": "fp-row-undo-001",
        },
    ).json()
    dev_id = enroll["device_id"]
    dev_headers = {"Authorization": f"Bearer {enroll['access_token']}"}

    # Tạo nhiều bước lịch sử liên tiếp từ trang Schedule (v2=62p, v3=75p, v4=105p)
    matrix_json = json.dumps([[1] * 48 for _ in range(7)])
    for q_min in (62, 75, 105):
        r_save = ui_client.post(
            f"/dashboard/partials/policy/{child_id}",
            data={
                "weekday_quota_min": str(q_min),
                "weekend_quota_min": "120",
                "schedule_matrix_json": matrix_json,
                "enforce_safesearch": "1",
                "block_doh": "1",
            },
            headers=hx,
        )
        assert r_save.status_code == 200
        assert 'id="domain-rules-panel" hx-swap-oob="true"' in r_save.text
        assert 'id="policy-version-label" hx-swap-oob="true"' in r_save.text

    # Thêm các thao tác chặn web, chặn app & cộng thêm giờ
    ui_client.post(
        f"/dashboard/partials/instant-block-domain/{child_id}",
        data={"domain": "example.org"},
        headers=hx,
    )
    ui_client.post(
        f"/dashboard/partials/instant-block-app/{child_id}",
        data={"process_name": "discord.exe"},
        headers=hx,
    )
    ui_client.post(
        f"/dashboard/partials/quick-action/{dev_id}",
        data={"command_type": "ADD_TIME", "minutes": "20"},
        headers=hx,
    )

    # Kiểm tra trang Thiết bị & Nhật ký hiển thị nút Hoàn tác kế bên nút Xóa trên từng dòng
    r_dev = ui_client.get(f"/dashboard/parent/devices?child_id={child_id}")
    assert r_dev.status_code == 200
    assert "/dashboard/partials/undo-audit-log/" in r_dev.text
    assert "/dashboard/partials/delete-audit-log/" in r_dev.text

    logs = ui_client.get(f"/api/v1/audit/{child_id}", headers=hx).json()

    # 1. Nhảy hoàn tác thẳng về bước ở giữa (62 phút — v2), bỏ qua v3, v4, v5, v6!
    log_v2 = next(x for x in logs if "62 phút ngày thường" in x["summary_for_child"])
    r_undo_v2 = ui_client.post(
        f"/dashboard/partials/undo-audit-log/{log_v2['id']}",
        headers=hx,
    )
    assert r_undo_v2.status_code == 200
    assert "Đã hoàn tác về cấu hình Luật v2" in r_undo_v2.text
    pol_now = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert pol_now["weekday_quota_min"] == 62

    # 2. Nhảy hoàn tác tiếp về một bước khác bất kỳ (75 phút — v3)
    log_v3 = next(x for x in logs if "75 phút ngày thường" in x["summary_for_child"])
    r_undo_v3 = ui_client.post(
        f"/dashboard/partials/undo-audit-log/{log_v3['id']}",
        headers=hx,
    )
    assert r_undo_v3.status_code == 200
    pol_v3_restored = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert pol_v3_restored["weekday_quota_min"] == 75

    # 3. Bấm Hoàn tác ngay dòng mới nhất trên đầu danh sách -> hủy bước vừa làm (quay lại 62 phút)
    latest_logs = ui_client.get(f"/api/v1/audit/{child_id}", headers=hx).json()
    r_undo_top = ui_client.post(
        f"/dashboard/partials/undo-audit-log/{latest_logs[0]['id']}",
        headers=hx,
    )
    assert r_undo_top.status_code == 200
    pol_after_top = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert pol_after_top["weekday_quota_min"] == 62

    # 4. Hoàn tác riêng dòng chặn web (example.org) và dòng chặn app (discord.exe) và dòng +20 phút
    ui_client.post(
        f"/dashboard/partials/instant-block-domain/{child_id}",
        data={"domain": "example.org"},
        headers=hx,
    )
    ui_client.post(
        f"/dashboard/partials/instant-block-app/{child_id}",
        data={"process_name": "discord.exe"},
        headers=hx,
    )
    logs_mid = ui_client.get(f"/api/v1/audit/{child_id}", headers=hx).json()
    log_blk_dom = next(x for x in logs_mid if x["action"] == "instant_block_domain")
    log_blk_app = next(x for x in logs_mid if x["action"] == "instant_block_app")
    log_add_time = next(x for x in logs_mid if x["action"] == "quick_add_time")

    assert ui_client.post(f"/dashboard/partials/undo-audit-log/{log_blk_dom['id']}", headers=hx).status_code == 200
    assert ui_client.post(f"/dashboard/partials/undo-audit-log/{log_blk_app['id']}", headers=hx).status_code == 200
    pol_unblocked = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert "example.org" not in pol_unblocked["custom_block_domains"]
    assert not any(r["process_name"] == "discord.exe" for r in pol_unblocked["app_rules"])
    # Giờ học 62p vẫn được bảo toàn nguyên vẹn khi hoàn tác riêng lẻ web/app!
    assert pol_unblocked["weekday_quota_min"] == 62

    r_undo_mins = ui_client.post(f"/dashboard/partials/undo-audit-log/{log_add_time['id']}", headers=hx)
    assert r_undo_mins.status_code == 200
    assert "-20 phút" in r_undo_mins.text

    # 5. Chống truy cập trái phép từ child-view (403)
    cv_csrf = ui_client.post("/api/v1/auth/child-view", json={"child_id": child_id, "pin": "2468"}).json()["csrf_token"]
    assert (
        ui_client.post(
            f"/dashboard/partials/undo-audit-log/{log_v2['id']}",
            headers={"X-CSRF-Token": cv_csrf},
        ).status_code
        == 403
    )


def test_scoped_undo_anti_double_undo_redo_and_reset_defaults(ui_client: TestClient) -> None:
    """Kiểm chứng Scoped Undo (không đè web/app), chống hoàn tác lặp 2 lần, Redo và Khôi phục mặc định."""
    assert (
        ui_client.post(
            "/api/v1/auth/register",
            json={
                "email": "scoped-undo@ogk.local",
                "display_name": "Mẹ Hạnh",
                "password": "StrongScoped#2026",
            },
        ).status_code
        == 201
    )
    csrf = ui_client.post(
        "/api/v1/auth/login",
        json={"email": "scoped-undo@ogk.local", "password": "StrongScoped#2026"},
    ).json()["csrf_token"]
    hx = {"X-CSRF-Token": csrf}

    child_id = ui_client.post(
        "/api/v1/children",
        json={"name": "Bé Na", "age_group": "6-11", "child_view_pin": "1357"},
        headers=hx,
    ).json()["id"]
    code = ui_client.post(
        "/api/v1/enroll/code",
        json={"child_id": child_id, "consent_confirmed": True},
        headers=hx,
    ).json()["code"]
    enroll = ui_client.post(
        "/api/v1/enroll",
        json={
            "pairing_code": code,
            "device_name": "PC-Be-Na",
            "os_version": "Windows 11",
            "device_fingerprint": "fp-scoped-001",
        },
    ).json()
    dev_id = enroll["device_id"]
    dev_headers = {"Authorization": f"Bearer {enroll['access_token']}"}

    # 1. Đổi hạn mức 90p -> 60p (v2), rồi sau đó chặn tiktok.com (v3) và chặn robloxplayerbeta.exe (v4)
    matrix_json = json.dumps([[1] * 48 for _ in range(7)])
    assert (
        ui_client.post(
            f"/dashboard/partials/policy/{child_id}",
            data={
                "weekday_quota_min": "60",
                "weekend_quota_min": "100",
                "schedule_matrix_json": matrix_json,
                "enforce_safesearch": "1",
                "block_doh": "1",
            },
            headers=hx,
        ).status_code
        == 200
    )
    ui_client.post(f"/dashboard/partials/instant-block-domain/{child_id}", data={"domain": "tiktok.com"}, headers=hx)
    ui_client.post(
        f"/dashboard/partials/instant-block-app/{child_id}",
        data={"process_name": "robloxplayerbeta.exe"},
        headers=hx,
    )
    # Lưu thêm hạn mức 50p (v5) rồi bấm hoàn tác dòng 50p (policy_updated): phải quay về 60p nhưng KHÔNG mất tiktok.com & Roblox!
    ui_client.post(
        f"/dashboard/partials/policy/{child_id}",
        data={
            "weekday_quota_min": "50",
            "weekend_quota_min": "80",
            "schedule_matrix_json": matrix_json,
            "enforce_safesearch": "1",
            "block_doh": "1",
        },
        headers=hx,
    )
    logs = ui_client.get(f"/api/v1/audit/{child_id}", headers=hx).json()
    log_50p = next(x for x in logs if "50 phút ngày thường" in x["summary_for_child"])
    r_scoped = ui_client.post(f"/dashboard/partials/undo-audit-log/{log_50p['id']}", headers=hx)
    assert r_scoped.status_code == 200
    assert "Đã hoàn tác" in r_scoped.text
    assert "↻ Áp dụng lại" in r_scoped.text

    pol_after_scoped = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert pol_after_scoped["weekday_quota_min"] == 60
    assert "tiktok.com" in pol_after_scoped["custom_block_domains"]
    assert any(r["process_name"] == "robloxplayerbeta.exe" for r in pol_after_scoped["app_rules"])

    # 2. Chống hoàn tác lặp 2 lần trên cùng 1 dòng (+15p)
    ui_client.post(
        f"/dashboard/partials/quick-action/{dev_id}",
        data={"command_type": "ADD_TIME", "minutes": "15"},
        headers=hx,
    )
    logs2 = ui_client.get(f"/api/v1/audit/{child_id}", headers=hx).json()
    log_add15 = next(x for x in logs2 if x["action"] == "quick_add_time")
    r_u1 = ui_client.post(f"/dashboard/partials/undo-audit-log/{log_add15['id']}", headers=hx)
    assert r_u1.status_code == 200 and "-15 phút" in r_u1.text
    r_u2 = ui_client.post(f"/dashboard/partials/undo-audit-log/{log_add15['id']}", headers=hx)
    assert r_u2.status_code == 200 and "đã được hoàn tác trước đó" in r_u2.text

    # 3. Hoàn tác chặn Roblox -> mở chặn -> bấm Redo (Áp dụng lại) -> chặn lại Roblox!
    log_blk_roblox = next(x for x in logs2 if x["action"] == "instant_block_app")
    assert ui_client.post(f"/dashboard/partials/undo-audit-log/{log_blk_roblox['id']}", headers=hx).status_code == 200
    pol_open = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert not any(r["process_name"] == "robloxplayerbeta.exe" for r in pol_open["app_rules"])

    r_redo = ui_client.post(f"/dashboard/partials/redo-audit-log/{log_blk_roblox['id']}", headers=hx)
    assert r_redo.status_code == 200 and "Đã áp dụng lại" in r_redo.text
    pol_reblocked = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert any(r["process_name"] == "robloxplayerbeta.exe" for r in pol_reblocked["app_rules"])

    # 4. Nút Khôi phục cài đặt mặc định (90p/120p, gỡ hết web/app chặn riêng, vẫn tăng monotonic version)
    ver_before_reset = pol_reblocked["version"]
    r_reset = ui_client.post(
        f"/dashboard/partials/reset-policy-defaults/{child_id}",
        data={"from_page": "schedule"},
        headers=hx,
    )
    assert r_reset.status_code == 200
    assert r_reset.headers.get("HX-Refresh") == "true"
    pol_default = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]
    assert pol_default["version"] == ver_before_reset + 1
    assert pol_default["weekday_quota_min"] == 90
    assert pol_default["weekend_quota_min"] == 120
    assert pol_default["custom_block_domains"] == []
    assert pol_default["custom_allow_domains"] == []
    assert pol_default["app_rules"] == []

    # 5. Xóa lịch sử phụ huynh cũng dọn các bản Policy lịch sử thừa (không còn nút hoàn tác ma)
    assert (
        ui_client.post(
            f"/dashboard/partials/clear-parent-history/{child_id}",
            data={"from_page": "devices"},
            headers=hx,
        ).status_code
        == 200
    )
    r_ov = ui_client.get(f"/dashboard/parent?child_id={child_id}")
    assert "↩ Hoàn tác:" not in r_ov.text
    assert "Luật v" not in r_ov.text

    # 6. Chống truy cập trái phép từ child-view (403)
    cv_csrf = ui_client.post("/api/v1/auth/child-view", json={"child_id": child_id, "pin": "1357"}).json()["csrf_token"]
    assert ui_client.post(f"/dashboard/partials/redo-audit-log/{log_blk_roblox['id']}", headers={"X-CSRF-Token": cv_csrf}).status_code == 403
    assert ui_client.post(f"/dashboard/partials/reset-policy-defaults/{child_id}", headers={"X-CSRF-Token": cv_csrf}).status_code == 403


def test_installed_apps_inventory_1tap_4state_and_auto_hash_enrichment(ui_client: TestClient) -> None:
    """TASK 3: Kiểm tra Auto-Discovery App Inventory qua Heartbeat, thẻ 'Ứng dụng trên máy của con'
    4 trạng thái 1 chạm trên /dashboard/parent/schedule, chữ ký HMAC tương thích ngược và tự làm giàu sha256_list."""
    import hashlib
    from datetime import datetime, timezone
    from server.app.core.security import verify_policy_signature

    assert (
        ui_client.post(
            "/api/v1/auth/register",
            json={
                "email": "inventory-t3@ogk.local",
                "display_name": "Phụ huynh Khoa",
                "password": "StrongInventory#2026",
            },
        ).status_code
        == 201
    )
    csrf = ui_client.post(
        "/api/v1/auth/login",
        json={"email": "inventory-t3@ogk.local", "password": "StrongInventory#2026"},
    ).json()["csrf_token"]
    hx = {"X-CSRF-Token": csrf}

    c_resp = ui_client.post(
        "/api/v1/children",
        json={"name": "Bé Khoa Inventory", "age_group": "6-11", "child_view_pin": "2468"},
        headers=hx,
    )
    assert c_resp.status_code == 201
    child_id = c_resp.json()["id"]

    p_code = ui_client.post(
        "/api/v1/enroll/code",
        json={"child_id": child_id, "consent_confirmed": True},
        headers=hx,
    ).json()["code"]
    enrolled = ui_client.post(
        "/api/v1/enroll",
        json={
            "pairing_code": p_code,
            "device_name": "PC-Khoa-T3",
            "os_version": "Windows 11",
            "device_fingerprint": "fp-khoa-task3-inventory",
        },
    ).json()
    dev_id = enrolled["device_id"]
    hmac_key = enrolled["policy_hmac_key"]
    dev_headers = {"Authorization": f"Bearer {enrolled['access_token']}"}

    # 1. Kiểm tra chữ ký HMAC ban đầu tương thích ngược
    init_signed = enrolled["signed_policy"]
    assert verify_policy_signature(init_signed["policy"], init_signed["hmac_signature"], hmac_key) is True

    sha_v1 = hashlib.sha256(b"roblox-v1").hexdigest()
    sha_v2 = hashlib.sha256(b"roblox-v2-autoupdate").hexdigest()
    sha_edu = hashlib.sha256(b"geogebra-v1").hexdigest()

    # 2. Heartbeat lần 1 gửi danh sách ứng dụng đã cài + digest
    hb1 = ui_client.post(
        "/api/v1/heartbeat",
        headers=dev_headers,
        json={
            "policy_version": 1,
            "active_seconds_today": 120,
            "monotonic_uptime_sec": 300.0,
            "local_wall_utc": datetime.now(timezone.utc).isoformat(),
            "tray_ui_alive": True,
            "agent_status": "online",
            "running_apps": ["robloxplayerbeta.exe"],
            "running_app_hashes": {"robloxplayerbeta.exe": sha_v1},
            "recent_domains": ["olm.vn"],
            "installed_apps_digest": "d" * 64,
            "installed_apps": [
                {
                    "display_name": "Roblox Player",
                    "process_name": "robloxplayerbeta.exe",
                    "publisher": "Roblox Corporation",
                    "original_filename": "RobloxPlayerBeta.exe",
                    "product_name": "Roblox",
                    "sha256": sha_v1,
                    "suggested_group": "games",
                },
                {
                    "display_name": "GeoGebra Classic",
                    "process_name": "geogebra.exe",
                    "publisher": "GeoGebra",
                    "original_filename": "GeoGebra.exe",
                    "product_name": "GeoGebra Classic",
                    "sha256": sha_edu,
                    "suggested_group": "education",
                },
            ],
        },
    )
    assert hb1.status_code == 200

    # Heartbeat lần 2 không gửi installed_apps (digest không đổi) -> server vẫn giữ cache!
    hb2 = ui_client.post(
        "/api/v1/heartbeat",
        headers=dev_headers,
        json={
            "policy_version": 1,
            "active_seconds_today": 180,
            "monotonic_uptime_sec": 360.0,
            "local_wall_utc": datetime.now(timezone.utc).isoformat(),
            "tray_ui_alive": True,
            "agent_status": "online",
        },
    )
    assert hb2.status_code == 200

    # 3. Trang /dashboard/parent/schedule hiển thị thẻ 'Ứng dụng trên máy của Bé Khoa Inventory', 4 trạng thái 1 chạm và ngăn Nâng cao thu gọn
    sched = ui_client.get(f"/dashboard/parent/schedule?child_id={child_id}")
    assert sched.status_code == 200
    assert "Ứng dụng trên máy của Bé Khoa Inventory" in sched.text
    assert "Roblox Player" in sched.text
    assert "Roblox Corporation" in sched.text
    assert "GeoGebra Classic" in sched.text
    assert "Cho phép" in sched.text and "Học tập" in sched.text and "Giải trí / Game" in sched.text and "Chặn" in sched.text
    assert "<details class=\"ogk-collapse\"" in sched.text and "Nâng cao:" in sched.text

    # 4. Phụ huynh bấm 1 chạm Chặn Roblox -> tự đính kèm publisher, original_filename, product_name, sha256 và ký HMAC hợp lệ
    r_blk = ui_client.post(
        f"/dashboard/partials/set-app-rule/{child_id}",
        data={"process_name": "robloxplayerbeta.exe", "display_name": "Roblox Player", "mode": "block"},
        headers=hx,
    )
    assert r_blk.status_code == 200
    assert "active-block" in r_blk.text

    signed_after_blk = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()
    assert verify_policy_signature(signed_after_blk["policy"], signed_after_blk["hmac_signature"], hmac_key) is True
    roblox_rule = next(
        r for r in signed_after_blk["policy"]["app_rules"] if r["process_name"] == "robloxplayerbeta.exe"
    )
    assert roblox_rule["action"] == "block"
    assert roblox_rule["publisher"] == "Roblox Corporation"
    assert roblox_rule["original_filename"] == "RobloxPlayerBeta.exe"
    assert roblox_rule["sha256"] == sha_v1

    # Chuyển GeoGebra sang Học tập -> action=allow, group=education
    r_edu = ui_client.post(
        f"/dashboard/partials/set-app-rule/{child_id}",
        data={"process_name": "geogebra.exe", "display_name": "GeoGebra Classic", "mode": "education"},
        headers=hx,
    )
    assert r_edu.status_code == 200
    assert "active-edu" in r_edu.text

    # 5. Giả lập Roblox tự cập nhật (SHA-256 mới) -> Agent gửi discovered_app_hashes trong Heartbeat -> Server tự làm giàu sha256_list + tăng version + ghi Audit NT5
    pol_ver_before = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()["policy"]["version"]
    hb_enrich = ui_client.post(
        "/api/v1/heartbeat",
        headers=dev_headers,
        json={
            "policy_version": pol_ver_before,
            "active_seconds_today": 240,
            "monotonic_uptime_sec": 420.0,
            "local_wall_utc": datetime.now(timezone.utc).isoformat(),
            "tray_ui_alive": True,
            "agent_status": "online",
            "discovered_app_hashes": [
                {
                    "rule_process_name": "robloxplayerbeta.exe",
                    "process_name": "homework.exe",
                    "new_sha256": sha_v2,
                    "publisher": "Roblox Corporation",
                    "original_filename": "RobloxPlayerBeta.exe",
                    "product_name": "Roblox",
                }
            ],
        },
    )
    assert hb_enrich.status_code == 200
    hb_data = hb_enrich.json()
    assert hb_data["policy_update_required"] is True
    assert hb_data["latest_policy_version"] == pol_ver_before + 1

    signed_enriched = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()
    assert verify_policy_signature(signed_enriched["policy"], signed_enriched["hmac_signature"], hmac_key) is True
    enriched_rule = next(
        r for r in signed_enriched["policy"]["app_rules"] if r["process_name"] == "robloxplayerbeta.exe"
    )
    assert sha_v1 in enriched_rule["sha256_list"]
    assert sha_v2 in enriched_rule["sha256_list"]

    # Kiểm tra Audit Log NT5 ghi nhận app_hash_auto_enriched minh bạch cho cả phụ huynh & trẻ
    logs = ui_client.get(f"/api/v1/audit/{child_id}", headers=hx).json()
    assert any(l["action"] == "app_hash_auto_enriched" for l in logs)
    assert any(l["action"] == "app_rule_updated" for l in logs)


def test_group_budgets_ui_nt5_and_chores_bonus_time_flow(ui_client: TestClient) -> None:
    """TASK 4: Kiểm tra:
    - Lưu ngân sách theo nhóm (`group_budgets`) + múi giờ (`timezone_offset_min`) trên /dashboard/parent/schedule và ký HMAC.
    - Thanh tiến độ nhóm (Tổng hôm nay, Học tập, Trò chơi, Giải trí) hiển thị đồng nhất trên Parent Overview & Child Portal (NT5).
    - Luồng Nhiệm vụ thưởng thêm giờ: Phụ huynh giao việc -> Trẻ bấm 'Em đã làm xong!' -> Phụ huynh xác nhận 1 chạm
      -> tạo lệnh ADD_TIME có entry_id/delta_sec bất biến & ghi Audit Log NT5."""
    from datetime import datetime, timezone
    from server.app.core.security import verify_policy_signature

    assert (
        ui_client.post(
            "/api/v1/auth/register",
            json={
                "email": "chores-t4@ogk.local",
                "display_name": "Bố Tuấn",
                "password": "StrongChores#2026",
            },
        ).status_code
        == 201
    )
    csrf = ui_client.post(
        "/api/v1/auth/login",
        json={"email": "chores-t4@ogk.local", "password": "StrongChores#2026"},
    ).json()["csrf_token"]
    hx = {"X-CSRF-Token": csrf}

    child_id = ui_client.post(
        "/api/v1/children",
        json={"name": "Bé Bống", "age_group": "6-11", "child_view_pin": "1122"},
        headers=hx,
    ).json()["id"]
    p_code = ui_client.post(
        "/api/v1/enroll/code",
        json={"child_id": child_id, "consent_confirmed": True},
        headers=hx,
    ).json()["code"]
    enrolled = ui_client.post(
        "/api/v1/enroll",
        json={
            "pairing_code": p_code,
            "device_name": "PC-Bong-T4",
            "os_version": "Windows 11",
            "device_fingerprint": "fp-bong-task4-chores",
        },
    ).json()
    dev_id = enrolled["device_id"]
    hmac_key = enrolled["policy_hmac_key"]
    dev_headers = {"Authorization": f"Bearer {enrolled['access_token']}"}

    # 1. Lưu cấu hình Ngân sách theo nhóm & Múi giờ từ trang Lịch & Luật -> xác minh chữ ký HMAC
    r_sched = ui_client.get(f"/dashboard/parent/schedule?child_id={child_id}")
    assert r_sched.status_code == 200
    assert "Ngân sách theo nhóm ứng dụng" in r_sched.text
    assert "gb_games" in r_sched.text and "timezone_offset_min" in r_sched.text

    matrix_json = json.dumps([[1] * 48 for _ in range(7)])
    r_save = ui_client.post(
        f"/dashboard/partials/policy/{child_id}",
        data={
            "weekday_quota_min": "90",
            "weekend_quota_min": "120",
            "timezone_offset_min": "420",
            "gb_education": "0",
            "gb_games": "40",
            "gb_entertainment": "25",
            "schedule_matrix_json": matrix_json,
            "enforce_safesearch": "1",
            "block_doh": "1",
        },
        headers=hx,
    )
    assert r_save.status_code == 200

    signed = ui_client.get(f"/api/v1/policy/{dev_id}", headers=dev_headers).json()
    assert verify_policy_signature(signed["policy"], signed["hmac_signature"], hmac_key) is True
    assert signed["policy"]["timezone_offset_min"] == 420
    assert signed["policy"]["group_budgets"]["games"] == 40
    assert signed["policy"]["group_budgets"]["entertainment"] == 25
    assert signed["policy"]["group_budgets"]["education"] == 0

    # Gửi heartbeat kèm group_active_seconds -> kiểm tra Parent Overview & Child Portal hiển thị đồng nhất (NT5)
    assert (
        ui_client.post(
            "/api/v1/heartbeat",
            headers=dev_headers,
            json={
                "policy_version": signed["policy"]["version"],
                "active_seconds_today": 1800,
                "monotonic_uptime_sec": 1800.0,
                "local_wall_utc": datetime.now(timezone.utc).isoformat(),
                "tray_ui_alive": True,
                "agent_status": "online",
                "group_active_seconds": {"education": 1200, "games": 600, "entertainment": 300},
            },
        ).status_code
        == 200
    )

    ov_html = ui_client.get(f"/dashboard/parent?child_id={child_id}").text
    child_html = ui_client.get(f"/dashboard/child?child_id={child_id}").text
    for page_html in (ov_html, child_html):
        assert "Tổng hôm nay" in page_html
        assert "Học tập" in page_html and "20p · Không giới hạn" in page_html
        assert "Trò chơi" in page_html and "10 / 40 phút" in page_html
        assert "Giải trí" in page_html and "5 / 25 phút" in page_html

    # 2. Luồng đầy đủ Nhiệm vụ thưởng thêm giờ: Phụ huynh giao việc -> Trẻ báo xong -> Phụ huynh duyệt 1 chạm
    r_create = ui_client.post(
        f"/dashboard/partials/tasks/{child_id}/create",
        data={"title": "Làm xong bài tập Toán", "reward_minutes": "15"},
        headers=hx,
    )
    assert r_create.status_code == 200
    assert "Làm xong bài tập Toán" in r_create.text

    tasks_list = ui_client.get(f"/api/v1/children/{child_id}/tasks", headers=hx).json()
    assert len(tasks_list) == 1
    task_id = tasks_list[0]["id"]
    assert tasks_list[0]["status"] == "open"
    assert tasks_list[0]["reward_minutes"] == 15

    # Trẻ thấy nhiệm vụ trong Sổ tay OGK và bấm 'Em đã làm xong!' (dùng phiên child-view thật)
    child_today_before = ui_client.get(f"/dashboard/child?child_id={child_id}").text
    assert "Làm xong bài tập Toán" in child_today_before
    assert "Em đã làm xong!" in child_today_before

    r_done = ui_client.post(f"/dashboard/partials/child-tasks/{task_id}/done", headers=hx)
    assert r_done.status_code == 200
    assert "Đang chờ Bố/Mẹ xác nhận" in r_done.text

    tasks_after_done = ui_client.get(f"/api/v1/children/{child_id}/tasks", headers=hx).json()
    assert tasks_after_done[0]["status"] == "child_done"

    # Phụ huynh bấm 1 chạm Xác nhận & Thưởng +15p
    r_approve = ui_client.post(f"/dashboard/partials/tasks/{task_id}/approve", headers=hx)
    assert r_approve.status_code == 200
    assert "Đã thưởng +15p" in r_approve.text

    tasks_final = ui_client.get(f"/api/v1/children/{child_id}/tasks", headers=hx).json()
    assert tasks_final[0]["status"] == "approved"
    assert tasks_final[0]["completed_at"] is not None

    # Kiểm tra Agent nhận được lệnh ADD_TIME +15 phút có entry_id & delta_sec=900 qua Heartbeat fallback
    hb_after = ui_client.post(
        "/api/v1/heartbeat",
        headers=dev_headers,
        json={
            "policy_version": signed["policy"]["version"],
            "active_seconds_today": 1860,
            "monotonic_uptime_sec": 1860.0,
            "local_wall_utc": datetime.now(timezone.utc).isoformat(),
            "tray_ui_alive": True,
            "agent_status": "online",
        },
    ).json()
    add_cmds = [c for c in hb_after["pending_commands"] if c["command_type"] == "ADD_TIME"]
    assert len(add_cmds) >= 1
    assert add_cmds[-1]["payload"]["minutes"] == 15
    assert add_cmds[-1]["payload"]["delta_sec"] == 900
    assert add_cmds[-1]["payload"]["entry_id"]

    # Kiểm tra Audit Log NT5 ghi đủ 3 bước minh bạch cho cả phụ huynh & trẻ
    audit_actions = {l["action"] for l in ui_client.get(f"/api/v1/audit/{child_id}", headers=hx).json()}
    assert {"task_created", "task_child_done", "task_approved"}.issubset(audit_actions)


def test_gated_uninstall_online_password_and_offline_totp_fallback(
    ui_client: TestClient,
    tmp_path: Path,
) -> None:
    """TASK 5: Kiểm tra cổng gỡ cài đặt & khôi phục mạng hợp pháp (CẤM 2 & F4):
    - `NGAT_VA_KHOI_PHUC_OGK.bat` trong `ogk-may-con.zip` gọi `agent.launcher --verify-uninstall` (không tắt 1-chạm bỏ qua xác thực).
    - Xác thực trực tuyến mật khẩu Phụ huynh ghi `device_uninstall_verified` vào `audit_logs`.
    - Fallback ngoại tuyến bằng mã TOTP 6 chữ số RFC 6238 lưu DPAPI khi máy chủ không kết nối được.
    - Xác minh tài liệu PRIVACY.md, THREATMODEL.md và BaoCaoKyThuatMang.md đồng bộ đầy đủ."""
    import io
    import zipfile
    from agent.launcher import verify_and_run_gated_uninstall
    from agent.service.cache import LocalCacheDB
    from agent.service.enforcer import OGKAgentEnforcer
    from agent.service.sync_client import AgentSyncClient
    from agent.shared.crypto import compute_totp_code

    parent_pwd = "StrongUninstall#2026"
    assert (
        ui_client.post(
            "/api/v1/auth/register",
            json={
                "email": "gated-uninstall-t5@ogk.local",
                "display_name": "Mẹ Lan T5",
                "password": parent_pwd,
            },
        ).status_code
        == 201
    )
    csrf = ui_client.post(
        "/api/v1/auth/login",
        json={"email": "gated-uninstall-t5@ogk.local", "password": parent_pwd},
    ).json()["csrf_token"]
    hx = {"X-CSRF-Token": csrf}

    # 1. Bật 2FA TOTP cho phụ huynh để đồng bộ recovery_totp_secret lúc Enrollment
    totp_setup = ui_client.post("/api/v1/auth/2fa/setup", headers=hx).json()
    totp_secret = totp_setup["secret"]
    enable_code = compute_totp_code(totp_secret)
    assert (
        ui_client.post(
            "/api/v1/auth/2fa/enable",
            json={"secret": totp_secret, "code": enable_code},
            headers=hx,
        ).status_code
        == 200
    )

    # 2. Kiểm tra gói ogk-may-con.zip không chứa script tắt không xác thực mà gọi --verify-uninstall
    zip_resp = ui_client.get("/dashboard/download/ogk-may-con.zip")
    assert zip_resp.status_code == 200
    with zipfile.ZipFile(io.BytesIO(zip_resp.content)) as zf:
        bat_text = zf.read("OGK-May-Con/NGAT_VA_KHOI_PHUC_OGK.bat").decode("utf-8", errors="ignore")
    assert "python -m agent.launcher --verify-uninstall" in bat_text
    assert "Remove-NetFirewallRule" not in bat_text

    # 3. Ghép đôi thiết bị -> nhận recovery_totp_secret -> kiểm tra /uninstall-verify online + audit log
    child_id = ui_client.post(
        "/api/v1/children",
        json={"name": "Bé Nam T5", "age_group": "6-11", "child_view_pin": "5678"},
        headers=hx,
    ).json()["id"]
    p_code = ui_client.post(
        "/api/v1/enroll/code",
        json={"child_id": child_id, "consent_confirmed": True},
        headers=hx,
    ).json()["code"]
    enrolled = ui_client.post(
        "/api/v1/enroll",
        json={
            "pairing_code": p_code,
            "device_name": "PC-Nam-T5",
            "os_version": "Windows 11",
            "device_fingerprint": "fp-nam-task5-uninstall",
        },
    ).json()
    assert enrolled["recovery_totp_secret"] == totp_secret
    dev_id = enrolled["device_id"]
    dev_headers = {"Authorization": f"Bearer {enrolled['access_token']}"}

    # Sai mật khẩu -> 401
    r_bad = ui_client.post(
        f"/api/v1/devices/{dev_id}/uninstall-verify",
        json={"parent_password": "WrongPassword#123"},
        headers=dev_headers,
    )
    assert r_bad.status_code == 401

    # Đúng mật khẩu -> 200 + ghi audit log device_uninstall_verified
    r_ok = ui_client.post(
        f"/api/v1/devices/{dev_id}/uninstall-verify",
        json={"parent_password": parent_pwd, "reason": "Phụ huynh gỡ để bảo trì"},
        headers=dev_headers,
    )
    assert r_ok.status_code == 200 and r_ok.json()["authorized"] is True
    # Xác thực lại lần nữa khi thiết bị đã revoked vẫn phải hoạt động để phụ huynh khôi phục mạng
    r_ok_again = ui_client.post(
        f"/api/v1/devices/{dev_id}/uninstall-verify",
        json={"parent_password": parent_pwd, "reason": "Khôi phục mạng lại"},
        headers=dev_headers,
    )
    assert r_ok_again.status_code == 200 and r_ok_again.json()["authorized"] is True
    audit_actions = {l["action"] for l in ui_client.get(f"/api/v1/audit/{child_id}", headers=hx).json()}
    assert "device_uninstall_verified" in audit_actions

    # 4. Kiểm tra fallback TOTP 6 số ngoại tuyến phía Agent (khi máy chủ không kết nối được)
    cache = LocalCacheDB(tmp_path / "gated_uninstall.db")
    try:
        cache.set_state("device_id", str(dev_id))
        cache.set_state("child_id", str(child_id))
        cache.set_state("refresh_token", enrolled["refresh_token"], protect_dpapi=True)
        cache.set_state("policy_hmac_key", enrolled["policy_hmac_key"], protect_dpapi=True)
        cache.set_state("recovery_totp_secret", totp_secret, protect_dpapi=True)

        enforcer = OGKAgentEnforcer(cache=cache, lock_workstation_fn=lambda: None)
        sync_client = AgentSyncClient(enforcer=enforcer, server_url="http://127.0.0.1:1")
        assert sync_client.load_saved_credentials() is True

        # Giả lập máy chủ hoàn toàn ngoại tuyến
        sync_client.verify_uninstall = lambda _pwd: {  # type: ignore[method-assign]
            "authorized": False,
            "offline": True,
            "detail": "Server offline",
        }
        recovered_calls: list[str] = []

        def _fake_recovery() -> dict[str, bool]:
            recovered_calls.append("recovered")
            return {
                "firewall_cleaned": True,
                "dns_restored": True,
                "browser_doh_cleared": True,
                "service_stopped": True,
            }

        # Sai mã TOTP -> từ chối, KHÔNG khôi phục mạng
        bad_res = verify_and_run_gated_uninstall(
            sync_client,
            parent_password="any",
            totp_code="000000",
            for_time=1700000000,
            recovery_fn=_fake_recovery,
        )
        assert bad_res["authorized"] is False
        assert bad_res["recovered"] is False
        assert recovered_calls == []

        # Đúng mã TOTP 6 số RFC 6238 -> cho phép & khôi phục sạch mạng/tường lửa/dịch vụ
        good_code = compute_totp_code(totp_secret, for_time=1700000000)
        ok_res = verify_and_run_gated_uninstall(
            sync_client,
            parent_password="",
            totp_code=good_code,
            for_time=1700000000,
            recovery_fn=_fake_recovery,
        )
        assert ok_res["authorized"] is True
        assert ok_res["recovered"] is True
        assert ok_res["method"] == "offline_totp"
        assert len(recovered_calls) == 1
    finally:
        cache.close()

    # 5. Xác minh 3 tài liệu tuân thủ đã được đồng bộ đầy đủ
    root_dir = Path(__file__).resolve().parents[2]
    privacy_md = (root_dir / "docs" / "PRIVACY.md").read_text(encoding="utf-8")
    threat_md = (root_dir / "docs" / "THREATMODEL.md").read_text(encoding="utf-8")
    net_md = (root_dir / "docs" / "BaoCaoKyThuatMang.md").read_text(encoding="utf-8")

    for token in ("child_tasks", "group_budgets_json", "timezone_offset_min", "DEVICE_INSTALLED_APPS", "time_ledger"):
        assert token in privacy_md, f"PRIVACY.md thiếu {token}"
    for token in ("tray_tamper_detected", "OGK-DNS-Guard-", "timezone_offset_min", "OriginalFilename", "device_uninstall_verified"):
        assert token in threat_md, f"THREATMODEL.md thiếu {token}"
    for token in ("[::1]:53", "QUIC", "OGK-DNS-Guard-", "timezone_offset_min", "time_ledger"):
        assert token in net_md, f"BaoCaoKyThuatMang.md thiếu {token}"





