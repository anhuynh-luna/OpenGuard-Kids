"""Kiểm thử nghiệm thu Giai đoạn 4 & 5 (Gate 4 & Gate 5): OGK-Agent Service, DNS Proxy & Tray UI."""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from dnslib import A, QTYPE, RCODE, RR, DNSRecord

from agent.service.app_controller import AppController, compute_file_sha256
from agent.service.cache import LocalCacheDB
from agent.service.dns_proxy import DNSDecisionEngine, LocalDNSProxy
from agent.service.enforcer import OGKAgentEnforcer, default_policy_dict
from agent.service.timer import ScreenTimeTracker, evaluate_schedule_7x48
from agent.shared.crypto import canonical_json
from agent.shared.ipc import IPCClient
from agent.tray.tray_app import create_shield_icon


def test_schedule_matrix_7x48_evaluation() -> None:
    # Chỉ cho phép 19:00-20:30 (slot 38, 39, 40) các ngày trong tuần
    matrix = [[1 if 38 <= s < 41 else 0 for s in range(48)] for _ in range(7)]
    dt_allowed = datetime(2026, 12, 3, 19, 15, tzinfo=timezone.utc)
    dt_blocked = datetime(2026, 12, 3, 21, 0, tzinfo=timezone.utc)
    assert evaluate_schedule_7x48(matrix, dt_allowed) is True
    assert evaluate_schedule_7x48(matrix, dt_blocked) is False


def test_screentime_idle_and_lock_exclusion_and_grace() -> None:
    mono_now = [1000.0]
    wall_now = [datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)]  # 19:00 UTC+7

    tracker = ScreenTimeTracker(
        monotonic_fn=lambda: mono_now[0],
        wall_utc_fn=lambda: wall_now[0],
        grace_save_work_sec=60,
    )
    policy = default_policy_dict()
    policy["weekday_quota_min"] = 3  # 180 giây

    # Idle 310 giây (> 5 phút) -> KHÔNG cộng thời gian
    mono_now[0] += 60.0
    wall_now[0] += timedelta(seconds=60)
    r1 = tracker.tick(policy, idle_seconds=310.0, screen_locked=False)
    assert r1.active_seconds_today == 0

    # Màn hình đang khóa -> KHÔNG cộng thời gian
    mono_now[0] += 60.0
    wall_now[0] += timedelta(seconds=60)
    r2 = tracker.tick(policy, idle_seconds=0.0, screen_locked=True)
    assert r2.active_seconds_today == 0

    # Sử dụng thực 120 giây -> còn 60 giây (kích hoạt cảnh báo 1 phút)
    mono_now[0] += 120.0
    wall_now[0] += timedelta(seconds=120)
    r3 = tracker.tick(policy, idle_seconds=5.0, screen_locked=False)
    assert r3.active_seconds_today == 120
    assert r3.remaining_seconds == 60
    assert r3.warning_minutes in (10, 5, 1)

    # Dùng thêm 60 giây -> hết quota -> vào ân hạn 60 giây lưu bài, chưa khóa ngay
    mono_now[0] += 60.0
    wall_now[0] += timedelta(seconds=60)
    r4 = tracker.tick(policy, idle_seconds=2.0, screen_locked=False)
    assert r4.remaining_seconds == 0
    assert r4.in_grace_period is True
    assert r4.should_lock is False

    # Qua 61 giây ân hạn -> khóa phiên
    mono_now[0] += 61.0
    wall_now[0] += timedelta(seconds=61)
    r5 = tracker.tick(policy, idle_seconds=2.0, screen_locked=False)
    assert r5.in_grace_period is False
    assert r5.should_lock is True


def test_monotonic_clock_anti_rollback() -> None:
    mono_now = [500.0]
    wall_now = [datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)]
    tracker = ScreenTimeTracker(
        monotonic_fn=lambda: mono_now[0],
        wall_utc_fn=lambda: wall_now[0],
    )
    policy = default_policy_dict()
    policy["weekday_quota_min"] = 30

    # Dùng 10 phút bình thường
    mono_now[0] += 600.0
    wall_now[0] += timedelta(seconds=600)
    r1 = tracker.tick(policy)
    assert r1.active_seconds_today == 600
    assert r1.clock_tamper_detected is False

    # Giả lập trẻ lùi đồng hồ hệ thống 3 giờ về trước
    mono_now[0] += 60.0
    wall_now[0] -= timedelta(hours=3)
    r2 = tracker.tick(policy)
    assert r2.clock_tamper_detected is True
    assert r2.active_seconds_today == 660  # Không reset, không tăng quota!
    assert r2.remaining_seconds == (30 * 60) - 660


def test_app_sha256_detects_renamed_binary(tmp_path: Path) -> None:
    orig_bin = tmp_path / "notepad.exe"
    orig_bin.write_bytes(b"OGK-FAKE-NOTEPAD-BINARY-CONTENT-V1")
    renamed_bin = tmp_path / "game_renamed.exe"
    renamed_bin.write_bytes(orig_bin.read_bytes())

    expected_sha = compute_file_sha256(orig_bin)
    assert expected_sha is not None

    controller = AppController()
    rules = [
        {
            "process_name": "notepad.exe",
            "sha256": expected_sha,
            "action": "block",
            "label": "Notepad",
        }
    ]

    # Dù bị đổi tên thành game_renamed.exe, vẫn bị phát hiện và chặn bằng SHA-256
    decision = controller.evaluate_process("game_renamed.exe", renamed_bin, rules)
    assert decision.allowed is False
    assert decision.matched_by == "sha256"

    # Tiến trình hệ thống cốt lõi tuyệt đối không bị chặn
    sys_dec = controller.evaluate_process("explorer.exe", None, [{"process_name": "explorer.exe", "action": "block"}])
    assert sys_dec.allowed is True


def test_dns_proxy_nt6_subdomain_safesearch_and_doh() -> None:
    catalog = {
        "blocked-sim-01.example": "inappropriate",
        "facebook.com": "social",
        "olm.vn": "education",
    }
    engine = DNSDecisionEngine(domain_catalog=catalog)
    policy = default_policy_dict()
    # Cố tình đưa tongdai111.vn vào custom_block_domains -> NT6 vẫn phải cho phép!
    policy["custom_block_domains"] = ["tongdai111.vn", "custom-blocked.example"]

    # 1. NT6 miễn chặn vĩnh viễn
    assert engine.evaluate("tongdai111.vn", policy).action == "ALLOW_NT6"
    assert engine.evaluate("hotline.tongdai111.vn", policy).action == "ALLOW_NT6"

    # 2. Chặn miền gốc chặn luôn subdomain
    assert engine.evaluate("blocked-sim-01.example", policy).action == "BLOCK"
    assert engine.evaluate("m.blocked-sim-01.example", policy).action == "BLOCK"
    assert engine.evaluate("api.custom-blocked.example", policy).action == "BLOCK"
    assert engine.evaluate("m.facebook.com", policy).action == "BLOCK"

    # 3. SafeSearch
    ss_google = engine.evaluate("www.google.com", policy)
    assert ss_google.action == "SAFESEARCH"
    assert ss_google.redirect_target == "forcesafesearch.google.com"

    # 4. DoH Canary -> NXDOMAIN; DoH Endpoint -> BLOCK
    assert engine.evaluate("use-application-dns.net", policy).action == "NXDOMAIN"
    assert engine.evaluate("dns.google", policy).action == "BLOCK"
    assert engine.evaluate("cloudflare-dns.com", policy).action == "BLOCK"

    # 5. Kiểm tra đóng gói gói tin DNS + RAM TTL cache trong LocalDNSProxy
    upstream_calls = [0]

    def fake_upstream(raw_q: bytes) -> bytes:
        upstream_calls[0] += 1
        req = DNSRecord.parse(raw_q)
        rep = req.reply()
        rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=120))
        return rep.pack()

    proxy = LocalDNSProxy(
        engine=engine,
        get_policy=lambda: policy,
        upstream_resolver=fake_upstream,
    )

    # DoH canary trả NXDOMAIN
    rep_canary = DNSRecord.parse(proxy.handle_packet(DNSRecord.question("use-application-dns.net").pack()))
    assert rep_canary.header.rcode == RCODE.NXDOMAIN

    # SafeSearch trả CNAME forcesafesearch.google.com
    rep_ss = DNSRecord.parse(proxy.handle_packet(DNSRecord.question("www.google.com").pack()))
    assert str(rep_ss.rr[0].rdata).rstrip(".") == "forcesafesearch.google.com"

    # Miền bị chặn trả 0.0.0.0
    rep_blk = DNSRecord.parse(proxy.handle_packet(DNSRecord.question("m.blocked-sim-01.example").pack()))
    assert str(rep_blk.rr[0].rdata) == "0.0.0.0"

    # Miền giáo dục hợp lệ gọi upstream lần 1 và hit cache RAM lần 2
    q_edu = DNSRecord.question("olm.vn").pack()
    rep_edu1 = DNSRecord.parse(proxy.handle_packet(q_edu))
    rep_edu2 = DNSRecord.parse(proxy.handle_packet(q_edu))
    assert str(rep_edu1.rr[0].rdata) == "93.184.216.34"
    assert str(rep_edu2.rr[0].rdata) == "93.184.216.34"
    assert upstream_calls[0] == 1


def test_anti_stalkerware_stops_without_tray_ui(tmp_path: Path) -> None:
    mono_now = [100.0]
    cache = LocalCacheDB(tmp_path / "cache.db")
    try:
        enforcer = OGKAgentEnforcer(
            cache=cache,
            monotonic_fn=lambda: mono_now[0],
            tray_timeout_sec=60,
            lock_workstation_fn=lambda: None,
        )
        # Khi Tray UI còn nhịp tim -> hoạt động bình thường
        assert enforcer.step_once(interactive_session_active=True) is not None
        assert enforcer.fail_safe_stopped is False

        # Quá 61 giây không có nhịp tim Tray UI -> tự dừng (chống chạy ẩn NT1)
        mono_now[0] += 61.0
        assert enforcer.step_once(interactive_session_active=True) is None
        assert enforcer.fail_safe_stopped is True
    finally:
        cache.close()


def test_agent_hmac_reject_ipc_wipe_and_tray_icon(tmp_path: Path) -> None:
    cache = LocalCacheDB(tmp_path / "agent_ipc.db")
    secret_key = "a" * 64
    try:
        enforcer = OGKAgentEnforcer(
            cache=cache,
            policy_hmac_key=secret_key,
            lock_workstation_fn=lambda: None,
        )

        # Chính sách ký HMAC hợp lệ -> chấp nhận
        new_pol = default_policy_dict()
        new_pol["version"] = 2
        new_pol["weekday_quota_min"] = 75
        valid_sig = hmac.new(
            secret_key.encode("utf-8"),
            canonical_json(new_pol).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        assert enforcer.apply_signed_policy(new_pol, valid_sig) is True
        assert enforcer.policy["version"] == 2

        # Sửa 1 ký tự -> từ chối ngay, giữ chính sách cũ v2
        tampered_pol = dict(new_pol)
        tampered_pol["version"] = 3
        tampered_pol["weekday_quota_min"] = 999
        assert enforcer.apply_signed_policy(tampered_pol, valid_sig) is False
        assert enforcer.policy["version"] == 2

        # Hàng đợi sự kiện ngoại tuyến & lệnh WIPE_LOCAL_CACHE (NĐ 13/2023)
        cache.enqueue_event(device_id=1, child_id=1, event_type="domain_query", subject="olm.vn")
        assert cache.count_events() >= 1
        res_wipe = enforcer.handle_command("WIPE_LOCAL_CACHE", {})
        assert res_wipe["wiped_events"] >= 1
        assert cache.count_events() == 0

        # Kiểm tra IPC loopback có xác thực token
        token = enforcer.start_background_servers(ipc_port=0, enable_dns_proxy=False)
        assert enforcer._ipc is not None
        port = enforcer._ipc.port

        bad_client = IPCClient(token="wrong-token", port=port)
        with pytest.raises(httpx.HTTPStatusError):
            bad_client.get_status()

        good_client = IPCClient(token=token, port=port)
        hb = good_client.send_tray_heartbeat(idle_seconds=12.5, tray_visible=True)
        assert hb["ok"] is True
        st = good_client.get_status()
        assert st["policy_version"] == 2

        req_res = good_client.submit_child_request(
            request_type="extra_time",
            requested_minutes=15,
            child_note="Con xin thêm 15 phút làm bài",
        )
        assert req_res["queued"] is True

        # Kiểm tra icon Tray Pillow (bình thường & cảnh báo <10 phút)
        icon_ok = create_shield_icon(warning_mode=False)
        icon_warn = create_shield_icon(warning_mode=True)
        assert icon_ok.size == (64, 64)
        assert icon_warn.size == (64, 64)
    finally:
        enforcer.stop_background_servers()
        cache.close()


def test_policy_update_clears_dns_cache_and_ws_ssl_context(tmp_path: Path) -> None:
    """Khi nhận chính sách mới, DNS Proxy xóa cache RAM ngay để chặn/mở chặn có hiệu lực tức thì; WSS hỗ trợ lab TLS."""
    import ssl
    from agent.service.sync_client import AgentSyncClient

    cache = LocalCacheDB(tmp_path / "cache_flush.db")
    secret_key = "b" * 64
    try:
        enforcer = OGKAgentEnforcer(
            cache=cache,
            policy_hmac_key=secret_key,
            lock_workstation_fn=lambda: None,
        )

        def fake_upstream(raw_q: bytes) -> bytes:
            req = DNSRecord.parse(raw_q)
            rep = req.reply()
            rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=300))
            return rep.pack()

        engine = DNSDecisionEngine(domain_catalog={})
        proxy = LocalDNSProxy(
            engine=engine,
            get_policy=lambda: enforcer.policy,
            upstream_resolver=fake_upstream,
        )
        enforcer._dns_proxy = proxy

        # Lần 1: tiktok.com được phép và được lưu vào cache RAM
        q_tiktok = DNSRecord.question("tiktok.com").pack()
        r_allow = DNSRecord.parse(proxy.handle_packet(q_tiktok))
        assert str(r_allow.rr[0].rdata) == "93.184.216.34"
        assert len(proxy._cache) >= 1

        # Cập nhật chính sách v2 chặn tiktok.com -> tự động clear_cache() -> trả 0.0.0.0 ngay
        pol_block = default_policy_dict()
        pol_block["version"] = 2
        pol_block["custom_block_domains"] = ["tiktok.com"]
        sig_block = hmac.new(
            secret_key.encode("utf-8"),
            canonical_json(pol_block).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        assert enforcer.apply_signed_policy(pol_block, sig_block) is True
        assert len(proxy._cache) == 0

        r_block = DNSRecord.parse(proxy.handle_packet(q_tiktok))
        assert str(r_block.rr[0].rdata) == "0.0.0.0"

        # Cập nhật chính sách v3 mở chặn tiktok.com -> trả lại IP thật ngay
        pol_unblock = default_policy_dict()
        pol_unblock["version"] = 3
        pol_unblock["custom_block_domains"] = []
        pol_unblock["custom_allow_domains"] = ["tiktok.com"]
        sig_unblock = hmac.new(
            secret_key.encode("utf-8"),
            canonical_json(pol_unblock).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        assert enforcer.apply_signed_policy(pol_unblock, sig_unblock) is True

        r_unblock = DNSRecord.parse(proxy.handle_packet(q_tiktok))
        assert str(r_unblock.rr[0].rdata) == "93.184.216.34"

        # Kiểm tra SSLContext cho WebSocket WSS với self-signed cert
        sync_wss = AgentSyncClient(enforcer=enforcer, server_url="https://192.168.1.10:8443", verify_ssl=False)
        ctx = sync_wss._ws_ssl_context("wss://192.168.1.10:8443/api/v1/ws/agent")
        assert isinstance(ctx, ssl.SSLContext)
        assert ctx.verify_mode == ssl.CERT_NONE
        assert sync_wss._ws_ssl_context("ws://127.0.0.1:8000/api/v1/ws/agent") is None
    finally:
        enforcer._dns_proxy = None
        cache.close()


def test_companion_domains_unblock_short_ttl_and_persistent_lock(tmp_path: Path) -> None:
    """Kiểm tra Cải tiến 1A (miền phụ trợ/CDN + eTLD+1), 1C (TTL=5s + SOA) và 2A (trạng thái khóa bền vững)."""
    from agent.shared.default_catalog import DEFAULT_DOMAIN_CATALOG

    engine = DNSDecisionEngine(domain_catalog=DEFAULT_DOMAIN_CATALOG)
    policy = default_policy_dict()
    policy["domain_categories"]["social"] = "block"
    # Mở chặn chat.zalo.me, facebook.com, tiktok.com dù danh mục social đang chặn mặc định
    policy["custom_allow_domains"] = ["chat.zalo.me", "facebook.com", "tiktok.com"]

    # 1A: Zalo (gốc + subdomain anh em + CDN)
    for host in ("chat.zalo.me", "zalo.me", "id.zalo.me", "s120.zadn.vn", "api.zaloapp.com"):
        assert engine.evaluate(host, policy).action == "ALLOW", host

    # 1A: Facebook (gốc + fbcdn.net + fb.com)
    for host in ("www.facebook.com", "static.xx.fbcdn.net", "fb.com"):
        assert engine.evaluate(host, policy).action == "ALLOW", host

    # 1A: TikTok (gốc + tiktokv.com + tiktokcdn.com)
    for host in ("www.tiktok.com", "api16-normal.tiktokv.com", "v16-webapp.tiktokcdn.com"):
        assert engine.evaluate(host, policy).action == "ALLOW", host

    # Các mạng xã hội khác không được mở chặn vẫn bị chặn bình thường
    assert engine.evaluate("instagram.com", policy).action == "BLOCK"

    # 1C: Gói tin chặn A có TTL=5s, AAAA trả NXDOMAIN kèm SOA TTL=5s
    proxy = LocalDNSProxy(engine=engine, get_policy=lambda: policy, upstream_resolver=lambda q: q)
    rep_a = DNSRecord.parse(proxy.handle_packet(DNSRecord.question("instagram.com", "A").pack()))
    assert str(rep_a.rr[0].rdata) == "0.0.0.0"
    assert rep_a.rr[0].ttl == 5

    rep_aaaa = DNSRecord.parse(proxy.handle_packet(DNSRecord.question("instagram.com", "AAAA").pack()))
    assert rep_aaaa.header.rcode == RCODE.NXDOMAIN
    assert len(rep_aaaa.auth) == 1
    assert rep_aaaa.auth[0].ttl == 5

    # 2A: LOCK_NOW -> is_locked=True + lưu cache bền vững -> UNLOCK_NOW / unlock_local -> mở ngay
    lock_events = [0]
    unlock_events = [0]
    cache_path = tmp_path / "lock_persist.db"
    cache1 = LocalCacheDB(cache_path)
    try:
        enf1 = OGKAgentEnforcer(
            cache=cache1,
            lock_workstation_fn=lambda: lock_events.__setitem__(0, lock_events[0] + 1),
            on_unlock_fn=lambda: unlock_events.__setitem__(0, unlock_events[0] + 1),
        )
        assert enf1.is_locked is False
        enf1.handle_command("LOCK_NOW", {"reason": "Đến giờ ăn cơm rồi con ơi!"})
        assert enf1.is_locked is True
        assert enf1.lock_reason == "Đến giờ ăn cơm rồi con ơi!"
        assert enf1.get_ipc_status()["is_locked"] is True
        assert lock_events[0] == 1
    finally:
        cache1.close()

    # Khởi động lại Agent trên cùng cache -> vẫn giữ trạng thái khóa cho đến khi mở
    cache2 = LocalCacheDB(cache_path)
    try:
        enf2 = OGKAgentEnforcer(
            cache=cache2,
            lock_workstation_fn=lambda: None,
            on_unlock_fn=lambda: unlock_events.__setitem__(0, unlock_events[0] + 1),
        )
        assert enf2.is_locked is True
        assert enf2.lock_reason == "Đến giờ ăn cơm rồi con ơi!"

        enf2.handle_command("UNLOCK_NOW", {"reason": "Mẹ mở lại máy rồi"})
        assert enf2.is_locked is False
        assert unlock_events[0] == 1
        assert cache2.get_state("manual_locked") == "0"
    finally:
        cache2.close()


def test_safesearch_never_bypasses_block_dualstack_dns_and_schedule_unlock(tmp_path: Path) -> None:
    """Kiểm tra:
    - Chặn entertainment / youtube.com vẫn chặn www.youtube.com dù bật SafeSearch.
    - Nhóm 'budget' tự chặn khi hết quota.
    - Mở khóa (UNLOCK_NOW) và +15 phút (ADD_TIME) mở được máy ngay cả khi đang ngoài khung lịch 7x48.
    - LocalDNSProxy hoạt động cả UDP IPv4 (127.0.0.1) và IPv6 (::1).
    """
    import socket
    from agent.shared.default_catalog import DEFAULT_DOMAIN_CATALOG

    engine = DNSDecisionEngine(domain_catalog=DEFAULT_DOMAIN_CATALOG)
    pol = default_policy_dict()
    pol["enforce_safesearch"] = True
    pol["domain_categories"]["entertainment"] = "block"
    assert engine.evaluate("www.youtube.com", pol).action == "BLOCK"
    assert engine.evaluate("m.youtube.com", pol).action == "BLOCK"
    # Google không thuộc entertainment -> vẫn áp dụng SafeSearch bình thường
    assert engine.evaluate("www.google.com", pol).action == "SAFESEARCH"

    # Nhóm games = budget: còn giờ -> ALLOW; hết giờ (_budget_exhausted=True) -> BLOCK
    assert engine.evaluate("roblox.com", pol).action == "ALLOW"
    pol_exhausted = {**pol, "_budget_exhausted": True}
    assert engine.evaluate("roblox.com", pol_exhausted).action == "BLOCK"

    # Lịch 7x48 toàn 0 (giờ nghỉ): step_once -> khóa; gửi UNLOCK_NOW hoặc ADD_TIME -> mở ngay, không tự khóa lại
    mono = [500.0]
    wall = [datetime(2026, 12, 4, 15, 0, 0, tzinfo=timezone.utc)]
    cache = LocalCacheDB(tmp_path / "sched_unlock.db")
    try:
        enf = OGKAgentEnforcer(
            cache=cache,
            monotonic_fn=lambda: mono[0],
            wall_utc_fn=lambda: wall[0],
            lock_workstation_fn=lambda: None,
        )
        enf.auto_os_lock_on_schedule = True
        enf.policy["schedule_matrix"] = [[0] * 48 for _ in range(7)]

        mono[0] += 1.0
        enf.record_tray_heartbeat(idle_seconds=0.0, tray_visible=True)
        t_locked = enf.step_once()
        assert t_locked is not None and t_locked.should_lock is True
        assert enf.is_locked is True

        # Phụ huynh bấm Mở khóa -> mở ngay cả khi ngoài khung lịch
        enf.handle_command("UNLOCK_NOW", {"reason": "Cho con làm nốt bài"})
        mono[0] += 2.0
        wall[0] += timedelta(seconds=2)
        t_unlocked = enf.step_once()
        assert t_unlocked is not None and t_unlocked.should_lock is False
        assert enf.is_locked is False

        # Khóa lại thủ công rồi Phụ huynh duyệt +15 phút -> mở khóa ngay & cộng 15 phút
        enf.handle_command("LOCK_NOW", {"reason": "Tạm khóa"})
        assert enf.is_locked is True
        enf.handle_command("ADD_TIME", {"minutes": 15})
        mono[0] += 1.0
        wall[0] += timedelta(seconds=1)
        t_added = enf.step_once()
        assert t_added is not None and t_added.should_lock is False
        assert enf.is_locked is False
    finally:
        cache.close()

    # Kiểm tra socket thật UDP IPv4 + IPv6 trên cổng ngẫu nhiên
    def fake_up(raw_q: bytes) -> bytes:
        req = DNSRecord.parse(raw_q)
        rep = req.reply()
        rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
        return rep.pack()

    proxy = LocalDNSProxy(engine=engine, get_policy=lambda: default_policy_dict(), host="127.0.0.1", port=0, upstream_resolver=fake_up)
    proxy.start()
    try:
        q_pkt = DNSRecord.question("olm.vn", "A").pack()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s4:
            s4.settimeout(2.0)
            s4.sendto(q_pkt, ("127.0.0.1", proxy.port))
            d4, _ = s4.recvfrom(4096)
        assert str(DNSRecord.parse(d4).rr[0].rdata) == "93.184.216.34"

        if proxy._sock6 is not None:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s6:
                s6.settimeout(2.0)
                s6.sendto(q_pkt, ("::1", proxy.port))
                d6, _ = s6.recvfrom(4096)
            assert str(DNSRecord.parse(d6).rr[0].rdata) == "93.184.216.34"
    finally:
        proxy.stop()


def test_tls_certificate_pinning_live_socket_and_independent_group_budgets(tmp_path: Path) -> None:
    """Kiểm thử:
    1. TLS 1.2+ Certificate Pinning trên socket TLS thật: đúng SHA-256 -> chấp nhận, sai SHA-256 (MITM) -> từ chối SSLError.
    2. Ngân sách thời gian độc lập theo nhóm ứng dụng (F1 Nên có): Học tập không giới hạn, Trò chơi 45 phút riêng.
    """
    import socket
    import ssl
    import threading
    from agent.shared.crypto import verify_server_url_pin
    from server.certs.gen_lab_certs import generate_lab_certificates, get_server_cert_sha256

    # 1. TLS 1.2+ Certificate Pinning trên socket TLS thật
    paths = generate_lab_certificates(tmp_path / "certs", lan_ip="127.0.0.1")
    real_pin = get_server_cert_sha256(paths["server_cert"])
    assert real_pin and len(real_pin) == 64

    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ctx.load_cert_chain(certfile=str(paths["server_cert"]), keyfile=str(paths["server_key"]))

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(5)
    tls_port = srv_sock.getsockname()[1]
    stop_flag = threading.Event()

    def _serve_tls() -> None:
        srv_sock.settimeout(0.2)
        while not stop_flag.is_set():
            try:
                conn, _ = srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with srv_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                    tls_conn.settimeout(0.3)
                    try:
                        tls_conn.recv(16)
                    except OSError:
                        pass
            except OSError:
                pass

    t = threading.Thread(target=_serve_tls, daemon=True)
    t.start()
    try:
        # Đúng vân tay SHA-256 -> cho phép kết nối
        verify_server_url_pin(f"https://127.0.0.1:{tls_port}", real_pin, timeout=3.0)
        # Sai vân tay SHA-256 (giả lập MITM) -> từ chối ngay bằng ssl.SSLError
        with pytest.raises(ssl.SSLError):
            verify_server_url_pin(f"https://127.0.0.1:{tls_port}", "0" * 64, timeout=3.0)
    finally:
        stop_flag.set()
        srv_sock.close()
        t.join(timeout=2.0)

    # 2. Hai bộ đếm ngân sách độc lập (Học tập không giới hạn vs Trò chơi 45 phút riêng)
    cache = LocalCacheDB(tmp_path / "group_budget.db")
    try:
        enf = OGKAgentEnforcer(cache=cache, lock_workstation_fn=lambda: None)
        enf.policy["app_rules"] = [
            {"process_name": "olm_app.exe", "action": "allow", "label": "Học tập"},
            {
                "process_name": "roblox.exe",
                "action": "budget",
                "group": "games",
                "group_budget_min": 45,
                "label": "Trò chơi",
            },
        ]
        # Dùng 30 phút nhóm Trò chơi -> vẫn được phép cả Trò chơi lẫn Học tập
        enf.record_foreground_app_activity("roblox.exe", 30 * 60)
        assert enf.tracker.get_group_remaining_seconds("games", 45) == 15 * 60
        dec_game_ok = enf.app_controller.evaluate_process(
            "roblox.exe", None, enf.policy["app_rules"], group_used_seconds=enf.tracker.group_active_seconds_today
        )
        assert dec_game_ok.allowed is True

        # Dùng thêm 15 phút nhóm Trò chơi (đủ 45 phút) -> chặn Trò chơi (app & web), Học tập vẫn mở bình thường
        enf.record_foreground_app_activity("roblox.exe", 15 * 60)
        assert enf.tracker.is_group_budget_exhausted("games", 45) is True
        dec_game_blk = enf.app_controller.evaluate_process(
            "roblox.exe", None, enf.policy["app_rules"], group_used_seconds=enf.tracker.group_active_seconds_today
        )
        assert dec_game_blk.allowed is False
        assert "45 phút" in dec_game_blk.reason

        dec_edu_ok = enf.app_controller.evaluate_process(
            "olm_app.exe", None, enf.policy["app_rules"], group_used_seconds=enf.tracker.group_active_seconds_today
        )
        assert dec_edu_ok.allowed is True

        # DNS Proxy cũng tự chặn web nhóm 'games' khi hết ngân sách 45p, trong khi 'olm.vn' vẫn cho phép
        runtime_pol = enf._get_runtime_dns_policy()
        assert enf.dns_engine.evaluate("roblox.com", runtime_pol).action == "BLOCK"
        assert enf.dns_engine.evaluate("olm.vn", runtime_pol).action in ("ALLOW", "ALLOW_NT6")
    finally:
        cache.close()


def test_active_tray_watchdog_respawns_and_reports_nt5_tamper(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Kiểm thử Active Tray Watchdog (NT1):
    (a) Mất nhịp tim Tray > 8s kích hoạt respawn trong phiên user + bật cờ tray_tamper_detected mà không tắt thực thi ngay.
    (b) Chuỗi Win32 API (WTSGetActiveConsoleSessionId -> WTSQueryUserToken -> CreateEnvironmentBlock -> CreateProcessAsUser)
        được gọi đúng thứ tự & dọn handle sạch sẽ qua giao diện mock.
    (c) Heartbeat với tray_tamper_detected=True ghi AuditLog NT5 hiển thị cho cả Phụ huynh & Sổ tay Trẻ em
        mà không thay đổi lược đồ/enum của bảng events.
    """
    from fastapi.testclient import TestClient
    from sqlalchemy.orm import Session, sessionmaker

    from agent.service.windows_service import WindowsSessionTraySpawner, is_interactive_user_session_active
    from agent.shared.constants import TRAY_HEARTBEAT_INTERVAL_SEC, TRAY_WATCHDOG_RESPAWN_TIMEOUT_SEC
    from server.app.core.config import settings
    from server.app.core.db import create_ogk_engine, get_db
    from server.app.core.rate_limit import rate_limiter
    from server.app.main import create_app
    from server.app.models import Base

    assert TRAY_HEARTBEAT_INTERVAL_SEC == 3
    assert TRAY_WATCHDOG_RESPAWN_TIMEOUT_SEC == 8

    # 1. Kiểm thử mock Win32 APIs cho WindowsSessionTraySpawner (không cần quyền Admin/LocalSystem)
    calls: list[str] = []
    closed_handles: list[object] = []

    spawner = WindowsSessionTraySpawner(
        python_exe=r"C:\Python312\pythonw.exe",
        working_dir=str(tmp_path),
        wts_get_active_session_id=lambda: (calls.append("WTSGetActiveConsoleSessionId") or 1),
        wts_query_user_token=lambda sid: (calls.append(f"WTSQueryUserToken:{sid}") or "HANDLE_USER_TOKEN"),
        create_environment_block=lambda tok, inherit: (
            calls.append(f"CreateEnvironmentBlock:{tok}:{inherit}") or {"USERNAME": "kid"}
        ),
        create_process_as_user=lambda tok, app, cmd, pa, ta, inh, flags, env, cwd, si: (
            calls.append(f"CreateProcessAsUser:{cmd}") or ("HANDLE_PROC", "HANDLE_THREAD", 4321, 8765)
        ),
        close_handle=lambda h: closed_handles.append(h),
    )
    assert is_interactive_user_session_active(wts_get_active_session_id=lambda: 1) is True
    assert is_interactive_user_session_active(wts_get_active_session_id=lambda: 0xFFFFFFFF) is False

    assert spawner.spawn() is True
    assert calls[0] == "WTSGetActiveConsoleSessionId"
    assert calls[1] == "WTSQueryUserToken:1"
    assert calls[2] == "CreateEnvironmentBlock:HANDLE_USER_TOKEN:False"
    assert calls[3].startswith("CreateProcessAsUser:") and "-m agent.tray.tray_app" in calls[3]
    assert set(closed_handles) == {"HANDLE_PROC", "HANDLE_THREAD", "HANDLE_USER_TOKEN"}

    # Khi không có phiên tương tác (0xFFFFFFFF) -> spawn trả False sạch sẽ
    no_sess_spawner = WindowsSessionTraySpawner(
        wts_get_active_session_id=lambda: 0xFFFFFFFF,
        wts_query_user_token=lambda sid: "UNUSED",
        create_environment_block=lambda tok, inh: {},
        create_process_as_user=lambda *a: None,
    )
    assert no_sess_spawner.spawn() is False

    # 2. Kiểm thử OGKAgentEnforcer: mất nhịp tim > 8s -> respawn + bật tray_tamper_detected + giữ thực thi
    mono_now = [200.0]
    respawn_count = [0]
    cache = LocalCacheDB(tmp_path / "watchdog_ok.db")
    try:
        enforcer = OGKAgentEnforcer(
            cache=cache,
            monotonic_fn=lambda: mono_now[0],
            tray_respawn_timeout_sec=8,
            tray_max_respawn_failures=3,
            tray_respawn_fn=lambda: (respawn_count.__setitem__(0, respawn_count[0] + 1) or True),
            lock_workstation_fn=lambda: None,
        )
        assert enforcer.step_once(interactive_session_active=True) is not None
        assert enforcer.tray_tamper_detected is False
        assert respawn_count[0] == 0

        # Trẻ tắt tray_app.py và chờ 9 giây (> 8s) -> tự respawn, bật cờ tamper, KHÔNG dừng thực thi
        mono_now[0] += 9.0
        tick = enforcer.step_once(interactive_session_active=True)
        assert tick is not None
        assert enforcer.fail_safe_stopped is False
        assert enforcer.tray_tamper_detected is True
        assert respawn_count[0] == 1
        assert enforcer.consecutive_tray_respawn_failures == 0

        # Trong cửa sổ chờ tray mới khởi động (2 giây sau) không gọi respawn trùng
        mono_now[0] += 2.0
        assert enforcer.step_once(interactive_session_active=True) is not None
        assert respawn_count[0] == 1

        # Tray mới khởi động gửi IPC heartbeat -> phục hồi trạng thái khỏe mạnh, vẫn giữ cờ tamper đến khi báo server
        enforcer.record_tray_heartbeat(idle_seconds=0.0, tray_visible=True)
        assert enforcer.tray_visible is True
        assert enforcer.tray_tamper_detected is True

        # 3. Gửi POST /api/v1/heartbeat có tray_tamper_detected=True lên server -> ghi NT5 AuditLog
        rate_limiter.reset()
        monkeypatch.setattr(settings, "dev_http", True)
        db_file = tmp_path / "server_tamper.db"
        eng = create_ogk_engine(f"sqlite:///{db_file.as_posix()}")
        Base.metadata.create_all(eng)
        TestSF = sessionmaker(bind=eng, autocommit=False, autoflush=False, expire_on_commit=False, class_=Session)
        app = create_app()
        app.state.session_factory = TestSF

        def _override_db():
            db = TestSF()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = _override_db
        try:
            with TestClient(app) as client:
                assert (
                    client.post(
                        "/api/v1/auth/register",
                        json={"email": "tamper@ogk.local", "display_name": "Mẹ An", "password": "StrongPass#2026"},
                    ).status_code
                    == 201
                )
                csrf = client.post(
                    "/api/v1/auth/login",
                    json={"email": "tamper@ogk.local", "password": "StrongPass#2026"},
                ).json()["csrf_token"]
                hx = {"X-CSRF-Token": csrf}
                child_id = client.post(
                    "/api/v1/children",
                    json={"name": "Bé Bo", "age_group": "6-11", "child_view_pin": "2468"},
                    headers=hx,
                ).json()["id"]
                code = client.post(
                    "/api/v1/enroll/code",
                    json={"child_id": child_id, "consent_confirmed": True},
                    headers=hx,
                ).json()["code"]
                en = client.post(
                    "/api/v1/enroll",
                    json={
                        "pairing_code": code,
                        "device_name": "Laptop-Be-Bo",
                        "os_version": "Windows 11",
                        "device_fingerprint": "fp-tray-tamper-01",
                    },
                ).json()
                dev_headers = {"Authorization": f"Bearer {en['access_token']}"}

                r_hb = client.post(
                    "/api/v1/heartbeat",
                    json={
                        "policy_version": 1,
                        "active_seconds_today": 120,
                        "monotonic_uptime_sec": 300.0,
                        "local_wall_utc": datetime.now(timezone.utc).isoformat(),
                        "tray_ui_alive": True,
                        "tray_tamper_detected": enforcer.tray_tamper_detected,
                        "agent_status": "online",
                    },
                    headers=dev_headers,
                )
                assert r_hb.status_code == 200
                enforcer.acknowledge_tray_tamper_reported()
                assert enforcer.tray_tamper_detected is False

                # Phụ huynh thấy dòng AuditLog tray_tamper_detected
                audits = client.get(f"/api/v1/audit/{child_id}", headers=hx).json()
                assert any(a["action"] == "tray_tamper_detected" for a in audits)

                # Trẻ em (child-view) cũng thấy minh bạch trong Sổ tay OGK (NT5)
                assert client.post("/api/v1/auth/child-view", json={"child_id": child_id, "pin": "2468"}).status_code == 200
                r_child_audit = client.get("/dashboard/child/audit")
                assert r_child_audit.status_code == 200
                assert "Laptop-Be-Bo" in r_child_audit.text
        finally:
            eng.dispose()
    finally:
        cache.close()


def test_tray_watchdog_3_consecutive_respawn_failures_trigger_nt1_fail_safe(tmp_path: Path) -> None:
    """Kiểm thử NT1 Anti-Stalkerware: chỉ kích hoạt fail_safe_stopped=True sau 3 lần respawn thất bại liên tiếp."""
    mono_now = [500.0]
    attempts = [0]

    def failing_respawn() -> bool:
        attempts[0] += 1
        if attempts[0] == 2:
            raise OSError("Simulated Win32 UI subsystem failure")
        return False

    cache = LocalCacheDB(tmp_path / "watchdog_fail3.db")
    try:
        enforcer = OGKAgentEnforcer(
            cache=cache,
            monotonic_fn=lambda: mono_now[0],
            tray_respawn_timeout_sec=8,
            tray_max_respawn_failures=3,
            tray_respawn_fn=failing_respawn,
            lock_workstation_fn=lambda: None,
        )

        # Mất nhịp tim > 8s -> Thất bại lần 1: vẫn tiếp tục thực thi, bật cờ tamper
        mono_now[0] += 9.0
        assert enforcer.step_once(interactive_session_active=True) is not None
        assert enforcer.consecutive_tray_respawn_failures == 1
        assert enforcer.tray_tamper_detected is True
        assert enforcer.fail_safe_stopped is False

        # Thất bại lần 2 (exception) -> vẫn chưa dừng
        mono_now[0] += 1.0
        assert enforcer.step_once(interactive_session_active=True) is not None
        assert enforcer.consecutive_tray_respawn_failures == 2
        assert enforcer.fail_safe_stopped is False

        # Thất bại lần 3 liên tiếp -> kích hoạt fail_safe_stopped=True (bảo toàn NT1 chống chạy ẩn)
        mono_now[0] += 1.0
        assert enforcer.step_once(interactive_session_active=True) is None
        assert enforcer.consecutive_tray_respawn_failures == 3
        assert enforcer.fail_safe_stopped is True
        assert attempts[0] == 3

        # Tiếp tục dừng cho tới khi có Tray UI hiển thị gửi nhịp tim trở lại
        mono_now[0] += 1.0
        assert enforcer.step_once(interactive_session_active=True) is None
        assert enforcer.fail_safe_stopped is True
    finally:
        cache.close()


def test_lock_overlay_focus_guard_bypass_fallback_and_session_unlock_redisplay(monkeypatch: pytest.MonkeyPatch) -> None:
    """Kiểm thử Lock Overlay Hardening (500ms focus-guard, phát hiện Win+Tab/Win+D/minimize/destroy,
    fallback LockWorkStation giữ nguyên NT6 và tự hiện lại overlay khi mở khóa phiên Windows)."""
    import agent.tray.lock_overlay as lo_mod
    from agent.tray.lock_overlay import (
        FOCUS_GUARD_INTERVAL_MS,
        HOTLINE_111_BANNER_TEXT,
        FullscreenLockOverlay,
    )

    assert FOCUS_GUARD_INTERVAL_MS == 500
    assert "111" in HOTLINE_111_BANNER_TEXT and "tongdai111.vn" in HOTLINE_111_BANNER_TEXT

    class _FakeRoot:
        def __init__(self) -> None:
            self.after_calls: list[tuple[int, object]] = []
            self.cancelled: list[str] = []

        def winfo_screenwidth(self) -> int:
            return 1920

        def winfo_screenheight(self) -> int:
            return 1080

        def after(self, ms: int, fn):
            self.after_calls.append((ms, fn))
            return f"timer-{len(self.after_calls)}"

        def after_cancel(self, tid: str) -> None:
            self.cancelled.append(tid)

    class _FakeWin:
        def __init__(self, hwnd: int = 1001) -> None:
            self.hwnd = hwnd
            self.exists = True
            self.viewable = True
            self.win_state = "normal"
            self.focused_widget: object | None = self
            self.topmost_calls = 0
            self.focus_force_calls = 0
            self.deiconify_calls = 0
            self.geometries: list[str] = []

        def winfo_exists(self) -> bool:
            return self.exists

        def winfo_id(self) -> int:
            return self.hwnd

        def winfo_viewable(self) -> bool:
            return self.viewable

        def state(self) -> str:
            return self.win_state

        def focus_get(self):
            return self.focused_widget

        def deiconify(self) -> None:
            self.deiconify_calls += 1
            self.win_state = "normal"
            self.viewable = True

        def geometry(self, spec: str) -> None:
            self.geometries.append(spec)

        def attributes(self, name: str, val: object) -> None:
            if name == "-topmost" and val is True:
                self.topmost_calls += 1

        def lift(self) -> None:
            pass

        def focus_force(self) -> None:
            self.focus_force_calls += 1
            self.focused_widget = self

        def destroy(self) -> None:
            self.exists = False

    monkeypatch.setattr(lo_mod, "get_virtual_screen_geometry", lambda _root: (-1920, 0, 3840, 1080))
    monkeypatch.setattr(lo_mod, "_resolve_root_hwnd", lambda hwnd: hwnd)

    root = _FakeRoot()
    lock_calls: list[str] = []
    ws_locked = [False]
    fg_hwnd = [1001]
    created_windows: list[_FakeWin] = []

    overlay = FullscreenLockOverlay(
        root,  # type: ignore[arg-type]
        on_request_extra_time=lambda _m, _n: {"sent": True},
        on_verify_parent_password=lambda _p: {"authorized": False},
        on_parent_unlocked=lambda: None,
        focus_guard_interval_ms=500,
        max_bypass_strikes=3,
        lock_workstation_fn=lambda: lock_calls.append("LockWorkStation"),
        is_workstation_locked_fn=lambda: ws_locked[0],
        get_foreground_hwnd_fn=lambda: fg_hwnd[0],
    )

    def _fake_create(*, reason: str, rule_owner: str) -> None:
        win = _FakeWin(hwnd=1001)
        created_windows.append(win)
        overlay._win = win  # type: ignore[assignment]
        overlay._enforce_topmost_once(steal_focus=True)

    monkeypatch.setattr(overlay, "_create_overlay_window", _fake_create)

    # 1. Hiển thị overlay -> lên lịch focus-guard 500ms & phủ toàn bộ màn hình ảo đa màn hình
    overlay.show("Đã hết thời gian hôm nay", rule_owner="Bố/Mẹ (cài đặt trên OGK)")
    assert overlay.is_locked is True
    assert root.after_calls[-1][0] == 500
    assert created_windows[0].geometries[-1] == "3840x1080+-1920+0"

    # 2. Khi đang ở đúng foreground -> guarded bình thường, không tăng strike
    r_ok = overlay.run_focus_guard_tick()
    assert r_ok["action"] == "guarded"
    assert overlay.bypass_strikes == 0
    assert len(lock_calls) == 0

    # 3. Giả lập chuyển Virtual Desktop / Win+Tab (foreground là cửa sổ khác) 3 lần liên tiếp -> fallback LockWorkStation
    fg_hwnd[0] = 9999
    r_s1 = overlay.run_focus_guard_tick()
    assert r_s1["action"] == "restored_focus" and overlay.bypass_strikes == 1
    assert created_windows[0].topmost_calls >= 2
    assert created_windows[0].focus_force_calls >= 2
    assert len(lock_calls) == 0

    r_s2 = overlay.run_focus_guard_tick()
    assert r_s2["action"] == "restored_focus" and overlay.bypass_strikes == 2
    assert len(lock_calls) == 0

    r_s3 = overlay.run_focus_guard_tick()
    assert r_s3["action"] == "fallback_lock"
    assert len(lock_calls) == 1

    # 4. Trong lúc màn hình khóa Windows đang bật -> chờ mở khóa phiên, không spam LockWorkStation
    ws_locked[0] = True
    r_wait = overlay.run_focus_guard_tick()
    assert r_wait["action"] == "waiting_session_unlock"
    assert len(lock_calls) == 1

    # 5. Phiên Windows vừa được mở khóa trong khi vẫn is_locked=True -> tự hiển thị lại overlay!
    ws_locked[0] = False
    fg_hwnd[0] = 1001
    created_windows[0].exists = False  # giả lập cửa sổ cũ bị đóng trước đó
    r_redisplay = overlay.run_focus_guard_tick()
    assert r_redisplay["action"] == "redisplayed_after_unlock"
    assert len(created_windows) == 2
    assert created_windows[1].topmost_calls >= 1

    # 6. Phá hủy cửa sổ bất ngờ khi is_locked=True -> kích hoạt fallback LockWorkStation ngay lập tức
    created_windows[1].exists = False
    r_destroy = overlay.run_focus_guard_tick()
    assert r_destroy["action"] == "fallback_lock"
    assert r_destroy["reason"] == "unexpected_destroy"
    assert len(lock_calls) == 2

    # 7. Khi Phụ huynh mở khóa (hide) -> dừng focus-guard sạch sẽ
    overlay.hide()
    assert overlay.is_locked is False
    assert overlay.run_focus_guard_tick()["action"] == "idle"


def test_dual_stack_ipv6_dns_udp_tcp_aaaa_a_and_doh_canary(monkeypatch: pytest.MonkeyPatch) -> None:
    """TASK 2: Kiểm tra LocalDNSProxy dual-stack IPv4+IPv6 (UDP & TCP), truy vấn A/AAAA,
    DoH canary NXDOMAIN, NT6 ưu tiên tuyệt đối và graceful fallback khi máy tắt IPv6."""
    import socket
    import struct
    from dnslib import AAAA
    from agent.shared.default_catalog import DEFAULT_DOMAIN_CATALOG

    engine = DNSDecisionEngine(domain_catalog=DEFAULT_DOMAIN_CATALOG)
    policy = default_policy_dict()
    policy["block_doh"] = True
    policy["domain_categories"]["social"] = "block"
    policy["custom_block_domains"] = ["tongdai111.vn"]  # NT6 không thể bị chặn

    def fake_upstream(raw_q: bytes) -> bytes:
        req = DNSRecord.parse(raw_q)
        rep = req.reply()
        if req.q.qtype == QTYPE.AAAA:
            rep.add_answer(RR(req.q.qname, QTYPE.AAAA, rdata=AAAA("2001:db8::1"), ttl=60))
        else:
            rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
        return rep.pack()

    def _query_tcp(family: int, addr: tuple[str, int], payload: bytes) -> DNSRecord:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(2.0)
            s.connect(addr)
            s.sendall(struct.pack("!H", len(payload)) + payload)
            hdr = s.recv(2)
            assert len(hdr) == 2
            expected_len = struct.unpack("!H", hdr)[0]
            body = b""
            while len(body) < expected_len:
                chunk = s.recv(expected_len - len(body))
                assert chunk
                body += chunk
            return DNSRecord.parse(body)

    def _query_udp(family: int, addr: tuple[str, int], payload: bytes) -> DNSRecord:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            s.sendto(payload, addr)
            data, _ = s.recvfrom(4096)
            return DNSRecord.parse(data)

    proxy = LocalDNSProxy(
        engine=engine,
        get_policy=lambda: policy,
        host="127.0.0.1",
        port=0,
        upstream_resolver=fake_upstream,
        enable_ipv6=True,
        enable_tcp=True,
    )
    proxy.start()
    try:
        assert proxy._sock is not None
        assert proxy._tcp_sock is not None

        # IPv4 UDP + TCP
        r_v4_a = _query_udp(socket.AF_INET, ("127.0.0.1", proxy.port), DNSRecord.question("olm.vn", "A").pack())
        assert str(r_v4_a.rr[0].rdata) == "93.184.216.34"

        r_v4_tcp_aaaa = _query_tcp(
            socket.AF_INET, ("127.0.0.1", proxy.port), DNSRecord.question("olm.vn", "AAAA").pack()
        )
        assert str(r_v4_tcp_aaaa.rr[0].rdata) == "2001:db8::1"

        # IPv6 [::1] UDP + TCP (nếu máy hỗ trợ IPv6 loopback)
        if proxy.ipv6_active:
            # Allowed A & AAAA qua IPv6 UDP
            r6_allow_a = _query_udp(
                socket.AF_INET6, ("::1", proxy.port), DNSRecord.question("olm.vn", "A").pack()
            )
            assert str(r6_allow_a.rr[0].rdata) == "93.184.216.34"

            r6_allow_aaaa = _query_udp(
                socket.AF_INET6, ("::1", proxy.port), DNSRecord.question("olm.vn", "AAAA").pack()
            )
            assert str(r6_allow_aaaa.rr[0].rdata) == "2001:db8::1"

            # Blocked A -> 0.0.0.0 (TTL=5), Blocked AAAA -> NXDOMAIN + SOA (TTL=5) qua IPv6 UDP & TCP
            r6_blk_a = _query_udp(
                socket.AF_INET6, ("::1", proxy.port), DNSRecord.question("www.facebook.com", "A").pack()
            )
            assert str(r6_blk_a.rr[0].rdata) == "0.0.0.0"
            assert r6_blk_a.rr[0].ttl == 5

            r6_blk_aaaa = _query_tcp(
                socket.AF_INET6, ("::1", proxy.port), DNSRecord.question("www.facebook.com", "AAAA").pack()
            )
            assert r6_blk_aaaa.header.rcode == RCODE.NXDOMAIN
            assert len(r6_blk_aaaa.auth) == 1
            assert r6_blk_aaaa.auth[0].ttl == 5

            # DoH canary -> NXDOMAIN trên cả A và AAAA qua IPv6
            r6_doh_a = _query_udp(
                socket.AF_INET6,
                ("::1", proxy.port),
                DNSRecord.question("use-application-dns.net", "A").pack(),
            )
            assert r6_doh_a.header.rcode == RCODE.NXDOMAIN

            r6_doh_aaaa = _query_tcp(
                socket.AF_INET6,
                ("::1", proxy.port),
                DNSRecord.question("use-application-dns.net", "AAAA").pack(),
            )
            assert r6_doh_aaaa.header.rcode == RCODE.NXDOMAIN

            # NT6 Hotline 111 vẫn luôn được phép qua IPv6
            r6_nt6 = _query_udp(
                socket.AF_INET6, ("::1", proxy.port), DNSRecord.question("tongdai111.vn", "AAAA").pack()
            )
            assert str(r6_nt6.rr[0].rdata) == "2001:db8::1"
    finally:
        proxy.stop()

    # Graceful fallback khi IPv6 bị tắt ở cấp hệ điều hành
    real_socket = socket.socket

    def _no_ipv6_socket(family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0, fileno=None):
        if family == socket.AF_INET6:
            raise OSError("IPv6 disabled on host")
        return real_socket(family, type, proto, fileno)

    monkeypatch.setattr(socket, "socket", _no_ipv6_socket)
    proxy_v4_only = LocalDNSProxy(
        engine=engine,
        get_policy=lambda: policy,
        host="127.0.0.1",
        port=0,
        upstream_resolver=fake_upstream,
        enable_ipv6=True,
        enable_tcp=True,
    )
    proxy_v4_only.start()
    try:
        assert proxy_v4_only._sock is not None
        assert proxy_v4_only._tcp_sock is not None
        assert proxy_v4_only.ipv6_active is False
    finally:
        proxy_v4_only.stop()


def test_dns_ring_buffer_and_activity_observer_zero_subprocess_nt2(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TASK 2: Kiểm tra bộ đệm vòng (ring buffer) trong RAM của LocalDNSProxy & ActivityObserver:
    - Không gọi subprocess `ipconfig /displaydns` khi có LocalDNSProxy.
    - Chỉ trả về eTLD+1 sạch (NT2: không URL đầy đủ, không CDN/noise).
    - Fallback về `ipconfig /displaydns` chỉ khi chạy không có LocalDNSProxy (non-admin)."""
    import subprocess
    from agent.service.activity_observer import ActivityObserver
    from agent.shared.default_catalog import DEFAULT_DOMAIN_CATALOG

    engine = DNSDecisionEngine(domain_catalog=DEFAULT_DOMAIN_CATALOG)
    policy = default_policy_dict()
    policy["domain_categories"]["social"] = "block"

    def fake_upstream(raw_q: bytes) -> bytes:
        req = DNSRecord.parse(raw_q)
        rep = req.reply()
        rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
        return rep.pack()

    proxy = LocalDNSProxy(
        engine=engine,
        get_policy=lambda: policy,
        upstream_resolver=fake_upstream,
        ring_buffer_size=200,
    )

    # Gửi các truy vấn gồm tên miền thật, subdomain, CDN/nhiễu và DoH canary
    for host in (
        "www.khanacademy.org",
        "static.xx.fbcdn.net",        # CDN phụ trợ -> phải bị lọc khỏi ring buffer
        "fonts.gstatic.com",          # Noise domain -> phải bị lọc khỏi ring buffer
        "use-application-dns.net",    # DoH canary -> phải bị lọc khỏi ring buffer
        "m.facebook.com",
        "hoclieu.olm.vn",
    ):
        proxy.handle_packet(DNSRecord.question(host, "A").pack())

    entries = proxy.get_domain_ring_entries()
    assert len(entries) == 3
    domains_in_ring = [e[1] for e in entries]
    assert domains_in_ring == ["khanacademy.org", "facebook.com", "olm.vn"]
    # Kiểm tra cấu trúc tuple (monotonic_ts, etld_plus_1, category, action)
    for ts_val, dom, cat, act in entries:
        assert isinstance(ts_val, float) and ts_val > 0
        assert "/" not in dom and "?" not in dom and "://" not in dom
        assert isinstance(cat, str) and len(cat) > 0
        assert act in ("ALLOW", "ALLOW_NT6", "BLOCK", "SAFESEARCH")
    assert entries[1][3] == "BLOCK"  # facebook.com

    # Kiểm tra giới hạn vòng tròn maxlen=200 không phình RAM
    for idx in range(250):
        proxy.handle_packet(DNSRecord.question(f"sub{idx}.site{idx}.example", "A").pack())
    assert len(proxy.get_domain_ring_entries(limit=500)) == 200

    # Gắn ActivityObserver vào LocalDNSProxy và CẤM tuyệt đối gọi subprocess.run
    def _forbid_subprocess(*args, **kwargs):
        raise AssertionError("ActivityObserver không được gọi subprocess ipconfig khi có LocalDNSProxy!")

    monkeypatch.setattr(subprocess, "run", _forbid_subprocess)

    proxy2 = LocalDNSProxy(engine=engine, get_policy=lambda: policy, upstream_resolver=fake_upstream)
    proxy2.handle_packet(DNSRecord.question("sub.khanacademy.org", "A").pack())
    proxy2.handle_packet(DNSRecord.question("vi.wikipedia.org", "A").pack())
    proxy2.handle_packet(DNSRecord.question("api.gstatic.com", "A").pack())

    observer = ActivityObserver(domain_cooldown_sec=90.0, dns_proxy=proxy2)
    recent = observer.get_recent_domains(limit=10)
    assert recent == ["wikipedia.org", "khanacademy.org"]
    polled = observer.poll_new_domains()
    assert polled == ["wikipedia.org", "khanacademy.org"]
    # Gọi lại ngay trong cửa sổ cooldown -> không trùng lặp
    assert observer.poll_new_domains() == []
    for d in recent + polled:
        assert "/" not in d and "?" not in d and "://" not in d

    # Chế độ non-admin fallback (dns_proxy=None) vẫn đọc được từ ipconfig /displaydns
    dns_outputs = [
        "Record Name . . . . . : fonts.gstatic.com\n",
        "Record Name . . . . . : www.olm.vn\nRecord Name . . . . . : fonts.gstatic.com\n",
    ]
    calls: list[list[str]] = []

    class _FakeCompleted:
        def __init__(self, out: str) -> None:
            self.stdout = out

    def _fake_run(cmd, **kwargs):
        idx = min(len(calls), len(dns_outputs) - 1)
        calls.append(list(cmd))
        return _FakeCompleted(dns_outputs[idx])

    monkeypatch.setattr(subprocess, "run", _fake_run)
    fallback_observer = ActivityObserver(domain_cooldown_sec=90.0, dns_proxy=None)
    # Lần đầu chụp mốc DNS cache sẵn có -> []
    assert fallback_observer.poll_new_domains() == []
    # Lần thứ hai phát hiện tên miền mới olm.vn (loại gstatic.com)
    assert fallback_observer.poll_new_domains() == ["olm.vn"]
    assert len(calls) == 2 and calls[0] == ["ipconfig", "/displaydns"]


def test_dns_firewall_hardening_and_dual_stack_recovery_scripts() -> None:
    """TASK 2: Kiểm tra kịch bản tường lửa OGK-DNS-Guard-* (IPv4+IPv6, cổng 53/853/443 TCP+UDP,
    7 DoH resolver IPs, gỡ sạch theo tiền tố) và thiết lập DNS dual-stack ở launcher + install_service.ps1."""
    from agent.launcher import (
        build_dns_firewall_cleanup_ps_script,
        build_dns_firewall_ps_script,
        build_restore_dns_ps_script,
        build_set_local_dns_ps_script,
    )
    from agent.shared.constants import DNS_FIREWALL_RULE_PREFIX, DOH_RESOLVER_IPS

    # 1. Dual-stack DNS setup & DHCP recovery
    set_dns_ps = build_set_local_dns_ps_script()
    assert "127.0.0.1" in set_dns_ps
    assert "::1" in set_dns_ps
    restore_dns_ps = build_restore_dns_ps_script()
    assert "-ResetServerAddresses" in restore_dns_ps

    # 2. Firewall script với block_doh=True
    fw_ps = build_dns_firewall_ps_script(
        program_path=r"C:\Python311\python.exe",
        block_doh=True,
        service_mode=True,
    )
    assert f"{DNS_FIREWALL_RULE_PREFIX}Allow-OGK-UDP53" in fw_ps
    assert f"{DNS_FIREWALL_RULE_PREFIX}DNS-UDP53-v4" in fw_ps
    assert f"{DNS_FIREWALL_RULE_PREFIX}DNS-TCP53-v4" in fw_ps
    assert f"{DNS_FIREWALL_RULE_PREFIX}DNS-UDP53-v6" in fw_ps
    assert f"{DNS_FIREWALL_RULE_PREFIX}DNS-TCP53-v6" in fw_ps
    assert f"{DNS_FIREWALL_RULE_PREFIX}DoT-TCP853-v4" in fw_ps
    assert f"{DNS_FIREWALL_RULE_PREFIX}DoT-UDP853-v4" in fw_ps
    assert f"{DNS_FIREWALL_RULE_PREFIX}DoT-TCP853-v6" in fw_ps
    assert f"{DNS_FIREWALL_RULE_PREFIX}DoT-UDP853-v6" in fw_ps
    assert f"{DNS_FIREWALL_RULE_PREFIX}DoH-TCP443-v4" in fw_ps
    assert f"{DNS_FIREWALL_RULE_PREFIX}DoH-UDP443-v4" in fw_ps
    assert f"{DNS_FIREWALL_RULE_PREFIX}DoH-TCP443-v6" in fw_ps
    assert f"{DNS_FIREWALL_RULE_PREFIX}DoH-UDP443-v6" in fw_ps
    for ip in DOH_RESOLVER_IPS:
        assert ip in fw_ps, f"Thiếu IP DoH resolver {ip}"

    # Khi block_doh=False -> không tạo luật chặn DoH 443
    fw_no_doh = build_dns_firewall_ps_script(
        program_path=r"C:\Python311\python.exe",
        block_doh=False,
        service_mode=False,
    )
    assert "DoH-TCP443" not in fw_no_doh
    assert "DoH-UDP443" not in fw_no_doh
    assert "DoT-TCP853-v6" in fw_no_doh

    # 3. Prefix cleanup
    cleanup_ps = build_dns_firewall_cleanup_ps_script()
    assert f"'{DNS_FIREWALL_RULE_PREFIX}*'" in cleanup_ps
    assert "Remove-NetFirewallRule" in cleanup_ps

    # 4. Kiểm tra đồng bộ trong agent/install_service.ps1
    ps1_text = (Path(__file__).resolve().parents[2] / "agent" / "install_service.ps1").read_text(
        encoding="utf-8"
    )
    assert "127.0.0.1" in ps1_text and "::1" in ps1_text
    assert "-ResetServerAddresses" in ps1_text
    assert "OGK-DNS-Guard-" in ps1_text
    assert "Remove-NetFirewallRule" in ps1_text
    assert "-RemotePort 53" in ps1_text
    assert "-RemotePort 853" in ps1_text
    assert "-RemotePort 443" in ps1_text
    for ip in DOH_RESOLVER_IPS:
        assert ip in ps1_text, f"install_service.ps1 thiếu DoH IP {ip}"


def test_multi_signal_app_identity_priority_and_parent_process_filtering(tmp_path: Path) -> None:
    """TASK 3: Kiểm tra Multi-Signal App Identity Engine:
    (a) Tệp bị đổi tên + tự động cập nhật (SHA-256 mới) vẫn bị chặn qua Authenticode publisher + original_filename
        và báo cáo discovered_new_sha256 để server làm giàu sha256_list.
    (b) Ứng dụng không ký số bị đổi tên vẫn bị chặn qua sha256_list.
    (c) javaw.exe với tiến trình cha không khớp (idea64.exe) được phép, còn javaw.exe do MinecraftLauncher.exe
        khởi chạy bị chặn (name_parent).
    (d) Heuristic phân loại nhóm ứng dụng tự khám phá (games / education) & cache 30 phút + digest."""
    from agent.service.activity_observer import ActivityObserver, compute_inventory_digest, suggest_app_group
    from agent.service.app_controller import AppController, PEAppIdentity, compute_file_sha256

    # Tạo 2 tệp nhị phân giả lập: Roblox phiên bản mới (đổi SHA-256 + đổi tên thành homework.exe) và app không ký số
    roblox_v1 = tmp_path / "RobloxPlayerBeta_v1.exe"
    roblox_v1.write_bytes(b"MZ-ROBLOX-V1-BINARY")
    roblox_v1_hash = compute_file_sha256(roblox_v1)
    assert roblox_v1_hash is not None

    roblox_v2_renamed = tmp_path / "homework_notes.exe"
    roblox_v2_renamed.write_bytes(b"MZ-ROBLOX-V2-UPDATED-BINARY")
    roblox_v2_hash = compute_file_sha256(roblox_v2_renamed)
    assert roblox_v2_hash is not None and roblox_v2_hash != roblox_v1_hash

    unsigned_orig = tmp_path / "my_unsigned_game.exe"
    unsigned_orig.write_bytes(b"MZ-UNSIGNED-INDIE-GAME-12345")
    unsigned_hash = compute_file_sha256(unsigned_orig)
    assert unsigned_hash is not None
    unsigned_renamed = tmp_path / "calculator_copy.exe"
    unsigned_renamed.write_bytes(unsigned_orig.read_bytes())

    def _mock_pe_inspector(exe_path):
        if exe_path is None:
            return PEAppIdentity()
        p = str(exe_path)
        if p == str(roblox_v2_renamed):
            return PEAppIdentity(
                original_filename="RobloxPlayerBeta.exe",
                product_name="Roblox",
                company_name="Roblox Corporation",
                publisher="Roblox Corporation",
                authenticode_verified=True,
            )
        return PEAppIdentity(authenticode_verified=False)

    ctrl = AppController(pe_inspector=_mock_pe_inspector)
    rules = [
        {
            "process_name": "robloxplayerbeta.exe",
            "sha256": roblox_v1_hash,
            "sha256_list": [roblox_v1_hash],
            "publisher": "Roblox Corporation",
            "original_filename": "RobloxPlayerBeta.exe",
            "product_name": "Roblox",
            "action": "block",
            "group": "games",
            "label": "Roblox",
        },
        {
            "process_name": "my_unsigned_game.exe",
            "sha256_list": ["a" * 64, unsigned_hash],
            "action": "block",
            "group": "games",
            "label": "Game Không Ký Số",
        },
        {
            "process_name": "javaw.exe",
            "parent_process_names": ["MinecraftLauncher.exe"],
            "action": "block",
            "group": "games",
            "label": "Minecraft Java",
        },
    ]

    # (a) Roblox tự cập nhật (SHA-256 mới) VÀ bị đổi tên thành homework_notes.exe -> chặn qua Priority 1 + báo hash mới
    d_roblox = ctrl.evaluate_process("homework_notes.exe", roblox_v2_renamed, rules)
    assert d_roblox.allowed is False
    assert d_roblox.matched_by == "publisher_identity"
    assert d_roblox.discovered_new_sha256 == roblox_v2_hash
    assert d_roblox.rule_process_name == "robloxplayerbeta.exe"

    # Enforcer lưu hash mới vào hàng chờ heartbeat và xóa khi được ack
    cache = LocalCacheDB(tmp_path / "multi_sig.db")
    try:
        enf = OGKAgentEnforcer(cache=cache, lock_workstation_fn=lambda: None)
        enf.on_app_blocked(d_roblox)
        pending = enf.peek_discovered_app_hashes()
        assert len(pending) == 1
        assert pending[0]["new_sha256"] == roblox_v2_hash
        assert pending[0]["rule_process_name"] == "robloxplayerbeta.exe"
        enf.acknowledge_discovered_app_hashes(pending)
        assert enf.peek_discovered_app_hashes() == []
    finally:
        cache.close()

    # (b) Ứng dụng không ký số bị đổi tên thành calculator_copy.exe -> chặn qua Priority 2 (sha256_list)
    d_unsigned = ctrl.evaluate_process("calculator_copy.exe", unsigned_renamed, rules)
    assert d_unsigned.allowed is False
    assert d_unsigned.matched_by == "sha256"
    assert d_unsigned.discovered_new_sha256 is None

    # (c) javaw.exe từ công cụ học tập (idea64.exe / không có parent) -> ĐƯỢC PHÉP; từ MinecraftLauncher.exe -> CHẶN
    d_java_edu = ctrl.evaluate_process("javaw.exe", None, rules, parent_process_name="idea64.exe")
    assert d_java_edu.allowed is True

    d_java_orphan = ctrl.evaluate_process("javaw.exe", None, rules, parent_process_name=None)
    assert d_java_orphan.allowed is True

    d_java_mc = ctrl.evaluate_process("javaw.exe", None, rules, parent_process_name="MinecraftLauncher.exe")
    assert d_java_mc.allowed is False
    assert d_java_mc.matched_by == "name_parent"

    # (d) Heuristic phân loại ứng dụng tự khám phá & cache 30 phút + digest ổn định
    assert suggest_app_group("VALORANT", "valorant.exe", "Riot Games", r"C:\Riot Games\VALORANT") == "games"
    assert suggest_app_group("Counter-Strike", "cs2.exe", "Valve", r"D:\SteamLibrary\steamapps\common\cs2") == "games"
    assert suggest_app_group("Fortnite", "fortnite.exe", "Epic Games", r"C:\Program Files\Epic Games") == "games"
    assert suggest_app_group("PyCharm Community", "pycharm64.exe", "JetBrains", r"C:\Program Files\JetBrains") == "education"
    assert suggest_app_group("GeoGebra Classic", "geogebra.exe", "GeoGebra", r"C:\Program Files\GeoGebra") == "education"
    assert suggest_app_group("Microsoft Word", "winword.exe", "Microsoft", r"C:\Program Files\Microsoft Office") == "education"
    assert suggest_app_group("Python 3.12", "idle.exe", "Python Software Foundation") == "education"

    clock = [100.0]
    scan_calls = [0]
    fake_inventory = [
        {
            "display_name": "Roblox",
            "process_name": "robloxplayerbeta.exe",
            "publisher": "Roblox Corporation",
            "original_filename": "RobloxPlayerBeta.exe",
            "product_name": "Roblox",
            "sha256": roblox_v1_hash,
            "suggested_group": "games",
            "icon_b64": None,
        }
    ]

    def _scanner():
        scan_calls[0] += 1
        return list(fake_inventory)

    obs = ActivityObserver(
        monotonic_fn=lambda: clock[0],
        inventory_scan_interval_sec=1800.0,
        inventory_scanner=_scanner,
    )
    apps1, dig1 = obs.scan_installed_apps()
    assert len(apps1) == 1 and dig1 == compute_inventory_digest(fake_inventory)
    assert scan_calls[0] == 1

    # Trong vòng 30 phút -> dùng cache, không quét lại
    clock[0] += 600.0
    apps2, dig2 = obs.scan_installed_apps()
    assert scan_calls[0] == 1 and dig2 == dig1 and len(apps2) == 1

    # Sau 30 phút -> quét lại
    clock[0] += 1300.0
    _apps3, _dig3 = obs.scan_installed_apps()
    assert scan_calls[0] == 2


def test_timezone_anti_tamper_sleep_gap_append_only_ledger_grace_and_group_budgets(
    tmp_path: Path,
) -> None:
    """TASK 4:
    (a) Đổi múi giờ OS không thể vượt qua lịch 7x48 (dùng trusted_utc + policy.timezone_offset_min) & bỏ qua khoảng ngủ Sleep/Hibernate.
    (b) Thưởng +15p rồi hoàn tác ghi thêm mục bù trừ -15p tham chiếu ref_entry_id vào sổ cái bất biến (cache.db), không sửa used_sec.
    (c) Giảm hạn mức ngày giữa chừng xuống thấp hơn used_sec kích hoạt 60s ân hạn lưu bài trước khi khóa.
    (d) Hết ngân sách nhóm 'games' chặn game nhưng vẫn giữ ứng dụng 'education' chạy bình thường."""
    # (a) 14:30 UTC == 21:30 GMT+7 (slot 43 -> ngoài khung 07:00-21:00 mặc định -> PHẢI KHÓA)
    #     Dù đồng hồ địa phương OS đổi sang GMT-5 (09:30 sáng) và truyền local_tz_offset_hours=-5,
    #     policy.timezone_offset_min=420 (đã ký HMAC) vẫn khóa chính xác!
    mono = [2000.0]
    utc_now = [datetime(2026, 12, 3, 14, 30, 0, tzinfo=timezone.utc)]
    os_tampered_tz = timezone(timedelta(hours=-5))  # Giả lập trẻ đổi múi giờ Windows sang US Eastern (-5)

    cache_path = tmp_path / "task4_ledger.db"
    cache = LocalCacheDB(cache_path)
    try:
        tracker = ScreenTimeTracker(
            monotonic_fn=lambda: mono[0],
            wall_utc_fn=lambda: utc_now[0].astimezone(os_tampered_tz),
            grace_save_work_sec=60,
            cache=cache,
        )
        tracker.sync_server_clock(utc_now[0])
        policy = default_policy_dict()
        policy["timezone_offset_min"] = 420  # Việt Nam GMT+7
        policy["weekday_quota_min"] = 60

        mono[0] += 1.0
        utc_now[0] += timedelta(seconds=1)
        res_locked = tracker.tick(policy, local_tz_offset_hours=-5)
        assert res_locked.should_lock is True
        assert "khung giờ nghỉ ngơi" in (res_locked.lock_reason or "")

        # Kiểm tra bỏ qua khoảng ngủ Sleep/Hibernate (nhảy 3600s > max_sleep_gap_sec) không cộng vào used_sec
        used_before_sleep = tracker.active_seconds_today
        mono[0] += 3600.0
        utc_now[0] += timedelta(seconds=3600)
        tracker.tick(policy)
        assert tracker.active_seconds_today == used_before_sleep
        assert tracker.sleep_gaps_skipped == 1

        # (b) Append-Only Time Ledger: đổi khung giờ về 12:00 UTC (19:00 GMT+7, đang mở)
        utc_evening = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)
        tracker.sync_server_clock(utc_evening)
        utc_now[0] = utc_evening
        tracker.active_seconds_today = 0.0

        # Dùng thực 20 phút (1200s) trong hạn mức 60 phút (3600s) -> còn 2400s
        mono[0] += 600.0
        utc_now[0] += timedelta(seconds=600)
        tracker.tick(policy)
        mono[0] += 600.0
        utc_now[0] += timedelta(seconds=600)
        t_used = tracker.tick(policy)
        assert t_used.active_seconds_today == 1200
        assert t_used.remaining_seconds == 2400

        # Thưởng +15 phút (+900s) -> remaining = 3600 + 900 - 1200 = 3300s, used_sec KHÔNG bị sửa!
        grant_entry = tracker.add_extra_minutes(15, reason="Hoàn thành bài tập Toán", entry_id="grant-001")
        assert grant_entry is not None and grant_entry.delta_sec == 900
        assert int(tracker.active_seconds_today) == 1200

        mono[0] += 1.0
        utc_now[0] += timedelta(seconds=1)
        t_after_grant = tracker.tick(policy)
        assert t_after_grant.active_seconds_today == 1201
        assert t_after_grant.remaining_seconds == 3600 + 900 - 1201

        # Hoàn tác (revoke) +15 phút -> ghi thêm mục bù trừ -900s tham chiếu ref_entry_id='grant-001', KHÔNG sửa used_sec!
        revoked_min = tracker.revoke_granted_time(
            15, clear_pause=False, reason="Hoàn tác thưởng", ref_entry_id="grant-001", entry_id="revoke-001"
        )
        assert revoked_min == 15
        assert int(tracker.active_seconds_today) == 1201  # used_sec tuyệt đối bất biến

        entries = tracker.get_time_ledger_today()
        assert len(entries) == 2
        assert entries[0].entry_id == "grant-001" and entries[0].delta_sec == 900
        assert entries[1].entry_id == "revoke-001" and entries[1].delta_sec == -900
        assert entries[1].ref_entry_id == "grant-001"
        assert tracker.adjustments_seconds_today() == 0

        # Kiểm tra lưu bền vững trong cache.db `time_ledger`
        db_entries = cache.get_time_ledger_entries(entries[0].date_ordinal)
        assert len(db_entries) == 2
        assert cache.sum_time_ledger_delta_sec(entries[0].date_ordinal) == 0

        # Hoàn tác lặp lại cùng ref_entry_id -> idempotent, trả về 0, không trừ âm 2 lần!
        assert tracker.revoke_granted_time(15, clear_pause=False, ref_entry_id="grant-001") == 0
        assert len(tracker.get_time_ledger_today()) == 2

        # (c) Phụ huynh giảm hạn mức ngày từ 60 phút xuống 15 phút (900s < used_sec 1201s) -> vào 60s ân hạn lưu bài!
        policy_lowered = {**policy, "weekday_quota_min": 15}
        mono[0] += 1.0
        utc_now[0] += timedelta(seconds=1)
        t_grace = tracker.tick(policy_lowered)
        assert t_grace.remaining_seconds == 0
        assert t_grace.in_grace_period is True
        assert t_grace.grace_remaining_sec == 60
        assert t_grace.should_lock is False

        # Sau 61 giây ân hạn -> khóa phiên
        mono[0] += 61.0
        utc_now[0] += timedelta(seconds=61)
        t_after_grace = tracker.tick(policy_lowered)
        assert t_after_grace.in_grace_period is False
        assert t_after_grace.should_lock is True

        # (d) Ngân sách độc lập theo nhóm: hết 45 phút 'games' -> chặn game, vẫn giữ 'education' (0 = không giới hạn) chạy!
        enf = OGKAgentEnforcer(cache=cache, lock_workstation_fn=lambda: None)
        enf.policy["group_budgets"] = {"education": 0, "games": 45, "entertainment": 30, "social": 0}
        enf.policy["app_rules"] = [
            {"process_name": "geogebra.exe", "action": "allow", "group": "education", "label": "GeoGebra"},
            {"process_name": "robloxplayerbeta.exe", "action": "budget", "group": "games", "label": "Roblox"},
        ]
        # Dùng 30 phút học tập + 45 phút game
        enf.record_foreground_app_activity("geogebra.exe", 30 * 60)
        enf.record_foreground_app_activity("robloxplayerbeta.exe", 45 * 60)

        d_game = enf.app_controller.evaluate_process(
            "robloxplayerbeta.exe",
            None,
            enf.policy["app_rules"],
            group_used_seconds=enf.tracker.group_active_seconds_today,
            group_budgets=enf.policy["group_budgets"],
        )
        assert d_game.allowed is False
        assert "45 phút" in d_game.reason

        d_edu = enf.app_controller.evaluate_process(
            "geogebra.exe",
            None,
            enf.policy["app_rules"],
            group_used_seconds=enf.tracker.group_active_seconds_today,
            group_budgets=enf.policy["group_budgets"],
        )
        assert d_edu.allowed is True
    finally:
        cache.close()


def test_parent_uninstall_dialog_builds_and_handles_return_key_without_tcl_error() -> None:
    """Đảm bảo hộp thoại xác nhận mật khẩu Phụ huynh dựng đủ widget (không lỗi font float TclError),
    nhấn Enter hoạt động, hiển thị chi tiết lỗi khi sai mật khẩu và gọi on_authorized khi đúng."""
    import time
    import tkinter as tk
    from agent.tray import modals

    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Không có môi trường hiển thị Tkinter trong phiên test này.")
    root.withdraw()
    modals.register_main_root(root)
    try:
        state: dict[str, object] = {"calls": [], "authorized": False}

        def _verify(pwd: str) -> dict[str, object]:
            cast_calls = state["calls"]
            assert isinstance(cast_calls, list)
            cast_calls.append(pwd)
            if pwd == "OgkParent#2026!":
                return {"authorized": True}
            return {"authorized": False, "detail": "Mật khẩu phụ huynh không đúng (test)."}

        modals.show_parent_uninstall_dialog(
            on_verify=_verify,
            on_verify_totp=lambda _c: {"authorized": False},
            on_authorized=lambda: state.__setitem__("authorized", True),
            show_success_popup=False,
        )
        root.update()
        tops = [w for w in root.winfo_children() if isinstance(w, tk.Toplevel)]
        assert len(tops) == 1
        top = tops[0]
        widgets = top.winfo_children()[0].winfo_children()
        assert [type(w).__name__ for w in widgets] == ["Label", "Entry", "Label", "Entry", "Label", "Button"]

        pw_entry = widgets[1]
        err_lbl = widgets[4]
        assert isinstance(pw_entry, tk.Entry) and isinstance(err_lbl, tk.Label)

        # Sai mật khẩu + Enter -> hiện lỗi cụ thể, giữ nguyên cửa sổ
        pw_entry.insert(0, "wrong-pass")
        pw_entry.event_generate("<Return>")
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and "test" not in str(err_lbl.cget("text")):
            root.update()
            time.sleep(0.02)
        assert "Mật khẩu phụ huynh không đúng (test)." in str(err_lbl.cget("text"))
        assert top.winfo_exists() and state["authorized"] is False

        # Đúng mật khẩu + Enter -> xác thực thành công, đóng cửa sổ & gọi on_authorized
        pw_entry.delete(0, "end")
        pw_entry.insert(0, "OgkParent#2026!")
        pw_entry.event_generate("<Return>")
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and not state["authorized"]:
            root.update()
            time.sleep(0.02)
        assert state["authorized"] is True
        assert not top.winfo_exists()
    finally:
        modals.register_main_root(None)
        root.destroy()





