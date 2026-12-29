"""Script đo 30 mẫu hiệu năng cho Phụ lục M4 (CPU/RAM, DNS p50/p95, độ trễ đồng bộ WS).

Chạy từ thư mục gốc monorepo:
    python -m tests.benchmarks.run_m4_benchmarks
"""

from __future__ import annotations

import csv
import math
import os
import platform
import socket
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any

import psutil
from dnslib import A, QTYPE, RR, DNSRecord
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from agent.service.app_controller import AppController
from agent.service.dns_proxy import DNSDecisionEngine, LocalDNSProxy
from agent.service.enforcer import default_policy_dict
from server.app.core.config import settings
from server.app.core.db import create_ogk_engine, get_db
from server.app.core.rate_limit import rate_limiter
from server.app.main import create_app
from server.app.models import Base
from server.app.services.seed_domains import SAFE_DOMAIN_CATALOG

SAMPLES = 30
OUT_DIR = Path(__file__).resolve().parent


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = (len(ordered) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return ordered[int(k)]
    return ordered[f] + (ordered[c] - ordered[f]) * (k - f)


def summarize(name: str, unit: str, values: list[float]) -> dict[str, Any]:
    return {
        "metric": name,
        "unit": unit,
        "n": len(values),
        "min": round(min(values), 3),
        "mean": round(statistics.fmean(values), 3),
        "p50": round(percentile(values, 50), 3),
        "p95": round(percentile(values, 95), 3),
        "max": round(max(values), 3),
    }


def bench_cpu_ram() -> list[dict[str, Any]]:
    proc = psutil.Process(os.getpid())
    proc.cpu_percent(interval=None)

    # 30 mẫu trạng thái rảnh (idle)
    idle_cpu: list[float] = []
    idle_ram: list[float] = []
    for _ in range(SAMPLES):
        time.sleep(0.02)
        idle_cpu.append(proc.cpu_percent(interval=None))
        idle_ram.append(proc.memory_info().rss / (1024 * 1024))

    # 30 mẫu trạng thái cao điểm (quét tiến trình + 50 truy vấn DNS/nhịp)
    catalog = {e.domain: e.category for e in SAFE_DOMAIN_CATALOG}
    dns_engine = DNSDecisionEngine(domain_catalog=catalog)
    app_ctrl = AppController()
    policy = default_policy_dict()
    policy["app_rules"] = [{"process_name": "nonexistent_game_xyz.exe", "action": "block"}]

    peak_cpu: list[float] = []
    peak_ram: list[float] = []
    domains = [e.domain for e in SAFE_DOMAIN_CATALOG[:50]]
    proc.cpu_percent(interval=None)
    for _ in range(SAMPLES):
        app_ctrl.scan_and_enforce(policy, dry_run=True)
        for d in domains:
            dns_engine.evaluate(d, policy)
        peak_cpu.append(proc.cpu_percent(interval=None))
        peak_ram.append(proc.memory_info().rss / (1024 * 1024))

    return [
        summarize("OGK-Agent CPU (Idle)", "%", idle_cpu),
        summarize("OGK-Agent RAM (Idle)", "MB", idle_ram),
        summarize("OGK-Agent CPU (Peak: scan + 50 DNS)", "%", peak_cpu),
        summarize("OGK-Agent RAM (Peak: scan + 50 DNS)", "MB", peak_ram),
    ]


def bench_dns_latency() -> list[dict[str, Any]]:
    catalog = {e.domain: e.category for e in SAFE_DOMAIN_CATALOG}
    dns_engine = DNSDecisionEngine(domain_catalog=catalog)
    policy = default_policy_dict()

    # Giả lập upstream cục bộ nhất quán (~2ms) để đo chuẩn overhead của OGK DNS Proxy trên mọi môi trường lab
    def simulated_upstream(raw_q: bytes) -> bytes:
        time.sleep(0.002)
        req = DNSRecord.parse(raw_q)
        rep = req.reply()
        rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=120))
        return rep.pack()

    proxy = LocalDNSProxy(
        engine=dns_engine,
        get_policy=lambda: policy,
        host="127.0.0.1",
        port=0,
        upstream_resolver=simulated_upstream,
    )
    proxy.start()
    try:
        # 1. Baseline không qua Agent (gọi trực tiếp upstream)
        direct_ms: list[float] = []
        for i in range(SAMPLES):
            q = DNSRecord.question(f"direct-{i}.example.com").pack()
            t0 = time.perf_counter()
            simulated_upstream(q)
            direct_ms.append((time.perf_counter() - t0) * 1000.0)

        # 2. Qua OGK DNS Proxy (Cache Miss — UDP loopback thật)
        miss_ms: list[float] = []
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            for i in range(SAMPLES):
                q = DNSRecord.question(f"miss-{i}.olm.vn").pack()
                t0 = time.perf_counter()
                s.sendto(q, ("127.0.0.1", proxy.port))
                s.recvfrom(4096)
                miss_ms.append((time.perf_counter() - t0) * 1000.0)

            # 3. Qua OGK DNS Proxy (Cache Hit — UDP loopback thật)
            hit_q = DNSRecord.question("olm.vn").pack()
            s.sendto(hit_q, ("127.0.0.1", proxy.port))
            s.recvfrom(4096)
            hit_ms: list[float] = []
            for _ in range(SAMPLES):
                t0 = time.perf_counter()
                s.sendto(hit_q, ("127.0.0.1", proxy.port))
                s.recvfrom(4096)
                hit_ms.append((time.perf_counter() - t0) * 1000.0)
    finally:
        proxy.stop()

    return [
        summarize("DNS Latency (Direct Upstream Baseline)", "ms", direct_ms),
        summarize("DNS Latency (OGK Proxy — Cache Miss)", "ms", miss_ms),
        summarize("DNS Latency (OGK Proxy — Cache Hit)", "ms", hit_ms),
    ]


def bench_ws_command_sync_latency() -> list[dict[str, Any]]:
    rate_limiter.reset()
    orig_dev_http = settings.dev_http
    settings.dev_http = True
    # Tăng ngưỡng rate limit nội bộ cho bài đo 30 mẫu liên tiếp
    orig_gen = rate_limiter.general_limit
    rate_limiter.general_limit = 1000

    latencies_ms: list[float] = []
    with tempfile.TemporaryDirectory() as tmp:
        db_file = Path(tmp) / "m4_bench.db"
        eng = create_ogk_engine(f"sqlite:///{db_file.as_posix()}")
        Base.metadata.create_all(eng)
        BenchSession = sessionmaker(bind=eng, autocommit=False, autoflush=False, expire_on_commit=False, class_=Session)

        app = create_app()
        app.state.session_factory = BenchSession

        def _override_db():
            db = BenchSession()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = _override_db

        try:
            with TestClient(app) as client:
                client.post(
                    "/api/v1/auth/register",
                    json={"email": "m4@ogk.local", "display_name": "Bench", "password": "BenchPassword#2026"},
                )
                csrf = client.post(
                    "/api/v1/auth/login",
                    json={"email": "m4@ogk.local", "password": "BenchPassword#2026"},
                ).json()["csrf_token"]
                p_headers = {"X-CSRF-Token": csrf}

                child_id = client.post(
                    "/api/v1/children",
                    json={"name": "BenchChild", "age_group": "6-11"},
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
                        "device_name": "BENCH-PC",
                        "os_version": "Windows 11",
                        "device_fingerprint": "fp-bench-001",
                    },
                ).json()

                device_id = enroll["device_id"]
                token = enroll["access_token"]

                with client.websocket_connect(f"/api/v1/ws/device/{device_id}?token={token}") as ws_conn:
                    for _ in range(SAMPLES):
                        t0 = time.perf_counter()
                        r = client.post(
                            f"/api/v1/devices/{device_id}/commands",
                            json={"command_type": "ADD_TIME", "minutes": 5},
                            headers=p_headers,
                        )
                        assert r.status_code == 201
                        frame = ws_conn.receive_json()
                        ws_conn.send_json({"kind": "ack", "command_id": frame["command_id"]})
                        ws_conn.receive_json()
                        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        finally:
            eng.dispose()
            settings.dev_http = orig_dev_http
            rate_limiter.general_limit = orig_gen

    return [summarize("WebSocket Urgent Command + ACK Latency", "ms", latencies_ms)]


def write_reports(rows: list[dict[str, Any]]) -> None:
    csv_path = OUT_DIR / "m4_results.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["metric", "unit", "n", "min", "mean", "p50", "p95", "max"])
        writer.writeheader()
        writer.writerows(rows)

    md_lines = [
        "# Kết quả Đo Hiệu năng 30 Mẫu (Phụ lục M4)",
        "",
        f"- **Hệ điều hành:** {platform.platform()}",
        f"- **Python:** {platform.python_version()}",
        f"- **Số mẫu mỗi chỉ số (N):** {SAMPLES}",
        "",
        "| Chỉ số đo | Đơn vị | N | Min | Mean | p50 | p95 | Max |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        md_lines.append(
            f"| {r['metric']} | {r['unit']} | {r['n']} | {r['min']} | {r['mean']} | {r['p50']} | {r['p95']} | {r['max']} |"
        )
    md_text = "\n".join(md_lines) + "\n"
    (OUT_DIR / "m4_results.md").write_text(md_text, encoding="utf-8")
    print(md_text)


def main() -> None:
    rows = []
    rows.extend(bench_cpu_ram())
    rows.extend(bench_dns_latency())
    rows.extend(bench_ws_command_sync_latency())
    write_reports(rows)


if __name__ == "__main__":
    main()
