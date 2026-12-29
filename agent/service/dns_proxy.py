"""DNS Proxy cục bộ 127.0.0.1:53 (F2, M1-M3): NT6 Allowlist, DoH Mitigation, SafeSearch & TTL Cache."""

from __future__ import annotations

import collections
from concurrent.futures import ThreadPoolExecutor
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from dnslib import A, CNAME, QTYPE, RCODE, RR, SOA, DNSRecord

from agent.shared.constants import (
    DEFAULT_UPSTREAM_DNS,
    DNS_TELEMETRY_RING_BUFFER_SIZE,
    DOH_CANARY_DOMAINS,
    DOH_ENDPOINT_DOMAINS,
    NT6_PERMANENT_ALLOWLIST,
    SAFESEARCH_CNAME_MAP,
)
from agent.shared.crypto import extract_etld_plus_one

CATEGORY_VI_NAMES: dict[str, str] = {
    "education": "Giáo dục",
    "entertainment": "Giải trí",
    "social": "Mạng xã hội",
    "games": "Trò chơi trực tuyến",
    "inappropriate": "Không phù hợp lứa tuổi",
    "uncategorized": "Chưa phân loại",
}

# Ánh xạ nhóm tên miền phụ trợ / CDN / API đi kèm từng dịch vụ phổ biến (Cải tiến 1A)
COMPANION_DOMAIN_MAP: dict[str, tuple[str, ...]] = {
    "facebook.com": ("fb.com", "fbcdn.net", "fbsbx.com", "facebook.net", "fb.me"),
    "fb.com": ("facebook.com", "fbcdn.net", "fbsbx.com", "facebook.net"),
    "messenger.com": ("fbcdn.net", "fbsbx.com", "m.me"),
    "instagram.com": ("cdninstagram.com", "fbcdn.net"),
    "tiktok.com": (
        "tiktokv.com",
        "tiktokcdn.com",
        "tiktokcdn-us.com",
        "tiktokcdn-eu.com",
        "byteoversea.com",
        "ibytedtos.com",
        "muscdn.com",
        "ttwstatic.com",
        "tiktokw.us",
        "musical.ly",
    ),
    "zalo.me": ("zaloapp.com", "zadn.vn", "zdn.vn", "zalo.vn", "zalo.com.vn", "zalo.ai", "zing.vn"),
    "x.com": ("twitter.com", "twimg.com", "t.co"),
    "twitter.com": ("x.com", "twimg.com", "t.co"),
    "discord.com": ("discord.gg", "discordapp.com", "discordapp.net", "discord.media"),
    "reddit.com": ("redd.it", "redditstatic.com", "redditmedia.com"),
    "telegram.org": ("t.me", "telegram.me"),
    "roblox.com": ("rbxcdn.com",),
    "youtube.com": ("youtu.be", "ytimg.com", "googlevideo.com", "ggpht.com", "youtube-nocookie.com"),
}

# Ánh xạ ngược từ tên miền CDN/hạ tầng phụ trợ về tên trang web chính để thông báo & báo cáo dễ hiểu
REVERSE_COMPANION_PRIMARY_MAP: dict[str, str] = {
    "fbcdn.net": "facebook.com",
    "fbsbx.com": "facebook.com",
    "facebook.net": "facebook.com",
    "fb.com": "facebook.com",
    "fb.me": "facebook.com",
    "cdninstagram.com": "instagram.com",
    "tiktokv.com": "tiktok.com",
    "tiktokcdn.com": "tiktok.com",
    "tiktokcdn-us.com": "tiktok.com",
    "tiktokcdn-eu.com": "tiktok.com",
    "byteoversea.com": "tiktok.com",
    "ibytedtos.com": "tiktok.com",
    "muscdn.com": "tiktok.com",
    "ttwstatic.com": "tiktok.com",
    "tiktokw.us": "tiktok.com",
    "musical.ly": "tiktok.com",
    "zaloapp.com": "zalo.me",
    "zadn.vn": "zalo.me",
    "zdn.vn": "zalo.me",
    "zalo.vn": "zalo.me",
    "zalo.com.vn": "zalo.me",
    "zalo.ai": "zalo.me",
    "twimg.com": "x.com",
    "t.co": "x.com",
    "discordapp.com": "discord.com",
    "discordapp.net": "discord.com",
    "discord.media": "discord.com",
    "redditstatic.com": "reddit.com",
    "redditmedia.com": "reddit.com",
    "rbxcdn.com": "roblox.com",
    "ytimg.com": "youtube.com",
    "googlevideo.com": "youtube.com",
    "youtu.be": "youtube.com",
    "ggpht.com": "youtube.com",
}


def canonicalize_service_domain(domain: str) -> str:
    """Quy đổi tên miền CDN phụ trợ (vd fbcdn.net) về tên trang web gốc (facebook.com)."""
    clean = domain.strip().lower().rstrip(".")
    etld = extract_etld_plus_one(clean)
    return REVERSE_COMPANION_PRIMARY_MAP.get(etld, etld)


def expand_allow_domains(raw_domains: list[str] | set[str] | None) -> set[str]:
    """Mở rộng danh sách cho phép: gồm chính miền đó, gốc eTLD+1 (vd chat.zalo.me -> zalo.me) & các CDN/API phụ trợ."""
    expanded: set[str] = set()
    for item in raw_domains or []:
        dom = str(item).strip().lower().rstrip(".")
        if not dom:
            continue
        expanded.add(dom)
        root = extract_etld_plus_one(dom)
        if root and "." in root:
            expanded.add(root)
        for key in (dom, root):
            if key in COMPANION_DOMAIN_MAP:
                expanded.update(COMPANION_DOMAIN_MAP[key])
    return expanded


def expand_block_domains(raw_domains: list[str] | set[str] | None) -> set[str]:
    """Mở rộng danh sách chặn tùy chỉnh kèm các miền phụ trợ/API của cùng dịch vụ."""
    expanded: set[str] = set()
    for item in raw_domains or []:
        dom = str(item).strip().lower().rstrip(".")
        if not dom:
            continue
        expanded.add(dom)
        if dom in COMPANION_DOMAIN_MAP:
            expanded.update(COMPANION_DOMAIN_MAP[dom])
    return expanded


@dataclass(frozen=True)
class DNSDecision:
    action: str  # "ALLOW_NT6" | "ALLOW" | "BLOCK" | "NXDOMAIN" | "SAFESEARCH"
    qname: str
    etld_plus_one: str
    category: str = "uncategorized"
    reason: str = ""
    redirect_target: str | None = None


def _matches_domain_or_subdomain(qname: str, domain_set: set[str] | frozenset[str]) -> bool:
    """Khớp chính xác tên miền HOẶC mọi tên miền con (vd: m.example.test khớp example.test)."""
    if qname in domain_set:
        return True
    parts = qname.split(".")
    for i in range(1, len(parts) - 1):
        suffix = ".".join(parts[i:])
        if suffix in domain_set:
            return True
    return False


class DNSDecisionEngine:
    """Bộ máy quyết định 5 bước (M1) — thuần Python, siêu nhanh, dễ kiểm thử đơn vị."""

    def __init__(self, domain_catalog: dict[str, str] | None = None) -> None:
        self.domain_catalog: dict[str, str] = {
            k.strip().lower().rstrip("."): v for k, v in (domain_catalog or {}).items()
        }

    def evaluate(self, raw_qname: str, policy: dict[str, Any]) -> DNSDecision:
        qname = raw_qname.strip().lower().rstrip(".")
        etld = extract_etld_plus_one(qname)

        # Bước 1 — NT6 Permanent Allowlist (Ưu tiên tuyệt đối, không bao giờ bị chặn)
        policy_perm = {
            str(d).strip().lower().rstrip(".")
            for d in (policy.get("permanent_allow_domains") or [])
        }
        permanent_set = set(NT6_PERMANENT_ALLOWLIST) | policy_perm
        if _matches_domain_or_subdomain(qname, permanent_set):
            return DNSDecision(
                action="ALLOW_NT6",
                qname=qname,
                etld_plus_one=etld,
                category="education",
                reason="Thuộc danh sách An toàn Vĩnh viễn (NT6).",
            )

        # Bước 2 — Đối phó DNS-over-HTTPS (DoH Canary -> NXDOMAIN; DoH Endpoint -> BLOCK)
        if _matches_domain_or_subdomain(qname, DOH_CANARY_DOMAINS):
            return DNSDecision(
                action="NXDOMAIN",
                qname=qname,
                etld_plus_one=etld,
                category="uncategorized",
                reason="Tắt tự động vượt rào DNS-over-HTTPS (DoH Canary).",
            )
        if bool(policy.get("block_doh", True)) and _matches_domain_or_subdomain(
            qname, DOH_ENDPOINT_DOMAINS
        ):
            return DNSDecision(
                action="BLOCK",
                qname=qname,
                etld_plus_one=etld,
                category="uncategorized",
                reason="Bố/Mẹ đã bật chống vượt rào DNS-over-HTTPS (DoH) trên OGK.",
            )

        # Bước 3 — Danh sách cho phép / chặn tùy chỉnh & 6 nhóm phân loại (kiểm tra TRƯỚC SafeSearch để chặn YouTube/Google nếu bị chặn)
        custom_allow = expand_allow_domains(policy.get("custom_allow_domains"))
        if _matches_domain_or_subdomain(qname, custom_allow):
            if bool(policy.get("enforce_safesearch", True)) and qname in SAFESEARCH_CNAME_MAP:
                return DNSDecision(
                    action="SAFESEARCH",
                    qname=qname,
                    etld_plus_one=etld,
                    category="uncategorized",
                    reason="Áp dụng chế độ tìm kiếm an toàn (SafeSearch).",
                    redirect_target=SAFESEARCH_CNAME_MAP[qname],
                )
            return DNSDecision(action="ALLOW", qname=qname, etld_plus_one=etld)

        custom_block = expand_block_domains(policy.get("custom_block_domains"))
        if _matches_domain_or_subdomain(qname, custom_block):
            primary = canonicalize_service_domain(etld)
            return DNSDecision(
                action="BLOCK",
                qname=qname,
                etld_plus_one=primary,
                reason=f"Trang {primary} nằm trong danh sách tạm dừng do Bố/Mẹ cài đặt.",
            )

        primary_etld = canonicalize_service_domain(etld)
        category = (
            self.domain_catalog.get(qname)
            or self.domain_catalog.get(etld)
            or self.domain_catalog.get(primary_etld)
            or "uncategorized"
        )
        categories_policy: dict[str, str] = policy.get("domain_categories") or {}
        cat_mode = str(categories_policy.get(category, "allow")).lower()
        if cat_mode == "block":
            cat_vi = CATEGORY_VI_NAMES.get(category, category)
            return DNSDecision(
                action="BLOCK",
                qname=qname,
                etld_plus_one=primary_etld,
                category=category,
                reason=(
                    f"Trang {primary_etld} thuộc nhóm {cat_vi}, hiện chưa mở theo thỏa thuận của Bố/Mẹ."
                ),
            )
        if cat_mode == "budget" and bool(policy.get("_budget_exhausted", False)):
            cat_vi = CATEGORY_VI_NAMES.get(category, category)
            return DNSDecision(
                action="BLOCK",
                qname=qname,
                etld_plus_one=primary_etld,
                category=category,
                reason=f"Đã hết thời gian giải trí hôm nay cho nhóm {cat_vi} ({primary_etld}).",
            )

        # Bước 4 — Cưỡng chế SafeSearch cho các truy vấn tìm kiếm/video được phép
        if bool(policy.get("enforce_safesearch", True)) and qname in SAFESEARCH_CNAME_MAP:
            return DNSDecision(
                action="SAFESEARCH",
                qname=qname,
                etld_plus_one=etld,
                category=category,
                reason="Áp dụng chế độ tìm kiếm an toàn (SafeSearch).",
                redirect_target=SAFESEARCH_CNAME_MAP[qname],
            )

        # Bước 5 — Cho phép chuyển tiếp tới upstream DNS
        return DNSDecision(action="ALLOW", qname=qname, etld_plus_one=etld, category=category)


class LocalDNSProxy:
    """Dual-Stack IPv4 + IPv6 (UDP & TCP) Local DNS Proxy (127.0.0.1:53 & [::1]:53) có TTL cache & NT2 ring buffer."""

    def __init__(
        self,
        *,
        engine: DNSDecisionEngine,
        get_policy: Callable[[], dict[str, Any]],
        host: str = "127.0.0.1",
        port: int = 53,
        upstream: tuple[str, int] = DEFAULT_UPSTREAM_DNS,
        upstreams: list[tuple[str, int]] | None = None,
        upstream_resolver: Callable[[bytes], bytes] | None = None,
        on_decision: Callable[[DNSDecision], None] | None = None,
        cache_ttl_sec: int = 120,
        ring_buffer_size: int = DNS_TELEMETRY_RING_BUFFER_SIZE,
        noise_domains: frozenset[str] | set[str] | None = None,
        enable_ipv6: bool = True,
        enable_tcp: bool = True,
    ) -> None:
        self.engine = engine
        self._get_policy = get_policy
        self.host = host
        self.port = port
        self.upstream = upstream
        self.enable_ipv6 = bool(enable_ipv6)
        self.enable_tcp = bool(enable_tcp)
        raw_ups = list(upstreams or []) + [upstream, ("1.1.1.1", 53), ("8.8.8.8", 53), ("9.9.9.9", 53)]
        self._upstreams: list[tuple[str, int]] = []
        for hp in raw_ups:
            if hp[0] not in ("127.0.0.1", "::1", "0.0.0.0") and hp not in self._upstreams:
                self._upstreams.append(hp)
        self._upstream_lock = threading.Lock()
        self._upstream_resolver = upstream_resolver
        self._on_decision = on_decision
        self.cache_ttl_sec = cache_ttl_sec

        self._sock: socket.socket | None = None
        self._sock6: socket.socket | None = None
        self._tcp_sock: socket.socket | None = None
        self._tcp_sock6: socket.socket | None = None
        self.tcp_port: int = 0
        self.tcp6_port: int = 0
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._thread6: threading.Thread | None = None
        self._tcp_thread: threading.Thread | None = None
        self._tcp_thread6: threading.Thread | None = None
        self._pool: ThreadPoolExecutor | None = None
        self._cache: dict[tuple[str, int], tuple[bytes, float]] = {}
        self._cache_lock = threading.Lock()
        self._decision_seen: dict[tuple[str, str], float] = {}
        self._decision_lock = threading.Lock()

        # In-memory bounded NT2 ring buffer: (monotonic_ts, etld_plus_1, category, action)
        self._domain_ring: collections.deque[tuple[float, str, str, str]] = collections.deque(
            maxlen=max(1, int(ring_buffer_size))
        )
        self._ring_lock = threading.Lock()
        if noise_domains is None:
            from agent.service.activity_observer import NOISE_DOMAINS

            self._noise_domains: frozenset[str] = NOISE_DOMAINS
        else:
            self._noise_domains = frozenset(noise_domains)

    def _forward_upstream(self, raw_query: bytes) -> bytes:
        if self._upstream_resolver is not None:
            return self._upstream_resolver(raw_query)
        with self._upstream_lock:
            candidates = list(self._upstreams)
        last_err: OSError | None = None
        last_resp: bytes | None = None
        for idx, (host, port) in enumerate(candidates):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(2.0)
                    s.sendto(raw_query, (host, port))
                    data, _ = s.recvfrom(4096)
                last_resp = data
                if len(candidates) > 1:
                    try:
                        parsed = DNSRecord.parse(data)
                        if parsed.header.rcode == RCODE.SERVFAIL:
                            continue
                    except Exception:
                        continue
                if idx > 0:
                    with self._upstream_lock:
                        if (host, port) in self._upstreams:
                            self._upstreams.remove((host, port))
                            self._upstreams.insert(0, (host, port))
                return data
            except OSError as exc:
                last_err = exc
                continue
        if last_resp is not None:
            return last_resp
        if last_err is not None:
            raise last_err
        raise OSError("Không thể kết nối máy chủ DNS upstream.")

    def _emit_decision(self, decision: DNSDecision) -> None:
        if self._on_decision is None:
            return
        # Chống ghi SQLite hàng trăm lần/giây cho cùng 1 tên miền và không bao giờ để lỗi log làm mất gói DNS
        now = time.monotonic()
        key = (decision.action, decision.etld_plus_one)
        should_emit = True
        with self._decision_lock:
            last = self._decision_seen.get(key)
            if last is not None and now - last < 15.0:
                should_emit = False
            else:
                self._decision_seen[key] = now
                if len(self._decision_seen) > 2000:
                    self._decision_seen.clear()
                    self._decision_seen[key] = now
        if should_emit:
            try:
                self._on_decision(decision)
            except Exception:
                pass

    @property
    def ipv6_active(self) -> bool:
        """True nếu socket IPv6 loopback [::1] đang lắng nghe."""
        return self._sock6 is not None

    def _record_domain_ring(self, decision: DNSDecision) -> None:
        """Ghi nhận (monotonic_ts, etld_plus_1, category, action) vào ring buffer RAM cho tên miền thực (NT2)."""
        qname_etld = extract_etld_plus_one(decision.qname)
        raw_etld = extract_etld_plus_one(decision.etld_plus_one)
        if not raw_etld or "." not in raw_etld:
            return
        if raw_etld.endswith((".local", ".arpa", ".lan")) or qname_etld.endswith((".local", ".arpa", ".lan")):
            return
        if all(part.isdigit() for part in raw_etld.split(".")):
            return
        # Loại bỏ tên miền nhiễu hệ thống & CDN phụ trợ (kiểm tra cả qname gốc trước khi quy về miền chính)
        if (
            qname_etld in self._noise_domains
            or qname_etld in REVERSE_COMPANION_PRIMARY_MAP
            or raw_etld in self._noise_domains
            or raw_etld in REVERSE_COMPANION_PRIMARY_MAP
        ):
            return
        etld = canonicalize_service_domain(raw_etld)
        if not etld or etld in self._noise_domains:
            return
        with self._ring_lock:
            self._domain_ring.append((time.monotonic(), etld, decision.category, decision.action))

    def get_domain_ring_entries(
        self,
        *,
        since_monotonic: float | None = None,
        limit: int = DNS_TELEMETRY_RING_BUFFER_SIZE,
    ) -> list[tuple[float, str, str, str]]:
        """Đọc bản sao an toàn đa luồng của ring buffer `(monotonic_ts, etld_plus_1, category, action)`."""
        with self._ring_lock:
            items = list(self._domain_ring)
        if since_monotonic is not None:
            items = [it for it in items if it[0] >= since_monotonic]
        if limit > 0 and len(items) > limit:
            items = items[-limit:]
        return items

    def get_recent_domains(
        self,
        *,
        limit: int = 25,
        since_monotonic: float | None = None,
    ) -> list[str]:
        """Trả về danh sách tên miền cấp hai (eTLD+1) mới truy cập gần nhất từ ring buffer RAM."""
        entries = self.get_domain_ring_entries(since_monotonic=since_monotonic)
        seen: set[str] = set()
        recent: list[str] = []
        for _ts, etld, _cat, _act in reversed(entries):
            if etld not in seen:
                seen.add(etld)
                recent.append(etld)
                if len(recent) >= limit:
                    break
        return recent

    def handle_packet(self, raw_packet: bytes) -> bytes:
        """Xử lý 1 gói tin DNS thô và trả về gói tin phản hồi DNS hợp lệ."""
        req = DNSRecord.parse(raw_packet)
        qname = str(req.q.qname).lower().rstrip(".")
        qtype = int(req.q.qtype)
        policy = self._get_policy()
        decision = self.engine.evaluate(qname, policy)

        self._record_domain_ring(decision)
        self._emit_decision(decision)

        if decision.action == "NXDOMAIN":
            reply = req.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            return reply.pack()

        if decision.action == "BLOCK":
            reply = req.reply()
            # Cải tiến 1C: TTL ngắn (5s) + SOA negative TTL=5s để sau khi mở chặn, trình duyệt truy cập lại ngay
            if qtype == QTYPE.A:
                reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=5))
            else:
                reply.header.rcode = RCODE.NXDOMAIN
                reply.add_auth(
                    RR(
                        req.q.qname,
                        QTYPE.SOA,
                        rdata=SOA("ogk.local.", "hostmaster.ogk.local.", (1, 60, 60, 60, 5)),
                        ttl=5,
                    )
                )
            return reply.pack()

        if decision.action == "SAFESEARCH" and decision.redirect_target:
            reply = req.reply()
            # Với bản ghi HTTPS (type 65), trả NODATA sạch để Chrome/Edge dùng bản ghi A SafeSearch thay vì treo.
            if qtype == 65:
                return reply.pack()
            reply.add_answer(
                RR(req.q.qname, QTYPE.CNAME, rdata=CNAME(decision.redirect_target), ttl=300)
            )
            # Kèm bản ghi A/AAAA của đích SafeSearch (nếu phân giải được) để trình duyệt Windows không bị treo
            if qtype in (QTYPE.A, QTYPE.AAAA) and self._upstream_resolver is None:
                try:
                    target_q = DNSRecord.question(decision.redirect_target, QTYPE[qtype]).pack()
                    target_rep = DNSRecord.parse(self._forward_upstream(target_q))
                    for rr in target_rep.rr:
                        if rr.rtype in (QTYPE.A, QTYPE.AAAA):
                            reply.add_answer(rr)
                except OSError:
                    pass
            return reply.pack()

        # ALLOW / ALLOW_NT6: kiểm tra TTL cache trong RAM trước khi gọi upstream
        cache_key = (qname, qtype)
        now = time.monotonic()
        with self._cache_lock:
            cached = self._cache.get(cache_key)
            if cached is not None and cached[1] > now:
                cached_pkt = DNSRecord.parse(cached[0])
                cached_pkt.header.id = req.header.id
                return cached_pkt.pack()

        try:
            upstream_bytes = self._forward_upstream(raw_packet)
            with self._cache_lock:
                self._cache[cache_key] = (upstream_bytes, now + self.cache_ttl_sec)
            return upstream_bytes
        except OSError:
            reply = req.reply()
            reply.header.rcode = RCODE.SERVFAIL
            return reply.pack()

    @staticmethod
    def _disable_win_udp_connreset(sock: socket.socket) -> None:
        if sys.platform != "win32":
            return
        try:
            import ctypes
            ws2_32 = ctypes.windll.ws2_32
            in_val = ctypes.c_long(0)
            bytes_ret = ctypes.c_ulong(0)
            ws2_32.WSAIoctl(
                sock.fileno(),
                0x9800000C,  # SIO_UDP_CONNRESET
                ctypes.byref(in_val),
                ctypes.sizeof(in_val),
                None,
                0,
                ctypes.byref(bytes_ret),
                None,
                None,
            )
        except Exception:
            pass

    def start(self) -> None:
        self._stop_event.clear()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if sys.platform != "win32" or self.port == 0:
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._disable_win_udp_connreset(self._sock)
        self._sock.bind((self.host, self.port))
        self.port = self._sock.getsockname()[1]
        self._sock.settimeout(0.5)

        self._pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="ogk-dns")
        self._thread = threading.Thread(target=self._serve_loop, args=(self._sock,), daemon=True)
        self._thread.start()

        # Lắng nghe thêm UDP IPv6 loopback (::1) khi bind 127.0.0.1 để chặn rò rỉ DNS qua IPv6 trên Windows 11
        if self.enable_ipv6 and self.host == "127.0.0.1" and socket.has_ipv6:
            try:
                s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                self._disable_win_udp_connreset(s6)
                s6.bind(("::1", self.port))
                s6.settimeout(0.5)
                self._sock6 = s6
                self._thread6 = threading.Thread(target=self._serve_loop, args=(s6,), daemon=True)
                self._thread6.start()
            except OSError:
                self._sock6 = None

        # Lắng nghe thêm TCP IPv4 (127.0.0.1:port) cho truy vấn DNS qua TCP (RFC 1035 §4.2.2)
        if self.enable_tcp:
            try:
                ts4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                ts4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                ts4.bind((self.host, self.port))
                ts4.listen(32)
                ts4.settimeout(0.5)
                self._tcp_sock = ts4
                self.tcp_port = ts4.getsockname()[1]
                self._tcp_thread = threading.Thread(target=self._serve_tcp_loop, args=(ts4,), daemon=True)
                self._tcp_thread.start()
            except OSError:
                self._tcp_sock = None
                self.tcp_port = 0

        # Lắng nghe thêm TCP IPv6 ([::1]:port) với fallback êm ái nếu máy tắt IPv6
        if self.enable_tcp and self.enable_ipv6 and self.host == "127.0.0.1" and socket.has_ipv6:
            try:
                ts6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                ts6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                ts6.bind(("::1", self.port))
                ts6.listen(32)
                ts6.settimeout(0.5)
                self._tcp_sock6 = ts6
                self.tcp6_port = ts6.getsockname()[1]
                self._tcp_thread6 = threading.Thread(target=self._serve_tcp_loop, args=(ts6,), daemon=True)
                self._tcp_thread6.start()
            except OSError:
                self._tcp_sock6 = None
                self.tcp6_port = 0

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return b""
            buf.extend(chunk)
        return bytes(buf)

    def _handle_tcp_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            hdr = self._recv_exact(conn, 2)
            if len(hdr) != 2:
                return
            msg_len = struct.unpack("!H", hdr)[0]
            if msg_len <= 0 or msg_len > 65535:
                return
            raw_query = self._recv_exact(conn, msg_len)
            if len(raw_query) != msg_len:
                return
            resp = self.handle_packet(raw_query)
            conn.sendall(struct.pack("!H", len(resp)) + resp)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _serve_tcp_loop(self, sock: socket.socket) -> None:
        while not self._stop_event.is_set():
            try:
                conn, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                continue
            pool = self._pool
            if pool is not None:
                try:
                    pool.submit(self._handle_tcp_client, conn)
                except RuntimeError:
                    conn.close()
                    break
            else:
                self._handle_tcp_client(conn)

    def _reply_packet(self, sock: socket.socket, data: bytes, addr: Any) -> None:
        if self._stop_event.is_set():
            return
        try:
            resp = self.handle_packet(data)
            sock.sendto(resp, addr)
        except Exception:
            pass

    def _serve_loop(self, sock: socket.socket) -> None:
        while not self._stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except ConnectionResetError:
                continue
            except OSError as exc:
                if getattr(exc, "winerror", None) == 10054:
                    continue
                if self._stop_event.is_set():
                    break
                continue
            pool = self._pool
            if pool is not None:
                try:
                    pool.submit(self._reply_packet, sock, data, addr)
                except RuntimeError:
                    break
            else:
                self._reply_packet(sock, data, addr)

    def clear_cache(self) -> None:
        """Xóa sạch RAM DNS cache khi chính sách thay đổi để chặn/mở chặn có hiệu lực tức thì."""
        with self._cache_lock:
            self._cache.clear()
        with self._decision_lock:
            self._decision_seen.clear()

    def stop(self) -> None:
        self._stop_event.set()
        for s in (self._sock, self._sock6, self._tcp_sock, self._tcp_sock6):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        self._sock = None
        self._sock6 = None
        self._tcp_sock = None
        self._tcp_sock6 = None
        self.tcp_port = 0
        self.tcp6_port = 0
        for t in (self._thread, self._thread6, self._tcp_thread, self._tcp_thread6):
            if t is not None:
                t.join(timeout=2.0)
        self._thread = None
        self._thread6 = None
        self._tcp_thread = None
        self._tcp_thread6 = None
        if self._pool is not None:
            self._pool.shutdown(wait=False, cancel_futures=True)
            self._pool = None
