"""Mật mã phía OGK-Agent: xác minh HMAC chính sách, Windows DPAPI, ghim chứng chỉ TLS & chuẩn hóa eTLD+1."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import socket
import ssl
import struct
import time
from typing import Any
from urllib.parse import urlparse

TWO_LEVEL_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "edu.vn", "gov.vn", "com.vn", "net.vn", "org.vn", "int.vn",
        "co.uk", "ac.uk", "gov.uk", "edu.au", "com.au", "co.jp",
        "com.sg", "edu.sg", "mit.edu",
    }
)

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def extract_etld_plus_one(hostname: str) -> str:
    """Chuẩn hóa tên miền truy vấn thành eTLD+1 tuân thủ NT2 (không lưu URL đầy đủ)."""
    clean = hostname.strip().lower().rstrip(".")
    if "://" in clean:
        clean = clean.split("://", 1)[1]
    clean = clean.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0]
    labels = [lbl for lbl in clean.split(".") if lbl]
    if len(labels) < 2:
        return clean
    last_two = ".".join(labels[-2:])
    if last_two in TWO_LEVEL_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def verify_policy_signature(payload: dict[str, Any], signature: str, secret_hex: str) -> bool:
    """Xác minh toàn vẹn chính sách bằng HMAC-SHA256 trước khi lưu & áp dụng."""
    if not signature or not secret_hex:
        return False
    msg = canonical_json(payload).encode("utf-8")
    expected = hmac.new(secret_hex.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def dpapi_protect(plaintext: str) -> str:
    """Bảo vệ refresh_token / policy_hmac_key bằng Windows DPAPI (win32crypt)."""
    raw = plaintext.encode("utf-8")
    try:
        import win32crypt  # type: ignore[import-untyped]

        encrypted = win32crypt.CryptProtectData(raw, "OGK-Agent-Secret", None, None, None, 0)
        return "dpapi:" + base64.b64encode(encrypted).decode("ascii")
    except Exception:
        return "plain:" + base64.b64encode(raw).decode("ascii")


def dpapi_unprotect(token: str) -> str:
    """Giải mã bí mật đã bảo vệ bằng Windows DPAPI."""
    if token.startswith("dpapi:"):
        import win32crypt  # type: ignore[import-untyped]

        blob = base64.b64decode(token.removeprefix("dpapi:").encode("ascii"))
        _, raw = win32crypt.CryptUnprotectData(blob, None, None, None, 0)
        return raw.decode("utf-8")
    if token.startswith("plain:"):
        return base64.b64decode(token.removeprefix("plain:").encode("ascii")).decode("utf-8")
    return token


def compute_cert_sha256(der_bytes: bytes) -> str:
    """Tính dấu vân tay SHA-256 (hex viết thường) của chứng chỉ X.509 dạng DER."""
    return hashlib.sha256(der_bytes).hexdigest().lower()


def verify_pinned_cert_sha256(der_bytes: bytes, expected_sha256: str) -> bool:
    """Ghim chứng chỉ TLS: từ chối kết nối ngay nếu SHA-256 không khớp."""
    actual = compute_cert_sha256(der_bytes)
    normalized = expected_sha256.replace(":", "").strip().lower()
    return hmac.compare_digest(actual, normalized)


def fetch_server_cert_der(host: str, port: int, timeout: float = 5.0) -> bytes:
    """Thực hiện bắt tay TLS 1.2+ tới (host, port) và lấy chứng chỉ X.509 dạng DER của máy chủ."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
            if not der:
                raise ssl.SSLError("Máy chủ không trả về chứng chỉ TLS.")
            return der


def verify_server_url_pin(server_url: str, expected_sha256: str, timeout: float = 5.0) -> None:
    """Ghim chứng chỉ TLS (Certificate Pinning SHA-256) trước khi truyền bất kỳ token/dữ liệu nào.

    Ném `ssl.SSLError` nếu chứng chỉ của máy chủ đích không khớp với dấu vân tay SHA-256 đã ghim.
    """
    pin = (expected_sha256 or "").replace(":", "").strip().lower()
    if not pin:
        return
    parsed = urlparse(server_url)
    if parsed.scheme not in ("https", "wss"):
        return
    host = parsed.hostname
    if not host:
        raise ssl.SSLError("URL máy chủ TLS không hợp lệ.")
    port = parsed.port or 443
    der_bytes = fetch_server_cert_der(host, port, timeout=timeout)
    if not verify_pinned_cert_sha256(der_bytes, pin):
        actual = compute_cert_sha256(der_bytes)
        raise ssl.SSLError(
            f"TLS Certificate Pinning thất bại! Chứng chỉ máy chủ ({actual[:12]}...) "
            f"không khớp với vân tay đã ghim ({pin[:12]}...)."
        )


def compute_totp_code(
    secret_b32: str,
    *,
    for_time: int | None = None,
    step_sec: int = 30,
    digits: int = 6,
) -> str:
    """Tính mã TOTP 6 chữ số chuẩn RFC 6238 (HMAC-SHA1, chu kỳ 30s) cho khôi phục ngoại tuyến."""
    clean = secret_b32.strip().replace(" ", "").upper()
    padded = clean + "=" * (-len(clean) % 8)
    key = base64.b32decode(padded, casefold=True)
    ts = int(time.time() if for_time is None else for_time)
    counter = ts // step_sec
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def verify_totp_code(
    secret_b32: str | None,
    code: str | None,
    *,
    valid_window: int = 1,
    for_time: int | None = None,
    step_sec: int = 30,
) -> bool:
    """Xác thực mã TOTP 6 chữ số ngoại tuyến (hằng thời gian, chấp nhận lệch ±1 chu kỳ 30s)."""
    if not secret_b32 or not code:
        return False
    norm = code.strip().replace(" ", "")
    if not norm.isdigit() or len(norm) != 6:
        return False
    base_ts = int(time.time() if for_time is None else for_time)
    try:
        for delta in range(-valid_window, valid_window + 1):
            expected = compute_totp_code(
                secret_b32, for_time=base_ts + delta * step_sec, step_sec=step_sec
            )
            if hmac.compare_digest(expected, norm):
                return True
    except Exception:
        return False
    return False
