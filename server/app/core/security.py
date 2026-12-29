"""Hàm mật mã & bảo mật lõi F5: Argon2id, AES-256-GCM, HMAC-SHA256, Device JWT (HS256)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server.app.core.config import settings
from server.app.core.constants import PAIRING_CODE_ALPHABET, PAIRING_CODE_LENGTH

_password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


# ---------------------------------------------------------------------------
# 1. Argon2id Password Hashing & Policy
# ---------------------------------------------------------------------------

def validate_password_strength(password: str) -> None:
    """Yêu cầu mật khẩu phụ huynh tối thiểu 10 ký tự (F5)."""
    if len(password) < 10:
        raise ValueError("Mật khẩu phải có tối thiểu 10 ký tự để đảm bảo an toàn.")


def hash_password(password: str) -> str:
    """Băm mật khẩu bằng Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password_hash: str, plain_password: str) -> bool:
    """Kiểm tra mật khẩu Argon2id an toàn trước timing attack."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError):
        return False


# ---------------------------------------------------------------------------
# 2. SHA-256 Token Hashing & Random Tokens
# ---------------------------------------------------------------------------

def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_session_id() -> str:
    return secrets.token_urlsafe(32)


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def generate_pairing_code() -> str:
    """Sinh mã ghép đôi 8 ký tự Base32 dễ đọc (không nhầm 0/O, 1/I/L)."""
    return "".join(secrets.choice(PAIRING_CODE_ALPHABET) for _ in range(PAIRING_CODE_LENGTH))


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# ---------------------------------------------------------------------------
# 3. AES-256-GCM (Data at Rest — không hardcode khóa)
# ---------------------------------------------------------------------------

def _decode_master_key(master_key_b64: str | None = None) -> bytes:
    raw_b64 = master_key_b64 or settings.master_key
    # Hỗ trợ cả standard base64 và urlsafe base64
    padded = raw_b64 + "=" * (-len(raw_b64) % 4)
    key = base64.urlsafe_b64decode(padded.encode("ascii"))
    if len(key) != 32:
        raise ValueError("OGK_MASTER_KEY phải giải mã ra đúng 32 bytes (AES-256).")
    return key


def encrypt_aes_gcm(plaintext: str, master_key_b64: str | None = None) -> str:
    """Mã hóa chuỗi nhạy cảm bằng AES-256-GCM + nonce 12 bytes ngẫu nhiên."""
    key = _decode_master_key(master_key_b64)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_aes_gcm(token_b64: str, master_key_b64: str | None = None) -> str:
    """Giải mã chuỗi AES-256-GCM."""
    key = _decode_master_key(master_key_b64)
    raw = base64.urlsafe_b64decode(token_b64.encode("ascii"))
    if len(raw) < 13:
        raise ValueError("Dữ liệu mã hóa AES-GCM không hợp lệ.")
    nonce, ciphertext = raw[:12], raw[12:]
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")


# ---------------------------------------------------------------------------
# 4. Policy HMAC-SHA256 Signing & Verification
# ---------------------------------------------------------------------------

def canonical_json(payload: dict[str, Any]) -> str:
    """Chuỗi JSON chuẩn hóa để ký toàn vẹn chính sách."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_policy_payload(payload: dict[str, Any], secret_hex: str) -> str:
    """Ký HMAC-SHA256 trên canonical JSON của chính sách."""
    msg = canonical_json(payload).encode("utf-8")
    return hmac.new(secret_hex.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_policy_signature(payload: dict[str, Any], signature: str, secret_hex: str) -> bool:
    """Xác minh chữ ký HMAC-SHA256 theo thời gian hằng."""
    expected = sign_policy_payload(payload, secret_hex)
    return hmac.compare_digest(expected, signature)


# ---------------------------------------------------------------------------
# 5. Device Access Token (JWT HS256, 15 phút)
# ---------------------------------------------------------------------------

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padded = data + "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def create_device_access_token(
    device_id: int,
    child_id: int,
    ttl_minutes: int | None = None,
) -> str:
    """Tạo JWT HS256 ngắn hạn (15 phút) cho OGK-Agent."""
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=ttl_minutes or settings.device_access_token_ttl_minutes)
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": "device",
        "device_id": device_id,
        "child_id": child_id,
        "jti": secrets.token_hex(12),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(settings.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def decode_device_access_token(token: str) -> dict[str, Any]:
    """Giải mã và xác thực JWT HS256 của thiết bị. Ném ValueError nếu không hợp lệ/hết hạn."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Token thiết bị sai định dạng.")
    h_b64, p_b64, s_b64 = parts
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    expected_sig = hmac.new(
        settings.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256
    ).digest()
    actual_sig = _b64url_decode(s_b64)
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise ValueError("Chữ ký token thiết bị không hợp lệ.")

    payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
    if payload.get("sub") != "device":
        raise ValueError("Token không thuộc loại thiết bị.")
    exp = int(payload.get("exp", 0))
    if datetime.now(timezone.utc).timestamp() >= exp:
        raise ValueError("Token thiết bị đã hết hạn.")
    return payload


# ---------------------------------------------------------------------------
# 6. TOTP 2FA chuẩn RFC 6238 (SHA-1, 6 chữ số, chu kỳ 30 giây — không cần gói ngoài)
# ---------------------------------------------------------------------------

def generate_totp_secret() -> str:
    """Sinh khóa bí mật Base32 160-bit tương thích Google/Microsoft Authenticator."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def compute_totp_code(
    secret_b32: str,
    *,
    for_time: int | None = None,
    step_sec: int = 30,
    digits: int = 6,
) -> str:
    clean = secret_b32.strip().replace(" ", "").upper()
    padded = clean + "=" * (-len(clean) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int((time.time() if for_time is None else for_time) // step_sec)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp_code(
    secret_b32: str,
    code: str | None,
    *,
    valid_window: int = 1,
    for_time: int | None = None,
    step_sec: int = 30,
) -> bool:
    """Kiểm tra mã TOTP 6 chữ số theo thời gian hằng, chấp nhận lệch ±1 chu kỳ 30s."""
    if not code:
        return False
    norm = code.strip().replace(" ", "")
    if not norm.isdigit() or len(norm) != 6:
        return False
    base_ts = int(time.time() if for_time is None else for_time)
    try:
        for delta in range(-valid_window, valid_window + 1):
            expected = compute_totp_code(secret_b32, for_time=base_ts + delta * step_sec, step_sec=step_sec)
            if hmac.compare_digest(expected, norm):
                return True
    except Exception:
        return False
    return False


def build_totp_uri(secret_b32: str, email: str, issuer: str = "OGK") -> str:
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&digits=6&period=30"
