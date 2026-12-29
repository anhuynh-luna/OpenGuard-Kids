"""Router xác thực phụ huynh (Argon2id + lockout 15 phút), đăng xuất & chế độ child-view."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.core.config import settings
from server.app.core.db import get_db
from server.app.core.deps import AuthContext, get_current_auth, require_parent
from server.app.core.security import (
    build_totp_uri,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_csrf_token,
    generate_session_id,
    generate_totp_secret,
    hash_password,
    sha256_hex,
    validate_password_strength,
    verify_password,
    verify_totp_code,
)
from server.app.models.identity import Child, SessionToken, User
from server.app.schemas.auth import (
    AuthSessionResponse,
    ChildViewLoginRequest,
    LoginRequest,
    RegisterRequest,
    TotpDisableRequest,
    TotpEnableRequest,
    UserOut,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _set_session_cookie(response: Response, raw_sid: str) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_sid,
        max_age=settings.session_ttl_seconds,
        httponly=True,
        secure=not settings.dev_http,
        samesite="lax",
        path="/",
    )


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register_parent(payload: RegisterRequest, db: Session = Depends(get_db)) -> UserOut:
    try:
        validate_password_strength(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    existing = db.scalar(select(User).where(User.email == payload.email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email này đã được đăng ký.",
        )

    user = User(
        email=payload.email,
        display_name=payload.display_name,
        password_hash=hash_password(payload.password),
        role="parent",
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)


@router.post("/login", response_model=AuthSessionResponse)
def login_parent(
    payload: LoginRequest,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    now = datetime.now(timezone.utc)
    user = db.scalar(select(User).where(User.email == payload.email))

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email hoặc mật khẩu không đúng.",
        )

    if user.locked_until is not None and _as_utc(user.locked_until) > now:
        remaining_sec = int((_as_utc(user.locked_until) - now).total_seconds())
        remaining_min = max(1, (remaining_sec + 59) // 60)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Tài khoản đang tạm khóa do nhập sai mật khẩu quá nhiều lần. "
                f"Vui lòng thử lại sau khoảng {remaining_min} phút."
            ),
        )

    if not verify_password(user.password_hash, payload.password):
        user.failed_attempts += 1
        if user.failed_attempts >= settings.max_failed_login_attempts:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Bạn đã nhập sai {settings.max_failed_login_attempts} lần liên tiếp. "
                    f"Tài khoản bị tạm khóa trong {settings.lockout_minutes} phút."
                ),
            )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email hoặc mật khẩu không đúng.",
        )

    if user.totp_secret_enc:
        try:
            totp_secret = decrypt_aes_gcm(user.totp_secret_enc)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Không thể giải mã cấu hình 2FA.",
            ) from exc
        if not payload.totp_code:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Tài khoản đã bật 2FA. Vui lòng nhập mã xác thực 6 chữ số (TOTP).",
            )
        if not verify_totp_code(totp_secret, payload.totp_code):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Mã xác thực 2FA (TOTP) chưa đúng hoặc đã hết hạn.",
            )

    # Đăng nhập thành công -> reset bộ đếm sai & cấp phiên 12 giờ
    user.failed_attempts = 0
    user.locked_until = None

    raw_sid = generate_session_id()
    csrf_token = generate_csrf_token()
    session_row = SessionToken(
        session_id=sha256_hex(raw_sid),
        user_id=user.id,
        child_id=None,
        role=user.role,
        csrf_token=csrf_token,
        expires_at=now + timedelta(seconds=settings.session_ttl_seconds),
        revoked=False,
    )
    db.add(session_row)
    db.commit()

    _set_session_cookie(response, raw_sid)
    return AuthSessionResponse(
        role=user.role,
        csrf_token=csrf_token,
        user=UserOut.model_validate(user),
    )


@router.post("/child-view", response_model=AuthSessionResponse)
def login_child_view(
    payload: ChildViewLoginRequest,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    """Đăng nhập cổng minh bạch chỉ đọc cho trẻ em bằng mã PIN (NT5)."""
    child = db.get(Child, payload.child_id)
    if (
        child is None
        or not child.child_view_pin_hash
        or not verify_password(child.child_view_pin_hash, payload.pin)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Mã PIN chưa đúng. Em hãy kiểm tra lại nhé!",
        )

    now = datetime.now(timezone.utc)
    raw_sid = generate_session_id()
    csrf_token = generate_csrf_token()
    session_row = SessionToken(
        session_id=sha256_hex(raw_sid),
        user_id=None,
        child_id=child.id,
        role="child-view",
        csrf_token=csrf_token,
        expires_at=now + timedelta(seconds=settings.session_ttl_seconds),
        revoked=False,
    )
    db.add(session_row)
    db.commit()

    _set_session_cookie(response, raw_sid)
    return AuthSessionResponse(
        role="child-view",
        csrf_token=csrf_token,
        child_id=child.id,
        child_name=child.name,
    )


@router.post("/logout")
def logout(
    response: Response,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Hủy phiên ngay lập tức phía máy chủ và xóa cookie."""
    auth.session.revoked = True
    db.commit()
    response.delete_cookie(key=settings.session_cookie_name, path="/")
    return {"status": "logged_out"}


@router.get("/me", response_model=AuthSessionResponse)
def get_me(auth: AuthContext = Depends(get_current_auth)) -> AuthSessionResponse:
    return AuthSessionResponse(
        role=auth.role,
        csrf_token=auth.session.csrf_token,
        user=UserOut.model_validate(auth.user) if auth.user else None,
        child_id=auth.child.id if auth.child else None,
        child_name=auth.child.name if auth.child else None,
    )


@router.post("/2fa/setup")
def setup_parent_2fa(
    auth: AuthContext = Depends(require_parent),
) -> dict[str, object]:
    """Sinh khóa bí mật TOTP mới (RFC 6238) để phụ huynh thêm vào ứng dụng Authenticator."""
    assert auth.user is not None
    secret = generate_totp_secret()
    return {
        "secret": secret,
        "otpauth_uri": build_totp_uri(secret, auth.user.email),
        "enabled": bool(auth.user.totp_secret_enc),
    }


@router.post("/2fa/enable")
def enable_parent_2fa(
    payload: TotpEnableRequest,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Xác nhận mã 6 số đầu tiên và lưu khóa TOTP đã mã hóa AES-256-GCM vào CSDL."""
    assert auth.user is not None
    if not verify_totp_code(payload.secret, payload.code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã TOTP 6 chữ số không khớp với khóa bí mật. Vui lòng kiểm tra lại đồng hồ thiết bị.",
        )
    user = db.get(User, auth.user.id)
    assert user is not None
    user.totp_secret_enc = encrypt_aes_gcm(payload.secret.strip().upper())
    db.commit()
    return {"enabled": True, "status": "2fa_enabled"}


@router.post("/2fa/disable")
def disable_parent_2fa(
    payload: TotpDisableRequest,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Tắt xác thực 2FA TOTP sau khi xác minh mã 6 số hiện hành."""
    assert auth.user is not None
    user = db.get(User, auth.user.id)
    assert user is not None
    if not user.totp_secret_enc:
        return {"enabled": False, "status": "already_disabled"}
    secret = decrypt_aes_gcm(user.totp_secret_enc)
    if not verify_totp_code(secret, payload.code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Mã xác thực 2FA không đúng.",
        )
    user.totp_secret_enc = None
    db.commit()
    return {"enabled": False, "status": "2fa_disabled"}
