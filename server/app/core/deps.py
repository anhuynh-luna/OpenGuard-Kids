"""FastAPI dependencies cho xác thực phiên, chống CSRF, RBAC, Anti-IDOR và Device JWT."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.core.config import settings
from server.app.core.db import get_db
from server.app.core.security import (
    constant_time_equals,
    decode_device_access_token,
    sha256_hex,
)
from server.app.models.identity import Child, Device, SessionToken, User

MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass
class AuthContext:
    session: SessionToken
    role: str
    user: User | None = None
    child: Child | None = None


def get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


def get_current_auth(
    request: Request,
    db: Session = Depends(get_db),
    x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
) -> AuthContext:
    """Xác thực Cookie phiên web + kiểm tra hủy phiên phía server + chống CSRF."""
    raw_sid = request.cookies.get(settings.session_cookie_name)
    if not raw_sid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Vui lòng đăng nhập để tiếp tục.",
        )

    sid_hash = sha256_hex(raw_sid)
    session_row = db.get(SessionToken, sid_hash)
    now = datetime.now(timezone.utc)
    if (
        session_row is None
        or session_row.revoked
        or _as_utc(session_row.expires_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Phiên đăng nhập đã hết hạn hoặc bị thu hồi.",
        )

    # Kiểm tra CSRF cho mọi thao tác ghi (POST/PUT/PATCH/DELETE)
    if request.method.upper() in MUTATING_METHODS:
        if not x_csrf_token or not constant_time_equals(session_row.csrf_token, x_csrf_token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Thiếu hoặc sai mã chống giả mạo CSRF (X-CSRF-Token).",
            )

    user: User | None = None
    child: Child | None = None
    if session_row.user_id is not None:
        user = db.get(User, session_row.user_id)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Tài khoản không còn tồn tại.",
            )
    if session_row.child_id is not None:
        child = db.get(Child, session_row.child_id)
        if child is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Hồ sơ trẻ em không còn tồn tại.",
            )

    return AuthContext(session=session_row, role=session_row.role, user=user, child=child)


def require_parent(auth: AuthContext = Depends(get_current_auth)) -> AuthContext:
    """Chỉ cho phép vai trò `parent` hoặc `admin`; chặn `child-view` bằng 403."""
    if auth.role not in ("parent", "admin") or auth.user is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chức năng này chỉ dành cho phụ huynh.",
        )
    return auth


def get_owned_child(db: Session, child_id: int, auth: AuthContext) -> Child:
    """Chống IDOR ở tầng truy vấn: chỉ trả về Child thuộc đúng parent hoặc đúng child-view."""
    if auth.role == "child-view":
        if auth.child is None or auth.child.id != child_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Em chỉ có thể xem thông tin của chính mình.",
            )
        return auth.child

    if auth.role == "admin":
        child = db.get(Child, child_id)
    else:
        assert auth.user is not None
        child = db.scalar(
            select(Child).where(Child.id == child_id, Child.parent_id == auth.user.id)
        )

    if child is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy hồ sơ trẻ em hoặc bạn không có quyền truy cập.",
        )
    return child


def get_owned_device(db: Session, device_id: int, auth: AuthContext) -> Device:
    """Chống IDOR ở tầng truy vấn cho thiết bị."""
    if auth.role == "child-view":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chức năng quản lý thiết bị chỉ dành cho phụ huynh.",
        )

    if auth.role == "admin":
        device = db.get(Device, device_id)
    else:
        assert auth.user is not None
        device = db.scalar(
            select(Device).where(Device.id == device_id, Device.parent_id == auth.user.id)
        )

    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy thiết bị hoặc bạn không có quyền truy cập.",
        )
    return device


def get_current_device(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> Device:
    """Xác thực OGK-Agent bằng Bearer JWT (15 phút) và kiểm tra thu hồi thiết bị."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thiếu token xác thực thiết bị.",
        )
    token = authorization.removeprefix("Bearer ").strip()
    try:
        claims = decode_device_access_token(token)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    device_id = int(claims["device_id"])
    device = db.get(Device, device_id)
    if device is None or device.is_revoked or device.child_id != int(claims["child_id"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thiết bị không hợp lệ hoặc đã bị phụ huynh thu hồi quyền.",
        )
    return device
