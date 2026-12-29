"""Router quản lý trẻ em, thiết bị, ghép đôi mã 8 ký tự (NĐ 13/2023), refresh token & gỡ cài đặt."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.core.config import settings
from server.app.core.constants import PAIRING_CODE_TTL_MINUTES
from server.app.core.db import get_db
from server.app.core.deps import (
    AuthContext,
    get_client_ip,
    get_owned_child,
    get_owned_device,
    require_parent,
)
from server.app.core.security import (
    constant_time_equals,
    create_device_access_token,
    decode_device_access_token,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_pairing_code,
    generate_refresh_token,
    hash_password,
    sha256_hex,
    verify_password,
)
from server.app.models.identity import Child, Device, PairingCode, User
from server.app.models.policy import Policy
from server.app.models.telemetry import Event
from server.app.schemas.family import (
    ChildCreateRequest,
    ChildOut,
    DeviceOut,
    DeviceRefreshRequest,
    DeviceRefreshResponse,
    EnrollDeviceRequest,
    EnrollDeviceResponse,
    PairingCodeCreateRequest,
    PairingCodeResponse,
    UninstallVerifyRequest,
)
from server.app.services.audit import record_audit_log
from server.app.services.policy_signer import sign_policy_for_device

router = APIRouter(prefix="/api/v1", tags=["enroll-and-family"])


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _get_latest_policy(db: Session, child_id: int) -> Policy:
    policy = db.scalar(
        select(Policy).where(Policy.child_id == child_id).order_by(Policy.version.desc())
    )
    if policy is None:
        policy = Policy(child_id=child_id, version=1)
        db.add(policy)
        db.flush()
    return policy


@router.post("/children", response_model=ChildOut, status_code=status.HTTP_201_CREATED)
def create_child(
    payload: ChildCreateRequest,
    request: Request,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> ChildOut:
    assert auth.user is not None
    child = Child(
        parent_id=auth.user.id,
        name=payload.name,
        age_group=payload.age_group,
        avatar_id=payload.avatar_id,
        child_view_pin_hash=hash_password(payload.child_view_pin) if payload.child_view_pin else None,
    )
    db.add(child)
    db.flush()

    policy = Policy(child_id=child.id, version=1, updated_by=auth.user.id)
    db.add(policy)

    record_audit_log(
        db,
        parent_id=auth.user.id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="child_created",
        summary_for_child=f"Bố/Mẹ đã tạo hồ sơ đồng hành cho {child.name}.",
        new_value={"name": child.name, "age_group": child.age_group},
    )
    db.commit()
    db.refresh(child)
    return ChildOut.model_validate(child)


@router.get("/children", response_model=list[ChildOut])
def list_children(
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> list[ChildOut]:
    assert auth.user is not None
    stmt = select(Child) if auth.role == "admin" else select(Child).where(Child.parent_id == auth.user.id)
    children = db.scalars(stmt.order_by(Child.id.asc())).all()
    return [ChildOut.model_validate(c) for c in children]


@router.get("/devices", response_model=list[DeviceOut])
def list_devices(
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> list[DeviceOut]:
    assert auth.user is not None
    stmt = select(Device) if auth.role == "admin" else select(Device).where(Device.parent_id == auth.user.id)
    devices = db.scalars(stmt.order_by(Device.id.asc())).all()
    return [DeviceOut.model_validate(d) for d in devices]


@router.delete("/devices/{device_id}")
def revoke_device(
    device_id: int,
    request: Request,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    assert auth.user is not None
    device = get_owned_device(db, device_id, auth)
    device.is_revoked = True
    device.status = "offline"
    record_audit_log(
        db,
        parent_id=device.parent_id,
        child_id=device.child_id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="device_revoked",
        summary_for_child=f"Bố/Mẹ đã ngắt kết nối thiết bị {device.device_name}.",
        old_value={"is_revoked": False},
        new_value={"is_revoked": True},
    )
    db.commit()
    return {"device_id": device.id, "is_revoked": True}


@router.post("/enroll/code", response_model=PairingCodeResponse, status_code=status.HTTP_201_CREATED)
def create_pairing_code(
    payload: PairingCodeCreateRequest,
    request: Request,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> PairingCodeResponse:
    """Sinh mã ghép đôi 8 ký tự (hiệu lực 10 phút), bắt buộc xác nhận đồng ý NĐ 13/2023."""
    assert auth.user is not None
    if not payload.consent_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Bắt buộc xác nhận sự đồng ý của cha/mẹ theo Nghị định 13/2023/NĐ-CP trước khi ghép đôi thiết bị.",
        )

    child = get_owned_child(db, payload.child_id, auth)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=PAIRING_CODE_TTL_MINUTES)

    code = generate_pairing_code()
    while db.get(PairingCode, code) is not None:
        code = generate_pairing_code()

    pairing = PairingCode(
        code=code,
        parent_id=child.parent_id,
        child_id=child.id,
        consent_confirmed=True,
        consent_ip=get_client_ip(request),
        expires_at=expires_at,
        used_at=None,
    )
    db.add(pairing)
    db.commit()

    return PairingCodeResponse(
        code=pairing.code,
        child_id=pairing.child_id,
        consent_confirmed=pairing.consent_confirmed,
        expires_at=pairing.expires_at,
    )


@router.post("/enroll", response_model=EnrollDeviceResponse, status_code=status.HTTP_201_CREATED)
def enroll_device(
    payload: EnrollDeviceRequest,
    db: Session = Depends(get_db),
) -> EnrollDeviceResponse:
    """Agent đổi mã ghép 8 ký tự lấy device_id, token, khóa HMAC và chính sách đã ký."""
    now = datetime.now(timezone.utc)
    normalized_code = payload.pairing_code.strip().upper()
    pairing = db.get(PairingCode, normalized_code)
    if (
        pairing is None
        or not pairing.consent_confirmed
        or pairing.used_at is not None
        or _as_utc(pairing.expires_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã ghép đôi không hợp lệ, đã sử dụng hoặc đã hết hạn (10 phút).",
        )

    raw_hmac_key = secrets.token_hex(32)
    raw_refresh_token = generate_refresh_token()
    encrypted_hmac_key = encrypt_aes_gcm(raw_hmac_key)
    refresh_hash = sha256_hex(raw_refresh_token)

    existing_device = db.scalar(
        select(Device).where(Device.fingerprint_hash == payload.device_fingerprint)
    )
    if existing_device is not None:
        if not existing_device.is_revoked and existing_device.parent_id != pairing.parent_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Thiết bị này đã được ghép đôi với một gia đình khác.",
            )
        device = existing_device
        device.child_id = pairing.child_id
        device.parent_id = pairing.parent_id
        device.device_name = payload.device_name
        device.os_version = payload.os_version
        device.refresh_token_hash = refresh_hash
        device.policy_hmac_secret_enc = encrypted_hmac_key
        device.is_revoked = False
        device.consent_at = now
        device.consent_ip = pairing.consent_ip
        device.last_seen_at = now
        device.status = "online"
    else:
        device = Device(
            child_id=pairing.child_id,
            parent_id=pairing.parent_id,
            device_name=payload.device_name,
            os_version=payload.os_version,
            fingerprint_hash=payload.device_fingerprint,
            refresh_token_hash=refresh_hash,
            policy_hmac_secret_enc=encrypted_hmac_key,
            is_revoked=False,
            consent_at=now,
            consent_ip=pairing.consent_ip,
            last_seen_at=now,
            current_policy_version=0,
            status="online",
        )
        db.add(device)

    pairing.used_at = now
    db.flush()

    policy = _get_latest_policy(db, device.child_id)
    device.current_policy_version = policy.version
    signed_policy = sign_policy_for_device(policy, device, db)

    parent = db.get(User, pairing.parent_id)
    record_audit_log(
        db,
        parent_id=pairing.parent_id,
        child_id=pairing.child_id,
        actor_name=parent.display_name if parent else "Phụ huynh",
        actor_role="parent",
        actor_ip=pairing.consent_ip,
        action="device_enrolled",
        summary_for_child=f"Thiết bị {device.device_name} đã được kết nối với ứng dụng OGK.",
        new_value={"device_id": device.id, "device_name": device.device_name},
    )
    db.commit()

    access_token = create_device_access_token(device_id=device.id, child_id=device.child_id)
    recovery_totp_secret: str | None = None
    if parent is not None and parent.totp_secret_enc:
        try:
            recovery_totp_secret = decrypt_aes_gcm(parent.totp_secret_enc)
        except Exception:
            recovery_totp_secret = None
    return EnrollDeviceResponse(
        device_id=device.id,
        child_id=device.child_id,
        access_token=access_token,
        refresh_token=raw_refresh_token,
        policy_hmac_key=raw_hmac_key,
        signed_policy=signed_policy,
        recovery_totp_secret=recovery_totp_secret,
    )


@router.post("/auth/device/refresh", response_model=DeviceRefreshResponse)
def refresh_device_token(
    payload: DeviceRefreshRequest,
    db: Session = Depends(get_db),
) -> DeviceRefreshResponse:
    """Cấp lại access_token 15 phút cho Agent nếu thiết bị chưa bị thu hồi."""
    device = db.get(Device, payload.device_id)
    if (
        device is None
        or device.is_revoked
        or not device.refresh_token_hash
        or not constant_time_equals(device.refresh_token_hash, sha256_hex(payload.refresh_token))
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token không hợp lệ hoặc thiết bị đã bị thu hồi.",
        )

    access_token = create_device_access_token(device_id=device.id, child_id=device.child_id)
    return DeviceRefreshResponse(
        access_token=access_token,
        expires_in_sec=settings.device_access_token_ttl_minutes * 60,
    )


@router.post("/devices/{device_id}/uninstall-verify")
def verify_uninstall(
    device_id: int,
    payload: UninstallVerifyRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Xác thực mật khẩu phụ huynh cho quy trình gỡ cài đặt hợp pháp (CẤM 2).

    Cho phép xác thực lại ngay cả khi thiết bị đã được đánh dấu `is_revoked=True` trước đó,
    miễn là token chữ ký JWT thuộc đúng thiết bị và mật khẩu Phụ huynh hợp lệ.
    """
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

    token_device_id = int(claims["device_id"])
    device = db.get(Device, token_device_id)
    if device is None or device.child_id != int(claims["child_id"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thiết bị không hợp lệ.",
        )
    if device.id != device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Thiết bị không khớp với token xác thực.",
        )

    parent = db.get(User, device.parent_id)
    if parent is None or not verify_password(parent.password_hash, payload.parent_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Mật khẩu phụ huynh không đúng.",
        )

    now = datetime.now(timezone.utc)
    device.is_revoked = True
    device.status = "offline"

    db.add(
        Event(
            idempotency_key=f"uninstall-{device.id}-{secrets.token_hex(8)}",
            ts=now,
            device_id=device.id,
            child_id=device.child_id,
            type="override_granted",
            subject="ogk_uninstall",
            duration_sec=0,
            policy_id=None,
        )
    )
    record_audit_log(
        db,
        parent_id=device.parent_id,
        child_id=device.child_id,
        actor_name=parent.display_name,
        actor_role="parent",
        actor_ip=get_client_ip(request),
        action="device_uninstall_verified",
        summary_for_child=f"Bố/Mẹ đã xác nhận gỡ cài đặt OGK trên thiết bị {device.device_name}.",
        new_value={"reason": payload.reason, "device_id": device.id},
    )
    db.commit()
    return {"authorized": True, "device_id": device.id}
