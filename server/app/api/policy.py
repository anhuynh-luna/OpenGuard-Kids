"""Router tải chính sách đã ký HMAC (Agent) và cập nhật chính sách (Phụ huynh + Audit NT5 + WS)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.core.db import get_db
from server.app.core.deps import (
    AuthContext,
    get_client_ip,
    get_current_device,
    get_owned_child,
    require_parent,
)
from server.app.models.identity import Child, Device
from server.app.models.policy import (
    Policy,
    default_domain_categories_json,
    default_group_budgets_json,
    default_schedule_matrix_json,
)
from server.app.models.telemetry import AuditLog, DeviceCommand
from server.app.schemas.policy import PolicyUpdateRequest, SignedPolicyResponse
from server.app.services.audit import record_audit_log
from server.app.services.policy_signer import build_policy_payload, sign_policy_for_device
from server.app.services.ws_manager import ws_manager

router = APIRouter(prefix="/api/v1", tags=["policy"])


@router.get("/policy/{device_id}", response_model=SignedPolicyResponse)
def get_device_policy(
    device_id: int,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> SignedPolicyResponse:
    """Agent tải chính sách hiện hành kèm chữ ký HMAC-SHA256."""
    if device.id != device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không được phép tải chính sách của thiết bị khác.",
        )

    policy = db.scalar(
        select(Policy).where(Policy.child_id == device.child_id).order_by(Policy.version.desc())
    )
    if policy is None:
        policy = Policy(child_id=device.child_id, version=1)
        db.add(policy)
        db.commit()
        db.refresh(policy)

    signed = sign_policy_for_device(policy, device, db)
    return SignedPolicyResponse(**signed)


@router.put("/children/{child_id}/policy")
async def update_child_policy(
    child_id: int,
    payload: PolicyUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Phụ huynh cập nhật chính sách -> tăng version, ghi AuditLog NT5 và đẩy WS POLICY_UPDATED."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)

    prev = db.scalar(
        select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc())
    )
    next_version = (prev.version + 1) if prev else 1
    old_snapshot = (
        {
            "version": prev.version,
            "weekday_quota_min": prev.weekday_quota_min,
            "weekend_quota_min": prev.weekend_quota_min,
            "enforce_safesearch": prev.enforce_safesearch,
            "block_doh": prev.block_doh,
        }
        if prev
        else None
    )

    schedule_json = (
        json.dumps(payload.schedule_matrix)
        if payload.schedule_matrix is not None
        else (prev.schedule_matrix_json if prev else default_schedule_matrix_json())
    )
    categories_json = (
        json.dumps(payload.domain_categories)
        if payload.domain_categories is not None
        else (prev.domain_categories_json if prev else default_domain_categories_json())
    )
    tz_offset_min = (
        payload.timezone_offset_min
        if payload.timezone_offset_min is not None
        else (prev.timezone_offset_min if prev else 420)
    )
    group_budgets_json = (
        json.dumps(payload.group_budgets)
        if payload.group_budgets is not None
        else (prev.group_budgets_json if prev else default_group_budgets_json())
    )

    new_policy = Policy(
        child_id=child.id,
        version=next_version,
        weekday_quota_min=payload.weekday_quota_min,
        weekend_quota_min=payload.weekend_quota_min,
        timezone_offset_min=tz_offset_min,
        group_budgets_json=group_budgets_json,
        schedule_matrix_json=schedule_json,
        app_rules_json=json.dumps([r.to_rule_dict() for r in payload.app_rules], ensure_ascii=False),
        domain_categories_json=categories_json,
        custom_allow_domains_json=json.dumps(
            sorted({d.strip().lower().rstrip(".") for d in payload.custom_allow_domains if d.strip()})
        ),
        custom_block_domains_json=json.dumps(sorted(set(payload.custom_block_domains))),
        enforce_safesearch=payload.enforce_safesearch,
        block_doh=payload.block_doh,
        pause_until=payload.pause_until,
        updated_by=auth.user.id,
    )
    db.add(new_policy)
    db.flush()

    summary_child = (
        payload.note_for_child
        or (
            f"{auth.user.display_name} đã cập nhật luật mới (bản #{next_version}): "
            f"{payload.weekday_quota_min} phút ngày thường, {payload.weekend_quota_min} phút cuối tuần."
        )
    )
    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="policy_updated",
        summary_for_child=summary_child,
        old_value=old_snapshot,
        new_value={
            "version": next_version,
            "weekday_quota_min": payload.weekday_quota_min,
            "weekend_quota_min": payload.weekend_quota_min,
            "enforce_safesearch": payload.enforce_safesearch,
            "block_doh": payload.block_doh,
        },
    )

    # Tạo lệnh POLICY_UPDATED cho mọi thiết bị đang hoạt động của trẻ và đẩy ngay qua WS
    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
    ).all()
    commands: list[DeviceCommand] = []
    for dev in devices:
        cmd = DeviceCommand(
            device_id=dev.id,
            command_type="POLICY_UPDATED",
            payload_json=json.dumps({"version": next_version}),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        commands.append(cmd)

    db.commit()

    pushed_count = 0
    for cmd in commands:
        if await ws_manager.send_command(cmd.device_id, cmd):
            cmd.status = "sent"
            pushed_count += 1
    if pushed_count:
        db.commit()

    return {
        "policy": build_policy_payload(new_policy, db),
        "version": new_policy.version,
        "ws_notified_devices": pushed_count,
    }


def compute_undo_target_policy(
    db: Session, child_id: int, target_version: int | None = None
) -> tuple[Policy | None, Policy | None]:
    """Xác định (latest_policy, target_policy_to_restore) hỗ trợ hoàn tác liên tiếp nhiều bước."""
    policies = list(
        db.scalars(
            select(Policy).where(Policy.child_id == child_id).order_by(Policy.version.desc())
        ).all()
    )
    if len(policies) < 2:
        return (policies[0] if policies else None), None

    latest = policies[0]
    if target_version is not None:
        for p in policies[1:]:
            if p.version == target_version:
                return latest, p
        return latest, None

    # Nếu bản mới nhất vừa được sinh từ một thao tác hoàn tác (policy_undo), lùi tiếp về trước bản gốc đó
    last_undo = db.scalar(
        select(AuditLog)
        .where(AuditLog.child_id == child_id, AuditLog.action == "policy_undo")
        .order_by(AuditLog.id.desc())
    )
    if last_undo and last_undo.new_value_json:
        try:
            meta = json.loads(last_undo.new_value_json)
            if int(meta.get("version", -1)) == latest.version:
                restored_from = int(meta.get("restored_from_version", latest.version))
                for p in policies[1:]:
                    if p.version < restored_from:
                        return latest, p
                return latest, None
        except Exception:
            pass

    return latest, policies[1]


async def perform_policy_undo(
    db: Session,
    request: Request,
    child: Child,
    auth: AuthContext,
    target_version: int | None = None,
    preserve_lists: bool = False,
) -> tuple[Policy, int, int]:
    """Khôi phục cấu hình về bản trước đó bằng một Policy version mới tăng đơn điệu + đẩy WS.

    Nếu `preserve_lists=True` (Scoped Undo cho thay đổi lịch/hạn mức): chỉ khôi phục hạn mức,
    lịch 7x48, 6 nhóm lọc web, SafeSearch/DoH; giữ nguyên danh sách web/app chặn/mở riêng hiện tại.
    """
    assert auth.user is not None
    latest, target = compute_undo_target_policy(db, child.id, target_version=target_version)
    if latest is None or target is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Không còn cấu hình trước đó để hoàn tác.",
        )

    next_version = latest.version + 1
    new_policy = Policy(
        child_id=child.id,
        version=next_version,
        weekday_quota_min=target.weekday_quota_min,
        weekend_quota_min=target.weekend_quota_min,
        timezone_offset_min=target.timezone_offset_min,
        group_budgets_json=target.group_budgets_json,
        schedule_matrix_json=target.schedule_matrix_json,
        app_rules_json=latest.app_rules_json if preserve_lists else target.app_rules_json,
        domain_categories_json=target.domain_categories_json,
        custom_allow_domains_json=(
            latest.custom_allow_domains_json if preserve_lists else target.custom_allow_domains_json
        ),
        custom_block_domains_json=(
            latest.custom_block_domains_json if preserve_lists else target.custom_block_domains_json
        ),
        enforce_safesearch=target.enforce_safesearch,
        block_doh=target.block_doh,
        pause_until=None,
        updated_by=auth.user.id,
        updated_at=datetime.now(timezone.utc),
    )
    db.add(new_policy)
    db.flush()

    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="policy_undo",
        summary_for_child=(
            f"{auth.user.display_name} đã hoàn tác hạn mức & lịch dùng máy "
            f"({target.weekday_quota_min} phút ngày thường, {target.weekend_quota_min} phút cuối tuần)."
            if preserve_lists
            else f"{auth.user.display_name} đã hoàn tác cài đặt luật quay về cấu hình trước đó "
            f"({target.weekday_quota_min} phút ngày thường, {target.weekend_quota_min} phút cuối tuần)."
        ),
        old_value={"version": latest.version},
        new_value={
            "version": next_version,
            "restored_from_version": target.version,
            "preserve_lists": preserve_lists,
        },
    )

    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
    ).all()
    commands: list[DeviceCommand] = []
    for dev in devices:
        cmd = DeviceCommand(
            device_id=dev.id,
            command_type="POLICY_UPDATED",
            payload_json=json.dumps({"version": next_version, "restored_from": target.version}),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        commands.append(cmd)
    db.commit()

    pushed_count = 0
    for cmd in commands:
        if await ws_manager.send_command(cmd.device_id, cmd):
            cmd.status = "sent"
            pushed_count += 1
    if pushed_count:
        db.commit()

    return new_policy, target.version, pushed_count


@router.post("/children/{child_id}/policy/undo")
async def undo_child_policy_api(
    child_id: int,
    request: Request,
    target_version: int | None = Query(default=None, ge=1),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """API hoàn tác chính sách về phiên bản trước đó (vẫn tăng version đơn điệu để Agent đồng bộ HMAC)."""
    child = get_owned_child(db, child_id, auth)
    new_policy, restored_ver, pushed_count = await perform_policy_undo(
        db, request, child, auth, target_version=target_version
    )
    return {
        "policy": build_policy_payload(new_policy, db),
        "version": new_policy.version,
        "restored_from_version": restored_ver,
        "ws_notified_devices": pushed_count,
    }
