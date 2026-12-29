"""Router yêu cầu từ trẻ em (NT3: Xin thêm giờ / Báo chặn nhầm) và duyệt từ phụ huynh."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.core.constants import (
    COMPANION_DOMAIN_MAP,
    NT6_PERMANENT_ALLOWLIST,
    PROTECTED_APP_NAMES,
    REVERSE_COMPANION_PRIMARY_MAP,
)
from server.app.core.db import get_db
from server.app.core.deps import (
    AuthContext,
    get_client_ip,
    get_current_auth,
    get_current_device,
    get_owned_child,
    require_parent,
)
from server.app.models.identity import Device
from server.app.models.policy import Policy
from server.app.models.telemetry import ChildRequest, DeviceCommand
from server.app.schemas.event import extract_etld_plus_one
from server.app.schemas.protocol import ChildRequestCreate, ChildRequestOut, ChildRequestResolve
from server.app.services.audit import record_audit_log
from server.app.services.ws_manager import ws_manager

router = APIRouter(prefix="/api/v1", tags=["requests"])


@router.post("/requests", response_model=ChildRequestOut, status_code=status.HTTP_201_CREATED)
def submit_child_request(
    payload: ChildRequestCreate,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> ChildRequestOut:
    """Agent gửi yêu cầu 'Xin thêm giờ' hoặc 'Em nghĩ trang này bị chặn nhầm' (NT3)."""
    if payload.request_type == "extra_time" and payload.requested_minutes is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Vui lòng nhập số phút muốn xin thêm.",
        )

    normalized_subject = payload.subject
    if payload.request_type == "false_positive":
        if not payload.subject:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Vui lòng cung cấp tên miền hoặc ứng dụng bị chặn nhầm.",
            )
        if payload.subject.lower().endswith(".exe"):
            normalized_subject = payload.subject.strip().lower()
        elif "." in payload.subject and " " not in payload.subject and "://" not in payload.subject:
            try:
                etld = extract_etld_plus_one(payload.subject)
                normalized_subject = REVERSE_COMPANION_PRIMARY_MAP.get(etld, etld)
            except ValueError:
                normalized_subject = payload.subject.lower()

    req = ChildRequest(
        child_id=device.child_id,
        device_id=device.id,
        request_type=payload.request_type,
        requested_minutes=payload.requested_minutes,
        subject=normalized_subject,
        child_note=payload.child_note,
        status="pending",
    )
    db.add(req)
    db.commit()
    db.refresh(req)
    return ChildRequestOut.model_validate(req)


@router.get("/children/{child_id}/requests", response_model=list[ChildRequestOut])
def list_child_requests(
    child_id: int,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> list[ChildRequestOut]:
    child = get_owned_child(db, child_id, auth)
    rows = db.scalars(
        select(ChildRequest)
        .where(ChildRequest.child_id == child.id)
        .order_by(ChildRequest.created_at.desc())
    ).all()
    return [ChildRequestOut.model_validate(r) for r in rows]


@router.post("/requests/{request_id}/resolve", response_model=ChildRequestOut)
async def resolve_child_request(
    request_id: int,
    payload: ChildRequestResolve,
    request: Request,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> ChildRequestOut:
    """Phụ huynh duyệt hoặc từ chối yêu cầu của trẻ; tự động đẩy lệnh WS nếu duyệt."""
    assert auth.user is not None
    child_req = db.get(ChildRequest, request_id)
    if child_req is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy yêu cầu.")

    # Anti-IDOR: đảm bảo phụ huynh sở hữu trẻ của yêu cầu này
    child = get_owned_child(db, child_req.child_id, auth)
    if child_req.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Yêu cầu này đã được xử lý trước đó.",
        )

    now = datetime.now(timezone.utc)
    child_req.status = payload.decision
    child_req.parent_reply = payload.parent_reply or (
        "Bố/Mẹ đã đồng ý yêu cầu của con." if payload.decision == "approved" else "Bố/Mẹ chưa thể đồng ý lúc này."
    )
    child_req.resolved_at = now

    ws_commands: list[DeviceCommand] = []

    if payload.decision == "approved" and child_req.request_type == "extra_time":
        minutes = payload.granted_minutes or child_req.requested_minutes or 15
        cmd = DeviceCommand(
            device_id=child_req.device_id,
            command_type="ADD_TIME",
            payload_json=json.dumps(
                {
                    "minutes": minutes,
                    "message": child_req.parent_reply,
                    "request_id": child_req.id,
                },
                ensure_ascii=False,
            ),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        ws_commands.append(cmd)
        summary_child = f"{auth.user.display_name} đã đồng ý cho em thêm {minutes} phút dùng máy."
    elif payload.decision == "approved" and child_req.request_type == "false_positive" and child_req.subject:
        latest = db.scalar(
            select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc())
        )
        next_ver = (latest.version + 1) if latest else 1
        subj = child_req.subject.strip().lower().rstrip(".")
        if subj.endswith(".exe"):
            new_app_rules = [
                r for r in (json.loads(latest.app_rules_json or "[]") if latest else [])
                if str(r.get("process_name", "")).lower() != subj
            ]
            allow_list = json.loads(latest.custom_allow_domains_json) if latest else []
            block_list = json.loads(latest.custom_block_domains_json) if latest else []
            app_rules_json_str = json.dumps(new_app_rules, ensure_ascii=False)
        else:
            try:
                etld_subj = extract_etld_plus_one(subj)
            except ValueError:
                etld_subj = subj
            primary_subj = REVERSE_COMPANION_PRIMARY_MAP.get(etld_subj, etld_subj)
            companions = {subj, etld_subj, primary_subj}
            if primary_subj in COMPANION_DOMAIN_MAP:
                companions.update(COMPANION_DOMAIN_MAP[primary_subj])
            allow_list = json.loads(latest.custom_allow_domains_json) if latest else []
            if primary_subj not in allow_list:
                allow_list.append(primary_subj)
            block_list = [
                d for d in (json.loads(latest.custom_block_domains_json) if latest else [])
                if d not in companions and not d.endswith("." + primary_subj)
            ]
            app_rules_json_str = latest.app_rules_json if latest else "[]"

        new_policy = Policy(
            child_id=child.id,
            version=next_ver,
            weekday_quota_min=latest.weekday_quota_min if latest else 90,
            weekend_quota_min=latest.weekend_quota_min if latest else 120,
            schedule_matrix_json=latest.schedule_matrix_json if latest else "[]",
            app_rules_json=app_rules_json_str,
            domain_categories_json=latest.domain_categories_json if latest else "{}",
            custom_allow_domains_json=json.dumps(sorted(set(allow_list))),
            custom_block_domains_json=json.dumps(sorted(set(block_list))),
            enforce_safesearch=latest.enforce_safesearch if latest else True,
            block_doh=latest.block_doh if latest else True,
            pause_until=latest.pause_until if latest else None,
            updated_by=auth.user.id,
        )
        db.add(new_policy)
        db.flush()

        devices = db.scalars(
            select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
        ).all()
        for dev in devices:
            cmd = DeviceCommand(
                device_id=dev.id,
                command_type="POLICY_UPDATED",
                payload_json=json.dumps({"version": next_ver, "unblocked": child_req.subject}),
                status="pending",
                created_by=auth.user.id,
            )
            db.add(cmd)
            ws_commands.append(cmd)
        summary_child = f"{auth.user.display_name} đã mở khóa trang {child_req.subject} theo báo cáo của em."
    else:
        summary_child = f"{auth.user.display_name} đã phản hồi yêu cầu của em: {child_req.parent_reply}"

    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action=f"request_{payload.decision}",
        summary_for_child=summary_child,
        new_value={
            "request_id": child_req.id,
            "request_type": child_req.request_type,
            "decision": payload.decision,
            "parent_reply": child_req.parent_reply,
        },
    )
    db.commit()

    sent_any = False
    for cmd in ws_commands:
        if await ws_manager.send_command(cmd.device_id, cmd):
            cmd.status = "sent"
            sent_any = True
    if sent_any:
        db.commit()

    db.refresh(child_req)
    return ChildRequestOut.model_validate(child_req)


@router.post("/requests/{request_id}/undo", response_model=ChildRequestOut)
async def undo_child_request(
    request_id: int,
    request: Request,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> ChildRequestOut:
    """Hoàn tác yêu cầu đã duyệt trước đó (thu hồi phút đã cấp hoặc chặn lại web/ứng dụng)."""
    assert auth.user is not None
    child_req = db.get(ChildRequest, request_id)
    if child_req is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy yêu cầu.")

    child = get_owned_child(db, child_req.child_id, auth)
    if child_req.status != "approved":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Chỉ có thể hoàn tác yêu cầu đang ở trạng thái Đã đồng ý.",
        )

    now = datetime.now(timezone.utc)
    ws_commands: list[DeviceCommand] = []

    if child_req.request_type == "extra_time":
        mins = child_req.requested_minutes or 15
        # Tìm lệnh ADD_TIME gắn với request_id này nếu có để lấy đúng số phút đã cấp
        recent_cmds = db.scalars(
            select(DeviceCommand)
            .where(
                DeviceCommand.device_id == child_req.device_id,
                DeviceCommand.command_type == "ADD_TIME",
            )
            .order_by(DeviceCommand.id.desc())
            .limit(20)
        ).all()
        for c in recent_cmds:
            try:
                p = json.loads(c.payload_json or "{}")
                if p.get("request_id") == child_req.id and int(p.get("minutes", 0)) > 0:
                    mins = int(p["minutes"])
                    break
            except Exception:
                pass

        reason_msg = f"Bố/Mẹ đã hoàn tác {mins} phút cộng thêm từ yêu cầu trước đó."
        cmd = DeviceCommand(
            device_id=child_req.device_id,
            command_type="ADD_TIME",
            payload_json=json.dumps(
                {
                    "revoke": True,
                    "minutes": -mins,
                    "clear_pause": False,
                    "message": reason_msg,
                    "undo_request_id": child_req.id,
                },
                ensure_ascii=False,
            ),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        ws_commands.append(cmd)
        summary_child = f"{auth.user.display_name} đã hoàn tác {mins} phút cộng thêm từ yêu cầu của em."
        child_req.parent_reply = f"[Đã hoàn tác] Đã thu hồi {mins} phút cộng thêm."
    elif child_req.request_type == "false_positive" and child_req.subject:
        latest = db.scalar(
            select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc())
        )
        next_ver = (latest.version + 1) if latest else 1
        subj = child_req.subject.strip().lower().rstrip(".")
        if subj.endswith(".exe"):
            cur_rules = json.loads(latest.app_rules_json or "[]") if latest else []
            cur_rules = [r for r in cur_rules if str(r.get("process_name", "")).lower() != subj]
            if subj not in PROTECTED_APP_NAMES:
                cur_rules.append({"process_name": subj, "action": "block", "label": subj})
            allow_list = json.loads(latest.custom_allow_domains_json or "[]") if latest else []
            block_list = json.loads(latest.custom_block_domains_json or "[]") if latest else []
            app_rules_json_str = json.dumps(cur_rules, ensure_ascii=False)
        else:
            try:
                etld_subj = extract_etld_plus_one(subj)
            except ValueError:
                etld_subj = subj
            primary_subj = REVERSE_COMPANION_PRIMARY_MAP.get(etld_subj, etld_subj)
            companions = {subj, etld_subj, primary_subj}
            if primary_subj in COMPANION_DOMAIN_MAP:
                companions.update(COMPANION_DOMAIN_MAP[primary_subj])

            allow_list = [
                d
                for d in (json.loads(latest.custom_allow_domains_json or "[]") if latest else [])
                if d not in companions and not d.endswith("." + primary_subj)
            ]
            block_list = list(json.loads(latest.custom_block_domains_json or "[]") if latest else [])
            if (
                primary_subj not in NT6_PERMANENT_ALLOWLIST
                and not any(primary_subj.endswith("." + nt6) for nt6 in NT6_PERMANENT_ALLOWLIST)
                and primary_subj not in block_list
            ):
                block_list.append(primary_subj)
            app_rules_json_str = latest.app_rules_json if latest else "[]"

        new_policy = Policy(
            child_id=child.id,
            version=next_ver,
            weekday_quota_min=latest.weekday_quota_min if latest else 90,
            weekend_quota_min=latest.weekend_quota_min if latest else 120,
            schedule_matrix_json=latest.schedule_matrix_json if latest else "[]",
            app_rules_json=app_rules_json_str,
            domain_categories_json=latest.domain_categories_json if latest else "{}",
            custom_allow_domains_json=json.dumps(sorted(set(allow_list))),
            custom_block_domains_json=json.dumps(sorted(set(block_list))),
            enforce_safesearch=latest.enforce_safesearch if latest else True,
            block_doh=latest.block_doh if latest else True,
            pause_until=latest.pause_until if latest else None,
            updated_by=auth.user.id,
        )
        db.add(new_policy)
        db.flush()

        devices = db.scalars(
            select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
        ).all()
        for dev in devices:
            cmd = DeviceCommand(
                device_id=dev.id,
                command_type="POLICY_UPDATED",
                payload_json=json.dumps({"version": next_ver, "reblocked": child_req.subject}),
                status="pending",
                created_by=auth.user.id,
            )
            db.add(cmd)
            ws_commands.append(cmd)
        summary_child = f"{auth.user.display_name} đã hoàn tác quyền mở khóa {child_req.subject}."
        child_req.parent_reply = f"[Đã hoàn tác] Đã thu hồi quyền mở {child_req.subject}."
    else:
        summary_child = f"{auth.user.display_name} đã hoàn tác phê duyệt yêu cầu trước đó."
        child_req.parent_reply = "[Đã hoàn tác] Bố/Mẹ đã thu hồi phê duyệt yêu cầu này."

    child_req.status = "denied"
    child_req.resolved_at = now

    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="request_undone",
        summary_for_child=summary_child,
        new_value={"request_id": child_req.id, "request_type": child_req.request_type},
    )
    db.commit()

    sent_any = False
    for cmd in ws_commands:
        if await ws_manager.send_command(cmd.device_id, cmd):
            cmd.status = "sent"
            sent_any = True
    if sent_any:
        db.commit()

    db.refresh(child_req)
    return ChildRequestOut.model_validate(child_req)
