"""Router Heartbeat 60 giây: kiểm tra lệch đồng hồ M6, đồng bộ phiên bản & lệnh chờ fallback."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.core.db import get_db
from server.app.core.deps import get_client_ip, get_current_device
from server.app.models.identity import Device
from server.app.models.policy import Policy
from server.app.models.telemetry import DeviceCommand
from server.app.schemas.protocol import HeartbeatRequest, HeartbeatResponse, PendingCommandOut
from server.app.services.audit import record_audit_log

router = APIRouter(prefix="/api/v1", tags=["heartbeat"])

CLOCK_SKEW_ALERT_THRESHOLD_SEC = 300  # Lệch quá 5 phút -> cảnh báo chỉnh đồng hồ (M6)

# Bộ nhớ đệm trạng thái trực tiếp theo device_id (NT2: chỉ tên file .exe & eTLD+1, không lưu dài hạn)
LIVE_DEVICE_ACTIVITY: dict[int, dict[str, object]] = {}

# Bộ nhớ đệm danh sách ứng dụng đã cài theo device_id (chỉ cập nhật khi digest thay đổi — NT2)
DEVICE_INSTALLED_APPS: dict[int, dict[str, object]] = {}


def _is_valid_sha256(val: str) -> bool:
    return len(val) == 64 and all(c in "0123456789abcdef" for c in val)


def _auto_enrich_policy_app_hashes(
    db: Session,
    device: Device,
    latest_policy: Policy | None,
    discovered_items: list[object],
    actor_ip: str | None,
) -> Policy | None:
    """Tự động bổ sung SHA-256 mới vào `sha256_list` của luật khớp Multi-Signal Priority 1."""
    if latest_policy is None or not discovered_items:
        return latest_policy

    rules: list[dict[str, object]] = json.loads(latest_policy.app_rules_json or "[]")
    if not rules:
        return latest_policy

    enriched_apps: list[str] = []
    for item in discovered_items:
        new_sha = str(getattr(item, "new_sha256", "") or "").strip().lower()
        if not _is_valid_sha256(new_sha):
            continue
        rule_proc = str(getattr(item, "rule_process_name", "") or "").strip().lower()
        pub = str(getattr(item, "publisher", "") or "").strip().lower()
        orig = str(getattr(item, "original_filename", "") or "").strip().lower()
        prod = str(getattr(item, "product_name", "") or "").strip().lower()

        for rule in rules:
            r_proc = str(rule.get("process_name") or "").strip().lower()
            r_pub = str(rule.get("publisher") or "").strip().lower()
            r_orig = str(rule.get("original_filename") or "").strip().lower()
            r_prod = str(rule.get("product_name") or "").strip().lower()

            matched = (bool(rule_proc) and r_proc == rule_proc) or (
                bool(pub)
                and r_pub == pub
                and ((bool(orig) and r_orig == orig) or (bool(prod) and r_prod == prod))
            )
            if not matched:
                continue

            existing_hashes: list[str] = []
            single = str(rule.get("sha256") or "").strip().lower()
            if _is_valid_sha256(single):
                existing_hashes.append(single)
            raw_list = rule.get("sha256_list")
            if isinstance(raw_list, list):
                for h in raw_list:
                    hs = str(h or "").strip().lower()
                    if _is_valid_sha256(hs) and hs not in existing_hashes:
                        existing_hashes.append(hs)
            if new_sha in existing_hashes:
                break

            existing_hashes.append(new_sha)
            # Giữ tối đa 20 mã băm gần nhất để payload HMAC gọn nhẹ
            rule["sha256_list"] = existing_hashes[-20:]
            if not single:
                rule["sha256"] = new_sha
            label = str(rule.get("label") or r_proc or rule_proc)
            if label not in enriched_apps:
                enriched_apps.append(label)
            break

    if not enriched_apps:
        return latest_policy

    next_ver = latest_policy.version + 1
    new_policy = Policy(
        child_id=latest_policy.child_id,
        version=next_ver,
        weekday_quota_min=latest_policy.weekday_quota_min,
        weekend_quota_min=latest_policy.weekend_quota_min,
        timezone_offset_min=latest_policy.timezone_offset_min,
        group_budgets_json=latest_policy.group_budgets_json,
        schedule_matrix_json=latest_policy.schedule_matrix_json,
        app_rules_json=json.dumps(rules, ensure_ascii=False),
        domain_categories_json=latest_policy.domain_categories_json,
        custom_allow_domains_json=latest_policy.custom_allow_domains_json,
        custom_block_domains_json=latest_policy.custom_block_domains_json,
        enforce_safesearch=latest_policy.enforce_safesearch,
        block_doh=latest_policy.block_doh,
        pause_until=latest_policy.pause_until,
        updated_by=latest_policy.updated_by,
    )
    db.add(new_policy)
    db.flush()

    record_audit_log(
        db,
        parent_id=device.parent_id,
        child_id=device.child_id,
        actor_name=device.device_name,
        actor_role="agent",
        actor_ip=actor_ip,
        action="app_hash_auto_enriched",
        summary_for_child=(
            f"OGK tự động cập nhật dấu vân tay phiên bản mới cho ứng dụng {', '.join(enriched_apps)} "
            f"trên máy {device.device_name} để giữ đúng thỏa thuận hiện tại."
        ),
        old_value={"version": latest_policy.version},
        new_value={"version": next_ver, "enriched_apps": enriched_apps},
    )
    return new_policy


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


@router.post("/heartbeat", response_model=HeartbeatResponse)
def device_heartbeat(
    payload: HeartbeatRequest,
    request: Request,
    device: Device = Depends(get_current_device),
    db: Session = Depends(get_db),
) -> HeartbeatResponse:
    now = datetime.now(timezone.utc)
    local_utc = _as_utc(payload.local_wall_utc)
    skew_sec = int((local_utc - now).total_seconds())
    clock_tamper = abs(skew_sec) > CLOCK_SKEW_ALERT_THRESHOLD_SEC

    device.last_seen_at = now
    device.current_policy_version = payload.policy_version
    device.status = payload.agent_status

    LIVE_DEVICE_ACTIVITY[device.id] = {
        "running_apps": sorted({a.strip().lower() for a in payload.running_apps if a.strip()}),
        "running_app_hashes": {
            k.strip().lower(): v.strip().lower()
            for k, v in (payload.running_app_hashes or {}).items()
            if k.strip() and len(v.strip()) == 64
        },
        "recent_domains": sorted({d.strip().lower() for d in payload.recent_domains if d.strip()}),
        "group_active_seconds": {
            str(k).strip().lower(): max(0, int(v))
            for k, v in (payload.group_active_seconds or {}).items()
            if str(k).strip()
        },
        "tray_tamper_detected": bool(payload.tray_tamper_detected),
        "updated_at": now,
    }

    if payload.installed_apps is not None:
        normalized_inv: list[dict[str, object]] = []
        seen_procs: set[str] = set()
        for app_item in payload.installed_apps:
            pname = app_item.process_name.strip().lower()
            if not pname or pname in seen_procs:
                continue
            seen_procs.add(pname)
            sha_val = (app_item.sha256 or "").strip().lower()
            icon_val = (app_item.icon_b64 or "").strip() or None
            normalized_inv.append(
                {
                    "display_name": app_item.display_name.strip(),
                    "process_name": pname,
                    "publisher": (app_item.publisher or "").strip() or None,
                    "original_filename": (app_item.original_filename or "").strip() or None,
                    "product_name": (app_item.product_name or "").strip() or None,
                    "sha256": sha_val if _is_valid_sha256(sha_val) else None,
                    "suggested_group": app_item.suggested_group,
                    "icon_b64": icon_val,
                }
            )
        DEVICE_INSTALLED_APPS[device.id] = {
            "apps": normalized_inv,
            "digest": (payload.installed_apps_digest or "").strip().lower(),
            "updated_at": now,
        }

    if payload.tray_tamper_detected:
        record_audit_log(
            db,
            parent_id=device.parent_id,
            child_id=device.child_id,
            actor_name=device.device_name,
            actor_role="agent",
            actor_ip=get_client_ip(request),
            action="tray_tamper_detected",
            summary_for_child=(
                f"Biểu tượng OGK trên máy {device.device_name} vừa bị đóng bất thường và đã được tự động mở lại để đảm bảo minh bạch (NT1)."
            ),
            new_value={
                "device_id": device.id,
                "device_name": device.device_name,
                "tray_ui_alive": bool(payload.tray_ui_alive),
                "tray_tamper_detected": True,
            },
        )

    latest_policy = db.scalar(
        select(Policy).where(Policy.child_id == device.child_id).order_by(Policy.version.desc())
    )
    if payload.discovered_app_hashes:
        latest_policy = _auto_enrich_policy_app_hashes(
            db,
            device,
            latest_policy,
            list(payload.discovered_app_hashes),
            get_client_ip(request),
        )
    latest_version = latest_policy.version if latest_policy else 1

    # Lấy các lệnh đang chờ (fallback khi WebSocket tạm đứt)
    pending_rows = db.scalars(
        select(DeviceCommand)
        .where(
            DeviceCommand.device_id == device.id,
            DeviceCommand.status.in_(("pending", "sent")),
        )
        .order_by(DeviceCommand.id.asc())
    ).all()

    pending_out: list[PendingCommandOut] = []
    purge_requested = False
    for cmd in pending_rows:
        if cmd.command_type == "WIPE_LOCAL_CACHE":
            purge_requested = True
        if cmd.status == "pending":
            cmd.status = "sent"
        pending_out.append(
            PendingCommandOut(
                id=cmd.id,
                command_type=cmd.command_type,
                payload=json.loads(cmd.payload_json or "{}"),
                status=cmd.status,
                created_at=cmd.created_at,
            )
        )

    db.commit()

    return HeartbeatResponse(
        server_utc=now,
        clock_skew_sec=skew_sec,
        clock_tamper_suspected=clock_tamper,
        latest_policy_version=latest_version,
        policy_update_required=latest_version > payload.policy_version,
        pending_commands=pending_out,
        purge_requested=purge_requested,
    )
