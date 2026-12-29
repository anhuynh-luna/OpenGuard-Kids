"""Dịch vụ chuẩn hóa & ký toàn vẹn chính sách bằng HMAC-SHA256 (bảo vệ NT6)."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.core.constants import NT6_PERMANENT_ALLOWLIST, OFFLINE_POLICY_GRACE_DAYS
from server.app.core.security import decrypt_aes_gcm, sign_policy_payload
from server.app.models.identity import Device
from server.app.models.policy import DomainCatalog, Policy, default_group_budgets_json


def build_policy_payload(policy: Policy, db: Session) -> dict[str, Any]:
    """Tạo payload chuẩn hóa gửi xuống OGK-Agent, luôn cứng hóa danh sách NT6."""
    custom_allow: list[str] = json.loads(policy.custom_allow_domains_json or "[]")
    custom_block: list[str] = json.loads(policy.custom_block_domains_json or "[]")

    # NT6: Tuyệt đối không cho phép chặn bất kỳ tên miền miễn chặn vĩnh viễn nào
    db_permanent = set(
        db.scalars(
            select(DomainCatalog.domain).where(DomainCatalog.is_permanent_allow.is_(True))
        ).all()
    )
    permanent_allow = sorted(NT6_PERMANENT_ALLOWLIST | db_permanent)
    permanent_set = set(permanent_allow)

    safe_custom_block = sorted({d.lower() for d in custom_block if d.lower() not in permanent_set})
    safe_custom_allow = sorted({d.lower() for d in custom_allow})

    tz_offset_min = (
        int(policy.timezone_offset_min)
        if getattr(policy, "timezone_offset_min", None) is not None
        else 420
    )
    raw_group_budgets = getattr(policy, "group_budgets_json", None) or default_group_budgets_json()
    try:
        group_budgets = json.loads(raw_group_budgets)
    except Exception:
        group_budgets = json.loads(default_group_budgets_json())

    return {
        "policy_id": policy.id,
        "child_id": policy.child_id,
        "version": policy.version,
        "weekday_quota_min": policy.weekday_quota_min,
        "weekend_quota_min": policy.weekend_quota_min,
        "timezone_offset_min": tz_offset_min,
        "group_budgets": group_budgets,
        "schedule_matrix": json.loads(policy.schedule_matrix_json),
        "app_rules": json.loads(policy.app_rules_json or "[]"),
        "domain_categories": json.loads(policy.domain_categories_json),
        "custom_allow_domains": safe_custom_allow,
        "custom_block_domains": safe_custom_block,
        "permanent_allow_domains": permanent_allow,
        "enforce_safesearch": bool(policy.enforce_safesearch),
        "block_doh": bool(policy.block_doh),
        "pause_until": policy.pause_until.isoformat() if policy.pause_until else None,
        "offline_policy_grace_days": OFFLINE_POLICY_GRACE_DAYS,
    }


def sign_policy_for_device(policy: Policy, device: Device, db: Session) -> dict[str, Any]:
    """Ký HMAC-SHA256 trên canonical JSON bằng `policy_hmac_secret` riêng của thiết bị."""
    payload = build_policy_payload(policy, db)
    secret_hex = decrypt_aes_gcm(device.policy_hmac_secret_enc)
    signature = sign_policy_payload(payload, secret_hex)
    return {
        "policy": payload,
        "hmac_signature": signature,
        "algorithm": "HMAC-SHA256",
    }
