"""Nạp dữ liệu khởi tạo cho Giai đoạn 1: 200+ tên miền an toàn + tài khoản demo.

Chạy từ thư mục gốc dự án:
    python -m server.app.services.seed_demo
"""

from __future__ import annotations

import json
from argon2 import PasswordHasher
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.core.db import SessionLocal
from server.app.models.identity import Child, User
from server.app.models.policy import Policy
from server.app.models.telemetry import AuditLog
from server.app.services.seed_domains import SAFE_DOMAIN_CATALOG, seed_domain_catalog

# Thông tin tài khoản demo (chỉ dùng cho môi trường phòng lab, ghi rõ trong README.md)
DEMO_PARENT_EMAIL = "phuhuynh@ogk.local"
DEMO_PARENT_PASSWORD = "OgkParent#2026!"
DEMO_PARENT_NAME = "Phụ huynh Minh Anh"
DEMO_CHILD_NAME = "Bé Minh"
DEMO_CHILD_PIN = "2468"

_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


def seed_demo_family(db: Session) -> dict[str, int | str]:
    """Tạo idempotent gia đình demo (1 phụ huynh, 1 trẻ 6-11 tuổi, policy v1, audit log)."""
    parent = db.scalar(select(User).where(User.email == DEMO_PARENT_EMAIL))
    if parent is None:
        parent = User(
            email=DEMO_PARENT_EMAIL,
            display_name=DEMO_PARENT_NAME,
            password_hash=_ph.hash(DEMO_PARENT_PASSWORD),
            role="parent",
        )
        db.add(parent)
        db.flush()

    child = db.scalar(
        select(Child).where(Child.parent_id == parent.id, Child.name == DEMO_CHILD_NAME)
    )
    if child is None:
        child = Child(
            parent_id=parent.id,
            name=DEMO_CHILD_NAME,
            age_group="6-11",
            avatar_id="avatar_owl",
            child_view_pin_hash=_ph.hash(DEMO_CHILD_PIN),
        )
        db.add(child)
        db.flush()

    policy = db.scalar(select(Policy).where(Policy.child_id == child.id, Policy.version == 1))
    if policy is None:
        policy = Policy(
            child_id=child.id,
            version=1,
            weekday_quota_min=90,
            weekend_quota_min=120,
            enforce_safesearch=True,
            block_doh=True,
            updated_by=parent.id,
        )
        db.add(policy)
        db.flush()

        db.add(
            AuditLog(
                parent_id=parent.id,
                child_id=child.id,
                actor_name=parent.display_name,
                actor_role="parent",
                actor_ip="127.0.0.1",
                action="policy_created",
                summary_for_child=(
                    "Bố/Mẹ đã tạo lịch dùng máy ban đầu: 90 phút ngày thường, "
                    "120 phút cuối tuần, giờ dùng từ 07:00 đến 21:00."
                ),
                old_value_json=None,
                new_value_json=json.dumps(
                    {
                        "version": 1,
                        "weekday_quota_min": 90,
                        "weekend_quota_min": 120,
                    },
                    ensure_ascii=False,
                ),
            )
        )

    db.commit()
    return {
        "parent_id": parent.id,
        "child_id": child.id,
        "policy_id": policy.id,
        "parent_email": DEMO_PARENT_EMAIL,
    }


def run_all_seeds(db: Session) -> dict[str, int | str]:
    inserted_domains = seed_domain_catalog(db)
    family_info = seed_demo_family(db)
    return {
        "total_catalog_domains": len(SAFE_DOMAIN_CATALOG),
        "inserted_domains": inserted_domains,
        **family_info,
    }


def main() -> None:
    with SessionLocal() as db:
        result = run_all_seeds(db)
    print("OGK seed hoàn tất:", json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
