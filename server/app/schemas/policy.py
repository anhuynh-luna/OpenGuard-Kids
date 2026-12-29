"""Pydantic v2 schemas cho chính sách đồng hành (Policy) & ký HMAC."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from server.app.core.constants import NT6_PERMANENT_ALLOWLIST, VALID_DOMAIN_CATEGORIES


class AppRuleItem(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    process_name: str = Field(..., min_length=1, max_length=120)
    sha256: str | None = Field(default=None, max_length=64)
    sha256_list: list[str] = Field(default_factory=list, max_length=32)
    publisher: str | None = Field(default=None, max_length=200)
    original_filename: str | None = Field(default=None, max_length=160)
    product_name: str | None = Field(default=None, max_length=160)
    parent_process_names: list[str] = Field(default_factory=list, max_length=16)
    action: Literal["allow", "block", "budget"] = "block"
    group: str | None = Field(default=None, max_length=40)
    group_budget_min: int | None = Field(default=None, ge=1, le=1440)
    label: str = Field(default="", max_length=120)

    @field_validator("sha256")
    @classmethod
    def normalize_sha256(cls, val: str | None) -> str | None:
        if val is None or not val.strip():
            return None
        clean = val.strip().lower()
        if len(clean) != 64 or any(c not in "0123456789abcdef" for c in clean):
            raise ValueError("sha256 phải gồm đúng 64 ký tự hex.")
        return clean

    @field_validator("sha256_list")
    @classmethod
    def normalize_sha256_list(cls, items: list[str]) -> list[str]:
        out: list[str] = []
        for raw in items:
            clean = (raw or "").strip().lower()
            if not clean:
                continue
            if len(clean) != 64 or any(c not in "0123456789abcdef" for c in clean):
                raise ValueError("Mỗi phần tử trong sha256_list phải gồm đúng 64 ký tự hex.")
            if clean not in out:
                out.append(clean)
        return out

    @field_validator("parent_process_names")
    @classmethod
    def normalize_parent_names(cls, items: list[str]) -> list[str]:
        out: list[str] = []
        for raw in items:
            clean = (raw or "").strip()
            if clean and clean not in out:
                out.append(clean)
        return out

    def to_rule_dict(self) -> dict[str, Any]:
        """Xuất dict tương thích ngược: chỉ bao gồm trường multi-signal khi có giá trị."""
        data: dict[str, Any] = {
            "process_name": self.process_name.strip().lower(),
            "action": self.action,
            "label": self.label or self.process_name.strip().lower(),
        }
        if self.sha256:
            data["sha256"] = self.sha256
        if self.sha256_list:
            data["sha256_list"] = list(self.sha256_list)
        if self.publisher:
            data["publisher"] = self.publisher
        if self.original_filename:
            data["original_filename"] = self.original_filename
        if self.product_name:
            data["product_name"] = self.product_name
        if self.parent_process_names:
            data["parent_process_names"] = list(self.parent_process_names)
        if self.group:
            data["group"] = self.group
        if self.group_budget_min is not None:
            data["group_budget_min"] = self.group_budget_min
        return data


class PolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    weekday_quota_min: int = Field(default=90, ge=0, le=1440)
    weekend_quota_min: int = Field(default=120, ge=0, le=1440)
    timezone_offset_min: int | None = Field(default=None, ge=-720, le=840)
    group_budgets: dict[str, int] | None = None
    schedule_matrix: list[list[int]] | None = None
    app_rules: list[AppRuleItem] = Field(default_factory=list)
    domain_categories: dict[str, Literal["allow", "block", "budget"]] | None = None
    custom_allow_domains: list[str] = Field(default_factory=list)
    custom_block_domains: list[str] = Field(default_factory=list)
    enforce_safesearch: bool = True
    block_doh: bool = True
    pause_until: datetime | None = None
    note_for_child: str | None = Field(default=None, max_length=300)

    @field_validator("schedule_matrix")
    @classmethod
    def validate_schedule_matrix(cls, matrix: list[list[int]] | None) -> list[list[int]] | None:
        if matrix is None:
            return None
        if len(matrix) != 7:
            raise ValueError("schedule_matrix phải có đúng 7 ngày (Thứ 2 -> Chủ nhật).")
        for day in matrix:
            if len(day) != 48 or any(slot not in (0, 1) for slot in day):
                raise ValueError("Mỗi ngày trong schedule_matrix phải có đúng 48 ô giá trị 0 hoặc 1.")
        return matrix

    @field_validator("group_budgets")
    @classmethod
    def validate_group_budgets(cls, budgets: dict[str, int] | None) -> dict[str, int] | None:
        if budgets is None:
            return None
        allowed_groups = {"education", "games", "entertainment", "social"}
        clean: dict[str, int] = {}
        for k, v in budgets.items():
            gk = str(k).strip().lower()
            if gk not in allowed_groups:
                raise ValueError(f"Nhóm ngân sách không hợp lệ: {gk}")
            iv = int(v)
            if iv < 0 or iv > 1440:
                raise ValueError(f"Ngân sách nhóm {gk} phải từ 0 đến 1440 phút.")
            clean[gk] = iv
        return clean

    @field_validator("domain_categories")
    @classmethod
    def validate_domain_categories(
        cls,
        cats: dict[str, Literal["allow", "block", "budget"]] | None,
    ) -> dict[str, Literal["allow", "block", "budget"]] | None:
        if cats is None:
            return None
        invalid = set(cats.keys()) - set(VALID_DOMAIN_CATEGORIES)
        if invalid:
            raise ValueError(f"Nhóm tên miền không hợp lệ: {sorted(invalid)}")
        return cats

    @field_validator("custom_block_domains")
    @classmethod
    def reject_nt6_block(cls, domains: list[str]) -> list[str]:
        normalized = [d.strip().lower().rstrip(".") for d in domains if d.strip()]
        blocked_nt6 = [d for d in normalized if d in NT6_PERMANENT_ALLOWLIST]
        if blocked_nt6:
            raise ValueError(
                f"NT6: Không được phép chặn tên miền an toàn/khẩn cấp vĩnh viễn: {blocked_nt6}"
            )
        return normalized


class SignedPolicyResponse(BaseModel):
    policy: dict[str, Any]
    hmac_signature: str
    algorithm: str = "HMAC-SHA256"
