"""FastAPI Web Router cho Dashboard Phụ huynh & Cổng Minh bạch Trẻ em (Jinja2 + HTMX)."""

from __future__ import annotations

import io
import json
import re
import socket
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from server.app.api.heartbeat import DEVICE_INSTALLED_APPS, LIVE_DEVICE_ACTIVITY
from server.app.api.policy import compute_undo_target_policy, perform_policy_undo
from server.app.api.reports import approve_child_task_and_reward, get_child_report
from server.app.api.requests import undo_child_request
from server.app.core.config import REPO_ROOT, settings
from server.app.core.constants import (
    COMPANION_DOMAIN_MAP,
    INFRA_NOISE_DOMAINS,
    NT6_PERMANENT_ALLOWLIST,
    PAIRING_CODE_TTL_MINUTES,
    PROTECTED_APP_NAMES,
    RECOMMENDED_BLOCK_APPS,
    REVERSE_COMPANION_PRIMARY_MAP,
    VALID_DOMAIN_CATEGORIES,
)
from server.app.core.db import get_db
from server.app.core.deps import (
    AuthContext,
    get_client_ip,
    get_current_auth,
    get_owned_child,
    get_owned_device,
    require_parent,
)
from server.app.core.security import generate_pairing_code, sha256_hex
from server.app.models.identity import Child, Device, PairingCode, SessionToken, User
from server.app.models.policy import (
    Policy,
    default_domain_categories_json,
    default_group_budgets_json,
    default_schedule_matrix_json,
)
from server.app.models.telemetry import AuditLog, ChildRequest, ChildTask, DeviceCommand, Event
from server.app.schemas.event import extract_etld_plus_one
from server.app.services.audit import record_audit_log
from server.app.services.seed_domains import SAFE_DOMAIN_CATALOG
from server.app.services.ws_manager import ws_manager
from server.certs.gen_lab_certs import get_server_cert_sha256

_SEED_CATEGORY_MAP: dict[str, str] = {entry.domain.lower(): entry.category for entry in SAFE_DOMAIN_CATALOG}

TEMPLATES_DIR = REPO_ROOT / "dashboard" / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

VN_TZ = timezone(timedelta(hours=7))

FRIENDLY_APP_NAMES: dict[str, str] = {
    "chrome.exe": "Google Chrome",
    "msedge.exe": "Microsoft Edge",
    "firefox.exe": "Mozilla Firefox",
    "brave.exe": "Brave",
    "coccoc.exe": "Cốc Cốc",
    "robloxplayerbeta.exe": "Roblox",
    "steam.exe": "Steam",
    "epicgameslauncher.exe": "Epic Games",
    "discord.exe": "Discord",
    "leagueclient.exe": "League of Legends",
    "valorant.exe": "Valorant",
    "minecraft.exe": "Minecraft",
    "garena.exe": "Garena",
    "zalo.exe": "Zalo",
    "telegram.exe": "Telegram",
    "zoom.exe": "Zoom",
    "teams.exe": "Microsoft Teams",
    "ms-teams.exe": "Microsoft Teams",
    "winword.exe": "Microsoft Word",
    "excel.exe": "Microsoft Excel",
    "powerpnt.exe": "PowerPoint",
    "notepad.exe": "Notepad",
    "code.exe": "VS Code",
    "spotify.exe": "Spotify",
    "vlc.exe": "VLC Media Player",
    "scratch.exe": "Scratch",
    "mspaint.exe": "Paint",
    "calc.exe": "Máy tính",
    "calculatorapp.exe": "Máy tính",
    "obs64.exe": "OBS Studio",
}

AUDIT_ACTION_LABELS: dict[str, str] = {
    "policy_updated": "Cập nhật lịch & luật",
    "policy_undo": "Hoàn tác cấu hình",
    "policy_reset_defaults": "Khôi phục mặc định",
    "audit_redo": "Áp dụng lại thao tác",
    "instant_block_domain": "Chặn trang web",
    "instant_unblock_domain": "Mở chặn trang web",
    "remove_allow_domain": "Gỡ ngoại lệ web",
    "instant_block_app": "Chặn ứng dụng",
    "instant_unblock_app": "Mở chặn ứng dụng",
    "apply_recommended_app_blacklist": "Gợi ý chặn Game & Chat",
    "quick_add_time": "Cộng thêm giờ",
    "quick_lock_now": "Khóa máy ngay",
    "quick_unlock_now": "Mở khóa máy",
    "quick_pause_2h": "Mở tự do 2 giờ",
    "revoke_time": "Thu hồi giờ thêm",
    "revoke_all_grants": "Thu hồi quyền đã cấp",
    "request_resolved": "Phản hồi yêu cầu",
    "request_undone": "Hoàn tác yêu cầu",
    "child_created": "Tạo hồ sơ con",
    "device_enrolled": "Ghép đôi thiết bị",
    "device_revoked": "Ngắt kết nối thiết bị",
    "emergency_cancel_unlock": "Hủy lệnh & mở khẩn cấp",
    "data_wiped": "Xóa dữ liệu hoạt động",
    "undo_audit_entry": "Hoàn tác thao tác",
}


def _to_vn(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    utc_dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return utc_dt.astimezone(VN_TZ)


def _jinja_vn_time(dt: datetime | None) -> str:
    local = _to_vn(dt)
    return local.strftime("%H:%M") if local else ""


def _jinja_vn_time_sec(dt: datetime | None) -> str:
    local = _to_vn(dt)
    return local.strftime("%H:%M:%S") if local else ""


def _jinja_vn_datetime(dt: datetime | None) -> str:
    local = _to_vn(dt)
    return local.strftime("%H:%M · %d/%m/%Y") if local else ""


def _jinja_app_friendly(raw: str | None) -> str:
    name = (raw or "").strip()
    if not name:
        return ""
    key = name.lower()
    if key in FRIENDLY_APP_NAMES:
        return FRIENDLY_APP_NAMES[key]
    stem = key[:-4] if key.endswith(".exe") else name
    return stem[:1].upper() + stem[1:] if stem else name


def _jinja_action_label(action: str | None) -> str:
    key = (action or "").strip()
    return AUDIT_ACTION_LABELS.get(key, key.replace("_", " ").capitalize() if key else "")


templates.env.filters["vn_time"] = _jinja_vn_time
templates.env.filters["vn_time_sec"] = _jinja_vn_time_sec
templates.env.filters["vn_datetime"] = _jinja_vn_datetime
templates.env.filters["app_friendly"] = _jinja_app_friendly
templates.env.filters["action_label"] = _jinja_action_label
templates.env.globals["recommended_apps"] = RECOMMENDED_BLOCK_APPS

router = APIRouter(tags=["dashboard-ui"])

DAY_LABELS = ["Thứ 2", "Thứ 3", "Thứ 4", "Thứ 5", "Thứ 6", "Thứ 7", "Chủ nhật"]
CATEGORY_LABELS = {
    "education": "Giáo dục & Học tập",
    "entertainment": "Giải trí thiếu nhi",
    "social": "Mạng xã hội",
    "games": "Trò chơi trực tuyến",
    "inappropriate": "Không phù hợp lứa tuổi",
    "uncategorized": "Chưa phân loại / Tin tức",
}


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _try_auth(request: Request, db: Session) -> AuthContext | None:
    """Đọc phiên cookie cho các trang HTML GET (không ném 401 để chuyển hướng /dashboard/login)."""
    raw_sid = request.cookies.get(settings.session_cookie_name)
    if not raw_sid:
        return None
    sess = db.get(SessionToken, sha256_hex(raw_sid))
    now = datetime.now(timezone.utc)
    if sess is None or sess.revoked or _as_utc(sess.expires_at) <= now:
        return None
    user = db.get(User, sess.user_id) if sess.user_id is not None else None
    child = db.get(Child, sess.child_id) if sess.child_id is not None else None
    return AuthContext(session=sess, role=sess.role, user=user, child=child)


def _compute_bonus_and_pause_state(
    db: Session, child: Child, policy: Policy | None
) -> tuple[int, datetime | None]:
    """Tính số phút cộng thêm ròng hôm nay và thời hạn tạm mở tự do đang hiệu lực cho trẻ."""
    now = datetime.now(timezone.utc)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

    dev_ids = list(
        db.scalars(
            select(Device.id).where(Device.child_id == child.id, Device.is_revoked.is_(False))
        ).all()
    )
    bonus_by_dev: dict[int, int] = {did: 0 for did in dev_ids}
    pause_by_dev: dict[int, datetime | None] = {did: None for did in dev_ids}

    if dev_ids:
        cmds = db.scalars(
            select(DeviceCommand)
            .where(
                DeviceCommand.device_id.in_(dev_ids),
                DeviceCommand.created_at >= today_start,
                DeviceCommand.command_type.in_(("ADD_TIME", "UNLOCK_NOW", "LOCK_NOW")),
            )
            .order_by(DeviceCommand.id.asc())
        ).all()
        for cmd in cmds:
            did = cmd.device_id
            try:
                p = json.loads(cmd.payload_json or "{}")
            except Exception:
                p = {}
            if cmd.command_type == "ADD_TIME":
                raw_mins = p.get("minutes")
                is_rev = bool(p.get("revoke")) or bool(p.get("revoke_all")) or (
                    raw_mins is not None and int(raw_mins) <= 0
                )
                if is_rev:
                    if bool(p.get("revoke_all")) or raw_mins is None:
                        bonus_by_dev[did] = 0
                    else:
                        bonus_by_dev[did] = max(0, bonus_by_dev.get(did, 0) - abs(int(raw_mins)))
                    if bool(p.get("clear_pause", True)):
                        pause_by_dev[did] = None
                else:
                    bonus_by_dev[did] = bonus_by_dev.get(did, 0) + max(0, int(raw_mins or 15))
            elif cmd.command_type == "UNLOCK_NOW":
                p_iso = p.get("pause_until")
                if p_iso:
                    try:
                        pause_by_dev[did] = _as_utc(datetime.fromisoformat(str(p_iso)))
                    except Exception:
                        pass
                else:
                    pause_by_dev[did] = _as_utc(cmd.created_at) + timedelta(minutes=30)
            elif cmd.command_type == "LOCK_NOW":
                pause_by_dev[did] = None

    bonus_min = max(bonus_by_dev.values(), default=0)

    active_pause: datetime | None = None
    if policy is not None and policy.pause_until is not None:
        pol_pause = _as_utc(policy.pause_until)
        if pol_pause > now:
            active_pause = pol_pause
    for dt_p in pause_by_dev.values():
        if dt_p is not None and dt_p > now:
            if active_pause is None or dt_p > active_pause:
                active_pause = dt_p

    return bonus_min, active_pause


def _compute_today_usage_and_series(
    db: Session, child: Child, policy: Policy | None
) -> tuple[int, int, int, str]:
    """Tính thời lượng hôm nay, hạn mức hôm nay (gồm phút cộng thêm), còn lại và chuỗi 7 ngày."""
    now = datetime.now(timezone.utc)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    used_sec = (
        db.scalar(
            select(func.coalesce(func.sum(Event.duration_sec), 0)).where(
                Event.child_id == child.id,
                Event.ts >= today_start,
                Event.type.in_(("app_start", "app_stop")),
            )
        )
        or 0
    )
    used_min = int(used_sec) // 60
    is_weekend = now.weekday() >= 5
    if policy is not None:
        base_quota_min = policy.weekend_quota_min if is_weekend else policy.weekday_quota_min
    else:
        base_quota_min = 120 if is_weekend else 90
    bonus_min, _ = _compute_bonus_and_pause_state(db, child, policy)
    quota_min = base_quota_min + bonus_min
    remaining_min = max(0, quota_min - used_min)

    # Chuỗi 7 ngày gần nhất
    series: list[dict[str, Any]] = []
    for offset in range(6, -1, -1):
        day_start = (now - timedelta(days=offset)).replace(hour=0, minute=0, second=0, microsecond=0)
        day_end = day_start + timedelta(days=1)
        sec = (
            db.scalar(
                select(func.coalesce(func.sum(Event.duration_sec), 0)).where(
                    Event.child_id == child.id,
                    Event.ts >= day_start,
                    Event.ts < day_end,
                    Event.type.in_(("app_start", "app_stop")),
                )
            )
            or 0
        )
        series.append({"label": day_start.strftime("%d/%m"), "minutes": int(sec) // 60})

    return used_min, quota_min, remaining_min, json.dumps(series, ensure_ascii=False)


def _describe_policy_undo(latest: Policy | None, target: Policy | None) -> str:
    """Mô tả ngắn gọn, dễ hiểu cho nút Hoàn tác nhanh thay vì số phiên bản kỹ thuật."""
    if latest is None or target is None:
        return ""
    if (
        latest.weekday_quota_min != target.weekday_quota_min
        or latest.weekend_quota_min != target.weekend_quota_min
    ):
        return f"Hạn mức {target.weekday_quota_min}p / {target.weekend_quota_min}p"
    if (latest.app_rules_json or "[]") != (target.app_rules_json or "[]"):
        return "Danh sách ứng dụng trước đó"
    if (latest.custom_block_domains_json or "[]") != (target.custom_block_domains_json or "[]") or (
        latest.custom_allow_domains_json or "[]"
    ) != (target.custom_allow_domains_json or "[]"):
        return "Danh sách trang web trước đó"
    return "Lịch & bộ lọc trước đó"


def _build_grants_summary_context(
    db: Session, child: Child, policy: Policy | None = None
) -> dict[str, Any]:
    """Xây dựng ngữ cảnh hiển thị Quyền & Thời gian đã cấp (kèm nút Hoàn tác nhanh)."""
    if policy is None:
        policy = db.scalar(
            select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc())
        )
    bonus_min, active_pause = _compute_bonus_and_pause_state(db, child, policy)
    custom_allow = sorted(json.loads(policy.custom_allow_domains_json or "[]")) if policy else []
    blocked_apps = sorted(
        {
            str(r.get("process_name", "")).lower()
            for r in (json.loads(policy.app_rules_json or "[]") if policy else [])
            if str(r.get("action", "")).lower() == "block" and r.get("process_name")
        }
    )
    latest_pol, undo_target = compute_undo_target_policy(db, child.id)
    return {
        "active_child": child,
        "bonus_today_min": bonus_min,
        "active_pause_until": active_pause,
        "custom_allow_domains": custom_allow,
        "blocked_apps": blocked_apps,
        "policy_version": policy.version if policy else 1,
        "policy_updated_at": policy.updated_at if policy else None,
        "undo_target_version": undo_target.version if undo_target else None,
        "undo_target_desc": _describe_policy_undo(latest_pol, undo_target),
        "has_any_grants": bool(bonus_min > 0 or active_pause is not None or custom_allow),
    }


def _render_status_and_grants_oob(db: Session, child: Child) -> str:
    """Render HTML OOB cập nhật đồng bộ thanh trạng thái thời lượng & khung quyền đã cấp."""
    policy = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    primary_device = db.scalar(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False)).order_by(Device.id.asc())
    )
    used_min, quota_min, remaining_min, _ = _compute_today_usage_and_series(db, child, policy)
    bonus_min, active_pause = _compute_bonus_and_pause_state(db, child, policy)
    status_html = templates.get_template("partials/device_status_bar.html").render(
        {
            "active_child": child,
            "primary_device": primary_device,
            "used_today_min": used_min,
            "quota_today_min": quota_min,
            "remaining_today_min": remaining_min,
            "bonus_today_min": bonus_min,
            "active_pause_until": active_pause,
            "oob_status": True,
        }
    )
    grants_ctx = _build_grants_summary_context(db, child, policy)
    grants_ctx["oob_grants"] = True
    grants_html = templates.get_template("partials/granted_permissions_panel.html").render(grants_ctx)
    return status_html + "\n" + grants_html


def _load_parent_context(
    db: Session,
    auth: AuthContext,
    child_id: int | None,
    active_tab: str,
) -> dict[str, Any]:
    assert auth.user is not None
    stmt = (
        select(Child).order_by(Child.id.asc())
        if auth.role == "admin"
        else select(Child).where(Child.parent_id == auth.user.id).order_by(Child.id.asc())
    )
    children = list(db.scalars(stmt).all())
    active_child: Child | None = None
    if child_id is not None:
        active_child = get_owned_child(db, child_id, auth)
    elif children:
        active_child = children[0]

    pending_count = 0
    if active_child is not None:
        pending_count = (
            db.scalar(
                select(func.count(ChildRequest.id)).where(
                    ChildRequest.child_id == active_child.id,
                    ChildRequest.status == "pending",
                )
            )
            or 0
        )

    return {
        "user": auth.user,
        "csrf_token": auth.session.csrf_token,
        "children": children,
        "active_child": active_child,
        "active_tab": active_tab,
        "pending_requests_count": int(pending_count),
    }


def _greeting_vi() -> str:
    hour = datetime.now().hour
    if hour < 12:
        return "Chào buổi sáng"
    if hour < 18:
        return "Chào buổi chiều"
    return "Chào buổi tối"


def _detect_lan_base_url(request: Request) -> str:
    """Suy ra URL mạng LAN của máy Phụ huynh để đóng gói sẵn vào ogk-may-con.zip."""
    scheme = request.url.scheme or "http"
    port = request.url.port
    lan_ip = request.url.hostname or "127.0.0.1"
    if lan_ip in ("127.0.0.1", "localhost", "0.0.0.0"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("192.0.2.1", 80))
                lan_ip = s.getsockname()[0]
        except OSError:
            lan_ip = "127.0.0.1"
    if port and port not in (80, 443):
        return f"{scheme}://{lan_ip}:{port}"
    return f"{scheme}://{lan_ip}"


# ---------------------------------------------------------------------------
# Trang gốc & Đăng nhập
# ---------------------------------------------------------------------------

@router.get("/", include_in_schema=False)
def root_redirect(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    auth = _try_auth(request, db)
    if auth is None:
        return RedirectResponse(url="/dashboard/login", status_code=status.HTTP_302_FOUND)
    if auth.role == "child-view":
        return RedirectResponse(url="/dashboard/child", status_code=status.HTTP_302_FOUND)
    return RedirectResponse(url="/dashboard/parent", status_code=status.HTTP_302_FOUND)


@router.get("/dashboard/login", response_class=HTMLResponse)
def dashboard_login_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "login.html", {"csrf_token": ""})


# ---------------------------------------------------------------------------
# Bề mặt A: Dashboard Phụ huynh (Responsive Mobile + Desktop)
# ---------------------------------------------------------------------------

@router.get("/dashboard/parent", response_class=HTMLResponse)
def parent_overview_page(
    request: Request,
    child_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    auth = _try_auth(request, db)
    if auth is None:
        return RedirectResponse(url="/dashboard/login", status_code=status.HTTP_302_FOUND)
    if auth.role == "child-view":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Trang này chỉ dành cho phụ huynh.")

    ctx = _load_parent_context(db, auth, child_id, "overview")
    active_child: Child | None = ctx["active_child"]
    if active_child is not None:
        policy = db.scalar(
            select(Policy).where(Policy.child_id == active_child.id).order_by(Policy.version.desc())
        )
        primary_device = db.scalar(
            select(Device)
            .where(Device.child_id == active_child.id, Device.is_revoked.is_(False))
            .order_by(Device.id.asc())
        )
        used_min, quota_min, remaining_min, series_json = _compute_today_usage_and_series(
            db, active_child, policy
        )
        bonus_min, active_pause = _compute_bonus_and_pause_state(db, active_child, policy)
        report = get_child_report(active_child.id, days=7, auth=auth, db=db)
        ctx.update(
            {
                "primary_device": primary_device,
                "used_today_min": used_min,
                "quota_today_min": quota_min,
                "remaining_today_min": remaining_min,
                "bonus_today_min": bonus_min,
                "active_pause_until": active_pause,
                "daily_series_json": series_json,
                "report": report,
                "group_progress": _build_group_budget_progress(
                    db, active_child, policy, used_min, quota_min
                ),
                "child_tasks": _load_child_tasks(db, active_child),
                **_build_grants_summary_context(db, active_child, policy),
            }
        )
    return templates.TemplateResponse(request, "parent/overview.html", ctx)


@router.get("/dashboard/parent/schedule", response_class=HTMLResponse)
def parent_schedule_page(
    request: Request,
    child_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    auth = _try_auth(request, db)
    if auth is None:
        return RedirectResponse(url="/dashboard/login", status_code=status.HTTP_302_FOUND)
    if auth.role == "child-view":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Trang này chỉ dành cho phụ huynh.")

    ctx = _load_parent_context(db, auth, child_id, "schedule")
    active_child: Child | None = ctx["active_child"]
    if active_child is not None:
        policy = db.scalar(
            select(Policy).where(Policy.child_id == active_child.id).order_by(Policy.version.desc())
        )
        if policy is None:
            policy = Policy(child_id=active_child.id, version=1)
            db.add(policy)
            db.commit()
            db.refresh(policy)
        custom_block_list = json.loads(policy.custom_block_domains_json or "[]")
        custom_allow_list = json.loads(policy.custom_allow_domains_json or "[]")
        blocked_apps = sorted(
            {
                str(r.get("process_name", "")).lower()
                for r in json.loads(policy.app_rules_json or "[]")
                if str(r.get("action", "")).lower() == "block" and r.get("process_name")
            }
        )
        latest_pol, undo_target = compute_undo_target_policy(db, active_child.id)
        ctx.update(
            {
                "policy": policy,
                "undo_target_version": undo_target.version if undo_target else None,
                "undo_target_desc": _describe_policy_undo(latest_pol, undo_target),
                "day_labels": DAY_LABELS,
                "category_labels": CATEGORY_LABELS,
                "domain_categories": json.loads(policy.domain_categories_json or "{}"),
                "custom_block_domains": custom_block_list,
                "custom_allow_domains": custom_allow_list,
                "blocked_apps": blocked_apps,
                "blocked_app_rules": _extract_blocked_app_rules(policy),
                "installed_apps": _build_installed_apps_context(db, active_child, policy),
                "group_budgets": _parse_group_budgets(policy),
                "timezone_offset_min": int(getattr(policy, "timezone_offset_min", 420) or 420),
                "custom_block_domains_str": ", ".join(custom_block_list),
                "custom_allow_domains_str": ", ".join(custom_allow_list),
                "permanent_allow_domains": sorted(NT6_PERMANENT_ALLOWLIST),
            }
        )
    return templates.TemplateResponse(request, "parent/schedule.html", ctx)


@router.get("/dashboard/parent/requests", response_class=HTMLResponse)
def parent_requests_page(
    request: Request,
    child_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    auth = _try_auth(request, db)
    if auth is None:
        return RedirectResponse(url="/dashboard/login", status_code=status.HTTP_302_FOUND)
    if auth.role == "child-view":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Trang này chỉ dành cho phụ huynh.")

    ctx = _load_parent_context(db, auth, child_id, "requests")
    active_child: Child | None = ctx["active_child"]
    if active_child is not None:
        ctx.update(_build_grants_summary_context(db, active_child))
    return templates.TemplateResponse(request, "parent/requests.html", ctx)


@router.get("/dashboard/parent/devices", response_class=HTMLResponse)
def parent_devices_page(
    request: Request,
    child_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    auth = _try_auth(request, db)
    if auth is None:
        return RedirectResponse(url="/dashboard/login", status_code=status.HTTP_302_FOUND)
    if auth.role == "child-view":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Trang này chỉ dành cho phụ huynh.")

    ctx = _load_parent_context(db, auth, child_id, "devices")
    active_child: Child | None = ctx["active_child"]
    if active_child is not None:
        devices = db.scalars(
            select(Device).where(Device.child_id == active_child.id).order_by(Device.id.asc())
        ).all()
        ctx.update(
            {
                "devices": devices,
                "lan_server_url": _detect_lan_base_url(request),
                **_build_parent_audit_context(db, active_child),
            }
        )
    return templates.TemplateResponse(request, "parent/devices.html", ctx)


@router.get("/dashboard/download/ogk-may-con.zip")
def download_child_bundle_zip(
    request: Request,
    auth: AuthContext = Depends(require_parent),
) -> Response:
    """Đóng gói sẵn bộ OGK-Agent (.zip) kèm IP máy Phụ huynh & file .bat chạy 1-chạm trên máy con."""
    _ = auth
    lan_url = _detect_lan_base_url(request)
    agent_dir = REPO_ROOT / "agent"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for file_path in agent_dir.rglob("*"):
            if not file_path.is_file():
                continue
            if "__pycache__" in file_path.parts or file_path.suffix == ".pyc":
                continue
            rel = file_path.relative_to(REPO_ROOT).as_posix()
            zf.write(file_path, arcname=f"OGK-May-Con/{rel}")

        cert_dir = REPO_ROOT / "server" / "certs"
        srv_crt = cert_dir / "server.crt"
        ca_crt = cert_dir / "ca.crt"
        cert_sha256 = get_server_cert_sha256(srv_crt) or ""

        cfg_obj: dict[str, str] = {"server_url": lan_url}
        if cert_sha256:
            cfg_obj["cert_sha256"] = cert_sha256
            zf.writestr("OGK-May-Con/certs/server.pin", cert_sha256 + "\n")
        if ca_crt.exists():
            zf.write(ca_crt, arcname="OGK-May-Con/certs/ca.crt")

        zf.writestr(
            "OGK-May-Con/ogk_config.json",
            json.dumps(cfg_obj, indent=2, ensure_ascii=False),
        )
        zf.writestr(
            "OGK-May-Con/CHAY_OGK_MAY_CON.bat",
            "@echo off\r\n"
            "chcp 65001 >nul\r\n"
            "cd /d \"%~dp0.\"\r\n"
            "echo [OGK] Dang kiem tra thu vien Python can thiet...\r\n"
            "python -m pip install -q -r agent\\requirements.txt\r\n"
            "echo [OGK] Dang mo giao dien ket noi may Con...\r\n"
            "python -m agent.launcher\r\n"
            "pause\r\n",
        )
        zf.writestr(
            "OGK-May-Con/CHAY_OGK_CO_LOC_WEB_ADMIN.bat",
            "@echo off\r\n"
            "chcp 65001 >nul\r\n"
            "net session >nul 2>&1\r\n"
            "if %errorlevel% neq 0 (\r\n"
            "    echo [OGK] Dang yeu cau quyen Administrator de bat LOC WEB CHAN THAT ^(127.0.0.1:53^)...\r\n"
            "    set \"OGK_SELF=%~f0\"\r\n"
            "    powershell -NoProfile -Command \"Start-Process -FilePath 'cmd.exe' -ArgumentList ('/k ' + [char]34 + $env:OGK_SELF + [char]34) -Verb RunAs\"\r\n"
            "    exit /b\r\n"
            ")\r\n"
            "cd /d \"%~dp0.\"\r\n"
            "echo [OGK] Dang kiem tra thu vien Python can thiet...\r\n"
            "python -m pip install -q -r agent\\requirements.txt\r\n"
            "echo [OGK] Dang mo giao dien ket noi may Con ^(co Loc Web DNS 127.0.0.1:53^)...\r\n"
            "python -m agent.launcher --enable-dns\r\n"
            "pause\r\n",
        )
        zf.writestr(
            "OGK-May-Con/NGAT_VA_KHOI_PHUC_OGK.bat",
            "@echo off\r\n"
            "chcp 65001 >nul\r\n"
            "net session >nul 2>&1\r\n"
            "if %errorLevel% neq 0 (\r\n"
            "    echo [OGK] Dang yeu cau quyen Administrator de mo cong xac thuc Phu huynh va khoi phuc mang...\r\n"
            "    set \"OGK_SELF=%~f0\"\r\n"
            "    powershell -NoProfile -Command \"Start-Process -FilePath 'cmd.exe' -ArgumentList ('/k ' + [char]34 + $env:OGK_SELF + [char]34) -Verb RunAs\"\r\n"
            "    exit /b\r\n"
            ")\r\n"
            "cd /d \"%~dp0.\"\r\n"
            "echo [OGK] Vui long xac thuc mat khau Phu huynh (hoac ma TOTP 6 so ngoai tuyen) de dung OGK va khoi phuc mang...\r\n"
            "python -m agent.launcher --verify-uninstall\r\n"
            "if %errorLevel% equ 0 (\r\n"
            "    echo [OGK] Da xac thuc Phu huynh, khoi phuc DNS IPv4/IPv6 DHCP, go tuong lua OGK-DNS-Guard-* va dung dich vu thanh cong!\r\n"
            ") else (\r\n"
            "    echo [OGK] Chua xac thuc thanh cong — giu nguyen trang thai bao ve cua OGK.\r\n"
            ")\r\n"
            "pause\r\n",
        )
        zf.writestr(
            "OGK-May-Con/HUONG_DAN_NHANH.txt",
            f"HUONG DAN CHAY OGK TREN MAY CON (3 BUOC)\n"
            f"=========================================\n"
            f"1. Giai nen thu muc OGK-May-Con nay (can cai san Python 3.11+).\n"
            f"2. De BAT LOC & CHAN WEB THAT: Bam dup chuot vao CHAY_OGK_CO_LOC_WEB_ADMIN.bat (chon Yes o UAC).\n"
            f"   (Neu chi gioi han gio & khoa may ma khong loc DNS: chay CHAY_OGK_MAY_CON.bat).\n"
            f"3. Dia chi may Phu huynh da dien san: {lan_url}\n"
            f"   Chi can nhap MA GHEP DOI 8 KY TU lay tu Dashboard Phu huynh -> Bam Ket noi!\n\n"
            f"* Khi Phu huynh can tam dung hoac go cai dat hop phap: Bam nut 'Tam dung / Go cai dat'\n"
            f"  hoac chay NGAT_VA_KHOI_PHUC_OGK.bat va nhap mat khau Phu huynh (hoac ma TOTP 6 so ngoai tuyen).\n",
        )

    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="ogk-may-con.zip"'},
    )


@router.post("/dashboard/partials/cancel-commands/{device_id}", response_class=HTMLResponse)
async def partial_cancel_commands(
    request: Request,
    device_id: int,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Hủy toàn bộ lệnh đang chờ & đẩy lệnh mở khóa khẩn cấp (khi có lỗi)."""
    assert auth.user is not None
    device = get_owned_device(db, device_id, auth)
    pending = db.scalars(
        select(DeviceCommand).where(
            DeviceCommand.device_id == device.id,
            DeviceCommand.status.in_(("pending", "sent")),
        )
    ).all()
    for c in pending:
        c.status = "expired"

    unlock_cmd = DeviceCommand(
        device_id=device.id,
        command_type="UNLOCK_NOW",
        payload_json=json.dumps({"reason": "Phụ huynh đã hủy lệnh chờ và mở khóa khẩn cấp."}, ensure_ascii=False),
        status="pending",
        created_by=auth.user.id,
    )
    db.add(unlock_cmd)
    record_audit_log(
        db,
        parent_id=device.parent_id,
        child_id=device.child_id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="emergency_cancel_unlock",
        summary_for_child=f"{auth.user.display_name} đã hủy các lệnh đang chờ và mở lại máy cho em.",
    )
    db.commit()
    if await ws_manager.send_command(device.id, unlock_cmd):
        unlock_cmd.status = "sent"
        db.commit()

    return templates.TemplateResponse(
        request,
        "partials/toast.html",
        {
            "message": f"Đã hủy {len(pending)} lệnh đang chờ và gửi lệnh mở khóa khẩn cấp tới {device.device_name}.",
            "is_error": False,
        },
    )


@router.post("/dashboard/partials/revoke-device/{device_id}", response_class=HTMLResponse)
async def partial_revoke_device(
    request: Request,
    device_id: int,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Ngắt kết nối ngay & thu hồi thiết bị (gửi mở khóa trước để máy con không bị kẹt)."""
    assert auth.user is not None
    device = get_owned_device(db, device_id, auth)

    unlock_cmd = DeviceCommand(
        device_id=device.id,
        command_type="UNLOCK_NOW",
        payload_json=json.dumps({"reason": "Phụ huynh đã ngắt kết nối thiết bị này."}, ensure_ascii=False),
        status="sent",
        created_by=auth.user.id,
    )
    db.add(unlock_cmd)
    db.flush()
    await ws_manager.send_command(device.id, unlock_cmd)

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
        summary_for_child=f"{auth.user.display_name} đã ngắt kết nối thiết bị {device.device_name} khỏi OGK.",
    )
    db.commit()
    return templates.TemplateResponse(
        request,
        "partials/toast.html",
        {"message": f"Đã ngắt kết nối và thu hồi thiết bị {device.device_name} thành công.", "is_error": False},
    )


# ---------------------------------------------------------------------------
# HTMX Partials (CSRF bảo vệ mọi thao tác POST + Anti-IDOR)
# ---------------------------------------------------------------------------

@router.get("/dashboard/partials/device-status", response_class=HTMLResponse)
def partial_device_status(
    request: Request,
    child_id: int = Query(..., ge=1),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Làm mới tự động trạng thái thiết bị (Đang kết nối / Đang khóa) & thanh thời lượng hôm nay."""
    child = get_owned_child(db, child_id, auth)
    policy = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    primary_device = db.scalar(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False)).order_by(Device.id.asc())
    )
    used_min, quota_min, remaining_min, _ = _compute_today_usage_and_series(db, child, policy)
    bonus_min, active_pause = _compute_bonus_and_pause_state(db, child, policy)
    return templates.TemplateResponse(
        request,
        "partials/device_status_bar.html",
        {
            "active_child": child,
            "primary_device": primary_device,
            "used_today_min": used_min,
            "quota_today_min": quota_min,
            "remaining_today_min": remaining_min,
            "bonus_today_min": bonus_min,
            "active_pause_until": active_pause,
            "oob_status": False,
        },
    )


def _parse_group_budgets(policy: Policy | None) -> dict[str, int]:
    defaults = json.loads(default_group_budgets_json())
    if policy is None:
        return defaults
    try:
        parsed = json.loads(getattr(policy, "group_budgets_json", None) or default_group_budgets_json())
        if isinstance(parsed, dict):
            for k in ("education", "games", "entertainment", "social"):
                if k in parsed:
                    defaults[k] = max(0, min(1440, int(parsed[k])))
    except Exception:
        pass
    return defaults


def _load_child_tasks(db: Session, child: Child) -> list[ChildTask]:
    return list(
        db.scalars(
            select(ChildTask)
            .where(ChildTask.child_id == child.id)
            .order_by(ChildTask.created_at.desc(), ChildTask.id.desc())
            .limit(30)
        ).all()
    )


def _build_group_budget_progress(
    db: Session,
    child: Child,
    policy: Policy | None,
    used_today_min: int,
    quota_today_min: int,
) -> list[dict[str, Any]]:
    """Tạo bộ thanh tiến độ dùng chung giữa Parent Overview & Child Portal (NT5)."""
    budgets = _parse_group_budgets(policy)
    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
    ).all()

    group_sec: dict[str, int] = {"education": 0, "games": 0, "entertainment": 0}
    for dev in devices:
        snap = LIVE_DEVICE_ACTIVITY.get(dev.id) or {}
        gmap = snap.get("group_active_seconds") or {}
        if isinstance(gmap, dict):
            for gk in group_sec:
                group_sec[gk] += max(0, int(gmap.get(gk, 0)))

    # Bổ sung từ sự kiện hôm nay nếu agent chưa gửi group_active_seconds trực tiếp
    if policy is not None and sum(group_sec.values()) == 0:
        app_group_map: dict[str, str] = {}
        for r in json.loads(policy.app_rules_json or "[]"):
            pn = str(r.get("process_name") or "").strip().lower()
            grp = str(r.get("group") or "").strip().lower()
            if pn and grp in group_sec:
                app_group_map[pn] = grp
        if app_group_map:
            tz_off = int(getattr(policy, "timezone_offset_min", 420) or 420)
            local_tz = timezone(timedelta(minutes=tz_off))
            today_start_utc = datetime.now(local_tz).replace(
                hour=0, minute=0, second=0, microsecond=0
            ).astimezone(timezone.utc)
            ev_rows = db.execute(
                select(Event.subject, func.coalesce(func.sum(Event.duration_sec), 0))
                .where(
                    Event.child_id == child.id,
                    Event.ts >= today_start_utc,
                    Event.type.in_(("app_start", "app_stop")),
                )
                .group_by(Event.subject)
            ).all()
            for subj, dur in ev_rows:
                grp = app_group_map.get(str(subj).strip().lower())
                if grp:
                    group_sec[grp] += max(0, int(dur or 0))

    def _bar(label: str, used_m: int, budget_m: int, unlimited: bool, fill_cls: str, badge_cls: str) -> dict[str, Any]:
        if unlimited:
            pct = 100.0 if used_m > 0 else 0.0
        elif budget_m <= 0:
            pct = 0.0
        else:
            pct = min(100.0, round((used_m / budget_m) * 100.0, 1))
        return {
            "label": label,
            "used_min": used_m,
            "budget_min": budget_m,
            "unlimited": unlimited,
            "percent": pct,
            "fill_class": "coral" if (not unlimited and budget_m > 0 and used_m >= budget_m) else fill_cls,
            "badge_class": "badge-coral" if (not unlimited and budget_m > 0 and used_m >= budget_m) else badge_cls,
        }

    edu_used = group_sec["education"] // 60
    games_used = group_sec["games"] // 60
    ent_used = group_sec["entertainment"] // 60

    return [
        _bar("Tổng hôm nay", used_today_min, quota_today_min, False, "", "badge-teal"),
        _bar("Học tập", edu_used, budgets["education"], budgets["education"] == 0, "sky", "badge-teal"),
        _bar("Trò chơi", games_used, budgets["games"], budgets["games"] == 0, "amber", "badge-sun"),
        _bar("Giải trí", ent_used, budgets["entertainment"], budgets["entertainment"] == 0, "sky", "badge-sky"),
    ]


def _extract_blocked_apps(policy: Policy | None) -> list[str]:
    if policy is None:
        return []
    return sorted(
        {
            str(r.get("process_name", "")).lower()
            for r in json.loads(policy.app_rules_json or "[]")
            if str(r.get("action", "")).lower() == "block" and r.get("process_name")
        }
    )


def _extract_blocked_app_rules(policy: Policy | None) -> list[dict[str, str]]:
    if policy is None:
        return []
    seen: dict[str, dict[str, str]] = {}
    for r in json.loads(policy.app_rules_json or "[]"):
        if str(r.get("action", "")).lower() != "block":
            continue
        pname = str(r.get("process_name") or "").strip().lower()
        if not pname:
            continue
        sha_single = str(r.get("sha256") or "").strip().lower()
        if not sha_single and isinstance(r.get("sha256_list"), list) and r["sha256_list"]:
            sha_single = str(r["sha256_list"][0] or "").strip().lower()
        seen[pname] = {
            "process_name": pname,
            "sha256": sha_single,
            "publisher": str(r.get("publisher") or "").strip(),
            "label": str(r.get("label") or pname),
        }
    return [seen[k] for k in sorted(seen.keys())]


def _collect_child_installed_app_map(db: Session, child: Child) -> dict[str, dict[str, Any]]:
    """Tổng hợp metadata ứng dụng đã cài từ bộ nhớ đệm `DEVICE_INSTALLED_APPS` của các máy con."""
    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
    ).all()
    merged: dict[str, dict[str, Any]] = {}
    for dev in devices:
        snap = DEVICE_INSTALLED_APPS.get(dev.id) or {}
        apps_list = snap.get("apps") or []
        if not isinstance(apps_list, list):
            continue
        for item in apps_list:
            if not isinstance(item, dict):
                continue
            pname = str(item.get("process_name") or "").strip().lower()
            if not pname or pname in PROTECTED_APP_NAMES:
                continue
            if pname not in merged:
                merged[pname] = dict(item)
            else:
                # Điền thêm metadata còn thiếu từ máy khác
                for field in ("publisher", "original_filename", "product_name", "sha256", "icon_b64"):
                    if not merged[pname].get(field) and item.get(field):
                        merged[pname][field] = item[field]
    return merged


def _build_installed_apps_context(
    db: Session,
    child: Child,
    policy: Policy | None,
) -> list[dict[str, Any]]:
    """Tạo danh sách ứng dụng hiển thị trong thẻ 'Ứng dụng trên máy của con' (4 trạng thái 1 chạm)."""
    discovered = _collect_child_installed_app_map(db, child)
    rules_by_proc: dict[str, dict[str, Any]] = {}
    if policy is not None:
        for r in json.loads(policy.app_rules_json or "[]"):
            pname = str(r.get("process_name") or "").strip().lower()
            if pname:
                rules_by_proc[pname] = r

    all_procs = set(discovered.keys()) | set(rules_by_proc.keys())
    rows: list[dict[str, Any]] = []
    for pname in all_procs:
        inv = discovered.get(pname) or {}
        rule = rules_by_proc.get(pname) or {}

        action = str(rule.get("action") or "").lower()
        group = str(rule.get("group") or "").lower()
        if action == "block":
            current_mode = "block"
        elif action == "budget" or group == "games":
            current_mode = "games"
        elif action == "allow" and group == "education":
            current_mode = "education"
        else:
            current_mode = "allow"

        display_name = (
            str(inv.get("display_name") or "").strip()
            or str(rule.get("label") or "").strip()
            or _jinja_app_friendly(pname)
        )
        publisher = str(inv.get("publisher") or rule.get("publisher") or "").strip() or None
        orig_name = str(inv.get("original_filename") or rule.get("original_filename") or "").strip() or None
        prod_name = str(inv.get("product_name") or rule.get("product_name") or "").strip() or None
        sha256_val = str(inv.get("sha256") or rule.get("sha256") or "").strip().lower() or None
        suggested = str(inv.get("suggested_group") or ("games" if group == "games" else "education" if group == "education" else "general"))

        rows.append(
            {
                "display_name": display_name,
                "process_name": pname,
                "publisher": publisher,
                "original_filename": orig_name,
                "product_name": prod_name,
                "sha256": sha256_val,
                "suggested_group": suggested,
                "icon_b64": inv.get("icon_b64"),
                "current_mode": current_mode,
                "has_multi_signal": bool(publisher and (orig_name or prod_name)),
            }
        )

    mode_rank = {"block": 0, "games": 1, "education": 2, "allow": 3}
    return sorted(rows, key=lambda x: (mode_rank.get(x["current_mode"], 3), x["display_name"].lower()))


def _canonical_primary_domain(raw: str) -> str:
    root = _normalize_root_domain(raw)
    if not root:
        return ""
    return REVERSE_COMPANION_PRIMARY_MAP.get(root, root)


def _related_companion_set(dom: str) -> set[str]:
    """Tập hợp gồm miền gốc, miền chính đại diện và toàn bộ miền CDN/API đi kèm để gỡ/chặn đồng bộ."""
    root = _normalize_root_domain(dom)
    primary = _canonical_primary_domain(dom)
    out = {d for d in (dom, root, primary) if d}
    for k in list(out):
        if k in COMPANION_DOMAIN_MAP:
            out.update(COMPANION_DOMAIN_MAP[k])
    return out


def _build_live_activity_context(db: Session, child: Child) -> dict[str, Any]:
    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
    ).all()
    policy = db.scalar(
        select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc())
    )

    blocked_apps = {
        str(r.get("process_name", "")).lower()
        for r in json.loads(policy.app_rules_json or "[]")
        if str(r.get("action", "")).lower() == "block"
    } if policy else set()

    raw_custom_allow = {
        d.lower() for d in json.loads(policy.custom_allow_domains_json or "[]")
    } if policy else set()
    raw_custom_block = {
        d.lower() for d in json.loads(policy.custom_block_domains_json or "[]")
    } if policy else set()

    expanded_allow: set[str] = set()
    for d in raw_custom_allow:
        expanded_allow.update(_related_companion_set(d))
    expanded_block: set[str] = set()
    for d in raw_custom_block:
        expanded_block.add(d)
        if d in COMPANION_DOMAIN_MAP:
            expanded_block.update(COMPANION_DOMAIN_MAP[d])

    running_apps: set[str] = set()
    raw_domains: set[str] = set()
    for dev in devices:
        snap = LIVE_DEVICE_ACTIVITY.get(dev.id) or {}
        for app_name in snap.get("running_apps", []):  # type: ignore[union-attr]
            aname = str(app_name).strip().lower()
            if aname and (aname not in PROTECTED_APP_NAMES or aname in blocked_apps):
                running_apps.add(aname)
        for dom in snap.get("recent_domains", []):  # type: ignore[union-attr]
            raw_domains.add(str(dom).strip().lower())
    # Luôn hiển thị cả các ứng dụng đang bị chặn để phụ huynh mở chặn lại bất cứ lúc nào
    running_apps.update(blocked_apps)

    since_24h = datetime.now(timezone.utc) - timedelta(hours=24)
    recent_ev_domains = db.scalars(
        select(Event.subject)
        .where(
            Event.child_id == child.id,
            Event.ts >= since_24h,
            Event.type.in_(("domain_query", "blocked_domain")),
        )
        .order_by(Event.ts.desc())
        .limit(40)
    ).all()
    for dom in recent_ev_domains:
        raw_domains.add(str(dom).strip().lower())

    clean_domains: set[str] = set()
    for d in raw_domains:
        if not d or d in INFRA_NOISE_DOMAINS:
            continue
        canon = REVERSE_COMPANION_PRIMARY_MAP.get(d, d)
        if canon in INFRA_NOISE_DOMAINS:
            continue
        clean_domains.add(canon)

    effective_blocked: set[str] = set()
    effective_allowed: set[str] = set()
    for dom in clean_domains:
        if dom in NT6_PERMANENT_ALLOWLIST:
            continue
        if dom in expanded_allow or _normalize_root_domain(dom) in expanded_allow:
            effective_allowed.add(dom)
            continue
        if dom in expanded_block or _normalize_root_domain(dom) in expanded_block:
            effective_blocked.add(dom)
            continue
        if _blocked_category_for_domain(dom, policy) is not None:
            effective_blocked.add(dom)

    return {
        "child": child,
        "running_apps": sorted(running_apps),
        "recent_domains": sorted(clean_domains),
        "blocked_apps": blocked_apps,
        "blocked_domains": effective_blocked,
        "allowed_domains": effective_allowed,
        "permanent_allow": NT6_PERMANENT_ALLOWLIST,
        "installed_app_meta": _collect_child_installed_app_map(db, child),
    }


@router.get("/dashboard/partials/live-activity", response_class=HTMLResponse)
def partial_live_activity(
    request: Request,
    child_id: int = Query(..., ge=1),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Hiển thị danh sách ứng dụng đang chạy & tên miền vừa truy cập kèm nút Chặn / Mở chặn 1 chạm (NT2)."""
    child = get_owned_child(db, child_id, auth)
    ctx = _build_live_activity_context(db, child)
    return templates.TemplateResponse(request, "partials/live_activity.html", ctx)


@router.post("/dashboard/partials/set-app-rule/{child_id}", response_class=HTMLResponse)
async def partial_set_app_rule(
    request: Request,
    child_id: int,
    process_name: str = Form(...),
    mode: str = Form(...),
    display_name: str = Form(default=""),
    group_budget_min: int = Form(default=45),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Bộ chọn 4 trạng thái 1 chạm cho ứng dụng đã khám phá: Cho phép | Học tập | Giải trí/Game | Chặn."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    prev = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))

    pname = process_name.strip().lower()
    clean_mode = mode.strip().lower()
    if pname and "." not in pname and pname not in PROTECTED_APP_NAMES:
        pname = f"{pname}.exe"
    if not pname or pname in PROTECTED_APP_NAMES or clean_mode not in ("allow", "education", "games", "block"):
        return templates.TemplateResponse(
            request,
            "partials/installed_apps_card.html",
            {
                "child": child,
                "installed_apps": _build_installed_apps_context(db, child, prev),
                "installed_flash_msg": "Tên ứng dụng hoặc trạng thái không hợp lệ.",
                "installed_flash_error": True,
            },
            status_code=400,
        )

    inv_map = _collect_child_installed_app_map(db, child)
    inv = inv_map.get(pname) or {}
    devices = db.scalars(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))).all()

    rules: list[dict[str, Any]] = json.loads(prev.app_rules_json or "[]") if prev else []
    old_rule = next((r for r in rules if str(r.get("process_name", "")).lower() == pname), None)
    rules = [r for r in rules if str(r.get("process_name", "")).lower() != pname]

    # Thu thập metadata đa tín hiệu (inventory + running hashes + rule cũ)
    sha_set: list[str] = []
    for candidate in (
        inv.get("sha256"),
        (old_rule or {}).get("sha256"),
        *((old_rule or {}).get("sha256_list") or []),
    ):
        cs = str(candidate or "").strip().lower()
        if len(cs) == 64 and cs not in sha_set:
            sha_set.append(cs)
    for dev in devices:
        snap = LIVE_DEVICE_ACTIVITY.get(dev.id) or {}
        hmap = snap.get("running_app_hashes") or {}
        if isinstance(hmap, dict) and hmap.get(pname):
            cs = str(hmap[pname]).strip().lower()
            if len(cs) == 64 and cs not in sha_set:
                sha_set.append(cs)

    friendly_label = (
        display_name.strip()
        or str(inv.get("display_name") or "").strip()
        or str((old_rule or {}).get("label") or "").strip()
        or _jinja_app_friendly(pname)
    )
    publisher = str(inv.get("publisher") or (old_rule or {}).get("publisher") or "").strip()
    orig_name = str(inv.get("original_filename") or (old_rule or {}).get("original_filename") or "").strip()
    prod_name = str(inv.get("product_name") or (old_rule or {}).get("product_name") or "").strip()
    parent_procs = list((old_rule or {}).get("parent_process_names") or [])

    if clean_mode != "allow":
        entry: dict[str, Any] = {
            "process_name": pname,
            "label": friendly_label,
        }
        if clean_mode == "education":
            entry["action"] = "allow"
            entry["group"] = "education"
        elif clean_mode == "games":
            entry["action"] = "budget"
            entry["group"] = "games"
            entry["group_budget_min"] = max(1, min(1440, int(group_budget_min or 45)))
        else:
            entry["action"] = "block"
            entry["group"] = str(inv.get("suggested_group") or "games")

        if sha_set:
            entry["sha256"] = sha_set[0]
            if len(sha_set) > 1:
                entry["sha256_list"] = sha_set
        if publisher:
            entry["publisher"] = publisher
        if orig_name:
            entry["original_filename"] = orig_name
        if prod_name:
            entry["product_name"] = prod_name
        if parent_procs:
            entry["parent_process_names"] = parent_procs
        rules.append(entry)

    next_ver = (prev.version + 1) if prev else 1
    new_policy = Policy(
        child_id=child.id,
        version=next_ver,
        weekday_quota_min=prev.weekday_quota_min if prev else 90,
        weekend_quota_min=prev.weekend_quota_min if prev else 120,
        timezone_offset_min=prev.timezone_offset_min if prev else 420,
        group_budgets_json=prev.group_budgets_json if prev else default_group_budgets_json(),
        schedule_matrix_json=prev.schedule_matrix_json if prev else json.dumps([[1] * 48 for _ in range(7)]),
        app_rules_json=json.dumps(rules, ensure_ascii=False),
        domain_categories_json=prev.domain_categories_json if prev else "{}",
        custom_allow_domains_json=prev.custom_allow_domains_json if prev else "[]",
        custom_block_domains_json=prev.custom_block_domains_json if prev else "[]",
        enforce_safesearch=prev.enforce_safesearch if prev else True,
        block_doh=prev.block_doh if prev else True,
        pause_until=prev.pause_until if prev else None,
        updated_by=auth.user.id,
    )
    db.add(new_policy)
    db.flush()

    mode_vi = {
        "allow": "Cho phép",
        "education": "Học tập (không trừ giờ chơi)",
        "games": f"Giải trí / Game (ngân sách {max(1, min(1440, int(group_budget_min or 45)))} phút)",
        "block": "Chặn",
    }[clean_mode]
    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="app_rule_updated",
        summary_for_child=f"{auth.user.display_name} đã chuyển ứng dụng {friendly_label} ({pname}) sang chế độ {mode_vi}.",
        old_value={"version": prev.version if prev else None},
        new_value={"version": next_ver, "process_name": pname, "mode": clean_mode},
    )
    for dev in devices:
        cmd = DeviceCommand(
            device_id=dev.id,
            command_type="POLICY_UPDATED",
            payload_json=json.dumps({"version": next_ver, "app": pname, "mode": clean_mode}),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        db.flush()
        if await ws_manager.send_command(dev.id, cmd):
            cmd.status = "sent"
    db.commit()

    msg = f"Đã chuyển {friendly_label} sang chế độ {mode_vi} (luật v{next_ver}) và đồng bộ xuống máy {child.name}!"
    installed_html = templates.get_template("partials/installed_apps_card.html").render(
        {
            "child": child,
            "installed_apps": _build_installed_apps_context(db, child, new_policy),
            "oob_policy_version": next_ver,
            "oob_policy_updated_at": new_policy.updated_at,
            "oob_toast_message": msg,
            "oob_toast_error": False,
        }
    )
    cur_block = json.loads(new_policy.custom_block_domains_json or "[]")
    cur_allow = json.loads(new_policy.custom_allow_domains_json or "[]")
    domain_html = templates.get_template("partials/domain_rules_card.html").render(
        {
            "child": child,
            "custom_block_domains": cur_block,
            "custom_allow_domains": cur_allow,
            "blocked_apps": _extract_blocked_apps(new_policy),
            "blocked_app_rules": _extract_blocked_app_rules(new_policy),
            "recommended_apps": RECOMMENDED_BLOCK_APPS,
            "oob_panel": True,
        }
    )
    return HTMLResponse(installed_html + domain_html)


@router.post("/dashboard/partials/instant-block-app/{child_id}", response_class=HTMLResponse)
async def partial_instant_block_app(
    request: Request,
    child_id: int,
    process_name: str = Form(...),
    sha256: str = Form(default=""),
    publisher: str = Form(default=""),
    original_filename: str = Form(default=""),
    product_name: str = Form(default=""),
    parent_process_names: str = Form(default=""),
    from_live: str = Form(default="0"),
    render_panel: str = Form(default="0"),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Chặn ngay 1 ứng dụng (tự động đính kèm SHA-256 chống đổi tên file .exe) -> đẩy WS < 5s."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    prev = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    cur_block = json.loads(prev.custom_block_domains_json or "[]") if prev else []
    cur_allow = json.loads(prev.custom_allow_domains_json or "[]") if prev else []

    pname = process_name.strip().lower()
    if pname and "." not in pname and pname not in PROTECTED_APP_NAMES:
        pname = f"{pname}.exe"
    if not pname or pname in PROTECTED_APP_NAMES or any(ch.isspace() for ch in pname):
        msg = f"Không thể chặn tiến trình hệ thống / tên không hợp lệ ({pname or 'trống'})."
        if render_panel == "1":
            return templates.TemplateResponse(
                request,
                "partials/domain_rules_card.html",
                {
                    "child": child,
                    "custom_block_domains": cur_block,
                    "custom_allow_domains": cur_allow,
                    "blocked_apps": _extract_blocked_apps(prev),
                    "blocked_app_rules": _extract_blocked_app_rules(prev),
                    "flash_msg": msg,
                    "flash_error": True,
                },
            )
        if from_live == "1":
            ctx = _build_live_activity_context(db, child)
            ctx.update({"oob_toast_message": msg, "oob_toast_error": True})
            return templates.TemplateResponse(request, "partials/live_activity.html", ctx)
        return templates.TemplateResponse(
            request, "partials/toast.html", {"message": msg, "is_error": True}, status_code=400
        )

    clean_sha = sha256.strip().lower()
    if clean_sha and (len(clean_sha) != 64 or any(c not in "0123456789abcdef" for c in clean_sha)):
        msg = "Mã SHA-256 không hợp lệ (cần đúng 64 ký tự hex hoặc để trống để tự nhận diện)."
        if render_panel == "1":
            return templates.TemplateResponse(
                request,
                "partials/domain_rules_card.html",
                {
                    "child": child,
                    "custom_block_domains": cur_block,
                    "custom_allow_domains": cur_allow,
                    "blocked_apps": _extract_blocked_apps(prev),
                    "blocked_app_rules": _extract_blocked_app_rules(prev),
                    "flash_msg": msg,
                    "flash_error": True,
                },
            )
        return templates.TemplateResponse(
            request, "partials/toast.html", {"message": msg, "is_error": True}, status_code=400
        )

    devices = db.scalars(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))).all()
    inv_map = _collect_child_installed_app_map(db, child)
    inv_meta = inv_map.get(pname) or {}
    if not clean_sha:
        # Tự động lấy mã băm SHA-256 của file .exe đang chạy hoặc từ danh mục ứng dụng đã cài (F2)
        for dev in devices:
            snap = LIVE_DEVICE_ACTIVITY.get(dev.id) or {}
            hashes_map = snap.get("running_app_hashes") or {}
            if isinstance(hashes_map, dict) and hashes_map.get(pname):
                clean_sha = str(hashes_map[pname]).strip().lower()
                break
        if not clean_sha and inv_meta.get("sha256"):
            clean_sha = str(inv_meta["sha256"]).strip().lower()

    clean_pub = publisher.strip() or str(inv_meta.get("publisher") or "").strip()
    clean_orig = original_filename.strip() or str(inv_meta.get("original_filename") or "").strip()
    clean_prod = product_name.strip() or str(inv_meta.get("product_name") or "").strip()
    clean_parents = [p.strip() for p in re.split(r"[,;\s]+", parent_process_names.strip()) if p.strip()]

    next_ver = (prev.version + 1) if prev else 1
    rules = json.loads(prev.app_rules_json or "[]") if prev else []
    rules = [r for r in rules if str(r.get("process_name", "")).lower() != pname]
    rule_entry: dict[str, Any] = {
        "process_name": pname,
        "action": "block",
        "label": str(inv_meta.get("display_name") or pname),
    }
    if clean_sha:
        rule_entry["sha256"] = clean_sha
    if clean_pub:
        rule_entry["publisher"] = clean_pub
    if clean_orig:
        rule_entry["original_filename"] = clean_orig
    if clean_prod:
        rule_entry["product_name"] = clean_prod
    if clean_parents:
        rule_entry["parent_process_names"] = clean_parents
    rules.append(rule_entry)

    new_policy = Policy(
        child_id=child.id,
        version=next_ver,
        weekday_quota_min=prev.weekday_quota_min if prev else 90,
        weekend_quota_min=prev.weekend_quota_min if prev else 120,
        schedule_matrix_json=prev.schedule_matrix_json if prev else json.dumps([[1] * 48 for _ in range(7)]),
        app_rules_json=json.dumps(rules, ensure_ascii=False),
        domain_categories_json=prev.domain_categories_json if prev else "{}",
        custom_allow_domains_json=prev.custom_allow_domains_json if prev else "[]",
        custom_block_domains_json=prev.custom_block_domains_json if prev else "[]",
        enforce_safesearch=prev.enforce_safesearch if prev else True,
        block_doh=prev.block_doh if prev else True,
        pause_until=prev.pause_until if prev else None,
        updated_by=auth.user.id,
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
        action="instant_block_app",
        summary_for_child=f"{auth.user.display_name} đã tạm dừng ứng dụng {pname} trên máy của em.",
        old_value={"version": prev.version if prev else None},
        new_value={"version": next_ver, "process_name": pname, "sha256": clean_sha or None},
    )
    for dev in devices:
        cmd = DeviceCommand(
            device_id=dev.id,
            command_type="POLICY_UPDATED",
            payload_json=json.dumps({"version": next_ver, "blocked_app": pname}),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        db.flush()
        if await ws_manager.send_command(dev.id, cmd):
            cmd.status = "sent"
    db.commit()
    sha_note = " (kèm SHA-256 chống đổi tên)" if clean_sha else ""
    msg = f"Đã chặn ngay ứng dụng {pname}{sha_note} (luật v{next_ver}) và đẩy xuống máy của {child.name}!"
    if render_panel == "1":
        return templates.TemplateResponse(
            request,
            "partials/domain_rules_card.html",
            {
                "child": child,
                "custom_block_domains": cur_block,
                "custom_allow_domains": cur_allow,
                "blocked_apps": _extract_blocked_apps(new_policy),
                "blocked_app_rules": _extract_blocked_app_rules(new_policy),
                "flash_msg": msg,
                "flash_error": False,
                "sync_schedule_inputs": True,
                "policy_version": next_ver,
            },
        )
    if from_live == "1":
        ctx = _build_live_activity_context(db, child)
        ctx.update({"oob_toast_message": msg, "oob_toast_error": False})
        live_html = templates.get_template("partials/live_activity.html").render(ctx)
        grants_ctx = _build_grants_summary_context(db, child, new_policy)
        grants_ctx["oob_grants"] = True
        grants_html = templates.get_template("partials/granted_permissions_panel.html").render(grants_ctx)
        return HTMLResponse(live_html + "\n" + grants_html)
    return templates.TemplateResponse(request, "partials/toast.html", {"message": msg, "is_error": False})


@router.post("/dashboard/partials/apply-recommended-app-blacklist/{child_id}", response_class=HTMLResponse)
async def partial_apply_recommended_app_blacklist(
    request: Request,
    child_id: int,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Áp dụng 1 chạm bộ Blacklist ứng dụng Game/Chat gợi ý cho trẻ 6-11 tuổi."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    prev = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    next_ver = (prev.version + 1) if prev else 1
    rules = list(json.loads(prev.app_rules_json or "[]") if prev else [])
    existing_names = {str(r.get("process_name", "")).lower() for r in rules}
    added = 0
    for item in RECOMMENDED_BLOCK_APPS:
        pname = item["process_name"].lower()
        if pname not in existing_names:
            rules.append({"process_name": pname, "action": "block", "label": item["label"]})
            existing_names.add(pname)
            added += 1

    new_policy = Policy(
        child_id=child.id,
        version=next_ver,
        weekday_quota_min=prev.weekday_quota_min if prev else 90,
        weekend_quota_min=prev.weekend_quota_min if prev else 120,
        schedule_matrix_json=prev.schedule_matrix_json if prev else json.dumps([[1] * 48 for _ in range(7)]),
        app_rules_json=json.dumps(rules, ensure_ascii=False),
        domain_categories_json=prev.domain_categories_json if prev else "{}",
        custom_allow_domains_json=prev.custom_allow_domains_json if prev else "[]",
        custom_block_domains_json=prev.custom_block_domains_json if prev else "[]",
        enforce_safesearch=prev.enforce_safesearch if prev else True,
        block_doh=prev.block_doh if prev else True,
        pause_until=prev.pause_until if prev else None,
        updated_by=auth.user.id,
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
        action="apply_recommended_app_blacklist",
        summary_for_child=f"{auth.user.display_name} đã áp dụng danh sách chặn gợi ý nhóm Trò chơi & Chat (v{next_ver}).",
    )
    devices = db.scalars(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))).all()
    for dev in devices:
        cmd = DeviceCommand(
            device_id=dev.id,
            command_type="POLICY_UPDATED",
            payload_json=json.dumps({"version": next_ver}),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        db.flush()
        if await ws_manager.send_command(dev.id, cmd):
            cmd.status = "sent"
    db.commit()

    cur_block = json.loads(new_policy.custom_block_domains_json or "[]")
    cur_allow = json.loads(new_policy.custom_allow_domains_json or "[]")
    msg = (
        f"Đã thêm {added} ứng dụng gợi ý vào danh sách chặn (luật v{next_ver}) và đồng bộ xuống máy {child.name}!"
        if added > 0
        else f"Toàn bộ ứng dụng gợi ý đã có sẵn trong danh sách chặn (luật v{next_ver})."
    )
    return templates.TemplateResponse(
        request,
        "partials/domain_rules_card.html",
        {
            "child": child,
            "custom_block_domains": cur_block,
            "custom_allow_domains": cur_allow,
            "blocked_apps": _extract_blocked_apps(new_policy),
            "blocked_app_rules": _extract_blocked_app_rules(new_policy),
            "flash_msg": msg,
            "flash_error": False,
            "sync_schedule_inputs": True,
            "policy_version": next_ver,
        },
    )


@router.post("/dashboard/partials/instant-unblock-app/{child_id}", response_class=HTMLResponse)
async def partial_instant_unblock_app(
    request: Request,
    child_id: int,
    process_name: str = Form(...),
    from_live: str = Form(default="0"),
    from_grants: str = Form(default="0"),
    render_panel: str = Form(default="0"),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Mở chặn ngay 1 ứng dụng đã bị chặn trên máy con."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    pname = process_name.strip().lower()
    prev = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    next_ver = (prev.version + 1) if prev else 1
    rules = [
        r for r in (json.loads(prev.app_rules_json or "[]") if prev else [])
        if str(r.get("process_name", "")).lower() != pname
    ]
    new_policy = Policy(
        child_id=child.id,
        version=next_ver,
        weekday_quota_min=prev.weekday_quota_min if prev else 90,
        weekend_quota_min=prev.weekend_quota_min if prev else 120,
        schedule_matrix_json=prev.schedule_matrix_json if prev else json.dumps([[1] * 48 for _ in range(7)]),
        app_rules_json=json.dumps(rules, ensure_ascii=False),
        domain_categories_json=prev.domain_categories_json if prev else "{}",
        custom_allow_domains_json=prev.custom_allow_domains_json if prev else "[]",
        custom_block_domains_json=prev.custom_block_domains_json if prev else "[]",
        enforce_safesearch=prev.enforce_safesearch if prev else True,
        block_doh=prev.block_doh if prev else True,
        pause_until=prev.pause_until if prev else None,
        updated_by=auth.user.id,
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
        action="instant_unblock_app",
        summary_for_child=f"{auth.user.display_name} đã cho phép mở lại ứng dụng {pname} trên máy của em.",
        old_value={"version": prev.version if prev else None},
        new_value={"version": next_ver, "process_name": pname},
    )
    devices = db.scalars(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))).all()
    for dev in devices:
        cmd = DeviceCommand(
            device_id=dev.id,
            command_type="POLICY_UPDATED",
            payload_json=json.dumps({"version": next_ver, "unblocked_app": pname}),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        db.flush()
        if await ws_manager.send_command(dev.id, cmd):
            cmd.status = "sent"
    db.commit()
    msg = f"Đã mở chặn ứng dụng {pname} (luật v{next_ver}) cho {child.name}!"
    if from_grants == "1":
        grants_ctx = _build_grants_summary_context(db, child, new_policy)
        grants_html = templates.get_template("partials/granted_permissions_panel.html").render(grants_ctx)
        toast_html = (
            f'<div id="global-toast" hx-swap-oob="innerHTML">'
            f'{templates.get_template("partials/toast.html").render({"message": msg, "is_error": False})}'
            f"</div>"
        )
        return HTMLResponse(grants_html + "\n" + toast_html)
    if render_panel == "1":
        cur_block = json.loads(new_policy.custom_block_domains_json or "[]")
        cur_allow = json.loads(new_policy.custom_allow_domains_json or "[]")
        blocked_apps = sorted(
            {
                str(r.get("process_name", "")).lower()
                for r in rules
                if str(r.get("action", "")).lower() == "block" and r.get("process_name")
            }
        )
        return templates.TemplateResponse(
            request,
            "partials/domain_rules_card.html",
            {
                "child": child,
                "custom_block_domains": cur_block,
                "custom_allow_domains": cur_allow,
                "blocked_apps": blocked_apps,
                "blocked_app_rules": _extract_blocked_app_rules(new_policy),
                "flash_msg": msg,
                "flash_error": False,
                "sync_schedule_inputs": True,
                "policy_version": new_policy.version,
            },
        )
    if from_live == "1":
        ctx = _build_live_activity_context(db, child)
        ctx.update({"oob_toast_message": msg, "oob_toast_error": False})
        live_html = templates.get_template("partials/live_activity.html").render(ctx)
        grants_ctx = _build_grants_summary_context(db, child, new_policy)
        grants_ctx["oob_grants"] = True
        grants_html = templates.get_template("partials/granted_permissions_panel.html").render(grants_ctx)
        return HTMLResponse(live_html + "\n" + grants_html)
    return templates.TemplateResponse(request, "partials/toast.html", {"message": msg, "is_error": False})


def _normalize_domain(raw: str) -> str:
    """Chuẩn hóa URL hoặc tên miền người dùng nhập về tên miền sạch (vd: https://www.tiktok.com/abc -> tiktok.com)."""
    s = (raw or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[-1]
    if ":" in s:
        s = s.split(":", 1)[0]
    s = s.strip().rstrip(".")
    if s.startswith("www.") and s.count(".") >= 2:
        s = s[4:]
    if not s or "." not in s or any(ch.isspace() for ch in s):
        return ""
    return s


def _normalize_root_domain(raw: str) -> str:
    """Chuẩn hóa về tên miền gốc eTLD+1 (vd: https://chat.zalo.me -> zalo.me) để mở chặn đủ mọi subdomain."""
    dom = _normalize_domain(raw)
    if not dom:
        return ""
    try:
        return extract_etld_plus_one(dom)
    except ValueError:
        return dom


def _blocked_category_for_domain(dom: str, prev: Policy | None) -> str | None:
    """Kiểm tra tên miền có đang bị chặn bởi danh mục mặc định (vd: social, inappropriate) hay không."""
    root = _normalize_root_domain(dom)
    cat = _SEED_CATEGORY_MAP.get(dom) or _SEED_CATEGORY_MAP.get(root)
    if not cat:
        return None
    cats: dict[str, str] = {"social": "block", "inappropriate": "block"}
    if prev and prev.domain_categories_json:
        try:
            cats = json.loads(prev.domain_categories_json)
        except Exception:
            pass
    if str(cats.get(cat, "allow")).lower() == "block":
        return cat
    return None


async def _publish_policy_change(
    db: Session,
    request: Request,
    child: Child,
    auth: AuthContext,
    *,
    custom_allow: list[str],
    custom_block: list[str],
    action: str,
    summary_for_child: str,
    ws_payload_extra: dict[str, Any] | None = None,
) -> Policy:
    assert auth.user is not None
    prev = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    next_ver = (prev.version + 1) if prev else 1
    new_policy = Policy(
        child_id=child.id,
        version=next_ver,
        weekday_quota_min=prev.weekday_quota_min if prev else 90,
        weekend_quota_min=prev.weekend_quota_min if prev else 120,
        timezone_offset_min=prev.timezone_offset_min if prev else 420,
        group_budgets_json=prev.group_budgets_json if prev else default_group_budgets_json(),
        schedule_matrix_json=prev.schedule_matrix_json if prev else json.dumps([[1] * 48 for _ in range(7)]),
        app_rules_json=prev.app_rules_json if prev else "[]",
        domain_categories_json=prev.domain_categories_json if prev else "{}",
        custom_allow_domains_json=json.dumps(sorted(set(custom_allow))),
        custom_block_domains_json=json.dumps(sorted(set(custom_block))),
        enforce_safesearch=prev.enforce_safesearch if prev else True,
        block_doh=prev.block_doh if prev else True,
        pause_until=prev.pause_until if prev else None,
        updated_by=auth.user.id,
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
        action=action,
        summary_for_child=summary_for_child,
        old_value={"version": prev.version if prev else None},
        new_value={"version": next_ver, **(ws_payload_extra or {})},
    )
    devices = db.scalars(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))).all()
    payload = {"version": next_ver, **(ws_payload_extra or {})}
    for dev in devices:
        cmd = DeviceCommand(
            device_id=dev.id,
            command_type="POLICY_UPDATED",
            payload_json=json.dumps(payload, ensure_ascii=False),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        db.flush()
        if await ws_manager.send_command(dev.id, cmd):
            cmd.status = "sent"
    db.commit()
    return new_policy


@router.post("/dashboard/partials/instant-block-domain/{child_id}", response_class=HTMLResponse)
async def partial_instant_block_domain(
    request: Request,
    child_id: int,
    domain: str = Form(...),
    render_panel: str = Form(default="0"),
    from_live: str = Form(default="0"),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Chặn ngay 1 tên miền (chuẩn hóa URL, gỡ khỏi allowlist nếu có) -> đẩy WS < 5s (bảo vệ NT6)."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    prev = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    cur_block = json.loads(prev.custom_block_domains_json or "[]") if prev else []
    cur_allow = json.loads(prev.custom_allow_domains_json or "[]") if prev else []

    dom = _normalize_domain(domain)
    if not dom:
        msg = "Tên miền không hợp lệ (ví dụ hợp lệ: facebook.com hoặc tiktok.com)."
        if render_panel == "1":
            return templates.TemplateResponse(
                request,
                "partials/domain_rules_card.html",
                {"child": child, "custom_block_domains": cur_block, "custom_allow_domains": cur_allow,
                 "flash_msg": msg, "flash_error": True},
            )
        if from_live == "1":
            ctx = _build_live_activity_context(db, child)
            ctx.update({"oob_toast_message": msg, "oob_toast_error": True})
            return templates.TemplateResponse(request, "partials/live_activity.html", ctx)
        return templates.TemplateResponse(request, "partials/toast.html", {"message": msg, "is_error": True}, status_code=400)

    if dom in NT6_PERMANENT_ALLOWLIST or any(dom.endswith("." + nt6) for nt6 in NT6_PERMANENT_ALLOWLIST):
        msg = f"NT6: Không thể chặn trang an toàn vĩnh viễn ({dom})."
        if render_panel == "1":
            return templates.TemplateResponse(
                request,
                "partials/domain_rules_card.html",
                {"child": child, "custom_block_domains": cur_block, "custom_allow_domains": cur_allow,
                 "flash_msg": msg, "flash_error": True},
            )
        if from_live == "1":
            ctx = _build_live_activity_context(db, child)
            ctx.update({"oob_toast_message": msg, "oob_toast_error": True})
            return templates.TemplateResponse(request, "partials/live_activity.html", ctx)
        return templates.TemplateResponse(request, "partials/toast.html", {"message": msg, "is_error": True}, status_code=400)

    primary_dom = _canonical_primary_domain(dom)
    related = _related_companion_set(dom)
    new_block = sorted(set(cur_block) | {dom})
    new_allow = sorted(
        d for d in cur_allow
        if d not in related and d != primary_dom and not d.endswith("." + dom)
    )
    new_policy = await _publish_policy_change(
        db, request, child, auth,
        custom_allow=new_allow,
        custom_block=new_block,
        action="instant_block_domain",
        summary_for_child=f"{auth.user.display_name} đã tạm chặn trang web {dom} trên máy của em.",
        ws_payload_extra={"blocked_domain": dom},
    )
    msg = f"Đã chặn ngay trang web {dom} (luật v{new_policy.version}) và đẩy xuống máy của {child.name}!"
    if render_panel == "1":
        return templates.TemplateResponse(
            request,
            "partials/domain_rules_card.html",
            {"child": child, "custom_block_domains": new_block, "custom_allow_domains": new_allow,
             "blocked_apps": _extract_blocked_apps(new_policy),
             "blocked_app_rules": _extract_blocked_app_rules(new_policy),
             "flash_msg": msg, "flash_error": False,
             "sync_schedule_inputs": True, "policy_version": new_policy.version},
        )
    if from_live == "1":
        ctx = _build_live_activity_context(db, child)
        ctx.update({"oob_toast_message": msg, "oob_toast_error": False})
        live_html = templates.get_template("partials/live_activity.html").render(ctx)
        grants_ctx = _build_grants_summary_context(db, child, new_policy)
        grants_ctx["oob_grants"] = True
        grants_html = templates.get_template("partials/granted_permissions_panel.html").render(grants_ctx)
        return HTMLResponse(live_html + "\n" + grants_html)
    return templates.TemplateResponse(request, "partials/toast.html", {"message": msg, "is_error": False})


@router.post("/dashboard/partials/instant-unblock-domain/{child_id}", response_class=HTMLResponse)
async def partial_instant_unblock_domain(
    request: Request,
    child_id: int,
    domain: str = Form(...),
    add_to_allow: str = Form(default="1"),
    render_panel: str = Form(default="0"),
    from_live: str = Form(default="0"),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Mở chặn ngay 1 tên miền bị chặn nhầm (quy về trang chính, gỡ luôn CDN phụ trợ & xử lý danh mục chặn)."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    prev = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    cur_block = json.loads(prev.custom_block_domains_json or "[]") if prev else []
    cur_allow = json.loads(prev.custom_allow_domains_json or "[]") if prev else []

    dom = _normalize_domain(domain)
    if not dom:
        msg = "Tên miền cần mở chặn không hợp lệ (ví dụ: canva.com)."
        if render_panel == "1":
            return templates.TemplateResponse(
                request,
                "partials/domain_rules_card.html",
                {"child": child, "custom_block_domains": cur_block, "custom_allow_domains": cur_allow,
                 "flash_msg": msg, "flash_error": True},
            )
        if from_live == "1":
            ctx = _build_live_activity_context(db, child)
            ctx.update({"oob_toast_message": msg, "oob_toast_error": True})
            return templates.TemplateResponse(request, "partials/live_activity.html", ctx)
        return templates.TemplateResponse(request, "partials/toast.html", {"message": msg, "is_error": True}, status_code=400)

    primary_dom = _canonical_primary_domain(dom)
    related_companions = _related_companion_set(primary_dom) | {dom}
    new_block = sorted(
        d for d in cur_block
        if d not in related_companions and not d.endswith("." + primary_dom)
    )
    blocked_cat = _blocked_category_for_domain(primary_dom, prev)
    auto_promoted_allow = add_to_allow != "1" and blocked_cat is not None
    should_allow = (add_to_allow == "1") or auto_promoted_allow
    new_allow = sorted(set(cur_allow) | {primary_dom}) if should_allow else sorted(cur_allow)

    new_policy = await _publish_policy_change(
        db, request, child, auth,
        custom_allow=new_allow,
        custom_block=new_block,
        action="instant_unblock_domain",
        summary_for_child=f"{auth.user.display_name} đã mở chặn trang web {primary_dom} cho em.",
        ws_payload_extra={"unblocked_domain": primary_dom},
    )
    if auto_promoted_allow and blocked_cat is not None:
        cat_label = CATEGORY_LABELS.get(blocked_cat, blocked_cat)
        msg = (
            f"Đã gỡ {primary_dom} khỏi danh sách chặn riêng và tự thêm vào mục Cho phép "
            f"(vì thuộc nhóm '{cat_label}' đang chặn mặc định) — luật v{new_policy.version}!"
        )
    elif primary_dom != dom:
        msg = f"Đã mở chặn {dom} (mở cả trang gốc {primary_dom} & tài nguyên CDN đi kèm, luật v{new_policy.version})!"
    else:
        msg = f"Đã mở chặn trang web {primary_dom} (luật v{new_policy.version}) và đồng bộ xuống máy của {child.name}!"
    if render_panel == "1":
        return templates.TemplateResponse(
            request,
            "partials/domain_rules_card.html",
            {"child": child, "custom_block_domains": new_block, "custom_allow_domains": new_allow,
             "blocked_apps": _extract_blocked_apps(new_policy),
             "blocked_app_rules": _extract_blocked_app_rules(new_policy),
             "flash_msg": msg, "flash_error": False,
             "sync_schedule_inputs": True, "policy_version": new_policy.version},
        )
    if from_live == "1":
        ctx = _build_live_activity_context(db, child)
        ctx.update({"oob_toast_message": msg, "oob_toast_error": False})
        live_html = templates.get_template("partials/live_activity.html").render(ctx)
        grants_ctx = _build_grants_summary_context(db, child, new_policy)
        grants_ctx["oob_grants"] = True
        grants_html = templates.get_template("partials/granted_permissions_panel.html").render(grants_ctx)
        return HTMLResponse(live_html + "\n" + grants_html)
    return templates.TemplateResponse(request, "partials/toast.html", {"message": msg, "is_error": False})


@router.post("/dashboard/partials/remove-allow-domain/{child_id}", response_class=HTMLResponse)
async def partial_remove_allow_domain(
    request: Request,
    child_id: int,
    domain: str = Form(...),
    from_grants: str = Form(default="0"),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Thu hồi / bỏ 1 tên miền khỏi danh sách cho phép riêng."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    prev = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    cur_block = json.loads(prev.custom_block_domains_json or "[]") if prev else []
    cur_allow = json.loads(prev.custom_allow_domains_json or "[]") if prev else []
    dom = _normalize_domain(domain)
    related = _related_companion_set(dom) | {dom}
    new_allow = sorted(d for d in cur_allow if d not in related)
    new_policy = await _publish_policy_change(
        db, request, child, auth,
        custom_allow=new_allow,
        custom_block=cur_block,
        action="remove_allow_domain",
        summary_for_child=f"{auth.user.display_name} đã thu hồi quyền mở riêng trang {dom}.",
    )
    msg = f"Đã thu hồi quyền mở riêng {dom} (luật v{new_policy.version})."
    if from_grants == "1":
        grants_ctx = _build_grants_summary_context(db, child, new_policy)
        grants_html = templates.get_template("partials/granted_permissions_panel.html").render(grants_ctx)
        toast_html = (
            f'<div id="global-toast" hx-swap-oob="innerHTML">'
            f'{templates.get_template("partials/toast.html").render({"message": msg, "is_error": False})}'
            f"</div>"
        )
        return HTMLResponse(grants_html + "\n" + toast_html)
    blocked_apps = sorted(
        {
            str(r.get("process_name", "")).lower()
            for r in (json.loads(new_policy.app_rules_json or "[]") if new_policy else [])
            if str(r.get("action", "")).lower() == "block" and r.get("process_name")
        }
    )
    return templates.TemplateResponse(
        request,
        "partials/domain_rules_card.html",
        {
            "child": child,
            "custom_block_domains": cur_block,
            "custom_allow_domains": new_allow,
            "blocked_apps": blocked_apps,
            "blocked_app_rules": _extract_blocked_app_rules(new_policy),
            "flash_msg": msg,
            "flash_error": False,
            "sync_schedule_inputs": True,
            "policy_version": new_policy.version,
        },
    )


@router.get("/dashboard/partials/requests", response_class=HTMLResponse)
def partial_requests_inbox(
    request: Request,
    child_id: int = Query(..., ge=1),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    child = get_owned_child(db, child_id, auth)
    rows = db.scalars(
        select(ChildRequest)
        .where(ChildRequest.child_id == child.id)
        .order_by(ChildRequest.created_at.desc())
        .limit(20)
    ).all()
    has_resolved = any(r.status != "pending" for r in rows)
    return templates.TemplateResponse(
        request,
        "partials/requests_inbox.html",
        {"requests": rows, "child_id": child.id, "has_resolved_requests": has_resolved},
    )


@router.post("/dashboard/partials/quick-action/{device_id}", response_class=HTMLResponse)
async def partial_quick_action(
    request: Request,
    device_id: int,
    command_type: str = Form(...),
    minutes: int | None = Form(default=None),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    assert auth.user is not None
    device = get_owned_device(db, device_id, auth)
    latest_pol = db.scalar(select(Policy).where(Policy.child_id == device.child_id).order_by(Policy.version.desc()))

    now = datetime.now(timezone.utc)
    actual_type = command_type
    payload: dict[str, Any] = {}
    if command_type == "ADD_TIME":
        mins = minutes or 15
        payload = {"minutes": mins, "reason": f"Bố/Mẹ tặng thêm {mins} phút dùng máy."}
        msg = f"Đã gửi lệnh +{mins} phút tới {device.device_name}."
    elif command_type == "LOCK_NOW":
        device.status = "locked"
        if latest_pol is not None:
            latest_pol.pause_until = None
        payload = {"reason": "Bố/Mẹ tạm khóa máy ngay lúc này.", "grace_seconds": 60}
        msg = f"Đã gửi lệnh Khóa ngay tới {device.device_name}."
    elif command_type == "PAUSE_2H":
        device.status = "online"
        pause_until = now + timedelta(hours=2)
        if latest_pol is not None:
            latest_pol.pause_until = pause_until
        actual_type = "UNLOCK_NOW"
        payload = {"pause_until": pause_until.isoformat(), "reason": "Bố/Mẹ tạm mở tự do không giới hạn trong 2 giờ."}
        msg = f"Đã bật chế độ Tạm mở tự do 2 giờ cho {device.device_name}."
    else:
        device.status = "online"
        actual_type = "UNLOCK_NOW"
        payload = {"reason": "Bố/Mẹ đã mở khóa máy tính."}
        msg = f"Đã gửi lệnh Mở khóa tới {device.device_name}."

    cmd = DeviceCommand(
        device_id=device.id,
        command_type=actual_type,
        payload_json=json.dumps(payload, ensure_ascii=False),
        status="pending",
        created_by=auth.user.id,
    )
    db.add(cmd)
    record_audit_log(
        db,
        parent_id=device.parent_id,
        child_id=device.child_id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action=f"quick_{command_type.lower()}",
        summary_for_child=payload.get("reason", msg),
        new_value={"device_id": device.id, "command_type": command_type, "minutes": payload.get("minutes")},
    )
    db.commit()

    if await ws_manager.send_command(device.id, cmd):
        cmd.status = "sent"
        db.commit()

    child = db.get(Child, device.child_id)
    toast_html = templates.get_template("partials/toast.html").render({"message": msg, "is_error": False})
    if child is not None:
        return HTMLResponse(toast_html + "\n" + _render_status_and_grants_oob(db, child))
    return HTMLResponse(toast_html)


@router.post("/dashboard/partials/requests/{request_id}/resolve", response_class=HTMLResponse)
async def partial_resolve_request(
    request: Request,
    request_id: int,
    decision: str = Form(...),
    parent_reply: str = Form(default=""),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    assert auth.user is not None
    child_req = db.get(ChildRequest, request_id)
    if child_req is None:
        raise HTTPException(status_code=404, detail="Không tìm thấy yêu cầu.")
    child = get_owned_child(db, child_req.child_id, auth)

    if child_req.status == "pending" and decision in ("approved", "denied"):
        child_req.status = decision
        child_req.parent_reply = parent_reply or ("Bố/Mẹ đồng ý nhé!" if decision == "approved" else "Hôm nay nghỉ sớm con nhé!")
        child_req.resolved_at = datetime.now(timezone.utc)

        if decision == "approved" and child_req.request_type == "extra_time":
            mins = child_req.requested_minutes or 15
            cmd = DeviceCommand(
                device_id=child_req.device_id,
                command_type="ADD_TIME",
                payload_json=json.dumps(
                    {"minutes": mins, "message": child_req.parent_reply, "request_id": child_req.id},
                    ensure_ascii=False,
                ),
                status="pending",
                created_by=auth.user.id,
            )
            db.add(cmd)
            db.flush()
            if await ws_manager.send_command(cmd.device_id, cmd):
                cmd.status = "sent"
        elif decision == "approved" and child_req.request_type == "false_positive" and child_req.subject:
            raw_subj = child_req.subject.strip().lower()
            prev = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
            next_ver = (prev.version + 1) if prev else 1
            if raw_subj.endswith(".exe"):
                new_app_rules = [
                    r for r in (json.loads(prev.app_rules_json or "[]") if prev else [])
                    if str(r.get("process_name", "")).lower() != raw_subj
                ]
                allow_list = json.loads(prev.custom_allow_domains_json or "[]") if prev else []
                block_list = json.loads(prev.custom_block_domains_json or "[]") if prev else []
                unblocked_info: dict[str, Any] = {"version": next_ver, "unblocked_app": raw_subj}
            else:
                new_app_rules = json.loads(prev.app_rules_json or "[]") if prev else []
                primary_dom = _canonical_primary_domain(raw_subj)
                related_companions = _related_companion_set(primary_dom) | {_normalize_domain(raw_subj)}
                allow_list = sorted(
                    set(json.loads(prev.custom_allow_domains_json or "[]") if prev else [])
                    | ({primary_dom} if primary_dom else set())
                )
                block_list = sorted(
                    d for d in (json.loads(prev.custom_block_domains_json or "[]") if prev else [])
                    if d not in related_companions and (not primary_dom or not d.endswith("." + primary_dom))
                )
                unblocked_info = {"version": next_ver, "unblocked_domain": primary_dom or raw_subj}

            new_policy = Policy(
                child_id=child.id,
                version=next_ver,
                weekday_quota_min=prev.weekday_quota_min if prev else 90,
                weekend_quota_min=prev.weekend_quota_min if prev else 120,
                schedule_matrix_json=prev.schedule_matrix_json if prev else json.dumps([[1] * 48 for _ in range(7)]),
                app_rules_json=json.dumps(new_app_rules, ensure_ascii=False),
                domain_categories_json=prev.domain_categories_json if prev else "{}",
                custom_allow_domains_json=json.dumps(allow_list),
                custom_block_domains_json=json.dumps(block_list),
                enforce_safesearch=prev.enforce_safesearch if prev else True,
                block_doh=prev.block_doh if prev else True,
                pause_until=prev.pause_until if prev else None,
                updated_by=auth.user.id,
            )
            db.add(new_policy)
            db.flush()
            devices = db.scalars(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))).all()
            for dev in devices:
                cmd = DeviceCommand(
                    device_id=dev.id,
                    command_type="POLICY_UPDATED",
                    payload_json=json.dumps(unblocked_info),
                    status="pending",
                    created_by=auth.user.id,
                )
                db.add(cmd)
                db.flush()
                if await ws_manager.send_command(dev.id, cmd):
                    cmd.status = "sent"

        record_audit_log(
            db,
            parent_id=child.parent_id,
            child_id=child.id,
            actor_name=auth.user.display_name,
            actor_role=auth.role,
            actor_ip=get_client_ip(request),
            action=f"request_{decision}",
            summary_for_child=f"{auth.user.display_name} phản hồi yêu cầu của em: {child_req.parent_reply}",
            new_value={
                "request_id": child_req.id,
                "decision": decision,
                "request_type": child_req.request_type,
                "subject": child_req.subject,
                "minutes": child_req.requested_minutes,
            },
        )
        db.commit()

    rows = db.scalars(
        select(ChildRequest)
        .where(ChildRequest.child_id == child.id)
        .order_by(ChildRequest.created_at.desc())
        .limit(20)
    ).all()
    has_resolved = any(r.status != "pending" for r in rows)
    inbox_html = templates.get_template("partials/requests_inbox.html").render(
        {"requests": rows, "child_id": child.id, "has_resolved_requests": has_resolved}
    )
    return HTMLResponse(inbox_html + "\n" + _render_status_and_grants_oob(db, child))


@router.post("/dashboard/partials/requests/{request_id}/undo", response_class=HTMLResponse)
async def partial_undo_request(
    request: Request,
    request_id: int,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Hoàn tác 1 yêu cầu đã duyệt của trẻ ngay trên giao diện HTMX."""
    undone = await undo_child_request(request_id=request_id, request=request, auth=auth, db=db)
    child = get_owned_child(db, undone.child_id, auth)
    rows = db.scalars(
        select(ChildRequest)
        .where(ChildRequest.child_id == child.id)
        .order_by(ChildRequest.created_at.desc())
        .limit(20)
    ).all()
    has_resolved = any(r.status != "pending" for r in rows)
    inbox_html = templates.get_template("partials/requests_inbox.html").render(
        {"requests": rows, "child_id": child.id, "has_resolved_requests": has_resolved}
    )
    msg = (
        f"Đã hoàn tác {undone.requested_minutes or 15} phút cộng thêm của {child.name}."
        if undone.request_type == "extra_time"
        else f"Đã hoàn tác quyền mở khóa {undone.subject} của {child.name}."
    )
    toast_oob = (
        f'<div id="global-toast" hx-swap-oob="innerHTML">'
        f'{templates.get_template("partials/toast.html").render({"message": msg, "is_error": False})}'
        f"</div>"
    )
    return HTMLResponse(inbox_html + "\n" + toast_oob + "\n" + _render_status_and_grants_oob(db, child))


@router.post("/dashboard/partials/clear-resolved-requests/{child_id}", response_class=HTMLResponse)
def partial_clear_resolved_requests(
    request: Request,
    child_id: int,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Xóa lịch sử các yêu cầu đã xử lý (giữ nguyên các yêu cầu đang chờ duyệt)."""
    child = get_owned_child(db, child_id, auth)
    res = db.execute(
        delete(ChildRequest).where(
            ChildRequest.child_id == child.id,
            ChildRequest.status != "pending",
        )
    )
    db.commit()
    rows = db.scalars(
        select(ChildRequest)
        .where(ChildRequest.child_id == child.id)
        .order_by(ChildRequest.created_at.desc())
        .limit(20)
    ).all()
    inbox_html = templates.get_template("partials/requests_inbox.html").render(
        {"requests": rows, "child_id": child.id, "has_resolved_requests": False}
    )
    toast_oob = (
        f'<div id="global-toast" hx-swap-oob="innerHTML">'
        f'{templates.get_template("partials/toast.html").render({"message": f"Đã xóa {int(res.rowcount or 0)} yêu cầu trong lịch sử đã xử lý.", "is_error": False})}'
        f"</div>"
    )
    return HTMLResponse(inbox_html + "\n" + toast_oob)


@router.get("/dashboard/partials/grants-summary", response_class=HTMLResponse)
def partial_grants_summary(
    request: Request,
    child_id: int = Query(..., ge=1),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    child = get_owned_child(db, child_id, auth)
    ctx = _build_grants_summary_context(db, child)
    return templates.TemplateResponse(request, "partials/granted_permissions_panel.html", ctx)


@router.post("/dashboard/partials/revoke-time/{child_id}", response_class=HTMLResponse)
async def partial_revoke_time(
    request: Request,
    child_id: int,
    mode: str = Form(default="all"),
    minutes: int = Form(default=15),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Hoàn tác thời gian cộng thêm (-15 phút hoặc toàn bộ) và/hoặc tắt chế độ mở tự do tạm thời."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    policy = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))

    if mode == "15":
        take = max(1, int(minutes))
        cmd_payload: dict[str, Any] = {
            "revoke": True,
            "minutes": -take,
            "clear_pause": False,
            "reason": f"Bố/Mẹ đã hoàn tác {take} phút cộng thêm.",
        }
        msg = f"Đã hoàn tác -{take} phút cộng thêm của {child.name}."
        summary_child = f"{auth.user.display_name} đã hoàn tác {take} phút cộng thêm hôm nay."
    elif mode == "pause":
        if policy is not None:
            policy.pause_until = None
        cmd_payload = {
            "revoke": True,
            "minutes": 0,
            "revoke_all": False,
            "clear_pause": True,
            "reason": "Bố/Mẹ đã tắt chế độ tạm mở tự do. Máy quay về lịch chuẩn.",
        }
        msg = f"Đã tắt chế độ mở tự do tạm thời cho {child.name}."
        summary_child = f"{auth.user.display_name} đã tắt chế độ mở tự do tạm thời, khôi phục lịch chuẩn."
    else:
        if policy is not None:
            policy.pause_until = None
        cmd_payload = {
            "revoke": True,
            "revoke_all": True,
            "clear_pause": True,
            "reason": "Bố/Mẹ đã thu hồi toàn bộ thời gian cộng thêm và chế độ mở tự do hôm nay.",
        }
        msg = f"Đã hoàn tác toàn bộ thời gian cộng thêm & chế độ mở tự do của {child.name}."
        summary_child = (
            f"{auth.user.display_name} đã hoàn tác toàn bộ thời gian cộng thêm và chế độ mở tự do hôm nay."
        )

    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
    ).all()
    cmds: list[DeviceCommand] = []
    for dev in devices:
        c = DeviceCommand(
            device_id=dev.id,
            command_type="ADD_TIME",
            payload_json=json.dumps(cmd_payload, ensure_ascii=False),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(c)
        cmds.append(c)

    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action=f"revoke_time_{mode}",
        summary_for_child=summary_child,
        new_value={"mode": mode, "minutes": int(minutes)},
    )
    db.commit()

    sent_any = False
    for c in cmds:
        if await ws_manager.send_command(c.device_id, c):
            c.status = "sent"
            sent_any = True
    if sent_any:
        db.commit()

    grants_ctx = _build_grants_summary_context(db, child, policy)
    grants_html = templates.get_template("partials/granted_permissions_panel.html").render(grants_ctx)
    used_min, quota_min, remaining_min, _ = _compute_today_usage_and_series(db, child, policy)
    bonus_min, active_pause = _compute_bonus_and_pause_state(db, child, policy)
    primary_dev = devices[0] if devices else None
    status_html = templates.get_template("partials/device_status_bar.html").render(
        {
            "active_child": child,
            "primary_device": primary_dev,
            "used_today_min": used_min,
            "quota_today_min": quota_min,
            "remaining_today_min": remaining_min,
            "bonus_today_min": bonus_min,
            "active_pause_until": active_pause,
            "oob_status": True,
        }
    )
    toast_oob = (
        f'<div id="global-toast" hx-swap-oob="innerHTML">'
        f'{templates.get_template("partials/toast.html").render({"message": msg, "is_error": False})}'
        f"</div>"
    )
    return HTMLResponse(grants_html + "\n" + status_html + "\n" + toast_oob)


@router.post("/dashboard/partials/revoke-all-grants/{child_id}", response_class=HTMLResponse)
async def partial_revoke_all_grants(
    request: Request,
    child_id: int,
    render_domain_panel: str = Form(default="0"),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Thu hồi toàn bộ quyền mở trang web ngoại lệ, thời gian cộng thêm và chế độ mở tự do."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    prev = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    cur_block = json.loads(prev.custom_block_domains_json or "[]") if prev else []
    cur_allow = json.loads(prev.custom_allow_domains_json or "[]") if prev else []

    next_ver = (prev.version + 1) if prev else 1
    new_policy = Policy(
        child_id=child.id,
        version=next_ver,
        weekday_quota_min=prev.weekday_quota_min if prev else 90,
        weekend_quota_min=prev.weekend_quota_min if prev else 120,
        timezone_offset_min=prev.timezone_offset_min if prev else 420,
        group_budgets_json=prev.group_budgets_json if prev else default_group_budgets_json(),
        schedule_matrix_json=prev.schedule_matrix_json if prev else json.dumps([[1] * 48 for _ in range(7)]),
        app_rules_json=prev.app_rules_json if prev else "[]",
        domain_categories_json=prev.domain_categories_json if prev else "{}",
        custom_allow_domains_json="[]",
        custom_block_domains_json=json.dumps(sorted(set(cur_block))),
        enforce_safesearch=prev.enforce_safesearch if prev else True,
        block_doh=prev.block_doh if prev else True,
        pause_until=None,
        updated_by=auth.user.id,
    )
    db.add(new_policy)
    db.flush()

    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
    ).all()
    ws_cmds: list[DeviceCommand] = []
    for dev in devices:
        c_time = DeviceCommand(
            device_id=dev.id,
            command_type="ADD_TIME",
            payload_json=json.dumps(
                {
                    "revoke": True,
                    "revoke_all": True,
                    "clear_pause": True,
                    "reason": "Bố/Mẹ đã hoàn tác toàn bộ quyền và thời gian cấp thêm.",
                },
                ensure_ascii=False,
            ),
            status="pending",
            created_by=auth.user.id,
        )
        c_pol = DeviceCommand(
            device_id=dev.id,
            command_type="POLICY_UPDATED",
            payload_json=json.dumps({"version": next_ver, "revoked_all_allow_domains": len(cur_allow)}),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(c_time)
        db.add(c_pol)
        ws_cmds.extend([c_time, c_pol])

    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="revoke_all_grants",
        summary_for_child=(
            f"{auth.user.display_name} đã hoàn tác toàn bộ quyền ngoại lệ và thời gian cộng thêm, "
            f"đưa máy về lịch chuẩn (v{next_ver})."
        ),
        old_value={"version": prev.version if prev else None},
        new_value={"version": next_ver},
    )
    db.commit()

    sent_any = False
    for c in ws_cmds:
        if await ws_manager.send_command(c.device_id, c):
            c.status = "sent"
            sent_any = True
    if sent_any:
        db.commit()

    msg = f"Đã thu hồi toàn bộ quyền mở ngoại lệ & thời gian cấp thêm của {child.name} (luật v{next_ver})!"
    if render_domain_panel == "1":
        blocked_apps = sorted(
            {
                str(r.get("process_name", "")).lower()
                for r in json.loads(new_policy.app_rules_json or "[]")
                if str(r.get("action", "")).lower() == "block" and r.get("process_name")
            }
        )
        return templates.TemplateResponse(
            request,
            "partials/domain_rules_card.html",
            {
                "child": child,
                "custom_block_domains": cur_block,
                "custom_allow_domains": [],
                "blocked_apps": blocked_apps,
                "blocked_app_rules": _extract_blocked_app_rules(new_policy),
                "flash_msg": msg,
                "flash_error": False,
                "sync_schedule_inputs": True,
                "policy_version": next_ver,
            },
        )

    grants_ctx = _build_grants_summary_context(db, child, new_policy)
    grants_html = templates.get_template("partials/granted_permissions_panel.html").render(grants_ctx)
    used_min, quota_min, remaining_min, _ = _compute_today_usage_and_series(db, child, new_policy)
    bonus_min, active_pause = _compute_bonus_and_pause_state(db, child, new_policy)
    status_html = templates.get_template("partials/device_status_bar.html").render(
        {
            "active_child": child,
            "primary_device": devices[0] if devices else None,
            "used_today_min": used_min,
            "quota_today_min": quota_min,
            "remaining_today_min": remaining_min,
            "bonus_today_min": bonus_min,
            "active_pause_until": active_pause,
            "oob_status": True,
        }
    )
    toast_oob = (
        f'<div id="global-toast" hx-swap-oob="innerHTML">'
        f'{templates.get_template("partials/toast.html").render({"message": msg, "is_error": False})}'
        f"</div>"
    )
    return HTMLResponse(grants_html + "\n" + status_html + "\n" + toast_oob)


@router.post("/dashboard/partials/undo-policy/{child_id}", response_class=HTMLResponse)
async def partial_undo_policy(
    request: Request,
    child_id: int,
    target_version: int | None = Form(default=None),
    from_page: str = Form(default="overview"),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Hoàn tác chính sách về phiên bản trước đó (Overview / Schedule / Devices)."""
    child = get_owned_child(db, child_id, auth)
    try:
        new_policy, restored_ver, _ = await perform_policy_undo(
            db, request, child, auth, target_version=target_version
        )
    except HTTPException as exc:
        return templates.TemplateResponse(
            request,
            "partials/toast.html",
            {"message": str(exc.detail), "is_error": True},
            status_code=exc.status_code,
        )

    msg = (
        f"Đã hoàn tác cấu hình ({new_policy.weekday_quota_min}p ngày thường / "
        f"{new_policy.weekend_quota_min}p cuối tuần) và đồng bộ xuống máy của {child.name}!"
    )
    if from_page == "schedule":
        resp = templates.TemplateResponse(
            request,
            "partials/toast.html",
            {"message": msg, "is_error": False},
        )
        resp.headers["HX-Refresh"] = "true"
        return resp

    if from_page == "devices":
        audit_html = templates.get_template("partials/parent_audit_list.html").render(
            _build_parent_audit_context(db, child)
        )
        toast_oob = (
            f'<div id="global-toast" hx-swap-oob="innerHTML">'
            f'{templates.get_template("partials/toast.html").render({"message": msg, "is_error": False})}'
            f"</div>"
        )
        return HTMLResponse(audit_html + "\n" + toast_oob)

    grants_ctx = _build_grants_summary_context(db, child, new_policy)
    grants_html = templates.get_template("partials/granted_permissions_panel.html").render(grants_ctx)
    used_min, quota_min, remaining_min, _ = _compute_today_usage_and_series(db, child, new_policy)
    bonus_min, active_pause = _compute_bonus_and_pause_state(db, child, new_policy)
    primary_dev = db.scalar(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False)).order_by(Device.id.asc())
    )
    status_html = templates.get_template("partials/device_status_bar.html").render(
        {
            "active_child": child,
            "primary_device": primary_dev,
            "used_today_min": used_min,
            "quota_today_min": quota_min,
            "remaining_today_min": remaining_min,
            "bonus_today_min": bonus_min,
            "active_pause_until": active_pause,
            "oob_status": True,
        }
    )
    toast_oob = (
        f'<div id="global-toast" hx-swap-oob="innerHTML">'
        f'{templates.get_template("partials/toast.html").render({"message": msg, "is_error": False})}'
        f"</div>"
    )
    return HTMLResponse(grants_html + "\n" + status_html + "\n" + toast_oob)


@router.post("/dashboard/partials/reset-policy-defaults/{child_id}", response_class=HTMLResponse)
async def partial_reset_policy_defaults(
    request: Request,
    child_id: int,
    from_page: str = Form(default="schedule"),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Khôi phục toàn bộ lịch & quy tắc về cài đặt mặc định (90p/120p, gỡ web/app chặn riêng)."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    prev = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    next_ver = (prev.version + 1) if prev else 1

    new_pol = Policy(
        child_id=child.id,
        version=next_ver,
        weekday_quota_min=90,
        weekend_quota_min=120,
        schedule_matrix_json=default_schedule_matrix_json(),
        app_rules_json="[]",
        domain_categories_json=default_domain_categories_json(),
        custom_allow_domains_json="[]",
        custom_block_domains_json="[]",
        enforce_safesearch=True,
        block_doh=True,
        pause_until=None,
        updated_by=auth.user.id,
        updated_at=datetime.now(timezone.utc),
    )
    db.add(new_pol)
    db.flush()

    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="policy_reset_defaults",
        summary_for_child=(
            f"{auth.user.display_name} đã khôi phục toàn bộ lịch & quy tắc về cài đặt mặc định "
            f"(90 phút ngày thường, 120 phút cuối tuần)."
        ),
        old_value={"version": prev.version if prev else None},
        new_value={"version": next_ver, "weekday_quota_min": 90, "weekend_quota_min": 120},
    )

    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
    ).all()
    for dev in devices:
        cmd = DeviceCommand(
            device_id=dev.id,
            command_type="POLICY_UPDATED",
            payload_json=json.dumps({"version": next_ver, "reset_defaults": True}),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        db.flush()
        if await ws_manager.send_command(dev.id, cmd):
            cmd.status = "sent"
    db.commit()

    msg = f"Đã khôi phục toàn bộ lịch & quy tắc mặc định cho {child.name} và đồng bộ ngay!"
    resp = templates.TemplateResponse(
        request,
        "partials/toast.html",
        {"message": msg, "is_error": False},
    )
    if from_page == "schedule":
        resp.headers["HX-Refresh"] = "true"
    return resp


@router.post("/dashboard/partials/clear-parent-history/{child_id}", response_class=HTMLResponse)
def partial_clear_parent_history(
    request: Request,
    child_id: int,
    from_page: str = Form(default="devices"),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Xóa lịch sử nhật ký thao tác của Phụ huynh (AuditLog, lệnh cũ & lịch sử yêu cầu đã xử lý)."""
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)

    del_audit = db.execute(
        delete(AuditLog).where(
            AuditLog.child_id == child.id,
            AuditLog.parent_id == child.parent_id,
        )
    )
    dev_ids = list(db.scalars(select(Device.id).where(Device.child_id == child.id)).all())
    del_cmds = 0
    if dev_ids:
        today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        r_cmd = db.execute(
            delete(DeviceCommand).where(
                DeviceCommand.device_id.in_(dev_ids),
                DeviceCommand.status.in_(("acked", "expired")),
                (DeviceCommand.created_at < today_start)
                | DeviceCommand.command_type.notin_(("ADD_TIME", "UNLOCK_NOW")),
            )
        )
        del_cmds = int(r_cmd.rowcount or 0)

    r_req = db.execute(
        delete(ChildRequest).where(
            ChildRequest.child_id == child.id,
            ChildRequest.status != "pending",
        )
    )
    del_reqs = int(r_req.rowcount or 0)

    # Dọn các bản Policy lịch sử cũ (giữ duy nhất bản đang hiệu lực để phiên bản đồng bộ Agent vẫn tăng đơn điệu)
    latest_pol = db.scalar(
        select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc())
    )
    if latest_pol is not None:
        db.execute(
            delete(Policy).where(
                Policy.child_id == child.id,
                Policy.id != latest_pol.id,
            )
        )
    db.commit()

    msg = (
        f"Đã xóa lịch sử của phụ huynh ({int(del_audit.rowcount or 0)} nhật ký, "
        f"{del_reqs} yêu cầu đã xử lý, {del_cmds} lệnh cũ)."
    )
    if from_page == "devices":
        audit_html = templates.get_template("partials/parent_audit_list.html").render(
            _build_parent_audit_context(db, child)
        )
        toast_oob = (
            f'<div id="global-toast" hx-swap-oob="innerHTML">'
            f'{templates.get_template("partials/toast.html").render({"message": msg, "is_error": False})}'
            f"</div>"
        )
        return HTMLResponse(audit_html + "\n" + toast_oob)

    return templates.TemplateResponse(
        request, "partials/toast.html", {"message": msg, "is_error": False}
    )


def _safe_json_dict(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _extract_log_policy_version(log: AuditLog, policies_desc: list[Policy]) -> int | None:
    """Trích xuất phiên bản Policy tương ứng của dòng AuditLog (hỗ trợ cả bản ghi cũ chưa có JSON)."""
    new_val = _safe_json_dict(log.new_value_json)
    if isinstance(new_val.get("version"), int):
        return int(new_val["version"])

    act = (log.action or "").lower()
    summary = log.summary_for_child or ""
    if act == "policy_created":
        return 1
    if act == "policy_undo":
        m_apply = re.search(r"áp dụng thành bản v(\d+)", summary, flags=re.IGNORECASE)
        if m_apply:
            return int(m_apply.group(1))
        m_ver = re.search(r"bản v(\d+)", summary, flags=re.IGNORECASE)
        if m_ver:
            return int(m_ver.group(1))
    if act in ("policy_updated", "revoke_all_grants"):
        m_pol = re.search(r"(?:\(v|bản\s*#?|luật\s*v)(\d+)", summary, flags=re.IGNORECASE)
        if m_pol:
            return int(m_pol.group(1))

    if policies_desc and log.created_at is not None:
        log_ts = _as_utc(log.created_at)
        best: tuple[float, int] | None = None
        for p in policies_desc:
            if p.updated_at is None:
                continue
            diff = abs((_as_utc(p.updated_at) - log_ts).total_seconds())
            if diff <= 5.0 and (best is None or diff < best[0]):
                best = (diff, p.version)
        if best is not None:
            return best[1]
    return None


def _resolve_audit_log_undo_spec(
    child: Child, log: AuditLog, policies_desc: list[Policy]
) -> dict[str, Any]:
    """Xác định khả năng hoàn tác / áp dụng lại cho từng dòng lịch sử (Scoped Undo + chống lặp)."""
    _ = child
    policies_by_ver = {p.version: p for p in policies_desc}
    latest_pol = policies_desc[0] if policies_desc else None
    act = (log.action or "").lower()
    summary = log.summary_for_child or ""
    old_val = _safe_json_dict(log.old_value_json)
    new_val = _safe_json_dict(log.new_value_json)
    is_undone = bool(new_val.get("_undone"))

    def _pack(spec: dict[str, Any], redo_hint: str = "Áp dụng lại thao tác này") -> dict[str, Any]:
        if is_undone:
            return {
                **spec,
                "can_undo": False,
                "is_undone": True,
                "can_redo": True,
                "redo_hint": redo_hint,
            }
        return {**spec, "is_undone": False, "can_redo": False, "redo_hint": ""}

    # 1. Nhóm cấu hình Luật / Lịch tổng thể
    if act in ("policy_updated", "policy_created", "policy_undo", "policy_reset_defaults", "revoke_all_grants"):
        row_ver = _extract_log_policy_version(log, policies_desc)
        preserve_lists = act == "policy_updated"
        if row_ver is not None and latest_pol is not None:
            if row_ver == latest_pol.version:
                old_ver = old_val.get("version")
                if isinstance(old_ver, int) and old_ver in policies_by_ver and old_ver != latest_pol.version:
                    restore_ver: int | None = old_ver
                else:
                    prev_vers = [v for v in policies_by_ver if v < row_ver]
                    restore_ver = max(prev_vers) if prev_vers else None
                if restore_ver is not None:
                    return _pack(
                        {
                            "can_undo": True,
                            "kind": "restore_policy",
                            "target_version": restore_ver,
                            "redo_version": row_ver,
                            "preserve_lists": preserve_lists,
                            "is_current_policy": True,
                            "undo_hint": (
                                "Hủy thay đổi lịch & hạn mức vừa rồi (giữ nguyên danh sách web/app đang chặn)"
                                if preserve_lists
                                else "Hủy thay đổi cấu hình vừa rồi, quay về trước đó"
                            ),
                        },
                        redo_hint="Áp dụng lại cấu hình lịch & hạn mức này",
                    )
                return {"can_undo": False, "is_undone": is_undone, "can_redo": False, "is_current_policy": True, "undo_hint": ""}
            if row_ver in policies_by_ver:
                return _pack(
                    {
                        "can_undo": True,
                        "kind": "restore_policy",
                        "target_version": row_ver,
                        "redo_version": row_ver,
                        "preserve_lists": preserve_lists,
                        "is_current_policy": False,
                        "undo_hint": (
                            "Khôi phục lại mức lịch & hạn mức của bước này (giữ nguyên web/app đang chặn)"
                            if preserve_lists
                            else "Khôi phục lại cấu hình của bước này"
                        ),
                    },
                    redo_hint="Áp dụng lại cấu hình của bước này",
                )
        return {"can_undo": False, "is_undone": is_undone, "can_redo": False, "is_current_policy": False, "undo_hint": ""}

    # 2. Nhóm Chặn / Mở chặn trang web tức thời
    if act == "instant_block_domain":
        raw_dom = str(new_val.get("blocked_domain") or new_val.get("domain") or "")
        if not raw_dom:
            m = re.search(r"chặn trang web\s+([^\s,()]+)", summary, flags=re.IGNORECASE)
            raw_dom = m.group(1) if m else ""
        dom = _normalize_domain(raw_dom)
        if dom:
            return _pack(
                {"can_undo": True, "kind": "unblock_domain", "domain": dom, "undo_hint": f"Mở chặn lại {dom}"},
                redo_hint=f"Chặn lại trang web {dom}",
            )

    if act == "instant_unblock_domain":
        raw_dom = str(new_val.get("unblocked_domain") or new_val.get("domain") or "")
        if not raw_dom:
            m = re.search(r"mở chặn trang web\s+([^\s,()]+)", summary, flags=re.IGNORECASE)
            raw_dom = m.group(1) if m else ""
        dom = _normalize_domain(raw_dom)
        if dom:
            return _pack(
                {"can_undo": True, "kind": "block_domain", "domain": dom, "undo_hint": f"Chặn lại {dom}"},
                redo_hint=f"Mở chặn lại trang web {dom}",
            )

    if act == "remove_allow_domain":
        raw_dom = str(new_val.get("domain") or "")
        if not raw_dom:
            m = re.search(r"mở riêng trang\s+([^\s,()]+)", summary, flags=re.IGNORECASE)
            raw_dom = m.group(1) if m else ""
        dom = _normalize_domain(raw_dom)
        if dom:
            return _pack(
                {"can_undo": True, "kind": "allow_domain", "domain": dom, "undo_hint": f"Cho phép mở riêng lại {dom}"},
                redo_hint=f"Gỡ ngoại lệ mở riêng {dom}",
            )

    # 3. Nhóm Chặn / Mở chặn ứng dụng (.exe)
    if act in ("instant_block_app", "instant_unblock_app"):
        pname = str(new_val.get("process_name") or "").strip().lower()
        if not pname:
            m = re.search(r"ứng dụng\s+([\w.\-]+\.exe)", summary, flags=re.IGNORECASE)
            pname = m.group(1).lower() if m else ""
        if pname:
            friendly = _jinja_app_friendly(pname)
            if act == "instant_block_app":
                return _pack(
                    {
                        "can_undo": True,
                        "kind": "unblock_app",
                        "process_name": pname,
                        "sha256": str(new_val.get("sha256") or ""),
                        "undo_hint": f"Mở chặn lại {friendly}",
                    },
                    redo_hint=f"Chặn lại {friendly}",
                )
            return _pack(
                {"can_undo": True, "kind": "block_app", "process_name": pname, "undo_hint": f"Chặn lại {friendly}"},
                redo_hint=f"Mở chặn lại {friendly}",
            )

    # 4. Nhóm Cấp giờ / Thu hồi giờ / Mở tự do / Khóa & Mở khóa
    if act in ("quick_add_time", "command_add_time"):
        mins = new_val.get("minutes")
        if not isinstance(mins, int) or mins <= 0:
            m = re.search(r"(\d+)\s*phút", summary)
            mins = int(m.group(1)) if m else 15
        return _pack(
            {"can_undo": True, "kind": "revoke_minutes", "minutes": mins, "undo_hint": f"Thu hồi lại -{mins} phút"},
            redo_hint=f"Cấp lại +{mins} phút",
        )

    if act in ("revoke_time_15", "revoke_time_all", "command_revoke_time"):
        mins = new_val.get("minutes")
        if not isinstance(mins, int) or abs(mins) <= 0:
            m = re.search(r"(\d+)\s*phút", summary)
            mins = int(m.group(1)) if m else 15
        take = abs(int(mins)) or 15
        return _pack(
            {"can_undo": True, "kind": "add_minutes", "minutes": take, "undo_hint": f"Cấp lại +{take} phút"},
            redo_hint=f"Thu hồi lại -{take} phút",
        )

    if act in ("quick_pause_2h", "command_pause_2h"):
        return _pack(
            {"can_undo": True, "kind": "clear_pause", "undo_hint": "Tắt mở tự do 2 giờ (khôi phục lịch chuẩn)"},
            redo_hint="Bật lại mở tự do 2 giờ",
        )

    if act == "revoke_time_pause":
        return _pack(
            {"can_undo": True, "kind": "enable_pause_2h", "undo_hint": "Bật lại tạm mở tự do 2 giờ"},
            redo_hint="Tắt mở tự do 2 giờ",
        )

    if act in ("quick_lock_now", "command_lock_now"):
        return _pack(
            {"can_undo": True, "kind": "unlock_now", "undo_hint": "Mở khóa lại máy tính"},
            redo_hint="Khóa lại máy tính",
        )

    if act in ("quick_unlock_now", "command_unlock_now", "emergency_cancel_unlock"):
        return _pack(
            {"can_undo": True, "kind": "lock_now", "undo_hint": "Khóa lại máy tính"},
            redo_hint="Mở khóa lại máy tính",
        )

    # 5. Nhóm Duyệt yêu cầu của con
    if act == "request_approved":
        return _pack(
            {
                "can_undo": True,
                "kind": "undo_request_approved",
                "request_id": new_val.get("request_id"),
                "subject": new_val.get("subject"),
                "minutes": new_val.get("minutes"),
                "undo_hint": "Hoàn tác phê duyệt yêu cầu này",
            },
            redo_hint="",
        )

    return {"can_undo": False, "is_undone": is_undone, "can_redo": False, "is_current_policy": False, "undo_hint": ""}


def _build_parent_audit_context(db: Session, child: Child) -> dict[str, Any]:
    """Chuẩn bị dữ liệu Nhật ký lịch sử kèm trạng thái Hoàn tác / Áp dụng lại cho từng dòng."""
    audit_logs = list(
        db.scalars(
            select(AuditLog)
            .where(AuditLog.child_id == child.id)
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .limit(50)
        ).all()
    )
    policies_desc = list(
        db.scalars(
            select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc())
        ).all()
    )
    latest_pol, undo_target = compute_undo_target_policy(db, child.id)
    audit_items: list[dict[str, Any]] = []
    for log in audit_logs:
        spec = _resolve_audit_log_undo_spec(child, log, policies_desc)
        audit_items.append(
            {
                "log": log,
                "can_undo": bool(spec.get("can_undo")),
                "is_undone": bool(spec.get("is_undone")),
                "can_redo": bool(spec.get("can_redo") and spec.get("redo_hint")),
                "is_current_policy": bool(spec.get("is_current_policy")),
                "undo_hint": str(spec.get("undo_hint") or "Hoàn tác mục này"),
                "redo_hint": str(spec.get("redo_hint") or "Áp dụng lại thao tác này"),
            }
        )
    return {
        "active_child": child,
        "audit_logs": audit_logs,
        "audit_items": audit_items,
        "undo_target_version": undo_target.version if undo_target else None,
        "undo_target_desc": _describe_policy_undo(latest_pol, undo_target),
        "current_policy_version": policies_desc[0].version if policies_desc else 1,
    }


def _mark_audit_log_undone(db: Session, log: AuditLog, undone: bool) -> None:
    """Đánh dấu trạng thái đã hoàn tác (chống bấm hoàn tác lặp 2 lần)."""
    meta = _safe_json_dict(log.new_value_json)
    meta["_undone"] = bool(undone)
    log.new_value_json = json.dumps(meta, ensure_ascii=False)
    db.add(log)
    db.commit()


@router.post("/dashboard/partials/undo-audit-log/{log_id}", response_class=HTMLResponse)
async def partial_undo_audit_log(
    request: Request,
    log_id: int,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Hoàn tác bất kỳ dòng lịch sử nào trong Nhật ký của Phụ huynh (kế bên nút Xóa)."""
    assert auth.user is not None
    log = db.get(AuditLog, log_id)
    if log is None or log.child_id is None or (auth.role != "admin" and log.parent_id != auth.user.id):
        raise HTTPException(status_code=404, detail="Không tìm thấy mục nhật ký.")

    child = get_owned_child(db, log.child_id, auth)
    policies_desc = list(
        db.scalars(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc())).all()
    )
    spec = _resolve_audit_log_undo_spec(child, log, policies_desc)
    if spec.get("is_undone"):
        audit_html = templates.get_template("partials/parent_audit_list.html").render(
            _build_parent_audit_context(db, child)
        )
        toast_oob = (
            f'<div id="global-toast" hx-swap-oob="innerHTML">'
            f'{templates.get_template("partials/toast.html").render({"message": "Thao tác này đã được hoàn tác trước đó.", "is_error": True})}'
            f"</div>"
        )
        return HTMLResponse(audit_html + "\n" + toast_oob)
    if not spec.get("can_undo"):
        audit_html = templates.get_template("partials/parent_audit_list.html").render(
            _build_parent_audit_context(db, child)
        )
        toast_oob = (
            f'<div id="global-toast" hx-swap-oob="innerHTML">'
            f'{templates.get_template("partials/toast.html").render({"message": "Mục lịch sử này không thể hoàn tác thêm.", "is_error": True})}'
            f"</div>"
        )
        return HTMLResponse(audit_html + "\n" + toast_oob)

    kind = spec["kind"]
    msg = "Đã hoàn tác thành công!"
    is_err = False

    try:
        if kind == "restore_policy":
            target_ver = int(spec["target_version"])
            scoped = bool(spec.get("preserve_lists"))
            new_pol, restored_ver, _ = await perform_policy_undo(
                db, request, child, auth, target_version=target_ver, preserve_lists=scoped
            )
            scope_note = " (giữ nguyên danh sách web/app đang chặn)" if scoped else ""
            msg = (
                f"Đã hoàn tác về cấu hình Luật v{restored_ver} "
                f"({new_pol.weekday_quota_min}p ngày thường / {new_pol.weekend_quota_min}p cuối tuần){scope_note}!"
            )

        elif kind in ("unblock_domain", "allow_domain"):
            dom = str(spec["domain"])
            prev = policies_desc[0] if policies_desc else None
            cur_block = json.loads(prev.custom_block_domains_json or "[]") if prev else []
            cur_allow = json.loads(prev.custom_allow_domains_json or "[]") if prev else []
            primary_dom = _canonical_primary_domain(dom)
            companions = _related_companion_set(primary_dom) | {dom}
            new_block = sorted(
                d for d in cur_block if d not in companions and not d.endswith("." + primary_dom)
            )
            need_allow = (kind == "allow_domain") or (_blocked_category_for_domain(primary_dom, prev) is not None)
            new_allow = sorted(set(cur_allow) | {primary_dom}) if need_allow else sorted(cur_allow)
            new_pol = await _publish_policy_change(
                db,
                request,
                child,
                auth,
                custom_allow=new_allow,
                custom_block=new_block,
                action="instant_unblock_domain",
                summary_for_child=f"{auth.user.display_name} đã hoàn tác chặn, mở lại trang web {primary_dom} cho em.",
                ws_payload_extra={"unblocked_domain": primary_dom},
            )
            msg = f"Đã hoàn tác: mở chặn trang web {primary_dom} (luật v{new_pol.version})!"

        elif kind == "block_domain":
            dom = str(spec["domain"])
            if dom in NT6_PERMANENT_ALLOWLIST or any(dom.endswith("." + nt6) for nt6 in NT6_PERMANENT_ALLOWLIST):
                msg = f"NT6: Không thể chặn trang an toàn vĩnh viễn ({dom})."
                is_err = True
            else:
                prev = policies_desc[0] if policies_desc else None
                cur_block = json.loads(prev.custom_block_domains_json or "[]") if prev else []
                cur_allow = json.loads(prev.custom_allow_domains_json or "[]") if prev else []
                primary_dom = _canonical_primary_domain(dom)
                related = _related_companion_set(dom) | {dom, primary_dom}
                new_allow = sorted(
                    d for d in cur_allow if d not in related and not d.endswith("." + primary_dom)
                )
                new_block = sorted(set(cur_block) | {primary_dom})
                new_pol = await _publish_policy_change(
                    db,
                    request,
                    child,
                    auth,
                    custom_allow=new_allow,
                    custom_block=new_block,
                    action="instant_block_domain",
                    summary_for_child=f"{auth.user.display_name} đã hoàn tác mở chặn, tạm chặn lại trang web {primary_dom}.",
                    ws_payload_extra={"blocked_domain": primary_dom},
                )
                msg = f"Đã hoàn tác: chặn lại trang web {primary_dom} (luật v{new_pol.version})!"

        elif kind in ("unblock_app", "block_app"):
            pname = str(spec["process_name"]).lower()
            prev = policies_desc[0] if policies_desc else None
            next_ver = (prev.version + 1) if prev else 1
            rules = [
                r
                for r in (json.loads(prev.app_rules_json or "[]") if prev else [])
                if str(r.get("process_name", "")).lower() != pname
            ]
            if kind == "block_app" and pname not in PROTECTED_APP_NAMES:
                rules.append({"process_name": pname, "action": "block", "label": pname})
            new_pol = Policy(
                child_id=child.id,
                version=next_ver,
                weekday_quota_min=prev.weekday_quota_min if prev else 90,
                weekend_quota_min=prev.weekend_quota_min if prev else 120,
                schedule_matrix_json=prev.schedule_matrix_json if prev else json.dumps([[1] * 48 for _ in range(7)]),
                app_rules_json=json.dumps(rules, ensure_ascii=False),
                domain_categories_json=prev.domain_categories_json if prev else "{}",
                custom_allow_domains_json=prev.custom_allow_domains_json if prev else "[]",
                custom_block_domains_json=prev.custom_block_domains_json if prev else "[]",
                enforce_safesearch=prev.enforce_safesearch if prev else True,
                block_doh=prev.block_doh if prev else True,
                pause_until=prev.pause_until if prev else None,
                updated_by=auth.user.id,
            )
            db.add(new_pol)
            db.flush()
            record_audit_log(
                db,
                parent_id=child.parent_id,
                child_id=child.id,
                actor_name=auth.user.display_name,
                actor_role=auth.role,
                actor_ip=get_client_ip(request),
                action="instant_unblock_app" if kind == "unblock_app" else "instant_block_app",
                summary_for_child=(
                    f"{auth.user.display_name} đã hoàn tác, cho phép mở lại ứng dụng {pname} trên máy của em."
                    if kind == "unblock_app"
                    else f"{auth.user.display_name} đã hoàn tác, tạm dừng lại ứng dụng {pname} trên máy của em."
                ),
                old_value={"version": prev.version if prev else None},
                new_value={"version": next_ver, "process_name": pname},
            )
            devices = db.scalars(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))).all()
            for dev in devices:
                cmd = DeviceCommand(
                    device_id=dev.id,
                    command_type="POLICY_UPDATED",
                    payload_json=json.dumps({"version": next_ver}),
                    status="pending",
                    created_by=auth.user.id,
                )
                db.add(cmd)
                db.flush()
                if await ws_manager.send_command(dev.id, cmd):
                    cmd.status = "sent"
            db.commit()
            msg = (
                f"Đã hoàn tác: mở chặn ứng dụng {pname} (luật v{next_ver})!"
                if kind == "unblock_app"
                else f"Đã hoàn tác: chặn lại ứng dụng {pname} (luật v{next_ver})!"
            )

        elif kind in ("revoke_minutes", "add_minutes", "clear_pause", "enable_pause_2h", "unlock_now", "lock_now"):
            devices = list(
                db.scalars(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))).all()
            )
            latest_pol = policies_desc[0] if policies_desc else None
            now = datetime.now(timezone.utc)
            ws_cmds: list[DeviceCommand] = []

            if kind == "revoke_minutes":
                take = max(1, int(spec.get("minutes") or 15))
                cmd_type = "ADD_TIME"
                cmd_payload: dict[str, Any] = {
                    "revoke": True,
                    "minutes": -take,
                    "clear_pause": False,
                    "reason": f"Bố/Mẹ đã hoàn tác {take} phút cộng thêm.",
                }
                act_name = "revoke_time_15"
                sum_child = f"{auth.user.display_name} đã hoàn tác {take} phút cộng thêm hôm nay."
                msg = f"Đã hoàn tác -{take} phút cộng thêm của {child.name}!"
                new_meta: dict[str, Any] = {"mode": "15", "minutes": take}
            elif kind == "add_minutes":
                give = max(1, int(spec.get("minutes") or 15))
                cmd_type = "ADD_TIME"
                cmd_payload = {"minutes": give, "reason": f"Bố/Mẹ hoàn tác thu hồi, cấp lại {give} phút dùng máy."}
                act_name = "quick_add_time"
                sum_child = cmd_payload["reason"]
                msg = f"Đã hoàn tác: cấp lại +{give} phút cho {child.name}!"
                new_meta = {"command_type": "ADD_TIME", "minutes": give}
            elif kind == "clear_pause":
                if latest_pol is not None:
                    latest_pol.pause_until = None
                cmd_type = "ADD_TIME"
                cmd_payload = {
                    "revoke": True,
                    "minutes": 0,
                    "revoke_all": False,
                    "clear_pause": True,
                    "reason": "Bố/Mẹ đã tắt chế độ tạm mở tự do, khôi phục lịch chuẩn.",
                }
                act_name = "revoke_time_pause"
                sum_child = f"{auth.user.display_name} đã hoàn tác chế độ mở tự do 2 giờ, khôi phục lịch chuẩn."
                msg = f"Đã hoàn tác: tắt chế độ mở tự do tạm thời của {child.name}!"
                new_meta = {"mode": "pause", "minutes": 0}
            elif kind == "enable_pause_2h":
                pause_until = now + timedelta(hours=2)
                if latest_pol is not None:
                    latest_pol.pause_until = pause_until
                for d in devices:
                    d.status = "online"
                cmd_type = "UNLOCK_NOW"
                cmd_payload = {
                    "pause_until": pause_until.isoformat(),
                    "reason": "Bố/Mẹ đã bật lại chế độ tạm mở tự do 2 giờ.",
                }
                act_name = "quick_pause_2h"
                sum_child = cmd_payload["reason"]
                msg = f"Đã hoàn tác: bật lại chế độ mở tự do 2 giờ cho {child.name}!"
                new_meta = {"command_type": "PAUSE_2H"}
            elif kind == "unlock_now":
                for d in devices:
                    d.status = "online"
                cmd_type = "UNLOCK_NOW"
                cmd_payload = {"reason": "Bố/Mẹ đã hoàn tác lệnh khóa, mở lại máy tính cho em."}
                act_name = "quick_unlock_now"
                sum_child = cmd_payload["reason"]
                msg = f"Đã hoàn tác lệnh khóa: gửi lệnh Mở khóa tới máy của {child.name}!"
                new_meta = {"command_type": "UNLOCK_NOW"}
            else:
                for d in devices:
                    d.status = "locked"
                if latest_pol is not None:
                    latest_pol.pause_until = None
                cmd_type = "LOCK_NOW"
                cmd_payload = {"reason": "Bố/Mẹ đã hoàn tác lệnh mở khóa, tạm khóa máy lại.", "grace_seconds": 60}
                act_name = "quick_lock_now"
                sum_child = cmd_payload["reason"]
                msg = f"Đã hoàn tác lệnh mở khóa: gửi lệnh Khóa máy tới {child.name}!"
                new_meta = {"command_type": "LOCK_NOW"}

            for dev in devices:
                c = DeviceCommand(
                    device_id=dev.id,
                    command_type=cmd_type,
                    payload_json=json.dumps(cmd_payload, ensure_ascii=False),
                    status="pending",
                    created_by=auth.user.id,
                )
                db.add(c)
                ws_cmds.append(c)

            record_audit_log(
                db,
                parent_id=child.parent_id,
                child_id=child.id,
                actor_name=auth.user.display_name,
                actor_role=auth.role,
                actor_ip=get_client_ip(request),
                action=act_name,
                summary_for_child=sum_child,
                new_value=new_meta,
            )
            db.commit()
            sent_any = False
            for c in ws_cmds:
                if await ws_manager.send_command(c.device_id, c):
                    c.status = "sent"
                    sent_any = True
            if sent_any:
                db.commit()

        elif kind == "undo_request_approved":
            req_id = spec.get("request_id")
            target_req = db.get(ChildRequest, int(req_id)) if isinstance(req_id, int) else None
            if target_req is None:
                target_req = db.scalar(
                    select(ChildRequest)
                    .where(ChildRequest.child_id == child.id, ChildRequest.status == "approved")
                    .order_by(ChildRequest.resolved_at.desc(), ChildRequest.id.desc())
                )
            if target_req is not None and target_req.status == "approved":
                undone = await undo_child_request(
                    request_id=target_req.id, request=request, auth=auth, db=db
                )
                msg = (
                    f"Đã hoàn tác {undone.requested_minutes or 15} phút cộng thêm từ yêu cầu của {child.name}!"
                    if undone.request_type == "extra_time"
                    else f"Đã hoàn tác quyền mở khóa {undone.subject} của {child.name}!"
                )
            else:
                msg = "Yêu cầu này đã được hoàn tác hoặc không còn hiệu lực."
                is_err = True

    except HTTPException as exc:
        msg = str(exc.detail)
        is_err = True

    if not is_err:
        _mark_audit_log_undone(db, log, True)

    audit_html = templates.get_template("partials/parent_audit_list.html").render(
        _build_parent_audit_context(db, child)
    )
    toast_oob = (
        f'<div id="global-toast" hx-swap-oob="innerHTML">'
        f'{templates.get_template("partials/toast.html").render({"message": msg, "is_error": is_err})}'
        f"</div>"
    )
    return HTMLResponse(audit_html + "\n" + toast_oob)


@router.post("/dashboard/partials/redo-audit-log/{log_id}", response_class=HTMLResponse)
async def partial_redo_audit_log(
    request: Request,
    log_id: int,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Áp dụng lại (Redo) một dòng lịch sử đã bị hoàn tác trước đó."""
    assert auth.user is not None
    log = db.get(AuditLog, log_id)
    if log is None or log.child_id is None or (auth.role != "admin" and log.parent_id != auth.user.id):
        raise HTTPException(status_code=404, detail="Không tìm thấy mục nhật ký.")

    child = get_owned_child(db, log.child_id, auth)
    policies_desc = list(
        db.scalars(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc())).all()
    )
    spec = _resolve_audit_log_undo_spec(child, log, policies_desc)
    if not spec.get("is_undone") or not spec.get("can_redo"):
        audit_html = templates.get_template("partials/parent_audit_list.html").render(
            _build_parent_audit_context(db, child)
        )
        toast_oob = (
            f'<div id="global-toast" hx-swap-oob="innerHTML">'
            f'{templates.get_template("partials/toast.html").render({"message": "Mục này chưa bị hoàn tác hoặc không hỗ trợ áp dụng lại.", "is_error": True})}'
            f"</div>"
        )
        return HTMLResponse(audit_html + "\n" + toast_oob)

    kind = spec["kind"]
    msg = "Đã áp dụng lại thành công!"
    is_err = False
    try:
        if kind == "restore_policy":
            redo_ver = int(spec.get("redo_version") or spec["target_version"])
            scoped = bool(spec.get("preserve_lists"))
            new_pol, _, _ = await perform_policy_undo(
                db, request, child, auth, target_version=redo_ver, preserve_lists=scoped
            )
            msg = (
                f"Đã áp dụng lại cấu hình ({new_pol.weekday_quota_min}p ngày thường / "
                f"{new_pol.weekend_quota_min}p cuối tuần)!"
            )
        elif kind == "unblock_domain":
            # Gốc là instant_block_domain -> áp dụng lại = chặn lại
            dom = str(spec["domain"])
            prev = policies_desc[0] if policies_desc else None
            cur_block = json.loads(prev.custom_block_domains_json or "[]") if prev else []
            cur_allow = json.loads(prev.custom_allow_domains_json or "[]") if prev else []
            primary_dom = _canonical_primary_domain(dom)
            related = _related_companion_set(dom) | {dom, primary_dom}
            new_allow = sorted(d for d in cur_allow if d not in related and not d.endswith("." + primary_dom))
            new_block = sorted(set(cur_block) | {primary_dom})
            await _publish_policy_change(
                db,
                request,
                child,
                auth,
                custom_allow=new_allow,
                custom_block=new_block,
                action="instant_block_domain",
                summary_for_child=f"{auth.user.display_name} đã áp dụng lại chặn trang web {primary_dom}.",
                ws_payload_extra={"blocked_domain": primary_dom},
            )
            msg = f"Đã áp dụng lại: chặn trang web {primary_dom}!"
        elif kind in ("block_domain", "allow_domain"):
            dom = str(spec["domain"])
            prev = policies_desc[0] if policies_desc else None
            cur_block = json.loads(prev.custom_block_domains_json or "[]") if prev else []
            cur_allow = json.loads(prev.custom_allow_domains_json or "[]") if prev else []
            primary_dom = _canonical_primary_domain(dom)
            companions = _related_companion_set(primary_dom) | {dom}
            if kind == "block_domain":
                # Gốc là instant_unblock_domain -> áp dụng lại = mở chặn lại
                new_block = sorted(d for d in cur_block if d not in companions and not d.endswith("." + primary_dom))
                need_allow = _blocked_category_for_domain(primary_dom, prev) is not None
                new_allow = sorted(set(cur_allow) | {primary_dom}) if need_allow else sorted(cur_allow)
                await _publish_policy_change(
                    db,
                    request,
                    child,
                    auth,
                    custom_allow=new_allow,
                    custom_block=new_block,
                    action="instant_unblock_domain",
                    summary_for_child=f"{auth.user.display_name} đã áp dụng lại mở chặn trang web {primary_dom}.",
                    ws_payload_extra={"unblocked_domain": primary_dom},
                )
                msg = f"Đã áp dụng lại: mở chặn trang web {primary_dom}!"
            else:
                # Gốc là remove_allow_domain -> áp dụng lại = gỡ khỏi danh sách cho phép
                new_allow = sorted(d for d in cur_allow if d not in companions and not d.endswith("." + primary_dom))
                await _publish_policy_change(
                    db,
                    request,
                    child,
                    auth,
                    custom_allow=new_allow,
                    custom_block=sorted(cur_block),
                    action="remove_allow_domain",
                    summary_for_child=f"{auth.user.display_name} đã áp dụng lại việc gỡ mở riêng trang {primary_dom}.",
                    ws_payload_extra={"domain": primary_dom},
                )
                msg = f"Đã áp dụng lại: gỡ ngoại lệ mở riêng {primary_dom}!"
        elif kind in ("unblock_app", "block_app"):
            pname = str(spec["process_name"]).lower()
            sha_val = str(spec.get("sha256") or "").strip().lower()
            prev = policies_desc[0] if policies_desc else None
            next_ver = (prev.version + 1) if prev else 1
            rules = [
                r
                for r in (json.loads(prev.app_rules_json or "[]") if prev else [])
                if str(r.get("process_name", "")).lower() != pname
            ]
            reblock = kind == "unblock_app"  # gốc là instant_block_app -> áp dụng lại = chặn lại
            if reblock and pname not in PROTECTED_APP_NAMES:
                rule_obj: dict[str, Any] = {"process_name": pname, "action": "block", "label": _jinja_app_friendly(pname)}
                if sha_val:
                    rule_obj["sha256"] = sha_val
                rules.append(rule_obj)
            new_pol = Policy(
                child_id=child.id,
                version=next_ver,
                weekday_quota_min=prev.weekday_quota_min if prev else 90,
                weekend_quota_min=prev.weekend_quota_min if prev else 120,
                schedule_matrix_json=prev.schedule_matrix_json if prev else default_schedule_matrix_json(),
                app_rules_json=json.dumps(rules, ensure_ascii=False),
                domain_categories_json=prev.domain_categories_json if prev else default_domain_categories_json(),
                custom_allow_domains_json=prev.custom_allow_domains_json if prev else "[]",
                custom_block_domains_json=prev.custom_block_domains_json if prev else "[]",
                enforce_safesearch=prev.enforce_safesearch if prev else True,
                block_doh=prev.block_doh if prev else True,
                pause_until=prev.pause_until if prev else None,
                updated_by=auth.user.id,
            )
            db.add(new_pol)
            db.flush()
            friendly = _jinja_app_friendly(pname)
            record_audit_log(
                db,
                parent_id=child.parent_id,
                child_id=child.id,
                actor_name=auth.user.display_name,
                actor_role=auth.role,
                actor_ip=get_client_ip(request),
                action="instant_block_app" if reblock else "instant_unblock_app",
                summary_for_child=(
                    f"{auth.user.display_name} đã áp dụng lại chặn ứng dụng {friendly} ({pname})."
                    if reblock
                    else f"{auth.user.display_name} đã áp dụng lại mở chặn ứng dụng {friendly} ({pname})."
                ),
                old_value={"version": prev.version if prev else None},
                new_value={"version": next_ver, "process_name": pname, "sha256": sha_val or None},
            )
            devices = db.scalars(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))).all()
            for dev in devices:
                cmd = DeviceCommand(
                    device_id=dev.id,
                    command_type="POLICY_UPDATED",
                    payload_json=json.dumps({"version": next_ver}),
                    status="pending",
                    created_by=auth.user.id,
                )
                db.add(cmd)
                db.flush()
                if await ws_manager.send_command(dev.id, cmd):
                    cmd.status = "sent"
            db.commit()
            msg = f"Đã áp dụng lại: {'chặn' if reblock else 'mở chặn'} {friendly}!"
        elif kind in ("revoke_minutes", "add_minutes", "clear_pause", "enable_pause_2h", "unlock_now", "lock_now"):
            devices = list(
                db.scalars(select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))).all()
            )
            latest_pol = policies_desc[0] if policies_desc else None
            now = datetime.now(timezone.utc)
            ws_cmds: list[DeviceCommand] = []
            if kind == "revoke_minutes":
                give = max(1, int(spec.get("minutes") or 15))
                cmd_type = "ADD_TIME"
                cmd_payload: dict[str, Any] = {"minutes": give, "reason": f"Bố/Mẹ áp dụng lại +{give} phút dùng máy."}
                act_name = "quick_add_time"
                sum_child = cmd_payload["reason"]
                msg = f"Đã áp dụng lại +{give} phút cho {child.name}!"
                new_meta: dict[str, Any] = {"command_type": "ADD_TIME", "minutes": give}
            elif kind == "add_minutes":
                take = max(1, int(spec.get("minutes") or 15))
                cmd_type = "ADD_TIME"
                cmd_payload = {"revoke": True, "minutes": -take, "clear_pause": False, "reason": f"Bố/Mẹ áp dụng lại thu hồi -{take} phút."}
                act_name = "revoke_time_15"
                sum_child = cmd_payload["reason"]
                msg = f"Đã áp dụng lại thu hồi -{take} phút của {child.name}!"
                new_meta = {"mode": "15", "minutes": take}
            elif kind == "clear_pause":
                pause_until = now + timedelta(hours=2)
                if latest_pol is not None:
                    latest_pol.pause_until = pause_until
                for d in devices:
                    d.status = "online"
                cmd_type = "UNLOCK_NOW"
                cmd_payload = {"pause_until": pause_until.isoformat(), "reason": "Bố/Mẹ áp dụng lại chế độ tự do 2 giờ."}
                act_name = "quick_pause_2h"
                sum_child = cmd_payload["reason"]
                msg = f"Đã áp dụng lại mở tự do 2 giờ cho {child.name}!"
                new_meta = {"command_type": "PAUSE_2H"}
            elif kind == "enable_pause_2h":
                if latest_pol is not None:
                    latest_pol.pause_until = None
                cmd_type = "ADD_TIME"
                cmd_payload = {"revoke": True, "minutes": 0, "revoke_all": False, "clear_pause": True, "reason": "Bố/Mẹ áp dụng lại tắt tự do 2 giờ."}
                act_name = "revoke_time_pause"
                sum_child = cmd_payload["reason"]
                msg = f"Đã áp dụng lại tắt mở tự do cho {child.name}!"
                new_meta = {"mode": "pause", "minutes": 0}
            elif kind == "unlock_now":
                for d in devices:
                    d.status = "locked"
                if latest_pol is not None:
                    latest_pol.pause_until = None
                cmd_type = "LOCK_NOW"
                cmd_payload = {"reason": "Bố/Mẹ áp dụng lại lệnh khóa máy.", "grace_seconds": 60}
                act_name = "quick_lock_now"
                sum_child = cmd_payload["reason"]
                msg = f"Đã áp dụng lại lệnh khóa máy cho {child.name}!"
                new_meta = {"command_type": "LOCK_NOW"}
            else:
                for d in devices:
                    d.status = "online"
                cmd_type = "UNLOCK_NOW"
                cmd_payload = {"reason": "Bố/Mẹ áp dụng lại lệnh mở khóa máy."}
                act_name = "quick_unlock_now"
                sum_child = cmd_payload["reason"]
                msg = f"Đã áp dụng lại lệnh mở khóa cho {child.name}!"
                new_meta = {"command_type": "UNLOCK_NOW"}

            for dev in devices:
                c = DeviceCommand(
                    device_id=dev.id,
                    command_type=cmd_type,
                    payload_json=json.dumps(cmd_payload, ensure_ascii=False),
                    status="pending",
                    created_by=auth.user.id,
                )
                db.add(c)
                ws_cmds.append(c)
            record_audit_log(
                db,
                parent_id=child.parent_id,
                child_id=child.id,
                actor_name=auth.user.display_name,
                actor_role=auth.role,
                actor_ip=get_client_ip(request),
                action=act_name,
                summary_for_child=sum_child,
                new_value=new_meta,
            )
            db.commit()
            sent_any = False
            for c in ws_cmds:
                if await ws_manager.send_command(c.device_id, c):
                    c.status = "sent"
                    sent_any = True
            if sent_any:
                db.commit()
    except HTTPException as exc:
        msg = str(exc.detail)
        is_err = True

    if not is_err:
        _mark_audit_log_undone(db, log, False)

    audit_html = templates.get_template("partials/parent_audit_list.html").render(
        _build_parent_audit_context(db, child)
    )
    toast_oob = (
        f'<div id="global-toast" hx-swap-oob="innerHTML">'
        f'{templates.get_template("partials/toast.html").render({"message": msg, "is_error": is_err})}'
        f"</div>"
    )
    return HTMLResponse(audit_html + "\n" + toast_oob)


@router.post("/dashboard/partials/delete-audit-log/{log_id}", response_class=HTMLResponse)
def partial_delete_audit_log(
    request: Request,
    log_id: int,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Xóa từng dòng nhật ký lịch sử riêng lẻ của Phụ huynh."""
    assert auth.user is not None
    log = db.get(AuditLog, log_id)
    if log is None or (auth.role != "admin" and log.parent_id != auth.user.id):
        raise HTTPException(status_code=404, detail="Không tìm thấy mục nhật ký.")
    child_id = log.child_id
    db.delete(log)
    db.commit()

    if child_id is not None:
        child = get_owned_child(db, child_id, auth)
        audit_html = templates.get_template("partials/parent_audit_list.html").render(
            _build_parent_audit_context(db, child)
        )
        toast_oob = (
            f'<div id="global-toast" hx-swap-oob="innerHTML">'
            f'{templates.get_template("partials/toast.html").render({"message": "Đã xóa 1 mục khỏi lịch sử nhật ký.", "is_error": False})}'
            f"</div>"
        )
        return HTMLResponse(audit_html + "\n" + toast_oob)

    return templates.TemplateResponse(
        request, "partials/toast.html", {"message": "Đã xóa 1 mục khỏi lịch sử nhật ký.", "is_error": False}
    )


@router.post("/dashboard/partials/policy/{child_id}", response_class=HTMLResponse)
async def partial_save_policy(
    request: Request,
    child_id: int,
    weekday_quota_min: int = Form(...),
    weekend_quota_min: int = Form(...),
    schedule_matrix_json: str = Form(...),
    enforce_safesearch: str | None = Form(default=None),
    block_doh: str | None = Form(default=None),
    custom_block_domains_text: str | None = Form(default=None),
    custom_allow_domains_text: str | None = Form(default=None),
    note_for_child: str = Form(default=""),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    form_data = await request.form()

    # Xác thực ma trận 7x48
    try:
        matrix = json.loads(schedule_matrix_json)
        if len(matrix) != 7 or any(len(r) != 48 for r in matrix):
            raise ValueError("Ma trận lịch phải có đúng kích thước 7×48.")
    except Exception as exc:
        return templates.TemplateResponse(
            request,
            "partials/toast.html",
            {"message": f"Lịch tuần không hợp lệ: {exc}", "is_error": True},
            status_code=400,
        )

    categories: dict[str, str] = {}
    for cat in VALID_DOMAIN_CATEGORIES:
        val = str(form_data.get(f"cat_{cat}", "allow"))
        categories[cat] = val if val in ("allow", "block", "budget") else "allow"

    prev = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    next_ver = (prev.version + 1) if prev else 1

    def _parse_domains(raw: str | None, fallback_json: str) -> list[str]:
        if raw is None:
            return json.loads(fallback_json or "[]")
        parts = [_normalize_domain(p) for p in raw.replace("\n", ",").split(",")]
        return sorted({p for p in parts if p})

    custom_allow = _parse_domains(
        custom_allow_domains_text, prev.custom_allow_domains_json if prev else "[]"
    )
    custom_block = [
        d
        for d in _parse_domains(
            custom_block_domains_text, prev.custom_block_domains_json if prev else "[]"
        )
        if d not in NT6_PERMANENT_ALLOWLIST and not any(d.endswith("." + nt6) for nt6 in NT6_PERMANENT_ALLOWLIST)
    ]
    # Nếu phụ huynh đưa vào danh sách chặn thì loại khỏi danh sách cho phép để chặn có hiệu lực
    custom_allow = [d for d in custom_allow if d not in set(custom_block)]

    new_policy = Policy(
        child_id=child.id,
        version=next_ver,
        weekday_quota_min=max(0, min(600, weekday_quota_min)),
        weekend_quota_min=max(0, min(600, weekend_quota_min)),
        timezone_offset_min=max(
            -720,
            min(
                840,
                int(form_data.get("timezone_offset_min") or (prev.timezone_offset_min if prev else 420)),
            ),
        ),
        group_budgets_json=json.dumps(
            {
                "education": max(
                    0,
                    min(
                        1440,
                        int(
                            form_data.get("gb_education")
                            if form_data.get("gb_education") is not None
                            else _parse_group_budgets(prev)["education"]
                        ),
                    ),
                ),
                "games": max(
                    0,
                    min(
                        1440,
                        int(
                            form_data.get("gb_games")
                            if form_data.get("gb_games") is not None
                            else _parse_group_budgets(prev)["games"]
                        ),
                    ),
                ),
                "entertainment": max(
                    0,
                    min(
                        1440,
                        int(
                            form_data.get("gb_entertainment")
                            if form_data.get("gb_entertainment") is not None
                            else _parse_group_budgets(prev)["entertainment"]
                        ),
                    ),
                ),
                "social": max(
                    0,
                    min(
                        1440,
                        int(
                            form_data.get("gb_social")
                            if form_data.get("gb_social") is not None
                            else _parse_group_budgets(prev)["social"]
                        ),
                    ),
                ),
            }
        ),
        schedule_matrix_json=json.dumps(matrix),
        app_rules_json=prev.app_rules_json if prev else "[]",
        domain_categories_json=json.dumps(categories),
        custom_allow_domains_json=json.dumps(custom_allow),
        custom_block_domains_json=json.dumps(custom_block),
        enforce_safesearch=bool(enforce_safesearch),
        block_doh=bool(block_doh),
        pause_until=prev.pause_until if prev else None,
        updated_by=auth.user.id,
    )
    db.add(new_policy)
    db.flush()

    summary = note_for_child.strip() or (
        f"{auth.user.display_name} đã cập nhật lịch & hạn mức (v{next_ver}): "
        f"{new_policy.weekday_quota_min} phút ngày thường, {new_policy.weekend_quota_min} phút cuối tuần."
    )
    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="policy_updated",
        summary_for_child=summary,
        old_value={"version": prev.version if prev else None},
        new_value={
            "version": next_ver,
            "weekday_quota_min": new_policy.weekday_quota_min,
            "weekend_quota_min": new_policy.weekend_quota_min,
        },
    )

    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
    ).all()
    for dev in devices:
        cmd = DeviceCommand(
            device_id=dev.id,
            command_type="POLICY_UPDATED",
            payload_json=json.dumps({"version": next_ver}),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        db.flush()
        if await ws_manager.send_command(dev.id, cmd):
            cmd.status = "sent"

    db.commit()
    latest_pol, undo_target = compute_undo_target_policy(db, child.id)
    toast_html = templates.get_template("partials/toast.html").render(
        {
            "message": (
                f"Đã lưu hạn mức & lịch ({new_policy.weekday_quota_min}p ngày thường / "
                f"{new_policy.weekend_quota_min}p cuối tuần) và đồng bộ xuống máy của {child.name}!"
            ),
            "is_error": False,
        }
    )
    panel_html = templates.get_template("partials/domain_rules_card.html").render(
        {
            "child": child,
            "custom_block_domains": custom_block,
            "custom_allow_domains": custom_allow,
            "blocked_apps": _extract_blocked_apps(new_policy),
            "blocked_app_rules": _extract_blocked_app_rules(new_policy),
            "oob_panel": True,
            "sync_schedule_inputs": True,
            "policy_version": next_ver,
            "policy_updated_at": new_policy.updated_at,
            "undo_target_version": undo_target.version if undo_target else None,
            "undo_target_desc": _describe_policy_undo(latest_pol, undo_target),
        }
    )
    return HTMLResponse(toast_html + "\n" + panel_html)


@router.post("/dashboard/partials/enroll-code", response_class=HTMLResponse)
def partial_enroll_code(
    request: Request,
    child_id: int = Form(...),
    consent_confirmed: str | None = Form(default=None),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    if not consent_confirmed:
        return templates.TemplateResponse(
            request,
            "partials/toast.html",
            {"message": "Vui lòng đánh dấu đồng ý theo Nghị định 13/2023/NĐ-CP.", "is_error": True},
            status_code=400,
        )
    child = get_owned_child(db, child_id, auth)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=PAIRING_CODE_TTL_MINUTES)
    code = generate_pairing_code()
    while db.get(PairingCode, code) is not None:
        code = generate_pairing_code()

    db.add(
        PairingCode(
            code=code,
            parent_id=child.parent_id,
            child_id=child.id,
            consent_confirmed=True,
            consent_ip=get_client_ip(request),
            expires_at=expires_at,
        )
    )
    db.commit()
    return templates.TemplateResponse(
        request,
        "partials/pairing_code_card.html",
        {"code": code, "expires_at": expires_at},
    )


@router.post("/dashboard/partials/wipe/{child_id}", response_class=HTMLResponse)
async def partial_wipe_child_data(
    request: Request,
    child_id: int,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    del_ev = db.execute(delete(Event).where(Event.child_id == child.id))
    del_req = db.execute(delete(ChildRequest).where(ChildRequest.child_id == child.id))

    devices = db.scalars(
        select(Device).where(Device.child_id == child.id, Device.is_revoked.is_(False))
    ).all()
    for dev in devices:
        LIVE_DEVICE_ACTIVITY.pop(dev.id, None)
        DEVICE_INSTALLED_APPS.pop(dev.id, None)
        cmd = DeviceCommand(
            device_id=dev.id,
            command_type="WIPE_LOCAL_CACHE",
            payload_json=json.dumps({"reason": "Xóa toàn bộ dữ liệu theo NĐ 13/2023"}, ensure_ascii=False),
            status="pending",
            created_by=auth.user.id,
        )
        db.add(cmd)
        db.flush()
        if await ws_manager.send_command(dev.id, cmd):
            cmd.status = "sent"

    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="child_data_deleted",
        summary_for_child=f"{auth.user.display_name} đã xóa toàn bộ lịch sử hoạt động của em.",
    )
    db.commit()
    form_data = await request.form()
    resp = templates.TemplateResponse(
        request,
        "partials/toast.html",
        {
            "message": (
                f"Đã xóa sạch {int(del_ev.rowcount or 0)} sự kiện, {int(del_req.rowcount or 0)} yêu cầu "
                f"và gửi lệnh xóa bộ đệm cục bộ tới máy của {child.name}."
            ),
            "is_error": False,
        },
    )
    if str(form_data.get("refresh_page", "0")) == "1":
        resp.headers["HX-Refresh"] = "true"
    return resp


# ---------------------------------------------------------------------------
# Bề mặt B: Cổng Minh bạch cho Trẻ em 6-11 tuổi (NT1, NT5)
# ---------------------------------------------------------------------------

def _resolve_child_for_portal(
    request: Request, db: Session, child_id: int | None
) -> tuple[AuthContext | None, Child | None]:
    auth = _try_auth(request, db)
    if auth is None:
        return None, None
    if auth.role == "child-view":
        if auth.child is None:
            return None, None
        if child_id is not None and child_id != auth.child.id:
            raise HTTPException(status_code=403, detail="Em chỉ có thể xem sổ tay của chính mình.")
        return auth, auth.child

    # Phụ huynh xem trước góc nhìn của con (Anti-IDOR)
    if child_id is not None:
        return auth, get_owned_child(db, child_id, auth)
    assert auth.user is not None
    first_child = db.scalar(
        select(Child).where(Child.parent_id == auth.user.id).order_by(Child.id.asc())
    )
    return auth, first_child


@router.get("/dashboard/child", response_class=HTMLResponse)
def child_today_page(
    request: Request,
    child_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    auth, child = _resolve_child_for_portal(request, db, child_id)
    if auth is None or child is None:
        return RedirectResponse(url="/dashboard/login", status_code=status.HTTP_302_FOUND)

    policy = db.scalar(select(Policy).where(Policy.child_id == child.id).order_by(Policy.version.desc()))
    used_min, quota_min, remaining_min, series_json = _compute_today_usage_and_series(db, child, policy)
    report = get_child_report(child.id, days=7, auth=auth, db=db)

    return templates.TemplateResponse(
        request,
        "child/today.html",
        {
            "child": child,
            "csrf_token": auth.session.csrf_token,
            "child_tab": "today",
            "is_parent_preview": auth.role != "child-view",
            "greeting": _greeting_vi(),
            "used_today_min": used_min,
            "quota_today_min": quota_min,
            "remaining_today_min": remaining_min,
            "daily_series_json": series_json,
            "report": report,
            "group_progress": _build_group_budget_progress(db, child, policy, used_min, quota_min),
            "child_tasks": _load_child_tasks(db, child),
        },
    )


# ==============================================================================
# HTMX Partials cho Nhiệm vụ thưởng thêm giờ (Phụ huynh & Sổ tay OGK của Trẻ)
# ==============================================================================


@router.post("/dashboard/partials/tasks/{child_id}/create", response_class=HTMLResponse)
def partial_create_child_task(
    request: Request,
    child_id: int,
    title: str = Form(...),
    reward_minutes: int = Form(default=15),
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    assert auth.user is not None
    child = get_owned_child(db, child_id, auth)
    clean_title = title.strip()
    if len(clean_title) < 2:
        return templates.TemplateResponse(
            request,
            "partials/child_tasks_card.html",
            {
                "child": child,
                "child_tasks": _load_child_tasks(db, child),
                "is_child_tasks_view": False,
                "task_flash_msg": "Vui lòng nhập tên nhiệm vụ ít nhất 2 ký tự.",
                "task_flash_error": True,
            },
            status_code=400,
        )
    mins = max(1, min(120, int(reward_minutes or 15)))
    task = ChildTask(
        child_id=child.id,
        parent_id=child.parent_id,
        title=clean_title[:200],
        reward_minutes=mins,
        status="open",
    )
    db.add(task)
    db.flush()
    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor_name=auth.user.display_name,
        actor_role=auth.role,
        actor_ip=get_client_ip(request),
        action="task_created",
        summary_for_child=(
            f"{auth.user.display_name} giao nhiệm vụ mới: \"{task.title}\" "
            f"(hoàn thành được thưởng +{mins} phút)."
        ),
        new_value={"task_id": task.id, "title": task.title, "reward_minutes": mins},
    )
    db.commit()
    return templates.TemplateResponse(
        request,
        "partials/child_tasks_card.html",
        {
            "child": child,
            "child_tasks": _load_child_tasks(db, child),
            "is_child_tasks_view": False,
            "oob_toast_message": f"Đã giao nhiệm vụ \"{task.title}\" (+{mins} phút) cho {child.name}!",
            "oob_toast_error": False,
        },
    )


@router.post("/dashboard/partials/tasks/{task_id}/approve", response_class=HTMLResponse)
async def partial_approve_child_task(
    request: Request,
    task_id: int,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    task = db.get(ChildTask, task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy nhiệm vụ.")
    child = get_owned_child(db, task.child_id, auth)
    approved_task, _ = await approve_child_task_and_reward(db, task, auth, get_client_ip(request))
    return templates.TemplateResponse(
        request,
        "partials/child_tasks_card.html",
        {
            "child": child,
            "child_tasks": _load_child_tasks(db, child),
            "is_child_tasks_view": False,
            "oob_toast_message": (
                f"Đã xác nhận \"{approved_task.title}\" và tự động thưởng +{approved_task.reward_minutes} phút "
                f"xuống máy của {child.name}!"
            ),
            "oob_toast_error": False,
        },
    )


@router.post("/dashboard/partials/tasks/{task_id}/delete", response_class=HTMLResponse)
def partial_delete_child_task(
    request: Request,
    task_id: int,
    auth: AuthContext = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    task = db.get(ChildTask, task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy nhiệm vụ.")
    child = get_owned_child(db, task.child_id, auth)
    db.delete(task)
    db.commit()
    return templates.TemplateResponse(
        request,
        "partials/child_tasks_card.html",
        {
            "child": child,
            "child_tasks": _load_child_tasks(db, child),
            "is_child_tasks_view": False,
            "oob_toast_message": "Đã xóa nhiệm vụ.",
            "oob_toast_error": False,
        },
    )


@router.post("/dashboard/partials/child-tasks/{task_id}/done", response_class=HTMLResponse)
def partial_child_mark_task_done(
    request: Request,
    task_id: int,
    auth: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    task = db.get(ChildTask, task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy nhiệm vụ.")
    child = get_owned_child(db, task.child_id, auth)
    if task.status != "approved":
        task.status = "child_done"
        actor_name = child.name if auth.role == "child-view" else (auth.user.display_name if auth.user else child.name)
        record_audit_log(
            db,
            parent_id=child.parent_id,
            child_id=child.id,
            actor_name=actor_name,
            actor_role=auth.role,
            actor_ip=get_client_ip(request),
            action="task_child_done",
            summary_for_child=f"{child.name} báo đã hoàn thành nhiệm vụ \"{task.title}\" và chờ Bố/Mẹ xác nhận.",
            new_value={"task_id": task.id, "status": "child_done"},
        )
        db.commit()
    return templates.TemplateResponse(
        request,
        "partials/child_tasks_card.html",
        {
            "child": child,
            "child_tasks": _load_child_tasks(db, child),
            "is_child_tasks_view": True,
            "task_flash_msg": f"Giỏi lắm! Đã gửi báo hoàn thành \"{task.title}\" tới Bố/Mẹ rồi nhé!",
            "task_flash_error": False,
        },
    )


@router.get("/dashboard/child/privacy", response_class=HTMLResponse)
def child_privacy_page(
    request: Request,
    child_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    auth, child = _resolve_child_for_portal(request, db, child_id)
    if auth is None or child is None:
        return RedirectResponse(url="/dashboard/login", status_code=status.HTTP_302_FOUND)

    return templates.TemplateResponse(
        request,
        "child/privacy.html",
        {
            "child": child,
            "csrf_token": auth.session.csrf_token,
            "child_tab": "privacy",
            "is_parent_preview": auth.role != "child-view",
        },
    )


@router.get("/dashboard/child/audit", response_class=HTMLResponse)
def child_audit_page(
    request: Request,
    child_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    auth, child = _resolve_child_for_portal(request, db, child_id)
    if auth is None or child is None:
        return RedirectResponse(url="/dashboard/login", status_code=status.HTTP_302_FOUND)

    logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.child_id == child.id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(100)
    ).all()
    return templates.TemplateResponse(
        request,
        "child/audit.html",
        {
            "child": child,
            "csrf_token": auth.session.csrf_token,
            "child_tab": "audit",
            "is_parent_preview": auth.role != "child-view",
            "audit_logs": logs,
        },
    )
