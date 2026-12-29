"""Điểm khởi chạy FastAPI cho OGK-Server."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from server.app.api import (
    auth,
    commands,
    dashboard,
    enroll,
    events,
    heartbeat,
    policy,
    reports,
    requests as child_requests_api,
    ws,
)
from server.app.core.config import REPO_ROOT, settings
from server.app.core.db import SessionLocal
from server.app.core.rate_limit import RateLimitMiddleware
from server.app.services.retention_90d import retention_background_loop


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Bổ sung các HTTP Security Headers tối thiểu theo ASVS."""

    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


@asynccontextmanager
async def lifespan(app: FastAPI):
    stop_event = asyncio.Event()
    retention_task = asyncio.create_task(retention_background_loop(stop_event))
    try:
        yield
    finally:
        stop_event.set()
        retention_task.cancel()
        try:
            await retention_task
        except asyncio.CancelledError:
            pass


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        description="OGK — Hệ thống Đồng hành An toàn Trực tuyến cho Trẻ em (NT1–NT6, F1–F5).",
        lifespan=lifespan,
    )
    app.state.session_factory = SessionLocal

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware)

    app.mount(
        "/static",
        StaticFiles(directory=str(REPO_ROOT / "dashboard" / "static")),
        name="static",
    )

    app.include_router(dashboard.router)
    app.include_router(auth.router)
    app.include_router(enroll.router)
    app.include_router(policy.router)
    app.include_router(heartbeat.router)
    app.include_router(events.router)
    app.include_router(child_requests_api.router)
    app.include_router(commands.router)
    app.include_router(ws.router)
    app.include_router(reports.router)

    @app.get("/health", tags=["system"])
    def healthcheck() -> dict[str, str]:
        return {"status": "ok", "service": settings.app_name}

    return app


app = create_app()
