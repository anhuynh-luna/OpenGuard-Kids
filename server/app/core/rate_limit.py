"""Giới hạn tần suất theo IP (Sliding Window in-memory, không cần Redis ngoài)."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

STRICT_ENDPOINTS = (
    "/api/v1/auth/login",
    "/api/v1/auth/register",
    "/api/v1/auth/child-view",
    "/api/v1/enroll",
)


class SlidingWindowRateLimiter:
    """Bộ đếm sliding window theo khóa (ip, bucket)."""

    def __init__(self, strict_limit: int = 10, general_limit: int = 120, window_sec: int = 60) -> None:
        self.strict_limit = strict_limit
        self.general_limit = general_limit
        self.window_sec = window_sec
        self._buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def allow(self, client_ip: str, path: str) -> tuple[bool, int]:
        is_strict = any(path == ep or path.startswith(ep + "/") for ep in STRICT_ENDPOINTS)
        bucket = "strict" if is_strict else "general"
        limit = self.strict_limit if is_strict else self.general_limit
        now = time.monotonic()
        cutoff = now - self.window_sec

        with self._lock:
            q = self._buckets[(client_ip, bucket)]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(self.window_sec - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0


rate_limiter = SlidingWindowRateLimiter()


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Middleware áp dụng giới hạn tần suất theo IP cho toàn bộ API."""

    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        path = request.url.path
        if path == "/health" or path.startswith("/static"):
            return await call_next(request)

        client_ip = request.client.host if request.client else "127.0.0.1"
        allowed, retry_after = rate_limiter.allow(client_ip, path)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={
                    "detail": (
                        f"Quá nhiều yêu cầu từ địa chỉ IP của bạn. "
                        f"Vui lòng thử lại sau {retry_after} giây."
                    )
                },
                headers={"Retry-After": str(retry_after)},
            )
        return await call_next(request)
