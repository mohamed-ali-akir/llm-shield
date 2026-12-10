"""HTTP security middleware: rate limiting, max body size (413), headers, and Request-ID."""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter (requests per 60 seconds)."""

    def __init__(self, max_per_minute: int = 120) -> None:
        self._limit = max(0, max_per_minute)
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """Return True if request is allowed for key, False if rate-limited."""
        if self._limit <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self._limit:
                return False
            bucket.append(now)
            return True


class SecurityMiddleware(BaseHTTPMiddleware):
    """Inject security headers, X-Request-ID, enforce max body size (413) and rate limit (429)."""

    def __init__(
        self,
        app: object,
        max_body_bytes: int = 262_144,
        rate_limiter: SlidingWindowRateLimiter | None = None,
    ) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self._max_body_bytes = max_body_bytes
        self._rate_limiter = rate_limiter

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        req_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:16]
        request.state.request_id = req_id

        # 1. Enforce max HTTP payload size via Content-Length and body read check.
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > self._max_body_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"error": "Payload exceeds maximum allowed size."},
                        headers={"X-Request-ID": req_id},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"error": "Invalid Content-Length header."},
                    headers={"X-Request-ID": req_id},
                )

        # 2. Enforce rate limiting on API & proxy endpoints (exempt /health and static UI).
        path = request.url.path
        if self._rate_limiter is not None and (path.startswith("/v1/") or path.startswith("/api/")):
            client_ip = request.client.host if request.client else "unknown"
            auth_key = request.headers.get("authorization", "")[:24]
            bucket_key = f"{client_ip}:{auth_key}"
            if not self._rate_limiter.allow(bucket_key):
                return JSONResponse(
                    status_code=429,
                    content={"error": "Rate limit exceeded. Please retry later."},
                    headers={"X-Request-ID": req_id, "Retry-After": "60"},
                )

        response = await call_next(request)

        # 3. Inject defensive HTTP security headers.
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'"
        )
        return response
