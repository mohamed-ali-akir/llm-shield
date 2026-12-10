"""HTTP security middleware: bounded IP rate limit, chunked-safe 413 guard, headers, Request-ID."""

from __future__ import annotations

import re
import threading
import time
import uuid
from collections import deque
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class SlidingWindowRateLimiter:
    """Thread-safe bounded sliding-window rate limiter keyed strictly by client IP."""

    def __init__(self, max_per_minute: int = 120, max_keys: int = 10_000) -> None:
        self._limit = max(0, max_per_minute)
        self._max_keys = max(100, max_keys)
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _evict_stale(self, cutoff: float) -> None:
        stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] < cutoff]
        for key in stale:
            del self._buckets[key]
        if len(self._buckets) >= self._max_keys:
            # Drop oldest tracked keys to keep memory strictly bounded.
            oldest = sorted(
                self._buckets.items(),
                key=lambda item: item[1][-1] if item[1] else 0.0,
            )
            for key, _ in oldest[: len(self._buckets) - self._max_keys + 1]:
                del self._buckets[key]

    def allow(self, client_ip: str) -> bool:
        """Return True if request is allowed for client_ip, False if rate-limited."""
        if self._limit <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            if client_ip not in self._buckets and len(self._buckets) >= self._max_keys:
                self._evict_stale(cutoff)
            bucket = self._buckets.setdefault(client_ip, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self._limit:
                return False
            bucket.append(now)
            return True


class MaxBodySizeMiddleware:
    """Pure ASGI middleware enforcing max HTTP body size for both Content-Length and chunked."""

    def __init__(self, app: ASGIApp, max_body_bytes: int = 262_144) -> None:
        self.app = app
        self._max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Fast-path check on Content-Length header when present.
        headers = dict(scope.get("headers", []))
        raw_cl = headers.get(b"content-length")
        if raw_cl is not None:
            try:
                if int(raw_cl.decode("ascii")) > self._max_body_bytes:
                    resp = JSONResponse(
                        status_code=413,
                        content={"error": "Payload exceeds maximum allowed size."},
                    )
                    await resp(scope, receive, send)
                    return
            except ValueError:
                resp = JSONResponse(
                    status_code=400,
                    content={"error": "Invalid Content-Length header."},
                )
                await resp(scope, receive, send)
                return

        # Streaming check for Transfer-Encoding: chunked (or missing Content-Length).
        received_bytes = 0
        body_chunks: list[bytes] = []
        more_body = True
        while more_body:
            message: Message = await receive()
            if message["type"] != "http.request":
                break
            chunk = message.get("body", b"")
            received_bytes += len(chunk)
            if received_bytes > self._max_body_bytes:
                resp = JSONResponse(
                    status_code=413,
                    content={"error": "Payload exceeds maximum allowed size."},
                )
                await resp(scope, receive, send)
                return
            body_chunks.append(chunk)
            more_body = bool(message.get("more_body", False))

        full_body = b"".join(body_chunks)
        sent_body = False

        async def replay_receive() -> Message:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)


_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class SecurityMiddleware(BaseHTTPMiddleware):
    """Inject security headers, sanitized X-Request-ID, and enforce IP rate limiting (429)."""

    def __init__(
        self,
        app: Any,
        rate_limiter: SlidingWindowRateLimiter | None = None,
    ) -> None:
        super().__init__(app)
        self._rate_limiter = rate_limiter

    @staticmethod
    def _apply_security_headers(response: Response, req_id: str) -> Response:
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

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        incoming_id = request.headers.get("X-Request-ID", "")
        req_id = (
            incoming_id if _SAFE_REQUEST_ID_RE.fullmatch(incoming_id) else uuid.uuid4().hex[:16]
        )
        request.state.request_id = req_id

        path = request.url.path
        if self._rate_limiter is not None and (path.startswith("/v1/") or path.startswith("/api/")):
            client_ip = request.client.host if request.client else "unknown"
            if not self._rate_limiter.allow(client_ip):
                resp = JSONResponse(
                    status_code=429,
                    content={"error": "Rate limit exceeded. Please retry later."},
                    headers={"Retry-After": "60"},
                )
                return self._apply_security_headers(resp, req_id)

        response = await call_next(request)
        return self._apply_security_headers(response, req_id)
