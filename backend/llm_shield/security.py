"""HTTP security layer: named proxy keys, per-key rate limit, 413 guard, headers, Request-ID."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from llm_shield.config import Settings
from llm_shield.metrics import ShieldMetrics

logger = logging.getLogger("llm_shield.security")

_BACKEND_ERROR_LOG_INTERVAL_S = 60.0


def is_proxy_path(path: str) -> bool:
    """Routes a model client calls: OpenAI API (`/v1/...`) and the native Ollama `/api/chat`."""
    return is_openai_path(path) or path == "/api/chat"


def is_openai_path(path: str) -> bool:
    """Routes of the OpenAI API (`/v1` and below), which answer with the OpenAI error object."""
    return path == "/v1" or path.startswith("/v1/")


def error_response(
    path: str,
    status: int,
    message: str,
    error_type: str,
    *,
    param: str | None = None,
    code: str | None = None,
    headers: Mapping[str, str] | None = None,
    **details: Any,
) -> JSONResponse:
    """Error in the client's format: Ollama's `{"error": "..."}` on /api/chat, the OpenAI error
    object (`message`, `type`, `param`, `code`) everywhere else."""
    if path == "/api/chat":
        content: dict[str, Any] = {"error": message, "type": error_type, **details}
        if code is not None:
            content["code"] = code
    else:
        content = {
            "error": {
                "message": message,
                "type": error_type,
                "param": param,
                "code": code,
                **details,
            }
        }
    return JSONResponse(status_code=status, content=content, headers=dict(headers or {}))


def bearer_token(authorization: str | None) -> str | None:
    """Token of an `Authorization: Bearer <token>` header; the scheme ignores case (RFC 9110)."""
    scheme, _, token = (authorization or "").strip().partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        return None
    return token


def _token_digest(authorization: str | None) -> bytes | None:
    token = bearer_token(authorization)
    if token is None:
        return None
    return hashlib.sha256(token.encode("utf-8")).digest()


class ProxyKeyRing:
    """Named proxy keys plus the admin key, compared in constant time.

    Keys are stored as SHA-256 digests, so every comparison runs on equal-length values, and
    every key is compared on each lookup: the time taken does not reveal which key matched.
    """

    def __init__(self, keys: Mapping[str, str], admin_key: str = "") -> None:
        self._digests = [
            (name, hashlib.sha256(key.encode("utf-8")).digest()) for name, key in keys.items()
        ]
        self._admin = hashlib.sha256(admin_key.encode("utf-8")).digest() if admin_key else None

    @classmethod
    def from_settings(cls, cfg: Settings) -> ProxyKeyRing:
        return cls(cfg.named_proxy_keys(), admin_key=cfg.effective_admin_key())

    @property
    def is_open(self) -> bool:
        """True when no proxy key is configured (development only: production refuses it)."""
        return not self._digests

    def identify(self, authorization: str | None) -> str | None:
        """Return the name of the proxy key in an `Authorization: Bearer` header, if any."""
        digest = _token_digest(authorization)
        if digest is None:
            return None
        found: str | None = None
        for name, expected in self._digests:
            if hmac.compare_digest(digest, expected) and found is None:
                found = name
        return found

    def is_admin(self, authorization: str | None) -> bool:
        digest = _token_digest(authorization)
        if digest is None or self._admin is None:
            return False
        return hmac.compare_digest(digest, self._admin)

    def authorize(self, request: Request, authorization: str | None) -> bool:
        """Proxy-endpoint check: record the key name on `request.state` and say if it may pass."""
        name = self.identify(authorization)
        request.state.api_key_name = name
        return name is not None or self.is_open


class RateLimitBackendError(Exception):
    """The shared rate-limit backend could not be reached or answered with an error."""


class RateLimiter(Protocol):
    async def hit(self, bucket: str, limit: int | None = None) -> bool:
        """Count one request in `bucket`; False if it exceeds `limit` requests per minute."""
        ...


class SlidingWindowRateLimiter:
    """Thread-safe bounded sliding-window rate limiter, in memory (one counter per worker)."""

    def __init__(
        self,
        max_per_minute: int = 120,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._limit = max(0, max_per_minute)
        self._max_keys = max(100, max_keys)
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._clock = clock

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

    def allow(self, bucket: str, limit: int | None = None) -> bool:
        """Return True if the request is allowed for `bucket`, False if rate-limited."""
        max_requests = self._limit if limit is None else limit
        if max_requests <= 0:
            return True
        now = self._clock()
        cutoff = now - 60.0
        with self._lock:
            if bucket not in self._buckets and len(self._buckets) >= self._max_keys:
                self._evict_stale(cutoff)
            window = self._buckets.setdefault(bucket, deque())
            while window and window[0] < cutoff:
                window.popleft()
            if len(window) >= max_requests:
                return False
            window.append(now)
            return True

    async def hit(self, bucket: str, limit: int | None = None) -> bool:
        return self.allow(bucket, limit)


# Atomic sliding window on a sorted set: drop entries older than the window, refuse if the
# window is full (a refused request is not recorded), else record this request.
_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
if redis.call('ZCARD', key) >= limit then
  return 0
end
redis.call('ZADD', key, now, ARGV[4])
redis.call('PEXPIRE', key, window)
return 1
"""


def _redis_client_from_url(url: str) -> Any:
    try:
        import redis.asyncio as aioredis
    except ImportError as exc:
        raise RuntimeError(
            "LLM_SHIELD_REDIS_URL is set but the redis package is missing: "
            'pip install "./backend[redis]"'
        ) from exc

    return aioredis.from_url(
        url,
        socket_connect_timeout=0.5,
        socket_timeout=0.5,
        health_check_interval=30,
    )


class RedisRateLimiter:
    """Sliding-window rate limiter shared by every worker and replica through Redis."""

    def __init__(
        self,
        client: Any,
        default_limit: int = 120,
        prefix: str = "llm_shield:rl:",
        window_s: float = 60.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        from redis.exceptions import RedisError

        self._client = client
        self._script = client.register_script(_SLIDING_WINDOW_LUA)
        self._limit = max(0, default_limit)
        self._prefix = prefix
        self._window_ms = int(window_s * 1000)
        self._clock = clock
        self._errors: tuple[type[BaseException], ...] = (RedisError, OSError)

    async def hit(self, bucket: str, limit: int | None = None) -> bool:
        max_requests = self._limit if limit is None else limit
        if max_requests <= 0:
            return True
        now_ms = int(self._clock() * 1000)
        try:
            allowed = await self._script(
                keys=[self._prefix + bucket],
                args=[now_ms, self._window_ms, max_requests, f"{now_ms}-{uuid.uuid4().hex}"],
            )
        except self._errors as exc:
            raise RateLimitBackendError(type(exc).__name__) from exc
        return bool(allowed)


def build_rate_limiter(cfg: Settings) -> RateLimiter:
    """Redis backend when `redis_url` is set, in-memory (per worker) otherwise."""
    url = cfg.redis_url.get_secret_value().strip()
    if url:
        return RedisRateLimiter(
            _redis_client_from_url(url), default_limit=cfg.rate_limit_per_minute
        )
    workers = os.environ.get("WEB_CONCURRENCY", "").strip()
    logger.warning(
        json.dumps(
            {
                "event": "rate_limit_memory_backend",
                "detail": "rate limit counted per worker process; with several workers or "
                "machines a client gets up to N times its limit: set LLM_SHIELD_REDIS_URL",
                "web_concurrency": workers or None,
            }
        )
    )
    return SlidingWindowRateLimiter(max_per_minute=cfg.rate_limit_per_minute)


@dataclass(frozen=True)
class RateLimitPolicy:
    """Requests per minute: default, per-key overrides, and behaviour when the backend fails."""

    default_per_minute: int | None = None
    per_key: Mapping[str, int] = field(default_factory=dict)
    fail_open: bool = True

    @classmethod
    def from_settings(cls, cfg: Settings) -> RateLimitPolicy:
        return cls(
            default_per_minute=cfg.rate_limit_per_minute,
            per_key=cfg.rate_limit_overrides(),
            fail_open=cfg.rate_limit_fail_open(),
        )

    def limit_for(self, key_name: str | None) -> int | None:
        if key_name is not None and key_name in self.per_key:
            return self.per_key[key_name]
        return self.default_per_minute


def _too_large(scope: Scope, limit: int, value: int) -> JSONResponse:
    """413 for a body over the limit: OpenAI error format, Ollama shape on /api/chat.

    `value` is the announced Content-Length, or the bytes received when the cut was made.
    """
    return error_response(
        str(scope.get("path") or ""),
        413,
        f"Payload exceeds maximum allowed size ({value} bytes, limit {limit}: "
        "LLM_SHIELD_MAX_BODY_BYTES).",
        "llm_shield_too_large",
        code="max_body_bytes_exceeded",
        value=value,
        limit=limit,
    )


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
                announced = int(raw_cl.decode("ascii"))
                if announced > self._max_body_bytes:
                    await _too_large(scope, self._max_body_bytes, announced)(scope, receive, send)
                    return
            except ValueError:
                resp = error_response(
                    str(scope.get("path") or ""),
                    400,
                    "Invalid Content-Length header.",
                    "invalid_request_error",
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
                await _too_large(scope, self._max_body_bytes, received_bytes)(scope, receive, send)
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
    """Inject security headers and X-Request-ID, identify the key, enforce the rate limit.

    The rate-limit bucket is the proxy key name when the request carries a valid proxy key,
    "admin" for the admin key, and the client IP otherwise, so forged keys share their IP's
    bucket and cannot be rotated to escape the limit.
    """

    def __init__(
        self,
        app: Any,
        rate_limiter: RateLimiter | None = None,
        keyring: ProxyKeyRing | None = None,
        limits: RateLimitPolicy | None = None,
        metrics: ShieldMetrics | None = None,
    ) -> None:
        super().__init__(app)
        self._rate_limiter = rate_limiter
        self._keyring = keyring or ProxyKeyRing({})
        self._limits = limits or RateLimitPolicy()
        self._metrics = metrics
        self._last_backend_log = float("-inf")
        self._suppressed_backend_errors = 0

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

    def _bucket(self, request: Request, key_name: str | None) -> tuple[str, int | None, str]:
        """Return (bucket, requests per minute, client label for metrics)."""
        if key_name is not None:
            return f"key:{key_name}", self._limits.limit_for(key_name), key_name
        if self._keyring.is_admin(request.headers.get("Authorization")):
            return "admin", self._limits.limit_for(None), "admin"
        client_ip = request.client.host if request.client else "unknown"
        return f"ip:{client_ip}", self._limits.limit_for(None), "anonymous"

    def _log_backend_error(self, error: str) -> None:
        """Log a backend outage at most once a minute (every request fails during an outage)."""
        now = time.monotonic()
        if now - self._last_backend_log < _BACKEND_ERROR_LOG_INTERVAL_S:
            self._suppressed_backend_errors += 1
            return
        logger.error(
            json.dumps(
                {
                    "event": "rate_limit_backend_error",
                    "error": error,
                    "fail_open": self._limits.fail_open,
                    "suppressed_since_last_log": self._suppressed_backend_errors,
                }
            )
        )
        self._last_backend_log = now
        self._suppressed_backend_errors = 0

    async def _rate_limited_response(
        self, request: Request, rate_limiter: RateLimiter, key_name: str | None
    ) -> Response | None:
        bucket, limit, client = self._bucket(request, key_name)
        try:
            allowed = await rate_limiter.hit(bucket, limit)
        except RateLimitBackendError as exc:
            self._log_backend_error(str(exc))
            if self._metrics is not None:
                outcome = "allowed" if self._limits.fail_open else "rejected"
                self._metrics.rate_limit_backend_errors.labels(outcome).inc()
            if self._limits.fail_open:
                return None
            return error_response(
                request.url.path,
                503,
                "Rate limiter unavailable. Please retry later.",
                "llm_shield_unavailable",
                headers={"Retry-After": "5"},
            )
        if allowed:
            return None
        if self._metrics is not None:
            self._metrics.rate_limited.labels(client).inc()
        return error_response(
            request.url.path,
            429,
            "Rate limit exceeded. Please retry later.",
            "rate_limit_error",
            code="rate_limit_exceeded",
            headers={"Retry-After": "60"},
        )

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
        key_name = self._keyring.identify(request.headers.get("Authorization"))
        request.state.api_key_name = key_name
        # Same bucket as the rate limit for the other per-client quotas (inspected characters).
        request.state.client_bucket = self._bucket(request, key_name)[0]

        path = request.url.path
        if self._rate_limiter is not None and (path.startswith("/v1/") or path.startswith("/api/")):
            refused = await self._rate_limited_response(request, self._rate_limiter, key_name)
            if refused is not None:
                return self._apply_security_headers(refused, req_id)

        response = await call_next(request)
        return self._apply_security_headers(response, req_id)
