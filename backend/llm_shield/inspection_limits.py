"""Bounds on the CPU spent inspecting requests: concurrency per worker and characters per key.

The injection classifier is the costly step (about 0.3 s for 16 000 characters on a developer
machine, several times more on a small cloud instance). Two bounds keep a client from monopolising
the CPU:

- `InspectionGate`: at most N inspections at once per worker; a request that finds every slot taken
  waits a short moment, then gets a fast 503 with `Retry-After` instead of piling up.
- `CharBudget`: characters actually sent to the classifier per key and per minute (fixed window),
  in memory or in Redis (same backend as the rate limit). A request is refused when the budget is
  already spent; its own characters are counted after inspection, so one request may overrun the
  budget by at most its own size (bounded by `limits.max_prompt_chars`).
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable
from typing import Any, Protocol

from llm_shield import security
from llm_shield.config import Settings
from llm_shield.security import RateLimitBackendError

_WINDOW_S = 60
_POLL_S = 0.01


class InspectionGate:
    """Counter of the inspections running in this worker (event-loop thread only)."""

    def __init__(self, max_concurrent: int, queue_timeout_s: float = 0.0) -> None:
        self.max_concurrent = max(1, max_concurrent)
        self.queue_timeout_s = max(0.0, queue_timeout_s)
        self.in_flight = 0

    async def acquire(self) -> bool:
        """Take a slot, waiting at most `queue_timeout_s`; False when none freed up in time."""
        deadline = time.monotonic() + self.queue_timeout_s
        while self.in_flight >= self.max_concurrent:
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(_POLL_S)
        self.in_flight += 1
        return True

    def release(self) -> None:
        self.in_flight = max(0, self.in_flight - 1)


class CharBudget(Protocol):
    async def exhausted(self, bucket: str, limit: int) -> int:
        """Seconds until the window resets when `bucket` spent `limit` characters, else 0."""
        ...

    async def charge(self, bucket: str, chars: int) -> None:
        """Add `chars` inspected characters to the current window of `bucket`."""
        ...


class MemoryCharBudget:
    """Per-worker fixed-window counters (one per bucket), bounded in number of buckets."""

    def __init__(self, max_buckets: int = 10_000, clock: Callable[[], float] = time.time) -> None:
        self._max_buckets = max(100, max_buckets)
        self._clock = clock
        self._used: dict[str, tuple[int, int]] = {}
        self._lock = threading.Lock()

    def _window(self) -> int:
        return int(self._clock()) // _WINDOW_S

    async def exhausted(self, bucket: str, limit: int) -> int:
        window = self._window()
        with self._lock:
            start, used = self._used.get(bucket, (window, 0))
        if start != window or used < limit:
            return 0
        return max(1, (window + 1) * _WINDOW_S - int(self._clock()))

    async def charge(self, bucket: str, chars: int) -> None:
        if chars <= 0:
            return
        window = self._window()
        with self._lock:
            start, used = self._used.get(bucket, (window, 0))
            self._used[bucket] = (window, (used if start == window else 0) + chars)
            if len(self._used) > self._max_buckets:
                for key in [k for k, (w, _) in self._used.items() if w != window]:
                    del self._used[key]
                while len(self._used) > self._max_buckets:
                    self._used.pop(next(iter(self._used)))


class RedisCharBudget:
    """Fixed-window counters shared by every worker and replica (INCRBY + EXPIRE)."""

    def __init__(
        self,
        client: Any,
        prefix: str = "llm_shield:chars:",
        clock: Callable[[], float] = time.time,
    ) -> None:
        from redis.exceptions import RedisError

        self._client = client
        self._prefix = prefix
        self._clock = clock
        self._errors: tuple[type[BaseException], ...] = (RedisError, OSError)

    def _key(self, bucket: str) -> tuple[str, int]:
        now = int(self._clock())
        window = now // _WINDOW_S
        return f"{self._prefix}{bucket}:{window}", (window + 1) * _WINDOW_S - now

    async def exhausted(self, bucket: str, limit: int) -> int:
        key, remaining = self._key(bucket)
        try:
            used = await self._client.get(key)
        except self._errors as exc:
            raise RateLimitBackendError(type(exc).__name__) from exc
        return max(1, remaining) if used is not None and int(used) >= limit else 0

    async def charge(self, bucket: str, chars: int) -> None:
        if chars <= 0:
            return
        key, _ = self._key(bucket)
        try:
            pipe = self._client.pipeline()
            pipe.incrby(key, chars)
            pipe.expire(key, 2 * _WINDOW_S)
            await pipe.execute()
        except self._errors as exc:
            raise RateLimitBackendError(type(exc).__name__) from exc


def build_char_budget(cfg: Settings) -> CharBudget:
    """Redis backend when `redis_url` is set (shared counters), in memory per worker otherwise."""
    url = cfg.redis_url.get_secret_value().strip()
    if url:
        return RedisCharBudget(security._redis_client_from_url(url))
    return MemoryCharBudget()


class InspectionRejected(Exception):
    """A request refused before inspection (no free slot, or character budget spent)."""

    def __init__(self, status_code: int, message: str, retry_after: int) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.retry_after = retry_after
