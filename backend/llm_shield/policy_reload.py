"""Policy hot reload for every worker: re-read the policy file when its mtime changes.

`POST /api/v1/policy/reload` only reaches the worker that receives it. Here each worker checks
the file at most every `interval_s` seconds, on its own traffic, and swaps the policy if the file
changed. An invalid file is refused and logged once; the active policy stays in place.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from starlette.types import ASGIApp, Receive, Scope, Send

from llm_shield.metrics import ShieldMetrics
from llm_shield.policy import (
    LeadingSystemPolicy,
    ShieldPolicy,
    load_policy,
    production_choices_error,
    with_leading_system,
)

logger = logging.getLogger("llm_shield.policy")

_Signature = tuple[int, int] | None


class ReloadableEngine(Protocol):
    policy: ShieldPolicy

    def clear_verdict_cache(self) -> None: ...


def _signature(path: Path) -> _Signature:
    try:
        stat = os.stat(path)
    except OSError:
        return None
    return stat.st_mtime_ns, stat.st_size


class PolicyWatcher:
    """Reload a policy file into an engine when its (mtime, size) signature changes."""

    def __init__(
        self,
        path: Path,
        interval_s: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
        metrics: ShieldMetrics | None = None,
        require_choices: bool = False,
        leading_system: LeadingSystemPolicy | None = None,
    ) -> None:
        # Choice imposed by the environment (LLM_SHIELD_LEADING_SYSTEM_POLICY), kept on reload.
        self._leading_system = leading_system
        # Production: a new policy that leaves a required choice unset is refused like an
        # invalid one (the running policy stays).
        self._require_choices = require_choices
        self._path = path
        self._interval = interval_s
        self._clock = clock
        self._metrics = metrics
        self._last_check = clock()
        self._seen = _signature(path)
        self._lock = asyncio.Lock()

    def _count(self, result: str) -> None:
        if self._metrics is not None:
            self._metrics.policy_reloads.labels(result).inc()

    async def maybe_reload(self, engine: ReloadableEngine | None) -> bool:
        """Return True if a new policy was loaded into `engine`."""
        if self._interval <= 0 or engine is None:
            return False
        if self._clock() - self._last_check < self._interval:
            return False
        async with self._lock:
            if self._clock() - self._last_check < self._interval:
                return False
            self._last_check = self._clock()
            current = await asyncio.to_thread(_signature, self._path)
            if current == self._seen:
                return False
            previous, self._seen = self._seen, current
            if current is None:
                logger.warning(
                    json.dumps({"event": "policy_file_missing", "path": str(self._path)})
                )
                return False
            try:
                policy = await asyncio.to_thread(
                    lambda: with_leading_system(load_policy(self._path), self._leading_system)
                )
                if self._require_choices and (error := production_choices_error(policy)):
                    raise ValueError(error)
            except OSError as exc:
                # Transient read failure (lock, antivirus, file being replaced): retry at the
                # next interval instead of treating this version as seen.
                self._seen = previous
                logger.warning(
                    json.dumps(
                        {
                            "event": "policy_read_retry",
                            "path": str(self._path),
                            "error": type(exc).__name__,
                        }
                    )
                )
                return False
            except Exception as exc:
                # Invalid content: remembered as seen, so it is reported once, not every check.
                self._count("error")
                logger.error(
                    json.dumps(
                        {
                            "event": "policy_reload_failed",
                            "path": str(self._path),
                            "error": f"{type(exc).__name__}: {exc}"[:500],
                        }
                    )
                )
                return False
            engine.policy = policy
            engine.clear_verdict_cache()
            self._count("success")
            logger.info(
                json.dumps(
                    {"event": "policy_reloaded", "version": policy.version, "mode": policy.mode}
                )
            )
            return True


class PolicyReloadMiddleware:
    """Pure ASGI middleware running the watcher before each HTTP request of this worker."""

    def __init__(self, app: ASGIApp, watcher: PolicyWatcher) -> None:
        self.app = app
        self._watcher = watcher

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            application: Any = scope.get("app")
            engine = getattr(getattr(application, "state", None), "engine", None)
            await self._watcher.maybe_reload(engine)
        await self.app(scope, receive, send)
