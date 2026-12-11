"""Prometheus metrics in an application-owned registry, with multiprocess support.

Counters live in process memory (or in PROMETHEUS_MULTIPROC_DIR files when several workers
run), so they only ever grow: they no longer depend on the audit table, which is purged.
"""

from __future__ import annotations

import os
import time
from collections.abc import Awaitable
from typing import Any, TypeVar

import httpx
from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
    multiprocess,
)
from prometheus_client.exposition import CONTENT_TYPE_LATEST
from starlette.routing import Match
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from llm_shield.providers import JSON, UpstreamProvider, UpstreamStatusError, UpstreamStream
from llm_shield.storage.audit import AuditEvent

_T = TypeVar("_T")

UNMATCHED_ROUTE = "<unmatched>"
_KNOWN_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_HTTP_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0)
_FIREWALL_BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0)


class ShieldMetrics:
    """Every LLM-Shield metric, registered in a registry owned by one application."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = registry or CollectorRegistry()
        reg = self.registry
        self.http_requests = Counter(
            "llm_shield_http_requests",
            "HTTP requests by route template, method and status code",
            ["route", "method", "status"],
            registry=reg,
        )
        self.http_latency = Histogram(
            "llm_shield_http_request_duration_seconds",
            "HTTP request duration (until the last body byte, streams included)",
            ["route", "method"],
            buckets=_HTTP_BUCKETS,
            registry=reg,
        )
        self.firewall_decisions = Counter(
            "llm_shield_requests",
            "Requests inspected by the firewall, by decision and endpoint",
            ["decision", "endpoint"],
            registry=reg,
        )
        self.firewall_latency = Histogram(
            "llm_shield_firewall_inspection_seconds",
            "Firewall inspection duration by endpoint",
            ["endpoint"],
            buckets=_FIREWALL_BUCKETS,
            registry=reg,
        )
        self.output_blocked = Counter(
            "llm_shield_output_blocked",
            "Upstream outputs blocked by the output guard",
            registry=reg,
        )
        self.would_block = Counter(
            "llm_shield_would_block",
            "Audit mode: requests (stage=input) or responses (stage=output) that enforce mode "
            "would have blocked, by endpoint",
            ["stage", "endpoint"],
            registry=reg,
        )
        self.rate_limited = Counter(
            "llm_shield_rate_limited",
            "Requests refused by the rate limit, by client (key name, admin or anonymous)",
            ["client"],
            registry=reg,
        )
        self.rate_limit_backend_errors = Counter(
            "llm_shield_rate_limit_backend_errors",
            "Rate-limit backend failures, by what happened to the request",
            ["outcome"],
            registry=reg,
        )
        self.inspection_rejected = Counter(
            "llm_shield_inspection_rejected",
            "Requests refused before inspection: busy (every inspection slot taken, 503) or "
            "char_budget (inspected characters per minute spent, 429)",
            ["reason"],
            registry=reg,
        )
        self.inspected_chars = Counter(
            "llm_shield_inspected_chars",
            "Characters sent to the injection classifier (cached verdicts excluded)",
            registry=reg,
        )
        self.upstream_requests = Counter(
            "llm_shield_upstream_requests",
            "Calls to the upstream LLM by provider and status (HTTP code, timeout or error)",
            ["provider", "status"],
            registry=reg,
        )
        self.upstream_latency = Histogram(
            "llm_shield_upstream_request_duration_seconds",
            "Upstream LLM call duration by provider",
            ["provider"],
            buckets=_HTTP_BUCKETS,
            registry=reg,
        )
        self.policy_reloads = Counter(
            "llm_shield_policy_reloads",
            "Policy reloads by result (success or error)",
            ["result"],
            registry=reg,
        )
        # Set on each scrape from `WorkerCheck` (llm_shield.workers).
        self.metrics_partial = Gauge(
            "llm_shield_metrics_partial",
            "1 when several workers run without PROMETHEUS_MULTIPROC_DIR: this scrape shows "
            "only the worker that answered it",
            registry=reg,
            multiprocess_mode="livemax",
        )
        self.workers_seen = Gauge(
            "llm_shield_workers_seen",
            "Live LLM-Shield workers of this machine, as seen in the shared audit database",
            registry=reg,
            multiprocess_mode="livemax",
        )

    def observe_http(self, route: str, method: str, status: int, seconds: float) -> None:
        # Any token is a valid HTTP method: map unknown ones to one label to bound cardinality.
        method = method if method in _KNOWN_METHODS else "OTHER"
        self.http_requests.labels(route, method, str(status)).inc()
        self.http_latency.labels(route, method).observe(seconds)

    def observe_upstream(self, provider: str, status: int | str, seconds: float) -> None:
        """Record one upstream call: `status` is the HTTP code, or "timeout" / "error"."""
        self.upstream_requests.labels(provider, str(status)).inc()
        self.upstream_latency.labels(provider).observe(max(0.0, seconds))

    def on_record(self, event: AuditEvent) -> None:
        """Audit observer: count the firewall decision when its audit event is stored."""
        self.firewall_decisions.labels(event.decision, event.endpoint).inc()
        self.firewall_latency.labels(event.endpoint).observe(event.latency_ms / 1000.0)

        if event.would_block:
            self.would_block.labels("input", event.endpoint).inc()

    def on_output_blocked(self) -> None:
        self.output_blocked.inc()

    def on_would_block(self, stage: str, endpoint: str) -> None:
        self.would_block.labels(stage, endpoint).inc()

    def render(self) -> tuple[bytes, str]:
        """Return the exposition text and its content type, aggregated across workers."""
        if os.environ.get("PROMETHEUS_MULTIPROC_DIR"):
            aggregated = CollectorRegistry()
            multiprocess.MultiProcessCollector(aggregated)  # type: ignore[no-untyped-call]
            return generate_latest(aggregated), CONTENT_TYPE_LATEST
        return generate_latest(self.registry), CONTENT_TYPE_LATEST


def route_template(scope: Scope) -> str:
    """Route path template (e.g. "/v1/chat/completions"), bounded label for unknown paths."""
    route = scope.get("route")
    if route is not None:
        return str(getattr(route, "path", UNMATCHED_ROUTE))
    app: Any = scope.get("app")
    router = getattr(app, "router", None)
    for candidate in getattr(router, "routes", []):
        match, _ = candidate.matches(scope)
        if match != Match.NONE:
            return str(getattr(candidate, "path", UNMATCHED_ROUTE))
    return UNMATCHED_ROUTE


class HttpMetricsMiddleware:
    """Pure ASGI middleware counting every HTTP response (429, 413, 502, 504 included)."""

    def __init__(self, app: ASGIApp, metrics: ShieldMetrics) -> None:
        self.app = app
        self._metrics = metrics

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        start = time.perf_counter()
        status = 500

        async def send_with_status(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, send_with_status)
        finally:
            self._metrics.observe_http(
                route_template(scope),
                str(scope.get("method", "")),
                status,
                time.perf_counter() - start,
            )


class InstrumentedUpstream:
    """Wrap an upstream to record the status and latency of every call in `ShieldMetrics`.

    For a stream, the latency is the time to open it (status checked), not the whole stream.
    """

    def __init__(self, inner: UpstreamProvider, metrics: ShieldMetrics, provider: str) -> None:
        self._inner = inner
        self._metrics = metrics
        self._provider = provider

    async def _observed(self, call: Awaitable[_T]) -> _T:
        start = time.perf_counter()
        status: int | str = "error"
        try:
            result = await call
            status = 200
            return result
        except UpstreamStatusError as exc:
            status = exc.status_code
            raise
        except httpx.TimeoutException:
            status = "timeout"
            raise
        finally:
            self._metrics.observe_upstream(self._provider, status, time.perf_counter() - start)

    async def complete(self, payload: JSON) -> JSON:
        return await self._observed(self._inner.complete(payload))

    async def open_stream(self, payload: JSON) -> UpstreamStream:
        return await self._observed(self._inner.open_stream(payload))

    async def list_models(self) -> JSON:
        return await self._observed(self._inner.list_models())

    async def aclose(self) -> None:
        await self._inner.aclose()
