"""Admin & observability APIRouter: audit logs, stats, policy management, Red-Team, and /metrics."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from llm_shield.config import Settings
from llm_shield.detectors.injection import InjectionDetector
from llm_shield.firewall import FirewallEngine
from llm_shield.metrics import ShieldMetrics
from llm_shield.policy import (
    ShieldPolicy,
    load_policy,
    production_choices_error,
    with_leading_system,
)
from llm_shield.storage.audit import AuditEvent, AuditStats, AuditStore, Decision
from llm_shield.workers import WorkerCheck


def build_admin_router(
    cfg: Settings,
    engine: FirewallEngine,
    audit_store: AuditStore,
    verify_admin_key: Callable[..., None],
    verify_metrics_key: Callable[..., None],
    detector: InjectionDetector | None = None,
) -> APIRouter:
    """Create an APIRouter grouping all admin and observability endpoints."""
    router = APIRouter(dependencies=[Depends(verify_admin_key)])

    @router.get("/api/v1/logs")
    async def get_logs(
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
        decision: Annotated[Decision | None, Query()] = None,
        search: Annotated[str | None, Query(max_length=120)] = None,
        would_block: Annotated[bool | None, Query()] = None,
    ) -> list[AuditEvent]:
        # would_block=true: what enforce mode would have blocked (requests or responses let
        # through in audit mode).
        return await asyncio.to_thread(
            audit_store.list_events, limit, offset, decision, search, would_block
        )

    @router.get("/api/v1/stats")
    async def get_stats() -> AuditStats:
        return await asyncio.to_thread(audit_store.stats)

    @router.get("/api/v1/policy")
    async def get_policy() -> ShieldPolicy:
        return engine.policy

    @router.post("/api/v1/policy/reload")
    async def reload_policy() -> dict[str, Any]:
        if not cfg.policy_path.exists():
            raise HTTPException(status_code=404, detail="Policy file not found")
        try:
            reloaded = await asyncio.to_thread(
                lambda: with_leading_system(load_policy(cfg.policy_path), cfg.leading_system_policy)
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid policy file: {exc}") from exc
        if cfg.env == "production" and (error := production_choices_error(reloaded)):
            raise HTTPException(status_code=400, detail=f"Invalid policy file: {error}")
        engine.policy = reloaded
        engine.clear_verdict_cache()
        return {"reloaded": True, "version": reloaded.version, "mode": reloaded.mode}

    @router.get("/api/v1/redteam/latest")
    async def get_latest_redteam() -> dict[str, Any]:
        if not cfg.redteam_report_path.exists():
            return {"available": False}
        data: dict[str, Any] = json.loads(cfg.redteam_report_path.read_text(encoding="utf-8"))
        return {"available": True, **data}

    @router.get("/api/v1/health")
    async def admin_health(request: Request) -> dict[str, Any]:
        # Details the public /health does not give: model, policy and metrics completeness.
        worker_check: WorkerCheck = request.app.state.worker_check
        status = await asyncio.to_thread(worker_check.status)
        loaded = detector.has_onnx_model if detector is not None else None
        return {
            "status": "ok" if loaded is not False and not status.partial else "degraded",
            "onnx_loaded": loaded,
            "policy_version": engine.policy.version,
            "metrics": status.model_dump(),
        }

    # /metrics also answers the read-only metrics key (LLM_SHIELD_METRICS_API_KEY).
    metrics_router = APIRouter(dependencies=[Depends(verify_metrics_key)])

    @metrics_router.get("/metrics")
    async def prometheus_metrics(request: Request) -> Response:
        # Counters are kept by ShieldMetrics (see llm_shield.metrics), not rebuilt from the
        # audit table: the table is purged, the counters must never decrease.
        metrics: ShieldMetrics = request.app.state.metrics
        worker_check: WorkerCheck = request.app.state.worker_check
        status = await asyncio.to_thread(worker_check.status)
        metrics.metrics_partial.set(1 if status.partial else 0)
        metrics.workers_seen.set(status.workers_seen)
        body, content_type = await asyncio.to_thread(metrics.render)
        return Response(content=body, media_type=content_type)

    combined = APIRouter()
    combined.include_router(router)
    combined.include_router(metrics_router)
    return combined
