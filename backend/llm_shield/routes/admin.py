"""Admin & observability APIRouter: audit logs, stats, policy management, Red-Team, and /metrics."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse

from llm_shield.config import Settings
from llm_shield.firewall import FirewallEngine
from llm_shield.policy import ShieldPolicy, load_policy
from llm_shield.storage.audit import AuditEvent, AuditStats, AuditStore, Decision


def build_admin_router(
    cfg: Settings,
    engine: FirewallEngine,
    audit_store: AuditStore,
    verify_admin_key: Callable[..., None],
) -> APIRouter:
    """Create an APIRouter grouping all admin and observability endpoints."""
    router = APIRouter(dependencies=[Depends(verify_admin_key)])

    @router.get("/api/v1/logs")
    async def get_logs(
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
        decision: Annotated[Decision | None, Query()] = None,
        search: Annotated[str | None, Query(max_length=120)] = None,
    ) -> list[AuditEvent]:
        return await asyncio.to_thread(audit_store.list_events, limit, offset, decision, search)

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
            reloaded = await asyncio.to_thread(load_policy, cfg.policy_path)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid policy file: {exc}") from exc
        engine.policy = reloaded
        engine.clear_verdict_cache()
        return {"reloaded": True, "version": reloaded.version, "mode": reloaded.mode}

    @router.get("/api/v1/redteam/latest")
    async def get_latest_redteam() -> dict[str, Any]:
        if not cfg.redteam_report_path.exists():
            return {"available": False}
        data: dict[str, Any] = json.loads(cfg.redteam_report_path.read_text(encoding="utf-8"))
        return {"available": True, **data}

    @router.get("/metrics")
    async def prometheus_metrics() -> PlainTextResponse:
        stats = await asyncio.to_thread(audit_store.stats)
        lines = [
            "# HELP llm_shield_requests_total Total requests inspected by LLM-Shield",
            "# TYPE llm_shield_requests_total counter",
            f'llm_shield_requests_total{{decision="allow"}} {stats.allowed_requests}',
            f'llm_shield_requests_total{{decision="mask"}} {stats.masked_requests}',
            f'llm_shield_requests_total{{decision="block"}} {stats.blocked_requests}',
            f'llm_shield_requests_total{{decision="log"}} {stats.logged_requests}',
            "# HELP llm_shield_output_blocked_total Total upstream outputs blocked by OutputGuard",
            "# TYPE llm_shield_output_blocked_total counter",
            f"llm_shield_output_blocked_total {stats.output_blocked_requests}",
            "# HELP llm_shield_latency_p95_ms 95th percentile firewall inspection latency in ms",
            "# TYPE llm_shield_latency_p95_ms gauge",
            f"llm_shield_latency_p95_ms {stats.p95_latency_ms}",
            "",
        ]
        return PlainTextResponse("\n".join(lines), media_type="text/plain; version=0.0.4")

    return router
