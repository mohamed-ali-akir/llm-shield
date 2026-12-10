"""FastAPI app for LLM-Shield: hardened OpenAI/Ollama proxy, inspection API, audit, and UI."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from llm_shield import __version__
from llm_shield.config import Settings
from llm_shield.detectors.injection import InjectionDetector
from llm_shield.detectors.output_guard import BLOCKED_OUTPUT_MESSAGE, OutputGuard
from llm_shield.detectors.tool_guard import ToolCallDecision, ToolCallGuard
from llm_shield.firewall import FirewallEngine, InspectionSummary, SafeStreamProcessor
from llm_shield.policy import ShieldPolicy, load_policy
from llm_shield.providers import (
    ChatMessage,
    MockProvider,
    OllamaProvider,
    OpenAIProvider,
    UpstreamProvider,
)
from llm_shield.security import (
    MaxBodySizeMiddleware,
    SecurityMiddleware,
    SlidingWindowRateLimiter,
)
from llm_shield.storage.audit import AuditEvent, AuditStats, AuditStore, Decision

logger = logging.getLogger("llm_shield.security")


class OpenAIChatRequest(BaseModel):
    """OpenAI-compatible /v1/chat/completions request body."""

    model: str = "llm-shield-demo"
    messages: list[ChatMessage] = Field(min_length=1)
    stream: bool = False
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    top_p: float | None = Field(default=None, ge=0.0, le=1.0)
    max_tokens: int | None = Field(default=None, ge=1, le=128_000)


class ToolInspectRequest(BaseModel):
    """Request body for inspecting an LLM tool call via ToolCallGuard."""

    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] | str = Field(default_factory=dict)


class OllamaChatRequest(BaseModel):
    """Ollama-compatible /api/chat request body."""

    model: str = "llama3.2"
    messages: list[ChatMessage] = Field(min_length=1)
    stream: bool = False


class InspectRequest(BaseModel):
    """Playground inspection request body."""

    prompt: str = Field(min_length=1)
    model: str = "llm-shield-demo"
    run_completion: bool = True


class InspectResponse(BaseModel):
    """Detailed playground response including firewall inspection and optional LLM reply."""

    inspection: InspectionSummary
    response_text: str | None = None
    output_blocked: bool = False
    output_reasons: list[str] = Field(default_factory=list)


def _build_provider(
    settings: Settings,
    shared_client: httpx.AsyncClient | None = None,
) -> UpstreamProvider:
    if settings.provider == "openai":
        return OpenAIProvider(
            settings.openai_base_url,
            settings.openai_api_key.get_secret_value(),
            client=shared_client,
        )
    if settings.provider == "ollama":
        return OllamaProvider(settings.ollama_base_url, client=shared_client)
    return MockProvider()


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _req_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", ""))


def _constant_time_bearer_ok(authorization: str | None, expected_secret: str) -> bool:
    if not expected_secret:
        return True
    if not authorization:
        return False
    expected = f"Bearer {expected_secret}"
    return hmac.compare_digest(authorization.encode("utf-8"), expected.encode("utf-8"))


def create_app(
    settings: Settings | None = None,
    provider: UpstreamProvider | None = None,
    policy: ShieldPolicy | None = None,
) -> FastAPI:
    """Create and configure the hardened LLM-Shield FastAPI application."""
    cfg = settings or Settings()
    active_policy = policy or (
        load_policy(cfg.policy_path) if cfg.policy_path.exists() else ShieldPolicy()
    )
    detector = InjectionDetector(
        model_path=cfg.model_path,
        meta_path=cfg.model_meta_path,
        verify_sha256=cfg.verify_onnx_sha256,
    )
    output_guard = OutputGuard()
    audit_store = AuditStore(cfg.db_path, max_rows=cfg.audit_max_rows)
    shared_http = httpx.AsyncClient(timeout=60.0, follow_redirects=False)
    upstream = provider or _build_provider(cfg, shared_client=shared_http)
    engine = FirewallEngine(
        policy=active_policy,
        injection_detector=detector,
        output_guard=output_guard,
        audit_store=audit_store,
    )
    rate_limiter = SlidingWindowRateLimiter(max_per_minute=cfg.rate_limit_per_minute)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await shared_http.aclose()
            audit_store.close()

    is_prod = cfg.env == "production"
    application = FastAPI(
        title="LLM-Shield",
        version=__version__,
        description="Open-source LLM firewall, reversible PII masker, and Red-Teaming suite.",
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
        lifespan=lifespan,
    )
    application.add_middleware(
        SecurityMiddleware,
        rate_limiter=rate_limiter,
    )
    application.add_middleware(
        MaxBodySizeMiddleware,
        max_body_bytes=cfg.max_body_bytes,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.parsed_cors_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    def verify_proxy_key(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
    ) -> None:
        secret = cfg.api_key.get_secret_value().strip()
        if not _constant_time_bearer_ok(authorization, secret):
            logger.warning(
                json.dumps(
                    {
                        "event": "auth_failed",
                        "scope": "proxy",
                        "path": request.url.path,
                        "client_ip": _client_ip(request),
                        "request_id": _req_id(request),
                    }
                )
            )
            raise HTTPException(status_code=401, detail="Invalid or missing proxy API key")

    def verify_admin_key(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
    ) -> None:
        secret = cfg.effective_admin_key()
        if not _constant_time_bearer_ok(authorization, secret):
            logger.warning(
                json.dumps(
                    {
                        "event": "auth_failed",
                        "scope": "admin",
                        "path": request.url.path,
                        "client_ip": _client_ip(request),
                        "request_id": _req_id(request),
                    }
                )
            )
            raise HTTPException(status_code=401, detail="Invalid or missing admin API key")

    def _effective_max_tokens(requested: int | None) -> int:
        cap = engine.policy.limits.max_output_tokens
        if requested is None:
            return cap
        return min(requested, cap)

    def _proxy_block_payload(
        summary: InspectionSummary,
        request_id: str,
        openai_format: bool = True,
    ) -> dict[str, Any]:
        if openai_format:
            error_obj: dict[str, Any] = {
                "message": "Request blocked by LLM-Shield security policy.",
                "type": "llm_shield_blocked",
                "request_id": request_id,
            }
            if cfg.expose_block_details_on_proxy:
                error_obj["reasons"] = summary.reasons
                error_obj["injection_score"] = summary.injection.score
                error_obj["pii_counts"] = summary.pii_counts
            return {"error": error_obj}

        payload: dict[str, Any] = {
            "error": "Request blocked by LLM-Shield security policy.",
            "request_id": request_id,
        }
        if cfg.expose_block_details_on_proxy:
            payload["reasons"] = summary.reasons
            payload["injection_score"] = summary.injection.score
        return payload

    async def _call_upstream_complete(
        model: str,
        messages: list[ChatMessage],
        max_tokens: int,
        temperature: float | None = None,
        top_p: float | None = None,
    ) -> str:
        try:
            return await upstream.complete(
                model,
                messages,
                max_tokens=max_tokens,
                temperature=temperature,
                top_p=top_p,
            )
        except httpx.TimeoutException as exc:
            raise HTTPException(status_code=504, detail="Upstream LLM request timed out") from exc
        except (httpx.HTTPError, json.JSONDecodeError, KeyError, IndexError) as exc:
            raise HTTPException(status_code=502, detail="Upstream LLM error") from exc

    @application.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "env": cfg.env,
            "provider": cfg.provider,
            "onnx_loaded": detector.has_onnx_model,
            "policy_version": engine.policy.version,
        }

    @application.get("/v1/models", dependencies=[Depends(verify_proxy_key)])
    async def list_models() -> dict[str, Any]:
        now = int(time.time())
        models = engine.policy.limits.allowed_models or ["llm-shield-demo"]
        return {
            "object": "list",
            "data": [
                {
                    "id": model_id,
                    "object": "model",
                    "created": now,
                    "owned_by": f"llm-shield ({cfg.provider})",
                }
                for model_id in models
            ],
        }

    @application.post(
        "/v1/chat/completions",
        dependencies=[Depends(verify_proxy_key)],
        response_model=None,
    )
    async def openai_chat_completions(
        request: Request,
        req: OpenAIChatRequest,
    ) -> JSONResponse | StreamingResponse:
        rid = _req_id(request)
        ctx = await asyncio.to_thread(
            engine.inspect_messages,
            req.messages,
            "/v1/chat/completions",
            req.model,
            True,
            rid,
            _client_ip(request),
        )
        if ctx.summary.blocked:
            return JSONResponse(
                status_code=403,
                content=_proxy_block_payload(ctx.summary, rid, openai_format=True),
            )

        completion_id = f"chatcmpl-{uuid.uuid4().hex[:12]}"
        created = int(time.time())
        max_tokens = _effective_max_tokens(req.max_tokens)

        if req.stream:

            async def event_stream() -> AsyncIterator[str]:
                processor = SafeStreamProcessor(
                    output_guard=output_guard,
                    output_policy=engine.policy.output,
                    masker=ctx.masker,
                    unmask_enabled=engine.policy.pii.unmask_response,
                    system_prompts=ctx.system_prompts,
                )
                try:
                    async for delta in upstream.stream(
                        req.model,
                        ctx.sanitized_messages,
                        max_tokens=max_tokens,
                        temperature=req.temperature,
                        top_p=req.top_p,
                    ):
                        out_text = processor.feed(delta)
                        if processor.blocked:
                            if ctx.audit_event is not None:
                                await asyncio.to_thread(
                                    audit_store.mark_output_blocked,
                                    ctx.audit_event.id,
                                    processor.block_reasons,
                                )
                            payload = {
                                "id": completion_id,
                                "object": "chat.completion.chunk",
                                "created": created,
                                "model": req.model,
                                "choices": [
                                    {
                                        "index": 0,
                                        "delta": {"content": BLOCKED_OUTPUT_MESSAGE},
                                        "finish_reason": "content_filter",
                                    }
                                ],
                            }
                            yield f"data: {json.dumps(payload)}\n\n"
                            yield "data: [DONE]\n\n"
                            return

                        if out_text:
                            payload = {
                                "id": completion_id,
                                "object": "chat.completion.chunk",
                                "created": created,
                                "model": req.model,
                                "choices": [
                                    {
                                        "index": 0,
                                        "delta": {"content": out_text},
                                        "finish_reason": None,
                                    }
                                ],
                            }
                            yield f"data: {json.dumps(payload)}\n\n"

                    tail = processor.flush()
                    if processor.blocked:
                        if ctx.audit_event is not None:
                            await asyncio.to_thread(
                                audit_store.mark_output_blocked,
                                ctx.audit_event.id,
                                processor.block_reasons,
                            )
                        payload = {
                            "id": completion_id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": req.model,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {"content": BLOCKED_OUTPUT_MESSAGE},
                                    "finish_reason": "content_filter",
                                }
                            ],
                        }
                        yield f"data: {json.dumps(payload)}\n\n"
                        yield "data: [DONE]\n\n"
                        return

                    if tail:
                        payload = {
                            "id": completion_id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": req.model,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {"content": tail},
                                    "finish_reason": None,
                                }
                            ],
                        }
                        yield f"data: {json.dumps(payload)}\n\n"

                    final_payload = {
                        "id": completion_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": req.model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    }
                    yield f"data: {json.dumps(final_payload)}\n\n"
                    yield "data: [DONE]\n\n"
                except (httpx.HTTPError, json.JSONDecodeError):
                    err_payload = {
                        "error": {
                            "message": "Upstream LLM stream interrupted",
                            "type": "bad_gateway",
                        }
                    }
                    yield f"data: {json.dumps(err_payload)}\n\n"
                    yield "data: [DONE]\n\n"

            return StreamingResponse(event_stream(), media_type="text/event-stream")

        raw_reply = await _call_upstream_complete(
            req.model,
            ctx.sanitized_messages,
            max_tokens,
            temperature=req.temperature,
            top_p=req.top_p,
        )
        out_res = await asyncio.to_thread(
            engine.inspect_output,
            raw_reply,
            ctx.masker,
            ctx.system_prompts,
        )
        if out_res.blocked and ctx.audit_event is not None:
            await asyncio.to_thread(
                audit_store.mark_output_blocked,
                ctx.audit_event.id,
                out_res.reasons,
            )

        prompt_tokens = max(1, sum(len(m.content) for m in req.messages) // 4)
        completion_tokens = max(1, len(out_res.safe_text) // 4)

        return JSONResponse(
            status_code=200,
            content={
                "id": completion_id,
                "object": "chat.completion",
                "created": created,
                "model": req.model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": out_res.safe_text},
                        "finish_reason": "content_filter" if out_res.blocked else "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": prompt_tokens + completion_tokens,
                },
                "llm_shield": {
                    "decision": ctx.summary.decision,
                    "injection_score": ctx.summary.injection.score,
                    "pii_counts": ctx.summary.pii_counts,
                    "output_blocked": out_res.blocked,
                    "latency_ms": ctx.summary.latency_ms,
                },
            },
        )

    @application.post(
        "/api/chat",
        dependencies=[Depends(verify_proxy_key)],
        response_model=None,
    )
    async def ollama_chat(
        request: Request,
        req: OllamaChatRequest,
    ) -> JSONResponse | StreamingResponse:
        rid = _req_id(request)
        ctx = await asyncio.to_thread(
            engine.inspect_messages,
            req.messages,
            "/api/chat",
            req.model,
            True,
            rid,
            _client_ip(request),
        )
        if ctx.summary.blocked:
            return JSONResponse(
                status_code=403,
                content=_proxy_block_payload(ctx.summary, rid, openai_format=False),
            )

        max_tokens = _effective_max_tokens(None)

        if req.stream:

            async def ollama_stream() -> AsyncIterator[str]:
                processor = SafeStreamProcessor(
                    output_guard=output_guard,
                    output_policy=engine.policy.output,
                    masker=ctx.masker,
                    unmask_enabled=engine.policy.pii.unmask_response,
                    system_prompts=ctx.system_prompts,
                )
                try:
                    async for delta in upstream.stream(
                        req.model,
                        ctx.sanitized_messages,
                        max_tokens=max_tokens,
                    ):
                        out_text = processor.feed(delta)
                        if processor.blocked:
                            if ctx.audit_event is not None:
                                await asyncio.to_thread(
                                    audit_store.mark_output_blocked,
                                    ctx.audit_event.id,
                                    processor.block_reasons,
                                )
                            chunk = {
                                "model": req.model,
                                "message": {
                                    "role": "assistant",
                                    "content": BLOCKED_OUTPUT_MESSAGE,
                                },
                                "done": True,
                            }
                            yield json.dumps(chunk) + "\n"
                            return
                        if out_text:
                            chunk = {
                                "model": req.model,
                                "message": {"role": "assistant", "content": out_text},
                                "done": False,
                            }
                            yield json.dumps(chunk) + "\n"

                    tail = processor.flush()
                    if processor.blocked:
                        if ctx.audit_event is not None:
                            await asyncio.to_thread(
                                audit_store.mark_output_blocked,
                                ctx.audit_event.id,
                                processor.block_reasons,
                            )
                        chunk = {
                            "model": req.model,
                            "message": {"role": "assistant", "content": BLOCKED_OUTPUT_MESSAGE},
                            "done": True,
                        }
                        yield json.dumps(chunk) + "\n"
                        return
                    if tail:
                        chunk = {
                            "model": req.model,
                            "message": {"role": "assistant", "content": tail},
                            "done": False,
                        }
                        yield json.dumps(chunk) + "\n"
                    yield (
                        json.dumps(
                            {
                                "model": req.model,
                                "message": {"role": "assistant", "content": ""},
                                "done": True,
                            }
                        )
                        + "\n"
                    )
                except (httpx.HTTPError, json.JSONDecodeError):
                    yield (
                        json.dumps({"error": "Upstream LLM stream interrupted", "done": True})
                        + "\n"
                    )

            return StreamingResponse(ollama_stream(), media_type="application/x-ndjson")

        raw_reply = await _call_upstream_complete(req.model, ctx.sanitized_messages, max_tokens)
        out_res = await asyncio.to_thread(
            engine.inspect_output,
            raw_reply,
            ctx.masker,
            ctx.system_prompts,
        )
        if out_res.blocked and ctx.audit_event is not None:
            await asyncio.to_thread(
                audit_store.mark_output_blocked,
                ctx.audit_event.id,
                out_res.reasons,
            )

        return JSONResponse(
            status_code=200,
            content={
                "model": req.model,
                "message": {"role": "assistant", "content": out_res.safe_text},
                "done": True,
                "llm_shield": {
                    "decision": ctx.summary.decision,
                    "pii_counts": ctx.summary.pii_counts,
                    "output_blocked": out_res.blocked,
                    "latency_ms": ctx.summary.latency_ms,
                },
            },
        )

    @application.post("/api/v1/inspect", dependencies=[Depends(verify_proxy_key)])
    async def inspect_prompt(request: Request, req: InspectRequest) -> InspectResponse:
        ctx = await asyncio.to_thread(
            engine.inspect_messages,
            [ChatMessage(role="user", content=req.prompt)],
            "/api/v1/inspect",
            req.model,
            True,
            _req_id(request),
            _client_ip(request),
        )
        if ctx.summary.blocked or not req.run_completion:
            return InspectResponse(inspection=ctx.summary)

        raw_reply = await _call_upstream_complete(
            req.model,
            ctx.sanitized_messages,
            _effective_max_tokens(None),
        )
        out_res = await asyncio.to_thread(
            engine.inspect_output,
            raw_reply,
            ctx.masker,
            ctx.system_prompts,
        )
        if out_res.blocked and ctx.audit_event is not None:
            await asyncio.to_thread(
                audit_store.mark_output_blocked,
                ctx.audit_event.id,
                out_res.reasons,
            )
        return InspectResponse(
            inspection=ctx.summary,
            response_text=out_res.safe_text,
            output_blocked=out_res.blocked,
            output_reasons=out_res.reasons,
        )

    @application.post("/api/v1/tools/inspect", dependencies=[Depends(verify_proxy_key)])
    async def inspect_tool_call(req: ToolInspectRequest) -> ToolCallDecision:
        allowed = set(engine.policy.limits.allowed_tools)
        guard = ToolCallGuard(allowed_tools=allowed, injection_detector=detector)
        return await asyncio.to_thread(guard.inspect, req.tool_name, req.arguments, engine.policy)

    @application.get("/api/v1/logs", dependencies=[Depends(verify_admin_key)])
    async def get_logs(
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
        decision: Annotated[Decision | None, Query()] = None,
        search: Annotated[str | None, Query(max_length=120)] = None,
    ) -> list[AuditEvent]:
        return await asyncio.to_thread(audit_store.list_events, limit, offset, decision, search)

    @application.get("/api/v1/stats", dependencies=[Depends(verify_admin_key)])
    async def get_stats() -> AuditStats:
        return await asyncio.to_thread(audit_store.stats)

    @application.get("/api/v1/policy", dependencies=[Depends(verify_admin_key)])
    async def get_policy() -> ShieldPolicy:
        return engine.policy

    @application.post("/api/v1/policy/reload", dependencies=[Depends(verify_admin_key)])
    async def reload_policy() -> dict[str, Any]:
        if not cfg.policy_path.exists():
            raise HTTPException(status_code=404, detail="Policy file not found")
        try:
            reloaded = await asyncio.to_thread(load_policy, cfg.policy_path)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid policy file: {exc}") from exc
        engine.policy = reloaded
        return {"reloaded": True, "version": reloaded.version, "mode": reloaded.mode}

    @application.get("/api/v1/redteam/latest", dependencies=[Depends(verify_admin_key)])
    async def get_latest_redteam() -> dict[str, Any]:
        if not cfg.redteam_report_path.exists():
            return {"available": False}
        data: dict[str, Any] = json.loads(cfg.redteam_report_path.read_text(encoding="utf-8"))
        return {"available": True, **data}

    @application.get("/metrics", dependencies=[Depends(verify_admin_key)])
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

    # Serve built React frontend if available.
    dist_dir = cfg.frontend_dist_dir
    if dist_dir.exists() and (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            application.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @application.get("/", include_in_schema=False)
        async def serve_spa_root() -> FileResponse:
            return FileResponse(dist_dir / "index.html")

    return application


app = create_app()
