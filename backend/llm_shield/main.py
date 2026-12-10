"""FastAPI app factory for LLM-Shield: OpenAI/Ollama proxy, inspection API, audit, and UI."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import time
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Annotated, Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from llm_shield import __version__
from llm_shield.config import Settings
from llm_shield.detectors.injection import InjectionDetector
from llm_shield.detectors.output_guard import BLOCKED_OUTPUT_MESSAGE, OutputGuard
from llm_shield.detectors.tool_guard import ToolCallDecision, ToolCallGuard
from llm_shield.firewall import (
    FirewallContext,
    FirewallEngine,
    InspectionSummary,
    SafeStreamProcessor,
)
from llm_shield.metrics import HttpMetricsMiddleware, ShieldMetrics
from llm_shield.policy import ShieldPolicy, load_policy
from llm_shield.policy_reload import PolicyReloadMiddleware, PolicyWatcher
from llm_shield.providers import (
    ChatMessage,
    MockProvider,
    OllamaProvider,
    OpenAIProvider,
    UpstreamProvider,
)
from llm_shield.routes.admin import build_admin_router
from llm_shield.security import (
    MaxBodySizeMiddleware,
    ProxyKeyRing,
    RateLimitPolicy,
    SecurityMiddleware,
    build_rate_limiter,
)
from llm_shield.storage.audit import AuditEvent, AuditStore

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


async def _iter_safe_stream(
    raw_stream: AsyncIterator[str],
    ctx: FirewallContext,
    output_guard: OutputGuard,
    engine: FirewallEngine,
    audit_store: AuditStore,
    format_chunk: Callable[[str], str],
    format_blocked: Callable[[str], str],
    format_done: Callable[[], str],
    format_error: Callable[[], str],
) -> AsyncIterator[str]:
    """Shared O(1) streaming loop for both OpenAI SSE and Ollama NDJSON."""
    processor = SafeStreamProcessor(
        output_guard=output_guard,
        output_policy=engine.policy.output,
        masker=ctx.masker,
        unmask_enabled=engine.policy.pii.unmask_response,
        system_prompts=ctx.system_prompts,
    )

    async def _mark_blocked() -> None:
        if ctx.audit_event is not None:
            await asyncio.to_thread(
                audit_store.mark_output_blocked,
                ctx.audit_event.id,
                processor.block_reasons,
            )

    try:
        async for delta in raw_stream:
            out_text = processor.feed(delta)
            if processor.blocked:
                await _mark_blocked()
                yield format_blocked(BLOCKED_OUTPUT_MESSAGE)
                return
            if out_text:
                yield format_chunk(out_text)

        tail = processor.flush()
        if processor.blocked:
            await _mark_blocked()
            yield format_blocked(BLOCKED_OUTPUT_MESSAGE)
            return
        if tail:
            yield format_chunk(tail)
        yield format_done()
    except (httpx.HTTPError, json.JSONDecodeError):
        yield format_error()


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
    if cfg.env == "production" and not detector.has_onnx_model:
        raise RuntimeError(
            f"Injection model not loaded from {cfg.model_path}: refusing to start in production "
            "(the firewall would let every prompt through)."
        )
    output_guard = OutputGuard()
    audit_store = AuditStore(
        cfg.db_path,
        max_rows=cfg.audit_max_rows,
        ip_hash_salt=cfg.ip_hash_salt.get_secret_value(),
        retention_days=cfg.audit_retention_days,
    )
    shared_http = httpx.AsyncClient(timeout=60.0, follow_redirects=False)
    upstream = provider or _build_provider(cfg, shared_client=shared_http)
    engine = FirewallEngine(
        policy=active_policy,
        injection_detector=detector,
        output_guard=output_guard,
        audit_store=audit_store,
        store_audit_preview=cfg.audit_store_preview,
    )
    rate_limiter = build_rate_limiter(cfg)
    keyring = ProxyKeyRing.from_settings(cfg)
    metrics = ShieldMetrics()
    audit_store.set_observer(metrics)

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
    # Middleware order (LIFO): MaxBodySize runs inside SecurityMiddleware so 413 responses
    # still receive full security headers and X-Request-ID.
    application.add_middleware(MaxBodySizeMiddleware, max_body_bytes=cfg.max_body_bytes)
    application.add_middleware(
        SecurityMiddleware,
        rate_limiter=rate_limiter,
        keyring=keyring,
        limits=RateLimitPolicy.from_settings(cfg),
        metrics=metrics,
    )
    application.add_middleware(
        PolicyReloadMiddleware,
        watcher=PolicyWatcher(cfg.policy_path, cfg.policy_reload_interval_s, metrics=metrics),
    )
    application.add_middleware(HttpMetricsMiddleware, metrics=metrics)
    application.state.metrics = metrics
    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.parsed_cors_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    def _log_auth_failure(scope: str, request: Request) -> None:
        logger.warning(
            json.dumps(
                {
                    "event": "auth_failed",
                    "scope": scope,
                    "path": request.url.path,
                    "client_ip_hash": audit_store.anonymize_ip(_client_ip(request)),
                    "request_id": _req_id(request),
                }
            )
        )

    def verify_proxy_key(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
    ) -> None:
        if not keyring.authorize(request, authorization):
            _log_auth_failure("proxy", request)
            raise HTTPException(status_code=401, detail="Invalid or missing proxy API key")

    def verify_admin_key(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
    ) -> None:
        secret = cfg.effective_admin_key()
        if not _constant_time_bearer_ok(authorization, secret):
            _log_auth_failure("admin", request)
            raise HTTPException(status_code=401, detail="Invalid or missing admin API key")

    def _effective_max_tokens(requested: int | None) -> int:
        cap = engine.policy.limits.max_output_tokens
        return cap if requested is None else min(requested, cap)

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
    async def health() -> JSONResponse:
        # Public endpoint: no environment, provider or version details.
        loaded = detector.has_onnx_model
        return JSONResponse(
            {
                "status": "ok" if loaded else "degraded",
                "onnx_loaded": loaded,
                "policy_version": engine.policy.version,
            },
            status_code=200 if loaded else 503,
        )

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

            def _sse_chunk(content: str, finish_reason: str | None = None) -> str:
                payload = {
                    "id": completion_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": req.model,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"content": content} if content else {},
                            "finish_reason": finish_reason,
                        }
                    ],
                }
                return f"data: {json.dumps(payload)}\n\n"

            raw_stream = upstream.stream(
                req.model,
                ctx.sanitized_messages,
                max_tokens=max_tokens,
                temperature=req.temperature,
                top_p=req.top_p,
            )
            return StreamingResponse(
                _iter_safe_stream(
                    raw_stream=raw_stream,
                    ctx=ctx,
                    output_guard=output_guard,
                    engine=engine,
                    audit_store=audit_store,
                    format_chunk=lambda txt: _sse_chunk(txt, None),
                    format_blocked=lambda msg: (
                        _sse_chunk(msg, "content_filter") + "data: [DONE]\n\n"
                    ),
                    format_done=lambda: _sse_chunk("", "stop") + "data: [DONE]\n\n",
                    format_error=lambda: (
                        "data: "
                        + json.dumps(
                            {
                                "error": {
                                    "message": "Upstream LLM stream interrupted",
                                    "type": "bad_gateway",
                                }
                            }
                        )
                        + "\n\ndata: [DONE]\n\n"
                    ),
                ),
                media_type="text/event-stream",
            )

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

            def _ndjson(content: str, done: bool) -> str:
                return (
                    json.dumps(
                        {
                            "model": req.model,
                            "message": {"role": "assistant", "content": content},
                            "done": done,
                        }
                    )
                    + "\n"
                )

            raw_stream = upstream.stream(req.model, ctx.sanitized_messages, max_tokens=max_tokens)
            return StreamingResponse(
                _iter_safe_stream(
                    raw_stream=raw_stream,
                    ctx=ctx,
                    output_guard=output_guard,
                    engine=engine,
                    audit_store=audit_store,
                    format_chunk=lambda txt: _ndjson(txt, False),
                    format_blocked=lambda msg: _ndjson(msg, True),
                    format_done=lambda: _ndjson("", True),
                    format_error=lambda: (
                        json.dumps({"error": "Upstream LLM stream interrupted", "done": True})
                        + "\n"
                    ),
                ),
                media_type="application/x-ndjson",
            )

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
    async def inspect_tool_call(request: Request, req: ToolInspectRequest) -> ToolCallDecision:
        start = time.perf_counter()
        allowed = set(engine.policy.limits.allowed_tools)
        guard = ToolCallGuard(allowed_tools=allowed, injection_detector=detector)
        decision = await asyncio.to_thread(
            guard.inspect,
            req.tool_name,
            req.arguments,
            engine.policy,
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        await asyncio.to_thread(
            audit_store.record,
            AuditEvent(
                request_id=_req_id(request),
                client_ip_hash=audit_store.anonymize_ip(_client_ip(request)),
                endpoint="/api/v1/tools/inspect",
                model="tool-guard",
                decision="allow" if decision.allowed else "block",
                injection_score=decision.injection_score,
                heuristic_score=decision.heuristic_score,
                ml_score=decision.ml_score,
                categories=decision.reasons,
                latency_ms=elapsed_ms,
                sanitized_prompt_preview=(
                    f"[tool] {req.tool_name}" if cfg.audit_store_preview else ""
                ),
            ),
        )
        return decision

    application.state.engine = engine
    application.include_router(build_admin_router(cfg, engine, audit_store, verify_admin_key))

    dist_dir = cfg.frontend_dist_dir
    if dist_dir.exists() and (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            application.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @application.get("/", include_in_schema=False)
        async def serve_spa_root() -> FileResponse:
            return FileResponse(dist_dir / "index.html")

    return application
