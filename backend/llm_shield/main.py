"""FastAPI application for LLM-Shield: OpenAI/Ollama proxy, inspection API, audit, and UI."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import AsyncIterator
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from llm_shield import __version__
from llm_shield.config import Settings
from llm_shield.detectors.injection import InjectionDetector
from llm_shield.detectors.output_guard import BLOCKED_OUTPUT_MESSAGE, OutputGuard
from llm_shield.firewall import FirewallEngine, InspectionSummary, SafeStreamProcessor
from llm_shield.policy import ShieldPolicy, load_policy
from llm_shield.providers import (
    ChatMessage,
    MockProvider,
    OllamaProvider,
    OpenAIProvider,
    UpstreamProvider,
)
from llm_shield.storage.audit import AuditEvent, AuditStats, AuditStore, Decision


class OpenAIChatRequest(BaseModel):
    """OpenAI-compatible /v1/chat/completions request body."""

    model: str = "llm-shield-demo"
    messages: list[ChatMessage] = Field(min_length=1)
    stream: bool = False
    temperature: float | None = None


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


def _build_provider(settings: Settings) -> UpstreamProvider:
    if settings.provider == "openai":
        return OpenAIProvider(settings.openai_base_url, settings.openai_api_key)
    if settings.provider == "ollama":
        return OllamaProvider(settings.ollama_base_url)
    return MockProvider()


def create_app(
    settings: Settings | None = None,
    provider: UpstreamProvider | None = None,
    policy: ShieldPolicy | None = None,
) -> FastAPI:
    """Create and configure the LLM-Shield FastAPI application."""
    cfg = settings or Settings()
    active_policy = policy or (
        load_policy(cfg.policy_path) if cfg.policy_path.exists() else ShieldPolicy()
    )
    detector = InjectionDetector(model_path=cfg.model_path)
    output_guard = OutputGuard()
    audit_store = AuditStore(cfg.db_path)
    upstream = provider or _build_provider(cfg)
    engine = FirewallEngine(
        policy=active_policy,
        injection_detector=detector,
        output_guard=output_guard,
        audit_store=audit_store,
    )

    application = FastAPI(
        title="LLM-Shield",
        version=__version__,
        description="Open-source LLM firewall, reversible PII masker, and Red-Teaming suite.",
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.parsed_cors_origins(),
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def verify_api_key(authorization: str | None = Header(default=None)) -> None:
        if not cfg.api_key:
            return
        expected = f"Bearer {cfg.api_key}"
        if authorization != expected:
            raise HTTPException(status_code=401, detail="Invalid or missing API key")

    @application.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "provider": cfg.provider,
            "onnx_loaded": detector.has_onnx_model,
            "policy_version": active_policy.version,
        }

    @application.get("/v1/models", dependencies=[Depends(verify_api_key)])
    async def list_models() -> dict[str, Any]:
        now = int(time.time())
        return {
            "object": "list",
            "data": [
                {
                    "id": "llm-shield-demo",
                    "object": "model",
                    "created": now,
                    "owned_by": f"llm-shield ({cfg.provider})",
                }
            ],
        }

    @application.post(
        "/v1/chat/completions",
        dependencies=[Depends(verify_api_key)],
        response_model=None,
    )
    async def openai_chat_completions(req: OpenAIChatRequest) -> JSONResponse | StreamingResponse:
        ctx = engine.inspect_messages(
            messages=req.messages,
            endpoint="/v1/chat/completions",
            model=req.model,
        )
        if ctx.summary.blocked:
            return JSONResponse(
                status_code=403,
                content={
                    "error": {
                        "message": "Request blocked by LLM-Shield security policy.",
                        "type": "llm_shield_blocked",
                        "reasons": ctx.summary.reasons,
                        "injection_score": ctx.summary.injection.score,
                        "pii_counts": ctx.summary.pii_counts,
                    }
                },
            )

        completion_id = f"chatcmpl-{uuid.uuid4().hex[:12]}"
        created = int(time.time())

        if req.stream:

            async def event_stream() -> AsyncIterator[str]:
                processor = SafeStreamProcessor(
                    output_guard=output_guard,
                    output_policy=active_policy.output,
                    masker=ctx.masker,
                    unmask_enabled=active_policy.pii.unmask_response,
                )
                async for delta in upstream.stream(req.model, ctx.sanitized_messages):
                    out_text = processor.feed(delta)
                    if processor.blocked:
                        if ctx.audit_event is not None:
                            audit_store.mark_output_blocked(ctx.audit_event.id)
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
                        audit_store.mark_output_blocked(ctx.audit_event.id)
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

            return StreamingResponse(event_stream(), media_type="text/event-stream")

        raw_reply = await upstream.complete(req.model, ctx.sanitized_messages)
        out_res = engine.inspect_output(raw_reply, ctx.masker)
        if out_res.blocked and ctx.audit_event is not None:
            audit_store.mark_output_blocked(ctx.audit_event.id)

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
        dependencies=[Depends(verify_api_key)],
        response_model=None,
    )
    async def ollama_chat(req: OllamaChatRequest) -> JSONResponse | StreamingResponse:
        ctx = engine.inspect_messages(
            messages=req.messages,
            endpoint="/api/chat",
            model=req.model,
        )
        if ctx.summary.blocked:
            return JSONResponse(
                status_code=403,
                content={
                    "error": "Request blocked by LLM-Shield security policy.",
                    "reasons": ctx.summary.reasons,
                    "injection_score": ctx.summary.injection.score,
                },
            )

        if req.stream:

            async def ollama_stream() -> AsyncIterator[str]:
                processor = SafeStreamProcessor(
                    output_guard=output_guard,
                    output_policy=active_policy.output,
                    masker=ctx.masker,
                    unmask_enabled=active_policy.pii.unmask_response,
                )
                async for delta in upstream.stream(req.model, ctx.sanitized_messages):
                    out_text = processor.feed(delta)
                    if processor.blocked:
                        if ctx.audit_event is not None:
                            audit_store.mark_output_blocked(ctx.audit_event.id)
                        chunk = {
                            "model": req.model,
                            "message": {"role": "assistant", "content": BLOCKED_OUTPUT_MESSAGE},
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
                        audit_store.mark_output_blocked(ctx.audit_event.id)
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

            return StreamingResponse(ollama_stream(), media_type="application/x-ndjson")

        raw_reply = await upstream.complete(req.model, ctx.sanitized_messages)
        out_res = engine.inspect_output(raw_reply, ctx.masker)
        if out_res.blocked and ctx.audit_event is not None:
            audit_store.mark_output_blocked(ctx.audit_event.id)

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

    @application.post("/api/v1/inspect", dependencies=[Depends(verify_api_key)])
    async def inspect_prompt(req: InspectRequest) -> InspectResponse:
        ctx = engine.inspect_messages(
            messages=[ChatMessage(role="user", content=req.prompt)],
            endpoint="/api/v1/inspect",
            model=req.model,
        )
        if ctx.summary.blocked or not req.run_completion:
            return InspectResponse(inspection=ctx.summary)

        raw_reply = await upstream.complete(req.model, ctx.sanitized_messages)
        out_res = engine.inspect_output(raw_reply, ctx.masker)
        if out_res.blocked and ctx.audit_event is not None:
            audit_store.mark_output_blocked(ctx.audit_event.id)
        return InspectResponse(
            inspection=ctx.summary,
            response_text=out_res.safe_text,
            output_blocked=out_res.blocked,
            output_reasons=out_res.reasons,
        )

    @application.get("/api/v1/logs", dependencies=[Depends(verify_api_key)])
    async def get_logs(
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
        decision: Annotated[Decision | None, Query()] = None,
    ) -> list[AuditEvent]:
        return audit_store.list_events(limit=limit, decision=decision)

    @application.get("/api/v1/stats", dependencies=[Depends(verify_api_key)])
    async def get_stats() -> AuditStats:
        return audit_store.stats()

    @application.get("/api/v1/policy", dependencies=[Depends(verify_api_key)])
    async def get_policy() -> ShieldPolicy:
        return active_policy

    @application.get("/api/v1/redteam/latest", dependencies=[Depends(verify_api_key)])
    async def get_latest_redteam() -> dict[str, Any]:
        if not cfg.redteam_report_path.exists():
            return {"available": False}
        data: dict[str, Any] = json.loads(cfg.redteam_report_path.read_text(encoding="utf-8"))
        return {"available": True, **data}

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
