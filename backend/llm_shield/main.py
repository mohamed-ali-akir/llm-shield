"""FastAPI app factory for LLM-Shield: OpenAI/Ollama proxy, inspection API, audit, and UI."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from email.utils import parsedate_to_datetime
from typing import Annotated, Any, TypeVar

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exception_handlers import (
    http_exception_handler,
    request_validation_exception_handler,
)
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from llm_shield import __version__
from llm_shield.config import Settings
from llm_shield.detectors.injection import InjectionDetector
from llm_shield.detectors.output_guard import AUDIT_ENFORCED_REASONS, OutputGuard
from llm_shield.detectors.tool_guard import ToolCallDecision, ToolCallGuard
from llm_shield.firewall import (
    INPUT_NOTES,
    FirewallContext,
    FirewallEngine,
    InspectionSummary,
    conversation_keys,
    nfkc_length,
    request_definitions,
)
from llm_shield.inspection_limits import InspectionGate, InspectionRejected, build_char_budget
from llm_shield.metrics import HttpMetricsMiddleware, InstrumentedUpstream, ShieldMetrics
from llm_shield.ollama_compat import (
    OllamaChatRequest,
    OllamaStreamWriter,
    from_openai_completion,
    to_openai_messages,
    to_openai_params,
)
from llm_shield.policy import (
    ShieldPolicy,
    load_policy,
    production_choices_error,
    with_leading_system,
)
from llm_shield.policy_reload import PolicyReloadMiddleware, PolicyWatcher
from llm_shield.providers import (
    ChatMessage,
    UpstreamError,
    UpstreamProvider,
    UpstreamStatusError,
    UpstreamStream,
    build_upstream,
    content_text,
)
from llm_shield.request_fields import allowed_fields, ambiguous_field
from llm_shield.response_guard import ResponseGuard
from llm_shield.routes.admin import build_admin_router
from llm_shield.security import (
    MaxBodySizeMiddleware,
    ProxyKeyRing,
    RateLimitBackendError,
    RateLimitPolicy,
    SecurityMiddleware,
    bearer_token,
    build_rate_limiter,
    error_response,
    is_proxy_path,
)
from llm_shield.storage.audit import AuditEvent, AuditStore
from llm_shield.storage.provenance import build_provenance_store
from llm_shield.workers import WorkerCheck

logger = logging.getLogger("llm_shield.security")
proxy_logger = logging.getLogger("llm_shield.proxy")

JSON = dict[str, Any]
_T = TypeVar("_T")


class OpenAIChatRequest(BaseModel):
    """OpenAI `/v1/chat/completions` request.

    Fields outside the model are kept in `model_extra`; the route checks them against the
    provider's allowlist (`llm_shield.request_fields`) before anything is relayed.
    """

    model_config = ConfigDict(extra="allow")

    model: str = Field(min_length=1, max_length=256)
    messages: list[ChatMessage] = Field(min_length=1)
    stream: bool = False
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    top_p: float | None = Field(default=None, ge=0.0, le=1.0)
    max_tokens: int | None = Field(default=None, ge=1, le=128_000)
    max_completion_tokens: int | None = Field(default=None, ge=1)
    # Upper bound set by the policy (`limits.max_choices`), checked by the route.
    n: int | None = Field(default=None, ge=1)
    tools: list[JSON] | None = None
    functions: list[JSON] | None = None

    def tool_names(self) -> list[str]:
        """Names of the tools (and legacy functions) the request declares."""
        return declared_tool_names(self.tools) + [
            name if isinstance(name := fn.get("name"), str) else "" for fn in self.functions or []
        ]

    def definitions(self) -> list[Any]:
        """Fields the model reads besides the messages: tool definitions and response schema."""
        return request_definitions(
            {**(self.model_extra or {}), "tools": self.tools, "functions": self.functions}
        )


def declared_tool_names(tools: list[JSON] | None) -> list[str]:
    """Name of each declared tool, whatever its type (`function`, `custom`...).

    A tool without a readable name gives "", which no allowlist contains: it fails closed.
    """
    names: list[str] = []
    for tool in tools or []:
        spec = tool.get(str(tool.get("type") or "function"))
        name = spec.get("name") if isinstance(spec, dict) else None
        names.append(name if isinstance(name, str) else "")
    return names


class ToolInspectRequest(BaseModel):
    """Request body for inspecting an LLM tool call via ToolCallGuard."""

    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] | str = Field(default_factory=dict)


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


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _req_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", ""))


# Classifier details hidden from proxy keys (an oracle to tune an attack under the threshold).
_CLASSIFIER_DETAILS = {"heuristic_score", "ml_score", "matched_rules"}


def _constant_time_bearer_ok(authorization: str | None, expected_secret: str) -> bool:
    if not expected_secret:
        return True
    token = bearer_token(authorization)
    if token is None:
        return False
    return hmac.compare_digest(token.encode("utf-8"), expected_secret.encode("utf-8"))


def _too_large_message(limit: JSON) -> str:
    """413 message naming the limit that was reached and how it is counted."""
    code, value, bound = limit.get("code"), limit.get("value"), limit.get("limit")
    if code == "max_prompt_chars_exceeded":
        return (
            f"Request too large for LLM-Shield inspection: {value} characters to classify, "
            f"over limits.max_prompt_chars={bound}. They are counted after Unicode NFKC "
            "normalization (an ellipsis or a ligature counts several characters), over the "
            "texts not inspected yet (the operator prompt, released assistant replies and "
            "texts already classified are not counted)."
        )
    if code == "max_total_chars_exceeded":
        return (
            f"Request too large for LLM-Shield inspection: {value} characters readable by the "
            f"inspection (history, system prompt, tool arguments and definitions included), "
            f"over limits.max_total_chars={bound}."
        )
    if code == "max_messages_exceeded":
        return (
            f"Request too large for LLM-Shield inspection: {value} messages, over "
            f"limits.max_messages={bound}."
        )
    return "Request too large for LLM-Shield inspection."


def upstream_failure(exc: Exception) -> tuple[int, JSON]:
    """Map an upstream failure to the status and OpenAI error object returned to the client.

    An error status from the upstream is relayed as is: a 4xx with the upstream's OpenAI error
    fields, a 5xx with a generic message (its body may be an HTML page). A broken connection or an
    unexpected body is a bad gateway (502); a timeout is a gateway timeout (504).
    """
    if isinstance(exc, UpstreamStatusError) and 500 <= exc.status_code < 600:
        return exc.status_code, {
            "error": {
                "message": f"Upstream LLM error (HTTP {exc.status_code}).",
                "type": "upstream_error",
                "param": None,
                "code": None,
            }
        }
    if isinstance(exc, UpstreamStatusError) and 400 <= exc.status_code < 500:
        error: JSON = {
            "message": f"Upstream LLM rejected the request (HTTP {exc.status_code}).",
            "type": "upstream_error",
            "param": None,
            "code": None,
        }
        upstream_error = exc.body.get("error") if isinstance(exc.body, dict) else None
        if isinstance(upstream_error, dict):
            for key in ("message", "type", "param", "code"):
                value = upstream_error.get(key)
                if isinstance(value, str | int) and not isinstance(value, bool):
                    error[key] = value
        return exc.status_code, {"error": error}
    if isinstance(exc, httpx.TimeoutException):
        return 504, {
            "error": {
                "message": "Upstream LLM request timed out",
                "type": "upstream_timeout",
                "param": None,
                "code": None,
            }
        }
    return 502, {
        "error": {
            "message": "Upstream LLM error",
            "type": "bad_gateway",
            "param": None,
            "code": None,
        }
    }


UPSTREAM_STATUS_HEADER = "X-LLM-Shield-Upstream-Status"
_RETRY_AFTER_STATUSES = frozenset({429, 503})
# Longest wait relayed to a client (one day): a larger `Retry-After` is dropped.
MAX_RETRY_AFTER_S = 86_400


def _valid_retry_after(value: str | None, now: float | None = None) -> str | None:
    """The upstream `Retry-After` value if it is a delay in seconds or an HTTP date, at most
    `MAX_RETRY_AFTER_S` ahead (a date already past is relayed: it means "now")."""
    if value is None:
        return None
    value = value.strip()
    if value.isascii() and value.isdigit() and len(value) <= 9:
        return value if int(value) <= MAX_RETRY_AFTER_S else None
    if len(value) <= 64 and value.isascii() and value.isprintable():
        try:
            when = parsedate_to_datetime(value)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
        if when.tzinfo is None:
            return None
        if when.timestamp() - (time.time() if now is None else now) > MAX_RETRY_AFTER_S:
            return None
        return value
    return None


def upstream_failure_headers(exc: Exception) -> dict[str, str]:
    """Headers of an error response caused by the upstream.

    `X-LLM-Shield-Upstream-Status` tells an upstream failure from a refusal of the shield itself:
    the upstream HTTP status, `timeout`, or `error` (unreachable, broken or invalid answer). The
    upstream `Retry-After` (checked and bounded) and `x-ratelimit-*` counters are relayed on 429
    and 503.
    """
    if isinstance(exc, UpstreamStatusError):
        headers = {UPSTREAM_STATUS_HEADER: str(exc.status_code)}
        if exc.status_code in _RETRY_AFTER_STATUSES:
            headers.update(exc.rate_limit_headers)
            retry_after = _valid_retry_after(exc.retry_after)
            if retry_after:
                headers["Retry-After"] = retry_after
        return headers
    if isinstance(exc, httpx.TimeoutException):
        return {UPSTREAM_STATUS_HEADER: "timeout"}
    return {UPSTREAM_STATUS_HEADER: "error"}


def create_app(
    settings: Settings | None = None,
    provider: UpstreamProvider | None = None,
    policy: ShieldPolicy | None = None,
) -> FastAPI:
    """Create and configure the hardened LLM-Shield FastAPI application."""
    cfg = settings or Settings()
    active_policy = with_leading_system(
        policy or (load_policy(cfg.policy_path) if cfg.policy_path.exists() else ShieldPolicy()),
        cfg.leading_system_policy,
    )
    if cfg.env == "production" and (error := production_choices_error(active_policy)):
        # Settings dangerous for a RAG application are never left to a default in production.
        raise RuntimeError(error)
    if cfg.env == "production" and cfg.leading_system_policy is None:
        # docker-compose requires the variable; another launcher takes the file's value.
        logger.warning(
            json.dumps(
                {
                    "event": "leading_system_policy_from_file",
                    "value": active_policy.limits.leading_system_policy,
                    "detail": "set LLM_SHIELD_LEADING_SYSTEM_POLICY to choose at start-up",
                }
            )
        )
    model_files_present = cfg.model_path.exists() and cfg.model_meta_path.exists()
    if cfg.env == "production" or model_files_present:
        # In production a missing or tampered model stops the start-up (fail closed).
        detector = InjectionDetector(
            model_path=cfg.model_path,
            meta_path=cfg.model_meta_path,
            verify_sha256=cfg.verify_onnx_sha256,
            intra_op_threads=cfg.onnx_threads,
            max_windows=cfg.max_windows_per_text,
        )
    else:
        logger.warning(
            "Injection model not found at %s: heuristics only, /health reports degraded. "
            "Run `python scripts/fetch_model.py`.",
            cfg.model_path,
        )
        detector = InjectionDetector(model_path=None)
    output_guard = OutputGuard()
    audit_store = AuditStore(
        cfg.db_path,
        max_rows=cfg.audit_max_rows,
        ip_hash_salt=cfg.ip_hash_salt.get_secret_value(),
        retention_days=cfg.audit_retention_days,
    )
    upstream: UpstreamProvider = provider or build_upstream(cfg)
    provenance = build_provenance_store(cfg)
    engine = FirewallEngine(
        policy=active_policy,
        injection_detector=detector,
        output_guard=output_guard,
        audit_store=audit_store,
        store_audit_preview=cfg.audit_store_preview,
        provenance=provenance,
    )
    rate_limiter = build_rate_limiter(cfg)
    char_budget = build_char_budget(cfg)
    inspection_gate = InspectionGate(cfg.max_concurrent_inspections, cfg.inspection_queue_timeout_s)
    keyring = ProxyKeyRing.from_settings(cfg)
    metrics = ShieldMetrics()
    audit_store.set_observer(metrics)
    upstream = InstrumentedUpstream(upstream, metrics, cfg.provider)
    # Several workers without PROMETHEUS_MULTIPROC_DIR: logged now if declared, and checked
    # again on every /metrics and /api/v1/health call (see llm_shield.workers).
    worker_check = WorkerCheck(cfg.db_path)
    worker_check.status()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        heartbeat = asyncio.create_task(worker_check.run_heartbeat())
        try:
            yield
        finally:
            heartbeat.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await heartbeat
            if provider is None:
                await upstream.aclose()
            provenance.close()
            worker_check.close()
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
        watcher=PolicyWatcher(
            cfg.policy_path,
            cfg.policy_reload_interval_s,
            metrics=metrics,
            require_choices=is_prod,
            leading_system=cfg.leading_system_policy,
        ),
    )
    application.add_middleware(HttpMetricsMiddleware, metrics=metrics)
    application.state.metrics = metrics
    application.state.worker_check = worker_check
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

    def verify_metrics_key(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
    ) -> None:
        metrics_key = cfg.metrics_api_key.get_secret_value().strip()
        if not (metrics_key and _constant_time_bearer_ok(authorization, metrics_key)):
            verify_admin_key(request, authorization)

    def verify_inspect_key(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
    ) -> None:
        # The inspection endpoints answer the admin key too, with the classifier's details.
        if not keyring.is_admin(authorization):
            verify_proxy_key(request, authorization)

    def _shows_details(request: Request) -> bool:
        """Classifier scores and rules: for the admin key, or every key if the operator says so."""
        return cfg.expose_block_details_on_proxy or keyring.is_admin(
            request.headers.get("Authorization")
        )

    def _token_cap() -> int:
        # The environment can only lower the policy's ceiling, never lift it.
        policy_cap = engine.policy.limits.max_output_tokens
        return min(cfg.max_output_tokens or policy_cap, policy_cap)

    def _cap(requested: int | None, capped: JSON) -> int:
        """Lower `requested` to the token ceiling; records the change in `capped`."""
        cap = _token_cap()
        if requested is None:
            return cap
        if requested > cap:
            capped.update(requested=requested, applied=cap)
        return min(requested, cap)

    def _cap_headers(capped: JSON) -> dict[str, str]:
        if not capped:
            return {}
        return {"X-LLM-Shield-Max-Tokens-Capped": f"{capped['requested']}->{capped['applied']}"}

    def _proxy_block_payload(
        summary: InspectionSummary,
        request_id: str,
        openai_format: bool = True,
    ) -> dict[str, Any]:
        if openai_format:
            error_obj: dict[str, Any] = {
                "message": "Request blocked by LLM-Shield security policy.",
                "type": "llm_shield_blocked",
                "param": None,
                "code": None,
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

    def _refusal(summary: InspectionSummary, request_id: str, openai_format: bool) -> JSONResponse:
        """403 for a security refusal; 413 for a request refused only for its size."""
        if not summary.too_large:
            return JSONResponse(
                status_code=403,
                content=_proxy_block_payload(summary, request_id, openai_format=openai_format),
            )
        message = _too_large_message(summary.limit_exceeded or {})
        body: dict[str, Any] = {"type": "llm_shield_too_large", "request_id": request_id}
        # Which limit, the measured value and the configured limit: the client can act on it
        # (shorten the history, split the document). Not a security detail.
        body.update(summary.limit_exceeded or {})
        if cfg.expose_block_details_on_proxy:
            body["reasons"] = summary.reasons
        if openai_format:
            error = {"message": message, "param": None, "code": None, **body}
            return JSONResponse(status_code=413, content={"error": error})
        return JSONResponse(status_code=413, content={"error": message, **body})

    def _failure_response(exc: Exception, openai_format: bool = True) -> JSONResponse:
        status, body = upstream_failure(exc)
        # An upstream error message is model-side text too: it goes through the output guard.
        message = body["error"]["message"]
        if engine.output_guard.inspect(message, engine.policy.output).blocked:
            body["error"]["message"] = f"Upstream LLM rejected the request (HTTP {status})."
        proxy_logger.warning(
            json.dumps({"event": "upstream_failure", "status": status, "error": type(exc).__name__})
        )
        if not openai_format:
            body = {"error": body["error"]["message"]}
        return JSONResponse(status_code=status, content=body, headers=upstream_failure_headers(exc))

    async def _mark_output_blocked(ctx: FirewallContext, guard: ResponseGuard) -> None:
        """Record a blocked output in the audit log; log the findings that did not block."""
        _log_output_notes(ctx.audit_event.request_id if ctx.audit_event else "", guard)
        if guard.blocked and ctx.audit_event is not None:
            await asyncio.to_thread(
                audit_store.mark_output_blocked, ctx.audit_event.id, guard.reasons
            )
        if guard.would_block and ctx.audit_event is not None:
            # Audit mode: the response passed, but enforce mode would have blocked it.
            await asyncio.to_thread(
                audit_store.mark_output_would_block,
                ctx.audit_event.id,
                guard.would_block,
                ctx.audit_event.endpoint,
            )

    def _log_output_notes(request_id: str, guard: ResponseGuard) -> None:
        # Findings that did not block (PII logged or masked, links neutralized): types only.
        if guard.notes:
            proxy_logger.info(
                json.dumps(
                    {"event": "output_findings", "request_id": request_id, "notes": guard.notes}
                )
            )

    def _shield_info(ctx: FirewallContext, guard: ResponseGuard, capped: JSON) -> JSON:
        info: JSON = {
            "decision": ctx.summary.decision,
            "pii_counts": ctx.summary.pii_counts,
            "output_blocked": guard.blocked,
            "output_notes": guard.notes,
            "latency_ms": ctx.summary.latency_ms,
        }
        if cfg.expose_block_details_on_proxy:
            # A score on every answer is an oracle to tune an attack just under the threshold.
            info["injection_score"] = ctx.summary.injection.score
        # What the shield changed in, or let through unread from, the request: the application
        # needs it (a trimmed history is not the conversation it sent).
        input_notes = [r for r in ctx.summary.reasons if r in INPUT_NOTES]
        if input_notes:
            info["input_notes"] = input_notes
        if ctx.summary.would_block or guard.would_block:
            info["would_block"] = ctx.summary.would_block
            info["output_would_block"] = guard.would_block
        if capped:
            info["max_tokens_capped"] = capped
        return info

    async def _budget_call(call: Awaitable[int | None], before: bool) -> int:
        """Run a character-budget backend call; on failure, follow the rate limit's choice.

        A failure after the inspection (`before=False`) is only logged: the work is done.
        """
        try:
            return int(await call or 0)
        except RateLimitBackendError as exc:
            fail_open = cfg.rate_limit_fail_open() or not before
            logger.error(json.dumps({"event": "char_budget_backend_error", "error": str(exc)}))
            metrics.rate_limit_backend_errors.labels("allowed" if fail_open else "rejected").inc()
            if fail_open:
                return 0
            raise InspectionRejected(
                503, "Inspection budget backend unavailable. Please retry later.", 5
            ) from exc

    def _client_bucket(request: Request) -> str:
        return str(getattr(request.state, "client_bucket", "") or f"ip:{_client_ip(request)}")

    async def _bounded(
        request: Request, run: Callable[[], _T], chars_of: Callable[[_T], int]
    ) -> _T:
        """Run an inspection under the CPU bounds: per-key character budget, then a free slot.

        `chars_of` gives the characters the inspection sent to the classifier, charged to the
        budget afterwards.
        """
        bucket = _client_bucket(request)
        char_limit = cfg.inspect_chars_per_minute
        if char_limit > 0:
            wait_s = await _budget_call(char_budget.exhausted(bucket, char_limit), before=True)
            if wait_s:
                metrics.inspection_rejected.labels("char_budget").inc()
                raise InspectionRejected(
                    429, "Inspection budget exceeded. Please retry later.", wait_s
                )
        if not await inspection_gate.acquire():
            metrics.inspection_rejected.labels("busy").inc()
            raise InspectionRejected(503, "Firewall busy. Please retry shortly.", 1)
        loop = asyncio.get_running_loop()

        def job() -> _T:
            # The slot is freed when the computation ends, not when the request is cancelled
            # (a cancelled coroutine leaves its thread running).
            try:
                return run()
            finally:
                loop.call_soon_threadsafe(inspection_gate.release)

        result = await asyncio.to_thread(job)
        chars = chars_of(result)
        metrics.inspected_chars.inc(chars)
        if char_limit > 0 and chars:
            await _budget_call(char_budget.charge(bucket, chars), before=False)
        return result

    async def _inspect_request(
        request: Request,
        messages: list[ChatMessage],
        endpoint: str,
        model: str,
        tool_names: list[str],
        definitions: list[Any] | None = None,
    ) -> FirewallContext:
        ctx = await _bounded(
            request,
            lambda: engine.inspect_messages(
                messages,
                endpoint,
                model,
                True,
                _req_id(request),
                _client_ip(request),
                tool_names,
                definitions,
                getattr(request.state, "api_key_name", None),
            ),
            lambda ctx: ctx.inspected_chars,
        )
        if ctx.system_prompts and not ctx.summary.blocked:
            # Prompt n-grams the earlier turns of this conversation released (multi-turn leak).
            ctx.conversation, earlier = conversation_keys(_client_bucket(request), messages)
            ctx.prior_leak = await asyncio.to_thread(engine.conversation_leaks, earlier)
        return ctx

    @application.exception_handler(InspectionRejected)
    async def _inspection_rejected(request: Request, exc: InspectionRejected) -> JSONResponse:
        return error_response(
            request.url.path,
            exc.status_code,
            exc.message,
            "llm_shield_unavailable",
            headers={"Retry-After": str(max(1, exc.retry_after))},
        )

    @application.exception_handler(RequestValidationError)
    async def _invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Proxy routes answer in the client's format (OpenAI, Ollama on /api/chat), with 400
        # like OpenAI; the admin and inspection API keep FastAPI's 422 detail.
        if not is_proxy_path(request.url.path):
            return await request_validation_exception_handler(request, exc)
        errors = exc.errors()
        first = errors[0] if errors else {}
        loc = [str(part) for part in first.get("loc", ()) if part != "body"]
        # A JSON syntax error locates a character offset, not a field.
        param = None if first.get("type") == "json_invalid" else ".".join(loc) or None
        message = str(first.get("msg") or "Invalid request body.")
        if param:
            message = f"{message} ({param})"
        return error_response(request.url.path, 400, message, "invalid_request_error", param=param)

    @application.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if not is_proxy_path(request.url.path):
            return await http_exception_handler(request, exc)
        code = "invalid_api_key" if exc.status_code == 401 else None
        kind = "invalid_request_error" if exc.status_code < 500 else "server_error"
        return error_response(
            request.url.path,
            exc.status_code,
            str(exc.detail),
            kind,
            code=code,
            headers=dict(exc.headers or {}),
        )

    async def _guarded_completion(
        ctx: FirewallContext, payload: JSON
    ) -> tuple[JSON, ResponseGuard]:
        """Call the upstream (non-streamed) and inspect its answer; raises upstream errors."""
        data = await upstream.complete(payload)
        guard = ResponseGuard(engine, ctx)
        safe = await asyncio.to_thread(guard.inspect_completion, data)
        await _mark_output_blocked(ctx, guard)
        return safe, guard

    async def _guarded_chunks(
        stream: UpstreamStream, guard: ResponseGuard, expected_choices: int
    ) -> AsyncIterator[JSON]:
        try:
            async for chunk in guard.guard_stream(stream.events(), expected_choices):
                yield chunk
        finally:
            await stream.aclose()

    def _status() -> str:
        return "ok" if detector.has_onnx_model else "degraded"

    @application.get("/health")
    async def health() -> JSONResponse:
        # Public endpoint: the service state only (503 without the injection model).
        status = _status()
        return JSONResponse({"status": status}, status_code=200 if status == "ok" else 503)

    @application.get("/api/v1/health/details", dependencies=[Depends(verify_admin_key)])
    async def health_details() -> JSON:
        # Deployment details stay behind the admin key (GRILLE.md, C1).
        return {
            "status": _status(),
            "version": __version__,
            "env": cfg.env,
            "provider": cfg.provider,
            "policy_version": engine.policy.version,
            "policy_mode": engine.policy.mode,
            "onnx_loaded": detector.has_onnx_model,
        }

    @application.get("/v1/models", dependencies=[Depends(verify_proxy_key)], response_model=None)
    async def list_models() -> JSONResponse | JSON:
        allowed = engine.policy.limits.allowed_models
        if allowed:
            now = int(time.time())
            return {
                "object": "list",
                "data": [
                    {
                        "id": model_id,
                        "object": "model",
                        "created": now,
                        "owned_by": f"llm-shield ({cfg.provider})",
                    }
                    for model_id in allowed
                ],
            }
        try:
            return await upstream.list_models()
        except (UpstreamError, httpx.HTTPError) as exc:
            return _failure_response(exc)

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
        limits = engine.policy.limits
        extra = req.model_extra or {}
        allowed = allowed_fields(cfg.provider, limits.extra_request_fields)
        unknown = [key for key in extra if key not in allowed]
        if unknown and limits.unknown_request_fields == "reject":
            # Refused in audit mode too, like an invalid body: the shield cannot relay what it
            # does not know. Logged (names only) for the audit review.
            proxy_logger.warning(
                json.dumps(
                    {"event": "request_fields_refused", "request_id": rid, "fields": unknown}
                )
            )
            return error_response(
                request.url.path,
                400,
                f"Unsupported request field(s) for provider {cfg.provider}: "
                f"{', '.join(unknown)}. LLM-Shield relays only the fields it knows "
                "(limits.unknown_request_fields, limits.extra_request_fields).",
                "invalid_request_error",
                param=unknown[0],
                code="unsupported_field",
            )
        if unknown:
            proxy_logger.info(
                json.dumps(
                    {"event": "request_fields_dropped", "request_id": rid, "fields": unknown}
                )
            )
        ambiguous = ambiguous_field(
            {
                "messages": [m.to_wire() for m in req.messages],
                "tools": req.tools,
                "functions": req.functions,
                "tool_choice": extra.get("tool_choice"),
            }
        )
        if ambiguous is not None:
            proxy_logger.warning(
                json.dumps(
                    {"event": "request_fields_refused", "request_id": rid, "fields": [ambiguous]}
                )
            )
            return error_response(
                request.url.path,
                400,
                f"{ambiguous} differs only by its case from another key of the same object: "
                "the upstream could read a value the shield did not inspect.",
                "invalid_request_error",
                param=ambiguous,
                code="ambiguous_field",
            )
        if req.n is not None and req.n > limits.max_choices:
            proxy_logger.warning(
                json.dumps({"event": "max_choices_exceeded", "request_id": rid, "n": req.n})
            )
            return error_response(
                request.url.path,
                400,
                f"n={req.n} is over the limit of {limits.max_choices} choices per request "
                "(limits.max_choices).",
                "invalid_request_error",
                param="n",
                code="invalid_value",
            )
        # Fields the operator declared for its own backend: classified like a definition.
        declared = {key: extra[key] for key in limits.extra_request_fields if key in extra}
        ctx = await _inspect_request(
            request,
            req.messages,
            "/v1/chat/completions",
            req.model,
            req.tool_names(),
            [*req.definitions(), *([declared] if declared else [])],
        )
        if ctx.summary.blocked:
            return _refusal(ctx.summary, rid, openai_format=True)

        payload: JSON = req.model_dump(exclude_unset=True)
        for key in unknown:  # unknown_request_fields: drop
            payload.pop(key, None)
        payload["messages"] = [m.to_wire() for m in ctx.sanitized_messages]
        payload["stream"] = req.stream
        capped: JSON = {}
        if req.max_completion_tokens is not None:
            payload["max_completion_tokens"] = _cap(req.max_completion_tokens, capped)
        if req.max_tokens is not None:
            payload["max_tokens"] = _cap(req.max_tokens, capped)
        if req.max_completion_tokens is None and req.max_tokens is None:
            # OpenAI reasoning models reject max_tokens; Ollama's OpenAI API only reads max_tokens.
            default_cap_field = (
                "max_completion_tokens" if cfg.provider in ("openai", "azure") else "max_tokens"
            )
            payload[default_cap_field] = _cap(None, capped)

        if not req.stream:
            try:
                data, guard = await _guarded_completion(ctx, payload)
            except (UpstreamError, httpx.HTTPError) as exc:
                return _failure_response(exc)
            info = _shield_info(ctx, guard, capped)
            if unknown:
                info["dropped_fields"] = unknown
            return JSONResponse(
                status_code=200,
                content={**data, "llm_shield": info},
                headers=_cap_headers(capped),
            )

        # The upstream status is checked before the response to the client is opened.
        try:
            stream = await upstream.open_stream(payload)
        except (UpstreamError, httpx.HTTPError) as exc:
            return _failure_response(exc)
        guard = ResponseGuard(engine, ctx)

        async def sse() -> AsyncIterator[str]:
            try:
                async for chunk in _guarded_chunks(stream, guard, req.n or 1):
                    yield f"data: {json.dumps(chunk)}\n\n"
            except Exception:
                proxy_logger.exception("upstream stream failed (request_id=%s)", rid)
                error = {
                    "error": {
                        "message": "Upstream LLM stream interrupted",
                        "type": "upstream_stream_error",
                    }
                }
                yield f"data: {json.dumps(error)}\n\n"
            await _mark_output_blocked(ctx, guard)
            yield "data: [DONE]\n\n"

        return StreamingResponse(
            sse(), media_type="text/event-stream", headers=_cap_headers(capped)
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
        messages = to_openai_messages(req.messages)
        ctx = await _inspect_request(
            request,
            messages,
            "/api/chat",
            req.model,
            declared_tool_names(req.tools),
            [*(req.tools or []), *([req.format] if isinstance(req.format, dict) else [])],
        )
        if ctx.summary.blocked:
            return _refusal(ctx.summary, rid, openai_format=False)

        payload = to_openai_params(req, _token_cap())
        payload["messages"] = [m.to_wire() for m in ctx.sanitized_messages]
        capped: JSON = {}
        num_predict = (req.options or {}).get("num_predict")
        if isinstance(num_predict, int) and not isinstance(num_predict, bool):
            _cap(num_predict, capped)
        headers = _cap_headers(capped)

        if not req.stream:
            try:
                data, guard = await _guarded_completion(ctx, payload)
            except (UpstreamError, httpx.HTTPError) as exc:
                return _failure_response(exc, openai_format=False)
            answer = from_openai_completion(req.model, data)
            answer["llm_shield"] = _shield_info(ctx, guard, capped)
            return JSONResponse(status_code=200, content=answer, headers=headers)

        try:
            stream = await upstream.open_stream(payload)
        except (UpstreamError, httpx.HTTPError) as exc:
            return _failure_response(exc, openai_format=False)
        guard = ResponseGuard(engine, ctx)
        writer = OllamaStreamWriter(req.model)

        async def ndjson() -> AsyncIterator[str]:
            try:
                async for chunk in _guarded_chunks(stream, guard, 1):
                    for line in writer.lines(chunk):
                        yield line
            except Exception:
                proxy_logger.exception("upstream stream failed (request_id=%s)", rid)
                await _mark_output_blocked(ctx, guard)
                yield writer.error("Upstream LLM stream interrupted")
                return
            await _mark_output_blocked(ctx, guard)
            yield writer.final()

        return StreamingResponse(ndjson(), media_type="application/x-ndjson", headers=headers)

    def _public(request: Request, result: BaseModel, details: Any) -> JSONResponse:
        """`result` without the classifier's `details` unless the caller may see them."""
        hidden = None if _shows_details(request) else details
        return JSONResponse(result.model_dump(mode="json", exclude=hidden))

    def _inspect_response(request: Request, result: InspectResponse) -> JSONResponse:
        return _public(request, result, {"inspection": {"injection": _CLASSIFIER_DETAILS}})

    @application.post(
        "/api/v1/inspect",
        dependencies=[Depends(verify_inspect_key)],
        response_model=InspectResponse,
    )
    async def inspect_prompt(request: Request, req: InspectRequest) -> JSONResponse:
        ctx = await _inspect_request(
            request,
            [ChatMessage(role="user", content=req.prompt)],
            "/api/v1/inspect",
            req.model,
            [],
        )
        if ctx.summary.blocked or not req.run_completion:
            return _inspect_response(request, InspectResponse(inspection=ctx.summary))

        payload: JSON = {
            "model": req.model,
            "messages": [m.to_wire() for m in ctx.sanitized_messages],
            "max_tokens": _token_cap(),
        }
        try:
            data, guard = await _guarded_completion(ctx, payload)
        except (UpstreamError, httpx.HTTPError) as exc:
            status, body = upstream_failure(exc)
            raise HTTPException(
                status_code=status,
                detail=body["error"]["message"],
                headers=upstream_failure_headers(exc),
            ) from exc
        choices = data.get("choices") or [{}]
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        text = content_text(message.get("content")) if isinstance(message, dict) else ""
        return _inspect_response(
            request,
            InspectResponse(
                inspection=ctx.summary,
                response_text=text,
                output_blocked=guard.blocked,
                output_reasons=guard.reasons,
            ),
        )

    @application.post(
        "/api/v1/tools/inspect",
        dependencies=[Depends(verify_inspect_key)],
        response_model=ToolCallDecision,
    )
    async def inspect_tool_call(request: Request, req: ToolInspectRequest) -> JSONResponse:
        start = time.perf_counter()
        allowed = set(engine.policy.limits.allowed_tools)
        guard = ToolCallGuard(allowed_tools=allowed, injection_detector=detector)
        raw = req.arguments if isinstance(req.arguments, str) else json.dumps(req.arguments)
        limit = engine.policy.limits.max_prompt_chars
        # Bounded and charged like a chat message: NFKC length, then tokens read.
        size = len(raw) if len(raw) > limit else nfkc_length(raw)
        if size > limit:
            # Same bound on the classifier cost as the chat endpoints.
            decision = ToolCallDecision(
                tool_name=req.tool_name, allowed=False, reasons=["max_prompt_chars_exceeded"]
            )
        else:
            billed: list[int] = []

            def run() -> ToolCallDecision:
                # In the inspection slot, off the event loop: tokenizing costs like classifying.
                billed.append(engine.billed_chars(raw))
                return guard.inspect(req.tool_name, req.arguments, engine.policy)

            decision = await _bounded(request, run, lambda _decision: billed[0])
        would_block: list[str] = []
        enforced = {"tool_argument_secret_detected", *AUDIT_ENFORCED_REASONS}
        if engine.policy.mode == "audit" and not decision.allowed:
            # Audit mode: report what would have been refused, let the caller run the tool,
            # except a secret (refused in both modes, as in a response).
            would_block = list(decision.reasons)
            if not enforced.intersection(decision.reasons):
                decision = decision.model_copy(update={"allowed": True})
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        await asyncio.to_thread(
            audit_store.record,
            AuditEvent(
                request_id=_req_id(request),
                client_ip_hash=audit_store.anonymize_ip(_client_ip(request)),
                endpoint="/api/v1/tools/inspect",
                model="tool-guard",
                decision="log" if would_block else ("allow" if decision.allowed else "block"),
                would_block=bool(would_block),
                would_block_reasons=would_block,
                injection_score=decision.injection_score,
                heuristic_score=decision.heuristic_score,
                ml_score=decision.ml_score,
                categories=decision.reasons,
                latency_ms=elapsed_ms,
                sanitized_prompt_preview=(
                    f"[tool] {req.tool_name}" if cfg.audit_store_preview else ""
                ),
                api_key_name=getattr(request.state, "api_key_name", None),
            ),
        )
        return _public(request, decision, {"injection_score", "heuristic_score", "ml_score"})

    application.state.engine = engine
    application.state.inspection_gate = inspection_gate
    application.include_router(
        build_admin_router(cfg, engine, audit_store, verify_admin_key, verify_metrics_key, detector)
    )

    dist_dir = cfg.frontend_dist_dir
    if dist_dir.exists() and (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            application.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @application.get("/", include_in_schema=False)
        async def serve_spa_root() -> FileResponse:
            return FileResponse(dist_dir / "index.html")

    return application
