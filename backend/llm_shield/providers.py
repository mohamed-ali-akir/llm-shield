"""OpenAI-format chat schema and the upstream clients (OpenAI, Azure OpenAI, Ollama /v1, mock).

Every provider is reached through the same OpenAI `/chat/completions` wire format: `openai` uses
`openai_base_url`, `azure` an Azure OpenAI resource (deployments API or v1 API, `api-key` header),
`ollama` uses Ollama's OpenAI-compatible API (`<ollama_base_url>/v1`) and `mock` is a local fake
upstream (an httpx transport) that produces the same responses, streams and usage.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import AsyncIterator
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, Any, Literal, Protocol
from urllib.parse import quote

import httpx
from pydantic import BaseModel, ConfigDict

if TYPE_CHECKING:
    from llm_shield.config import Settings

JSON = dict[str, Any]
ChatRole = Literal["system", "developer", "user", "assistant", "tool", "function"]
# Roles carrying the operator's instructions: `developer` replaces `system` on recent OpenAI models.
SYSTEM_ROLES: frozenset[str] = frozenset({"system", "developer"})

_PLACEHOLDER_RE = re.compile(r"\[[A-Z0-9_]+\]")
MOCK_BASE_URL = "http://mock-upstream.llm-shield.invalid/v1"
MOCK_MODEL = "llm-shield-demo"


class ChatMessage(BaseModel):
    """One chat message in the open OpenAI schema.

    `content` is a string, a list of parts (`text`, `image_url`, `input_audio`, `file`...) or null;
    every other field (`tool_calls`, `tool_call_id`, `name`, `images`...) is kept and relayed.
    """

    model_config = ConfigDict(extra="allow")

    role: ChatRole
    content: str | list[JSON] | None = None

    def to_wire(self) -> JSON:
        """Return the message as sent upstream, without fields the client did not send."""
        return self.model_dump(exclude_unset=True)

    @property
    def tool_calls(self) -> list[Any]:
        calls = (self.model_extra or {}).get("tool_calls")
        return calls if isinstance(calls, list) else []


def content_text(content: Any) -> str:
    """Text of a message `content`: the string itself, or the text parts joined by newlines."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            part["text"]
            for part in content
            if isinstance(part, dict)
            and part.get("type") == "text"
            and isinstance(part.get("text"), str)
        )
    return ""


def message_text(message: ChatMessage) -> str:
    """Single source of the text of a message, used by every inspection step."""
    return content_text(message.content)


class UpstreamError(Exception):
    """Base class for upstream failures that are not httpx transport errors."""


class UpstreamStatusError(UpstreamError):
    """The upstream answered with a non-2xx status."""

    def __init__(
        self, status_code: int, body: Any, headers: httpx.Headers | dict[str, str] | None = None
    ) -> None:
        super().__init__(f"upstream returned HTTP {status_code}")
        self.status_code = status_code
        self.body = body
        self.retry_headers = retry_headers(headers or {})


# Headers of an upstream error that tell the client when to retry: `Retry-After` (seconds or an
# HTTP date) and the OpenAI / Azure `x-ratelimit-*` counters. Nothing else from the upstream is
# relayed (no cookie, no request id, no server banner).
_RATE_LIMIT_HEADER_RE = re.compile(r"x-ratelimit-[a-z0-9-]{1,48}")
_HEADER_VALUE_RE = re.compile(r"[\x21-\x7e](?:[\x20-\x7e]{0,62}[\x21-\x7e])?")
MAX_RETRY_AFTER_S = 86_400
_MAX_RATE_LIMIT_HEADERS = 12


def retry_after_seconds(value: str, now: float | None = None) -> str | None:
    """`Retry-After` as a number of seconds (0 to `MAX_RETRY_AFTER_S`), or None if invalid.

    An HTTP date is turned into the delay from `now` (a date already past gives 0), so the client
    never receives a date the proxy did not check.
    """
    if value.isdigit():
        return str(int(value)) if int(value) <= MAX_RETRY_AFTER_S else None
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if when.tzinfo is None:
        return None
    delay = when.timestamp() - (time.time() if now is None else now)
    if delay > MAX_RETRY_AFTER_S:
        return None
    return str(max(0, math.ceil(delay)))


def retry_headers(headers: httpx.Headers | dict[str, str]) -> dict[str, str]:
    """The `Retry-After` and `x-ratelimit-*` headers of an upstream error worth relaying."""
    relayed: dict[str, str] = {}
    for name, value in headers.items():
        lowered, value = name.lower(), value.strip()
        if not _HEADER_VALUE_RE.fullmatch(value):
            continue
        if lowered == "retry-after":
            seconds = retry_after_seconds(value)
            if seconds is not None:
                relayed["Retry-After"] = seconds
        elif _RATE_LIMIT_HEADER_RE.fullmatch(lowered) and len(relayed) < _MAX_RATE_LIMIT_HEADERS:
            relayed[lowered] = value
    return relayed


class UpstreamProtocolError(UpstreamError):
    """The upstream answered something that is not the OpenAI format."""


def _decode_body(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return raw.decode("utf-8", "replace")[:2000]


class UpstreamStream:
    """An open upstream SSE response whose status was already checked."""

    def __init__(self, response: httpx.Response) -> None:
        self._response = response

    async def events(self) -> AsyncIterator[JSON]:
        """Yield each `data:` JSON chunk until `[DONE]` or the end of the body.

        A body without any `data:` line (a JSON answer to a streamed request, an HTML page) is a
        protocol error, so the client gets an error event instead of an empty answer.
        """
        seen = False
        async for line in self._response.aiter_lines():
            if not line.startswith("data:"):
                continue  # blank separators, `event:` lines and `:` keep-alive comments
            data = line[5:].strip()
            if not data:
                continue
            seen = True
            if data == "[DONE]":
                return
            try:
                chunk = json.loads(data)
            except ValueError as exc:
                raise UpstreamProtocolError("invalid JSON chunk in upstream stream") from exc
            if not isinstance(chunk, dict):
                raise UpstreamProtocolError("upstream stream chunk is not an object")
            if "error" in chunk and "choices" not in chunk:
                raise UpstreamProtocolError("upstream reported an error in the stream")
            yield chunk
        if not seen:
            raise UpstreamProtocolError("upstream stream contains no event")

    async def aclose(self) -> None:
        await self._response.aclose()


class UpstreamProvider(Protocol):
    """An OpenAI-compatible upstream."""

    async def complete(self, payload: JSON) -> JSON: ...

    async def open_stream(self, payload: JSON) -> UpstreamStream: ...

    async def list_models(self) -> JSON: ...

    async def aclose(self) -> None: ...


class OpenAICompatibleUpstream:
    """Client of any OpenAI-compatible `/chat/completions` and `/models` API."""

    def __init__(
        self,
        base_url: str,
        api_key: str = "",
        client: httpx.AsyncClient | None = None,
        timeout: float = 60.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._client = client or httpx.AsyncClient(timeout=timeout, follow_redirects=False)

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers

    def _chat_url(self, payload: JSON) -> str:
        return f"{self.base_url}/chat/completions"

    def _body(self, payload: JSON, stream: bool) -> JSON:
        return {**payload, "stream": stream}

    @staticmethod
    async def _json_object(response: httpx.Response) -> JSON:
        body = _decode_body(await response.aread())
        if response.status_code >= 400:
            raise UpstreamStatusError(response.status_code, body, response.headers)
        if not isinstance(body, dict):
            raise UpstreamProtocolError("upstream response is not a JSON object")
        return body

    async def complete(self, payload: JSON) -> JSON:
        response = await self._client.post(
            self._chat_url(payload),
            headers=self._headers(),
            json=self._body(payload, stream=False),
        )
        data = await self._json_object(response)
        if not isinstance(data.get("choices"), list):
            raise UpstreamProtocolError("upstream completion has no choices")
        return data

    async def open_stream(self, payload: JSON) -> UpstreamStream:
        request = self._client.build_request(
            "POST",
            self._chat_url(payload),
            headers=self._headers(),
            json=self._body(payload, stream=True),
        )
        response = await self._client.send(request, stream=True)
        if response.status_code >= 400:
            try:
                body = _decode_body(await response.aread())
            finally:
                await response.aclose()
            raise UpstreamStatusError(response.status_code, body, response.headers)
        return UpstreamStream(response)

    async def list_models(self) -> JSON:
        response = await self._client.get(f"{self.base_url}/models", headers=self._headers())
        return await self._json_object(response)

    async def aclose(self) -> None:
        await self._client.aclose()


class AzureOpenAIUpstream(OpenAICompatibleUpstream):
    """Azure OpenAI: `api-key` header, deployment chosen from the request model.

    Deployments API (endpoint `https://<resource>.openai.azure.com`):
    `{endpoint}/openai/deployments/{deployment}/chat/completions?api-version=...`.
    v1 API (endpoint ending in `/openai/v1`): `{endpoint}/chat/completions`, the deployment name
    sent as `model`, no api-version.
    """

    def __init__(
        self,
        endpoint: str,
        api_key: str,
        api_version: str,
        deployments: dict[str, str],
        client: httpx.AsyncClient,
    ) -> None:
        super().__init__(endpoint, api_key=api_key, client=client)
        self._api_version = api_version
        self._deployments = deployments
        self.v1 = self.base_url.endswith("/openai/v1")

    def _headers(self) -> dict[str, str]:
        return {"Content-Type": "application/json", "api-key": self._api_key}

    def _deployment(self, payload: JSON) -> str:
        model = str(payload.get("model", ""))
        return self._deployments.get(model, model)

    def _chat_url(self, payload: JSON) -> str:
        if self.v1:
            return f"{self.base_url}/chat/completions"
        deployment = quote(self._deployment(payload), safe="")
        return (
            f"{self.base_url}/openai/deployments/{deployment}/chat/completions"
            f"?api-version={quote(self._api_version, safe='')}"
        )

    def _body(self, payload: JSON, stream: bool) -> JSON:
        body = super()._body(payload, stream)
        if self.v1:
            body["model"] = self._deployment(payload)
        return body

    async def list_models(self) -> JSON:
        if self._deployments:
            return {
                "object": "list",
                "data": [
                    {"id": model, "object": "model", "created": 0, "owned_by": "azure"}
                    for model in self._deployments
                ],
            }
        url = (
            f"{self.base_url}/models"
            if self.v1
            else f"{self.base_url}/openai/models?api-version={quote(self._api_version, safe='')}"
        )
        response = await self._client.get(url, headers=self._headers())
        return await self._json_object(response)


def _mock_reply(model: str, messages: list[JSON]) -> str:
    last_user = next(
        (content_text(m.get("content")) for m in reversed(messages) if m.get("role") == "user"),
        content_text(messages[-1].get("content")) if messages else "",
    )
    placeholders = _PLACEHOLDER_RE.findall(last_user)
    if placeholders:
        refs = ", ".join(dict.fromkeys(placeholders))
        return (
            f"[Mock {model}] Requête traitée en sécurité. "
            f"Les informations protégées ({refs}) ont bien été reçues sous forme anonymisée "
            f"et peuvent être réinjectées côté client."
        )
    snippet = last_user.strip()[:120]
    return (
        f"[Mock {model}] Réponse générée pour : « {snippet} ». "
        "Aucune anomalie détectée par LLM-Shield."
    )


class MockUpstreamTransport(httpx.AsyncBaseTransport):
    """Offline fake OpenAI upstream: answers `/chat/completions` (JSON or SSE) and `/models`."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path.endswith("/models"):
            return httpx.Response(
                200,
                json={
                    "object": "list",
                    "data": [
                        {"id": MOCK_MODEL, "object": "model", "created": 0, "owned_by": "mock"}
                    ],
                },
            )
        body: JSON = json.loads(await request.aread())
        model = str(body.get("model", MOCK_MODEL))
        messages = [m for m in body.get("messages", []) if isinstance(m, dict)]
        reply = _mock_reply(model, messages)
        prompt_tokens = max(1, sum(len(content_text(m.get("content"))) for m in messages) // 4)
        completion_tokens = max(1, len(reply) // 4)
        usage = {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        }
        base: JSON = {"id": "chatcmpl-mock", "created": int(time.time()), "model": model}
        if not body.get("stream"):
            return httpx.Response(
                200,
                json={
                    **base,
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": reply},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": usage,
                },
            )

        def chunk(delta: JSON, finish: str | None) -> str:
            payload = {
                **base,
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            }
            return f"data: {json.dumps(payload)}\n\n"

        parts = [chunk({"role": "assistant", "content": ""}, None)]
        parts += [chunk({"content": reply[i : i + 10]}, None) for i in range(0, len(reply), 10)]
        parts.append(chunk({}, "stop"))
        options = body.get("stream_options")
        if isinstance(options, dict) and options.get("include_usage"):
            usage_chunk = {**base, "object": "chat.completion.chunk", "choices": [], "usage": usage}
            parts.append(f"data: {json.dumps(usage_chunk)}\n\n")
        parts.append("data: [DONE]\n\n")
        return httpx.Response(
            200,
            content="".join(parts).encode("utf-8"),
            headers={"content-type": "text/event-stream"},
        )


def build_upstream(
    settings: Settings, transport: httpx.AsyncBaseTransport | None = None
) -> OpenAICompatibleUpstream:
    """Build the upstream client for the configured provider (one OpenAI-format path for all)."""
    if settings.provider == "mock":
        client = httpx.AsyncClient(transport=transport or MockUpstreamTransport())
        return OpenAICompatibleUpstream(MOCK_BASE_URL, client=client)
    client = httpx.AsyncClient(
        timeout=settings.upstream_timeout_s, follow_redirects=False, transport=transport
    )
    if settings.provider == "ollama":
        return OpenAICompatibleUpstream(f"{settings.ollama_base_url.rstrip('/')}/v1", client=client)
    if settings.provider == "azure":
        return AzureOpenAIUpstream(
            settings.azure_endpoint,
            api_key=settings.azure_api_key.get_secret_value(),
            api_version=settings.azure_api_version,
            deployments=settings.azure_deployment_map(),
            client=client,
        )
    return OpenAICompatibleUpstream(
        settings.openai_base_url,
        api_key=settings.openai_api_key.get_secret_value(),
        client=client,
    )
