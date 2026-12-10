"""OpenAI-format chat schema and the single upstream client (OpenAI, Azure, Ollama /v1, mock).

Every provider is reached through the same OpenAI `/chat/completions` wire format: `openai` uses
`openai_base_url`, `ollama` uses Ollama's OpenAI-compatible API (`<ollama_base_url>/v1`) and `mock`
is a local fake upstream (an httpx transport) that produces the same responses, streams and usage.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Any, Literal, Protocol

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

    def __init__(self, status_code: int, body: Any) -> None:
        super().__init__(f"upstream returned HTTP {status_code}")
        self.status_code = status_code
        self.body = body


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

    @staticmethod
    async def _json_object(response: httpx.Response) -> JSON:
        body = _decode_body(await response.aread())
        if response.status_code >= 400:
            raise UpstreamStatusError(response.status_code, body)
        if not isinstance(body, dict):
            raise UpstreamProtocolError("upstream response is not a JSON object")
        return body

    async def complete(self, payload: JSON) -> JSON:
        response = await self._client.post(
            f"{self.base_url}/chat/completions",
            headers=self._headers(),
            json={**payload, "stream": False},
        )
        data = await self._json_object(response)
        if not isinstance(data.get("choices"), list):
            raise UpstreamProtocolError("upstream completion has no choices")
        return data

    async def open_stream(self, payload: JSON) -> UpstreamStream:
        request = self._client.build_request(
            "POST",
            f"{self.base_url}/chat/completions",
            headers=self._headers(),
            json={**payload, "stream": True},
        )
        response = await self._client.send(request, stream=True)
        if response.status_code >= 400:
            try:
                body = _decode_body(await response.aread())
            finally:
                await response.aclose()
            raise UpstreamStatusError(response.status_code, body)
        return UpstreamStream(response)

    async def list_models(self) -> JSON:
        response = await self._client.get(f"{self.base_url}/models", headers=self._headers())
        return await self._json_object(response)

    async def aclose(self) -> None:
        await self._client.aclose()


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
    client = httpx.AsyncClient(timeout=60.0, follow_redirects=False, transport=transport)
    if settings.provider == "ollama":
        return OpenAICompatibleUpstream(f"{settings.ollama_base_url.rstrip('/')}/v1", client=client)
    return OpenAICompatibleUpstream(
        settings.openai_base_url,
        api_key=settings.openai_api_key.get_secret_value(),
        client=client,
    )
