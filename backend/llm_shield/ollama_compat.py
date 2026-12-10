"""Translation between Ollama's native `/api/chat` format and the OpenAI chat format.

The proxy only talks OpenAI to the upstream: a native Ollama request is translated into an OpenAI
request, inspected and sent like any other, then the OpenAI answer is translated back.
"""

from __future__ import annotations

import contextlib
import json
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from llm_shield.providers import ChatMessage

JSON = dict[str, Any]

# First base64 characters of common image formats (Ollama sends raw base64 without MIME type).
_IMAGE_SIGNATURES = {
    "iVBOR": "image/png",
    "/9j/": "image/jpeg",
    "R0lG": "image/gif",
    "UklG": "image/webp",
}
# Ollama options whose name and meaning are the same in the OpenAI API.
_SAME_NAME_OPTIONS = (
    "temperature",
    "top_p",
    "seed",
    "stop",
    "frequency_penalty",
    "presence_penalty",
)


class OllamaMessage(BaseModel):
    """Native Ollama chat message."""

    model_config = ConfigDict(extra="allow")

    role: Literal["system", "developer", "user", "assistant", "tool"]
    content: str | None = ""
    images: list[str] | None = None
    tool_calls: list[JSON] | None = None
    tool_name: str | None = None


class OllamaChatRequest(BaseModel):
    """Native Ollama `/api/chat` request; fields without an OpenAI equivalent are ignored."""

    model_config = ConfigDict(extra="allow")

    model: str = Field(min_length=1, max_length=256)
    messages: list[OllamaMessage] = Field(min_length=1)
    stream: bool = False
    options: JSON | None = None
    format: str | JSON | None = None
    tools: list[JSON] | None = None


def _obj(value: Any) -> JSON:
    return value if isinstance(value, dict) else {}


def _image_url(data: str) -> str:
    if data.startswith("data:"):
        return data
    mime = next((m for sig, m in _IMAGE_SIGNATURES.items() if data.startswith(sig)), "image/png")
    return f"data:{mime};base64,{data}"


def _openai_tool_call(call: JSON, position: int) -> JSON:
    function = _obj(call.get("function"))
    arguments = function.get("arguments", {})
    return {
        "id": call.get("id") or f"call_{position}",
        "type": "function",
        "function": {
            "name": function.get("name", ""),
            "arguments": arguments if isinstance(arguments, str) else json.dumps(arguments),
        },
    }


def to_openai_messages(messages: list[OllamaMessage]) -> list[ChatMessage]:
    """Translate native messages: `images` become `image_url` parts, tool calls get the OpenAI
    shape (arguments as a JSON string) and `tool_name` becomes `name`."""
    out: list[ChatMessage] = []
    for msg in messages:
        data: JSON = {"role": msg.role}
        text = msg.content or ""
        if msg.images:
            data["content"] = [{"type": "text", "text": text}] + [
                {"type": "image_url", "image_url": {"url": _image_url(img)}} for img in msg.images
            ]
        else:
            data["content"] = text
        if msg.tool_calls:
            data["tool_calls"] = [_openai_tool_call(c, i) for i, c in enumerate(msg.tool_calls)]
        if msg.tool_name:
            data["name"] = msg.tool_name
        out.append(ChatMessage.model_validate(data))
    return out


def to_openai_params(req: OllamaChatRequest, max_output_tokens: int) -> JSON:
    """OpenAI request parameters (everything but `messages`) for a native request."""
    params: JSON = {"model": req.model, "stream": req.stream}
    options = req.options or {}
    num_predict = options.get("num_predict")
    if isinstance(num_predict, int) and num_predict > 0:
        params["max_tokens"] = min(num_predict, max_output_tokens)
    else:  # absent, -1 (infinite) or -2 (fill context): the policy cap applies
        params["max_tokens"] = max_output_tokens
    for name in _SAME_NAME_OPTIONS:
        if name in options:
            params[name] = options[name]
    if req.format == "json":
        params["response_format"] = {"type": "json_object"}
    elif isinstance(req.format, dict):
        params["response_format"] = {
            "type": "json_schema",
            "json_schema": {"name": "response", "schema": req.format},
        }
    if req.tools:
        params["tools"] = req.tools
    if req.stream:
        params["stream_options"] = {"include_usage": True}
    return params


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _done_reason(finish: Any) -> str:
    if finish in (None, "tool_calls", "function_call"):
        return "stop"
    return str(finish)


def _ollama_tool_calls(calls: Any) -> list[JSON]:
    out: list[JSON] = []
    for call in calls if isinstance(calls, list) else []:
        function = call.get("function") if isinstance(call, dict) else None
        if not isinstance(function, dict):
            continue
        arguments = function.get("arguments")
        if isinstance(arguments, str):
            # Ollama clients expect an object; an argument string that is not JSON is kept as is.
            with contextlib.suppress(ValueError):
                arguments = json.loads(arguments) if arguments.strip() else {}
        out.append({"function": {"name": function.get("name", ""), "arguments": arguments}})
    return out


def _usage_counts(usage: Any) -> JSON:
    if not isinstance(usage, dict):
        return {}
    return {
        "prompt_eval_count": usage.get("prompt_tokens", 0),
        "eval_count": usage.get("completion_tokens", 0),
    }


def from_openai_completion(model: str, data: JSON) -> JSON:
    """Native Ollama answer built from the first choice of an inspected OpenAI completion."""
    choices = data.get("choices") or [{}]
    choice = choices[0] if isinstance(choices[0], dict) else {}
    message = _obj(choice.get("message"))
    out_message: JSON = {"role": "assistant", "content": message.get("content") or ""}
    calls = _ollama_tool_calls(message.get("tool_calls"))
    if calls:
        out_message["tool_calls"] = calls
    return {
        "model": model,
        "created_at": _now(),
        "message": out_message,
        "done": True,
        "done_reason": _done_reason(choice.get("finish_reason")),
        **_usage_counts(data.get("usage")),
    }


class OllamaStreamWriter:
    """Turn inspected OpenAI chunks into native NDJSON lines (first choice only)."""

    def __init__(self, model: str) -> None:
        self._model = model
        self._done_reason = "stop"
        self._counts: JSON = {}

    def _line(self, message: JSON, done: bool, **extra: Any) -> str:
        item = {"model": self._model, "created_at": _now(), "message": message, "done": done}
        return json.dumps({**item, **extra}) + "\n"

    def lines(self, chunk: JSON) -> list[str]:
        if chunk.get("usage"):
            self._counts = _usage_counts(chunk["usage"])
        out: list[str] = []
        for choice in chunk.get("choices") or []:
            if not isinstance(choice, dict) or choice.get("index", 0) != 0:
                continue
            delta = _obj(choice.get("delta"))
            content = delta.get("content")
            calls = _ollama_tool_calls(delta.get("tool_calls"))
            if content or calls:
                message: JSON = {"role": "assistant", "content": content or ""}
                if calls:
                    message["tool_calls"] = calls
                out.append(self._line(message, False))
            if choice.get("finish_reason"):
                self._done_reason = _done_reason(choice["finish_reason"])
        return out

    def final(self) -> str:
        message = {"role": "assistant", "content": ""}
        return self._line(message, True, done_reason=self._done_reason, **self._counts)

    def error(self, message: str) -> str:
        return json.dumps({"model": self._model, "error": message, "done": True}) + "\n"
