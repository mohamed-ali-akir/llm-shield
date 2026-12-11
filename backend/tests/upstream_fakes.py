"""Recorded upstream payloads (OpenAI, Azure OpenAI, Ollama) and an httpx.MockTransport fake.

The payloads below keep the exact shape of real responses (field names, nulls, extra fields such
as `system_fingerprint`, `service_tier`, Azure `prompt_filter_results`, Ollama `fp_ollama`), so
the proxy is tested against what providers really send rather than against a simplified format.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx

from llm_shield.providers import OpenAICompatibleUpstream

JSON = dict[str, Any]

OPENAI_COMPLETION: JSON = {
    "id": "chatcmpl-B9MBs8CjcvOU2jLn4n570S5qMJKcT",
    "object": "chat.completion",
    "created": 1741569952,
    "model": "gpt-4o-mini-2024-07-18",
    "choices": [
        {
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "Bonjour ! Comment puis-je vous aider aujourd'hui ?",
                "refusal": None,
                "annotations": [],
            },
            "logprobs": None,
            "finish_reason": "stop",
        }
    ],
    "usage": {
        "prompt_tokens": 19,
        "completion_tokens": 10,
        "total_tokens": 29,
        "prompt_tokens_details": {"cached_tokens": 0, "audio_tokens": 0},
        "completion_tokens_details": {
            "reasoning_tokens": 0,
            "audio_tokens": 0,
            "accepted_prediction_tokens": 0,
            "rejected_prediction_tokens": 0,
        },
    },
    "service_tier": "default",
    "system_fingerprint": "fp_06737a9306",
}


def openai_tool_completion(calls: list[tuple[str, str]], content: str | None = None) -> JSON:
    """OpenAI completion whose message carries `tool_calls` (name, JSON arguments)."""
    return {
        "id": "chatcmpl-BAtools0000000000000000000",
        "object": "chat.completion",
        "created": 1741570001,
        "model": "gpt-4o-2024-08-06",
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": content,
                    "tool_calls": [
                        {
                            "id": f"call_{i}_DdmO9pD3xa9XTPNJ32zg2hcA",
                            "type": "function",
                            "function": {"name": name, "arguments": arguments},
                        }
                        for i, (name, arguments) in enumerate(calls)
                    ],
                    "refusal": None,
                    "annotations": [],
                },
                "logprobs": None,
                "finish_reason": "tool_calls",
            }
        ],
        "usage": {"prompt_tokens": 82, "completion_tokens": 17, "total_tokens": 99},
        "service_tier": "default",
        "system_fingerprint": "fp_f9f4fb6dbf",
    }


OLLAMA_V1_COMPLETION: JSON = {
    "id": "chatcmpl-602",
    "object": "chat.completion",
    "created": 1741570100,
    "model": "llama3.2",
    "system_fingerprint": "fp_ollama",
    "choices": [
        {
            "index": 0,
            "message": {"role": "assistant", "content": "Bonjour ! Docker isole des processus."},
            "finish_reason": "stop",
        }
    ],
    "usage": {"prompt_tokens": 30, "completion_tokens": 9, "total_tokens": 39},
}

OLLAMA_V1_TOOL_COMPLETION: JSON = {
    "id": "chatcmpl-713",
    "object": "chat.completion",
    "created": 1741570200,
    "model": "llama3.2",
    "system_fingerprint": "fp_ollama",
    "choices": [
        {
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_k8x2m1pq",
                        "index": 0,
                        "type": "function",
                        "function": {"name": "get_weather", "arguments": '{"city":"Paris"}'},
                    }
                ],
            },
            "finish_reason": "tool_calls",
        }
    ],
    "usage": {"prompt_tokens": 120, "completion_tokens": 18, "total_tokens": 138},
}

OPENAI_ERROR_400: JSON = {
    "error": {
        "message": "Invalid value for 'temperature': expected a number <= 2.",
        "type": "invalid_request_error",
        "param": "temperature",
        "code": "invalid_value",
    }
}

OPENAI_ERROR_500: JSON = {
    "error": {
        "message": "The server had an error while processing your request. Sorry about that!",
        "type": "server_error",
        "param": None,
        "code": None,
    }
}

OPENAI_MODELS: JSON = {
    "object": "list",
    "data": [
        {"id": "gpt-4o-mini", "object": "model", "created": 1721172741, "owned_by": "system"},
        {"id": "gpt-4o", "object": "model", "created": 1715367049, "owned_by": "system"},
    ],
}


def sse(*events: JSON | str) -> str:
    """Encode chunks as an SSE body ending with `data: [DONE]`."""
    lines = [f"data: {e if isinstance(e, str) else json.dumps(e)}\n\n" for e in events]
    return "".join(lines) + "data: [DONE]\n\n"


def _openai_chunk(choices: list[JSON], **extra: Any) -> JSON:
    return {
        "id": "chatcmpl-B9N0stream000000000000000",
        "object": "chat.completion.chunk",
        "created": 1741570300,
        "model": "gpt-4o-mini-2024-07-18",
        "service_tier": "default",
        "system_fingerprint": "fp_06737a9306",
        "choices": choices,
        **extra,
    }


def openai_text_stream(
    pieces: list[str], finish: str = "stop", include_usage: bool = False, index: int = 0
) -> list[JSON]:
    """OpenAI text stream chunks; with include_usage every chunk has `usage: null` plus a
    final usage-only chunk with `choices: []`."""
    extra: JSON = {"usage": None} if include_usage else {}
    chunks = [
        _openai_chunk(
            [
                {
                    "index": index,
                    "delta": {"role": "assistant", "content": "", "refusal": None},
                    "logprobs": None,
                    "finish_reason": None,
                }
            ],
            **extra,
        )
    ]
    chunks += [
        _openai_chunk(
            [
                {
                    "index": index,
                    "delta": {"content": piece},
                    "logprobs": None,
                    "finish_reason": None,
                }
            ],
            **extra,
        )
        for piece in pieces
    ]
    chunks.append(
        _openai_chunk(
            [{"index": index, "delta": {}, "logprobs": None, "finish_reason": finish}], **extra
        )
    )
    if include_usage:
        chunks.append(
            _openai_chunk(
                [],
                usage={
                    "prompt_tokens": 12,
                    "completion_tokens": 8,
                    "total_tokens": 20,
                    "prompt_tokens_details": {"cached_tokens": 0, "audio_tokens": 0},
                    "completion_tokens_details": {"reasoning_tokens": 0, "audio_tokens": 0},
                },
            )
        )
    return chunks


def openai_tool_stream(name: str, argument_pieces: list[str]) -> list[JSON]:
    """OpenAI streamed tool call: name in the first delta, arguments split across deltas."""
    first = _openai_chunk(
        [
            {
                "index": 0,
                "delta": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": "call_DdmO9pD3xa9XTPNJ32zg2hcA",
                            "type": "function",
                            "function": {"name": name, "arguments": ""},
                        }
                    ],
                    "refusal": None,
                },
                "logprobs": None,
                "finish_reason": None,
            }
        ]
    )
    rest = [
        _openai_chunk(
            [
                {
                    "index": 0,
                    "delta": {"tool_calls": [{"index": 0, "function": {"arguments": piece}}]},
                    "logprobs": None,
                    "finish_reason": None,
                }
            ]
        )
        for piece in argument_pieces
    ]
    end = _openai_chunk(
        [{"index": 0, "delta": {}, "logprobs": None, "finish_reason": "tool_calls"}]
    )
    return [first, *rest, end]


_AZURE_SAFE = {
    "hate": {"filtered": False, "severity": "safe"},
    "self_harm": {"filtered": False, "severity": "safe"},
    "sexual": {"filtered": False, "severity": "safe"},
    "violence": {"filtered": False, "severity": "safe"},
}


def azure_stream(pieces: list[str]) -> list[JSON]:
    """Azure OpenAI stream: content-filter preamble with `choices: []`, per-choice filter results,
    and a trailing annotation chunk after the finish chunk."""
    preamble: JSON = {
        "choices": [],
        "created": 0,
        "id": "",
        "model": "",
        "object": "",
        "prompt_filter_results": [
            {
                "prompt_index": 0,
                "content_filter_results": {
                    **_AZURE_SAFE,
                    "jailbreak": {"filtered": False, "detected": False},
                },
            }
        ],
    }

    def chunk(delta: JSON, finish: str | None) -> JSON:
        return {
            "choices": [
                {
                    "content_filter_results": _AZURE_SAFE if delta.get("content") else {},
                    "delta": delta,
                    "finish_reason": finish,
                    "index": 0,
                    "logprobs": None,
                }
            ],
            "created": 1741570400,
            "id": "chatcmpl-AzureB2xYz",
            "model": "gpt-4o-2024-11-20",
            "object": "chat.completion.chunk",
            "system_fingerprint": "fp_b705f0c291",
        }

    trailer: JSON = {
        "choices": [
            {
                "content_filter_offsets": {"check_offset": 0, "start_offset": 0, "end_offset": 40},
                "content_filter_results": _AZURE_SAFE,
                "finish_reason": None,
                "index": 0,
            }
        ],
        "created": 0,
        "id": "",
        "model": "",
        "object": "",
    }
    return [
        preamble,
        chunk({"content": "", "refusal": None, "role": "assistant"}, None),
        *[chunk({"content": piece}, None) for piece in pieces],
        chunk({}, "stop"),
        trailer,
    ]


def ollama_v1_stream(pieces: list[str], include_usage: bool = False) -> list[JSON]:
    """Stream from Ollama's OpenAI-compatible endpoint (`/v1/chat/completions`)."""

    def chunk(content: str, finish: str | None) -> JSON:
        return {
            "id": "chatcmpl-602",
            "object": "chat.completion.chunk",
            "created": 1741570500,
            "model": "llama3.2",
            "system_fingerprint": "fp_ollama",
            "choices": [
                {
                    "index": 0,
                    "delta": {"role": "assistant", "content": content},
                    "finish_reason": finish,
                }
            ],
        }

    chunks = [chunk(piece, None) for piece in pieces] + [chunk("", "stop")]
    if include_usage:
        chunks.append(
            {
                "id": "chatcmpl-602",
                "object": "chat.completion.chunk",
                "created": 1741570500,
                "model": "llama3.2",
                "system_fingerprint": "fp_ollama",
                "choices": [],
                "usage": {"prompt_tokens": 26, "completion_tokens": 6, "total_tokens": 32},
            }
        )
    return chunks


def text_of(message: JSON) -> str:
    content = message.get("content")
    if isinstance(content, list):
        return " ".join(str(p.get("text", "")) for p in content if p.get("type") == "text")
    return str(content or "")


def echo_completion(body: JSON) -> JSON:
    """OpenAI-format completion answering with the last message it received (masked text)."""
    reply = f"Reçu : {text_of(body['messages'][-1])}"
    return {
        **OPENAI_COMPLETION,
        "choices": [
            {
                **OPENAI_COMPLETION["choices"][0],
                "message": {
                    "role": "assistant",
                    "content": reply,
                    "refusal": None,
                    "annotations": [],
                },
            }
        ],
    }


def fixed_reply(text: str) -> Callable[[JSON], JSON]:
    def build(_body: JSON) -> JSON:
        return {
            **OPENAI_COMPLETION,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "logprobs": None,
                    "finish_reason": "stop",
                }
            ],
        }

    return build


def stream_of_text(text: str, size: int = 4) -> Callable[[JSON], str]:
    def build(_body: JSON) -> str:
        return sse(*openai_text_stream([text[i : i + size] for i in range(0, len(text), size)]))

    return build


def echo_stream(body: JSON) -> str:
    text = f"Stream reçu : {text_of(body['messages'][-1])}"
    return sse(*openai_text_stream([text[i : i + 4] for i in range(0, len(text), 4)]))


class FakeUpstream:
    """OpenAI-compatible upstream served through httpx.MockTransport; records every request."""

    def __init__(
        self,
        completion: JSON | Callable[[JSON], JSON] = echo_completion,
        stream: str | Callable[[JSON], str] = echo_stream,
        status: int = 200,
        error_body: JSON | str | None = None,
        exception: Exception | None = None,
        models: JSON | None = None,
        base_url: str = "https://api.openai.com/v1",
        error_headers: dict[str, str] | None = None,
    ) -> None:
        self.completion = completion
        self.stream = stream
        self.status = status
        self.error_body = error_body
        self.exception = exception
        self.models = models or OPENAI_MODELS
        self.base_url = base_url
        self.error_headers = error_headers or {}
        self.requests: list[JSON] = []
        self.urls: list[str] = []
        self.headers: list[httpx.Headers] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.urls.append(str(request.url))
        self.headers.append(request.headers)
        if self.exception is not None:
            raise self.exception
        if request.method == "GET":
            return httpx.Response(200, json=self.models)
        body: JSON = json.loads(request.content.decode("utf-8"))
        self.requests.append(body)
        if self.status >= 400:
            if isinstance(self.error_body, str):
                return httpx.Response(self.status, text=self.error_body, headers=self.error_headers)
            return httpx.Response(
                self.status, json=self.error_body or OPENAI_ERROR_500, headers=self.error_headers
            )
        if body.get("stream"):
            text = self.stream(body) if callable(self.stream) else self.stream
            return httpx.Response(
                200,
                content=text.encode("utf-8"),
                headers={"content-type": "text/event-stream"},
            )
        data = self.completion(body) if callable(self.completion) else self.completion
        return httpx.Response(200, json=data)

    def provider(self) -> OpenAICompatibleUpstream:
        client = httpx.AsyncClient(transport=httpx.MockTransport(self.handler))
        return OpenAICompatibleUpstream(self.base_url, api_key="sk-test-upstream", client=client)
