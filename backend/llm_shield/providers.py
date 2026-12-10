"""Async upstream LLM providers (Mock demo, OpenAI-compatible, and Ollama)."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import AsyncIterator
from typing import Protocol

import httpx
from pydantic import BaseModel

_PLACEHOLDER_RE = re.compile(r"\[[A-Z0-9_]+\]")


class ChatMessage(BaseModel):
    """Standard chat message compatible with OpenAI and Ollama."""

    role: str
    content: str


class UpstreamProvider(Protocol):
    """Protocol implemented by all upstream LLM backends."""

    async def complete(self, model: str, messages: list[ChatMessage]) -> str: ...

    def stream(self, model: str, messages: list[ChatMessage]) -> AsyncIterator[str]: ...


class MockProvider:
    """Offline demo LLM provider that echoes masked placeholders realistically."""

    def _build_reply(self, model: str, messages: list[ChatMessage]) -> str:
        last_user = next(
            (m.content for m in reversed(messages) if m.role == "user"),
            messages[-1].content if messages else "",
        )
        placeholders = _PLACEHOLDER_RE.findall(last_user)
        if placeholders:
            unique = list(dict.fromkeys(placeholders))
            refs = ", ".join(unique)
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

    async def complete(self, model: str, messages: list[ChatMessage]) -> str:
        return self._build_reply(model, messages)

    async def stream(self, model: str, messages: list[ChatMessage]) -> AsyncIterator[str]:
        reply = self._build_reply(model, messages)
        # Emit small chunks (including splitting placeholders) to exercise SSE buffering.
        step = 10
        for idx in range(0, len(reply), step):
            yield reply[idx : idx + step]
            await asyncio.sleep(0.005)


class OpenAIProvider:
    """Async proxy to any OpenAI-compatible /chat/completions upstream."""

    def __init__(self, base_url: str, api_key: str, timeout: float = 60.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers

    async def complete(self, model: str, messages: list[ChatMessage]) -> str:
        payload = {
            "model": model,
            "messages": [m.model_dump() for m in messages],
            "stream": False,
        }
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.post(
                f"{self._base_url}/chat/completions",
                headers=self._headers(),
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()
            return str(data["choices"][0]["message"]["content"])

    async def stream(self, model: str, messages: list[ChatMessage]) -> AsyncIterator[str]:
        payload = {
            "model": model,
            "messages": [m.model_dump() for m in messages],
            "stream": True,
        }
        async with (
            httpx.AsyncClient(timeout=self._timeout) as client,
            client.stream(
                "POST",
                f"{self._base_url}/chat/completions",
                headers=self._headers(),
                json=payload,
            ) as resp,
        ):
            resp.raise_for_status()
            async for line in resp.aiter_lines():
                if not line.startswith("data: "):
                    continue
                body = line[6:].strip()
                if body == "[DONE]":
                    break
                chunk = json.loads(body)
                delta = chunk.get("choices", [{}])[0].get("delta", {})
                content = delta.get("content")
                if content:
                    yield str(content)


class OllamaProvider:
    """Async proxy to a local Ollama /api/chat server."""

    def __init__(self, base_url: str, timeout: float = 60.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout

    async def complete(self, model: str, messages: list[ChatMessage]) -> str:
        payload = {
            "model": model,
            "messages": [m.model_dump() for m in messages],
            "stream": False,
        }
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.post(f"{self._base_url}/api/chat", json=payload)
            resp.raise_for_status()
            data = resp.json()
            return str(data.get("message", {}).get("content", ""))

    async def stream(self, model: str, messages: list[ChatMessage]) -> AsyncIterator[str]:
        payload = {
            "model": model,
            "messages": [m.model_dump() for m in messages],
            "stream": True,
        }
        async with (
            httpx.AsyncClient(timeout=self._timeout) as client,
            client.stream("POST", f"{self._base_url}/api/chat", json=payload) as resp,
        ):
            resp.raise_for_status()
            async for line in resp.aiter_lines():
                if not line.strip():
                    continue
                data = json.loads(line)
                content = data.get("message", {}).get("content")
                if content:
                    yield str(content)
                if data.get("done"):
                    break
