"""Unit tests for OpenAIProvider and OllamaProvider using httpx.MockTransport."""

from __future__ import annotations

import json

import httpx
import pytest

from llm_shield.providers import ChatMessage, OllamaProvider, OpenAIProvider


@pytest.mark.asyncio
async def test_openai_provider_complete_and_stream_forward_params() -> None:
    captured_payloads: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_payloads.append(body)
        assert request.headers["authorization"] == "Bearer test-openai-key"
        if body.get("stream"):
            sse = (
                'data: {"choices":[{"delta":{"content":"Hel"}}]}\n\n'
                'data: {"choices":[{"delta":{"content":"lo!"}}]}\n\n'
                "data: [DONE]\n\n"
            )
            return httpx.Response(200, content=sse.encode("utf-8"))
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "Hi from OpenAI"}}]},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        provider = OpenAIProvider(
            base_url="https://api.openai.com/v1",
            api_key="test-openai-key",
            client=client,
        )
        msg = [ChatMessage(role="user", content="Hello")]
        reply = await provider.complete(
            "gpt-4o-mini", msg, max_tokens=128, temperature=0.2, top_p=0.9
        )
        assert reply == "Hi from OpenAI"

        chunks = [
            chunk
            async for chunk in provider.stream("gpt-4o-mini", msg, max_tokens=64, temperature=0.5)
        ]
        assert "".join(chunks) == "Hello!"

    assert captured_payloads[0]["temperature"] == 0.2
    assert captured_payloads[0]["top_p"] == 0.9
    assert captured_payloads[0]["max_tokens"] == 128
    assert captured_payloads[1]["stream"] is True
    assert captured_payloads[1]["temperature"] == 0.5


@pytest.mark.asyncio
async def test_ollama_provider_complete_and_stream_forward_options() -> None:
    captured_payloads: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_payloads.append(body)
        if body.get("stream"):
            ndjson = (
                '{"message":{"content":"Bon"},"done":false}\n'
                '{"message":{"content":"jour"},"done":false}\n'
                '{"message":{"content":""},"done":true}\n'
            )
            return httpx.Response(200, content=ndjson.encode("utf-8"))
        return httpx.Response(200, json={"message": {"content": "Salut Ollama"}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        provider = OllamaProvider(base_url="http://localhost:11434", client=client)
        msg = [ChatMessage(role="user", content="Salut")]

        reply = await provider.complete("llama3.2", msg, max_tokens=200, temperature=0.3, top_p=0.8)
        assert reply == "Salut Ollama"

        chunks = [chunk async for chunk in provider.stream("llama3.2", msg, max_tokens=100)]
        assert "".join(chunks) == "Bonjour"

    assert captured_payloads[0]["options"] == {
        "num_predict": 200,
        "temperature": 0.3,
        "top_p": 0.8,
    }
    assert captured_payloads[1]["stream"] is True
