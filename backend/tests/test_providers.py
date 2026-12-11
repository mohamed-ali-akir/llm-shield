"""Unit tests for the OpenAI-compatible upstream client using httpx.MockTransport."""

from __future__ import annotations

import json

import httpx
import pytest
from upstream_fakes import OPENAI_COMPLETION, OPENAI_ERROR_400, openai_text_stream, sse

from llm_shield.providers import (
    MockUpstreamTransport,
    OpenAICompatibleUpstream,
    UpstreamProtocolError,
    UpstreamStatusError,
)


@pytest.mark.asyncio
async def test_upstream_complete_and_stream_forward_payload_unchanged() -> None:
    captured_payloads: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_payloads.append(body)
        assert request.headers["authorization"] == "Bearer test-openai-key"
        if body.get("stream"):
            # Keep-alive comments and `event:` lines must be ignored.
            text = ": keep-alive\n\nevent: message\n" + sse(*openai_text_stream(["Hel", "lo!"]))
            return httpx.Response(200, content=text.encode("utf-8"))
        return httpx.Response(200, json=OPENAI_COMPLETION)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        provider = OpenAICompatibleUpstream(
            base_url="https://api.openai.com/v1/", api_key="test-openai-key", client=client
        )
        payload = {
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "Hello"}],
            "max_tokens": 128,
            "temperature": 0.2,
            "top_p": 0.9,
            "seed": 3,
        }
        assert await provider.complete(payload) == OPENAI_COMPLETION

        stream = await provider.open_stream({**payload, "temperature": 0.5})
        chunks = [chunk async for chunk in stream.events()]
        await stream.aclose()
        text = "".join(
            c["choices"][0]["delta"].get("content") or "" for c in chunks if c["choices"]
        )
        assert text == "Hello!"

    assert captured_payloads[0] == {**payload, "stream": False}
    assert captured_payloads[1]["stream"] is True
    assert captured_payloads[1]["temperature"] == 0.5


@pytest.mark.asyncio
async def test_upstream_status_is_checked_before_streaming() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json=OPENAI_ERROR_400)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        provider = OpenAICompatibleUpstream("https://api.openai.com/v1", client=client)
        with pytest.raises(UpstreamStatusError) as stream_err:
            await provider.open_stream({"model": "m", "messages": []})
        assert stream_err.value.status_code == 400
        assert stream_err.value.body == OPENAI_ERROR_400
        with pytest.raises(UpstreamStatusError):
            await provider.complete({"model": "m", "messages": []})


@pytest.mark.asyncio
async def test_upstream_rejects_non_openai_bodies() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>proxy page</html>")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        provider = OpenAICompatibleUpstream("https://api.openai.com/v1", client=client)
        with pytest.raises(UpstreamProtocolError):
            await provider.complete({"model": "m", "messages": []})
        with pytest.raises(UpstreamProtocolError):
            await provider.list_models()


@pytest.mark.asyncio
async def test_mock_transport_lists_models_and_answers_without_usage_chunk_by_default() -> None:
    async with httpx.AsyncClient(transport=MockUpstreamTransport()) as client:
        provider = OpenAICompatibleUpstream("http://mock/v1", client=client)
        models = await provider.list_models()
        assert models["data"][0]["id"] == "llm-shield-demo"
        stream = await provider.open_stream(
            {"model": "m", "messages": [{"role": "user", "content": "Bonjour [EMAIL_1]"}]}
        )
        chunks = [chunk async for chunk in stream.events()]
        assert all(c["choices"] for c in chunks)
        text = "".join(c["choices"][0]["delta"].get("content", "") for c in chunks)
        assert "[EMAIL_1]" in text
