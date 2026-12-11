"""Explicit Azure OpenAI provider, upstream timeout and the output token cap reported to clients."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from upstream_fakes import OPENAI_COMPLETION, FakeUpstream, openai_text_stream, sse

from llm_shield.config import Settings
from llm_shield.main import create_app
from llm_shield.providers import build_upstream

ENDPOINT = "https://modaline-ai.openai.azure.com"


def _azure(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "provider": "azure",
        "azure_endpoint": ENDPOINT,
        "azure_api_key": "azure-test-key",
        "azure_api_version": "2024-10-21",
    }
    return Settings(**{**values, **overrides})


class _Recorder:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.method == "GET":
            return httpx.Response(200, json={"object": "list", "data": []})
        if json.loads(request.content).get("stream"):
            body = sse(*openai_text_stream(["Bon", "jour"]))
            return httpx.Response(200, content=body.encode("utf-8"))
        return httpx.Response(200, json=OPENAI_COMPLETION)


@pytest.mark.asyncio
async def test_azure_deployment_url_header_and_body() -> None:
    recorder = _Recorder()
    upstream = build_upstream(
        _azure(azure_deployments="gpt-4o:prod-gpt4o"), httpx.MockTransport(recorder.handler)
    )
    payload = {"model": "gpt-4o", "messages": [{"role": "user", "content": "Bonjour"}]}
    await upstream.complete(payload)
    stream = await upstream.open_stream({**payload, "model": "gpt-4o-mini"})
    chunks = [chunk async for chunk in stream.events()]
    await stream.aclose()
    await upstream.aclose()

    first, second = recorder.requests
    assert str(first.url) == (
        f"{ENDPOINT}/openai/deployments/prod-gpt4o/chat/completions?api-version=2024-10-21"
    )
    assert first.headers["api-key"] == "azure-test-key"
    assert "authorization" not in first.headers
    assert json.loads(first.content) == {**payload, "stream": False}
    # A model without an entry in the table is used as the deployment name.
    assert second.url.path == "/openai/deployments/gpt-4o-mini/chat/completions"
    assert json.loads(second.content)["stream"] is True
    assert chunks


@pytest.mark.asyncio
async def test_azure_v1_endpoint_uses_the_openai_path_and_maps_the_model() -> None:
    recorder = _Recorder()
    upstream = build_upstream(
        _azure(azure_endpoint=f"{ENDPOINT}/openai/v1/", azure_deployments="gpt-4o:prod-gpt4o"),
        httpx.MockTransport(recorder.handler),
    )
    await upstream.complete({"model": "gpt-4o", "messages": []})
    await upstream.aclose()
    without_table = build_upstream(
        _azure(azure_endpoint=f"{ENDPOINT}/openai/v1"), httpx.MockTransport(recorder.handler)
    )
    await without_table.list_models()
    await without_table.aclose()
    post, get = recorder.requests
    assert str(post.url) == f"{ENDPOINT}/openai/v1/chat/completions"
    assert post.headers["api-key"] == "azure-test-key"
    assert json.loads(post.content)["model"] == "prod-gpt4o"
    assert str(get.url) == f"{ENDPOINT}/openai/v1/models"
    assert get.headers["api-key"] == "azure-test-key"


@pytest.mark.asyncio
async def test_azure_models_list_the_configured_table() -> None:
    upstream = build_upstream(
        _azure(azure_deployments="gpt-4o:prod-gpt4o, gpt-4o-mini : mini"),
        httpx.MockTransport(_Recorder().handler),
    )
    models = await upstream.list_models()
    await upstream.aclose()
    assert [m["id"] for m in models["data"]] == ["gpt-4o", "gpt-4o-mini"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"azure_endpoint": ""},
        {"azure_api_key": ""},
        {"azure_endpoint": "http://modaline-ai.openai.azure.com"},
        {"azure_deployments": "gpt-4o"},
        {"azure_deployments": "gpt-4o:a/b"},
        {"azure_api_version": "2024-10-21&x=1"},
    ],
)
def test_azure_settings_are_validated(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _azure(**overrides)


def test_azure_proxy_uses_max_completion_tokens(tmp_path: Path) -> None:
    upstream = FakeUpstream()
    cfg = _azure(db_path=tmp_path / "audit.db")
    client = TestClient(create_app(settings=cfg, provider=upstream.provider()))
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": "Bonjour"}]}
    assert client.post("/v1/chat/completions", json=body).status_code == 200
    assert "max_completion_tokens" in upstream.requests[0]


# Upstream timeout --------------------------------------------------------------------------------


def test_upstream_timeout_is_configurable() -> None:
    upstream = build_upstream(Settings(provider="openai", upstream_timeout_s=7.5))
    client = upstream._client  # noqa: SLF001
    assert client.timeout.read == 7.5 and client.timeout.connect == 7.5
    with pytest.raises(ValidationError):
        Settings(upstream_timeout_s=0)


# Output token cap --------------------------------------------------------------------------------


def _client(tmp_path: Path, upstream: FakeUpstream, **settings: Any) -> TestClient:
    cfg = Settings(provider="mock", db_path=tmp_path / "audit.db", **settings)
    return TestClient(create_app(settings=cfg, provider=upstream.provider()))


def test_token_cap_comes_from_settings_and_is_reported(tmp_path: Path) -> None:
    upstream = FakeUpstream()
    client = _client(tmp_path, upstream, max_output_tokens=500)
    body = {"model": "m", "messages": [{"role": "user", "content": "Bonjour"}]}
    capped = client.post("/v1/chat/completions", json={**body, "max_tokens": 2000})
    assert upstream.requests[0]["max_tokens"] == 500
    assert capped.headers["x-llm-shield-max-tokens-capped"] == "2000->500"
    assert capped.json()["llm_shield"]["max_tokens_capped"] == {"requested": 2000, "applied": 500}

    plain = client.post("/v1/chat/completions", json={**body, "max_tokens": 100})
    assert upstream.requests[1]["max_tokens"] == 100
    assert "x-llm-shield-max-tokens-capped" not in plain.headers
    assert "max_tokens_capped" not in plain.json()["llm_shield"]

    with client.stream(
        "POST", "/v1/chat/completions", json={**body, "max_tokens": 9000, "stream": True}
    ) as resp:
        resp.read()
        assert resp.headers["x-llm-shield-max-tokens-capped"] == "9000->500"


def test_ollama_route_reports_the_cap(tmp_path: Path) -> None:
    upstream = FakeUpstream()
    client = _client(tmp_path, upstream, max_output_tokens=300)
    resp = client.post(
        "/api/chat",
        json={
            "model": "llama3.2",
            "stream": False,
            "messages": [{"role": "user", "content": "Bonjour"}],
            "options": {"num_predict": 1000},
        },
    )
    assert upstream.requests[0]["max_tokens"] == 300
    assert resp.headers["x-llm-shield-max-tokens-capped"] == "1000->300"
