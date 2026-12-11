"""CPU bounds of the inspection (J12, finding 3).

A 31 000-character message cost about 0.5 s of classifier (2.7 s on 2 vCPU), with one worker,
`cpus: 1.0` and 120 requests per minute per key: a single key could keep the CPU busy. Bounds:
concurrent inspections per worker (fast 503), inspected characters per key and per minute (429),
and a default `max_prompt_chars` sized for a chatbot.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import fakeredis
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from llm_shield.config import Settings
from llm_shield.detectors.injection import InjectionDetector
from llm_shield.detectors.output_guard import OutputGuard
from llm_shield.firewall import FirewallEngine
from llm_shield.inspection_limits import (
    InspectionGate,
    MemoryCharBudget,
    RedisCharBudget,
    build_char_budget,
)
from llm_shield.main import create_app
from llm_shield.policy import ShieldPolicy, load_policy
from llm_shield.providers import ChatMessage
from llm_shield.security import RateLimitBackendError
from llm_shield.storage.audit import AuditStore

ROOT = Path(__file__).resolve().parents[2]
KEY = {"Authorization": "Bearer k1"}


def _settings(tmp_path: Path, **overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "provider": "mock",
        "db_path": tmp_path / "a.db",
        "proxy_keys": SecretStr("bot:k1,batch:k2"),
        "admin_api_key": SecretStr("adm"),
        "rate_limit_per_minute": 1000,
    }
    base.update(overrides)
    return Settings(**base)


def _chat(text: str) -> dict[str, Any]:
    return {"model": "demo", "messages": [{"role": "user", "content": text}]}


def _rejected(client: TestClient, reason: str) -> float:
    metrics = client.app.state.metrics  # type: ignore[attr-defined]
    return float(metrics.inspection_rejected.labels(reason)._value.get())


def test_default_max_prompt_chars_fits_a_chatbot() -> None:
    assert ShieldPolicy().limits.max_prompt_chars == 16_000
    assert load_policy(ROOT / "config" / "policy.yaml").limits.max_prompt_chars == 16_000


def test_tool_call_arguments_count_towards_max_prompt_chars(tmp_path: Path) -> None:
    # Arguments are classified too: they used to escape the bound (only `content` was counted).
    engine = FirewallEngine(
        ShieldPolicy(),
        InjectionDetector(model_path=None),
        OutputGuard(),
        AuditStore(tmp_path / "a"),
    )
    arguments = json.dumps({"note": "Commentaire du client sur sa commande. " * 500})
    messages = [
        {"role": "user", "content": "Bonjour"},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "f", "arguments": arguments}}
            ],
        },
        {"role": "tool", "tool_call_id": "c1", "content": "ok"},
    ]
    ctx = engine.inspect_messages(
        [ChatMessage.model_validate(m) for m in messages], "/v1/chat/completions", "demo"
    )
    assert ctx.summary.reasons == ["max_prompt_chars_exceeded"]


def test_full_gate_answers_503_fast_with_retry_after(tmp_path: Path) -> None:
    app = create_app(
        settings=_settings(tmp_path, max_concurrent_inspections=1, inspection_queue_timeout_s=0)
    )
    client = TestClient(app)
    app.state.inspection_gate.in_flight = 1  # one inspection already running
    for path, body in (
        ("/v1/chat/completions", _chat("Bonjour")),
        ("/api/chat", {"model": "demo", "messages": [{"role": "user", "content": "Bonjour"}]}),
        ("/api/v1/inspect", {"prompt": "Bonjour", "run_completion": False}),
        ("/api/v1/tools/inspect", {"tool_name": "f", "arguments": {"q": "x"}}),
    ):
        resp = client.post(path, json=body, headers=KEY)
        assert resp.status_code == 503, path
        assert resp.headers["Retry-After"] == "1"
    assert resp.headers["X-Request-ID"]  # security headers still applied
    assert _rejected(client, "busy") == 4
    app.state.inspection_gate.in_flight = 0
    assert (
        client.post("/v1/chat/completions", json=_chat("Bonjour"), headers=KEY).status_code == 200
    )
    assert app.state.inspection_gate.in_flight == 0  # released after the inspection


def test_gate_waits_for_a_free_slot_within_the_timeout() -> None:
    async def scenario() -> tuple[bool, bool]:
        gate = InspectionGate(1, queue_timeout_s=1.0)
        assert await gate.acquire()

        async def free_later() -> None:
            await asyncio.sleep(0.05)
            gate.release()

        task = asyncio.create_task(free_later())
        waited = await gate.acquire()
        await task
        short = InspectionGate(1, queue_timeout_s=0.02)
        await short.acquire()
        return waited, await short.acquire()

    assert asyncio.run(scenario()) == (True, False)


def test_char_budget_per_key_answers_429(tmp_path: Path) -> None:
    client = TestClient(create_app(settings=_settings(tmp_path, inspect_chars_per_minute=1500)))
    text = "Bonjour, je voudrais des nouvelles de ma commande, merci. " * 15  # ~870 characters
    assert client.post("/v1/chat/completions", json=_chat(text), headers=KEY).status_code == 200
    second = client.post("/v1/chat/completions", json=_chat(text + " Encore."), headers=KEY)
    assert second.status_code == 200  # budget not yet spent before this request
    third = client.post("/v1/chat/completions", json=_chat(text + " Toujours."), headers=KEY)
    assert third.status_code == 429
    assert 1 <= int(third.headers["Retry-After"]) <= 60
    assert _rejected(client, "char_budget") == 1
    # Another key keeps its own budget; a verdict served from cache costs nothing.
    other = {"Authorization": "Bearer k2"}
    assert client.post("/v1/chat/completions", json=_chat(text), headers=other).status_code == 200
    metrics = client.app.state.metrics  # type: ignore[attr-defined]
    assert metrics.inspected_chars._value.get() == 2 * len(text) + len(" Encore.")


def test_memory_budget_resets_each_minute() -> None:
    now = [120.0]
    budget = MemoryCharBudget(clock=lambda: now[0])

    async def scenario() -> list[int]:
        await budget.charge("key:bot", 1000)
        spent = await budget.exhausted("key:bot", 1000)
        other = await budget.exhausted("key:batch", 1000)
        now[0] += 60
        return [spent, other, await budget.exhausted("key:bot", 1000)]

    assert asyncio.run(scenario()) == [60, 0, 0]


def test_redis_budget_is_shared_and_expires() -> None:
    server = fakeredis.FakeServer()
    now = [1_000_000.0]
    first = RedisCharBudget(fakeredis.FakeAsyncRedis(server=server), clock=lambda: now[0])
    second = RedisCharBudget(fakeredis.FakeAsyncRedis(server=server), clock=lambda: now[0])

    async def scenario() -> tuple[int, int, int]:
        await first.charge("key:bot", 600)
        await second.charge("key:bot", 600)
        shared = await first.exhausted("key:bot", 1000)
        ttl = await fakeredis.FakeAsyncRedis(server=server).ttl(
            f"llm_shield:chars:key:bot:{int(now[0]) // 60}"
        )
        now[0] += 60
        return shared, ttl, await second.exhausted("key:bot", 1000)

    shared, ttl, after = asyncio.run(scenario())
    assert shared > 0 and 0 < ttl <= 120 and after == 0


def test_redis_budget_failure_follows_rate_limit_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = fakeredis.FakeServer()
    monkeypatch.setattr(
        "llm_shield.security._redis_client_from_url",
        lambda url: fakeredis.FakeAsyncRedis(server=server),
    )
    cfg = _settings(
        tmp_path,
        redis_url=SecretStr("redis://cache:6379/0"),
        rate_limit_per_minute=0,
        rate_limit_backend_failure="reject",
    )
    assert isinstance(build_char_budget(cfg), RedisCharBudget)
    monkeypatch.setattr(
        "redis.Redis.from_url", lambda url, **kw: fakeredis.FakeRedis(server=server)
    )
    client = TestClient(create_app(settings=cfg))
    assert (
        client.post("/v1/chat/completions", json=_chat("Bonjour"), headers=KEY).status_code == 200
    )
    server.connected = False
    down = client.post("/v1/chat/completions", json=_chat("Bonsoir"), headers=KEY)
    assert down.status_code == 503 and down.headers["Retry-After"] == "5"

    async def failing() -> None:
        await RedisCharBudget(fakeredis.FakeAsyncRedis(server=server)).charge("key:bot", 10)

    with pytest.raises(RateLimitBackendError):
        asyncio.run(failing())
