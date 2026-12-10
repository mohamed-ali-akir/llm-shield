"""Rate limit per proxy key (IP only without a valid key), memory and Redis backends."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import fakeredis
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from llm_shield.config import Settings
from llm_shield.main import create_app
from llm_shield.security import (
    RateLimitBackendError,
    RedisRateLimiter,
    SlidingWindowRateLimiter,
    build_rate_limiter,
)


class _Clock:
    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


def _bearer(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


def _keyed_settings(tmp_path: Path, **overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "provider": "mock",
        "db_path": tmp_path / "a.db",
        "proxy_keys": SecretStr("bot:k1,batch:k2"),
        "admin_api_key": SecretStr("adm"),
        "rate_limit_per_minute": 3,
    }
    base.update(overrides)
    return Settings(**base)


def test_each_key_has_its_own_bucket_even_from_one_ip(tmp_path: Path) -> None:
    client = TestClient(create_app(settings=_keyed_settings(tmp_path)))
    for _ in range(3):
        assert client.get("/v1/models", headers=_bearer("k1")).status_code == 200
    limited = client.get("/v1/models", headers=_bearer("k1"))
    assert limited.status_code == 429
    assert limited.headers["Retry-After"] == "60"
    # Same client IP, other key: untouched quota.
    assert client.get("/v1/models", headers=_bearer("k2")).status_code == 200


def test_per_key_override_and_zero_means_unlimited(tmp_path: Path) -> None:
    cfg = _keyed_settings(tmp_path, rate_limit_per_key="bot:0,batch:1")
    client = TestClient(create_app(settings=cfg))
    for _ in range(10):
        assert client.get("/v1/models", headers=_bearer("k1")).status_code == 200
    assert client.get("/v1/models", headers=_bearer("k2")).status_code == 200
    assert client.get("/v1/models", headers=_bearer("k2")).status_code == 429


def test_invalid_keys_share_the_ip_bucket_so_rotation_does_not_bypass(tmp_path: Path) -> None:
    client = TestClient(create_app(settings=_keyed_settings(tmp_path)))
    statuses = [
        client.get("/v1/models", headers=_bearer(f"forged-{i}")).status_code for i in range(4)
    ]
    assert statuses == [401, 401, 401, 429]
    # A valid key is not penalised by the anonymous traffic of its IP.
    assert client.get("/v1/models", headers=_bearer("k1")).status_code == 200


def test_admin_key_has_its_own_bucket(tmp_path: Path) -> None:
    client = TestClient(create_app(settings=_keyed_settings(tmp_path)))
    for _ in range(3):
        client.get("/v1/models", headers=_bearer("k1"))
    assert client.get("/api/v1/stats", headers=_bearer("adm")).status_code == 200


def test_rate_limit_settings_are_validated() -> None:
    with pytest.raises(ValueError, match="name:integer"):
        Settings(rate_limit_per_key="bot:many")
    with pytest.raises(ValueError, match=">= 0"):
        Settings(rate_limit_per_key="bot:-1")
    keys = SecretStr("bot:k1")
    cfg = Settings(proxy_keys=keys, rate_limit_per_key=" bot:5 ,")
    assert cfg.rate_limit_overrides() == {"bot": 5}
    # A typo in a key name must not silently leave that client on the default limit.
    with pytest.raises(ValueError, match="unknown proxy keys: boot"):
        Settings(proxy_keys=keys, rate_limit_per_key="boot:5")


def test_backend_failure_mode_defaults_closed_in_production(tmp_path: Path) -> None:
    prod = {
        "env": "production",
        "api_key": SecretStr("p"),
        "admin_api_key": SecretStr("a"),
        "ip_hash_salt": SecretStr("prod-custom-salt-12345"),
        "db_path": tmp_path / "a.db",
    }
    assert Settings(**prod).rate_limit_fail_open() is False
    assert Settings(**prod, rate_limit_backend_failure="allow").rate_limit_fail_open() is True
    assert Settings().rate_limit_fail_open() is True
    assert Settings(rate_limit_backend_failure="reject").rate_limit_fail_open() is False


async def test_memory_backend_window_slides_and_limits_are_per_bucket() -> None:
    clock = _Clock()
    limiter = SlidingWindowRateLimiter(max_per_minute=2, clock=clock)
    assert await limiter.hit("key:a") is True
    assert await limiter.hit("key:a") is True
    assert await limiter.hit("key:a") is False
    assert await limiter.hit("key:b", limit=5) is True
    clock.now += 61
    assert await limiter.hit("key:a") is True


async def test_redis_backend_is_shared_between_workers_and_slides() -> None:
    server = fakeredis.FakeServer()
    clock = _Clock()
    worker_a = RedisRateLimiter(
        fakeredis.FakeAsyncRedis(server=server), default_limit=3, clock=clock
    )
    worker_b = RedisRateLimiter(
        fakeredis.FakeAsyncRedis(server=server), default_limit=3, clock=clock
    )
    assert [await worker_a.hit("key:bot"), await worker_b.hit("key:bot")] == [True, True]
    assert await worker_a.hit("key:bot") is True
    # Fourth hit from any worker is refused: the window is shared.
    assert await worker_b.hit("key:bot") is False
    assert await worker_a.hit("key:other") is True
    # Refused hits do not consume the quota; after the window everything is free again.
    clock.now += 30
    assert await worker_a.hit("key:bot") is False
    clock.now += 31
    assert await worker_b.hit("key:bot") is True
    assert await worker_a.hit("key:bot", limit=0) is True


async def test_redis_backend_unreachable_raises_backend_error() -> None:
    server = fakeredis.FakeServer()
    server.connected = False
    limiter = RedisRateLimiter(fakeredis.FakeAsyncRedis(server=server), default_limit=3)
    with pytest.raises(RateLimitBackendError):
        await limiter.hit("key:bot")


def _redis_app(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, server: fakeredis.FakeServer, **kw: Any
) -> TestClient:
    monkeypatch.setattr(
        "llm_shield.security._redis_client_from_url",
        lambda url: fakeredis.FakeAsyncRedis(server=server),
    )
    cfg = _keyed_settings(tmp_path, redis_url=SecretStr("redis://cache:6379/0"), **kw)
    return TestClient(create_app(settings=cfg))


def test_two_apps_share_redis_counters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server = fakeredis.FakeServer()
    worker_a = _redis_app(tmp_path, monkeypatch, server)
    worker_b = _redis_app(tmp_path, monkeypatch, server)
    statuses = [
        (worker_a if i % 2 else worker_b).get("/v1/models", headers=_bearer("k1")).status_code
        for i in range(4)
    ]
    assert statuses == [200, 200, 200, 429]


def test_redis_down_rejects_when_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    server = fakeredis.FakeServer()
    server.connected = False
    client = _redis_app(tmp_path, monkeypatch, server, rate_limit_backend_failure="reject")
    with caplog.at_level(logging.ERROR, logger="llm_shield.security"):
        resp = client.get("/v1/models", headers=_bearer("k1"))
        for _ in range(5):
            assert client.get("/v1/models", headers=_bearer("k1")).status_code == 503
    assert resp.status_code == 503
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    # An outage fails every request: it is logged once a minute, not once per request.
    assert caplog.text.count("rate_limit_backend_error") == 1
    # Endpoints outside the rate-limited prefixes stay up.
    assert client.get("/health").status_code in (200, 503)


def test_redis_down_lets_requests_through_when_fail_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = fakeredis.FakeServer()
    server.connected = False
    client = _redis_app(tmp_path, monkeypatch, server, rate_limit_backend_failure="allow")
    assert client.get("/v1/models", headers=_bearer("k1")).status_code == 200


def test_build_rate_limiter_picks_backend(tmp_path: Path) -> None:
    assert isinstance(build_rate_limiter(_keyed_settings(tmp_path)), SlidingWindowRateLimiter)
    redis_cfg = _keyed_settings(tmp_path, redis_url=SecretStr("redis://127.0.0.1:6399/0"))
    assert isinstance(build_rate_limiter(redis_cfg), RedisRateLimiter)
