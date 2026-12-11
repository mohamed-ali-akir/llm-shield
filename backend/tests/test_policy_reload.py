"""Policy hot reload: every worker re-reads the policy file when its modification time changes."""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from llm_shield.config import Settings
from llm_shield.main import create_app
from llm_shield.metrics import ShieldMetrics
from llm_shield.policy import ShieldPolicy
from llm_shield.policy_reload import PolicyWatcher

ADMIN = {"Authorization": "Bearer adm"}


class _Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


class _Engine:
    def __init__(self, policy: ShieldPolicy) -> None:
        self.policy = policy
        self.cache_clears = 0

    def clear_verdict_cache(self) -> None:
        self.cache_clears += 1


_stamp = [1_700_000_000_000_000_000]


def _write(path: Path, version: str, mode: str = "enforce") -> None:
    path.write_text(f'version: "{version}"\nmode: "{mode}"\n', encoding="utf-8")
    # Distinct, increasing mtimes even on file systems with coarse timestamps.
    _stamp[0] += 10_000_000_000
    os.utime(path, ns=(_stamp[0], _stamp[0]))


async def test_reload_happens_at_most_every_interval(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    _write(path, "1")
    clock = _Clock()
    metrics = ShieldMetrics()
    watcher = PolicyWatcher(path, interval_s=5.0, clock=clock, metrics=metrics)
    engine = _Engine(ShieldPolicy(version="1"))

    _write(path, "2", mode="audit")
    clock.now += 4.9
    assert await watcher.maybe_reload(engine) is False
    assert engine.policy.version == "1"

    clock.now += 0.2
    assert await watcher.maybe_reload(engine) is True
    assert (engine.policy.version, engine.policy.mode) == ("2", "audit")
    assert engine.cache_clears == 1
    assert metrics.registry.get_sample_value(
        "llm_shield_policy_reloads_total", {"result": "success"}
    )

    # Unchanged file: no reload, no cache flush.
    clock.now += 10
    assert await watcher.maybe_reload(engine) is False
    assert engine.cache_clears == 1


async def test_invalid_policy_is_refused_logged_and_old_one_kept(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "policy.yaml"
    _write(path, "1")
    clock = _Clock()
    metrics = ShieldMetrics()
    watcher = PolicyWatcher(path, interval_s=1.0, clock=clock, metrics=metrics)
    engine = _Engine(ShieldPolicy(version="1"))

    path.write_text('version: "2"\nmode: "yolo"\n', encoding="utf-8")
    os.utime(path, ns=(_stamp[0] + 1, _stamp[0] + 1))
    clock.now += 2
    with caplog.at_level(logging.ERROR, logger="llm_shield.policy"):
        assert await watcher.maybe_reload(engine) is False
    assert engine.policy.version == "1"
    assert engine.cache_clears == 0
    assert "policy_reload_failed" in caplog.text
    assert metrics.registry.get_sample_value("llm_shield_policy_reloads_total", {"result": "error"})

    # The same broken file is not re-parsed (and re-logged) on every check.
    caplog.clear()
    clock.now += 2
    with caplog.at_level(logging.ERROR, logger="llm_shield.policy"):
        assert await watcher.maybe_reload(engine) is False
    assert caplog.text == ""

    _write(path, "3")
    clock.now += 2
    assert await watcher.maybe_reload(engine) is True
    assert engine.policy.version == "3"


async def test_transient_read_error_is_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "policy.yaml"
    _write(path, "1")
    clock = _Clock()
    watcher = PolicyWatcher(path, interval_s=1.0, clock=clock)
    engine = _Engine(ShieldPolicy(version="1"))
    _write(path, "2")

    def locked(_path: Path) -> ShieldPolicy:
        raise PermissionError("file locked")

    monkeypatch.setattr("llm_shield.policy_reload.load_policy", locked)
    clock.now += 2
    assert await watcher.maybe_reload(engine) is False
    monkeypatch.undo()
    # Same file, unchanged since: the read is retried and the new policy is loaded.
    clock.now += 2
    assert await watcher.maybe_reload(engine) is True
    assert engine.policy.version == "2"


async def test_missing_file_keeps_policy_and_zero_interval_disables(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    _write(path, "1")
    clock = _Clock()
    engine = _Engine(ShieldPolicy(version="1"))
    disabled = PolicyWatcher(path, interval_s=0, clock=clock)
    _write(path, "2")
    clock.now += 100
    assert await disabled.maybe_reload(engine) is False

    watcher = PolicyWatcher(path, interval_s=1.0, clock=clock)
    path.unlink()
    clock.now += 2
    assert await watcher.maybe_reload(engine) is False
    assert engine.policy.version == "1"
    _write(path, "4")
    clock.now += 2
    assert await watcher.maybe_reload(engine) is True
    assert engine.policy.version == "4"


def _app_settings(tmp_path: Path, path: Path, **kw: Any) -> Settings:
    return Settings(provider="mock", db_path=tmp_path / "audit.db", policy_path=path, **kw)


def test_every_app_instance_picks_up_the_new_policy(tmp_path: Path) -> None:
    """Two apps on one file stand for two workers: both follow, no reload request needed."""
    path = tmp_path / "policy.yaml"
    _write(path, "1")
    cfg = _app_settings(tmp_path, path, policy_reload_interval_s=0.05)
    workers = [create_app(settings=cfg), create_app(settings=cfg)]
    clients = [TestClient(app) for app in workers]
    assert [c.get("/api/v1/health/details").json()["policy_version"] for c in clients] == ["1", "1"]

    _write(path, "2", mode="audit")
    time.sleep(0.1)
    assert [c.get("/api/v1/health/details").json()["policy_version"] for c in clients] == ["2", "2"]
    assert all(app.state.engine.policy.mode == "audit" for app in workers)
