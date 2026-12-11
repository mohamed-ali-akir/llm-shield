"""Several workers without PROMETHEUS_MULTIPROC_DIR: /metrics is partial and must say so.

- Declared workers: `WEB_CONCURRENCY` or `--workers N` / `-w N` on the command line.
- Seen workers: another live PID of this host in the shared audit database.
- Both are reported at start-up (log `metrics_partial_multiworker`), in `/metrics`
  (`llm_shield_metrics_partial`) and in the admin health `/api/v1/health`.
- A real uvicorn with 2 workers and no multiprocess directory is reported partial.
"""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from process_tree import TREE_POPEN_KWARGS, stop_process_tree
from pydantic import SecretStr

from llm_shield import workers
from llm_shield.config import Settings
from llm_shield.main import create_app
from llm_shield.workers import WorkerCheck, declared_workers

ROOT = Path(__file__).resolve().parents[2]
ADMIN = {"Authorization": "Bearer adm"}


@pytest.mark.parametrize(
    ("environ", "argv", "expected"),
    [
        ({}, ["uvicorn", "--factory", "llm_shield.main:create_app"], 1),
        ({"WEB_CONCURRENCY": "4"}, ["uvicorn"], 4),
        ({}, ["uvicorn", "--workers", "3"], 3),
        ({}, ["uvicorn", "--workers=2"], 2),
        ({}, ["gunicorn", "-w", "5", "-k", "uvicorn.workers.UvicornWorker"], 5),
        ({}, ["gunicorn", "-w4"], 4),
        ({"WEB_CONCURRENCY": "abc"}, ["uvicorn", "--workers", "x"], 1),
    ],
)
def test_declared_workers(environ: dict[str, str], argv: list[str], expected: int) -> None:
    assert declared_workers(environ, argv) == expected


def _client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **env: str) -> TestClient:
    for name in ("WEB_CONCURRENCY", "PROMETHEUS_MULTIPROC_DIR"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    settings = Settings(
        provider="mock", db_path=tmp_path / "audit.db", admin_api_key=SecretStr("adm")
    )
    return TestClient(create_app(settings=settings))


def test_single_worker_is_complete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(tmp_path, monkeypatch)
    health = client.get("/api/v1/health", headers=ADMIN).json()
    assert health["metrics"] == {
        "multiprocess": False,
        "workers_declared": 1,
        "workers_seen": 1,
        "partial": False,
    }
    assert "llm_shield_metrics_partial 0.0" in client.get("/metrics", headers=ADMIN).text


def test_declared_workers_without_multiproc_dir_are_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="llm_shield.workers"):
        client = _client(tmp_path, monkeypatch, WEB_CONCURRENCY="4")
    assert "metrics_partial_multiworker" in caplog.text
    health = client.get("/api/v1/health", headers=ADMIN).json()
    assert health["status"] == "degraded"
    assert health["metrics"]["partial"] is True and health["metrics"]["workers_declared"] == 4
    assert "llm_shield_metrics_partial 1.0" in client.get("/metrics", headers=ADMIN).text
    assert client.get("/api/v1/health").status_code == 401


def test_another_live_worker_in_the_shared_database_is_seen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client(tmp_path, monkeypatch)
    # A second worker of this host (the parent process is alive) registers itself.
    other = WorkerCheck(tmp_path / "audit.db", environ={}, argv=[], pid=os.getppid())
    other.heartbeat()
    health = client.get("/api/v1/health", headers=ADMIN).json()
    assert health["metrics"]["workers_seen"] == 2 and health["metrics"]["partial"] is True
    # It stops cleanly: the metrics are complete again.
    other.close()
    health = client.get("/api/v1/health", headers=ADMIN).json()
    assert health["metrics"]["workers_seen"] == 1 and health["metrics"]["partial"] is False


@pytest.mark.parametrize("probe", [True, False], ids=["posix", "windows"])
def test_live_worker_stays_seen_and_crashed_worker_is_forgotten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, probe: bool
) -> None:
    monkeypatch.setattr(workers, "_PROBE_PROCESSES", probe)
    other_pid = os.getppid()
    alive = {other_pid: True}
    monkeypatch.setattr(workers, "_alive", lambda pid: alive.get(pid, False))
    clock = [1000.0]
    other = WorkerCheck(
        tmp_path / "a.db", environ={}, argv=[], pid=other_pid, clock=lambda: clock[0]
    )
    me = WorkerCheck(tmp_path / "a.db", environ={}, argv=[], clock=lambda: clock[0])
    other.heartbeat()
    assert me.status().workers_seen == 2
    # A live worker that beats every HEARTBEAT_S stays seen, however long the server runs.
    for _ in range(30):
        clock[0] += workers.HEARTBEAT_S
        other.heartbeat()
    assert me.status().workers_seen == 2
    # It crashes (no clean stop): forgotten at once on POSIX, after STALE_S elsewhere.
    alive[other_pid] = False
    assert me.status().workers_seen == (1 if probe else 2)
    clock[0] += workers.STALE_S + 1
    assert me.status().workers_seen == 1


def test_heartbeat_task_keeps_the_worker_registered(tmp_path: Path) -> None:
    check = WorkerCheck(tmp_path / "a.db", environ={}, argv=[])
    calls: list[int] = []
    check.status = lambda: calls.append(1)  # type: ignore[method-assign,assignment,return-value]

    async def run() -> None:
        task = asyncio.create_task(check.run_heartbeat(0.01))
        await asyncio.sleep(0.1)
        task.cancel()

    asyncio.run(run())
    assert len(calls) >= 3
    check.close()


def test_multiproc_dir_makes_several_workers_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    check = WorkerCheck(
        tmp_path / "a.db", environ={"WEB_CONCURRENCY": "4", "PROMETHEUS_MULTIPROC_DIR": "/x"}
    )
    status = check.status()
    assert status.multiprocess and status.workers_declared == 4 and not status.partial


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_real_uvicorn_two_workers_without_multiproc_dir_is_partial(tmp_path: Path) -> None:
    port = _free_port()
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "backend"),
        "LLM_SHIELD_ENV": "development",
        "LLM_SHIELD_PROVIDER": "mock",
        "LLM_SHIELD_DB_PATH": str(tmp_path / "audit.db"),
        "LLM_SHIELD_ADMIN_API_KEY": "adm",
        "LLM_SHIELD_REDIS_URL": "",
    }
    env.pop("PROMETHEUS_MULTIPROC_DIR", None)
    env.pop("WEB_CONCURRENCY", None)
    log = tmp_path / "server.log"
    with log.open("wb") as out:
        proc = subprocess.Popen(
            [
                sys.executable, "-m", "uvicorn", "--factory", "llm_shield.main:create_app",
                "--host", "127.0.0.1", "--port", str(port), "--workers", "2",
            ],
            cwd=ROOT, env=env, stdout=out, stderr=subprocess.STDOUT, **TREE_POPEN_KWARGS,
        )  # fmt: skip
    try:
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 90
        health = None
        while time.monotonic() < deadline:
            try:
                health = httpx.get(f"{base}/api/v1/health", headers=ADMIN, timeout=5).json()
                if health["metrics"]["workers_seen"] == 2:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.5)
        assert health is not None, log.read_text(errors="replace")
        # Both processes registered themselves in the shared database.
        assert health["metrics"]["workers_seen"] == 2, health
        assert health["metrics"]["partial"] is True
        assert health["metrics"]["workers_declared"] == 2
        metrics = httpx.get(f"{base}/metrics", headers=ADMIN, timeout=5).text
        assert "llm_shield_metrics_partial 1.0" in metrics
    finally:
        stop_process_tree(proc)
    assert "metrics_partial_multiworker" in log.read_text(errors="replace")
