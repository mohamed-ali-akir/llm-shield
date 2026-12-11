"""Plusieurs workers (GRILLE.md, D3) : un vrai uvicorn à 2 workers.

- Les deux processus répondent (fichiers Prometheus multiprocessus : un par PID).
- Une politique modifiée sur disque est vue par tous les workers dans l'intervalle de
  rechargement : après l'attente, toutes les réponses, quel que soit le worker, portent la
  nouvelle version.
- Sans Redis, chaque worker journalise au démarrage que la limite de débit est comptée par
  worker (`rate_limit_memory_backend`).
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "config" / "policy.yaml"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _versions(base: str, count: int) -> list[str]:
    seen = []
    for _ in range(count):
        # Nouvelle connexion à chaque fois : le noyau répartit entre les workers.
        with httpx.Client(timeout=10.0) as client:
            seen.append(str(client.get(f"{base}/api/v1/health/details").json()["policy_version"]))
    return seen


@pytest.fixture
def server(tmp_path: Path):  # type: ignore[no-untyped-def]
    policy = tmp_path / "policy.yaml"
    shutil.copyfile(POLICY, policy)
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    port = _free_port()
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "backend"),
        "LLM_SHIELD_ENV": "development",
        "LLM_SHIELD_PROVIDER": "mock",
        "LLM_SHIELD_POLICY_PATH": str(policy),
        "LLM_SHIELD_POLICY_RELOAD_INTERVAL_S": "1",
        "LLM_SHIELD_DB_PATH": str(tmp_path / "audit.db"),
        "LLM_SHIELD_REDIS_URL": "",
        "PROMETHEUS_MULTIPROC_DIR": str(metrics),
        "WEB_CONCURRENCY": "2",
    }
    log = tmp_path / "server.log"
    with log.open("wb") as out:
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "--factory",
                "llm_shield.main:create_app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--workers",
                "2",
            ],
            cwd=ROOT,
            env=env,
            stdout=out,
            stderr=subprocess.STDOUT,
        )
        base = f"http://127.0.0.1:{port}"
        try:
            deadline = time.monotonic() + 120
            while True:
                assert proc.poll() is None, log.read_text(encoding="utf-8", errors="replace")
                try:
                    if httpx.get(f"{base}/health", timeout=2.0).status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                assert time.monotonic() < deadline, "serveur pas prêt"
                time.sleep(0.5)
            # Les deux workers doivent avoir fini de démarrer.
            while (
                log.read_text(encoding="utf-8", errors="replace").count(
                    "Application startup complete"
                )
                < 2
            ):
                assert time.monotonic() < deadline, "second worker pas prêt"
                time.sleep(0.5)
            yield base, policy, metrics, log
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()


def _pids(metrics: Path) -> set[str]:
    return {m.group(1) for f in metrics.iterdir() if (m := re.search(r"_(\d+)\.db$", f.name))}


def test_policy_reload_reaches_every_worker(server) -> None:  # type: ignore[no-untyped-def]
    base, policy, metrics, log = server
    before = set(_versions(base, 30))
    assert len(before) == 1
    old = before.pop()

    text = policy.read_text(encoding="utf-8")
    new = f"{old}-deux-workers"
    updated, count = re.subn(
        r'^version:\s*"?[^"\n]*"?', f'version: "{new}"', text, count=1, flags=re.M
    )
    assert count == 1
    policy.write_text(updated, encoding="utf-8")

    # Chaque worker vérifie le fichier au plus toutes les secondes, sur son propre trafic.
    deadline = time.monotonic() + 20
    while set(_versions(base, 20)) != {new}:
        assert time.monotonic() < deadline, "un worker garde l'ancienne politique"
        time.sleep(0.5)
    assert set(_versions(base, 40)) == {new}
    assert len(_pids(metrics)) >= 2, sorted(p.name for p in metrics.iterdir())


def test_memory_rate_limit_warns_in_every_worker(server) -> None:  # type: ignore[no-untyped-def]
    _, _, _, log = server
    text = log.read_text(encoding="utf-8", errors="replace")
    assert text.count("rate_limit_memory_backend") >= 2
