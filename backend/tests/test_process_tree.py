"""`stop_process_tree` stops a real uvicorn at 2 workers with every process it spawned.

`Popen.terminate()` left both workers alive on Windows (about 1 GB each): each test run that
started such a server leaked them until the machine ran out of memory.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

from process_tree import TREE_POPEN_KWARGS, alive, descendants, stop_process_tree

ROOT = Path(__file__).resolve().parents[2]


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def start_two_workers(tmp_path: Path) -> tuple[subprocess.Popen[bytes], Path]:
    """A real uvicorn with `--workers 2`, both workers started."""
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "backend"),
        "LLM_SHIELD_ENV": "development",
        "LLM_SHIELD_PROVIDER": "mock",
        "LLM_SHIELD_DB_PATH": str(tmp_path / "audit.db"),
        "LLM_SHIELD_REDIS_URL": "",
    }
    log = tmp_path / "server.log"
    with log.open("wb") as out:
        proc = subprocess.Popen(
            [
                sys.executable, "-m", "uvicorn", "--factory", "llm_shield.main:create_app",
                "--host", "127.0.0.1", "--port", str(_free_port()), "--workers", "2",
            ],
            cwd=ROOT, env=env, stdout=out, stderr=subprocess.STDOUT, **TREE_POPEN_KWARGS,
        )  # fmt: skip
    deadline = time.monotonic() + 120
    try:
        while log.read_text(errors="replace").count("Application startup complete") < 2:
            assert proc.poll() is None, log.read_text(errors="replace")
            assert time.monotonic() < deadline, log.read_text(errors="replace")
            time.sleep(0.5)
    except BaseException:
        stop_process_tree(proc)
        raise
    return proc, log


def test_stop_process_tree_leaves_no_worker_alive(tmp_path: Path) -> None:
    proc, _ = start_two_workers(tmp_path)
    try:
        children = descendants(proc.pid)
        # The two workers at least (plus the interpreter behind a venv launcher on Windows).
        assert len(children) >= 2, children
    finally:
        stop_process_tree(proc)
    assert proc.poll() is not None
    deadline = time.monotonic() + 10
    while alive(children) and time.monotonic() < deadline:
        time.sleep(0.2)
    assert alive(children) == set()
