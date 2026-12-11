"""Several uvicorn workers without `PROMETHEUS_MULTIPROC_DIR`: metrics silently partial.

Each worker keeps its counters in its own memory unless `PROMETHEUS_MULTIPROC_DIR` is set, so a
scrape of `/metrics` reaches one worker and shows only what that worker served. Two signals tell
that several workers run:

- declared, at start-up: `WEB_CONCURRENCY` (read by uvicorn and gunicorn as the default number of
  workers) or a worker option on the command line (`--workers N`, gunicorn `-w N`), which every
  uvicorn worker process inherits;
- seen, while running: every worker writes its PID in a table of the audit database (one file per
  machine, shared by its workers) when it starts, every `HEARTBEAT_S` seconds and on each
  `/metrics` or `/api/v1/health` call, and removes it when it stops. Another live PID of the same
  host means another worker, whatever the launcher (supervisor, option hidden in a wrapper
  script, gunicorn configuration file...).

`WorkerCheck.status()` gives both, and `partial` when either finds more than one worker without
`PROMETHEUS_MULTIPROC_DIR`. A PID left by a crashed worker is forgotten once its process is gone
(POSIX, probed with signal 0) or, on other systems where a process cannot be probed safely, after
`STALE_S` without a heartbeat.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import socket
import sqlite3
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from pydantic import BaseModel

logger = logging.getLogger("llm_shield.workers")

HEARTBEAT_S = 60.0
# Signal 0 checks that a process exists on POSIX; on Windows os.kill(pid, 0) would kill it.
_PROBE_PROCESSES = os.name == "posix"
STALE_S = 900.0
_WORKER_OPTIONS = ("--workers", "-w")


def _positive_int(value: str) -> int | None:
    value = value.strip()
    return int(value) if value.isdigit() and int(value) > 0 else None


def declared_workers(
    environ: Mapping[str, str] | None = None, argv: Sequence[str] | None = None
) -> int:
    """Workers announced by `WEB_CONCURRENCY` or a `--workers` / `-w` option (1 if none)."""
    environ = os.environ if environ is None else environ
    argv = sys.argv if argv is None else argv
    counts = [_positive_int(environ.get("WEB_CONCURRENCY", "")) or 1]
    for i, arg in enumerate(argv):
        for option in _WORKER_OPTIONS:
            if arg == option and i + 1 < len(argv):
                counts.append(_positive_int(argv[i + 1]) or 1)
            elif option.startswith("--") and arg.startswith(option + "="):
                counts.append(_positive_int(arg[len(option) + 1 :]) or 1)
            elif option == "-w" and arg.startswith("-w") and arg[2:].isdigit():
                counts.append(_positive_int(arg[2:]) or 1)
    return max(counts)


def _forgotten(pid: int, idle_s: float) -> bool:
    """A worker entry to drop: process gone (POSIX) or silent for `STALE_S` (elsewhere)."""
    if not _PROBE_PROCESSES:
        # Not probed: os.kill(pid, 0) terminates the process on Windows.
        return idle_s > STALE_S
    return not _alive(pid)


def _alive(pid: int) -> bool:
    """POSIX only (see `_PROBE_PROCESSES`)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class MetricsStatus(BaseModel):
    multiprocess: bool
    workers_declared: int
    workers_seen: int
    partial: bool


class WorkerCheck:
    """Workers declared and seen on this machine, and whether `/metrics` is partial."""

    def __init__(
        self,
        db_path: str | Path,
        environ: Mapping[str, str] | None = None,
        argv: Sequence[str] | None = None,
        pid: int | None = None,
        clock: object = time.time,
    ) -> None:
        environ = os.environ if environ is None else environ
        self._multiprocess = bool(environ.get("PROMETHEUS_MULTIPROC_DIR", "").strip())
        self._declared = declared_workers(environ, argv)
        self._pid = pid if pid is not None else os.getpid()
        self._host = socket.gethostname()
        self._clock = clock
        self._lock = threading.Lock()
        self._warned = False
        self._seen = 1
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: sqlite3.Connection | None = None
        try:
            self._conn = sqlite3.connect(str(path), check_same_thread=False, timeout=2.0)
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS shield_workers (host TEXT NOT NULL, "
                "pid INTEGER NOT NULL, last_seen REAL NOT NULL, PRIMARY KEY (host, pid))"
            )
            self._conn.commit()
        except sqlite3.Error as exc:
            logger.warning("worker registry unavailable (%s)", type(exc).__name__)
            self._conn = None

    def _now(self) -> float:
        return float(self._clock())  # type: ignore[operator]

    def heartbeat(self) -> int:
        """Record this worker as alive; return the live workers of this host (itself included)."""
        now = self._now()
        try:
            with self._lock:
                if self._conn is None:
                    return self._seen
                self._conn.execute(
                    "INSERT INTO shield_workers (host, pid, last_seen) VALUES (?, ?, ?) "
                    "ON CONFLICT(host, pid) DO UPDATE SET last_seen = excluded.last_seen",
                    (self._host, self._pid, now),
                )
                rows = self._conn.execute(
                    "SELECT pid, last_seen FROM shield_workers WHERE host = ?", (self._host,)
                ).fetchall()
                dead = [
                    pid
                    for pid, last_seen in rows
                    if pid != self._pid and _forgotten(pid, now - last_seen)
                ]
                self._conn.executemany(
                    "DELETE FROM shield_workers WHERE host = ? AND pid = ?",
                    [(self._host, pid) for pid in dead],
                )
                self._conn.commit()
                self._seen = len(rows) - len(dead)
        except sqlite3.Error as exc:
            logger.warning("worker registry heartbeat failed (%s)", type(exc).__name__)
        return self._seen

    def status(self) -> MetricsStatus:
        seen = self.heartbeat()
        partial = not self._multiprocess and max(self._declared, seen) > 1
        if partial and not self._warned:
            self._warned = True
            logger.warning(
                json.dumps(
                    {
                        "event": "metrics_partial_multiworker",
                        "detail": "several workers without PROMETHEUS_MULTIPROC_DIR: each "
                        "/metrics scrape shows only the worker that answers it; set "
                        "PROMETHEUS_MULTIPROC_DIR to an empty directory before starting",
                        "workers_declared": self._declared,
                        "workers_seen": seen,
                    }
                )
            )
        return MetricsStatus(
            multiprocess=self._multiprocess,
            workers_declared=self._declared,
            workers_seen=seen,
            partial=partial,
        )

    def close(self) -> None:
        """Remove this worker from the registry (clean stop)."""
        with self._lock:
            if self._conn is None:
                return
            with contextlib.suppress(sqlite3.Error):
                self._conn.execute(
                    "DELETE FROM shield_workers WHERE host = ? AND pid = ?",
                    (self._host, self._pid),
                )
                self._conn.commit()
            self._conn.close()
            self._conn = None

    async def run_heartbeat(self, interval_s: float = HEARTBEAT_S) -> None:
        """Keep this worker visible to the others while the application runs."""
        while True:
            await asyncio.sleep(interval_s)
            await asyncio.to_thread(self.status)
