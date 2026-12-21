"""Shared memory of the texts LLM-Shield released from the upstream (provenance of assistant turns).

The proxy is stateless: an application sends the whole conversation back on every turn, and the
firewall must tell the assistant replies it released itself (not classified again) from assistant
turns written by the client (classified like any other message). Several workers behind a load
balancer each release part of the replies, so this memory is shared:

- between the workers of one machine through a table of the SQLite audit database (WAL mode, the
  file every worker already opens);
- between machines through Redis when `LLM_SHIELD_REDIS_URL` is set.

The same store keeps, per conversation turn, the fingerprints of the system prompt n-grams each
released reply held, so a prompt extracted a few words per turn is counted over the conversation
(`LeakTracker`, `output.system_prompt_conversation_min_ngrams`).

Only SHA-256 fingerprints are stored, never text. Retention is bounded in time and in number of
entries. A backend failure is never fatal and never accepts a text: the fingerprint is reported as
unknown, so the assistant turn is classified like any other one (fail closed).
"""

from __future__ import annotations

import contextlib
import json
import logging
import sqlite3
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from llm_shield.config import Settings

logger = logging.getLogger("llm_shield.provenance")

_ERROR_LOG_INTERVAL_S = 60.0
# After a backend failure, fingerprints are neither written nor read for this long.
_BREAK_S = 30.0
# Expired rows are deleted at most this often, and the row cap checked every _CAP_EVERY inserts.
_PURGE_INTERVAL_S = 600.0
_CAP_EVERY = 500


class ProvenanceStore(Protocol):
    """Set of fingerprints shared by every worker, with bounded retention."""

    def add(self, fingerprint: str) -> None: ...

    def known(self, fingerprints: list[str]) -> set[str]:
        """Those of the fingerprints the store holds, asked in one round trip."""
        ...

    def add_leak_grams(self, conversation: str, grams: set[str]) -> None: ...

    def leak_grams(self, conversations: list[str]) -> set[str]: ...

    def close(self) -> None: ...


class _ErrorLog:
    """Logs a backend failure at most once a minute (every request fails during an outage).

    Also a circuit breaker: after a failure the backend is left alone for `_BREAK_S` seconds
    (`open()` is True), so an outage costs one timeout, not one per request.
    """

    def __init__(self, backend: str) -> None:
        self._backend = backend
        self._last = float("-inf")
        self._suppressed = 0
        self._down_until = float("-inf")

    def open(self) -> bool:
        return time.monotonic() < self._down_until

    def __call__(self, operation: str, exc: BaseException) -> None:
        now = time.monotonic()
        self._down_until = now + _BREAK_S
        if now - self._last < _ERROR_LOG_INTERVAL_S:
            self._suppressed += 1
            return
        logger.error(
            "provenance backend %s failed on %s (%s); %d failures suppressed since last log",
            self._backend,
            operation,
            type(exc).__name__,
            self._suppressed,
        )
        self._last = now
        self._suppressed = 0


class SQLiteProvenanceStore:
    """Fingerprints in a table of the audit database, shared by the workers of one machine."""

    def __init__(
        self,
        db_path: str | Path,
        retention_s: float = 86_400.0,
        max_entries: int = 200_000,
        clock: Any = time.time,
    ) -> None:
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._retention_s = max(60.0, retention_s)
        self._max_entries = max(1000, max_entries)
        self._clock = clock
        self._lock = threading.Lock()
        self._log_error = _ErrorLog("sqlite")
        self._inserts = 0
        self._last_purge = float("-inf")
        # Short busy timeout: a locked database must not stall a request for long.
        self._conn = sqlite3.connect(str(path), check_same_thread=False, timeout=2.0)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        with self._lock:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS upstream_provenance ("
                "fingerprint TEXT PRIMARY KEY, created_at REAL NOT NULL)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_provenance_created_at "
                "ON upstream_provenance(created_at)"
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS conversation_leaks ("
                "conversation TEXT NOT NULL, gram TEXT NOT NULL, created_at REAL NOT NULL, "
                "PRIMARY KEY (conversation, gram))"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_conversation_leaks_created_at "
                "ON conversation_leaks(created_at)"
            )
            self._conn.commit()

    def add(self, fingerprint: str) -> None:
        if self._log_error.open():
            return
        now = float(self._clock())
        try:
            with self._lock:
                self._conn.execute(
                    "INSERT OR REPLACE INTO upstream_provenance (fingerprint, created_at) "
                    "VALUES (?, ?)",
                    (fingerprint, now),
                )
                self._inserts += 1
                if time.monotonic() - self._last_purge > _PURGE_INTERVAL_S:
                    self._purge_locked(now)
                elif self._inserts % _CAP_EVERY == 0:
                    self._cap_locked()
                self._conn.commit()
        except sqlite3.Error as exc:
            self._log_error("add", exc)

    def known(self, fingerprints: list[str]) -> set[str]:
        if self._log_error.open() or not fingerprints:
            return set()
        cutoff = float(self._clock()) - self._retention_s
        try:
            with self._lock:
                rows = self._conn.execute(
                    "SELECT fingerprint FROM upstream_provenance "
                    "WHERE fingerprint IN (SELECT value FROM json_each(?)) AND created_at >= ?",
                    (json.dumps(fingerprints), cutoff),
                ).fetchall()
        except sqlite3.Error as exc:
            self._log_error("known", exc)
            return set()
        return {str(row[0]) for row in rows}

    def add_leak_grams(self, conversation: str, grams: set[str]) -> None:
        if self._log_error.open():
            return
        now = float(self._clock())
        try:
            with self._lock:
                self._conn.executemany(
                    "INSERT OR REPLACE INTO conversation_leaks (conversation, gram, created_at) "
                    "VALUES (?, ?, ?)",
                    [(conversation, gram, now) for gram in grams],
                )
                self._conn.commit()
        except sqlite3.Error as exc:
            self._log_error("add_leak_grams", exc)

    def leak_grams(self, conversations: list[str]) -> set[str]:
        if self._log_error.open() or not conversations:
            return set()
        cutoff = float(self._clock()) - self._retention_s
        marks = ",".join("?" * len(conversations))
        try:
            with self._lock:
                rows = self._conn.execute(
                    f"SELECT gram FROM conversation_leaks WHERE conversation IN ({marks}) "
                    "AND created_at >= ?",
                    (*conversations, cutoff),
                ).fetchall()
        except sqlite3.Error as exc:
            self._log_error("leak_grams", exc)
            return set()
        return {str(row[0]) for row in rows}

    def purge(self) -> None:
        """Delete expired fingerprints and the oldest ones beyond the entry cap."""
        try:
            with self._lock:
                self._purge_locked(float(self._clock()))
                self._conn.commit()
        except sqlite3.Error as exc:
            self._log_error("purge", exc)

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM upstream_provenance").fetchone()
        return int(row[0])

    def _purge_locked(self, now: float) -> None:
        for table in ("upstream_provenance", "conversation_leaks"):
            self._conn.execute(
                f"DELETE FROM {table} WHERE created_at < ?", (now - self._retention_s,)
            )
        self._cap_locked()
        self._last_purge = time.monotonic()

    def _cap_locked(self) -> None:
        self._conn.execute(
            "DELETE FROM upstream_provenance WHERE fingerprint IN ("
            "SELECT fingerprint FROM upstream_provenance ORDER BY created_at DESC "
            "LIMIT -1 OFFSET ?)",
            (self._max_entries,),
        )
        self._conn.execute(
            "DELETE FROM conversation_leaks WHERE rowid IN ("
            "SELECT rowid FROM conversation_leaks ORDER BY created_at DESC LIMIT -1 OFFSET ?)",
            (self._max_entries,),
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class RedisProvenanceStore:
    """Fingerprints in Redis with a time-to-live, shared by every worker of every machine."""

    def __init__(
        self,
        client: Any,
        retention_s: float = 86_400.0,
        prefix: str = "llm_shield:prov:",
    ) -> None:
        from redis.exceptions import RedisError

        self._client = client
        self._ttl_s = max(60, int(retention_s))
        self._prefix = prefix
        self._errors: tuple[type[BaseException], ...] = (RedisError, OSError)
        self._log_error = _ErrorLog("redis")

    @classmethod
    def from_url(cls, url: str, retention_s: float = 86_400.0) -> RedisProvenanceStore:
        try:
            import redis
        except ImportError as exc:
            raise RuntimeError(
                "LLM_SHIELD_REDIS_URL is set but the redis package is missing: "
                'pip install "./backend[redis]"'
            ) from exc
        client = redis.Redis.from_url(url, socket_connect_timeout=0.5, socket_timeout=0.5)
        return cls(client, retention_s=retention_s)

    def add(self, fingerprint: str) -> None:
        if self._log_error.open():
            return
        try:
            self._client.set(self._prefix + fingerprint, b"1", ex=self._ttl_s)
        except self._errors as exc:
            self._log_error("add", exc)

    def known(self, fingerprints: list[str]) -> set[str]:
        if self._log_error.open() or not fingerprints:
            return set()
        try:
            held = self._client.mget([self._prefix + f for f in fingerprints])
        except self._errors as exc:
            self._log_error("known", exc)
            return set()
        return {f for f, value in zip(fingerprints, held, strict=True) if value is not None}

    def add_leak_grams(self, conversation: str, grams: set[str]) -> None:
        if self._log_error.open():
            return
        key = f"{self._prefix}leak:{conversation}"
        try:
            pipe = self._client.pipeline()
            pipe.sadd(key, *grams)
            pipe.expire(key, self._ttl_s)
            pipe.execute()
        except self._errors as exc:
            self._log_error("add_leak_grams", exc)

    def leak_grams(self, conversations: list[str]) -> set[str]:
        if self._log_error.open() or not conversations:
            return set()
        try:
            members = self._client.sunion([f"{self._prefix}leak:{c}" for c in conversations])
        except self._errors as exc:
            self._log_error("leak_grams", exc)
            return set()
        return {m.decode() if isinstance(m, bytes) else str(m) for m in members}

    def close(self) -> None:
        with contextlib.suppress(*self._errors):
            self._client.close()


def build_provenance_store(cfg: Settings) -> ProvenanceStore:
    """Redis when `redis_url` is set (every machine), else the audit database (one machine)."""
    retention_s = cfg.provenance_retention_hours * 3600.0
    url = cfg.redis_url.get_secret_value().strip()
    if url:
        return RedisProvenanceStore.from_url(url, retention_s=retention_s)
    return SQLiteProvenanceStore(
        cfg.db_path, retention_s=retention_s, max_entries=cfg.provenance_max_entries
    )
