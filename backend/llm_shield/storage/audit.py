"""Thread-safe SQLite audit store with persistent connection, salted IP hashing, and SQL stats."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel, Field

# Expired rows are deleted at most once an hour on write, and at startup.
_PURGE_INTERVAL_S = 3600.0


class AuditSchemaError(RuntimeError):
    """The audit database was written by a newer LLM-Shield: refuse to open it."""


def _columns(conn: sqlite3.Connection) -> set[str]:
    return {str(r[1]) for r in conn.execute("PRAGMA table_info(audit_events)").fetchall()}


def _add_column(conn: sqlite3.Connection, name: str, ddl: str) -> None:
    if name not in _columns(conn):
        conn.execute(f"ALTER TABLE audit_events ADD COLUMN {name} {ddl}")


def _migration_1_base(conn: sqlite3.Connection) -> None:
    """Schéma de la version 0.6.1 (et rattrapage des bases antérieures)."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            request_id TEXT NOT NULL DEFAULT '',
            client_ip_hash TEXT NOT NULL DEFAULT '',
            endpoint TEXT NOT NULL,
            model TEXT NOT NULL,
            decision TEXT NOT NULL,
            injection_score REAL NOT NULL,
            heuristic_score REAL NOT NULL,
            ml_score REAL NOT NULL,
            pii_counts_json TEXT NOT NULL,
            matched_rules_json TEXT NOT NULL,
            categories_json TEXT NOT NULL,
            output_blocked INTEGER NOT NULL,
            output_reasons_json TEXT NOT NULL DEFAULT '[]',
            latency_ms REAL NOT NULL,
            sanitized_prompt_preview TEXT NOT NULL
        )
        """
    )
    _add_column(conn, "request_id", "TEXT NOT NULL DEFAULT ''")
    _add_column(conn, "client_ip_hash", "TEXT NOT NULL DEFAULT ''")
    _add_column(conn, "output_reasons_json", "TEXT NOT NULL DEFAULT '[]'")


def _migration_2_audit_mode(conn: sqlite3.Connection) -> None:
    """Version 1.0 : mode audit (would_block)."""
    _add_column(conn, "would_block", "INTEGER NOT NULL DEFAULT 0")
    _add_column(conn, "would_block_reasons_json", "TEXT NOT NULL DEFAULT '[]'")


def _migration_3_indexes(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_events(created_at DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_events(decision)")


def _migration_4_key_name(conn: sqlite3.Connection) -> None:
    """Name of the proxy key (never its value) that sent the request."""
    _add_column(conn, "api_key_name", "TEXT")


# Versioned migrations of the audit database, applied in order; PRAGMA user_version holds the
# last one applied. Never edit a published migration: append a new one.
MIGRATIONS = (
    (1, _migration_1_base),
    (2, _migration_2_audit_mode),
    (3, _migration_3_indexes),
    (4, _migration_4_key_name),
)
SCHEMA_VERSION = MIGRATIONS[-1][0]


def schema_version(conn: sqlite3.Connection) -> int:
    return int(conn.execute("PRAGMA user_version").fetchone()[0])


def migrate(conn: sqlite3.Connection) -> list[int]:
    """Bring the audit database to SCHEMA_VERSION, each migration in its own transaction."""
    current = schema_version(conn)
    if current > SCHEMA_VERSION:
        raise AuditSchemaError(
            f"audit database schema v{current} is newer than this LLM-Shield (v{SCHEMA_VERSION}): "
            "restore the backup taken before the upgrade, or run the newer version"
        )
    applied = []
    for version, step in MIGRATIONS:
        if version <= current:
            continue
        conn.execute("BEGIN IMMEDIATE")
        try:
            # Another worker may have applied it while this one waited for the lock.
            if schema_version(conn) >= version:
                conn.execute("COMMIT")
                continue
            step(conn)
            conn.execute(f"PRAGMA user_version = {version}")
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        applied.append(version)
    return applied


Decision = Literal["allow", "mask", "log", "block"]


def hash_client_ip(client_ip: str, salt: str) -> str:
    """Return a privacy-preserving 16-char salted SHA-256 hash of a client IP."""
    if not client_ip:
        return ""
    return hashlib.sha256(f"{salt}:{client_ip}".encode()).hexdigest()[:16]


class AuditEvent(BaseModel):
    """Sanitized audit record for one inspected LLM request (zero raw PII or raw IP)."""

    id: int | None = None
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    request_id: str = ""
    client_ip_hash: str = ""
    # Name of the proxy key that sent the request (per-client attribution), never its value.
    api_key_name: str | None = None
    endpoint: str
    model: str
    decision: Decision
    injection_score: float = Field(ge=0.0, le=1.0)
    heuristic_score: float = Field(ge=0.0, le=1.0)
    ml_score: float = Field(ge=0.0, le=1.0)
    pii_counts: dict[str, int] = Field(default_factory=dict)
    matched_rules: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    output_blocked: bool = False
    output_reasons: list[str] = Field(default_factory=list)
    latency_ms: float = Field(ge=0.0)
    sanitized_prompt_preview: str = ""
    # Audit mode: the request (input) or the response (output, reasons prefixed "output:") would
    # have been blocked in enforce mode.
    would_block: bool = False
    would_block_reasons: list[str] = Field(default_factory=list)


class AuditStats(BaseModel):
    """Aggregated security and latency metrics."""

    total_requests: int
    blocked_requests: int
    masked_requests: int
    allowed_requests: int
    logged_requests: int
    output_blocked_requests: int = 0
    would_block_requests: int = 0
    avg_latency_ms: float
    p95_latency_ms: float
    by_category: dict[str, int]
    by_pii_type: dict[str, int]


class AuditObserver(Protocol):
    """Notified after each stored event (e.g. Prometheus counters that must never decrease)."""

    def on_record(self, event: AuditEvent) -> None: ...

    def on_output_blocked(self) -> None: ...

    def on_would_block(self, stage: str, endpoint: str) -> None: ...


class AuditStore:
    """SQLite audit store reusing a persistent WAL connection under a thread lock."""

    def __init__(
        self,
        db_path: str | Path,
        max_rows: int = 10_000,
        ip_hash_salt: str | None = None,
        retention_days: int = 30,
    ) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._max_rows = max(100, max_rows)
        self._retention = timedelta(days=max(1, retention_days))
        self._last_purge = float("-inf")  # never purged yet
        self._ip_salt = ip_hash_salt or secrets.token_hex(16)
        self._observer: AuditObserver | None = None
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._init_schema()
        self.purge_expired()

    def set_observer(self, observer: AuditObserver | None) -> None:
        """Notify `observer` of every event recorded and output blocked from now on."""
        self._observer = observer

    def purge_expired(self) -> int:
        """Delete events older than the retention period and return how many were removed."""
        with self._lock:
            removed = self._purge_expired_locked()
            self._conn.commit()
        return removed

    def _purge_expired_locked(self) -> int:
        cutoff = (datetime.now(UTC) - self._retention).isoformat()
        cursor = self._conn.execute("DELETE FROM audit_events WHERE created_at < ?", (cutoff,))
        self._last_purge = time.monotonic()
        return cursor.rowcount

    def close(self) -> None:
        """Close the persistent SQLite connection cleanly."""
        with self._lock:
            self._conn.close()

    def anonymize_ip(self, raw_ip: str) -> str:
        """Hash a raw client IP with the store salt for GDPR-compliant logging."""
        return hash_client_ip(raw_ip, self._ip_salt)

    def _init_schema(self) -> None:
        with self._lock:
            migrate(self._conn)

    def record(self, event: AuditEvent) -> AuditEvent:
        """Persist a sanitized audit event, enforce retention, and return it with id."""
        preview = event.sanitized_prompt_preview[:240]
        with self._lock:
            cursor = self._conn.execute(
                """
                INSERT INTO audit_events (
                    created_at, request_id, client_ip_hash, endpoint, model, decision,
                    injection_score, heuristic_score, ml_score,
                    pii_counts_json, matched_rules_json, categories_json,
                    output_blocked, output_reasons_json, latency_ms, sanitized_prompt_preview,
                    would_block, would_block_reasons_json, api_key_name
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.created_at,
                    event.request_id,
                    event.client_ip_hash,
                    event.endpoint,
                    event.model,
                    event.decision,
                    event.injection_score,
                    event.heuristic_score,
                    event.ml_score,
                    json.dumps(event.pii_counts),
                    json.dumps(event.matched_rules),
                    json.dumps(event.categories),
                    1 if event.output_blocked else 0,
                    json.dumps(event.output_reasons),
                    event.latency_ms,
                    preview,
                    1 if event.would_block else 0,
                    json.dumps(event.would_block_reasons),
                    event.api_key_name,
                ),
            )
            event_id = int(cursor.lastrowid or 0)
            if time.monotonic() - self._last_purge > _PURGE_INTERVAL_S:
                self._purge_expired_locked()
            if event_id % 100 == 0:
                self._conn.execute(
                    """
                    DELETE FROM audit_events
                    WHERE id <= (
                        SELECT id FROM audit_events ORDER BY id DESC LIMIT 1 OFFSET ?
                    )
                    """,
                    (self._max_rows,),
                )
            self._conn.commit()
        stored = event.model_copy(update={"id": event_id, "sanitized_prompt_preview": preview})
        if self._observer is not None:
            self._observer.on_record(stored)
        return stored

    def mark_output_blocked(
        self,
        event_id: int | None,
        reasons: list[str] | None = None,
    ) -> None:
        """Mark an existing audit event as having its upstream output blocked."""
        if event_id is None or event_id <= 0:
            return
        with self._lock:
            self._conn.execute(
                "UPDATE audit_events SET output_blocked = 1, output_reasons_json = ? WHERE id = ?",
                (json.dumps(reasons or []), event_id),
            )
            self._conn.commit()
        if self._observer is not None:
            self._observer.on_output_blocked()

    def mark_output_would_block(
        self, event_id: int | None, reasons: list[str], endpoint: str = ""
    ) -> None:
        """Audit mode: record that the response of an event would have been blocked.

        The reasons are added to the event's `would_block_reasons` with an "output:" prefix.
        """
        if event_id is None or event_id <= 0 or not reasons:
            return
        with self._lock:
            row = self._conn.execute(
                "SELECT would_block_reasons_json FROM audit_events WHERE id = ?", (event_id,)
            ).fetchone()
            if row is None:
                return
            merged: list[str] = json.loads(str(row["would_block_reasons_json"]))
            merged += [f"output:{r}" for r in reasons if f"output:{r}" not in merged]
            self._conn.execute(
                "UPDATE audit_events SET would_block = 1, would_block_reasons_json = ? "
                "WHERE id = ?",
                (json.dumps(merged), event_id),
            )
            self._conn.commit()
        if self._observer is not None:
            self._observer.on_would_block("output", endpoint)

    def list_events(
        self,
        limit: int = 50,
        offset: int = 0,
        decision: Decision | None = None,
        search: str | None = None,
        would_block: bool | None = None,
    ) -> list[AuditEvent]:
        """Return paginated recent audit events, filtered by decision, search term and marker.

        `would_block=True` keeps the events that enforce mode would have blocked (audit mode).
        """
        bounded_limit = max(1, min(limit, 500))
        bounded_offset = max(0, offset)
        clauses: list[str] = []
        params: list[object] = []

        if decision is not None:
            clauses.append("decision = ?")
            params.append(decision)
        if would_block is not None:
            clauses.append("would_block = ?")
            params.append(1 if would_block else 0)
        if search and search.strip():
            term = f"%{search.strip()}%"
            clauses.append(
                "(sanitized_prompt_preview LIKE ? OR endpoint LIKE ? OR categories_json LIKE ?)"
            )
            params.extend([term, term, term])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM audit_events {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([bounded_limit, bounded_offset])

        with self._lock:
            rows = self._conn.execute(query, tuple(params)).fetchall()

        return [
            AuditEvent(
                id=int(row["id"]),
                created_at=str(row["created_at"]),
                request_id=str(row["request_id"]),
                client_ip_hash=str(row["client_ip_hash"]),
                api_key_name=row["api_key_name"],
                endpoint=str(row["endpoint"]),
                model=str(row["model"]),
                decision=row["decision"],
                injection_score=float(row["injection_score"]),
                heuristic_score=float(row["heuristic_score"]),
                ml_score=float(row["ml_score"]),
                pii_counts=json.loads(str(row["pii_counts_json"])),
                matched_rules=json.loads(str(row["matched_rules_json"])),
                categories=json.loads(str(row["categories_json"])),
                output_blocked=bool(row["output_blocked"]),
                output_reasons=json.loads(str(row["output_reasons_json"])),
                latency_ms=float(row["latency_ms"]),
                sanitized_prompt_preview=str(row["sanitized_prompt_preview"]),
                would_block=bool(row["would_block"]),
                would_block_reasons=json.loads(str(row["would_block_reasons_json"])),
            )
            for row in rows
        ]

    def stats(self) -> AuditStats:
        """Compute aggregate statistics using SQL aggregations + bounded p95 window."""
        with self._lock:
            summary = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN decision = 'block' THEN 1 ELSE 0 END) AS blocked,
                    SUM(CASE WHEN decision = 'mask' THEN 1 ELSE 0 END) AS masked,
                    SUM(CASE WHEN decision = 'allow' THEN 1 ELSE 0 END) AS allowed,
                    SUM(CASE WHEN decision = 'log' THEN 1 ELSE 0 END) AS logged,
                    SUM(CASE WHEN output_blocked = 1 THEN 1 ELSE 0 END) AS out_blocked,
                    SUM(CASE WHEN would_block = 1 THEN 1 ELSE 0 END) AS would_block,
                    AVG(latency_ms) AS avg_lat
                FROM audit_events
                """
            ).fetchone()

            total = int(summary["total"] or 0)
            if total == 0:
                return AuditStats(
                    total_requests=0,
                    blocked_requests=0,
                    masked_requests=0,
                    allowed_requests=0,
                    logged_requests=0,
                    output_blocked_requests=0,
                    avg_latency_ms=0.0,
                    p95_latency_ms=0.0,
                    by_category={},
                    by_pii_type={},
                )

            lat_rows = self._conn.execute(
                "SELECT latency_ms FROM audit_events ORDER BY id DESC LIMIT 2000"
            ).fetchall()
            meta_rows = self._conn.execute(
                "SELECT categories_json, pii_counts_json "
                "FROM audit_events ORDER BY id DESC LIMIT 2000"
            ).fetchall()

        latencies = sorted(float(r["latency_ms"]) for r in lat_rows)
        p95_idx = min(len(latencies) - 1, int(0.95 * len(latencies)))

        by_category: dict[str, int] = {}
        by_pii_type: dict[str, int] = {}
        for row in meta_rows:
            for cat in json.loads(str(row["categories_json"])):
                by_category[cat] = by_category.get(cat, 0) + 1
            for pii_type, count in json.loads(str(row["pii_counts_json"])).items():
                by_pii_type[pii_type] = by_pii_type.get(pii_type, 0) + int(count)

        return AuditStats(
            total_requests=total,
            blocked_requests=int(summary["blocked"] or 0),
            masked_requests=int(summary["masked"] or 0),
            allowed_requests=int(summary["allowed"] or 0),
            logged_requests=int(summary["logged"] or 0),
            output_blocked_requests=int(summary["out_blocked"] or 0),
            would_block_requests=int(summary["would_block"] or 0),
            avg_latency_ms=round(float(summary["avg_lat"] or 0.0), 3),
            p95_latency_ms=round(latencies[p95_idx], 3),
            by_category=by_category,
            by_pii_type=by_pii_type,
        )
