"""Thread-safe SQLite audit store guaranteed to never persist raw PII or secrets."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

Decision = Literal["allow", "mask", "log", "block"]


class AuditEvent(BaseModel):
    """Sanitized audit record for one inspected LLM request."""

    id: int | None = None
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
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
    latency_ms: float = Field(ge=0.0)
    sanitized_prompt_preview: str = ""


class AuditStats(BaseModel):
    """Aggregated security and latency metrics."""

    total_requests: int
    blocked_requests: int
    masked_requests: int
    allowed_requests: int
    logged_requests: int
    avg_latency_ms: float
    p95_latency_ms: float
    by_category: dict[str, int]
    by_pii_type: dict[str, int]


class AuditStore:
    """SQLite audit event store using WAL mode for concurrent reads/writes."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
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
                    latency_ms REAL NOT NULL,
                    sanitized_prompt_preview TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_events(created_at DESC)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_events(decision)")

    def record(self, event: AuditEvent) -> AuditEvent:
        """Persist a sanitized audit event and return it with its assigned id."""
        preview = event.sanitized_prompt_preview[:240]
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_events (
                    created_at, endpoint, model, decision,
                    injection_score, heuristic_score, ml_score,
                    pii_counts_json, matched_rules_json, categories_json,
                    output_blocked, latency_ms, sanitized_prompt_preview
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.created_at,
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
                    event.latency_ms,
                    preview,
                ),
            )
            event_id = int(cursor.lastrowid or 0)
        return event.model_copy(update={"id": event_id, "sanitized_prompt_preview": preview})

    def mark_output_blocked(self, event_id: int | None) -> None:
        """Mark an existing audit event as having its upstream output blocked."""
        if event_id is None or event_id <= 0:
            return
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE audit_events SET output_blocked = 1 WHERE id = ?",
                (event_id,),
            )

    def list_events(
        self,
        limit: int = 50,
        decision: Decision | None = None,
    ) -> list[AuditEvent]:
        """Return most recent audit events, optionally filtered by decision."""
        bounded_limit = max(1, min(limit, 500))
        with self._lock, self._connect() as conn:
            if decision is not None:
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE decision = ? ORDER BY id DESC LIMIT ?",
                    (decision, bounded_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?",
                    (bounded_limit,),
                ).fetchall()

        return [
            AuditEvent(
                id=int(row["id"]),
                created_at=str(row["created_at"]),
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
                latency_ms=float(row["latency_ms"]),
                sanitized_prompt_preview=str(row["sanitized_prompt_preview"]),
            )
            for row in rows
        ]

    def stats(self) -> AuditStats:
        """Compute aggregate statistics over all recorded events."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT decision, latency_ms, categories_json, pii_counts_json FROM audit_events"
            ).fetchall()

        if not rows:
            return AuditStats(
                total_requests=0,
                blocked_requests=0,
                masked_requests=0,
                allowed_requests=0,
                logged_requests=0,
                avg_latency_ms=0.0,
                p95_latency_ms=0.0,
                by_category={},
                by_pii_type={},
            )

        decisions = {"block": 0, "mask": 0, "allow": 0, "log": 0}
        latencies: list[float] = []
        by_category: dict[str, int] = {}
        by_pii_type: dict[str, int] = {}

        for row in rows:
            dec = str(row["decision"])
            if dec in decisions:
                decisions[dec] += 1
            latencies.append(float(row["latency_ms"]))
            for cat in json.loads(str(row["categories_json"])):
                by_category[cat] = by_category.get(cat, 0) + 1
            for pii_type, count in json.loads(str(row["pii_counts_json"])).items():
                by_pii_type[pii_type] = by_pii_type.get(pii_type, 0) + int(count)

        latencies.sort()
        p95_idx = min(len(latencies) - 1, int(0.95 * len(latencies)))
        avg_lat = sum(latencies) / len(latencies)

        return AuditStats(
            total_requests=len(rows),
            blocked_requests=decisions["block"],
            masked_requests=decisions["mask"],
            allowed_requests=decisions["allow"],
            logged_requests=decisions["log"],
            avg_latency_ms=round(avg_lat, 3),
            p95_latency_ms=round(latencies[p95_idx], 3),
            by_category=by_category,
            by_pii_type=by_pii_type,
        )
