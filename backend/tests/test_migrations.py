"""Montée de version de la base d'audit (GRILLE.md, D5).

`fixtures/audit_0_6_1.db` a été écrite par le code de la version 0.6.1 (commit a515e59,
`AuditStore.record`) : 5 événements. Les migrations versionnées (PRAGMA user_version) la
montent au schéma courant sans perte ; une base écrite par une version plus récente est
refusée.
"""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

import pytest

from llm_shield.storage.audit import (
    MIGRATIONS,
    SCHEMA_VERSION,
    AuditSchemaError,
    AuditStore,
    migrate,
    schema_version,
)

FIXTURE = Path(__file__).parent / "fixtures" / "audit_0_6_1.db"


def _rows(path: Path) -> list[tuple[object, ...]]:
    with sqlite3.connect(str(path)) as conn:
        return conn.execute(
            "SELECT id, created_at, request_id, client_ip_hash, endpoint, model, decision, "
            "injection_score, pii_counts_json, matched_rules_json, categories_json, "
            "output_blocked, output_reasons_json, latency_ms FROM audit_events ORDER BY id"
        ).fetchall()


@pytest.fixture
def old_db(tmp_path: Path) -> Path:
    path = tmp_path / "audit.db"
    shutil.copyfile(FIXTURE, path)
    return path


def test_fixture_is_a_0_6_1_database(old_db: Path) -> None:
    with sqlite3.connect(str(old_db)) as conn:
        assert schema_version(conn) == 0
        columns = {r[1] for r in conn.execute("PRAGMA table_info(audit_events)")}
    assert "would_block" not in columns
    assert len(_rows(old_db)) == 5


def test_upgrade_from_0_6_1_keeps_every_row(old_db: Path) -> None:
    before = _rows(old_db)
    store = AuditStore(old_db, retention_days=36500)
    events = store.list_events(limit=10)
    store.close()

    assert _rows(old_db) == before
    assert len(events) == 5
    assert {e.request_id for e in events} == {f"req-061-{i}" for i in range(5)}
    assert all(e.would_block is False and e.would_block_reasons == [] for e in events)
    blocked = next(e for e in events if e.decision == "block")
    assert blocked.categories == ["instruction_override"]
    with sqlite3.connect(str(old_db)) as conn:
        assert schema_version(conn) == SCHEMA_VERSION
        indexes = {r[1] for r in conn.execute("PRAGMA index_list(audit_events)")}
    assert {"idx_audit_created_at", "idx_audit_decision"} <= indexes


def test_upgraded_database_accepts_new_events_and_reopens(old_db: Path) -> None:
    store = AuditStore(old_db, retention_days=36500)
    store.close()
    with sqlite3.connect(str(old_db)) as conn:
        conn.isolation_level = None
        assert migrate(conn) == []  # idempotent
    reopened = AuditStore(old_db, retention_days=36500)
    assert reopened.stats().total_requests == 5
    reopened.close()


def test_new_database_gets_every_migration(tmp_path: Path) -> None:
    store = AuditStore(tmp_path / "neuve.db")
    store.close()
    with sqlite3.connect(str(tmp_path / "neuve.db")) as conn:
        assert schema_version(conn) == SCHEMA_VERSION
    assert [v for v, _ in MIGRATIONS] == list(range(1, SCHEMA_VERSION + 1))


def test_database_from_a_newer_version_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "future.db"
    with sqlite3.connect(str(path)) as conn:
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    with pytest.raises(AuditSchemaError, match="newer"):
        AuditStore(path)


def test_failed_migration_rolls_back(old_db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(conn: sqlite3.Connection) -> None:
        conn.execute("ALTER TABLE audit_events ADD COLUMN would_block INTEGER")
        raise RuntimeError("panne au milieu")

    steps = tuple((v, broken if v == 2 else fn) for v, fn in MIGRATIONS)
    monkeypatch.setattr("llm_shield.storage.audit.MIGRATIONS", steps)
    with sqlite3.connect(str(old_db)) as conn:
        conn.isolation_level = None
        with pytest.raises(RuntimeError, match="panne"):
            migrate(conn)
        assert schema_version(conn) == 1
        columns = {r[1] for r in conn.execute("PRAGMA table_info(audit_events)")}
    assert "would_block" not in columns
