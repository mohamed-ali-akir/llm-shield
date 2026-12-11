"""Findings of the independent review of J12, each reproduced before its fix."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from llm_shield.config import Settings
from llm_shield.detectors.injection import InjectionDetector
from llm_shield.detectors.output_guard import OutputGuard
from llm_shield.detectors.tool_guard import ToolCallGuard
from llm_shield.firewall import FirewallEngine
from llm_shield.policy import ShieldPolicy
from llm_shield.storage.audit import AuditStore
from llm_shield.storage.provenance import SQLiteProvenanceStore


@pytest.fixture(scope="module")
def detector() -> InjectionDetector:
    cfg = Settings()
    if not cfg.model_path.exists():
        pytest.skip("modèle ONNX absent")
    return InjectionDetector(model_path=cfg.model_path, meta_path=cfg.model_meta_path)


def test_nfkc_expansion_is_reported_as_truncated(detector: InjectionDetector) -> None:
    # 1 552 characters only, but NFKC turns each U+331A into 5: 41 token windows.
    padded = "㌚" * 1552
    assert detector.inspect(padded).truncated


def test_tool_call_guard_refuses_truncated_arguments(detector: InjectionDetector) -> None:
    guard = ToolCallGuard({"lire"}, detector)
    decision = guard.inspect("lire", {"q": "㌚" * 1552})
    assert "tool_argument_too_long_to_inspect" in decision.reasons
    assert guard.inspect("lire", {"q": "Bonjour"}).allowed


def test_provenance_backend_failure_opens_a_circuit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = SQLiteProvenanceStore(tmp_path / "p.db")
    store.add("known")
    broken = sqlite3.connect(":memory:", check_same_thread=False)
    broken.close()
    real = store._conn
    store._conn = broken  # every call now raises sqlite3.ProgrammingError
    assert not store.contains("known")
    store._conn = real
    assert not store.contains("known")  # backend left alone during the break
    monkeypatch.setattr("llm_shield.storage.provenance._BREAK_S", 0.0)
    store._log_error._down_until = float("-inf")
    assert store.contains("known")


def test_streamed_reply_is_recorded_off_the_event_loop(tmp_path: Path) -> None:
    store = SQLiteProvenanceStore(tmp_path / "p.db")
    engine = FirewallEngine(
        ShieldPolicy(),
        InjectionDetector(model_path=None),
        OutputGuard(),
        AuditStore(tmp_path / "a.db"),
        provenance=store,
    )
    calls: list[Any] = []
    real_add = store.add

    def add(fingerprint: str) -> None:
        import threading

        calls.append(threading.current_thread().name)
        real_add(fingerprint)

    store.add = add  # type: ignore[method-assign]

    async def end_of_stream() -> None:
        engine.remember_upstream("Votre colis arrive demain.")

    asyncio.run(end_of_stream())
    engine._provenance_writer.shutdown(wait=True)
    assert calls and calls[0].startswith("llm-shield-provenance")
    other = FirewallEngine(
        ShieldPolicy(),
        InjectionDetector(model_path=None),
        OutputGuard(),
        AuditStore(tmp_path / "a.db"),
        provenance=SQLiteProvenanceStore(tmp_path / "p.db"),
    )
    assert other._from_upstream("Votre colis arrive demain.")
