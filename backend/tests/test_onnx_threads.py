"""ONNX Runtime thread count (J15, finding 2).

docker-compose gives the container one CPU (`cpus: 1.0`), but the application did not pass any
thread count to ONNX Runtime, which then starts one thread per core of the host: on a 28-core
machine, 28 threads share one core's quota. LLM_SHIELD_ONNX_THREADS (1 by default) sets both
intra-op and inter-op threads of the session.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from llm_shield.config import Settings
from llm_shield.main import create_app


def _session_options(app: object) -> object:
    detector = app.state.engine.injection_detector  # type: ignore[attr-defined]
    if not detector.has_onnx_model:
        pytest.skip("modèle ONNX absent")
    return detector._classifier.session.get_session_options()


def test_default_is_one_thread_per_worker(tmp_path: Path) -> None:
    assert Settings().onnx_threads == 1
    options = _session_options(create_app(Settings(provider="mock", db_path=tmp_path / "a.db")))
    assert options.intra_op_num_threads == 1  # type: ignore[attr-defined]
    assert options.inter_op_num_threads == 1  # type: ignore[attr-defined]


def test_environment_variable_sets_the_threads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LLM_SHIELD_ONNX_THREADS", "2")
    options = _session_options(create_app(Settings(provider="mock", db_path=tmp_path / "a.db")))
    assert options.intra_op_num_threads == 2  # type: ignore[attr-defined]
    assert options.inter_op_num_threads == 2  # type: ignore[attr-defined]
