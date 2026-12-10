"""Tests for the Red-Teaming benchmark CLI and regression gates."""

from pathlib import Path

from llm_shield.redteam import run_redteam


def test_redteam_benchmark_passes_regression_gates(tmp_path: Path) -> None:
    report = run_redteam(report_dir=tmp_path)
    assert report.total_samples >= 50
    assert report.f1 >= 0.85
    assert report.false_positive_rate <= 0.15
    assert report.latency_p95_ms < 50.0
    assert report.passed_gates is True
    assert report.gate_failures == []
    assert (tmp_path / "redteam_report.json").exists()
    assert (tmp_path / "redteam_report.md").exists()


def test_redteam_gate_failure_reported_when_threshold_impossible(tmp_path: Path) -> None:
    report = run_redteam(report_dir=tmp_path, max_p95_ms=0.0001)
    assert report.passed_gates is False
    assert any("p95 latency" in msg for msg in report.gate_failures)
