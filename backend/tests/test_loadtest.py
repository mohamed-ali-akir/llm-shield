"""Pure helpers of scripts/loadtest.py (the full run is exercised by hand on the real server)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.loadtest import KeyStats, format_report, parse_keys, percentile  # noqa: E402


def test_percentile_nearest_rank() -> None:
    values = [float(v) for v in range(1, 101)]
    assert percentile(values, 50) == 50.0
    assert percentile(values, 95) == 95.0
    assert percentile(values, 99) == 99.0
    assert percentile([7.0], 99) == 7.0
    assert percentile([], 50) == 0.0


def test_parse_keys() -> None:
    assert parse_keys(" bot=0, batch=100 ,") == {"bot": 0, "batch": 100}
    with pytest.raises(ValueError):
        parse_keys(" , ")


def test_report_counts_per_key() -> None:
    stats = {
        "bot": KeyStats(sent=3, ok=2, limited=1, latencies_ms=[10.0, 20.0]),
        "batch": KeyStats(sent=2, blocked=1, errors=1),
    }
    report = format_report(stats, {"bot": 0, "batch": 60}, 1.0, "== essai")
    assert "5 requêtes" in report
    assert "403 (bloquées) : 1   429 : 1   erreurs : 1 (taux d'erreur 20.00 %)" in report
    assert "illimitée" in report
