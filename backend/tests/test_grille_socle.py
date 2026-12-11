"""Socle de la grille : échecs smoke attendus et empreintes des fichiers figés."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.integrite import mismatches, pinned_hashes  # noqa: E402
from scripts.smoke import smoke_problems  # noqa: E402


def test_unexpected_failure_is_a_problem() -> None:
    problems = smoke_problems({"a": True, "b": False}, {}, set())
    assert problems == ["b : échec non attendu"]


def test_known_failure_is_tolerated_but_must_be_removed_once_fixed() -> None:
    assert smoke_problems({"b": False}, {"b": "C4"}, set()) == []
    problems = smoke_problems({"b": True}, {"b": "C4"}, set())
    assert len(problems) == 1 and "à retirer" in problems[0] and "C4" in problems[0]


def test_informative_scenarios_never_count() -> None:
    assert smoke_problems({"x": False}, {}, {"x"}) == []


def test_expected_failures_file_lists_only_real_scenarios() -> None:
    expected = json.loads((ROOT / "scripts" / "smoke_attendus.json").read_text("utf-8"))
    source = (ROOT / "scripts" / "smoke.py").read_text("utf-8")
    for name in [*expected["echecs_attendus"], *expected["informatifs"]]:
        assert f'"{name}",' in source, name


def test_pinned_hashes_parses_only_the_empreintes_section() -> None:
    digest = "a" * 64
    grille = (
        f"## A\n{'b' * 64}  autre.py\n## Empreintes\n\n`{digest}  scripts/x.py`\n"
        "## Historique\n" + "c" * 64 + "  y.py\n"
    )
    assert pinned_hashes(grille) == {"scripts/x.py": digest}


def test_pinned_hashes_requires_the_section() -> None:
    with pytest.raises(ValueError):
        pinned_hashes("## A\n")


def test_mismatches_detects_changed_and_missing_files(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_bytes(b"ok")
    (tmp_path / "changed.py").write_bytes(b"new")
    pins = {
        "ok.py": hashlib.sha256(b"ok").hexdigest(),
        "changed.py": hashlib.sha256(b"old").hexdigest(),
        "missing.py": "0" * 64,
    }
    errors = mismatches(tmp_path, pins)
    assert len(errors) == 2
    assert any(e.startswith("changed.py") for e in errors)
    assert any(e.startswith("missing.py : fichier absent") for e in errors)


def test_repository_frozen_files_match_grille() -> None:
    pins = pinned_hashes((ROOT / "GRILLE.md").read_text("utf-8"))
    assert mismatches(ROOT, pins) == []
