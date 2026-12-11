"""Socle de la grille : échecs smoke attendus, empreintes des fichiers figés, calcul de la note."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts import grille  # noqa: E402
from scripts.integrite import mismatches, pinned_hashes, unexplained_changes  # noqa: E402
from scripts.smoke import smoke_problems  # noqa: E402

DIGEST = "a" * 64


def _grille(pins: str, history: str) -> str:
    return f"## A\n{'b' * 64}  autre.py\n## Empreintes\n\n{pins}\n## Historique\n\n{history}\n"


def test_unexpected_failure_is_a_problem() -> None:
    assert smoke_problems({"a": True, "b": False}, {}, set()) == ["b : échec non attendu"]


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
    assert set(expected["informatifs"]) == grille.SMOKE_INFORMATIFS


def test_frozen_smoke_scenarios_are_all_declared_in_smoke() -> None:
    source = (ROOT / "scripts" / "smoke.py").read_text("utf-8")
    for name in grille.SMOKE_FIGES:
        assert f'"{name}",' in source, name


def test_pinned_hashes_parses_only_the_empreintes_section() -> None:
    text = _grille(f"`{DIGEST}  scripts/x.py`", f"{'c' * 64}  y.py")
    assert pinned_hashes(text) == {"scripts/x.py": DIGEST}


def test_pinned_hashes_requires_the_section() -> None:
    with pytest.raises(ValueError):
        pinned_hashes("## A\n")


def test_mismatches_detects_changed_missing_and_unpinned_files(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_bytes(b"ok")
    (tmp_path / "changed.py").write_bytes(b"new")
    (tmp_path / "unpinned.py").write_bytes(b"x")
    pins = {
        "ok.py": hashlib.sha256(b"ok").hexdigest(),
        "changed.py": hashlib.sha256(b"old").hexdigest(),
        "missing.py": "0" * 64,
    }
    errors = mismatches(tmp_path, pins, frozen=("ok.py", "unpinned.py", "absent.py"))
    assert len(errors) == 3
    assert any(e.startswith("changed.py") for e in errors)
    assert any(e.startswith("missing.py : fichier absent") for e in errors)
    assert any(e.startswith("unpinned.py : fichier figé sans empreinte") for e in errors)


def test_changed_pin_needs_a_dated_history_line_naming_the_file() -> None:
    base = _grille(f"{DIGEST}  scripts/x.py", "- 10/12/2026 : création.")
    silent = _grille(f"{'d' * 64}  scripts/x.py", "- 10/12/2026 : création.")
    removed = _grille("", "- 10/12/2026 : création.")
    logged = _grille(
        f"{'d' * 64}  scripts/x.py",
        "- 10/12/2026 : création.\n- 11/12/2026 : scripts/x.py relu, nouvelle empreinte.",
    )
    assert len(unexplained_changes(base, silent)) == 1
    assert len(unexplained_changes(base, removed)) == 1
    assert unexplained_changes(base, logged) == []


def test_repository_frozen_files_match_grille() -> None:
    pins = pinned_hashes((ROOT / "GRILLE.md").read_text("utf-8"))
    assert mismatches(ROOT, pins) == []


def _crit(**kwargs: object) -> grille.Critere:
    return grille.Critere(4, **kwargs)  # type: ignore[arg-type]


def test_score_full_half_and_zero_follow_rules_1_to_3(tmp_path: Path) -> None:
    smoke_ok = {"a": True, "b": True}
    full = grille.score(_crit(smoke=["a", "b"]), {}, smoke_ok, None, None)
    one_missing = grille.score(_crit(smoke=["a", "b", "c"]), {}, smoke_ok, None, None)
    two_missing = grille.score(_crit(smoke=["a", "c", "d"]), {}, smoke_ok, None, None)
    failing = grille.score(_crit(smoke=["a", "b"]), {}, {"a": True, "b": False}, None, None)
    assert (full["points"], one_missing["points"]) == (4, 2)
    assert (two_missing["points"], failing["points"]) == (0, 0)


def test_reports_never_count_in_quick_mode_or_with_a_foreign_nonce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(grille, "REPORTS", tmp_path)
    monkeypatch.setattr(grille, "_head", lambda: "c0ffee")
    (tmp_path / "r.json").write_text(json.dumps({"nonce": "n1", "commit": "c0ffee"}), "utf-8")
    assert grille._report("r.json", None) is None
    assert grille._report("r.json", "n2") is None
    assert grille._report("r.json", "n1") == {"nonce": "n1", "commit": "c0ffee"}


def test_skipped_test_file_does_not_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    junit = tmp_path / "j.xml"
    junit.write_text(
        "<testsuites><testsuite>"
        '<testcase classname="backend.tests.test_health" name="a"/>'
        '<testcase classname="backend.tests.test_pii" name="b"><skipped/></testcase>'
        "</testsuite></testsuites>",
        "utf-8",
    )
    monkeypatch.setattr(grille, "JUNIT", junit)
    result = grille.junit_by_file()
    assert result["test_health.py"] is True
    assert result["test_pii.py"] is False


def test_b1_thresholds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(grille, "GEL_OK", True)
    monkeypatch.setattr(grille, "shipped_model_sha", lambda: "m")

    def report(fp: int, n_fr: int = 500, sha: str = "m") -> dict[str, object]:
        return {
            "modele_sha256": sha,
            "seuil": 0.5,
            "support": {
                "fr": {"n": n_fr, "faux_positifs": fp},
                "en": {"n": 500, "faux_positifs": 0},
            },
        }

    assert grille.eval_b1(report(10)) == grille.PLEIN
    assert grille.eval_b1(report(30)) == grille.MOITIE
    assert grille.eval_b1(report(31)) == grille.ZERO
    assert grille.eval_b1(report(0, n_fr=399)) == grille.ZERO
    assert grille.eval_b1(report(0, sha="autre")) == grille.ZERO
    monkeypatch.setattr(grille, "GEL_OK", False)
    assert grille.eval_b1(report(0)) == grille.ZERO


def test_mutations_need_a_green_base_and_every_family() -> None:
    muts = [
        {"famille": f, "tuee": True, "diff_non_vide": True}
        for f in grille.E3_FAMILLES
        for _ in range(5)
    ]
    assert grille.eval_mutations({"base_verte": True, "mutations": muts}) == grille.PLEIN
    assert grille.eval_mutations({"base_verte": False, "mutations": muts}) == grille.ZERO
    survivor = [*muts[:-1], {**muts[-1], "tuee": False}]
    assert grille.eval_mutations({"base_verte": True, "mutations": survivor}) == grille.ZERO


def test_shipped_model_sha_is_read_from_the_detector() -> None:
    sha = grille.shipped_model_sha()
    assert sha is not None and len(sha) == 64
