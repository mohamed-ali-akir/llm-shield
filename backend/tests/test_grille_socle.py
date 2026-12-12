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


def test_single_missing_proof_or_missing_threshold_report_is_zero() -> None:
    """Règle 2 : sans preuve exécutée, 0 ; la moitié exige une autre preuve pleine."""
    alone = grille.score(_crit(smoke=["absent"]), {}, {}, None, None)
    assert alone["points"] == 0
    # B6 : smoke vert, rapport de seuil absent (mode rapide ou script non lancé) -> 0.
    b6 = grille.CRITERES["B6"]
    assert grille.score(b6, {}, {"regex_dos_bounded": True}, None, None)["points"] == 0
    assert grille.score(grille.CRITERES["D4"], {}, {}, None, None)["points"] == 0


def test_missing_ci_step_is_half_when_another_executed_proof_is_full() -> None:
    """Règle 3 : test plein et étape de CI absente, en échec ou non lue : la moitié."""
    crit = _crit(smoke=["a"], ci=["Security dependency audits"])
    smoke = {"a": True}
    passed = {"Security dependency audits": "success"}
    assert grille.score(crit, {}, smoke, passed, None)["points"] == 4
    for steps in (None, {}, {"Security dependency audits": "failure"}):
        result = grille.score(crit, {}, smoke, steps, None)
        assert result["points"] == 2, steps
        assert result["manquantes"] == ["Security dependency audits"]


def test_real_criteria_with_a_missing_ci_step(monkeypatch: pytest.MonkeyPatch) -> None:
    """D1 : sa seule preuve exécutée est la CI -> 0. C6, B5 : test plein + CI absente -> moitié."""
    monkeypatch.setattr(grille, "_file_ok", lambda _f: True)
    d1 = grille.CRITERES["D1"]
    assert grille.score(d1, {}, {}, None, None)["points"] == 0
    all_ci = {step: "success" for step in d1.ci}
    assert grille.score(d1, {}, {}, all_ci, None)["points"] == d1.pts
    # B5 a deux étapes de CI : la première passe, la seconde manque (une seule preuve manque).
    for cid, steps in (("C6", None), ("B5", {grille.CRITERES["B5"].ci[0]: "success"})):
        crit = grille.CRITERES[cid]
        tests = {t: True for t in crit.tests}
        assert grille.score(crit, tests, {}, steps, None)["points"] == crit.pts / 2, cid
        assert grille.score(crit, {}, {}, steps, None)["points"] == 0, cid


def test_measures_run_before_check_and_check_gets_their_nonce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """check.py lit les rapports de ce passage : mesures d'abord, puis check.py avec le nonce."""
    calls: list[tuple[str, str | None]] = []

    monkeypatch.setenv(grille.NONCE_ENV, "herite-du-shell")

    def fake_run(cmd: list[str], env: dict[str, str] | None = None) -> int:
        calls.append((cmd[-1], (env or {}).get(grille.NONCE_ENV)))
        return 0

    monkeypatch.setattr(grille, "_run", fake_run)
    monkeypatch.setattr(grille, "REPORTS", tmp_path)
    monkeypatch.setattr(grille, "ci_steps", lambda: {})
    monkeypatch.setattr(grille, "run_smoke", lambda: (True, {}, []))
    monkeypatch.setattr(sys, "argv", ["grille.py"])
    grille.main()
    scripts = [c[0] for c in calls]
    check = scripts.index("scripts/check.py")
    measured = [s for s in grille.MESURES if (grille.ROOT / s).is_file()]
    assert {"scripts/evaluer.py", "scripts/bench.py", "scripts/charge.py"} <= set(measured)
    for script in measured:
        assert scripts.index(script) < check, script
    nonces = {n for s, n in calls if s in measured or s == "scripts/check.py"}
    assert len(nonces) == 1 and None not in nonces, calls
    assert "herite-du-shell" not in nonces

    calls.clear()
    monkeypatch.setattr(sys, "argv", ["grille.py", "--rapide"])
    grille.main()
    # Mode rapide : check.py ne reçoit pas le nonce hérité (aucun rapport de ce passage).
    assert [n for s, n in calls if s == "--backend-only"] == [None], calls


def _d4_report(tmp_path: Path, surcout: float) -> None:
    report = {
        "nonce": "n",
        "commit": "c0ffee",
        "clients": 50,
        "duree_s": 60.2,
        "amont_ms": 500,
        "erreurs": 0,
        "requetes": 4000,
        "surcout_p95_ms": surcout,
    }
    (tmp_path / "charge.json").write_text(json.dumps(report), "utf-8")


def test_failed_measure_script_scores_zero_but_keeps_the_half_threshold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(grille, "REPORTS", tmp_path)
    monkeypatch.setattr(grille, "_head", lambda: "c0ffee")
    d4 = grille.CRITERES["D4"]
    failed = frozenset({"charge.json"})

    _d4_report(tmp_path, 20)
    assert grille.score(d4, {}, {}, None, "n")["points"] == 3
    # Script sorti en échec avec un rapport « plein » : incohérent, 0.
    assert grille.score(d4, {}, {}, None, "n", failed)["points"] == 0

    _d4_report(tmp_path, 120)  # moitié : 50 < surcoût <= 150, charge.py sort en 1
    assert grille.score(d4, {}, {}, None, "n")["points"] == 1.5
    assert grille.score(d4, {}, {}, None, "n", failed)["points"] == 1.5

    _d4_report(tmp_path, 151)
    assert grille.score(d4, {}, {}, None, "n", failed)["points"] == 0

    (tmp_path / "charge.json").unlink()  # script en échec sans rapport : ZERO, pas ABSENT
    result = grille.score(d4, {}, {}, None, "n", failed)
    assert result["points"] == 0 and result["preuves"][0]["etat"] == grille.ZERO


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
