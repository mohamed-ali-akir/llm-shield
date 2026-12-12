"""Figures quoted by the docs must match reports/eval.md (scripts/chiffres_docs.py)."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from chiffres_docs import CITATIONS, ecarts, mesures  # noqa: E402


def test_docs_quote_the_measured_figures() -> None:
    assert ecarts() == []


def test_every_citation_points_to_a_measured_cell() -> None:
    table = mesures((ROOT / "reports" / "eval.md").read_text(encoding="utf-8"))
    assert {(row, col) for _, _, row, col in CITATIONS} <= set(table)


def test_a_wrong_figure_is_reported(tmp_path: Path) -> None:
    for doc in {doc for doc, *_ in CITATIONS} | {"reports/eval.md"}:
        (tmp_path / doc).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / doc, tmp_path / doc)
    fiche = tmp_path / "docs" / "FICHE_CLIENT.md"
    text = fiche.read_text(encoding="utf-8")
    fiche.write_text(
        text.replace("seraient de 0,5 % en français", "seraient de 0,2 % en français"),
        encoding="utf-8",
    )
    problems = ecarts(tmp_path)
    assert problems == ["docs/FICHE_CLIENT.md : 0,2 cité, eval.md donne 0.5 (reel_fr, e5_hybride)"]
