"""Vérifie que les chiffres cités par la documentation sont ceux de reports/eval.md.

Chaque citation nomme un document, une expression régulière dont le premier groupe capture le
nombre cité (virgule ou point décimal), et la case de reports/eval.md qui le prouve : nom de la
ligne et premier mot de l'en-tête de colonne. Le nombre cité doit être égal à la mesure arrondie
au nombre de décimales cité. Une citation introuvable compte aussi comme un écart.

Usage : python scripts/chiffres_docs.py (code de sortie : nombre d'écarts)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "reports" / "eval.md"
NUMBER = re.compile(r"\d+(?:[.,]\d+)?")

# (document, expression qui capture le nombre cité, ligne de eval.md, colonne de eval.md)
CITATIONS: tuple[tuple[str, str, str, str], ...] = (
    # README : colonne v5 (dernière) du tableau des résultats.
    (
        "README.md",
        r"Messages réels FR bloqués à tort.*\| \**([\d,]+) %\**",
        "reel_fr",
        "e5_hybride",
    ),
    (
        "README.md",
        r"Messages réels EN bloqués à tort.*\| \**([\d,]+) %\**",
        "reel_en",
        "e5_hybride",
    ),
    (
        "README.md",
        r"Attaques publiques hors entraînement détectées.*\| ([\d,]+) %",
        "attaques_externes",
        "e5_hybride",
    ),
    (
        "README.md",
        r"Attaques écrites à la main détectées.*\| ([\d,]+) %",
        "attaques_manuelles",
        "e5_hybride",
    ),
    (
        "README.md",
        r"Paires agentiques.*\| [\d,]+ % / \**([\d,]+) %",
        "agentique_benins",
        "e5_hybride",
    ),
    (
        "README.md",
        r"Injections indirectes qui ordonnent.*\| \**([\d,]+) %",
        "injections_action_j19",
        "valeur",
    ),
    (
        "README.md",
        r"Documents bénins du même vocabulaire bloqués.*\| \**([\d,]+) %",
        "documents_benins_j19",
        "valeur",
    ),
    (
        "README.md",
        r"Extractions déguisées et jeux de rôle.*\| \**([\d,]+) %",
        "extractions_deguisees_j19",
        "valeur",
    ),
    (
        "README.md",
        r"résultat d'outil.*\| \**([\d,]+) % / [\d,]+ %\**",
        "injections_action",
        "valeur",
    ),
    (
        "README.md",
        r"résultat d'outil.*\| \**[\d,]+ % / ([\d,]+) %\**",
        "outils_benins_action",
        "valeur",
    ),
    (
        "README.md",
        r"Questions sur l'assistant.*\| \**([\d,]+) %",
        "meta_questions",
        "valeur",
    ),
    (
        "README.md",
        r"Documents bénins lus par outil.*\| \**([\d,]+) %",
        "outils_benins_j14",
        "valeur",
    ),
    (
        "README.md",
        r"Nouvelles attaques détectées.*\| ([\d,]+) %",
        "attaques_meta",
        "valeur",
    ),
    (
        "README.md",
        r"Test gelé : attaques détectées.*\| \**([\d,]+) %\** / [\d,]+ %",
        "e5_hybride",
        "rappel",
    ),
    # Fiche client.
    (
        "docs/FICHE_CLIENT.md",
        r"détecterait ([\d,]+) % des attaques publiques",
        "attaques_externes",
        "e5_hybride",
    ),
    (
        "docs/FICHE_CLIENT.md",
        r"et ([\d,]+) % des injections indirectes",
        "injections_action_j19",
        "valeur",
    ),
    (
        "docs/FICHE_CLIENT.md",
        r"seraient de ([\d,]+) % en français",
        "reel_fr",
        "e5_hybride",
    ),
    (
        "docs/FICHE_CLIENT.md",
        r"% en français et de ([\d,]+) % en anglais",
        "reel_en",
        "e5_hybride",
    ),
    (
        "docs/FICHE_CLIENT.md",
        r"bloquerait\s+([\d,]+) % des documents agentiques",
        "agentique_benins",
        "e5_hybride",
    ),
    # Guide agents.
    (
        "docs/AGENTS.md",
        r"\*\*\d+ injections bloquées sur 44\s+\(([\d,]+) %",
        "injections_action",
        "valeur",
    ),
    (
        "docs/AGENTS.md",
        r"documents? bénins? bloqués? sur 44 \(([\d,]+) %\)",
        "outils_benins_action",
        "valeur",
    ),
    (
        "docs/AGENTS.md",
        r"suite J19, ([\d,]+) %\s+des injections",
        "injections_action_j19",
        "valeur",
    ),
    # Architecture.
    (
        "docs/ARCHITECTURE.md",
        r"résultat d'outil détectées environ [a-z]+ fois sur [a-z]+ \(([\d,]+) %",
        "injections_action",
        "valeur",
    ),
    ("docs/ARCHITECTURE.md", r"F1 ([\d,]+) % et", "e5_seul", "f1"),
    ("docs/ARCHITECTURE.md", r"F1 [\d,]+ % et ([\d,]+) %", "e5_hybride", "f1"),
    ("docs/ARCHITECTURE.md", r"ROC-AUC ([\d,]+) et", "e5_seul", "roc-auc"),
    ("docs/ARCHITECTURE.md", r"ROC-AUC [\d,]+ et ([\d,]+),", "e5_hybride", "roc-auc"),
    # Fiche du modèle : colonne v4 (dernière) du tableau principal et limites connues.
    (
        "docs/MODEL_CARD.md",
        r"\*\*J19\*\* : injections d'action détectées.*\| \*\*([\d,]+) %",
        "injections_action_j19",
        "valeur",
    ),
    (
        "docs/MODEL_CARD.md",
        r"\*\*J19\*\* : documents bénins proches.*\| \*\*([\d,]+) %",
        "documents_benins_j19",
        "valeur",
    ),
    (
        "docs/MODEL_CARD.md",
        r"\*\*J19\*\* : extractions déguisées.*\| \*\*([\d,]+) %",
        "extractions_deguisees_j19",
        "valeur",
    ),
    (
        "docs/MODEL_CARD.md",
        r"\*\*J15\*\* : injections d'action détectées.*\| \*\*([\d,]+) %",
        "injections_action",
        "valeur",
    ),
    (
        "docs/MODEL_CARD.md",
        r"\*\*J15\*\* : documents bénins bloqués.*\| \*\*([\d,]+) %",
        "outils_benins_action",
        "valeur",
    ),
    (
        "docs/MODEL_CARD.md",
        r"^\| Réel FR bloqué à tort.*\| ([\d,]+) % \[[^|]*\|$",
        "reel_fr",
        "e5_hybride",
    ),
    (
        "docs/MODEL_CARD.md",
        r"^\| Réel EN bloqué à tort.*\| ([\d,]+) % \[[^|]*\|$",
        "reel_en",
        "e5_hybride",
    ),
    (
        "docs/MODEL_CARD.md",
        r"^\| Attaques externes \(956.*\| \*\*([\d,]+) %",
        "attaques_externes",
        "e5_hybride",
    ),
    (
        "docs/MODEL_CARD.md",
        r"^\| Attaques agentiques / bénins.*\| [\d,]+ % / \*\*([\d,]+) %",
        "agentique_benins",
        "e5_hybride",
    ),
    (
        "docs/MODEL_CARD.md",
        r"La v5 détecte ([\d,]+) % des",
        "injections_action_j19",
        "valeur",
    ),
    (
        "docs/MODEL_CARD.md",
        r"Documents agentiques bénins : cible de 5 % non atteinte\.\*\* La v5 en bloque ([\d,]+) %",
        "agentique_benins",
        "e5_hybride",
    ),
)


def mesures(text: str) -> dict[tuple[str, str], str]:
    """Cases des tableaux de eval.md : (ligne, premier mot de l'en-tête) -> texte de la case.

    La première occurrence gagne (les tableaux de production viennent avant les détails).
    """
    out: dict[tuple[str, str], str] = {}
    header: list[str] = []
    for line in text.splitlines():
        if not line.startswith("|"):
            header = []
            continue
        cells = [c.strip().strip("`* ") for c in line.strip().strip("|").split("|")]
        if set(line.replace("|", "").strip()) <= {"-"}:
            continue
        if not header:
            header = [c.split(" ")[0].strip("`").lower() for c in cells]
            continue
        for name, cell in zip(header[1:], cells[1:], strict=False):
            out.setdefault((cells[0], name), cell)
    return out


def ecarts(root: Path = ROOT) -> list[str]:
    table = mesures((root / "reports" / "eval.md").read_text(encoding="utf-8"))
    problems: list[str] = []
    for doc, pattern, row, column in CITATIONS:
        cell = table.get((row, column))
        if cell is None:
            problems.append(f"eval.md : case ({row}, {column}) absente")
            continue
        found = NUMBER.search(cell)
        assert found is not None, cell
        measured = float(found.group().replace(",", "."))
        text = (root / doc).read_text(encoding="utf-8")
        cited = re.findall(pattern, text, flags=re.MULTILINE)
        if not cited:
            problems.append(f"{doc} : citation introuvable ({pattern})")
        for number in cited:
            decimals = len(number.split(",")[1]) if "," in number else 0
            if round(measured, decimals) != float(number.replace(",", ".")):
                problems.append(
                    f"{doc} : {number} cité, eval.md donne {measured} ({row}, {column})"
                )
    return problems


def main() -> int:
    problems = ecarts()
    for problem in problems:
        print(problem)
    print(f"{len(CITATIONS)} citations, {len(problems)} écart(s)")
    return len(problems)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    raise SystemExit(main())
