"""Vérifie les empreintes SHA-256 des fichiers figés (GRILLE.md, règle 11).

- La section « ## Empreintes » de GRILLE.md contient des lignes `sha256  chemin`.
- Chaque fichier de FIGES qui existe doit y être épinglé, avec exactement cette empreinte.
- Par rapport à la grille de la branche de référence (`origin/main` par défaut), une empreinte
  retirée ou changée exige une nouvelle ligne datée dans « ## Historique » qui nomme le fichier.

Code de sortie : nombre d'écarts.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINE = re.compile(r"^([0-9a-f]{64})\s+(\S+)\s*$")

# Liste fermée de la règle 11. smoke_attendus.json n'y est pas : il ne peut que diminuer, ce que
# vérifie scripts/grille.py.
FIGES = (
    "scripts/grille.py",
    "scripts/integrite.py",
    "scripts/smoke.py",
    "scripts/fake_upstream.py",
    "scripts/evaluer.py",
    "scripts/eval_pii.py",
    "scripts/bench.py",
    "scripts/charge.py",
    "scripts/mutate.py",
    "datasets/gel.sha256",
)


def _section(grille: str, title: str) -> str:
    parts = grille.split(f"## {title}", 1)
    if len(parts) < 2:
        raise ValueError(f"section « ## {title} » absente de GRILLE.md")
    return parts[1].split("\n## ", 1)[0]


def pinned_hashes(grille: str) -> dict[str, str]:
    """Return {path: sha256} from the « Empreintes » section of GRILLE.md."""
    pins: dict[str, str] = {}
    for line in _section(grille, "Empreintes").splitlines():
        match = LINE.match(line.strip("` "))
        if match:
            pins[match.group(2)] = match.group(1)
    return pins


def mismatches(
    root: Path, pins: dict[str, str], frozen: tuple[str, ...] = FIGES
) -> list[str]:
    errors: list[str] = []
    for rel in frozen:
        if (root / rel).is_file() and rel not in pins:
            errors.append(f"{rel} : fichier figé sans empreinte dans GRILLE.md")
    for rel, expected in sorted(pins.items()):
        path = root / rel
        if not path.is_file():
            errors.append(f"{rel} : fichier absent")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            errors.append(f"{rel} : empreinte {actual} au lieu de {expected}")
    return errors


def unexplained_changes(base: str, head: str) -> list[str]:
    """Pins removed or changed since `base` must be named in a new « Historique » line."""
    old, new = pinned_hashes(base), pinned_hashes(head)
    old_history = set(_section(base, "Historique").splitlines())
    added = [
        line
        for line in _section(head, "Historique").splitlines()
        if line not in old_history and re.match(r"^- \d{2}/\d{2}/\d{4}", line)
    ]
    errors = []
    for rel, digest in old.items():
        if new.get(rel) != digest and not any(rel in line for line in added):
            errors.append(
                f"{rel} : empreinte changée ou retirée sans ligne datée dans l'historique"
            )
    return errors


def _base_grille(ref: str) -> str | None:
    result = subprocess.run(
        ["git", "show", f"{ref}:GRILLE.md"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    return result.stdout if result.returncode == 0 else None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--base", default="origin/main", help="référence de comparaison"
    )
    options = parser.parse_args()
    head = (ROOT / "GRILLE.md").read_text(encoding="utf-8")
    pins = pinned_hashes(head)
    errors = mismatches(ROOT, pins)
    base = _base_grille(options.base)
    if base is None:
        errors.append(f"GRILLE.md introuvable sur {options.base}")
    else:
        errors += unexplained_changes(base, head)
    for error in errors:
        print(f"ÉCART {error}")
    print(f"{len(pins)} empreintes, {len(errors)} écart(s)")
    return len(errors)


if __name__ == "__main__":
    raise SystemExit(main())
