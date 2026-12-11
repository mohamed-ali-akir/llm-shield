"""Vérifie les empreintes SHA-256 des fichiers figés listés dans GRILLE.md.

La section « ## Empreintes » de GRILLE.md contient des lignes `sha256  chemin`. Chaque fichier
listé doit exister et avoir exactement cette empreinte. Code de sortie : nombre d'écarts.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINE = re.compile(r"^([0-9a-f]{64})\s+(\S+)\s*$")


def pinned_hashes(grille: str) -> dict[str, str]:
    """Return {path: sha256} from the « Empreintes » section of GRILLE.md."""
    section = grille.split("## Empreintes", 1)
    if len(section) < 2:
        raise ValueError("section « ## Empreintes » absente de GRILLE.md")
    body = section[1].split("\n## ", 1)[0]
    pins: dict[str, str] = {}
    for line in body.splitlines():
        match = LINE.match(line.strip("` "))
        if match:
            pins[match.group(2)] = match.group(1)
    return pins


def mismatches(root: Path, pins: dict[str, str]) -> list[str]:
    errors: list[str] = []
    for rel, expected in sorted(pins.items()):
        path = root / rel
        if not path.is_file():
            errors.append(f"{rel} : fichier absent")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            errors.append(f"{rel} : empreinte {actual} au lieu de {expected}")
    return errors


def main() -> int:
    pins = pinned_hashes((ROOT / "GRILLE.md").read_text(encoding="utf-8"))
    errors = mismatches(ROOT, pins)
    for error in errors:
        print(f"ÉCART {error}")
    print(f"{len(pins) - len(errors)}/{len(pins)} fichiers figés conformes")
    return len(errors)


if __name__ == "__main__":
    raise SystemExit(main())
