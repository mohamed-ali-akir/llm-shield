"""Print the fingerprint of an operator prompt for `limits.pinned_system_prompts`.

Usage:
    python scripts/pin_system_prompt.py prompt.txt [other_prompt.txt ...]
    python scripts/pin_system_prompt.py - < prompt.txt

Each file holds one system (or developer) prompt exactly as the application sends it. Whitespace
runs are collapsed before hashing, so a reflowed prompt keeps its fingerprint; any other change
(a word, a punctuation mark, a date inserted by a template) gives another fingerprint.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from llm_shield.firewall import system_prompt_fingerprint


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Empreinte d'un prompt système à épingler."
    )
    parser.add_argument(
        "files", nargs="+", help="fichiers du prompt (- pour l'entrée standard)"
    )
    options = parser.parse_args(argv)
    print("limits:\n  pinned_system_prompts:")
    for name in options.files:
        text = (
            sys.stdin.read() if name == "-" else Path(name).read_text(encoding="utf-8")
        )
        print(f'    - "{system_prompt_fingerprint(text)}"  # {name}')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
