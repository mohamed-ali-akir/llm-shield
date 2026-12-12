"""scripts/bench.py covers every module-level regular expression of the guards (GRILLE.md, B6).

Each module-level pattern of detectors/pii.py, detectors/output_guard.py,
detectors/injection.py, detectors/tool_text.py and firewall.py (alone or in a list) must find
a match in at least one hostile input of bench.py, so that the 32 000-character
measurement makes every pattern open candidate matches all along the text. A pattern added to a
detector without a hostile input fails here.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.bench import HOSTILE, HOSTILE_CHARS, hostile_text  # noqa: E402

from llm_shield import firewall  # noqa: E402
from llm_shield.detectors import injection, output_guard, pii, tool_text  # noqa: E402

SAMPLE = 4000  # enough repetitions of every hostile pattern; the bench uses HOSTILE_CHARS


def _patterns(module: object) -> dict[str, re.Pattern[str]]:
    found: dict[str, re.Pattern[str]] = {}
    for name, value in vars(module).items():
        if isinstance(value, re.Pattern):
            found[name] = value
        elif isinstance(value, list | tuple) and value:
            for i, item in enumerate(value):
                if isinstance(item, re.Pattern):
                    found[f"{name}[{i}]"] = item
    return found


PATTERNS = {
    f"{module.__name__}.{name}": pattern
    for module in (pii, output_guard, injection, tool_text, firewall)
    for name, pattern in _patterns(module).items()
}
# The text of the bench, followed by a space so that a match at its cut end does not count.
BENCH_TEXTS = [hostile_text(p, SAMPLE, 1) + " " for p in HOSTILE.values()]
# For the patterns anchored on the fragment they are given (a line, a name, a URL): whole
# repetitions, and the input alone.
BARE_TEXTS = [p * (SAMPLE // len(p)) for p in HOSTILE.values()] + list(HOSTILE.values())


def _anchored(pattern: re.Pattern[str]) -> bool:
    source = pattern.pattern.removeprefix("(?i)")
    return source.startswith("^") or source.endswith(("$", "\\Z"))


def test_detectors_expose_patterns() -> None:
    assert len(PATTERNS) >= 20, sorted(PATTERNS)
    assert HOSTILE_CHARS >= 32000


def test_every_detector_pattern_has_a_hostile_input() -> None:
    uncovered = [
        name
        for name, pattern in PATTERNS.items()
        if not any(
            pattern.search(text)
            for text in BENCH_TEXTS + (BARE_TEXTS if _anchored(pattern) else [])
        )
    ]
    assert not uncovered, f"motifs sans entrée hostile dans scripts/bench.py : {uncovered}"
