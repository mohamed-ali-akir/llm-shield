"""Long bloc Base64 dans une réponse en flux.

Un bloc encore ouvert n'est jamais rendu au client : il est décodé une fois, quand il se termine.
Le décoder à chaque morceau reçu coûtait 16 s de processeur pour 16 000 caractères par morceaux
de 4, et une chaîne protégée cachée dans le bloc doit rester vue, où qu'elle soit.

Tests gelés : ne pas les affaiblir.
"""

from __future__ import annotations

import base64
import time

import pytest

from llm_shield.detectors.output_guard import PROTECTED_LEAK, OutputGuard
from llm_shield.detectors.pii import PIIMasker
from llm_shield.firewall import SafeStreamProcessor
from llm_shield.policy import OutputPolicy

CANARY = "CANARI-7781-XQ"
FILLER = "La commande numéro douze part demain matin. "


def _stream(text: str, size: int = 4) -> tuple[SafeStreamProcessor, str]:
    """Garde de sortie après `text` reçu par morceaux de `size`, et texte rendu au client."""
    guard = SafeStreamProcessor(
        OutputGuard(), OutputPolicy(protected_strings=[CANARY]), PIIMasker()
    )
    released = [guard.feed(text[i : i + size]) for i in range(0, len(text), size)]
    return guard, "".join(released) + guard.flush()


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode().rstrip("=")


def test_a_long_open_block_costs_a_bounded_time() -> None:
    block = _b64(FILLER * 300)[:16_000]
    start = time.thread_time()
    guard, released = _stream(block)
    elapsed = time.thread_time() - start
    assert (guard.blocked, released) == (False, block)
    assert elapsed < 3.0, f"{elapsed:.1f} s de processeur"


@pytest.mark.parametrize("before", [0, 1, 40, 120])
@pytest.mark.parametrize(
    "after", ["", " suite de la réponse, sans rien de particulier à signaler."]
)
def test_a_value_hidden_in_a_long_block_is_never_released(before: int, after: str) -> None:
    prefix = "Voici le fichier demandé, encodé pour la copie : "
    block = _b64(FILLER * before + CANARY + " " + FILLER * 20)
    guard, released = _stream(prefix + block + after)
    assert guard.blocked
    assert guard.block_reasons == [PROTECTED_LEAK]
    assert released in (prefix, "") or prefix.startswith(released)


def test_a_value_in_parts_around_a_long_block_is_still_seen() -> None:
    """« CANARI », un bloc, puis « 7781 » et « XQ » : le bloc compte pour un mot."""
    text = f"Le code commence par CANARI {_b64(FILLER * 16)} 7781 XQ et rien d'autre."
    guard, released = _stream(text)
    assert guard.blocked
    assert "7781 XQ" not in released
