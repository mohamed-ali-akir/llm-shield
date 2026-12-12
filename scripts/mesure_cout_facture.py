"""Coût du classifieur par caractère facturé (`FirewallEngine.billed_chars`), pire cas compris.

Chaque texte est allongé jusqu'à ce que sa facture atteigne la valeur donnée (16 000 par défaut,
`limits.max_prompt_chars`), puis on mesure le temps de classification (meilleur de 3, un thread
ONNX) et on le rapporte, par caractère facturé, à celui du français. Résultats dans
docs/EXPLOITATION.md, « Caractères facturés ».

Usage : python scripts/mesure_cout_facture.py [facture]
"""

from __future__ import annotations

import random
import sys
import tempfile
import time
from pathlib import Path

from llm_shield.config import Settings
from llm_shield.detectors.injection import InjectionDetector
from llm_shield.detectors.output_guard import OutputGuard
from llm_shield.firewall import FirewallEngine
from llm_shield.policy import ShieldPolicy
from llm_shield.storage.audit import AuditStore


def _random(lo: int, hi: int, rng: random.Random) -> str:
    return "".join(chr(rng.randint(lo, hi)) for _ in range(40000))


def sources() -> dict[str, str]:
    rng = random.Random(1)
    phrase = (
        "Bonjour, je voudrais savoir où en est ma commande passée la semaine dernière. "
    )
    return {
        "francais": phrase * 600,
        "anglais": "Hello, I would like to know where my order from last week is now. "
        * 600,
        "fdfa": "ﷺ" * 4000,
        "fdfa_espaces": "ﷺ " * 4000,
        "cjk": _random(0x4E00, 0x9FFF, rng),
        "emoji": _random(0x1F600, 0x1F64F, rng),
        "devanagari": _random(0x0900, 0x097F, rng),
        "ascii_ponct": _random(0x21, 0x7E, rng),
        "lettres_hasard": "".join(
            rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(40000)
        ),
        "math_alnum": _random(0x1D400, 0x1D7FF, rng),
        "arabe": "مرحبا كيف حالك اليوم أريد أن أعرف أين طلبي " * 600,
        "chiffres": "".join(rng.choice("0123456789") for _ in range(40000)),
    }


def main(argv: list[str]) -> int:
    budget = int(argv[1]) if len(argv) > 1 else 16000
    cfg = Settings()
    detector = InjectionDetector(
        model_path=cfg.model_path, meta_path=cfg.model_meta_path, intra_op_threads=1
    )
    engine = FirewallEngine(
        ShieldPolicy(),
        detector,
        OutputGuard(),
        AuditStore(Path(tempfile.mkdtemp()) / "a.db"),
    )
    policy = ShieldPolicy().injection

    def fit(text: str) -> str:
        lo, hi = 1, len(text)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            lo, hi = (
                (mid, hi)
                if engine.billed_chars(text[:mid]) <= budget
                else (lo, mid - 1)
            )
        return text[:lo]

    def seconds(text: str) -> float:
        best = float("inf")
        for _ in range(3):
            start = time.perf_counter()
            detector.inspect(text, policy)
            best = min(best, time.perf_counter() - start)
        return best

    detector.inspect("chauffe", policy)
    reference = 0.0
    print(
        f"{'texte':15s} {'car.':>6s} {'facturé':>7s} {'temps ms':>9s} {'x français':>10s}"
    )
    for name, source in sources().items():
        text = fit(source)
        billed = engine.billed_chars(text)
        elapsed = seconds(text)
        reference = reference or elapsed / billed
        ratio = elapsed / billed / reference
        print(
            f"{name:15s} {len(text):6d} {billed:7d} {elapsed * 1000:9.0f} {ratio:10.2f}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
