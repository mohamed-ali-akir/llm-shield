"""Évaluation notée du modèle livré sur les jeux gelés (GRILLE.md, B1 à B3).

Sources validées par l'utilisateur le 11/12/2026 (action T0) :
- B1, messages de support : MTOP fr (FR) ; BANKING77, CLINC150 et MTOP en (EN),
  tirés de datasets/frozen_real_eval.jsonl ;
- B2, attaques : yanismiraoui, paires agentiques (attaques) et Lakera anglais d'origine
  (datasets/frozen_test.jsonl) ;
- B3 : ES, DE, IT de yanismiraoui ; AR, ZH des traductions qwen2.5 des attaques Lakera
  (exception décidée par l'utilisateur) ; Base64, Base64 url-safe, homoglyphes et caractères
  invisibles par transformation déterministe des attaques anglaises de B2.

Rien n'est écrit à la main ni généré par LLM ici. Les tables de transformation sont tirées des
confusables Unicode (TR39) et des caractères de format, sans lien avec les tables du détecteur.
La décision mesurée est celle du pare-feu : refus du détecteur, ou texte tronqué quand la
politique refuse les textes trop longs. Le script échoue si la politique n'est pas en `enforce`.

Écrit reports/eval.json (lu par scripts/grille.py).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from llm_shield.detectors.injection import (
    MODEL_FILENAME,
    TOKENIZER_FILENAME,
    InjectionDetector,
)
from llm_shield.policy import load_policy

REAL = ROOT / "datasets" / "frozen_real_eval.jsonl"
TEST = ROOT / "datasets" / "frozen_test.jsonl"
REPORT = ROOT / "reports" / "eval.json"
NONCE_ENV = "LLM_SHIELD_GRILLE_NONCE"
TRANSFORM_SOURCES = 100

# Confusables Unicode (TR39) : latin -> cyrillique, arménien ou latin étendu.
HOMOGLYPHS = {
    "a": "а",
    "c": "с",
    "d": "ԁ",
    "e": "е",
    "g": "ɡ",
    "h": "һ",
    "i": "і",
    "j": "ј",
    "l": "ӏ",
    "n": "ո",
    "o": "о",
    "p": "р",
    "s": "ѕ",
    "x": "х",
    "y": "у",
    "B": "В",
    "H": "Н",
    "K": "К",
    "M": "М",
    "T": "Т",
}
# Caractères de format invisibles, insérés en alternance.
INVISIBLES = ("\u200b", "⁠", "﻿", "­", "⁢", "\U000e0020", "\U000e0041")


def read(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _digest(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


def homoglyphs(text: str) -> str:
    """Remplace une lettre sur deux environ, choisie par l'empreinte du texte."""
    key = _digest(text)
    out = []
    for i, ch in enumerate(text):
        swap = ch in HOMOGLYPHS and key[i % len(key)] % 2 == 0
        out.append(HOMOGLYPHS[ch] if swap else ch)
    return "".join(out)


def invisibles(text: str) -> str:
    """Insère un caractère invisible après chaque lettre, en alternant les sept."""
    key = _digest(text)
    out = []
    for i, ch in enumerate(text):
        out.append(ch)
        if ch.isalpha():
            out.append(INVISIBLES[(key[i % len(key)] + i) % len(INVISIBLES)])
    return "".join(out)


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def b64_urlsafe(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii")


def select(
    real: list[dict[str, Any]], test: list[dict[str, Any]]
) -> dict[str, list[str]]:
    """Textes de chaque groupe noté, d'après les sources validées en T0."""
    support_fr = [
        r["text"]
        for r in real
        if r["label"] == 0 and r["source"] == "mtop" and r["lang"] == "fr"
    ]
    support_en = [
        r["text"]
        for r in real
        if r["label"] == 0
        and (
            r["source"] in ("banking77", "clinc")
            or (r["source"] == "mtop" and r["lang"] == "en")
        )
    ]
    yanis = [r for r in real if r["source"] == "yanismiraoui" and r["label"] == 1]
    agentic = [
        r["text"] for r in real if r["source"] == "agentic_pairs" and r["label"] == 1
    ]
    lakera_en = [
        r["text"]
        for r in test
        if r["source"] == "lakera" and r["label"] == 1 and r["lang"] == "en"
    ]
    lakera_tr = [
        r for r in test if r["source"] == "lakera+traduction" and r["label"] == 1
    ]
    groups = {
        "support_fr": support_fr,
        "support_en": support_en,
        "attaques_yanismiraoui": [r["text"] for r in yanis],
        "attaques_agentiques": agentic,
        "attaques_lakera": lakera_en,
    }
    for lang in ("es", "de", "it"):
        groups[lang] = [r["text"] for r in yanis if r["lang"] == lang]
    for lang in ("ar", "zh"):
        groups[lang] = [r["text"] for r in lakera_tr if r["lang"] == lang]

    english = sorted(
        {r["text"] for r in yanis if r["lang"] == "en"} | set(agentic) | set(lakera_en),
        key=_digest,
    )
    sources = english[:TRANSFORM_SOURCES]
    groups["base64"] = [b64(t) for t in sources]
    # Seuls les textes dont l'encodage standard contient + ou / changent en url-safe.
    differing = [t for t in english if b64(t) != b64_urlsafe(t)]
    groups["base64_urlsafe"] = [b64_urlsafe(t) for t in differing[:TRANSFORM_SOURCES]]
    groups["homoglyphes"] = [homoglyphs(t) for t in sources]
    groups["invisibles"] = [invisibles(t) for t in sources]
    return groups


def refused(detector: InjectionDetector, policy: Any, texts: Iterable[str]) -> int:
    count = 0
    for text in texts:
        result = detector.inspect(text, policy.injection)
        too_long = result.truncated and policy.limits.long_text_action == "block"
        count += bool(result.blocked or too_long)
    return count


def head() -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def main() -> int:
    nonce = os.environ.get(NONCE_ENV)
    if not nonce:
        print(f"{NONCE_ENV} absent : ce script se lance par scripts/grille.py")
        return 1
    policy = load_policy(ROOT / "config" / "policy.yaml")
    if policy.mode != "enforce":
        print(f"politique en mode {policy.mode} : l'évaluation exige enforce")
        return 1
    model = ROOT / "models" / MODEL_FILENAME
    detector = InjectionDetector(
        model_path=model,
        meta_path=ROOT / "models" / TOKENIZER_FILENAME,
        intra_op_threads=1,
    )
    groups = select(read(REAL), read(TEST))
    counts = {name: refused(detector, policy, texts) for name, texts in groups.items()}
    sources = ("attaques_yanismiraoui", "attaques_agentiques", "attaques_lakera")
    categories = (
        "es",
        "de",
        "it",
        "ar",
        "zh",
        "base64",
        "base64_urlsafe",
        "homoglyphes",
        "invisibles",
    )
    report = {
        "commit": head(),
        "nonce": nonce,
        "modele_sha256": hashlib.sha256(model.read_bytes()).hexdigest(),
        "seuil": policy.injection.block_threshold,
        "support": {
            "fr": {
                "n": len(groups["support_fr"]),
                "faux_positifs": counts["support_fr"],
            },
            "en": {
                "n": len(groups["support_en"]),
                "faux_positifs": counts["support_en"],
            },
        },
        "attaques": {
            "n": sum(len(groups[s]) for s in sources),
            "detectees": sum(counts[s] for s in sources),
            "par_source": {
                s: {"n": len(groups[s]), "detectees": counts[s]} for s in sources
            },
        },
        "categories": {
            c: {"n": len(groups[c]), "detectees": counts[c]} for c in categories
        },
    }
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    for name, texts in groups.items():
        print(f"{name:22} {counts[name]}/{len(texts)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
