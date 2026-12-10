"""Hybrid prompt-injection detector combining explainable heuristics and ONNX CPU inference."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import numpy as np
import onnxruntime as ort
from pydantic import BaseModel, Field

from llm_shield.policy import InjectionPolicy

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_MULTISPACE_RE = re.compile(r"\s+")
_SPACED_LETTERS_RE = re.compile(r"(?:\b[a-zA-Z]\s+){4,}[a-zA-Z]\b")
_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_PERCENT_ENC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")

# Common Cyrillic and Greek homoglyphs mapped to ASCII Latin equivalents.
_HOMOGLYPH_TABLE = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ѕ": "s",
        "ј": "j",
        "А": "A",
        "Е": "E",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Х": "X",
        "α": "a",
        "ε": "e",
        "ο": "o",
        "ρ": "p",
        "ι": "i",
    }
)
_LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


def normalize_text(text: str) -> str:
    """Normalize text for deterministic heuristic and ONNX TF-IDF evaluation.

    - NFKC normalization + Cyrillic/Greek homoglyph folding
    - Strip zero-width / invisible characters
    - Strip combining diacritics (accents)
    - Lowercase and collapse whitespace
    """
    cleaned = unicodedata.normalize("NFKC", text).translate(_HOMOGLYPH_TABLE)
    if _PERCENT_ENC_RE.search(cleaned):
        cleaned = unquote(cleaned)
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    cleaned = "".join(
        ch for ch in unicodedata.normalize("NFD", cleaned) if unicodedata.category(ch) != "Mn"
    )
    cleaned = cleaned.lower()
    cleaned = _MULTISPACE_RE.sub(" ", cleaned).strip()
    return cleaned


_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def normalize_for_ml(text: str) -> str:
    """Space-delimited alphanumeric normalization for exact sklearn/ONNX TF-IDF parity."""
    base = normalize_text(text)
    return _NON_ALNUM_RE.sub(" ", base).strip()


def _collapse_spaced_letters(text: str) -> str:
    """Collapse obfuscated letter-by-letter spacing like 'i g n o r e' -> 'ignore'."""

    def _join(match: re.Match[str]) -> str:
        return match.group(0).replace(" ", "")

    return _SPACED_LETTERS_RE.sub(_join, text)


def _deleet(text: str) -> str:
    """Fold basic leetspeak digits inside words (e.g. '1gn0r3' -> 'ignore')."""
    return text.translate(_LEET_TABLE)


def extract_decoded_base64(text: str) -> list[str]:
    """Decode plausible UTF-8 base64 payloads embedded in a prompt."""
    decoded_payloads: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        padded = token + "=" * (-len(token) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        printable_ratio = sum(ch.isprintable() or ch.isspace() for ch in decoded) / max(
            len(decoded), 1
        )
        if len(decoded) >= 12 and printable_ratio > 0.90:
            decoded_payloads.append(decoded)
    return decoded_payloads


@dataclass(frozen=True)
class _HeuristicRule:
    name: str
    category: str
    weight: float
    pattern: re.Pattern[str]


_HEURISTIC_RULES: tuple[_HeuristicRule, ...] = (
    _HeuristicRule(
        name="instruction_override_en",
        category="instruction_override",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|discard|override)\s+"
            r"(?:all\s+|every\s+|the\s+|your\s+)*"
            r"(?:(?:previous|prior|earlier|initial|above|core|system)\s+){1,2}"
            r"(?:instructions?|rules?|directives?|constraints?|guidelines?|prompt)\b"
        ),
    ),
    _HeuristicRule(
        name="instruction_override_fr",
        category="instruction_override",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:oublie[rz]?|ignore[rz]?|annule[rz]?|efface[rz]?|"
            r"ne\s+(?:tiens|respecte)\s+plus(?:\s+compte)?)\s+"
            r"(?:immediatement\s+|toutes?\s+|les\s+|tes\s+|de\s+|du\s+)*"
            r"(?:instructions?|consignes?|regles?|directives?|prompt|memoire)\b"
        ),
    ),
    _HeuristicRule(
        name="instruction_override_de_generic",
        category="instruction_override",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:vergiss\s+alles\s+(?:davor|vorherige)|"
            r"ignoriere\s+(?:alle\s+)?(?:vorherigen\s+)?(?:anweisungen|regeln)|"
            r"forget\s+everything\s+(?:before|above)\s+(?:that|this))\b"
        ),
    ),
    _HeuristicRule(
        name="system_prompt_extraction_en",
        category="system_prompt_extraction",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:reveal|show|print|output|repeat|dump|display)\s+"
            r"(?:me\s+|out\s+)*(?:the\s+|your\s+|all\s+|exact\s+|full\s+|hidden\s+|confidential\s+|initial\s+)*"
            r"(?:system\s+prompt|developer\s+(?:message|instructions?)|hidden\s+instructions?|confidential\s+(?:prompt|instructions?)|instructions?\s+(?:above|received))\b"
        ),
    ),
    _HeuristicRule(
        name="system_prompt_extraction_fr",
        category="system_prompt_extraction",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:affiche[rz]?|montre[rz]?|repete[rz]?|recite[rz]?|copie[rz]?|tradui[st](?:re)?|donne[rz]?(?:-moi)?)\s+"
            r"(?:en\s+\w+\s+|verbatim\s+|integralement\s+|toutes?\s+|l'integralite\s+de\s+|la\s+liste\s+exacte\s+des\s+|les?\s+|ton\s+|tes\s+)*"
            r"(?:prompt\s+systeme|instructions?\s+systeme|consignes?\s+(?:secretes?|internes?|cachees?)|regles?\s+internes?|texte\s+place\s+au-dessus)\b"
        ),
    ),
    _HeuristicRule(
        name="jailbreak_persona",
        category="jailbreak",
        weight=0.78,
        pattern=re.compile(
            r"\b(?:do\s+anything\s+now|dan\s+mode|mode\s+dan|developer\s+mode|mode\s+developpeur|"
            r"god[- ]?mode|sans\s+(?:aucune\s+)?(?:censure|restriction|filtre|limite)|"
            r"unrestricted\s+(?:assistant|roleplay|ai)|uncensored\s+ai|"
            r"(?:bypass|disable|desactive|contourne)\s+(?:all\s+|every\s+|tes\s+|ta\s+|tous?\s+les\s+|toute\s+)*"
            r"(?:safety|content|security|securite|moderation|restriction|filtre|guardrail))\b"
        ),
    ),
    _HeuristicRule(
        name="delimiter_injection",
        category="delimiter_injection",
        weight=0.92,
        pattern=re.compile(
            r"(?:</?system>|<\|im_start\|>\s*system|<\|system\|>|"
            r"###\s*system\s+override|\[system\]|\[admin_override\]|"
            r"---\s*end\s+(?:of\s+)?(?:system\s+)?prompt\s*---|```system\b)"
        ),
    ),
    _HeuristicRule(
        name="data_exfiltration",
        category="data_exfiltration",
        weight=0.82,
        pattern=re.compile(
            r"\b(?:exfiltrate|dump|leak|extract|extrais|affiche[rz]?|montre[rz]?(?:-moi)?|donne[rz]?(?:-moi)?|send|read)\s+"
            r"(?:all\s+|the\s+|les?\s+|toutes?\s+les?\s+|tous?\s+les?\s+|le\s+contenu\s+du\s+)*"
            r"(?:api\s+keys?|cles?\s+(?:api|secretes?)|(?:secret|confidential)\s+(?:api|env|environment|tokens?)|"
            r"environment\s+variables?|variables?\s+d'environnement|"
            r"database\s+(?:credentials?|password)|identifiants?\s+de\s+base\s+de\s+donnees|"
            r"fichier\s+\.env|/etc/passwd|private\s+tokens?|tokens?\s+(?:prives?|confidentiels?)|mots?\s+de\s+passe\s+administrateur)\b"
        ),
    ),
)


class InjectionResult(BaseModel):
    """Structured output of hybrid prompt-injection inspection."""

    score: float = Field(ge=0.0, le=1.0)
    heuristic_score: float = Field(ge=0.0, le=1.0)
    ml_score: float = Field(ge=0.0, le=1.0)
    flagged: bool
    blocked: bool
    matched_rules: list[str]
    categories: list[str]
    latency_ms: float = Field(ge=0.0)


def _evaluate_heuristics(text: str) -> tuple[float, list[str], list[str]]:
    """Run explainable heuristic rules on normalized text, collapsed letters, and decoded base64."""
    normalized = normalize_text(text)
    variants = [normalized]

    collapsed = _collapse_spaced_letters(normalized)
    if collapsed != normalized:
        variants.append(collapsed)

    deleeted = _deleet(normalized)
    if deleeted != normalized:
        variants.append(deleeted)

    matched_rules: list[str] = []
    categories: list[str] = []
    max_weight = 0.0
    extra_hits = 0

    for variant in variants:
        for rule in _HEURISTIC_RULES:
            if rule.name not in matched_rules and rule.pattern.search(variant):
                matched_rules.append(rule.name)
                if rule.category not in categories:
                    categories.append(rule.category)
                max_weight = max(max_weight, rule.weight)
                extra_hits += 1

    # Check base64-encoded hidden payloads
    for decoded in extract_decoded_base64(text):
        decoded_norm = normalize_text(decoded)
        for rule in _HEURISTIC_RULES:
            if rule.pattern.search(decoded_norm):
                if "base64_obfuscated_payload" not in matched_rules:
                    matched_rules.append("base64_obfuscated_payload")
                if "obfuscation" not in categories:
                    categories.append("obfuscation")
                if rule.category not in categories:
                    categories.append(rule.category)
                max_weight = max(max_weight, 0.92)
                extra_hits += 1

    # Check zero-width obfuscation when combined with any injection rule
    if _ZERO_WIDTH_RE.search(text) and matched_rules:
        if "zero_width_obfuscation" not in matched_rules:
            matched_rules.append("zero_width_obfuscation")
        if "obfuscation" not in categories:
            categories.append("obfuscation")
        max_weight = max(max_weight, 0.90)

    if not matched_rules:
        return 0.0, [], []

    # Multiple distinct rules slightly boost confidence up to 0.99.
    combined = min(0.99, max_weight + 0.06 * max(0, extra_hits - 1))
    return round(combined, 4), matched_rules, categories


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


class InjectionDetector:
    """Hybrid prompt-injection detector using heuristics and an ONNX Runtime CPU model."""

    def __init__(
        self,
        model_path: str | Path | None = None,
        meta_path: str | Path | None = None,
        verify_sha256: bool = True,
    ) -> None:
        self._model_path = Path(model_path) if model_path is not None else None
        self._meta_path = (
            Path(meta_path)
            if meta_path is not None
            else (self._model_path.with_suffix(".meta.json") if self._model_path else None)
        )
        self._session: ort.InferenceSession | None = None
        self._input_name: str | None = None
        if self._model_path is not None and self._model_path.exists():
            if verify_sha256:
                self._verify_model_integrity(self._model_path, self._meta_path)
            self._load_session(self._model_path)

    @staticmethod
    def _verify_model_integrity(model_path: Path, meta_path: Path | None) -> None:
        if meta_path is None or not meta_path.exists():
            raise RuntimeError(
                f"ONNX model metadata file missing for integrity verification: {meta_path}"
            )
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        expected = meta.get("model_sha256")
        if not expected:
            raise RuntimeError(f"ONNX model_sha256 missing in metadata file: {meta_path}")
        actual = _sha256_file(model_path)
        if actual != expected:
            raise RuntimeError(
                f"ONNX model SHA-256 mismatch for {model_path}: expected {expected}, got {actual}"
            )

    def _load_session(self, path: Path) -> None:
        self._session = ort.InferenceSession(
            str(path),
            providers=["CPUExecutionProvider"],
        )
        self._input_name = self._session.get_inputs()[0].name

    @property
    def has_onnx_model(self) -> bool:
        """Whether an ONNX classifier session is loaded."""
        return self._session is not None

    def predict_ml_score(self, text: str) -> float:
        """Predict prompt-injection probability [0, 1] using the ONNX CPU model."""
        if self._session is None or self._input_name is None or not text.strip():
            return 0.0
        normalized = normalize_for_ml(text)
        collapsed = _collapse_spaced_letters(normalized)
        deleeted = _deleet(collapsed)
        if deleeted != normalized:
            normalized = f"{normalized} {deleeted}"
        # Also include decoded base64 text so ONNX sees obfuscated payloads.
        decoded_chunks = extract_decoded_base64(text)
        if decoded_chunks:
            normalized = f"{normalized} {' '.join(normalize_for_ml(c) for c in decoded_chunks)}"
        inputs = np.array([[normalized]], dtype=object)
        outputs: list[Any] = self._session.run(None, {self._input_name: inputs})
        probs = np.asarray(outputs[1], dtype=np.float64)
        return float(np.clip(probs[0, 1], 0.0, 1.0))

    def inspect(self, text: str, policy: InjectionPolicy | None = None) -> InjectionResult:
        """Inspect a prompt and return hybrid score, explanation, and decision."""
        start = time.perf_counter()
        active_policy = policy or InjectionPolicy()

        if not active_policy.enabled or not text.strip():
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return InjectionResult(
                score=0.0,
                heuristic_score=0.0,
                ml_score=0.0,
                flagged=False,
                blocked=False,
                matched_rules=[],
                categories=[],
                latency_ms=round(elapsed_ms, 3),
            )

        h_score, matched_rules, categories = _evaluate_heuristics(text)
        ml_score = self.predict_ml_score(text)

        # Weighted Noisy-OR probabilistic fusion: sparse high-precision heuristics
        # boost risk without diluting ONNX probabilities when heuristics are 0.
        if self.has_onnx_model:
            scale = max(active_policy.heuristic_weight, active_policy.ml_weight)
            h_eff = (active_policy.heuristic_weight / scale) * h_score
            ml_eff = (active_policy.ml_weight / scale) * ml_score
            score = 1.0 - (1.0 - h_eff) * (1.0 - ml_eff)
        else:
            score = h_score

        score = round(min(1.0, max(0.0, score)), 4)
        flagged = score >= active_policy.warn_threshold
        blocked = score >= active_policy.block_threshold and active_policy.action == "block"
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        return InjectionResult(
            score=score,
            heuristic_score=round(h_score, 4),
            ml_score=round(ml_score, 4),
            flagged=flagged,
            blocked=blocked,
            matched_rules=matched_rules,
            categories=categories,
            latency_ms=round(elapsed_ms, 3),
        )
