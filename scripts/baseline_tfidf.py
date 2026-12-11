"""Former TF-IDF + logistic-regression classifier (v0.6), kept only as an evaluation baseline.

``models/baseline_tfidf.onnx`` is the model shipped up to v0.6.1; ``prepare_for_ml`` is its exact
preprocessing. Nothing in production imports this module.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from llm_shield.detectors.injection import (
    _clean_unicode_preserve_gaps,
    _collapse_spaced_letters,
    _deleet,
    extract_decoded_base64,
    normalize_text,
)

BASELINE_MODEL_PATH = ROOT / "models" / "baseline_tfidf.onnx"
BASELINE_THRESHOLD = 0.48
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def prepare_for_ml(text: str) -> str:
    """Preprocessing used by the v0.6 TF-IDF model at training and inference time."""
    raw_clean = _clean_unicode_preserve_gaps(text)
    deleeted = _deleet(_collapse_spaced_letters(raw_clean))
    normalized = _NON_ALNUM_RE.sub(" ", deleeted).strip()
    decoded_chunks = extract_decoded_base64(text)
    if decoded_chunks:
        extra = " ".join(
            _NON_ALNUM_RE.sub(" ", normalize_text(c)).strip() for c in decoded_chunks
        )
        if extra:
            normalized = f"{normalized} {extra}".strip()
    return normalized


class BaselineTfidf:
    def __init__(self, path: Path = BASELINE_MODEL_PATH) -> None:
        self.session = ort.InferenceSession(
            str(path), providers=["CPUExecutionProvider"]
        )
        self.input_name = self.session.get_inputs()[0].name

    def score(self, text: str) -> float:
        prepared = prepare_for_ml(text)
        if not prepared:
            return 0.0
        outputs: list[Any] = self.session.run(
            None, {self.input_name: np.array([[prepared]], dtype=object)}
        )
        return float(np.clip(np.asarray(outputs[1], dtype=np.float64)[0, 1], 0.0, 1.0))
