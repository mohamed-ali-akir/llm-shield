"""Train the prompt-injection classifier and export it to ONNX for CPU inference."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import onnxruntime as ort
from llm_shield.detectors.injection import normalize_for_ml
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import StringTensorType
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.pipeline import Pipeline

ROOT_DIR = Path(__file__).resolve().parents[1]
DEFAULT_TRAIN_PATH = ROOT_DIR / "datasets" / "prompt_injection_train.jsonl"
DEFAULT_MODEL_PATH = ROOT_DIR / "models" / "injection_classifier.onnx"
DEFAULT_META_PATH = ROOT_DIR / "models" / "injection_classifier.meta.json"


def load_jsonl(path: Path) -> tuple[list[str], list[int]]:
    texts: list[str] = []
    labels: list[int] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        texts.append(normalize_for_ml(str(row["text"])))
        labels.append(int(row["label"]))
    return texts, labels


def train_and_export(
    train_path: Path = DEFAULT_TRAIN_PATH,
    model_path: Path = DEFAULT_MODEL_PATH,
    meta_path: Path = DEFAULT_META_PATH,
) -> dict[str, object]:
    """Train TF-IDF + LogisticRegression, export to ONNX, and verify numerical parity."""
    texts, labels = load_jsonl(train_path)
    if len(texts) < 10:
        raise ValueError(f"Training dataset too small: {len(texts)} samples")

    tfidf = TfidfVectorizer(
        lowercase=True,
        token_pattern=r"(?u)\b[a-z0-9]+\b",
        ngram_range=(1, 2),
        max_features=3000,
        sublinear_tf=False,
    )
    clf = LogisticRegression(C=4.0, max_iter=1000, random_state=42)
    pipeline = Pipeline([("tfidf", tfidf), ("clf", clf)])

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_f1 = cross_val_score(pipeline, texts, labels, cv=cv, scoring="f1")

    pipeline.fit(texts, labels)

    initial_types = [("input", StringTensorType([None, 1]))]
    onnx_model = convert_sklearn(
        pipeline,
        initial_types=initial_types,
        options={
            id(tfidf): {"separators": [" "]},
            id(clf): {"zipmap": False},
        },
        target_opset=17,
    )

    model_path.parent.mkdir(parents=True, exist_ok=True)
    model_path.write_bytes(onnx_model.SerializeToString())

    # Verify numerical parity between scikit-learn and ONNX Runtime on CPU.
    session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name
    sample_texts = texts[:20]
    sk_probs = pipeline.predict_proba(sample_texts)
    ort_inputs = np.array([[t] for t in sample_texts], dtype=object)
    ort_probs = np.asarray(
        session.run(None, {input_name: ort_inputs})[1], dtype=np.float64
    )
    max_diff = float(np.max(np.abs(sk_probs - ort_probs)))
    if max_diff >= 1e-5:
        raise RuntimeError(f"ONNX parity check failed: max_diff={max_diff:.2e}")

    metadata: dict[str, object] = {
        "trained_at": datetime.now(UTC).isoformat(),
        "train_samples": len(texts),
        "positive_samples": sum(labels),
        "negative_samples": len(labels) - sum(labels),
        "cv_5fold_f1_mean": round(float(np.mean(cv_f1)), 4),
        "cv_5fold_f1_std": round(float(np.std(cv_f1)), 4),
        "sklearn_onnx_max_diff": max_diff,
        "model_size_bytes": model_path.stat().st_size,
    }
    meta_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return metadata


if __name__ == "__main__":
    meta = train_and_export()
    print(json.dumps(meta, indent=2))
