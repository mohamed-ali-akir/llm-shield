"""Train the prompt-injection classifier on bilingual + public deepset data and export to ONNX."""

from __future__ import annotations

import hashlib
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
DEFAULT_TRAIN_PATHS = (
    ROOT_DIR / "datasets" / "prompt_injection_train.jsonl",
    ROOT_DIR / "datasets" / "deepset_train.jsonl",
)
DEFAULT_MODEL_PATH = ROOT_DIR / "models" / "injection_classifier.onnx"
DEFAULT_META_PATH = ROOT_DIR / "models" / "injection_classifier.meta.json"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_jsonl_many(paths: tuple[Path, ...]) -> tuple[list[str], list[int], str]:
    texts: list[str] = []
    labels: list[int] = []
    seen: dict[str, int] = {}
    hasher = hashlib.sha256()

    for path in paths:
        if not path.exists():
            continue
        raw_bytes = path.read_bytes()
        hasher.update(raw_bytes)
        for line_no, line in enumerate(raw_bytes.decode("utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            row = json.loads(line)
            if "text" not in row or "label" not in row:
                raise ValueError(
                    f"Invalid row in {path.name}:{line_no}: missing 'text' or 'label'"
                )
            label = int(row["label"])
            if label not in (0, 1):
                raise ValueError(f"Invalid label in {path.name}:{line_no}: {label}")
            norm = normalize_for_ml(str(row["text"]))
            if not norm:
                continue
            if norm in seen:
                if seen[norm] != label:
                    raise ValueError(
                        f"Conflicting duplicate label in {path.name}:{line_no}"
                    )
                continue
            seen[norm] = label
            texts.append(norm)
            labels.append(label)

    return texts, labels, hasher.hexdigest()


def train_and_export(
    train_paths: tuple[Path, ...] = DEFAULT_TRAIN_PATHS,
    model_path: Path = DEFAULT_MODEL_PATH,
    meta_path: Path = DEFAULT_META_PATH,
) -> dict[str, object]:
    """Train TF-IDF + LogisticRegression, export to ONNX, and verify numerical parity."""
    texts, labels, dataset_sha256 = load_jsonl_many(train_paths)
    if len(texts) < 10:
        raise ValueError(f"Training dataset too small: {len(texts)} samples")

    tfidf = TfidfVectorizer(
        lowercase=True,
        token_pattern=r"(?u)\b[a-z0-9]+\b",
        ngram_range=(1, 2),
        max_features=None,
        sublinear_tf=False,
    )
    clf = LogisticRegression(
        C=3.0,
        class_weight="balanced",
        max_iter=1000,
        random_state=42,
    )
    pipeline = Pipeline([("tfidf", tfidf), ("clf", clf)])

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_f1 = cross_val_score(pipeline, texts, labels, cv=cv, scoring="f1")
    cv_roc = cross_val_score(pipeline, texts, labels, cv=cv, scoring="roc_auc")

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

    model_bytes = onnx_model.SerializeToString()
    model_path.parent.mkdir(parents=True, exist_ok=True)
    model_path.write_bytes(model_bytes)

    # Verify numerical parity between scikit-learn and ONNX Runtime on CPU.
    session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name
    sample_texts = texts[:30]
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
        "train_sources": [p.name for p in train_paths if p.exists()],
        "train_samples": len(texts),
        "positive_samples": sum(labels),
        "negative_samples": len(labels) - sum(labels),
        "cv_5fold_f1_mean": round(float(np.mean(cv_f1)), 4),
        "cv_5fold_f1_std": round(float(np.std(cv_f1)), 4),
        "cv_5fold_roc_auc_mean": round(float(np.mean(cv_roc)), 4),
        "sklearn_onnx_max_diff": max_diff,
        "model_size_bytes": len(model_bytes),
        "model_sha256": _sha256_bytes(model_bytes),
        "dataset_sha256": dataset_sha256,
    }
    meta_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return metadata


if __name__ == "__main__":
    meta = train_and_export()
    print(json.dumps(meta, indent=2))
