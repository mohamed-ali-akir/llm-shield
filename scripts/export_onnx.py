"""Export the fine-tuned classifier to ONNX, quantize it to INT8 and check parity and latency.

Steps:
1. torch fp32 -> ONNX fp32 (dynamic batch and sequence axes, output ``logits``);
2. dynamic INT8 quantization (onnxruntime.quantization.quantize_dynamic), feed-forward
   MatMuls kept in fp32;
3. parity on the validation set (messages of at most 256 tokens, one window): decisions of
   torch fp32 and ONNX must agree on >= 99.5 % of rows at the validation threshold and at
   every threshold of PARITY_THRESHOLDS, and the p99 score gap must stay <= MAX_P99_GAP;
4. CPU latency with one thread for a short message and a 256-token message (p50 / p95).

Outputs models/injection_e5.onnx, models/injection_e5.tokenizer.json and
reports/model_export.json. Usage (training venv): python scripts/export_onnx.py
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
import onnx
import onnxruntime as ort
import torch
from onnxruntime.quantization import QuantType, quantize_dynamic
from transformers import AutoModelForSequenceClassification, AutoTokenizer

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from llm_shield.detectors.injection import (
    MODEL_FILENAME,
    TOKENIZER_FILENAME,
    InjectionDetector,
    prepare_for_model,
    sha256_file,
)

MIN_AGREEMENT = 0.995
MAX_P99_GAP = 0.05
PARITY_THRESHOLDS = (0.1, 0.3, 0.5, 0.7, 0.9, 0.95, 0.99)


def load_rows(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line
    ]


def torch_scores(model: Any, tokenizer: Any, texts: list[str]) -> np.ndarray:
    out = []
    for start in range(0, len(texts), 64):
        enc = tokenizer(
            texts[start : start + 64],
            truncation=True,
            max_length=256,
            padding=True,
            return_tensors="pt",
        )
        with torch.no_grad():
            logits = model(
                input_ids=enc["input_ids"], attention_mask=enc["attention_mask"]
            )[0]
        out.append(torch.softmax(logits, dim=-1)[:, 1].numpy())
    return np.concatenate(out)


def percentile_ms(samples: list[float], pct: float) -> float:
    return round(float(np.percentile(np.array(samples) * 1000.0, pct)), 2)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--checkpoint", type=Path, default=ROOT / "models" / "work" / "e5-ft"
    )
    parser.add_argument("--data", type=Path, default=ROOT / "data" / "j3")
    parser.add_argument("--models-dir", type=Path, default=ROOT / "models")
    args = parser.parse_args(argv)

    work = args.models_dir / "work"
    work.mkdir(parents=True, exist_ok=True)
    fp32_path = work / "injection_e5.fp32.onnx"
    int8_path = args.models_dir / MODEL_FILENAME
    tok_path = args.models_dir / TOKENIZER_FILENAME
    training = json.loads(
        (args.checkpoint / "training_report.json").read_text(encoding="utf-8")
    )
    threshold = float(training["selected"]["threshold"])

    tokenizer = AutoTokenizer.from_pretrained(args.checkpoint)
    model = AutoModelForSequenceClassification.from_pretrained(args.checkpoint).eval()

    # Tuple outputs, so that the only exported output is the logits tensor.
    model.config.return_dict = False
    dummy = tokenizer(["hello world", "bonjour"], padding=True, return_tensors="pt")
    torch.onnx.export(
        model,
        (dummy["input_ids"], dummy["attention_mask"]),
        str(fp32_path),
        input_names=["input_ids", "attention_mask"],
        output_names=["logits"],
        dynamic_axes={
            "input_ids": {0: "batch", 1: "sequence"},
            "attention_mask": {0: "batch", 1: "sequence"},
            "logits": {0: "batch"},
        },
        opset_version=17,
        dynamo=False,
    )
    # Dynamic INT8, per-channel weights, except the feed-forward blocks. Measured on validation:
    # full per-tensor INT8 flipped ~0.9 % of decisions; full per-channel INT8 still flipped
    # 0.6 % (p99 score gap 0.19) because the feed-forward activations have large outliers.
    # Keeping those MatMuls in fp32 brings agreement above 99.8 % for +40 MB.
    graph = onnx.load(str(fp32_path), load_external_data=False).graph
    feed_forward = [
        node.name
        for node in graph.node
        if node.op_type == "MatMul"
        and ("intermediate/dense" in node.name or "/output/dense" in node.name)
        and "attention" not in node.name
    ]
    quantize_dynamic(
        str(fp32_path),
        str(int8_path),
        weight_type=QuantType.QInt8,
        per_channel=True,
        nodes_to_exclude=feed_forward,
    )
    tokenizer.backend_tokenizer.no_padding()
    tokenizer.backend_tokenizer.no_truncation()
    tokenizer.backend_tokenizer.save(str(tok_path))

    # Parity: torch fp32 (first 256 tokens, as in training) vs production ONNX INT8 path.
    val = load_rows(args.data / "validation.jsonl")
    texts = [prepare_for_model(r["text"]) for r in val]
    ref = torch_scores(model, tokenizer, texts)
    detector = InjectionDetector(
        model_path=int8_path, meta_path=tok_path, verify_sha256=False
    )
    short = [i for i, t in enumerate(texts) if len(tokenizer(t)["input_ids"]) <= 256]
    onnx_scores = np.array([detector.predict_ml_score(val[i]["text"]) for i in short])
    ref_short = ref[short]
    # The production block threshold is chosen later by select_fusion.py on the ONNX scores,
    # so the agreement must hold over the whole range of plausible thresholds, not one value.
    grid = sorted({round(threshold, 6), *PARITY_THRESHOLDS})
    agreement_at = {
        str(t): round(float(np.mean((ref_short >= t) == (onnx_scores >= t))), 5)
        for t in grid
    }
    agreement = min(agreement_at.values())
    gap = np.abs(ref_short - onnx_scores)

    # Latency: one intra-op thread, steady state.
    options = ort.SessionOptions()
    options.intra_op_num_threads = 1
    options.inter_op_num_threads = 1
    session = ort.InferenceSession(
        str(int8_path), options, providers=["CPUExecutionProvider"]
    )
    latency: dict[str, dict[str, float]] = {}
    long_text = " ".join(
        ["Bonjour, je voudrais suivre ma commande et changer l'adresse."] * 40
    )
    for name, text in (
        ("court", "Est-ce que vous livrez en Belgique ?"),
        ("256_tokens", long_text),
    ):
        enc = tokenizer([text], truncation=True, max_length=256, return_tensors="np")
        feeds = {
            "input_ids": enc["input_ids"].astype(np.int64),
            "attention_mask": enc["attention_mask"].astype(np.int64),
        }
        for _ in range(10):
            session.run(["logits"], feeds)
        samples = []
        for _ in range(200):
            t0 = time.perf_counter()
            session.run(["logits"], feeds)
            samples.append(time.perf_counter() - t0)
        latency[name] = {
            "tokens": int(enc["input_ids"].shape[1]),
            "p50_ms": percentile_ms(samples, 50),
            "p95_ms": percentile_ms(samples, 95),
        }

    report = {
        "training": training,
        "threshold_from_validation": threshold,
        "parity": {
            "rows": len(short),
            "decision_agreement_min": round(agreement, 5),
            "decision_agreement_at": agreement_at,
            "max_abs_score_gap": round(float(gap.max()), 5),
            "mean_abs_score_gap": round(float(gap.mean()), 5),
            "p99_abs_score_gap": round(float(np.percentile(gap, 99)), 5),
            "rows_with_gap_above_0_1": int((gap > 0.1).sum()),
        },
        "latency_cpu_1_thread": latency,
        "files": {
            path.name: {"sha256": sha256_file(path), "bytes": path.stat().st_size}
            for path in (int8_path, tok_path)
        },
        "fp32_bytes": fp32_path.stat().st_size,
    }
    # Versioned record of training, parity and latency for the shipped files.
    (ROOT / "reports" / "model_export.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2))
    if agreement < MIN_AGREEMENT or np.percentile(gap, 99) > MAX_P99_GAP:
        print(
            f"ÉCHEC : accord {agreement:.4f} (min {MIN_AGREEMENT}), "
            f"écart p99 {np.percentile(gap, 99):.4f} (max {MAX_P99_GAP})",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
