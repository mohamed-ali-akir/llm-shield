"""Average the weights of fine-tuned e5 checkpoints that share the same initialisation.

Two one-epoch runs from the same checkpoint on the same data differ by their random order and
dropout; their average ("model soup") is usually as good as the better run and less sensitive to
the draw. The averaged model is scored on the validation set like a training epoch (threshold at
FPR <= 1 %) and written with a training_report.json that scripts/export_onnx.py reads.

Usage:
  python scripts/average_checkpoints.py --checkpoints models/work/v5g models/work/v5i \
      --data data/v5 --out models/work/v5
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

sys.path.insert(0, str(Path(__file__).resolve().parent))

from train_e5 import (
    MAX_LENGTH,
    TARGET_FPR,
    load_rows,
    metrics_at,
    predict,
    prepare_for_model,
    threshold_for_fpr,
)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoints", type=Path, nargs="+", required=True)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--device", default=None)
    args = parser.parse_args(argv)

    torch.set_num_threads(max(1, (torch.get_num_threads() or 2) // 2))
    device = args.device or ("cuda" if torch.cuda.is_available() else "cpu")
    models = [
        AutoModelForSequenceClassification.from_pretrained(c) for c in args.checkpoints
    ]
    states = [m.state_dict() for m in models]
    for state in states[1:]:
        shapes = {k: tuple(v.shape) for k, v in state.items()}
        if shapes != {k: tuple(v.shape) for k, v in states[0].items()}:
            raise SystemExit("checkpoints with different parameters: cannot average")
    merged = models[0]
    averaged = {}
    for key, value in states[0].items():
        if value.is_floating_point():
            averaged[key] = sum(s[key] for s in states) / len(states)
        else:
            averaged[key] = value
    merged.load_state_dict(averaged)
    merged.to(device)
    tokenizer = AutoTokenizer.from_pretrained(args.checkpoints[0])

    val = load_rows(args.data / "validation.jsonl")
    texts = [prepare_for_model(r["text"]) for r in val]
    labels = np.array([int(r["label"]) for r in val])
    scores = predict(merged, tokenizer, texts, device)
    threshold = threshold_for_fpr(labels, scores, TARGET_FPR)
    selected = {"epoch": 1, **metrics_at(labels, scores, threshold)}

    args.out.mkdir(parents=True, exist_ok=True)
    merged.save_pretrained(args.out)
    tokenizer.save_pretrained(args.out)
    np.save(args.out / "val_scores.npy", scores)
    sources = [
        json.loads((c / "training_report.json").read_text(encoding="utf-8"))
        for c in args.checkpoints
    ]
    report = {
        "averaged_from": [str(c) for c in args.checkpoints],
        "sources_selected": [s["selected"] for s in sources],
        "sources_data": [s.get("data") for s in sources],
        "init": sources[0].get("init"),
        "data": str(args.data),
        "max_length": MAX_LENGTH,
        "target_fpr": TARGET_FPR,
        "validation_rows": len(val),
        "selected": selected,
    }
    (args.out / "training_report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(selected))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
