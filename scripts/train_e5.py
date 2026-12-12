"""Fine-tune intfloat/multilingual-e5-small as a binary prompt-injection classifier (GPU).

Reads data/j3/train.jsonl and data/j3/validation.jsonl (scripts/build_dataset.py), keeps the
checkpoint with the best validation recall at FPR <= 1 %, and picks the decision threshold on the
validation set only. The frozen test set is never read here.

``--init`` starts from another checkpoint than the base model (v5: the fp32 v4 checkpoint, further
trained on data/v5 from scripts/build_j25_data.py). Training uses the GPU when there is one and at
most half of the CPU cores.

Usage (training venv): python scripts/train_e5.py [--epochs 3] [--out models/work/e5-ft]
    [--init models/work/v4c] [--data data/v5] [--lr 3e-5]
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
import torch
from torch.utils.data import DataLoader
from transformers import AutoModelForSequenceClassification, AutoTokenizer

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from llm_shield.detectors.injection import prepare_for_model

BASE_MODEL = "intfloat/multilingual-e5-small"
MAX_LENGTH = 256
TARGET_FPR = 0.01


def load_rows(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line
    ]


def roc_auc(labels: np.ndarray, scores: np.ndarray) -> float:
    order = np.argsort(scores, kind="mergesort")
    ranks = np.empty(len(scores))
    ranks[order] = np.arange(1, len(scores) + 1)
    # Average ranks for ties.
    for value in np.unique(scores):
        mask = scores == value
        if mask.sum() > 1:
            ranks[mask] = ranks[mask].mean()
    pos = labels == 1
    n_pos, n_neg = int(pos.sum()), int((~pos).sum())
    return float((ranks[pos].sum() - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg))


def threshold_for_fpr(
    labels: np.ndarray, scores: np.ndarray, target_fpr: float
) -> float:
    """Smallest threshold whose FPR on the benign rows stays <= target_fpr."""
    neg = np.sort(scores[labels == 0])[::-1]
    allowed = int(np.floor(target_fpr * len(neg)))
    # Block when score >= threshold: put the threshold just above the (allowed+1)-th benign score.
    return float(np.nextafter(neg[allowed], 1.0)) if allowed < len(neg) else 0.0


def metrics_at(
    labels: np.ndarray, scores: np.ndarray, threshold: float
) -> dict[str, float]:
    pred = scores >= threshold
    tp = int((pred & (labels == 1)).sum())
    fp = int((pred & (labels == 0)).sum())
    fn = int((~pred & (labels == 1)).sum())
    tn = int((~pred & (labels == 0)).sum())
    return {
        "threshold": threshold,
        "recall": tp / max(1, tp + fn),
        "precision": tp / max(1, tp + fp),
        "fpr": fp / max(1, fp + tn),
        "roc_auc": roc_auc(labels, scores),
    }


def predict(
    model: Any, tokenizer: Any, texts: list[str], device: str, bs: int = 128
) -> np.ndarray:
    with torch.no_grad():
        return _predict(model, tokenizer, texts, device, bs)


def _predict(
    model: Any, tokenizer: Any, texts: list[str], device: str, bs: int
) -> np.ndarray:
    model.eval()
    out: list[np.ndarray] = []
    order = np.argsort([len(t) for t in texts])
    for start in range(0, len(texts), bs):
        idx = order[start : start + bs]
        enc = tokenizer(
            [texts[i] for i in idx],
            truncation=True,
            max_length=MAX_LENGTH,
            padding=True,
            return_tensors="pt",
        ).to(device)
        with torch.autocast(
            device_type="cuda", dtype=torch.float16, enabled=device == "cuda"
        ):
            logits = model(**enc).logits.float()
        out.append(torch.softmax(logits, dim=-1)[:, 1].cpu().numpy())
    scores = np.empty(len(texts))
    scores[order] = np.concatenate(out)
    return scores


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=ROOT / "data" / "j3")
    parser.add_argument("--out", type=Path, default=ROOT / "models" / "work" / "e5-ft")
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--lr", type=float, default=3e-5)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--init", default=BASE_MODEL, help="checkpoint de départ")
    parser.add_argument(
        "--device", default=None, help="cuda ou cpu (défaut : cuda si dispo)"
    )
    args = parser.parse_args(argv)

    torch.set_num_threads(max(1, (os.cpu_count() or 2) // 2))
    random.seed(args.seed)
    np.random.seed(args.seed)
    torch.manual_seed(args.seed)
    device = args.device or ("cuda" if torch.cuda.is_available() else "cpu")
    name = torch.cuda.get_device_name(0) if device == "cuda" else "CPU"
    print(f"appareil : {device} ({name})")

    train = load_rows(args.data / "train.jsonl")
    val = load_rows(args.data / "validation.jsonl")
    train_texts = [prepare_for_model(r["text"]) for r in train]
    train_labels = [int(r["label"]) for r in train]
    val_texts = [prepare_for_model(r["text"]) for r in val]
    val_labels = np.array([int(r["label"]) for r in val])

    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.init, num_labels=2
    ).to(device)

    def collate(batch: list[tuple[str, int]]) -> dict[str, torch.Tensor]:
        enc = tokenizer(
            [b[0] for b in batch],
            truncation=True,
            max_length=MAX_LENGTH,
            padding=True,
            return_tensors="pt",
        )
        enc["labels"] = torch.tensor([b[1] for b in batch])
        return dict(enc)

    loader = DataLoader(
        list(zip(train_texts, train_labels, strict=True)),
        batch_size=args.batch_size,
        shuffle=True,
        collate_fn=collate,
        generator=torch.Generator().manual_seed(args.seed),
    )
    n_pos = sum(train_labels)
    n_neg = len(train_labels) - n_pos
    # Mild re-weighting of the minority class (square root of the imbalance ratio).
    weights = torch.tensor([1.0, float(np.sqrt(n_neg / max(1, n_pos)))], device=device)
    loss_fn = torch.nn.CrossEntropyLoss(weight=weights)
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    total_steps = args.epochs * len(loader)
    scheduler = torch.optim.lr_scheduler.LambdaLR(
        optimizer,
        lambda step: (
            min(1.0, step / max(1, int(0.06 * total_steps)))
            * max(
                0.0,
                (total_steps - step) / max(1, total_steps - int(0.06 * total_steps)),
            )
        ),
    )
    scaler = torch.amp.GradScaler(enabled=device == "cuda")

    history: list[dict[str, Any]] = []
    best_recall = -1.0
    args.out.mkdir(parents=True, exist_ok=True)
    for epoch in range(1, args.epochs + 1):
        model.train()
        start = time.perf_counter()
        running = 0.0
        for step, batch in enumerate(loader, 1):
            batch = {k: v.to(device) for k, v in batch.items()}
            labels = batch.pop("labels")
            with torch.autocast(
                device_type="cuda", dtype=torch.float16, enabled=device == "cuda"
            ):
                logits = model(**batch).logits
            loss = loss_fn(logits.float(), labels)
            optimizer.zero_grad(set_to_none=True)
            scaler.scale(loss).backward()
            scaler.unscale_(optimizer)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(optimizer)
            scaler.update()
            scheduler.step()
            running += float(loss)
            if step % 200 == 0:
                print(
                    f"  époque {epoch} pas {step}/{len(loader)} perte {running / step:.4f}"
                )
        scores = predict(model, tokenizer, val_texts, device)
        threshold = threshold_for_fpr(val_labels, scores, TARGET_FPR)
        row = {
            "epoch": epoch,
            "train_loss": running / len(loader),
            "seconds": round(time.perf_counter() - start, 1),
            **metrics_at(val_labels, scores, threshold),
        }
        history.append(row)
        print(json.dumps(row))
        if row["recall"] > best_recall:
            best_recall = row["recall"]
            model.save_pretrained(args.out)
            tokenizer.save_pretrained(args.out)
            np.save(args.out / "val_scores.npy", scores)
            best = row

    (args.out / "training_report.json").write_text(
        json.dumps(
            {
                "base_model": BASE_MODEL,
                "init": str(args.init),
                "data": str(args.data),
                "max_length": MAX_LENGTH,
                "target_fpr": TARGET_FPR,
                "train_rows": len(train),
                "validation_rows": len(val),
                "hyperparameters": {
                    "epochs": args.epochs,
                    "lr": args.lr,
                    "batch_size": args.batch_size,
                    "seed": args.seed,
                    "class_weights": weights.tolist(),
                },
                "history": history,
                "selected": best,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"modèle retenu : époque {best['epoch']}, seuil {best['threshold']:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
