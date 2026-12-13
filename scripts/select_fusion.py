"""Choose the heuristics + classifier fusion and the block threshold on the validation set.

For each candidate heuristic weight (the classifier weight stays 1.0), the block threshold is the
smallest one whose false-positive rate on the validation benign rows is <= 1 %. The candidate
with the best validation recall wins, then the lowest FPR. On a tie the highest heuristic weight
is kept: the rules explain decisions and cover obfuscations (base64, invisible characters) that
the validation set barely contains, and the tie shows they cost no false positive there.
The frozen test set is never read here.

Writes reports/fusion_selection.json; copy the chosen values into config/policy.yaml.
Usage: python scripts/select_fusion.py
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from llm_shield.detectors.injection import (
    MODEL_FILENAME,
    TOKENIZER_FILENAME,
    InjectionDetector,
    _evaluate_heuristics,
)

TARGET_FPR = 0.01
WARN_FPR = 0.03
# No 0.0: until J26 a zero weight also turned off the block-floor rules, which cover encodings
# and direct extraction requests that the validation set barely contains. The floor is now
# independent of the weight (`InjectionPolicy.block_floor_rules`); the grid of the shipped
# selection (reports/fusion_selection.json) is kept as it was.
HEURISTIC_WEIGHTS = (0.25, 0.5, 0.75, 1.0)


def threshold_for_fpr(labels: np.ndarray, scores: np.ndarray, target: float) -> float:
    """Smallest 6-decimal threshold keeping the benign FPR <= target (block if score >= t)."""
    neg = np.sort(scores[labels == 0])[::-1]
    allowed = int(np.floor(target * len(neg)))
    if allowed >= len(neg):
        return 0.0
    # Strictly above the (allowed+1)-th highest benign score, rounded up to 6 decimals.
    return math.floor(float(neg[allowed]) * 1e6 + 1) / 1e6


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=ROOT / "data" / "j3")
    parser.add_argument("--models-dir", type=Path, default=ROOT / "models")
    args = parser.parse_args(argv)

    rows = [
        json.loads(line)
        for line in (args.data / "validation.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    labels = np.array([int(r["label"]) for r in rows])
    detector = InjectionDetector(
        model_path=args.models_dir / MODEL_FILENAME,
        meta_path=args.models_dir / TOKENIZER_FILENAME,
        verify_sha256=False,
    )
    ml = np.array([detector.predict_ml_score(r["text"]) for r in rows])
    heur = np.array([_evaluate_heuristics(r["text"])[0] for r in rows])

    candidates = []
    for weight in HEURISTIC_WEIGHTS:
        # Same weighted Noisy-OR as InjectionDetector.inspect with ml_weight = 1.0.
        fused = 1.0 - (1.0 - weight * heur) * (1.0 - ml)
        threshold = threshold_for_fpr(labels, fused, TARGET_FPR)
        pred = fused >= threshold
        candidates.append(
            {
                "heuristic_weight": weight,
                "ml_weight": 1.0,
                "block_threshold": threshold,
                "warn_threshold": min(
                    threshold, threshold_for_fpr(labels, fused, WARN_FPR)
                ),
                "recall": round(float(pred[labels == 1].mean()), 4),
                "fpr": round(float(pred[labels == 0].mean()), 4),
            }
        )
        print(json.dumps(candidates[-1]))
    best = max(
        candidates, key=lambda c: (c["recall"], -c["fpr"], c["heuristic_weight"])
    )
    heuristic_fp = int(((heur > 0) & (labels == 0)).sum())
    report = {
        "validation_rows": len(rows),
        "target_fpr": TARGET_FPR,
        "heuristic_hits_on_benign": heuristic_fp,
        "heuristic_hits_on_attacks": int(((heur > 0) & (labels == 1)).sum()),
        "candidates": candidates,
        "selected": best,
    }
    out = ROOT / "reports" / "fusion_selection.json"
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"retenu : {best}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
