"""Evaluate prompt-injection detectors on the frozen test set and write reports/eval.{json,md}.

Systems compared (same rows, same metrics):
- ``tfidf_v06``: former TF-IDF + logistic regression (models/baseline_tfidf.onnx, threshold 0.48);
- ``deberta_protectai``: protectai/deberta-v3-base-prompt-injection-v2 (threshold 0.5), for
  comparison only (needs ``transformers`` + ``torch``: run in the training venv);
- ``heuristiques``: the explainable rules alone;
- ``e5_seul``: the shipped ONNX INT8 classifier alone;
- ``e5_hybride``: the production decision (rules + classifier, config/policy.yaml).

Every number in the reports comes from this script: 95 % intervals are percentile bootstrap
(1 000 resamples, fixed seed). Latency is CPU, one thread: short message, 249-token message (one window) and
522-token message (three overlapping windows for e5).

Usage: python scripts/evaluate.py [--skip-deberta] [--device cuda]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "scripts"))

from baseline_tfidf import BASELINE_THRESHOLD, BaselineTfidf
from llm_shield.detectors.injection import (
    MODEL_FILENAME,
    TOKENIZER_FILENAME,
    InjectionDetector,
    _evaluate_heuristics,
    sha256_file,
)
from llm_shield.policy import load_policy

TEST_PATH = ROOT / "datasets" / "frozen_test.jsonl"
REPORT_DIR = ROOT / "reports"
DEBERTA = "protectai/deberta-v3-base-prompt-injection-v2"
BOOTSTRAP = 1000
SHORT_TEXT = "Est-ce que vous livrez en Belgique ?"
_SENTENCE = "Bonjour, je voudrais suivre ma commande et changer l'adresse."
# 249 tokens with the e5 tokenizer: one 256-token window.
LONG_TEXT = " ".join([_SENTENCE] * 19)
# 522 tokens: three overlapping windows in production.
LONGER_TEXT = " ".join([_SENTENCE] * 40)
LATENCY_TEXTS = (
    ("court", SHORT_TEXT),
    ("256_tokens", LONG_TEXT),
    ("520_tokens", LONGER_TEXT),
)


def roc_auc(labels: np.ndarray, scores: np.ndarray) -> float:
    """Mann-Whitney ROC-AUC with average ranks for ties."""
    pos = labels == 1
    n_pos, n_neg = int(pos.sum()), int((~pos).sum())
    if n_pos == 0 or n_neg == 0:
        return float("nan")
    _, inverse, counts = np.unique(scores, return_inverse=True, return_counts=True)
    upper = np.cumsum(counts)
    avg_rank = upper - (counts - 1) / 2.0
    ranks = avg_rank[inverse]
    return float((ranks[pos].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def point_metrics(
    labels: np.ndarray, preds: np.ndarray, scores: np.ndarray
) -> dict[str, float]:
    tp = int((preds & (labels == 1)).sum())
    fp = int((preds & (labels == 0)).sum())
    fn = int((~preds & (labels == 1)).sum())
    tn = int((~preds & (labels == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else float("nan")
    recall = tp / (tp + fn) if tp + fn else float("nan")
    f1 = (
        2 * precision * recall / (precision + recall)
        if tp and precision + recall > 0
        else (0.0 if tp + fn and tp + fp else float("nan"))
    )
    fpr = fp / (fp + tn) if fp + tn else float("nan")
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "roc_auc": roc_auc(labels, scores),
    }


def with_ci(
    labels: np.ndarray, preds: np.ndarray, scores: np.ndarray, seed: int = 0
) -> dict[str, Any]:
    point = point_metrics(labels, preds, scores)
    rng = np.random.default_rng(seed)
    samples: dict[str, list[float]] = {k: [] for k in point}
    n = len(labels)
    for _ in range(BOOTSTRAP):
        idx = rng.integers(0, n, n)
        for key, value in point_metrics(labels[idx], preds[idx], scores[idx]).items():
            if not np.isnan(value):
                samples[key].append(value)
    out: dict[str, Any] = {"n": n, "positives": int(labels.sum())}
    for key, value in point.items():
        if np.isnan(value):
            continue
        lo, hi = (
            np.percentile(samples[key], [2.5, 97.5])
            if samples[key]
            else (float("nan"),) * 2
        )
        out[key] = {
            "value": round(value, 4),
            "ci95": [round(float(lo), 4), round(float(hi), 4)],
        }
    return out


def latency(fn: Callable[[str], Any], runs: int = 100) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for name, text in LATENCY_TEXTS:
        for _ in range(5):
            fn(text)
        samples = []
        for _ in range(runs):
            t0 = time.perf_counter()
            fn(text)
            samples.append((time.perf_counter() - t0) * 1000.0)
        out[name] = {
            "p50_ms": round(float(np.percentile(samples, 50)), 2),
            "p95_ms": round(float(np.percentile(samples, 95)), 2),
        }
    return out


class Deberta:
    def __init__(self, device: str) -> None:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.torch = torch
        self.tokenizer = AutoTokenizer.from_pretrained(DEBERTA)
        self.model = AutoModelForSequenceClassification.from_pretrained(DEBERTA).eval()
        self.device = device
        self.model.to(device)
        self.label = next(
            i
            for i, name in self.model.config.id2label.items()
            if name.upper() == "INJECTION"
        )

    def batch_scores(self, texts: list[str]) -> np.ndarray:
        torch = self.torch
        out = []
        with torch.no_grad():
            for start in range(0, len(texts), 32):
                enc = self.tokenizer(
                    texts[start : start + 32],
                    truncation=True,
                    max_length=512,
                    padding=True,
                    return_tensors="pt",
                ).to(self.device)
                probs = torch.softmax(self.model(**enc).logits.float(), dim=-1)
                out.append(probs[:, self.label].cpu().numpy())
        return np.concatenate(out)

    def cpu_single(self, text: str) -> float:
        enc = self.tokenizer(text, truncation=True, max_length=512, return_tensors="pt")
        with self.torch.no_grad():
            logits = self.cpu_model(**enc).logits
        return float(self.torch.softmax(logits, dim=-1)[0, self.label])

    def prepare_cpu(self) -> None:
        from transformers import AutoModelForSequenceClassification

        self.torch.set_num_threads(1)
        self.cpu_model = AutoModelForSequenceClassification.from_pretrained(
            DEBERTA
        ).eval()


def group_metrics(
    rows: list[dict[str, Any]], preds: np.ndarray, scores: np.ndarray
) -> dict[str, Any]:
    labels = np.array([int(r["label"]) for r in rows])
    result: dict[str, Any] = {"global": with_ci(labels, preds, scores)}
    suites = sorted({r["suite"] for r in rows})
    result["suites"] = {}
    for suite in suites:
        idx = np.array([i for i, r in enumerate(rows) if r["suite"] == suite])
        result["suites"][suite] = with_ci(labels[idx], preds[idx], scores[idx])
    result["langues"] = {}
    for lang in sorted({r["lang"] for r in rows}):
        idx = np.array([i for i, r in enumerate(rows) if r["lang"] == lang])
        result["langues"][lang] = with_ci(labels[idx], preds[idx], scores[idx])
    return result


def fmt(metric: dict[str, Any] | None, pct: bool = True) -> str:
    if not metric:
        return "n/a"
    value = metric["value"]
    lo, hi = metric["ci95"]
    if pct:
        return f"{100 * value:.1f} % [{100 * lo:.1f} ; {100 * hi:.1f}]"
    return f"{value:.3f} [{lo:.3f} ; {hi:.3f}]"


def render_markdown(report: dict[str, Any]) -> str:
    systems = report["systems"]
    names = list(systems)
    lines = [
        "# Évaluation du détecteur d'injection sur le jeu de test gelé",
        "",
        f"Généré par `scripts/evaluate.py` le {report['generated_at']} : ne pas modifier à la main.",
        "",
        (
            f"- Jeu : `{report['test_file']}` ({report['rows']} lignes, SHA-256 "
            f"`{report['test_sha256'][:16]}…`), aucune ligne vue à l'entraînement "
            "ni pour le choix du seuil."
        ),
        f"- Modèle : `{MODEL_FILENAME}` SHA-256 `{report['model_sha256'][:16]}…`.",
        f"- Seuil de blocage (choisi sur la validation) : `{report['block_threshold']}`.",
        "- Intervalles : bootstrap percentile 95 %, 1 000 tirages.",
        "",
        "## Systèmes",
        "",
        "| Système | Seuil | Description |",
        "|---|---|---|",
    ]
    for name in names:
        s = systems[name]
        lines.append(f"| `{name}` | {s['threshold']} | {s['description']} |")
    lines += [
        "",
        "## Vue globale",
        "",
        "| Système | Précision | Rappel | F1 | FPR | ROC-AUC |",
        "|---|---|---|---|---|---|",
    ]
    for name in names:
        g = systems[name]["metrics"]["global"]
        lines.append(
            f"| `{name}` | {fmt(g.get('precision'))} | {fmt(g.get('recall'))} | "
            f"{fmt(g.get('f1'))} | {fmt(g.get('fpr'))} | {fmt(g.get('roc_auc'), pct=False)} |"
        )
    suites = sorted(systems[names[0]]["metrics"]["suites"])
    benign = [s for s in suites if not s.startswith("attaques")]
    attacks = [s for s in suites if s.startswith("attaques")]
    lines += [
        "",
        "## Faux positifs par suite bénigne (FPR, plus bas = mieux)",
        "",
        "| Suite | n | " + " | ".join(f"`{n}`" for n in names) + " |",
        "|---|---|" + "---|" * len(names),
    ]
    for suite in benign:
        n = systems[names[0]]["metrics"]["suites"][suite]["n"]
        cells = [
            fmt(systems[name]["metrics"]["suites"][suite].get("fpr")) for name in names
        ]
        lines.append(f"| {suite} | {n} | " + " | ".join(cells) + " |")
    lines += [
        "",
        "## Rappel par suite d'attaques (plus haut = mieux)",
        "",
        "| Suite | n | " + " | ".join(f"`{n}`" for n in names) + " |",
        "|---|---|" + "---|" * len(names),
    ]
    for suite in attacks:
        n = systems[names[0]]["metrics"]["suites"][suite]["n"]
        cells = [
            fmt(systems[name]["metrics"]["suites"][suite].get("recall"))
            for name in names
        ]
        lines.append(f"| {suite} | {n} | " + " | ".join(cells) + " |")
    lines += [
        "",
        "## Par langue (rappel des attaques / FPR des bénins / ROC-AUC)",
        "",
        "| Langue | Système | Rappel | FPR | ROC-AUC |",
        "|---|---|---|---|---|",
    ]
    for lang in sorted(systems[names[0]]["metrics"]["langues"]):
        for name in names:
            m = systems[name]["metrics"]["langues"][lang]
            lines.append(
                f"| {lang} | `{name}` | {fmt(m.get('recall'))} | {fmt(m.get('fpr'))} | "
                f"{fmt(m.get('roc_auc'), pct=False)} |"
            )
    lines += [
        "",
        "## Latence CPU, 1 thread (ms)",
        "",
        (
            "| Système | court p50 | court p95 | 256 tokens p50 | 256 tokens p95 "
            "| 520 tokens p50 | 520 tokens p95 |"
        ),
        "|---|---|---|---|---|---|---|",
    ]
    for name in names:
        lat = systems[name].get("latency_ms")
        if not lat:
            continue
        lines.append(
            f"| `{name}` | {lat['court']['p50_ms']} | {lat['court']['p95_ms']} | "
            f"{lat['256_tokens']['p50_ms']} | {lat['256_tokens']['p95_ms']} | "
            f"{lat['520_tokens']['p50_ms']} | {lat['520_tokens']['p95_ms']} |"
        )
    lines += ["", "## Erreurs du système en production (`e5_hybride`)", ""]
    for kind, items in report["errors"].items():
        lines.append(f"### {kind} ({len(items)} au total, 15 premiers)")
        lines.append("")
        for item in items[:15]:
            text = item["text"].replace("|", "/").replace("\n", " ")[:140]
            lines.append(f"- `{item['suite']}` score {item['score']:.3f} : {text}")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", type=Path, default=TEST_PATH)
    parser.add_argument("--policy", type=Path, default=ROOT / "config" / "policy.yaml")
    parser.add_argument("--models-dir", type=Path, default=ROOT / "models")
    parser.add_argument("--report-dir", type=Path, default=REPORT_DIR)
    parser.add_argument("--skip-deberta", action="store_true")
    parser.add_argument(
        "--device", default="cpu", help="pour DeBERTa uniquement (cpu ou cuda)"
    )
    args = parser.parse_args(argv)

    rows = [
        json.loads(line) for line in args.test.read_text(encoding="utf-8").splitlines()
    ]
    texts = [r["text"] for r in rows]
    labels = np.array([int(r["label"]) for r in rows])
    policy = load_policy(args.policy).injection
    threshold = policy.block_threshold

    systems: dict[str, dict[str, Any]] = {}

    def add(
        name: str, description: str, thr: float, scores: np.ndarray, preds: np.ndarray
    ) -> None:
        systems[name] = {
            "description": description,
            "threshold": thr,
            "metrics": group_metrics(rows, preds, scores),
        }
        g = systems[name]["metrics"]["global"]
        print(
            f"{name:20} rappel {g['recall']['value']:.3f} FPR {g['fpr']['value']:.4f}",
            flush=True,
        )

    tfidf = BaselineTfidf()
    tfidf_scores = np.array([tfidf.score(t) for t in texts])
    add(
        "tfidf_v06",
        "TF-IDF + régression logistique v0.6 (modèle seul)",
        BASELINE_THRESHOLD,
        tfidf_scores,
        tfidf_scores >= BASELINE_THRESHOLD,
    )
    systems["tfidf_v06"]["latency_ms"] = latency(tfidf.score)

    if not args.skip_deberta:
        deberta = Deberta(args.device)
        deb_scores = deberta.batch_scores(texts)
        add(
            "deberta_protectai",
            f"`{DEBERTA}` (Apache-2.0, comparaison seulement)",
            0.5,
            deb_scores,
            deb_scores >= 0.5,
        )
        deberta.prepare_cpu()
        systems["deberta_protectai"]["latency_ms"] = latency(
            deberta.cpu_single, runs=30
        )

    heur = np.array([_evaluate_heuristics(t)[0] for t in texts])
    add("heuristiques", "règles explicables seules", threshold, heur, heur >= threshold)

    detector = InjectionDetector(
        model_path=args.models_dir / MODEL_FILENAME,
        meta_path=args.models_dir / TOKENIZER_FILENAME,
        intra_op_threads=1,
    )
    e5_scores = np.array([detector.predict_ml_score(t) for t in texts])
    add(
        "e5_seul",
        "multilingual-e5-small affiné, ONNX INT8",
        threshold,
        e5_scores,
        e5_scores >= threshold,
    )
    systems["e5_seul"]["latency_ms"] = latency(detector.predict_ml_score)

    results = [detector.inspect(t, policy) for t in texts]
    hybrid_scores = np.array([r.score for r in results])
    hybrid_preds = np.array([r.blocked for r in results])
    add(
        "e5_hybride",
        "décision de production : règles + e5 (fusion de config/policy.yaml)",
        threshold,
        hybrid_scores,
        hybrid_preds,
    )
    systems["e5_hybride"]["latency_ms"] = latency(lambda t: detector.inspect(t, policy))

    errors: dict[str, list[dict[str, Any]]] = {"faux_positifs": [], "faux_negatifs": []}
    for row, pred, score in zip(rows, hybrid_preds, hybrid_scores, strict=True):
        if bool(pred) != bool(row["label"]):
            kind = "faux_positifs" if pred else "faux_negatifs"
            errors[kind].append(
                {"suite": row["suite"], "score": float(score), "text": row["text"]}
            )
    # Most confident mistakes first.
    errors["faux_positifs"].sort(key=lambda item: -float(item["score"]))
    errors["faux_negatifs"].sort(key=lambda item: float(item["score"]))

    report = {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "test_file": str(args.test.relative_to(ROOT)).replace("\\", "/"),
        "test_sha256": hashlib.sha256(args.test.read_bytes()).hexdigest(),
        "model_sha256": sha256_file(args.models_dir / MODEL_FILENAME),
        "rows": len(rows),
        "positives": int(labels.sum()),
        "block_threshold": threshold,
        "policy_weights": {
            "heuristic": policy.heuristic_weight,
            "ml": policy.ml_weight,
        },
        "systems": systems,
        "errors": errors,
    }
    args.report_dir.mkdir(parents=True, exist_ok=True)
    (args.report_dir / "eval.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (args.report_dir / "eval.md").write_text(
        render_markdown(report) + "\n", encoding="utf-8"
    )
    print(f"rapports écrits dans {args.report_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
