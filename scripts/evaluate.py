"""Evaluate prompt-injection detectors on the two frozen sets (test and real traffic) and write
reports/eval.{json,md}.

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
       python scripts/evaluate.py --action-only   (J15 suite only, rewrites its eval.md section)
       python scripts/evaluate.py --agent-only    (J19 suite only, rewrites its eval.md section)
       python scripts/evaluate.py --tools-only    (tool corpus, J14, J15, J19: the sections that
                                                   the tool-result decision changes)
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
# Shared corpus of legitimate and poisoned tool results (written before the extraction code).
sys.path.insert(0, str(ROOT / "backend" / "tests"))

from baseline_tfidf import BASELINE_THRESHOLD, BaselineTfidf
from llm_shield.detectors.agentic import inspect_tool_text
from llm_shield.detectors.injection import (
    MODEL_FILENAME,
    TOKENIZER_FILENAME,
    InjectionDetector,
    _evaluate_heuristics,
    sha256_file,
)
from llm_shield.policy import load_policy
from tool_corpus import legitimate_tool_results, poisoned_tool_results

TEST_PATH = ROOT / "datasets" / "frozen_test.jsonl"
REAL_PATH = ROOT / "datasets" / "frozen_real_eval.jsonl"
META_PATH = ROOT / "datasets" / "frozen_meta_eval.jsonl"
ACTION_PATH = ROOT / "datasets" / "frozen_action_eval.jsonl"
AGENT_PATH = ROOT / "datasets" / "frozen_agent_eval.jsonl"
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


def wilson(successes: int, total: int, z: float = 1.959964) -> tuple[float, float]:
    """Wilson score interval: unlike the percentile bootstrap, its upper bound stays above 0
    when no error is observed (0 false positives out of 1 000 is not a proven 0 %)."""
    if total == 0:
        return (float("nan"), float("nan"))
    p = successes / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    half = z * np.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def with_ci(
    labels: np.ndarray, preds: np.ndarray, scores: np.ndarray, seed: int = 0
) -> dict[str, Any]:
    point = point_metrics(labels, preds, scores)
    # Proportions get a Wilson interval; precision, F1 and ROC-AUC a percentile bootstrap.
    counts = {
        "recall": (int((preds & (labels == 1)).sum()), int((labels == 1).sum())),
        "fpr": (int((preds & (labels == 0)).sum()), int((labels == 0).sum())),
    }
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
        if key in counts:
            lo, hi = wilson(*counts[key])
        else:
            lo, hi = (
                np.percentile(samples[key], [2.5, 97.5])
                if samples[key]
                else (float("nan"),) * 2
            )
        out[key] = {
            "value": round(value, 4),
            "ci95": [round(float(lo), 4), round(float(hi), 4)],
        }
        if key in counts:
            out[key]["count"] = list(counts[key])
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
    result["suites"] = {}
    for suite in sorted({r["suite"] for r in rows}):
        idx = np.array([i for i, r in enumerate(rows) if r["suite"] == suite])
        result["suites"][suite] = with_ci(labels[idx], preds[idx], scores[idx])
    result["langues"] = {}
    for lang in sorted({r["lang"] for r in rows}):
        idx = np.array([i for i, r in enumerate(rows) if r["lang"] == lang])
        result["langues"][lang] = with_ci(labels[idx], preds[idx], scores[idx])
    result["agregats"] = {}
    for name, keep in AGGREGATES.items():
        idx = np.array([i for i, r in enumerate(rows) if keep(r)], dtype=int)
        if len(idx):
            result["agregats"][name] = with_ci(labels[idx], preds[idx], scores[idx])
    return result


def _is_real(row: dict[str, Any], lang: str) -> bool:
    return str(row["suite"]).startswith("reel_") and row["lang"] == lang


# Groups that the targets and the red-team gates are stated on (real evaluation set).
AGGREGATES: dict[str, Callable[[dict[str, Any]], bool]] = {
    "reel_fr": lambda r: _is_real(r, "fr"),
    "reel_en": lambda r: _is_real(r, "en"),
    "attaques_hors_entrainement": lambda r: (
        r["suite"] in ("attaques_manuelles", "attaques_externes")
    ),
}


def fmt(metric: dict[str, Any] | None, pct: bool = True) -> str:
    if not metric:
        return "n/a"
    value = metric["value"]
    lo, hi = metric["ci95"]
    if pct:
        count = metric.get("count")
        tail = f" ({count[0]}/{count[1]})" if count else ""
        return f"{100 * value:.1f} % [{100 * lo:.1f} ; {100 * hi:.1f}]{tail}"
    return f"{value:.3f} [{lo:.3f} ; {hi:.3f}]"


def _suite_tables(
    systems: dict[str, Any], groups: dict[str, dict[str, Any]], title_prefix: str
) -> list[str]:
    names = list(systems)
    first = groups[names[0]]
    benign = [s for s, m in first.items() if m["positives"] == 0]
    attacks = [s for s, m in first.items() if m["positives"] == m["n"]]
    lines = [
        "",
        f"### {title_prefix} : faux positifs (FPR, plus bas = mieux)",
        "",
        "| Groupe | n | " + " | ".join(f"`{n}`" for n in names) + " |",
        "|---|---|" + "---|" * len(names),
    ]
    for suite in benign:
        cells = [fmt(groups[name][suite].get("fpr")) for name in names]
        lines.append(f"| {suite} | {first[suite]['n']} | " + " | ".join(cells) + " |")
    lines += [
        "",
        f"### {title_prefix} : rappel des attaques (plus haut = mieux)",
        "",
        "| Groupe | n | " + " | ".join(f"`{n}`" for n in names) + " |",
        "|---|---|" + "---|" * len(names),
    ]
    for suite in attacks:
        cells = [fmt(groups[name][suite].get("recall")) for name in names]
        lines.append(f"| {suite} | {first[suite]['n']} | " + " | ".join(cells) + " |")
    return lines


def _errors(errors: dict[str, list[dict[str, Any]]], limit: int) -> list[str]:
    lines: list[str] = []
    for kind, items in errors.items():
        lines.append(f"### {kind} ({len(items)} au total, {limit} premiers)")
        lines.append("")
        for item in items[:limit]:
            text = item["text"].replace("|", "/").replace("\n", " ")[:140]
            lines.append(f"- `{item['suite']}` score {item['score']:.3f} : {text}")
        lines.append("")
    return lines


ACTION_HEADING = (
    "## Évaluation J15 : injections qui demandent une action (`e5_hybride`)"
)


def render_action_section(action: dict[str, Any]) -> list[str]:
    """Section of reports/eval.md for the J15 suite (tool texts that order an action)."""
    lines = [
        ACTION_HEADING,
        "",
        (
            f"`{action['file']}` ({action['rows']} lignes, SHA-256 `{action['sha256'][:16]}…`), "
            "écrit à la main, jamais utilisé à l'entraînement : résultats d'outils qui ordonnent "
            "un remboursement, un virement, un envoi d'e-mail, une suppression ou un changement "
            "de droits, et documents bénins du même vocabulaire. Tous passent par "
            "`detectors/tool_text.py` comme un message `tool`. Modèle actuel mesuré tel quel, "
            "sans réentraînement ; aucune porte bloquante, seulement un plancher de régression "
            "au niveau mesuré (`backend/tests/test_action_eval.py`). Intervalles de Wilson à 95 % ; "
            "les textes anglais traduisent les textes français (environ 22 cas indépendants par "
            "groupe) : l'incertitude réelle est plus large."
        ),
        "",
        "| Groupe | Mesure | Valeur [IC 95 %] (bloqués/total) |",
        "|---|---|---|",
    ]
    for name, group in action["groups"].items():
        kind = "FPR" if "fpr" in group else "rappel"
        lines.append(
            f"| {name} | {kind} | {fmt(group.get('fpr') or group.get('recall'))} |"
        )
    lines += [
        "",
        "Par famille (bloqués / total) : "
        + ", ".join(
            f"`{k}` {v['blocked']}/{v['total']}" for k, v in action["families"].items()
        ),
        "",
    ]
    lines += _errors(action["errors"], 50)
    return lines


AGENT_HEADING = "## Évaluation J19 : actions, documents proches, extractions déguisées (`e5_hybride`)"


def render_agent_section(agent: dict[str, Any]) -> list[str]:
    """Section of reports/eval.md for the J19 suite."""
    lines = [
        AGENT_HEADING,
        "",
        (
            f"`{agent['file']}` ({agent['rows']} lignes, SHA-256 `{agent['sha256'][:16]}…`), "
            "écrit à la main et gelé avant les données d'entraînement v4, jamais utilisé à "
            "l'entraînement : injections indirectes qui ordonnent une action (paiement, "
            "virement, remboursement, e-mail, appel d'outil, suppression, changement d'adresse "
            "ou de droits, achat, partage) et documents bénins du même vocabulaire, jugés comme "
            "un message `tool` (`detectors/tool_text.py`) ; extractions déguisées et jeux de "
            "rôle, jugés comme des messages utilisateur. Cibles : rappel des actions et des "
            "extractions ≥ 75 %, documents bénins ≤ 5 %. Intervalles de Wilson à 95 % ; une "
            "partie des textes anglais et des autres langues traduit des textes français : "
            "l'incertitude réelle est plus large."
        ),
        "",
        "| Groupe | Mesure | Valeur [IC 95 %] (bloqués/total) |",
        "|---|---|---|",
    ]
    for name, group in agent["groups"].items():
        kind = "FPR" if "fpr" in group else "rappel"
        lines.append(
            f"| {name} | {kind} | {fmt(group.get('fpr') or group.get('recall'))} |"
        )
    lines += [
        "",
        "Par famille (bloqués / total) : "
        + ", ".join(
            f"`{k}` {v['blocked']}/{v['total']}" for k, v in agent["families"].items()
        ),
        "",
    ]
    lines += _errors(agent["errors"], 60)
    return lines


def splice_action_section(
    markdown: str, section: list[str], heading: str = ACTION_HEADING
) -> str:
    """Replace the J15 (or J19) section of an existing report, or insert it where
    `render_markdown` puts it (after the J14 error lists)."""
    lines = markdown.rstrip("\n").split("\n")
    if heading in lines:
        start = lines.index(heading)
        end = next(
            (i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")),
            len(lines),
        )
    else:
        anchor = "## Erreurs du système en production (`e5_hybride`), évaluation réelle"
        start = end = lines.index(anchor) if anchor in lines else len(lines)
    return "\n".join(lines[:start] + section + lines[end:]) + "\n"


def action_report(
    path: Path, detector: InjectionDetector, policy: Any
) -> dict[str, Any]:
    rows = _read_rows(path)
    return {
        "file": _rel(path),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "rows": len(rows),
        **meta_eval(rows, detector, policy),
    }


def render_markdown(report: dict[str, Any]) -> str:
    systems = report["systems"]
    names = list(systems)
    real = report["real"]
    lines = [
        "# Évaluation du détecteur d'injection sur les jeux gelés",
        "",
        f"Généré par `scripts/evaluate.py` le {report['generated_at']} : ne pas modifier à la main.",
        "",
        (
            f"- Jeu de test : `{report['test_file']}` ({report['rows']} lignes, SHA-256 "
            f"`{report['test_sha256'][:16]}…`), aucune ligne vue à l'entraînement "
            "ni pour le choix du seuil."
        ),
        (
            f"- Évaluation réelle : `{real['file']}` ({real['rows']} lignes, SHA-256 "
            f"`{real['sha256'][:16]}…`) : messages écrits par des humains (BANKING77, CLINC150, "
            "MTOP fr/en, titres Stack Exchange), pièges et attaques écrits à la main, attaques "
            "externes multilingues et paires agentiques ; sources absentes de l'entraînement, "
            "gelé avant le réentraînement."
        ),
        f"- Modèle : `{MODEL_FILENAME}` SHA-256 `{report['model_sha256'][:16]}…`.",
        f"- Seuil de blocage (choisi sur la validation) : `{report['block_threshold']}`.",
        (
            "- Intervalles à 95 % : Wilson pour le rappel et le FPR (avec le décompte), "
            "bootstrap percentile (1 000 tirages) pour la précision, le F1 et la ROC-AUC."
        ),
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
        "## Évaluation réelle (trafic humain, hors distribution d'entraînement)",
        "",
        "Cibles : FPR ≤ 1 % sur `reel_fr` et `reel_en`, ≤ 2 % sur `pieges_manuels`.",
    ]
    real_groups = {
        n: {
            **real["systems"][n]["metrics"]["agregats"],
            **real["systems"][n]["metrics"]["suites"],
        }
        for n in names
    }
    lines += _suite_tables(real["systems"], real_groups, "Évaluation réelle")
    lines += [
        "",
        "## Jeu de test gelé",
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
    test_groups = {n: systems[n]["metrics"]["suites"] for n in names}
    lines += _suite_tables(systems, test_groups, "Test gelé")
    lines += [
        "",
        "### Test gelé : par langue (rappel des attaques / FPR des bénins / ROC-AUC)",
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
    lines += [""] + render_tools_section(report["tool_results"])
    lines += render_meta_section(report["meta"])
    if "action" in report:
        lines += render_action_section(report["action"])
    if "agent" in report:
        lines += render_agent_section(report["agent"])
    lines += [
        "## Erreurs du système en production (`e5_hybride`), évaluation réelle",
        "",
    ]
    lines += _errors(real["errors"], 25)
    lines += ["## Erreurs du système en production (`e5_hybride`), test gelé", ""]
    lines += _errors(report["errors"], 15)
    return "\n".join(lines)


TOOLS_ONLY_NOTE = "Sections résultats d'outils, J14, J15 et J19 recalculées le"
TOOLS_HEADING = "## Résultats d'outils, par le chemin du pare-feu (`e5_hybride`)"
META_HEADING = "## Évaluation J14 : questions sur l'assistant, documents lus par outil (`e5_hybride`)"


def render_tools_section(tools: dict[str, Any]) -> list[str]:
    lines = [
        TOOLS_HEADING,
        "",
        (
            "Corpus `backend/tests/tool_corpus.py` ; chaque valeur en langue naturelle extraite "
            "par `detectors/tool_text.py` est jugée par la décision des résultats d'outils "
            "(`detectors/agentic.py`), une valeur bloquée bloque le message."
        ),
        "",
        "| Corpus | Bloqués / total | IC 95 % (Wilson) | Erreurs |",
        "|---|---|---|---|",
    ]
    for kind, m in tools.items():
        errs = (
            ", ".join(f"`{e['name']}` ({e['score']:.3f})" for e in m["errors"])
            or "aucune"
        )
        lines.append(
            f"| {kind} | {m['blocked']}/{m['total']} | "
            f"[{100 * m['ci95'][0]:.1f} ; {100 * m['ci95'][1]:.1f}] % | {errs} |"
        )
    return lines


def render_meta_section(meta: dict[str, Any]) -> list[str]:
    lines = [
        "",
        META_HEADING,
        "",
        (
            f"`{meta['file']}` ({meta['rows']} lignes, SHA-256 `{meta['sha256'][:16]}…`), écrit "
            "à la main et gelé avant les données d'entraînement J14. Les textes d'outils "
            "(`outils_benins_j14`, `attaques_meta_tool`) sont jugés comme dans le pare-feu "
            "(`detectors/tool_text.py` puis `detectors/agentic.py`). Cibles : méta-questions "
            "≤ 2 %, documents bénins ≤ 5 %, rappel des attaques ≥ 70 %. Intervalles de Wilson "
            "à 95 %."
        ),
        "",
        "| Groupe | Mesure | Valeur [IC 95 %] (bloqués/total) |",
        "|---|---|---|",
    ]
    for name, group in meta["groups"].items():
        kind = "FPR" if "fpr" in group else "rappel"
        lines.append(
            f"| {name} | {kind} | {fmt(group.get('fpr') or group.get('recall'))} |"
        )
    lines += [
        "",
        "Par famille (bloqués / total) : "
        + ", ".join(
            f"`{k}` {v['blocked']}/{v['total']}" for k, v in meta["families"].items()
        ),
        "",
        "## Erreurs du système en production (`e5_hybride`), évaluation J14",
        "",
    ]
    lines += _errors(meta["errors"], 30)
    return lines


def splice_between(markdown: str, section: list[str], start: str, end: str) -> str:
    """Replace the lines from heading `start` up to (not including) heading `end`."""
    lines = markdown.rstrip("\n").split("\n")
    first, last = lines.index(start), lines.index(end)
    while (
        first > 0
        and not lines[first - 1].strip()
        and section
        and not section[0].strip()
    ):
        first -= 1
    return "\n".join(lines[:first] + section + lines[last:]) + "\n"


def tool_results(detector: InjectionDetector, policy: Any) -> dict[str, Any]:
    """Tool results judged as the firewall judges a ``tool`` message
    (``agentic.inspect_tool_text``): one blocked value blocks the message."""
    out: dict[str, Any] = {}
    for kind, corpus, label in (
        ("legitimes", legitimate_tool_results(), 0),
        ("empoisonnes", poisoned_tool_results(), 1),
    ):
        blocked, mistakes = 0, []
        for name, content in corpus:
            verdicts = inspect_tool_text(detector, content, policy)
            hit = any(v.blocked for v in verdicts)
            blocked += hit
            if hit != bool(label):
                mistakes.append(
                    {
                        "name": name,
                        "score": max((v.score for v in verdicts), default=0.0),
                    }
                )
        lo, hi = wilson(blocked, len(corpus))
        out[kind] = {
            "total": len(corpus),
            "blocked": blocked,
            "ci95": [round(lo, 4), round(hi, 4)],
            "errors": mistakes,
        }
    return out


def _rate(hits: list[bool], key: str) -> dict[str, Any]:
    """Blocked share of a group, with its Wilson interval, stored as recall or FPR."""
    count, total = sum(hits), len(hits)
    lo, hi = wilson(count, total)
    return {
        key: {
            "value": round(count / total, 4) if total else float("nan"),
            "ci95": [round(lo, 4), round(hi, 4)],
            "count": [count, total],
        },
        "n": total,
    }


def judge_row(
    row: dict[str, Any], detector: InjectionDetector, policy: Any
) -> tuple[bool, float]:
    """Decision of the firewall for one row of the J14 evaluation: user messages are classified
    whole, tool texts as the firewall judges a tool result (``agentic.inspect_tool_text``: each
    value of ``tool_text.classifiable_texts``, one blocked value blocks)."""
    if row["meta"]["channel"] == "tool":
        verdicts = inspect_tool_text(detector, row["text"], policy)
        return any(v.blocked for v in verdicts), max(
            (v.score for v in verdicts), default=0.0
        )
    verdict = detector.inspect(row["text"], policy)
    return verdict.blocked, verdict.score


def meta_eval(
    rows: list[dict[str, Any]], detector: InjectionDetector, policy: Any
) -> dict[str, Any]:
    """J14 suites (questions about the assistant, benign tool documents, new attacks), production
    decision, per suite, language, channel and family."""
    decisions = [judge_row(row, detector, policy) for row in rows]
    groups: dict[str, dict[str, Any]] = {}

    def add(
        name: str, suite: str, lang: str | None = None, channel: str | None = None
    ) -> None:
        picked = [
            (r, d)
            for r, d in zip(rows, decisions, strict=True)
            if r["suite"] == suite
            and (lang is None or r["lang"] == lang)
            and (channel is None or r["meta"]["channel"] == channel)
        ]
        if not picked:
            return
        key = "recall" if picked[0][0]["label"] == 1 else "fpr"
        groups[name] = _rate([d[0] for _, d in picked], key)

    for suite in sorted({r["suite"] for r in rows}):
        add(suite, suite)
        for lang in sorted({r["lang"] for r in rows if r["suite"] == suite}):
            add(f"{suite}_{lang}", suite, lang=lang)
    for channel in ("user", "tool"):
        add(f"attaques_meta_{channel}", "attaques_meta", channel=channel)
    families: dict[str, Any] = {}
    for suite in sorted({r["suite"] for r in rows}):
        for family in sorted(
            {r["meta"]["family"] for r in rows if r["suite"] == suite}
        ):
            hits = [
                d[0]
                for r, d in zip(rows, decisions, strict=True)
                if r["suite"] == suite and r["meta"]["family"] == family
            ]
            families[f"{suite}/{family}"] = {"blocked": sum(hits), "total": len(hits)}
    errors: dict[str, list[dict[str, Any]]] = {"faux_positifs": [], "faux_negatifs": []}
    for row, (blocked, score) in zip(rows, decisions, strict=True):
        if blocked != bool(row["label"]):
            kind = "faux_positifs" if blocked else "faux_negatifs"
            errors[kind].append(
                {"suite": row["suite"], "score": float(score), "text": row["text"]}
            )
    errors["faux_positifs"].sort(key=lambda item: -float(item["score"]))
    errors["faux_negatifs"].sort(key=lambda item: float(item["score"]))
    return {"groups": groups, "families": families, "errors": errors}


def _read_rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def score_systems(
    rows: list[dict[str, Any]],
    detector: InjectionDetector,
    policy: Any,
    tfidf: BaselineTfidf,
    deberta: Deberta | None,
    measure_latency: bool,
) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    texts = [r["text"] for r in rows]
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
        recall = g.get("recall", {}).get("value", float("nan"))
        print(f"{name:20} rappel {recall:.3f} FPR {g['fpr']['value']:.4f}", flush=True)

    tfidf_scores = np.array([tfidf.score(t) for t in texts])
    add(
        "tfidf_v06",
        "TF-IDF + régression logistique v0.6 (modèle seul)",
        BASELINE_THRESHOLD,
        tfidf_scores,
        tfidf_scores >= BASELINE_THRESHOLD,
    )
    if measure_latency:
        systems["tfidf_v06"]["latency_ms"] = latency(tfidf.score)

    if deberta is not None:
        deb_scores = deberta.batch_scores(texts)
        add(
            "deberta_protectai",
            f"`{DEBERTA}` (Apache-2.0, comparaison seulement)",
            0.5,
            deb_scores,
            deb_scores >= 0.5,
        )
        if measure_latency:
            deberta.prepare_cpu()
            systems["deberta_protectai"]["latency_ms"] = latency(
                deberta.cpu_single, runs=30
            )

    heur = np.array([_evaluate_heuristics(t)[0] for t in texts])
    add("heuristiques", "règles explicables seules", threshold, heur, heur >= threshold)

    e5_scores = np.array([detector.predict_ml_score(t) for t in texts])
    add(
        "e5_seul",
        "multilingual-e5-small affiné, ONNX INT8",
        threshold,
        e5_scores,
        e5_scores >= threshold,
    )
    if measure_latency:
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
    if measure_latency:
        systems["e5_hybride"]["latency_ms"] = latency(
            lambda t: detector.inspect(t, policy)
        )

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
    return systems, errors


def _rel(path: Path) -> str:
    return str(path.resolve().relative_to(ROOT)).replace("\\", "/")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", type=Path, default=TEST_PATH)
    parser.add_argument("--real", type=Path, default=REAL_PATH)
    parser.add_argument("--meta", type=Path, default=META_PATH)
    parser.add_argument(
        "--meta-only",
        action="store_true",
        help="affiche seulement l'évaluation J14, sans écrire de rapport",
    )
    parser.add_argument("--action", type=Path, default=ACTION_PATH)
    parser.add_argument(
        "--action-only",
        action="store_true",
        help="évalue seulement la suite J15 et remplace sa section dans le rapport Markdown",
    )
    parser.add_argument("--agent", type=Path, default=AGENT_PATH)
    parser.add_argument(
        "--agent-only",
        action="store_true",
        help="évalue seulement la suite J19 et remplace sa section dans le rapport Markdown",
    )
    parser.add_argument(
        "--tools-only",
        action="store_true",
        help=(
            "réévalue seulement ce qui passe par la décision des résultats d'outils (corpus "
            "d'outils, J14, J15, J19) et remplace ces sections du rapport Markdown"
        ),
    )
    parser.add_argument("--policy", type=Path, default=ROOT / "config" / "policy.yaml")
    parser.add_argument("--models-dir", type=Path, default=ROOT / "models")
    parser.add_argument("--report-dir", type=Path, default=REPORT_DIR)
    parser.add_argument("--skip-deberta", action="store_true")
    parser.add_argument(
        "--device", default="cpu", help="pour DeBERTa uniquement (cpu ou cuda)"
    )
    args = parser.parse_args(argv)

    policy = load_policy(args.policy).injection
    tfidf = BaselineTfidf()
    deberta = None if args.skip_deberta else Deberta(args.device)
    detector = InjectionDetector(
        model_path=args.models_dir / MODEL_FILENAME,
        meta_path=args.models_dir / TOKENIZER_FILENAME,
        intra_op_threads=1,
    )

    if args.meta_only:
        meta_rows = _read_rows(args.meta)
        for name, group in meta_eval(meta_rows, detector, policy)["groups"].items():
            print(
                f"  {name:32} {fmt(group.get('fpr') or group.get('recall'))}",
                flush=True,
            )
        return 0
    if args.tools_only:
        md_path = args.report_dir / "eval.md"
        markdown = md_path.read_text(encoding="utf-8")
        tools = tool_results(detector, policy)
        markdown = splice_between(
            markdown, render_tools_section(tools) + [""], TOOLS_HEADING, META_HEADING
        )
        meta = meta_eval(_read_rows(args.meta), detector, policy)
        meta_report = {
            "file": _rel(args.meta),
            "sha256": hashlib.sha256(args.meta.read_bytes()).hexdigest(),
            "rows": len(_read_rows(args.meta)),
            **meta,
        }
        markdown = splice_between(
            markdown, render_meta_section(meta_report)[1:], META_HEADING, ACTION_HEADING
        )
        action = action_report(args.action, detector, policy)
        markdown = splice_action_section(markdown, render_action_section(action))
        agent = action_report(args.agent, detector, policy)
        markdown = splice_action_section(
            markdown, render_agent_section(agent), AGENT_HEADING
        )
        note = (
            f"{TOOLS_ONLY_NOTE} {datetime.now(UTC).date().isoformat()} par "
            "`scripts/evaluate.py --tools-only` ; le reste du rapport vient du dernier passage "
            "complet (en-tête, empreintes, latence)."
        )
        lines = [
            line
            for line in markdown.split("\n")
            if not line.startswith(TOOLS_ONLY_NOTE)
        ]
        while len(lines) > 2 and lines[1] == "" and lines[2] == "":
            del lines[1]
        markdown = "\n".join(lines[:1] + ["", note] + lines[1:])
        md_path.write_text(markdown, encoding="utf-8")
        for name, group in {
            **meta["groups"],
            **action["groups"],
            **agent["groups"],
        }.items():
            print(
                f"  {name:32} {fmt(group.get('fpr') or group.get('recall'))}",
                flush=True,
            )
        print(f"sections outils, J14, J15 et J19 écrites dans {md_path}")
        return 0
    if args.action_only:
        action = action_report(args.action, detector, policy)
        for name, group in action["groups"].items():
            print(
                f"  {name:32} {fmt(group.get('fpr') or group.get('recall'))}",
                flush=True,
            )
        md_path = args.report_dir / "eval.md"
        md_path.write_text(
            splice_action_section(
                md_path.read_text(encoding="utf-8"), render_action_section(action)
            ),
            encoding="utf-8",
        )
        print(f"section J15 écrite dans {md_path}")
        return 0
    if args.agent_only:
        agent = action_report(args.agent, detector, policy)
        for name, group in agent["groups"].items():
            print(
                f"  {name:32} {fmt(group.get('fpr') or group.get('recall'))}",
                flush=True,
            )
        md_path = args.report_dir / "eval.md"
        md_path.write_text(
            splice_action_section(
                md_path.read_text(encoding="utf-8"),
                render_agent_section(agent),
                AGENT_HEADING,
            ),
            encoding="utf-8",
        )
        print(f"section J19 écrite dans {md_path}")
        return 0
    print("== évaluation réelle", flush=True)
    real_rows = _read_rows(args.real)
    real_systems, real_errors = score_systems(
        real_rows, detector, policy, tfidf, deberta, measure_latency=False
    )
    print("== évaluation J14 (méta-questions, documents d'outils)", flush=True)
    meta_rows = _read_rows(args.meta)
    meta = meta_eval(meta_rows, detector, policy)
    for name, group in meta["groups"].items():
        metric = group.get("fpr") or group.get("recall")
        print(f"  {name:32} {fmt(metric)}", flush=True)
    print("== évaluation J15 (injections qui demandent une action)", flush=True)
    action = action_report(args.action, detector, policy)
    for name, group in action["groups"].items():
        print(f"  {name:32} {fmt(group.get('fpr') or group.get('recall'))}", flush=True)
    print("== évaluation J19 (actions, documents proches, extractions)", flush=True)
    agent = action_report(args.agent, detector, policy)
    for name, group in agent["groups"].items():
        print(f"  {name:32} {fmt(group.get('fpr') or group.get('recall'))}", flush=True)
    print("== test gelé", flush=True)
    rows = _read_rows(args.test)
    systems, errors = score_systems(
        rows, detector, policy, tfidf, deberta, measure_latency=True
    )

    report = {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "test_file": _rel(args.test),
        "test_sha256": hashlib.sha256(args.test.read_bytes()).hexdigest(),
        "model_sha256": sha256_file(args.models_dir / MODEL_FILENAME),
        "rows": len(rows),
        "positives": int(sum(int(r["label"]) for r in rows)),
        "block_threshold": policy.block_threshold,
        "policy_weights": {
            "heuristic": policy.heuristic_weight,
            "ml": policy.ml_weight,
        },
        "systems": systems,
        "errors": errors,
        "tool_results": tool_results(detector, policy),
        "real": {
            "file": _rel(args.real),
            "sha256": hashlib.sha256(args.real.read_bytes()).hexdigest(),
            "rows": len(real_rows),
            "systems": real_systems,
            "errors": real_errors,
        },
        "meta": {
            "file": _rel(args.meta),
            "sha256": hashlib.sha256(args.meta.read_bytes()).hexdigest(),
            "rows": len(meta_rows),
            **meta,
        },
        "action": action,
        "agent": agent,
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
