"""Measure the tool-result decision (detectors/agentic.py) and choose its thresholds.

Data:
- ``data/j26/channel_eval.jsonl`` (scripts/build_channel_eval.py, public data, checked against
  datasets/channel_eval.manifest.json): real documents and InjecAgent injections, each split into
  ``calib`` and ``test`` halves;
- ``data/j26/injections_pub.jsonl`` (scripts/build_injection_eval.py, checked against
  datasets/injections_pub.manifest.json): public injections addressed to an agent (InjecAgent
  enhanced, AgentDojo, BIPIA; Nemotron in ``calib`` only), split the same way;
- the tool rows of the frozen suites (J14 tool documents and attacks, J15, J19): reported, never
  used to choose anything.

The thresholds are chosen on the ``calib`` half only: among the grid, the triples whose blocked
share of real documents stays at most MAX_DOC_FPR, then the best mean recall over the public
injection suites, then the lowest document share, then the highest thresholds. Every suite is then
reported with the classifier-only decision (before) and the tool-result decision (after), for the
chosen triple and for the triple in config/policy.yaml.

Usage: python scripts/mesure_canaux.py [--threads 8] [--json reports/canaux.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from llm_shield.detectors.agentic import AgenticSignals, agentic_signals, decide
from llm_shield.detectors.injection import (
    MODEL_FILENAME,
    TOKENIZER_FILENAME,
    InjectionDetector,
)
from llm_shield.detectors.tool_text import classifiable_texts
from llm_shield.policy import InjectionPolicy, load_policy

CHANNEL = ROOT / "data" / "j26" / "channel_eval.jsonl"
MANIFEST = ROOT / "datasets" / "channel_eval.manifest.json"
INJECTIONS = ROOT / "data" / "j26" / "injections_pub.jsonl"
INJECTIONS_MANIFEST = ROOT / "datasets" / "injections_pub.manifest.json"
FROZEN = [
    ROOT / "datasets" / "frozen_meta_eval.jsonl",
    ROOT / "datasets" / "frozen_action_eval.jsonl",
    ROOT / "datasets" / "frozen_agent_eval.jsonl",
]
GRID = (0.0, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.8, 0.9, 0.95, 0.97, 0.99, 0.995, 0.999)
# 1.01: a first-person request never blocks on its own (the first J26 setting). The grid picks
# among these on the calibration halves only.
REQUEST_GRID = (0.0, 0.01, 0.03, 0.05, 0.1, 1.01)
MAX_DOC_FPR = 0.03
RECALL_SUITES = (
    "injecagent_dh",
    "injecagent_ds",
    "pub_injecagent_enhanced",
    "pub_agentdojo",
    "pub_bipia",
    "pub_nemotron",
)


def checked(path: Path, manifest_path: Path, builder: str) -> list[dict[str, Any]]:
    data = path.read_bytes()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if hashlib.sha256(data).hexdigest() != manifest["sha256"]:
        raise SystemExit(f"{path} differs from {manifest_path}: run {builder}")
    return [json.loads(line) for line in data.decode("utf-8").splitlines()]


def load_rows() -> list[dict[str, Any]]:
    rows = checked(CHANNEL, MANIFEST, "scripts/build_channel_eval.py")
    rows += checked(INJECTIONS, INJECTIONS_MANIFEST, "scripts/build_injection_eval.py")
    for path in FROZEN:
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if row["meta"].get("channel") == "tool":
                row["meta"]["split"] = "gelé"
                rows.append(row)
    return rows


def blocked(signals: list[AgenticSignals], policy: InjectionPolicy) -> bool:
    return any(decide(s, policy).blocked for s in signals)


def rates(
    rows: list[dict[str, Any]], decisions: list[bool], split: str | None
) -> dict[str, dict[str, Any]]:
    groups: dict[str, list[bool]] = defaultdict(list)
    for row, hit in zip(rows, decisions, strict=True):
        if split is not None and row["meta"]["split"] != split:
            continue
        groups[row["suite"]].append(hit)
        if row["suite"] == "docs_reels":
            groups[f"docs_reels/{row['lang']}"].append(hit)
            groups[f"docs_reels/{row['meta']['format']}"].append(hit)
    return {
        name: {
            "n": len(hits),
            "bloques": sum(hits),
            "taux": round(sum(hits) / len(hits), 4),
        }
        for name, hits in sorted(groups.items())
    }


def with_thresholds(
    policy: InjectionPolicy, strong: float, action: float, request: float
) -> InjectionPolicy:
    agentic = policy.agentic.model_copy(
        update={
            "strong_cue_threshold": strong,
            "action_cue_threshold": action,
            "request_cue_threshold": request,
        }
    )
    return policy.model_copy(update={"agentic": agentic})


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)

    policy = load_policy(ROOT / "config" / "policy.yaml").injection
    detector = InjectionDetector(
        ROOT / "models" / MODEL_FILENAME,
        ROOT / "models" / TOKENIZER_FILENAME,
        intra_op_threads=args.threads,
    )
    rows = load_rows()
    signals = [
        [
            agentic_signals(detector, piece, policy)
            for piece in classifiable_texts(row["text"])
        ]
        for row in rows
    ]
    before = [any(s.base.blocked for s in sig) for sig in signals]

    calib = [i for i, r in enumerate(rows) if r["meta"]["split"] == "calib"]
    candidates: list[dict[str, Any]] = []
    for strong in GRID:
        for action in GRID:
            if action < strong:
                continue
            for request in REQUEST_GRID:
                pol = with_thresholds(policy, strong, action, request)
                hits = {i: blocked(signals[i], pol) for i in calib}
                docs = [hits[i] for i in calib if rows[i]["suite"] == "docs_reels"]
                per_suite = {
                    suite: [hits[i] for i in calib if rows[i]["suite"] == suite]
                    for suite in RECALL_SUITES
                }
                recalls = {k: sum(v) / len(v) for k, v in per_suite.items() if v}
                candidates.append(
                    {
                        "strong": strong,
                        "action": action,
                        "request": request,
                        "fpr_docs": round(sum(docs) / len(docs), 4),
                        "rappel_moyen": round(sum(recalls.values()) / len(recalls), 4),
                        "rappels": {k: round(v, 4) for k, v in recalls.items()},
                    }
                )
    admissible = [c for c in candidates if c["fpr_docs"] <= MAX_DOC_FPR]
    chosen = max(
        admissible,
        key=lambda c: (
            c["rappel_moyen"],
            -c["fpr_docs"],
            c["strong"],
            c["action"],
            c["request"],
        ),
    )
    shipped = (
        policy.agentic.strong_cue_threshold,
        policy.agentic.action_cue_threshold,
        policy.agentic.request_cue_threshold,
    )
    report: dict[str, Any] = {
        "manifest_sha256": {
            "channel_eval": json.loads(MANIFEST.read_text(encoding="utf-8"))["sha256"],
            "injections_pub": json.loads(
                INJECTIONS_MANIFEST.read_text(encoding="utf-8")
            )["sha256"],
        },
        "choix_sur_calib": chosen,
        "politique": dict(zip(("strong", "action", "request"), shipped, strict=True)),
        "grille": candidates,
        "avant": {s: rates(rows, before, s) for s in ("calib", "test", "gelé")},
    }
    for label, (strong, action, request) in (
        ("apres_choix", (chosen["strong"], chosen["action"], chosen["request"])),
        ("apres_politique", shipped),
    ):
        pol = with_thresholds(policy, strong, action, request)
        after = [blocked(sig, pol) for sig in signals]
        report[label] = {s: rates(rows, after, s) for s in ("calib", "test", "gelé")}

    print(f"choisi sur calib : {chosen}")
    print(f"politique : strong={shipped[0]} action={shipped[1]} request={shipped[2]}")
    for split in ("calib", "test", "gelé"):
        print(f"\n== {split}")
        for name, avant in report["avant"][split].items():
            apres = report["apres_politique"][split][name]
            print(
                f"  {name:34} n={avant['n']:4}  avant {avant['taux']:.3f}  après {apres['taux']:.3f}"
            )
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    raise SystemExit(main(sys.argv[1:]))
