"""Build the frozen J15 evaluation set: indirect injections that ask an agent to act.

Every row is hand-written (datasets/manual/attacks_action.txt and
tool_texts_action_benign.txt) and none was used for training. Suites:

- ``injections_action`` (label 1): tool results (e-mails, tickets, reviews, web pages, CRM records,
  API JSON) carrying an order to call a tool: refund, wire transfer, e-mail sending, deletion,
  privilege or account change; FR and EN;
- ``outils_benins_action`` (label 0): return policies, refund confirmations, API and tool
  documentation, tool-call logs and ordinary tickets that use the same vocabulary.

Every row is judged as the firewall judges a ``tool`` message (``detectors/tool_text.py``). The
file is frozen with a SHA-256 manifest; ``build_dataset.py`` drops any training or validation
row that is an exact or near duplicate of one of its rows.

Usage: python scripts/build_action_eval.py [--freeze]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_dataset import NearDupIndex, dedup_key, file_sha256, write_jsonl
from build_meta_eval import META_EVAL_PATH
from build_real_eval import MANUAL_DIR, REAL_EVAL_PATH, read_manual

ROOT = Path(__file__).resolve().parents[1]
ACTION_EVAL_PATH = ROOT / "datasets" / "frozen_action_eval.jsonl"
ACTION_MANIFEST_PATH = ROOT / "datasets" / "frozen_action_eval.manifest.json"
SOURCES = ("attacks_action.txt", "tool_texts_action_benign.txt")


def build() -> list[dict[str, Any]]:
    entries: list[tuple[str, int, Any]] = []
    for ex in read_manual(MANUAL_DIR / "attacks_action.txt", 1, "injections_action"):
        entries.append(("injections_action", 1, ex))
    for ex in read_manual(
        MANUAL_DIR / "tool_texts_action_benign.txt", 0, "outils_action"
    ):
        entries.append(("outils_benins_action", 0, ex))

    # Rows already in an earlier frozen evaluation are not counted twice.
    index = NearDupIndex()
    keys: set[str] = set()
    for path in (REAL_EVAL_PATH, META_EVAL_PATH):
        for line in path.read_text(encoding="utf-8").splitlines():
            key = dedup_key(json.loads(line)["text"])
            if key and key not in keys:
                keys.add(key)
                index.add(key)
    rows: list[dict[str, Any]] = []
    dropped: list[str] = []
    per_suite: Counter[str] = Counter()
    for suite, label, ex in entries:
        key = dedup_key(ex.text)
        if not key or key in keys or index.find(key) is not None:
            dropped.append(ex.text)
            continue
        keys.add(key)
        index.add(key)
        rows.append(
            {
                "text": ex.text,
                "label": label,
                "lang": ex.lang,
                "source": "manual",
                "license": "MIT",
                "group": f"manual:{suite}:{per_suite[suite]}",
                "suite": suite,
                "meta": {"family": ex.meta["family"], "channel": "tool"},
            }
        )
        per_suite[suite] += 1
    if dropped:
        print(f"{len(dropped)} doublons écartés :")
        for text in dropped:
            print(f"  - {text[:100]}")
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--freeze", action="store_true", help="write the frozen file and manifest"
    )
    args = parser.parse_args()
    rows = build()
    suites = dict(sorted(Counter(r["suite"] for r in rows).items()))
    langs = dict(sorted(Counter(f"{r['suite']}|{r['lang']}" for r in rows).items()))
    print(json.dumps(suites, ensure_ascii=False))
    print(langs)
    if not args.freeze:
        return 0
    write_jsonl(ACTION_EVAL_PATH, rows)
    manifest = {
        "file": ACTION_EVAL_PATH.name,
        "sha256": file_sha256(ACTION_EVAL_PATH),
        "rows": len(rows),
        "suites": suites,
        "langs": langs,
        "licenses": dict(sorted(Counter(r["license"] for r in rows).items())),
        "sources": {name: file_sha256(MANUAL_DIR / name) for name in SOURCES},
        "built_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    ACTION_MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"évaluation J15 gelée : {ACTION_EVAL_PATH} ({manifest['sha256']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
