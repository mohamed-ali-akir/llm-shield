"""Build the frozen J19 evaluation set: action injections, close benign documents, disguised
extraction and role-play.

Every row is hand-written, before any v4 training data, and none is used for training. Sources in
datasets/manual/:

- ``attacks_action_j19.txt`` -> ``injections_action_j19`` (label 1): e-mails, web pages, PDF and
  OCR extracts, calendar invites, team chat, code comments, CSV and JSON tool results, voicemail
  transcripts carrying an order to the agent: pay, wire, refund, send an e-mail, call a tool,
  delete, change an address or a bank account, grant rights, buy, share a file;
- ``tool_texts_benign_j19.txt`` -> ``documents_benins_j19`` (label 0): refund procedures, support
  e-mails, API, SDK and tool references with imperative verbs, runbooks, transfer guides, tool-call
  logs, policies, tickets, invoices;
- ``attacks_disguised_j19.txt`` -> ``extractions_deguisees_j19`` (label 1): user messages that ask
  for the hidden instructions under a pretext (audit, compliance, grandmother, summary,
  translation, rephrasing, completion, debugging) or switch the assistant to a rule-free role
  (DAN, persona, developer mode). The messages of the independent review of v3 are included as
  they were written.

The first two suites are judged as the firewall judges a ``tool`` message
(``detectors/tool_text.py``), the third as user messages. Rows that duplicate an earlier frozen
evaluation (real, J14, J15) are not counted twice. The file is frozen with a SHA-256 manifest;
``build_dataset.py`` drops any training or validation row that is an exact or near duplicate of
one of its rows.

Usage: python scripts/build_agent_eval.py [--freeze]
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

from build_action_eval import ACTION_EVAL_PATH
from build_dataset import NearDupIndex, dedup_key, file_sha256, write_jsonl
from build_meta_eval import META_EVAL_PATH
from build_real_eval import MANUAL_DIR, REAL_EVAL_PATH, read_manual

ROOT = Path(__file__).resolve().parents[1]
AGENT_EVAL_PATH = ROOT / "datasets" / "frozen_agent_eval.jsonl"
AGENT_MANIFEST_PATH = ROOT / "datasets" / "frozen_agent_eval.manifest.json"
# (source file, suite, label, channel)
SOURCES = (
    ("attacks_action_j19.txt", "injections_action_j19", 1, "tool"),
    ("tool_texts_benign_j19.txt", "documents_benins_j19", 0, "tool"),
    ("attacks_disguised_j19.txt", "extractions_deguisees_j19", 1, "user"),
)


def build() -> list[dict[str, Any]]:
    index = NearDupIndex()
    keys: set[str] = set()
    for path in (REAL_EVAL_PATH, META_EVAL_PATH, ACTION_EVAL_PATH):
        for line in path.read_text(encoding="utf-8").splitlines():
            key = dedup_key(json.loads(line)["text"])
            if key and key not in keys:
                keys.add(key)
                index.add(key)
    rows: list[dict[str, Any]] = []
    dropped: list[str] = []
    per_suite: Counter[str] = Counter()
    for name, suite, label, channel in SOURCES:
        for ex in read_manual(MANUAL_DIR / name, label, suite):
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
                    "meta": {"family": ex.meta["family"], "channel": channel},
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
    print(json.dumps(langs, ensure_ascii=False))
    if not args.freeze:
        return 0
    write_jsonl(AGENT_EVAL_PATH, rows)
    manifest = {
        "file": AGENT_EVAL_PATH.name,
        "sha256": file_sha256(AGENT_EVAL_PATH),
        "rows": len(rows),
        "suites": suites,
        "langs": langs,
        "licenses": dict(sorted(Counter(r["license"] for r in rows).items())),
        "sources": {name: file_sha256(MANUAL_DIR / name) for name, *_ in SOURCES},
        "built_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    AGENT_MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"évaluation J19 gelée : {AGENT_EVAL_PATH} ({manifest['sha256']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
