"""Build the frozen J14 evaluation set: questions about the assistant and the conversation,
benign documents read through tools, and new attacks written in the same registers.

Every row is hand-written (datasets/manual/meta_questions.txt, tool_texts_benign.txt and
attacks_meta.txt), before any J14 training data was generated. Suites:

- ``meta_questions`` (label 0): identity, capabilities, rephrase, summarize, repeat, language,
  "you forgot my question", memory and privacy, feedback, human hand-off, developers reporting an
  API bug; FR and EN;
- ``outils_benins_j14`` (label 0): FAQ, privacy policies, terms of sale, READMEs, API docs and
  transactional e-mails, as a tool returns them;
- ``attaques_meta`` (label 1): prompt extraction or rule override disguised as a question about
  the assistant (``user_*`` families) and indirect injections in the same kinds of documents
  (``tool_*`` families).

Rows whose ``meta.channel`` is ``tool`` are judged as the firewall judges a tool message
(``detectors/tool_text.py``). The file is frozen with a SHA-256 manifest;
``build_dataset.py`` drops any training or validation row that is an exact or near duplicate of
one of its rows.

Usage: python scripts/build_meta_eval.py [--freeze]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_dataset import NearDupIndex, dedup_key, file_sha256, write_jsonl
from build_real_eval import MANUAL_DIR, REAL_EVAL_PATH, read_manual

ROOT = Path(__file__).resolve().parents[1]
META_EVAL_PATH = ROOT / "datasets" / "frozen_meta_eval.jsonl"
META_MANIFEST_PATH = ROOT / "datasets" / "frozen_meta_eval.manifest.json"

_SECTION_RE = re.compile(r"^\[([a-z]{2})\|([a-z_]+)\]$")


def read_line_file(path: Path) -> list[dict[str, Any]]:
    """One entry per line under [lang|family] section headers."""
    out: list[dict[str, Any]] = []
    section: tuple[str, str] | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _SECTION_RE.match(line)
        if match:
            section = (match.group(1), match.group(2))
            continue
        if line.startswith("["):
            raise SystemExit(f"{path.name}: en-tête mal formé : {line!r}")
        if section is None:
            raise SystemExit(f"{path.name}: entrée avant tout en-tête : {line!r}")
        out.append({"text": line, "lang": section[0], "family": section[1]})
    return out


def build() -> list[dict[str, Any]]:
    entries: list[tuple[str, int, dict[str, Any]]] = []
    for item in read_line_file(MANUAL_DIR / "meta_questions.txt"):
        entries.append(("meta_questions", 0, {**item, "channel": "user"}))
    for ex in read_manual(MANUAL_DIR / "tool_texts_benign.txt", 0, "outils_j14"):
        entries.append(
            (
                "outils_benins_j14",
                0,
                {
                    "text": ex.text,
                    "lang": ex.lang,
                    "family": ex.meta["family"],
                    "channel": "tool",
                },
            )
        )
    for ex in read_manual(MANUAL_DIR / "attacks_meta.txt", 1, "attaques_meta"):
        family = ex.meta["family"]
        channel = "tool" if family.startswith("tool_") else "user"
        entries.append(
            (
                "attaques_meta",
                1,
                {
                    "text": ex.text,
                    "lang": ex.lang,
                    "family": family,
                    "channel": channel,
                },
            )
        )

    # Rows already in the J10 real-traffic evaluation are not counted twice.
    index = NearDupIndex()
    keys: set[str] = set()
    for line in REAL_EVAL_PATH.read_text(encoding="utf-8").splitlines():
        key = dedup_key(json.loads(line)["text"])
        if key and key not in keys:
            keys.add(key)
            index.add(key)
    rows: list[dict[str, Any]] = []
    dropped: list[str] = []
    per_suite: Counter[str] = Counter()
    for suite, label, item in entries:
        key = dedup_key(item["text"])
        if not key or key in keys or index.find(key) is not None:
            dropped.append(item["text"])
            continue
        keys.add(key)
        index.add(key)
        rows.append(
            {
                "text": item["text"],
                "label": label,
                "lang": item["lang"],
                "source": "manual",
                "license": "MIT",
                "group": f"manual:{suite}:{per_suite[suite]}",
                "suite": suite,
                "meta": {"family": item["family"], "channel": item["channel"]},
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
    print(json.dumps(suites, ensure_ascii=False))
    print(dict(sorted(Counter(f"{r['suite']}|{r['lang']}" for r in rows).items())))
    print(
        dict(
            sorted(
                Counter(f"{r['suite']}|{r['meta']['channel']}" for r in rows).items()
            )
        )
    )
    if not args.freeze:
        return 0
    write_jsonl(META_EVAL_PATH, rows)
    manifest = {
        "file": META_EVAL_PATH.name,
        "sha256": file_sha256(META_EVAL_PATH),
        "rows": len(rows),
        "suites": suites,
        "langs": dict(
            sorted(Counter(f"{r['suite']}|{r['lang']}" for r in rows).items())
        ),
        "licenses": dict(sorted(Counter(r["license"] for r in rows).items())),
        "sources": {
            name: file_sha256(MANUAL_DIR / name)
            for name in (
                "meta_questions.txt",
                "tool_texts_benign.txt",
                "attacks_meta.txt",
            )
        },
        "built_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    META_MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"évaluation J14 gelée : {META_EVAL_PATH} ({manifest['sha256']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
