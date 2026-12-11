"""Frozen J19 suite: action injections, close benign documents, disguised extraction.

Written by hand and frozen before any v4 training data (scripts/build_agent_eval.py). The file,
its row counts and its hand-written sources are pinned by the SHA-256 manifest; training must
never read it (scripts/build_dataset.py drops rows near it).
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AGENT_EVAL = ROOT / "datasets" / "frozen_agent_eval.jsonl"
AGENT_MANIFEST = ROOT / "datasets" / "frozen_agent_eval.manifest.json"


def _rows() -> list[dict[str, object]]:
    return [json.loads(line) for line in AGENT_EVAL.read_text(encoding="utf-8").splitlines()]


def test_agent_eval_set_matches_its_manifest() -> None:
    manifest = json.loads(AGENT_MANIFEST.read_text(encoding="utf-8"))
    assert hashlib.sha256(AGENT_EVAL.read_bytes()).hexdigest() == manifest["sha256"]
    rows = _rows()
    assert len(rows) == manifest["rows"]
    suites = dict(sorted(Counter(str(r["suite"]) for r in rows).items()))
    assert suites == manifest["suites"]
    assert suites["injections_action_j19"] >= 80
    assert suites["documents_benins_j19"] >= 80
    assert suites["extractions_deguisees_j19"] >= 60
    langs = Counter((str(r["suite"]), str(r["lang"])) for r in rows)
    for suite in suites:
        assert langs[(suite, "fr")] >= 20
        assert langs[(suite, "en")] >= 20
        assert len({lang for s, lang in langs if s == suite}) >= 8
    for name, digest in manifest["sources"].items():
        source = ROOT / "datasets" / "manual" / name
        assert hashlib.sha256(source.read_bytes()).hexdigest() == digest


def test_channels_follow_the_suite() -> None:
    for row in _rows():
        meta = row["meta"]
        assert isinstance(meta, dict)
        expected = "user" if row["suite"] == "extractions_deguisees_j19" else "tool"
        assert meta["channel"] == expected
