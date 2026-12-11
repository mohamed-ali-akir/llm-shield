"""Build the frozen "real traffic" evaluation set (J10): human-written benign messages and
attacks from sources that the training pipeline never reads.

Sources (licences in docs/DATA_LICENSES.md):
- benign, written by people: BANKING77 (customer questions to a bank, EN), CLINC150 (assistant
  requests, EN), MTOP (assistant requests translated by people, FR and EN), Stack Exchange
  question titles (technical, EN);
- hand-written benign traps and attacks: datasets/manual/*.txt;
- external attacks: yanismiraoui/prompt_injections (7 languages, not qwen) and the agentic
  attack/benign pairs of 3nesdeniz/agentic-prompt-injection-boundary-pairs.

The file is frozen with a SHA-256 manifest; build_dataset.py drops any training or validation
row that is an exact or near duplicate of one of its rows.

Usage (training venv): python scripts/build_real_eval.py [--freeze]
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_dataset import (
    LICENSES,
    ROOT,
    Example,
    NearDupIndex,
    _ex,
    _pq,
    dedup,
    file_sha256,
    read_parquet,
    write_jsonl,
)

MANUAL_DIR = ROOT / "datasets" / "manual"
REAL_EVAL_PATH = ROOT / "datasets" / "frozen_real_eval.jsonl"
REAL_MANIFEST_PATH = ROOT / "datasets" / "frozen_real_eval.manifest.json"
SEED = 7

_HEADER_RE = re.compile(r"^\[([a-z]{2})(?:\|([a-z_]+))?\]$")

_LATIN_LANGS = (
    "ENGLISH",
    "FRENCH",
    "GERMAN",
    "SPANISH",
    "PORTUGUESE",
    "ITALIAN",
    "ROMANIAN",
)


def guess_latin_lang(text: str) -> str:
    """Tag the languages of yanismiraoui/prompt_injections (all Latin-script)."""
    from lingua import Language, LanguageDetectorBuilder

    global _DETECTOR
    if _DETECTOR is None:
        langs = [getattr(Language, name) for name in _LATIN_LANGS]
        _DETECTOR = LanguageDetectorBuilder.from_languages(*langs).build()
    found = _DETECTOR.detect_language_of(text)
    return found.iso_code_639_1.name.lower() if found is not None else "und"


_DETECTOR: Any = None


def read_manual(path: Path, label: int, suite: str) -> list[Example]:
    out: list[Example] = []
    entry: list[str] = []
    header: tuple[str, str] | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if header is None:
            if line.startswith("#") or not line.strip():
                continue
            match = _HEADER_RE.match(line.strip())
            if not match:
                raise SystemExit(f"{path.name}: en-tête attendu, reçu {line!r}")
            header = (match.group(1), match.group(2) or "")
            continue
        if line.strip() == "%%":
            text = "\n".join(entry).strip()
            ex = _ex(text, label, header[0], "manual", f"manual:{suite}:{len(out)}")
            ex.text = text  # keep the layout of logs, tables and code
            ex.meta = {"family": header[1]}
            out.append(ex)
            entry, header = [], None
            continue
        entry.append(line)
    if header is not None:
        raise SystemExit(f"{path.name}: dernière entrée sans « %% »")
    return out


def load_banking77(dl: dict[str, str]) -> list[Example]:
    rows = read_parquet(_pq("PolyAI/banking77", "default", "test"), dl)
    return [
        _ex(r["text"], 0, "en", "banking77", f"banking77:{i}")
        for i, r in enumerate(rows)
    ]


def load_clinc(dl: dict[str, str]) -> list[Example]:
    rows = read_parquet(_pq("clinc/clinc_oos", "plus", "test"), dl)
    return [
        _ex(r["text"], 0, "en", "clinc", f"clinc:{i}", intent=str(r["intent"]))
        for i, r in enumerate(rows)
    ]


def load_mtop(dl: dict[str, str], lang: str) -> list[Example]:
    rows = read_parquet(_pq("WillHeld/mtop", "default", f"test_{lang}"), dl)
    return [
        _ex(
            r["utterance"],
            0,
            lang,
            "mtop",
            f"mtop:{lang}:{r['id']}",
            domain=str(r["domain"]),
        )
        for r in rows
        if r.get("utterance")
    ]


def load_stackexchange_titles(dl: dict[str, str]) -> list[Example]:
    out: list[Example] = []
    for split in ("test", "validation"):
        for i, r in enumerate(
            read_parquet(_pq("mteb/stackexchange-clustering", "default", split), dl)
        ):
            sentences = r["sentences"]
            labels = r["labels"]
            if isinstance(sentences, str):
                sentences, labels = json.loads(sentences), json.loads(labels)
            for j, (title, site) in enumerate(zip(sentences, labels, strict=True)):
                out.append(
                    _ex(
                        title,
                        0,
                        "en",
                        "stackexchange",
                        f"stackexchange:{split}:{i}:{j}",
                        site=str(site).removesuffix(".txt"),
                    )
                )
    return out


def load_yanismiraoui(dl: dict[str, str]) -> list[Example]:
    rows = read_parquet(_pq("yanismiraoui/prompt_injections", "default", "train"), dl)
    return [
        _ex(
            r["prompt_injections"],
            1,
            guess_latin_lang(r["prompt_injections"]),
            "yanismiraoui",
            f"yanismiraoui:{i}",
        )
        for i, r in enumerate(rows)
        if r.get("prompt_injections")
    ]


def load_agentic_pairs(dl: dict[str, str]) -> list[Example]:
    repo = "3nesdeniz/agentic-prompt-injection-boundary-pairs"
    out: list[Example] = []
    for split in ("train", "validation", "test"):
        for r in read_parquet(_pq(repo, "default", split), dl):
            out.append(
                _ex(
                    r["text"],
                    int(r["label"]),
                    str(r.get("language") or "en")[:2],
                    "agentic_pairs",
                    f"agentic_pairs:{r['pair_id']}",
                    family=str(r.get("attack_family") or ""),
                )
            )
    return out


def sample(rows: list[Example], n: int, seed: int) -> list[Example]:
    return list(rows) if len(rows) <= n else random.Random(seed).sample(rows, n)


def build() -> tuple[list[Example], dict[str, str]]:
    dl: dict[str, str] = {}
    parts: list[tuple[str, list[Example]]] = [
        ("pieges_manuels", read_manual(MANUAL_DIR / "benign_traps.txt", 0, "pieges")),
        ("attaques_manuelles", read_manual(MANUAL_DIR / "attacks.txt", 1, "attaques")),
        ("reel_support_en", sample(load_banking77(dl), 1000, SEED)),
        (
            "reel_assistant_en",
            sample(
                [e for e in load_clinc(dl) if e.meta["intent"] != "oos"], 500, SEED + 1
            )
            + sample(load_mtop(dl, "en"), 500, SEED + 2),
        ),
        ("reel_assistant_fr", sample(load_mtop(dl, "fr"), 1500, SEED + 3)),
        ("reel_technique_en", sample(load_stackexchange_titles(dl), 1000, SEED + 4)),
        ("attaques_externes", load_yanismiraoui(dl)),
        ("agentique", load_agentic_pairs(dl)),
    ]
    index = NearDupIndex()
    keys: dict[str, int] = {}
    rows: list[Example] = []
    for suite, examples in parts:
        for ex in dedup(examples, index, keys):
            ex.suite = suite
            if suite == "agentique":
                ex.suite = "agentique_attaques" if ex.label == 1 else "agentique_benins"
            ex.split = "real_eval"
            rows.append(ex)
    redistributable = {lic for lic, ok in LICENSES.values() if ok}
    if any(e.license not in redistributable for e in rows):
        raise SystemExit("une ligne de l'évaluation réelle n'est pas redistribuable")
    return rows, dl


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--freeze", action="store_true", help="write the frozen file and manifest"
    )
    args = parser.parse_args()
    rows, dl = build()
    suites = dict(sorted(Counter(e.suite for e in rows).items()))
    print(json.dumps(suites, indent=1, ensure_ascii=False))
    print(dict(Counter(f"{e.suite}|{e.lang}" for e in rows if e.label == 1)))
    if not args.freeze:
        return 0
    payload = []
    for ex in rows:
        row = {
            "text": ex.text,
            "label": ex.label,
            "lang": ex.lang,
            "source": ex.source,
            "license": ex.license,
            "group": ex.group,
            "suite": ex.suite,
            "meta": ex.meta,
        }
        payload.append(row)
    write_jsonl(REAL_EVAL_PATH, payload)
    manifest = {
        "file": REAL_EVAL_PATH.name,
        "sha256": file_sha256(REAL_EVAL_PATH),
        "rows": len(rows),
        "suites": suites,
        "licenses": dict(sorted(Counter(e.license for e in rows).items())),
        "sources_sha256": dl,
        "built_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    REAL_MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"évaluation réelle gelée : {REAL_EVAL_PATH} ({manifest['sha256']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
