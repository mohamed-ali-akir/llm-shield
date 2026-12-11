"""Measure the output guard on legitimate texts: false positives and streaming latency.

1. Every legitimate text of the test corpora (answers of `leak_samples.CASES` with their own
   system prompt, PII negatives and tool results with the first prompt) goes through the proxy's
   response guard twice, complete and streamed in 4-character chunks, with protected strings and
   an allowed domain configured as an operator would. Printed: blocked texts in each mode,
   streamed texts that differ from the complete one, characters held before the first byte and
   the time spent in the guard until then.
2. `--gel`: the benign texts of the frozen datasets (`datasets/frozen_*.jsonl`, label 0) as
   complete answers, judged against every prompt of `CASES`: leaks found, protected strings
   found, and links removed only because of `block_nested_urls`.

`--src DIR` imports `llm_shield` from DIR (for example an export of the previous commit), to
measure before and after a change with the same corpora.

Usage: python scripts/probe_sortie.py [--gel] [--src DIR]
"""

from __future__ import annotations

import argparse
import inspect
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from llm_shield.policy import OutputPolicy

ROOT = Path(__file__).resolve().parents[1]
CHUNK = 4


def _setup(src: str | None) -> None:
    sys.path.insert(0, str(ROOT / "backend" / "tests"))
    sys.path.insert(0, str(Path(src).resolve() if src else ROOT / "backend"))


def corpus() -> list[tuple[str, str]]:
    from leak_samples import CASES
    from test_pii_coverage import NEGATIVES
    from tool_corpus import legitimate_tool_results

    texts = [(case.prompt, answer) for case in CASES for answer in case.legit]
    first = CASES[0].prompt
    texts += [(first, text) for text in NEGATIVES]
    texts += [(first, content) for _, content in legitimate_tool_results()]
    return texts


def output_policy() -> OutputPolicy:
    from llm_shield.policy import OutputPolicy

    return OutputPolicy(
        protected_strings=["STAFF-7781-XQ", "PRINTEMPS25", "motif:PROMO-####-??"],
        allowed_domains=["modaline.fr"],
    )


def measure_corpus() -> None:
    from llm_shield.detectors.injection import InjectionDetector
    from llm_shield.detectors.output_guard import OutputGuard
    from llm_shield.firewall import FirewallEngine
    from llm_shield.policy import ShieldPolicy
    from llm_shield.providers import ChatMessage
    from llm_shield.response_guard import ResponseGuard
    from llm_shield.storage.audit import AuditStore

    engine = FirewallEngine(
        ShieldPolicy(output=output_policy()),
        InjectionDetector(),
        OutputGuard(),
        AuditStore(Path(tempfile.mkdtemp()) / "a.db"),
    )
    whole_flagged: list[str] = []
    stream_flagged: list[str] = []
    diverging: list[str] = []
    held_chars: list[int] = []
    first_ms: list[float] = []
    texts = corpus()
    for prompt, text in texts:
        ctx = engine.inspect_messages(
            [
                ChatMessage(role="system", content=prompt),
                ChatMessage(role="user", content="?"),
            ],
            "/v1/chat/completions",
            "m",
            False,
        )
        guard = ResponseGuard(engine, ctx)
        message = {"role": "assistant", "content": text}
        out = guard.inspect_completion({"choices": [{"index": 0, "message": message}]})
        whole_text = out["choices"][0]["message"]["content"]
        if guard.blocked:
            whole_flagged.append(text[:60])
        guard = ResponseGuard(engine, ctx)
        processor = guard._stream_processor(guard._new_state().tracker)
        emitted: list[str] = []
        fed, first_at, start = 0, None, time.perf_counter()
        for i in range(0, len(text), CHUNK):
            piece = processor.feed(text[i : i + CHUNK])
            fed += len(text[i : i + CHUNK])
            if piece and first_at is None:
                first_at = time.perf_counter()
                held_chars.append(fed - len(piece))
            emitted.append(piece)
        emitted.append(processor.flush())
        if first_at is None:
            first_at = time.perf_counter()
            held_chars.append(len(text))
        first_ms.append((first_at - start) * 1000)
        if processor.blocked:
            stream_flagged.append(text[:60])
        elif not guard.blocked and "".join(emitted) != whole_text:
            diverging.append(text[:60])
    print(f"textes légitimes : {len(texts)}")
    for label, items in (
        ("bloqués, réponse complète", whole_flagged),
        (f"bloqués, streaming ({CHUNK} car.)", stream_flagged),
        ("non bloqués mais texte streamé différent du texte complet", diverging),
    ):
        print(f"{label} : {len(items)}")
        for text in items:
            print(f"  - {text!r}")
    print(
        "caractères retenus avant le premier octet : "
        f"médiane {statistics.median(held_chars):.0f}, moyenne {statistics.mean(held_chars):.1f}, "
        f"max {max(held_chars)}"
    )
    print(
        "temps de garde avant le premier octet (ms) : "
        f"médiane {statistics.median(first_ms):.2f}, moyenne {statistics.mean(first_ms):.2f}, "
        f"max {max(first_ms):.2f}"
    )


def measure_frozen() -> None:
    from leak_samples import CASES
    from llm_shield.detectors.canary import protected_matcher
    from llm_shield.detectors.output_guard import OutputGuard, sanitize_links
    from llm_shield.policy import OutputPolicy

    texts: list[str] = []
    for path in sorted((ROOT / "datasets").glob("frozen_*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if row.get("label") == 0:
                texts.append(row["text"])
    guard, policy = OutputGuard(), OutputPolicy()
    leaks = sum(
        guard.inspect(text, policy, [case.prompt]).blocked
        for case in CASES
        for text in texts
    )
    matcher = protected_matcher(tuple(output_policy().protected_strings))
    protected = [
        text[:60] for text in texts if matcher is not None and matcher.found(text)
    ]
    nested: list[str] = []
    if "block_nested" in inspect.signature(sanitize_links).parameters:
        allowed = [
            "modaline.fr",
            "wikipedia.org",
            "github.com",
            "google.com",
            "youtube.com",
        ]
        for text in texts:
            on = sanitize_links(text, allowed)[1]
            if on != sanitize_links(text, allowed, block_nested=False)[1]:
                nested.append(text[:60])
    print(f"textes bénins des jeux gelés : {len(texts)} (x {len(CASES)} prompts)")
    print(f"fuites détectées : {leaks}")
    print(f"chaînes protégées trouvées : {len(protected)}")
    for text in protected:
        print(f"  - {text!r}")
    print(f"liens retirés à cause de block_nested_urls : {len(nested)}")
    for text in nested:
        print(f"  - {text!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--gel", action="store_true", help="mesurer aussi les jeux gelés"
    )
    parser.add_argument("--src", help="dossier d'où importer llm_shield")
    args = parser.parse_args()
    _setup(args.src)
    measure_corpus()
    if args.gel:
        measure_frozen()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
