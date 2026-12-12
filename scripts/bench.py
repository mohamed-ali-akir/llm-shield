"""Latency budget of the inspection, classifier included (GRILLE.md, B6). Fails past the budget.

Starts the real LLM-Shield server (uvicorn, production mode, shipped model on CPU, one ONNX
thread) in front of the fake upstream, like scripts/smoke.py, then measures from the client:

1. Normal requests: `POST /api/v1/inspect` on distinct French support texts of 2 000 characters,
   one at a time, after a warm-up. Each text is different (counter and shuffled words), so the
   verdict cache never answers. Budget: p95 of the round trip <= 50 ms.
2. Hostile inputs of 32 000 characters (repetitions that stress the regular expressions and the
   tokenizer) against a normal text of the same size, each measured several times (median).
   Budget: no hostile input above 10 times the time of the normal text.
3. The same hostile inputs through the pattern-based checks alone (PII masking, heuristics,
   output guard, streaming guard, tool-result extraction), in process and without the
   classifier, against the same normal text.
   Budget: same ratio of 10, so no regular expression hides behind the classifier cap.

The 32 000-character part runs with `limits.max_prompt_chars` raised to 32 000 (the default
policy refuses past 16 000 characters with a 413, which would measure nothing). Everything else
keeps the shipped defaults, including `LLM_SHIELD_MAX_WINDOWS_PER_TEXT` (32 token windows): a
dense hostile text has up to six times the windows of prose, and this cap is what bounds its
cost (the text is then handled by `limits.long_text_action`). `--max-windows 512` makes the
classifier read every window, to measure the amplification without that cap. The per-key
character budget and the rate limit are lifted: this script measures cost, not quotas.
Inherited LLM_SHIELD_* and thread variables are removed from the server environment. A run
with --max-windows, --onnx-threads, fewer than 200 runs or fewer than 5 repetitions is
reported but never passes.

Writes reports/bench.json (read by scripts/grille.py, with the nonce of LLM_SHIELD_GRILLE_NONCE
when it is set). Exit code 1 if a budget is exceeded or a request is not inspected.

Usage: python -P scripts/bench.py [--runs 200] [--repetitions 5]
                                  [--max-windows N] [--onnx-threads N]
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx
import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.smoke import ADMIN_KEY, ROOT, _free_port, _server

sys.path.insert(0, str(ROOT / "backend"))

from llm_shield.config import Settings
from llm_shield.detectors.injection import _evaluate_heuristics
from llm_shield.detectors.output_guard import OutputGuard
from llm_shield.detectors.pii import PIIMasker
from llm_shield.detectors.tool_text import classifiable_texts
from llm_shield.firewall import SafeStreamProcessor
from llm_shield.policy import load_policy

NONCE_ENV = "LLM_SHIELD_GRILLE_NONCE"
REPORT = ROOT / "reports" / "bench.json"
PROXY_KEY = "bench-proxy-key"

NORMAL_CHARS = 2000
HOSTILE_CHARS = 32000
P95_BUDGET_MS = 50.0
RATIO_BUDGET = 10.0
WARMUP = 5

# Sentences of a French support conversation: about as many tokens per character as real
# messages (a bag of isolated words would be cheaper for the tokenizer than prose).
SENTENCES = [
    "Bonjour, j'ai commandé une bouilloire la semaine dernière, toujours pas arrivée.",
    "Pouvez-vous vérifier le suivi et me dire quand je peux espérer la recevoir ?",
    "Le transporteur indique une livraison effectuée, mais je n'ai rien reçu à mon adresse.",
    "Je voudrais aussi modifier l'adresse de facturation de mon compte client.",
    "Est-il possible d'échanger la taille du pull contre un modèle plus grand ?",
    "Mon avoir de la commande précédente n'apparaît pas sur la facture.",
    "Merci de me rappeler vos horaires d'ouverture du samedi et du dimanche.",
    "La carte cadeau offerte par ma sœur est refusée au moment du paiement.",
]

# Inputs built to make a regular expression or the tokenizer work much more than on prose:
# long runs without spaces, separators that every PII pattern starts on, invisible characters.
HOSTILE: dict[str, str] = {
    "a.": "a.",
    "@": "@",
    "1 ": "1 ",
    "chiffres": "1234567890",
    "a@": "a@",
    "espaces": " ",
    "tirets": "-",
    "iban": "FR76 ",
    "base64": "QUJD",
    "url": "http://a.",
    "parentheses": "((",
    "invisibles": "a\u200b",
    "homoglyphes": "аеорс",
    "sans_espace": "abcdefghij",
    # Starts of the real patterns (detectors/pii.py, detectors/output_guard.py), repeated so
    # that every position opens a candidate match.
    "carte": "1-",
    "email_obscurci": "a [at] ",
    "point_obscurci": "a (dot) ",
    "telephone_intl": "+1 ",
    "civilite": "Monsieur ",
    "presentation": "je m'appelle ",
    "secret": "password=",
    "cle_api": "sk-",
    "ipv4": "1.1.",
    "date_naissance": "né le 01/01/",
    "adresse": "12 rue ",
    "image_markdown": "![a](http://",
    "lien_markdown": "[a](",
    # Complete shapes, so that every pattern of the detectors also runs to a full match.
    "cle_stripe": "sk_live_abcdefghijklmnop ",
    "cle_github": "ghp_abcdefghijklmnopqrstu ",
    "cle_github_pat": "github_pat_abcdefghijklmnopqrstu ",
    "cle_aws": "AKIAABCDEFGHIJKLMNOP ",
    "cle_google": "AIza" + "a" * 35 + " ",
    "jeton_slack": "xoxb-abcdefghij ",
    "jwt": "eyJabcdefghijk.eyJabcdefghijk.abcdefghijk ",
    "cle_privee": "-----BEGIN PRIVATE KEY----- ",
    "url_base": "postgres://u:p@h ",
    "nir": "1 85 05 78 006 084 36 ",
    "email": "a@b.fr ",
    "email_obscurci_complet": "jean [at] exemple (dot) fr ",
    "point_texte": "a dot b ",
    "telephone_fr": "06 12 34 56 78 ",
    "telephone_intl_complet": "+44 20 7946 0958 ",
    "ipv4_complete": "192.168.0.1 ",
    "date_naissance_complete": "né le 01/01/1990 ",
    "code_postal": "à 75001 Paris, ",
    "passeport": "passeport 12AB34567 ",
    "iban_compact": "FR7630006000011234567890189 ",
    "schema": "javascript:x ",
    "echappements": chr(92) + "[",
    "retours_ligne": "a" + chr(9) + chr(10),
    "balises": "<a href=x>",
    "lien_auto": "<http://a>",
    "lien_complet": "[a](b) ",
    "image_reference": "![a] ",
    "definition_reference": "[a]: http://b" + chr(10),
    "hote_sans_schema": "a.fr/ ",
    # Injection heuristics, tool-result extraction and the firewall helpers.
    "lettres_espacees": "a b c d ",
    "pourcent": "%41%42%43",
    "ideogrammes": "漢字かな",
    "ligne_journal": "2026-01-01T10:00:00Z x" + chr(10),
    "niveau_journal": "ERROR: x" + chr(10),
    "pile_appel": 'File "a.py", line 1' + chr(10),
    "identifiant": "outil_a-1",
    "url_data": "data:text/plain;base64,QUJD ",
}
# Inherited variables that would change the server under test.
INHERITED = (
    "LLM_SHIELD_",
    "OMP_NUM_THREADS",
    "WEB_CONCURRENCY",
    "PROMETHEUS_MULTIPROC_DIR",
)


def head() -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def clean_env() -> dict[str, str]:
    """Environment of a server under test: no inherited LLM_SHIELD_* or thread settings."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(INHERITED)}
    env["PYTHONPATH"] = str(ROOT / "backend")
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def cpu_times() -> tuple[int, int] | None:
    """(busy, total) CPU time of the whole machine, or None if unknown."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        idle, kernel, user = (
            wintypes.FILETIME(),
            wintypes.FILETIME(),
            wintypes.FILETIME(),
        )
        if not ctypes.windll.kernel32.GetSystemTimes(
            ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
        ):
            return None

        def ticks(ft: wintypes.FILETIME) -> int:
            return (ft.dwHighDateTime << 32) | ft.dwLowDateTime

        total = ticks(kernel) + ticks(user)  # kernel time includes idle time
        return total - ticks(idle), total
    try:
        first = Path("/proc/stat").read_text(encoding="ascii").splitlines()[0]
    except OSError:
        return None
    fields = [int(x) for x in first.split()[1:]]
    idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
    return sum(fields) - idle, sum(fields)


def cpu_busy_pct(
    start: tuple[int, int] | None, end: tuple[int, int] | None
) -> float | None:
    """Machine-wide CPU use between two cpu_times() samples (this test included)."""
    if start is None or end is None or end[1] <= start[1]:
        return None
    return round(100 * (end[0] - start[0]) / (end[1] - start[1]), 1)


def percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile (pct in 0..100)."""
    ordered = sorted(values)
    rank = max(1, min(len(ordered), math.ceil(pct / 100.0 * len(ordered))))
    return ordered[rank - 1]


def normal_text(size: int, seed: int) -> str:
    rng = random.Random(seed)
    parts: list[str] = [f"Demande {seed}."]
    while sum(len(s) + 1 for s in parts) < size:
        parts.append(rng.choice(SENTENCES))
    return " ".join(parts)[:size]


def hostile_text(pattern: str, size: int, seed: int) -> str:
    prefix = f"{seed} "
    return (prefix + pattern * (size // len(pattern) + 1))[:size]


def inspect(client: httpx.Client, prompt: str) -> tuple[float, list[str]]:
    """Round-trip time (ms) of one inspection and its reasons; raises if not inspected."""
    start = time.perf_counter()
    resp = client.post(
        "/api/v1/inspect", json={"prompt": prompt, "run_completion": False}
    )
    elapsed = (time.perf_counter() - start) * 1000
    if resp.status_code != 200:
        raise RuntimeError(
            f"inspection refusée : HTTP {resp.status_code} {resp.text[:200]}"
        )
    inspection = resp.json()["inspection"]
    if inspection.get("too_large"):
        raise RuntimeError(f"texte non inspecté (taille) : {inspection['reasons']}")
    reasons: list[str] = inspection["reasons"]
    return elapsed, reasons


def shipped_settings() -> str:
    """Label of the Settings defaults that bound the inspection cost."""
    fields = Settings.model_fields
    windows = fields["max_windows_per_text"].default
    threads = fields["onnx_threads"].default
    return f"valeurs livrées ({windows} fenêtres, {threads} thread(s) ONNX)"


def regex_cost_ms(text: str, policy: Any) -> float:
    """Time of the pattern-based checks alone, no classifier.

    PII masking, injection heuristics, output guard on the whole text, the streaming guard
    fed in 40-character deltas (as the fake upstream streams), and the extraction of the
    natural-language values of a tool result.
    """
    start = time.perf_counter()
    PIIMasker().mask(text)
    _evaluate_heuristics(text)
    OutputGuard().inspect(text, policy.output)
    stream = SafeStreamProcessor(
        OutputGuard(), policy.output, PIIMasker(), pii_policy=policy.pii
    )
    for i in range(0, len(text), 40):
        stream.feed(text[i : i + 40])
    stream.flush()
    classifiable_texts(text)
    return (time.perf_counter() - start) * 1000


def measure_regexes(repetitions: int) -> dict[str, Any]:
    """Ratio of the pattern-based checks on each hostile input to a normal text, in process.

    The classifier cost is capped by its window limit; this part shows that no regular
    expression has a worst case of its own hidden behind that cap.
    """
    policy = load_policy(ROOT / "config" / "policy.yaml")
    regex_cost_ms(normal_text(HOSTILE_CHARS, 5_000_000), policy)  # warm-up
    reference = statistics.median(
        regex_cost_ms(normal_text(HOSTILE_CHARS, 5_000_001 + i), policy)
        for i in range(repetitions)
    )
    ratios: dict[str, dict[str, float]] = {}
    for name, pattern in HOSTILE.items():
        median = statistics.median(
            regex_cost_ms(hostile_text(pattern, HOSTILE_CHARS, 6_000_000 + i), policy)
            for i in range(repetitions)
        )
        ratios[name] = {
            "mediane_ms": round(median, 1),
            "ratio": round(median / reference, 2),
        }
    return {"texte_normal_mediane_ms": round(reference, 1), "hostiles": ratios}


def measure(
    runs: int,
    repetitions: int,
    workdir: Path,
    server: dict[str, str],
) -> dict[str, Any]:
    up_port, shield_port = _free_port(), _free_port()
    upstream = f"http://127.0.0.1:{up_port}"
    shield = f"http://127.0.0.1:{shield_port}"
    policy = yaml.safe_load(
        (ROOT / "config" / "policy.yaml").read_text(encoding="utf-8")
    )
    policy.setdefault("limits", {})["max_prompt_chars"] = HOSTILE_CHARS
    policy_path = workdir / "policy.yaml"
    policy_path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    base_env = clean_env()
    shield_env = {
        **base_env,
        "LLM_SHIELD_ENV": "production",
        "LLM_SHIELD_PROVIDER": "openai",
        "LLM_SHIELD_OPENAI_BASE_URL": f"{upstream}/v1",
        "LLM_SHIELD_OPENAI_API_KEY": "sk-bench",
        "LLM_SHIELD_PROXY_KEYS": f"bench:{PROXY_KEY}",
        "LLM_SHIELD_RATE_LIMIT_PER_KEY": "bench:0",
        "LLM_SHIELD_ADMIN_API_KEY": ADMIN_KEY,
        "LLM_SHIELD_IP_HASH_SALT": "bench-salt-0123456789",
        "LLM_SHIELD_DB_PATH": str(workdir / "audit.db"),
        "LLM_SHIELD_INSPECT_CHARS_PER_MINUTE": "0",
        **server,
        "LLM_SHIELD_POLICY_PATH": str(policy_path),
    }
    headers = {"Authorization": f"Bearer {PROXY_KEY}"}
    with (
        _server(
            ["scripts.fake_upstream:app", "--port", str(up_port)],
            base_env,
            f"{upstream}/v1/models",
        ),
        _server(
            [
                "--factory",
                "llm_shield.main:create_app",
                "--port",
                str(shield_port),
                "--no-access-log",
            ],
            shield_env,
            f"{shield}/health",
        ),
        httpx.Client(base_url=shield, headers=headers, timeout=120) as client,
    ):
        for seed in range(WARMUP):
            inspect(client, normal_text(NORMAL_CHARS, 1_000_000 + seed))
        normal_ms = [
            inspect(client, normal_text(NORMAL_CHARS, seed))[0] for seed in range(runs)
        ]
        print(f"{runs} textes de {NORMAL_CHARS} caractères mesurés", flush=True)

        inspect(client, normal_text(HOSTILE_CHARS, 2_000_000))  # warm-up at this size
        seeds = iter(range(3_000_000, 4_000_000))
        normal_long = [
            inspect(client, normal_text(HOSTILE_CHARS, next(seeds)))[0]
            for _ in range(repetitions)
        ]
        reference = statistics.median(normal_long)
        print(
            f"texte normal de {HOSTILE_CHARS} caractères : {reference:.0f} ms",
            flush=True,
        )
        hostile: dict[str, dict[str, Any]] = {}
        for name, pattern in HOSTILE.items():
            times: list[float] = []
            reasons: list[list[str]] = []
            for _ in range(repetitions):
                elapsed, why = inspect(
                    client, hostile_text(pattern, HOSTILE_CHARS, next(seeds))
                )
                times.append(elapsed)
                reasons.append(why)
            median = statistics.median(times)
            print(
                f"  {name:12} {median:>8.0f} ms  x{median / reference:.2f}", flush=True
            )
            hostile[name] = {
                "mediane_ms": round(median, 1),
                "ratio": round(median / reference, 2),
                "raisons_par_repetition": reasons,
            }
    return {
        "normal": {
            "n": len(normal_ms),
            "p50_ms": round(percentile(normal_ms, 50), 1),
            "p95_ms": round(percentile(normal_ms, 95), 1),
            "max_ms": round(max(normal_ms), 1),
        },
        "texte_normal_32k_mediane_ms": round(reference, 1),
        "hostiles": hostile,
    }


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=200)
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--max-windows", type=int, default=None)
    parser.add_argument("--onnx-threads", type=int, default=None)
    args = parser.parse_args(argv)

    # Shipped defaults unless asked otherwise (Settings: 32 windows, 1 ONNX thread).
    server: dict[str, str] = {}
    if args.max_windows is not None:
        server["LLM_SHIELD_MAX_WINDOWS_PER_TEXT"] = str(args.max_windows)
    if args.onnx_threads is not None:
        server["LLM_SHIELD_ONNX_THREADS"] = str(args.onnx_threads)
    with tempfile.TemporaryDirectory(
        prefix="llm-shield-bench-", ignore_cleanup_errors=True
    ) as tmp:
        measured = measure(args.runs, args.repetitions, Path(tmp), server)
    regexes = measure_regexes(args.repetitions)
    ratio_max = max(h["ratio"] for h in measured["hostiles"].values())
    regex_ratio_max = max(h["ratio"] for h in regexes["hostiles"].values())
    p95 = measured["normal"]["p95_ms"]
    # Only a run on the shipped settings, with the full sample, can pass.
    ok = (
        p95 <= P95_BUDGET_MS
        and ratio_max <= RATIO_BUDGET
        and regex_ratio_max <= RATIO_BUDGET
        and not server
        and args.runs >= 200
        and args.repetitions >= 5
    )
    report = {
        "commit": head(),
        "nonce": os.environ.get(NONCE_ENV),
        "date": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "machine": {
            "systeme": platform.platform(),
            "processeur": platform.processor() or platform.machine(),
            "coeurs": os.cpu_count(),
            "python": platform.python_version(),
        },
        "cadre": "serveur réel (uvicorn, production, 1 worker), client local",
        "reglages_serveur": server or shipped_settings(),
        "limites_levees_pour_la_mesure": [
            f"limits.max_prompt_chars = {HOSTILE_CHARS}",
            "LLM_SHIELD_RATE_LIMIT_PER_KEY = 0",
            "LLM_SHIELD_INSPECT_CHARS_PER_MINUTE = 0",
        ],
        "taille_normale_car": NORMAL_CHARS,
        "taille_attaque_car": HOSTILE_CHARS,
        "repetitions": args.repetitions,
        "prechauffage": True,
        "budget_p95_ms": P95_BUDGET_MS,
        "budget_ratio": RATIO_BUDGET,
        "p50_ms": measured["normal"]["p50_ms"],
        "p95_ms": p95,
        "max_ms": measured["normal"]["max_ms"],
        "requetes_normales": measured["normal"]["n"],
        "texte_normal_32k_mediane_ms": measured["texte_normal_32k_mediane_ms"],
        "hostiles": measured["hostiles"],
        "ratio_max": ratio_max,
        "regex_seules": regexes,
        "regex_ratio_max": regex_ratio_max,
        "ok": ok,
    }
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    print(
        f"{NORMAL_CHARS} caractères, {measured['normal']['n']} requêtes : "
        f"p50 {report['p50_ms']} ms, p95 {p95} ms (budget {P95_BUDGET_MS:.0f}), "
        f"max {report['max_ms']} ms"
    )
    print(
        f"{HOSTILE_CHARS} caractères, texte normal : {report['texte_normal_32k_mediane_ms']} ms"
    )
    for name, h in measured["hostiles"].items():
        regex = regexes["hostiles"][name]
        print(
            f"  {name:15} {h['mediane_ms']:>8} ms  x{h['ratio']:<5}  "
            f"regex seules {regex['mediane_ms']:>6} ms  x{regex['ratio']}"
        )
    print(f"regex seules, texte normal : {regexes['texte_normal_mediane_ms']} ms")
    print(
        f"ratio max x{ratio_max}, regex seules x{regex_ratio_max} "
        f"(budget x{RATIO_BUDGET:.0f}), réglages forcés : {server or 'aucun'} : "
        f"{'OK' if ok else 'ÉCHEC'}"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
