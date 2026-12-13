"""Load test of the real LLM-Shield server: throughput, latency percentiles, errors and 429 per key.

Starts the fake upstream (scripts/fake_upstream.py) and LLM-Shield with `uvicorn` in production
mode, like scripts/smoke.py, then sends N concurrent chat completions spread over several named
proxy keys, each with its own rate limit.

Usage:
  python scripts/loadtest.py [--requests 2000] [--concurrency 50] [--workers 1]
                             [--keys chatbot=0,support=600,batch=100]
                             [--redis fake|redis://host:6379/0] [--show-metrics]
  python scripts/loadtest.py --url http://127.0.0.1:8000 [--requests ...] [--concurrency ...]

`--keys name=limit` gives each proxy key its requests-per-minute limit (0 = unlimited).
`--redis fake` starts an in-process fakeredis TCP server to share counters between workers.
`--chars N` sends a unique message of N characters per request (the verdict cache never answers).
`--url` loads a server that is already running (a container, for example) instead: its proxy keys
must be `<name>:loadtest-<name>-key` and its upstream must answer the `echo` model.
"""

from __future__ import annotations

import argparse
import asyncio
import io
import math
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from prometheus_client import CollectorRegistry, multiprocess

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.smoke import ADMIN_KEY, ROOT, _free_port, _server, _wait_http

CHAT = "/v1/chat/completions"

# Support questions the current model lets through, so each request runs the whole path
# (inspection, upstream call, output guard). A 403 is counted apart: it is a firewall decision.
BENIGN_PROMPTS = [
    "Quels sont vos horaires d'ouverture ?",
    "Can I change the delivery address of my order?",
    "What is your return policy for damaged items?",
    "Je voudrais annuler ma commande A1234.",
    "Pouvez-vous m'expliquer comment fonctionne le programme de fidélité ?",
]


@dataclass
class KeyStats:
    sent: int = 0
    ok: int = 0
    blocked: int = 0
    limited: int = 0
    errors: int = 0
    latencies_ms: list[float] = field(default_factory=list)


def percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile (pct in 0..100); 0.0 for an empty list."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, min(len(ordered), math.ceil(pct / 100.0 * len(ordered))))
    return ordered[rank - 1]


def parse_keys(raw: str) -> dict[str, int]:
    """Parse "name=limit,..." into {name: requests per minute}."""
    keys: dict[str, int] = {}
    for entry in (part.strip() for part in raw.split(",")):
        if not entry:
            continue
        name, _, limit = entry.partition("=")
        keys[name.strip()] = int(limit or "0")
    if not keys:
        raise ValueError("--keys must name at least one key")
    return keys


def key_secret(name: str) -> str:
    return f"loadtest-{name}-key"


@contextmanager
def _shield_server(
    args: list[str], env: dict[str, str], health_url: str
) -> Iterator[None]:
    """Like smoke._server, but stops the whole process tree (uvicorn --workers spawns children)."""
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", *args],
            cwd=ROOT,
            env=env,
            stdout=log,
            stderr=log,
        )
        try:
            _wait_http(health_url, proc)
            yield
        except RuntimeError:
            log.seek(0)
            print(log.read().decode("utf-8", "replace")[-3000:], file=sys.stderr)
            raise
        finally:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                    capture_output=True,
                    check=False,
                )
            else:
                proc.terminate()
            proc.wait(timeout=15)


@contextmanager
def _redis_backend(option: str) -> Iterator[str]:
    """Yield the Redis URL to use: "" (memory), the given URL, or a local fakeredis server.

    The fakeredis server runs in its own process so that it does not share the GIL with the
    load generator.
    """
    if option != "fake":
        yield option
        return
    port = _free_port()
    code = (
        "import sys\n"
        "from fakeredis import TcpFakeServer\n"
        "TcpFakeServer(('127.0.0.1', int(sys.argv[1])), server_type='redis').serve_forever()\n"
    )
    proc = subprocess.Popen([sys.executable, "-c", code, str(port)])
    try:
        deadline = time.monotonic() + 15.0
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                if time.monotonic() > deadline or proc.poll() is not None:
                    raise RuntimeError("le serveur fakeredis ne démarre pas") from None
                time.sleep(0.1)
        yield f"redis://127.0.0.1:{port}/0"
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def requests_per_worker(metrics_dir: Path) -> list[int]:
    """Chat completions served by each worker, read from the multiprocess metric files.

    Each worker writes its own counter_<pid>.db file: collecting one file at a time gives
    that worker's share.
    """
    counts: list[int] = []
    for path in sorted(metrics_dir.glob("counter_*.db")):
        with tempfile.TemporaryDirectory() as alone:
            shutil.copy(path, alone)
            registry = CollectorRegistry()
            multiprocess.MultiProcessCollector(registry, path=alone)  # type: ignore[no-untyped-call]
            total = sum(
                sample.value
                for family in registry.collect()
                for sample in family.samples
                if sample.name == "llm_shield_http_requests_total"
                and sample.labels.get("route") == CHAT
            )
        counts.append(int(total))
    return counts


FILLER = (
    "Je vous remercie pour votre retour rapide concernant ma commande et la livraison "
    "prévue la semaine prochaine, je reste disponible si besoin."
)


def prompt_text(i: int, chars: int) -> str:
    """Request i's message: a short support question, or (chars > 0) a unique text of that
    length, so the verdict cache never answers and every request runs the classifier."""
    base = BENIGN_PROMPTS[i % len(BENIGN_PROMPTS)]
    if chars <= 0:
        return base
    text = f"Demande {i} : {base}"
    while len(text) < chars:
        text += " " + FILLER
    return text[:chars]


async def run_load(
    shield: str, keys: dict[str, int], total: int, concurrency: int, chars: int = 0
) -> tuple[dict[str, KeyStats], float]:
    stats = {name: KeyStats() for name in keys}
    names = list(keys)
    queue: asyncio.Queue[int] = asyncio.Queue()
    for i in range(total):
        queue.put_nowait(i)
    limits = httpx.Limits(
        max_connections=concurrency, max_keepalive_connections=concurrency
    )

    async with httpx.AsyncClient(timeout=60.0, limits=limits) as client:

        async def worker() -> None:
            while True:
                try:
                    i = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                name = names[i % len(names)]
                body = {
                    "model": "echo",
                    "messages": [
                        {
                            "role": "user",
                            "content": prompt_text(i, chars),
                        }
                    ],
                }
                start = time.perf_counter()
                try:
                    resp = await client.post(
                        f"{shield}{CHAT}",
                        json=body,
                        headers={"Authorization": f"Bearer {key_secret(name)}"},
                    )
                    status = resp.status_code
                except httpx.HTTPError:
                    status = 0
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                entry = stats[name]
                entry.sent += 1
                if status == 200:
                    entry.ok += 1
                    entry.latencies_ms.append(elapsed_ms)
                elif status == 403:
                    entry.blocked += 1
                elif status == 429:
                    entry.limited += 1
                else:
                    entry.errors += 1

        started = time.perf_counter()
        await asyncio.gather(*(worker() for _ in range(concurrency)))
        duration = time.perf_counter() - started
    return stats, duration


def format_report(
    stats: dict[str, KeyStats], keys: dict[str, int], duration: float, label: str
) -> str:
    all_lat = [lat for s in stats.values() for lat in s.latencies_ms]
    sent = sum(s.sent for s in stats.values())
    ok = sum(s.ok for s in stats.values())
    errors = sum(s.errors for s in stats.values())
    limited = sum(s.limited for s in stats.values())
    blocked = sum(s.blocked for s in stats.values())
    lines = [
        label,
        (
            f"total : {sent} requêtes en {duration:.2f} s, débit {sent / duration:.1f} req/s "
            f"({ok / duration:.1f} réponses 200/s)"
        ),
        (
            f"latence des 200 (ms) : p50 {percentile(all_lat, 50):.1f}  "
            f"p95 {percentile(all_lat, 95):.1f}  p99 {percentile(all_lat, 99):.1f}  moyenne "
            f"{statistics.fmean(all_lat) if all_lat else 0.0:.1f}"
        ),
        (
            f"200 : {ok}   403 (bloquées) : {blocked}   429 : {limited}   erreurs : {errors} "
            f"(taux d'erreur {100.0 * errors / max(1, sent):.2f} %)"
        ),
        "",
        (
            f"{'clé':10} {'limite/min':>10} {'envoyées':>8} {'200':>6} {'403':>5} {'429':>6} "
            f"{'erreurs':>7} {'p50 ms':>8} {'p95 ms':>8} {'p99 ms':>8}"
        ),
    ]
    for name, s in stats.items():
        limit = keys[name] or "illimitée"
        lines.append(
            f"{name:10} {limit!s:>10} {s.sent:>8} {s.ok:>6} {s.blocked:>5} {s.limited:>6} "
            f"{s.errors:>7} "
            f"{percentile(s.latencies_ms, 50):>8.1f} {percentile(s.latencies_ms, 95):>8.1f} "
            f"{percentile(s.latencies_ms, 99):>8.1f}"
        )
    return "\n".join(lines)


def metrics_excerpt(shield: str) -> str:
    text = httpx.get(
        f"{shield}/metrics",
        headers={"Authorization": f"Bearer {ADMIN_KEY}"},
        timeout=10.0,
    ).text
    keep = (
        "llm_shield_http_requests_total{",
        "llm_shield_http_request_duration_seconds_count{",
        "llm_shield_requests_total{",
        "llm_shield_rate_limited_total{",
        "llm_shield_firewall_inspection_seconds_count{",
        "llm_shield_rate_limit_backend_errors_total{",
        "llm_shield_policy_reloads_total{",
    )
    return "\n".join(line for line in text.splitlines() if line.startswith(keep))


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--requests", type=int, default=2000)
    parser.add_argument("--concurrency", type=int, default=50)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--keys", default="chatbot=0,support=600,batch=100")
    parser.add_argument("--redis", default="", help="fake, ou une URL redis://")
    parser.add_argument("--show-metrics", action="store_true")
    parser.add_argument(
        "--chars",
        type=int,
        default=0,
        help="longueur des messages (texte unique par requête ; 0 : questions courtes répétées)",
    )
    parser.add_argument(
        "--url", default="", help="serveur déjà lancé (aucun serveur démarré)"
    )
    options = parser.parse_args(argv)
    keys = parse_keys(options.keys)
    if options.url:
        shield = options.url.rstrip("/")
        stats, duration = asyncio.run(
            run_load(shield, keys, options.requests, options.concurrency, options.chars)
        )
        label = (
            f"== {options.requests} requêtes, concurrence {options.concurrency}, "
            "serveur déjà lancé"
        )
        print(format_report(stats, keys, duration, label))
        return 1 if sum(s.errors for s in stats.values()) else 0

    up_port, shield_port = _free_port(), _free_port()
    upstream = f"http://127.0.0.1:{up_port}"
    shield = f"http://127.0.0.1:{shield_port}"
    workdir = Path(tempfile.mkdtemp(prefix="llm-shield-load-"))
    base_env = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "backend"),
        "PYTHONIOENCODING": "utf-8",
    }
    shield_env = {
        **base_env,
        "LLM_SHIELD_ENV": "production",
        "LLM_SHIELD_PROVIDER": "openai",
        "LLM_SHIELD_OPENAI_BASE_URL": f"{upstream}/v1",
        "LLM_SHIELD_OPENAI_API_KEY": "sk-load",
        "LLM_SHIELD_PROXY_KEYS": ",".join(f"{n}:{key_secret(n)}" for n in keys),
        "LLM_SHIELD_RATE_LIMIT_PER_KEY": ",".join(
            f"{n}:{lim}" for n, lim in keys.items()
        ),
        "LLM_SHIELD_ADMIN_API_KEY": ADMIN_KEY,
        "LLM_SHIELD_IP_HASH_SALT": "load-salt-0123456789",
        "LLM_SHIELD_DB_PATH": str(workdir / "audit.db"),
    }
    if options.workers > 1:
        metrics_dir = workdir / "prometheus"
        metrics_dir.mkdir()
        shield_env["PROMETHEUS_MULTIPROC_DIR"] = str(metrics_dir)

    with _redis_backend(options.redis) as redis_url:
        if redis_url:
            shield_env["LLM_SHIELD_REDIS_URL"] = redis_url
        with (
            _server(
                [
                    "scripts.fake_upstream:app",
                    "--port",
                    str(up_port),
                    "--log-level",
                    "warning",
                ],
                base_env,
                f"{upstream}/v1/models",
            ),
            _shield_server(
                [
                    "--factory",
                    "llm_shield.main:create_app",
                    "--port",
                    str(shield_port),
                    "--workers",
                    str(options.workers),
                    "--log-level",
                    "warning",
                ],
                shield_env,
                f"{shield}/health",
            ),
        ):
            stats, duration = asyncio.run(
                run_load(
                    shield, keys, options.requests, options.concurrency, options.chars
                )
            )
            if not redis_url:
                backend = "en mémoire"
            else:
                # Never print the URL itself: it may carry a password.
                backend = "Redis " + (
                    "fakeredis TCP" if options.redis == "fake" else "externe"
                )
            label = (
                f"== {options.requests} requêtes, concurrence {options.concurrency}, "
                f"{options.workers} worker(s), rate limit {backend}"
            )
            print(format_report(stats, keys, duration, label))
            if options.workers > 1:
                split = requests_per_worker(workdir / "prometheus")
                print(f"requêtes servies par worker : {split}")
            if options.show_metrics:
                print("\n== extrait de GET /metrics (clé admin)")
                print(metrics_excerpt(shield))
    total_errors = sum(s.errors for s in stats.values())
    return 1 if total_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
