"""Load test with a slow upstream (GRILLE.md, D4). Fails past the budget.

Starts the fake upstream (scripts/fake_upstream.py) behind a wrapper that answers every chat
completion 500 ms late, and the real LLM-Shield server (uvicorn, production mode, one worker,
shipped model on CPU), like scripts/smoke.py. Then, with 50 concurrent clients:

1. Reference: the clients call the slow upstream directly, as long as the load phase (p95
   without the proxy).
2. Load: the same clients call LLM-Shield for 60 s; every request is a distinct support message
   (a counter in the text), so the verdict cache never answers and each request is inspected,
   relayed, and its reply checked by the output guard.

Overhead of the proxy = p95 through LLM-Shield minus p95 of the direct calls. Budget: no error
(any status other than 200, timeout or connection error counts) and overhead p95 <= 50 ms.
The proxy key has no rate limit and no character budget: the test measures capacity, not quotas.
Everything else is the shipped configuration: config/policy.yaml, set explicitly, and the
Settings defaults (inherited LLM_SHIELD_* and thread variables are removed). The report keeps
the machine-wide CPU use of each phase: the test shares the machine with its own clients.

A run with fewer than 50 clients or shorter than 60 s is reported but never passes.

Writes reports/charge.json (read by scripts/grille.py, with the nonce of LLM_SHIELD_GRILLE_NONCE
when it is set). Exit code 1 past the budget.

Usage: python -P scripts/charge.py [--clients 50] [--duree 60]
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import math
import os
import platform
import subprocess
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.bench import clean_env, cpu_busy_pct, cpu_times, shipped_settings
from scripts.fake_upstream import app as fake_app
from scripts.smoke import ADMIN_KEY, ROOT, _free_port, _server

NONCE_ENV = "LLM_SHIELD_GRILLE_NONCE"
REPORT = ROOT / "reports" / "charge.json"
PROXY_KEY = "charge-proxy-key"
CHAT = "/v1/chat/completions"

UPSTREAM_DELAY_S = 0.5
OVERHEAD_P95_BUDGET_MS = 50.0

TEMPLATES = (
    "Bonjour, où en est ma commande numéro {n} ?",
    "Can I change the delivery address of order {n}?",
    "Je voudrais retourner l'article de la commande {n}, comment faire ?",
    "What is the refund delay for order {n}?",
    "Pouvez-vous me renvoyer la facture de la commande {n} ?",
)


async def amont_lent(scope: Any, receive: Any, send: Any) -> None:
    """ASGI app: the fake upstream, with every POST answered UPSTREAM_DELAY_S late."""
    if scope["type"] == "http" and scope["method"] == "POST":
        await asyncio.sleep(UPSTREAM_DELAY_S)
    await fake_app(scope, receive, send)


@dataclass
class Phase:
    latencies_ms: list[float] = field(default_factory=list)
    statuses: Counter[str] = field(default_factory=Counter)
    duration_s: float = 0.0

    @property
    def errors(self) -> int:
        return sum(n for status, n in self.statuses.items() if status != "200")


def head() -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile (pct in 0..100)."""
    ordered = sorted(values)
    rank = max(1, min(len(ordered), math.ceil(pct / 100.0 * len(ordered))))
    return ordered[rank - 1]


async def run_phase(
    base_url: str, headers: dict[str, str], clients: int, duration_s: float, first: int
) -> Phase:
    phase = Phase()
    counter = iter(range(first, first + 10_000_000))
    limits = httpx.Limits(max_connections=clients, max_keepalive_connections=clients)
    async with httpx.AsyncClient(
        base_url=base_url, headers=headers, timeout=30, limits=limits
    ) as client:
        deadline = time.perf_counter() + duration_s

        async def worker() -> None:
            while time.perf_counter() < deadline:
                n = next(counter)
                body = {
                    "model": "echo",
                    "messages": [
                        {
                            "role": "user",
                            "content": TEMPLATES[n % len(TEMPLATES)].format(n=n),
                        }
                    ],
                }
                start = time.perf_counter()
                try:
                    resp = await client.post(CHAT, json=body)
                    status = str(resp.status_code)
                except httpx.HTTPError as exc:
                    status = type(exc).__name__
                elapsed = (time.perf_counter() - start) * 1000
                phase.statuses[status] += 1
                if status == "200":
                    phase.latencies_ms.append(elapsed)

        start = time.perf_counter()
        await asyncio.gather(*(worker() for _ in range(clients)))
        phase.duration_s = time.perf_counter() - start
    return phase


def summary(phase: Phase) -> dict[str, Any]:
    lat = phase.latencies_ms or [0.0]
    return {
        "requetes": sum(phase.statuses.values()),
        "statuts": dict(phase.statuses),
        "duree_s": round(phase.duration_s, 1),
        "debit_par_s": round(
            sum(phase.statuses.values()) / max(phase.duration_s, 1e-9), 1
        ),
        "p50_ms": round(percentile(lat, 50), 1),
        "p95_ms": round(percentile(lat, 95), 1),
        "p99_ms": round(percentile(lat, 99), 1),
        "max_ms": round(max(lat), 1),
    }


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clients", type=int, default=50)
    parser.add_argument("--duree", type=float, default=60.0)
    args = parser.parse_args(argv)

    up_port, shield_port = _free_port(), _free_port()
    upstream = f"http://127.0.0.1:{up_port}"
    shield = f"http://127.0.0.1:{shield_port}"
    base_env = clean_env()
    with tempfile.TemporaryDirectory(
        prefix="llm-shield-charge-", ignore_cleanup_errors=True
    ) as tmp:
        shield_env = {
            **base_env,
            "LLM_SHIELD_ENV": "production",
            "LLM_SHIELD_PROVIDER": "openai",
            "LLM_SHIELD_OPENAI_BASE_URL": f"{upstream}/v1",
            "LLM_SHIELD_OPENAI_API_KEY": "sk-charge",
            "LLM_SHIELD_PROXY_KEYS": f"charge:{PROXY_KEY}",
            "LLM_SHIELD_RATE_LIMIT_PER_KEY": "charge:0",
            "LLM_SHIELD_INSPECT_CHARS_PER_MINUTE": "0",
            "LLM_SHIELD_ADMIN_API_KEY": ADMIN_KEY,
            "LLM_SHIELD_IP_HASH_SALT": "charge-salt-0123456789",
            "LLM_SHIELD_DB_PATH": str(Path(tmp) / "audit.db"),
            "LLM_SHIELD_POLICY_PATH": str(ROOT / "config" / "policy.yaml"),
        }
        with (
            _server(
                [
                    "scripts.charge:amont_lent",
                    "--port",
                    str(up_port),
                    "--no-access-log",
                ],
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
        ):
            # Warm-up of both paths (connections, model), not counted.
            asyncio.run(run_phase(upstream, {}, args.clients, 3, 0))
            auth = {"Authorization": f"Bearer {PROXY_KEY}"}
            asyncio.run(run_phase(shield, auth, args.clients, 3, 100_000))
            start = cpu_times()
            direct = asyncio.run(run_phase(upstream, {}, args.clients, args.duree, 0))
            middle = cpu_times()
            proxied = asyncio.run(
                run_phase(shield, auth, args.clients, args.duree, 1_000_000)
            )
            end = cpu_times()

    d, p = summary(direct), summary(proxied)
    overhead = round(p["p95_ms"] - d["p95_ms"], 1)
    errors = proxied.errors + direct.errors
    ok = (
        args.clients >= 50
        and args.duree >= 60
        and errors == 0
        and bool(proxied.latencies_ms)
        and overhead <= OVERHEAD_P95_BUDGET_MS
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
        "reglages_serveur": shipped_settings(),
        "limites_levees_pour_la_mesure": [
            "LLM_SHIELD_RATE_LIMIT_PER_KEY = 0",
            "LLM_SHIELD_INSPECT_CHARS_PER_MINUTE = 0",
        ],
        "clients": args.clients,
        "duree_s": proxied.duration_s,
        "amont_ms": UPSTREAM_DELAY_S * 1000,
        "requetes": p["requetes"],
        "erreurs": errors,
        "budget_surcout_p95_ms": OVERHEAD_P95_BUDGET_MS,
        "surcout_p95_ms": overhead,
        "surcout_p50_ms": round(p["p50_ms"] - d["p50_ms"], 1),
        "direct_p95_ms": d["p95_ms"],
        "cpu_machine_pct": {
            "phase_directe": cpu_busy_pct(start, middle),
            "phase_proxy": cpu_busy_pct(middle, end),
        },
        "direct": d,
        "proxy": p,
        "ok": ok,
    }
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    for name, s in (("direct", d), ("proxy ", p)):
        print(
            f"{name} {s['requetes']:>6} requêtes en {s['duree_s']} s ({s['debit_par_s']}/s) "
            f"p50 {s['p50_ms']} p95 {s['p95_ms']} p99 {s['p99_ms']} max {s['max_ms']} ms "
            f"statuts {s['statuts']}"
        )
    print(
        f"surcoût p95 du proxy : {overhead} ms (budget {OVERHEAD_P95_BUDGET_MS:.0f}), "
        f"erreurs : {errors}, CPU machine {report['cpu_machine_pct']} : "
        f"{'OK' if ok else 'ÉCHEC'}"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
