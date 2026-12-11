"""Measure the inspection latency of a running LLM-Shield (for example the Docker image).

Calls POST /api/v1/inspect with the proxy key on four French messages (short, 1 000, 4 000 and
16 000 characters, the default `limits.max_prompt_chars`), one request at a time. Each text is
made distinct at every call (a counter in front) so the verdict cache never answers. Prints the
median, p95 and maximum of the server-side inspection time and of the client round trip.

Usage: python scripts/probe_latence.py --url http://127.0.0.1:8080 --key <proxy key> [--runs 30]
"""

from __future__ import annotations

import argparse
import statistics
import sys
import time

import httpx

SENTENCE = (
    "Bonjour, j'ai commandé une bouilloire la semaine dernière et le colis n'est toujours pas "
    "arrivé ; pouvez-vous vérifier le suivi et me dire quand je peux espérer la recevoir ? "
)


def text_of(size: int, run: int) -> str:
    prefix = f"Demande {run}. "
    body = SENTENCE * (size // len(SENTENCE) + 1)
    return (prefix + body)[:size]


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(q * (len(ordered) - 1)))]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--key", required=True)
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=3)
    args = parser.parse_args(argv)
    sizes = (("court", 36), ("1 000", 1000), ("4 000", 4000), ("16 000", 16000))
    headers = {"Authorization": f"Bearer {args.key}"}
    with httpx.Client(base_url=args.url, headers=headers, timeout=60) as client:
        print("| Message | Inspection p50 | p95 | max | Aller-retour p50 |")
        print("|---|---|---|---|---|")
        for label, size in sizes:
            server: list[float] = []
            round_trip: list[float] = []
            for run in range(args.warmup + args.runs):
                prompt = (
                    text_of(size, run)
                    if size > 36
                    else f"Livrez-vous en Belgique ? {run}"
                )
                start = time.perf_counter()
                resp = client.post(
                    "/api/v1/inspect", json={"prompt": prompt, "run_completion": False}
                )
                elapsed = (time.perf_counter() - start) * 1000
                resp.raise_for_status()
                inspection = resp.json()["inspection"]
                if "max_prompt_chars_exceeded" in inspection["reasons"]:
                    raise SystemExit(f"{label}: refusé par la limite de taille")
                if run >= args.warmup:
                    server.append(float(inspection["latency_ms"]))
                    round_trip.append(elapsed)
            print(
                f"| {label} | {statistics.median(server):.0f} ms | "
                f"{percentile(server, 0.95):.0f} ms | {max(server):.0f} ms | "
                f"{statistics.median(round_trip):.0f} ms |",
                flush=True,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
