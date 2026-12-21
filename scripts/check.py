"""Run every quality gate (format, lint, types, tests, frontend) and exit non-zero if one fails.

The steps do not depend on each other: they run at the same time, each to its end, so one run
lists every failure. pytest shares its files between processes (`--dist loadfile`: the tests of
one file stay together, in order); its timing gates read the CPU time of their own thread.

Usage: python scripts/check.py [--backend-only]
Works on Linux, macOS and Windows: tools are launched through the current interpreter.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Each test process loads the classifiers: about half of the cores, at most six processes.
TEST_PROCESSES = max(2, min(6, (os.cpu_count() or 2) // 2))


def backend_steps() -> list[list[str]]:
    py = sys.executable
    return [
        [py, "-m", "ruff", "format", "--check", "backend", "scripts"],
        [py, "-m", "ruff", "check", "backend", "scripts"],
        [
            py,
            "-m",
            "mypy",
            "--config-file",
            "backend/pyproject.toml",
            "backend/llm_shield",
            "scripts",
        ],
        [
            py,
            "-m",
            "pytest",
            "backend/tests",
            "-q",
            "-p",
            "no:cacheprovider",
            "-n",
            str(TEST_PROCESSES),
            "--dist",
            "loadfile",
            "--cov=llm_shield",
            "--cov-fail-under=85",
        ],
    ]


def frontend_steps() -> list[list[str]]:
    npm = shutil.which("npm")
    if npm is None:
        raise SystemExit(
            "npm introuvable : installe Node.js ou lance avec --backend-only"
        )
    return [
        [npm, "--prefix", "frontend", "run", name]
        for name in ("typecheck", "test", "build")
    ]


def run(step: list[str], env: dict[str, str]) -> tuple[int, str, float]:
    """Exit code, output and duration (seconds) of a step."""
    start = time.perf_counter()
    done = subprocess.run(
        step,
        cwd=ROOT,
        env=env,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
    )
    return done.returncode, done.stdout, time.perf_counter() - start


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8")
    steps = backend_steps()
    if "--backend-only" not in argv:
        steps += frontend_steps()
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "backend"),
        "PYTHONIOENCODING": "utf-8",
    }
    failed = []
    with ThreadPoolExecutor(len(steps)) as pool:
        futures = {pool.submit(run, step, env): step for step in steps}
        for future in as_completed(futures):
            step = futures[future]
            label = " ".join([Path(step[0]).name, *step[1:]])
            code, output, seconds = future.result()
            print(f"==> {label} ({seconds:.0f} s)", flush=True)
            if code != 0:
                failed.append(label)
                print(output, flush=True)
            else:  # the last lines sum the step up (tests passed, coverage)
                print("\n".join(output.strip().splitlines()[-3:]), flush=True)
    for label in failed:
        print(f"ÉCHEC : {label}", file=sys.stderr)
    if failed:
        return 1
    print("check: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
