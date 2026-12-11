"""Run every quality gate (format, lint, types, tests, frontend) and exit non-zero on the first failure.

Usage: python scripts/check.py [--backend-only]
Works on Linux, macOS and Windows: tools are launched through the current interpreter.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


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
    for step in steps:
        label = " ".join(
            Path(part).name if i == 0 else part for i, part in enumerate(step)
        )
        print(f"==> {label}", flush=True)
        if subprocess.run(step, cwd=ROOT, env=env, check=False).returncode != 0:
            print(f"ÉCHEC : {label}", file=sys.stderr)
            return 1
    print("check: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
