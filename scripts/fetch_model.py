"""Download the shipped prompt-injection model and tokenizer, and verify their pinned SHA-256.

The files come from the GitHub release ``model-e5-v2`` and are written to ``models/``. A file
already present with the right hash is kept; a download whose hash differs is discarded and the
script fails, so a tampered or truncated file never reaches ``models/``.

Usage: python scripts/fetch_model.py [--dest models] [--base-url URL]
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import tempfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from llm_shield.detectors.injection import (
    MODEL_RELEASE_URL,
    MODEL_SHA256,
    sha256_file,
)


def fetch(name: str, expected: str, base_url: str, dest: Path) -> None:
    target = dest / name
    if target.exists() and sha256_file(target) == expected:
        print(f"{name} : déjà présent, SHA-256 conforme")
        return
    url = f"{base_url}/{name}"
    print(f"{name} : téléchargement depuis {url}")
    digest = hashlib.sha256()
    with tempfile.NamedTemporaryFile(dir=dest, delete=False, suffix=".part") as tmp:
        tmp_path = Path(tmp.name)
        try:
            with httpx.stream("GET", url, follow_redirects=True, timeout=120.0) as resp:
                resp.raise_for_status()
                for chunk in resp.iter_bytes(1 << 20):
                    digest.update(chunk)
                    tmp.write(chunk)
        except BaseException:
            tmp.close()
            tmp_path.unlink(missing_ok=True)
            raise
    actual = digest.hexdigest()
    if actual != expected:
        tmp_path.unlink(missing_ok=True)
        raise SystemExit(f"{name} : SHA-256 inattendu {actual} (attendu {expected})")
    # NamedTemporaryFile creates the file as 0600: make it readable by the service user.
    tmp_path.chmod(0o644)
    tmp_path.replace(target)
    print(f"{name} : SHA-256 conforme ({actual})")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dest", type=Path, default=ROOT / "models")
    parser.add_argument("--base-url", default=MODEL_RELEASE_URL)
    args = parser.parse_args(argv)
    args.dest.mkdir(parents=True, exist_ok=True)
    try:
        for name, expected in MODEL_SHA256.items():
            fetch(name, expected, args.base_url.rstrip("/"), args.dest)
    except httpx.HTTPError as exc:
        print(f"échec du téléchargement : {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
