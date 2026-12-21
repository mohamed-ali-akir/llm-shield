"""Files git stores byte for byte (`-text` in .gitattributes) keep LF line endings.

An editor on Windows can rewrite them in CRLF: git then commits a diff of the whole file, and a
hash pinned on its bytes no longer matches.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def crlf_files(root: Path = ROOT) -> list[str]:
    listing = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--eol", "scripts", "datasets", "GRILLE.md"],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    ).stdout
    # Columns: i/<index> w/<working tree> attr/<attributes>, then a tab and the path.
    return [
        line.split("\t", 1)[1]
        for line in listing.splitlines()
        if "attr/-text" in line and ("w/crlf" in line or "w/mixed" in line)
    ]


@pytest.mark.skipif(
    not (ROOT / ".git").exists() and not os.environ.get("CI"),
    reason="hors d'un dépôt git (archive des sources)",
)
def test_files_stored_byte_for_byte_have_lf_endings() -> None:
    assert crlf_files() == []


def test_a_crlf_script_is_reported(tmp_path: Path) -> None:
    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)

    (tmp_path / "scripts").mkdir()
    (tmp_path / ".gitattributes").write_bytes(b"scripts/*.py -text\n")
    (tmp_path / "scripts" / "lf.py").write_bytes(b"x = 1\n")
    (tmp_path / "scripts" / "crlf.py").write_bytes(b"x = 1\r\n")
    git("init", "-q")
    git("add", "-A")
    assert crlf_files(tmp_path) == ["scripts/crlf.py"]
