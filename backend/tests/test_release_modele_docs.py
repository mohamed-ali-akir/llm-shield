"""The install docs must name the model release that the code downloads."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE = re.compile(r"model-e5-v\d+")
INSTALL_DOCS = ("README.md", "docs/DEPLOIEMENT.md", "docs/EXPLOITATION.md", "docs/PILOTE.md")


def code_release() -> str:
    source = (ROOT / "backend/llm_shield/detectors/injection.py").read_text(encoding="utf-8")
    url = re.search(r'MODEL_RELEASE_URL = "([^"]+)"', source)
    assert url, "MODEL_RELEASE_URL introuvable dans injection.py"
    release = RELEASE.search(url.group(1))
    assert release, "MODEL_RELEASE_URL ne nomme aucune release model-e5-vN"
    return release.group(0)


def stale_mentions(root: Path = ROOT) -> list[str]:
    current = code_release()
    found = []
    for doc in INSTALL_DOCS:
        path = root / doc
        if not path.exists():
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for release in RELEASE.findall(line):
                if release != current:
                    found.append(f"{doc}:{number} cite {release}, le code télécharge {current}")
    return found


def test_install_docs_name_the_downloaded_release() -> None:
    assert stale_mentions() == []


def test_fetch_script_downloads_the_same_release() -> None:
    script = (ROOT / "scripts/fetch_model.py").read_text(encoding="utf-8")
    assert set(RELEASE.findall(script)) == {code_release()}
