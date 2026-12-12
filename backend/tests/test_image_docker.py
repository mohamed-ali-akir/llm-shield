"""Supply chain of the production image (GRILLE.md, C6): non-root user, read-only code.

The Dockerfile checks run everywhere. The image checks need Docker and the image built by the CI
step "Verify production Docker image builds" (`llm-shield:ci`, or LLM_SHIELD_DOCKER_IMAGE): they
are skipped on a machine without Docker, and fail in CI (CI=true) when Docker or the image is
missing, so the CI never passes without running them.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = ROOT / "Dockerfile"
IMAGE = os.environ.get("LLM_SHIELD_DOCKER_IMAGE", "llm-shield:ci")
IN_CI = os.environ.get("CI", "").lower() == "true"


def _final_stage(text: str) -> list[tuple[str, str]]:
    """(instruction, arguments) of the last stage, continuation lines joined."""
    joined = re.sub(r"\\\r?\n", " ", text)
    instructions = []
    for line in joined.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        keyword, _, rest = line.partition(" ")
        instructions.append((keyword.upper(), rest.strip()))
    starts = [i for i, (kw, _) in enumerate(instructions) if kw == "FROM"]
    return instructions[starts[-1] :]


def _is_root(user: str) -> bool:
    name = user.split(":")[0].strip()
    return name in ("", "root", "0")


def test_final_stage_ends_as_non_root_user_after_every_run() -> None:
    stage = _final_stage(DOCKERFILE.read_text(encoding="utf-8"))
    users = [i for i, (kw, _) in enumerate(stage) if kw == "USER"]
    assert users, "la dernière étape du Dockerfile ne fixe aucun USER : l'image tourne en root"
    last_user = users[-1]
    assert not _is_root(stage[last_user][1]), f"USER final : {stage[last_user][1]}"
    later_runs = [args for kw, args in stage[last_user + 1 :] if kw == "RUN"]
    assert not later_runs, f"RUN après le USER final : {later_runs}"


def test_dependencies_installed_from_hashed_lock() -> None:
    stage = _final_stage(DOCKERFILE.read_text(encoding="utf-8"))
    pip_runs = [args for kw, args in stage if kw == "RUN" and "pip install" in args]
    assert any("--require-hashes" in a and "requirements.lock" in a for a in pip_runs)
    # Every other pip install adds nothing from the index: only the local package, no deps.
    for args in pip_runs:
        assert "--require-hashes" in args or "--no-deps" in args, args
    lock = (ROOT / "backend" / "requirements.lock").read_text(encoding="utf-8")
    # One block per requirement: "name==version \" then its "--hash=sha256:" lines.
    blocks = re.split(r"^(?=[A-Za-z0-9])", lock, flags=re.MULTILINE)
    requirements = [b for b in blocks if b.strip() and not b.startswith("#")]
    assert requirements, "requirements.lock sans dépendance"
    for block in requirements:
        name = block.split()[0]
        assert re.match(r"^[A-Za-z0-9_.\-\[\]]+==\S+", name), f"non épinglée : {name}"
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", block), f"sans empreinte : {name}"


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=120, check=False
    )


@pytest.fixture(scope="module")
def image() -> str:
    reason = ""
    if shutil.which("docker") is None:
        reason = "docker introuvable"
    elif _docker("info").returncode != 0:
        reason = "démon Docker injoignable"
    elif _docker("image", "inspect", IMAGE).returncode != 0:
        reason = f"image {IMAGE} absente (docker build -t {IMAGE} .)"
    if reason:
        if IN_CI:
            pytest.fail(f"{reason} : en CI, les tests de l'image doivent tourner")
        pytest.skip(reason)
    return IMAGE


def _run_in_image(image: str, script: str) -> subprocess.CompletedProcess[str]:
    return _docker("run", "--rm", "--entrypoint", "sh", image, "-c", script)


def test_image_runs_as_unprivileged_user(image: str) -> None:
    configured = _docker("image", "inspect", image, "--format", "{{.Config.User}}")
    assert configured.returncode == 0, configured.stderr
    assert not _is_root(configured.stdout.strip()), configured.stdout
    ids = _run_in_image(image, "id -u; id -g")
    assert ids.returncode == 0, ids.stderr
    uid, gid = ids.stdout.split()
    assert uid != "0" and gid != "0", ids.stdout


def test_image_code_is_read_only_and_data_writable(image: str) -> None:
    for path in ("/app/backend", "/app/config", "/app/models", "/app/frontend"):
        # The folder exists (a missing one would also refuse the write) and refuses the write.
        attempt = _run_in_image(image, f"test -d {path} && ! touch {path}/x && echo refuse")
        assert attempt.returncode == 0 and "refuse" in attempt.stdout, (
            f"{path} absent ou accessible en écriture : {attempt.stderr}"
        )
    data = _run_in_image(image, "touch /app/data/x && echo ok")
    assert data.returncode == 0 and "ok" in data.stdout, data.stderr


def test_image_is_built_from_the_tested_commit(image: str) -> None:
    """The CI labels the image with the commit (docker build --label ...revision=sha)."""
    label = _docker(
        "image",
        "inspect",
        image,
        "--format",
        '{{index .Config.Labels "org.opencontainers.image.revision"}}',
    )
    assert label.returncode == 0, label.stderr
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.strip()
    assert label.stdout.strip() == head, (label.stdout, head)
