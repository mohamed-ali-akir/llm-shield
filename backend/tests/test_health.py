"""Public health probe and its admin-only details (GRILLE.md, C1)."""

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from pydantic import SecretStr

from llm_shield import __version__
from llm_shield.config import Settings
from llm_shield.main import create_app

ADMIN_KEY = "health-admin-key"
PROXY_KEY = "health-proxy-key"


def _keyed_client(tmp_path: Path, **overrides: Any) -> TestClient:
    cfg = Settings(
        provider="mock",
        db_path=tmp_path / "audit.db",
        api_key=SecretStr(PROXY_KEY),
        admin_api_key=SecretStr(ADMIN_KEY),
        **overrides,
    )
    return TestClient(create_app(settings=cfg))


def test_health_endpoint_returns_only_the_status() -> None:
    client = TestClient(create_app())
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_health_is_503_without_model_and_still_only_the_status(tmp_path: Path) -> None:
    client = _keyed_client(tmp_path, model_path=tmp_path / "missing.onnx")
    response = client.get("/health")
    assert response.status_code == 503
    assert response.json() == {"status": "degraded"}
    details = client.get(
        "/api/v1/health/details", headers={"Authorization": f"Bearer {ADMIN_KEY}"}
    ).json()
    assert details["status"] == "degraded"
    assert details["onnx_loaded"] is False


def test_health_details_require_the_admin_key(tmp_path: Path) -> None:
    client = _keyed_client(tmp_path)
    assert client.get("/api/v1/health/details").status_code == 401
    proxy = {"Authorization": f"Bearer {PROXY_KEY}"}
    assert client.get("/api/v1/health/details", headers=proxy).status_code == 401
    admin = {"Authorization": f"Bearer {ADMIN_KEY}"}
    response = client.get("/api/v1/health/details", headers=admin)
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "version": __version__,
        "env": "development",
        "provider": "mock",
        "policy_version": client.app.state.engine.policy.version,
        "policy_mode": "enforce",
        "onnx_loaded": True,
    }
