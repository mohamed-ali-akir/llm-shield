"""Smoke tests for the LLM-Shield FastAPI application."""

from fastapi.testclient import TestClient

from llm_shield.main import create_app


def test_health_endpoint_returns_ok() -> None:
    client = TestClient(create_app())
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["onnx_loaded"] is True
    assert "env" not in payload
