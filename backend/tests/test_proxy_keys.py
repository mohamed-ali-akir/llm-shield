"""Named proxy keys: parsing, production fail-closed checks, constant-time lookup, request.state."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import Request
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from llm_shield.config import Settings
from llm_shield.main import create_app
from llm_shield.security import ProxyKeyRing

PROD_SALT = SecretStr("prod-custom-salt-12345")


def _bearer(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


def test_named_proxy_keys_include_legacy_key_as_default() -> None:
    cfg = Settings(api_key=SecretStr("legacy"), proxy_keys=SecretStr(" bot:k1 , batch:k:2 ,"))
    assert cfg.named_proxy_keys() == {"default": "legacy", "bot": "k1", "batch": "k:2"}


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ("bot", "name:key"),
        ("bot:", "name:key"),
        ("bad name:k", "invalid proxy key name"),
        ("bot:k1,bot:k2", "defined twice"),
        ("bot:same,batch:same", "reuses the key"),
        ("default:k2", "defined twice"),
    ],
)
def test_malformed_proxy_keys_are_rejected(raw: str, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Settings(api_key=SecretStr("legacy"), proxy_keys=SecretStr(raw))


def test_malformed_proxy_key_error_never_echoes_the_key() -> None:
    for raw in (
        "bot:sk-very-secret,other:sk-very-secret",
        "sk-very-secret",
        "sk very secret:x",
    ):
        with pytest.raises(ValidationError) as exc:
            Settings(proxy_keys=SecretStr(raw))
        assert "sk-very-secret" not in str(exc.value)
        assert "sk very secret" not in str(exc.value)


def test_production_accepts_proxy_keys_without_legacy_key(tmp_path: Path) -> None:
    cfg = Settings(
        env="production",
        proxy_keys=SecretStr("bot:k1"),
        admin_api_key=SecretStr("admin"),
        ip_hash_salt=PROD_SALT,
        db_path=tmp_path / "a.db",
    )
    assert cfg.named_proxy_keys() == {"bot": "k1"}


def test_production_requires_admin_key_distinct_from_every_proxy_key(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="LLM_SHIELD_PROXY_KEYS"):
        Settings(env="production", admin_api_key=SecretStr("admin"), ip_hash_salt=PROD_SALT)
    with pytest.raises(ValidationError, match="distinct"):
        Settings(
            env="production",
            api_key=SecretStr("legacy"),
            proxy_keys=SecretStr("bot:k1,batch:admin"),
            admin_api_key=SecretStr("admin"),
            ip_hash_salt=PROD_SALT,
            db_path=tmp_path / "a.db",
        )


def test_key_ring_identifies_names_and_admin() -> None:
    ring = ProxyKeyRing({"bot": "k1", "batch": "k2"}, admin_key="adm")
    assert ring.identify("Bearer k1") == "bot"
    assert ring.identify("Bearer k2") == "batch"
    assert ring.identify("Bearer k3") is None
    assert ring.identify("k1") is None
    assert ring.identify(None) is None
    assert ring.identify("Bearer ") is None
    assert ring.is_admin("Bearer adm") is True
    assert ring.is_admin("Bearer k1") is False
    assert ring.is_open is False
    assert ProxyKeyRing({}).is_open is True
    assert ProxyKeyRing({}).is_admin("Bearer ") is False


def test_every_named_key_reaches_the_proxy_and_name_is_on_request_state(
    tmp_path: Path,
) -> None:
    cfg = Settings(
        provider="mock",
        db_path=tmp_path / "a.db",
        api_key=SecretStr("legacy"),
        proxy_keys=SecretStr("bot:k1,batch:k2"),
        admin_api_key=SecretStr("adm"),
    )
    app = create_app(settings=cfg)

    @app.get("/v1/whoami")
    async def whoami(request: Request) -> dict[str, str | None]:
        return {"name": getattr(request.state, "api_key_name", None)}

    client = TestClient(app)
    for key, name in (("legacy", "default"), ("k1", "bot"), ("k2", "batch")):
        assert client.get("/v1/models", headers=_bearer(key)).status_code == 200
        assert client.get("/v1/whoami", headers=_bearer(key)).json() == {"name": name}
    assert client.get("/v1/models", headers=_bearer("adm")).status_code == 401
    assert client.get("/v1/models", headers=_bearer("nope")).status_code == 401
    assert client.get("/v1/models").status_code == 401
    assert client.get("/api/v1/stats", headers=_bearer("k1")).status_code == 401
    assert client.get("/api/v1/stats", headers=_bearer("adm")).status_code == 200


def test_development_without_keys_stays_open(tmp_path: Path) -> None:
    client = TestClient(create_app(settings=Settings(provider="mock", db_path=tmp_path / "a.db")))
    assert client.get("/v1/models").status_code == 200
