"""Inventaire des routes (GRILLE.md, C2).

Toutes les routes de l'application, en production comme en développement, exigent la clé proxy
ou la clé admin, ou figurent dans une liste fermée de routes publiques justifiées. Une route
ajoutée sans protection ni justification fait échouer ce test. Chaque route protégée refuse
une requête sans clé (401), et la clé proxy n'ouvre aucune route admin.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import SecretStr
from starlette.routing import Mount, Route

from llm_shield.config import Settings
from llm_shield.main import create_app

PROXY_KEY = "inventaire-proxy"
ADMIN_KEY = "inventaire-admin"

# Liste fermée : (méthode, chemin) -> justification.
PUBLIC = {
    ("GET", "/health"): "sonde de vie des orchestrateurs, réduite à l'état du service",
    ("GET", "/"): "page de la console (fichier statique) ; ses appels passent par les clés",
}
PUBLIC_MOUNTS = {"/assets": "fichiers statiques de la console, sans donnée"}
# Documentation interactive : seulement hors production.
DEV_ONLY_PUBLIC = {
    ("GET", "/docs"),
    ("HEAD", "/docs"),
    ("GET", "/redoc"),
    ("HEAD", "/redoc"),
    ("GET", "/openapi.json"),
    ("HEAD", "/openapi.json"),
    ("GET", "/docs/oauth2-redirect"),
    ("HEAD", "/docs/oauth2-redirect"),
}


def _guards(dependant: Dependant) -> set[str]:
    names = set()
    for dep in dependant.dependencies:
        if dep.call is not None:
            names.add(getattr(dep.call, "__name__", ""))
        names |= _guards(dep)
    return names


def _inventory(app: FastAPI) -> dict[tuple[str, str], str]:
    """(méthode, chemin) -> "proxy", "admin", "inspect" (proxy ou admin) ou "public"."""
    found: dict[tuple[str, str], str] = {}
    _collect(list(app.routes), found)
    return found


def _collect(routes: list[Any], found: dict[tuple[str, str], str]) -> None:
    for route in routes:
        included = getattr(route, "original_router", None)
        if included is not None:
            # Routeur inclus (FastAPI récent) : sans préfixe ni dépendance ajoutée à
            # l'inclusion, ses routes portent elles-mêmes leurs dépendances.
            context = route.include_context
            assert context.prefix == "" and not context.dependencies, context
            _collect(list(included.routes), found)
        elif isinstance(route, APIRoute):
            guards = _guards(route.dependant)
            kind = (
                "admin"
                if guards & {"verify_admin_key", "verify_metrics_key"}
                else "proxy"
                if "verify_proxy_key" in guards
                else "inspect"
                if "verify_inspect_key" in guards
                else "public"
            )
            for method in route.methods:
                found[(method, route.path)] = kind
        elif isinstance(route, Route):
            for method in route.methods or ():
                found[(method, route.path)] = "public"
        elif isinstance(route, Mount):
            assert route.path in PUBLIC_MOUNTS, f"montage non justifié : {route.path}"
        else:
            pytest.fail(f"type de route inconnu : {route!r}")


def _settings(tmp_path: Path, env: str, dist: Path) -> Settings:
    return Settings(
        env=env,
        api_key=SecretStr(PROXY_KEY),
        admin_api_key=SecretStr(ADMIN_KEY),
        ip_hash_salt=SecretStr("inventaire-sel-propre"),
        db_path=tmp_path / f"{env}.db",
        frontend_dist_dir=dist,
    )


@pytest.fixture
def dist(tmp_path: Path) -> Path:
    folder = tmp_path / "dist"
    (folder / "assets").mkdir(parents=True)
    (folder / "index.html").write_text("<!doctype html>", encoding="utf-8")
    return folder


@pytest.mark.parametrize("env", ["production", "development"])
def test_every_route_is_guarded_or_publicly_justified(tmp_path: Path, dist: Path, env: str) -> None:
    app = create_app(settings=_settings(tmp_path, env, dist))
    inventory = _inventory(app)
    allowed_public = set(PUBLIC) | (DEV_ONLY_PUBLIC if env != "production" else set())
    public = {key for key, kind in inventory.items() if kind == "public"}
    assert public <= allowed_public, sorted(public - allowed_public)
    assert ("GET", "/health") in public
    assert sum(kind != "public" for kind in inventory.values()) >= 10
    if env == "production":
        assert not public & DEV_ONLY_PUBLIC


def _call(client: TestClient, method: str, path: str, key: str | None) -> int:
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    return client.request(method, path, headers=headers).status_code


def test_guarded_routes_refuse_missing_or_wrong_keys(tmp_path: Path, dist: Path) -> None:
    app = create_app(settings=_settings(tmp_path, "production", dist))
    client = TestClient(app)
    for (method, path), kind in sorted(_inventory(app).items()):
        if kind == "public" or method == "HEAD":
            continue
        assert _call(client, method, path, None) == 401, (method, path)
        if kind == "admin":
            assert _call(client, method, path, PROXY_KEY) == 401, (method, path)
        elif kind == "proxy":
            assert _call(client, method, path, ADMIN_KEY) == 401, (method, path)
        else:  # inspection endpoints: proxy keys, and the admin key for the classifier details
            assert _call(client, method, path, "not-a-key") == 401, (method, path)
