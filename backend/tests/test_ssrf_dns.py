"""Amont et SSRF (GRILLE.md, C5) : l'URL amont est validée après résolution DNS.

Un nom qui résout vers une adresse privée, de lien local (métadonnées cloud), réservée ou non
spécifiée est refusé au démarrage en production, sauf autorisation explicite
(LLM_SHIELD_ALLOW_PRIVATE_UPSTREAM) pour les adresses privées. Un nom qui ne résout pas est
refusé (fermé par défaut). Les noms locaux de la liste blanche (Ollama sur l'hôte Docker) ne
sont pas résolus.
"""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError

from llm_shield import config
from llm_shield.config import Settings, resolve_upstream_host


def _fake_dns(monkeypatch: pytest.MonkeyPatch, table: dict[str, list[str]]) -> list[str]:
    asked: list[str] = []

    def getaddrinfo(host: str, *_: Any, **__: Any) -> list[Any]:
        asked.append(host)
        if host not in table:
            raise socket.gaierror(socket.EAI_NONAME, "unknown")
        family = {True: socket.AF_INET6, False: socket.AF_INET}
        return [(family[":" in a], socket.SOCK_STREAM, 6, "", (a, 0)) for a in table[host]]

    monkeypatch.setattr(config.socket, "getaddrinfo", getaddrinfo)
    return asked


def _prod(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "env": "production",
        "api_key": SecretStr("proxy-dns"),
        "admin_api_key": SecretStr("admin-dns"),
        "ip_hash_salt": SecretStr("sel-dns-propre"),
        "db_path": tmp_path / "audit.db",
        "provider": "openai",
    }
    values.update(overrides)
    return Settings(**values)


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.5",
        "172.16.3.4",
        "192.168.1.10",
        "169.254.169.254",  # métadonnées cloud
        "0.0.0.0",
        "fd00::1",
        "::ffff:10.1.2.3",
        "fe80::1",
        "240.0.0.1",
    ],
)
def test_name_resolving_to_internal_address_is_refused(
    monkeypatch: pytest.MonkeyPatch, address: str
) -> None:
    _fake_dns(monkeypatch, {"llm.example.com": ["93.184.216.34", address]})
    with pytest.raises(ValueError, match="forbidden IP range|private RFC1918"):
        resolve_upstream_host("https://llm.example.com/v1")


def test_public_name_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_dns(monkeypatch, {"api.openai.com": ["162.159.140.245", "2606:4700::6812:1"]})
    assert resolve_upstream_host("https://api.openai.com/v1") == [
        "162.159.140.245",
        "2606:4700::6812:1",
    ]


def test_private_address_needs_the_explicit_allowance(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_dns(monkeypatch, {"ollama.lan": ["192.168.1.20"]})
    assert resolve_upstream_host("https://ollama.lan", allow_private=True) == ["192.168.1.20"]
    _fake_dns(monkeypatch, {"meta.lan": ["169.254.169.254"]})
    with pytest.raises(ValueError, match="forbidden IP range"):
        resolve_upstream_host("https://meta.lan", allow_private=True)


def test_unresolvable_name_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_dns(monkeypatch, {})
    with pytest.raises(ValueError, match="does not resolve"):
        resolve_upstream_host("https://nowhere.invalid")


def test_local_whitelist_is_not_resolved(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _fake_dns(monkeypatch, {})
    assert resolve_upstream_host("http://host.docker.internal:11434") == []
    assert resolve_upstream_host("http://localhost:11434") == []
    assert asked == []


def test_production_startup_refuses_upstream_resolving_to_private_address(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _fake_dns(monkeypatch, {"llm.internal.example": ["10.20.30.40"]})
    with pytest.raises(ValidationError, match="private RFC1918"):
        _prod(tmp_path, openai_base_url="https://llm.internal.example/v1")
    allowed = _prod(
        tmp_path,
        openai_base_url="https://llm.internal.example/v1",
        allow_private_upstream=True,
    )
    assert allowed.active_upstream_url() == "https://llm.internal.example/v1"


def test_production_resolves_only_the_active_provider(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    asked = _fake_dns(monkeypatch, {})
    cfg = _prod(tmp_path, provider="ollama", ollama_base_url="http://host.docker.internal:11434")
    assert cfg.active_upstream_url() == "http://host.docker.internal:11434"
    assert asked == []  # api.openai.com (inutilisé) n'est pas résolu
    with pytest.raises(ValidationError, match="does not resolve"):
        _prod(tmp_path, provider="openai")
