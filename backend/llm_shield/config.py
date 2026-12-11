"""Runtime settings for LLM-Shield with SecretStr secrets, RBAC enforcement, and SSRF validation."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[2]
_LOCAL_HTTP_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}
_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
DEFAULT_KEY_NAME = "default"


def _validate_upstream_url(url: str, allow_private: bool = False) -> str:
    """Validate upstream URL scheme and block credentials, metadata, and private IP ranges."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Upstream URL must use http or https scheme: {url}")
    if parsed.username or parsed.password:
        raise ValueError("Upstream URL must not embed credentials")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"Upstream URL must contain a hostname: {url}")

    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError(f"Upstream URL targets a forbidden IP range: {host}")
        if ip.is_private and not ip.is_loopback and not allow_private:
            raise ValueError(
                f"Upstream URL targets a private RFC1918 IP ({host}); "
                "set LLM_SHIELD_ALLOW_PRIVATE_UPSTREAM=true to allow."
            )
    except ValueError as exc:
        if "forbidden IP range" in str(exc) or "private RFC1918" in str(exc):
            raise

    if parsed.scheme == "http" and host not in _LOCAL_HTTP_HOSTS:
        raise ValueError(
            f"Plain HTTP upstream is only allowed for local hosts "
            f"({_LOCAL_HTTP_HOSTS}), got: {host}"
        )
    return url


class Settings(BaseSettings):
    """Application settings with safe local defaults and production fail-closed checks."""

    model_config = SettingsConfigDict(env_prefix="LLM_SHIELD_", extra="ignore")

    env: Literal["development", "production"] = "development"
    provider: Literal["mock", "openai", "ollama"] = "mock"
    openai_base_url: str = "https://api.openai.com/v1"
    openai_api_key: SecretStr = SecretStr("")
    ollama_base_url: str = "http://localhost:11434"
    allow_private_upstream: bool = False

    # RBAC keys: proxy keys for LLM endpoints, admin key for logs/stats/policy/metrics.
    # `api_key` stays valid under the name "default"; `proxy_keys` adds named keys
    # ("name1:key1,name2:key2") so each client gets its own key, quota and audit trail.
    api_key: SecretStr = SecretStr("")
    proxy_keys: SecretStr = SecretStr("")
    admin_api_key: SecretStr = SecretStr("")
    ip_hash_salt: SecretStr = SecretStr("llm-shield-dev-ip-salt")

    # Security & resilience knobs
    expose_block_details_on_proxy: bool = False
    max_body_bytes: int = 262_144  # 256 KiB
    # Requests per minute per proxy key (by IP only for requests without a valid key).
    rate_limit_per_minute: int = 120
    # Per-key overrides: "name1:600,name2:60" (0 = unlimited).
    rate_limit_per_key: str = ""
    # Optional shared backend so every worker and replica sees the same counters.
    redis_url: SecretStr = SecretStr("")
    # What to do when Redis is unreachable: "auto" rejects in production, allows in development.
    rate_limit_backend_failure: Literal["auto", "allow", "reject"] = "auto"
    # Each worker checks the policy file modification time at most this often (0 = never).
    policy_reload_interval_s: float = 5.0
    audit_max_rows: int = 10_000
    audit_retention_days: int = 30
    # Off by default: a preview is user text, kept only if the operator opts in (GDPR).
    audit_store_preview: bool = False
    verify_onnx_sha256: bool = True

    policy_path: Path = ROOT_DIR / "config" / "policy.yaml"
    # Injection classifier (ONNX INT8) and its tokenizer, fetched by scripts/fetch_model.py.
    # model_meta_path is the tokenizer file; the field keeps its historical name.
    model_path: Path = ROOT_DIR / "models" / "injection_e5.onnx"
    model_meta_path: Path = ROOT_DIR / "models" / "injection_e5.tokenizer.json"
    db_path: Path = ROOT_DIR / "data" / "audit.db"
    redteam_report_path: Path = ROOT_DIR / "reports" / "redteam_report.json"
    frontend_dist_dir: Path = ROOT_DIR / "frontend" / "dist"
    cors_origins: str = (
        "http://localhost:8000,http://127.0.0.1:8000,http://localhost:5173,http://127.0.0.1:5173"
    )

    @model_validator(mode="after")
    def validate_security_settings(self) -> Settings:
        _validate_upstream_url(self.openai_base_url, allow_private=self.allow_private_upstream)
        _validate_upstream_url(self.ollama_base_url, allow_private=self.allow_private_upstream)

        proxy_keys = self.named_proxy_keys()
        unknown = sorted(set(self.rate_limit_overrides()) - set(proxy_keys))
        if unknown:
            raise ValueError(
                f"LLM_SHIELD_RATE_LIMIT_PER_KEY names unknown proxy keys: {', '.join(unknown)}."
            )

        if self.env == "production":
            admin_key = self.admin_api_key.get_secret_value().strip()
            if not proxy_keys:
                raise ValueError(
                    "LLM_SHIELD_API_KEY or LLM_SHIELD_PROXY_KEYS must be set when "
                    "LLM_SHIELD_ENV=production (fail-closed)."
                )
            if not admin_key:
                raise ValueError(
                    "LLM_SHIELD_ADMIN_API_KEY must be set separately in production (RBAC)."
                )
            if admin_key in proxy_keys.values():
                raise ValueError(
                    "LLM_SHIELD_ADMIN_API_KEY must be distinct from every proxy key "
                    "(LLM_SHIELD_API_KEY, LLM_SHIELD_PROXY_KEYS)."
                )
            if self.ip_hash_salt.get_secret_value().strip() in ("", "llm-shield-dev-ip-salt"):
                raise ValueError(
                    "LLM_SHIELD_IP_HASH_SALT must be customized when LLM_SHIELD_ENV=production."
                )
        return self

    def named_proxy_keys(self) -> dict[str, str]:
        """Return proxy keys by name: `api_key` as "default", plus every `proxy_keys` entry.

        Raises ValueError on a malformed entry, an invalid or duplicate name, or a key shared
        by two names (the key name must identify exactly one client). Errors give the entry's
        position, never its text: a malformed entry may be a bare key.
        """
        keys: dict[str, str] = {}
        default_key = self.api_key.get_secret_value().strip()
        if default_key:
            keys[DEFAULT_KEY_NAME] = default_key
        raw = self.proxy_keys.get_secret_value()
        entries = [part.strip() for part in raw.split(",") if part.strip()]
        for position, entry in enumerate(entries, start=1):
            where = f"LLM_SHIELD_PROXY_KEYS entry #{position}"
            name, sep, key = entry.partition(":")
            name, key = name.strip(), key.strip()
            if not sep or not key:
                raise ValueError(f"{where} must look like name:key.")
            if not _KEY_NAME_RE.fullmatch(name):
                raise ValueError(
                    f"{where}: invalid proxy key name, use 1-64 letters, digits, '.', '_' or '-'."
                )
            if name in keys:
                raise ValueError(f"{where}: this name is defined twice.")
            if key in keys.values():
                raise ValueError(f"{where} reuses the key of another name.")
            keys[name] = key
        return keys

    def rate_limit_overrides(self) -> dict[str, int]:
        """Parse `rate_limit_per_key` ("name:limit,...") into per-key requests per minute."""
        overrides: dict[str, int] = {}
        for entry in (part.strip() for part in self.rate_limit_per_key.split(",")):
            if not entry:
                continue
            name, _, raw_limit = entry.partition(":")
            try:
                limit = int(raw_limit.strip())
            except ValueError as exc:
                raise ValueError(
                    f"LLM_SHIELD_RATE_LIMIT_PER_KEY entry {entry!r} must look like name:integer."
                ) from exc
            if limit < 0:
                raise ValueError(f"Rate limit for {name.strip()!r} must be >= 0.")
            overrides[name.strip()] = limit
        return overrides

    def rate_limit_fail_open(self) -> bool:
        """Return True if requests pass when the shared rate-limit backend is unreachable."""
        if self.rate_limit_backend_failure == "auto":
            return self.env != "production"
        return self.rate_limit_backend_failure == "allow"

    def effective_admin_key(self) -> str:
        """Return admin API key (in development, falls back to proxy api_key if unset)."""
        admin = self.admin_api_key.get_secret_value().strip()
        if admin:
            return admin
        return self.api_key.get_secret_value().strip()

    def parsed_cors_origins(self) -> list[str]:
        """Parse comma-separated CORS origins into a clean list."""
        origins = [o.strip() for o in self.cors_origins.split(",") if o.strip()]
        return origins or ["http://localhost:8000"]
