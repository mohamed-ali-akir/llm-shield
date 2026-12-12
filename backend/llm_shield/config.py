"""Runtime settings for LLM-Shield with SecretStr secrets, RBAC enforcement, and SSRF validation."""

from __future__ import annotations

import ipaddress
import re
import socket
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[2]
_LOCAL_HTTP_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}
_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
DEFAULT_KEY_NAME = "default"
_AZURE_DEPLOYMENT_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_AZURE_API_VERSION_RE = re.compile(r"\d{4}-\d{2}-\d{2}(?:-preview)?")


def _check_upstream_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address, host: str, allow_private: bool
) -> None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise ValueError(f"Upstream URL targets a forbidden IP range: {host} ({ip})")
    if ip.is_private and not ip.is_loopback and not allow_private:
        raise ValueError(
            f"Upstream URL targets a private RFC1918 or ULA IP ({host} -> {ip}); "
            "set LLM_SHIELD_ALLOW_PRIVATE_UPSTREAM=true to allow."
        )


def resolve_upstream_host(url: str, allow_private: bool = False) -> list[str]:
    """Resolve the upstream host and refuse it if any address is forbidden or private.

    Names of the local whitelist (`_LOCAL_HTTP_HOSTS`, e.g. Ollama on the Docker host) are not
    resolved. A name that does not resolve is refused: production fails closed at startup.
    """
    host = (urlparse(url).hostname or "").lower()
    if host in _LOCAL_HTTP_HOSTS:
        return []
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        raise ValueError(f"Upstream host does not resolve: {host} ({exc})") from exc
    addresses = sorted({str(info[4][0]) for info in infos})
    if not addresses:
        raise ValueError(f"Upstream host does not resolve: {host}")
    for address in addresses:
        _check_upstream_ip(ipaddress.ip_address(address.split("%")[0]), host, allow_private)
    return addresses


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
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        _check_upstream_ip(literal, host, allow_private)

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
    provider: Literal["mock", "openai", "azure", "ollama"] = "mock"
    openai_base_url: str = "https://api.openai.com/v1"
    openai_api_key: SecretStr = SecretStr("")
    ollama_base_url: str = "http://localhost:11434"
    # Azure OpenAI: resource endpoint (https://<resource>.openai.azure.com) for the deployments
    # API, or the same endpoint ending in /openai/v1 for the v1 API (no api-version). The key goes
    # in the `api-key` header. `azure_deployments` maps request models to deployment names
    # ("gpt-4o:prod-gpt4o,gpt-4o-mini:mini"); a model left out is used as the deployment name.
    azure_endpoint: str = ""
    azure_api_key: SecretStr = SecretStr("")
    azure_api_version: str = "2024-10-21"
    azure_deployments: str = ""
    allow_private_upstream: bool = False
    # Timeout of every upstream call (connect, read, write, pool), in seconds.
    upstream_timeout_s: float = Field(default=60.0, ge=1.0, le=600.0)
    # Ceiling on max_tokens / max_completion_tokens sent upstream, lower of this and the policy
    # limits.max_output_tokens. A lowered request is reported to the client.
    max_output_tokens: int | None = Field(default=None, ge=16, le=128_000)

    # RBAC keys: proxy keys for LLM endpoints, admin key for logs/stats/policy/metrics.
    # `api_key` stays valid under the name "default"; `proxy_keys` adds named keys
    # ("name1:key1,name2:key2") so each client gets its own key, quota and audit trail.
    api_key: SecretStr = SecretStr("")
    proxy_keys: SecretStr = SecretStr("")
    admin_api_key: SecretStr = SecretStr("")
    # Read-only key for a Prometheus scraper: GET /metrics and nothing else (the admin key also
    # reads /metrics). Must differ from the admin key and every proxy key.
    metrics_api_key: SecretStr = SecretStr("")
    ip_hash_salt: SecretStr = SecretStr("llm-shield-dev-ip-salt")

    # Explicit choice about the leading system messages, set at start-up (docker-compose requires
    # it): overrides `limits.leading_system_policy` of the policy file, on every reload too.
    leading_system_policy: Literal["pinned", "trusted"] | None = None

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
    # CPU bounds of the inspection (docs/EXPLOITATION.md, "Coût de l'inspection"). Inspections
    # running at once per worker; a request that finds no free slot within the queue timeout gets
    # a 503 with Retry-After.
    max_concurrent_inspections: int = Field(default=4, ge=1, le=256)
    inspection_queue_timeout_s: float = Field(default=0.5, ge=0.0, le=30.0)
    # Characters sent to the injection classifier per minute and per key (same bucket and backend
    # as the rate limit; 0 = unlimited). Past it, 429 until the minute ends.
    inspect_chars_per_minute: int = Field(default=300_000, ge=0, le=100_000_000)
    # Token windows (256 tokens) the classifier reads per text; a longer text is handled by the
    # policy's limits.long_text_action. Cost grows linearly (about 13 ms per window per core).
    max_windows_per_text: int = Field(default=32, ge=4, le=512)
    # ONNX Runtime threads per worker (intra-op and inter-op). Left unset, the runtime starts one
    # thread per core of the host, ignoring a container CPU quota (`cpus: 1.0`): the threads
    # then fight over the quota. 1 matches one core per worker; raise it with the CPU quota.
    onnx_threads: int = Field(default=1, ge=1, le=64)
    # Memory of the assistant replies released from the upstream, shared by the workers (SQLite
    # table of the audit database, or Redis when redis_url is set): a reply re-sent in the history
    # is not classified again for this long, whichever worker receives the next turn.
    provenance_retention_hours: float = Field(default=24.0, ge=0.1, le=24.0 * 90)
    provenance_max_entries: int = Field(default=200_000, ge=1000, le=10_000_000)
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

    @field_validator("max_output_tokens", mode="before")
    @classmethod
    def _empty_is_unset(cls, value: object) -> object:
        return None if isinstance(value, str) and not value.strip() else value

    @model_validator(mode="after")
    def validate_security_settings(self) -> Settings:
        _validate_upstream_url(self.openai_base_url, allow_private=self.allow_private_upstream)
        _validate_upstream_url(self.ollama_base_url, allow_private=self.allow_private_upstream)
        if self.provider == "azure":
            self._validate_azure()

        proxy_keys = self.named_proxy_keys()
        unknown = sorted(set(self.rate_limit_overrides()) - set(proxy_keys))
        if unknown:
            raise ValueError(
                f"LLM_SHIELD_RATE_LIMIT_PER_KEY names unknown proxy keys: {', '.join(unknown)}."
            )

        metrics_key = self.metrics_api_key.get_secret_value().strip()
        if metrics_key and metrics_key in (*proxy_keys.values(), self.effective_admin_key()):
            raise ValueError(
                "LLM_SHIELD_METRICS_API_KEY must be distinct from the admin key and every proxy "
                "key: it only reads /metrics."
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
            upstream = self.active_upstream_url()
            if upstream:
                resolve_upstream_host(upstream, allow_private=self.allow_private_upstream)
        return self

    def active_upstream_url(self) -> str:
        """URL of the upstream the configured provider calls ("" for the local mock)."""
        return {
            "openai": self.openai_base_url,
            "ollama": self.ollama_base_url,
            "azure": self.azure_endpoint,
        }.get(self.provider, "")

    def _validate_azure(self) -> None:
        if not self.azure_endpoint.strip():
            raise ValueError(
                "LLM_SHIELD_AZURE_ENDPOINT must be set when LLM_SHIELD_PROVIDER=azure."
            )
        _validate_upstream_url(self.azure_endpoint, allow_private=self.allow_private_upstream)
        if not self.azure_api_key.get_secret_value().strip():
            raise ValueError("LLM_SHIELD_AZURE_API_KEY must be set when LLM_SHIELD_PROVIDER=azure.")
        if not _AZURE_API_VERSION_RE.fullmatch(self.azure_api_version):
            raise ValueError(
                "LLM_SHIELD_AZURE_API_VERSION must look like 2024-10-21 or 2025-01-01-preview."
            )
        self.azure_deployment_map()

    def azure_deployment_map(self) -> dict[str, str]:
        """Parse `azure_deployments` ("model:deployment,...") into a model -> deployment table."""
        table: dict[str, str] = {}
        for position, entry in enumerate(
            (part.strip() for part in self.azure_deployments.split(",") if part.strip()), start=1
        ):
            model, sep, deployment = (part.strip() for part in entry.partition(":"))
            if not sep or not model or not _AZURE_DEPLOYMENT_RE.fullmatch(deployment):
                raise ValueError(
                    f"LLM_SHIELD_AZURE_DEPLOYMENTS entry #{position} must look like "
                    "model:deployment (deployment: letters, digits, '.', '_' or '-')."
                )
            table[model] = deployment
        return table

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
