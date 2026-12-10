"""Runtime settings for LLM-Shield loaded from environment variables."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Application settings with safe local defaults."""

    model_config = SettingsConfigDict(env_prefix="LLM_SHIELD_", extra="ignore")

    provider: Literal["mock", "openai", "ollama"] = "mock"
    openai_base_url: str = "https://api.openai.com/v1"
    openai_api_key: str = ""
    ollama_base_url: str = "http://localhost:11434"
    api_key: str = ""

    policy_path: Path = ROOT_DIR / "config" / "policy.yaml"
    model_path: Path = ROOT_DIR / "models" / "injection_classifier.onnx"
    db_path: Path = ROOT_DIR / "data" / "audit.db"
    redteam_report_path: Path = ROOT_DIR / "reports" / "redteam_report.json"
    frontend_dist_dir: Path = ROOT_DIR / "frontend" / "dist"
    cors_origins: str = (
        "http://localhost:8000,http://127.0.0.1:8000,http://localhost:5173,http://127.0.0.1:5173"
    )

    def parsed_cors_origins(self) -> list[str]:
        """Parse comma-separated CORS origins into a clean list."""
        origins = [o.strip() for o in self.cors_origins.split(",") if o.strip()]
        return origins or ["http://localhost:8000"]
