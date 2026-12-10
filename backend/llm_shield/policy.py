"""Declarative YAML security policy models and loader."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, model_validator

Action = Literal["block", "mask", "log", "allow"]
Mode = Literal["enforce", "audit"]
InspectionScope = Literal["turn", "conversation"]
PIIEntityType = Literal[
    "api_key",
    "credit_card",
    "iban",
    "nir",
    "email",
    "phone",
    "ipv4",
]


class LimitsPolicy(BaseModel):
    """Request size, role, and model structural limits."""

    max_prompt_chars: int = Field(default=32000, ge=100, le=1_000_000)
    max_messages: int = Field(default=100, ge=1, le=1000)
    max_output_tokens: int = Field(default=4096, ge=16, le=128_000)
    allow_client_system_role: bool = True
    # The leading system messages are the operator's prompt: classifying them only produces false
    # positives. A system message placed after another role is always classified.
    inspect_system_messages: bool = False
    # "conversation": classify every user and tool message (the client may forge history).
    # "turn": trust the history and classify only what follows the last assistant reply.
    inspection_scope: InspectionScope = "conversation"
    allowed_models: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)


def _default_pii_entities() -> dict[PIIEntityType, Action]:
    return {
        "api_key": "block",
        "credit_card": "mask",
        "iban": "mask",
        "nir": "mask",
        "email": "mask",
        "phone": "mask",
        "ipv4": "log",
    }


class PIIPolicy(BaseModel):
    """PII detection and masking policy."""

    enabled: bool = True
    default_action: Action = "mask"
    unmask_response: bool = True
    entities: dict[PIIEntityType, Action] = Field(default_factory=_default_pii_entities)

    def action_for(self, entity_type: PIIEntityType) -> Action:
        """Return configured action for a given PII entity type."""
        return self.entities.get(entity_type, self.default_action)


class InjectionPolicy(BaseModel):
    """Prompt injection detection policy."""

    enabled: bool = True
    action: Action = "block"
    block_threshold: float = Field(default=0.48, ge=0.0, le=1.0)
    warn_threshold: float = Field(default=0.35, ge=0.0, le=1.0)
    heuristic_weight: float = Field(default=0.50, ge=0.0, le=1.0)
    ml_weight: float = Field(default=0.50, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def validate_thresholds(self) -> "InjectionPolicy":
        if self.warn_threshold > self.block_threshold:
            raise ValueError("warn_threshold must be <= block_threshold")
        if self.heuristic_weight + self.ml_weight <= 0.0:
            raise ValueError("heuristic_weight + ml_weight must be > 0")
        return self


class OutputPolicy(BaseModel):
    """Output inspection policy."""

    enabled: bool = True
    max_output_chars: int = Field(default=32000, ge=256, le=1_000_000)
    block_secrets: bool = True
    block_system_prompt_leak: bool = True
    block_markdown_exfiltration: bool = True
    system_prompt_ngram_size: int = Field(default=6, ge=3, le=15)
    system_prompt_overlap_threshold: float = Field(default=0.50, ge=0.1, le=1.0)
    system_prompt_markers: list[str] = Field(
        default_factory=lambda: [
            "BEGIN SYSTEM PROMPT",
            "END SYSTEM PROMPT",
            "CONFIDENTIAL SYSTEM INSTRUCTIONS",
        ]
    )


class ShieldPolicy(BaseModel):
    """Top-level LLM-Shield policy."""

    version: str = "1.1"
    mode: Mode = "enforce"
    limits: LimitsPolicy = Field(default_factory=LimitsPolicy)
    pii: PIIPolicy = Field(default_factory=PIIPolicy)
    injection: InjectionPolicy = Field(default_factory=InjectionPolicy)
    output: OutputPolicy = Field(default_factory=OutputPolicy)


def load_policy(path: str | Path) -> ShieldPolicy:
    """Load and validate a ShieldPolicy from a YAML file."""
    policy_path = Path(path)
    if not policy_path.exists():
        raise FileNotFoundError(f"Policy file not found: {policy_path}")
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    if raw is None:
        return ShieldPolicy()
    if not isinstance(raw, dict):
        raise ValueError("Policy YAML root must be a mapping")
    return ShieldPolicy.model_validate(raw)
