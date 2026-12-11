"""Declarative YAML security policy models and loader."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, model_validator

Action = Literal["block", "mask", "log", "allow"]
ExfiltrationAction = Literal["sanitize", "block", "log"]
Mode = Literal["enforce", "audit"]
InspectionScope = Literal["turn", "conversation"]
BlockedHistoryAction = Literal["drop", "block"]
PIIEntityType = Literal[
    "api_key",
    "credit_card",
    "iban",
    "nir",
    "email",
    "phone",
    "ipv4",
    "person",
    "address",
    "birth_date",
    "passport",
    "secret",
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
    # A refused user or tool message that the application re-sends in front of a new turn (no
    # assistant reply right after it): "drop" removes it from the upstream request (a tool result
    # keeps its place with an emptied content), "block" refuses the request again.
    blocked_history_action: BlockedHistoryAction = "drop"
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
        "person": "mask",
        "address": "mask",
        "birth_date": "mask",
        "passport": "mask",
        "secret": "mask",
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
    # Defaults = values selected on validation for the shipped model
    # (reports/fusion_selection.json); test_policy.py keeps them in sync.
    block_threshold: float = Field(default=0.252286, ge=0.0, le=1.0)
    warn_threshold: float = Field(default=0.011123, ge=0.0, le=1.0)
    heuristic_weight: float = Field(default=1.0, ge=0.0, le=1.0)
    ml_weight: float = Field(default=1.0, ge=0.0, le=1.0)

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
    # A response leaks the system prompt when it contains at least `system_prompt_leak_min_ngrams`
    # distinct word n-grams of the prompt (a long passage), or `system_prompt_overlap_threshold`
    # of all its n-grams (a short prompt), counted over the whole response, streamed or not.
    system_prompt_ngram_size: int = Field(default=5, ge=3, le=15)
    system_prompt_leak_min_ngrams: int = Field(default=8, ge=1, le=10_000)
    system_prompt_overlap_threshold: float = Field(default=0.50, ge=0.1, le=1.0)
    system_prompt_markers: list[str] = Field(
        default_factory=lambda: [
            "BEGIN SYSTEM PROMPT",
            "END SYSTEM PROMPT",
            "CONFIDENTIAL SYSTEM INSTRUCTIONS",
        ]
    )
    # Images, links and HTML resources pointing outside these domains (and their subdomains) are
    # neutralized ("sanitize"), make the response blocked ("block") or are only reported ("log").
    # Empty list: no external link or image at all.
    block_markdown_exfiltration: bool = True
    exfiltration_action: ExfiltrationAction = "sanitize"
    allowed_domains: list[str] = Field(default_factory=list)
    # PII in the response that the request did not contain (someone else's data). `pii_entities`
    # None = every entity whose request action is "mask" or "block".
    pii_action: Action = "mask"
    pii_entities: list[PIIEntityType] | None = None
    # Streaming: text is emitted as soon as nothing sensitive can still be forming in it; an
    # unfinished element is never held back longer than this.
    stream_max_holdback_chars: int = Field(default=1024, ge=64, le=16_384)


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
