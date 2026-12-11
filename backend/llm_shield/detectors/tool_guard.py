"""ToolCallGuard for future agent/function-calling protection (allowlist + argument inspection)."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel

from llm_shield.detectors.injection import InjectionDetector
from llm_shield.detectors.pii import detect_pii
from llm_shield.policy import ShieldPolicy


class ToolCallDecision(BaseModel):
    """Decision for a single LLM tool call."""

    tool_name: str
    allowed: bool
    reasons: list[str]
    injection_score: float = 0.0
    heuristic_score: float = 0.0
    ml_score: float = 0.0


class ToolCallGuard:
    """Validate LLM tool calls against an explicit allowlist and argument security checks."""

    def __init__(
        self,
        allowed_tools: set[str],
        injection_detector: InjectionDetector | None = None,
    ) -> None:
        self._allowed_tools = set(allowed_tools)
        self._detector = injection_detector or InjectionDetector()

    def inspect(
        self,
        tool_name: str,
        arguments: dict[str, Any] | str,
        policy: ShieldPolicy | None = None,
    ) -> ToolCallDecision:
        active_policy = policy or ShieldPolicy()
        reasons: list[str] = []

        if tool_name not in self._allowed_tools:
            reasons.append(f"tool_not_allowed:{tool_name}")

        serialized = arguments if isinstance(arguments, str) else json.dumps(arguments)
        pii_matches = detect_pii(serialized)
        if any(m.entity_type == "api_key" for m in pii_matches):
            reasons.append("tool_argument_secret_detected")

        inj = self._detector.inspect(serialized, active_policy.injection)
        if inj.blocked:
            reasons.append("tool_argument_injection_detected")
        if inj.truncated:
            # The classifier did not read every window: refuse rather than pass unread text.
            reasons.append("tool_argument_too_long_to_inspect")

        return ToolCallDecision(
            tool_name=tool_name,
            allowed=len(reasons) == 0,
            reasons=reasons,
            injection_score=inj.score,
            heuristic_score=inj.heuristic_score,
            ml_score=inj.ml_score,
        )
