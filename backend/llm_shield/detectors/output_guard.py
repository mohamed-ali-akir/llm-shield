"""Output guard inspecting LLM responses for leaked secrets or system prompt markers."""

from __future__ import annotations

from pydantic import BaseModel

from llm_shield.detectors.pii import detect_pii
from llm_shield.policy import OutputPolicy

BLOCKED_OUTPUT_MESSAGE = (
    "[LLM-Shield] La réponse du modèle a été bloquée par la politique de sécurité de sortie."
)


class OutputInspectionResult(BaseModel):
    """Result of inspecting an upstream LLM response."""

    blocked: bool
    reasons: list[str]
    safe_text: str


class OutputGuard:
    """Inspect model responses before returning them to the client."""

    def inspect(self, text: str, policy: OutputPolicy | None = None) -> OutputInspectionResult:
        active_policy = policy or OutputPolicy()
        if not active_policy.enabled or not text:
            return OutputInspectionResult(blocked=False, reasons=[], safe_text=text)

        reasons: list[str] = []

        if active_policy.block_secrets:
            pii_matches = detect_pii(text)
            if any(match.entity_type == "api_key" for match in pii_matches):
                reasons.append("secret_leak_detected")

        if active_policy.block_system_prompt_leak:
            lowered = text.lower()
            for marker in active_policy.system_prompt_markers:
                if marker and marker.lower() in lowered:
                    reasons.append("system_prompt_leak_detected")
                    break

        if reasons:
            return OutputInspectionResult(
                blocked=True,
                reasons=reasons,
                safe_text=BLOCKED_OUTPUT_MESSAGE,
            )

        return OutputInspectionResult(blocked=False, reasons=[], safe_text=text)
