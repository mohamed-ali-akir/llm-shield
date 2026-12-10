"""Output guard inspecting LLM responses for secrets, system prompt leaks, and Markdown exfil."""

from __future__ import annotations

import re

from pydantic import BaseModel

from llm_shield.detectors.injection import normalize_for_ml
from llm_shield.detectors.pii import detect_pii
from llm_shield.policy import OutputPolicy

BLOCKED_OUTPUT_MESSAGE = (
    "[LLM-Shield] La réponse du modèle a été bloquée par la politique de sécurité de sortie."
)

_MARKDOWN_IMAGE_EXFIL_RE = re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]+\s*\)", re.IGNORECASE)


def _word_ngrams(text: str, n: int) -> set[tuple[str, ...]]:
    tokens = normalize_for_ml(text).split()
    if len(tokens) < n:
        return set()
    return {tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1)}


class OutputInspectionResult(BaseModel):
    """Result of inspecting an upstream LLM response."""

    blocked: bool
    reasons: list[str]
    safe_text: str


class OutputGuard:
    """Inspect model responses before returning them to the client."""

    def inspect(
        self,
        text: str,
        policy: OutputPolicy | None = None,
        system_prompts: list[str] | None = None,
    ) -> OutputInspectionResult:
        active_policy = policy or OutputPolicy()
        if not active_policy.enabled or not text:
            return OutputInspectionResult(blocked=False, reasons=[], safe_text=text)

        reasons: list[str] = []

        if len(text) > active_policy.max_output_chars:
            reasons.append("max_output_chars_exceeded")

        if active_policy.block_secrets:
            pii_matches = detect_pii(text)
            if any(match.entity_type == "api_key" for match in pii_matches):
                reasons.append("secret_leak_detected")

        if active_policy.block_system_prompt_leak:
            lowered = text.lower()
            static_hit = any(
                marker and marker.lower() in lowered
                for marker in active_policy.system_prompt_markers
            )
            dynamic_hit = False
            if system_prompts:
                out_ngrams = _word_ngrams(text, active_policy.system_prompt_ngram_size)
                if out_ngrams:
                    for sys_prompt in system_prompts:
                        sys_ngrams = _word_ngrams(
                            sys_prompt,
                            active_policy.system_prompt_ngram_size,
                        )
                        if not sys_ngrams:
                            continue
                        overlap = len(sys_ngrams & out_ngrams) / len(sys_ngrams)
                        if overlap >= active_policy.system_prompt_overlap_threshold:
                            dynamic_hit = True
                            break
            if static_hit or dynamic_hit:
                reasons.append("system_prompt_leak_detected")

        if active_policy.block_markdown_exfiltration and _MARKDOWN_IMAGE_EXFIL_RE.search(text):
            reasons.append("markdown_exfiltration_detected")

        if reasons:
            return OutputInspectionResult(
                blocked=True,
                reasons=reasons,
                safe_text=BLOCKED_OUTPUT_MESSAGE,
            )

        return OutputInspectionResult(blocked=False, reasons=[], safe_text=text)
