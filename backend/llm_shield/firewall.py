"""Core firewall orchestrating limits, PII masking, injection detection, output guard, and audit."""

from __future__ import annotations

import time
from dataclasses import dataclass

from pydantic import BaseModel

from llm_shield.detectors.injection import InjectionDetector, InjectionResult
from llm_shield.detectors.output_guard import OutputGuard, OutputInspectionResult
from llm_shield.detectors.pii import PIIMasker, PIIMatch
from llm_shield.policy import OutputPolicy, PIIEntityType, ShieldPolicy
from llm_shield.providers import ChatMessage
from llm_shield.storage.audit import AuditEvent, AuditStore, Decision

_MAX_PLACEHOLDER_LEN = 32


class StreamingUnmasker:
    """Buffer partial ``[TYPE_N]`` placeholders across SSE chunks for clean unmasking."""

    def __init__(self, masker: PIIMasker, enabled: bool = True) -> None:
        self._masker = masker
        self._enabled = enabled
        self._buffer = ""

    def feed(self, chunk: str) -> str:
        """Accept a streamed text delta and return safe unmasked text ready to emit."""
        if not self._enabled or not chunk:
            return chunk
        combined = self._buffer + chunk
        last_open = combined.rfind("[")
        if last_open != -1:
            tail = combined[last_open:]
            if "]" not in tail and len(tail) <= _MAX_PLACEHOLDER_LEN:
                self._buffer = tail
                ready = combined[:last_open]
                return self._masker.unmask(ready)
        self._buffer = ""
        return self._masker.unmask(combined)

    def flush(self) -> str:
        """Flush any remaining buffered characters at stream end."""
        if not self._buffer:
            return ""
        remaining = self._buffer
        self._buffer = ""
        return self._masker.unmask(remaining) if self._enabled else remaining


class SafeStreamProcessor:
    """O(1)-per-chunk sliding-window streaming guard + reversible PII unmasker.

    Holds a trailing safety window (default 256 chars) before emitting text and inspects
    only a bounded rolling tail (1024 chars) so that long secrets (JWT, PEM, API keys)
    cannot leak partial prefixes and CPU/memory stay bounded O(1) per chunk.
    """

    def __init__(
        self,
        output_guard: OutputGuard,
        output_policy: OutputPolicy,
        masker: PIIMasker,
        unmask_enabled: bool = True,
        lookbehind_chars: int = 256,
        inspect_window_chars: int = 1024,
        system_prompts: list[str] | None = None,
    ) -> None:
        self._guard = output_guard
        self._policy = output_policy
        self._unmasker = StreamingUnmasker(masker, enabled=unmask_enabled)
        self._lookbehind = max(0, lookbehind_chars)
        self._window_limit = max(self._lookbehind * 2, inspect_window_chars)
        self._system_prompts = system_prompts or []
        self._rolling_window = ""
        self._pending = ""
        self._total_chars = 0
        self.blocked = False
        self.block_reasons: list[str] = []

    def _check_window(self) -> bool:
        if self._total_chars > self._policy.max_output_chars:
            self.blocked = True
            self.block_reasons = ["max_output_chars_exceeded"]
            self._pending = ""
            return True
        check = self._guard.inspect(
            self._rolling_window,
            self._policy,
            system_prompts=self._system_prompts,
        )
        if check.blocked:
            self.blocked = True
            self.block_reasons = check.reasons
            self._pending = ""
            return True
        return False

    def feed(self, delta: str) -> str:
        """Process one upstream text delta in O(1); returns safe unmasked text ready to emit."""
        if self.blocked or not delta:
            return ""
        self._total_chars += len(delta)
        self._rolling_window = (self._rolling_window + delta)[-self._window_limit :]
        if self._check_window():
            return ""
        self._pending += delta
        if len(self._pending) <= self._lookbehind:
            return ""
        safe_prefix = self._pending[: len(self._pending) - self._lookbehind]
        self._pending = self._pending[len(self._pending) - self._lookbehind :]
        return self._unmasker.feed(safe_prefix)

    def flush(self) -> str:
        """Validate and emit remaining buffered text at stream end."""
        if self.blocked:
            return ""
        if self._check_window():
            return ""
        emitted = self._unmasker.feed(self._pending)
        self._pending = ""
        return emitted + self._unmasker.flush()


class InspectionSummary(BaseModel):
    """Public inspection result returned by /api/v1/inspect and proxy error payloads."""

    decision: Decision
    blocked: bool
    reasons: list[str]
    injection: InjectionResult
    pii_matches: list[PIIMatch]
    pii_counts: dict[str, int]
    sanitized_prompt: str
    latency_ms: float


@dataclass
class FirewallContext:
    """Per-request firewall state holding the in-memory masker, system prompts, and audit event."""

    summary: InspectionSummary
    sanitized_messages: list[ChatMessage]
    system_prompts: list[str]
    masker: PIIMasker
    audit_event: AuditEvent | None


class FirewallEngine:
    """End-to-end LLM-Shield inspection engine."""

    def __init__(
        self,
        policy: ShieldPolicy,
        injection_detector: InjectionDetector,
        output_guard: OutputGuard,
        audit_store: AuditStore,
    ) -> None:
        self.policy = policy
        self.injection_detector = injection_detector
        self.output_guard = output_guard
        self.audit_store = audit_store

    def inspect_messages(
        self,
        messages: list[ChatMessage],
        endpoint: str,
        model: str,
        record_audit: bool = True,
        request_id: str = "",
        client_ip: str = "",
    ) -> FirewallContext:
        """Inspect incoming chat messages with immediate short-circuit on structural violations."""
        start = time.perf_counter()
        masker = PIIMasker()
        audit_masker = PIIMasker()
        reasons: list[str] = []
        blocked = False

        # 1. Structural limits, allowed_models, and client system-role policy (short-circuit!)
        total_chars = sum(len(m.content) for m in messages)
        if len(messages) > self.policy.limits.max_messages:
            reasons.append("max_messages_exceeded")
        if total_chars > self.policy.limits.max_prompt_chars:
            reasons.append("max_prompt_chars_exceeded")
        if self.policy.limits.allowed_models and model not in self.policy.limits.allowed_models:
            reasons.append(f"model_not_allowed:{model}")
        if not self.policy.limits.allow_client_system_role and any(
            m.role == "system" for m in messages
        ):
            reasons.append("client_system_role_forbidden")

        if reasons and self.policy.mode == "enforce":
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
            empty_inj = InjectionResult(
                score=0.0,
                heuristic_score=0.0,
                ml_score=0.0,
                flagged=False,
                blocked=False,
                matched_rules=[],
                categories=[],
                latency_ms=0.0,
            )
            summary = InspectionSummary(
                decision="block",
                blocked=True,
                reasons=reasons,
                injection=empty_inj,
                pii_matches=[],
                pii_counts={},
                sanitized_prompt="[BLOCKED: structural limit]",
                latency_ms=elapsed_ms,
            )
            audit_event = (
                self.audit_store.record(
                    AuditEvent(
                        request_id=request_id,
                        client_ip_hash=self.audit_store.anonymize_ip(client_ip),
                        endpoint=endpoint,
                        model=model,
                        decision="block",
                        injection_score=0.0,
                        heuristic_score=0.0,
                        ml_score=0.0,
                        pii_counts={},
                        matched_rules=[],
                        categories=reasons,
                        output_blocked=False,
                        latency_ms=elapsed_ms,
                        sanitized_prompt_preview="[BLOCKED: structural limit]",
                    )
                )
                if record_audit
                else None
            )
            return FirewallContext(
                summary=summary,
                sanitized_messages=[],
                system_prompts=[],
                masker=masker,
                audit_event=audit_event,
            )

        # 2. PII detection and policy-driven masking
        mask_types: set[PIIEntityType] = {
            entity
            for entity, action in self.policy.pii.entities.items()
            if action == "mask" and self.policy.pii.enabled
        }
        block_types: set[PIIEntityType] = {
            entity
            for entity, action in self.policy.pii.entities.items()
            if action == "block" and self.policy.pii.enabled
        }

        sanitized_messages: list[ChatMessage] = []
        system_prompts: list[str] = []
        all_pii_matches: list[PIIMatch] = []
        pii_counts: dict[str, int] = {}
        audit_previews: list[str] = []
        any_masked = False
        any_logged = False

        for msg in messages:
            if msg.role == "system":
                system_prompts.append(msg.content)

            # Always mask everything for the audit preview so raw PII never reaches SQLite.
            audit_res = audit_masker.mask(msg.content, mask_types=None)
            audit_previews.append(f"[{msg.role}] {audit_res.masked_text}")

            if self.policy.pii.enabled:
                mask_res = masker.mask(msg.content, mask_types=mask_types)
                sanitized_messages.append(ChatMessage(role=msg.role, content=mask_res.masked_text))
                all_pii_matches.extend(mask_res.matches)
                for entity_name, count in mask_res.entity_counts.items():
                    pii_counts[entity_name] = pii_counts.get(entity_name, 0) + count

                for match in mask_res.matches:
                    action = self.policy.pii.action_for(match.entity_type)
                    if match.entity_type in block_types:
                        reason = f"pii_blocked:{match.entity_type}"
                        if reason not in reasons:
                            reasons.append(reason)
                        if self.policy.mode == "enforce":
                            blocked = True
                    elif action == "mask":
                        any_masked = True
                    elif action == "log":
                        any_logged = True
            else:
                sanitized_messages.append(msg)

        # 3. Prompt injection detection (inspects system role too when configured)
        if self.policy.limits.inspect_system_messages:
            texts_to_inspect = [m.content for m in messages]
        else:
            texts_to_inspect = [m.content for m in messages if m.role != "system"]
        combined_text = "\n".join(texts_to_inspect)
        injection_res = self.injection_detector.inspect(combined_text, self.policy.injection)
        if injection_res.blocked:
            reasons.append("prompt_injection_detected")
            if self.policy.mode == "enforce":
                blocked = True
        elif injection_res.flagged:
            reasons.append("prompt_injection_flagged")
            any_logged = True

        # 4. Final decision
        decision: Decision
        if blocked:
            decision = "block"
        elif any_masked:
            decision = "mask"
        elif any_logged:
            decision = "log"
        else:
            decision = "allow"

        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        sanitized_prompt = "\n".join(
            m.content for m in sanitized_messages if m.role == "user"
        ) or "\n".join(m.content for m in sanitized_messages)
        audit_preview = " | ".join(audit_previews)

        summary = InspectionSummary(
            decision=decision,
            blocked=blocked,
            reasons=reasons,
            injection=injection_res,
            pii_matches=all_pii_matches,
            pii_counts=pii_counts,
            sanitized_prompt=sanitized_prompt,
            latency_ms=elapsed_ms,
        )

        categories = list(injection_res.categories)
        for pii_type in pii_counts:
            cat = f"pii:{pii_type}"
            if cat not in categories:
                categories.append(cat)

        audit_event = (
            self.audit_store.record(
                AuditEvent(
                    request_id=request_id,
                    client_ip_hash=self.audit_store.anonymize_ip(client_ip),
                    endpoint=endpoint,
                    model=model,
                    decision=decision,
                    injection_score=injection_res.score,
                    heuristic_score=injection_res.heuristic_score,
                    ml_score=injection_res.ml_score,
                    pii_counts=pii_counts,
                    matched_rules=injection_res.matched_rules,
                    categories=categories,
                    output_blocked=False,
                    latency_ms=elapsed_ms,
                    sanitized_prompt_preview=audit_preview,
                )
            )
            if record_audit
            else None
        )

        return FirewallContext(
            summary=summary,
            sanitized_messages=sanitized_messages,
            system_prompts=system_prompts,
            masker=masker,
            audit_event=audit_event,
        )

    def inspect_output(
        self,
        text: str,
        masker: PIIMasker,
        system_prompts: list[str] | None = None,
    ) -> OutputInspectionResult:
        """Inspect upstream response for leaks, then unmask PII if allowed."""
        guard_res = self.output_guard.inspect(
            text,
            self.policy.output,
            system_prompts=system_prompts,
        )
        if guard_res.blocked:
            return guard_res
        if self.policy.pii.unmask_response:
            return OutputInspectionResult(
                blocked=False,
                reasons=[],
                safe_text=masker.unmask(guard_res.safe_text),
            )
        return guard_res
