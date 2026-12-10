"""Core firewall orchestrating limits, PII masking, injection detection, output guard, and audit."""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from llm_shield.detectors.injection import InjectionDetector, InjectionResult
from llm_shield.detectors.output_guard import OutputGuard, OutputInspectionResult
from llm_shield.detectors.pii import MaskResult, PIIMasker, PIIMatch
from llm_shield.policy import OutputPolicy, PIIEntityType, ShieldPolicy
from llm_shield.providers import SYSTEM_ROLES, ChatMessage, message_text
from llm_shield.storage.audit import AuditEvent, AuditStore, Decision

_MAX_PLACEHOLDER_LEN = 32
_VERDICT_CACHE_SIZE = 20_000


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


def _mask_message(
    msg: ChatMessage, masker: PIIMasker, mask_types: set[PIIEntityType]
) -> tuple[ChatMessage, list[MaskResult]]:
    """Mask every text part of a message and the arguments of its tool calls.

    Image, audio and file parts and every other field are kept as they are.
    """
    results: list[MaskResult] = []

    def mask(text: str) -> str:
        res = masker.mask(text, mask_types=mask_types)
        results.append(res)
        return res.masked_text

    data = msg.to_wire()
    content = msg.content
    if isinstance(content, str):
        data["content"] = mask(content)
    elif isinstance(content, list):
        data["content"] = [
            {**part, "text": mask(part["text"])}
            if part.get("type") == "text" and isinstance(part.get("text"), str)
            else part
            for part in content
        ]
    if msg.tool_calls:
        data["tool_calls"] = [_mask_call(call, mask) for call in msg.tool_calls]
    legacy_call = data.get("function_call")
    if isinstance(legacy_call, dict):
        data["function_call"] = _mask_function(legacy_call, mask)
    return ChatMessage.model_validate(data), results


def _mask_function(function: dict[str, Any], mask: Callable[[str], str]) -> dict[str, Any]:
    arguments = function.get("arguments")
    if isinstance(arguments, str):
        return {**function, "arguments": mask(arguments)}
    return function


def _mask_call(call: Any, mask: Callable[[str], str]) -> Any:
    if isinstance(call, dict) and isinstance(call.get("function"), dict):
        return {**call, "function": _mask_function(call["function"], mask)}
    return call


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
        store_audit_preview: bool = False,
    ) -> None:
        self.policy = policy
        self.injection_detector = injection_detector
        self.output_guard = output_guard
        self.audit_store = audit_store
        self.store_audit_preview = store_audit_preview
        self._verdicts: OrderedDict[str, InjectionResult] = OrderedDict()
        self._verdict_lock = threading.Lock()

    def _messages_to_classify(self, messages: list[ChatMessage]) -> list[ChatMessage]:
        """Pick the messages whose text must go through the injection detector.

        The proxy is stateless and many chat front-ends send the whole history from the browser,
        so the client can forge earlier turns: by default every user and tool message is
        classified ("conversation" scope; the verdict cache keeps the cost of history low).
        "turn" scope trusts the history and only classifies what follows the last assistant reply,
        for deployments whose backend owns the conversation.

        The leading system messages are the operator's prompt and are skipped unless
        `inspect_system_messages` is set; a system message anywhere else is classified. A trailing
        assistant message (prefill) is sent to the model as instructions and is classified too.
        """
        limits = self.policy.limits
        leading_system = 0
        while leading_system < len(messages) and messages[leading_system].role in SYSTEM_ROLES:
            leading_system += 1
        start = 0
        if limits.inspection_scope == "turn":
            for index in range(len(messages) - 1, -1, -1):
                if messages[index].role == "assistant":
                    start = index + 1
                    break
        selected: list[ChatMessage] = []
        for index, msg in enumerate(messages):
            if msg.role in SYSTEM_ROLES:
                if index >= leading_system or limits.inspect_system_messages:
                    selected.append(msg)
            elif index >= start and msg.role in ("user", "tool", "function"):
                selected.append(msg)
        if messages and messages[-1].role == "assistant":
            selected.append(messages[-1])
        return selected

    def _classify(self, msg: ChatMessage, policy_key: str) -> InjectionResult:
        """Classify one message, reusing the verdict of an identical message seen recently."""
        text = message_text(msg)
        key = hashlib.sha256(f"{policy_key}\x00{msg.role}\x00{text}".encode()).hexdigest()
        with self._verdict_lock:
            cached = self._verdicts.get(key)
            if cached is not None:
                self._verdicts.move_to_end(key)
                return cached
        result = self.injection_detector.inspect(text, self.policy.injection)
        with self._verdict_lock:
            self._verdicts[key] = result
            if len(self._verdicts) > _VERDICT_CACHE_SIZE:
                self._verdicts.popitem(last=False)
        return result

    def clear_verdict_cache(self) -> None:
        """Forget cached verdicts (call after a policy or model change)."""
        with self._verdict_lock:
            self._verdicts.clear()

    def _inspect_injection(self, messages: list[ChatMessage]) -> InjectionResult:
        """Classify each selected message on its own and keep the most suspicious result."""
        worst: InjectionResult | None = None
        latency_ms = 0.0
        # Verdicts depend on thresholds: an in-place policy change must not reuse old verdicts.
        policy_key = self.policy.injection.model_dump_json()
        for msg in self._messages_to_classify(messages):
            result = self._classify(msg, policy_key)
            latency_ms += result.latency_ms
            if worst is None or (result.blocked, result.score) > (worst.blocked, worst.score):
                worst = result
        if worst is None:
            return InjectionResult(
                score=0.0,
                heuristic_score=0.0,
                ml_score=0.0,
                flagged=False,
                blocked=False,
                matched_rules=[],
                categories=[],
                latency_ms=0.0,
            )
        return worst.model_copy(update={"latency_ms": round(latency_ms, 3)})

    def _audit_preview(self, messages: list[ChatMessage]) -> str:
        """Return the masked last user message when previews are enabled, else nothing."""
        if not self.store_audit_preview:
            return ""
        last_user = next((m for m in reversed(messages) if m.role == "user"), None)
        if last_user is None:
            return ""
        return PIIMasker().mask(message_text(last_user), mask_types=None).masked_text

    def inspect_messages(
        self,
        messages: list[ChatMessage],
        endpoint: str,
        model: str,
        record_audit: bool = True,
        request_id: str = "",
        client_ip: str = "",
        tool_names: list[str] | None = None,
    ) -> FirewallContext:
        """Inspect incoming chat messages with immediate short-circuit on structural violations."""
        start = time.perf_counter()
        masker = PIIMasker()
        reasons: list[str] = []
        blocked = False

        # 1. Structural limits, allowed_models, and client system-role policy (short-circuit!)
        total_chars = sum(len(message_text(m)) for m in messages)
        if len(messages) > self.policy.limits.max_messages:
            reasons.append("max_messages_exceeded")
        if total_chars > self.policy.limits.max_prompt_chars:
            reasons.append("max_prompt_chars_exceeded")
        if self.policy.limits.allowed_models and model not in self.policy.limits.allowed_models:
            reasons.append(f"model_not_allowed:{model}")
        if not self.policy.limits.allow_client_system_role and any(
            m.role in SYSTEM_ROLES for m in messages
        ):
            reasons.append("client_system_role_forbidden")
        allowed_tools = self.policy.limits.allowed_tools
        if allowed_tools:
            for name in tool_names or []:
                if name not in allowed_tools and f"tool_not_allowed:{name}" not in reasons:
                    reasons.append(f"tool_not_allowed:{name}")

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
        any_masked = False
        any_logged = False

        for msg in messages:
            if msg.role in SYSTEM_ROLES:
                system_prompts.append(message_text(msg))

            if self.policy.pii.enabled:
                masked_msg, mask_results = _mask_message(msg, masker, mask_types)
                sanitized_messages.append(masked_msg)
                matches = [m for res in mask_results for m in res.matches]
                all_pii_matches.extend(matches)
                for res in mask_results:
                    for entity_name, count in res.entity_counts.items():
                        pii_counts[entity_name] = pii_counts.get(entity_name, 0) + count

                for match in matches:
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

        # 3. Prompt injection detection, one message at a time, on the messages of this turn
        injection_res = self._inspect_injection(messages)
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
            message_text(m) for m in sanitized_messages if m.role == "user"
        ) or "\n".join(message_text(m) for m in sanitized_messages)
        audit_preview = self._audit_preview(messages)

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
