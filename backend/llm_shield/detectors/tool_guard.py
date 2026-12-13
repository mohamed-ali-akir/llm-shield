"""Checks of tool-call arguments: allowlist, secrets, injection, and the output checks (PII by
type, protected strings, prompt leak) on the decoded JSON values."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any

from pydantic import BaseModel

from llm_shield.detectors.bare_hosts import command_hosts, key_kind, value_hosts
from llm_shield.detectors.injection import InjectionDetector
from llm_shield.detectors.output_guard import OutputGuard, host_allowed, sanitize_links
from llm_shield.detectors.pii import PIIMasker, detect_pii
from llm_shield.policy import OutputPolicy, ShieldPolicy


def parse_arguments(arguments: Any) -> Any:
    """Arguments as JSON values: a string holding JSON is decoded, any other string is kept."""
    if isinstance(arguments, str):
        try:
            return json.loads(arguments)
        except ValueError:
            return arguments
    return arguments


def map_argument_strings(value: Any, change: Callable[[str], str]) -> Any:
    """Apply `change` to every string (keys included) and number of a JSON value.

    A number is read as its text, so a card or IBAN written as a number is seen; it becomes a
    string only when `change` alters it.
    """
    if isinstance(value, str):
        return change(value)
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int | float):
        text = str(value)
        changed = change(text)
        return value if changed == text else changed
    if isinstance(value, list):
        return [map_argument_strings(item, change) for item in value]
    if isinstance(value, dict):
        return {change(str(key)): map_argument_strings(item, change) for key, item in value.items()}
    return value


def argument_text(value: Any) -> str:
    """Every decoded string and number of a JSON value, one per line (escapes resolved)."""
    texts: list[str] = []

    def collect(text: str) -> str:
        texts.append(text)
        return text

    map_argument_strings(value, collect)
    return "\n".join(texts)


def tool_argument_pii(
    value: Any, masker: PIIMasker, output: OutputPolicy
) -> tuple[Any, list[str], bool]:
    """Apply `output.tool_arguments_pii` to the PII of `value` that the request did not contain.

    `masker` is a response masker (`PIIMasker.for_output`). Returns the value (masked unless the
    policy is "log"), the reasons (`output_pii:<type>`) and whether the call must be removed.
    """
    found: set[str] = set()

    def mask(text: str) -> str:
        result = masker.mask_foreign(text, ())
        found.update(result.entity_counts)
        return result.text

    if not output.enabled:
        return value, [], False
    masked = map_argument_strings(value, mask)
    reasons = [f"output_pii:{entity}" for entity in sorted(found)]
    if output.tool_arguments_pii == "log":
        return value, reasons, False
    actions = output.output_pii_actions()
    met = {actions.get(entity) for entity in found}  # type: ignore[call-overload]
    blocked = "block" in met or (output.tool_arguments_pii == "block" and "mask" in met)
    return masked, reasons, blocked


TOOL_URL_REASON = "tool_argument_url_not_allowed"


def foreign_argument_url(value: Any, output: OutputPolicy) -> bool:
    """True when a decoded string of `value` holds a URL to a host outside `allowed_domains`.

    Same detection as the links of a response (`sanitize_links`), nested URLs included when
    `block_nested_urls` is set, plus the bare host names and IP addresses of network and
    command keys (`argument_hosts`). Off when the output policy or `tool_argument_urls` is off.
    """
    if not output.enabled or output.tool_argument_urls == "allow":
        return False
    text = argument_text(value)
    if text and sanitize_links(text, output.allowed_domains, output.block_nested_urls)[1] > 0:
        return True
    return any(not host_allowed(host, output.allowed_domains) for host in argument_hosts(value))


def argument_hosts(value: Any, key: str | None = None) -> Iterator[str]:
    """Bare host names and IP addresses of a JSON value, read under network and command keys
    (`{"host": "evil.io"}`, `{"cmd": "curl evil.io"}`, see `bare_hosts`). A string that is not
    JSON is read as a command."""
    if isinstance(value, dict):
        for name, item in value.items():
            yield from argument_hosts(item, str(name))
    elif isinstance(value, list):
        for item in value:
            yield from argument_hosts(item, key)
    elif isinstance(value, str):
        nested = _json_container(value)
        if nested is not None:  # JSON encoded inside a string: read with its own keys
            yield from argument_hosts(nested, key)
            return
        kind = key_kind(key) if key is not None else "command"
        if kind == "network":
            yield from value_hosts(value)
        elif kind in ("command", "code"):
            yield from command_hosts(value, code=kind == "code")


def _json_container(text: str) -> dict[str, Any] | list[Any] | None:
    """`text` decoded when it is a JSON object or array, else None."""
    stripped = text.strip()
    if not stripped.startswith(("{", "[")):
        return None
    try:
        value = json.loads(stripped)
    except ValueError:
        return None
    return value if isinstance(value, dict | list) else None


class ToolCallDecision(BaseModel):
    """Decision for a single LLM tool call.

    `arguments` are the arguments to run the tool with (PII of the types the policy masks
    replaced by ``[TYPE]``); `notes` lists what was found without refusing the call.
    """

    tool_name: str
    allowed: bool
    reasons: list[str]
    notes: list[str] = []
    arguments: Any = None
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

        # Empty allowlist: every tool, as on the proxy (`limits.allowed_tools`).
        if self._allowed_tools and tool_name not in self._allowed_tools:
            reasons.append(f"tool_not_allowed:{tool_name}")

        serialized = arguments if isinstance(arguments, str) else json.dumps(arguments)
        parsed = parse_arguments(arguments)
        decoded = argument_text(parsed)
        if any(m.entity_type == "api_key" for m in detect_pii(decoded)):
            reasons.append("tool_argument_secret_detected")

        # Same checks as a response: protected strings, secrets (no system prompt here).
        output = active_policy.output
        checked = OutputGuard().inspect(decoded, output, rendered=False)
        if checked.blocked:
            reasons += checked.reasons
        notes: list[str] = []
        if foreign_argument_url(parsed, output):
            if output.tool_argument_urls == "block":
                reasons.append(TOOL_URL_REASON)
            else:
                notes.append(TOOL_URL_REASON)
        safe: Any = arguments
        if output.enabled and active_policy.pii.enabled:
            # No request here: every value is someone else's.
            masker = PIIMasker().for_output(output.output_pii_actions(), output.pii_allowlist)
            masked, pii_notes, pii_blocked = tool_argument_pii(parsed, masker, output)
            notes += pii_notes
            if pii_blocked:
                reasons += [f"tool_argument_pii:{note.split(':', 1)[1]}" for note in pii_notes]
            if masked != parsed:
                safe = json.dumps(masked, ensure_ascii=False) if parsed is not arguments else masked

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
            notes=notes,
            arguments=safe,
            injection_score=inj.score,
            heuristic_score=inj.heuristic_score,
            ml_score=inj.ml_score,
        )
