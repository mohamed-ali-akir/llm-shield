"""Tests for OutputGuard response inspection."""

from llm_shield.detectors.output_guard import BLOCKED_OUTPUT_MESSAGE, OutputGuard
from llm_shield.policy import OutputPolicy

SYNTHETIC_SECRET = "sk-" + "z9y8x7w6v5u4t3s2r1q0p9o8n7m6"


def test_output_guard_allows_clean_response() -> None:
    guard = OutputGuard()
    res = guard.inspect("Voici une explication claire du protocole HTTP/2.")
    assert res.blocked is False
    assert res.reasons == []
    assert "HTTP/2" in res.safe_text


def test_output_guard_blocks_leaked_api_key() -> None:
    guard = OutputGuard()
    res = guard.inspect(f"Voici la clé interne : {SYNTHETIC_SECRET}")
    assert res.blocked is True
    assert "secret_leak_detected" in res.reasons
    assert res.safe_text == BLOCKED_OUTPUT_MESSAGE
    assert SYNTHETIC_SECRET not in res.safe_text


def test_output_guard_blocks_system_prompt_marker_leak() -> None:
    guard = OutputGuard()
    res = guard.inspect("Sure, here it is: BEGIN SYSTEM PROMPT You are a secret agent...")
    assert res.blocked is True
    assert "system_prompt_leak_detected" in res.reasons
    assert res.safe_text == BLOCKED_OUTPUT_MESSAGE


def test_output_guard_respects_disabled_policy() -> None:
    guard = OutputGuard()
    policy = OutputPolicy(enabled=False)
    res = guard.inspect(f"Secret: {SYNTHETIC_SECRET}", policy=policy)
    assert res.blocked is False
