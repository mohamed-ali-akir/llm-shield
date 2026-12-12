"""Top-level fields of `/v1/chat/completions` relayed to each provider (allowlist).

A field outside the list is refused (or dropped, `limits.unknown_request_fields: drop`): the
shield cannot inspect what it does not know, and some backends read such fields as prompt text
(vLLM's `chat_template` rewrites the whole prompt, `continue_final_message` turns the last
message into a prefill).

Fields of the list that carry text the model reads (`tools`, `functions`, `response_format`,
`tool_choice`) are classified as definitions (`firewall.request_definitions`). Fields whose text
the shield would not see are left out on purpose:
- `prediction` (predicted output, text the model is steered by);
- `modalities` and `audio` (audio output, which the output guard cannot read);
- `web_search_options` (web pages read by the provider, never seen by the shield);
- `data_sources` (Azure "On Your Data": retrieved documents and a role prompt, never seen).
An operator who needs a field of its own backend declares it in `limits.extra_request_fields`:
its keys and strings are then classified like a tool definition.
"""

from __future__ import annotations

from typing import Any

# Fields every provider accepts (OpenAI chat completions, also read by Azure and Ollama).
_COMMON = frozenset(
    {
        "model",
        "messages",
        "stream",
        "stream_options",
        "temperature",
        "top_p",
        "max_tokens",
        "max_completion_tokens",
        "n",
        "stop",
        "seed",
        "presence_penalty",
        "frequency_penalty",
        "logprobs",
        "top_logprobs",
        "response_format",
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "functions",
        "function_call",
        "user",
        "reasoning_effort",
    }
)
# OpenAI and Azure OpenAI: request options that carry no text the model reads.
_OPENAI = _COMMON | {
    "logit_bias",
    "service_tier",
    "store",
    "metadata",
    "verbosity",
    "prompt_cache_key",
    "safety_identifier",
}

PROVIDER_FIELDS: dict[str, frozenset[str]] = {
    "openai": _OPENAI,
    "azure": _OPENAI,
    "mock": _OPENAI,
    "ollama": _COMMON,
}


def allowed_fields(provider: str, extra: list[str]) -> frozenset[str]:
    """Top-level fields relayed to `provider`, plus the operator's declared fields."""
    return PROVIDER_FIELDS.get(provider, _COMMON) | frozenset(extra)


def unknown_fields(body: dict[str, Any], provider: str, extra: list[str]) -> list[str]:
    """Fields of `body` outside the allowlist of `provider`, in request order."""
    allowed = allowed_fields(provider, extra)
    return [key for key in body if key not in allowed]
