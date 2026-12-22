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


# Keys whose value is an object of the protocol, decoded by name. Any other value is data of the
# client (arguments, a JSON schema, an unknown field), where `id` and `ID` may both exist.
_PROTOCOL_OBJECTS = frozenset(
    {
        "messages",
        "content",
        "tool_calls",
        "function_call",
        "function",
        "custom",
        "image_url",
        "input_audio",
        "audio",
        "file",
        "tools",
        "functions",
        "tool_choice",
        "allowed_tools",
        "format",
        "grammar",
    }
)
_MAX_PATH_CHARS = 200


def ambiguous_field(body: dict[str, Any]) -> str | None:
    """Path of a protocol key of `body` that differs only by its case from another key of its
    object.

    A decoder that ignores the case of JSON keys (Go's, so Ollama's) keeps the last of `role` and
    `ROLE`: the upstream would read another role or text than the one the shield inspected.
    """
    # Each entry points to its parent: a path is written once, for the key found. Written for
    # every element, the paths cost the length of the keys times the number of elements.
    stack: list[tuple[Any, Any]] = [(None, body)]
    while stack:
        node, value = stack.pop()
        if isinstance(value, dict):
            seen: set[str] = set()
            for key in value:
                folded = key.casefold()
                if folded in seen:
                    return _path((node, key))
                seen.add(folded)
                if folded in _PROTOCOL_OBJECTS:
                    stack.append(((node, key), value[key]))
        elif isinstance(value, list):
            stack += [((node, index), item) for index, item in enumerate(value)]
    return None


def _path(node: Any) -> str:
    """Dotted path of a node of `ambiguous_field`, cut to its end when it is very long."""
    keys: list[str] = []
    length = 0
    while node is not None and length < _MAX_PATH_CHARS:
        node, key = node
        keys.append(str(key)[:_MAX_PATH_CHARS])
        length += len(keys[-1]) + 1
    return ".".join(reversed(keys))


def unknown_fields(body: dict[str, Any], provider: str, extra: list[str]) -> list[str]:
    """Fields of `body` outside the allowlist of `provider`, in request order."""
    allowed = allowed_fields(provider, extra)
    return [key for key in body if key not in allowed]
