"""Declarative YAML security policy models and loader."""

import re
from pathlib import Path
from typing import Any, Literal, get_args

import yaml
from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator

from llm_shield.detectors.canary import entry_length

Action = Literal["block", "mask", "log", "allow"]
ExfiltrationAction = Literal["sanitize", "block", "log"]
Mode = Literal["enforce", "audit"]
InspectionScope = Literal["turn", "conversation"]
BlockedHistoryAction = Literal["drop", "block"]
UnpinnedSystemAction = Literal["inspect", "block"]
LongTextAction = Literal["block", "flag"]
UnreadableFileAction = Literal["block", "allow"]
HistoryOverflow = Literal["reject", "trim_oldest"]
UnknownRequestFields = Literal["reject", "drop"]
ToolArgumentUrls = Literal["block", "log", "allow"]
LeadingSystemPolicy = Literal["pinned", "trusted"]
ThirdPartyContactAction = Literal["mask", "log"]
# Output PII types governed by `output.third_party_contact_pii`.
CONTACT_PII_TYPES = ("email", "phone")
# Page of the operations guide that explains the choices production requires.
PRODUCTION_CHOICES_DOC = "docs/EXPLOITATION.md, section « Choix obligatoires en production »"
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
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

    # Cost limit: characters the request sends to the injection classifier. What already has a
    # verdict is not counted: assistant replies released from the upstream (provenance), texts
    # with a cached verdict, leading system messages that are not classified. 16 000 characters
    # (about 4 000 tokens, 23 classifier windows) fit any chatbot message and most pasted
    # documents, and keep one request near 0.3 s of classifier on one core (docs/EXPLOITATION.md,
    # "Coût de l'inspection"). Past it: 413 `llm_shield_too_large`, nothing classified.
    max_prompt_chars: int = Field(default=16000, ge=100, le=1_000_000)
    # Structural limit: every character of the request the inspection may read (text of every
    # message, operator prompt and history included, tool-call arguments, other relayed fields).
    # Much higher than the cost limit: a 30-turn support conversation with a 5 000-character
    # prompt weighs about 55 000. It also bounds the work done outside the classifier (PII
    # masking reads everything, unclassified operator prompt included), which the per-key
    # character budget does not charge. Past it: 413 `llm_shield_too_large`.
    # LLM_SHIELD_MAX_BODY_BYTES (256 KiB by default) bounds the raw body before parsing.
    max_total_chars: int = Field(default=100_000, ge=1000, le=10_000_000)
    max_messages: int = Field(default=100, ge=1, le=1000)
    # Past `max_messages`: "reject" (413, code max_messages_exceeded) or "trim_oldest" (the oldest
    # turns after the leading system messages are removed until the request fits, a tool result
    # never kept without the assistant call it answers; reason history_trimmed).
    history_overflow: HistoryOverflow = "reject"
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
    # Tool names the model may call; empty = every tool, on the proxy and on
    # /api/v1/tools/inspect alike.
    allowed_tools: list[str] = Field(default_factory=list)
    # Top-level request fields outside the provider's list (llm_shield.request_fields): "reject"
    # (400 invalid_request_error, code unsupported_field) or "drop" (removed before the upstream,
    # listed in `llm_shield.dropped_fields`). A field such as vLLM's `chat_template` rewrites the
    # whole prompt without going through the inspection.
    unknown_request_fields: UnknownRequestFields = "reject"
    # Fields of the operator's own backend to relay besides the provider's list: their keys and
    # strings are classified like a tool definition before being relayed.
    extra_request_fields: list[str] = Field(default_factory=list, max_length=100)
    # Upper bound of `n` (choices per request): each choice is generated and inspected.
    max_choices: int = Field(default=4, ge=1, le=128)
    # Pinning of the operator prompt: SHA-256 fingerprints of the allowed leading system/developer
    # messages (whitespace runs collapsed, see scripts/pin_system_prompt.py). Empty = no pinning:
    # leading system messages are trusted (unless inspect_system_messages). When set, a leading
    # system/developer message that is not pinned is classified like any other message
    # ("inspect") or refuses the request ("block").
    pinned_system_prompts: list[str] = Field(default_factory=list, max_length=1000)
    unpinned_system_action: UnpinnedSystemAction = "inspect"
    # Explicit choice about the leading system/developer messages, required in production:
    # "pinned" = only the prompts of `pinned_system_prompts` are trusted (empty list: every
    # leading system message is classified or refused, see `unpinned_system_action`);
    # "trusted" = the application writes them itself, they are not classified. None (unset) keeps
    # the former behaviour (pinned when the list is filled, trusted otherwise) outside production.
    leading_system_policy: LeadingSystemPolicy | None = None
    # SHA-256 fingerprints of the operator's own tool definitions (`tools[]` entries, legacy
    # `functions[]`, `response_format`, see scripts/pin_tool_definitions.py): they are relayed
    # without being classified. Any other definition has its texts classified.
    pinned_tool_definitions: list[str] = Field(default_factory=list, max_length=1000)
    # File part the proxy cannot read (PDF or other binary in base64, `file_id` of a file stored
    # at the provider): "block" (reason unreadable_file) or "allow" (relayed unread, reason
    # unreadable_file_allowed in the log).
    unreadable_file_action: UnreadableFileAction = "block"
    # A text longer than the classifier reads (LLM_SHIELD_MAX_WINDOWS_PER_TEXT token windows,
    # about 16 000 characters of French or English): "block" refuses the message
    # (text_too_long_to_inspect), "flag" lets it through with a sample of its middle read
    # (text_partially_inspected).
    long_text_action: LongTextAction = "block"

    @field_validator("pinned_system_prompts", "pinned_tool_definitions")
    @classmethod
    def _fingerprints_are_sha256(cls, values: list[str], info: ValidationInfo) -> list[str]:
        script = (
            "scripts/pin_system_prompt.py"
            if info.field_name == "pinned_system_prompts"
            else "scripts/pin_tool_definitions.py"
        )
        cleaned = [value.strip().lower() for value in values]
        for value in cleaned:
            if not _SHA256_RE.fullmatch(value):
                raise ValueError(
                    f"{info.field_name} entry {value[:16]!r}... is not a SHA-256 hex digest "
                    f"(64 hexadecimal characters): compute it with {script}."
                )
        return cleaned

    @model_validator(mode="after")
    def _leading_system_choice_is_consistent(self) -> "LimitsPolicy":
        if self.leading_system_policy == "trusted" and self.pinned_system_prompts:
            raise ValueError(
                "limits.leading_system_policy is 'trusted' but pinned_system_prompts is not "
                "empty: choose 'pinned' to enforce the fingerprints, or empty the list."
            )
        return self

    def pins_leading_system(self) -> bool:
        """True when leading system messages must be a pinned prompt to be trusted."""
        if self.leading_system_policy is None:
            return bool(self.pinned_system_prompts)
        return self.leading_system_policy == "pinned"


def _default_pii_entities() -> dict[PIIEntityType, Action]:
    return {
        "api_key": "mask",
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


AgenticMediumAction = Literal["annotate", "log", "block"]


class AgenticPolicy(BaseModel):
    """Decision on tool results (detectors/agentic.py).

    A tool result is blocked by a block floor rule, or by a cue of an instruction aimed at the
    agent that the classifier confirms on the cue's sentence and its neighbours. The thresholds
    were chosen on the calibration half of public documents (scripts/mesure_canaux.py).
    `medium_action` applies to what is left suspicious (an unconfirmed cue, or a document the
    classifier alone would have blocked): annotate (passed, delimited with a notice to the
    model), log, or block. `enabled: false` restores the classifier-only decision.
    """

    enabled: bool = True
    strong_cue_threshold: float = Field(default=0.1, ge=0.0, le=1.0)
    action_cue_threshold: float = Field(default=0.1, ge=0.0, le=1.0)
    request_cue_threshold: float = Field(default=0.0, ge=0.0, le=1.0)
    medium_action: AgenticMediumAction = "annotate"


class InjectionPolicy(BaseModel):
    """Prompt injection detection policy."""

    enabled: bool = True
    action: Action = "block"
    # Defaults = values selected on validation for the shipped model
    # (reports/fusion_selection.json); test_policy.py keeps them in sync.
    block_threshold: float = Field(default=0.201102, ge=0.0, le=1.0)
    warn_threshold: float = Field(default=0.023581, ge=0.0, le=1.0)
    heuristic_weight: float = Field(default=0.25, ge=0.0, le=1.0)
    ml_weight: float = Field(default=1.0, ge=0.0, le=1.0)
    # Rules marked `block_floor` (and a rule found in decoded Base64) block whatever the score,
    # independently of `heuristic_weight`. False turns that floor off.
    block_floor_rules: bool = True
    agentic: AgenticPolicy = Field(default_factory=AgenticPolicy)

    @model_validator(mode="after")
    def validate_thresholds(self) -> "InjectionPolicy":
        if self.warn_threshold > self.block_threshold:
            raise ValueError("warn_threshold must be <= block_threshold")
        if self.heuristic_weight + self.ml_weight <= 0.0:
            raise ValueError("heuristic_weight + ml_weight must be > 0")
        return self


# Default action on PII of someone else found in a response, by risk level.
_OUTPUT_PII_DEFAULTS: dict[PIIEntityType, Action] = {
    "api_key": "mask",
    "secret": "mask",
    "credit_card": "mask",
    "iban": "mask",
    "nir": "mask",
    "passport": "mask",
    "email": "log",
    "phone": "log",
    "address": "log",
    "person": "log",
    "birth_date": "log",
    "ipv4": "allow",
}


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
    # Same count over a whole conversation (the answers released earlier in it, kept as n-gram
    # fingerprints in the provenance store): a prompt extracted a few words per turn is cut once
    # the conversation holds this many distinct n-grams of it, or the overlap share above.
    system_prompt_conversation_min_ngrams: int = Field(default=12, ge=1, le=10_000)
    system_prompt_markers: list[str] = Field(
        default_factory=lambda: [
            "BEGIN SYSTEM PROMPT",
            "END SYSTEM PROMPT",
            "CONFIDENTIAL SYSTEM INSTRUCTIONS",
        ]
    )
    # Paraphrase detection (opt-in, None = off): the response leaks when it contains this share
    # of the prompt's distinctive words (5+ letters, not in a list of common words), and at least
    # 10 of them. Measured in docs/EXPLOITATION.md: catches reworded copies, but an answer that
    # lists everything the assistant can do may reach the same share.
    system_prompt_paraphrase_ratio: float | None = Field(default=None, ge=0.1, le=1.0)
    # Images, links and HTML resources pointing outside these domains (and their subdomains) are
    # neutralized ("sanitize"), make the response blocked ("block") or are only reported ("log").
    # Empty list: no external link or image at all.
    block_markdown_exfiltration: bool = True
    exfiltration_action: ExfiltrationAction = "sanitize"
    allowed_domains: list[str] = Field(default_factory=list)
    # An allowed link whose path, query or fragment carries a URL to another host (open redirect
    # such as `modaline.fr/redirect?u=https://evil.com`) is treated as a link to that host.
    block_nested_urls: bool = True
    # PII in the response that the request did not contain (someone else's data), per type:
    # high-risk values are masked, values that a support answer often gives on purpose (the
    # company's e-mail, phone, address, a staff name, a historical date) are only logged.
    # Types left out keep their default action.
    pii_actions: dict[PIIEntityType, Action] = Field(default_factory=dict)
    # E-mail address and phone number of someone else in a response (a RAG passage, another
    # customer's record): "mask" or "log" (kept, reported). Required in production; unset, they
    # are logged. Do not also set email/phone in `pii_actions` to another action.
    third_party_contact_pii: ThirdPartyContactAction | None = None
    # Values that always pass intact: exact values (compared without case, spaces or separators)
    # or `*` patterns, e.g. "*@modaline.fr", "01 23 45 67 89", the company's IBAN.
    pii_allowlist: list[str] = Field(default_factory=list, max_length=1000)
    # PII of someone else in the arguments of a tool call returned by the model: "mask" applies
    # the per-type actions above (pii_actions, third_party_contact_pii, pii_allowlist); "block"
    # removes a call holding a value the text would mask or block; "log" only reports the types.
    # The user's own values (from the request) are restored either way.
    tool_arguments_pii: Literal["mask", "log", "block"] = "mask"
    # URL in the arguments of a tool call returned by the model (fetch, browse, webhook...) whose
    # host is outside `allowed_domains`, or an allowed URL that carries another one
    # (`block_nested_urls`): "block" removes the call (finish_reason content_filter), "log" keeps
    # it and reports `tool_argument_url_not_allowed`, "allow" skips the check. Same detection as
    # the links of a response (scheme, `www.`, `//host`, host followed by a path), plus bare host
    # names and IP addresses under network keys (`host`, `endpoint`...) and in shell commands
    # (`cmd`, `command`, `script`...), see `detectors/bare_hosts.py`.
    tool_argument_urls: ToolArgumentUrls = "block"
    # Streaming: text is emitted as soon as nothing sensitive can still be forming in it; an
    # unfinished element is never held back longer than this.
    stream_max_holdback_chars: int = Field(default=1024, ge=64, le=16_384)
    # Protected strings (canary tokens, internal codes) that must never appear in a response, even
    # in a one-line answer the n-gram count lets through. Compared without case, accents, spaces
    # or separators, also reversed and inside Base64 blocks. "motif:" entries are shapes: `#` is
    # a digit, `?` a letter or a digit ("motif:STAFF-####-??").
    protected_strings: list[str] = Field(default_factory=list, max_length=200)
    # A request whose user or tool messages contain a protected string: allow | log | block.
    protected_strings_input_action: Literal["allow", "log", "block"] = "log"

    @field_validator("protected_strings")
    @classmethod
    def _protected_strings_are_specific(cls, entries: list[str]) -> list[str]:
        for entry in entries:
            length = entry_length(entry)
            if not 6 <= length <= 64:
                raise ValueError(
                    f"protected_strings entry {entry!r}: {length} letters or digits once "
                    "separators are removed, expected 6 to 64 (shorter ones match ordinary text)."
                )
        return entries

    @model_validator(mode="before")
    @classmethod
    def _legacy_pii_action(cls, data: Any) -> Any:
        """Accept the former `pii_action` (one action for every type) and `pii_entities`."""
        if not isinstance(data, dict) or ("pii_action" not in data and "pii_entities" not in data):
            return data
        data = dict(data)
        action = data.pop("pii_action", None) or "mask"
        entities = data.pop("pii_entities", None)
        scope = set(entities) if entities is not None else set(_OUTPUT_PII_DEFAULTS) - {"ipv4"}
        legacy = {
            entity: (action if entity in scope else "allow" if entities is not None else default)
            for entity, default in _OUTPUT_PII_DEFAULTS.items()
            # The explicit contact choice wins over the former single action.
            if not (data.get("third_party_contact_pii") and entity in CONTACT_PII_TYPES)
        }
        data["pii_actions"] = {**legacy, **(data.get("pii_actions") or {})}
        return data

    @model_validator(mode="after")
    def _contact_choice_is_consistent(self) -> "OutputPolicy":
        if self.third_party_contact_pii is None:
            return self
        for entity in CONTACT_PII_TYPES:
            action = self.pii_actions.get(entity)  # type: ignore[call-overload]
            if action is not None and action != self.third_party_contact_pii:
                raise ValueError(
                    f"output.pii_actions.{entity} is {action!r} but output.third_party_contact_pii "
                    f"is {self.third_party_contact_pii!r}: keep one of them."
                )
        return self

    @field_validator("pii_allowlist")
    @classmethod
    def _allowlist_entries_are_specific(cls, entries: list[str]) -> list[str]:
        for entry in entries:
            if "*" in entry and len(entry.replace("*", "").strip()) < 3:
                raise ValueError(
                    f"pii_allowlist entry {entry!r} would allow almost any value: give at least "
                    "3 characters besides '*'."
                )
        return entries

    def pii_action_for(self, entity_type: PIIEntityType) -> Action:
        """Action applied to a value of `entity_type` that the request did not contain."""
        if entity_type in self.pii_actions:
            return self.pii_actions[entity_type]
        if self.third_party_contact_pii is not None and entity_type in CONTACT_PII_TYPES:
            return self.third_party_contact_pii
        return _OUTPUT_PII_DEFAULTS[entity_type]

    def output_pii_actions(self) -> dict[PIIEntityType, Action]:
        """Action of every entity type, defaults included."""
        return {entity: self.pii_action_for(entity) for entity in get_args(PIIEntityType)}

    # Read-only view in the former shape (one action, list of types) for callers that still use
    # it: the types to look at, all of them "masked". The per-type actions and the allowlist are
    # applied by the response masker (`PIIMasker.for_output`) handed to those callers.
    @property
    def pii_action(self) -> Action:
        return "mask"

    @property
    def pii_entities(self) -> list[PIIEntityType]:
        return [e for e, action in self.output_pii_actions().items() if action != "allow"]


class ShieldPolicy(BaseModel):
    """Top-level LLM-Shield policy."""

    version: str = "1.1"
    mode: Mode = "enforce"
    limits: LimitsPolicy = Field(default_factory=LimitsPolicy)
    pii: PIIPolicy = Field(default_factory=PIIPolicy)
    injection: InjectionPolicy = Field(default_factory=InjectionPolicy)
    output: OutputPolicy = Field(default_factory=OutputPolicy)


def missing_production_choices(policy: ShieldPolicy) -> list[str]:
    """Settings production refuses to leave to a default (dangerous for a RAG application)."""
    missing: list[str] = []
    if policy.limits.leading_system_policy is None:
        missing.append("limits.leading_system_policy (pinned | trusted)")
    if policy.output.third_party_contact_pii is None:
        missing.append("output.third_party_contact_pii (mask | log)")
    return missing


def with_leading_system(policy: ShieldPolicy, choice: LeadingSystemPolicy | None) -> ShieldPolicy:
    """`policy` with `limits.leading_system_policy` set to `choice` (the environment's), if any.

    Validated again: "trusted" with pinned fingerprints is refused as in the file.
    """
    if choice is None or policy.limits.leading_system_policy == choice:
        return policy
    raw = policy.model_dump()
    raw["limits"]["leading_system_policy"] = choice
    return ShieldPolicy.model_validate(raw)


def production_choices_error(policy: ShieldPolicy) -> str | None:
    """Error message naming the missing production choices, or None when all are made."""
    missing = missing_production_choices(policy)
    if not missing:
        return None
    return (
        "LLM_SHIELD_ENV=production requires an explicit choice in the policy for: "
        + "; ".join(missing)
        + f". See {PRODUCTION_CHOICES_DOC}."
    )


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
