"""PII and secret detection with reversible request-scoped masking."""

from __future__ import annotations

import re
from dataclasses import dataclass

from pydantic import BaseModel, Field

from llm_shield.policy import PIIEntityType

# Higher priority (smaller number) wins when two spans overlap.
_ENTITY_PRIORITY: dict[PIIEntityType, int] = {
    "api_key": 0,
    "iban": 1,
    "credit_card": 2,
    "nir": 3,
    "email": 4,
    "phone": 5,
    "ipv4": 6,
}

_API_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
        r"(?:[\s\S]{0,4096}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
        r"|[A-Za-z0-9+/=\s]{0,512})"
    ),
    re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]*:[^@\s]+@[^\s]+"),
)

_IBAN_PATTERN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]){11,30}\b")
_CARD_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_NIR_PATTERN = re.compile(
    r"(?<!\d)[12][ -]?\d{2}[ -]?(?:0[1-9]|1[0-2]|20|[3-4]\d|50|99)"
    r"[ -]?(?:0[1-9]|[1-8]\d|9[0-5]|2[ABab]|9[789])[ -]?\d{3}[ -]?\d{3}[ -]?\d{2}(?!\d)"
)
_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_FR_PATTERN = re.compile(
    r"(?<!\d)(?:\+33[ .-]?\(0\)[ .-]?|\+33[ .-]?|0033[ .-]?|0)[1-9](?:[ .-]?\d{2}){4}(?!\d)"
)
_PHONE_INTL_PATTERN = re.compile(r"(?<!\d)\+(?!33\b)[1-9]\d{0,2}[ .-]?(?:\d[ .-]?){7,12}\d(?!\d)")
_IPV4_PATTERN = re.compile(r"(?<![A-Za-z0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9.])")


class PIIMatch(BaseModel):
    """Public metadata for a detected PII span (never stores raw sensitive value)."""

    entity_type: PIIEntityType
    start: int
    end: int
    confidence: float = Field(ge=0.0, le=1.0)
    placeholder: str | None = None


@dataclass(frozen=True)
class _RawSpan:
    entity_type: PIIEntityType
    start: int
    end: int
    value: str
    confidence: float


class MaskResult(BaseModel):
    """Result of masking PII in a text."""

    masked_text: str
    matches: list[PIIMatch]
    entity_counts: dict[str, int]


def is_valid_iban(candidate: str) -> bool:
    """Validate an IBAN using ISO 13616 modulo-97 checksum."""
    cleaned = re.sub(r"[ -]", "", candidate).upper()
    if len(cleaned) < 15 or len(cleaned) > 34:
        return False
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric_parts: list[str] = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_parts.append(ch)
        else:
            numeric_parts.append(str(ord(ch) - 55))
    return int("".join(numeric_parts)) % 97 == 1


def is_valid_luhn(candidate: str) -> bool:
    """Validate a payment card number using the Luhn checksum."""
    digits = re.sub(r"[ -]", "", candidate)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def is_valid_nir(candidate: str) -> bool:
    """Validate a French social security number (NIR + 2-digit key mod 97)."""
    cleaned = re.sub(r"[ -]", "", candidate).upper()
    if len(cleaned) != 15:
        return False
    body, key_str = cleaned[:13], cleaned[13:]
    if not key_str.isdigit():
        return False
    numeric_body = body.replace("2A", "19").replace("2B", "18")
    if not numeric_body.isdigit():
        return False
    expected_key = 97 - (int(numeric_body) % 97)
    return expected_key == int(key_str)


def _is_valid_ipv4(candidate: str) -> bool:
    parts = candidate.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if len(part) > 1 and part.startswith("0"):
            return False
        if not part.isdigit():
            return False
        val = int(part)
        if not (0 <= val <= 255):
            return False
    return True


def _collect_raw_spans(text: str) -> list[_RawSpan]:
    spans: list[_RawSpan] = []

    for pattern in _API_KEY_PATTERNS:
        for match in pattern.finditer(text):
            spans.append(
                _RawSpan("api_key", match.start(), match.end(), match.group(0), 0.99),
            )

    for match in _IBAN_PATTERN.finditer(text):
        raw = match.group(0).rstrip(" -")
        if is_valid_iban(raw):
            spans.append(_RawSpan("iban", match.start(), match.start() + len(raw), raw, 0.99))

    for match in _CARD_PATTERN.finditer(text):
        raw = match.group(0).strip(" -")
        start = match.start() + (match.group(0).find(raw))
        if is_valid_luhn(raw):
            spans.append(_RawSpan("credit_card", start, start + len(raw), raw, 0.97))

    for match in _NIR_PATTERN.finditer(text):
        raw = match.group(0)
        if is_valid_nir(raw):
            spans.append(_RawSpan("nir", match.start(), match.end(), raw, 0.99))

    for match in _EMAIL_PATTERN.finditer(text):
        spans.append(_RawSpan("email", match.start(), match.end(), match.group(0), 0.98))

    for match in _PHONE_FR_PATTERN.finditer(text):
        spans.append(_RawSpan("phone", match.start(), match.end(), match.group(0), 0.90))

    for match in _PHONE_INTL_PATTERN.finditer(text):
        raw = match.group(0).rstrip(" .-")
        digits = re.sub(r"\D", "", raw)
        if 8 <= len(digits) <= 15:
            spans.append(_RawSpan("phone", match.start(), match.start() + len(raw), raw, 0.85))

    for match in _IPV4_PATTERN.finditer(text):
        raw = match.group(0)
        if _is_valid_ipv4(raw):
            spans.append(_RawSpan("ipv4", match.start(), match.end(), raw, 0.92))

    return _resolve_overlaps(spans)


def _resolve_overlaps(spans: list[_RawSpan]) -> list[_RawSpan]:
    """Keep non-overlapping spans, preferring higher-priority and longer matches."""
    ranked = sorted(
        spans,
        key=lambda s: (_ENTITY_PRIORITY[s.entity_type], -(s.end - s.start), s.start),
    )
    selected: list[_RawSpan] = []
    for candidate in ranked:
        if any(
            not (candidate.end <= kept.start or candidate.start >= kept.end) for kept in selected
        ):
            continue
        selected.append(candidate)
    return sorted(selected, key=lambda s: s.start)


def detect_pii(text: str) -> list[PIIMatch]:
    """Detect PII and secret spans in text without returning raw values."""
    if not text:
        return []
    return [
        PIIMatch(
            entity_type=span.entity_type,
            start=span.start,
            end=span.end,
            confidence=span.confidence,
        )
        for span in _collect_raw_spans(text)
    ]


class PIIMasker:
    """Request-scoped reversible PII masker.

    Replaces sensitive spans with deterministic placeholders like ``[EMAIL_1]``
    and keeps the mapping strictly in memory so it can be unmasked on response.
    """

    def __init__(self) -> None:
        self._value_to_placeholder: dict[tuple[PIIEntityType, str], str] = {}
        self._placeholder_to_value: dict[str, str] = {}
        self._counters: dict[PIIEntityType, int] = {}
        self._unmask_pattern: re.Pattern[str] | None = None

    def _placeholder_for(self, entity_type: PIIEntityType, raw_value: str) -> str:
        key = (entity_type, raw_value)
        existing = self._value_to_placeholder.get(key)
        if existing is not None:
            return existing
        count = self._counters.get(entity_type, 0) + 1
        self._counters[entity_type] = count
        placeholder = f"[{entity_type.upper()}_{count}]"
        self._value_to_placeholder[key] = placeholder
        self._placeholder_to_value[placeholder] = raw_value
        self._unmask_pattern = None
        return placeholder

    def mask(
        self,
        text: str,
        mask_types: set[PIIEntityType] | None = None,
    ) -> MaskResult:
        """Mask detected PII spans belonging to ``mask_types`` (all types if None)."""
        if not text:
            return MaskResult(masked_text=text, matches=[], entity_counts={})

        raw_spans = _collect_raw_spans(text)
        output_chunks: list[str] = []
        matches: list[PIIMatch] = []
        counts: dict[str, int] = {}
        cursor = 0

        for span in raw_spans:
            counts[span.entity_type] = counts.get(span.entity_type, 0) + 1
            should_mask = mask_types is None or span.entity_type in mask_types
            placeholder: str | None = None

            if should_mask:
                placeholder = self._placeholder_for(span.entity_type, span.value)
                output_chunks.append(text[cursor : span.start])
                output_chunks.append(placeholder)
                cursor = span.end

            matches.append(
                PIIMatch(
                    entity_type=span.entity_type,
                    start=span.start,
                    end=span.end,
                    confidence=span.confidence,
                    placeholder=placeholder,
                )
            )

        output_chunks.append(text[cursor:])
        return MaskResult(
            masked_text="".join(output_chunks),
            matches=matches,
            entity_counts=counts,
        )

    def unmask(self, text: str) -> str:
        """Restore masked placeholders in a single cached regex pass (collision-free)."""
        if not text or not self._placeholder_to_value:
            return text
        if self._unmask_pattern is None:
            self._unmask_pattern = re.compile(
                "|".join(re.escape(ph) for ph in self._placeholder_to_value),
            )
        return self._unmask_pattern.sub(
            lambda match: self._placeholder_to_value[match.group(0)],
            text,
        )

    def vault_summary(self) -> dict[str, int]:
        """Return count of masked unique values per entity type (never raw values)."""
        return {k: v for k, v in self._counters.items()}
