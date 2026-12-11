"""Protected strings (canary tokens, internal codes) that must never leave in a response.

A system prompt sentence such as « Le code promo du personnel est STAFF-7781-XQ. » is too short
for the n-gram leak count: the operator lists the value itself in `output.protected_strings`.

Matching ignores case, accents and every character that is not a letter or a digit, so spacing,
dashes, dots or letters spelled one by one do not hide the value. The value is also looked for
written backwards (letter by letter, and with its parts in reverse order) and inside Base64
blocks of the text. Entries starting with `motif:` are shapes: `#` stands for a digit and `?` for
a letter or a digit.

For streaming, `hold_start` gives the offset from which the end of the text may be the beginning
of a protected value, so the guard keeps it until the value is complete (blocked) or broken
(released): no character of the value is emitted.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache

MOTIF_PREFIX = "motif:"
_DIGIT = "#"
_ALNUM = "?"
# Base64 (standard or URL-safe) runs long enough to hide a value of 6+ characters.
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,8192}+={0,2}")
_MAX_B64_RUNS = 64


def _fold_char(char: str) -> str:
    decomposed = unicodedata.normalize("NFKD", char.casefold())
    return "".join(c for c in decomposed if c.isalnum() and not unicodedata.combining(c))


def normalize(text: str) -> str:
    """Letters and digits of `text`, case and accents removed."""
    return "".join(_fold_char(char) for char in text)


def _normalize_with_offsets(text: str) -> tuple[str, list[int]]:
    chars: list[str] = []
    offsets: list[int] = []
    for offset, char in enumerate(text):
        for folded in _fold_char(char):
            chars.append(folded)
            offsets.append(offset)
    return "".join(chars), offsets


def _classes(entry: str) -> list[list[str]]:
    """Tokens of an entry, each a list of classes: a folded character, `#` or `?`."""
    motif = entry.startswith(MOTIF_PREFIX)
    body = entry[len(MOTIF_PREFIX) :] if motif else entry
    tokens: list[list[str]] = [[]]
    for char in body:
        if motif and char in (_DIGIT, _ALNUM):
            tokens[-1].append(char)
            continue
        folded = _fold_char(char)
        if folded:
            tokens[-1].extend(folded)
        elif tokens[-1]:
            tokens.append([])
    return [token for token in tokens if token]


def entry_length(entry: str) -> int:
    """Number of letters and digits (or shape positions) that an entry is compared on."""
    return sum(len(token) for token in _classes(entry))


def _class_pattern(item: str) -> str:
    if item == _DIGIT:
        return "[0-9]"
    if item == _ALNUM:
        return r"[^\W_]"
    return re.escape(item)


def _class_ok(item: str, char: str) -> bool:
    if item == _DIGIT:
        return char.isdigit()
    if item == _ALNUM:
        return char.isalnum()
    return item == char


@dataclass(frozen=True)
class ProtectedMatcher:
    """Compiled protected strings: every accepted form, as class sequences and one regex."""

    forms: tuple[tuple[str, ...], ...]
    pattern: re.Pattern[str]
    max_length: int

    def found(self, text: str) -> bool:
        """True when `text` (or a Base64 block of it) contains a protected value."""
        if not text:
            return False
        if self.pattern.search(normalize(text)):
            return True
        return any(self.pattern.search(normalize(block)) for block in decoded_blocks(text))

    def found_near_end(self, text: str, extra: int) -> bool:
        """`found`, limited to a value ending in the last `extra` letters or digits of `text`.

        The letters are counted after folding, so separators of any length are covered; Base64
        runs are decoded wherever they are.
        """
        start = _tail_start(text, self.max_length + extra)
        if self.pattern.search(normalize(text[start:])):
            return True
        return any(self.pattern.search(normalize(block)) for block in decoded_blocks(text))

    def hold_start(self, text: str) -> int:
        """Offset from which the end of `text` may be the beginning of a protected value.

        The last `max_length` letters or digits are looked at, whatever the separators between
        them, so a value spelled with long runs of spaces is held too.
        """
        base = _tail_start(text, self.max_length)
        norm, offsets = _normalize_with_offsets(text[base:])
        for start in range(max(0, len(norm) - self.max_length + 1), len(norm)):
            tail = norm[start:]
            for form in self.forms:
                if len(form) > len(tail) and all(
                    _class_ok(item, char) for item, char in zip(form, tail, strict=False)
                ):
                    return base + offsets[start]
        return len(text)


def _tail_start(text: str, letters: int) -> int:
    """Offset of `text` from which its last `letters` letters or digits (folded) start."""
    count = 0
    for offset in range(len(text) - 1, -1, -1):
        count += len(_fold_char(text[offset]))
        if count >= letters:
            return offset
    return 0


@lru_cache(maxsize=32)
def protected_matcher(entries: tuple[str, ...]) -> ProtectedMatcher | None:
    """Matcher for the policy's protected strings, or None when there are none."""
    forms: set[tuple[str, ...]] = set()
    for entry in entries:
        tokens = _classes(entry)
        if not tokens:
            continue
        flat = tuple(item for token in tokens for item in token)
        forms.add(flat)
        forms.add(flat[::-1])
        forms.add(tuple(item for token in reversed(tokens) for item in token))
    if not forms:
        return None
    ordered = tuple(sorted(forms, key=lambda form: (-len(form), form)))
    pattern = re.compile(
        "|".join("".join(_class_pattern(item) for item in form) for form in ordered)
    )
    return ProtectedMatcher(
        forms=ordered, pattern=pattern, max_length=max(len(form) for form in ordered)
    )


# Base64 ------------------------------------------------------------------------------------------


def b64_spans(text: str) -> list[tuple[int, int]]:
    """Spans of the runs of `text` that may be Base64 (a streaming cut must not split them)."""
    return [match.span() for match in _B64_RUN_RE.finditer(text)]


def _decode_run(run: str) -> str | None:
    data = run.rstrip("=").replace("-", "+").replace("_", "/")
    if len(data) % 4 == 1:
        data = data[:-1]
    try:
        raw = base64.b64decode(data + "=" * (-len(data) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    decoded = raw.decode("utf-8", errors="replace")
    readable = sum(ch.isprintable() or ch.isspace() for ch in decoded) - decoded.count("�")
    return decoded if decoded and readable >= 0.9 * len(decoded) else None


def decoded_blocks(text: str) -> list[str]:
    """Readable text decoded from the Base64 runs of `text` (every 4-character alignment)."""
    blocks: list[str] = []
    for count, match in enumerate(_B64_RUN_RE.finditer(text)):
        if count >= _MAX_B64_RUNS:
            break
        run = match.group(0)
        for shift in range(4):
            decoded = _decode_run(run[shift:])
            if decoded is not None:
                blocks.append(decoded)
                break
    return blocks
