"""Protected strings (canary tokens, internal codes) that must never leave in a response.

A system prompt sentence such as « Le code promo du personnel est STAFF-7781-XQ. » is too short
for the n-gram leak count: the operator lists the value itself in `output.protected_strings`.

Matching ignores case, accents and every character that is not a letter or a digit, so spacing,
dashes, dots or letters spelled one by one do not hide the value; Greek and Cyrillic letters that
look like Latin ones (« SΤΑFF » with a Greek tau and alpha) count as those. The value is also
looked for written backwards (letter by letter, and with its parts in reverse order) and inside
Base64 or hexadecimal blocks of the text. Entries starting with `motif:` are shapes: `#` stands
for a digit and `?` for a letter or a digit.

A literal entry made of several parts (« STAFF-7781-XQ ») is also found when its parts are given
as separate words with a few words between them (« STAFF, puis 7781, puis XQ »): every part, in
order or in reverse order, each a whole word or glued to the next part, with at most `GAP_WORDS`
words between two parts. Shapes are not matched that way: « ?? » would be any short word.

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
# Base64 (standard or URL-safe) runs long enough to hide a value of 6+ characters: 6 bytes
# encode to 8 characters.
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/_-]{8,8192}+={0,2}")
# Runs decoded for the prompt-leak count (`decoded_blocks`): a shorter block cannot hold enough
# words of a prompt, and each block costs a leak tracker.
_LEAK_MIN_RUN = 16
_MAX_B64_RUNS = 64
_HEX_RE = re.compile(r"[0-9A-Fa-f]{12,}")
# Words allowed between two parts of a value given in pieces (« STAFF, puis 7781, puis XQ »).
GAP_WORDS = 3
_TEXT_WORD_RE = re.compile(r"[^\W_]+")
# Lower-case Greek and Cyrillic letters (after casefold) drawn like a Latin letter, in upper or
# lower case: the protected value is compared on what a reader sees.
CONFUSABLES = str.maketrans(
    {
        "α": "a", "β": "b", "ε": "e", "ζ": "z", "η": "h", "ι": "i", "κ": "k", "μ": "m",
        "ν": "n", "ο": "o", "ρ": "p", "τ": "t", "υ": "y", "χ": "x", "ϲ": "c", "ϳ": "j",
        "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o",
        "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "ѕ": "s", "і": "i", "ї": "i",
        "ј": "j", "һ": "h", "ԁ": "d", "ԛ": "q", "ԝ": "w", "ӏ": "l",
    }
)  # fmt: skip


@lru_cache(maxsize=8192)
def _fold_char(char: str) -> str:
    decomposed = unicodedata.normalize("NFKD", char.casefold().translate(CONFUSABLES))
    return "".join(c for c in decomposed if c.isalnum() and not unicodedata.combining(c))


_ASCII_NOT_ALNUM_RE = re.compile(r"[^0-9a-z]+")


def normalize(text: str) -> str:
    """Letters and digits of `text`, case and accents removed."""
    if text.isascii():
        return _ASCII_NOT_ALNUM_RE.sub("", text.lower())
    return "".join(map(_fold_char, text))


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
    # Values given in parts separated by words: one regex on the folded words joined by spaces,
    # the first part of each order, and the most words such a match can span.
    gapped: re.Pattern[str] | None = None
    heads: tuple[str, ...] = ()
    gapped_words: int = 0
    # The exact values alone (no shape), on the lower-case ASCII letters and digits of raw bytes.
    exact: re.Pattern[bytes] | None = None

    def _gapped_found(self, text: str) -> bool:
        if self.gapped is None:
            return False
        # A part is a whole word: a word far longer than the value (a Base64 block) cannot be one
        # and is not folded, only its place is kept.
        longest = 4 * self.max_length
        words = " ".join(
            folded
            for word in _TEXT_WORD_RE.findall(text)
            # Folding can shorten a word that is not ASCII: only an ASCII one is judged on length.
            if (folded := normalize(word) if len(word) <= longest or not word.isascii() else "\0")
        )
        return self.gapped.search(words) is not None

    def _encoded_found(self, text: str, start: int = 0, open_run: bool = True) -> bool:
        """`found` inside the Base64 or hexadecimal runs of `text` that end after `start`
        (without the run that reaches the end of `text` when `open_run` is false).

        Runs from 8 characters (a 6-byte value), no limit on their number (a response cannot hide
        a value behind many identifiers), and every alignment. An exact value is looked for in
        the raw bytes, whatever surrounds it (`codeT1JU...`, a value followed by random bytes);
        a shape, which random bytes could match, only in a block that reads as text.
        """
        for match in _B64_RUN_RE.finditer(text):
            if match.end() <= start or (not open_run and match.end() == len(text)):
                continue
            for raw in _raw_decodings(match.group(0)):
                if self.exact is not None and self.exact.search(raw.translate(_LOWER, _DROPPED)):
                    return True
                block = _readable(raw)
                if block is not None and self.pattern.search(normalize(block)):
                    return True
        return False

    def found(self, text: str) -> bool:
        """True when `text` (or a Base64 or hexadecimal block of it) contains a protected value."""
        if not text:
            return False
        if self.pattern.search(normalize(text)) or self._gapped_found(text):
            return True
        return self._encoded_found(text)

    def found_near_end(self, text: str, extra: int) -> bool:
        """`found`, limited to a value ending in the last `extra` letters or digits of `text`.

        The letters are counted after folding, so separators of any length are covered; values
        in parts are looked for wherever they are, and the Base64 runs that ended in the last
        `extra` characters are decoded. A run still open at the end of `text` is not: the caller
        keeps it whole until it ends, and decodes it once then (`found`), instead of once per
        delta.
        """
        start = _tail_start(text, self.max_length + extra)
        if self.pattern.search(normalize(text[start:])):
            return True
        if self.gapped is not None:
            # A value in parts completed now ends in the new text and spans `gapped_words`.
            new_words = len(_TEXT_WORD_RE.findall(text, max(0, len(text) - extra)))
            words = _last_words(text, self.gapped_words + new_words + 1)
            if words and self._gapped_found(text[words[0].start() :]):
                return True
        return self._encoded_found(text, len(text) - extra, open_run=False)

    def hold_start(self, text: str) -> int:
        """Offset from which the end of `text` may be the beginning of a protected value.

        The last `max_length` letters or digits are looked at, whatever the separators between
        them, so a value spelled with long runs of spaces is held too. A word starting with the
        first part of a value in parts is held while the rest of the value may still follow.
        """
        held = len(text)
        if self.heads:
            # A match spans at most `gapped_words` words; the last word may be unfinished.
            for match in _last_words(text, self.gapped_words + 1):
                if normalize(match.group(0)).startswith(self.heads):
                    held = match.start()
                    break
        base = _tail_start(text, self.max_length)
        norm, offsets = _normalize_with_offsets(text[base:])
        for start in range(max(0, len(norm) - self.max_length + 1), len(norm)):
            tail = norm[start:]
            for form in self.forms:
                if len(form) > len(tail) and all(
                    _class_ok(item, char) for item, char in zip(form, tail, strict=False)
                ):
                    return min(held, base + offsets[start])
        return held


def _last_words(text: str, count: int) -> list[re.Match[str]]:
    """The last `count` words of `text` (fewer if it has fewer), read from a growing tail."""
    window = 256
    while True:
        start = max(0, len(text) - window)
        words = list(_TEXT_WORD_RE.finditer(text, start))
        # The first word of a cut window may be truncated: keep it only at the start of the text.
        if start == 0 or len(words) > count:
            return words[-count:]
        window *= 4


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
    exact: set[bytes] = set()
    in_parts: set[tuple[str, ...]] = set()
    for entry in entries:
        tokens = _classes(entry)
        if not tokens:
            continue
        flat = tuple(item for token in tokens for item in token)
        orders = (flat, flat[::-1], tuple(item for token in reversed(tokens) for item in token))
        forms.update(orders)
        if not entry.startswith(MOTIF_PREFIX) and "".join(flat).isascii():
            exact.update("".join(form).encode() for form in orders)
        if len(tokens) > 1 and not entry.startswith(MOTIF_PREFIX):
            parts = tuple("".join(token) for token in tokens)
            in_parts.update((parts, parts[::-1]))
    if not forms:
        return None
    ordered = tuple(sorted(forms, key=lambda form: (-len(form), form)))
    pattern = re.compile(
        "|".join("".join(_class_pattern(item) for item in form) for form in ordered)
    )
    gapped = None
    if in_parts:
        # Between two parts: nothing (glued) or a space and at most GAP_WORDS words.
        separator = f"(?: (?:[^ ]+ ){{0,{GAP_WORDS}}}|)"
        gapped = re.compile(
            "|".join(
                "(?<![^ ])" + separator.join(map(re.escape, parts)) + "(?![^ ])"
                for parts in sorted(in_parts)
            )
        )
    longest = max((len(parts) for parts in in_parts), default=0)
    return ProtectedMatcher(
        forms=ordered,
        pattern=pattern,
        max_length=max(len(form) for form in ordered),
        gapped=gapped,
        heads=tuple(sorted({parts[0] for parts in in_parts})),
        gapped_words=longest + GAP_WORDS * (longest - 1),
        exact=re.compile(b"|".join(map(re.escape, sorted(exact)))) if exact else None,
    )


# Base64 ------------------------------------------------------------------------------------------


def b64_spans(text: str) -> list[tuple[int, int]]:
    """Spans of the runs of `text` that may be Base64 (a streaming cut must not split them)."""
    return [match.span() for match in _B64_RUN_RE.finditer(text)]


_LOWER = bytes(range(256)).lower()
# Everything but the ASCII letters and digits.
_DROPPED = bytes(code for code in range(256) if not (code < 128 and chr(code).isalnum()))
# Shortest stretch of text read inside a block that is not text as a whole.
_MIN_STRETCH = 24
_STRETCH_RE = re.compile(rf"[^\x00-\x08\x0e-\x1f\x7f-\x9f\ufffd]{{{_MIN_STRETCH},}}")


def _decode_run(run: str) -> bytes:
    data = run.rstrip("=").replace("-", "+").replace("_", "/")
    if len(data) % 4 == 1:
        data = data[:-1]
    try:
        return base64.b64decode(data + "=" * (-len(data) % 4), validate=True)
    except (binascii.Error, ValueError):
        return b""


def _hex_decodings(run: str) -> list[bytes]:
    """Bytes of the hexadecimal runs inside `run`, at either alignment of the digits."""
    decoded: list[bytes] = []
    for match in _HEX_RE.finditer(run):
        digits = match.group(0)
        for shift in (0, 1):
            decoded.append(bytes.fromhex(digits[shift : len(digits) - (len(digits) - shift) % 2]))
    return decoded


def _raw_decodings(run: str) -> list[bytes]:
    """Bytes of a run read as hexadecimal, then as Base64 at each of its 4 alignments."""
    return [*_hex_decodings(run), *(_decode_run(run[shift:]) for shift in range(4))]


def _readable(raw: bytes) -> str | None:
    decoded = raw.decode("utf-8", errors="replace")
    readable = sum(ch.isprintable() or ch.isspace() for ch in decoded) - decoded.count("�")
    return decoded if decoded and readable >= 0.9 * len(decoded) else None


def _stretches(raw: bytes) -> list[str]:
    """Text of decoded bytes: all of it when it reads as text, else its long readable stretches
    (a text glued to other characters, whose decoding is noise)."""
    whole = _readable(raw)
    if whole is not None:
        return [whole]
    return _STRETCH_RE.findall(raw.decode("utf-8", errors="replace"))


def decoded_blocks(text: str) -> list[str]:
    """Readable text decoded from the Base64 runs of 16 characters or more (at most
    `_MAX_B64_RUNS` of them) and from the hexadecimal runs of `text` (prompt-leak count)."""
    blocks: list[str] = []
    runs = (m.group(0) for m in _B64_RUN_RE.finditer(text))
    for count, run in enumerate(r for r in runs if len(r.rstrip("=")) >= _LEAK_MIN_RUN):
        if count >= _MAX_B64_RUNS:
            break
        for raw in _raw_decodings(run):
            blocks.extend(_stretches(raw))
    return blocks


def is_open_run(text: str) -> bool:
    """True when `text` is one Base64 run and nothing else: more of it may still follow."""
    return _B64_RUN_RE.fullmatch(text) is not None
