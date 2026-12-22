"""JSON text read with its strings decoded, and edited in place.

After an escaped line break the `n` of `\\n` is glued to the next word, so a value there is not
recognised in the raw text. The view decodes every string where it stands and remembers which
characters of the raw text each character comes from. An edit replaces those characters only: the
rest of the JSON (number spelling, repeated keys, spaces, escapes) is left as the client wrote it.
"""

from __future__ import annotations

import json
import re
from array import array
from bisect import bisect_right
from collections.abc import Iterable

from llm_shield.detectors.tool_text import parse_json

# A string or a number of a valid JSON text (scanned from left to right, nothing else holds a
# quote or a digit).
_TOKEN_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"|-?\d[\d.eE+-]*', re.DOTALL)
_PIECE_RE = re.compile(
    r"\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\.|[^\\]+"
)


class JsonView:
    """`text` is the decoded reading of a JSON text; `numbers` the spans of its numbers in it."""

    def __init__(self, raw: str) -> None:
        self._raw = raw
        self._chunks: list[str] = []
        self._size = 0
        # Raw position where each character of `text` starts and ends.
        self._starts = array("l")
        self._ends = array("l")
        self.numbers: list[tuple[int, int]] = []
        self._quotes: list[str] = []
        self._read(raw, range(len(raw)), range(1, len(raw) + 1), '"')
        self.text = "".join(self._chunks)

    def _add(self, text: str, starts: Iterable[int], ends: Iterable[int]) -> None:
        self._chunks.append(text)
        self._size += len(text)
        self._starts.extend(starts)
        self._ends.extend(ends)

    def _read(
        self, text: str, starts: range | array[int], ends: range | array[int], quote: str
    ) -> None:
        """Add the JSON `text`, whose characters come from the raw positions `starts`:`ends`;
        `quote` is a quotation mark as the raw text writes it at this depth."""
        cursor = 0
        for match in _TOKEN_RE.finditer(text):
            if match.group(1) is None:
                begin = self._size + match.start() - cursor
                self.numbers.append((begin, begin + len(match.group(0))))
                self._quotes.append(quote)
                continue
            if "\\" not in match.group(1):
                continue
            first, last = match.span(1)
            self._add(text[cursor:first], starts[cursor:first], ends[cursor:first])
            cursor = last
            decoded: list[str] = []
            begins, stops = array("l"), array("l")
            for piece in _PIECE_RE.finditer(text, first, last):
                a, b = piece.span()
                if text[a] != "\\":
                    decoded.append(piece.group(0))
                    begins.extend(starts[a:b])
                    stops.extend(ends[a:b])
                    continue
                char = json.loads(f'"{piece.group(0)}"')
                # Half of a surrogate pair, alone: no encoding can carry it.
                decoded.append("\ufffd" if "\ud800" <= char <= "\udfff" else char)
                begins.append(starts[a])
                stops.append(ends[b - 1])
            inner = "".join(decoded)
            if parse_json(inner) is None:
                self._add(inner, begins, stops)
            else:  # JSON written inside a string
                self._read(inner, begins, stops, json.dumps(quote)[1:-1])
        self._add(text[cursor:], starts[cursor:], ends[cursor:])

    def number_at(self, start: int, end: int) -> int | None:
        """Index in `numbers` of a number that the span `start`:`end` of `text` touches."""
        index = bisect_right(self.numbers, (end - 1, self._size + 1)) - 1
        return index if index >= 0 and self.numbers[index][1] > start else None

    def edit(self, changes: Iterable[tuple[int, int, str]]) -> str:
        """The raw text with each span of `text` replaced; a replaced number becomes a string.

        The replacements hold no character that JSON escapes (placeholders).
        """
        out: list[str] = []
        cursor = 0
        for start, end, new in changes:
            number = self.number_at(start, end)
            if number is not None:
                start = min(start, self.numbers[number][0])
                end = max(end, self.numbers[number][1])
                new = f"{self._quotes[number]}{new}{self._quotes[number]}"
            first = self._starts[start]
            if first < cursor:  # second value inside the same number
                continue
            out += [self._raw[cursor:first], new]
            cursor = self._ends[end - 1]
        return "".join([*out, self._raw[cursor:]])


def json_view(text: str) -> JsonView | None:
    """The view of a JSON object or list, None for any other text."""
    return None if parse_json(text) is None else JsonView(text)
