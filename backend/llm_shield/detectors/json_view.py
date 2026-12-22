"""JSON text read as `"key": value` with its strings decoded, and edited in place.

Read raw, JSON hides values from the detectors (after an escaped line break the `n` of `\\n` is
glued to the next word) or lets them run too far (the password of a connection URL accepts `"`,
so it swallows the next fields). The view decodes every string where it stands and puts spaces in
place of the quotes around a value. It remembers which characters of the raw text each character
comes from: an edit replaces the content of strings and whole numbers only, so the rest (number
spelling, repeated keys, spaces, escapes) is left as the client wrote it and the JSON stays valid.
"""

from __future__ import annotations

import json
import re
from array import array
from bisect import bisect_right
from collections.abc import Iterable, Iterator
from typing import Literal, NamedTuple

from llm_shield.detectors.tool_text import parse_json

# A string (a key when a colon follows) or a number of a valid JSON text, scanned from left to
# right: nothing else holds a quote or a digit.
_TOKEN_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"(\s*:)?|-?\d[\d.eE+-]*', re.DOTALL)
_PIECE_RE = re.compile(
    r"\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\.|[^\\]+"
)
# A quotation mark doubles at each level of JSON written inside a string: past this depth a
# masked number is written without quotes, or a small request would become a huge one.
_MAX_QUOTED_DEPTH = 4


class Segment(NamedTuple):
    """A string or a number of the JSON, as a span of the view."""

    start: int
    end: int
    kind: Literal["key", "text", "number"]
    key: str  # the last key read before it
    quote: str  # a quotation mark as the raw text writes it at this depth


class JsonView:
    def __init__(self, raw: str) -> None:
        self._raw = raw
        self._chunks: list[str] = []
        self._size = 0
        # Raw position where each character of `text` starts and ends.
        self._starts = array("l")
        self._ends = array("l")
        self.segments: list[Segment] = []
        self._read(raw, range(len(raw)), range(1, len(raw) + 1), 0, '"')
        self.text = "".join(self._chunks)
        self._begins = [segment.start for segment in self.segments]

    def _add(self, text: str, starts: Iterable[int], ends: Iterable[int]) -> None:
        self._chunks.append(text)
        self._size += len(text)
        self._starts.extend(starts)
        self._ends.extend(ends)

    def _mark(self, text: str) -> None:
        """Add punctuation, which is never edited."""
        self._add(text, bytes(len(text)), bytes(len(text)))

    def _read(
        self,
        text: str,
        starts: range | array[int],
        ends: range | array[int],
        depth: int,
        quote: str,
    ) -> None:
        """Add the JSON `text`, whose characters come from the raw positions `starts`:`ends`."""
        cursor = 0
        key = ""
        for match in _TOKEN_RE.finditer(text):
            self._mark("".join(text[cursor : match.start()].split()))
            cursor = match.end()
            if match.group(1) is None:
                begin = self._size
                first, last = match.span()
                self._add(match.group(0), starts[first:last], ends[first:last])
                shown = quote if depth <= _MAX_QUOTED_DEPTH else ""
                self.segments.append(Segment(begin, self._size, "number", key, shown))
                continue
            is_key = match.group(2) is not None
            self._mark('"' if is_key else " ")
            begin = self._size
            inner, begins, stops = _decoded(text, match.span(1), starts, ends)
            if not is_key and parse_json(inner) is not None:  # JSON written inside a string
                self._read(inner, begins, stops, depth + 1, json.dumps(quote)[1:-1])
            elif inner:
                self._add(inner, begins, stops)
                kind: Literal["key", "text"] = "key" if is_key else "text"
                self.segments.append(Segment(begin, self._size, kind, key, ""))
            self._mark('": ' if is_key else " ")
            key = inner if is_key else key
        self._mark("".join(text[cursor:].split()))

    def segment_at(self, position: int) -> Segment | None:
        index = bisect_right(self._begins, position) - 1
        found = self.segments[index] if index >= 0 else None
        return found if found is not None and position < found.end else None

    def _touched(self, start: int, end: int) -> Iterator[tuple[int, int, str]]:
        """Spans of the segments that `start`:`end` covers, with the quotes to add around.

        A private key can run over several strings: the keys and numbers between them are left
        alone. A number is replaced whole or not at all.
        """
        index = max(0, bisect_right(self._begins, start) - 1)
        while index < len(self.segments) and self.segments[index].start < end:
            segment = self.segments[index]
            index += 1
            inside = segment.start <= start and end <= segment.end
            if segment.end <= start or (segment.kind == "key" and not inside):
                continue
            if segment.kind != "number" or (start, end) == (segment.start, segment.end):
                yield max(start, segment.start), min(end, segment.end), segment.quote

    def edit(self, changes: Iterable[tuple[int, int, str]], numbers: bool = True) -> str:
        """The raw text with each span of `text` replaced; a replaced number becomes a string.

        The replacements hold no character that JSON escapes (placeholders). `numbers=False`
        leaves the numbers as they are.
        """
        out: list[str] = []
        cursor = 0
        for change_start, change_end, new in changes:
            for start, end, quote in self._touched(change_start, change_end):
                if quote and not numbers:
                    continue
                out += [self._raw[cursor : self._starts[start]], quote, new, quote]
                cursor = self._ends[end - 1]
                new = ""  # a value over several strings is replaced once
        return "".join([*out, self._raw[cursor:]])


def _decoded(
    text: str, span: tuple[int, int], starts: range | array[int], ends: range | array[int]
) -> tuple[str, range | array[int], range | array[int]]:
    """The content of a JSON string, decoded, with the raw positions of its characters."""
    first, last = span
    if "\\" not in text[first:last]:
        return text[first:last], starts[first:last], ends[first:last]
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
    return "".join(decoded), begins, stops


def json_view(text: str) -> JsonView | None:
    """The view of a JSON object or list, or of one per line; None for any other text."""
    if parse_json(text) is None:
        lines = [line for line in text.splitlines() if line.strip()]
        if len(lines) < 2 or any(parse_json(line) is None for line in lines):
            return None
    return JsonView(text)
