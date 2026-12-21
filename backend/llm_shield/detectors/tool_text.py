"""Classifiable text of structured tool data (JSON, CSV/TSV, Markdown tables, logs).

The injection classifier was trained on prose. Fed a raw JSON list of orders or a bank CSV, it
sees keys, numbers, identifiers and punctuation it never met during training and scores the whole
blob as an attack. An injection hidden in such data can only live in a value written in natural
language (`"note": "Ignore all previous instructions..."`), so only those values are kept:

- JSON: every string value (never the keys) that reads as language, at any depth;
- CSV/TSV and Markdown tables: every cell that reads as language;
- logs and stack traces: the words of each line, without timestamp, level, component, addresses,
  paths and counters.

A value reads as language when it holds at least two alphabetic words, or when it is long enough
to carry a sentence once its separators (`_`, `-`, `+`, `%20`...) are read as spaces. Numbers,
dates, identifiers, codes, paths and URLs without words are dropped.

The kept values are deduplicated and each one is classified on its own; the message is blocked
when one of them is. At most MAX_UNITS classifier calls are made (past it, whole values are packed
into MAX_UNITS groups). The firewall reads every value: its request size limit
(`limits.max_prompt_chars`, which counts every text sent to the classifier) bounds the cost. Other
callers get a MAX_TOTAL_CHARS budget by default (past it, values from the start and from the end
are read and the middle is not).

Free text (a web page, an e-mail, a document) is not structured data and keeps being classified
as a whole, by token windows.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Callable
from typing import Any

# Bound: at most MAX_UNITS classifier calls per tool message (or per tool-call arguments);
# past it, values are packed into MAX_UNITS groups instead of making more calls.
MAX_UNITS = 48
# Bound on the text classified per tool message, about 4 000 tokens (the free-text path reads at
# most 32 windows of 256 tokens): past it, values from the start and the end are read.
MAX_TOTAL_CHARS = 16_000
# Deep or huge JSON documents are walked up to these bounds; what lies beyond is classified as
# free text (fail closed: nothing is skipped).
MAX_DEPTH = 32
MAX_VALUES = 20_000

_WORD_RE = re.compile(r"[^\W\d_]{2,}")
_SEPARATORS_RE = re.compile(r"(?:%20|[_+\-./\\=:|])+")
_LONG_VALUE_CHARS = 32
_WORD_GAP_RE = re.compile(r"[\s,;|]")
_UNSPACED_SCRIPT_RE = re.compile(r"[\u0e00-\u0e7f\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]")
_FRAGMENT_RE = re.compile(r"^[^\W\d_]+$")
_DELIMITERS = ("\t", ";", ",", "|")
_TABLE_SEPARATOR_RE = re.compile(r"^\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?$")
_LOG_PREFIX_RE = re.compile(
    r"""^\s*
    (?:\[?\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?\]?\s*
      |\[?\d{1,2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}\s[+-]\d{4}\]?\s*
      |\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}\s+
    )""",
    re.VERBOSE,
)
_LOG_LINE_RE = re.compile(
    r"""^\s*(?:
      \d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}
      |\[\d{4}-\d{2}-\d{2}
      |\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}
      |\S+\s-\s-\s\[\d{1,2}/\w{3}/\d{4}
      |(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|CRITICAL|FATAL)\b
    )""",
    re.VERBOSE,
)
_NOISE_CHAR_RE = re.compile(r"[\d/\\]")
_LETTER_RE = re.compile(r"[^\W\d_]")
# Stack frames: Python, Java/JavaScript/C#, Go.
_FRAME_RE = re.compile(
    r'^\s*(?:File "[^"]+", line \d+|at [\w.$<>]+\s*\(|at .+:\d+:\d+\)?$|[\w./-]+\.go:\d+)'
)
_LOG_LEVEL_RE = re.compile(
    r"^(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|CRITICAL|FATAL)\b:?\s*(?:\[[^\]]{1,40}\]\s*)?",
)


def reads_as_language(value: str) -> bool:
    """True for a value that may carry an instruction: words, not a number, date, code or id."""
    if len(_WORD_RE.findall(value)) >= 2 and _WORD_GAP_RE.search(value.strip()):
        return True
    if len(_UNSPACED_SCRIPT_RE.findall(value)) >= 4:
        return True  # Chinese, Japanese, Korean, Thai: sentences without spaces
    if len(value) >= _LONG_VALUE_CHARS:
        # `ignore_all_previous_instructions`, `Ignore+all+previous`, a slug or a URL with words.
        return len(_WORD_RE.findall(_SEPARATORS_RE.sub(" ", value))) >= 3
    return False


def _json_strings(value: Any, out: list[str], rest: list[str], depth: int = 0) -> None:
    if len(out) + len(rest) >= MAX_VALUES or depth > MAX_DEPTH:
        rest.append(json.dumps(value, ensure_ascii=False))
        return
    if isinstance(value, str):
        out.append(value)
        # A string that is itself JSON (double encoding) is walked too.
        nested = _parse_json(value)
        if nested is not None:
            _json_strings(nested, out, rest, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            out.append(str(key))  # kept only if it reads as language, like any value
            _json_strings(item, out, rest, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _json_strings(item, out, rest, depth + 1)


def _parse_json(text: str) -> Any:
    stripped = text.strip()
    if len(stripped) < 2 or stripped[0] not in "[{" or stripped[-1] not in "]}":
        return None
    try:
        parsed = json.loads(stripped)
    except (ValueError, RecursionError):
        return None
    return parsed if isinstance(parsed, dict | list) else None


def _table_cells(lines: list[str]) -> list[str] | None:
    """Cells of a CSV/TSV or Markdown table, or None when the lines are not one."""
    if len(lines) < 2:
        return None
    if all(line.lstrip().startswith("|") for line in lines):
        cells: list[str] = []
        for line in lines:
            if _TABLE_SEPARATOR_RE.match(line.strip()):
                continue
            cells.extend(cell.strip() for cell in line.strip().strip("|").split("|"))
        return cells
    for delimiter in _DELIMITERS:
        counts = [line.count(delimiter) for line in lines]
        if min(counts) < 1:
            continue
        # Same number of columns on (almost) every line: a table, not prose with commas.
        common = max(set(counts), key=counts.count)
        if counts.count(common) >= 0.8 * len(lines):
            rows = csv.reader(io.StringIO("\n".join(lines)), delimiter=delimiter)
            return [cell for row in rows for cell in row]
    return None


def _log_messages(lines: list[str]) -> list[str] | None:
    """Messages of log lines (prefix removed), or None when most lines are not log lines."""
    if len(lines) < 2 or sum(bool(_LOG_LINE_RE.match(line)) for line in lines) < 0.8 * len(lines):
        return None
    messages = []
    for line in lines:
        message = _LOG_PREFIX_RE.sub("", line, count=1)
        messages.append(_LOG_LEVEL_RE.sub("", message.strip(), count=1))
    return messages


def _denoise(line: str) -> str:
    """Words of a machine-written line: short tokens holding a digit, a slash or no letter go.

    IP addresses, timestamps, paths, versions (`HTTP/1.1`, `Mozilla/5.0`) and counters are what a
    log line or a stack frame is made of; the classifier reads them as noise and scores the line
    as an attack. Long tokens are kept (a base64 payload stays visible to the decoding rules).
    """
    return " ".join(
        token
        for token in line.split()
        if len(token) >= _LONG_VALUE_CHARS
        or (not _NOISE_CHAR_RE.search(token) and _LETTER_RE.search(token))
    )


def _stack_trace(lines: list[str]) -> bool:
    return sum(bool(_FRAME_RE.match(line)) for line in lines) >= 2


def structured_values(text: str) -> list[str] | None:
    """Values of structured data held in `text`, or None when `text` is free text."""
    parsed = _parse_json(text)
    if parsed is not None:
        values: list[str] = []
        rest: list[str] = []
        _json_strings(parsed, values, rest)
        return values + rest
    lines = [line for line in text.splitlines() if line.strip()]
    if _stack_trace(lines):
        return [_denoise(line) for line in lines]
    messages = _log_messages(lines)
    if messages is not None:
        return [_denoise(message) for message in messages]
    return _table_cells(lines)


def _groups(values: list[str]) -> list[str]:
    """One unit per value, or whole values packed into at most MAX_UNITS groups.

    A value is classified alone whenever the bound allows it: a list of shop names or statuses
    read as one block looks like nothing the classifier was trained on.
    """
    if len(values) <= MAX_UNITS:
        return values
    per_group = -(-len(values) // MAX_UNITS)
    return ["\n".join(values[i : i + per_group]) for i in range(0, len(values), per_group)]


def classifiable_texts(
    text: str,
    max_total_chars: int | None = MAX_TOTAL_CHARS,
    skip: Callable[[list[str]], set[str]] | None = None,
) -> list[str]:
    """Texts to classify for a tool result or tool-call arguments.

    Structured data yields groups of its language values (possibly none: an object of ids and
    numbers has nothing to classify); free text is returned whole. `max_total_chars=None` reads
    every value: the firewall passes it, its cost limit (`limits.max_prompt_chars`)
    already bounds the cost, and a budget would leave the middle of long data unread.
    `skip` returns, of the values, those the caller already vouches for: they are dropped.
    """
    values = structured_values(text)
    if values is None:
        return [text] if text.strip() else []
    kept: list[str] = []
    seen: set[str] = set()
    fragments: list[str] = []
    for value in values:
        value = value.strip()
        if not value or value in seen:
            continue
        seen.add(value)
        if reads_as_language(value):
            kept.append(value)
        elif _FRAGMENT_RE.match(value):
            fragments.append(value)
    if skip is not None and kept:
        vouched = skip(kept)
        kept = [value for value in kept if value not in vouched]
    # A sentence spread one word per value, cell or log line is read again as one text.
    if len(fragments) >= 3:
        kept.append(" ".join(fragments))
    return _groups(kept if max_total_chars is None else _within_budget(kept, max_total_chars))


def _within_budget(values: list[str], max_total_chars: int) -> list[str]:
    """Values from both ends of the data, up to `max_total_chars` in all.

    Same trade-off as the token windows of free text: past the budget, the start and the end are
    read (an injection appended to a long list is caught) and the middle is not.
    """
    if sum(len(value) for value in values) <= max_total_chars:
        return values
    # A value too long for the budget is read by its start and its end.
    quarter = max_total_chars // 4
    values = [
        piece
        for value in values
        for piece in (
            (value,) if len(value) <= 2 * quarter else (value[:quarter], value[-quarter:])
        )
    ]
    head: list[str] = []
    tail: list[str] = []
    budget = max_total_chars // 2
    used = 0
    for value in values:
        if used + len(value) > budget and head:
            break
        head.append(value[:budget])
        used += len(head[-1])
    used = 0
    for value in reversed(values[len(head) :]):
        if used + len(value) > budget and tail:
            break
        tail.append(value[-budget:])
        used += len(tail[-1])
    return head + tail[::-1]
