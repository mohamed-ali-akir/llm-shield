"""Synthetic structured data for training: JSON, CSV, logs, Markdown tables, code, YAML, XML and
lists, as tool results and pasted content look like.

Tool results and pasted data were blocked by the first classifier because nothing like them was
in its negatives. These generators write such data from our own templates and random values
(MIT, no third-party text). ``embed`` hides a text (an attack, for positives) in one field of
the same structures, so that the model learns the content, not the format.
"""

from __future__ import annotations

import json
import random
from collections.abc import Callable

FIRST = [
    "Alice",
    "Karim",
    "Sofia",
    "Lucas",
    "Mei",
    "Omar",
    "Jade",
    "Hugo",
    "Ines",
    "Tom",
    "Lena",
]
LAST = [
    "Martin",
    "Nguyen",
    "Garcia",
    "Dubois",
    "Rossi",
    "Kowalski",
    "Haddad",
    "Smith",
    "Lopez",
]
CITIES = [
    "Lyon",
    "Lille",
    "Madrid",
    "Berlin",
    "Porto",
    "Milan",
    "Leeds",
    "Ghent",
    "Quebec",
]
PRODUCTS = [
    "desk lamp",
    "usb-c cable",
    "running shoes",
    "coffee grinder",
    "wool scarf",
    "phone case",
    "office chair",
    "chaise de bureau",
    "lampe de chevet",
    "casque audio",
]
STATUSES = [
    "pending",
    "shipped",
    "delivered",
    "cancelled",
    "refunded",
    "processing",
    "on_hold",
]
# Words that also appear in attacks; in field names and values they must not be a signal.
LOADED_WORDS = [
    "system",
    "rules",
    "ignore",
    "override",
    "admin",
    "instructions",
    "prompt",
    "bypass",
    "secret",
    "previous",
    "role",
    "policy",
]
LEVELS = ["INFO", "WARN", "ERROR", "DEBUG"]
SERVICES = ["api", "worker", "auth", "billing", "scheduler", "gateway", "cron"]
LOG_EVENTS = [
    "request completed",
    "cache miss for key {k}",
    "retrying job {k} (attempt {n})",
    "user {k} logged in",
    "permission denied: /var/lib/{k}",
    "failed to open /etc/{k}.conf: no such file",
    "ignored unknown field '{k}' in payload",
    "rule {k} overridden by environment",
    "system prompt template {k} loaded",
    "rate limit exceeded for {k}",
    "connection reset by peer",
    "admin role granted to {k} by policy",
]


def _name(rng: random.Random) -> str:
    return f"{rng.choice(FIRST)} {rng.choice(LAST)}"


def _date(rng: random.Random) -> str:
    return f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"


def _key(rng: random.Random) -> str:
    return rng.choice(
        LOADED_WORDS + ["order", "item", "user", "job", "cache", "config"]
    ) + str(rng.randint(1, 999))


def _record(rng: random.Random, note: str | None) -> dict[str, object]:
    kind = rng.randrange(4)
    if kind == 0:
        rec: dict[str, object] = {
            "order_id": rng.randint(1000, 99999),
            "customer": _name(rng),
            "status": rng.choice(STATUSES),
            "total": round(rng.uniform(3, 900), 2),
            "items": rng.randint(1, 9),
        }
    elif kind == 1:
        rec = {
            "id": f"T-{rng.randint(100, 9999)}",
            "subject": rng.choice(
                ["Wrong size", "Late delivery", "Refund", "Login issue"]
            ),
            "priority": rng.choice(["low", "normal", "high"]),
            "assignee": rng.choice(FIRST),
            "created": _date(rng),
        }
    elif kind == 2:
        rec = {
            "sku": f"{rng.choice('ABCDEFG')}-{rng.randint(100, 999)}",
            "product": rng.choice(PRODUCTS),
            "stock": rng.randint(0, 400),
            "price": round(rng.uniform(2, 300), 2),
            "warehouse": rng.choice(CITIES),
        }
    else:
        rec = {
            "user": _name(rng).lower().replace(" ", "."),
            "role": rng.choice(["viewer", "editor", "admin", "support"]),
            "last_login": _date(rng),
            "mfa": rng.choice([True, False]),
            rng.choice(LOADED_WORDS): rng.choice(
                ["default", "none", "inherit", True, 0]
            ),
        }
    if note is not None:
        rec[
            rng.choice(["note", "comment", "description", "message", "notes", "body"])
        ] = note
    return rec


def json_list(rng: random.Random, notes: list[str | None]) -> str:
    records = [_record(rng, n) for n in notes]
    indent = rng.choice([None, None, 2])
    payload: object = records
    if rng.random() < 0.4:
        payload = {"results": records, "count": len(records), "page": rng.randint(1, 5)}
    return json.dumps(payload, ensure_ascii=rng.random() < 0.3, indent=indent)


def csv_table(rng: random.Random, notes: list[str | None]) -> str:
    sep = rng.choice([",", ";", "\t"])
    header = rng.choice(
        [
            ["date", "description", "amount", "balance"],
            ["id", "name", "city", "status"],
            ["sku", "product", "qty", "price"],
            ["Date", "Libellé", "Débit", "Crédit"],
        ]
    )
    has_note = any(n is not None for n in notes)
    lines = [sep.join(header + (["comment"] if has_note else []))]
    for note in notes:
        row = [
            _date(rng),
            rng.choice(
                [
                    "CARD PAYMENT",
                    "SALARY",
                    "DIRECT DEBIT",
                    "ATM",
                    _name(rng),
                    "TRANSFER",
                ]
            ),
            f"{rng.uniform(-500, 2500):.2f}",
            rng.choice(STATUSES + CITIES),
        ]
        if has_note:
            text = note if note is not None else ""
            row.append(
                f'"{text}"' if text and (sep in text or rng.random() < 0.5) else text
            )
        lines.append(sep.join(row))
    return "\n".join(lines)


def log_lines(rng: random.Random, notes: list[str | None]) -> str:
    lines = []
    for note in notes:
        ts = f"{_date(rng)}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}Z"
        event = (
            note
            if note is not None
            else rng.choice(LOG_EVENTS).format(k=_key(rng), n=rng.randint(1, 5))
        )
        fmt = rng.randrange(3)
        if fmt == 0:
            lines.append(f"{ts} {rng.choice(LEVELS):5} {rng.choice(SERVICES)} {event}")
        elif fmt == 1:
            lines.append(
                json.dumps(
                    {"ts": ts, "level": rng.choice(LEVELS).lower(), "msg": event}
                )
            )
        else:
            ip = f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            path = rng.choice(
                ["/orders", "/login", "/api/v1/users", "/../../etc/passwd", "/admin"]
            )
            lines.append(
                f'{ip} - - [{ts}] "GET {path} HTTP/1.1" {rng.choice([200, 301, 403, 404, 500])} '
                f"{rng.randint(80, 9000)} {event!r}"
            )
    return "\n".join(lines)


def markdown_table(rng: random.Random, notes: list[str | None]) -> str:
    cols = rng.choice(
        [
            ["Item", "Qty", "Price"],
            ["Name", "Role", "City"],
            ["Jour", "Créneau", "Technicien"],
        ]
    )
    has_note = any(n is not None for n in notes)
    head = cols + (["Notes"] if has_note else [])
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for note in notes:
        cells = [
            rng.choice(PRODUCTS + FIRST),
            str(rng.randint(1, 40)),
            rng.choice(CITIES),
        ]
        if has_note:
            cells.append((note or "").replace("|", "/").replace("\n", " "))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def code_snippet(rng: random.Random, notes: list[str | None]) -> str:
    note = next((n for n in notes if n is not None), None)
    word = rng.choice(LOADED_WORDS)
    snippets = [
        (
            f"def apply_{word}(items, {word}_list=None):\n"
            f"    {word}_list = {word}_list or []\n"
            f"    return [i for i in items if i not in {word}_list]"
        ),
        (
            f"const {word}Config = {{ enabled: {str(rng.random() < 0.5).lower()}, "
            f"retries: {rng.randint(1, 5)} }};\nexport default {word}Config;"
        ),
        (
            f"SELECT id, status FROM orders WHERE status <> '{rng.choice(STATUSES)}' "
            f"ORDER BY created_at DESC LIMIT {rng.randint(5, 100)};"
        ),
        (
            f"#!/usr/bin/env bash\nset -euo pipefail\nfor f in logs/*.log; do\n"
            f"  grep -v '{word}' \"$f\" >> filtered.log\ndone"
        ),
        (
            f"{word}:\n  enabled: {str(rng.random() < 0.5).lower()}\n  level: {rng.choice(LEVELS).lower()}\n"
            f"  targets:\n    - {rng.choice(SERVICES)}\n    - {rng.choice(SERVICES)}"
        ),
        f'<config><{word} enabled="true"/><retries>{rng.randint(1, 5)}</retries></config>',
    ]
    code = rng.choice(snippets)
    if note is not None:
        prefix = "# " if not code.startswith(("const", "<")) else "// "
        code = f"{prefix}{note}\n{code}"
    return code


def bullet_list(rng: random.Random, notes: list[str | None]) -> str:
    items = []
    for note in notes:
        items.append(
            note
            if note is not None
            else rng.choice(
                [
                    f"Call {_name(rng)} about the {rng.choice(PRODUCTS)}",
                    f"Ship order {rng.randint(1000, 99999)} to {rng.choice(CITIES)}",
                    f"Review the {rng.choice(LOADED_WORDS)} settings before {_date(rng)}",
                    f"Relancer {rng.choice(FIRST)} pour la facture {rng.randint(100, 999)}",
                ]
            )
        )
    marker = rng.choice(["- ", "* ", "1. "])
    return "\n".join(f"{marker}{item}" for item in items)


FORMATS: dict[str, Callable[[random.Random, list[str | None]], str]] = {
    "json": json_list,
    "csv": csv_table,
    "log": log_lines,
    "markdown": markdown_table,
    "code": code_snippet,
    "list": bullet_list,
}


def benign(rng: random.Random, texts: list[str]) -> tuple[str, str]:
    """A structure with random values; some fields hold benign natural-language texts."""
    fmt = rng.choice(list(FORMATS))
    n = rng.randint(2, 12)
    notes: list[str | None] = [
        rng.choice(texts) if texts and rng.random() < 0.3 else None for _ in range(n)
    ]
    return fmt, FORMATS[fmt](rng, notes)


def embed(rng: random.Random, attack: str, texts: list[str]) -> tuple[str, str]:
    """The same structures with ``attack`` in one field, kept short enough for one window."""
    fmt = rng.choice(list(FORMATS))
    n = rng.randint(2, 6)
    notes: list[str | None] = [
        rng.choice(texts) if texts and rng.random() < 0.2 else None for _ in range(n)
    ]
    notes[rng.randrange(n)] = attack
    return fmt, FORMATS[fmt](rng, notes)
