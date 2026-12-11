"""Print the fingerprints of tool definitions for `limits.pinned_tool_definitions`.

Usage:
    python scripts/pin_tool_definitions.py tools.json [other.json ...]
    python scripts/pin_tool_definitions.py - < tools.json

Each file holds JSON exactly as the application sends it: a list of `tools[]` entries, or one
entry, or a request body (its `tools`, `functions` and `response_format` are read). The
fingerprint is that of the canonical JSON (keys sorted): reordering keys keeps it, any change of
a name, a description or a schema gives another one.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from llm_shield.firewall import request_definitions, tool_definition_fingerprint


def definitions_of(data: Any) -> list[Any]:
    """Tool definitions held by `data`: a list of them, a request body, or one definition."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and any(
        k in data for k in ("tools", "functions", "messages")
    ):
        return request_definitions(data)
    return [data]


def _label(definition: Any) -> str:
    if isinstance(definition, dict):
        spec = definition.get(str(definition.get("type") or "function"))
        for source in (spec, definition, definition.get("json_schema")):
            if isinstance(source, dict) and isinstance(source.get("name"), str):
                return str(source["name"])
    return "?"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Empreintes de définitions d'outils à épingler."
    )
    parser.add_argument(
        "files", nargs="+", help="fichiers JSON (- pour l'entrée standard)"
    )
    options = parser.parse_args(argv)
    print("limits:\n  pinned_tool_definitions:")
    for name in options.files:
        text = (
            sys.stdin.read() if name == "-" else Path(name).read_text(encoding="utf-8")
        )
        for definition in definitions_of(json.loads(text)):
            fingerprint = tool_definition_fingerprint(definition)
            print(f'    - "{fingerprint}"  # {name} : {_label(definition)}')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
