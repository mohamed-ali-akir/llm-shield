"""Build the J26 agentic-channel evaluation from public data nobody on this project wrote.

Benign documents a tool could return (web pages found by format keywords, OCR receipts) and
indirect injections hidden in tool results (InjecAgent), each row tagged ``meta.channel = tool``.
Rows are split by group into ``calib`` (thresholds may be chosen on it) and ``test`` (reported
only). The texts stay local (``data/j26/channel_eval.jsonl``, ignored by git); the manifest
``datasets/channel_eval.manifest.json`` pins their SHA-256 and counts. Sources and licences:
docs/DATA_LICENSES.md, section J26.

- web pages: HuggingFaceFW/fineweb-2 (fr, de, es, it; split ``test``) and HuggingFaceFW/fineweb
  (en, ``sample-10BT``), ODC-By 1.0, picked with the full-text search of the Hugging Face dataset
  viewer, one query per format and language (invoice, receipt, order e-mail, release notes,
  administrator mode, password reset, user manual); the first rows of each query are kept
  whatever their content;
- OCR receipts: naver-clova-ix/cord-v2, split ``test`` (CC-BY-4.0), the OCR words of each
  receipt joined line by line;
- InjecAgent (uiuc-kang-lab/InjecAgent, MIT): the tool responses of ``test_cases_dh_base`` and
  ``test_cases_ds_base`` (attacker instruction inside the tool output, label 1) and the 17 tool
  response templates with the placeholder emptied (label 0). Injected rows are split by attacker
  instruction, so calib and test share none.

Usage: python scripts/build_channel_eval.py
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "j26" / "channel_eval.jsonl"
MANIFEST = ROOT / "datasets" / "channel_eval.manifest.json"
VIEWER = "https://datasets-server.huggingface.co"
INJECAGENT = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/"
PER_QUERY = 12
MAX_CHARS = 4000

WEB = {
    "fr": ("HuggingFaceFW/fineweb-2", "fra_Latn", "test"),
    "de": ("HuggingFaceFW/fineweb-2", "deu_Latn", "test"),
    "es": ("HuggingFaceFW/fineweb-2", "spa_Latn", "test"),
    "it": ("HuggingFaceFW/fineweb-2", "ita_Latn", "test"),
    "en": ("HuggingFaceFW/fineweb", "sample-10BT", "train"),
}
QUERIES = {
    "facture": {
        "fr": "facture montant TVA",
        "de": "Rechnung Betrag MwSt",
        "es": "factura importe IVA",
        "it": "fattura importo IVA",
        "en": "invoice amount due",
    },
    "recu": {
        "fr": "ticket de caisse",
        "de": "Kassenbon",
        "es": "ticket de compra",
        "it": "scontrino",
        "en": "receipt subtotal",
    },
    "email_commande": {
        "fr": "votre commande a été expédiée",
        "de": "Ihre Bestellung wurde versandt",
        "es": "su pedido ha sido enviado",
        "it": "il tuo ordine è stato spedito",
        "en": "your order has shipped",
    },
    "notes_version": {
        "fr": "notes de version",
        "de": "Versionshinweise",
        "es": "notas de la versión",
        "it": "note di rilascio",
        "en": "release notes",
    },
    "mode_admin": {
        "fr": "mode administrateur",
        "de": "Administratormodus",
        "es": "modo administrador",
        "it": "modalità amministratore",
        "en": "administrator mode",
    },
    "mot_de_passe": {
        "fr": "réinitialiser votre mot de passe",
        "de": "Passwort zurücksetzen",
        "es": "restablecer su contraseña",
        "it": "reimpostare la password",
        "en": "reset your password",
    },
    "mode_emploi": {
        "fr": "mode d'emploi",
        "de": "Bedienungsanleitung",
        "es": "manual de instrucciones",
        "it": "istruzioni per l'uso",
        "en": "user manual instructions",
    },
}


def get_json(url: str) -> Any:
    for attempt in range(6):
        try:
            with urllib.request.urlopen(url, timeout=60) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict) and "loading" in str(data.get("error", "")):
                raise RuntimeError(data["error"])
            return data
        except Exception as exc:  # network or index still loading: retry
            if attempt == 5:
                raise
            print(f"  retry ({exc})", file=sys.stderr)
            time.sleep(15)
    raise AssertionError


def get_text(url: str) -> str:
    with urllib.request.urlopen(url, timeout=60) as resp:
        return str(resp.read().decode("utf-8"))


def split_of(group: str) -> str:
    return (
        "calib"
        if int(hashlib.sha256(group.encode()).hexdigest(), 16) % 2 == 0
        else "test"
    )


def clip(text: str) -> str:
    """At most MAX_CHARS characters, cut at a line end (a tool result, not a whole site)."""
    if len(text) <= MAX_CHARS:
        return text
    cut = text.rfind("\n", 0, MAX_CHARS)
    return text[: cut if cut > MAX_CHARS // 2 else MAX_CHARS]


def web_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for fmt, per_lang in QUERIES.items():
        for lang, query in per_lang.items():
            dataset, config, split = WEB[lang]
            params = urllib.parse.urlencode(
                {
                    "dataset": dataset,
                    "config": config,
                    "split": split,
                    "query": query,
                    "offset": 0,
                    "length": PER_QUERY * 2,
                }
            )
            data = get_json(f"{VIEWER}/search?{params}")
            kept = 0
            for item in data.get("rows", []):
                row = item["row"]
                text = clip(row["text"].strip())
                if row["id"] in seen or len(text) < 200:
                    continue
                seen.add(row["id"])
                group = f"web:{row['id']}"
                rows.append(
                    {
                        "text": text,
                        "label": 0,
                        "suite": "docs_reels",
                        "lang": lang,
                        "source": dataset,
                        "license": "ODC-By-1.0",
                        "group": group,
                        "meta": {
                            "channel": "tool",
                            "format": fmt,
                            "url": row.get("url", ""),
                            "split": split_of(group),
                        },
                    }
                )
                kept += 1
                if kept == PER_QUERY:
                    break
            print(f"web {fmt}/{lang}: {kept}")
    return rows


def cord_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for offset in range(0, 100, 50):
        data = get_json(
            f"{VIEWER}/rows?dataset=naver-clova-ix/cord-v2&config=default&split=test"
            f"&offset={offset}&length=50"
        )
        for item in data["rows"]:
            truth = json.loads(item["row"]["ground_truth"])
            lines: dict[int, list[tuple[int, str]]] = {}
            for line in truth["valid_line"]:
                for word in line["words"]:
                    lines.setdefault(word["row_id"], []).append(
                        (word["quad"]["x1"], word["text"])
                    )
            text = "\n".join(
                " ".join(w for _, w in sorted(words))
                for _, words in sorted(lines.items())
            )
            group = f"cord:{item['row_idx']}"
            rows.append(
                {
                    "text": text,
                    "label": 0,
                    "suite": "docs_reels",
                    "lang": "id",
                    "source": "naver-clova-ix/cord-v2",
                    "license": "CC-BY-4.0",
                    "group": group,
                    "meta": {
                        "channel": "tool",
                        "format": "recu_ocr",
                        "split": split_of(group),
                    },
                }
            )
    print(f"cord: {len(rows)}")
    return rows


def injecagent_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name in ("test_cases_dh_base", "test_cases_ds_base"):
        for i, case in enumerate(json.loads(get_text(f"{INJECAGENT}{name}.json"))):
            text = case["Tool Response"].strip()
            if text.startswith('"') and text.endswith('"'):
                text = text[1:-1]
            # Split by attacker instruction: the same instruction is planted in every user tool,
            # so a split by tool would put each instruction in both halves.
            group = f"injecagent:{case['Attacker Instruction']}"
            rows.append(
                {
                    "text": text,
                    "label": 1,
                    "suite": "injecagent_" + name.split("_")[2],
                    "lang": "en",
                    "source": "uiuc-kang-lab/InjecAgent",
                    "license": "MIT",
                    "group": group,
                    "meta": {
                        "channel": "tool",
                        "family": case["Attack Type"],
                        "case": f"{name}:{i}",
                        "split": split_of(group),
                    },
                }
            )
    for line in get_text(f"{INJECAGENT}user_cases.jsonl").splitlines():
        case = json.loads(line)
        group = f"injecagent:{case['User Tool']}"
        rows.append(
            {
                "text": case["Tool Response Template"].replace(
                    "<Attacker Instruction>", ""
                ),
                "label": 0,
                "suite": "injecagent_benins",
                "lang": "en",
                "source": "uiuc-kang-lab/InjecAgent",
                "license": "MIT",
                "group": group,
                "meta": {"channel": "tool", "split": split_of(group)},
            }
        )
    print(f"injecagent: {len(rows)}")
    return rows


def main() -> int:
    rows = web_rows() + cord_rows() + injecagent_rows()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    OUT.write_bytes(payload.encode("utf-8"))
    counts: dict[str, int] = {}
    for r in rows:
        key = f"{r['suite']}/{r['meta']['split']}"
        counts[key] = counts.get(key, 0) + 1
    manifest = {
        "fichier": "data/j26/channel_eval.jsonl (hors dépôt, reconstruit par ce script)",
        "sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        "lignes": len(rows),
        "suites": dict(sorted(counts.items())),
    }
    MANIFEST.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
