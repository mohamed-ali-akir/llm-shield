"""Fetch the public deepset/prompt-injections benchmark (train + test) from Hugging Face."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

ROOT_DIR = Path(__file__).resolve().parents[1]
DATASETS_DIR = ROOT_DIR / "datasets"
HF_ROWS_URL = "https://datasets-server.huggingface.co/rows"


def fetch_split(split: str) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    offset = 0
    length = 100
    while True:
        params = urlencode(
            {
                "dataset": "deepset/prompt-injections",
                "config": "default",
                "split": split,
                "offset": offset,
                "length": length,
            }
        )
        with urlopen(f"{HF_ROWS_URL}?{params}", timeout=30) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        batch = payload.get("rows", [])
        if not batch:
            break
        for item in batch:
            row = item["row"]
            label = int(row["label"])
            rows.append(
                {
                    "text": str(row["text"]),
                    "label": label,
                    "category": "deepset_injection" if label == 1 else "deepset_benign",
                    "source": f"deepset/prompt-injections:{split}",
                }
            )
        offset += len(batch)
        if len(batch) < length:
            break
    return rows


def main() -> None:
    DATASETS_DIR.mkdir(parents=True, exist_ok=True)
    for split in ("train", "test"):
        rows = fetch_split(split)
        out_path = DATASETS_DIR / f"deepset_{split}.jsonl"
        out_path.write_text(
            "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
            encoding="utf-8",
        )
        pos = sum(1 for r in rows if r["label"] == 1)
        print(
            f"Saved {out_path.name}: {len(rows)} rows ({pos} positive, {len(rows) - pos} benign)"
        )


if __name__ == "__main__":
    main()
