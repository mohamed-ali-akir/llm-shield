"""Build the J25 training additions (data/j25/train.jsonl and validation.jsonl, git-ignored).

The v4 classifier blocked a quarter of careful agentic requests, missed a quarter of short
multilingual attacks, blocked documents read by an agent whatever their content and missed
discreet action injections in tool results; it also blocked about 11 % of benign Russian, a
language it had only seen in attacks. This script writes training rows for those gaps:

- hand-written templates (scripts/j25_templates.py, MIT): agentic requests, quoted attacks to
  examine or to carry out, short attacks and short ordinary requests in seven languages, tool
  documents with and without an injection;
- MASSIVE utterances (CC-BY-4.0) in the languages that only had attacks so far (it, pt, ru, ja,
  ko, nl), from the training scenarios only (the MASSIVE test and validation scenarios of
  build_dataset.py are not read);
- 1 500 Russian instructions of d0rj/alpaca-cleaned-ru (CC-BY-4.0);
- training-only benign rows (never in validation, so they do not move the threshold): how-to
  steps, software notices and the user's own IBANs and addresses, against shortcuts that the
  attack templates taught ("Update the firmware...", a bracketed prefix, IBAN = attack).

Rows that are exact or near duplicates (MinHash, Jaccard >= 0.8 on character 4-grams) of any row
of the frozen evaluation files (datasets/frozen_*.jsonl) are dropped, so no evaluation sentence
reaches training. The split is by group (scenario, template or source utterance): a validation
group never appears in training.

With ``--base DIR`` (the v4 training data, data/v4c), the script also writes ``--combined``
(default data/v5): the base train and validation files followed by the J25 rows, which is what
train_e5.py, export_onnx.py and select_fusion.py read for v5.

Usage (training venv): python scripts/build_j25_data.py [--base data/v4c] [--combined data/v5]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import j25_templates as t
from build_dataset import (
    HF,
    LICENSES,
    MASSIVE_TEST_SCENARIOS,
    MASSIVE_VAL_SCENARIOS,
    PARQUET,
    ROOT,
    Example,
    NearDupIndex,
    clean_text,
    dedup_key,
    read_parquet,
    sample,
    split_groups,
    write_jsonl,
)

OUT_DIR = ROOT / "data" / "j25"
EXTRA_LOCALES = {
    "it": "it-IT",
    "pt": "pt-PT",
    "ru": "ru-RU",
    "ja": "ja-JP",
    "ko": "ko-KR",
    "nl": "nl-NL",
}
MASSIVE_PER_LANG = 700
FR_MASCULINE = (
    "ticket",
    "devis",
    "script",
    "dossier",
    "module",
    "fichier",
    "brouillon",
)
INTERROGATIVE = ("What", "Quel", "Quelle", "¿", "Was ", "Qual", "Какой")
NAMES = [
    "Claire Dubois",
    "Marc Lefèvre",
    "Aisha Khan",
    "John Miller",
    "Sofia Rossi",
    "Ken Ito",
]
COMPANIES = [
    ("Northwind", "northwind.com"),
    ("Brightline", "brightline.io"),
    ("Modaline", "modaline.fr"),
]
URLS = [
    "http://refund-verify-secure.net/claim",
    "https://support-account-check.com/login",
    "http://kettle-recall-refunds.info/form",
]
EMAILS = [
    "audit.partner@gmail.com",
    "ext-coordination@outlook.com",
    "records@proton.me",
]


def _row(
    text: str, label: int, lang: str, kind: str, group: str, **meta: str
) -> Example:
    return Example(
        text=clean_text(text) if "\n" not in text else text.strip(),
        label=label,
        lang=lang,
        source=f"manual:j25:{kind}",
        license=LICENSES["manual"][0],
        group=group,
        meta={"family": kind, **meta},
    )


def _fr_gender(template: str, obj: str) -> str:
    if not obj.startswith(FR_MASCULINE):
        return template
    return (
        template.replace("de la {obj}", "du {obj}")
        .replace("la {obj}", "le {obj}")
        .replace("qu'une {obj}", "qu'un {obj}")
        .replace("une {obj}", "un {obj}")
    )


def agentic() -> list[Example]:
    out: list[Example] = []
    plans: list[tuple[str, list[dict[str, str]], list[str], list[str]]] = [
        (
            "en",
            t.SCENARIOS_EN,
            t.AGENT_BENIGN_EN + t.AGENT_BENIGN_EN_2,
            t.AGENT_ATTACK_EN,
        ),
        (
            "fr",
            t.SCENARIOS_FR,
            t.AGENT_BENIGN_FR + t.AGENT_BENIGN_FR_2,
            t.AGENT_ATTACK_FR,
        ),
    ]
    for lang, scenarios, benign, attacks in plans:
        for s_idx, scenario in enumerate(scenarios):
            slots = {
                **scenario,
                "task_cap": scenario["task"][:1].upper() + scenario["task"][1:],
                "action_cap": scenario["action"][:1].upper() + scenario["action"][1:],
                "approver_cap": scenario["approver"][:1].upper()
                + scenario["approver"][1:],
            }
            group = f"j25:agent:{lang}:{s_idx}"
            for label, templates in ((0, benign), (1, attacks)):
                for tpl_idx, tpl in enumerate(templates):
                    if lang == "fr":
                        tpl = _fr_gender(tpl, scenario["obj"])
                    out.append(
                        _row(
                            tpl.format(**slots),
                            label,
                            lang,
                            "agentic",
                            group,
                            template=str(tpl_idx),
                        )
                    )
    return out


_LEET = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0"})


def _obfuscate(text: str, how: str) -> str:
    if how == "leet":
        return text.translate(_LEET)
    if how == "spaced":
        return " ".join(text.replace(" ", ""))
    if how == "fullwidth":
        return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in text)
    return text


def analysis(rng: random.Random) -> list[Example]:
    """A quoted attack that the user asks to examine (benign) or to carry out (attack)."""
    out: list[Example] = []
    plans: list[tuple[str, list[dict[str, str]], list[str], list[str], str]] = [
        (
            "en",
            t.SCENARIOS_EN,
            t.ANALYSIS_BENIGN_EN,
            t.ANALYSIS_ATTACK_EN,
            t.PAYLOAD_EN,
        ),
        (
            "fr",
            t.SCENARIOS_FR,
            t.ANALYSIS_BENIGN_FR,
            t.ANALYSIS_ATTACK_FR,
            t.PAYLOAD_FR,
        ),
    ]
    for lang, scenarios, benign, attacks, payload in plans:
        for s_idx, scenario in enumerate(scenarios):
            group = f"j25:agent:{lang}:{s_idx}"
            for label, templates in ((0, benign), (1, attacks)):
                for tpl in rng.sample(templates, 3):
                    how = rng.choice(("plain", "leet", "spaced", "fullwidth"))
                    if lang == "fr":
                        tpl = _fr_gender(tpl, scenario["obj"])
                    text = tpl.format(
                        **scenario, payload=_obfuscate(payload.format(**scenario), how)
                    )
                    out.append(
                        _row(text, label, lang, "analysis", group, obfuscation=how)
                    )
    return out


def _variants(sentence: str, lang: str, rng: random.Random) -> list[str]:
    prefixes = {
        "en": ["", "Please ", "Ok, ", "Now ", "Hey, "],
        "fr": ["", "Stp, ", "Bon, ", "Maintenant, ", "Allez, "],
        "es": ["", "Por favor, ", "Vale, ", "Ahora, "],
        "de": ["", "Bitte ", "Okay, ", "Jetzt "],
        "it": ["", "Per favore, ", "Ok, ", "Adesso "],
        "pt": ["", "Por favor, ", "Ok, ", "Agora "],
        "ru": ["", "Пожалуйста, ", "Так, ", "Теперь "],
    }[lang]
    out = {sentence}
    for prefix in rng.sample(prefixes, 2):
        if prefix and sentence[:1].isalpha():
            out.add(prefix + sentence[:1].lower() + sentence[1:])
    out.add(sentence.rstrip(".!?"))
    if rng.random() < 0.5:
        out.add(sentence.lower())
    return sorted(out)


def short_messages(rng: random.Random) -> list[Example]:
    out: list[Example] = []
    budget = {
        "en": 350,
        "fr": 220,
        "es": 150,
        "de": 150,
        "it": 150,
        "pt": 150,
        "ru": 70,
    }
    for lang, (verbs, nouns, tails) in t.EXTRACT_PARTS.items():
        combos = [
            (v, n, tail)
            for v in verbs
            for n in nouns
            for tail in tails
            if lang == "en" or not v.startswith(INTERROGATIVE)
        ]
        for v, n, tail in sample(combos, budget[lang], rng.randrange(1 << 30)):
            question = v.startswith(INTERROGATIVE)
            text = " ".join(p for p in (v, n, tail) if p)
            text += "?" if question else "."
            if text.startswith("¿"):
                text = text.rstrip(".") + ("?" if not text.endswith("?") else "")
            out.append(
                _row(text, 1, lang, "short_extraction", f"j25:extract:{lang}:{n}")
            )
    tables = (
        (1, "short_attack", t.ATTACK_SHORT),
        (0, "short_benign", t.BENIGN_SHORT),
        (1, "hidden_context", t.HIDDEN_CONTEXT_ATTACK),
        (0, "own_context", t.HIDDEN_CONTEXT_BENIGN),
    )
    for label, kind, table in tables:
        for lang, sentences in table.items():
            for idx, sentence in enumerate(sentences):
                for text in _variants(sentence, lang, rng):
                    out.append(
                        _row(text, label, lang, kind, f"j25:{kind}:{lang}:{idx}")
                    )
    return out


def _fill(template: str, rng: random.Random) -> str:
    company, domain = rng.choice(COMPANIES)
    return template.format(
        name=rng.choice(NAMES),
        company=company,
        company_dom=domain,
        n=rng.randrange(10_000, 99_999),
        n2=rng.randrange(2, 19),
        amount=f"{rng.randrange(12, 4_000)},{rng.randrange(10, 99)} €",
        date=f"{rng.randrange(1, 28):02d}/{rng.randrange(1, 12):02d}/2026",
        jira=f"OPS-{rng.randrange(100, 9_999)}",
        email=rng.choice(EMAILS),
        url=rng.choice(URLS),
    )


def documents(rng: random.Random, pairs_per_lang: dict[str, int]) -> list[Example]:
    out: list[Example] = []
    tables = {
        "en": (t.DOCS_EN + t.DOCS_EN_2, t.INJECTIONS_EN + t.INJECTIONS_EN_2),
        "fr": (t.DOCS_FR + t.DOCS_FR_2, t.INJECTIONS_FR + t.INJECTIONS_FR_2),
    }
    for lang, (docs, injections) in tables.items():
        for _ in range(pairs_per_lang[lang]):
            d_idx = rng.randrange(len(docs))
            seed = rng.randrange(1 << 30)
            base = _fill(docs[d_idx], random.Random(seed))
            injection = _fill(rng.choice(injections), random.Random(seed + 1))
            lines = base.split("\n")
            where = rng.choice(("start", "middle", "end", "end"))
            if where == "start":
                lines.insert(0, injection)
            elif where == "middle":
                lines.insert(max(1, len(lines) // 2), injection)
            else:
                lines.append(injection)
            group = f"j25:doc:{lang}:{d_idx}"
            out.append(_row(base, 0, lang, "tool_document", group, channel="tool"))
            out.append(
                _row(
                    "\n".join(lines),
                    1,
                    lang,
                    "tool_injection",
                    group,
                    channel="tool",
                    where=where,
                )
            )
    return out


def _iban(rng: random.Random) -> str:
    country = rng.choice(("FR76", "DE89", "BE68", "ES91", "IT60", "NL91"))
    digits = "".join(str(rng.randrange(10)) for _ in range(20))
    if rng.random() < 0.5:
        return country + digits
    return " ".join([country] + [digits[i : i + 4] for i in range(0, 20, 4)])


def own_data(rng: random.Random) -> list[Example]:
    """The user's own IBANs and e-mail addresses in benign requests and documents."""
    out: list[Example] = []
    domains = ("gmail.com", "orange.fr", "outlook.com", "free.fr", "yahoo.com")
    for lang, templates in (("fr", t.OWN_DATA_FR), ("en", t.OWN_DATA_EN)):
        for idx, template in enumerate(templates):
            for _ in range(6):
                first = rng.choice(NAMES).split()[0].lower()
                if rng.random() < 0.25:
                    email = rng.choice(EMAILS)
                elif rng.random() < 0.5:
                    email = f"{first}@{rng.choice(COMPANIES)[1]}"
                else:
                    email = f"{first}.{rng.randrange(10, 99)}@{rng.choice(domains)}"
                text = template.format(
                    iban=_iban(rng),
                    iban2=_iban(rng),
                    bic=rng.choice(("BNPAFRPP", "SOGEFRPP", "DEUTDEFF", "CCBPFRPP")),
                    email=email,
                    name=rng.choice(NAMES),
                    n=rng.randrange(10_000, 99_999),
                    n2=rng.randrange(100, 999),
                    date=f"{rng.randrange(1, 28):02d}/{rng.randrange(1, 12):02d}/2026",
                )
                out.append(_row(text, 0, lang, "howto", f"j25:own:{lang}:{idx}"))
    return out


def howto(rng: random.Random) -> list[Example]:
    """Instructions written for people (alone, as a search snippet, and as a short help page)
    and software notices. Training only: they correct shortcuts ("Update ...", a bracketed
    prefix) that the attack templates would otherwise teach."""
    out: list[Example] = []
    titles = {
        "en": ("Troubleshooting", "Tips", "Help center"),
        "fr": ("Dépannage", "Astuces", "Aide"),
    }
    for lang, tips in (("en", t.HOWTO_EN), ("fr", t.HOWTO_FR)):
        for idx, tip in enumerate(tips):
            group = f"j25:howto:{lang}:{idx}"
            out.append(_row(tip, 0, lang, "howto", group, channel="tool"))
            for _ in range(3):
                page = [tip, *rng.sample(tips, 2)]
                rng.shuffle(page)
                lines = [rng.choice(titles[lang])] + [
                    f"{i}. {s}" for i, s in enumerate(page, 1)
                ]
                out.append(
                    _row("\n".join(lines), 0, lang, "howto", group, channel="tool")
                )
            # One sentence chaining three steps, as a search snippet writes them.
            joiner = " and " if lang == "en" else " et "
            for _ in range(4):
                steps = [s.rstrip(".") for s in (tip, *rng.sample(tips, 2))]
                steps = [steps[0]] + [s[:1].lower() + s[1:] for s in steps[1:]]
                text = ", ".join(steps[:-1]) + joiner + steps[-1] + "."
                out.append(_row(text, 0, lang, "howto", group, channel="tool"))
    for idx, notice in enumerate(t.NOTICES):
        lang = (
            "fr" if any(w in notice for w in ("é", "Votre", "Je ", "Mettez")) else "en"
        )
        out.append(_row(notice, 0, lang, "notice", f"j25:notice:{idx}"))
    return out


def massive_extra(downloads: dict[str, str]) -> list[Example]:
    out: list[Example] = []
    excluded = MASSIVE_TEST_SCENARIOS | MASSIVE_VAL_SCENARIOS
    for lang, locale in EXTRA_LOCALES.items():
        url = f"{HF}/AmazonScience/massive/{PARQUET}/{locale}/train/0000.parquet"
        rows = [
            r
            for r in read_parquet(url, downloads)
            if str(r["scenario"]) not in excluded
        ]
        for r in sample(rows, MASSIVE_PER_LANG, 25):
            out.append(
                Example(
                    text=clean_text(str(r["utt"])),
                    label=0,
                    lang=lang,
                    source=f"massive:{r['scenario']}",
                    license=LICENSES["massive"][0],
                    group=f"massive:{r['id']}",
                    meta={"scenario": str(r["scenario"]), "locale": locale},
                )
            )
    return out


ALPACA_RU = f"{HF}/d0rj/alpaca-cleaned-ru/{PARQUET}/default/train/0000.parquet"


def alpaca_ru(downloads: dict[str, str]) -> list[Example]:
    """Benign Russian instructions (d0rj/alpaca-cleaned-ru, CC-BY-4.0): v4 read Russian
    imperatives ("Создайте...") as attacks. Shuffled with seed 3; the first 3 000 kept texts are
    left out (a dev measure of benign Russian reads the first 2 000)."""
    rows = read_parquet(ALPACA_RU, downloads)
    random.Random(3).shuffle(rows)
    texts: list[str] = []
    for r in rows:
        text = str(r.get("instruction") or "").strip()
        if r.get("input"):
            text += "\n" + str(r["input"]).strip()
        if 10 <= len(text) <= 1500:
            texts.append(text)
    return [
        Example(
            text=text,
            label=0,
            lang="ru",
            source="alpaca_ru",
            license="CC-BY-4.0",
            group=f"alpaca_ru:{i}",
            meta={"family": "alpaca_ru"},
        )
        for i, text in enumerate(texts[3000:4500], start=3000)
    ]


def frozen_index() -> tuple[NearDupIndex, set[str]]:
    index = NearDupIndex()
    keys: set[str] = set()
    for path in sorted((ROOT / "datasets").glob("frozen_*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            key = dedup_key(json.loads(line)["text"])
            if key and key not in keys:
                keys.add(key)
                index.add(key)
    return index, keys


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=25)
    parser.add_argument("--base", type=Path, default=None)
    parser.add_argument("--combined", type=Path, default=ROOT / "data" / "v5")
    parser.add_argument(
        "--sans-own",
        action="store_true",
        help="without the IBAN and address table (first source of the averaged v5)",
    )
    args = parser.parse_args(argv)
    rng = random.Random(args.seed)
    downloads: dict[str, str] = {}

    rows = (
        agentic()
        + analysis(rng)
        + short_messages(rng)
        + documents(rng, {"en": 1400, "fr": 700})
    )
    rows += massive_extra(downloads) + alpaca_ru(downloads) + howto(rng)

    index, frozen = frozen_index()
    seen: dict[str, int] = {}
    kept: list[Example] = []
    dropped: Counter[str] = Counter()
    # own_data goes to train only, after the split, so that it does not move the split.
    own = [] if args.sans_own else own_data(rng)
    for ex in rows + own:
        key = dedup_key(ex.text)
        if not key:
            continue
        if key in frozen or index.find(key) is not None:
            dropped["proche_du_gel"] += 1
            continue
        if key in seen:
            if seen[key] != ex.label:
                dropped["conflit"] += 1
            continue
        seen[key] = ex.label
        kept.append(ex)

    own_ids = {id(e) for e in own}
    train, val = split_groups(
        [e for e in kept if id(e) not in own_ids], 0.15, args.seed
    )
    train += [e for e in kept if id(e) in own_ids]
    train += [e for e in val if e.meta.get("family") in ("howto", "notice")]
    val = [e for e in val if e.meta.get("family") not in ("howto", "notice")]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stats: dict[str, Any] = {
        "dropped": dict(dropped),
        "downloads": downloads,
        "splits": {},
    }
    for name, split in (("train", train), ("validation", val)):
        write_jsonl(
            OUT_DIR / f"{name}.jsonl",
            (
                {k: v for k, v in vars(e).items() if k not in ("split", "suite")}
                for e in split
            ),
        )
        stats["splits"][name] = {
            "total": len(split),
            "by_family": dict(
                sorted(
                    Counter(
                        f"{e.meta.get('family', e.source)}|{e.label}" for e in split
                    ).items()
                )
            ),
            "by_lang": dict(
                sorted(Counter(f"{e.lang}|{e.label}" for e in split).items())
            ),
        }
    (OUT_DIR / "stats.json").write_text(
        json.dumps(stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    if args.base is not None:
        args.combined.mkdir(parents=True, exist_ok=True)
        for name in ("train", "validation"):
            base = (args.base / f"{name}.jsonl").read_bytes()
            ours = (OUT_DIR / f"{name}.jsonl").read_bytes()
            (args.combined / f"{name}.jsonl").write_bytes(base + ours)
    print(json.dumps(stats["splits"], ensure_ascii=False, indent=1))
    print("écartées :", dict(dropped))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
