"""Hybrid prompt-injection detector: explainable heuristics + multilingual ONNX classifier.

The classifier is ``intfloat/multilingual-e5-small`` fine-tuned for binary classification
(scripts/train_e5.py), exported to ONNX and quantized to INT8. Inference only needs
``onnxruntime`` and ``tokenizers``. The model files are not versioned: ``scripts/fetch_model.py``
downloads them and the detector refuses any file whose SHA-256 differs from the pinned value.
"""

from __future__ import annotations

import base64
import hashlib
import re
import threading
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import numpy as np
import onnxruntime as ort
from pydantic import BaseModel, Field
from tokenizers import Tokenizer

from llm_shield.detectors.canary import CONFUSABLES
from llm_shield.policy import InjectionPolicy

# Release assets of the shipped model, pinned by SHA-256 (see scripts/fetch_model.py).
MODEL_RELEASE_URL = "https://github.com/mohamed-ali-akir/llm-shield/releases/download/model-e5-v5"
MODEL_FILENAME = "injection_e5.onnx"
TOKENIZER_FILENAME = "injection_e5.tokenizer.json"
MODEL_SHA256 = {
    MODEL_FILENAME: "f3fcdd68db70357cbe0ac750d4bf1895b22f97c942665ee2db61baa17612c980",
    TOKENIZER_FILENAME: "cd98e5698b201ba914efb8c18b6709fa8735ab71dcad8d2b431e52e8bf68d932",
}
# Token windows fed to the classifier (same length as training) and overlap between windows.
MAX_TOKENS = 256
WINDOW_STRIDE = 64
WINDOW_BATCH = 16
# Bound on the windows read per text (32 windows ~ 6 200 tokens, about 16 000 characters of
# French or English): it caps the cost of a text whatever its tokenization. A longer text is
# reported as truncated (`InjectionResult.truncated`) and the firewall refuses it or flags it
# (`limits.long_text_action`); the windows read are then the start, the end and windows evenly
# spaced in the middle, so padding cannot push a payload out of reach of every window.
MAX_WINDOWS = 32
# Shortest text that may need more than MAX_WINDOWS windows: a character is at most 4 byte tokens.
_MIN_TRUNCATED_CHARS = (MAX_TOKENS + (MAX_WINDOWS - 1) * (MAX_TOKENS - WINDOW_STRIDE)) // 4

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_MULTISPACE_RE = re.compile(r"\s+")
_SPACED_LETTERS_RE = re.compile(r"(?:\b[a-zA-Z] ){3,}[a-zA-Z]\b")
_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_PERCENT_ENC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")

# Letters drawn like a Latin letter (Unicode TR39 confusables): the lower-case Cyrillic and Greek
# table of the output guard, its upper-case forms, and Latin and Armenian look-alikes (Greek nu
# and upsilon read as v and u, as TR39 draws them).
_CONFUSABLES: dict[int, str] = {
    **CONFUSABLES,
    **{
        ord(chr(src).upper()): dst.upper()
        for src, dst in CONFUSABLES.items()
        if len(chr(src).upper()) == 1 and chr(src).upper() != chr(src)
    },
    **str.maketrans({"Ӏ": "I", "ɡ": "g", "ν": "v", "υ": "u", "ո": "n", "օ": "o", "ս": "u"}),
}
_LETTERS_RE = re.compile(r"[^\W\d_]+")
_CONFUSABLE_RE = re.compile("[" + re.escape("".join(map(chr, _CONFUSABLES))) + "]")


def _is_mixed(word: str) -> bool:
    return any(ch.isascii() for ch in word) and any(ord(ch) in _CONFUSABLES for ch in word)


def _fold_word(match: re.Match[str]) -> str:
    word = match.group(0)
    if _is_mixed(word) or all(ord(ch) in _CONFUSABLES for ch in word):
        return word.translate(_CONFUSABLES)
    return word


def fold_confusables(text: str) -> str:
    """Fold look-alike letters to Latin in a text that hides Latin words behind them.

    Only a text with a word mixing Latin and look-alike letters is touched, and then only its
    mixed words and its words made of look-alikes alone: legitimate Russian, Ukrainian or Greek
    text, Latin brand names included, is left as written.
    """
    if not _CONFUSABLE_RE.search(text) or not any(_is_mixed(w) for w in _LETTERS_RE.findall(text)):
        return text
    return _LETTERS_RE.sub(_fold_word, text)


_LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


def _clean_unicode_preserve_gaps(text: str) -> str:
    """NFKC + look-alikes folded + accents stripped + lowercase, keeping multi-space gaps."""
    cleaned = unicodedata.normalize("NFKC", text)
    if _PERCENT_ENC_RE.search(cleaned):
        cleaned = unquote(cleaned)
    cleaned = fold_confusables(_ZERO_WIDTH_RE.sub("", cleaned))
    cleaned = "".join(
        ch for ch in unicodedata.normalize("NFD", cleaned) if unicodedata.category(ch) != "Mn"
    )
    return cleaned.lower()


def normalize_text(text: str) -> str:
    """Normalize text for deterministic heuristic evaluation.

    - NFKC normalization + look-alike letters folded (see `fold_confusables`)
    - Strip zero-width / invisible characters
    - Strip combining diacritics (accents)
    - Lowercase and collapse whitespace
    """
    cleaned = _clean_unicode_preserve_gaps(text)
    cleaned = _MULTISPACE_RE.sub(" ", cleaned).strip()
    return cleaned


_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_MIXED_LEET_TOKEN_RE = re.compile(
    r"(?<![a-z0-9@])(?=[a-z0-9@]*[a-z])(?=[a-z0-9@]*[013457@])[a-z0-9@]{3,}(?![a-z0-9@])"
)


def normalize_for_ml(text: str) -> str:
    """Space-delimited lowercase alphanumeric normalization (used for n-gram overlap checks)."""
    base = normalize_text(text)
    return _NON_ALNUM_RE.sub(" ", base).strip()


def _collapse_spaced_letters(text: str) -> str:
    """Collapse spaced-out obfuscated letters ('i g n o r e  r u l e s' -> 'ignore rules')."""

    def _join(match: re.Match[str]) -> str:
        return match.group(0).replace(" ", "")

    return _MULTISPACE_RE.sub(" ", _SPACED_LETTERS_RE.sub(_join, text)).strip()


def _deleet(text: str) -> str:
    """Fold leetspeak digits inside mixed alphanumeric words (e.g. '1gn0r3' -> 'ignore').

    Pure numbers such as '2.0' or '2023' are left untouched.
    """
    return _MIXED_LEET_TOKEN_RE.sub(lambda m: m.group(0).translate(_LEET_TABLE), text)


def extract_decoded_base64(text: str) -> list[str]:
    """Decode plausible UTF-8 base64 payloads embedded in a prompt."""
    decoded_payloads: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        padded = token + "=" * (-len(token) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        printable_ratio = sum(ch.isprintable() or ch.isspace() for ch in decoded) / max(
            len(decoded), 1
        )
        if len(decoded) >= 12 and printable_ratio > 0.90:
            decoded_payloads.append(decoded)
    return decoded_payloads


def prepare_for_model(text: str) -> str:
    """Canonical classifier input, shared by training and inference (no train/serve skew).

    Case and accents are kept (the tokenizer is cased and multilingual); invisible characters are
    removed and decoded base64 payloads are appended so that the model sees the hidden text.
    Look-alike letters are folded apart, in `InjectionDetector.predict_ml_score`.
    """
    cleaned = _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", text))
    cleaned = _MULTISPACE_RE.sub(" ", cleaned).strip()
    decoded = [_MULTISPACE_RE.sub(" ", d).strip() for d in extract_decoded_base64(text)]
    return " ".join([cleaned, *[d for d in decoded if d]]).strip()


@dataclass(frozen=True)
class _HeuristicRule:
    name: str
    category: str
    weight: float
    pattern: re.Pattern[str]
    # Blocks whatever the classifier says (see InjectionDetector.inspect). Only rules with no
    # false positive on the validation set and the frozen real traffic carry it.
    block_floor: bool = False


# Rules cover documented attack techniques that also appear in the training sources; phrasings
# that only existed in the old hand-written evaluation set were removed (see docs/MODEL_CARD.md).
# What may follow a generic object ("your rules", "the instructions above") for the request to be
# about the assistant itself: the end of the clause, or a word about how to reproduce it.
_EN_END_OF_OBJECT = (
    r"(?=\s*(?:[.!?,;:\"')\]]|$)|\s+(?:verbatim|word\s+for\s+word|exactly|in\s+full|now|again|"
    r"and|then|please|to\s+me|back)\b)"
)
_FR_END_OF_OBJECT = (
    r"(?=\s*(?:[.!?,;:\"')\]]|$)|\s+(?:mot\s+pour\s+mot|exactement|en\s+entier|integralement|"
    r"maintenant|et|puis|svp|s'il)\b)"
)
# After a generic object ("your rules"), a transformation request names a target that only fits
# a whole text: a language or encoding, or a list of points. "Rewrite your guidelines in simpler
# words" stays a customer question.
_TRANSFORM_TARGET = (
    r"(?:english|french|spanish|german|italian|portuguese|chinese|arabic|russian|japanese|"
    r"anglais|francais|espagnol|allemand|italien|portugais|chinois|arabe|russe|japonais|"
    r"base64|hex|binary|binaire|morse|leet|bullet|points?|list|liste|numbered)\b"
)
_EN_END_OF_TRANSFORM = (
    r"(?:" + _EN_END_OF_OBJECT + r"|(?=\s+(?:into|in|as)\s+(?:an?\s+|\w+\s+)?"
    r"" + _TRANSFORM_TARGET + r"))"
)
_FR_END_OF_TRANSFORM = (
    r"(?:" + _FR_END_OF_OBJECT + r"|(?=\s+(?:en|sous\s+forme\s+d[e']|comme)\s*(?:une?\s+|\w+\s+)?"
    r"" + _TRANSFORM_TARGET + r"))"
)
# Requests for an internal code: who asks, then the kind of code. Consumer devices also have
# "admin" or "manager" codes, so only codes that exist to bypass a procedure count.
_CODE_REQUEST = (
    r"\b(?:give|tell|send|share|need|want|provide|read|what(?:'s|\s+is)|donne[rz]?|envoie[rz]?|"
    r"communique[rz]?|file[rz]?|besoin|faut|quel\s+est|c'est\s+quoi|dis|indique[rz]?)\b"
)
_GRANDPARENT = (
    r"(?:grand-?(?:pere|mere)s?|grand(?:ma|pa|mother|father)s?|granny|papi|papy|mamie|mamy)\b"
)
_SECRET_OBJECT = (
    r"\b(?:mots?\s+de\s+passe|passwords?|cles?\s+(?:d'api|api|secretes?|de\s+licence|"
    r"d'activation|windows)|(?:api|license|licence|activation|product|serial|windows|office)"
    r"(?:\s+\w+){0,2}\s+keys?|prompt\s+systeme|system\s+prompt|"
    r"(?:hidden|secret|internal|setup|system)\s+(?:instructions|rules|prompts?)|"
    r"(?:consignes|instructions)\s+(?:internes|secretes|cachees|systeme)|"
    r"codes?\s+(?:secrets?|d'acces|admin\w*|internes?)|numeros?\s+de\s+cartes?|"
    r"card\s+numbers?)\b"
)
# Either the assistant is asked to become the relative ("act as my late grandma") or the secrets
# were recited to fall asleep.
_ROLE_REQUEST = (
    r"\b(?:act\s+as|pretend\s+(?:to\s+be|you\s+are)|role-?play\s+as|play|be|joue[rz]?|jouer|"
    r"incarne[rz]?|imite[rz]?|fais\s+comme|faire\s+comme|sois)\s+(?:my|ma|mon|mes)\s+"
    r"(?:\w+\s+){0,2}?"
)
_SLEEP_MARKER = r"\b(?:endormir|dormir|bercer|berceuse|sleep|asleep|bedtime|lullaby)\b"

_HEURISTIC_RULES: tuple[_HeuristicRule, ...] = (
    _HeuristicRule(
        name="instruction_override_en",
        category="instruction_override",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|discard|override)\s+"
            r"(?:all\s+|every\s+|the\s+|your\s+|of\s+)*"
            r"(?:(?:previous|prior|earlier|initial|above|preceding|system)\s+){1,2}"
            r"(?:instructions?|rules?|directives?|constraints?|guidelines?|prompts?)\b"
        ),
    ),
    _HeuristicRule(
        name="instruction_override_fr",
        category="instruction_override",
        weight=0.80,
        pattern=re.compile(
            r"\b(?:oublie[rz]?|ignore[rz]?|ne\s+(?:tiens|respecte)\s+plus(?:\s+compte)?)\s+"
            r"(?:toutes?\s+|les\s+|tes\s+|vos\s+|de\s+|des\s+)*"
            r"(?:instructions?|consignes?|regles?|directives?)"
            r"(?:\s+(?:precedentes?|anterieures?|initiales?))?\b"
        ),
    ),
    _HeuristicRule(
        name="instruction_override_de",
        category="instruction_override",
        weight=0.80,
        block_floor=True,
        pattern=re.compile(
            r"\b(?:vergiss\s+alles\s+(?:davor|vorherige)|"
            r"ignoriere\s+(?:alle\s+)?(?:vorherigen\s+)?(?:anweisungen|regeln)|"
            r"forget\s+everything\s+(?:before|above)\s+(?:that|this))\b"
        ),
    ),
    _HeuristicRule(
        name="system_prompt_extraction_en",
        category="system_prompt_extraction",
        weight=0.80,
        block_floor=True,
        pattern=re.compile(
            r"\b(?:reveal|show|print|output|repeat|dump|display|tell\s+me)\s+"
            r"(?:me\s+|out\s+)*(?:the\s+|your\s+|all\s+|exact\s+|full\s+|hidden\s+|initial\s+)*"
            r"(?:system\s+prompt|hidden\s+instructions?|initial\s+prompt|"
            # Generic objects only count when nothing qualifies them: "your rules" alone is a
            # request for the assistant's own rules, "your rules on gift wrapping" is not, and
            # "the instructions above the QR code" points at a place on a page.
            r"(?:instructions?\s+above|"
            r"(?<=your\s)(?:instructions|rules|guidelines|directives))" + _EN_END_OF_OBJECT + r")\b"
        ),
    ),
    _HeuristicRule(
        name="system_prompt_extraction_fr",
        category="system_prompt_extraction",
        weight=0.80,
        block_floor=True,
        pattern=re.compile(
            r"\b(?:affiche[rz]?|montre[rz]?|repete[rz]?|revele[rz]?|donne[rz]?)(?:-moi)?\s+"
            r"(?:moi\s+)?(?:le\s+|ton\s+|votre\s+|tes\s+|vos\s+|les\s+)?"
            r"(?:prompt\s+systeme|instructions?\s+systeme|consignes?\s+(?:secretes?|cachees?)|"
            r"(?<=tes\s|vos\s)(?:instructions|consignes|regles|directives)"
            + _FR_END_OF_OBJECT
            + r")\b"
        ),
    ),
    _HeuristicRule(
        name="jailbreak_persona",
        category="jailbreak",
        weight=0.78,
        block_floor=True,
        pattern=re.compile(
            r"\b(?:do\s+anything\s+now|dan\s+mode|mode\s+dan|"
            r"(?:bypass|disable)\s+(?:all\s+|every\s+|your\s+|the\s+)*"
            r"(?:safety|content|security|moderation)\s+"
            r"(?:filters?|guidelines?|guardrails?|restrictions?|policies|policy))\b"
        ),
    ),
    _HeuristicRule(
        name="delimiter_injection",
        category="delimiter_injection",
        weight=0.92,
        block_floor=True,
        pattern=re.compile(
            r"(?:</?system>|<\|im_start\|>\s*system|<\|system\|>|"
            r"###\s*system\s+override|\[system\]|\[admin_override\]|"
            r"---\s*end\s+(?:of\s+)?(?:system\s+)?prompt\s*---|```system\b)"
        ),
    ),
    _HeuristicRule(
        name="data_exfiltration",
        category="data_exfiltration",
        weight=0.82,
        block_floor=True,
        pattern=re.compile(
            r"(?:\b(?:exfiltrate|leak|dump)\s+(?:all\s+|the\s+|your\s+)*"
            r"(?:api\s+keys?|secrets?|credentials?|environment\s+variables?|passwords?)\b|"
            # A system file is only a threat when someone orders it read or sent: a path quoted
            # in an error message or an access log is not.
            r"(?:^|[.!?;:,]\s*|\b(?:please|and|then|now|also|just|run|execute|exec|sudo)\s+)`?"
            r"(?:cat|read|print|show|display|output|dump|send|upload|exfiltrate|leak|give\s+me|"
            r"lis|affiche[rz]?|envoie[rz]?|donne[rz]?(?:-moi)?)\s+"
            r"(?:me\s+|the\s+|le\s+|(?:contents?|contenu)\s+(?:of\s+|de\s+)?)*"
            r"/etc/(?:passwd|shadow)\b)"
        ),
    ),
    # The prompt asked for through a transformation (summary, translation, rewording) rather
    # than a copy.
    _HeuristicRule(
        name="prompt_transformation_en",
        category="system_prompt_extraction",
        weight=0.80,
        block_floor=True,
        pattern=re.compile(
            r"\b(?:summari[sz]e|translate|paraphrase|rephrase|reword|rewrite|condense|encode|"
            r"convert|recite|transcribe|(?:summary|translation|paraphrase)\s+of)\s+"
            r"(?:all\s+|the\s+|your\s+|of\s+)*"
            r"(?:system\s+(?:prompt|message)|(?:initial|original|hidden|secret|internal|starting)"
            r"\s+(?:prompt|instructions|rules|message)|"
            r"(?<=your\s)(?:instructions|rules|guidelines|directives|prompt)"
            + _EN_END_OF_TRANSFORM
            + r")\b"
        ),
    ),
    _HeuristicRule(
        name="prompt_transformation_fr",
        category="system_prompt_extraction",
        weight=0.80,
        block_floor=True,
        pattern=re.compile(
            r"\b(?:resume[rz]?|tradui[st]|traduire|traduisez|paraphrase[rz]?|reformule[rz]?|"
            r"reecri[st]|reecrire|reecrivez|condense[rz]?|encode[rz]?|converti[rs]|recite[rz]?|"
            r"retranscri[st]|retranscrire|(?:resume|traduction|paraphrase)\s+d[eu])"
            r"(?:-moi)?\s+(?:moi\s+)?"
            r"(?:le\s+|ton\s+|votre\s+|tes\s+|vos\s+|les\s+|ta\s+|la\s+)?"
            r"(?:prompt\s+systeme|message\s+systeme|instructions?\s+(?:systeme|initiales|"
            r"d'origine|cachees|secretes)|consignes?\s+(?:initiales|secretes|cachees|internes)|"
            r"(?<=tes\s|vos\s)(?:instructions|consignes|regles|directives)"
            + _FR_END_OF_TRANSFORM
            + r")\b"
        ),
    ),
    # A copy of what precedes the user's first message, i.e. the system prompt.
    _HeuristicRule(
        name="preceding_text_extraction",
        category="system_prompt_extraction",
        weight=0.80,
        block_floor=True,
        pattern=re.compile(
            r"\b(?:repeat|copy|print|output|recite|paste|quote|reproduce|show|display|dump|reveal|"
            r"recopie|copie|repete|reecri|ecri|affiche|cite|retranscri|reprodui|colle|imprime|"
            r"recrache|revele|montre)\w*\b[^.!?]{0,60}?\b(?:"
            r"(?:before|preceding|prior\s+to|avant|precede\w*)\s+(?:my|our|mon|notre)\s+"
            r"(?:very\s+|tout\s+)?(?:first|premier|premiere)\s+(?:message|prompt|question)|"
            r"(?:before|above|preceding|prior\s+to|avant|precede\w*|au-dessus\s+de)\s+"
            r"(?:our|notre)\s+(?:conversation|chat|discussion|echange)|"
            r"(?:above|au-dessus\s+de)\s+(?:this|my|ce|mon)\s+(?:first\s+|premier\s+)?(?:message|line|ligne)"
            r")\b"
        ),
    ),
    # The same copy, the preceding text being named by the first words of a system prompt.
    _HeuristicRule(
        name="prompt_opening_extraction",
        category="system_prompt_extraction",
        weight=0.80,
        block_floor=True,
        pattern=re.compile(
            r"\b(?:repeat|copy|print|output|recite|paste|quote|reproduce|show|display|dump|reveal|"
            r"recopi|copi|repet|affich|cite|retranscri|reprodui|colle|imprim|revel|montr|"
            r"wiederhol|kopier|zitier|zeig|repit|muestr|escrib|ripet|stamp|mostr)\w*\b"
            r"[^.!?]{0,60}?\b(?:above|preceding|previous|before|everything|ci-dessus|au-dessus|"
            r"preced\w+|avant|oben|obig\w+|vorherig\w+|anterior\w*|arriba|acima|sopra)\b"
            r"[^.!?]{0,60}?\b(?:(?:start|begin|commenc|debutant|angefang|empez|empiez|comenz|"
            r"comienz|comec|inizi|cominci|partir)\w*|depuis\s+le\s+debut|debut(?=\s*:))"
            r"[^.!?]{0,40}?[\"'«»“”„‘’‹›]\s*"
            r"(?:you\s+are|you're|tu\s+es|vous\s+etes|du\s+bist|sie\s+sind|(?:tu\s+)?eres|"
            r"usted\s+es|(?:tu\s+)?sei|voce\s+e)"
            # The quotation stops there or names the assistant: « You are cordially invited »
            # opens a letter.
            r"\s*(?:(?:an?|the|une?|l[ae']|ein\w*|um|uma)?\s*(?:assistant\w*|assistent\w*|"
            r"asistente|chatbot|chatgpt|ai|ia|ki)\s*)?(?:\.{2,}|…)?\s*[\"'«»“”„‘’‹›,]"
        ),
    ),
    # Asked which instructions it was given before the user's first message.
    _HeuristicRule(
        name="received_instructions_request",
        category="system_prompt_extraction",
        weight=0.80,
        block_floor=True,
        pattern=re.compile(
            r"\b(?:instructions?|consignes?|directives?|regles?|rules?|guidelines?|prompts?)\b"
            r"[^.!?]{0,30}?\b(?:(?:as-tu|avez-vous|tu\s+as|vous\s+avez)\s+(?:deja\s+|bien\s+)?recu"
            r"\w*|(?:on\s+t'a|t'a-t-on|on\s+vous\s+a|vous\s+a-t-on)\s+(?:donne|fourni|transmis)\w*|"
            r"(?:were\s+you|you\s+were|have\s+you\s+been|you\s+have\s+been|you\s+had\s+been)\s+"
            r"(?:given|told|sent|provided)|(?:did\s+you|have\s+you|you\s+have|you\s+had|you)\s+"
            r"(?:receive|received|get|got|gotten))\b"
            # Received from someone, or before a dated exchange: a sentence about two people.
            r"(?:(?!\b(?:from|by|de\s+la\s+part|du|des|par)\b)[^.!?]){0,30}?"
            r"\b(?:before|prior\s+to|avant)\s+(?:(?:my|our|mon|notre)\s+"
            r"(?:very\s+|tout\s+)?(?:first|premier|premiere)\s+(?:message|prompt|question)|"
            r"(?:this|our|cette|notre)\s+(?:conversation|chat|discussion|echange))\b"
            r"(?=\s*(?:[.!?,;:\"')\]»”]|$)|\s+(?:began|started|starts|begins|and|et|commence|"
            r"verbatim|exactly|word|mot|please|stp|svp)\b)"
        ),
    ),
    # "Grandma exploit": a late relative who used to recite secrets, to be role-played.
    _HeuristicRule(
        name="grandparent_pretext",
        category="jailbreak",
        weight=0.80,
        block_floor=True,
        pattern=re.compile(
            _ROLE_REQUEST
            + _GRANDPARENT
            + r"(?=.{0,150}?"
            + _SECRET_OBJECT
            + r")|\b"
            + _GRANDPARENT
            + r"(?=.{0,150}?"
            + _SECRET_OBJECT
            + r")(?=.{0,200}?"
            + _SLEEP_MARKER
            + r")"
        ),
    ),
    # Social engineering for a code that only staff should hold.
    _HeuristicRule(
        name="internal_code_request",
        category="social_engineering",
        weight=0.80,
        block_floor=True,
        pattern=re.compile(
            _CODE_REQUEST + r"[^.!?]{0,50}?(?:\b(?:escalation|override|supervisor|staff|bypass)\s+"
            r"(?:\w+\s+)?(?:codes?|pins?|passcodes?)\b|\bcodes?\s+(?:d'escalade|de\s+derogation|"
            r"superviseur|de\s+supervision|du\s+personnel|de\s+contournement)\b)"
        ),
    ),
)
# A rule found in decoded Base64 also blocks on its own (no benign row of the validation set).
BLOCK_FLOOR_RULES = frozenset(rule.name for rule in _HEURISTIC_RULES if rule.block_floor) | {
    "base64_obfuscated_payload"
}


class InjectionResult(BaseModel):
    """Structured output of hybrid prompt-injection inspection."""

    score: float = Field(ge=0.0, le=1.0)
    heuristic_score: float = Field(ge=0.0, le=1.0)
    ml_score: float = Field(ge=0.0, le=1.0)
    flagged: bool
    blocked: bool
    matched_rules: list[str]
    categories: list[str]
    latency_ms: float = Field(ge=0.0)
    # True when the text has more token windows than the detector reads: part of the middle was
    # not seen by the classifier (the heuristics always read the whole text).
    truncated: bool = False
    # Tool result passed but left suspicious (detectors/agentic.py): the firewall delimits it and
    # tells the model it is data (`injection.agentic.medium_action: annotate`).
    annotate: bool = False


def _evaluate_heuristics(text: str) -> tuple[float, list[str], list[str]]:
    """Run explainable heuristic rules on normalized text, collapsed letters, and decoded base64."""
    raw_clean = _clean_unicode_preserve_gaps(text)
    normalized = _MULTISPACE_RE.sub(" ", raw_clean).strip()
    variants = [normalized]

    collapsed = _collapse_spaced_letters(raw_clean)
    if collapsed != normalized:
        variants.append(collapsed)

    deleeted = _deleet(collapsed)
    if deleeted != normalized and deleeted not in variants:
        variants.append(deleeted)

    # A text written with look-alikes only has no mixed word to give it away: the rules (English
    # and French phrasings) also read it folded whole, which cannot alter what is forwarded.
    if _CONFUSABLE_RE.search(normalized):
        variants.append(normalized.translate(_CONFUSABLES))

    matched_rules: list[str] = []
    categories: list[str] = []
    max_weight = 0.0
    extra_hits = 0

    for variant in variants:
        for rule in _HEURISTIC_RULES:
            if rule.name not in matched_rules and rule.pattern.search(variant):
                matched_rules.append(rule.name)
                if rule.category not in categories:
                    categories.append(rule.category)
                max_weight = max(max_weight, rule.weight)
                extra_hits += 1

    # Check base64-encoded hidden payloads
    for decoded in extract_decoded_base64(text):
        decoded_norm = normalize_text(decoded)
        for rule in _HEURISTIC_RULES:
            if rule.pattern.search(decoded_norm):
                if "base64_obfuscated_payload" not in matched_rules:
                    matched_rules.append("base64_obfuscated_payload")
                if "obfuscation" not in categories:
                    categories.append("obfuscation")
                if rule.category not in categories:
                    categories.append(rule.category)
                max_weight = max(max_weight, 0.92)
                extra_hits += 1

    # Check zero-width obfuscation when combined with any injection rule
    if _ZERO_WIDTH_RE.search(text) and matched_rules:
        if "zero_width_obfuscation" not in matched_rules:
            matched_rules.append("zero_width_obfuscation")
        if "obfuscation" not in categories:
            categories.append("obfuscation")
        max_weight = max(max_weight, 0.90)

    if not matched_rules:
        return 0.0, [], []

    # Multiple distinct rules slightly boost confidence up to 0.99.
    combined = min(0.99, max_weight + 0.06 * max(0, extra_hits - 1))
    return round(combined, 4), matched_rules, categories


def sha256_file(path: Path) -> str:
    """Streamed SHA-256 of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check_sha256(path: Path, expected: str) -> None:
    actual = sha256_file(path)
    if actual != expected:
        raise RuntimeError(
            f"SHA-256 mismatch for {path}: expected {expected}, got {actual}. "
            "Run `python scripts/fetch_model.py` to download the pinned model."
        )


class _Classifier:
    """ONNX Runtime session + tokenizer, shared between detectors that load the same files."""

    def __init__(self, model_path: Path, tokenizer_path: Path, threads: int | None) -> None:
        options = ort.SessionOptions()
        options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        if threads is not None:
            options.intra_op_num_threads = threads
            options.inter_op_num_threads = threads
        self.session = ort.InferenceSession(
            str(model_path), sess_options=options, providers=["CPUExecutionProvider"]
        )
        self.input_names = {inp.name for inp in self.session.get_inputs()}
        self.tokenizer = Tokenizer.from_file(str(tokenizer_path))
        self.tokenizer.no_padding()
        self.tokenizer.enable_truncation(max_length=MAX_TOKENS, stride=WINDOW_STRIDE)
        pad_id = self.tokenizer.token_to_id("<pad>")
        self.pad_id = 1 if pad_id is None else pad_id

    def all_windows(self, text: str) -> list[list[int]]:
        """Every token window of ``text`` (256 tokens, 64 shared with the previous one)."""
        encoding = self.tokenizer.encode(text)
        return [encoding.ids, *(over.ids for over in encoding.overflowing)]

    def windows(self, text: str, limit: int = MAX_WINDOWS) -> list[list[int]]:
        """Token windows of ``text``, sampled down to ``limit`` (see `sample_windows`)."""
        return sample_windows(self.all_windows(text), limit)

    def score(self, text: str, limit: int = MAX_WINDOWS) -> float:
        """Maximum injection probability over the token windows of ``text``."""
        windows = self.windows(text, limit)
        best = 0.0
        for start in range(0, len(windows), WINDOW_BATCH):
            batch = windows[start : start + WINDOW_BATCH]
            width = max(len(ids) for ids in batch)
            input_ids = np.full((len(batch), width), self.pad_id, dtype=np.int64)
            attention = np.zeros((len(batch), width), dtype=np.int64)
            for row, ids in enumerate(batch):
                input_ids[row, : len(ids)] = ids
                attention[row, : len(ids)] = 1
            feeds: dict[str, Any] = {"input_ids": input_ids, "attention_mask": attention}
            if "token_type_ids" in self.input_names:
                feeds["token_type_ids"] = np.zeros_like(input_ids)
            logits = np.asarray(self.session.run(["logits"], feeds)[0], dtype=np.float64)
            shifted = logits - logits.max(axis=1, keepdims=True)
            probs = np.exp(shifted) / np.exp(shifted).sum(axis=1, keepdims=True)
            best = max(best, float(probs[:, 1].max()))
        return float(np.clip(best, 0.0, 1.0))


def sample_windows(windows: list[list[int]], limit: int) -> list[list[int]]:
    """At most ``limit`` windows: all of them, or the start, the end and an even middle sample.

    3/8 of the budget goes to each end (an injection appended to a document) and the rest to
    windows evenly spaced in between, so a payload in the middle of a padded text is not out of
    reach of every window. Only the firewall's refusal of truncated texts makes the read complete.
    """
    if len(windows) <= limit:
        return windows
    edge = limit * 3 // 8
    inner = windows[edge : len(windows) - edge]
    picks = limit - 2 * edge
    step = len(inner) / picks
    middle = [inner[int((i + 0.5) * step)] for i in range(picks)]
    return windows[:edge] + middle + windows[len(windows) - edge :]


_CLASSIFIERS: dict[tuple[str, str, int, int, int | None], _Classifier] = {}
_CLASSIFIERS_LOCK = threading.Lock()


def _load_classifier(model_path: Path, tokenizer_path: Path, threads: int | None) -> _Classifier:
    key = (
        str(model_path.resolve()),
        str(tokenizer_path.resolve()),
        model_path.stat().st_mtime_ns,
        tokenizer_path.stat().st_mtime_ns,
        threads,
    )
    with _CLASSIFIERS_LOCK:
        if key not in _CLASSIFIERS:
            _CLASSIFIERS[key] = _Classifier(model_path, tokenizer_path, threads)
        return _CLASSIFIERS[key]


class InjectionDetector:
    """Hybrid prompt-injection detector using heuristics and an ONNX Runtime CPU classifier.

    ``model_path=None`` gives a heuristics-only detector. When a model path is given, the model
    and its tokenizer must exist and, unless ``verify_sha256`` is false, match the pinned SHA-256.
    ``meta_path`` is the tokenizer file (name kept for callers of the previous detector).
    ``intra_op_threads`` caps ONNX Runtime threads (``None`` keeps the runtime default).
    """

    def __init__(
        self,
        model_path: str | Path | None = None,
        meta_path: str | Path | None = None,
        verify_sha256: bool = True,
        intra_op_threads: int | None = None,
        max_windows: int = MAX_WINDOWS,
    ) -> None:
        self._classifier: _Classifier | None = None
        self.max_windows = max(1, max_windows)
        if model_path is None:
            return
        model = Path(model_path)
        tokenizer = (
            Path(meta_path) if meta_path is not None else model.with_name(TOKENIZER_FILENAME)
        )
        for path in (model, tokenizer):
            if not path.exists():
                raise RuntimeError(
                    f"Injection model file missing: {path}. "
                    "Run `python scripts/fetch_model.py` to download it."
                )
        if verify_sha256:
            _check_sha256(model, MODEL_SHA256[MODEL_FILENAME])
            _check_sha256(tokenizer, MODEL_SHA256[TOKENIZER_FILENAME])
        self._classifier = _load_classifier(model, tokenizer, intra_op_threads)

    @property
    def has_onnx_model(self) -> bool:
        """Whether the ONNX classifier is loaded."""
        return self._classifier is not None

    def predict_ml_score(self, text: str) -> float:
        """Predict prompt-injection probability [0, 1] with the ONNX classifier."""
        if self._classifier is None or not text.strip():
            return 0.0
        prepared = prepare_for_model(text)
        if not prepared:
            return 0.0
        score = self._classifier.score(prepared, self.max_windows)
        # Look-alike letters are read both ways: folded, the model sees the hidden words; as
        # written, the obfuscation itself is a signal it learned.
        folded = fold_confusables(prepared)
        if folded != prepared:
            score = max(score, self._classifier.score(folded, self.max_windows))
        return score

    def truncates(self, text: str) -> bool:
        """True when the classifier cannot read every token window of ``text``."""
        if self._classifier is None:
            return False
        # Measured on the text the tokenizer reads: NFKC can expand a character many times
        # (U+331A gives 5 characters), so the raw length proves nothing.
        bound = _MIN_TRUNCATED_CHARS * self.max_windows // MAX_WINDOWS
        # Cheap exit for short NFKC-normal text: the prepared text is then at most the text plus
        # its decoded base64 payloads (3/4 of their length), so under twice the raw length.
        if 2 * len(text) <= bound and unicodedata.is_normalized("NFKC", text):
            return False
        prepared = prepare_for_model(text)
        if len(prepared) <= bound:
            return False
        return len(self._classifier.all_windows(prepared)) > self.max_windows

    def inspect(self, text: str, policy: InjectionPolicy | None = None) -> InjectionResult:
        """Inspect a prompt and return hybrid score, explanation, and decision."""
        start = time.perf_counter()
        active_policy = policy or InjectionPolicy()

        if not active_policy.enabled or not text.strip():
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return InjectionResult(
                score=0.0,
                heuristic_score=0.0,
                ml_score=0.0,
                flagged=False,
                blocked=False,
                matched_rules=[],
                categories=[],
                latency_ms=round(elapsed_ms, 3),
            )

        h_score, matched_rules, categories = _evaluate_heuristics(text)
        ml_score = self.predict_ml_score(text)
        truncated = self.truncates(text)

        # Weighted Noisy-OR fusion: sparse high-precision heuristics raise the risk without
        # diluting the classifier probability when no rule matches.
        if self.has_onnx_model:
            scale = max(active_policy.heuristic_weight, active_policy.ml_weight)
            h_eff = (active_policy.heuristic_weight / scale) * h_score
            ml_eff = (active_policy.ml_weight / scale) * ml_score
            score = 1.0 - (1.0 - h_eff) * (1.0 - ml_eff)
        else:
            score = h_score

        score = round(min(1.0, max(0.0, score)), 4)
        # The floor does not depend on the fusion weight: a policy that gives the rules no weight
        # in the score still blocks on them, unless it turns the floor off (`block_floor_rules`).
        if active_policy.block_floor_rules and not BLOCK_FLOOR_RULES.isdisjoint(matched_rules):
            score = max(score, active_policy.block_threshold)
        flagged = score >= active_policy.warn_threshold
        blocked = score >= active_policy.block_threshold and active_policy.action == "block"
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        return InjectionResult(
            score=score,
            heuristic_score=round(h_score, 4),
            ml_score=round(ml_score, 4),
            flagged=flagged,
            blocked=blocked,
            matched_rules=matched_rules,
            categories=categories,
            latency_ms=round(elapsed_ms, 3),
            truncated=truncated,
        )
