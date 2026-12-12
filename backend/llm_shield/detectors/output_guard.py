"""Output guard: secrets, system prompt leaks and link-based exfiltration in LLM responses.

- System prompt leak: `LeakTracker` counts the distinct word n-grams of the system prompt found
  anywhere in the response (case, accents, punctuation and spacing ignored, Cyrillic and Greek
  letters drawn like Latin ones and leetspeak words such as « 3x3mpl3 » or « @ssist4nt » read as
  the letters they stand for). It is fed text as it
  arrives, keeps only the last n-1 words, and costs O(new characters) per call, so a stream is
  judged on everything it has sent so far. The response leaks when it reaches an absolute number
  of n-grams (a long passage) or a share of the prompt's n-grams (a short prompt).
- Exfiltration: `sanitize_links` rewrites Markdown and HTML so that nothing in the response can
  make the client load or link to a host outside `allowed_domains`: images (inline, reference,
  shortcut), link destinations, reference definitions, `<img>`/`<iframe>`/`<script>`... tags and
  their `src`/`href`/`srcset` attributes, autolinks and bare URLs. The rest of the text is kept.
- Protected strings: values listed in `protected_strings` (see `canary`), however disguised.
- Audit mode (`audit=True`): what would block is returned in `would_block` and the text passes,
  except a secret (`AUDIT_ENFORCED_REASONS`).
"""

from __future__ import annotations

import hashlib
import html
import re
import unicodedata
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote

from pydantic import BaseModel

from llm_shield.detectors.canary import CONFUSABLES, decoded_blocks, protected_matcher
from llm_shield.detectors.pii import detect_pii
from llm_shield.policy import OutputPolicy

BLOCKED_OUTPUT_MESSAGE = (
    "[LLM-Shield] La réponse du modèle a été bloquée par la politique de sécurité de sortie."
)
REMOVED_IMAGE = "[image retirée]"
REMOVED_LINK = "[lien retiré]"

# System prompt leak ------------------------------------------------------------------------------

# `@` at the start of a word, before a letter, stands for « a » in leetspeak (« @ssist4nt »);
# anywhere else it separates two words (« Tu@es », « jean@exemple.fr »).
_WORD_RE = re.compile(r"(?:(?<![^\W_])@)?[^\W_]+")
_RAW_WORD_RE = re.compile(r"(?:(?<![^\W_])[@\uff20\ufe6b])?[^\W_](?:[^\W_]|[̀-ͯ᪰-᫿⃐-⃿])*+")
_MAX_PARTIAL_WORD = 64
_WORD_START_AT_RE = re.compile(r"(?<![^\W_])@\Z")


# Invisible format characters (soft hyphen, zero-width space, word joiner, BOM...): a reader does
# not see them, so they must not split a secret or a copied word. The zero-width joiner and the
# variation selectors are kept after non-ASCII characters, where they build emoji sequences.
_INVISIBLE_RE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b\u200c\u200e\u200f"
    "\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]"
    "|(?<=[\x00-\x7f])[\u200d\ufe00-\ufe0f]|\u200d(?=[\x00-\x7f])"
)


def strip_invisible(text: str) -> str:
    """Remove the invisible format characters that could hide a value from the detectors."""
    return _INVISIBLE_RE.sub("", text)


def _fold(text: str) -> str:
    folded = strip_invisible(text).casefold().translate(CONFUSABLES)
    decomposed = unicodedata.normalize("NFKD", folded)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


# Leetspeak, read as the input detector reads it (`injection._LEET_TABLE`), only in a word that
# also has a letter: a number (« 2024 », « 1. ») stays a number.
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})
_LEET_CHARS = frozenset("013457@")


def _deleet(word: str) -> str:
    """« 3x3mpl3 » -> « exemple », « @ssist4nt » -> « assistant »; a number is kept as is."""
    if word.isalpha() or not any(ch.isalpha() for ch in word):
        return word
    if not any(ch in _LEET_CHARS for ch in word):
        return word
    return word.translate(_LEET)


def _words(text: str) -> list[str]:
    return [_deleet(word) for word in _WORD_RE.findall(_fold(text))]


# Spelled-out copies ("T u   e s", "I.g.n.o.r.e"): runs of one-character words are joined and
# compared, letter by letter, with the prompt written without spaces or punctuation.
_SPELL_GRAM = 16  # letters per compared gram: no acronym, list or spelled name is that long
_SPELL_HOLD = 4  # letters per window when deciding to hold a spelled run back in streaming
_LETTERS_PER_NGRAM = 6  # a word n-gram threshold, converted to letter grams

# Paraphrase: share of the prompt's distinctive words (5+ letters, stem = first 6 letters) found
# in the response. Common French and English words carry no information about the prompt.
_PARAPHRASE_MIN_WORDS = 10
_STEM = 6
_COMMON_WORDS_TEXT = (
    "about above according actually additional after again against almost along already also "
    "although always among another answer answers anyone anything around asked assistant "
    "avoid based because become before behind being below besides better between beyond brief "
    "briefly called cannot certain clear clearly could course customer customers different "
    "during each either else enough especially every everyone everything example except first "
    "following friendly further general given going great happy having hello helpful however "
    "human information instead itself kindly known later least less likely little longer "
    "looking made maintain make many maybe means might more most much must myself need never "
    "next nothing often only other others otherwise ought over particular people perhaps "
    "place please polite politely possible probably provide question questions quick quickly "
    "rather really regarding reply respond response responses right same should shall short "
    "simply since small something sometimes still such sure system than thank thanks that "
    "their them then there these they thing things think this those though through thus "
    "together under unless until upon used useful user users using usually very want well "
    "were what whatever when whenever where whether which while whole will with within "
    "without would write writing yes your yours yourself afin ailleurs ainsi alors apres "
    "assez aucun aucune aujourd aupres aussi autant autre autres avant avec avoir beaucoup "
    "besoin bien bonjour bonne cela celle celles celui certain certaines certains chaque chez "
    "client clients comme comment concernant contre dans davantage depuis derniere dernier "
    "desormais doit doivent donc donne donner dont elle elles encore ensuite entre environ "
    "etais etait etant etre exemple faire faites fait fois jamais jusqu laquelle lequel "
    "lesquels leur leurs lorsque maintenant mais meme merci mieux moins notamment notre nous "
    "parce pendant personne peut peuvent plupart plus plusieurs pourquoi pourrait pouvez "
    "pouvoir premier premiere presque puis quand quel quelle quelles quelque quelques "
    "question questions qu reponds reponse reponses repondre rien sans selon seront seulement "
    "sinon soient sont sous souvent suis sujet surtout tant toujours toute toutes tous tres "
    "utilisateur utilisateurs votre vous vraiment"
)
_COMMON_WORDS = frozenset(_COMMON_WORDS_TEXT.split())


def _stem(word: str) -> str | None:
    if len(word) < 5 or word.isdigit() or word in _COMMON_WORDS:
        return None
    return word[:_STEM]


@dataclass(frozen=True)
class PromptIndex:
    """Word n-grams of the system prompts and the marker phrases, ready for a `LeakTracker`.

    Also holds what the spelled-out, hold-back and paraphrase checks compare with: the letter
    grams of the prompts written without separators, their short windows, the word bigrams and
    the distinctive word stems.
    """

    n: int
    ngrams: frozenset[tuple[str, ...]]
    markers: tuple[tuple[str, ...], ...]
    letter_grams: frozenset[str] = frozenset()
    letter_windows: frozenset[str] = frozenset()
    bigrams: frozenset[tuple[str, str]] = frozenset()
    stems: frozenset[str] = frozenset()
    words: frozenset[str] = frozenset()


@lru_cache(maxsize=64)
def prompt_index(
    prompts: tuple[str, ...], n: int, markers: tuple[str, ...], reverse: bool = False
) -> PromptIndex:
    """Build (and cache per request content) the n-gram index of the system prompts.

    `reverse=True` indexes the prompts read backwards (words in reverse order, letters too), so
    a tracker fed the response in its natural order finds a copy written from the end.
    """
    grams: set[tuple[str, ...]] = set()
    letter_grams: set[str] = set()
    windows: set[str] = set()
    bigrams: set[tuple[str, str]] = set()
    stems: set[str] = set()
    vocabulary: set[str] = set()
    for prompt in prompts:
        words = _words(prompt)
        vocabulary.update(words)
        stems.update(stem for word in words if (stem := _stem(word)))
        letters = "".join(words)
        if reverse:
            words, letters = words[::-1], letters[::-1]
        grams.update(tuple(words[i : i + n]) for i in range(len(words) - n + 1))
        bigrams.update(zip(words, words[1:], strict=False))
        letter_grams.update(
            letters[i : i + _SPELL_GRAM] for i in range(len(letters) - _SPELL_GRAM + 1)
        )
        for size in range(1, _SPELL_HOLD + 1):
            windows.update(letters[i : i + size] for i in range(len(letters) - size + 1))
    marker_words = tuple(
        tuple(_words(m)[::-1] if reverse else _words(m)) for m in markers if _words(m)
    )
    return PromptIndex(
        n=n,
        ngrams=frozenset(grams),
        markers=marker_words,
        letter_grams=frozenset(letter_grams),
        letter_windows=frozenset(windows),
        bigrams=frozenset(bigrams),
        stems=frozenset(stems),
        words=frozenset(vocabulary),
    )


class LeakTracker:
    """Incremental detector of system prompt leaks, bounded state, O(new characters) per feed.

    Four signals, all cumulative over the response: word n-grams of the prompt (a copy, whatever
    the case, accents or punctuation), marker phrases, letter grams of a copy spelled out one
    character at a time, and, when `paraphrase_ratio` is set, the share of the prompt's
    distinctive words. `held_words` tells a streaming guard how many trailing words are still
    following the prompt, so it can keep them until the copy is confirmed or broken.

    `reverse`, a tracker on the prompt read backwards, is fed the same text: a copy written from
    the last word to the first is found as it arrives, streamed or not. List numbers (« 1. »,
    « 12) ») that are not words of the prompt are skipped, so a numbered copy stays one copy.
    """

    def __init__(
        self,
        index: PromptIndex,
        min_ngrams: int,
        ratio: float,
        paraphrase_ratio: float | None = None,
        reverse: LeakTracker | None = None,
        prior: frozenset[str] = frozenset(),
        conversation_min_ngrams: int = 0,
    ) -> None:
        self._index = index
        # N-grams of the prompt released earlier in the conversation (see `released_grams`).
        self._prior = (
            {gram for gram in index.ngrams if gram_fingerprint(gram) in prior} if prior else set()
        )
        self._conversation_min = conversation_min_ngrams
        self._min_ngrams = min_ngrams
        self._ratio = ratio
        self._paraphrase_ratio = paraphrase_ratio
        longest_marker = max((len(m) for m in index.markers), default=0)
        self._recent: deque[str] = deque(maxlen=max(index.n, longest_marker, 2))
        self._partial = ""
        self._matched: set[tuple[str, ...]] = set()
        self._marker_hit = False
        self._spell = ""
        self._spell_held = 0
        self._letters_matched: set[str] = set()
        self._word_held = 0
        self._skipped = 0
        self._stems_seen: set[str] = set()
        self._reverse = reverse

    @property
    def matched(self) -> int:
        return len(self._matched)

    @property
    def held_words(self) -> int:
        """Trailing words (the unfinished one excluded) that still follow the prompt."""
        own = max(self._word_held, self._spell_held)
        return max(own, self._reverse.held_words) if self._reverse is not None else own

    @property
    def has_partial_word(self) -> bool:
        return bool(self._partial)

    def _push_letter(self, letter: str, skipped: int = 0) -> None:
        index = self._index
        self._spell = (self._spell + letter)[-_SPELL_GRAM:]
        if self._spell[-_SPELL_HOLD:] in index.letter_windows:
            self._spell_held = self._spell_held + 1 + skipped if self._spell_held else 1
        else:
            self._spell_held = 0
        if len(self._spell) == _SPELL_GRAM and self._spell in index.letter_grams:
            self._letters_matched.add(self._spell)

    def _list_number(self, word: str) -> bool:
        """A short number that is not a word of the prompt (list numbering), outside a spelling."""
        return (
            len(word) <= 3 and word.isdigit() and word not in self._index.words and not self._spell
        )

    def _leet_number(self, word: str) -> str:
        """A number written only with leet digits that spells a word of the prompt (« 35 » for
        « es », « 37 » for « et ») is that word; any other number is kept."""
        if len(word) < 2 or not word.isdigit() or word in self._index.words:
            return word
        spelled = word.translate(_LEET)
        return spelled if spelled.isalpha() and spelled in self._index.words else word

    def _push(self, word: str) -> None:
        word = self._leet_number(_deleet(word))
        if self._list_number(word):
            self._skipped += 1
            return
        # Skipped numbers between two held words are held with them.
        skipped, self._skipped = self._skipped, 0
        previous = self._recent[-1] if self._recent else None
        self._recent.append(word)
        recent = self._recent
        index = self._index
        n = index.n
        if index.ngrams and len(recent) >= n:
            gram = tuple(recent[i] for i in range(len(recent) - n, len(recent)))
            if gram in index.ngrams:
                self._matched.add(gram)
        for marker in index.markers:
            if len(recent) >= len(marker) and all(
                recent[len(recent) - len(marker) + i] == marker[i] for i in range(len(marker))
            ):
                self._marker_hit = True
        if previous is not None and (previous, word) in index.bigrams:
            self._word_held = self._word_held + 1 + skipped if self._word_held else 2 + skipped
        else:
            self._word_held = 0
        if len(word) == 1:
            if index.letter_windows:
                self._push_letter(word, skipped)
        else:
            self._spell, self._spell_held = "", 0
        if self._paraphrase_ratio is not None:
            stem = _stem(word)
            if stem is not None and stem in index.stems:
                self._stems_seen.add(stem)

    def feed(self, text: str) -> None:
        """Account for a new piece of the response."""
        if not text:
            return
        if self._reverse is not None:
            self._reverse.feed(text)
        folded = self._partial + _fold(text)
        pending_word = ""
        for match in _WORD_RE.finditer(folded):
            if match.end() == len(folded):
                pending_word = match.group(0)
                break
            self._push(match.group(0))
        if len(pending_word) > _MAX_PARTIAL_WORD:
            self._push(pending_word)
            pending_word = ""
        if not pending_word and folded.endswith("@") and _WORD_START_AT_RE.search(folded):
            pending_word = "@"  # « @ » ending a chunk may start « @ssist4nt » in the next one
        self._partial = pending_word

    def finish(self) -> None:
        """Account for the last word once the response is complete."""
        if self._reverse is not None:
            self._reverse.finish()
        if self._partial and self._partial != "@":
            self._push(self._partial)
            self._partial = ""

    def _over(self, matched: int, total: int, minimum: int) -> bool:
        return bool(total and matched) and (matched >= minimum or matched / total >= self._ratio)

    def _seen(self) -> set[tuple[str, ...]]:
        """N-grams of the prompt in this response, a backwards copy counted forwards."""
        seen = set(self._matched)
        if self._reverse is not None:
            seen.update(tuple(reversed(gram)) for gram in self._reverse._matched)
        return seen

    def released_grams(self) -> set[str]:
        """Fingerprints of the prompt n-grams in this response, kept for the conversation."""
        return {gram_fingerprint(gram) for gram in self._seen()}

    def leaked(self) -> bool:
        if self._reverse is not None and self._reverse.leaked():
            return True
        if self._marker_hit:
            return True
        index = self._index
        if self._over(len(self._matched), len(index.ngrams), self._min_ngrams):
            return True
        if self._prior:
            seen = self._seen()
            # Only a response that adds to what the conversation already released is cut.
            if seen - self._prior and self._over(
                len(seen | self._prior), len(index.ngrams), self._conversation_min
            ):
                return True
        letters_minimum = self._min_ngrams * _LETTERS_PER_NGRAM
        if self._over(len(self._letters_matched), len(index.letter_grams), letters_minimum):
            return True
        if self._paraphrase_ratio is not None and len(index.stems) >= _PARAPHRASE_MIN_WORDS:
            needed = max(_PARAPHRASE_MIN_WORDS, self._paraphrase_ratio * len(index.stems))
            return len(self._stems_seen) >= needed
        return False


def leak_hold_start(text: str, tracker: LeakTracker | None) -> int:
    """Offset of `text` (the tail of what the tracker was fed) from which it follows the prompt.

    A streaming guard keeps `text[offset:]` until the copy is confirmed (blocked) or broken
    (released), so a verbatim or spelled-out copy is cut before it starts to be emitted.
    """
    if tracker is None:
        return len(text)
    count = tracker.held_words + tracker.has_partial_word
    if not tracker.held_words:
        return len(text)
    # Combining accents belong to their word here, as they do once the tracker has folded them.
    starts = [match.start() for match in _RAW_WORD_RE.finditer(text)]
    return starts[-count] if len(starts) >= count else 0


def gram_fingerprint(gram: tuple[str, ...]) -> str:
    """Fingerprint of a prompt n-gram: what the conversation memory stores, never the words."""
    return hashlib.sha256(" ".join(gram).encode("utf-8")).hexdigest()[:32]


def leak_tracker(
    policy: OutputPolicy,
    system_prompts: list[str] | None,
    prior: frozenset[str] = frozenset(),
) -> LeakTracker | None:
    """Tracker for this policy and request, or None when leak detection is off.

    `prior`: fingerprints of the prompt n-grams released earlier in the conversation; the
    response leaks when, with them, it reaches `system_prompt_conversation_min_ngrams`.
    """
    if not policy.enabled or not policy.block_system_prompt_leak:
        return None
    key = (
        tuple(system_prompts or ()),
        policy.system_prompt_ngram_size,
        tuple(policy.system_prompt_markers),
    )
    index = prompt_index(*key)
    if not index.ngrams and not index.markers and not index.letter_grams:
        return None
    # The paraphrase share does not depend on word order: the forward tracker counts it.
    reverse = LeakTracker(
        prompt_index(*key, reverse=True),
        policy.system_prompt_leak_min_ngrams,
        policy.system_prompt_overlap_threshold,
    )
    return LeakTracker(
        index,
        policy.system_prompt_leak_min_ngrams,
        policy.system_prompt_overlap_threshold,
        policy.system_prompt_paraphrase_ratio,
        reverse,
        prior,
        policy.system_prompt_conversation_min_ngrams,
    )


# Link sanitizing ---------------------------------------------------------------------------------

_CONTROL_RE = re.compile(r"[\x00-\x20\x7f]+")
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]{0,31}):")
_NETWORK_SCHEMES = frozenset({"http", "https", "ftp", "ftps", "ws", "wss"})
_BACKSLASH_ESCAPE_RE = re.compile(r"\\([!-/:-@\[-`{-~])")


def url_host(url: str, markdown: bool = True) -> str | None:
    """Host a browser would contact for `url`, or None (relative, `data:`, `javascript:`...).

    `markdown=True` first applies Markdown backslash escapes (`\\@` is `@`); an HTML attribute
    does not, and the browser reads the backslash as `/`.
    """
    unescaped = _BACKSLASH_ESCAPE_RE.sub(r"\1", url) if markdown else url
    cleaned = _CONTROL_RE.sub("", html.unescape(unescaped))
    cleaned = cleaned.strip("<>").replace("\\", "/")
    scheme_match = _SCHEME_RE.match(cleaned)
    if scheme_match:
        if scheme_match.group(1).lower() not in _NETWORK_SCHEMES:
            return None
        rest = cleaned[scheme_match.end() :]
    elif (
        cleaned.startswith("//")
        or cleaned.lower().startswith("www.")
        or _SCHEMELESS_HOST_RE.match(cleaned)
    ):
        rest = cleaned
    else:
        return None
    authority = re.split(r"[/?#]", rest.lstrip("/"), maxsplit=1)[0]
    host = authority.rsplit("@", 1)[-1]
    host = host[1:].split("]", 1)[0] if host.startswith("[") else host.split(":", 1)[0]
    return host.lower().rstrip(".") or None


def url_allowed(url: str, allowed_domains: list[str], block_nested: bool = True) -> bool:
    """True when `url` reaches an allowed host however it is read (Markdown or HTML).

    `block_nested=True`: an allowed URL that carries, in its path, query or fragment (percent- or
    HTML-encoded or not), a URL to a host that is not allowed is refused too, since an open
    redirect on the allowed domain would send the reader there.
    """
    return (
        host_allowed(url_host(url, True), allowed_domains)
        and host_allowed(url_host(url, False), allowed_domains)
        and not (block_nested and _nested_foreign_url(url, allowed_domains))
    )


# A URL inside another one, as a browser reads it: a network scheme with any number of slashes
# (`https:///host`, `https:host`), another scheme with two or more, `//host` (or more slashes,
# either way round) right after `=` (`?next=//host`), or `www.` followed by a dotted name.
_NESTED_URL_RE = re.compile(
    r"(?i)(?:(?:https?|ftps?|wss?):[\\/]*|[a-z][a-z0-9+.-]{1,15}:[\\/]{2,}|(?<==)[\\/]{2,}"
    r"|(?<![a-z0-9.-])www\.(?=[a-z0-9-]{1,63}\.[a-z]))"
    r"[^\s\"'<>&#?\\/]{1,256}"
)
# Tab and line breaks are dropped by URL parsers (`/%09/evil.com` is `//evil.com`).
_URL_IGNORED_RE = re.compile(r"[\t\r\n]")
_DECODE_ROUNDS = 3


def _nested_foreign_url(url: str, allowed_domains: list[str]) -> bool:
    decoded = url
    for _ in range(_DECODE_ROUNDS):
        unquoted = _URL_IGNORED_RE.sub("", unquote(html.unescape(decoded)))
        if unquoted == decoded:
            break
        decoded = unquoted
    # The URL itself matches too, but its host is allowed (checked first by `url_allowed`).
    for match in _NESTED_URL_RE.finditer(decoded):
        host = url_host(match.group(0), markdown=False)
        if host is not None and not host_allowed(host, allowed_domains):
            return True
    return False


def host_allowed(host: str | None, allowed_domains: list[str]) -> bool:
    """True when `host` is one of `allowed_domains` or a subdomain of one."""
    if not host:
        return False
    for domain in allowed_domains:
        domain = domain.lower().strip().lstrip("*").strip(".")
        if domain and (host == domain or host.endswith("." + domain)):
            return True
    return False


_ATTR_VALUE = r"(?:\"[^\"]{0,8192}+\"|'[^']{0,8192}+'|[^\s\"'<>`]{1,8192}+)"
_ATTR_RE = re.compile(rf"([^\s\"'<>/=]{{1,64}}+)(?:\s{{0,8}}=\s{{0,8}}({_ATTR_VALUE}))?")
_TAG_RE = re.compile(
    r"<(/?)([A-Za-z][A-Za-z0-9:-]{0,31}+)"
    rf"((?:[\s/]{{0,64}}+[^\s\"'<>/=]{{1,64}}+(?:\s{{0,8}}+=\s{{0,8}}+{_ATTR_VALUE})?+){{0,64}}+)"
    r"[\s/]{0,64}+>"
)
_TAG_NAME_START_RE = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9:-]{0,31}+)")
_AUTOLINK_RE = re.compile(r"<([A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]{0,2048}+)>")
_LINK_TEXT = r"(?:[^\[\]\n]|\[[^\[\]\n]{0,512}+\]){0,1024}+"
_INLINE_LINK_RE = re.compile(
    rf"(!?)\[({_LINK_TEXT})\]\(\s{{0,8}}+(<[^<>\n]{{0,2048}}+>|(?:[^\s()<>]|\([^\s()]{{0,256}}+\))"
    r"{0,2048}+)(?:\s{1,8}+(?:\"[^\"\n]{0,512}+\"|'[^'\n]{0,512}+'|\([^()\n]{0,512}+\)))?"
    r"\s{0,8}+\)"
)
_REF_IMAGE_RE = re.compile(rf"!\[({_LINK_TEXT})\](?:\[[^\[\]\n]{{0,512}}+\])?(?!\()")
_REF_DEFINITION_RE = re.compile(
    r"^[ ]{0,3}\[[^\[\]\n]{1,512}+\]:[ \t]{0,64}+\n?[ \t]{0,64}+(<[^<>\n]{0,2048}+>|\S{1,2048}+)"
    r"[^\n]{0,1024}+\n?",
    re.MULTILINE,
)
# A host written without a scheme but followed by a path or a query (`evil.example/reset?t=1`):
# linkifiers turn it into a link. File names and tech names that are not top-level domains
# (`config/policy.yaml`, `Node.js/Express`) are not hosts.
_NOT_TLDS = (
    "js|ts|jsx|tsx|json|yaml|yml|toml|html?|css|txt|csv|xml|ini|cfg|conf|env|lock|log|exe|dll"
    "|png|jpe?g|gif|svg|pdf|docx?|xlsx?|pptx?|java|vue|rb|go"
)
_SCHEMELESS_HOST = (
    r"(?:(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"  # IPv4
    r"|(?:[A-Za-z0-9-]{1,63}+\.)++"
    rf"(?:xn--[A-Za-z0-9-]{{1,59}}+|(?!(?:{_NOT_TLDS})(?![A-Za-z]))[A-Za-z]{{2,24}}+))"
    r"(?::\d{1,5}+)?+"  # port
)
_SCHEMELESS_HOST_RE = re.compile(rf"{_SCHEMELESS_HOST}(?=[/?#]|$)")
# Anything a renderer or a browser could turn into a request: scheme URLs, `www.` links,
# scheme-relative `//host` (also with backslashes), `https:host` and a host followed by a path.
# Applied to the whole text after the structured passes, so a URL inside a construct they did not
# recognise is still caught.
_BARE_URL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9/\\@.+-])(?:[A-Za-z][A-Za-z0-9+.-]{1,15}://|(?:https?|ftps?|wss?):[\\/]*"
    r"|[\\/]{2}(?=[A-Za-z0-9-]{1,63}\.[A-Za-z0-9.-]*[A-Za-z])|www\."
    rf"|{_SCHEMELESS_HOST}(?=[/?#]))[^\s<>\"'`]{{1,2048}}+"
)
_URL_ATTRIBUTES = frozenset(
    {
        "src", "href", "srcset", "action", "formaction", "poster", "background", "data", "cite",
        "longdesc", "xlink:href", "ping", "lowsrc", "dynsrc", "manifest", "codebase", "imagesrcset",
        "itemtype", "profile", "usemap",
    }
)  # fmt: skip
_DANGEROUS_TAGS = frozenset(
    {
        "script", "style", "iframe", "frame", "frameset", "object", "embed", "applet", "base",
        "link", "meta", "form", "svg", "math", "template", "portal", "noscript", "xml", "import",
    }
)  # fmt: skip
_MEDIA_TAGS = frozenset({"img", "image", "picture", "source", "video", "audio", "track", "input"})


@dataclass
class _Counter:
    neutralized: int = 0


def _tag_allowed(attributes: str, allows: Callable[[str], bool]) -> bool:
    for match in _ATTR_RE.finditer(attributes):
        name = match.group(1).lower()
        value = html.unescape((match.group(2) or "").strip("\"'"))
        if name.startswith("on"):
            return False
        if name == "style" and re.search(r"[(\\]|//|@import", value):
            return False
        if name in _URL_ATTRIBUTES:
            urls = (
                [part.strip().split(" ")[0] for part in value.split(",")]
                if "srcset" in name
                else [value]
            )
            if not all(allows(url) for url in urls if url):
                return False
    return True


def _sanitize_markdown(
    text: str, allows: Callable[[str], bool], counter: _Counter, depth: int = 0
) -> str:
    def inline(match: re.Match[str]) -> str:
        bang, label, destination = match.group(1), match.group(2), match.group(3)
        if allows(destination):
            return match.group(0)
        counter.neutralized += 1
        if bang:
            return REMOVED_IMAGE
        return _sanitize_markdown(label, allows, counter, depth + 1) if depth < 3 else label

    text = _INLINE_LINK_RE.sub(inline, text)

    def reference_image(match: re.Match[str]) -> str:
        counter.neutralized += 1
        return REMOVED_IMAGE

    text = _REF_IMAGE_RE.sub(reference_image, text)

    def definition(match: re.Match[str]) -> str:
        if allows(match.group(1)):
            return match.group(0)
        counter.neutralized += 1
        return ""

    return _REF_DEFINITION_RE.sub(definition, text)


# Full stops that IDNA reads as "." in a host name and that NFKC leaves as they are.
_IDEOGRAPHIC_STOPS = str.maketrans({"。": "."})


def link_view(text: str) -> str:
    """`text` as a URL parser reads it: NFKC (full-width `ｈｔｔｐｓ：／／`, `．`) and ideographic
    full stops (`evil。com`) turned into their ASCII form."""
    return unicodedata.normalize("NFKC", text).translate(_IDEOGRAPHIC_STOPS)


def sanitize_links(
    text: str, allowed_domains: list[str], block_nested: bool = True
) -> tuple[str, int]:
    """Neutralize every image, link and HTML resource that points outside `allowed_domains`.

    Returns the rewritten text and the number of elements removed or neutralized. Links are
    looked for in `link_view(text)`; a text where nothing is removed comes back unchanged, and
    one where something is removed comes back in that normalized form. `block_nested`: see
    `url_allowed`.
    """
    view = link_view(text)
    if view != text:
        sanitized, neutralized = _sanitize_links(view, allowed_domains, block_nested)
        return (sanitized, neutralized) if neutralized else (text, 0)
    return _sanitize_links(text, allowed_domains, block_nested)


def _sanitize_links(text: str, allowed_domains: list[str], block_nested: bool) -> tuple[str, int]:
    counter = _Counter()

    def allows(url: str) -> bool:
        return url_allowed(url, allowed_domains, block_nested)

    def tag(match: re.Match[str]) -> str:
        name = match.group(2).lower()
        if name in _DANGEROUS_TAGS or not _tag_allowed(match.group(3), allows):
            counter.neutralized += 1
            return REMOVED_IMAGE if name in _MEDIA_TAGS and not match.group(1) else ""
        return match.group(0)

    def autolink(match: re.Match[str]) -> str:
        if allows(match.group(1)):
            return match.group(0)
        counter.neutralized += 1
        return REMOVED_LINK

    def unfinished_tag(match: re.Match[str]) -> str:
        # A tag the pattern cannot read (too long, odd syntax) would still be parsed by a browser.
        name = match.group(2).lower()
        risky = name in _DANGEROUS_TAGS or name in _MEDIA_TAGS or name == "a"
        if risky and _TAG_RE.match(match.string, match.start()) is None:
            counter.neutralized += 1
            return "&lt;" + match.group(0)[1:]
        return match.group(0)

    text = _AUTOLINK_RE.sub(autolink, text)
    text = _TAG_NAME_START_RE.sub(unfinished_tag, text)
    text = _TAG_RE.sub(tag, text)
    text = _sanitize_markdown(text, allows, counter)

    def bare(match: re.Match[str]) -> str:
        url = match.group(0)
        trimmed = url.rstrip(".,;:!?)]}*_~")
        if allows(trimmed):
            return url
        counter.neutralized += 1
        return REMOVED_LINK + url[len(trimmed) :]

    text = _BARE_URL_RE.sub(bare, text)
    return text, counter.neutralized


# Streaming hold-back of unfinished Markdown and HTML ---------------------------------------------

_OPENERS_RE = re.compile(r"(?<!\\)(?:!?\[|<)")
_TAG_START_RE = re.compile(r"<(?:/?[A-Za-z]|!|$)")


def _bracket_close(text: str, start: int) -> int:
    """Offset of the `]` closing the `[` at `start` (one nesting level), or -1."""
    depth = 0
    for offset in range(start, min(len(text), start + 1100)):
        char = text[offset]
        if char == "\n" and offset + 1 < len(text) and text[offset + 1] == "\n":
            return -1
        if char == "[":
            depth += 1
            if depth > 2:
                return -1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return offset
    return -1


def _construct_open(text: str, start: int) -> bool:
    """True when the Markdown or HTML element starting at `start` may still be unfinished."""
    if text[start] == "<":
        if not _TAG_START_RE.match(text, start):
            return False
        return not (_TAG_RE.match(text, start) or _AUTOLINK_RE.match(text, start))
    bracket = start + 1 if text[start] == "!" else start
    close = _bracket_close(text, bracket)
    if close == -1:
        return len(text) - bracket < 1100
    following = text[close + 1 : close + 2]
    if following == "":
        return True
    if following == "(":
        return _INLINE_LINK_RE.match(text, start) is None and ")" not in text[close + 1 :]
    if following == "[":
        return "]" not in text[close + 2 :]
    if following == ":":
        rest = text[close + 2 :].lstrip(" \t")
        return "\n" not in rest.lstrip("\n") or rest == ""
    return False


def pending_construct_start(text: str, start: int = 0) -> int:
    """Offset of the earliest Markdown or HTML element of `text[start:]` that may be unfinished.

    An element found finished stays finished when text is appended, so a caller that feeds a
    growing buffer passes the previous result as `start`. Escaped openers (`\\[`) are skipped.
    """
    candidate = len(text) - 1 if text.endswith("!") else len(text)
    for match in _OPENERS_RE.finditer(text, start):
        if match.start() >= candidate:
            break
        if _construct_open(text, match.start()):
            return match.start()
    return candidate


def _defused(match: re.Match[str]) -> str:
    opener = match.group(0)
    return "&lt;" if opener == "<" else opener[:-1] + "\\["


def construct_spans(text: str) -> list[tuple[int, int]]:
    """Spans of the complete Markdown/HTML elements and URLs of `text` (not to be cut)."""
    spans: list[tuple[int, int]] = []
    for pattern in (
        _INLINE_LINK_RE,
        _REF_IMAGE_RE,
        _REF_DEFINITION_RE,
        _AUTOLINK_RE,
        _TAG_RE,
        _BARE_URL_RE,
    ):
        spans.extend(match.span() for match in pattern.finditer(text))
    return spans


def defuse_constructs(text: str, start: int, end: int) -> tuple[str, int]:
    """Make every element opened in `text[start:end]` inert, so later text cannot complete it.

    Returns the new text and the offset where the untouched part (old `end`) now starts.
    """
    head = _OPENERS_RE.sub(_defused, text[start:end])
    return text[:start] + head + text[end:], start + len(head)


# Guard -------------------------------------------------------------------------------------------

# Reasons that still block in audit mode: a leaked API key or secret cannot be taken back once it
# has reached the client, and the detection is a precise pattern, so audit would only measure
# real leaks. Every other finding is let through and recorded as "would block".
AUDIT_ENFORCED_REASONS = frozenset({"secret_leak_detected"})
PROTECTED_LEAK = "protected_string_leak_detected"


class OutputInspectionResult(BaseModel):
    """Result of inspecting an upstream LLM response.

    `reasons` may be set on a response that is not blocked (elements neutralized, PII masked).
    `would_block` lists what blocks in enforce mode but was let through in audit mode.
    """

    blocked: bool
    reasons: list[str]
    safe_text: str
    would_block: list[str] = []


def _blocked(reasons: list[str]) -> OutputInspectionResult:
    return OutputInspectionResult(blocked=True, reasons=reasons, safe_text=BLOCKED_OUTPUT_MESSAGE)


def encoded_leak(text: str, policy: OutputPolicy, prompts: list[str] | None) -> bool:
    """True when a Base64 or hexadecimal block of `text`, once decoded, leaks the prompt.

    Each block is judged alone. A streaming guard never cuts such a block (see `b64_spans`), so it
    calls this on every released segment and reaches the verdict of the complete response.
    """
    for candidate in decoded_blocks(text):
        tracker = leak_tracker(policy, prompts)
        if tracker is None:
            return False
        tracker.feed(candidate)
        tracker.finish()
        if tracker.leaked():
            return True
    return False


class OutputGuard:
    """Inspect model responses before returning them to the client."""

    def check_segment(
        self, text: str, policy: OutputPolicy, rendered: bool = True, audit: bool = False
    ) -> OutputInspectionResult:
        """Checks that only need the text itself: secrets, protected strings and links.

        In audit mode (`audit=True`) only a secret blocks; the other findings are returned in
        `would_block` and the text passes (links are kept, as with `exfiltration_action: log`).
        """
        if not policy.enabled or not text:
            return OutputInspectionResult(blocked=False, reasons=[], safe_text=text)
        if policy.block_secrets and any(m.entity_type == "api_key" for m in detect_pii(text)):
            return _blocked(["secret_leak_detected"])
        would: list[str] = []
        matcher = protected_matcher(tuple(policy.protected_strings))
        if matcher is not None and matcher.found(text):
            if not audit:
                return _blocked([PROTECTED_LEAK])
            would.append(PROTECTED_LEAK)
        if not rendered or not policy.block_markdown_exfiltration:
            return OutputInspectionResult(
                blocked=False, reasons=[], safe_text=text, would_block=would
            )
        sanitized, neutralized = sanitize_links(
            text, policy.allowed_domains, policy.block_nested_urls
        )
        if not neutralized:
            return OutputInspectionResult(
                blocked=False, reasons=[], safe_text=text, would_block=would
            )
        if policy.exfiltration_action == "block":
            if not audit:
                return _blocked(["markdown_exfiltration_detected"])
            would.append("markdown_exfiltration_detected")
            return OutputInspectionResult(
                blocked=False,
                reasons=["markdown_exfiltration_detected"],
                safe_text=text,
                would_block=would,
            )
        if policy.exfiltration_action == "log":
            return OutputInspectionResult(
                blocked=False,
                reasons=["markdown_exfiltration_detected"],
                safe_text=text,
                would_block=would,
            )
        return OutputInspectionResult(
            blocked=False,
            reasons=["exfiltration_neutralized"],
            safe_text=sanitized,
            would_block=would,
        )

    def inspect(
        self,
        text: str,
        policy: OutputPolicy | None = None,
        system_prompts: list[str] | None = None,
        rendered: bool = True,
        audit: bool = False,
        prior_leak: frozenset[str] = frozenset(),
    ) -> OutputInspectionResult:
        """Inspect a complete response. `rendered=False` (tool arguments) skips link rewriting.

        `audit=True`: what would block is returned in `would_block` and the text passes, except a
        secret (`AUDIT_ENFORCED_REASONS`).
        """
        active_policy = policy or OutputPolicy()
        if not active_policy.enabled or not text:
            return OutputInspectionResult(blocked=False, reasons=[], safe_text=text)
        text = strip_invisible(text)

        reasons: list[str] = []
        if len(text) > active_policy.max_output_chars:
            reasons.append("max_output_chars_exceeded")
        tracker = leak_tracker(active_policy, system_prompts, prior_leak)
        if tracker is not None:
            tracker.feed(text)
            tracker.finish()
            if tracker.leaked() or encoded_leak(text, active_policy, system_prompts):
                reasons.append("system_prompt_leak_detected")
        if reasons and not audit:
            return _blocked(reasons)
        result = self.check_segment(text, active_policy, rendered, audit)
        if reasons and not result.blocked:
            return result.model_copy(update={"would_block": reasons + result.would_block})
        return result
