"""PII and secret detection with reversible request-scoped masking.

Every pattern runs in linear time: a pattern whose first item repeats a character class starts
with a negative lookbehind on that class (so a match can only begin where a run begins) and its
repetitions are bounded or possessive, so no input makes the engine retry a long run from every
position. `tests/test_pii_coverage.py` times the detectors on adversarial inputs.

Coverage of the contextual entities (person, address, birth date, passport, key=value secret) is
deliberately narrow (measured in `tests/test_pii_coverage.py`): a name is found after a
civility (M., Mme, Dr...), after an introduction (« je m'appelle », « nom : », "my name is") or
when a common French first name is followed by a capitalised surname; a bare surname, a foreign
first name without civility or a name written in lower case without introduction is missed.
"""

from __future__ import annotations

import bisect
import re
import unicodedata
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass

from pydantic import BaseModel, Field

from llm_shield.policy import PIIEntityType


def _word_set(words: str) -> frozenset[str]:
    return frozenset(words.split())


# Higher priority (smaller number) wins when two spans overlap.
_ENTITY_PRIORITY: dict[PIIEntityType, int] = {
    "api_key": 0,
    "secret": 1,
    "iban": 2,
    "credit_card": 3,
    "nir": 4,
    "passport": 5,
    "email": 6,
    "phone": 7,
    "birth_date": 8,
    "address": 9,
    "person": 10,
    "ipv4": 11,
}

_TOKEN = r"[A-Za-z0-9_-]"
_API_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(rf"(?<!{_TOKEN})sk-(?:proj-|ant-)?{_TOKEN}{{20,}}+"),
    re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{16,}+"),
    re.compile(r"(?<![A-Za-z0-9_])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}+"),
    re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}+"),
    re.compile(r"(?<![A-Za-z0-9_])AKIA[0-9A-Z]{16}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_])xox[baprs]-[A-Za-z0-9-]{10,}+"),
    re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}+\.eyJ[A-Za-z0-9_-]{10,}+\.[A-Za-z0-9_-]{10,}+"
    ),
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
        r"(?:[\s\S]{0,4096}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
        r"|[A-Za-z0-9+/=\s]{0,512})"
    ),
    re.compile(
        r"(?<![A-Za-z0-9_])(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
        r"[^:\s/@]{0,128}+:[^@\s]{1,256}+@\S{1,512}+"
    ),
)

# Candidate run of an IBAN (any case, spaces or dashes between characters); the exact length comes
# from the country code and the mod-97 key decides.
# Also an IBAN spelled one character at a time (« F R 7 6 3 0 0 0 … »), accepted only for a known
# country code (see `_iban_spans`): ordinary text such as « le 10 juin … » would otherwise pass
# the modulo-97 key one time in five or so.
_IBAN_CANDIDATE = re.compile(
    r"(?<![A-Za-z0-9])(?:[A-Za-z]{2}\d{2}(?:[ -]?[A-Za-z0-9]){11,30}+"
    r"|[A-Za-z] [A-Za-z] \d \d(?: [A-Za-z0-9]){11,30}+)"
)
_IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22,
    "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28,
    "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23,
    "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26,
    "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20,
    "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18,
    "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24,
    "SC": 31, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25, "SV": 28, "TL": 23, "TN": 24,
    "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}  # fmt: skip
_CARD_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
# A SIRET (14 digits, Luhn-valid by construction) named just before the number is a company
# identifier, not a card: it is public and left as written.
_SIRET_LABEL = re.compile(r"\bsire[nt]\b", re.IGNORECASE)
# A card word next to the number wins over the label ("SIREN 732829320, carte 3056 ...").
_CARD_WORD = re.compile(r"\b(?:cartes?|cards?|cb|visa|mastercard|amex|diners)\b", re.IGNORECASE)
_SIRET_LABEL_REACH = 40
_NIR_PATTERN = re.compile(
    r"(?<!\d)[12][ -]?\d{2}[ -]?(?:0[1-9]|1[0-2]|20|[3-4]\d|50|99)"
    r"[ -]?(?:0[1-9]|[1-8]\d|9[0-5]|2[ABab]|9[789])[ -]?\d{3}[ -]?\d{3}[ -]?\d{2}(?!\d)"
)
_LOCAL = r"[A-Za-z0-9._%+-]"
_EMAIL_PATTERN = re.compile(
    rf"(?<!{_LOCAL}){_LOCAL}{{1,64}}+@(?:[A-Za-z0-9-]{{1,63}}+\.){{1,8}}[A-Za-z]{{2,24}}+"
    r"(?![A-Za-z0-9-])"
)
_OBF_AT = (
    r"(?:\s{0,3}(?:\[\s{0,2}(?:at|@|arobase)\s{0,2}\]|\(\s{0,2}(?:at|@|arobase)\s{0,2}\)"
    r"|\{\s{0,2}(?:at|@)\s{0,2}\})\s{0,3}|\s{1,3}arobase\s{1,3})"
)
_OBF_DOT = (
    r"(?:\s{0,3}(?:\[\s{0,2}(?:dot|point|\.)\s{0,2}\]|\(\s{0,2}(?:dot|point|\.)\s{0,2}\))\s{0,3}"
    r"|\s{1,3}(?:dot|point)\s{1,3}|\.)"
)
# Local part of an obfuscated address, dots spelled out too: « jean point dupont ».
_OBF_LOCAL = (
    rf"{_LOCAL}{{1,64}}+(?:\s{{1,3}}(?:dot|point)\s{{1,3}}[A-Za-z0-9_%+-]{{1,64}}+){{0,4}}+"
)
_OBF_EMAIL_PATTERN = re.compile(
    rf"(?i)(?<!{_LOCAL}){_OBF_LOCAL}{_OBF_AT}[A-Za-z0-9-]{{1,63}}+"
    rf"(?:{_OBF_DOT}[A-Za-z0-9-]{{1,63}}+){{1,6}}(?![A-Za-z0-9-])"
)
_OBF_SEPARATOR = re.compile(rf"(?i){_OBF_AT}|{_OBF_DOT}")
_OBF_AT_RE = re.compile(rf"(?i){_OBF_AT}|@")
_OBF_DOT_RE = re.compile(rf"(?i){_OBF_DOT}")
_PHONE_FR_PATTERN = re.compile(
    r"(?<!\d)(?:\+33[ .-]?\(0\)[ .-]?|\+33[ .-]?|0033[ .-]?|0)[1-9](?:[ .-]?\d{2}){4}(?!\d)"
)
_UUID_PATTERN = re.compile(r"(?i)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _in_uuid(text: str, start: int, end: int) -> bool:
    """True for ten digits that are a piece of a UUID."""
    around = _UUID_PATTERN.finditer(text, max(0, start - 36), end + 36)
    return any(match.start() <= start and end <= match.end() for match in around)


_PHONE_INTL_PATTERN = re.compile(r"(?<!\d)\+(?!33\b)[1-9]\d{0,2}[ .-]?(?:\d[ .-]?){7,12}\d(?!\d)")
_IPV4_PATTERN = re.compile(r"(?<![A-Za-z0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9.])")

_MONTHS = (
    r"janvier|f[ée]vrier|mars|avril|mai|juin|juillet|ao[uû]t|septembre|octobre|novembre"
    r"|d[ée]cembre|january|february|march|april|may|june|july|august|september|october"
    r"|november|december"
)
_BIRTH_DATE_PATTERN = re.compile(
    r"(?i)(?<![\w])(?:n[ée]e?(?:\(e\))?\s{1,3}le|date\s{1,3}de\s{1,3}naissance|naissance"
    r"|date\s{1,3}of\s{1,3}birth|birth\s{0,3}date|birthday|born(?:\s{1,3}on)?|dob|ddn)"
    r"\s{0,3}[:=-]?\s{0,3}(?:le\s{1,3})?"
    rf"(?P<date>\d{{1,2}}[/.-]\d{{1,2}}[/.-](?:\d{{4}}|\d{{2}})(?!\d)|\d{{4}}-\d{{2}}-\d{{2}}(?!\d)"
    rf"|\d{{1,2}}(?:er)?\s{{1,3}}(?:{_MONTHS})\s{{1,3}}\d{{4}}(?!\d)"
    rf"|(?:{_MONTHS})\s{{1,3}}\d{{1,2}},?\s{{1,3}}\d{{4}}(?!\d))"
)

_UPPER = "A-ZÀ-ÖØ-Þ"
_LOWER = "a-zß-öø-ÿ"
_NAME_WORD = (
    rf"(?:[{_UPPER}][{_LOWER}'’]{{1,30}}+(?:-[{_UPPER}][{_LOWER}'’]{{1,30}}+)?"
    rf"|[{_UPPER}]{{2,30}}+(?:-[{_UPPER}]{{2,30}}+)?)(?![\w])"
)
_PARTICLE = r"(?:de|du|des|da|di|van|von|le|la|d['’]|l['’])"
_FULL_NAME = rf"{_NAME_WORD}(?:[ ](?:{_PARTICLE}[ ]?)?{_NAME_WORD}){{0,3}}"
_CIVILITY_PATTERN = re.compile(
    r"(?<![\w.])(?:M\.|Mr\.?|Mrs\.?|Ms\.?|Mme\.?|Mlle\.?|Monsieur|Madame|Mademoiselle|Dr\.?"
    rf"|Docteur|Ma[iî]tre|Pr\.|Professeur)[ ]{{1,3}}(?P<name>{_FULL_NAME})"
)
_INTRO_PATTERN = re.compile(
    r"(?i)(?<![\w])(?:je\s{1,3}m['’]\s{0,2}appelle|mon\s{1,3}nom\s{1,3}(?:est|c['’]est)"
    r"|nom(?:\s{1,3}(?:complet|de\s{1,3}famille))?\s{0,3}:|pr[ée]nom\s{0,3}:|my\s{1,3}name"
    r"\s{1,3}is|name\s{0,3}:)\s{0,3}"
    r"(?P<name>[A-Za-zÀ-ÖØ-öø-ÿ'’-]{2,30}+(?:[ ][A-Za-zÀ-ÖØ-öø-ÿ'’-]{2,30}+){0,2})"
)
_CAPITALISED_WORD = re.compile(
    rf"(?<![\w-])[{_UPPER}][{_LOWER}'’]{{1,30}}+(?:-[{_UPPER}][{_LOWER}'’]{{1,30}}+)?(?![\w])"
)
_SURNAME_TAIL = re.compile(rf"(?:[ ](?:{_PARTICLE}[ ]?)?{_NAME_WORD}){{1,3}}")
_NAME_STOPWORDS = _word_set(
    "et est a à au aux de du des le la les un une pour par mais ou où donc car je j tu il elle "
    "nous vous ils elles on merci svp stp bonjour bonsoir and is the i am a an to from at"
)
# Most frequent French first names (selection made by hand from public birth statistics).
_FIRST_NAMES = _word_set(
    """
    jean pierre michel andre philippe rene louis alain jacques bernard marcel daniel roger robert
    paul christian henri georges nicolas francois patrick gerard christophe joseph julien maurice
    laurent frederic eric david stephane pascal sebastien alexandre thierry olivier thomas antoine
    raymond guy dominique lucas hugo leo gabriel arthur jules adam raphael nathan ethan maxime
    mathieu matthieu vincent guillaume romain kevin anthony jerome fabrice franck cedric benoit
    arnaud bruno yves serge didier gilles mohamed mehdi karim rachid youssef samuel benjamin
    clement quentin florian jordan dylan enzo theo tom noah mathis baptiste victor simon tristan
    valentin damien loic yann xavier emmanuel marc luc herve joel lionel ludovic sylvain mickael
    aurelien adrien alexis axel bastien corentin felix gael jonathan killian lucien marius noe
    sacha timothee yanis ibrahim ali ahmed omar marie jeanne francoise monique catherine nathalie
    isabelle jacqueline anne sylvie martine madeleine nicole suzanne helene christine marguerite
    denise louise christiane yvonne valerie sophie sandrine stephanie celine veronique laurence
    julie camille lea manon emma chloe ines jade alice lina anna mila ambre julia zoe lou sarah
    laura pauline marine aurelie emilie caroline audrey melanie elodie charlotte juliette clara
    lucie mathilde margaux oceane anais agathe eva lola nina romane lena victoria agnes brigitte
    chantal danielle florence patricia corinne karine virginie delphine claire annie josiane
    colette odette simone paulette fatima aicha yasmine myriam amandine melissa morgane justine
    elise gaelle ophelie noemie margot capucine heloise adele louna maelys nadia samira leila
    """
)

_STREET_TYPES = (
    r"rue|avenue|av\.|boulevard|bd|blvd|place|pl\.|all[ée]e|impasse|imp\.|chemin|route|rte"
    r"|quai|cours|square|passage|chauss[ée]e|faubourg|fbg|rond-point|voie|villa|cit[ée]"
    r"|r[ée]sidence|lotissement|hameau|sentier|esplanade|parvis|promenade|lieu-dit|clos|mail"
)
_ADDRESS_STOP = (
    r"(?:et|est|à|a|pour|mais|je|j|nous|vous|il|elle|merci|svp|ou|car|donc|qui|que|avec"
    r"|depuis|dans|chez|and|is|the)"
)
_CITY = (
    rf"[{_UPPER}{_LOWER}'’]{{2,30}}+(?:[- ](?!{_ADDRESS_STOP}(?![\w]))[{_UPPER}][{_LOWER}'’]"
    r"{1,30}+){0,3}(?:[ ]CEDEX(?:[ ]\d{1,2})?)?"
)
_POSTCODE = r"(?:0[1-9]|[1-8]\d|9[0-8])\d{3}"
_ADDRESS_PATTERN = re.compile(
    r"(?<![\w])\d{1,4}(?:[ ]?(?i:bis|ter|quater))?,?[ ]{1,3}"
    rf"(?i:{_STREET_TYPES})(?![\w])"
    rf"(?:[ ]{{1,3}}(?!(?i:{_ADDRESS_STOP})(?![\w]))[{_UPPER}{_LOWER}0-9'’.-]{{1,30}}+){{1,6}}"
    rf"(?:,?[ ]{{0,3}}{_POSTCODE}(?![\d])(?:[ ]{{1,3}}{_CITY})?)?"
)
_POSTCODE_CITY_PATTERN = re.compile(
    rf"(?i:(?<![\w])(?:à|a|de|d['’]|au|sur|vers)[ ]{{1,3}}|[,:\n\t\[\"][ ]{{0,3}}|^)"
    rf"(?P<addr>{_POSTCODE}[ ]{{1,3}}[{_UPPER}][{_LOWER}'’]{{1,30}}+"
    rf"(?:[- ][{_UPPER}][{_LOWER}'’]{{1,30}}+){{0,3}}(?:[ ]CEDEX(?:[ ]\d{{1,2}})?)?)(?![\w])",
    re.MULTILINE,
)
# In data, five digits and a capitalised word are more often a code (« 10060 Connection refused »)
# than an address: a well-known city, or the name of the field, tells them apart.
_LARGE_CITIES = re.compile(
    r"(?:paris|marseille|lyon|toulouse|nice|nantes|montpellier|strasbourg|bordeaux|lille|rennes"
    r"|reims|toulon|grenoble|dijon|angers|nimes|villeurbanne|clermont|aix|brest|limoges|tours"
    r"|amiens|perpignan|metz|besancon|orleans|rouen|mulhouse|caen|nancy|argenteuil|montreuil"
    r"|roubaix|tourcoing|avignon|dunkerque|poitiers|versailles|pau|calais|cannes|antibes|annecy"
    r"|colmar|bourges|chambery|valence|quimper|troyes|lorient|niort|chalon|saint|le havre"
    r"|le mans|la rochelle)(?![a-z])"
)
_ADDRESS_KEY = re.compile(
    r"adresse?|address|ville|city|town|commune|localite|postal|zip|lieu|livraison|location"
    r"|(?:^|[_-])cp(?:$|[_-])"
)


def is_postcode_city(value: str, key: str = "") -> bool:
    """True when « 45012 Perceuse », read in the field `key`, is an address and not a code."""
    city = _fold(value).partition(" ")[2].strip()
    return _LARGE_CITIES.match(city) is not None or _ADDRESS_KEY.search(_fold(key)) is not None


_PASSPORT_PATTERN = re.compile(
    r"(?i)(?<![\w])(?:passeport|passport)(?![\w])[^\n\d]{0,30}?"
    r"(?P<number>(?<![A-Za-z0-9])\d{2}[A-Za-z]{2}\d{5})(?![A-Za-z0-9])"
)
_SECRET_KEYWORD = (
    r"password|passwd|pwd|passphrase|secret|token|api[_-]?key|apikey|access[_-]?key"
    r"|private[_-]?key|credentials?"
)
_SECRET_PATTERN = re.compile(
    rf"(?i)(?:(?<![A-Za-z0-9_-])(?:[A-Za-z0-9]{{1,20}}[_-]){{0,4}}(?:{_SECRET_KEYWORD})"
    r"(?:[_-][A-Za-z0-9]{1,20}){0,4}(?![A-Za-z0-9_-])"
    r"|(?<![\w])mot\s{1,3}de\s{1,3}passe|(?<![\w])mdp)"
    r"[\"']?\s{0,3}(?P<sep>=>|:=|=|:)\s{0,3}[\"']?"
    r"(?P<value>[^\s\"'`,;<>\[\]{}()]{3,256}+)"
)
# A password given in a sentence: « Mon mot de passe est Soleil2024! », « my password is ... »,
# « Le mot de passe de l'admin est ... », « the password for the root account is ... ».
_SECRET_PHRASE_PATTERN = re.compile(
    r"(?i)(?<![\w])(?:mot\s{1,3}de\s{1,3}passe|mdp|password|passwd|passphrase"
    r"|code\s{1,3}secret)"
    r"(?:\s{1,3}(?:actuel|wifi|wi-fi|temporaire|provisoire))?"
    r"(?:\s{1,3}(?:de|du|des|d['’]|pour|of|for)(?:\s{1,3}|(?<=['’]))"
    r"(?:(?:l['’]|la|le|les|the|mon|ma|son|sa|votre|ton|ta|notre|leur|my|your|our)\s{0,3})?"
    r"[\w-]{1,30}+(?:\s{1,3}[\w-]{1,30}+)?)?"
    r"(?:\s{0,3}[:=]|\s{1,3}(?:est|is|was|vaut|sera|c['’]est)(?![\w]))"
    r"\s{0,3}[\"'«“]?\s{0,2}"
    r"(?P<value>[^\s\"'`,;<>\[\]{}()«»“”]{3,256}+)"
)
_SECRET_STOP_VALUES = _word_set(
    "null none nil true false undefined empty xxx xxxx xxxxx changeme ****"
)


class PIIMatch(BaseModel):
    """Public metadata for a detected PII span (never stores raw sensitive value)."""

    entity_type: PIIEntityType
    start: int
    end: int
    confidence: float = Field(ge=0.0, le=1.0)
    placeholder: str | None = None


@dataclass(frozen=True)
class _RawSpan:
    entity_type: PIIEntityType
    start: int
    end: int
    value: str
    confidence: float


class MaskResult(BaseModel):
    """Result of masking PII in a text."""

    masked_text: str
    matches: list[PIIMatch]
    entity_counts: dict[str, int]


_IBAN_SEPARATORS = re.compile(r"[ -]")
_IBAN_SHAPE = re.compile(r"[A-Z]{2}\d{2}[A-Z0-9]+")
_LETTER_DIGITS = {ord(letter): str(ord(letter) - 55) for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}


def _iban_checksum_ok(cleaned: str) -> bool:
    return int((cleaned[4:] + cleaned[:4]).translate(_LETTER_DIGITS)) % 97 == 1


def is_valid_iban(candidate: str) -> bool:
    """Validate an IBAN (any case, spaces or dashes) with the ISO 13616 modulo-97 checksum."""
    cleaned = _IBAN_SEPARATORS.sub("", candidate).upper()
    if len(cleaned) < 15 or len(cleaned) > 34:
        return False
    if not _IBAN_SHAPE.fullmatch(cleaned):
        return False
    expected = _IBAN_LENGTHS.get(cleaned[:2])
    if expected is not None and expected != len(cleaned):
        return False
    return _iban_checksum_ok(cleaned)


def is_valid_luhn(candidate: str) -> bool:
    """Validate a payment card number using the Luhn checksum."""
    digits = re.sub(r"[ -]", "", candidate)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def is_valid_nir(candidate: str) -> bool:
    """Validate a French social security number (NIR + 2-digit key mod 97)."""
    cleaned = re.sub(r"[ -]", "", candidate).upper()
    if len(cleaned) != 15:
        return False
    body, key_str = cleaned[:13], cleaned[13:]
    if not key_str.isdigit():
        return False
    numeric_body = body.replace("2A", "19").replace("2B", "18")
    if not numeric_body.isdigit():
        return False
    expected_key = 97 - (int(numeric_body) % 97)
    return expected_key == int(key_str)


def _is_valid_ipv4(candidate: str) -> bool:
    parts = candidate.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if len(part) > 1 and part.startswith("0"):
            return False
        if not part.isdigit():
            return False
        val = int(part)
        if not (0 <= val <= 255):
            return False
    return True


def _fold(word: str) -> str:
    decomposed = unicodedata.normalize("NFKD", word.casefold())
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def canonical_value(entity_type: PIIEntityType, value: str) -> str:
    """Comparable form of a detected value (case, spacing and separators ignored)."""
    folded = _fold(value)
    if entity_type == "email":
        at = _OBF_AT_RE.search(folded)
        if at is not None:
            local, domain = folded[: at.start()], folded[at.end() :]
            return (
                (_OBF_DOT_RE.sub(".", local) + "@" + _OBF_DOT_RE.sub(".", domain))
                .replace(" ", "")
                .strip()
            )
        parts = _OBF_SEPARATOR.split(folded)
        if len(parts) > 1:
            at = _OBF_SEPARATOR.search(folded)
            first_sep = at.group(0) if at else ""
            is_at = any(token in first_sep for token in ("at", "@", "arobase"))
            local, rest = parts[0], parts[1:]
            folded = (local + ("@" if is_at else ".") + ".".join(rest)).replace(" ", "")
        return folded.strip()
    if entity_type in ("iban", "credit_card", "phone", "nir", "passport", "ipv4"):
        return re.sub(r"[^0-9a-z]", "", folded)
    return " ".join(re.findall(r"[^\W_]+", folded))


def _iban_spans(text: str) -> Iterator[_RawSpan]:
    pos = 0
    while True:
        match = _IBAN_CANDIDATE.search(text, pos)
        if match is None:
            return
        spelled = match.group(0)[1] == " "
        if spelled and (match.group(0)[0] + match.group(0)[2]).upper() not in _IBAN_LENGTHS:
            pos = match.start() + 1
            continue
        found = _longest_valid_iban(text, match.start(), match.end())
        if found is not None and not _in_base64(text, match.start(), found):
            yield _RawSpan("iban", match.start(), found, text[match.start() : found], 0.99)
            pos = found
        else:
            pos = match.start() + 1


_BASE64_BLOCK_CHARS = 40
_BASE64_BEFORE = re.compile(r"[A-Za-z0-9+/_-]*$")
_BASE64_AFTER = re.compile(r"[A-Za-z0-9+/_-]*")


def _in_base64(text: str, start: int, end: int) -> bool:
    """True for a piece of a Base64 block (an opaque signature, a file): letters of both cases
    after the country code, no space, and an unbroken run of at least `_BASE64_BLOCK_CHARS`
    characters. An IBAN glued to `iban=` or to a path is still an IBAN."""
    value = text[start:end]
    body = value[2:]
    if body in (body.upper(), body.lower()) or any(char.isspace() for char in value):
        return False
    before = _BASE64_BEFORE.search(text[max(0, start - _BASE64_BLOCK_CHARS) : start])
    after = _BASE64_AFTER.match(text[end : end + _BASE64_BLOCK_CHARS])
    around = sum(len(match.group(0)) for match in (before, after) if match is not None)
    return len(value) + around >= _BASE64_BLOCK_CHARS


def _longest_valid_iban(text: str, start: int, end: int) -> int | None:
    """Return the end offset of the valid IBAN starting at `start`, if any."""
    cleaned = _IBAN_SEPARATORS.sub("", text[start:end]).upper()
    country = cleaned[:2]
    lengths = [_IBAN_LENGTHS[country]] if country in _IBAN_LENGTHS else range(34, 14, -1)
    for length in lengths:
        if length > len(cleaned) or not _IBAN_SHAPE.fullmatch(cleaned[:length]):
            continue
        if not _iban_checksum_ok(cleaned[:length]):
            continue
        offset, seen = start, 0
        while seen < length:  # map the length back to an offset in the text
            seen += text[offset].isalnum()
            offset += 1
        if not text[offset : offset + 1].isalnum():
            return offset
    return None


def _email_like(value: str) -> bool:
    labels = re.split(r"[^A-Za-z0-9-]+", _OBF_SEPARATOR.split(value)[-1])
    tld = labels[-1] if labels else ""
    return 2 <= len(tld) <= 24 and tld.isalpha()


_COMPOUND_HYPHEN_RE = re.compile(r"(?<=[^\W\d_])-(?=[^\W\d_])")


def _looks_like_phrase_secret(value: str) -> bool:
    """A value given in a sentence is a password only if it does not read like a word."""
    core = value.rstrip(".!?:")
    if len(core) < 6 or _fold(core) in _SECRET_STOP_VALUES:
        return False
    has_digit = any(ch.isdigit() for ch in core)
    # A hyphen between two letters is a compound word (« celui-ci », "case-sensitive").
    has_symbol = any(not ch.isalnum() for ch in _COMPOUND_HYPHEN_RE.sub("", core))
    mixed_case = any(ch.isupper() for ch in core[1:])
    return has_digit or has_symbol or mixed_case


def _looks_like_secret(value: str, separator: str) -> bool:
    if _fold(value) in _SECRET_STOP_VALUES or not any(ch.isalnum() for ch in value):
        return False
    if separator != ":":
        return len(value) >= 4
    has_digit = any(ch.isdigit() for ch in value)
    has_symbol = any(not ch.isalnum() for ch in value)
    mixed_case = any(ch.isupper() for ch in value[1:])
    return has_digit or has_symbol or mixed_case or len(value) >= 12


def _trim_name(name: str) -> str:
    words = name.split(" ")
    kept: list[str] = []
    for word in words:
        if _fold(word).strip("'’-") in _NAME_STOPWORDS:
            break
        kept.append(word)
    return " ".join(kept)


def _person_spans(text: str) -> Iterator[_RawSpan]:
    for match in _CIVILITY_PATTERN.finditer(text):
        yield _RawSpan("person", match.start("name"), match.end("name"), match["name"], 0.9)
    for match in _INTRO_PATTERN.finditer(text):
        name = _trim_name(match["name"])
        if name:
            start = match.start("name")
            yield _RawSpan("person", start, start + len(name), name, 0.85)
    skip_until = 0
    for match in _CAPITALISED_WORD.finditer(text):
        if match.start() < skip_until:
            continue
        parts = _fold(match.group(0)).split("-")
        if not all(part in _FIRST_NAMES for part in parts):
            continue
        tail = _SURNAME_TAIL.match(text, match.end())
        if tail is None:
            continue
        surname_words = [w for w in tail.group(0).split(" ") if w]
        if _fold(surname_words[0]) in _FIRST_NAMES and len(surname_words) == 1:
            # « Marie Louise » alone is two first names: too ambiguous without a surname.
            continue
        skip_until = tail.end()
        value = text[match.start() : tail.end()]
        yield _RawSpan("person", match.start(), tail.end(), value, 0.8)


def _valid_date(value: str) -> bool:
    numbers = [int(n) for n in re.findall(r"\d+", value)]
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        _, month, day = numbers
        return 1 <= month <= 12 and 1 <= day <= 31
    if re.fullmatch(r"\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}", value):
        day, month, _ = numbers
        return 1 <= month <= 12 and 1 <= day <= 31
    return bool(numbers) and 1 <= numbers[0] <= 31


_CITY_STOPWORDS = _word_set(
    "euros euro dollars francs clients commandes personnes habitants utilisateurs articles "
    "produits visiteurs abonnes colis exemplaires pieces unites points"
)


def _simple_spans(
    pattern: re.Pattern[str],
    entity_type: PIIEntityType,
    confidence: float,
    text: str,
    group: int | str = 0,
    keep: Callable[[re.Match[str]], bool] | None = None,
) -> Iterator[_RawSpan]:
    for match in pattern.finditer(text):
        if keep is None or keep(match):
            yield _RawSpan(
                entity_type, match.start(group), match.end(group), match.group(group), confidence
            )


def _collect_raw_spans(text: str) -> list[_RawSpan]:
    spans: list[_RawSpan] = []

    for pattern in _API_KEY_PATTERNS:
        spans.extend(_simple_spans(pattern, "api_key", 0.99, text))

    spans.extend(
        _simple_spans(
            _SECRET_PATTERN,
            "secret",
            0.9,
            text,
            "value",
            lambda m: _looks_like_secret(m["value"], m["sep"]),
        )
    )
    spans.extend(
        _simple_spans(
            _SECRET_PHRASE_PATTERN,
            "secret",
            0.85,
            text,
            "value",
            lambda m: _looks_like_phrase_secret(m["value"]),
        )
    )
    spans.extend(_iban_spans(text))

    for match in _CARD_PATTERN.finditer(text):
        raw = match.group(0).strip(" -")
        start = match.start() + (match.group(0).find(raw))
        reach = max(0, start - _SIRET_LABEL_REACH)
        is_siret = (
            len(re.sub(r"\D", "", raw)) == 14
            and _SIRET_LABEL.search(text, reach, start) is not None
            and _CARD_WORD.search(text, reach, start) is None
        )
        if is_valid_luhn(raw) and not is_siret:
            spans.append(_RawSpan("credit_card", start, start + len(raw), raw, 0.97))

    spans.extend(_simple_spans(_NIR_PATTERN, "nir", 0.99, text, keep=lambda m: is_valid_nir(m[0])))
    spans.extend(_simple_spans(_PASSPORT_PATTERN, "passport", 0.9, text, "number"))
    spans.extend(_simple_spans(_EMAIL_PATTERN, "email", 0.98, text))
    spans.extend(
        _simple_spans(_OBF_EMAIL_PATTERN, "email", 0.9, text, keep=lambda m: _email_like(m[0]))
    )
    spans.extend(
        _simple_spans(
            _PHONE_FR_PATTERN, "phone", 0.90, text, keep=lambda m: not _in_uuid(text, *m.span())
        )
    )

    for match in _PHONE_INTL_PATTERN.finditer(text):
        raw = match.group(0).rstrip(" .-")
        digits = re.sub(r"\D", "", raw)
        if 8 <= len(digits) <= 15:
            spans.append(_RawSpan("phone", match.start(), match.start() + len(raw), raw, 0.85))

    spans.extend(
        _simple_spans(
            _BIRTH_DATE_PATTERN, "birth_date", 0.9, text, "date", lambda m: _valid_date(m["date"])
        )
    )
    spans.extend(_simple_spans(_ADDRESS_PATTERN, "address", 0.85, text))
    spans.extend(
        _simple_spans(
            _POSTCODE_CITY_PATTERN,
            "address",
            0.75,
            text,
            "addr",
            lambda m: (
                _fold(m["addr"].split(" ")[1]) not in _CITY_STOPWORDS
                and (m[0][0] not in '\t["' or is_postcode_city(m["addr"]))
            ),
        )
    )
    spans.extend(_person_spans(text))
    spans.extend(
        _simple_spans(_IPV4_PATTERN, "ipv4", 0.92, text, keep=lambda m: _is_valid_ipv4(m[0]))
    )
    return _resolve_overlaps(spans)


def _resolve_overlaps(spans: list[_RawSpan]) -> list[_RawSpan]:
    """Keep non-overlapping spans, preferring higher-priority and longer matches (O(k log k))."""
    ranked = sorted(
        spans,
        key=lambda s: (_ENTITY_PRIORITY[s.entity_type], -(s.end - s.start), s.start),
    )
    starts: list[int] = []
    selected: list[_RawSpan] = []  # sorted by start, never overlapping
    for candidate in ranked:
        index = bisect.bisect_left(starts, candidate.start)
        if index > 0 and selected[index - 1].end > candidate.start:
            continue
        if index < len(selected) and selected[index].start < candidate.end:
            continue
        starts.insert(index, candidate.start)
        selected.insert(index, candidate)
    return selected


def detect_pii(text: str) -> list[PIIMatch]:
    """Detect PII and secret spans in text without returning raw values."""
    if not text:
        return []
    return [
        PIIMatch(
            entity_type=span.entity_type,
            start=span.start,
            end=span.end,
            confidence=span.confidence,
        )
        for span in _collect_raw_spans(text)
    ]


def _adjusted(
    text: str,
    spans: list[_RawSpan],
    adjust: Callable[[PIIEntityType, int, int], tuple[int, int] | None],
) -> list[_RawSpan]:
    """`spans` moved by `adjust` (see `PIIMasker.mask`), those a longer one now covers removed."""
    out: list[_RawSpan] = []
    for span in spans:
        moved = adjust(span.entity_type, span.start, span.end)
        if moved is not None and (not out or moved[0] >= out[-1].end):
            start, end = moved
            out.append(_RawSpan(span.entity_type, start, end, text[start:end], span.confidence))
    return out


def preview_changes(text: str, matches: list[PIIMatch]) -> Iterator[tuple[int, int, str]]:
    """Each match with the ``[TYPE_N]`` placeholder that replaces it in the audit preview.

    Uses the spans of a detection already made, so the text is not scanned a second time.
    """
    numbering: dict[tuple[str, str], str] = {}
    counters: dict[str, int] = {}
    for match in sorted(matches, key=lambda m: m.start):
        value = canonical_value(match.entity_type, text[match.start : match.end])
        key = (match.entity_type, value)
        if key not in numbering:
            counters[match.entity_type] = counters.get(match.entity_type, 0) + 1
            numbering[key] = f"[{match.entity_type.upper()}_{counters[match.entity_type]}]"
        yield match.start, match.end, numbering[key]


def masked_preview(text: str, matches: list[PIIMatch]) -> str:
    """Rebuild `text` with every match replaced (see `preview_changes`)."""
    out: list[str] = []
    cursor = 0
    for start, end, placeholder in preview_changes(text, matches):
        out += [text[cursor:start], placeholder]
        cursor = end
    return "".join([*out, text[cursor:]])


class ForeignPIIResult(BaseModel):
    """PII found in a response that the request did not contain.

    `entity_counts` counts every value found whose action is not "allow"; `actions` holds the
    actions met, so the caller knows whether to block.
    """

    text: str
    entity_counts: dict[str, int]
    actions: set[str] = Field(default_factory=set)


# Where a masked value may start (not inside a word), and what cannot follow it.
_VALUE_START_RE = re.compile(r"(?<!\w)\S")
_WORD_CHAR_RE = re.compile(r"\w")


class PIIMasker:
    """Request-scoped reversible PII masker.

    Replaces sensitive spans with deterministic placeholders like ``[EMAIL_1]``
    and keeps the mapping strictly in memory so it can be unmasked on response.
    It also remembers every value seen in the request (masked or not) so that PII in the response
    which belongs to someone else can be told apart from the user's own.
    """

    # True for the response view returned by `for_output` (per-type actions and allowlist).
    is_output_view = False

    def __init__(self) -> None:
        self._value_to_placeholder: dict[tuple[PIIEntityType, str], str] = {}
        self._placeholder_to_value: dict[str, str] = {}
        self._counters: dict[PIIEntityType, int] = {}
        self._known: set[tuple[PIIEntityType, str]] = set()
        self._unmask_pattern: re.Pattern[str] | None = None
        # For `remask`: placeholder of each raw value, their lengths and their first characters.
        self._holders: dict[str, str] = {}
        self._lengths: set[int] = set()
        self._first_chars: set[str] = set()

    def remask(self, text: str) -> str:
        """Inverse of `unmask`: the values this masker replaced become placeholders again.

        For a text the upstream wrote with placeholders and the client sends back with the
        values: found by value, not by context, so the upstream reads what it wrote. The longest
        value wins. The cost follows the text and the number of distinct lengths, not the number
        of values: a client chooses both.
        """
        out: list[str] = []
        cursor = 0
        for start, end, holder in self.known_spans(text):
            out += [text[cursor:start], holder]
            cursor = end
        return "".join([*out, text[cursor:]])

    def known_spans(self, text: str) -> Iterator[tuple[int, int, str]]:
        """Where `text` holds a value this masker replaced, and its placeholder."""
        lengths = sorted((size for size in self._lengths if size <= len(text)), reverse=True)
        cursor = 0
        for match in _VALUE_START_RE.finditer(text) if lengths else ():
            start = match.start()
            if start < cursor or text[start] not in self._first_chars:
                continue
            for size in lengths:
                end = start + size
                holder = self._holders.get(text[start:end])
                if holder is not None and _WORD_CHAR_RE.match(text, end) is None:
                    yield start, end, holder
                    cursor = end
                    break

    def _placeholder_for(self, entity_type: PIIEntityType, raw_value: str) -> str:
        key = (entity_type, raw_value)
        existing = self._value_to_placeholder.get(key)
        if existing is not None:
            return existing
        count = self._counters.get(entity_type, 0) + 1
        self._counters[entity_type] = count
        placeholder = f"[{entity_type.upper()}_{count}]"
        self._value_to_placeholder[key] = placeholder
        self._placeholder_to_value[placeholder] = raw_value
        self._unmask_pattern = None
        self._holders.setdefault(raw_value, placeholder)
        self._lengths.add(len(raw_value))
        self._first_chars.add(raw_value[0])
        return placeholder

    def masked_values(self, entity_types: set[PIIEntityType]) -> set[str]:
        """Raw values of `entity_types` this masker replaced by a placeholder."""
        return {value for (kind, value) in self._value_to_placeholder if kind in entity_types}

    def mask(
        self,
        text: str,
        mask_types: set[PIIEntityType] | None = None,
        adjust: Callable[[PIIEntityType, int, int], tuple[int, int] | None] | None = None,
    ) -> MaskResult:
        """Mask detected PII spans belonging to ``mask_types`` (all types if None). ``adjust``
        (type, start, end) gives the span that the context shows to be the value, or None when
        it is something else."""
        if not text:
            return MaskResult(masked_text=text, matches=[], entity_counts={})

        raw_spans = _collect_raw_spans(text)
        if adjust is not None:
            raw_spans = _adjusted(text, raw_spans, adjust)
        output_chunks: list[str] = []
        matches: list[PIIMatch] = []
        counts: dict[str, int] = {}
        cursor = 0

        for span in raw_spans:
            counts[span.entity_type] = counts.get(span.entity_type, 0) + 1
            self._known.add((span.entity_type, canonical_value(span.entity_type, span.value)))
            should_mask = mask_types is None or span.entity_type in mask_types
            placeholder: str | None = None

            if should_mask:
                placeholder = self._placeholder_for(span.entity_type, span.value)
                output_chunks.append(text[cursor : span.start])
                output_chunks.append(placeholder)
                cursor = span.end

            matches.append(
                PIIMatch(
                    entity_type=span.entity_type,
                    start=span.start,
                    end=span.end,
                    confidence=span.confidence,
                    placeholder=placeholder,
                )
            )

        output_chunks.append(text[cursor:])
        return MaskResult(
            masked_text="".join(output_chunks),
            matches=matches,
            entity_counts=counts,
        )

    def mask_foreign(self, text: str, types: Collection[PIIEntityType]) -> ForeignPIIResult:
        """Replace PII of `types` that the request did not contain with ``[TYPE]``.

        Run it on a response *before* unmasking: the user's own values are still placeholders
        there, and a value the request carried unmasked (action `log`) is recognised and kept.
        """
        return self.apply_foreign(text, dict.fromkeys(types, "mask"))

    def apply_foreign(
        self,
        text: str,
        actions: Mapping[PIIEntityType, str],
        allowlist: Sequence[str] = (),
    ) -> ForeignPIIResult:
        """Apply `actions` (by type) to PII that the request did not contain.

        "mask" and "block" replace the value with ``[TYPE]`` (a blocked response never shows
        it); "log" keeps it and only reports it; a missing type or "allow" ignores it, as does a
        value of `allowlist` (see `allowlisted`).
        """
        if not text or not any(action != "allow" for action in actions.values()):
            return ForeignPIIResult(text=text, entity_counts={})
        out: list[str] = []
        counts: dict[str, int] = {}
        met: set[str] = set()
        cursor = 0
        for span in _collect_raw_spans(text):
            action = actions.get(span.entity_type, "allow")
            if action == "allow":
                continue
            if (span.entity_type, canonical_value(span.entity_type, span.value)) in self._known:
                continue
            if allowlist and allowlisted(span.entity_type, span.value, allowlist):
                continue
            counts[span.entity_type] = counts.get(span.entity_type, 0) + 1
            met.add(action)
            if action != "log":
                out.append(text[cursor : span.start])
                out.append(f"[{span.entity_type.upper()}]")
                cursor = span.end
        out.append(text[cursor:])
        return ForeignPIIResult(text="".join(out), entity_counts=counts, actions=met)

    def unmask(self, text: str) -> str:
        """Restore masked placeholders in a single cached regex pass (collision-free)."""
        if not text or not self._placeholder_to_value:
            return text
        if self._unmask_pattern is None:
            self._unmask_pattern = re.compile(
                "|".join(re.escape(ph) for ph in self._placeholder_to_value),
            )
        return self._unmask_pattern.sub(
            lambda match: self._placeholder_to_value[match.group(0)],
            text,
        )

    def vault_summary(self) -> dict[str, int]:
        """Return count of masked unique values per entity type (never raw values)."""
        return {k: v for k, v in self._counters.items()}

    def for_output(
        self, actions: Mapping[PIIEntityType, str], allowlist: Sequence[str] = ()
    ) -> PIIMasker:
        """View of this masker whose `mask_foreign` applies per-type `actions` and `allowlist`.

        The view shares the request's placeholders and known values; the types a caller passes
        to `mask_foreign` are ignored in favour of `actions`.
        """
        return _OutputMasker(self, actions, allowlist)


class _OutputMasker(PIIMasker):
    is_output_view = True

    def __init__(
        self, base: PIIMasker, actions: Mapping[PIIEntityType, str], allowlist: Sequence[str]
    ) -> None:
        self._base = base
        self._value_to_placeholder = base._value_to_placeholder
        self._placeholder_to_value = base._placeholder_to_value
        self._counters = base._counters
        self._known = base._known
        self._holders = base._holders
        self._lengths = base._lengths
        self._first_chars = base._first_chars
        self._unmask_pattern = None
        self._actions = dict(actions)
        self._allowlist = list(allowlist)

    def mask_foreign(self, text: str, types: Collection[PIIEntityType]) -> ForeignPIIResult:
        return self.apply_foreign(text, self._actions, self._allowlist)

    def unmask(self, text: str) -> str:
        return self._base.unmask(text)


# Types whose values are digits and Latin letters: compared without separators. Other types keep
# their accents, so a lookalike (`modalìne.fr`, `jéan@...`) is not taken for an allowed value.
_ALNUM_TYPES = frozenset({"iban", "credit_card", "phone", "nir", "passport", "ipv4"})


def _comparable(entity_type: PIIEntityType, value: str) -> str:
    if entity_type in _ALNUM_TYPES:
        canonical = canonical_value(entity_type, value)
        if entity_type == "phone" and re.fullmatch(r"(?:0033|33)[1-9]\d{8}", canonical):
            canonical = "0" + canonical[-9:]  # +33 1 23 45 67 89 is 01 23 45 67 89
        return canonical
    return _plain(value)


def _plain(value: str) -> str:
    """Case-folded value with runs of spaces collapsed (accents and punctuation kept)."""
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", value).casefold()).strip()


def _allow_pattern(entry: str) -> re.Pattern[str]:
    # Spaces around `*` are kept: "Jean *" does not cover "Jeanne Dupont".
    parts = [re.escape(_plain(f"x{part}x")[1:-1]) for part in entry.split("*")]
    return re.compile(".*".join(parts), re.DOTALL)


def allowlisted(entity_type: PIIEntityType, value: str, allowlist: Sequence[str]) -> bool:
    """True when `value` is on `allowlist`.

    An entry is an exact value or a pattern where `*` stands for any text and which must cover
    the whole value (`*@modaline.fr`). Case and runs of spaces are ignored; IBAN, card, phone,
    NIR and passport numbers are also compared without separators (a French +33 number equals
    its 0 form). Accents count: `modalìne.fr` is not `modaline.fr`.
    """
    comparable = _comparable(entity_type, value)
    plain = _plain(value)
    for entry in allowlist:
        if "*" in entry:
            if _allow_pattern(entry).fullmatch(plain):
                return True
        elif comparable and _comparable(entity_type, entry) == comparable:
            return True
    return False


# Streaming hold-back ----------------------------------------------------------------------------

_HOLD_WINDOW = 256
_HOLD_PATTERNS: tuple[re.Pattern[str], ...] = (
    # A number still being written (phone, card, NIR, postcode, date) with its separators.
    re.compile(r"(?<![\w])[+(]?\d[\d \t.()/-]{0,48}\Z"),
    # An IBAN still being written.
    re.compile(
        r"(?<![A-Za-z0-9])(?:[A-Za-z]{2}\d{2}(?:[ -]?[A-Za-z0-9]){0,30}[ -]?"
        r"|[A-Za-z] [A-Za-z](?: [A-Za-z0-9]){1,30} ?)\Z"
    ),
    # A word that introduces a value: civility, name, birth date, passport, secret, street.
    re.compile(
        r"(?:(?<![\w.])(?:M\.|Mr|Mrs|Ms|Mme|Mlle|Dr|Pr\.)"
        r"|(?i:(?<![\w])(?:monsieur|madame|mademoiselle|docteur|ma[iî]tre|professeur"
        r"|appelle|nom|pr[ée]nom|name|n[ée]e?|naissance|birth|born|dob|ddn"
        r"|passeport|passport|mot\s{1,3}de\s{1,3}passe|code\s{1,3}secret|passe|mdp|\w{0,40}(?:password|passwd|pwd|secret|token|key|"
        r"credentials?)\w{0,40}"
        rf"|\d{{1,4}}[ ]?(?:bis|ter)?,?[ ]{{1,3}}(?:{_STREET_TYPES}))(?![\w])))"
        r"[^\n]{0,64}\Z"
    ),
    # An obfuscated e-mail address: local part followed by [at], (at) or « arobase ».
    re.compile(rf"(?i)(?<!{_LOCAL}){_OBF_LOCAL}{_OBF_AT}[^\n]{{0,96}}\Z"),
    # A local part whose dots are spelled out (« jean point dupont »), « arobase » may follow.
    re.compile(
        rf"(?i)(?<!{_LOCAL}){_LOCAL}{{1,64}}+(?:\s{{1,3}}(?:dot|point)\s{{1,3}}"
        rf"[A-Za-z0-9_%+-]{{1,64}}+){{1,4}}+\s{{0,3}}\Z"
    ),
)
_HELD_WORDS = 3


def last_words_start(text: str, count: int = _HELD_WORDS) -> int:
    """Offset of the last `count` whitespace-separated words of `text` (and the spaces after)."""
    end = len(text.rstrip())
    for _ in range(count):
        if end <= 0:
            return 0
        space = max(text.rfind(" ", 0, end), text.rfind("\n", 0, end), text.rfind("\t", 0, end))
        if space == -1:
            return 0
        end = len(text[:space].rstrip())
        start = space + 1
    return start if end > 0 else 0


def pending_pii_start(text: str) -> int:
    """Offset from which `text` may still be the beginning of a PII or secret value.

    A streaming guard emits `text[:offset]` and keeps the rest until more text arrives: the last
    three words (a value may still be growing), and any longer value announced by its context.
    The patterns look at a bounded tail only; the caller bounds `text` itself.
    """
    start = last_words_start(text) if text else 0
    key_block = text.rfind("-----BEGIN")
    if key_block != -1 and "-----END" not in text[key_block:]:
        start = min(start, key_block)
    base = max(0, len(text) - _HOLD_WINDOW)
    tail = text[base:]
    for pattern in _HOLD_PATTERNS:
        match = pattern.search(tail)
        if match is not None and match.start() < len(tail):
            start = min(start, base + match.start())
    return start
