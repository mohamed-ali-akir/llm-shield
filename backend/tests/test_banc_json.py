"""Banc du masquage dans le JSON : chaque type de donnée, à chaque place d'un JSON.

Deux exigences : la valeur ne part pas, et rien d'autre ne change (le JSON reste valide, ses
autres champs sont intacts). Un motif qui lit la ponctuation du JSON comme du texte rate l'une
ou l'autre : une URL de connexion avalait les champs suivants, un code postal précédé d'un
guillemet n'était plus vu.
"""

from __future__ import annotations

import json
import random
import time
from typing import Any, get_args

import pytest

from llm_shield.detectors.pii import PIIMasker, detect_pii
from llm_shield.firewall import _mask_text, _remasked
from llm_shield.policy import PIIEntityType

PEM = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
# Par type : la valeur telle qu'un champ la porte, et le morceau qui ne doit pas partir.
VALUES: list[tuple[PIIEntityType, str, str]] = [
    ("api_key", "sk-proj-Zx8Kd2Lq9Vb4Nm7Rt1Yp6Wc3Hs5Jf0Ga", "Zx8Kd2Lq9"),
    ("api_key", "postgres://app:S3cret@db.int/prod", "S3cret"),
    ("api_key", PEM, "MIIEvQ"),
    ("credit_card", "4111 1111 1111 1111", "1111"),
    ("iban", "FR76 3000 6000 0112 3456 7890 189", "6000 0112"),
    ("nir", "1 85 05 78 006 084 91", "006 084"),
    ("email", "jean.dupont@exemple.fr", "dupont"),
    ("phone", "06 12 34 56 78", "34 56"),
    ("ipv4", "192.168.1.20", "192.168"),
    ("person", "Mme Claire Fontaine", "Fontaine"),
    ("address", "12 rue de la Paix, 75002 Paris", "Paix"),
    ("address", "75011 Paris", "75011"),
    ("birth_date", "né le 12/03/1985", "1985"),
    ("passport", "passeport 12AB34567", "12AB34567"),
    ("secret", "mot de passe : Tr0ub4dor!", "Tr0ub4dor"),
]
OTHERS = {
    "PORT": 5432,
    "statut": "livré",
    "cache": "redis://localhost:6379",
    "prix": 48.0612345678,
    "debut": 1766400000001,
    "vide": "",
    "rien": None,
    "liste": ["a", {"b": 1.5}],
}
# Le document qui porte la valeur `v`, avec d'autres champs avant et après.
PLACES: dict[str, Any] = {
    "champ": lambda v: {"avant": "x", "valeur": v, **OTHERS},
    "liste": lambda v: [v, "x", OTHERS],
    "milieu de liste": lambda v: ["x", v, OTHERS],
    "dernier": lambda v: {**OTHERS, "valeur": v},
    "après un saut de ligne": lambda v: {"corps": f"Voici :\n{v}\nMerci", **OTHERS},
    "après une tabulation": lambda v: {"corps": f"Voici :\t{v}", **OTHERS},
    "objet dans un objet": lambda v: {"client": {"valeur": v}, **OTHERS},
    "JSON dans une chaîne": lambda v: {"corps": json.dumps({"valeur": v, **OTHERS}), "n": 1},
    "JSON deux fois en chaîne": lambda v: [json.dumps([json.dumps({"valeur": v, "n": 1})]), 2],
    "deux de suite": lambda v: {"a": v, "b": v, **OTHERS},
    "clé d'un nombre": lambda v: {v: 3, **OTHERS},
    "clé d'un objet": lambda v: {"pools": {v: {"actifs": 3, "libres": 4}}, **OTHERS},
    "clé d'un texte": lambda v: {v: "x", **OTHERS},
    "clé d'une liste": lambda v: {v: [1, "x"], **OTHERS},
}
STYLES: dict[str, dict[str, Any]] = {
    "compact": {"separators": (",", ":"), "ensure_ascii": False},
    "espacé": {},
    "indenté": {"indent": 6},
}


def test_the_bench_covers_every_type() -> None:
    assert {kind for kind, _, _ in VALUES} == set(get_args(PIIEntityType))
    for kind, value, _ in VALUES:
        assert kind in {match.entity_type for match in detect_pii(value)}, f"témoin : {value}"


@pytest.mark.parametrize("style", STYLES)
@pytest.mark.parametrize("place", PLACES)
def test_a_value_leaves_masked_and_the_rest_untouched(place: str, style: str) -> None:
    wrong: list[str] = []
    for _, value, piece in VALUES:
        text = json.dumps(PLACES[place](value), **STYLES[style])
        # Le même document, écrit avec la valeur telle qu'elle est masquée seule.
        alone = PIIMasker().mask(value).masked_text
        expected = json.dumps(PLACES[place](alone), **STYLES[style])
        masker = PIIMasker()
        masked = _mask_text(text, masker, None)[0].masked_text
        if piece in masked or masked != expected:
            wrong.append(f"{value!r} -> {masked}")
        elif _remasked(text, masker) != masked:
            wrong.append(f"tour suivant : {value!r} -> {_remasked(text, masker)}")
    assert wrong == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"password":"Abc1\\nDef2ghi","n":1}', '{"password":"[SECRET_1]","n":1}'),
        ('{"password":"Kz9a\\"Tr0ub4dor","n":1}', '{"password":"[SECRET_1]","n":1}'),
        ('{"password":" Abc1\\nDef2ghi","n":1}', '{"password":"[SECRET_1]","n":1}'),
        ('{"password":"\\"Kz9a\\"Tr0ub4dor"}', '{"password":"[SECRET_1]"}'),
        ('{"password":48213,"n":1}', '{"password":"[SECRET_1]","n":1}'),
        ('{"x":"[4111111111111111]"}', r'{"x":"[\"[CREDIT_CARD_1]\"]"}'),
        ('{"id":4111111111111111.0}', '{"id":"[CREDIT_CARD_1]"}'),
        ('{"cp_ville":"71100 Givry"}', '{"cp_ville":"[ADDRESS_1]"}'),
        ('{"url":"redis://a:b@c/0"}\n{"n":2}', '{"url":"[API_KEY_1]"}\n{"n":2}'),
        ('{"redis://cache:6379":{"a@b.fr":12}}', '{"redis://cache:6379":{"[EMAIL_1]":12}}'),
        ('{"type":"passeport","no":"12AB34567"}', '{"type":"passeport","no":"[PASSPORT_1]"}'),
        ('{"passeport":{"no":"12AB34567"}}', '{"passeport":{"no":"[PASSPORT_1]"}}'),
    ],
)
def test_the_key_tells_what_the_value_is(text: str, expected: str) -> None:
    assert _mask_text(text, PIIMasker(), None)[0].masked_text == expected


@pytest.mark.parametrize(
    "text",
    [
        '{"password":"","login":"Abc1"}',
        '{"password":{"min":12},"n":1}',
        '{"password":null,"n":1}',
        '{"password":"${DB_PASSWORD}","n":1}',
        '{"x":"[1766400000001,2]","debut":1766400000000}',
        '{"name":"recherche","nom":"Perceuse","file":"rapport_final.pdf"}',
        '{"article":"45012 Perceuse","qte":2,"prix":89.90}',
        '{"msg":"42601 Syntax error at or near"}',
        '{"erreur":"10060 Connection refused","port":6379}',
        '{"code":"53113 Disk full"}',
        '{"titre":"20000 Lieues sous les mers"}',
        '{"log":"[28451 Main] demarrage"}',
        '["45012 Perceuse","10060 Connection"]',
        '{"tableau":"total\\t12345 Bytes"}',
        '{"siret":"73282932000074","max_tokens":4096}',
        '{"version":"1.2.3","commit":"c68cab3","duree_ms":1523.25}',
        '{"id":"call_682849b3f2eda25244980f55ea6dbe5b","lat":48.0612345678}',
        '{"date":"2026-12-22T01:58:53Z","uuid":"6f1c1f0e-8a0b-4c53-9d3e-0123456789ab"}',
    ],
)
def test_ordinary_data_is_left_alone(text: str) -> None:
    assert _mask_text(text, PIIMasker(), None)[0].masked_text == text


def test_a_value_over_many_fields_is_replaced_once() -> None:
    """Le masque écrit dans chaque champ traversé gonflait la requête vingt fois."""
    lines = ["-----BEGIN PRIVATE KEY-----", *["a"] * 1000, *[1] * 900, "-----END PRIVATE KEY-----"]
    text = json.dumps(lines)
    for _ in range(4):
        text = json.dumps([text])
    masked = _mask_text(text, PIIMasker(), None)[0].masked_text
    assert len(masked) <= len(text) + 100 and json.loads(masked)


def test_a_private_key_over_several_strings_is_masked_and_the_json_kept() -> None:
    text = json.dumps({"cle": PEM.split("\n"), "n": 1}, separators=(",", ":"))
    masked = json.loads(_mask_text(text, PIIMasker(), None)[0].masked_text)
    assert masked["n"] == 1 and "MIIEvQ" not in str(masked)


def test_a_number_that_only_starts_like_a_known_value_is_left_alone() -> None:
    masker = PIIMasker()
    masker.mask("mot de passe : 48213")
    text = '{"qte":48213,"prix":48213.75,"note":"48213"}'
    assert _remasked(text, masker) == '{"qte":"[SECRET_1]","prix":48213.75,"note":"[SECRET_1]"}'
    assert _remasked(text, masker, numbers=False) == text.replace('"48213"', '"[SECRET_1]"')


def test_numbers_deep_in_nested_json_do_not_swell_the_request() -> None:
    """Un guillemet double à chaque niveau : 65 Ko de cartes devenaient 23 Mo."""
    text = '["\\n"' + ",4111111111111111" * 1400 + "]"
    for _ in range(13):
        text = json.dumps([text])
    masked = _mask_text(text, PIIMasker(), None)[0].masked_text
    assert "4111111111111111" not in masked
    assert len(masked) < 2 * len(text) and json.loads(masked)


def test_random_documents_stay_valid_and_hold_no_value() -> None:
    """Tirage fixe : imbrication, échappements, demi-emoji, JSON en chaîne à plusieurs niveaux."""
    draw = random.Random(29)
    salt = [
        "é",
        "😀",
        "\ud83d",
        "\n",
        "\t",
        "\\",
        '"',
        "/",
        "\\n",
        "\\u0041",
        "{",
        "]",
        " ",
        "\u2028",
    ]
    keys = ["a", "n", "carte", "é\n", 'x"y']

    def leaf() -> str:
        words = ["".join(draw.choices(salt, k=draw.randint(0, 5)))]
        if draw.random() < 0.5:
            words.append(draw.choice(VALUES)[1])
        return " ".join([*words, "".join(draw.choices(salt, k=draw.randint(0, 3)))])

    def tree(depth: int) -> Any:
        if depth == 0 or draw.random() < 0.3:
            return leaf()
        if draw.random() < 0.2:
            return draw.choice([1, -3, 1.5, 1e300, True, None, 1766400000001])
        children = [tree(depth - 1) for _ in range(draw.randint(1, 4))]
        node = children
        if draw.random() < 0.6:
            node = {f"{draw.choice(keys)}{i}": child for i, child in enumerate(children)}  # type: ignore[assignment]
        return json.dumps(node, ensure_ascii=draw.random() < 0.5) if draw.random() < 0.3 else node

    def shape(value: Any) -> Any:
        if isinstance(value, dict):
            return {key: shape(item) for key, item in value.items()}
        if isinstance(value, list):
            return [shape(item) for item in value]
        return "chaîne" if isinstance(value, str) else value

    start = time.monotonic()
    for _ in range(1500):
        document = [tree(4), 7]
        text = json.dumps(document, ensure_ascii=draw.random() < 0.5)
        masked = _mask_text(text, PIIMasker(), None)[0].masked_text
        assert shape(json.loads(masked)) == shape(document), text
        assert "dupont@" not in masked and "Zx8Kd2" not in masked and "S3cret" not in masked, text
        if time.monotonic() - start > 20:
            break
