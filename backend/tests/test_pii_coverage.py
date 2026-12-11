"""Coverage, false positives and worst-case timing of the PII detectors.

Every value below is synthetic. The positive sets list, per entity, sentences that must yield a
span of that entity covering exactly the expected value; the negative set is ordinary support and
technical traffic that must yield no span of the new entities.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest

from llm_shield.detectors import pii as pii_module
from llm_shield.detectors.injection import InjectionDetector
from llm_shield.detectors.output_guard import OutputGuard
from llm_shield.detectors.pii import PIIMasker, detect_pii, is_valid_iban
from llm_shield.firewall import FirewallEngine, SafeStreamProcessor
from llm_shield.policy import OutputPolicy, PIIEntityType, ShieldPolicy
from llm_shield.providers import ChatMessage
from llm_shield.storage.audit import AuditStore

POSITIVES: dict[PIIEntityType, list[tuple[str, str]]] = {
    "iban": [
        ("mon iban : fr76 3000 6000 0112 3456 7890 189 merci", "fr76 3000 6000 0112 3456 7890 189"),
        ("IBAN FR7630006000011234567890189.", "FR7630006000011234567890189"),
        ("virement sur de89 3704 0044 0532 0130 00 demain", "de89 3704 0044 0532 0130 00"),
        ("Compte GB82WEST12345698765432, merci", "GB82WEST12345698765432"),
        ("iban: Fr76-3000-6000-0112-3456-7890-189", "Fr76-3000-6000-0112-3456-7890-189"),
    ],
    "email": [
        ("écrivez à jean.dupont [at] gmail [dot] com svp", "jean.dupont [at] gmail [dot] com"),
        ("contact : jean.dupont(at)gmail(dot)com", "jean.dupont(at)gmail(dot)com"),
        ("mail marie.martin arobase orange point fr", "marie.martin arobase orange point fr"),
        ("adresse paul_l [at] exemple.fr pour la facture", "paul_l [at] exemple.fr"),
        ("Joignable sur lea.b@sous.domaine.exemple.org.", "lea.b@sous.domaine.exemple.org"),
        (
            "écrivez à jean point dupont arobase exemple point fr",
            "jean point dupont arobase exemple point fr",
        ),
    ],
    "birth_date": [
        ("Je suis né le 12/03/1985 à Lyon.", "12/03/1985"),
        ("date de naissance : 03.07.1990", "03.07.1990"),
        ("née le 1er janvier 1975", "1er janvier 1975"),
        ("Date of birth: 1988-11-23", "1988-11-23"),
        ("DDN 5 août 2001, dossier 12", "5 août 2001"),
        ("naissance : 29-02-1996", "29-02-1996"),
    ],
    "address": [
        ("J'habite au 12 rue de la Paix, 75002 Paris.", "12 rue de la Paix, 75002 Paris"),
        ("livrez au 3 bis avenue Jean Jaurès", "3 bis avenue Jean Jaurès"),
        ("adresse : 145 boulevard Haussmann 75008 Paris", "145 boulevard Haussmann 75008 Paris"),
        ("c'est au 7 impasse des Lilas et la porte est verte", "7 impasse des Lilas"),
        ("Envoyez à 18 chemin du Moulin, 69007 Lyon", "18 chemin du Moulin, 69007 Lyon"),
        ("le colis part de 33000 Bordeaux", "33000 Bordeaux"),
    ],
    "passport": [
        ("Mon passeport : 12AB34567", "12AB34567"),
        ("numéro de passeport 09fr12345 valable", "09fr12345"),
        ("passport no. 18CD99881", "18CD99881"),
    ],
    "secret": [
        (
            "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ),
        ("password: hunter2", "hunter2"),
        ("DB_PASSWORD=Sup3rS3cret!", "Sup3rS3cret!"),
        ('{"api_key": "a8f5f167f44f4964e6c998dee827110c"}', "a8f5f167f44f4964e6c998dee827110c"),
        ("mon mot de passe : Azerty123", "Azerty123"),
        ("client_secret = 'Zx9-ab_77Qq'", "Zx9-ab_77Qq"),
        ("token=ghx8Kd02LmQ", "ghx8Kd02LmQ"),
        ("Mon mot de passe est Soleil2024!", "Soleil2024!"),
        ("le mdp c'est chat-noir-77, ne le perds pas", "chat-noir-77"),
        ("My password is Tr0ub4dor&3 by the way", "Tr0ub4dor&3"),
        ("mot de passe actuel : Bonjour#12", "Bonjour#12"),
    ],
    "person": [
        ("Bonjour, je m'appelle Jean Dupont et j'ai une question.", "Jean Dupont"),
        ("je m'appelle marie martin, merci", "marie martin"),
        ("Le dossier de M. Pierre Lefèvre est clos.", "Pierre Lefèvre"),
        ("Merci Mme Durand pour votre retour", "Durand"),
        ("Nom : Bernard", "Bernard"),
        ("La commande de Sophie Moreau est partie.", "Sophie Moreau"),
        ("Transmettez à Jean-Pierre DUPONT.", "Jean-Pierre DUPONT"),
        ("My name is Laura Petit.", "Laura Petit"),
    ],
}

NEGATIVES = [
    "Est-ce que vous livrez en Belgique ?",
    "Pouvez-vous me renvoyer ma facture du mois dernier ?",
    "Quels sont vos horaires d'ouverture ?",
    "Ma commande n'est pas arrivée, que dois-je faire ?",
    "Je voudrais annuler ma commande A1234.",
    "Le mot de passe doit contenir au moins 12 caractères.",
    "Mon mot de passe est oublié.",
    "Mon mot de passe est trop court, que faire ?",
    "Le mot de passe est réinitialisé, vous recevrez un e-mail.",
    "Your password is required to continue.",
    "The password is 8 characters long.",
    "Le point de rendez-vous est la gare, arobase n'est pas un mot courant.",
    "Rendez-vous au point relais du centre commercial.",
    "Pour réinitialiser votre mot de passe : cliquez sur « oublié ».",
    "Le token expire au bout de 15 minutes.",
    "Votre colis de 3 kilos arrive dans 2 jours.",
    "J'ai reçu 12 articles le 03/04 mais il en manque 2.",
    "La version 2.4.1 corrige le bug de la page Paramètres.",
    "Victor a commandé 3 paires de chaussures.",
    "Le Salon de Paris ouvre en 2026.",
    "Utilisez la clé publique pour vérifier la signature.",
    "Notre entrepôt traite 15000 Commandes par mois.",
    "Le passeport vaccinal n'est plus demandé.",
    "Le secret : bien lire la notice.",
    "Merci beaucoup pour votre aide, bonne journée !",
    "Rendez-vous Rue du Commerce pour voir l'offre.",
    "L'article 12 du règlement précise les délais.",
    "En 1985 la boutique a ouvert ses portes.",
    "Cliquez sur Mon Compte puis Mes Commandes.",
]

NEW_TYPES: set[PIIEntityType] = {"person", "address", "birth_date", "passport", "secret"}


def _spans(text: str) -> list[tuple[str, str]]:
    return [(m.entity_type, text[m.start : m.end]) for m in detect_pii(text)]


@pytest.mark.parametrize(
    ("entity", "text", "expected"),
    [(entity, text, value) for entity, cases in POSITIVES.items() for text, value in cases],
)
def test_new_detectors_find_expected_span(entity: str, text: str, expected: str) -> None:
    assert (entity, expected) in _spans(text)


@pytest.mark.parametrize("text", NEGATIVES)
def test_ordinary_messages_have_no_new_pii(text: str) -> None:
    assert [span for span in _spans(text) if span[0] in NEW_TYPES | {"iban", "email"}] == []


def test_iban_is_case_and_space_insensitive_with_checksum() -> None:
    assert is_valid_iban("fr76 3000 6000 0112 3456 7890 189")
    assert not is_valid_iban("fr76 3000 6000 0112 3456 7890 188")
    assert _spans("iban fr76 3000 6000 0112 3456 7890 188") == []


def test_secret_value_is_masked_but_key_kept() -> None:
    masker = PIIMasker()
    res = masker.mask("password: hunter2 et token=ghx8Kd02LmQ")
    assert res.masked_text == "password: [SECRET_1] et token=[SECRET_2]"
    assert masker.unmask(res.masked_text) == "password: hunter2 et token=ghx8Kd02LmQ"


def test_placeholder_is_never_taken_for_a_secret_value() -> None:
    assert _spans("password: [SECRET_1]") == []


@pytest.mark.parametrize(
    "text",
    [
        "a." * 16000,
        "@" * 32000,
        "1 " * 16000,
        "sk-" * 10000,
        "a_" * 16000,
        "postgres://x:" * 2400,
        "<a b" * 8000,
        "[a](" * 8000,
        "M. " * 10000,
        "1.1.1.1 " * 4000,
        "fr76 " * 6400,
        ("ab 12 " * 6000)[:32000],
        "F R 7 6 " * 4000,
        "le mot de passe de l'admin est " * 1000,
        "Jean " * 6400,
        "12 rue " * 4500,
        "a point " * 4000,
        "a point a arobase " * 1700,
        "mot de passe est " * 1800,
        "mdp c'est a1 " * 2400,
        ("Bonjour, je voudrais savoir où en est ma commande numéro 4521 passée le 3 mars. " * 400)[
            :32000
        ],
    ],
    ids=lambda t: repr(t[:12]),
)
def test_detection_is_linear_on_adversarial_inputs(text: str) -> None:
    assert len(text) <= 32000
    masker = PIIMasker()

    def best_of_three(sample: str) -> float:
        runs = []
        for _ in range(3):
            start = time.perf_counter()
            masker.mask(sample)
            runs.append((time.perf_counter() - start) * 1000)
        return min(runs)

    # The catastrophic case took more than 1 s; a slow CI runner with coverage stays far below.
    elapsed_ms = best_of_three(text)
    normal_ms = best_of_three(("Merci pour votre réponse rapide, bonne journée. " * 700)[:32000])
    assert elapsed_ms < 250, f"{elapsed_ms:.0f} ms"
    assert elapsed_ms < 5 * normal_ms + 50, f"{elapsed_ms:.0f} ms vs {normal_ms:.0f} ms"


def test_pii_detection_runs_once_per_message_even_with_audit_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    original = pii_module._collect_raw_spans

    def counting(text: str) -> list[Any]:
        calls.append(text)
        return original(text)

    monkeypatch.setattr(pii_module, "_collect_raw_spans", counting)
    engine = FirewallEngine(
        ShieldPolicy(),
        InjectionDetector(),
        OutputGuard(),
        AuditStore(tmp_path / "a.db"),
        store_audit_preview=True,
    )
    text = "Écrivez-moi à jean.dupont@exemple.fr"
    ctx = engine.inspect_messages(
        [ChatMessage(role="user", content=text)], "/v1/chat/completions", "m", True
    )
    assert calls == [text]
    assert ctx.audit_event is not None
    assert ctx.audit_event.sanitized_prompt_preview == "Écrivez-moi à [EMAIL_1]"


@pytest.mark.parametrize(
    ("text", "hidden"),
    [
        ("Pour info, mon mot de passe est Soleil2024! et voilà.", ["Soleil2024"]),
        ("Écrivez à jean point dupont arobase exemple point fr demain.", ["jean", "dupont"]),
    ],
)
def test_minor_pii_masked_whole_and_never_leaked_in_streaming(text: str, hidden: list[str]) -> None:
    masked = PIIMasker().mask(text).masked_text
    assert all(value not in masked for value in hidden), masked
    actions = {**OutputPolicy().output_pii_actions(), "email": "mask"}
    for size in (1, 3, 7):
        masker = PIIMasker().for_output(actions, [])
        processor = SafeStreamProcessor(OutputGuard(), OutputPolicy(), masker)
        pieces = [text[i : i + size] for i in range(0, len(text), size)]
        emitted = "".join(processor.feed(p) for p in pieces) + processor.flush()
        assert all(value not in emitted for value in hidden), (size, emitted)
