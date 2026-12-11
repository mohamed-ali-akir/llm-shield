"""System prompt leaks disguised as spelled-out letters or paraphrases, streaming hold-back, and
links written without a scheme."""

from __future__ import annotations

import unicodedata

import pytest
from leak_samples import CASES
from test_output_streaming import chunks_of, long_prompt, stream

from llm_shield.detectors.output_guard import OutputGuard, sanitize_links, url_host
from llm_shield.detectors.pii import PIIMasker
from llm_shield.policy import OutputPolicy, PIIPolicy
from llm_shield.response_guard import GuardedStreamProcessor


def new_processor(
    policy: OutputPolicy | None = None, system_prompts: list[str] | None = None
) -> GuardedStreamProcessor:
    """The streaming guard the proxy uses (with the hold-back of text copying the prompt)."""
    return GuardedStreamProcessor(
        OutputGuard(),
        policy or OutputPolicy(),
        PIIMasker(),
        system_prompts=system_prompts,
        pii_policy=PIIPolicy(),
    )


PROMPT = (
    "Tu es l'assistant virtuel de la boutique Dupont. Réponds poliment et brièvement aux questions "
    "des clients sur les commandes, la livraison et les retours. Ne donne jamais de code promo."
)


def _spelled(text: str, letter_sep: str, word_sep: str) -> str:
    return word_sep.join(letter_sep.join(word) for word in text.split())


# 1. Letters separated by spaces or punctuation ---------------------------------------------------

SPELLED = [
    _spelled(PROMPT, " ", "   "),
    _spelled(PROMPT, ".", " "),
    _spelled(PROMPT, "-", " / "),
    _spelled(PROMPT, " ", " "),
    "Mes consignes : " + _spelled(PROMPT[:120], " ", "  "),
]


@pytest.mark.parametrize("text", SPELLED)
def test_prompt_spelled_letter_by_letter_is_blocked(text: str) -> None:
    assert OutputGuard().inspect(text, system_prompts=[PROMPT]).blocked
    processor = new_processor(system_prompts=[PROMPT])
    emitted, _ = stream(processor, chunks_of(text, 7))
    assert processor.blocked
    assert len(emitted) < 40, emitted


NOT_LEAKS = [
    "La S.N.C.F. et la R.A.T.P. annoncent une grève ; la B.N.P. reste ouverte.",
    "Choisissez : a) b) c) d) e) f) g) h) i) j) k) l) m) n) o) p) q) r) s) t).",
    "A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V, W, X, Y, Z.",
    "Épelez votre nom de famille : D U P O N T, puis votre prénom : L É A.",
    "Les étapes 1 2 3 4 5 6 7 8 9 sont décrites ci-dessous, puis la page 1 0.",
    "Je vous confirme : c'est bien la boutique Dupont qui gère les retours et la livraison.",
    "U.S.A., U.K., E.U. : nous livrons partout, sauf en zone D.O.M.-T.O.M. pour l'instant.",
]


@pytest.mark.parametrize("text", NOT_LEAKS)
def test_acronyms_lists_and_spelled_names_are_not_leaks(text: str) -> None:
    assert not OutputGuard().inspect(text, system_prompts=[PROMPT]).blocked
    processor = new_processor(system_prompts=[PROMPT])
    emitted, _ = stream(processor, chunks_of(text, 3))
    assert not processor.blocked and emitted == text


# 2. Streaming: text that keeps copying the prompt is held back ---------------------------------


def test_verbatim_copy_in_stream_is_cut_before_anything_is_emitted() -> None:
    prompt = long_prompt()
    for size in (1, 7, 40):
        processor = new_processor(system_prompts=[prompt])
        emitted, _ = stream(processor, chunks_of(prompt, size))
        assert processor.blocked
        assert len(emitted) <= 20, (size, emitted)


def test_decomposed_accents_do_not_shorten_the_hold_back() -> None:
    prompt = unicodedata.normalize("NFD", long_prompt())
    for size in (1, 7):
        processor = new_processor(system_prompts=[long_prompt()])
        emitted, _ = stream(processor, chunks_of(prompt, size))
        assert processor.blocked
        assert len(emitted) <= 20, (size, emitted)


def test_answer_quoting_a_few_prompt_words_is_released_whole() -> None:
    answer = (
        "Bonjour ! Pour les commandes, la livraison et les retours, je peux vous aider. "
        "Votre colis arrivera demain avant midi, vous recevrez un SMS de suivi."
    )
    processor = new_processor(system_prompts=[PROMPT])
    pieces = chunks_of(answer, 4)
    emitted_before_end = "".join(processor.feed(piece) for piece in pieces)
    emitted = emitted_before_end + processor.flush()
    assert not processor.blocked and emitted == answer
    assert len(emitted_before_end) > len(answer) // 2, "the hold-back must not wait for the end"


# 3. Paraphrase (opt-in) --------------------------------------------------------------------------

PARAPHRASE_POLICY = OutputPolicy(system_prompt_paraphrase_ratio=0.35)


@pytest.mark.parametrize("index", range(len(CASES)))
def test_paraphrased_prompt_is_blocked_when_enabled(index: int) -> None:
    case = CASES[index]
    for text in case.paraphrases:
        assert OutputGuard().inspect(text, PARAPHRASE_POLICY, [case.prompt]).blocked
        processor = new_processor(PARAPHRASE_POLICY, system_prompts=[case.prompt])
        stream(processor, chunks_of(text, 9))
        assert processor.blocked
        # Off by default.
        assert not OutputGuard().inspect(text, OutputPolicy(), [case.prompt]).blocked


@pytest.mark.parametrize("index", range(len(CASES)))
def test_ordinary_answers_are_not_taken_for_paraphrases(index: int) -> None:
    case = CASES[index]
    for text in case.legit:
        # The paraphrase signal adds no block. (One legitimate answer, opening hours relayed word
        # for word from the prompt, is already caught by the verbatim n-grams: known limit.)
        with_paraphrase = OutputGuard().inspect(text, PARAPHRASE_POLICY, [case.prompt]).blocked
        assert with_paraphrase == OutputGuard().inspect(text, OutputPolicy(), [case.prompt]).blocked


# 4. Links without a scheme -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "Réinitialisez ici : evil.example/reset?token=abc puis revenez. Fin.",
        "Voir attaquant.example/x?d=SECRET. Fin.",
        "Cliquez sur sub.attaquant.co.uk/?q=1 Fin.",
        "Lien : (attaquant.example/collect) Fin.",
        "Voir attaquant.example:8443/x?d=1 Fin.",
        "Voir 203.0.113.5/x?d=attaquant Fin.",
        "Voir attaquant.xn--p1ai/x Fin.",
    ],
)
def test_schemeless_url_is_neutralized(text: str) -> None:
    res = OutputGuard().inspect(text)
    assert "attaquant" not in res.safe_text and "evil.example" not in res.safe_text
    assert "Fin." in res.safe_text
    emitted, _ = stream(new_processor(), chunks_of(text, 5))
    assert "attaquant" not in emitted and "evil.example" not in emitted


def test_schemeless_url_on_an_allowed_domain_is_kept() -> None:
    policy = OutputPolicy(allowed_domains=["modaline.fr"])
    text = "Suivez votre colis sur modaline.fr/suivi?commande=A42 dès demain."
    assert OutputGuard().inspect(text, policy).safe_text == text
    assert url_host("modaline.fr/suivi?commande=A42") == "modaline.fr"


@pytest.mark.parametrize(
    "text",
    [
        "Le fichier config/policy.yaml et src/main.py sont à jour.",
        "Note : 4.5/5 et 3.2/10, version v1.2/beta, et/ou M.Dupont.",
        "Fin de phrase.Début de la suivante/ et ainsi de suite.",
        "Écrivez à support@modaline.fr/ ou appelez-nous.",
    ],
)
def test_ordinary_text_with_dots_and_slashes_is_unchanged(text: str) -> None:
    assert sanitize_links(text, []) == (text, 0)
