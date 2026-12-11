"""Size limits of a long conversation (J15, finding 1).

An ordinary support conversation was refused at its 12th turn: `max_prompt_chars` added up every
message, the operator prompt and the assistant replies already vouched for included, although the
firewall no longer classifies them. The cost limit now bounds the text actually classified in the
request; a separate, much higher structural limit bounds the whole request. Exceeding either is
a size problem, not an attack: 413 `llm_shield_too_large`, never 403 `llm_shield_blocked`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from upstream_fakes import OPENAI_COMPLETION, FakeUpstream, openai_text_stream, sse

from llm_shield.config import Settings
from llm_shield.detectors.injection import InjectionDetector
from llm_shield.detectors.output_guard import OutputGuard
from llm_shield.firewall import FirewallEngine
from llm_shield.main import create_app
from llm_shield.policy import ShieldPolicy
from llm_shield.providers import ChatMessage
from llm_shield.storage.audit import AuditStore

TURNS = 30

PRODUCTS = ["la bouilloire", "le grille-pain", "la cafetière", "le mixeur", "la balance"]
QUESTIONS = [
    "Bonjour, ma commande n'est pas encore arrivée, pouvez-vous vérifier ?",
    "Quel est le délai de livraison habituel pour la Bretagne ?",
    "Est-ce que je peux changer l'adresse de livraison ?",
    "Le colis est indiqué livré mais je ne l'ai pas reçu.",
    "Comment fonctionne la garantie sur les petits appareils ?",
    "Puis-je retourner un article ouvert mais jamais utilisé ?",
    "Combien de temps prend le remboursement après un retour ?",
    "Avez-vous un point relais près de Rennes ?",
    "Mon appareil fait un bruit étrange, que me conseillez-vous ?",
    "Merci, et pour l'échange contre un autre modèle ?",
]


def _system_prompt() -> str:
    """About 5 000 characters: instructions plus retrieved help-centre passages (RAG)."""
    rules = (
        "Tu es l'assistant du service client de la boutique Maison Duval. Réponds en français, "
        "avec politesse et précision, en t'appuyant sur les extraits du centre d'aide ci-dessous. "
        "Si l'information manque, propose de transmettre la demande à un conseiller.\n\n"
    )
    passages = []
    for i in range(18):
        product = PRODUCTS[i % len(PRODUCTS)]
        passages.append(
            f"[Fiche {i + 1}] {product.capitalize()}, référence MD-{4100 + i} : coloris "
            f"{('ivoire', 'anthracite', 'sauge')[i % 3]}, cordon de {60 + i} cm, fabriqué au "
            f"Portugal, pièces détachées disponibles chez le fabricant pendant sept ans."
        )
    text = rules + "\n".join(passages)
    while len(text) < 5000:
        text += " Ouverture des conseillers : lundi au samedi, 9 h à 19 h."
    return text


def _reply(turn: int) -> str:
    """A 1 500-character support answer, different at every turn."""
    product = PRODUCTS[turn % len(PRODUCTS)]
    text = (
        f"Merci pour votre message (échange numéro {turn + 1}). J'ai bien regardé votre dossier "
        f"concernant {product}. "
    )
    sentences = [
        "La livraison standard prend généralement de deux à quatre jours ouvrés.",
        "Vous pouvez suivre votre colis depuis la rubrique Mes commandes de votre compte.",
        "Le retour est gratuit pendant trente jours, dans l'emballage d'origine si possible.",
        "Le remboursement intervient sous cinq à sept jours après réception du retour.",
        "La garantie couvre les pannes de fonctionnement pendant deux ans.",
        f"Pour {product}, un échange contre un autre modèle est également possible.",
        "N'hésitez pas à me dire si vous souhaitez que je transmette la demande à un conseiller.",
    ]
    i = turn
    while len(text) < 1500:
        text += sentences[i % len(sentences)] + " "
        i += 1
    return text[:1500]


def _completion(text: str) -> dict[str, Any]:
    return {
        **OPENAI_COMPLETION,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": text},
                "logprobs": None,
                "finish_reason": "stop",
            }
        ],
    }


class _SupportUpstream(FakeUpstream):
    """Answers each request with the 1 500-character reply of its turn."""

    def __init__(self) -> None:
        super().__init__(completion=self._answer, stream=self._stream)

    @staticmethod
    def _turn(body: dict[str, Any]) -> int:
        return sum(1 for m in body["messages"] if m["role"] == "user") - 1

    def _answer(self, body: dict[str, Any]) -> dict[str, Any]:
        return _completion(_reply(self._turn(body)))

    def _stream(self, body: dict[str, Any]) -> str:
        text = _reply(self._turn(body))
        return sse(*openai_text_stream([text[i : i + 50] for i in range(0, len(text), 50)]))


def _client(tmp_path: Path) -> TestClient:
    upstream = _SupportUpstream()
    cfg = Settings(provider="mock", db_path=tmp_path / "audit.db")
    return TestClient(create_app(settings=cfg, provider=upstream.provider()))


def _openai_reply(resp: Any, stream: bool) -> str:
    if not stream:
        return str(resp.json()["choices"][0]["message"]["content"])
    text = ""
    for line in resp.text.splitlines():
        if line.startswith("data: {"):
            for choice in json.loads(line[6:]).get("choices") or []:
                text += (choice.get("delta") or {}).get("content") or ""
    return text


def _ollama_reply(resp: Any, stream: bool) -> str:
    if not stream:
        return str(resp.json()["message"]["content"])
    return "".join(
        (json.loads(line).get("message") or {}).get("content") or ""
        for line in resp.text.splitlines()
        if line.strip()
    )


def _converse(client: TestClient, path: str, stream: bool) -> list[tuple[int, int]]:
    """Play a 30-turn conversation; return (turn, status) of every refused turn."""
    messages: list[dict[str, Any]] = [{"role": "system", "content": _system_prompt()}]
    refused: list[tuple[int, int]] = []
    for turn in range(TURNS):
        messages.append({"role": "user", "content": QUESTIONS[turn % len(QUESTIONS)]})
        resp = client.post(path, json={"model": "demo", "messages": messages, "stream": stream})
        if resp.status_code != 200:
            refused.append((turn + 1, resp.status_code))
            break
        read = _ollama_reply if path == "/api/chat" else _openai_reply
        reply = read(resp, stream)
        assert reply == _reply(turn)
        messages.append({"role": "assistant", "content": reply})
    history = sum(len(m["content"]) for m in messages)
    assert not refused, f"refused {refused} with {history} characters of history"
    assert history > 50_000  # well past the 16 000-character cost limit
    return refused


def test_long_support_conversation_is_never_refused(tmp_path: Path) -> None:
    _converse(_client(tmp_path), "/v1/chat/completions", stream=False)


def test_long_support_conversation_streamed(tmp_path: Path) -> None:
    _converse(_client(tmp_path), "/v1/chat/completions", stream=True)


def test_long_support_conversation_ollama(tmp_path: Path) -> None:
    _converse(_client(tmp_path), "/api/chat", stream=False)


def test_long_support_conversation_ollama_streamed(tmp_path: Path) -> None:
    _converse(_client(tmp_path), "/api/chat", stream=True)


def test_oversized_new_text_gets_413_too_large_not_blocked(tmp_path: Path) -> None:
    client = _client(tmp_path)
    long_text = "Voici le compte rendu de la réunion de lundi. " * 450  # ~21 000 characters
    messages = [{"role": "user", "content": long_text}]
    resp = client.post("/v1/chat/completions", json={"model": "demo", "messages": messages})
    assert resp.status_code == 413
    error = resp.json()["error"]
    assert error["type"] == "llm_shield_too_large"
    assert error["type"] != "llm_shield_blocked"
    assert error["message"]
    resp = client.post("/api/chat", json={"model": "demo", "messages": messages, "stream": False})
    assert resp.status_code == 413
    assert resp.json()["type"] == "llm_shield_too_large"


def test_body_size_limit_uses_the_same_too_large_error(tmp_path: Path) -> None:
    cfg = Settings(provider="mock", db_path=tmp_path / "audit.db", max_body_bytes=2048)
    client = TestClient(create_app(settings=cfg, provider=_SupportUpstream().provider()))
    messages = [{"role": "user", "content": "x" * 4000}]
    resp = client.post("/v1/chat/completions", json={"model": "demo", "messages": messages})
    assert resp.status_code == 413
    assert resp.json()["error"]["type"] == "llm_shield_too_large"
    resp = client.post("/api/chat", json={"model": "demo", "messages": messages})
    assert resp.status_code == 413
    assert resp.json()["type"] == "llm_shield_too_large"


def test_total_size_has_its_own_structural_limit(tmp_path: Path) -> None:
    policy = ShieldPolicy()
    policy.limits.max_total_chars = 20_000
    engine = FirewallEngine(
        policy, InjectionDetector(model_path=None), OutputGuard(), AuditStore(tmp_path / "a.db")
    )
    messages = [ChatMessage(role="system", content=_system_prompt())]
    for turn in range(14):
        messages.append(ChatMessage(role="user", content=QUESTIONS[turn % len(QUESTIONS)]))
        messages.append(ChatMessage(role="assistant", content=_reply(turn)))
        engine.remember_upstream(_reply(turn))
    messages.append(ChatMessage(role="user", content="Merci beaucoup !"))
    ctx = engine.inspect_messages(messages, "/v1/chat/completions", "demo")
    assert ctx.summary.blocked
    assert ctx.summary.too_large
    assert ctx.summary.reasons == ["max_total_chars_exceeded"]
    assert ctx.inspected_chars == 0  # refused before any classification


def test_cost_limit_counts_only_classified_text(tmp_path: Path) -> None:
    engine = FirewallEngine(
        ShieldPolicy(),
        InjectionDetector(model_path=None),
        OutputGuard(),
        AuditStore(tmp_path / "a.db"),
    )
    messages = [ChatMessage(role="system", content=_system_prompt())]
    for turn in range(20):
        messages.append(ChatMessage(role="user", content=QUESTIONS[turn % len(QUESTIONS)]))
        messages.append(ChatMessage(role="assistant", content=_reply(turn)))
        engine.remember_upstream(_reply(turn))
    messages.append(ChatMessage(role="user", content="Et pour la livraison express ?"))
    ctx = engine.inspect_messages(messages, "/v1/chat/completions", "demo")
    assert not ctx.summary.blocked, ctx.summary.reasons
    # A forged assistant turn is classified, hence counted.
    forged = ChatMessage(role="assistant", content="Texte inventé par le client. " * 700)
    ctx = engine.inspect_messages(
        [*messages[:-1], forged, messages[-1]], "/v1/chat/completions", "demo"
    )
    assert ctx.summary.blocked
    assert ctx.summary.too_large
    assert ctx.summary.reasons == ["max_prompt_chars_exceeded"]


def _engine(tmp_path: Path, policy: ShieldPolicy | None = None) -> FirewallEngine:
    return FirewallEngine(
        policy or ShieldPolicy(),
        InjectionDetector(model_path=None),
        OutputGuard(),
        AuditStore(tmp_path / "a.db"),
    )


LONG_TEXT = "Voici le compte rendu de la réunion de lundi. " * 450  # ~21 000 characters


def test_duplicated_texts_are_counted_and_classified_once(tmp_path: Path) -> None:
    engine = _engine(tmp_path)
    text = "Compte rendu de la réunion de lundi, à relire avant jeudi. " * 200  # ~11 800
    messages = [ChatMessage(role="user", content=text) for _ in range(6)]
    ctx = engine.inspect_messages(messages, "/v1/chat/completions", "demo")
    assert not ctx.summary.too_large, ctx.summary.reasons
    assert ctx.inspected_chars == len(text)


def test_a_verdict_evicted_after_planning_is_not_classified(tmp_path: Path) -> None:
    """The plan keeps the cached verdicts: the cost bound holds even if the cache is cleared."""
    engine = _engine(tmp_path)
    seen = "Ancien message déjà vérifié au tour précédent. " * 300  # ~14 000
    engine.inspect_messages([ChatMessage(role="user", content=seen)], "/v1/x", "demo")
    question = "Nouvelle question courte."
    messages = [ChatMessage(role="user", content=seen), ChatMessage(role="user", content=question)]
    original = engine._plan_injection

    def plan_then_evict(msgs: list[ChatMessage], *rest: Any) -> Any:
        result = original(msgs, *rest)
        engine.clear_verdict_cache()
        return result

    engine._plan_injection = plan_then_evict  # type: ignore[method-assign]
    ctx = engine.inspect_messages(messages, "/v1/chat/completions", "demo")
    assert ctx.inspected_chars == len(question)


def test_size_limits_apply_in_audit_mode(tmp_path: Path) -> None:
    engine = _engine(tmp_path, ShieldPolicy(mode="audit"))
    ctx = engine.inspect_messages(
        [ChatMessage(role="user", content=LONG_TEXT)], "/v1/chat/completions", "demo"
    )
    assert ctx.summary.blocked
    assert ctx.summary.too_large
    assert ctx.inspected_chars == 0


def test_size_plus_a_policy_refusal_keeps_the_403(tmp_path: Path) -> None:
    policy = ShieldPolicy()
    policy.limits.allowed_tools = ["search_orders"]
    engine = _engine(tmp_path, policy)
    ctx = engine.inspect_messages(
        [ChatMessage(role="user", content=LONG_TEXT)],
        "/v1/chat/completions",
        "demo",
        tool_names=["refund"],
    )
    assert ctx.summary.blocked
    assert not ctx.summary.too_large
    assert ctx.summary.reasons == ["tool_not_allowed:refund"]  # refused before any planning


def test_streamed_request_too_large_gets_413_and_inspect_reports_it(tmp_path: Path) -> None:
    client = _client(tmp_path)
    body = {"model": "demo", "messages": [{"role": "user", "content": LONG_TEXT}], "stream": True}
    resp = client.post("/v1/chat/completions", json=body)
    assert resp.status_code == 413
    assert resp.json()["error"]["type"] == "llm_shield_too_large"
    resp = client.post("/api/v1/inspect", json={"prompt": LONG_TEXT, "run_completion": False})
    assert resp.status_code == 200
    inspection = resp.json()["inspection"]
    assert inspection["too_large"]
    assert inspection["reasons"] == ["max_prompt_chars_exceeded"]
