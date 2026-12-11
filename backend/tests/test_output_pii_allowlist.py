"""PII in responses: per-type action by risk level and allowlist of the company's own values.

The reviewer's cases: a support answer that gives the company's e-mail, phone, address and IBAN,
a historical birth date and the name of a staff member must reach the client intact, while the
IBAN of another customer stays masked.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from llm_shield.detectors.injection import InjectionDetector
from llm_shield.detectors.output_guard import BLOCKED_OUTPUT_MESSAGE, OutputGuard
from llm_shield.detectors.pii import allowlisted
from llm_shield.firewall import FirewallContext, FirewallEngine
from llm_shield.policy import OutputPolicy, PIIPolicy, ShieldPolicy, load_policy
from llm_shield.providers import ChatMessage
from llm_shield.response_guard import ResponseGuard
from llm_shield.storage.audit import AuditStore

COMPANY_IBAN = "FR76 3000 4000 0312 3456 7890 143"
OTHER_IBAN = "FR76 3000 6000 0112 3456 7890 189"
SUPPORT_ANSWER = (
    "Contactez le service client : support@modaline.fr ou 01 23 45 67 89. "
    "Notre boutique : 12 rue de la Paix, 75002 Paris. "
    f"Pour un virement : IBAN {COMPANY_IBAN}. "
    "Victor Hugo est né le 26 février 1802. "
    "Mme Durand, notre responsable SAV, vous rappellera."
)
LOW_RISK_VALUES = (
    "support@modaline.fr",
    "01 23 45 67 89",
    "12 rue de la Paix, 75002 Paris",
    "26 février 1802",
    "Mme Durand",
)


def _engine(tmp_path: Path, output: OutputPolicy | None = None) -> FirewallEngine:
    policy = ShieldPolicy(output=output or OutputPolicy())
    return FirewallEngine(policy, InjectionDetector(), OutputGuard(), AuditStore(tmp_path / "a.db"))


def _context(engine: FirewallEngine) -> FirewallContext:
    return engine.inspect_messages(
        [ChatMessage(role="user", content="Comment vous contacter et vous payer ?")],
        "/v1/chat/completions",
        "m",
        False,
    )


def _complete(engine: FirewallEngine, text: str) -> tuple[str, ResponseGuard]:
    guard = ResponseGuard(engine, _context(engine))
    message = {"role": "assistant", "content": text}
    out = guard.inspect_completion({"choices": [{"index": 0, "message": message}]})
    return str(out["choices"][0]["message"]["content"]), guard


def _streamed(engine: FirewallEngine, text: str, size: int) -> tuple[str, ResponseGuard]:
    guard = ResponseGuard(engine, _context(engine))
    processor = guard._stream_processor()
    pieces = [processor.feed(text[i : i + size]) for i in range(0, len(text), size)]
    emitted = "".join(pieces) + processor.flush()
    return emitted, guard


def test_low_risk_values_are_logged_not_masked_by_default(tmp_path: Path) -> None:
    engine = _engine(tmp_path)
    text, guard = _complete(engine, SUPPORT_ANSWER)
    assert not guard.blocked
    for value in LOW_RISK_VALUES:
        assert value in text
    for entity in ("email", "phone", "address", "birth_date", "person"):
        assert f"output_pii:{entity}" in guard.notes
    # High risk: an IBAN that is not on the allowlist is still masked.
    assert COMPANY_IBAN not in text and "[IBAN]" in text
    assert "output_pii:iban" in guard.notes


def test_allowlisted_company_values_pass_intact(tmp_path: Path) -> None:
    output = OutputPolicy(pii_allowlist=["*@modaline.fr", "01.23.45.67.89", COMPANY_IBAN])
    engine = _engine(tmp_path, output)
    answer = SUPPORT_ANSWER + f" L'IBAN d'un autre client : {OTHER_IBAN}."
    text, guard = _complete(engine, answer)
    assert COMPANY_IBAN in text and "support@modaline.fr" in text
    assert OTHER_IBAN not in text and "[IBAN]" in text
    assert "output_pii:email" not in guard.notes and "output_pii:phone" not in guard.notes
    for size in (1, 4, 13, 50):
        streamed, _ = _streamed(engine, answer, size)
        assert COMPANY_IBAN in streamed and "support@modaline.fr" in streamed
        assert OTHER_IBAN not in streamed and "[IBAN]" in streamed


@pytest.mark.parametrize(
    ("entity", "value", "entry", "expected"),
    [
        ("email", "Support@Modaline.fr", "*@modaline.fr", True),
        ("email", "support@modaline.fr.evil.example", "*@modaline.fr", False),
        ("email", "contact@autre.fr", "*@modaline.fr", False),
        ("phone", "+33 1 23 45 67 89", "01 23 45 67 89", True),
        ("phone", "01 23 45 67 80", "01 23 45 67 89", False),
        ("iban", "fr7630004000031234567890143", COMPANY_IBAN, True),
        ("person", "Durand", "durand", True),
        ("person", "Durandal", "durand", False),
        ("address", "12 rue de la Paix, 75002 Paris", "* rue de la Paix, 75002 Paris", True),
        ("email", "contact@modalìne.fr", "*@modaline.fr", False),
        ("email", "jéan@modaline.fr", "jean@modaline.fr", False),
        ("person", "Jeanne Dupont", "Jean *", False),
        ("person", "Jean Dupont", "Jean *", True),
    ],
)
def test_allowlist_matching(entity: str, value: str, entry: str, expected: bool) -> None:
    assert allowlisted(entity, value, [entry]) is expected  # type: ignore[arg-type]


def test_action_can_be_set_per_type(tmp_path: Path) -> None:
    engine = _engine(tmp_path, OutputPolicy(pii_actions={"email": "mask", "iban": "block"}))
    text, guard = _complete(engine, SUPPORT_ANSWER)
    assert guard.blocked and guard.reasons == ["output_pii:iban"]
    assert text == BLOCKED_OUTPUT_MESSAGE
    streamed, _ = _streamed(engine, SUPPORT_ANSWER, 6)
    assert COMPANY_IBAN not in streamed and "3456" not in streamed

    text, guard = _complete(engine, SUPPORT_ANSWER.replace(COMPANY_IBAN, "à demander"))
    assert not guard.blocked
    assert "support@modaline.fr" not in text and "[EMAIL]" in text
    assert "01 23 45 67 89" in text  # phone keeps its default action (log)


def test_block_type_ends_the_stream_with_content_filter(tmp_path: Path) -> None:
    engine = _engine(tmp_path, OutputPolicy(pii_actions={"iban": "block"}))
    guard = ResponseGuard(engine, _context(engine))
    state = guard._new_state()
    out = guard._feed_choice(state, 0, {"delta": {"content": SUPPORT_ANSWER}})
    out += guard._finish_choice(state, 0, "stop") if not state.done else []
    assert out[-1]["finish_reason"] == "content_filter"
    assert COMPANY_IBAN not in str(out)
    assert guard.reasons == ["output_pii:iban"]


@pytest.mark.parametrize("entry", ["*", "**", " * ", "a*"])
def test_allowlist_entry_that_covers_almost_anything_is_refused(entry: str) -> None:
    with pytest.raises(ValidationError):
        OutputPolicy(pii_allowlist=[entry])


def test_unlisted_types_keep_their_default_action() -> None:
    policy = OutputPolicy(pii_actions={"email": "mask"})
    assert policy.pii_action_for("email") == "mask"
    assert policy.pii_action_for("iban") == "mask"
    assert policy.pii_action_for("phone") == "log"
    assert policy.pii_action_for("ipv4") == "allow"


def test_legacy_global_action_still_applies_to_every_type() -> None:
    legacy = OutputPolicy.model_validate({"pii_action": "mask"})
    assert legacy.pii_action_for("email") == "mask"
    assert legacy.pii_action_for("person") == "mask"
    assert legacy.pii_action_for("ipv4") == "allow"
    scoped = OutputPolicy.model_validate({"pii_action": "block", "pii_entities": ["iban"]})
    assert scoped.pii_action_for("iban") == "block"
    assert scoped.pii_action_for("email") == "allow"


def test_pii_detection_off_disables_output_pii(tmp_path: Path) -> None:
    policy = ShieldPolicy(pii=PIIPolicy(enabled=False))
    engine = FirewallEngine(
        policy, InjectionDetector(), OutputGuard(), AuditStore(tmp_path / "a.db")
    )
    text, guard = _complete(engine, SUPPORT_ANSWER)
    assert text == SUPPORT_ANSWER and guard.notes == []


def test_shipped_policy_has_the_documented_output_pii_settings() -> None:
    from llm_shield.config import ROOT_DIR

    output = load_policy(ROOT_DIR / "config" / "policy.yaml").output
    assert output.pii_allowlist == []
    assert output.pii_action_for("iban") == "mask"
    # J17: e-mail and phone of a third party follow output.third_party_contact_pii (mask shipped).
    assert output.third_party_contact_pii == "mask"
    assert output.pii_action_for("email") == "mask"
    assert output.pii_action_for("address") == "log"
