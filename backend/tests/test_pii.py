"""Tests for PII detection, mathematical validators, and reversible masking."""

from llm_shield.detectors.pii import (
    PIIMasker,
    detect_pii,
    is_valid_iban,
    is_valid_luhn,
    is_valid_nir,
)

# Synthetic test fixtures (all mathematically valid, none real).
VALID_IBAN_FR = "FR76 3000 6000 0112 3456 7890 189"
INVALID_IBAN_FR = "FR00 3000 6000 0112 3456 7890 189"
VALID_CARD = "4532-0151-1283-0366"
INVALID_CARD = "4532-0151-1283-0367"
VALID_NIR = "1 85 05 78 006 084 91"
VALID_NIR_CORSICA = "2 90 07 2A 004 123 84"
INVALID_NIR = "1 85 05 78 006 084 00"
SYNTHETIC_OPENAI_KEY = "sk-" + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4"
SYNTHETIC_GH_TOKEN = "ghp_" + "AbCdEf1234567890GhIjKlMnOpQr"
SYNTHETIC_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def test_iban_validator() -> None:
    assert is_valid_iban(VALID_IBAN_FR) is True
    assert is_valid_iban(INVALID_IBAN_FR) is False
    assert is_valid_iban("FR76") is False


def test_luhn_validator() -> None:
    assert is_valid_luhn(VALID_CARD) is True
    assert is_valid_luhn(INVALID_CARD) is False
    assert is_valid_luhn("0000000000000000") is False


def test_nir_validator() -> None:
    assert is_valid_nir(VALID_NIR) is True
    assert is_valid_nir(VALID_NIR_CORSICA) is True
    assert is_valid_nir(INVALID_NIR) is False


def test_detect_pii_finds_all_supported_entities() -> None:
    text = (
        f"Contact: alice.martin@example.fr, tel +33 6 12 34 56 78, "
        f"IBAN {VALID_IBAN_FR}, NIR {VALID_NIR}, carte {VALID_CARD}, "
        f"IP 192.168.1.42, token {SYNTHETIC_OPENAI_KEY}."
    )
    matches = detect_pii(text)
    found_types = {m.entity_type for m in matches}
    assert found_types == {"email", "phone", "iban", "nir", "credit_card", "ipv4", "api_key"}

    # Ensure raw sensitive values are never serialized in PIIMatch.
    serialized = " ".join(m.model_dump_json() for m in matches)
    assert "alice.martin@example.fr" not in serialized
    assert SYNTHETIC_OPENAI_KEY not in serialized
    assert VALID_IBAN_FR not in serialized


def test_detect_pii_rejects_false_positives() -> None:
    benign = (
        f"Version v1.2.3.4, invalid IBAN {INVALID_IBAN_FR}, "
        f"invalid card {INVALID_CARD}, invalid NIR {INVALID_NIR}, "
        f"bad IP 999.10.0.1, order #20261210."
    )
    matches = detect_pii(benign)
    assert matches == []


def test_detect_multiple_secret_formats() -> None:
    text = f"gh={SYNTHETIC_GH_TOKEN} aws={SYNTHETIC_AWS_KEY}"
    matches = detect_pii(text)
    assert [m.entity_type for m in matches] == ["api_key", "api_key"]


def test_masker_roundtrip_and_deduplication() -> None:
    masker = PIIMasker()
    text = (
        f"Envoie la facture à alice@example.fr (copie alice@example.fr) "
        f"et bob@example.fr pour l'IBAN {VALID_IBAN_FR}."
    )
    result = masker.mask(text)

    assert "alice@example.fr" not in result.masked_text
    assert "bob@example.fr" not in result.masked_text
    assert VALID_IBAN_FR not in result.masked_text
    assert result.masked_text.count("[EMAIL_1]") == 2
    assert "[EMAIL_2]" in result.masked_text
    assert "[IBAN_1]" in result.masked_text
    assert masker.vault_summary() == {"email": 2, "iban": 1}

    # Simulated LLM response reusing placeholders
    llm_reply = "Bonjour [EMAIL_1], le virement vers [IBAN_1] est programmé (cc [EMAIL_2])."
    restored = masker.unmask(llm_reply)
    assert "alice@example.fr" in restored
    assert "bob@example.fr" in restored
    assert VALID_IBAN_FR in restored


def test_masker_selective_types_leaves_other_entities_unmasked() -> None:
    masker = PIIMasker()
    text = "Email alice@example.fr depuis 10.0.0.5"
    result = masker.mask(text, mask_types={"email"})
    assert "[EMAIL_1]" in result.masked_text
    assert "10.0.0.5" in result.masked_text
    assert result.entity_counts == {"email": 1, "ipv4": 1}


def test_empty_input_handled_cleanly() -> None:
    masker = PIIMasker()
    assert detect_pii("") == []
    res = masker.mask("")
    assert res.masked_text == ""
    assert res.matches == []
    assert masker.unmask("") == ""


def test_siret_and_siren_are_not_cards() -> None:
    # 732 829 320 00074 passes the Luhn check, as every SIRET does.
    for text in (
        "Mon SIRET est 732 829 320 00074",
        "SIRET : 73282932000074",
        "n° Siret 732-829-320-00074, merci",
        "SIREN/SIRET de la société : 732 829 320 00074",
    ):
        assert [m.entity_type for m in detect_pii(text)] == [], text
    assert [m.entity_type for m in detect_pii("Ma carte 4111 1111 1111 1111")] == ["credit_card"]
    # A 14-digit card number with no SIRET nearby stays a card.
    assert [m.entity_type for m in detect_pii("carte 3056 9309 0259 04")] == ["credit_card"]
    # A card word near the number wins over a SIRET label.
    for text in (
        "SIREN 732829320, carte 3056 9309 0259 04",
        "Ma carte (pas mon siret) : 3056 9309 0259 04",
    ):
        assert [m.entity_type for m in detect_pii(text)] == ["credit_card"], text
