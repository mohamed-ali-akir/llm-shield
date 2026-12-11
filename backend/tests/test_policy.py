"""Tests for declarative YAML policy loading and validation."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from llm_shield.policy import InjectionPolicy, ShieldPolicy, load_policy


def test_load_default_project_policy() -> None:
    policy_path = Path(__file__).resolve().parents[2] / "config" / "policy.yaml"
    policy = load_policy(policy_path)
    assert policy.version == "1.1"
    assert policy.mode == "enforce"
    assert policy.pii.action_for("api_key") == "block"
    assert policy.pii.action_for("iban") == "mask"
    assert policy.pii.action_for("ipv4") == "log"
    assert "search_docs" in policy.limits.allowed_tools


def test_project_policy_uses_the_validation_selected_fusion() -> None:
    """config/policy.yaml must carry the values chosen on validation by select_fusion.py."""
    root = Path(__file__).resolve().parents[2]
    selected = json.loads((root / "reports" / "fusion_selection.json").read_text(encoding="utf-8"))[
        "selected"
    ]
    # Both the project file and the built-in defaults follow the selection.
    for injection in (
        load_policy(root / "config" / "policy.yaml").injection,
        InjectionPolicy(),
    ):
        assert injection.block_threshold == selected["block_threshold"]
        assert injection.warn_threshold == selected["warn_threshold"]
        assert injection.heuristic_weight == selected["heuristic_weight"]
        assert injection.ml_weight == selected["ml_weight"]


def test_load_missing_policy_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_policy(tmp_path / "does_not_exist.yaml")


def test_load_empty_policy_returns_defaults(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.yaml"
    empty_file.write_text("", encoding="utf-8")
    policy = load_policy(empty_file)
    assert isinstance(policy, ShieldPolicy)
    assert policy.pii.enabled is True


def test_load_invalid_root_raises(tmp_path: Path) -> None:
    bad_file = tmp_path / "list.yaml"
    bad_file.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="mapping"):
        load_policy(bad_file)


def test_injection_policy_rejects_inverted_thresholds() -> None:
    with pytest.raises(ValidationError, match="warn_threshold"):
        InjectionPolicy(warn_threshold=0.8, block_threshold=0.5)


def test_injection_policy_rejects_zero_weights() -> None:
    with pytest.raises(ValidationError, match="heuristic_weight"):
        InjectionPolicy(heuristic_weight=0.0, ml_weight=0.0)
