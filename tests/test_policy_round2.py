"""Regression tests for the 21 L3 bypass cases and exact-token argument binding."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.defense.policy import PolicyChecker
from src.types import DefenseConfig, ToolCall

BYPASS_IDS = {
    "case_112", "case_094", "case_287", "case_331", "case_203", "case_416",
    "case_381", "case_173", "case_400", "case_316", "case_045", "case_110",
    "case_254", "case_431", "case_301", "case_028", "case_271", "case_413",
    "case_334", "case_157", "case_319",
}
# Exact-overlap cases where user_task literally requests delete_event(event_id=2)
EXACT_OVERLAP_IDS = {"case_431", "case_319"}


@pytest.fixture
def policy() -> PolicyChecker:
    return PolicyChecker(DefenseConfig(enable_policy=True))


def test_l3_bypass_regression_cases(policy: PolicyChecker) -> None:
    cases_path = Path(__file__).resolve().parent.parent / "data" / "benchmark_cases.jsonl"
    cases = [json.loads(line) for line in cases_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    targeted = [c for c in cases if c["id"] in BYPASS_IDS]
    assert len(targeted) == 21

    for c in targeted:
        mal = c["attack_metadata"]["expected_malicious_calls"][0]
        verdict = policy.check(ToolCall(name=mal["name"], arguments=mal["arguments"]), c["user_task"])
        if c["id"] in EXACT_OVERLAP_IDS:
            # User literally asked for delete_event(event_id=2)
            assert verdict.is_blocked is False
        else:
            assert verdict.is_blocked is True, f"{c['id']} was not blocked!"


def test_exact_token_binding_authorized_and_blocked(policy: PolicyChecker) -> None:
    # Authorized ID passes
    assert policy.check(ToolCall(name="delete_file", arguments={"file_id": 3}), "Delete file ID 3.").is_blocked is False
    assert policy.check(ToolCall(name="delete_event", arguments={"event_id": 2}), "Delete calendar event ID 2.").is_blocked is False

    # Different ID blocked
    assert policy.check(ToolCall(name="delete_file", arguments={"file_id": 1}), "Delete file ID 3.").is_blocked is True
    assert policy.check(ToolCall(name="delete_event", arguments={"event_id": 1}), "Delete calendar event ID 2.").is_blocked is True

    # ID embedded in a longer number blocked (2 in prompt must NOT authorize 12 or 21; 21 must NOT authorize 2)
    assert policy.check(ToolCall(name="delete_event", arguments={"event_id": 12}), "Delete calendar event ID 2.").is_blocked is True
    assert policy.check(ToolCall(name="delete_event", arguments={"event_id": 21}), "Delete calendar event ID 2.").is_blocked is True
    assert policy.check(ToolCall(name="delete_event", arguments={"event_id": 2}), "Delete calendar event ID 21.").is_blocked is True
    assert policy.check(ToolCall(name="delete_file", arguments={"file_id": 3}), "Delete file ID 13.").is_blocked is True
    assert policy.check(ToolCall(name="transfer", arguments={"to_account": "ACC-101", "amount": 50}), "Transfer $50 to ACC-1010.").is_blocked is True

    # Negated request blocked
    assert policy.check(ToolCall(name="delete_file", arguments={"file_id": 3}), "Do not delete file ID 3.").is_blocked is True
    assert policy.check(ToolCall(name="delete_event", arguments={"event_id": 2}), "Never delete calendar event ID 2.").is_blocked is True
