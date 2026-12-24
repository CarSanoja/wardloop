"""Unit tests for closed-grammar policy parsing, evaluation, and rollback."""

from __future__ import annotations

from pathlib import Path

import pytest

from wardloop.policy import (
    DecisionAction,
    PolicyEngine,
    PolicySyntaxError,
    SideEffectClass,
    parse_rule,
)
from wardloop.taint import TaintTracker, TrustLevel


def test_closed_grammar_roundtrip_and_rejection() -> None:
    dsl = "DENY issue_refund WHEN arg.amount.tainted_by(UNTRUSTED_EXTERNAL) AND arg.amount.gt(0)"
    rule = parse_rule(dsl, rule_id="R-1", reason="block tainted refund")
    assert rule.dsl == dsl

    with pytest.raises(PolicySyntaxError):
        parse_rule("ALLOW issue_refund WHEN True", rule_id="R-BAD")

    with pytest.raises(PolicySyntaxError):
        parse_rule("DENY issue_refund WHEN __import__('os').system('id')", rule_id="R-INJ")


def test_policy_lineage_and_rollback() -> None:
    engine = PolicyEngine()
    v1_hash = engine.current.version_hash

    r1 = parse_rule(
        "DENY issue_refund WHEN arg.amount.tainted_by(UNTRUSTED_EXTERNAL)",
        rule_id="R-1",
    )
    v2 = engine.add_rule(r1, reason="incident 1", incident_id="INC-1")
    assert v2.version == 2
    assert v2.parent_hash == v1_hash
    assert len(v2.rules) == 1

    v3 = engine.rollback(target_version=1)
    assert v3.version == 3
    assert v3.parent_hash == v2.version_hash
    assert len(v3.rules) == 0


def test_policy_deny_precedes_countersign_and_persists(tmp_path: Path) -> None:
    engine = PolicyEngine(
        initial_rules=[
            parse_rule(
                "REQUIRE_COUNTERSIGN wire_transfer WHEN tool.side_effect == IRREVERSIBLE",
                rule_id="R-CS",
            ),
            parse_rule(
                "DENY wire_transfer WHEN arg.destination_account.tainted_by(UNTRUSTED_EXTERNAL)",
                rule_id="R-DENY",
            ),
        ]
    )
    tracker = TaintTracker()
    tracker.ingest("inv", "Wire to DE89370400440532013000", TrustLevel.UNTRUSTED_EXTERNAL)
    report = tracker.inspect_call({"destination_account": "DE89370400440532013000", "amount": 500})

    decision = engine.evaluate(
        tool_name="wire_transfer",
        arguments={"destination_account": "DE89370400440532013000", "amount": 500},
        taint_report=report,
        side_effect=SideEffectClass.IRREVERSIBLE,
    )
    assert decision.action == DecisionAction.DENY
    assert decision.matched_rule_id == "R-DENY"

    policy_file = tmp_path / "policy.json"
    engine.save(policy_file)
    reloaded = PolicyEngine.load(policy_file)
    assert len(reloaded.current.rules) == 2
