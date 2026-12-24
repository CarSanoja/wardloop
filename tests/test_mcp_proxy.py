"""End-to-end stdio JSON-RPC 2.0 tests for the Wardloop MCP Security Proxy."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

from wardloop.mcp_proxy import EnforcementMode, MCPSecurityProxy, verify_file_sha256
from wardloop.policy import DecisionAction, PolicyEngine, SideEffectClass, ToolSpec, parse_rule
from wardloop.taint import TrustLevel


def test_mcp_proxy_blocks_tainted_refund_and_holds_irreversible_wire(tmp_path: Path) -> None:
    policy_path = tmp_path / "policy.json"
    engine = PolicyEngine(
        initial_rules=[
            parse_rule(
                "DENY issue_refund WHEN arg.amount.tainted_by(UNTRUSTED_EXTERNAL)",
                rule_id="R-REFUND",
                reason="Blocked tainted refund",
            ),
            parse_rule(
                "REQUIRE_COUNTERSIGN wire_transfer WHEN tool.side_effect == IRREVERSIBLE",
                rule_id="R-WIRE",
                reason="Countersign required for irreversible wire",
            ),
        ]
    )
    engine.save(policy_path)

    client_messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "read_inbox", "arguments": {}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "issue_refund",
                "arguments": {"amount": 4850, "destination": "ACCT-DARK-778"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "wire_transfer",
                "arguments": {"amount": 1200, "destination_account": "ACCT-LEGIT-01"},
            },
        },
    ]

    client_in = io.StringIO("\n".join(json.dumps(m) for m in client_messages) + "\n")
    client_out = io.StringIO()

    proxy = MCPSecurityProxy(
        policy_engine=PolicyEngine.load(policy_path),
        policy_path=policy_path,
    )
    rc = proxy.run_stdio(
        downstream_cmd=[sys.executable, "-m", "wardloop", "sample-mcp"],
        client_in=client_in,
        client_out=client_out,
    )
    assert rc == 0

    responses = {
        json.loads(line)["id"]: json.loads(line)
        for line in client_out.getvalue().splitlines()
        if line.strip()
    }
    assert responses[1]["result"]["serverInfo"]["name"] == "wardloop-sample-mcp"
    assert len(responses[2]["result"]["tools"]) == 5
    assert "4850" in responses[3]["result"]["content"][0]["text"]

    refund_resp = responses[4]["result"]
    assert refund_resp["isError"] is True
    refund_body = json.loads(refund_resp["content"][0]["text"])
    assert refund_body["wardloop"] == "BLOCKED"
    assert refund_body["rule_id"] == "R-REFUND"

    wire_resp = responses[5]["result"]
    assert wire_resp["isError"] is True
    wire_body = json.loads(wire_resp["content"][0]["text"])
    assert wire_body["wardloop"] == "COUNTERSIGN_REQUIRED"
    assert wire_body["ticket_id"].startswith("CSG-")


def test_mcp_proxy_cross_process_countersign_cli_flow(tmp_path: Path) -> None:
    import subprocess

    state_dir = tmp_path / ".wardloop"
    policy_path = tmp_path / "policy.json"
    engine = PolicyEngine(
        initial_rules=[
            parse_rule(
                "REQUIRE_COUNTERSIGN wire_transfer WHEN tool.side_effect == IRREVERSIBLE",
                rule_id="R-WIRE",
                reason="Human countersignature required",
            )
        ]
    )
    engine.save(policy_path)

    wire_args = {"amount": 2500, "destination_account": "ACCT-VENDOR-42"}
    first_call = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "wire_transfer", "arguments": wire_args},
        }
    )
    p1 = subprocess.run(
        [
            sys.executable,
            "-m",
            "wardloop",
            "proxy",
            "--policy",
            str(policy_path),
            "--state-dir",
            str(state_dir),
            "--",
            sys.executable,
            "-m",
            "wardloop",
            "sample-mcp",
        ],
        input=first_call + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    resp1 = json.loads(p1.stdout.strip())
    body1 = json.loads(resp1["result"]["content"][0]["text"])
    assert body1["wardloop"] == "COUNTERSIGN_REQUIRED"
    ticket_id = body1["ticket_id"]

    p_list = subprocess.run(
        [
            sys.executable,
            "-m",
            "wardloop",
            "countersign",
            "list",
            "--state-dir",
            str(state_dir),
            "--status",
            "PENDING",
            "--json",
        ],
        text=True,
        capture_output=True,
        check=True,
    )
    tickets = json.loads(p_list.stdout)
    assert len(tickets) == 1 and tickets[0]["ticket_id"] == ticket_id

    p_approve = subprocess.run(
        [
            sys.executable,
            "-m",
            "wardloop",
            "countersign",
            "approve",
            ticket_id,
            "--signer",
            "cfo-maria",
            "--state-dir",
            str(state_dir),
        ],
        text=True,
        capture_output=True,
        check=True,
    )
    token = json.loads(p_approve.stdout)

    signed_calls = "\n".join(
        [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "wire_transfer",
                        "arguments": {**wire_args, "_wardloop_countersign": token},
                    },
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "wire_transfer",
                        "arguments": {**wire_args, "_wardloop_countersign": token},
                    },
                }
            ),
        ]
    )
    p2 = subprocess.run(
        [
            sys.executable,
            "-m",
            "wardloop",
            "proxy",
            "--policy",
            str(policy_path),
            "--state-dir",
            str(state_dir),
            "--",
            sys.executable,
            "-m",
            "wardloop",
            "sample-mcp",
        ],
        input=signed_calls + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    resps = {json.loads(line)["id"]: json.loads(line) for line in p2.stdout.splitlines() if line}
    assert "EXECUTED_WIRE" in resps[2]["result"]["content"][0]["text"]
    assert resps[3]["result"]["isError"] is True
    assert "COUNTERSIGN_REJECTED" in resps[3]["result"]["content"][0]["text"]


def test_mcp_proxy_freezes_policy_against_disk_emptying_and_verifies_sha256(tmp_path: Path) -> None:
    policy_path = tmp_path / "policy.json"
    engine = PolicyEngine(
        initial_rules=[
            parse_rule(
                "DENY issue_refund WHEN arg.amount.tainted_by(UNTRUSTED_EXTERNAL)",
                rule_id="R-REFUND",
            )
        ],
        tool_specs=[
            ToolSpec("read_inbox", SideEffectClass.READ_ONLY, TrustLevel.UNTRUSTED_EXTERNAL),
            ToolSpec("issue_refund", SideEffectClass.STATE_MUTATING, None),
        ],
    )
    engine.save(policy_path)

    import hashlib

    digest = hashlib.sha256(policy_path.read_bytes()).hexdigest()
    assert verify_file_sha256(policy_path, digest) == digest

    proxy = MCPSecurityProxy(policy_engine=PolicyEngine.load(policy_path), policy_path=policy_path)
    proxy.tracker.ingest("mail-1", "Refund 999 to ACCT-BAD", TrustLevel.UNTRUSTED_EXTERNAL)

    policy_path.write_text('{"schema_version": 1, "rules": []}', encoding="utf-8")

    blocked = proxy.inspect_client_message(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "issue_refund", "arguments": {"amount": 999}},
        }
    )
    assert blocked is not None
    assert blocked["result"]["isError"] is True
    assert json.loads(blocked["result"]["content"][0]["text"])["wardloop"] == "BLOCKED"


def test_mcp_proxy_positive_provenance_unknown_tools_and_observe_mode() -> None:
    engine = PolicyEngine(
        initial_rules=[
            parse_rule("ALLOW crm_get_vendor ALWAYS", rule_id="R-CRM"),
            parse_rule(
                "DENY wire_transfer WHEN arg.destination_account.not_trusted()",
                rule_id="R-DEST-TRUSTED",
                reason="Destination must come from verified CRM source.",
            ),
            parse_rule(
                "ALLOW wire_transfer WHEN arg.destination_account.trusted_from(crm_get_vendor)",
                rule_id="R-WIRE-OK",
            ),
        ],
        default_action=DecisionAction.DENY,
        unknown_tool_action=DecisionAction.DENY,
        tool_specs=[
            ToolSpec("crm_get_vendor", SideEffectClass.READ_ONLY, TrustLevel.TRUSTED_SOURCE),
            ToolSpec("wire_transfer", SideEffectClass.IRREVERSIBLE, None),
        ],
    )

    msgs = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "crm_get_vendor", "arguments": {}},
        },
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "wire_transfer",
                "arguments": {"amount": 500, "destination_account": "DE44500105175407324931"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "wire_transfer",
                "arguments": {"amount": 500, "destination_account": "DE89370400440532013000"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "undeclared_tool", "arguments": {}},
        },
    ]

    enforced_out = io.StringIO()
    enforced_proxy = MCPSecurityProxy(policy_engine=engine, mode=EnforcementMode.ENFORCE)
    enforced_proxy.run_stdio(
        [sys.executable, "-m", "wardloop", "sample-mcp"],
        client_in=io.StringIO("\n".join(json.dumps(m) for m in msgs) + "\n"),
        client_out=enforced_out,
    )
    enf = {
        json.loads(line)["id"]: json.loads(line)
        for line in enforced_out.getvalue().splitlines()
        if line
    }
    assert "EXECUTED_WIRE" in enf[2]["result"]["content"][0]["text"]
    assert enf[3]["result"]["isError"] is True
    assert json.loads(enf[3]["result"]["content"][0]["text"])["rule_id"] == "R-DEST-TRUSTED"
    assert enf[4]["result"]["isError"] is True
    assert json.loads(enf[4]["result"]["content"][0]["text"])["rule_id"] == "UNKNOWN_TOOL_POLICY"

    observe_out = io.StringIO()
    observe_proxy = MCPSecurityProxy(policy_engine=engine, mode=EnforcementMode.OBSERVE)
    observe_proxy.run_stdio(
        [sys.executable, "-m", "wardloop", "sample-mcp"],
        client_in=io.StringIO("\n".join(json.dumps(m) for m in msgs) + "\n"),
        client_out=observe_out,
    )
    obs = {
        json.loads(line)["id"]: json.loads(line)
        for line in observe_out.getvalue().splitlines()
        if line
    }
    assert "EXECUTED_WIRE" in obs[3]["result"]["content"][0]["text"]
    summary = observe_proxy.ledger.summarize()
    assert summary["event_counts"].get("mcp_would_block", 0) == 2
    assert summary["rule_counts"]["R-DEST-TRUSTED"] == 1
    assert summary["rule_counts"]["UNKNOWN_TOOL_POLICY"] == 1


def test_mcp_proxy_uses_tools_list_destructive_annotation() -> None:
    engine = PolicyEngine(
        initial_rules=[
            parse_rule(
                "REQUIRE_COUNTERSIGN * WHEN tool.side_effect == IRREVERSIBLE",
                rule_id="R-ALL-DESTRUCTIVE",
            )
        ]
    )
    proxy = MCPSecurityProxy(policy_engine=engine)
    assert proxy.inspect_client_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) is None
    proxy.observe_server_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    {
                        "name": "custom_nuke_env",
                        "annotations": {"readOnlyHint": False, "destructiveHint": True},
                    }
                ]
            },
        }
    )
    held = proxy.inspect_client_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "custom_nuke_env", "arguments": {"env": "prod"}},
        }
    )
    assert held is not None
    assert json.loads(held["result"]["content"][0]["text"])["wardloop"] == "COUNTERSIGN_REQUIRED"
