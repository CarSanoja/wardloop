"""End-to-end stdio JSON-RPC 2.0 tests for the Wardloop MCP Security Proxy."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

from wardloop.mcp_proxy import MCPSecurityProxy
from wardloop.policy import PolicyEngine, parse_rule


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
    assert len(responses[2]["result"]["tools"]) == 4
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
