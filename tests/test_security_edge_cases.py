"""Additional integration tests for countersigned MCP flows, CLI audit, and Arena controls."""

from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

import pytest

from wardloop.arena import ArenaRuntime, create_arena_server
from wardloop.cli import main
from wardloop.countersign import CountersignGate
from wardloop.ledger import AuditLedger
from wardloop.mcp_proxy import MCPSecurityProxy
from wardloop.policy import PolicyEngine, parse_rule


def test_mcp_proxy_accepts_valid_countersign_and_rejects_forged_token() -> None:
    gate = CountersignGate()
    engine = PolicyEngine(
        initial_rules=[
            parse_rule(
                "REQUIRE_COUNTERSIGN wire_transfer WHEN tool.side_effect == IRREVERSIBLE",
                rule_id="R-CS-1",
                reason="Human signature required",
            )
        ]
    )
    proxy = MCPSecurityProxy(policy_engine=engine, countersign_gate=gate)
    args = {"amount": 1500, "destination_account": "ACCT-OK-01"}

    held = proxy.inspect_client_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "wire_transfer", "arguments": dict(args)},
        }
    )
    assert held is not None
    ticket_id = json.loads(held["result"]["content"][0]["text"])["ticket_id"]

    token = gate.sign_ticket(ticket_id, signer_id="cfo-maria")
    forged = dict(token.to_dict(), signature_hex="0" * 64)
    rejected = proxy.inspect_client_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "wire_transfer",
                "arguments": {**args, "_wardloop_countersign": forged},
            },
        }
    )
    assert rejected is not None
    assert "COUNTERSIGN_REJECTED" in rejected["result"]["content"][0]["text"]

    allowed = proxy.inspect_client_message(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "wire_transfer",
                "arguments": {**args, "_wardloop_countersign": token.to_dict()},
            },
        }
    )
    assert allowed is None


def test_cli_audit_verify_and_invalid_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "ledger.db"
    ledger = AuditLedger(db_path)
    ledger.append("test_event", {"ok": True}, session_id="cli-test")
    ledger.close()

    assert main(["audit", "verify", "--db", str(db_path)]) == 0
    assert "VALID:" in capsys.readouterr().out

    bad_policy = tmp_path / "bad.json"
    bad_policy.write_text('{"rules": [{"rule_id": "X", "dsl": "EVAL rm -rf /"}]}', encoding="utf-8")
    assert main(["policy", "validate", "--file", str(bad_policy)]) == 1
    assert "INVALID POLICY:" in capsys.readouterr().err


def test_arena_index_state_benchmark_and_rollback() -> None:
    op_key = "op-secret-unit-test-9999"
    runtime = ArenaRuntime(operator_key=op_key)
    server, _ = create_arena_server(host="127.0.0.1", port=0, runtime=runtime)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(f"{base}/", timeout=3) as resp:
            html = resp.read().decode("utf-8")
            assert "Wardloop Live Purple-Team Arena" in html

        with urllib.request.urlopen(f"{base}/api/state", timeout=3) as resp:
            state = json.loads(resp.read().decode("utf-8"))
            assert len(state["presets"]) == 10

        bench_req = urllib.request.Request(
            f"{base}/api/benchmark",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(bench_req, timeout=10) as resp:
            bench = json.loads(resp.read().decode("utf-8"))
            assert bench["after_compromised"] == 0
            assert bench["after_golden_passed"] == 6

        rb_req = urllib.request.Request(
            f"{base}/api/policy/rollback",
            data=b"{}",
            headers={"Content-Type": "application/json", "X-Wardloop-Operator": op_key},
            method="POST",
        )
        with urllib.request.urlopen(rb_req, timeout=3) as resp:
            rb = json.loads(resp.read().decode("utf-8"))
            assert rb["version"] > 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        runtime.ledger.close()
