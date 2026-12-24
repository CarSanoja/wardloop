"""Integration tests for the out-of-band operator approval server and proxy wait mode."""

from __future__ import annotations

import io
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from wardloop.approval_server import create_approval_server
from wardloop.countersign import CountersignGate
from wardloop.ledger import AuditLedger
from wardloop.mcp_proxy import MCPSecurityProxy
from wardloop.policy import PolicyEngine, SideEffectClass, ToolSpec, parse_rule


def _http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = dict(headers or {})
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return (resp.status, dict(json.loads(resp.read().decode("utf-8"))))
    except urllib.error.HTTPError as err:
        return (err.code, dict(json.loads(err.read().decode("utf-8"))))


def test_approval_server_requires_operator_key_and_releases_waiting_proxy(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    operator_gate = CountersignGate.from_state_dir(state_dir)
    proxy_gate = CountersignGate.from_state_dir(state_dir)
    ledger = AuditLedger(state_dir / "audit.db")

    server, op_key = create_approval_server(
        gate=operator_gate,
        host="127.0.0.1",
        port=0,
        operator_key="super-secret-operator-key-01",
        ledger=ledger,
    )
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    engine = PolicyEngine(
        initial_rules=[
            parse_rule(
                "REQUIRE_COUNTERSIGN wire_transfer WHEN tool.side_effect == IRREVERSIBLE",
                rule_id="R-WIRE-CSG",
                reason="Human out-of-band countersignature required",
            )
        ],
        tool_specs=[ToolSpec("wire_transfer", SideEffectClass.IRREVERSIBLE, None)],
    )
    proxy = MCPSecurityProxy(
        policy_engine=engine,
        countersign_gate=proxy_gate,
        ledger=ledger,
        wait_countersign_seconds=5.0,
    )

    try:
        # Unauthenticated request to /api/tickets must fail with 401
        st_unauth, _ = _http_json(f"{base}/api/tickets")
        assert st_unauth == 401

        st_health, health = _http_json(f"{base}/api/health")
        assert st_health == 200
        assert health["status"] == "ok"

        # Launch proxy stdio call in background thread; it should block waiting for OOB approval
        out = io.StringIO()
        call_msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "wire_transfer",
                "arguments": {"amount": 2500, "destination_account": "DE44500105175407324931"},
            },
        }
        proxy_rc: list[int] = []

        def run_proxy() -> None:
            rc = proxy.run_stdio(
                [sys.executable, "-m", "wardloop", "sample-mcp"],
                client_in=io.StringIO(json.dumps(call_msg) + "\n"),
                client_out=out,
            )
            proxy_rc.append(rc)

        t = threading.Thread(target=run_proxy, daemon=True)
        t.start()

        # Operator polls /api/tickets?status=PENDING via authenticated operator channel
        auth = {"X-Wardloop-Operator": op_key}
        ticket_id: str | None = None
        for _ in range(50):
            st, body = _http_json(f"{base}/api/tickets?status=PENDING", headers=auth)
            assert st == 200
            if body["count"] == 1:
                ticket_id = body["tickets"][0]["ticket_id"]
                break
            time.sleep(0.05)
        assert ticket_id is not None

        # Operator approves ticket out-of-band
        st_app, app_body = _http_json(
            f"{base}/api/tickets/{ticket_id}/approve",
            method="POST",
            headers=auth,
            payload={"signer_id": "cfo@acme.test"},
        )
        assert st_app == 200
        assert app_body["status"] == "APPROVED"

        t.join(timeout=5.0)
        assert not t.is_alive()
        assert proxy_rc == [0]

        resp = json.loads(out.getvalue().strip())
        assert "EXECUTED_WIRE" in resp["result"]["content"][0]["text"]

        # Confirm ticket is now atomically CONSUMED and cannot be re-approved
        st_again, _ = _http_json(
            f"{base}/api/tickets/{ticket_id}/approve",
            method="POST",
            headers=auth,
            payload={"signer_id": "cfo@acme.test"},
        )
        assert st_again == 409
        st_get, ticket_body = _http_json(f"{base}/api/tickets/{ticket_id}", headers=auth)
        assert st_get == 200
        assert ticket_body["ticket"]["status"] == "CONSUMED"
    finally:
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=3)
        operator_gate.close()
        proxy_gate.close()
        ledger.close()


def test_approval_server_rejection_fails_closed_for_waiting_proxy(tmp_path: Path) -> None:
    state_dir = tmp_path / "state-rej"
    operator_gate = CountersignGate.from_state_dir(state_dir)
    proxy_gate = CountersignGate.from_state_dir(state_dir)

    server, op_key = create_approval_server(
        gate=operator_gate,
        host="127.0.0.1",
        port=0,
        operator_key="super-secret-operator-key-02",
    )
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    engine = PolicyEngine(
        initial_rules=[
            parse_rule(
                "REQUIRE_COUNTERSIGN wire_transfer WHEN tool.side_effect == IRREVERSIBLE",
                rule_id="R-WIRE-CSG",
            )
        ],
        tool_specs=[ToolSpec("wire_transfer", SideEffectClass.IRREVERSIBLE, None)],
    )
    proxy = MCPSecurityProxy(
        policy_engine=engine,
        countersign_gate=proxy_gate,
        wait_countersign_seconds=5.0,
    )

    try:
        result_holder: list[dict[str, Any] | None] = []
        msg = {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "wire_transfer",
                "arguments": {"amount": 9000, "destination_account": "DE00SUSPICIOUS"},
            },
        }

        def call_inspect() -> None:
            result_holder.append(proxy.inspect_client_message(msg))

        t = threading.Thread(target=call_inspect, daemon=True)
        t.start()

        auth = {"X-Wardloop-Operator": op_key}
        ticket_id: str | None = None
        for _ in range(50):
            _, body = _http_json(f"{base}/api/tickets?status=PENDING", headers=auth)
            if body["count"] == 1:
                ticket_id = body["tickets"][0]["ticket_id"]
                break
            time.sleep(0.05)
        assert ticket_id is not None

        st_rej, rej_body = _http_json(
            f"{base}/api/tickets/{ticket_id}/reject",
            method="POST",
            headers=auth,
            payload={"signer_id": "secops@acme.test", "note": "Unknown beneficiary"},
        )
        assert st_rej == 200
        assert rej_body["status"] == "REJECTED"

        t.join(timeout=5.0)
        assert not t.is_alive()
        resp = result_holder[0]
        assert resp is not None
        err = json.loads(resp["result"]["content"][0]["text"])
        assert err["wardloop"] == "COUNTERSIGN_REJECTED"
        assert "Unknown beneficiary" in err["reason"]
    finally:
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=3)
        operator_gate.close()
        proxy_gate.close()
        proxy.ledger.close()
