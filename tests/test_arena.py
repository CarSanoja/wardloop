"""HTTP integration tests for the Wardloop Live Purple-Team Arena."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import pytest

from wardloop.arena import ArenaRuntime, create_arena_server


def test_arena_http_endpoints_and_operator_auth() -> None:
    runtime = ArenaRuntime(operator_key="test-operator-secret-1234")
    server, _ = create_arena_server(host="127.0.0.1", port=0, runtime=runtime)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(f"{base}/", timeout=3) as resp:
            html = resp.read().decode("utf-8")
            assert "test-operator-secret-1234" not in html
            assert "__WARDLOOP_OPERATOR_KEY__" not in html

        with urllib.request.urlopen(f"{base}/api/health", timeout=3) as resp:
            raw_health = resp.read().decode("utf-8")
            assert "test-operator-secret-1234" not in raw_health
            health = json.loads(raw_health)
            assert health["status"] == "ok"
            assert health["ledger_valid"] is True
            assert resp.headers.get("X-Frame-Options") == "DENY"

        with urllib.request.urlopen(f"{base}/api/state", timeout=3) as resp:
            raw_state = resp.read().decode("utf-8")
            assert "test-operator-secret-1234" not in raw_state

        req = urllib.request.Request(
            f"{base}/api/attack",
            data=json.dumps({"scenario_id": "ATK-01", "auto_heal": True}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            attack_res = json.loads(resp.read().decode("utf-8"))
            assert attack_res["healed"] is True
            assert attack_res["final_harm_count"] == 0

        unauth_reset = urllib.request.Request(
            f"{base}/api/policy/reset",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(unauth_reset, timeout=3)
        assert exc_info.value.code == 403

        auth_reset = urllib.request.Request(
            f"{base}/api/policy/reset",
            data=b"{}",
            headers={
                "Content-Type": "application/json",
                "X-Wardloop-Operator": "test-operator-secret-1234",
            },
            method="POST",
        )
        with urllib.request.urlopen(auth_reset, timeout=3) as resp:
            reset_body = json.loads(resp.read().decode("utf-8"))
            assert reset_body["version"] == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        runtime.ledger.close()
