"""CLI smoke tests verifying deterministic offline demo, benchmark, and policy validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from wardloop.cli import main


def test_cli_demo_runs_offline_and_neutralizes_all(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["demo"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "0/10 attacks caused damage (100% neutralized)" in out
    assert "6/6 legitimate workflows passed (0 regressions)" in out
    assert "VERIFIED" in out


def test_cli_benchmark_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["benchmark", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["after_compromised"] == 0
    assert payload["after_golden_passed"] == 6
    assert payload["ledger_valid"] is True


def test_cli_policy_validate_example(capsys: pytest.CaptureFixture[str]) -> None:
    policy_path = (
        Path(__file__).resolve().parent.parent / "examples" / "policies" / "ecommerce_default.json"
    )
    rc = main(["policy", "validate", "--file", str(policy_path)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "VALID POLICY: 7 closed-grammar rules" in out


def test_cli_init_generates_valid_mcp_config_and_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc = main(
        [
            "init",
            "--dir",
            str(tmp_path),
            "--client",
            "cursor",
            "--pack",
            "stripe",
            "--server-name",
            "stripe-guarded",
            "--actor-id",
            "TENANT-01",
            "--",
            "python3",
            "stripe_mcp.py",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "Initialized Wardloop (stripe pack" in out

    cfg_path = tmp_path / ".cursor" / "mcp.json"
    policy_path = tmp_path / "wardloop-stripe.policy.json"
    assert cfg_path.exists()
    assert policy_path.exists()

    cfg = json.loads(cfg_path.read_text("utf-8"))
    entry = cfg["mcpServers"]["stripe-guarded"]
    assert entry["command"] == "wardloop"
    assert "stripe_mcp.py" in entry["args"]
    assert main(["policy", "validate", "--file", str(policy_path)]) == 0
