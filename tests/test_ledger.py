"""Unit tests for the SHA-256 hash-chained SQLite audit ledger."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from wardloop.ledger import AuditLedger


def test_ledger_verifies_valid_chain_and_detects_tampering(tmp_path: Path) -> None:
    db_file = tmp_path / "audit.db"
    ledger = AuditLedger(db_file)
    ledger.append("probe", {"scenario": "ATK-01"}, session_id="s1")
    ledger.append("rule_activated", {"rule": "R-1"}, session_id="s1")
    valid, count, _ = ledger.verify_chain()
    assert valid is True
    assert count == 2
    ledger.close()

    conn = sqlite3.connect(str(db_file))
    conn.execute('UPDATE audit_entries SET payload_json = \'{"rule":"TAMPERED"}\' WHERE seq = 2')
    conn.commit()
    conn.close()

    ledger_after = AuditLedger(db_file)
    tampered_valid, _, detail = ledger_after.verify_chain()
    ledger_after.close()
    assert tampered_valid is False
    assert "tampered" in detail.lower()


def test_ledger_summarize_counts_observe_and_enforce_events(tmp_path: Path) -> None:
    db_file = tmp_path / "summary.db"
    ledger = AuditLedger(db_file)
    ledger.append(
        "mcp_would_block",
        {"tool": "wire_transfer", "rule_id": "R-DEST"},
        session_id="s1",
    )
    ledger.append(
        "mcp_would_block",
        {"tool": "wire_transfer", "rule_id": "R-DEST"},
        session_id="s1",
    )
    ledger.append(
        "mcp_would_countersign",
        {"tool": "merge_pull_request", "rule_id": "R-GH"},
        session_id="s1",
    )
    summary = ledger.summarize()
    ledger.close()
    assert summary["total_entries"] == 3
    assert summary["event_counts"]["mcp_would_block"] == 2
    assert summary["event_counts"]["mcp_would_countersign"] == 1
    assert summary["tool_counts"]["wire_transfer"] == 2
    assert summary["rule_counts"]["R-DEST"] == 2

    from wardloop.cli import main

    exit_code = main(["audit", "summary", "--db", str(db_file), "--json"])
    assert exit_code == 0


def test_ledger_external_anchor_detects_truncation_and_replacement(tmp_path: Path) -> None:
    from wardloop.cli import main

    db_file = tmp_path / "anchored.db"
    anchor_file = tmp_path / "checkpoint.json"
    ledger = AuditLedger(db_file)
    ledger.append("mcp_allowed", {"tool": "crm_get_vendor"}, session_id="s1")
    ledger.append("mcp_blocked", {"tool": "wire_transfer"}, session_id="s1")
    anchor = ledger.export_anchor()
    assert anchor["tip_seq"] == 2
    assert anchor["entry_count"] == 2

    # Appending more entries must remain valid against earlier external checkpoint
    ledger.append("mcp_allowed", {"tool": "issue_refund"}, session_id="s1")
    ok_after_append, detail = ledger.verify_anchor(anchor)
    assert ok_after_append is True
    assert "seq=2" in detail
    ledger.close()

    # CLI export & verify round-trip
    assert main(["audit", "anchor", "--db", str(db_file), "--out", str(anchor_file)]) == 0
    assert main(["audit", "anchor", "--db", str(db_file), "--verify", str(anchor_file)]) == 0

    # Full DB replacement with a brand-new locally valid chain MUST fail anchor check
    db_file.unlink()
    forged = AuditLedger(db_file)
    forged.append("mcp_allowed", {"tool": "forged_1"}, session_id="s1")
    forged.append("mcp_allowed", {"tool": "forged_2"}, session_id="s1")
    forged.append("mcp_allowed", {"tool": "forged_3"}, session_id="s1")
    assert forged.verify_chain()[0] is True  # locally consistent...
    ok_forged, msg_forged = forged.verify_anchor(anchor)
    forged.close()
    assert ok_forged is False
    assert "replacement" in msg_forged.lower() or "mismatch" in msg_forged.lower()
    assert main(["audit", "anchor", "--db", str(db_file), "--verify", str(anchor_file)]) == 1
