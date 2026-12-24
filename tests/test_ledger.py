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
