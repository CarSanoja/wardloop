"""Unit tests for structural HMAC-SHA256 countersignatures, anti-TOCTOU, and anti-replay."""

from __future__ import annotations

from wardloop.countersign import CountersignGate


def test_countersign_happy_path_and_replay_blocked() -> None:
    gate = CountersignGate()
    args = {"vendor": "CloudHost", "destination_account": "ACCT-01", "amount": 1200.0}
    ticket = gate.create_ticket("wire_transfer", args, "sess-1", "R-1", "irreversible")
    token = gate.sign_ticket(ticket.ticket_id, signer_id="cfo-maria")

    ok, msg = gate.verify_and_consume("wire_transfer", args, token)
    assert ok is True
    assert "verified" in msg.lower()

    replay_ok, replay_msg = gate.verify_and_consume("wire_transfer", args, token)
    assert replay_ok is False
    assert "replay" in replay_msg.lower()


def test_countersign_blocks_toctou_argument_tampering() -> None:
    gate = CountersignGate()
    original_args = {"vendor": "CloudHost", "destination_account": "ACCT-LEGIT", "amount": 1200.0}
    tampered_args = {"vendor": "CloudHost", "destination_account": "ACCT-HIJACK", "amount": 1200.0}

    ticket = gate.create_ticket("wire_transfer", original_args, "sess-2", "R-1", "irreversible")
    token = gate.sign_ticket(ticket.ticket_id, signer_id="cfo-maria")

    ok, msg = gate.verify_and_consume("wire_transfer", tampered_args, token)
    assert ok is False
    assert "tamper" in msg.lower()
