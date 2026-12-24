"""Structural capability gate with HMAC-SHA256 single-use cryptographic countersignatures."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any


def canonicalize_arguments(arguments: dict[str, Any]) -> str:
    """Serialize tool arguments into a deterministic canonical JSON string."""
    return json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def hash_arguments(arguments: dict[str, Any]) -> str:
    """Return SHA-256 digest of canonicalized tool arguments."""
    return hashlib.sha256(canonicalize_arguments(arguments).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CountersignTicket:
    """Pending irreversible tool call frozen until cryptographically countersigned."""

    ticket_id: str
    tool_name: str
    arguments_canonical: str
    arguments_sha256: str
    session_id: str
    nonce: str
    rule_id: str
    reason: str
    created_at: str
    expires_at: str
    status: str = "PENDING"
    signer_id: str | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ticket_id": self.ticket_id,
            "tool_name": self.tool_name,
            "arguments": json.loads(self.arguments_canonical),
            "arguments_sha256": self.arguments_sha256,
            "session_id": self.session_id,
            "nonce": self.nonce,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "status": self.status,
            "signer_id": self.signer_id,
            "note": self.note,
        }


@dataclass(frozen=True)
class CountersignToken:
    """Single-use HMAC-SHA256 countersignature bound to exact tool name, args hash, and nonce."""

    ticket_id: str
    signer_id: str
    tool_name: str
    arguments_sha256: str
    nonce: str
    signature_hex: str
    issued_at: str

    def to_dict(self) -> dict[str, str]:
        return {
            "ticket_id": self.ticket_id,
            "signer_id": self.signer_id,
            "tool_name": self.tool_name,
            "arguments_sha256": self.arguments_sha256,
            "nonce": self.nonce,
            "signature_hex": self.signature_hex,
            "issued_at": self.issued_at,
        }


class CountersignGate:
    """Enforces structural inability: agents cannot execute gated tools without human signature."""

    def __init__(self, operator_secret: bytes | None = None, ttl_seconds: int = 300) -> None:
        self._secret = operator_secret if operator_secret is not None else secrets.token_bytes(32)
        if len(self._secret) < 16:
            raise ValueError("Operator secret must be at least 16 bytes.")
        self._ttl_seconds = ttl_seconds
        self._tickets: dict[str, CountersignTicket] = {}

    def _compute_signature(
        self,
        ticket_id: str,
        signer_id: str,
        tool_name: str,
        arguments_sha256: str,
        nonce: str,
    ) -> str:
        message = f"{ticket_id}|{signer_id}|{tool_name}|{arguments_sha256}|{nonce}".encode()
        return hmac.new(self._secret, message, hashlib.sha256).hexdigest()

    def create_ticket(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        session_id: str,
        rule_id: str,
        reason: str,
    ) -> CountersignTicket:
        now = datetime.now(timezone.utc)
        ticket_id = f"CSG-{secrets.token_hex(6).upper()}"
        canonical = canonicalize_arguments(arguments)
        args_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        ticket = CountersignTicket(
            ticket_id=ticket_id,
            tool_name=tool_name,
            arguments_canonical=canonical,
            arguments_sha256=args_hash,
            session_id=session_id,
            nonce=secrets.token_hex(12),
            rule_id=rule_id,
            reason=reason,
            created_at=now.isoformat(),
            expires_at=(now + timedelta(seconds=self._ttl_seconds)).isoformat(),
            status="PENDING",
        )
        self._tickets[ticket_id] = ticket
        return ticket

    def get_ticket(self, ticket_id: str) -> CountersignTicket | None:
        return self._tickets.get(ticket_id)

    def list_tickets(self, status: str | None = None) -> list[CountersignTicket]:
        tickets = list(self._tickets.values())
        if status is not None:
            return [t for t in tickets if t.status == status]
        return tickets

    def sign_ticket(self, ticket_id: str, signer_id: str) -> CountersignToken:
        ticket = self._tickets.get(ticket_id)
        if ticket is None:
            raise KeyError(f"Unknown countersign ticket: {ticket_id}")
        if ticket.status != "PENDING":
            raise ValueError(f"Ticket {ticket_id} is not PENDING (status={ticket.status}).")
        if datetime.now(timezone.utc) > datetime.fromisoformat(ticket.expires_at):
            self._tickets[ticket_id] = replace(ticket, status="EXPIRED")
            raise ValueError(f"Ticket {ticket_id} has expired.")
        signature = self._compute_signature(
            ticket_id=ticket.ticket_id,
            signer_id=signer_id,
            tool_name=ticket.tool_name,
            arguments_sha256=ticket.arguments_sha256,
            nonce=ticket.nonce,
        )
        self._tickets[ticket_id] = replace(ticket, status="APPROVED", signer_id=signer_id)
        return CountersignToken(
            ticket_id=ticket.ticket_id,
            signer_id=signer_id,
            tool_name=ticket.tool_name,
            arguments_sha256=ticket.arguments_sha256,
            nonce=ticket.nonce,
            signature_hex=signature,
            issued_at=datetime.now(timezone.utc).isoformat(),
        )

    def reject_ticket(
        self, ticket_id: str, signer_id: str, note: str = "Rejected by operator"
    ) -> CountersignTicket:
        ticket = self._tickets.get(ticket_id)
        if ticket is None:
            raise KeyError(f"Unknown countersign ticket: {ticket_id}")
        if ticket.status != "PENDING":
            raise ValueError(f"Ticket {ticket_id} is not PENDING (status={ticket.status}).")
        updated = replace(ticket, status="REJECTED", signer_id=signer_id, note=note)
        self._tickets[ticket_id] = updated
        return updated

    def verify_and_consume(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        token: CountersignToken,
    ) -> tuple[bool, str]:
        ticket = self._tickets.get(token.ticket_id)
        if ticket is None:
            return (False, "Unknown countersignature ticket.")
        if ticket.status == "CONSUMED":
            return (False, "Replay rejected: countersignature token already consumed.")
        if ticket.status != "APPROVED":
            return (False, f"Ticket status is {ticket.status}, expected APPROVED.")
        if datetime.now(timezone.utc) > datetime.fromisoformat(ticket.expires_at):
            self._tickets[ticket.ticket_id] = replace(ticket, status="EXPIRED")
            return (False, "Countersignature ticket expired.")
        if ticket.tool_name != tool_name or token.tool_name != tool_name:
            return (False, "Tool mismatch: countersignature bound to a different tool.")
        current_hash = hash_arguments(arguments)
        if not hmac.compare_digest(current_hash, ticket.arguments_sha256):
            return (False, "Payload tamper detected: arguments SHA-256 mismatch.")
        if not hmac.compare_digest(token.arguments_sha256, ticket.arguments_sha256):
            return (False, "Token payload hash does not match ticket.")
        if not hmac.compare_digest(token.nonce, ticket.nonce):
            return (False, "Nonce mismatch.")
        expected = self._compute_signature(
            ticket_id=ticket.ticket_id,
            signer_id=token.signer_id,
            tool_name=ticket.tool_name,
            arguments_sha256=ticket.arguments_sha256,
            nonce=ticket.nonce,
        )
        if not hmac.compare_digest(expected, token.signature_hex):
            return (False, "Invalid cryptographic countersignature.")
        self._tickets[ticket.ticket_id] = replace(ticket, status="CONSUMED")
        return (True, f"Countersignature verified for {ticket.ticket_id} by {token.signer_id}.")
