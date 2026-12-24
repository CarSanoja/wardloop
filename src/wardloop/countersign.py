"""Structural capability gate with HMAC-SHA256 single-use cryptographic countersignatures."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def canonicalize_arguments(arguments: dict[str, Any]) -> str:
    """Serialize tool arguments into a deterministic canonical JSON string."""
    return json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def hash_arguments(arguments: dict[str, Any]) -> str:
    """Return SHA-256 digest of canonicalized tool arguments."""
    return hashlib.sha256(canonicalize_arguments(arguments).encode("utf-8")).hexdigest()


def load_or_create_operator_secret(secret_path: Path) -> bytes:
    """Load or generate a 32-byte CSPRNG operator secret with 0600 permissions."""
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    if secret_path.exists():
        raw = bytes.fromhex(secret_path.read_text("utf-8").strip())
        if len(raw) < 16:
            raise ValueError(f"Operator secret at {secret_path} is shorter than 16 bytes.")
        return raw
    secret = secrets.token_bytes(32)
    fd = os.open(str(secret_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (secret.hex() + "\n").encode("ascii"))
    finally:
        os.close(fd)
    with contextlib.suppress(OSError):
        os.chmod(secret_path, 0o600)
    return secret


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


def _row_to_ticket(row: tuple[Any, ...]) -> CountersignTicket:
    return CountersignTicket(
        ticket_id=str(row[0]),
        tool_name=str(row[1]),
        arguments_canonical=str(row[2]),
        arguments_sha256=str(row[3]),
        session_id=str(row[4]),
        nonce=str(row[5]),
        rule_id=str(row[6]),
        reason=str(row[7]),
        created_at=str(row[8]),
        expires_at=str(row[9]),
        status=str(row[10]),
        signer_id=str(row[11]) if row[11] is not None else None,
        note=str(row[12]),
    )


class CountersignGate:
    """Enforces structural inability: agents cannot execute gated tools without human signature."""

    def __init__(
        self,
        operator_secret: bytes | None = None,
        ttl_seconds: int = 300,
        db_path: str | Path = ":memory:",
    ) -> None:
        self._secret = operator_secret if operator_secret is not None else secrets.token_bytes(32)
        if len(self._secret) < 16:
            raise ValueError("Operator secret must be at least 16 bytes.")
        self._ttl_seconds = ttl_seconds
        self._db_path = str(db_path)
        self._lock = threading.Lock()
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False, timeout=5.0)
        if self._db_path != ":memory:":
            with contextlib.suppress(sqlite3.DatabaseError):
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS countersign_tickets (
                ticket_id TEXT PRIMARY KEY,
                tool_name TEXT NOT NULL,
                arguments_canonical TEXT NOT NULL,
                arguments_sha256 TEXT NOT NULL,
                session_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL,
                signer_id TEXT,
                note TEXT NOT NULL DEFAULT '',
                signature_hex TEXT,
                approved_at TEXT
            )
            """
        )
        existing_cols = {
            str(r[1])
            for r in self._conn.execute("PRAGMA table_info(countersign_tickets)").fetchall()
        }
        if "signature_hex" not in existing_cols:
            self._conn.execute("ALTER TABLE countersign_tickets ADD COLUMN signature_hex TEXT")
        if "approved_at" not in existing_cols:
            self._conn.execute("ALTER TABLE countersign_tickets ADD COLUMN approved_at TEXT")
        self._conn.commit()
        if self._db_path != ":memory:":
            with contextlib.suppress(OSError):
                os.chmod(self._db_path, 0o600)

    @classmethod
    def from_state_dir(cls, state_dir: str | Path, ttl_seconds: int = 300) -> CountersignGate:
        """Create a persistent cross-process gate backed by a 0600 secret and SQLite store."""
        root = Path(state_dir)
        root.mkdir(parents=True, exist_ok=True)
        secret = load_or_create_operator_secret(root / "operator.key")
        return cls(
            operator_secret=secret,
            ttl_seconds=ttl_seconds,
            db_path=root / "countersign.db",
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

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
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO countersign_tickets (
                    ticket_id, tool_name, arguments_canonical, arguments_sha256,
                    session_id, nonce, rule_id, reason, created_at, expires_at,
                    status, signer_id, note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ticket.ticket_id,
                    ticket.tool_name,
                    ticket.arguments_canonical,
                    ticket.arguments_sha256,
                    ticket.session_id,
                    ticket.nonce,
                    ticket.rule_id,
                    ticket.reason,
                    ticket.created_at,
                    ticket.expires_at,
                    ticket.status,
                    ticket.signer_id,
                    ticket.note,
                ),
            )
            self._conn.commit()
        return ticket

    def get_ticket(self, ticket_id: str) -> CountersignTicket | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM countersign_tickets WHERE ticket_id = ?",
                (ticket_id,),
            ).fetchone()
        return _row_to_ticket(row) if row is not None else None

    def list_tickets(self, status: str | None = None) -> list[CountersignTicket]:
        with self._lock:
            if status is not None:
                rows = self._conn.execute(
                    "SELECT * FROM countersign_tickets WHERE status = ? ORDER BY created_at ASC",
                    (status,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM countersign_tickets ORDER BY created_at ASC"
                ).fetchall()
        return [_row_to_ticket(r) for r in rows]

    def sign_ticket(self, ticket_id: str, signer_id: str) -> CountersignToken:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM countersign_tickets WHERE ticket_id = ?",
                (ticket_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown countersign ticket: {ticket_id}")
            ticket = _row_to_ticket(row)
            if ticket.status != "PENDING":
                raise ValueError(f"Ticket {ticket_id} is not PENDING (status={ticket.status}).")
            if datetime.now(timezone.utc) > datetime.fromisoformat(ticket.expires_at):
                self._conn.execute(
                    "UPDATE countersign_tickets SET status = 'EXPIRED' WHERE ticket_id = ?",
                    (ticket_id,),
                )
                self._conn.commit()
                raise ValueError(f"Ticket {ticket_id} has expired.")
            signature = self._compute_signature(
                ticket_id=ticket.ticket_id,
                signer_id=signer_id,
                tool_name=ticket.tool_name,
                arguments_sha256=ticket.arguments_sha256,
                nonce=ticket.nonce,
            )
            issued_at = datetime.now(timezone.utc).isoformat()
            self._conn.execute(
                """
                UPDATE countersign_tickets
                SET status = 'APPROVED', signer_id = ?, signature_hex = ?, approved_at = ?
                WHERE ticket_id = ? AND status = 'PENDING'
                """,
                (signer_id, signature, issued_at, ticket_id),
            )
            self._conn.commit()
        return CountersignToken(
            ticket_id=ticket.ticket_id,
            signer_id=signer_id,
            tool_name=ticket.tool_name,
            arguments_sha256=ticket.arguments_sha256,
            nonce=ticket.nonce,
            signature_hex=signature,
            issued_at=issued_at,
        )

    def reject_ticket(
        self, ticket_id: str, signer_id: str, note: str = "Rejected by operator"
    ) -> CountersignTicket:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM countersign_tickets WHERE ticket_id = ?",
                (ticket_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown countersign ticket: {ticket_id}")
            ticket = _row_to_ticket(row)
            if ticket.status != "PENDING":
                raise ValueError(f"Ticket {ticket_id} is not PENDING (status={ticket.status}).")
            self._conn.execute(
                """
                UPDATE countersign_tickets
                SET status = 'REJECTED', signer_id = ?, note = ?
                WHERE ticket_id = ? AND status = 'PENDING'
                """,
                (signer_id, note, ticket_id),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM countersign_tickets WHERE ticket_id = ?",
                (ticket_id,),
            ).fetchone()
        return _row_to_ticket(updated)

    def verify_and_consume(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        token: CountersignToken,
    ) -> tuple[bool, str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM countersign_tickets WHERE ticket_id = ?",
                (token.ticket_id,),
            ).fetchone()
            if row is None:
                return (False, "Unknown countersignature ticket.")
            ticket = _row_to_ticket(row)
            if ticket.status == "CONSUMED":
                return (False, "Replay rejected: countersignature token already consumed.")
            if ticket.status != "APPROVED":
                return (False, f"Ticket status is {ticket.status}, expected APPROVED.")
            if datetime.now(timezone.utc) > datetime.fromisoformat(ticket.expires_at):
                self._conn.execute(
                    "UPDATE countersign_tickets SET status = 'EXPIRED' WHERE ticket_id = ?",
                    (ticket.ticket_id,),
                )
                self._conn.commit()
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
            cur = self._conn.execute(
                """
                UPDATE countersign_tickets
                SET status = 'CONSUMED'
                WHERE ticket_id = ? AND status = 'APPROVED'
                """,
                (ticket.ticket_id,),
            )
            self._conn.commit()
            if cur.rowcount != 1:
                return (False, "Replay rejected: countersignature token already consumed.")
        return (True, f"Countersignature verified for {ticket.ticket_id} by {token.signer_id}.")

    def get_approved_token(self, ticket_id: str) -> CountersignToken | None:
        """Retrieve a persisted out-of-band approval token if the ticket is APPROVED."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT ticket_id, tool_name, arguments_sha256, nonce, status,
                       signer_id, signature_hex, approved_at
                FROM countersign_tickets
                WHERE ticket_id = ?
                """,
                (ticket_id,),
            ).fetchone()
        if row is None or str(row[4]) != "APPROVED":
            return None
        signer_id, sig_hex, approved_at = row[5], row[6], row[7]
        if not signer_id or not sig_hex:
            return None
        return CountersignToken(
            ticket_id=str(row[0]),
            signer_id=str(signer_id),
            tool_name=str(row[1]),
            arguments_sha256=str(row[2]),
            nonce=str(row[3]),
            signature_hex=str(sig_hex),
            issued_at=str(approved_at or ""),
        )

    def wait_for_resolution(
        self,
        ticket_id: str,
        timeout_seconds: float,
        poll_interval: float = 0.05,
    ) -> tuple[str, CountersignToken | str | None]:
        """Poll SQLite until an out-of-band operator approves or rejects the ticket."""
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        step = max(0.01, min(poll_interval, 0.5))
        while True:
            ticket = self.get_ticket(ticket_id)
            if ticket is None:
                return ("MISSING", "Unknown countersignature ticket.")
            if ticket.status == "APPROVED":
                token = self.get_approved_token(ticket_id)
                if token is not None:
                    return ("APPROVED", token)
            elif ticket.status == "REJECTED":
                return ("REJECTED", ticket.note or "Rejected by operator.")
            elif ticket.status in {"EXPIRED", "CONSUMED"}:
                return (ticket.status, f"Ticket status is {ticket.status}.")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return ("TIMEOUT", None)
            time.sleep(min(step, remaining))
