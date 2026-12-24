"""Zero-dependency out-of-band HTTP approval server for Wardloop countersignatures.

Designed to run in a separate OS user or container on an operator-only network that
the agent cannot reach. Authenticates every ticket API call using a constant-time
`X-Wardloop-Operator` header (`WARDLOOP_OPERATOR_KEY`) and enforces per-IP rate limits.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import threading
import time
import urllib.parse
from collections import deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from wardloop.countersign import CountersignGate
from wardloop.ledger import AuditLedger

MAX_APPROVAL_BODY = 65536
RATE_LIMIT_WINDOW_SECONDS = 60.0
RATE_LIMIT_MAX_REQUESTS = 120


class _RateLimiter:
    """Sliding-window per-client-IP rate limiter."""

    def __init__(self, max_requests: int = RATE_LIMIT_MAX_REQUESTS) -> None:
        self._max_requests = max_requests
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, client_ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - RATE_LIMIT_WINDOW_SECONDS
        with self._lock:
            bucket = self._hits.get(client_ip)
            if bucket is None:
                if len(self._hits) >= 1024:
                    self._hits.clear()
                bucket = deque()
                self._hits[client_ip] = bucket
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_requests:
                return False
            bucket.append(now)
            return True


def create_approval_server(
    gate: CountersignGate,
    *,
    host: str = "127.0.0.1",
    port: int = 8795,
    operator_key: str | None = None,
    ledger: AuditLedger | None = None,
) -> tuple[ThreadingHTTPServer, str]:
    """Create an authenticated out-of-band operator approval HTTP server."""
    resolved_key = (
        operator_key
        if operator_key is not None
        else os.environ.get("WARDLOOP_OPERATOR_KEY", "").strip()
    )
    if not resolved_key:
        resolved_key = secrets.token_urlsafe(24)
    if len(resolved_key) < 12:
        raise ValueError("Operator key must be at least 12 characters.")
    limiter = _RateLimiter()

    class ApprovalHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self) -> bool:
            client_ip = str(self.client_address[0]) if self.client_address else "unknown"
            if not limiter.allow(client_ip):
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"error": "Rate limit exceeded."},
                )
                return False
            supplied = self.headers.get("X-Wardloop-Operator", "")
            if not supplied or not hmac.compare_digest(supplied, resolved_key):
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "Missing or invalid X-Wardloop-Operator header."},
                )
                return False
            return True

        def _read_json_body(self) -> dict[str, Any] | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length."})
                return None
            if length < 0 or length > MAX_APPROVAL_BODY:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Request body exceeds limit."})
                return None
            if length == 0:
                return {}
            try:
                parsed = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed JSON body."})
                return None
            if not isinstance(parsed, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON body must be an object."})
                return None
            return parsed

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path == "/api/health":
                pending = len(gate.list_tickets(status="PENDING"))
                self._send_json(
                    HTTPStatus.OK,
                    {"status": "ok", "service": "wardloop-approval", "pending_tickets": pending},
                )
                return

            if not self._check_auth():
                return

            if path == "/api/tickets":
                qs = urllib.parse.parse_qs(parsed.query)
                status_filter = qs.get("status", [None])[0]
                tickets = gate.list_tickets(status=status_filter)
                self._send_json(
                    HTTPStatus.OK,
                    {"tickets": [t.to_dict() for t in tickets], "count": len(tickets)},
                )
                return

            parts = [p for p in path.split("/") if p]
            if len(parts) == 3 and parts[0] == "api" and parts[1] == "tickets":
                ticket = gate.get_ticket(parts[2])
                if ticket is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Ticket not found."})
                    return
                self._send_json(HTTPStatus.OK, {"ticket": ticket.to_dict()})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

        def do_POST(self) -> None:
            if not self._check_auth():
                return

            parsed = urllib.parse.urlparse(self.path)
            parts = [p for p in parsed.path.split("/") if p]
            if (
                len(parts) != 4
                or parts[0] != "api"
                or parts[1] != "tickets"
                or parts[3] not in {"approve", "reject"}
            ):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
                return

            body = self._read_json_body()
            if body is None:
                return
            ticket_id = parts[2]
            action = parts[3]
            signer_id = str(body.get("signer_id", "")).strip()
            if not signer_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "signer_id is required."})
                return

            try:
                if action == "approve":
                    token = gate.sign_ticket(ticket_id, signer_id=signer_id)
                    if ledger is not None:
                        ledger.append(
                            event_type="oob_ticket_approved",
                            session_id="approval-server",
                            payload={
                                "ticket_id": token.ticket_id,
                                "signer_id": token.signer_id,
                                "tool_name": token.tool_name,
                                "arguments_sha256": token.arguments_sha256,
                            },
                        )
                    self._send_json(
                        HTTPStatus.OK,
                        {"status": "APPROVED", "token": token.to_dict()},
                    )
                    return

                note = str(body.get("note", "Rejected via approval server")).strip()
                ticket = gate.reject_ticket(ticket_id, signer_id=signer_id, note=note)
                if ledger is not None:
                    ledger.append(
                        event_type="oob_ticket_rejected",
                        session_id="approval-server",
                        payload={
                            "ticket_id": ticket.ticket_id,
                            "signer_id": signer_id,
                            "tool_name": ticket.tool_name,
                            "note": note,
                        },
                    )
                self._send_json(
                    HTTPStatus.OK,
                    {"status": "REJECTED", "ticket": ticket.to_dict()},
                )
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})

    return (ThreadingHTTPServer((host, port), ApprovalHandler), resolved_key)
