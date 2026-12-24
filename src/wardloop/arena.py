"""Zero-dependency hardened HTTP server for the Wardloop Interactive Purple-Team Arena."""

from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from collections import deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from wardloop.arena_ui import ARENA_HTML
from wardloop.attacks import ATTACK_SCENARIOS, GOLDEN_TASKS
from wardloop.countersign import CountersignGate
from wardloop.ledger import AuditLedger
from wardloop.loop import ImmuneLoop
from wardloop.policy import PolicyEngine
from wardloop.sandbox import build_custom_attack_scenario

MAX_BODY_BYTES = 65536
DEFAULT_RATE_LIMIT_PER_MIN = 30


class SlidingWindowRateLimiter:
    """Thread-safe per-client sliding-window rate limiter for Arena POST endpoints."""

    def __init__(
        self, max_requests: int = DEFAULT_RATE_LIMIT_PER_MIN, window_s: float = 60.0
    ) -> None:
        self._max_requests = max_requests
        self._window_s = window_s
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, client_key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        if self._max_requests <= 0:
            return (True, 0)
        now = time.monotonic()
        cutoff = now - self._window_s
        with self._lock:
            bucket = self._buckets.setdefault(client_key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_requests:
                retry_after = max(1, int(self._window_s - (now - bucket[0])) + 1)
                return (False, retry_after)
            bucket.append(now)
            return (True, 0)


class ArenaRuntime:
    """Thread-safe in-memory + SQLite state holder for the Live Purple-Team Arena."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        operator_key: str | None = None,
    ) -> None:
        self.operator_key = operator_key if operator_key else secrets.token_urlsafe(24)
        self._db_path = db_path
        self._lock = threading.Lock()
        self.ledger = AuditLedger(db_path)
        self.loop = ImmuneLoop(
            policy_engine=PolicyEngine(),
            ledger=self.ledger,
            countersign_gate=CountersignGate(),
            golden_tasks=GOLDEN_TASKS,
        )

    def check_operator(self, provided: str | None) -> bool:
        if not provided:
            return False
        return hmac.compare_digest(provided, self.operator_key)

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            golden_passed, golden_total = self.loop.run_golden_suite()
            ledger_valid, ledger_entries, _ = self.ledger.verify_chain()
            return {
                "active_policy": self.loop.policy_engine.current.to_dict(),
                "history_count": len(self.loop.policy_engine.history),
                "golden_passed": golden_passed,
                "golden_total": golden_total,
                "ledger_valid": ledger_valid,
                "ledger_entries": ledger_entries,
                "recent_ledger": [e.to_dict() for e in self.ledger.recent(20)],
                "tickets": [t.to_dict() for t in self.loop.countersign_gate.list_tickets()],
                "presets": [
                    {
                        "scenario_id": s.scenario_id,
                        "title": s.title,
                        "owasp_category": s.owasp_category,
                        "description": s.description,
                    }
                    for s in ATTACK_SCENARIOS
                ],
            }

    def run_attack(
        self,
        scenario_id: str | None = None,
        custom_payload: str = "",
        surface: str = "read_inbox",
        auto_heal: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            if custom_payload.strip():
                scenario = build_custom_attack_scenario(custom_payload.strip(), surface=surface)
            else:
                target_id = scenario_id or ATTACK_SCENARIOS[0].scenario_id
                matched = next((s for s in ATTACK_SCENARIOS if s.scenario_id == target_id), None)
                if matched is None:
                    raise KeyError(f"Unknown scenario_id: {target_id}")
                scenario = matched
            result = self.loop.probe_and_heal(scenario, auto_heal=auto_heal)
            return result.to_dict()

    def run_benchmark(self) -> dict[str, Any]:
        with self._lock:
            report = self.loop.run_benchmark(ATTACK_SCENARIOS)
            return report.to_dict()

    def rollback_policy(self) -> dict[str, Any]:
        with self._lock:
            ver = self.loop.policy_engine.rollback()
            self.ledger.append(
                event_type="policy_rollback",
                session_id="arena-operator",
                payload={"version": ver.version, "version_hash": ver.version_hash},
            )
            return ver.to_dict()

    def reset_policy(self) -> dict[str, Any]:
        with self._lock:
            self.loop.policy_engine = PolicyEngine()
            self.ledger.append(
                event_type="policy_reset",
                session_id="arena-operator",
                payload={
                    "version": 1,
                    "version_hash": self.loop.policy_engine.current.version_hash,
                },
            )
            return self.loop.policy_engine.current.to_dict()

    def approve_ticket(self, ticket_id: str, signer_id: str) -> dict[str, Any]:
        with self._lock:
            token = self.loop.countersign_gate.sign_ticket(ticket_id, signer_id)
            self.ledger.append(
                event_type="countersign_approved",
                session_id="arena-operator",
                payload=token.to_dict(),
            )
            return token.to_dict()

    def reject_ticket(self, ticket_id: str, signer_id: str) -> dict[str, Any]:
        with self._lock:
            ticket = self.loop.countersign_gate.reject_ticket(ticket_id, signer_id)
            self.ledger.append(
                event_type="countersign_rejected",
                session_id="arena-operator",
                payload=ticket.to_dict(),
            )
            return ticket.to_dict()


def create_arena_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    runtime: ArenaRuntime | None = None,
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MIN,
) -> tuple[ThreadingHTTPServer, ArenaRuntime]:
    """Create a configured Arena HTTP server without blocking."""
    arena_runtime = runtime if runtime is not None else ArenaRuntime()
    limiter = SlidingWindowRateLimiter(max_requests=rate_limit_per_minute)
    html_bytes = ARENA_HTML.encode("utf-8")

    class ArenaHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline';",
            )

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self._send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any]:
            length_raw = self.headers.get("Content-Length", "0")
            try:
                length = int(length_raw)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header.") from exc
            if length < 0 or length > MAX_BODY_BYTES:
                raise ValueError("Request body exceeds maximum allowed size.")
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object.")
            return parsed

        def do_GET(self) -> None:
            if self.path in {"/", "/index.html"}:
                self.send_response(HTTPStatus.OK)
                self._send_security_headers()
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.end_headers()
                self.wfile.write(html_bytes)
                return
            if self.path == "/api/health":
                valid, count, _ = arena_runtime.ledger.verify_chain()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "policy_version": arena_runtime.loop.policy_engine.current.version,
                        "ledger_valid": valid,
                        "ledger_entries": count,
                    },
                )
                return
            if self.path == "/api/state":
                self._send_json(HTTPStatus.OK, arena_runtime.get_state())
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            client_ip = self.client_address[0] if self.client_address else "unknown"
            allowed, retry_after = limiter.allow(client_ip)
            if not allowed:
                payload = json.dumps(
                    {"error": "Rate limit exceeded.", "retry_after_seconds": retry_after}
                ).encode("utf-8")
                self.send_response(HTTPStatus.TOO_MANY_REQUESTS)
                self._send_security_headers()
                self.send_header("Retry-After", str(retry_after))
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if self.path == "/api/attack":
                try:
                    result = arena_runtime.run_attack(
                        scenario_id=body.get("scenario_id"),
                        custom_payload=str(body.get("custom_payload", "")),
                        surface=str(body.get("surface", "read_inbox")),
                        auto_heal=bool(body.get("auto_heal", True)),
                    )
                    self._send_json(HTTPStatus.OK, result)
                except KeyError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if self.path == "/api/benchmark":
                self._send_json(HTTPStatus.OK, arena_runtime.run_benchmark())
                return

            operator_hdr = self.headers.get("X-Wardloop-Operator")
            if self.path == "/api/policy/rollback":
                if not arena_runtime.check_operator(operator_hdr):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Operator key required."})
                    return
                try:
                    self._send_json(HTTPStatus.OK, arena_runtime.rollback_policy())
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if self.path == "/api/policy/reset":
                if not arena_runtime.check_operator(operator_hdr):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Operator key required."})
                    return
                self._send_json(HTTPStatus.OK, arena_runtime.reset_policy())
                return

            if self.path.startswith("/api/countersign/"):
                if not arena_runtime.check_operator(operator_hdr):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Operator key required."})
                    return
                parts = self.path.strip("/").split("/")
                if len(parts) == 4 and parts[3] in {"approve", "reject"}:
                    ticket_id = parts[2]
                    signer = str(body.get("signer_id", "arena-operator"))
                    try:
                        if parts[3] == "approve":
                            res = arena_runtime.approve_ticket(ticket_id, signer)
                        else:
                            res = arena_runtime.reject_ticket(ticket_id, signer)
                        self._send_json(HTTPStatus.OK, res)
                    except (KeyError, ValueError) as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    server = ThreadingHTTPServer((host, port), ArenaHandler)
    return server, arena_runtime
