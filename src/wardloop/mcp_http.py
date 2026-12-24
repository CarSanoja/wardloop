"""Zero-dependency HTTP JSON-RPC 2.0 (Streamable HTTP) MCP security proxy.

Provides per-session taint isolation (bounded LRU session table) and
proxy-owned upstream credential injection so agents never hold upstream MCP
credentials directly.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import threading
import urllib.parse
from collections import OrderedDict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from wardloop.mcp_proxy import MCPSecurityProxy

MAX_MCP_HTTP_BODY = 262144
DEFAULT_MAX_SESSIONS = 256
SESSION_ID_HEADER = "Mcp-Session-Id"

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def validate_http_url(url: str) -> urllib.parse.ParseResult:
    """Validate that an upstream MCP URL uses http or https (fail-closed)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Upstream MCP URL must be http:// or https://, got: {url!r}")
    return parsed


def resolve_upstream_auth_header(
    upstream_auth_env: str | None,
    upstream_auth_header: str = "Authorization",
    upstream_auth_scheme: str = "Bearer",
) -> tuple[str, str] | None:
    """Load a proxy-owned upstream auth header from an environment variable (fail-closed)."""
    if not upstream_auth_env:
        return None
    header_name = upstream_auth_header.strip()
    if not _HEADER_NAME_RE.match(header_name):
        raise ValueError(f"Invalid upstream auth header name: {upstream_auth_header!r}")
    secret = os.environ.get(upstream_auth_env, "").strip()
    if not secret:
        raise ValueError(
            f"Upstream auth environment variable '{upstream_auth_env}' is unset or empty."
        )
    if "\r" in secret or "\n" in secret:
        raise ValueError(
            f"Upstream auth secret in '{upstream_auth_env}' contains illegal newline characters."
        )
    scheme = upstream_auth_scheme.strip()
    if "\r" in scheme or "\n" in scheme:
        raise ValueError("Upstream auth scheme contains illegal newline characters.")
    value = f"{scheme} {secret}" if scheme else secret
    return (header_name, value)


class MCPSessionManager:
    """Bounded LRU session table isolating taint and pending-call state per MCP HTTP session."""

    def __init__(
        self,
        template_proxy: MCPSecurityProxy,
        *,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        require_session_id: bool = False,
    ) -> None:
        if max_sessions < 1:
            raise ValueError("max_sessions must be >= 1.")
        self._template = template_proxy
        self._max_sessions = max_sessions
        self._require_session_id = require_session_id
        self._sessions: OrderedDict[str, MCPSecurityProxy] = OrderedDict()
        self._lock = threading.Lock()

    @property
    def max_sessions(self) -> int:
        return self._max_sessions

    @property
    def require_session_id(self) -> bool:
        return self._require_session_id

    def session_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    def active_session_ids(self) -> list[str]:
        with self._lock:
            return list(self._sessions.keys())

    def _create_proxy_for_session(self, session_id: str) -> MCPSecurityProxy:
        t = self._template
        return MCPSecurityProxy(
            policy_engine=t.policy_engine,
            policy_path=t.policy_path,
            ledger=t.ledger,
            countersign_gate=t.countersign_gate,
            untrusted_tools=t.untrusted_tools,
            trusted_tools=t.trusted_tools,
            irreversible_tools=t.irreversible_tools,
            actor_id=t.actor_id,
            canaries=t.canaries,
            session_id=f"mcp-http:{session_id}",
            mode=t.mode,
            hot_reload=t.hot_reload,
            max_taint_records=t.tracker.max_records,
            wait_countersign_seconds=t.wait_countersign_seconds,
        )

    def _put_locked(self, session_id: str, session_proxy: MCPSecurityProxy) -> None:
        while len(self._sessions) >= self._max_sessions:
            self._sessions.popitem(last=False)
        self._sessions[session_id] = session_proxy
        self._sessions.move_to_end(session_id)

    def resolve(
        self,
        requested_id: str | None,
        *,
        is_initialize: bool = False,
    ) -> tuple[str, MCPSecurityProxy]:
        """Resolve or create an isolated MCPSecurityProxy for an HTTP session."""
        cleaned = requested_id.strip() if requested_id is not None else ""
        if cleaned and not _SESSION_ID_RE.match(cleaned):
            raise ValueError("Invalid Mcp-Session-Id header format.")

        with self._lock:
            if is_initialize and not cleaned:
                new_id = f"wl-{secrets.token_urlsafe(18)}"
                session_proxy = self._create_proxy_for_session(new_id)
                self._put_locked(new_id, session_proxy)
                return (new_id, session_proxy)

            if cleaned:
                existing = self._sessions.get(cleaned)
                if existing is not None:
                    self._sessions.move_to_end(cleaned)
                    return (cleaned, existing)
                if self._require_session_id and not is_initialize:
                    raise KeyError(
                        f"Unknown MCP session '{cleaned}'. Send an initialize request first."
                    )
                session_proxy = self._create_proxy_for_session(cleaned)
                self._put_locked(cleaned, session_proxy)
                return (cleaned, session_proxy)

            if self._require_session_id:
                raise PermissionError(
                    "Missing Mcp-Session-Id header. Send an initialize request first."
                )

            default_id = "default"
            existing_default = self._sessions.get(default_id)
            if existing_default is not None:
                self._sessions.move_to_end(default_id)
                return (default_id, existing_default)
            default_proxy = self._create_proxy_for_session(default_id)
            self._put_locked(default_id, default_proxy)
            return (default_id, default_proxy)


def _forward_jsonrpc_http(
    upstream_url: str,
    payload: dict[str, Any],
    timeout_seconds: float,
    auth_header_pair: tuple[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    parsed = validate_http_url(upstream_url)
    host = parsed.hostname
    if host is None:
        raise ValueError(f"Missing host in upstream URL: {upstream_url!r}")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Content-Length": str(len(body)),
    }
    if auth_header_pair is not None:
        headers[auth_header_pair[0]] = auth_header_pair[1]

    conn: http.client.HTTPConnection = (
        http.client.HTTPSConnection(host, parsed.port or 443, timeout=timeout_seconds)
        if parsed.scheme == "https"
        else http.client.HTTPConnection(host, parsed.port or 80, timeout=timeout_seconds)
    )
    try:
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        status = int(resp.status)
        if status >= 400:
            return (
                status,
                {
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "error": {"code": -32000, "message": f"Upstream HTTP {status}: {raw[:200]}"},
                },
            )
        parsed_resp = json.loads(raw) if raw.strip() else {}
        if not isinstance(parsed_resp, dict):
            parsed_resp = {"jsonrpc": "2.0", "id": payload.get("id"), "result": parsed_resp}
        return (status, parsed_resp)
    except (OSError, http.client.HTTPException, TimeoutError, json.JSONDecodeError) as exc:
        return (
            int(HTTPStatus.BAD_GATEWAY),
            {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "error": {"code": -32001, "message": f"Upstream MCP unreachable: {exc}"},
            },
        )
    finally:
        conn.close()


def create_mcp_http_proxy_server(
    proxy: MCPSecurityProxy,
    upstream_url: str,
    host: str = "127.0.0.1",
    port: int = 8790,
    timeout_seconds: float = 30.0,
    *,
    max_sessions: int = DEFAULT_MAX_SESSIONS,
    require_session_id: bool = False,
    upstream_auth_env: str | None = None,
    upstream_auth_header: str = "Authorization",
    upstream_auth_scheme: str = "Bearer",
    forward_client_auth: bool = False,
) -> ThreadingHTTPServer:
    """Create an HTTP JSON-RPC 2.0 proxy server with per-session isolation and managed auth."""
    validate_http_url(upstream_url)
    managed_auth = resolve_upstream_auth_header(
        upstream_auth_env=upstream_auth_env,
        upstream_auth_header=upstream_auth_header,
        upstream_auth_scheme=upstream_auth_scheme,
    )
    sessions = MCPSessionManager(
        proxy,
        max_sessions=max_sessions,
        require_session_id=require_session_id,
    )

    class MCPHTTPHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(
            self,
            status: int,
            data: dict[str, Any],
            *,
            session_id: str | None = None,
        ) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if session_id is not None:
                safe_session_id = session_id.replace("\r", "").replace("\n", "")
                if _SESSION_ID_RE.match(safe_session_id):
                    self.send_header(SESSION_ID_HEADER, safe_session_id)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                valid, count, _ = proxy.ledger.verify_chain()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "transport": "mcp-http",
                        "mode": proxy.mode.value,
                        "policy_version": proxy.policy_engine.current.version,
                        "ledger_valid": valid,
                        "ledger_entries": count,
                        "active_sessions": sessions.session_count(),
                        "max_sessions": sessions.max_sessions,
                        "require_session_id": sessions.require_session_id,
                        "upstream_auth_managed": managed_auth is not None,
                    },
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            if self.path not in {"/", "/mcp"}:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Use POST / or POST /mcp"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
                return
            if length <= 0 or length > MAX_MCP_HTTP_BODY:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid request body size"})
                return
            try:
                message = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed JSON-RPC payload"})
                return
            if not isinstance(message, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON-RPC body must be object"})
                return

            is_init = str(message.get("method", "")) == "initialize"
            req_session_id = self.headers.get(SESSION_ID_HEADER)
            try:
                session_id, session_proxy = sessions.resolve(
                    req_session_id,
                    is_initialize=is_init,
                )
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            except PermissionError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return

            blocked = session_proxy.inspect_client_message(message)
            if blocked is not None:
                self._send_json(HTTPStatus.OK, blocked, session_id=session_id)
                return

            auth_pair: tuple[str, str] | None = managed_auth
            if auth_pair is None and forward_client_auth:
                client_auth = self.headers.get("Authorization")
                if client_auth and "\r" not in client_auth and "\n" not in client_auth:
                    auth_pair = ("Authorization", client_auth)

            status, upstream_resp = _forward_jsonrpc_http(
                upstream_url=upstream_url,
                payload=message,
                timeout_seconds=timeout_seconds,
                auth_header_pair=auth_pair,
            )
            session_proxy.observe_server_message(upstream_resp)
            self._send_json(status, upstream_resp, session_id=session_id)

    return ThreadingHTTPServer((host, port), MCPHTTPHandler)
