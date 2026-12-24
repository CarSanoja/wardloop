"""Zero-dependency HTTP JSON-RPC 2.0 (Streamable HTTP) MCP security proxy."""

from __future__ import annotations

import http.client
import json
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from wardloop.mcp_proxy import MCPSecurityProxy

MAX_MCP_HTTP_BODY = 262144


def validate_http_url(url: str) -> urllib.parse.ParseResult:
    """Validate that an upstream MCP URL uses http or https (fail-closed)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Upstream MCP URL must be http:// or https://, got: {url!r}")
    return parsed


def _forward_jsonrpc_http(
    upstream_url: str,
    payload: dict[str, Any],
    timeout_seconds: float,
    auth_header: str | None = None,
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
    if auth_header:
        headers["Authorization"] = auth_header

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
) -> ThreadingHTTPServer:
    """Create a local HTTP JSON-RPC 2.0 proxy server wrapping a remote MCP endpoint."""
    validate_http_url(upstream_url)

    class MCPHTTPHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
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
                        "policy_version": proxy.policy_engine.current.version,
                        "ledger_valid": valid,
                        "ledger_entries": count,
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

            blocked = proxy.inspect_client_message(message)
            if blocked is not None:
                self._send_json(HTTPStatus.OK, blocked)
                return

            status, upstream_resp = _forward_jsonrpc_http(
                upstream_url=upstream_url,
                payload=message,
                timeout_seconds=timeout_seconds,
                auth_header=self.headers.get("Authorization"),
            )
            proxy.observe_server_message(upstream_resp)
            self._send_json(status, upstream_resp)

    return ThreadingHTTPServer((host, port), MCPHTTPHandler)
