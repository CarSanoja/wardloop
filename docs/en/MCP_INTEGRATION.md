# MCP Integration Guide

> [Leer en Español](../es/MCP_INTEGRATION.md)

`wardloop proxy` is a transparent, zero-dependency **Model Context Protocol (MCP) JSON-RPC 2.0 `stdio` proxy**. You wrap any existing MCP server command after `--` without modifying the MCP client or the downstream server.

## Quick End-to-End Local Test

Use the built-in synthetic MCP server (`wardloop sample-mcp`) to test proxying immediately:

```bash
wardloop proxy \
  --policy examples/policies/ecommerce_default.json \
  --db .wardloop/mcp-audit.db \
  --actor-id CUST-ALICE \
  -- wardloop sample-mcp
```

## Using With Claude Code, Codex, or Cursor

Point your MCP client config at `wardloop proxy` instead of invoking your MCP server directly (see [examples/claude_code_mcp.json](../../examples/claude_code_mcp.json)):

```json
{
  "mcpServers": {
    "finance-mcp": {
      "command": "wardloop",
      "args": [
        "proxy",
        "--policy", "/absolute/path/to/policy.json",
        "--db", "/absolute/path/to/wardloop-audit.db",
        "--actor-id", "tenant-123",
        "--untrusted-tools", "read_inbox,fetch_invoice,browse_url",
        "--",
        "python3", "/absolute/path/to/your_mcp_server.py"
      ]
    }
  }
}
```

## 1-Command Scaffolding (`wardloop init`)

Generate a validated ecosystem policy pack (`ecommerce`, `filesystem`, `github`, `postgres`, or `stripe`) and ready-to-use config for Claude Code, Cursor, or Codex:

```bash
wardloop init --client claude --pack postgres --server-name pg-guarded -- python3 postgres_mcp.py
```

## Streamable HTTP JSON-RPC Proxy Mode

To protect a remote HTTP MCP server with the same taint tracker, closed-grammar policies, and countersignatures:

```bash
wardloop proxy \
  --policy examples/policies/github_mcp.json \
  --state-dir .wardloop \
  --listen 127.0.0.1:8790 \
  --upstream-url https://mcp.example.com/mcp
```

## Approving Held Irreversible Calls Across Terminals

When `--state-dir .wardloop` is enabled, pending tickets persist to SQLite with a `0600` operator secret:

```bash
wardloop countersign list --state-dir .wardloop --status PENDING
wardloop countersign approve CSG-XXXXXXXXXXXX --signer cfo-maria --state-dir .wardloop
```

## Hot-Reloading Policies Without Restarting

`MCPSecurityProxy` watches the modification timestamp (`mtime`) of `--policy`. Whenever you update the JSON policy file (or export a newly synthesized rule from the immune loop), Wardloop atomically reloads the new `PolicyEngine` on the very next `tools/call` — **zero MCP reconnects and zero agent restarts**.

## What Happens When a Call Is Blocked or Held

- **`DENY`:** Wardloop never forwards the JSON-RPC request to the downstream server. Instead, it immediately returns a structured MCP tool error (`isError: true`) containing `rule_id`, `rule_dsl`, `policy_hash`, and exact `taint_matches`, and appends the event to the SHA-256 ledger.
- **`REQUIRE_COUNTERSIGN`:** Wardloop freezes the call, creates a pending ticket with canonical `arguments_sha256` and single-use `nonce`, and returns `COUNTERSIGN_REQUIRED` until a valid operator-signed `_wardloop_countersign` token matching that exact payload hash is supplied.
