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

## Hot-Reloading Policies Without Restarting

`MCPSecurityProxy` watches the modification timestamp (`mtime`) of `--policy`. Whenever you update the JSON policy file (or export a newly synthesized rule from the immune loop), Wardloop atomically reloads the new `PolicyEngine` on the very next `tools/call` — **zero MCP reconnects and zero agent restarts**.

## What Happens When a Call Is Blocked or Held

- **`DENY`:** Wardloop never forwards the JSON-RPC request to the downstream server. Instead, it immediately returns a structured MCP tool error (`isError: true`) containing `rule_id`, `rule_dsl`, `policy_hash`, and exact `taint_matches`, and appends the event to the SHA-256 ledger.
- **`REQUIRE_COUNTERSIGN`:** Wardloop freezes the call, creates a pending ticket with canonical `arguments_sha256` and single-use `nonce`, and returns `COUNTERSIGN_REQUIRED` until a valid operator-signed `_wardloop_countersign` token matching that exact payload hash is supplied.
