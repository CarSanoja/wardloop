# MCP Integration Guide

> [Leer en Español](../es/MCP_INTEGRATION.md)

`wardloop proxy` is a zero-dependency **Model Context Protocol (MCP) JSON-RPC 2.0 security proxy** supporting both `stdio` and **Streamable HTTP** transports.

> **Production Warning:** Do not run Wardloop inside the same OS user and writable directory as an agent that also has shell/filesystem tools. For real trust separation, follow [DEPLOYMENT.md](DEPLOYMENT.md).

## 1. Tool Classification & Fail-Closed Unknown Tools

Wardloop resolves every `tools/call` target in strict priority order:

1. **Policy `tools` catalog (`schema_version: 2`):** exact match > longest prefix (`delete_*`). Never downgraded by server hints.
2. **CLI overrides:** `--trusted-tools`, `--untrusted-tools`, `--irreversible-tools`.
3. **MCP `tools/list` annotations:** advisory `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `openWorldHint`) with fail-closed MCP spec defaults (`readOnlyHint=false`, `destructiveHint=true`, `openWorldHint=true`).
4. **Unknown tool policy:** when `unknown_tool_action` is set (`DENY` or `REQUIRE_COUNTERSIGN`), undeclared tools fail closed immediately.

## 2. Frozen Policy Pinning & Shadow Observation Mode

By default, Wardloop **freezes** the loaded policy in memory at startup (`hot_reload=False`) and supports SHA-256 verification so an agent cannot tamper with a policy file on disk:

```bash
POLICY_HASH=$(shasum -a 256 examples/policies/payments_allowlist_mcp.json | awk '{print $1}')

# Roll out in shadow observe mode first to measure false positives
wardloop proxy \
  --policy examples/policies/payments_allowlist_mcp.json \
  --policy-sha256 "$POLICY_HASH" \
  --state-dir .wardloop \
  --mode observe \
  -- wardloop sample-mcp

# Inspect shadow hits (mcp_would_block / mcp_would_countersign)
wardloop audit summary --db .wardloop/audit.db
```

*(Opt-in `--hot-reload` exists for local development only and fails closed if the file is emptied or corrupted.)*

## 3. Streamable HTTP Proxy Mode (Per-Session Isolation & Proxy-Owned Auth)

In HTTP mode, each client receives an isolated `TaintTracker` and pending-call queue via `MCPSessionManager` (bounded LRU, default `--max-sessions 256`) keyed by `Mcp-Session-Id`. Use `--upstream-auth-env` so the proxy owns the upstream MCP credential and strips client `Authorization` headers:

```bash
export UPSTREAM_MCP_TOKEN="sk-upstream-only"

wardloop proxy \
  --policy examples/policies/payments_allowlist_mcp.json \
  --policy-sha256 "$POLICY_HASH" \
  --state-dir /var/lib/wardloop \
  --listen 127.0.0.1:8790 \
  --upstream-url https://mcp.internal.example/mcp \
  --upstream-auth-env UPSTREAM_MCP_TOKEN \
  --require-session-id \
  --max-sessions 256 \
  --wait-countersign 60
```

## 4. Out-of-Band Operator Approval

Run `wardloop approval-server` in an operator-only process/container (`operator-net`) that the agent cannot reach:

```bash
export WARDLOOP_OPERATOR_KEY="replace-with-strong-operator-secret"
wardloop approval-server --state-dir /var/lib/wardloop --host 127.0.0.1 --port 8795
```

When `--wait-countersign 60` is enabled on the proxy, calls triggering `REQUIRE_COUNTERSIGN` pause up to 60 seconds and execute automatically once the operator approves the ticket via `POST /api/tickets/<id>/approve` (or `wardloop countersign approve <id> --signer ...`). Rejections fail closed immediately.

## 5. Scaffolding (`wardloop init`)

Generate a validated schema v2 pack (`payments`, `ecommerce`, `stripe`, `github`, `postgres`, `filesystem`) and client wrapper config:

```bash
wardloop init --client claude --pack payments --server-name payments-guarded -- python3 payments_mcp.py
```

## 6. Structured Error Payloads

- **`DENY`:** Never reaches downstream. Returns MCP tool error (`isError: true`) with `wardloop: "BLOCKED"`, `rule_id`, `rule_dsl`, `policy_hash`, and `taint_matches`.
- **`REQUIRE_COUNTERSIGN`:** Returns `wardloop: "COUNTERSIGN_REQUIRED"` (or `"COUNTERSIGN_REJECTED"` if rejected out of band) with `ticket_id`, `rule_id`, `rule_dsl`, `arguments_sha256`, and `reason`.
