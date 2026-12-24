# Separated-Trust Production Deployment Guide

> **Security Principle:** Running Wardloop in the same OS user and writable directory as an agent with shell access does **not** enforce countersignature or policy immutability — the agent could read `operator.key` or call the upstream MCP server directly. Production deployments MUST enforce trust separation.

## Recommended Architecture (3 Isolated Networks)

```text
  [MCP-Only Agent]          (agent-net)          [wardloop-proxy]         (upstream-net, internal)     [Upstream MCP Server]
  - NO upstream creds     ───────────────────▶   - Policy mounted :ro     ──────────────────────────▶  - Requires Bearer token
  - NO shell / filesystem                        - Verified by --policy-sha256                         - Unreachable from agent
  - NO operator.key                              - Injects UPSTREAM_MCP_TOKEN
                                                 - Per-session taint isolation
                                                        │
                                                 shared volume
                                               (countersign.db +
                                                operator.key +
                                                   audit.db)
                                                        │
  [Human Operator]      (127.0.0.1:8795)        [wardloop-approval]
  - X-Wardloop-Operator  ───────────────────▶   - Out-of-band approval API
  - Approves exact args                         - Never attached to agent-net
```

## Step-by-Step Deployment

### 1. Pin your policy by SHA-256

```bash
shasum -a 256 examples/policies/payments_allowlist_mcp.json
```

Place the digest into `POLICY_SHA256` in `deploy/separated-trust/.env`. Wardloop verifies the hash at startup (`--policy-sha256`) and keeps the policy frozen in memory (`--hot-reload` is **off** by default).

### 2. Roll out in shadow (`observe`) mode first

Set `WARDLOOP_MODE=observe` in `.env` and start the stack:

```bash
cp deploy/separated-trust/.env.example deploy/separated-trust/.env
# edit deploy/separated-trust/.env
docker compose -f deploy/separated-trust/compose.yaml up -d --build
```

Run representative traffic, then inspect what would have been blocked or held without breaking workflows:

```bash
wardloop audit summary --db /path/to/wardloop-state/audit.db
```

Once false positives are zero, set `WARDLOOP_MODE=enforce` and restart `wardloop-proxy`.

### 3. Approve irreversible actions out of band

When an agent invokes a `REQUIRE_COUNTERSIGN` tool (for example `wire_transfer` to a verified CRM vendor), `wardloop-proxy` holds the call up to `WAIT_COUNTERSIGN_SECONDS` while creating a ticket bound to the exact canonical SHA-256 of the tool arguments.

The human operator inspects and signs over the operator-only channel:

```bash
# List pending tickets
curl -s -H "X-Wardloop-Operator: $WARDLOOP_OPERATOR_KEY" \
  "http://127.0.0.1:8795/api/tickets?status=PENDING"

# Approve a specific ticket (releases the held call automatically)
curl -s -X POST \
  -H "X-Wardloop-Operator: $WARDLOOP_OPERATOR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"signer_id":"cfo@company.com"}' \
  "http://127.0.0.1:8795/api/tickets/CSG-XXXXXXXXXXXX/approve"

# Or reject it (immediately fails closed)
curl -s -X POST \
  -H "X-Wardloop-Operator: $WARDLOOP_OPERATOR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"signer_id":"secops@company.com","note":"Unverified beneficiary"}' \
  "http://127.0.0.1:8795/api/tickets/CSG-XXXXXXXXXXXX/reject"
```

### 4. Anchor the audit ledger externally

A local SQLite hash chain detects in-place row edits, **not** full-database replacement or truncation. Periodically export a checkpoint anchor and ship it to external WORM storage (e.g., S3 Object Lock, append-only syslog, or a signed Git log):

```bash
# Export checkpoint manifest
wardloop audit anchor \
  --db /var/lib/wardloop/audit.db \
  --out /backup/anchors/checkpoint-2026-01-01.json

# Verify ledger continuity against external checkpoint (catches rollback or DB replacement)
wardloop audit anchor \
  --db /var/lib/wardloop/audit.db \
  --verify /backup/anchors/checkpoint-2026-01-01.json
```
