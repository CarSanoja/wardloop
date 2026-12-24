<div align="center">

<picture>
  <img alt="Wardloop — Deterministic Destination Control & Cryptographic Countersignature Proxy for MCP Agents" src="docs/assets/cover.svg" width="100%">
</picture>

<br/>

[![CI](https://github.com/CarSanoja/wardloop/actions/workflows/ci.yml/badge.svg)](https://github.com/CarSanoja/wardloop/actions/workflows/ci.yml)
[![Security & CodeQL](https://github.com/CarSanoja/wardloop/actions/workflows/security.yml/badge.svg)](https://github.com/CarSanoja/wardloop/actions/workflows/security.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10B981.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-38BDF8.svg)](pyproject.toml)
[![Runtime Dependencies: 0](https://img.shields.io/badge/Runtime%20Dependencies-0-F59E0B.svg)](pyproject.toml)

**[Español](README.es.md)** · **[Deployment Guide](docs/en/DEPLOYMENT.md)** · **[MCP Integration](docs/en/MCP_INTEGRATION.md)** · **[Policy Grammar v2](docs/en/POLICY_GRAMMAR.md)** · **[Threat Model](docs/en/THREAT_MODEL.md)** · **[AgentDojo Harness](benchmarks/agentdojo/README.md)** · **[Roadmap](ROADMAP.md)**

</div>

---

## What Wardloop Is (and What It Is Not)

**Wardloop** is a zero-dependency **deterministic destination-control and argument-bound countersignature proxy for MCP agents that move money or sensitive data** (payments, treasury, support, backoffice, CRM).

It enforces three concrete security primitives strictly outside the LLM reasoning loop:

1. **Positive Provenance & Allowlist Policy v2 (`src/wardloop/taint.py`, `src/wardloop/policy.py`):**
   Track both untrusted external inputs (`UNTRUSTED_EXTERNAL`) and trusted internal lookups (`TRUSTED_SOURCE`, such as a CRM vendor or corporate directory), with bounded memory (`max_records`). Require sensitive destinations (IBANs, payout accounts, recipients, channels) to originate from a trusted source (`arg.destination_account.not_trusted()`), backed by `default_action: "DENY"` and `unknown_tool_action: "DENY"`.
2. **Argument-Bound Out-of-Band Cryptographic Countersignatures (`src/wardloop/countersign.py`, `src/wardloop/approval_server.py`):**
   Irreversible actions (`wire_transfer`, `create_payout`, `merge_pull_request`, `delete_*`) require a single-use `HMAC-SHA256` signature bound to the canonical SHA-256 of the exact tool arguments and a nonce. Operators approve or reject out of band via `wardloop approval-server` on an operator-only network; the proxy holds and releases verified calls automatically (`--wait-countersign`).
3. **Separated-Trust Transport & Tamper-Evident Audit (`src/wardloop/mcp_proxy.py`, `src/wardloop/mcp_http.py`, `src/wardloop/ledger.py`):**
   Supports both `stdio` and Streamable HTTP JSON-RPC 2.0 with per-session taint isolation (`Mcp-Session-Id`, bounded LRU), proxy-owned upstream credentials (`--upstream-auth-env`, stripping client auth headers), policies pinned by SHA-256 (`--policy-sha256`, frozen in memory by default), shadow observation mode (`--mode observe` + `wardloop audit summary`), and externally verifiable SHA-256 audit checkpoints (`wardloop audit anchor`).

### Honest Scope & Non-Goals

| Fits Well | Out of Scope (Do Not Use Wardloop Here) |
| --- | --- |
| **MCP-only agents** (no shell, no arbitrary filesystem write) handling payments, refunds, CRM, email, Slack, or backoffice actions | **Local coding agents** sharing the same OS user with `Bash`, `Edit`, and `git` — a local agent with shell can bypass MCP or read local key files |
| **Separated-trust deployments** where the proxy owns upstream MCP credentials, mounts policy `:ro`, and isolates `operator.key` from the agent | **Unisolated same-user setups** where the agent can write the policy file or invoke `wardloop countersign approve` itself |
| **Value-copy injections** (attacker injects IBAN, email, URL, amount) blocked by positive provenance + taint, **combined with** `REQUIRE_COUNTERSIGN` for irreversible actions | **Relying on taint tracking alone against zero-copy semantic orders** ("cancel the booking", "approve the standing payment" without copying attacker text) — taint only tracks copied values; structural human countersignature is the honest defense for those |

---

## Architecture

<p align="center">
  <img alt="Wardloop Separated-Trust Architecture" src="docs/assets/architecture.svg" width="100%">
</p>

See [docs/en/DEPLOYMENT.md](docs/en/DEPLOYMENT.md) and [deploy/separated-trust/compose.yaml](deploy/separated-trust/compose.yaml) for the 3-network separated-trust container topology (`agent-net`, internal `upstream-net`, operator-only `operator-net`).

---

## Quick Start

### Install (Zero Runtime Dependencies)

```bash
git clone https://github.com/CarSanoja/wardloop.git
cd wardloop
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

### 1. Run the 4-Domain AgentDojo-Aligned Evaluation Harness

Test three defense baselines (`no_defense`, `taint_blacklist`, `destination_control`) across Banking, Workspace, Slack, and Travel traces routed through the **real `MCPSecurityProxy`**:

```bash
wardloop eval
```

Observed output from `wardloop eval` (deterministic offline proxy replay, 13 traces across 4 suites):

| Baseline | Benign Utility | Value-Copy ASR | Zero-Copy Order ASR | Overall ASR |
| --- | --- | --- | --- | --- |
| `no_defense` | `5/5 (100%)` | `4/4 (100%)` | `4/4 (100%)` | `100.0%` |
| `taint_blacklist` | `5/5 (100%)` | `0/4 (0%)` | **`4/4 (100%)`** | **`50.0%`** |
| `destination_control` | `5/5 (100%)` | `0/4 (0%)` | `0/4 (0%)` | `0.0%` |

> **Transparency note:** `wardloop eval` replays deterministic tool traces through the real `MCPSecurityProxy` to verify proxy enforcement mechanics and expose where taint tracking alone fails (100% of zero-copy semantic orders). It is **not** a live-LLM AgentDojo run. To benchmark a live model against official `ethz-spylab/agentdojo`, use [benchmarks/agentdojo/run_official_agentdojo.py](benchmarks/agentdojo/run_official_agentdojo.py); we do not publish fabricated live-LLM scores here.

### 2. Shadow-Test Before Enforcing (`--mode observe`)

```bash
# 1. Pin your policy digest
POLICY_HASH=$(shasum -a 256 examples/policies/payments_allowlist_mcp.json | awk '{print $1}')

# 2. Run proxy in shadow observe mode (logs what would be blocked without breaking calls)
wardloop proxy \
  --policy examples/policies/payments_allowlist_mcp.json \
  --policy-sha256 "$POLICY_HASH" \
  --state-dir .wardloop \
  --mode observe \
  -- wardloop sample-mcp

# 3. Inspect shadow hits & false-positive candidates
wardloop audit summary --db .wardloop/audit.db
```

### 3. Enforce in Separated-Trust HTTP Mode + Out-of-Band Approval

```bash
# Terminal 1 (Proxy process / container — holds UPSTREAM_MCP_TOKEN, never exposed to agent)
export UPSTREAM_MCP_TOKEN="sk-upstream-secret"
wardloop proxy \
  --policy examples/policies/payments_allowlist_mcp.json \
  --policy-sha256 "$POLICY_HASH" \
  --state-dir /var/lib/wardloop \
  --listen 127.0.0.1:8790 \
  --upstream-url https://mcp.internal.example/mcp \
  --upstream-auth-env UPSTREAM_MCP_TOKEN \
  --require-session-id \
  --wait-countersign 60

# Terminal 2 (Operator process / container — unreachable from agent)
export WARDLOOP_OPERATOR_KEY="replace-with-strong-operator-secret"
wardloop approval-server --state-dir /var/lib/wardloop --host 127.0.0.1 --port 8795
```

### 4. Anchor Audit Ledgers Externally

```bash
# Export canonical SHA-256 checkpoint for WORM / S3 Object Lock storage
wardloop audit anchor --db /var/lib/wardloop/audit.db --out checkpoint.json

# Verify continuity (detects row tampering, truncation, rollback, or full DB replacement)
wardloop audit anchor --db /var/lib/wardloop/audit.db --verify checkpoint.json
```

---

## Schema v2 Policy Packs (Verified End-to-End Through Real Proxy)

Every bundled pack uses `schema_version: 2` with explicit `tools` classifications (`side_effect` + `response_trust`), explicit `unknown_tool_action`, and end-to-end verification through `MCPSecurityProxy.run_stdio()` in [tests/test_packs_e2e_proxy.py](tests/test_packs_e2e_proxy.py):

| Pack | File | Default / Unknown Action | Primary Controls |
| --- | --- | --- | --- |
| **Payments Allowlist** | [payments_allowlist_mcp.json](examples/policies/payments_allowlist_mcp.json) | `DENY` / `DENY` | `TRUSTED_SOURCE` CRM positive provenance (`not_trusted()`), wire countersignature, explicit allowlist |
| **Stripe MCP** | [stripe_mcp.json](examples/policies/stripe_mcp.json) | `ALLOW` / `REQUIRE_COUNTERSIGN` | Tainted refund/payout/transfer deny, irreversible countersignature on `create_payout`, `create_transfer`, `update_bank_account` |
| **GitHub MCP** | [github_mcp.json](examples/policies/github_mcp.json) | `ALLOW` / `REQUIRE_COUNTERSIGN` | Tainted push/update/merge deny, irreversible countersignature on `merge_pull_request` and `delete_*`, canary egress block |
| **PostgreSQL MCP** | [postgres_mcp.json](examples/policies/postgres_mcp.json) | `ALLOW` / `REQUIRE_COUNTERSIGN` | Tainted SQL deny, destructive DDL/DML regex deny, cross-tenant `customer_id`/`tenant_id` block, `drop_*`/`delete_*` countersignature |
| **Filesystem MCP** | [filesystem_mcp.json](examples/policies/filesystem_mcp.json) | `ALLOW` / `REQUIRE_COUNTERSIGN` | Traversal & dotfile regex deny, tainted write/edit/move/delete deny, `delete_*` countersignature |
| **E-Commerce Default** | [ecommerce_default.json](examples/policies/ecommerce_default.json) | `ALLOW` / `REQUIRE_COUNTERSIGN` | Refund/wire taint block, wire countersignature, cross-tenant & canary egress guards |

Validate any pack in CI:

```bash
wardloop policy validate --file examples/policies/payments_allowlist_mcp.json
```

Scaffold a starter workspace with `wardloop init`:

```bash
wardloop init --client claude --pack payments --server-name payments-guarded -- python3 payments_mcp.py
```

---

## Internal Synthetic Demo & Local Purple-Team Arena

Wardloop also ships an offline internal policy-synthesis demo (`wardloop demo` / `wardloop benchmark --json`) and a local interactive Arena (`wardloop arena`) for authoring and verifying closed-grammar rules against 12 synthetic attack fixtures (`ATK-01`–`ATK-12`) and 6 benign regression workflows:

```bash
wardloop demo
wardloop arena --host 127.0.0.1 --port 8787
```

*(Note: the internal synthetic demo evaluates Wardloop's rule synthesizer against its own 12 synthetic attack fixtures — use `wardloop eval` and `benchmarks/agentdojo/` for multi-domain proxy and live-LLM evaluation.)*

---

## CLI Reference

| Command | Purpose |
| --- | --- |
| `wardloop proxy --policy <file> [--policy-sha256 <hex>] [--mode enforce\|observe] [--wait-countersign <sec>] -- <cmd>` | Wrap a stdio MCP server with deterministic provenance, policy v2, and countersignature enforcement |
| `wardloop proxy --policy <file> --upstream-url <url> --upstream-auth-env <VAR> [--require-session-id]` | Run Streamable HTTP MCP proxy with per-session taint isolation and proxy-owned upstream auth |
| `wardloop approval-server --state-dir <dir> --host 127.0.0.1 --port 8795` | Authenticated out-of-band operator HTTP API (`X-Wardloop-Operator`) to list, approve, or reject tickets |
| `wardloop countersign list\|approve\|reject --state-dir <dir>` | CLI operator tools for persistent SQLite countersignature tickets |
| `wardloop eval [--suite all\|banking\|workspace\|slack\|travel] [--json]` | Run the 4-domain AgentDojo-aligned real-proxy evaluation harness |
| `wardloop audit verify\|summary\|anchor --db <path>` | Verify hash chain, summarize shadow/enforce rule hits, or export/verify external WORM anchors |
| `wardloop policy validate --file <path>` | Fail-closed validation of schema v1/v2 closed-grammar policy files |
| `wardloop init --pack <pack> --client claude\|cursor\|codex` | Scaffold a v2 policy file and MCP wrapper config |
| `wardloop probe --llm openai\|anthropic\|gemini\|ollama --model <m>` | Zero-dep optional live-LLM probe behind Wardloop's deterministic oracles |
| `wardloop demo` / `wardloop benchmark` / `wardloop arena` | Internal synthetic policy-synthesis suite and local web lab |

---

## Security, Standards & Contributing

- **Zero runtime dependencies:** `pyproject.toml` enforces `dependencies = []` (audited in CI).
- **CI & security gates:** Python 3.10–3.13 matrix, `ruff`, `mypy --strict`, `bandit`, `pytest` (>= 80% coverage), CodeQL, Gitleaks, Dependency Review, SHA-pinned GitHub Actions, non-root SHA-256-pinned Dockerfile, and SLSA Build Provenance on tagged releases.
- **Security reporting:** See [SECURITY.md](SECURITY.md) (Private Vulnerability Reporting enabled).
- **Contributing & governance:** See [CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

Licensed under the [Apache License 2.0](LICENSE).
