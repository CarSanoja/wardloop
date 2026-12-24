# Roadmap

> [Leer en Español](docs/es/ROADMAP.md)

**Product Focus:** Deterministic destination control and argument-bound cryptographic countersignature for **MCP-only agents (no shell) that move money or sensitive data** (payments, treasury, support, backoffice), deployed separated from the human operator.

Every milestone preserves **zero runtime dependencies in core**, **fail-closed deterministic semantics**, and **verifiable end-to-end proxy evidence**.

## `v0.1.0` — Core Primitives *(Shipped)*

- [x] Runtime provenance & taint tracking (`exact`, `substring`, `numeric`, Base64 decoding)
- [x] Closed-grammar policy engine (`DENY`, `REQUIRE_COUNTERSIGN`) with SHA-256 lineage & rollback
- [x] Single-use `HMAC-SHA256` countersignature gate bound to canonical arguments SHA-256 & nonce
- [x] Stdio MCP JSON-RPC 2.0 proxy, SHA-256 SQLite audit ledger, offline synthetic demo & local Arena

## `v0.2.0` — Transport, Evasion & Persistence *(Shipped)*

- [x] Streamable HTTP JSON-RPC MCP proxy transport (`wardloop proxy --upstream-url`)
- [x] Additional deterministic taint decoders (double-URL, hex, Unicode escapes, zero-width stripping)
- [x] Persistent SQLite countersignature store (`--state-dir`) + `wardloop countersign` CLI
- [x] Zero-dependency optional live-LLM prober (`wardloop probe --llm`) & `wardloop init` scaffolding
- [x] Arena security hardening (operator key isolated from HTML + per-IP sliding-window rate limiter)

## `v0.3.0` — Destination Control, Trust Separation & Honest Evaluation *(Shipped)*

- [x] **Policy-driven & `tools/list` tool classification:** Explicit `tools` specs (`side_effect` + `response_trust`) in schema v2 plus fail-closed `unknown_tool_action` and advisory MCP `ToolAnnotations` support (eliminating hardcoded tool-prefix reliance)
- [x] **Allowlists & positive provenance:** `ALLOW` rules, `ALWAYS` syntax, `default_action`, `TRUSTED_SOURCE` tracking, `arg.<field>.not_trusted()`, `arg.<field>.trusted_from(<tool>)`, and bounded taint memory (`max_records`)
- [x] **Shadow observation mode:** `--mode observe` (`mcp_would_block` / `mcp_would_countersign`) + `wardloop audit summary` to measure false positives before enforcing
- [x] **Frozen policy integrity:** Policy frozen in memory by default (`--policy-sha256` startup verification; `--hot-reload` strictly opt-in and fail-closed on malformed/emptied files)
- [x] **Per-session HTTP isolation & proxy-owned upstream auth:** Bounded LRU `MCPSessionManager` (`Mcp-Session-Id`, `--require-session-id`) and `--upstream-auth-env` stripping client auth headers
- [x] **Out-of-band operator approval & external ledger anchoring:** Authenticated `wardloop approval-server`, proxy `--wait-countersign`, `wardloop audit anchor`, and 3-network separated-trust Docker Compose recipe (`deploy/separated-trust/compose.yaml`)
- [x] **End-to-end verified v2 policy packs:** All 6 packs (including `payments_allowlist_mcp.json`) tested through the real `MCPSecurityProxy.run_stdio()`
- [x] **AgentDojo-aligned 4-domain evaluation harness & official adapter:** `wardloop eval` separating value-copy vs zero-copy semantic orders + `benchmarks/agentdojo/run_official_agentdojo.py`
- [x] **First tagged GitHub Release (`v0.3.0`)** with checksums & SLSA Build Provenance

## `v0.4.0` — External Live-LLM Evidence & Distribution *(Next)*

- [ ] Publish reproducible live-LLM `ethz-spylab/agentdojo` results (Benign Utility & ASR across Banking, Workspace, Slack, Travel for multiple open and proprietary models) with full transcripts and exact configs
- [ ] Enable PyPI Trusted Publishing (`uvx wardloop`) via OIDC
- [ ] Signed Ed25519 asymmetric countersignature option (so the proxy holds only the operator public key, never the signing private key)

## `v1.0.0` — Stable Policy Grammar v2 Guarantee

- [ ] Frozen closed-grammar EBNF v2 specification with semantic backward-compatibility contract
- [ ] Independent third-party security review & OpenSSF Best Practices badge

## Explicitly Parked / Non-Goals

To keep the core trustworthy and auditable, the following are **intentionally parked** until external live-LLM benchmark evidence is published:

- Cross-agent multi-hop taint propagation and OpenTelemetry exporter bloat
- LLM-driven adversarial mutators or synthetic leaderboard generators
- Securing local coding agents with shared-user shell/filesystem access (requires OS sandbox + IDE hooks, not an MCP proxy)
