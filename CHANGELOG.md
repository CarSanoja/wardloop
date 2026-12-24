# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2026-12-24

### Security

- **CodeQL `py/http-response-splitting` fix (`mcp_http.py`):** Explicitly strip `\r`/`\n` and re-verify `_SESSION_ID_RE` directly at the `Mcp-Session-Id` response header sink.
- **CodeQL `py/polynomial-redos` fix (`taint.py`):** Replaced backtracking lookahead regexes (`_NUMBER_RE`, `_B64_CANDIDATE_RE`, `_HEX_CANDIDATE_RE`) with guaranteed `O(n)` linear scanners.

## [0.3.0] - 2026-12-24

### Security

- **Frozen startup policy & SHA-256 pinning:** `MCPSecurityProxy` now freezes its loaded policy in memory by default (`hot_reload=False`) and supports `--policy-sha256` verification at startup. Opt-in `--hot-reload` fails closed if a disk policy is emptied or malformed.
- **Per-session HTTP taint isolation:** Added bounded LRU `MCPSessionManager` (`--max-sessions`, `Mcp-Session-Id`, `--require-session-id`) so concurrent HTTP MCP clients never mix provenance or pending tool calls.
- **Proxy-owned upstream credentials:** Added `--upstream-auth-env` (`--upstream-auth-header`, `--upstream-auth-scheme`) in HTTP proxy mode; client `Authorization` headers are stripped by default so compromised agents never need or hold upstream MCP credentials.
- **External ledger anchoring:** Added `AuditLedger.export_anchor()` / `verify_anchor()` and `wardloop audit anchor --out|--verify` to detect full-database replacement, truncation, or rollback against external WORM checkpoints.
- **Out-of-band operator approval server:** Added authenticated `wardloop approval-server` (`X-Wardloop-Operator`, per-IP rate limiting) plus proxy `--wait-countersign` hold-and-release support and a 3-network separated-trust Docker Compose recipe (`deploy/separated-trust/compose.yaml`).

### Added

- **Positive provenance & bounded taint memory (`taint.py`):** Added `TrustLevel.TRUSTED_SOURCE`, `TaintReport.trusted_matches`, `is_arg_trusted()`, and bounded `deque(maxlen=max_records)` eviction with trusted-index rebuild.
- **Policy grammar v2 (`policy.py`):** Added `ALLOW` rules, unconditional `ALWAYS` syntax, `default_action`, `unknown_tool_action`, `ToolSpec` declarations (`tools` map), and positive-provenance predicates (`arg.<field>.not_trusted()`, `arg.<field>.trusted_from(<tool>)`) with deterministic precedence (`DENY > REQUIRE_COUNTERSIGN > ALLOW > default_action`).
- **Shadow observation mode:** Added `--mode observe` (`mcp_would_block` / `mcp_would_countersign`) and `wardloop audit summary` to quantify false positives before enabling enforcement.
- **Schema v2 packs & `payments_allowlist_mcp.json`:** Upgraded all 5 existing MCP packs to schema v2 with explicit `tools` classifications and added `payments_allowlist_mcp.json` (`default_action: DENY`, `unknown_tool_action: DENY`, `not_trusted()`), verified end-to-end through `MCPSecurityProxy.run_stdio()`.
- **4-domain AgentDojo-aligned evaluation harness (`wardloop eval`):** Evaluates `no_defense`, `taint_blacklist`, and `destination_control` across Banking, Workspace, Slack, and Travel through the real `MCPSecurityProxy`, explicitly exposing value-copy vs zero-copy semantic order ASR, plus an official `ethz-spylab/agentdojo` adapter in `benchmarks/agentdojo/`.

### Fixed

- **Hardcoded irreversible tool bug in MCP packs:** Fixed `MCPSecurityProxy` classifying tools only by a 6-tool hardcoded list, which previously prevented `merge_pull_request`, `delete_branch`, `create_payout`, `create_transfer`, and `update_bank_account` from triggering `REQUIRE_COUNTERSIGN` through the real proxy. Tools now resolve via policy `tools` specs > CLI overrides > advisory MCP `tools/list` annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`).
- **Pipelined provenance race on `READ_ONLY` tools:** `inspect_client_message()` now drains all in-flight ingest responses before evaluating any subsequent `tools/call` (not only mutating tools), fixing pipelined SQL-taint races such as `fetch_ticket` followed by `query`.
- **Countersign error diagnostics:** Included `rule_id` and `rule_dsl` in `COUNTERSIGN_REQUIRED` JSON-RPC error payloads.

### Changed

- **Honest, zero-hype positioning & documentation:** Refocused README (EN/ES), ROADMAP (EN/ES), threat model, policy grammar, architecture, deployment guides, and SVGs around deterministic destination control and separated-trust MCP deployments, clearly distinguishing offline synthetic traces from live-LLM AgentDojo runs.
- **Release workflow:** Gated PyPI OIDC publishing on repository variable `ENABLE_PYPI_PUBLISH == 'true'` so tagged GitHub Releases with SLSA Build Provenance succeed cleanly before PyPI Trusted Publisher setup.

## [0.2.0] - 2026-12-23

### Security

- **Arena operator key isolation:** Removed embedded operator key injection from `GET /` HTML and added a password-masked Operator Key input in the Arena UI plus `WARDLOOP_OPERATOR_KEY` environment support.
- **Arena rate limiting:** Added thread-safe sliding-window per-client-IP rate limiting (`429 Too Many Requests` + `Retry-After`) to all Arena `POST` endpoints (`--rate-limit`).
- **Evasion-hardened taint tracking:** Added deterministic multi-pass URL decoding, hex payload decoding, `\uXXXX`/`\xXX` Unicode unescaping, and zero-width character stripping in `TaintTracker`, plus `ATK-11` and `ATK-12` benchmark scenarios.

### Added

- **Persistent cross-process countersignatures:** Backed `CountersignGate` with atomic SQLite storage and `0600` operator key files (`--state-dir`), plus `wardloop countersign list|approve|reject`.
- **1-command MCP scaffolding (`wardloop init`):** Generates validated policy packs and MCP configs for Claude Code, Cursor, and Codex.
- **Zero-dependency live LLM adapter (`wardloop.llm_adapter` & `wardloop probe --llm`):** Probes OpenAI, Anthropic, Gemini, and Ollama via stdlib HTTP with strict scheme/redirect SSRF guards.
- **Ecosystem MCP policy packs:** Added `filesystem_mcp.json`, `github_mcp.json`, `postgres_mcp.json`, and `stripe_mcp.json`.
- **Streamable HTTP JSON-RPC MCP proxy (`wardloop.mcp_http`):** Added `wardloop proxy --upstream-url ... --listen ...` using stdlib `http.client`.

## [0.1.0] - 2026-12-23

### Added

- **Runtime Taint & Provenance Engine (`wardloop.taint`)**, **Closed-Grammar Policy Engine (`wardloop.policy`)**, **Structural Countersignature Gate (`wardloop.countersign`)**, **Closed-Loop Synthesis Engine (`wardloop.loop`, `wardloop.oracle`, `wardloop.synthesizer`)**, **Drop-In Stdio MCP Proxy (`wardloop.mcp_proxy`)**, **Local Web Arena (`wardloop.arena`)**, and **Tamper-Evident Audit Ledger (`wardloop.ledger`)**.
