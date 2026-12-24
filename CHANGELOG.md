# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-23

### Added

- **Runtime Taint & Provenance Engine (`wardloop.taint`):** Deterministic provenance tracking across verified user input, untrusted external tool responses, and unverified memory — including exact, substring, numeric, and Base64-smuggled payload detection.
- **Closed-Grammar Policy Engine (`wardloop.policy`):** Non-Turing-complete declarative DSL (`DENY`, `REQUIRE_COUNTERSIGN`), fail-closed AST evaluation, SHA-256 parent-chained policy versioning, and 1-click audit-preserving rollback.
- **Structural Countersignature Gate (`wardloop.countersign`):** Single-use `HMAC-SHA256` operator countersignatures bound to canonicalized tool arguments SHA-256 and nonce, preventing TOCTOU argument swaps and replay attacks.
- **Autonomous Closed-Loop Immune Engine (`wardloop.loop`, `wardloop.oracle`, `wardloop.synthesizer`):** State-based deterministic damage oracles, minimal rule synthesis, and 100% golden-task non-regression gating.
- **Built-In OWASP Agentic / MCP Benchmark (`wardloop.attacks`):** 10 realistic attack scenarios + 6 golden legitimate workflows demonstrating `10/10 -> 0/10` state damage reduction with `6/6` golden tasks preserved.
- **Drop-In Stdio MCP Security Proxy (`wardloop.mcp_proxy`):** Zero-dependency JSON-RPC 2.0 proxy with pipelined taint synchronization, hot-reloading policies, and built-in synthetic `sample-mcp` server.
- **Interactive Live Purple-Team Web Arena (`wardloop.arena`):** Hardened local HTTP server with EN/ES UI toggle, custom exploit console, live closed-loop visualizer, countersignature queue, and ledger verification badge.
- **Tamper-Evident Audit Ledger (`wardloop.ledger`):** Append-only SQLite SHA-256 hash chain with `wardloop audit verify`.
- **Full Bilingual Documentation (EN / ES) & OpenSSF Security Suite:** Threat model, formal policy grammar, MCP integration guide, Arena guide, CI matrix, CodeQL, Bandit, Gitleaks, and OpenSSF Scorecard workflows.
