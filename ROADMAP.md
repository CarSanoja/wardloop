# Roadmap

> [Leer en Español](docs/es/ROADMAP.md)

Wardloop grows deliberately: every milestone must preserve **zero runtime dependencies in core**, **fail-closed deterministic semantics**, and **verifiable regression evidence**.

## `v0.1.0` — Foundation *(Shipped)*

- [x] Runtime provenance & taint tracking (`exact`, `substring`, `numeric`, Base64 decoding)
- [x] Closed-grammar deterministic policy engine with SHA-256 lineage & 1-click rollback
- [x] Structural single-use `HMAC-SHA256` countersignature gate (anti-TOCTOU, anti-replay)
- [x] Deterministic state-based damage oracles + candidate rule synthesizer + `6/6` golden gate
- [x] Built-in 10-attack OWASP Agentic / MCP benchmark (`10/10 -> 0/10`)
- [x] Drop-in stdio MCP JSON-RPC 2.0 security proxy with pipelined taint synchronization
- [x] Interactive Live Purple-Team Web Arena (EN/ES) + SHA-256 SQLite audit ledger

## `v0.2.0` — Transport, Evasion & Ecosystem Hardening *(Shipped)*

- [x] Streamable HTTP JSON-RPC MCP transport proxy mode (`wardloop proxy --upstream-url`)
- [x] Additional deterministic taint decoders (double-URL-encoding, hex, Unicode escapes, zero-width stripping) + `ATK-11`/`ATK-12` evasion benchmarks
- [x] Community MCP policy packs (`filesystem`, `github`, `postgres`, `stripe`) + 1-command `wardloop init` scaffolding
- [x] Persistent SQLite countersignature store + `wardloop countersign list|approve|reject` CLI
- [x] Zero-dependency optional live LLM adapter (`wardloop probe --llm openai|anthropic|gemini|ollama`)
- [x] Arena security hardening (operator key isolated from HTML + per-IP sliding-window rate limiter)
- [ ] PyPI Trusted Publishing (OIDC) package release (`uvx wardloop`)

## `v0.3.0` — Multi-Agent & Enterprise Observability

- [ ] Cross-agent taint propagation across multi-agent handoffs and shared memory stores
- [ ] OpenTelemetry (OTLP/JSON) structured security event export without runtime bloat
- [ ] Optional Pluggable LLM Adversarial Mutator adapter (strictly sandboxed behind deterministic oracles)
- [ ] Public benchmark leaderboard report generator (`wardloop benchmark --report`)

## `v1.0.0` — Stable Policy Grammar Guarantee

- [ ] Frozen closed-grammar EBNF v1 specification with backward-compatibility contract
- [ ] Independent third-party security audit & OpenSSF Best Practices badge
