# ADR-0001: Closed Non-Turing-Complete Policy Grammar & Zero Runtime Dependencies

- **Status:** Accepted
- **Date:** 2026-12-23
- **Author:** Carlos Eduardo Sanoja (`@CarSanoja`)

## Context

AI agent guardrails typically fail along two failure modes:

1. **Probabilistic classifiers:** Using an LLM or text classifier to decide whether a tool call is safe introduces latency, API keys, non-determinism, and evasion via paraphrasing or encoding.
2. **Turing-complete rule engines & heavy dependency trees:** Allowing arbitrary Python expressions or importing large security frameworks exposes the enforcement plane itself to supply-chain compromise, policy-injection RCE, and slow cold starts when wrapping `stdio` MCP servers.

## Decision

1. **Closed policy grammar:** Wardloop enforces a strict, bounded declarative DSL parsed into typed immutable `Predicate` AST nodes (`src/wardloop/policy.py`). Neither `eval()`, `exec()`, nor dynamic imports are permitted anywhere in policy parsing or evaluation.
2. **Zero external runtime dependencies:** `[project.dependencies]` in `pyproject.toml` remains empty (`[]`). All runtime capabilities — JSON-RPC 2.0 stdio proxying, SQLite SHA-256 ledger, `HMAC-SHA256` countersignatures, taint tracking, and the local HTTP Arena — run exclusively on the Python 3.10+ standard library.

## Security Implications

- Eliminates transitive runtime supply-chain attack surface (zero third-party wheels executed inside the security proxy).
- Eliminates policy-to-RCE escalation even if an untrusted rule string is passed to `parse_rule()`.
- Keeps cold start of `wardloop proxy` under 50 ms so developers can wrap Claude Code, Codex, and Cursor MCP servers transparently.

## Alternatives Considered

- **OPA / Rego sidecar:** Powerful and mature, but adds a Go binary/runtime installation dependency that increases adoption friction for local MCP developers. Future optional OPA bridge adapters may live outside core.
- **Python lambda/DSL rules:** Flexible, but impossible to guarantee termination, sandboxing, or safe automated synthesis by the immune loop.

## Consequences

- New predicate kinds require explicit AST support, fail-closed validation, unit tests, and bilingual grammar documentation.
- Core stays auditable in a single sitting (~1,700 lines of strict-typed stdlib Python).
