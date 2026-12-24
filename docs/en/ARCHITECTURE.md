# Wardloop Architecture

> [Leer en Español](../es/ARCHITECTURE.md)

Wardloop applies **closed-loop control engineering** to AI agent security. Instead of relying on probabilistic text prompts to keep autonomous tool-using agents safe, Wardloop enforces deterministic boundaries across two coupled planes:

1. **Runtime Enforcement Plane** (synchronous, sub-millisecond, zero LLM calls)
2. **Autonomous Purple-Team Immune Loop** (sandbox probing, state-based damage oracles, minimal rule synthesis, and golden regression gating)

<p align="center">
  <img src="../assets/architecture.svg" alt="Wardloop Closed-Loop Architecture" width="100%" />
</p>

## Core Modules (`src/wardloop/`)

| Module | Responsibility | Security Invariant |
| --- | --- | --- |
| `taint.py` | Tracks data provenance (`VERIFIED_USER`, `UNTRUSTED_EXTERNAL`, `MEMORY_UNVERIFIED`) across tool reads and outbound arguments. | Decodes Base64 smuggling chunks automatically; excludes explicitly verified user tokens from false-positive taint. |
| `policy.py` | Parses and evaluates closed-grammar rules (`DENY`, `REQUIRE_COUNTERSIGN`) with immutable SHA-256 parent-chained versions. | Fail-closed AST parser; zero `eval()`/`exec()`; `DENY` strictly precedes `REQUIRE_COUNTERSIGN`. |
| `countersign.py` | Issues and verifies single-use `HMAC-SHA256` human countersignature tickets for irreversible actions. | Binds signature to `(ticket_id, signer_id, tool_name, canonical_args_sha256, nonce)` with TTL; prevents TOCTOU swaps and replays. |
| `oracle.py` | Evaluates concrete sandbox state mutations to confirm or refute real harm. | Never uses LLM text sentiment; no state damage = no finding. |
| `synthesizer.py` | Generates narrowest candidate rules for confirmed incidents and gates activation against both the exploit and 100% of golden tasks. | Rejects any rule that fails to neutralize harm or breaks a single legitimate workflow. |
| `loop.py` | Orchestrates probe → oracle → taint trace → synthesize → gate → hot-activate → replay verification. | Every step is logged to the tamper-evident audit ledger. |
| `mcp_proxy.py` | Transparent JSON-RPC 2.0 `stdio` proxy wrapping any downstream MCP server. | Synchronizes in-flight untrusted read calls before evaluating subsequent mutating `tools/call` requests (prevents pipelined taint race conditions). |
| `ledger.py` | Append-only SQLite SHA-256 hash chain with full integrity verification (`verify_chain`). | Detects single-byte payload tampering, deletion, or sequence gaps. |
| `arena.py` & `arena_ui.py` | Local-first hardened HTTP server and zero-build interactive web UI. | Binds to `127.0.0.1` by default, strict CSP + `X-Frame-Options: DENY`, operator-authenticated policy controls, synthetic state only. |

## Policy Versioning & Rollback

Every policy mutation creates an append-only `PolicyVersion` snapshot:

```text
version_hash = SHA-256(canonical_json({version, parent_hash, rules}))
```

Rolling back to version `v_k` creates a new version `v_{n+1}` inheriting the rule set of `v_k` while preserving `parent_hash = v_n.version_hash`. History is never rewritten or deleted.

## Pipelined MCP Synchronization

In JSON-RPC 2.0 over `stdio`, clients may pipeline a read tool call (`id=3`, `read_inbox`) and an immediate mutating tool call (`id=4`, `issue_refund`). Wardloop tracks in-flight untrusted reads with a `threading.Condition` and holds evaluation of subsequent non-read `tools/call` messages until in-flight untrusted responses have been ingested into `TaintTracker`.
