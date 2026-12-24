# Architecture Overview

> [Leer en Español](../es/ARCHITECTURE.md)

Wardloop is structured as a minimal, zero-dependency Python 3.10+ package (`src/wardloop/`) built around **deterministic destination control** and **strict trust separation** for MCP agents.

## Core Modules

| Module | Responsibility |
| --- | --- |
| `src/wardloop/taint.py` | Bounded (`deque(maxlen=max_records)`) positive & untrusted provenance tracker (`TRUSTED_SOURCE`, `UNTRUSTED_EXTERNAL`, `MEMORY_UNVERIFIED`), exact/substring/numeric matching, and evasion decoders (Base64, double-URL, hex, Unicode escapes, zero-width stripping). |
| `src/wardloop/policy.py` | Closed, non-Turing-complete EBNF v2 policy parser and fail-closed evaluator supporting `ALLOW`, `DENY`, `REQUIRE_COUNTERSIGN`, `ALWAYS`, `default_action`, `unknown_tool_action`, `ToolSpec` catalogs, positive-provenance predicates (`not_trusted()`, `trusted_from()`), and parent-hashed policy lineage. |
| `src/wardloop/countersign.py` | Persistent SQLite (`WAL`) single-use `HMAC-SHA256` countersignature gate bound to canonical `arguments_sha256` and `nonce`, with cross-process out-of-band polling (`wait_for_resolution`). |
| `src/wardloop/approval_server.py` | Zero-dependency HTTP operator approval API (`X-Wardloop-Operator` constant-time auth + per-IP sliding-window rate limiter) designed to run on an operator-only network unreachable from the agent. |
| `src/wardloop/mcp_proxy.py` | Transparent `stdio` JSON-RPC 2.0 MCP security proxy with policy `tools` + `tools/list` annotation classification, startup SHA-256 policy pinning (`hot_reload=False` default), pipelined provenance synchronization, shadow `--mode observe`, and out-of-band `--wait-countersign`. |
| `src/wardloop/mcp_http.py` | Streamable HTTP JSON-RPC 2.0 MCP proxy featuring bounded LRU per-session isolation (`MCPSessionManager`, `Mcp-Session-Id`) and proxy-owned upstream credential injection (`--upstream-auth-env`). |
| `src/wardloop/ledger.py` | Append-only SQLite SHA-256 hash-chained audit ledger with chain verification (`verify_chain`), shadow/enforce triage (`summarize`), and external WORM checkpoint anchoring (`export_anchor` / `verify_anchor`). |
| `src/wardloop/eval_harness.py` | 4-domain AgentDojo-aligned real-proxy evaluation harness (`wardloop eval`) comparing `no_defense`, `taint_blacklist`, and `destination_control` across benign utility, value-copy ASR, and zero-copy semantic order ASR. |
| `src/wardloop/loop.py`, `oracle.py`, `synthesizer.py`, `sandbox.py`, `attacks.py`, `arena.py` | Offline internal policy-synthesis demo (`wardloop demo`), state-based damage oracles, 12 synthetic fixtures, and local web Arena (`wardloop arena`). |
| `src/wardloop/llm_adapter.py`, `scaffold.py`, `cli.py` | Zero-dependency live-LLM prober (`wardloop probe`), `wardloop init` scaffolding, and unified CLI entrypoint. |

## Design Invariants

1. **Zero external runtime dependencies:** Enforced in `pyproject.toml` and CI.
2. **No dynamic code execution:** Zero `eval()`, `exec()`, `pickle`, or `shell=True`.
3. **Fail-closed defaults everywhere:** Unknown tools, malformed rules, mismatched `--policy-sha256`, missing `--upstream-auth-env`, tampered ledger anchors, and rejected/expired countersignatures always deny execution.
4. **Trust separation over obscurity:** Security properties rely on isolating the agent from upstream credentials, writable policy files, and `operator.key` — see [DEPLOYMENT.md](DEPLOYMENT.md).
