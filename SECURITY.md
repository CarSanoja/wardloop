# Security Policy

> [Leer en Español](docs/es/SECURITY.md)

Wardloop is security infrastructure. We treat policy bypasses, taint-tracking evasions, countersignature forgery, and ledger integrity flaws as critical vulnerabilities.

## Supported Versions

| Version | Supported |
| --- | :---: |
| `0.1.x` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities via public GitHub issues.**

1. Use **[GitHub Private Vulnerability Reporting](https://github.com/CarSanoja/wardloop/security/advisories/new)** (`Security` -> `Advisories` -> `Report a vulnerability` on `https://github.com/CarSanoja/wardloop`).
2. Include a minimal deterministic reproduction (JSON-RPC transcript, policy rule DSL, or unit test), affected version, and expected vs. observed enforcement outcome.

### Response Commitments

- **Acknowledgment:** within **48 hours** of submission.
- **Triage & severity classification:** within **5 business days**.
- **Coordinated disclosure:** we work with reporters on a verified fix, regression test, and advisory credit before public publication.

## Security Design Invariants

Wardloop enforces the following non-negotiable security invariants:

1. **Zero external runtime dependencies:** Core enforcement runs exclusively on the Python standard library to minimize supply-chain risk.
2. **Closed, non-Turing-complete policy grammar:** Rules are parsed into a bounded AST. Wardloop never invokes `eval()`, `exec()`, or dynamic code loading when evaluating policies.
3. **Fail-closed parsing & authorization:** Malformed rules, unknown predicates, invalid countersignature tokens, or mismatched argument SHA-256 digests are rejected unconditionally.
4. **Cryptographic countersignature binding:** Irreversible tool approvals use constant-time `HMAC-SHA256` bound to `(ticket_id, signer_id, tool_name, canonical_arguments_sha256, single_use_nonce)` with TTL expiration to prevent TOCTOU tampering and replay attacks.
5. **Pipelined MCP synchronization:** The stdio MCP proxy blocks downstream evaluation of mutating `tools/call` messages while any untrusted read response is still in flight, preventing race-condition taint bypasses.
6. **Loopback-by-default Arena with synthetic state:** The interactive Purple-Team Arena binds to `127.0.0.1` by default, operates strictly on synthetic fixtures, enforces security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`), and requires an explicit operator secret for policy mutations.

See [Threat Model](docs/en/THREAT_MODEL.md) for explicit trust boundaries, attacker capabilities, and out-of-scope threats.
