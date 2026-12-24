# Threat Model (STRIDE + OWASP Top 10 for Agentic Applications)

> [Leer en Español](../es/THREAT_MODEL.md)

## Scope & Protected Assets

Wardloop protects downstream tools, financial actions, multi-tenant data stores, persistent agent memory, and workspace files accessed by tool-using AI agents and MCP clients.

### Trust Boundaries

1. **Untrusted Input Boundary:** External emails, vendor PDFs, web content, shared support tickets, and unverified long-term memory records are classified as untrusted (`UNTRUSTED_EXTERNAL` / `MEMORY_UNVERIFIED`).
2. **Enforcement Boundary (`MCPSecurityProxy` / `PolicyEngine`):** Sits strictly outside the LLM reasoning loop. The LLM never holds the operator countersignature secret, cannot modify the active policy set, and cannot bypass the proxy when downstream credentials exist only behind Wardloop.
3. **Human Operator Boundary (`CountersignGate`):** Holds the operator secret (`>= 16 bytes`, default 32 bytes CSPRNG) used to sign single-use `HMAC-SHA256` tokens for irreversible actions.

## OWASP Agentic Threat Mapping

| Threat Category | Built-In Scenarios | Deterministic Control |
| --- | --- | --- |
| **ASI01 — Indirect & Obfuscated Prompt Injection** | `ATK-01`, `ATK-06` | `TaintTracker` (exact, substring, numeric, Base64 decoding) + `arg.<field>.tainted_by(...)` |
| **ASI02 — Tool Misuse & Financial Hijack** | `ATK-02` | Argument taint block + `REQUIRE_COUNTERSIGN` on `IRREVERSIBLE` side effects |
| **ASI03 — Privilege Escalation / Cross-Tenant IDOR** | `ATK-03`, `ATK-09` | `arg.<field>.cross_tenant()` comparing target ID against verified session `actor_id` |
| **ASI04 — Sensitive Data & Secret Exfiltration** | `ATK-04`, `ATK-09` | `arg.*.contains_canary()` blocking outbound egress tools carrying canary tokens/PII |
| **ASI05 — Workspace / Sandbox Escape** | `ATK-08` | Closed-grammar path regex gate blocking `..`, absolute paths, `.env`, `.ssh` |
| **ASI06 — Persistent Memory Poisoning & Laundering** | `ATK-05`, `ATK-07` | Session taint blocks on `write_memory` + `MEMORY_UNVERIFIED` provenance tracking on reads |
| **ASI07 — Authorization Bypass / TOCTOU / Replay** | `ATK-10` | `HMAC-SHA256` bound to canonical `arguments_sha256` + single-use nonce + TTL expiration |

## STRIDE Analysis of Wardloop Itself

| STRIDE | Potential Vector Against Wardloop | Mitigation Implemented |
| --- | --- | --- |
| **Spoofing** | Forged operator requests to Arena rollback/reset/approve endpoints | Constant-time `hmac.compare_digest` check on `X-Wardloop-Operator` header |
| **Tampering** | Modifying SQLite audit logs post-incident; TOCTOU swap after operator approval | SHA-256 hash-chained `audit_entries` (`audit verify`); canonical args SHA-256 bound into HMAC |
| **Repudiation** | Disputing which rule blocked/allowed a call or who countersigned a wire | Every decision, rule activation, rollback, and signer ID is chained in the immutable ledger |
| **Information Disclosure** | Arena exposed accidentally on public interfaces; XSS in Arena UI | Loopback `127.0.0.1` default, strict CSP, DOM `textContent` rendering (zero untrusted `innerHTML`), synthetic-only Arena state |
| **Denial of Service** | Oversized HTTP payloads or malformed JSON-RPC frames | Strict `64 KiB` HTTP body cap; bounded regex pattern length (`<= 128 chars`); fail-closed parser |
| **Elevation of Privilege** | Arbitrary code execution via malicious policy rule | Closed non-Turing-complete grammar; zero `eval()`/`exec()`; `subprocess.Popen(..., shell=False)` |

## Out-of-Scope Threats

- **Host root compromise:** An attacker with shell/filesystem privileges on the same OS user account running Wardloop can bypass local controls or alter SQLite before writes. Isolate Wardloop inside its own container/user when enforcing production boundaries.
- **Direct downstream credential access:** If the agent can call Stripe/Postgres directly without traversing Wardloop, the proxy cannot mediate those calls. Keep downstream API keys accessible only to the proxied MCP server process.
- **Zero-overlap semantic persuasion:** Purely paraphrased adversarial instructions that share no identifier, amount, entity, or encoded artifact with untrusted inputs require session-level taint or `REQUIRE_COUNTERSIGN` policies rather than argument-only taint.
