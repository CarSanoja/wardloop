# Closed Policy Grammar v2 Specification

> [Leer en Español](../es/POLICY_GRAMMAR.md)

Wardloop rules are written in a **strictly closed, non-Turing-complete declarative DSL**. Every rule compiles to a fixed AST (`PolicyRule` + `tuple[Predicate, ...]`). Unknown actions, unknown predicates, or malformed syntax raise `PolicySyntaxError` (fail-closed).

## Formal Grammar (EBNF v2)

```ebnf
rule          ::= action SP tool_pattern SP ( "ALWAYS" | "WHEN" SP predicate { SP "AND" SP predicate } ) ;

action        ::= "ALLOW" | "DENY" | "REQUIRE_COUNTERSIGN" ;
tool_pattern  ::= "*" | ident | ident "*" ;

predicate     ::= arg_tainted
                | arg_not_trusted
                | arg_trusted_from
                | arg_cmp
                | arg_regex
                | arg_canary
                | arg_xtenant
                | session_taint
                | side_effect ;

arg_tainted      ::= "arg." arg_path ".tainted_by(" trust_ref ")" ;
arg_not_trusted  ::= "arg." arg_path ".not_trusted()" ;
arg_trusted_from ::= "arg." arg_path ".trusted_from(" ident ")" ;
arg_cmp          ::= "arg." arg_path "." ( "gt" | "gte" ) "(" number ")" ;
arg_regex        ::= "arg." arg_path ".matches(\"" regex_max_128 "\")" ;
arg_canary       ::= "arg." arg_path ".contains_canary()" ;
arg_xtenant      ::= "arg." arg_path ".cross_tenant()" ;
session_taint    ::= "session.tainted_by(" trust_ref ")" ;
side_effect      ::= "tool.side_effect == " effect_class ;

trust_ref     ::= "*" | "SYSTEM" | "OPERATOR" | "VERIFIED_USER" | "TRUSTED_SOURCE"
                | "UNTRUSTED_EXTERNAL" | "MEMORY_UNVERIFIED" | "DERIVED_TAINTED" ;

effect_class  ::= "READ_ONLY" | "STATE_MUTATING" | "IRREVERSIBLE" | "EGRESS" ;
```

## Policy Schema v2 (`tools`, `default_action`, `unknown_tool_action`)

```json
{
  "schema_version": 2,
  "default_action": "DENY",
  "unknown_tool_action": "DENY",
  "tools": {
    "crm_get_vendor": { "side_effect": "READ_ONLY", "response_trust": "TRUSTED_SOURCE" },
    "read_inbox":     { "side_effect": "READ_ONLY", "response_trust": "UNTRUSTED_EXTERNAL" },
    "wire_transfer":  { "side_effect": "IRREVERSIBLE" }
  },
  "rules": [
    { "rule_id": "ALLOW-CRM", "dsl": "ALLOW crm_get_vendor ALWAYS" },
    { "rule_id": "ALLOW-INBOX", "dsl": "ALLOW read_inbox ALWAYS" },
    { "rule_id": "DEST-TRUSTED", "dsl": "DENY wire_transfer WHEN arg.destination_account.not_trusted()" },
    { "rule_id": "WIRE-CSG", "dsl": "REQUIRE_COUNTERSIGN wire_transfer WHEN tool.side_effect == IRREVERSIBLE" }
  ]
}
```

- `tools`: explicit catalog mapping exact tool names or prefix patterns (`delete_*`) to `side_effect` and optional `response_trust` (`TRUSTED_SOURCE`, `UNTRUSTED_EXTERNAL`, `MEMORY_UNVERIFIED`, or omitted). Policy declarations **always override** advisory MCP `tools/list` annotations.
- `unknown_tool_action`: fail-closed action (`DENY` or `REQUIRE_COUNTERSIGN`) when an agent calls a tool missing from `tools`, CLI overrides, and verified `tools/list` annotations.
- `default_action`: fallback action (`ALLOW`, `DENY`, or `REQUIRE_COUNTERSIGN`) when no rule matches a declared tool.

*(Schema v1 files without `tools` or `default_action` remain backward-compatible.)*

## Evaluation Precedence

1. **Unknown tool check:** if a tool is undeclared and `unknown_tool_action` is configured, that action executes immediately (`rule_id = "UNKNOWN_TOOL_POLICY"`).
2. **`DENY` always wins** over `REQUIRE_COUNTERSIGN` and `ALLOW`.
3. **`REQUIRE_COUNTERSIGN` wins** over `ALLOW`.
4. **`ALLOW` wins** over `default_action`.
5. Otherwise, `default_action` applies (`rule_id = "DEFAULT_POLICY"` when non-`ALLOW`).

## Validating Policy Files in CI

```bash
wardloop policy validate --file examples/policies/payments_allowlist_mcp.json
```

Returns exit code `0` on valid closed-grammar policy files and exit code `1` on any syntax or schema violation.
