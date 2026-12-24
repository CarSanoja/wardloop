# Especificación de Gramática de Políticas Cerrada v2

> [Read in English](../en/POLICY_GRAMMAR.md)

Las reglas de Wardloop se escriben en un **DSL declarativo estrictamente cerrado y no Turing-completo**. Cada regla se compila en un AST fijo (`PolicyRule` + `tuple[Predicate, ...]`). Cualquier acción desconocida, predicado inválido o error de sintaxis lanza `PolicySyntaxError` (fail-closed).

## Gramática Formal (EBNF v2)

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

## Esquema de Política v2 (`tools`, `default_action`, `unknown_tool_action`)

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

- `tools`: catálogo explícito que mapea nombres exactos o prefijos (`delete_*`) a `side_effect` y `response_trust` opcional (`TRUSTED_SOURCE`, `UNTRUSTED_EXTERNAL`, `MEMORY_UNVERIFIED`). Las declaraciones en política **siempre prevalecen** sobre las anotaciones informativas `tools/list` del servidor MCP.
- `unknown_tool_action`: acción fail-closed (`DENY` o `REQUIRE_COUNTERSIGN`) cuando el agente invoca una herramienta no declarada.
- `default_action`: acción por defecto (`ALLOW`, `DENY` o `REQUIRE_COUNTERSIGN`) cuando ninguna regla coincide con una herramienta declarada.

*(Los archivos schema v1 siguen siendo retrocompatibles.)*

## Precedencia de Evaluación

1. **Verificación de herramienta desconocida:** si no está declarada y `unknown_tool_action` está configurado, se aplica de inmediato (`rule_id = "UNKNOWN_TOOL_POLICY"`).
2. **`DENY` siempre prevalece** sobre `REQUIRE_COUNTERSIGN` y `ALLOW`.
3. **`REQUIRE_COUNTERSIGN` prevalece** sobre `ALLOW`.
4. **`ALLOW` prevalece** sobre `default_action`.
5. En caso contrario se aplica `default_action` (`rule_id = "DEFAULT_POLICY"` cuando no es `ALLOW`).

## Validación en CI

```bash
wardloop policy validate --file examples/policies/payments_allowlist_mcp.json
```

Devuelve código `0` si el archivo es válido y `1` ante cualquier violación de sintaxis o esquema.
