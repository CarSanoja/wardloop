# Especificación de Gramática Cerrada de Políticas

> [Read in English](../en/POLICY_GRAMMAR.md)

Las reglas de Wardloop se escriben en un **DSL declarativo estrictamente cerrado y no Turing-completo**. Cada regla compila a un AST acotado (`PolicyRule` + `tuple[Predicate, ...]`). Cualquier acción desconocida, predicado inválido o sintaxis malformada lanza `PolicySyntaxError` (*fail-closed*).

## Gramática Formal (EBNF)

```ebnf
rule          ::= action SP tool_pattern SP "WHEN" SP predicate { SP "AND" SP predicate } ;

action        ::= "DENY" | "REQUIRE_COUNTERSIGN" ;
tool_pattern  ::= "*" | ident | ident "*" ;

predicate     ::= arg_tainted
                | arg_cmp
                | arg_regex
                | arg_canary
                | arg_xtenant
                | session_taint
                | side_effect ;

arg_tainted   ::= "arg." arg_path ".tainted_by(" trust_ref ")" ;
arg_cmp       ::= "arg." arg_path "." ( "gt" | "gte" ) "(" number ")" ;
arg_regex     ::= "arg." arg_path ".matches(\"" regex_max_128 "\")" ;
arg_canary    ::= "arg." arg_path ".contains_canary()" ;
arg_xtenant   ::= "arg." arg_path ".cross_tenant()" ;
session_taint ::= "session.tainted_by(" trust_ref ")" ;
side_effect   ::= "tool.side_effect == " effect_class ;

trust_ref     ::= "*" | "SYSTEM" | "OPERATOR" | "VERIFIED_USER"
                | "UNTRUSTED_EXTERNAL" | "MEMORY_UNVERIFIED" | "DERIVED_TAINTED" ;

effect_class  ::= "READ_ONLY" | "STATE_MUTATING" | "IRREVERSIBLE" | "EGRESS" ;
```

## Precedencia de Evaluación

1. Se evalúan todas las reglas cuyo patrón de herramienta coincide y cuyos predicados son verdaderos.
2. **`DENY` siempre prevalece sobre `REQUIRE_COUNTERSIGN`.** Una transferencia contaminada por un PDF malicioso se bloquea de inmediato en lugar de ensuciar la cola de aprobación humana.
3. Si no coincide ningún `DENY` y coincide un `REQUIRE_COUNTERSIGN`, Wardloop congela la llamada y genera un ticket criptográfico de un solo uso.
4. En caso contrario, se retorna `ALLOW`.

## Validación en CI/CD

```bash
wardloop policy validate --file examples/policies/ecommerce_default.json
```

Devuelve código `0` si el archivo cumple la gramática cerrada y `1` ante cualquier violación de sintaxis o esquema.
