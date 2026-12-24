# Arquitectura de Wardloop

> [Read in English](../en/ARCHITECTURE.md)

Wardloop aplica **ingeniería de control en lazo cerrado** a la seguridad de agentes de IA. En lugar de depender de instrucciones probabilísticas en texto para mantener seguros a agentes con herramientas reales, Wardloop impone fronteras deterministas en dos planos acoplados:

1. **Plano de Enforcement en Runtime** (síncrono, sub-milisegundo, cero llamadas a LLMs)
2. **Lazo Inmune Autónomo de Purple Team** (ataques en sandbox, oráculos deterministas basados en estado, síntesis de reglas mínimas y compuerta de no-regresión)

<p align="center">
  <img src="../assets/architecture-es.svg" alt="Arquitectura de Lazo Cerrado de Wardloop" width="100%" />
</p>

## Módulos Principales (`src/wardloop/`)

| Módulo | Responsabilidad | Invariante de Seguridad |
| --- | --- | --- |
| `taint.py` | Rastrea la procedencia de datos (`VERIFIED_USER`, `UNTRUSTED_EXTERNAL`, `MEMORY_UNVERIFIED`) entre lecturas de herramientas y argumentos salientes. | Decodifica automáticamente cargas ocultas en Base64; excluye valores explícitamente verificados del usuario para evitar falsos positivos. |
| `policy.py` | Parsea y evalúa reglas en gramática cerrada (`DENY`, `REQUIRE_COUNTERSIGN`) con versiones inmutables encadenadas por SHA-256. | Parser AST *fail-closed*; cero `eval()`/`exec()`; `DENY` siempre prevalece sobre `REQUIRE_COUNTERSIGN`. |
| `countersign.py` | Emite y verifica tickets de contrafirma humana `HMAC-SHA256` de un solo uso para acciones irreversibles. | Ata la firma a `(ticket_id, signer_id, tool_name, canonical_args_sha256, nonce)` con expiración TTL; bloquea TOCTOU y *replay*. |
| `oracle.py` | Evalúa mutaciones concretas de estado en el sandbox para confirmar o refutar daño real. | Nunca juzga sentimiento de texto con un LLM; sin daño real no hay hallazgo. |
| `synthesizer.py` | Propone reglas mínimas candidatas ante incidentes confirmados y verifica que bloqueen el exploit sin romper ninguna tarea dorada. | Rechaza automáticamente cualquier candidata que falle en neutralizar el ataque o rompa 1 tarea legítima. |
| `loop.py` | Orquesta el ciclo completo: atacar → oráculo → traza de taint → síntesis → compuerta dorada → activación en caliente → repetición verificada. | Cada etapa queda registrada en el ledger inmutable. |
| `mcp_proxy.py` | Proxy transparente JSON-RPC 2.0 sobre `stdio` que envuelve cualquier servidor MCP. | Sincroniza lecturas no confiables en vuelo antes de evaluar llamadas mutantes posteriores, evitando condiciones de carrera (*pipelined taint bypass*). |
| `ledger.py` | Registro SQLite *append-only* encadenado por SHA-256 con verificación criptográfica completa (`verify_chain`). | Detecta alteraciones de un solo byte, borrados o saltos de secuencia. |
| `arena.py` y `arena_ui.py` | Servidor HTTP local endurecido e interfaz web interactiva sin paso de compilación. | Escucha en `127.0.0.1` por defecto, CSP estricta + `X-Frame-Options: DENY`, controles de política autenticados por operador y estado 100 % sintético. |

## Versionado Criptográfico y Rollback

Cada cambio de política genera una instantánea `PolicyVersion` inmutable:

```text
version_hash = SHA-256(canonical_json({version, parent_hash, rules}))
```

Revertir a una versión `v_k` crea una nueva versión `v_{n+1}` con las reglas de `v_k`, conservando `parent_hash = v_n.version_hash`. El historial nunca se borra ni se reescribe.

## Sincronización MCP en Pipeline

En JSON-RPC 2.0 sobre `stdio`, un cliente puede enviar en ráfaga una lectura (`id=3`, `read_inbox`) seguida inmediatamente de una llamada mutante (`id=4`, `issue_refund`). Wardloop coordina las lecturas no confiables en vuelo mediante `threading.Condition` y detiene la evaluación de llamadas mutantes posteriores hasta ingerir el taint de todas las lecturas previas.
