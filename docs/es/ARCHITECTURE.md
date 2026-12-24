# Resumen de Arquitectura

> [Read in English](../en/ARCHITECTURE.md)

Wardloop es un paquete mínimo de Python 3.10+ sin dependencias externas en runtime (`src/wardloop/`), construido alrededor del **control determinista de destino** y la **separación estricta de confianza** para agentes MCP.

## Módulos Principales

| Módulo | Responsabilidad |
| --- | --- |
| `src/wardloop/taint.py` | Rastreador acotado (`deque(maxlen=max_records)`) de procedencia positiva y no confiable (`TRUSTED_SOURCE`, `UNTRUSTED_EXTERNAL`, `MEMORY_UNVERIFIED`), coincidencia exacta/subcadena/numérica y decodificadores anti-evasión (Base64, doble URL, hex, escapes Unicode, zero-width). |
| `src/wardloop/policy.py` | Analizador y evaluador fail-closed de gramática cerrada EBNF v2 con soporte para `ALLOW`, `DENY`, `REQUIRE_COUNTERSIGN`, `ALWAYS`, `default_action`, `unknown_tool_action`, catálogo `ToolSpec`, predicados de procedencia positiva (`not_trusted()`, `trusted_from()`) y linaje con hash padre. |
| `src/wardloop/countersign.py` | Compuerta persistente SQLite (`WAL`) de contrafirma `HMAC-SHA256` de un solo uso atada a `arguments_sha256` canónico y `nonce`, con espera fuera de banda entre procesos (`wait_for_resolution`). |
| `src/wardloop/approval_server.py` | Servidor HTTP sin dependencias para operadores (`X-Wardloop-Operator` en tiempo constante + rate limiting por IP), diseñado para correr en una red exclusiva de operadores inalcanzable por el agente. |
| `src/wardloop/mcp_proxy.py` | Proxy transparente MCP `stdio` JSON-RPC 2.0 con clasificación por `tools` + anotaciones `tools/list`, política fijada por SHA-256 al arrancar (`hot_reload=False`), sincronización de procedencia en llamadas entubadas, `--mode observe` y `--wait-countersign`. |
| `src/wardloop/mcp_http.py` | Proxy HTTP Streamable JSON-RPC 2.0 con aislamiento por sesión LRU acotado (`MCPSessionManager`, `Mcp-Session-Id`) e inyección de credenciales upstream propiedad del proxy (`--upstream-auth-env`). |
| `src/wardloop/ledger.py` | Ledger de auditoría SQLite encadenado con SHA-256, verificación de cadena (`verify_chain`), resumen de observación/bloqueo (`summarize`) y anclaje externo WORM (`export_anchor` / `verify_anchor`). |
| `src/wardloop/eval_harness.py` | Harness de evaluación en 4 dominios estilo AgentDojo (`wardloop eval`) sobre el proxy real comparando `no_defense`, `taint_blacklist` y `destination_control` en utilidad benigna, ASR por copia de valor y ASR por orden sin copia. |
| `src/wardloop/loop.py`, `oracle.py`, `synthesizer.py`, `sandbox.py`, `attacks.py`, `arena.py` | Demo sintética interna (`wardloop demo`), oráculos de daño de estado y Arena web local (`wardloop arena`). |
| `src/wardloop/llm_adapter.py`, `scaffold.py`, `cli.py` | Adaptador opcional sin dependencias para LLMs en vivo (`wardloop probe`), scaffolding (`wardloop init`) y CLI unificada. |

## Invariantes de Diseño

1. **Cero dependencias externas en runtime:** Verificado en `pyproject.toml` y CI.
2. **Sin ejecución dinámica:** Cero `eval()`, `exec()`, `pickle` o `shell=True`.
3. **Fail-closed en todo el perímetro:** Herramientas desconocidas, reglas malformadas, `--policy-sha256` distinto, `--upstream-auth-env` ausente, anclajes alterados y contrafirmas rechazadas o expiradas siempre deniegan la ejecución.
4. **Separación de confianza por diseño:** Las garantías dependen de aislar al agente de credenciales upstream, políticas escribibles y `operator.key` — consulta [DEPLOYMENT.md](DEPLOYMENT.md).
