# Hoja de Ruta (Roadmap)

> [Read in English](../../ROADMAP.md)

**Enfoque de producto:** Control determinista de destino y contrafirma criptográfica atada a argumentos para **agentes que solo actúan por MCP (sin shell) y mueven dinero o datos sensibles** (pagos, tesorería, soporte, backoffice), desplegados separados del operador humano.

Cada hito conserva **cero dependencias externas en runtime**, **semántica fail-closed determinista** y **evidencia verificable pasando por el proxy real**.

## `v0.1.0` — Primitivas Base *(Publicado)*

- [x] Motor de procedencia y taint en runtime (`exact`, `substring`, `numeric`, Base64)
- [x] Motor de políticas de gramática cerrada (`DENY`, `REQUIRE_COUNTERSIGN`) con linaje SHA-256 y rollback
- [x] Compuerta de contrafirma `HMAC-SHA256` de un solo uso atada al SHA-256 canónico de argumentos y nonce
- [x] Proxy MCP stdio JSON-RPC 2.0, ledger SQLite con cadena SHA-256, demo sintética offline y Arena local

## `v0.2.0` — Transporte, Evasiones y Persistencia *(Publicado)*

- [x] Modo proxy HTTP JSON-RPC Streamable (`wardloop proxy --upstream-url`)
- [x] Decodificadores deterministas adicionales (doble URL, hex, escapes Unicode, caracteres zero-width)
- [x] Almacén SQLite persistente de contrafirmas (`--state-dir`) + CLI `wardloop countersign`
- [x] Adaptador opcional para LLMs en vivo sin dependencias (`wardloop probe --llm`) y `wardloop init`
- [x] Endurecimiento de Arena (clave de operador fuera del HTML + rate limiting por IP)

## `v0.3.0` — Control de Destino, Separación de Confianza y Evaluación Honesta *(Publicado)*

- [x] **Clasificación por política y `tools/list`:** Especificaciones explícitas `tools` (`side_effect` + `response_trust`) en schema v2, `unknown_tool_action` fail-closed y soporte de `ToolAnnotations` de MCP
- [x] **Listas blancas y procedencia positiva:** Reglas `ALLOW`, sintaxis `ALWAYS`, `default_action`, rastreo `TRUSTED_SOURCE`, `arg.<campo>.not_trusted()`, `arg.<campo>.trusted_from(<herramienta>)` y memoria acotada (`max_records`)
- [x] **Modo observación (shadow):** `--mode observe` (`mcp_would_block` / `mcp_would_countersign`) + `wardloop audit summary` para medir falsos positivos antes de bloquear
- [x] **Política inmutable al arrancar:** Congelada en memoria por defecto (`--policy-sha256`; `--hot-reload` estrictamente opt-in y fail-closed ante archivos vacíos o corruptos)
- [x] **Aislamiento HTTP por sesión y auth upstream del proxy:** `MCPSessionManager` acotado LRU (`Mcp-Session-Id`, `--require-session-id`) y `--upstream-auth-env` eliminando credenciales del cliente
- [x] **Aprobación fuera de banda y anclaje externo del ledger:** `wardloop approval-server` autenticado, espera `--wait-countersign`, `wardloop audit anchor` y receta Docker Compose de 3 redes aisladas (`deploy/separated-trust/compose.yaml`)
- [x] **Packs v2 verificados E2E por el proxy real:** Los 6 packs (incluyendo `payments_allowlist_mcp.json`) probados de extremo a extremo contra `MCPSecurityProxy.run_stdio()`
- [x] **Harness de 4 dominios estilo AgentDojo y adaptador oficial:** `wardloop eval` separando copia de valor vs órdenes semánticas sin copia + `benchmarks/agentdojo/run_official_agentdojo.py`
- [x] **Primer release oficial etiquetado (`v0.3.0`)** con checksums y SLSA Build Provenance

## `v0.4.0` — Evidencia Externa con LLMs en Vivo y Distribución *(Siguiente)*

- [ ] Publicar corridas reproducibles con LLMs reales en `ethz-spylab/agentdojo` (Utilidad Benigna y ASR en Banking, Workspace, Slack y Travel) con trazas completas
- [ ] Activar publicación en PyPI (`uvx wardloop`) vía OIDC Trusted Publisher
- [ ] Opción de contrafirma asimétrica Ed25519 (para que el proxy solo tenga la clave pública del operador y nunca la clave privada de firma)

## `v1.0.0` — Garantía Estable de Gramática v2

- [ ] Especificación congelada EBNF v2 con contrato de compatibilidad retroactiva
- [ ] Auditoría de seguridad independiente y sello OpenSSF Best Practices

## Elementos Aparcados Intencionalmente (No-Objetivos)

Para mantener el núcleo pequeño, honesto y auditable, quedan **aparcados intencionalmente** hasta contar con evidencia externa en vivo:

- Propagación de taint entre múltiples agentes y exportadores OpenTelemetry
- Mutadores adversarios basados en LLM o leaderboards sintéticos
- Protección de agentes de código locales con shell en el mismo usuario OS (requiere sandbox de SO y hooks de IDE, no un proxy MCP)
